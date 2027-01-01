"""Пассивные и безопасные активные проверки внешнего периметра сайта.

Проверки выполняются только по явному запросу владельца/уполномоченного лица.
Активные проверки (несколько стандартных путей и метод TRACE) включаются отдельно.
Скрипт не эксплуатирует уязвимости и не сохраняет тела ответов в отчёт.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .checklist import Checklist
from .config import (
    BLOCKED_HOSTNAMES,
    DEFAULT_TIMEOUT,
    MAX_BODY_BYTES,
    MAX_REDIRECTS,
    MAX_RESPONSE_SECONDS,
    SENSITIVE_PATHS,
    default_doh_url,
)
from .models import make_check
from .web_policy import (
    analyze_csp_headers,
    clean_value,
    cookie_analysis,
    coop_analysis,
    corp_analysis,
    cors_analysis,
    hsts_analysis,
    referrer_policy_analysis,
    security_txt_analysis,
    server_info_analysis,
    xfo_analysis,
)

USER_AGENT = "SaaSChecker/1.0 (local audit; authorized use)"
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
CORS_PROBE_ORIGIN = "https://saas-checker.invalid"
SENSITIVE_ROBOTS_PREFIXES = (
    "/api",
    "/admin",
    "/internal",
    "/restore",
    "/validate",
    "/app",
    "/.git",
    "/.env",
    "/server-status",
    "/backup",
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Проверка цели (URL и адреса)


def _blocked_ip(ip_text: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    # IPv4-mapped IPv6 (::ffff:169.254.169.254) проверяем как исходный IPv4.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast:
        return True
    if ip.version == 4 and (
        ip in ipaddress.ip_network("169.254.0.0/16")
        or ip == ipaddress.ip_address("100.100.100.200")
    ):
        return True
    if ip.version == 6 and ip in ipaddress.ip_network("fe80::/10"):
        return True
    if ip.version == 6 and ip == ipaddress.ip_address("fd00:ec2::254"):
        return True
    return False


def is_blocked_host(hostname: str, port: int | None = None) -> bool:
    host = hostname.strip("[]").lower()
    if host in BLOCKED_HOSTNAMES:
        return True
    try:
        infos = socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        if _blocked_ip(str(info[4][0])):
            return True
    return False


def validate_target_url(raw: str) -> str:
    """Нормализует и проверяет URL цели. Бросает ValueError с понятным текстом."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("Укажите URL сайта")
    if len(value) > 2048:
        raise ValueError("URL слишком длинный")
    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise ValueError("Некорректный URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Допустимы только http:// и https://")
    if parsed.username or parsed.password:
        raise ValueError("URL с логином/паролем не поддерживается")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("В URL не указан хост")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("Некорректный порт в URL") from exc
    if not (1 <= port <= 65535):
        raise ValueError("Некорректный порт в URL")
    try:
        ipaddress.ip_address(hostname)
        host_for_url = hostname.lower()
    except ValueError:
        try:
            host_for_url = hostname.lower().encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Некорректное имя хоста в URL") from exc
    if is_blocked_host(host_for_url, port):
        raise ValueError("Адрес относится к метаданным/служебным диапазонам и запрещён")
    if ":" in host_for_url and not host_for_url.startswith("["):
        host_for_url = f"[{host_for_url}]"
    netloc = host_for_url
    if parsed.port:
        netloc = f"{host_for_url}:{parsed.port}"
    path = urllib.parse.quote(
        parsed.path or "/", safe="/%:@!$&'()*+,;=~-._"
    )
    query = urllib.parse.quote(parsed.query, safe="!$&'()*+,;=:@/?%~-._")
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def public_target_url(url: str) -> str:
    """URL без query/fragment — для сохранения в отчёте (чтобы не тащить токены)."""
    parsed = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", "")
    )


# ---------------------------------------------------------------------------
# HTTP-клиент с ручной обработкой редиректов


def _header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    low = name.lower()
    return [v for k, v in headers if k.lower() == low]


def _header_first(headers: list[tuple[str, str]], name: str) -> str | None:
    values = _header_values(headers, name)
    return values[0] if values else None


def _sanitize_error(text: Any) -> str:
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text[:240]


def _insecure_tls_context() -> ssl.SSLContext:
    """Диагностический контекст без проверки сертификата (0 = проверка отключена).

    Применяется только после того, как штатная проверка TLS уже завершилась
    ошибкой: нужно получить TLS-версию и заголовки ответа для отчёта.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = 0
    return ctx


def _remaining_time(deadline: float, timeout: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("превышен общий лимит времени на ответ")
    return min(timeout, remaining)


def _read_body_limited(
    resp: http.client.HTTPResponse,
    conn: http.client.HTTPConnection,
    *,
    max_bytes: int,
    deadline: float,
    timeout: float,
) -> bytes:
    """Читает тело порциями, не позволяя медленному потоку занять слот навсегда."""
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        limit = _remaining_time(deadline, timeout)
        if conn.sock is not None:
            conn.sock.settimeout(limit)
        chunk = resp.read1(min(8192, max_bytes - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _single_request(
    *,
    scheme: str,
    host: str,
    port: int,
    target: str,
    timeout: float,
    method: str = "GET",
    max_bytes: int = MAX_BODY_BYTES,
    extra_headers: dict[str, str] | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": None,
        "headers": [],
        "body": b"",
        "tls_version": None,
        "tls_cert": None,
        "tls_verified": False,
        "tls_error": None,
        "error": None,
        "method": method,
    }
    if deadline is None:
        deadline = time.monotonic() + MAX_RESPONSE_SECONDS
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(
                host, port, timeout=_remaining_time(deadline, timeout), context=ctx
            )
            try:
                conn.connect()
                result.update(
                    tls_version=conn.sock.version() if conn.sock else None,
                    tls_cert=conn.sock.getpeercert() if conn.sock else None,
                    tls_verified=True,
                )
            except ssl.SSLCertVerificationError as exc:
                result["tls_error"] = _sanitize_error(str(exc))
                if conn:
                    conn.close()
                ctx2 = _insecure_tls_context()
                conn = http.client.HTTPSConnection(
                    host, port, timeout=_remaining_time(deadline, timeout), context=ctx2
                )
                conn.connect()
                result.update(
                    tls_version=conn.sock.version() if conn.sock else None,
                    tls_verified=False,
                    tls_cert=None,
                )
            except ssl.SSLError as exc:
                result["tls_error"] = _sanitize_error(str(exc))
                if conn:
                    conn.close()
                ctx2 = _insecure_tls_context()
                conn = http.client.HTTPSConnection(
                    host, port, timeout=_remaining_time(deadline, timeout), context=ctx2
                )
                conn.connect()
                result.update(
                    tls_version=conn.sock.version() if conn.sock else None,
                    tls_verified=False,
                    tls_cert=None,
                )
        else:
            conn = http.client.HTTPConnection(
                host, port, timeout=_remaining_time(deadline, timeout)
            )
            conn.connect()

        headers_req = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if extra_headers:
            headers_req.update(extra_headers)
        if conn.sock is not None:
            conn.sock.settimeout(_remaining_time(deadline, timeout))
        conn.request(method, target, headers=headers_req)
        if conn.sock is not None:
            conn.sock.settimeout(_remaining_time(deadline, timeout))
        resp = conn.getresponse()
        result["status"] = resp.status
        result["headers"] = [(k, v) for k, v in resp.getheaders()]
        if method != "HEAD":
            result["body"] = _read_body_limited(
                resp, conn, max_bytes=max_bytes, deadline=deadline, timeout=timeout
            )
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        result["error"] = _sanitize_error(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return result


def fetch_url(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    method: str = "GET",
    follow_redirects: bool = True,
    max_bytes: int = MAX_BODY_BYTES,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """GET/HEAD с ручной обработкой редиректов (каждый хост проверяется)."""
    current = url
    deadline = time.monotonic() + MAX_RESPONSE_SECONDS
    history: list[dict[str, Any]] = []
    seen: set[str] = set()
    combined: dict[str, Any] = {
        "final_url": url,
        "status": None,
        "headers": [],
        "body": b"",
        "history": history,
        "tls_version": None,
        "tls_cert": None,
        "tls_verified": False,
        "tls_error": None,
        "error": None,
    }

    for _ in range(MAX_REDIRECTS + 1):
        if current in seen:
            combined["error"] = "Обнаружен цикл редиректов"
            return combined
        seen.add(current)
        try:
            parsed = urllib.parse.urlsplit(current)
        except ValueError:
            combined["error"] = "Некорректный URL в цепочке редиректов"
            return combined
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            combined["error"] = "Некорректный URL в цепочке редиректов"
            return combined
        if is_blocked_host(
            parsed.hostname, parsed.port or (443 if scheme == "https" else 80)
        ):
            combined["error"] = "Редирект ведёт на запрещённый служебный адрес"
            return combined
        port = parsed.port or (443 if scheme == "https" else 80)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        step = _single_request(
            scheme=scheme,
            host=parsed.hostname,
            port=port,
            target=target,
            timeout=timeout,
            method=method,
            max_bytes=max_bytes,
            extra_headers=extra_headers,
            deadline=deadline,
        )
        step["url"] = current
        history.append(step)
        combined.update(
            final_url=current,
            status=step["status"],
            headers=step["headers"],
            body=step["body"],
            tls_version=step["tls_version"],
            tls_cert=step["tls_cert"],
            tls_verified=step["tls_verified"],
            tls_error=step["tls_error"],
        )
        if step["error"]:
            combined["error"] = step["error"]
            return combined
        location = _header_first(step["headers"], "Location")
        if (
            follow_redirects
            and method == "GET"
            and step["status"] in REDIRECT_STATUSES
            and location
        ):
            try:
                nxt = urllib.parse.urljoin(current, location.strip())
                current = validate_target_url(nxt)
            except ValueError as exc:
                combined["error"] = _sanitize_error(str(exc) or "некорректный Location")
                return combined
            continue
        return combined
    combined["error"] = "Превышено число редиректов"
    return combined


# ---------------------------------------------------------------------------
# TLS


def _formats_cert(cert: dict[str, Any] | None) -> tuple[str, float | None]:
    if not cert:
        return "сертификат не разобран", None
    not_after = cert.get("notAfter")
    if not not_after:
        return "срок действия неизвестен", None
    try:
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
        days = (expiry - _utc_now()).total_seconds() / 86400.0
        return expiry.strftime("%Y-%m-%d %H:%M UTC"), days
    except (ValueError, OverflowError, OSError):
        return str(not_after), None


def _legacy_tls_context() -> ssl.SSLContext | None:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = 0  # без проверки сертификата: проверяется только протокол
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        return ctx
    except (ssl.SSLError, ValueError):
        return None


def _client_supports_legacy_tls(ctx: ssl.SSLContext) -> bool:
    try:
        ciphers = ctx.get_ciphers()
    except (ssl.SSLError, ValueError):
        return False
    legacy = {"SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}
    return any(str(c.get("protocol", "")).upper() in legacy for c in ciphers)


def _check_legacy_tls(host: str, port: int, timeout: float) -> dict[str, str]:
    """Проверяет, согласует ли сервер TLS 1.0/1.1.

    fail — сервер согласовал устаревший протокол; pass — сервер его отклонил;
    manual — клиент не может предложить TLS 1.0/1.1; error — сеть/таймаут,
    достоверного вывода сделать нельзя.
    """
    ctx = _legacy_tls_context()
    if ctx is None or not _client_supports_legacy_tls(ctx):
        return {
            "status": "manual",
            "evidence": (
                "Не удалось проверить: криптобиблиотека клиента (OpenSSL) не позволяет "
                "предложить устаревшие TLS 1.0/1.1. Проверить вручную: testssl.sh, SSL Labs "
                "или nmap --script ssl-enum-ciphers."
            ),
            "recommendation": (
                "Проверить поддержку TLS 1.0/1.1 внешним сканером; в конфигурации разрешить только TLS 1.2/1.3."
            ),
        }
    try:
        with socket.create_connection((host, port), timeout=min(timeout, 5.0)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return {
                    "status": "fail",
                    "evidence": "Сервер согласовал устаревший протокол TLS 1.0/1.1.",
                    "recommendation": (
                        "Разрешить только TLS 1.2/1.3 в nginx/приложении, перезагрузить конфигурацию."
                    ),
                }
    except ssl.SSLError as exc:
        text = str(exc)
        low = text.lower()
        if "no protocols" in low or "no ciphers" in low:
            return {
                "status": "manual",
                "evidence": (
                    "Не удалось проверить: клиент не смог предложить TLS 1.0/1.1 ("
                    + _sanitize_error(text)
                    + ")."
                ),
                "recommendation": "Проверить поддержку TLS 1.0/1.1 внешним сканером.",
            }
        return {
            "status": "pass",
            "evidence": "Сервер отклонил согласование TLS 1.0/1.1 (" + _sanitize_error(text) + ").",
            "recommendation": "",
        }
    except ValueError as exc:
        return {
            "status": "manual",
            "evidence": "Не удалось проверить TLS 1.0/1.1: " + _sanitize_error(exc),
            "recommendation": "Проверить поддержку TLS 1.0/1.1 внешним сканером.",
        }
    except OSError as exc:
        return {
            "status": "error",
            "evidence": "Не удалось проверить TLS 1.0/1.1: " + _sanitize_error(exc),
            "recommendation": "Повторить проверку при доступном сайте; проверить TLS-конфигурацию вручную.",
        }


def _check_tls13(host: str, port: int, timeout: float) -> bool | None:
    """True — TLS 1.3 согласован, False — сервер отклонил, None — не удалось проверить."""
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((host, port), timeout=min(timeout, 5.0)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError:
        return False
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# DNS через DoH (RFC 8484 JSON API Cloudflare/Google)


def _doh_query(
    name: str,
    rtype: str,
    timeout: float,
    doh_url: str,
    *,
    want_ad: bool = False,
) -> tuple[list[str] | None, str | None, bool | None]:
    query = urllib.parse.urlencode({"name": name, "type": rtype, "do": "true"})
    req = urllib.request.Request(
        f"{doh_url}?{query}",
        headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(256 * 1024).decode("utf-8", "replace"))
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return None, _sanitize_error(str(exc)), None
    answers: list[str] = []
    for ans in payload.get("Answer", []) or []:
        if isinstance(ans, dict) and ans.get("data"):
            data = str(ans["data"]).strip().lstrip("\ufeff")
            if data.startswith('"') and data.endswith('"') and len(data) >= 2:
                data = data[1:-1]
            answers.append(data.replace('" "', ""))
    ad = payload.get("AD") if want_ad else None
    return answers, None, bool(ad) if ad is not None else None


# Распространённые многоуровневые публичные суффиксы (полный PSL в stdlib
# недоступен). Без них организационный домен для www.bbc.co.uk определялся бы
# как co.uk, и DMARC/SPF/MTA-STS/TLS-RPT ошибочно искались бы у суффикса.
_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset(
    {
        # Великобритания
        "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk",
        "sch.uk", "nhs.uk", "police.uk", "mod.uk",
        # Австралия, Новая Зеландия
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
        # Азия
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp", "lg.jp",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "edu.hk", "gov.hk", "org.hk", "idv.hk", "net.hk",
        "com.tw", "edu.tw", "gov.tw", "org.tw", "idv.tw", "net.tw",
        "com.sg", "edu.sg", "gov.sg", "org.sg", "net.sg",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
        "co.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in", "res.in", "firm.in",
        "com.my", "org.my", "net.my", "edu.my", "gov.my",
        "co.th", "or.th", "ac.th", "go.th", "in.th", "mi.th", "net.th",
        "com.ph", "org.ph", "net.ph", "edu.ph", "gov.ph",
        "com.vn", "org.vn", "net.vn", "edu.vn", "gov.vn", "int.vn",
        "com.pk", "org.pk", "net.pk", "edu.pk", "gov.pk",
        "com.bd", "org.bd", "net.bd", "edu.bd", "gov.bd",
        "com.np", "org.np", "net.np", "edu.np", "gov.np",
        "com.mm", "org.mm", "net.mm", "edu.mm", "gov.mm",
        "com.kh", "org.kh", "net.kh", "edu.kh", "gov.kh",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id", "biz.id",
        "com.sa", "net.sa", "org.sa", "edu.sa", "gov.sa", "med.sa",
        "co.ae", "net.ae", "org.ae", "ac.ae", "gov.ae",
        "com.qa", "net.qa", "org.qa", "edu.qa", "gov.qa",
        "com.kw", "net.kw", "org.kw", "edu.kw", "gov.kw",
        "com.bh", "net.bh", "org.bh", "edu.bh", "gov.bh",
        "com.om", "net.om", "org.om", "edu.om", "gov.om",
        "com.jo", "net.jo", "org.jo", "edu.jo", "gov.jo",
        "com.lb", "edu.lb", "gov.lb", "org.lb", "net.lb",
        # Америка
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br",
        "com.ar", "net.ar", "org.ar", "gov.ar", "edu.ar", "gob.ar",
        "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx",
        "com.co", "org.co", "net.co", "gov.co", "edu.co",
        "com.pe", "org.pe", "net.pe", "gob.pe", "edu.pe",
        "com.ve", "org.ve", "net.ve", "gob.ve", "edu.ve",
        "com.ec", "org.ec", "net.ec", "gob.ec", "edu.ec",
        "com.uy", "org.uy", "net.uy", "gub.uy", "edu.uy",
        "com.bo", "org.bo", "net.bo", "gob.bo", "edu.bo",
        "com.py", "org.py", "net.py", "gov.py", "edu.py",
        "com.do", "org.do", "net.do", "gob.do", "edu.do",
        "com.gt", "org.gt", "net.gt", "gob.gt", "edu.gt",
        "com.cr", "org.cr", "net.cr", "go.cr", "ac.cr",
        "com.pa", "org.pa", "net.pa", "gob.pa", "edu.pa",
        "com.sv", "org.sv", "gob.sv", "edu.sv",
        "com.hn", "org.hn", "net.hn", "gob.hn", "edu.hn",
        "com.ni", "org.ni", "net.ni", "gob.ni", "edu.ni",
        "com.jm", "org.jm", "net.jm", "gov.jm", "edu.jm",
        "com.tt", "org.tt", "net.tt", "gov.tt", "edu.tt",
        "com.bs", "org.bs", "net.bs", "gov.bs", "edu.bs",
        "com.bb", "org.bb", "net.bb", "gov.bb", "edu.bb",
        "com.bz", "org.bz", "net.bz", "gov.bz", "edu.bz",
        "com.gy", "org.gy", "net.gy", "gov.gy",
        "com.sr", "org.sr", "net.sr", "gov.sr",
        "com.pr", "org.pr", "net.pr", "gov.pr", "edu.pr",
        "com.cu", "org.cu", "net.cu", "gob.cu", "edu.cu",
        # Африка
        "co.za", "org.za", "net.za", "gov.za", "ac.za", "edu.za", "web.za",
        "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke",
        "co.tz", "or.tz", "ne.tz", "go.tz", "ac.tz",
        "co.ug", "or.ug", "ne.ug", "go.ug", "ac.ug",
        "com.ng", "org.ng", "net.ng", "gov.ng", "edu.ng",
        "com.gh", "org.gh", "net.gh", "gov.gh", "edu.gh",
        "com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg",
        "com.et", "org.et", "net.et", "gov.et", "edu.et",
        "co.zw", "org.zw", "gov.zw", "ac.zw",
        "co.zm", "org.zm", "gov.zm", "ac.zm",
        "co.bw", "org.bw", "gov.bw", "ac.bw",
        "com.na", "org.na", "co.na", "gov.na", "ac.na",
        "com.ly", "org.ly", "net.ly", "gov.ly", "edu.ly",
        "com.sd", "org.sd", "net.sd", "gov.sd", "edu.sd",
        "com.mu", "org.mu", "net.mu", "gov.mu", "ac.mu",
        # Европа и прочее
        "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr",
        "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua",
        "com.cy", "org.cy", "net.cy", "gov.cy", "ac.cy",
        "com.mt", "org.mt", "net.mt", "gov.mt", "edu.mt",
        "com.gi", "org.gi", "net.gi", "gov.gi",
        "com.ru", "org.ru", "net.ru", "pp.ru",
        "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
        "com.es", "org.es", "nom.es", "gob.es", "edu.es",
        "com.pt", "org.pt", "net.pt", "gov.pt", "edu.pt",
        "com.gr", "org.gr", "net.gr", "gov.gr", "edu.gr",
        "com.pl", "org.pl", "net.pl", "info.pl", "biz.pl", "edu.pl", "gov.pl",
        "com.ro", "org.ro", "tm.ro", "nt.ro", "nom.ro",
        "com.ru", "org.ru", "net.ru",
        # Приватные суффиксы популярных платформ
        "github.io", "gitlab.io", "githubusercontent.com", "herokuapp.com",
        "appspot.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "azurewebsites.net", "cloudfront.net", "blogspot.com", "wordpress.com",
        "fly.dev", "onrender.com", "railway.app", "firebaseapp.com", "web.app",
    }
)


def _organizational_domain(host: str) -> str:
    """Домен, для которого имеет смысл искать SPF/DMARC/MTA-STS/TLS-RPT."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_LABEL_PUBLIC_SUFFIXES:
        if len(parts) == 3:
            return host  # сам публичный суффикс — организационного домена нет
        return ".".join(parts[-3:])
    return last_two


def _domain_variants(host: str) -> list[str]:
    host = host.lower().rstrip(".")
    variants = [host]
    if host.startswith("www."):
        rest = host[4:]
        if rest and rest not in variants:
            variants.append(rest)
    base = _organizational_domain(host)
    if base and base not in variants:
        variants.append(base)
    return variants


def _is_ip_or_local(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return host.lower() in ("localhost",) or host.lower().endswith(".local")


def _spf_lookup_count(record: str) -> int:
    # У механизмов SPF может быть квалификатор +, -, ~ или ? (+include:, ~a и т. п.).
    return len(
        re.findall(
            r"(?i)(?<!\S)[+\-~?]?(?:include:|redirect=|exists:|ptr(?::|\b)|(?:a|mx)(?::|/|\b))",
            record,
        )
    )


# ---------------------------------------------------------------------------
# RFC 9116, robots.txt, CORS


def _check_security_txt(checklist: Checklist, base_url: str, timeout: float) -> dict[str, Any]:
    url = urllib.parse.urljoin(base_url, "/.well-known/security.txt")
    res = fetch_url(url, timeout=timeout, max_bytes=32 * 1024, follow_redirects=True)
    if res["error"]:
        return make_check(
            checklist=checklist,
            check_id="WEB-SECURITY-TXT-001",
            section=11,
            title="Опубликован security.txt (RFC 9116)",
            status="manual",
            severity="low",
            evidence=f"Не удалось проверить security.txt: {res['error']}",
            recommendation="Опубликовать /.well-known/security.txt с Contact и Expires.",
            item_hint="security.txt",
        )
    body = res["body"].decode("utf-8", "replace")
    analysis = security_txt_analysis(res.get("status"), body)
    return make_check(
        checklist=checklist,
        check_id="WEB-SECURITY-TXT-001",
        section=11,
        title="Опубликован security.txt (RFC 9116)",
        status=analysis["status"],
        severity=analysis.get("severity", "low"),
        evidence=analysis["evidence"],
        recommendation=analysis.get("recommendation", ""),
        item_hint="security.txt",
    )


def _robots_path_is_sensitive(path: str) -> bool:
    """Совпадение с служебным префиксом только по границе пути (/app, но не /apple-touch-icon)."""
    for prefix in SENSITIVE_ROBOTS_PREFIXES:
        if path == prefix:
            return True
        if path.startswith(prefix):
            rest = path[len(prefix):]
            if rest[:1] in ("/", "?", "*", "$"):
                return True
    return False


def _check_robots(checklist: Checklist, base_url: str, timeout: float) -> dict[str, Any]:
    robots_url = urllib.parse.urljoin(base_url, "/robots.txt")
    res = fetch_url(robots_url, timeout=timeout, max_bytes=64 * 1024, follow_redirects=True)
    if res["error"]:
        return make_check(
            checklist=checklist,
            check_id="WEB-ROBOTS-001",
            section=11,
            title="robots.txt не раскрывает служебные пути",
            status="manual",
            severity="low",
            evidence=f"Не удалось получить robots.txt: {res['error']}",
            recommendation="Проверить robots.txt и sitemap.xml вручную.",
            item_hint="robots.txt",
        )
    if res["status"] == 404:
        return make_check(
            checklist=checklist,
            check_id="WEB-ROBOTS-001",
            section=11,
            title="robots.txt не раскрывает служебные пути",
            status="pass",
            severity="low",
            evidence="robots.txt отсутствует (HTTP 404) — служебные пути не перечисляются.",
            item_hint="robots.txt",
        )
    if res["status"] != 200:
        return make_check(
            checklist=checklist,
            check_id="WEB-ROBOTS-001",
            section=11,
            title="robots.txt не раскрывает служебные пути",
            status="manual",
            severity="low",
            evidence=(
                f"robots.txt вернул HTTP {res['status']}: содержимое не проанализировано. "
                "Проверить вручную, что robots.txt отдаётся как text/plain и не перечисляет служебные пути."
            ),
            recommendation="Проверить robots.txt и sitemap.xml вручную; для отсутствующего файла допустим 404.",
            item_hint="robots.txt",
        )
    text = res["body"].decode("utf-8", "replace")
    stripped = text.lstrip("\ufeff \t\r\n").lower()
    if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
        return make_check(
            checklist=checklist,
            check_id="WEB-ROBOTS-001",
            section=11,
            title="robots.txt не раскрывает служебные пути",
            status="manual",
            severity="low",
            evidence=(
                "На /robots.txt получена HTML-страница (вероятно, SPA-заглушка) — это не robots.txt. "
                "Проверить содержимое вручную."
            ),
            recommendation="Отдавать /robots.txt только как настоящий robots.txt (text/plain) или 404.",
            item_hint="robots.txt",
        )
    exposed: list[str] = []
    for line in text.splitlines():
        m = re.match(r"(?i)^\s*disallow:\s*(\S+)", line)
        if not m:
            continue
        path = m.group(1).strip().lower()
        if path not in ("/", "") and _robots_path_is_sensitive(path):
            exposed.append(path)
    exposed = sorted(set(exposed))[:10]
    if exposed:
        return make_check(
            checklist=checklist,
            check_id="WEB-ROBOTS-001",
            section=11,
            title="robots.txt не раскрывает служебные пути",
            status="warn",
            severity="medium",
            evidence="В Disallow перечислены служебные/чувствительные пути: "
            + ", ".join(exposed),
            recommendation="Убрать служебные пути из robots.txt и убедиться, что они защищены авторизацией; запрет в robots.txt не является контролем доступа.",
            item_hint="robots.txt",
        )
    return make_check(
        checklist=checklist,
        check_id="WEB-ROBOTS-001",
        section=11,
        title="robots.txt не раскрывает служебные пути",
        status="pass",
        severity="low",
        evidence=f"robots.txt получен (HTTP {res['status']}), чувствительные пути в Disallow не найдены.",
        item_hint="robots.txt",
    )


def _check_cors(checklist: Checklist, final_url: str, timeout: float) -> dict[str, Any]:
    res = fetch_url(
        final_url,
        timeout=timeout,
        follow_redirects=True,
        max_bytes=4096,
        extra_headers={"Origin": CORS_PROBE_ORIGIN},
    )
    if res["error"]:
        return make_check(
            checklist=checklist,
            check_id="WEB-CORS-001",
            section=9,
            title="CORS не доверяет произвольному Origin с credentials",
            status="manual",
            severity="medium",
            evidence=f"CORS-запрос с тестовым Origin не выполнен: {res['error']}",
            recommendation="Проверить CORS вручную: явный allowlist источников, без * вместе с credentials.",
            item_hint="CORS",
        )
    analysis = cors_analysis(res.get("headers") or [], CORS_PROBE_ORIGIN)
    if analysis is None:
        return make_check(
            checklist=checklist,
            check_id="WEB-CORS-001",
            section=9,
            title="CORS не доверяет произвольному Origin с credentials",
            status="manual",
            severity="medium",
            evidence=(
                "GET главной страницы с тестовым Origin не содержит CORS-заголовков: на этой странице "
                "CORS не включён. Это не исключает CORS на API-маршрутах и preflight-запросах."
            ),
            recommendation=(
                "Проверить CORS на API-маршрутах и preflight (OPTIONS): явный allowlist источников, "
                "без * вместе с credentials."
            ),
            item_hint="CORS",
        )
    return make_check(
        checklist=checklist,
        check_id="WEB-CORS-001",
        section=9,
        title="CORS не доверяет произвольному Origin с credentials",
        status=analysis["status"],
        severity=analysis.get("severity", "medium"),
        evidence=analysis["evidence"],
        recommendation=analysis.get("recommendation", ""),
        item_hint="CORS",
    )


# ---------------------------------------------------------------------------
# Активные проверки (только с подтверждением)


def _check_sensitive_paths(
    checklist: Checklist, base_url: str, timeout: float
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    marker = secrets.token_hex(6)
    baseline_url = urllib.parse.urljoin(base_url, f"/__checker_missing_{marker}")
    baseline = fetch_url(baseline_url, timeout=timeout, max_bytes=4096, follow_redirects=False)
    baseline_error = baseline.get("error")
    baseline_status = baseline.get("status")
    baseline_body = baseline.get("body") or b""
    baseline_ct = (_header_first(baseline.get("headers") or [], "Content-Type") or "").lower()

    exposed: list[str] = []
    unconfirmed: list[str] = []
    checked: list[str] = []
    errors: list[str] = []
    for path in SENSITIVE_PATHS:
        checked.append(path)
        target = urllib.parse.urljoin(base_url, path)
        res = fetch_url(target, timeout=timeout, max_bytes=4096, follow_redirects=False)
        if res.get("error"):
            errors.append(f"{path}: ошибка запроса")
            continue
        status = res.get("status")
        body = res.get("body") or b""
        if status != 200 or not body:
            continue
        ct = (_header_first(res.get("headers") or [], "Content-Type") or "").lower()
        same_as_baseline = bool(baseline_body) and body == baseline_body
        # Мягкий 404: SPA/заглушка отвечает 200 HTML на любой путь.
        soft_html = (
            baseline_status == 200
            and "text/html" in baseline_ct
            and "text/html" in ct
            and abs(len(body) - len(baseline_body)) < 64
        )
        if not same_as_baseline and not soft_html:
            if baseline_error:
                # Без ответа baseline нельзя отличить реальный файл от catch-all/SPA-заглушки.
                unconfirmed.append(f"{path} (HTTP 200, {len(body)} байт)")
            else:
                exposed.append(f"{path} (HTTP 200, {len(body)} байт)")
    if exposed:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-SENSITIVE-PATHS-001",
                section=14,
                title="Чувствительные пути недоступны снаружи",
                status="fail",
                severity="critical",
                evidence="Доступны без авторизации: "
                + "; ".join(exposed)
                + ". Содержимое не сохранялось.",
                recommendation="Закрыть доступ в nginx и приложении, удалить/переместить файлы, ротировать возможные секреты, проверить логи.",
                item_hint="Чувствительные пути",
            )
        )
    elif unconfirmed:
        detail = (
            "Baseline-запрос к отсутствующему пути не выполнен"
            + (f" ({baseline_error})" if baseline_error else "")
            + ", поэтому HTTP 200 нельзя однозначно отнести к реальному файлу или к catch-all/SPA-заглушке. "
            + "HTTP 200 получен на: "
            + "; ".join(unconfirmed)
            + ". Содержимое не сохранялось."
        )
        if errors:
            detail += " Ошибки запросов: " + "; ".join(errors)[:300]
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-SENSITIVE-PATHS-001",
                section=14,
                title="Чувствительные пути недоступны снаружи",
                status="error",
                severity="medium",
                evidence=detail,
                recommendation="Повторить проверку при доступном сайте; проверить указанные пути вручную.",
                item_hint="Чувствительные пути",
            )
        )
    elif errors:
        # Частичная проверка не даёт права на pass: непроверенный путь может быть открыт.
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-SENSITIVE-PATHS-001",
                section=14,
                title="Чувствительные пути недоступны снаружи",
                status="error",
                severity="medium",
                evidence=(
                    "Проверка выполнена не полностью, pass не подтверждён. Ошибки запросов: "
                    + "; ".join(errors)[:500]
                ),
                recommendation="Повторить проверку при доступном сайте; проверить чувствительные пути вручную.",
                item_hint="Чувствительные пути",
            )
        )
    else:
        evidence = f"Проверены пути: {', '.join(checked)} — HTTP 200 с содержимым не обнаружен."
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-SENSITIVE-PATHS-001",
                section=14,
                title="Чувствительные пути недоступны снаружи",
                status="pass",
                severity="critical",
                evidence=evidence,
                recommendation="Повторять проверку после изменений конфигурации nginx и деплоя.",
                item_hint="Чувствительные пути",
            )
        )

    parsed = urllib.parse.urlsplit(base_url)
    scheme = parsed.scheme
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    step = _single_request(
        scheme=scheme,
        host=host,
        port=port,
        target=parsed.path or "/",
        timeout=timeout,
        method="TRACE",
        max_bytes=2048,
    )
    if step.get("error"):
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-TRACE-001",
                section=14,
                title="HTTP-метод TRACE отключён",
                status="manual",
                severity="low",
                evidence=f"TRACE не проверен: {step['error']}",
                item_hint="TRACE",
            )
        )
    elif step.get("status") == 200 and re.search(
        rb"(?m)^TRACE\s+\S+\s+HTTP/\d", step.get("body") or b""
    ):
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-TRACE-001",
                section=14,
                title="HTTP-метод TRACE отключён",
                status="fail",
                severity="medium",
                evidence="Сервер ответил HTTP 200 на метод TRACE и вернул эхо запроса.",
                recommendation="Отключить TRACE (в nginx или приложении).",
                item_hint="TRACE",
            )
        )
    elif step.get("status") == 200:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-TRACE-001",
                section=14,
                title="HTTP-метод TRACE отключён",
                status="manual",
                severity="low",
                evidence=(
                    "Сервер ответил HTTP 200 на метод TRACE, но в ответе нет эха запроса "
                    "(вероятно, catch-all-обработчик). Проверить вручную, включён ли TRACE."
                ),
                recommendation="Проверить в nginx/приложении, что TRACE отключён (405/501), а catch-all не принимает любые методы.",
                item_hint="TRACE",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="WEB-TRACE-001",
                section=14,
                title="HTTP-метод TRACE отключён",
                status="pass",
                severity="low",
                evidence=f"TRACE отклонён (HTTP {step.get('status')}).",
                item_hint="TRACE",
            )
        )
    return checks


# ---------------------------------------------------------------------------
# DNS / почта


def _dns_manual_checks(
    checklist: Checklist, evidence: str
) -> list[dict[str, Any]]:
    specs = (
        ("DNS-SPF-001", "SPF-запись домена", "SPF"),
        ("DNS-DMARC-001", "Политика DMARC", "DMARC"),
        ("DNS-CAA-001", "Ограничение CAA", "CAA"),
        ("DNS-DNSSEC-001", "DNSSEC", "DNSSEC"),
        ("DNS-MTA-STS-001", "MTA-STS", "MTA-STS"),
        ("DNS-TLS-RPT-001", "TLS-RPT", "TLS-RPT"),
        ("DNS-DKIM-001", "Подпись DKIM", "DKIM"),
        ("DNS-AXFR-001", "Запрет AXFR", "AXFR"),
    )
    return [
        make_check(
            checklist=checklist,
            check_id=check_id,
            section=12,
            title=title,
            status="manual",
            severity="medium",
            evidence=evidence,
            item_hint=hint,
        )
        for check_id, title, hint in specs
    ]


def _caa_has_issue(answers: list[str]) -> bool:
    """CAA-запись вида '0 issue "ca.example"' (RFC 8659), а не 'issue=...'."""
    return any(re.search(r"(?i)(?:^|\s)issue(?:wild)?(?:\s|$)", a) for a in answers)


def _check_dns(
    checklist: Checklist, host: str, timeout: float, doh_url: str
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if _is_ip_or_local(host):
        return _dns_manual_checks(
            checklist, "Цель — IP-адрес или localhost; DNS-проверки неприменимы."
        )

    variants = _domain_variants(host)
    base_domain = variants[-1]

    # --- SPF ---
    spf_records: list[str] = []
    spf_domain = host
    spf_error: str | None = None
    for domain in variants:
        answers, err, _ = _doh_query(domain, "TXT", timeout, doh_url)
        if err:
            spf_error = err
            break
        found = [a for a in (answers or []) if a.lower().startswith("v=spf1")]
        if found:
            spf_domain = domain
            spf_records = found
            break
    if spf_error:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-SPF-001",
                section=12,
                title="SPF-запись домена",
                status="error",
                severity="high",
                evidence=f"DNS-запрос TXT не выполнен: {spf_error}",
                recommendation="Проверить SPF вручную (dig TXT / внешний скан).",
                item_hint="SPF",
            )
        )
    elif not spf_records:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-SPF-001",
                section=12,
                title="SPF-запись домена",
                status="fail",
                severity="high",
                evidence=f"SPF-запись (v=spf1) для {', '.join(variants)} не найдена.",
                recommendation="Опубликовать SPF с перечнем доверенных отправителей и жёстким -all; проверить доставку писем.",
                item_hint="SPF",
            )
        )
    elif len(spf_records) > 1:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-SPF-001",
                section=12,
                title="SPF-запись домена",
                status="fail",
                severity="high",
                evidence=f"Для {spf_domain} опубликовано несколько SPF-записей ({len(spf_records)}).",
                recommendation="Оставить одну SPF-запись; несколько записей приводят к permerror.",
                item_hint="SPF",
            )
        )
    else:
        record = spf_records[0]
        lowered = record.lower()
        lookups = _spf_lookup_count(record)
        if lookups > 10:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-SPF-001",
                    section=12,
                    title="SPF-запись домена",
                    status="fail",
                    severity="high",
                    evidence=f"{spf_domain}: эвристика насчитала {lookups} DNS-lookup механизмов (лимит RFC 7208 — 10).",
                    recommendation="Сократить include/redirect и вложенные lookup-и; проверить SPF через внешний валидатор.",
                    item_hint="SPF",
                )
            )
        elif re.search(r"(?i)(?:^|\s)-all(?:\s|$)", lowered):
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-SPF-001",
                    section=12,
                    title="SPF-запись домена",
                    status="pass",
                    severity="high",
                    evidence=f"{spf_domain}: SPF с жёстким -all; механизмов lookup по эвристике: {lookups}.",
                    recommendation="Периодически проверять лимит 10 DNS-lookup при добавлении отправителей.",
                    item_hint="SPF",
                )
            )
        elif re.search(r"(?i)(?:^|\s)~all(?:\s|$)", lowered):
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-SPF-001",
                    section=12,
                    title="SPF-запись домена",
                    status="warn",
                    severity="medium",
                    evidence=f"{spf_domain}: SPF использует мягкий ~all; lookup по эвристике: {lookups}.",
                    recommendation="После проверки легитимных отправителей перейти на -all.",
                    item_hint="SPF",
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-SPF-001",
                    section=12,
                    title="SPF-запись домена",
                    status="fail",
                    severity="high",
                    evidence=f"{spf_domain}: SPF не заканчивается на -all/~all (слабый или отсутствующий механизм all).",
                    recommendation="Ограничить отправителей и указать -all.",
                    item_hint="SPF",
                )
            )

    # --- DMARC ---
    dmarc_name = f"_dmarc.{base_domain}"
    answers, err, _ = _doh_query(dmarc_name, "TXT", timeout, doh_url)
    if err:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-DMARC-001",
                section=12,
                title="Политика DMARC",
                status="error",
                severity="high",
                evidence=f"DNS-запрос TXT для {dmarc_name} не выполнен: {err}",
                recommendation="Проверить DMARC вручную.",
                item_hint="DMARC",
            )
        )
    else:
        records = [a for a in (answers or []) if "v=dmarc1" in a.lower()]
        if not records:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-DMARC-001",
                    section=12,
                    title="Политика DMARC",
                    status="fail",
                    severity="critical",
                    evidence=f"DMARC-запись {dmarc_name} не найдена.",
                    recommendation="Опубликовать DMARC (p=quarantine или p=reject, rua для отчётов) и мониторить отчёты.",
                    item_hint="DMARC",
                )
            )
        else:
            record = records[0]
            m = re.search(r"(?i)\bp\s*=\s*(none|quarantine|reject)\b", record)
            policy = m.group(1).lower() if m else "нет"
            m_pct = re.search(r"(?i)\bpct\s*=\s*(\d+)", record)
            pct = int(m_pct.group(1)) if m_pct else 100
            m_sp = re.search(r"(?i)\bsp\s*=\s*(none|quarantine|reject)\b", record)
            sp = m_sp.group(1).lower() if m_sp else None
            has_rua = bool(re.search(r"(?i)\brua\s*=", record))
            if policy in ("quarantine", "reject"):
                notes: list[str] = []
                rank = {"none": 0, "quarantine": 1, "reject": 2}
                if pct < 100:
                    notes.append(f"pct={pct} (<100)")
                if sp and rank[sp] < rank[policy]:
                    notes.append(f"sp={sp} слабее p={policy}")
                if not has_rua:
                    notes.append("rua не указан")
                if notes:
                    checks.append(
                        make_check(
                            checklist=checklist,
                            check_id="DNS-DMARC-001",
                            section=12,
                            title="Политика DMARC",
                            status="warn",
                            severity="medium",
                            evidence=f"{dmarc_name}: p={policy}; замечания: " + "; ".join(notes) + ".",
                            recommendation="Довести pct до 100, выровнять sp с p и добавить rua для получения отчётов.",
                            item_hint="DMARC",
                        )
                    )
                else:
                    checks.append(
                        make_check(
                            checklist=checklist,
                            check_id="DNS-DMARC-001",
                            section=12,
                            title="Политика DMARC",
                            status="pass",
                            severity="high",
                            evidence=f"{dmarc_name}: p={policy}, pct=100, rua указан.",
                            item_hint="DMARC",
                        )
                    )
            elif policy == "none":
                checks.append(
                    make_check(
                        checklist=checklist,
                        check_id="DNS-DMARC-001",
                        section=12,
                        title="Политика DMARC",
                        status="warn",
                        severity="medium",
                        evidence=f"{dmarc_name}: p=none (только мониторинг).",
                        recommendation="Настроить выравнивание SPF/DKIM и перейти к p=quarantine/reject.",
                        item_hint="DMARC",
                    )
                )
            else:
                checks.append(
                    make_check(
                        checklist=checklist,
                        check_id="DNS-DMARC-001",
                        section=12,
                        title="Политика DMARC",
                        status="warn",
                        severity="medium",
                        evidence=f"{dmarc_name}: политика p не распознана.",
                        recommendation="Указать p=quarantine или p=reject.",
                        item_hint="DMARC",
                    )
                )

    # --- CAA ---
    caa_answers: list[str] = []
    caa_error: str | None = None
    for domain in variants:
        answers, err, _ = _doh_query(domain, "CAA", timeout, doh_url)
        if err:
            caa_error = err
            break
        if answers:
            caa_answers = answers
            break
    if caa_error:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-CAA-001",
                section=12,
                title="Ограничение CAA",
                status="error",
                severity="medium",
                evidence=f"DNS-запрос CAA не выполнен: {caa_error}",
                item_hint="CAA",
            )
        )
    elif not caa_answers:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-CAA-001",
                section=12,
                title="Ограничение CAA",
                status="warn",
                severity="medium",
                evidence=f"CAA-записи для {', '.join(variants)} не найдены.",
                recommendation="Ограничить центры сертификации, которым разрешён выпуск сертификатов для домена.",
                item_hint="CAA",
            )
        )
    elif not _caa_has_issue(caa_answers):
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-CAA-001",
                section=12,
                title="Ограничение CAA",
                status="warn",
                severity="medium",
                evidence="CAA-записи есть, но без issue/issuewild (например, только iodef).",
                recommendation="Добавить issue/issuewild для разрешённых CA.",
                item_hint="CAA",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-CAA-001",
                section=12,
                title="Ограничение CAA",
                status="pass",
                severity="medium",
                evidence=f"CAA-записи с issue/issuewild найдены ({len(caa_answers)}).",
                item_hint="CAA",
            )
        )

    # --- DNSSEC (AD-бит валидирующего резолвера + DS) ---
    answers, err, ad = _doh_query(host, "A", timeout, doh_url, want_ad=True)
    if err:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-DNSSEC-001",
                section=12,
                title="DNSSEC",
                status="error",
                severity="medium",
                evidence=f"DNS-запрос A с DO/AD не выполнен: {err}",
                item_hint="DNSSEC",
            )
        )
    else:
        ds_answers, ds_err, _ = _doh_query(host, "DS", timeout, doh_url)
        ds_note = (
            f"DS-записей: {len(ds_answers)}"
            if not ds_err
            else "DS-запрос не выполнен"
        )
        if ad is True:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-DNSSEC-001",
                    section=12,
                    title="DNSSEC",
                    status="pass",
                    severity="medium",
                    evidence=f"Валидирующий DoH-резолвер подтвердил DNSSEC (AD=true); {ds_note}.",
                    recommendation="Проверить сроки ротации ключей DNSSEC и мониторинг подписи.",
                    item_hint="DNSSEC",
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-DNSSEC-001",
                    section=12,
                    title="DNSSEC",
                    status="warn",
                    severity="medium",
                    evidence=f"DNSSEC не подтверждён валидирующим резолвером (AD=false/нет); {ds_note}.",
                    recommendation="Включить DNSSEC у регистратора/DNS-провайдера, опубликовать DS и проверить валидацию (dnsviz, verisignlabs).",
                    item_hint="DNSSEC",
                )
            )
    checks.append(
        make_check(
            checklist=checklist,
            check_id="DNS-AXFR-001",
            section=12,
            title="Запрет AXFR",
            status="manual",
            severity="medium",
            evidence="Передача зоны AXFR требует отдельной проверки с внешнего хоста (dig AXFR); автоматически не выполняется.",
            recommendation="Проверить запрет AXFR на всех NS-серверах.",
            item_hint="AXFR",
        )
    )

    # --- MTA-STS ---
    mta_txt_name = f"_mta-sts.{base_domain}"
    answers, err, _ = _doh_query(mta_txt_name, "TXT", timeout, doh_url)
    if err:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-MTA-STS-001",
                section=12,
                title="MTA-STS",
                status="error",
                severity="low",
                evidence=f"DNS-запрос TXT {mta_txt_name} не выполнен: {err}",
                item_hint="MTA-STS",
            )
        )
    else:
        found = [a for a in (answers or []) if a.lower().startswith("v=stsv1")]
        if not found:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-MTA-STS-001",
                    section=12,
                    title="MTA-STS",
                    status="warn",
                    severity="low",
                    evidence=f"TXT-запись {mta_txt_name} с v=STSv1 не найдена.",
                    recommendation="Рассмотреть MTA-STS (RFC 8461): TXT _mta-sts и политика https://mta-sts.<домен>/.well-known/mta-sts.txt; полезно при наличии почты на домене.",
                    item_hint="MTA-STS",
                )
            )
        else:
            policy_url = f"https://mta-sts.{base_domain}/.well-known/mta-sts.txt"
            policy = fetch_url(policy_url, timeout=timeout, max_bytes=32 * 1024, follow_redirects=True)
            if policy["error"] or policy["status"] != 200:
                detail = policy["error"] or f"HTTP {policy.get('status')}"
                checks.append(
                    make_check(
                        checklist=checklist,
                        check_id="DNS-MTA-STS-001",
                        section=12,
                        title="MTA-STS",
                        status="warn",
                        severity="low",
                        evidence=f"TXT {mta_txt_name} есть, но политика {policy_url} не получена ({detail}).",
                        recommendation="Опубликовать политику MTA-STS по HTTPS с mode: enforce и mx.",
                        item_hint="MTA-STS",
                    )
                )
            else:
                text = policy["body"].decode("utf-8", "replace")
                m = re.search(r"(?im)^\s*mode\s*:\s*(enforce|testing|none)\s*$", text)
                mode = m.group(1).lower() if m else "нет"
                mx_count = len(re.findall(r"(?im)^\s*mx\s*:", text))
                if mode == "enforce" and mx_count:
                    checks.append(
                        make_check(
                            checklist=checklist,
                            check_id="DNS-MTA-STS-001",
                            section=12,
                            title="MTA-STS",
                            status="pass",
                            severity="low",
                            evidence=f"TXT {mta_txt_name} есть; политика доступна по HTTPS: mode=enforce, mx={mx_count}.",
                            item_hint="MTA-STS",
                        )
                    )
                else:
                    checks.append(
                        make_check(
                            checklist=checklist,
                            check_id="DNS-MTA-STS-001",
                            section=12,
                            title="MTA-STS",
                            status="warn",
                            severity="low",
                            evidence=f"Политика MTA-STS доступна, но mode={mode}, mx={mx_count}.",
                            recommendation="Довести политику до mode: enforce с перечнем mx и проверять доставку.",
                            item_hint="MTA-STS",
                        )
                    )

    # --- TLS-RPT ---
    tlsrpt_name = f"_smtp._tls.{base_domain}"
    answers, err, _ = _doh_query(tlsrpt_name, "TXT", timeout, doh_url)
    if err:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="DNS-TLS-RPT-001",
                section=12,
                title="TLS-RPT",
                status="error",
                severity="low",
                evidence=f"DNS-запрос TXT {tlsrpt_name} не выполнен: {err}",
                item_hint="TLS-RPT",
            )
        )
    else:
        found = [a for a in (answers or []) if a.lower().startswith("v=tlsrptv1")]
        if found:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-TLS-RPT-001",
                    section=12,
                    title="TLS-RPT",
                    status="pass",
                    severity="low",
                    evidence=f"TXT-запись {tlsrpt_name} с v=TLSRPTv1 опубликована.",
                    item_hint="TLS-RPT",
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="DNS-TLS-RPT-001",
                    section=12,
                    title="TLS-RPT",
                    status="warn",
                    severity="low",
                    evidence=f"TXT-запись {tlsrpt_name} с v=TLSRPTv1 не найдена.",
                    recommendation="Рассмотреть TLS-RPT (RFC 8460) для отчётов о сбоях TLS при доставке почты.",
                    item_hint="TLS-RPT",
                )
            )
    checks.append(
        make_check(
            checklist=checklist,
            check_id="DNS-DKIM-001",
            section=12,
            title="Подпись DKIM",
            status="manual",
            severity="medium",
            evidence="DKIM зависит от селектора; автоматически не проверяется без знания селектора.",
            recommendation="Проверить DKIM по селектору из заголовков писем или через внешний скан.",
            item_hint="DKIM",
        )
    )
    return checks


# ---------------------------------------------------------------------------
# Редиректы HTTP→HTTPS


def _redirect_check(
    checklist: Checklist,
    original_parsed: urllib.parse.SplitResult,
    final_scheme: str,
    final_host: str,
    final_port: int,
    history: list[dict[str, Any]],
    timeout: float,
) -> dict[str, Any]:
    def mk(status: str, severity: str, evidence: str, recommendation: str = "") -> dict[str, Any]:
        return make_check(
            checklist=checklist,
            check_id="WEB-REDIRECT-001",
            section=11,
            title="HTTP перенаправляется на HTTPS (301/308)",
            status=status,
            severity=severity,
            evidence=evidence,
            recommendation=recommendation,
            item_hint="HTTP→HTTPS",
        )

    scheme = original_parsed.scheme.lower()
    host = (original_parsed.hostname or "").lower()

    if scheme == "http":
        if final_scheme != "https":
            return mk(
                "fail",
                "high",
                f"HTTP-запрос не перенаправлен на HTTPS (итог {final_scheme}://{final_host}).",
                "Настроить 301 редирект с http на https для всего хоста.",
            )
        first = next(
            (
                step
                for step in history
                if step.get("status") in REDIRECT_STATUSES
                and _header_first(step.get("headers") or [], "Location")
            ),
            None,
        )
        if first is None:
            return mk("warn", "medium", "HTTPS получен без явного первого редиректа.", "")
        loc = _header_first(first.get("headers") or [], "Location") or ""
        try:
            target = urllib.parse.urljoin(first.get("url", ""), loc.strip())
            target_parsed = urllib.parse.urlsplit(target)
        except ValueError:
            return mk(
                "warn",
                "medium",
                "HTTP-редирект содержит некорректный заголовок Location — цель не разобрана.",
                "Проверить Location первого HTTP-редиректа: он должен вести на https:// того же хоста.",
            )
        if target_parsed.scheme.lower() != "https":
            return mk(
                "fail",
                "high",
                f"Первый HTTP-редирект ведёт на {target_parsed.scheme or '?'}://, а не сразу на HTTPS.",
                "Первый редирект с http должен сразу вести на https.",
            )
        if (target_parsed.hostname or "").lower() != host:
            return mk(
                "warn",
                "medium",
                f"HTTP-редирект уводит на другой хост: {target_parsed.hostname}.",
                "Перенаправлять http:// на тот же хост по https:// (канонический домен).",
            )
        if first.get("status") not in (301, 308):
            return mk(
                "warn",
                "medium",
                f"HTTP→HTTPS выполнен временным редиректом HTTP {first.get('status')}; предпочтителен 301/308.",
                "Заменить временный редирект на 301 или 308.",
            )
        return mk("pass", "high", f"HTTP перенаправлен на HTTPS (HTTP {first.get('status')}).")

    # Цель уже https: отдельно проверяем http-порт того же хоста.
    if original_parsed.port not in (None, 443):
        return mk(
            "manual",
            "medium",
            "Нестандартный HTTPS-порт: проверка HTTP→HTTPS пропущена.",
        )
    if ":" in host:
        host_for_url = f"[{host}]"
    else:
        host_for_url = host
    path = original_parsed.path or "/"
    http_url = urllib.parse.urlunsplit(("http", host_for_url, path, original_parsed.query, ""))
    probe = fetch_url(http_url, timeout=timeout, max_bytes=4096, follow_redirects=False)
    if probe.get("error"):
        return mk(
            "manual",
            "medium",
            f"HTTP-порт недоступен для проверки: {probe['error']}",
            "Проверить перенаправление http→https вручную.",
        )
    status = probe.get("status")
    loc = _header_first(probe.get("headers") or [], "Location") or ""
    try:
        loc_url = urllib.parse.urljoin(http_url, loc.strip()) if loc else ""
        loc_parsed = urllib.parse.urlsplit(loc_url) if loc_url else None
    except ValueError:
        return mk(
            "warn",
            "medium",
            "HTTP-порт отвечает редиректом с некорректным заголовком Location — цель не разобрана.",
            "Проверить редирект http→https: Location должен быть корректным https://-адресом того же хоста.",
        )
    if status in (301, 302, 307, 308) and loc_parsed and loc_parsed.scheme == "https":
        if (loc_parsed.hostname or "").lower() != host:
            return mk(
                "warn",
                "medium",
                f"HTTP отвечает {status} на HTTPS-адрес другого хоста ({loc_parsed.hostname}).",
                "Перенаправлять http:// на канонический https:// хост.",
            )
        if status not in (301, 308):
            return mk(
                "warn",
                "medium",
                f"HTTP отвечает временным редиректом {status} на HTTPS; предпочтителен 301/308.",
                "Заменить временный редирект на 301 или 308.",
            )
        return mk("pass", "high", f"HTTP отвечает {status} на HTTPS-адрес.")
    return mk(
        "fail",
        "high",
        f"HTTP не перенаправляет на HTTPS (ответ HTTP {status}).",
        "Настроить 301 редирект на HTTPS для всего хоста.",
    )


# ---------------------------------------------------------------------------
# Основная функция


def run_web_checks(
    checklist: Checklist,
    target_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    active_checks: bool = False,
    progress: Any = None,
) -> list[dict[str, Any]]:
    """Выполняет проверки сайта и возвращает список результатов."""
    checks: list[dict[str, Any]] = []
    url = validate_target_url(target_url)
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    base_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))

    def emit(items: list[dict[str, Any]]) -> None:
        checks.extend(items)
        if progress:
            try:
                progress(len(checks))
            except Exception:
                pass

    main = fetch_url(url, timeout=timeout, follow_redirects=True)
    if main["error"]:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-CONNECT-001",
                    section=11,
                    title="Доступность сайта по URL",
                    status="fail",
                    severity="high",
                    evidence=f"Не удалось подключиться/получить ответ: {main['error']}",
                    recommendation="Проверить URL, DNS, TLS-сертификат и доступность сервиса; повторить проверку.",
                    item_hint="HTTPS обязателен",
                ),
                make_check(
                    checklist=checklist,
                    check_id="WEB-CONNECT-MANUAL",
                    section=11,
                    title="Остальные веб-проверки",
                    status="manual",
                    severity="info",
                    evidence="Не выполнены, потому что сайт недоступен по указанному URL.",
                ),
            ]
        )
        return checks

    final_url = main["final_url"]
    final_parsed = urllib.parse.urlsplit(final_url)
    final_scheme = final_parsed.scheme.lower()
    final_host = final_parsed.hostname or host
    final_port = final_parsed.port or (443 if final_scheme == "https" else 80)
    # Активные проверки идут по итоговому origin: иначе http:// с редиректом на https
    # давал бы ложный pass (301 на каждый путь вместо проверки HTTPS-хоста).
    final_base_url = urllib.parse.urlunsplit((final_scheme, final_parsed.netloc, "/", "", ""))
    headers: list[tuple[str, str]] = main["headers"]
    status = main["status"]
    history = main.get("history") or []

    # --- 1. HTTPS и сертификат ---
    if final_scheme != "https":
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-TLS-001",
                    section=11,
                    title="HTTPS и действительный сертификат",
                    status="fail",
                    severity="high",
                    evidence=f"Итоговый URL использует {final_scheme}:// ({public_target_url(final_url)}); HTTPS не подтверждён.",
                    recommendation="Включить HTTPS с валидным сертификатом и 301 редирект на HTTPS.",
                    item_hint="HTTPS обязателен",
                )
            ]
        )
    else:
        tls_ok = bool(main["tls_verified"])
        cert_text, days_left = _formats_cert(main.get("tls_cert"))
        tls_version = main.get("tls_version") or "неизвестно"
        if tls_ok:
            if days_left is not None and days_left < 14:
                emit(
                    [
                        make_check(
                            checklist=checklist,
                            check_id="WEB-TLS-001",
                            section=11,
                            title="HTTPS и действительный сертификат",
                            status="warn",
                            severity="high",
                            evidence=f"Сертификат действителен, но истекает через {days_left:.1f} дн. ({cert_text}); TLS {tls_version}.",
                            recommendation="Настроить автопродление и алерты за 14/7 дней до истечения.",
                            item_hint="HTTPS обязателен",
                        )
                    ]
                )
            else:
                exp_text = (
                    f"истекает через {days_left:.1f} дн. ({cert_text})"
                    if days_left is not None
                    else cert_text
                )
                emit(
                    [
                        make_check(
                            checklist=checklist,
                            check_id="WEB-TLS-001",
                            section=11,
                            title="HTTPS и действительный сертификат",
                            status="pass",
                            severity="high",
                            evidence=f"HTTPS подтверждён; сертификат валиден, {exp_text}; TLS {tls_version}.",
                            item_hint="HTTPS обязателен",
                        )
                    ]
                )
        else:
            emit(
                [
                    make_check(
                        checklist=checklist,
                        check_id="WEB-TLS-001",
                        section=11,
                        title="HTTPS и действительный сертификат",
                        status="fail",
                        severity="high",
                        evidence="HTTPS используется, но сертификат не прошёл проверку: "
                        + (main.get("tls_error") or "ошибка TLS"),
                        recommendation="Исправить цепочку сертификатов/имя хоста/срок действия; проверить TLS тестом (testssl.sh, SSL Labs).",
                        item_hint="HTTPS обязателен",
                    )
                ]
            )

        legacy = _check_legacy_tls(final_host, final_port, timeout)
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-TLS-002",
                    section=11,
                    title="Устаревшие TLS 1.0/1.1 отключены",
                    status=legacy["status"],
                    severity="high",
                    evidence=legacy["evidence"],
                    recommendation=legacy.get("recommendation", ""),
                    item_hint="TLS 1.2+",
                )
            ]
        )
        tls13 = _check_tls13(final_host, final_port, timeout)
        if tls13 is True:
            tls13_status = "pass"
            tls13_evidence = "TLS 1.3 поддерживается."
            tls13_recommendation = ""
        elif tls13 is False:
            tls13_status = "warn"
            tls13_evidence = "TLS 1.3 не согласован (не критично, если TLS 1.2 настроен безопасно)."
            tls13_recommendation = "По возможности включить TLS 1.3 в nginx/ОС."
        else:
            tls13_status = "manual"
            tls13_evidence = "TLS 1.3 не проверен: не удалось установить соединение (сетевая ошибка или таймаут)."
            tls13_recommendation = "Повторить проверку TLS 1.3 при доступном сайте."
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-TLS-003",
                    section=11,
                    title="Поддержка TLS 1.3",
                    status=tls13_status,
                    severity="low",
                    evidence=tls13_evidence,
                    recommendation=tls13_recommendation,
                    item_id="S11-I01",
                )
            ]
        )

    # --- 2. Редиректы ---
    emit(
        [
            _redirect_check(
                checklist, parsed, final_scheme, final_host, final_port, history, timeout
            )
        ]
    )

    # --- 3. Заголовки безопасности ---
    csp = analyze_csp_headers(headers)
    if not csp["enforcing"]:
        if csp["report_only"]:
            emit(
                [
                    make_check(
                        checklist=checklist,
                        check_id="WEB-HDR-CSP-001",
                        section=5,
                        title="CSP без unsafe-inline и опасных директив",
                        status="warn",
                        severity="high",
                        evidence="CSP есть только в Content-Security-Policy-Report-Only и ничего не блокирует.",
                        recommendation="Перевести CSP в режим enforcing (Content-Security-Policy) после проверки отчётов.",
                        item_hint="CSP без",
                    )
                ]
            )
        else:
            emit(
                [
                    make_check(
                        checklist=checklist,
                        check_id="WEB-HDR-CSP-001",
                        section=5,
                        title="CSP без unsafe-inline и опасных директив",
                        status="fail",
                        severity="high",
                        evidence="Заголовок Content-Security-Policy отсутствует.",
                        recommendation="Внедрить CSP с nonce/строгими источниками; убрать unsafe-inline и unsafe-eval; object-src 'none', base-uri 'self', frame-ancestors 'none'.",
                        item_hint="CSP без",
                    )
                ]
            )
    elif csp["major"]:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-HDR-CSP-001",
                    section=5,
                    title="CSP без unsafe-inline и опасных директив",
                    status="fail",
                    severity="high",
                    evidence="; ".join((csp["major"] + csp["minor"])[:6])[:900],
                    recommendation="Убрать unsafe-inline/unsafe-eval и широкие источники; задать object-src 'none'; для скриптов использовать nonce/hash (strict-dynamic).",
                    item_hint="CSP без",
                )
            ]
        )
    elif csp["minor"]:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-HDR-CSP-001",
                    section=5,
                    title="CSP без unsafe-inline и опасных директив",
                    status="warn",
                    severity="medium",
                    evidence="; ".join(csp["minor"][:6])[:900],
                    recommendation="Усилить CSP: object-src 'none', base-uri 'self', form-action 'self', frame-ancestors 'none'; убрать unsafe-inline из style-src (nonce/hash).",
                    item_hint="CSP без",
                )
            ]
        )
    else:
        notes = (" (" + ", ".join(csp["notes"]) + ")") if csp["notes"] else ""
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-HDR-CSP-001",
                    section=5,
                    title="CSP без unsafe-inline и опасных директив",
                    status="pass",
                    severity="high",
                    evidence=f"CSP присутствует, опасных директив не найдено{notes}.",
                    item_hint="CSP без",
                )
            ]
        )

    hsts = hsts_analysis(headers, final_scheme == "https")
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-HSTS-001",
                section=11,
                title="HSTS включён с max-age не меньше года",
                status=hsts["status"],
                severity=hsts.get("severity", "high"),
                evidence=hsts["evidence"],
                recommendation=hsts.get("recommendation", ""),
                item_id="S11-I14",
            )
        ]
    )

    xcto = _header_first(headers, "X-Content-Type-Options")
    xcto_ok = clean_value(xcto, 40).lower() == "nosniff"
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-XCTO-001",
                section=5,
                title="X-Content-Type-Options: nosniff",
                status="pass" if xcto_ok else "fail",
                severity="medium",
                evidence="X-Content-Type-Options: nosniff."
                if xcto_ok
                else "Заголовок X-Content-Type-Options: nosniff отсутствует или неверен.",
                recommendation="" if xcto_ok else "Выставлять X-Content-Type-Options: nosniff в приложении.",
                item_hint="X-Content-Type-Options",
            )
        ]
    )

    xfo = xfo_analysis(headers, csp)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-XFO-001",
                section=5,
                title="Защита от кликджекинга (X-Frame-Options/frame-ancestors)",
                status=xfo["status"],
                severity=xfo.get("severity", "medium"),
                evidence=xfo["evidence"],
                recommendation=xfo.get("recommendation", ""),
                item_hint="X-Frame-Options",
            )
        ]
    )

    ref = referrer_policy_analysis(headers)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-REF-001",
                section=5,
                title="Referrer-Policy",
                status=ref["status"],
                severity=ref.get("severity", "low"),
                evidence=ref["evidence"],
                recommendation=ref.get("recommendation", ""),
                item_hint="Referrer-Policy",
            )
        ]
    )

    perm = _header_first(headers, "Permissions-Policy")
    perm_clean = clean_value(perm, 160)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-PERM-001",
                section=5,
                title="Permissions-Policy",
                status="pass" if perm else "warn",
                severity="low",
                evidence=f"Permissions-Policy: {perm_clean}" if perm else "Заголовок Permissions-Policy отсутствует.",
                recommendation="" if perm else "Ограничить неиспользуемые возможности (камера, микрофон, геолокация и т. п.).",
                item_hint="Permissions-Policy",
            )
        ]
    )

    coop = coop_analysis(headers)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-COOP-001",
                section=5,
                title="Cross-Origin-Opener-Policy",
                status=coop["status"],
                severity=coop.get("severity", "low"),
                evidence=coop["evidence"],
                recommendation=coop.get("recommendation", ""),
                item_hint="Cross-Origin-Opener-Policy",
            )
        ]
    )
    corp = corp_analysis(headers)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-CORP-001",
                section=5,
                title="Cross-Origin-Resource-Policy",
                status=corp["status"],
                severity=corp.get("severity", "low"),
                evidence=corp["evidence"],
                recommendation=corp.get("recommendation", ""),
                item_hint="Cross-Origin-Resource-Policy",
            )
        ]
    )

    info = server_info_analysis(headers)
    emit(
        [
            make_check(
                checklist=checklist,
                check_id="WEB-HDR-INFO-001",
                section=11,
                title="Заголовки не раскрывают версии ПО",
                status=info["status"],
                severity=info.get("severity", "low"),
                evidence=info["evidence"],
                recommendation=info.get("recommendation", ""),
                item_hint="server_tokens off",
            )
        ]
    )

    # --- 4. Статус корневой страницы ---
    if status is not None and status >= 500:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-STATUS-001",
                    section=16,
                    title="Корневая страница отвечает без ошибки сервера",
                    status="fail",
                    severity="high",
                    evidence=f"HTTP {status} на {public_target_url(final_url)}",
                    recommendation="Проверить логи приложения и мониторинг; настроить алерты на 5xx.",
                    item_hint="Есть health-check (liveness",
                )
            ]
        )
    elif status in (401, 403):
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-STATUS-001",
                    section=16,
                    title="Корневая страница отвечает без ошибки сервера",
                    status="manual",
                    severity="info",
                    evidence=f"HTTP {status}: главная закрыта авторизацией; заголовки сняты с этой страницы.",
                    item_id="S16-I05",
                )
            ]
        )
    elif status is not None:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-STATUS-001",
                    section=16,
                    title="Корневая страница отвечает без ошибки сервера",
                    status="pass",
                    severity="low",
                    evidence=f"HTTP {status} на {public_target_url(final_url)}.",
                    item_hint="Есть health-check (liveness",
                )
            ]
        )

    # --- 5. Cookies ---
    cookie_info = cookie_analysis(headers, final_host)
    if cookie_info["count"] == 0:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-COOKIE-001",
                    section=5,
                    title="Флаги cookie (Secure, HttpOnly, SameSite, Path)",
                    status="manual",
                    severity="medium",
                    evidence="На главной странице Set-Cookie не выставлялись; проверить после входа и в сценариях сессии.",
                    recommendation="Проверить атрибуты всех cookies после аутентификации, в том числе префиксы __Host-/__Secure-.",
                    item_hint="Cookies:",
                )
            ]
        )
    else:
        issues = cookie_info["fails"] + cookie_info["warnings"]
        if not issues:
            evidence = (
                f"Проверены Set-Cookie ({cookie_info['count']}): "
                + ", ".join(cookie_info["names"][:8])
                + "; Secure/HttpOnly/SameSite/Path присутствуют."
            )
            recommendation = "Повторять проверку после входа и при изменении сессий."
        else:
            evidence = (
                f"Проверены Set-Cookie ({cookie_info['count']}): "
                + "; ".join(issues[:8])[:900]
            )
            recommendation = (
                "Выставлять cookie с Secure, HttpOnly, SameSite=Lax/Strict, явным Path; для сессионных — префикс __Host-; SameSite=None только с Secure."
            )
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-COOKIE-001",
                    section=5,
                    title="Флаги cookie (Secure, HttpOnly, SameSite, Path)",
                    status=cookie_info["status"],
                    severity="high",
                    evidence=evidence,
                    recommendation=recommendation,
                    item_hint="Cookies:",
                )
            ]
        )

    # --- 6. CORS, robots.txt, security.txt ---
    emit([_check_cors(checklist, final_url, timeout)])
    emit([_check_robots(checklist, base_url, timeout)])
    emit([_check_security_txt(checklist, base_url, timeout)])

    # --- 7. DNS ---
    emit(_check_dns(checklist, final_host, timeout, default_doh_url()))

    # --- 8. Активные проверки ---
    if active_checks:
        emit(_check_sensitive_paths(checklist, final_base_url, timeout))
    else:
        emit(
            [
                make_check(
                    checklist=checklist,
                    check_id="WEB-ACTIVE-001",
                    section=14,
                    title="Активные проверки периметра (чувствительные пути, TRACE)",
                    status="manual",
                    severity="medium",
                    evidence="Активные проверки отключены. Включайте их только при наличии согласия владельца инфраструктуры.",
                    recommendation="Запустить повторно с включёнными активными проверками (только для своего сайта).",
                    item_hint="Чувствительные пути",
                )
            ]
        )
    return checks
