"""Разбор HTTP-политик безопасности: CSP, HSTS, cookies, CORS, Referrer-Policy.

Идеи и семантика проверок сверены с открытыми проектами:
- MDN HTTP Observatory (MPL-2.0): csp/cookies/referrer-policy/coop/corp;
- OWASP Secure Headers Project (Apache-2.0): рекомендуемые заголовки;
- RFC 9116 (security.txt), RFC 6797 (HSTS), W3C CSP Level 3.

Код здесь самостоятельный: из перечисленных проектов не копировались файлы.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

Headers = list[tuple[str, str]]

_CSP_BROAD = {
    "*",
    "http:",
    "https:",
    "ftp:",
    "http://*",
    "https://*",
    "http://*.*",
    "https://*.*",
}
_CSP_UNSAFE = {"'unsafe-inline'", "data:"}
_CSP_NONCE_HASH = ("'sha256-", "'sha384-", "'sha512-", "'nonce-")
_CSP_PASSIVE = {"img-src", "media-src", "font-src", "connect-src"}
_CSP_COMMON_DIRECTIVES = {
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "frame-ancestors",
    "base-uri",
    "form-action",
    "worker-src",
    "manifest-src",
    "require-trusted-types-for",
    "trusted-types",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "report-uri",
    "report-to",
    "sandbox",
}

_SESSION_COOKIE_RE = re.compile(
    r"(?i)(sess(?:ion)?|sid|auth|token|login|remember|jwt|identity)", re.ASCII
)
def _all(headers: Headers, name: str) -> list[str]:
    low = name.lower()
    return [v for k, v in headers if k.lower() == low]


def _first(headers: Headers, name: str) -> str | None:
    values = _all(headers, name)
    return values[0] if values else None


def clean_value(value: str | None, limit: int = 160) -> str:
    """Убирает переводы строк/управляющие символы и обрезает значение заголовка."""
    if not value:
        return ""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


# ---------------------------------------------------------------------------
# Content-Security-Policy


def _parse_csp_policy(policy: str) -> tuple[dict[str, list[str]], list[str]]:
    directives: dict[str, list[str]] = {}
    duplicates: list[str] = []
    for part in policy.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if name in directives:
            duplicates.append(name)
            continue
        directives[name] = [t.strip() for t in tokens[1:]]
    return directives, duplicates


def _has_nonce_or_hash(sources: set[str]) -> bool:
    return any(s.lower().startswith(_CSP_NONCE_HASH) for s in sources)


def _csp_sources(
    directives: dict[str, list[str]], name: str, *, fallback_default: bool = True
) -> tuple[set[str], bool]:
    if name in directives:
        return {s.lower() for s in directives[name]}, True
    if fallback_default and "default-src" in directives:
        return {s.lower() for s in directives["default-src"]}, True
    return {"*"}, False


def _intersects_broad(sources: set[str]) -> set[str]:
    found: set[str] = set()
    for source in sources:
        low = source.lower()
        if low in _CSP_BROAD:
            found.add(low)
        elif low.startswith(("http://", "https://", "http:", "ftp:")) and (
            "*" in low or low.endswith(":")
        ):
            found.add(low)
    return found


def _analyze_single_csp(policy: str) -> dict[str, Any]:
    """Разбирает одну политику CSP (заголовок может содержать несколько через запятую)."""
    result: dict[str, Any] = {
        "major": [],
        "minor": [],
        "notes": [],
        "frame_ancestors": None,
        "frame_ancestors_restricted": False,
        "directives": [],
    }
    merged, duplicates = _parse_csp_policy(policy)
    result["directives"] = sorted(merged)

    if not merged:
        result["major"].append("CSP пустой или не содержит директив")
        return result

    for dup in sorted(set(duplicates)):
        result["minor"].append(f"дублирующаяся директива {dup}")

    for name in merged:
        if name not in _CSP_COMMON_DIRECTIVES:
            result["minor"].append(f"неизвестная директива {name}")

    script_src, _ = _csp_sources(merged, "script-src")
    style_src, _ = _csp_sources(merged, "style-src")
    object_src, object_defined = _csp_sources(merged, "object-src")
    base_uri, base_defined = _csp_sources(merged, "base-uri", fallback_default=False)
    form_action, form_defined = _csp_sources(
        merged, "form-action", fallback_default=False
    )

    # nonce/hash отключает 'unsafe-inline' в современных браузерах.
    for sources in (script_src, style_src):
        if _has_nonce_or_hash(sources):
            sources.discard("'unsafe-inline'")

    # strict-dynamic с nonce/hash игнорирует host/scheme/'self'/'unsafe-inline'.
    if (
        _has_nonce_or_hash(script_src)
        and "'strict-dynamic'" in script_src
        and "script-src" in merged
    ):
        script_src = {
            s
            for s in script_src
            if s in ("'strict-dynamic'", "'unsafe-eval'", "'wasm-unsafe-eval'")
            or s.startswith(_CSP_NONCE_HASH)
        }
        result["notes"].append("script-src использует nonce/hash + strict-dynamic")

    if "'strict-dynamic'" in script_src and not _has_nonce_or_hash(script_src):
        result["minor"].append("strict-dynamic без nonce/hash игнорируется браузерами")

    script_unsafe = script_src & _CSP_UNSAFE
    if script_unsafe:
        result["major"].append(
            "script-src допускает " + ", ".join(sorted(script_unsafe))
        )
    if "'unsafe-eval'" in script_src or "'unsafe-eval'" in style_src:
        result["major"].append("разрешён 'unsafe-eval'")
    broad_script = _intersects_broad(script_src)
    if broad_script:
        result["major"].append(
            "широкие источники script-src: " + ", ".join(sorted(broad_script))
        )

    if not object_defined:
        result["major"].append("object-src не задан и не ограничен default-src")
    else:
        broad_object = _intersects_broad(object_src)
        if broad_object or (object_src & _CSP_UNSAFE):
            result["major"].append("object-src не ограничен")

    # style-src: unsafe-inline/data: и широкие источники — предупреждение.
    style_bad = style_src & (_CSP_UNSAFE | _CSP_BROAD)
    broad_style = _intersects_broad(style_src)
    if style_bad or broad_style:
        shown = sorted(style_bad | broad_style)
        result["minor"].append("style-src допускает " + ", ".join(shown))

    # Активные директивы не должны ссылаться на http:/ftp: на HTTPS-странице.
    active_http: set[str] = set()
    for name, tokens in merged.items():
        if name in _CSP_PASSIVE or name in ("report-uri", "report-to"):
            continue
        for token in tokens:
            low = token.lower()
            if low in ("http:", "ftp:") or low.startswith(("http://", "ftp://")):
                active_http.add(f"{name}={low}")
    if active_http:
        result["minor"].append(
            "небезопасные схемы в активных директивах: "
            + ", ".join(sorted(active_http)[:5])
        )

    passive_http: set[str] = set()
    for name in ("img-src", "media-src", "font-src"):
        tokens = merged.get(name) or merged.get("default-src") or []
        for token in tokens:
            low = token.lower()
            if low in ("http:", "ftp:") or low.startswith(("http://", "ftp://")):
                passive_http.add(f"{name}={low}")
    if passive_http:
        result["minor"].append(
            "http:/ftp: в пассивных директивах: " + ", ".join(sorted(passive_http)[:5])
        )

    if not base_defined or (base_uri & (_CSP_BROAD | _CSP_UNSAFE)):
        result["minor"].append("base-uri не ограничен (риск инъекции <base>)")
    if not form_defined or _intersects_broad(form_action):
        result["minor"].append("form-action не ограничен")

    frame_ancestors = merged.get("frame-ancestors")
    result["frame_ancestors"] = (
        [t.lower() for t in frame_ancestors] if frame_ancestors is not None else None
    )
    if frame_ancestors is None:
        result["minor"].append("frame-ancestors не задан")
    else:
        values = {t.lower() for t in frame_ancestors}
        if values & (_CSP_BROAD | _CSP_UNSAFE) or not values:
            result["minor"].append("frame-ancestors допускает произвольные источники")
        else:
            result["frame_ancestors_restricted"] = True

    if merged.get("default-src") == ["'none'"]:
        result["notes"].append("default-src 'none'")
    if merged.get("upgrade-insecure-requests"):
        result["notes"].append("upgrade-insecure-requests")
    return result


def analyze_csp_headers(headers: Headers) -> dict[str, Any]:
    """Разбирает Content-Security-Policy (и Report-Only) по директивам.

    Возвращает major/minor замечания, ограниченность frame-ancestors и флаги наличия.
    Несколько политик браузер применяет одновременно, поэтому каждая разбирается
    отдельно, а ограничения объединяются.
    """
    enforcing_raw = _all(headers, "content-security-policy")
    report_raw = _all(headers, "content-security-policy-report-only")
    enforcing = [p.strip() for v in enforcing_raw for p in v.split(",") if p.strip()]
    report_only = [p.strip() for v in report_raw for p in v.split(",") if p.strip()]

    result: dict[str, Any] = {
        "enforcing": bool(enforcing),
        "report_only": bool(report_only),
        "policies": len(enforcing),
        "major": [],
        "minor": [],
        "notes": [],
        "frame_ancestors": None,
        "frame_ancestors_restricted": False,
        "directives": [],
    }
    if not enforcing:
        if report_only:
            result["notes"].append("есть только Content-Security-Policy-Report-Only")
        return result

    analyses = [_analyze_single_csp(policy) for policy in enforcing]
    if len(analyses) == 1:
        result.update(analyses[0])
        return result

    for key in ("major", "minor", "notes"):
        combined: list[str] = []
        for item in analyses:
            for message in item[key]:
                if message not in combined:
                    combined.append(message)
        result[key] = combined
    result["directives"] = sorted(
        {d for item in analyses for d in item.get("directives", [])}
    )
    # Встраивание запрещено, только если каждая политика его ограничивает.
    result["frame_ancestors_restricted"] = all(
        bool(item.get("frame_ancestors_restricted")) for item in analyses
    )
    if result["frame_ancestors_restricted"]:
        result["frame_ancestors"] = analyses[0].get("frame_ancestors")
    return result


# ---------------------------------------------------------------------------
# HSTS, Referrer-Policy, X-Frame-Options, COOP, CORP, CORS


def hsts_analysis(headers: Headers, is_https: bool) -> dict[str, Any]:
    values = _all(headers, "strict-transport-security")
    if not is_https:
        return {
            "status": "fail",
            "severity": "high",
            "evidence": "HSTS не применяется без HTTPS.",
            "recommendation": "Включить HTTPS и HSTS: max-age=31536000; includeSubDomains (осознанно).",
        }
    if not values:
        return {
            "status": "fail",
            "severity": "high",
            "evidence": "Заголовок Strict-Transport-Security отсутствует.",
            "recommendation": "Добавить Strict-Transport-Security: max-age=31536000; includeSubDomains (осознанно).",
        }
    if len(values) > 1 or any("," in v for v in values):
        return {
            "status": "fail",
            "severity": "high",
            "evidence": "HSTS передан несколько раз или объединён запятой — браузер может игнорировать заголовок.",
            "recommendation": "Оставлять ровно один корректный заголовок HSTS.",
        }
    value = values[0]
    tokens = [t.strip().lower() for t in value.split(";") if t.strip()]
    max_age: int | None = None
    include_sub = False
    preload = False
    for token in tokens:
        if token.startswith("max-age="):
            raw = token[8:].strip().strip('"')
            if raw.isdigit():
                max_age = int(raw)
        elif token == "includesubdomains":
            include_sub = True
        elif token == "preload":
            preload = True
    flags = (
        f"includeSubDomains={'да' if include_sub else 'нет'}, "
        f"preload={'да' if preload else 'нет'}"
    )
    if max_age is None:
        return {
            "status": "fail",
            "severity": "high",
            "evidence": f"HSTS без корректного max-age; {flags}.",
            "recommendation": "Добавить max-age=31536000; includeSubDomains — только когда все поддомены работают по HTTPS.",
        }
    if max_age == 0:
        return {
            "status": "fail",
            "severity": "high",
            "evidence": "HSTS max-age=0 отключает политику.",
            "recommendation": "Установить max-age не меньше года после проверки всех поддоменов.",
        }
    if max_age < 15_552_000:
        return {
            "status": "fail",
            "severity": "medium",
            "evidence": f"HSTS max-age={max_age} (меньше 6 месяцев).",
            "recommendation": "Увеличить max-age до 31536000.",
        }
    if max_age < 31_536_000:
        return {
            "status": "warn",
            "severity": "medium",
            "evidence": f"HSTS max-age={max_age} (меньше года); {flags}.",
            "recommendation": "Довести max-age до 31536000 (чек-лист S11-I14).",
        }
    return {
        "status": "pass",
        "severity": "medium",
        "evidence": f"HSTS max-age={max_age}; {flags}.",
        "recommendation": "",
    }


_REFERRER_GOOD = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}
_REFERRER_MEDIUM = {
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
}
_REFERRER_BAD = {"unsafe-url"}
_REFERRER_VALID = _REFERRER_GOOD | _REFERRER_MEDIUM | _REFERRER_BAD


def referrer_policy_analysis(headers: Headers) -> dict[str, Any]:
    values = _all(headers, "referrer-policy")
    if not values:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Заголовок Referrer-Policy отсутствует.",
            "recommendation": "Выставить Referrer-Policy: no-referrer или strict-origin-when-cross-origin.",
        }
    tokens = [t.strip().lower() for v in values for t in v.split(",")]
    valid = [t for t in tokens if t in _REFERRER_VALID]
    policy = valid[-1] if valid else ""
    shown = clean_value(", ".join(values))
    if policy in _REFERRER_GOOD:
        return {
            "status": "pass",
            "severity": "low",
            "evidence": f"Referrer-Policy: {policy}.",
            "recommendation": "",
        }
    if policy in _REFERRER_MEDIUM:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": f"Referrer-Policy: {policy} (передаёт origin или URL в части переходов).",
            "recommendation": "Предпочтительно no-referrer или strict-origin-when-cross-origin.",
        }
    if policy in _REFERRER_BAD:
        return {
            "status": "fail",
            "severity": "medium",
            "evidence": "Referrer-Policy: unsafe-url передаёт полный URL на сторонние сайты.",
            "recommendation": "Заменить на no-referrer или strict-origin-when-cross-origin.",
        }
    return {
        "status": "warn",
        "severity": "low",
        "evidence": f"Referrer-Policy имеет нераспознанное/некорректное значение: {shown or 'пусто'}.",
        "recommendation": "Использовать одно из: no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin.",
    }


def xfo_analysis(headers: Headers, csp: dict[str, Any]) -> dict[str, Any]:
    values = _all(headers, "x-frame-options")
    xfo = clean_value(values[0], 80).lower() if values else ""
    if csp.get("enforcing") and csp.get("frame_ancestors_restricted"):
        return {
            "status": "pass",
            "severity": "medium",
            "evidence": "Встраивание ограничено через CSP frame-ancestors.",
            "recommendation": "",
        }
    if xfo in ("deny", "sameorigin"):
        return {
            "status": "pass",
            "severity": "medium",
            "evidence": f"X-Frame-Options: {xfo}.",
            "recommendation": "",
        }
    if xfo.startswith("allow-from"):
        return {
            "status": "warn",
            "severity": "medium",
            "evidence": "X-Frame-Options: ALLOW-FROM устарел и не поддерживается современными браузерами.",
            "recommendation": "Использовать CSP frame-ancestors 'none' / 'self' или X-Frame-Options: DENY/SAMEORIGIN.",
        }
    if xfo:
        return {
            "status": "fail",
            "severity": "medium",
            "evidence": f"X-Frame-Options имеет недопустимое значение: {xfo}.",
            "recommendation": "Установить X-Frame-Options: DENY (или SAMEORIGIN) либо CSP frame-ancestors.",
        }
    return {
        "status": "fail",
        "severity": "medium",
        "evidence": "Нет X-Frame-Options: DENY/SAMEORIGIN и нет ограничивающего frame-ancestors в CSP.",
        "recommendation": "Добавить X-Frame-Options: DENY или CSP frame-ancestors 'none'.",
    }


def coop_analysis(headers: Headers) -> dict[str, Any]:
    values = _all(headers, "cross-origin-opener-policy")
    if not values:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Cross-Origin-Opener-Policy отсутствует.",
            "recommendation": "Добавить Cross-Origin-Opener-Policy: same-origin (если не ломает OAuth-попапы и встраивание).",
        }
    if len(values) > 1:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Cross-Origin-Opener-Policy передан несколько раз.",
            "recommendation": "Оставить один заголовок.",
        }
    token = clean_value(values[0], 80).split(";")[0].strip().lower()
    if token in ("same-origin", "same-origin-allow-popups", "noopener-allow-popups"):
        return {
            "status": "pass",
            "severity": "low",
            "evidence": f"Cross-Origin-Opener-Policy: {token}.",
            "recommendation": "",
        }
    if token == "unsafe-none":
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Cross-Origin-Opener-Policy: unsafe-none (защита от opener отключена).",
            "recommendation": "Использовать same-origin или same-origin-allow-popups.",
        }
    return {
        "status": "warn",
        "severity": "low",
        "evidence": f"Cross-Origin-Opener-Policy имеет нераспознанное значение: {clean_value(values[0], 60)}.",
        "recommendation": "Использовать same-origin.",
    }


def corp_analysis(headers: Headers) -> dict[str, Any]:
    values = _all(headers, "cross-origin-resource-policy")
    if not values:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Cross-Origin-Resource-Policy отсутствует.",
            "recommendation": "Добавить Cross-Origin-Resource-Policy: same-site (или same-origin), если ресурсы не должны встраиваться чужими сайтами.",
        }
    token = clean_value(values[0], 60).strip().lower()
    if token in ("same-origin", "same-site"):
        return {
            "status": "pass",
            "severity": "low",
            "evidence": f"Cross-Origin-Resource-Policy: {token}.",
            "recommendation": "",
        }
    if token == "cross-origin":
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "Cross-Origin-Resource-Policy: cross-origin (ресурсы доступны для встраивания всем).",
            "recommendation": "Сузить до same-origin/same-site, если публичное встраивание не требуется.",
        }
    return {
        "status": "warn",
        "severity": "low",
        "evidence": f"Cross-Origin-Resource-Policy имеет нераспознанное значение: {token or 'пусто'}.",
        "recommendation": "Использовать same-origin или same-site.",
    }


def cors_analysis(headers: Headers, sent_origin: str) -> dict[str, Any] | None:
    acao_raw = _first(headers, "access-control-allow-origin")
    acac_raw = _first(headers, "access-control-allow-credentials")
    if acao_raw is None and acac_raw is None:
        return None
    acao = clean_value(acao_raw, 120)
    acac = clean_value(acac_raw, 20).lower() == "true"
    if acao == "*":
        if acac:
            return {
                "status": "fail",
                "severity": "high",
                "evidence": "CORS: Access-Control-Allow-Origin: * вместе с Allow-Credentials: true.",
                "recommendation": "Убрать credentials или заменить * на явный allowlist источников.",
            }
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "CORS: Access-Control-Allow-Origin: * (публичный доступ без credentials).",
            "recommendation": "Если API не публичный, заменить * на allowlist конкретных источников.",
        }
    if acao == sent_origin:
        if acac:
            return {
                "status": "fail",
                "severity": "high",
                "evidence": "CORS отражает произвольный Origin вместе с Allow-Credentials: true.",
                "recommendation": "Проверять Origin по явному allowlist; не отражать случайные источники с credentials.",
            }
        return {
            "status": "warn",
            "severity": "medium",
            "evidence": "CORS отражает произвольный Origin (без credentials).",
            "recommendation": "Проверять Origin по явному allowlist.",
        }
    return {
        "status": "pass",
        "severity": "medium",
        "evidence": f"CORS ограничен конкретным источником: {acao or 'не задан'}; credentials={'да' if acac else 'нет'}.",
        "recommendation": "",
    }


# ---------------------------------------------------------------------------
# Cookies


def _parse_cookie(raw: str) -> dict[str, Any] | None:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    attrs: dict[str, str | bool] = {}
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[part.strip().lower()] = True
    return {
        "name": name.strip() or "(без имени)",
        "value_len": len(value),
        "attrs": attrs,
        "raw_len": len(raw),
    }


def cookie_analysis(headers: Headers, host: str) -> dict[str, Any]:
    raw_cookies = _all(headers, "set-cookie")
    cookies: list[dict[str, Any]] = []
    fails: list[str] = []
    warnings: list[str] = []
    names: list[str] = []
    for raw in raw_cookies:
        cookie = _parse_cookie(raw)
        if cookie is None:
            warnings.append("Set-Cookie не разобран (нестандартный формат)")
            continue
        cookies.append(cookie)
        name = cookie["name"]
        names.append(name)
        attrs = cookie["attrs"]
        secure = "secure" in attrs
        httponly = "httponly" in attrs
        samesite = str(attrs.get("samesite", "")).strip().lower()
        path = str(attrs.get("path", "")).strip()
        domain = str(attrs.get("domain", "")).strip().lower()
        session_like = bool(_SESSION_COOKIE_RE.search(name))
        lower_name = name.lower()

        if cookie["raw_len"] > 4096:
            warnings.append(f"{name}: размер больше 4096 байт")
        if not secure:
            fails.append(f"{name}: нет Secure")
        if not httponly:
            if session_like:
                fails.append(f"{name}: нет HttpOnly у сессионной cookie")
            else:
                warnings.append(f"{name}: нет HttpOnly")
        if not samesite:
            if session_like:
                fails.append(f"{name}: нет SameSite у сессионной cookie")
            else:
                warnings.append(f"{name}: нет SameSite")
        elif samesite not in ("lax", "strict", "none"):
            warnings.append(f"{name}: недопустимое SameSite={samesite}")
        elif samesite == "none" and not secure:
            fails.append(f"{name}: SameSite=None без Secure")
        if not path:
            warnings.append(f"{name}: не указан Path")
        if lower_name.startswith("__host-"):
            if not secure or path != "/" or domain:
                fails.append(
                    f"{name}: __Host- требует Secure, Path=/ и отсутствие Domain"
                )
        elif lower_name.startswith("__secure-") and not secure:
            fails.append(f"{name}: __Secure- требует Secure")
        if "partitioned" in attrs and not secure:
            fails.append(f"{name}: Partitioned без Secure")

    return {
        "count": len(cookies),
        "names": names[:12],
        "fails": fails,
        "warnings": warnings,
        "status": "fail" if fails else ("warn" if warnings else "pass"),
    }


# ---------------------------------------------------------------------------
# security.txt (RFC 9116)


def security_txt_analysis(status: int | None, body: str) -> dict[str, Any]:
    if status is None:
        return {
            "status": "manual",
            "severity": "low",
            "evidence": "security.txt не проверен.",
        }
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields.setdefault(key.strip().lower(), []).append(value.strip())
    contacts = [c for c in fields.get("contact", []) if c]
    expires_values = fields.get("expires", [])
    expires_text = clean_value(expires_values[0], 80) if expires_values else ""
    expires_ok: bool | None = None
    if expires_values:
        raw = expires_values[0].strip()
        try:
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            expires_ok = dt > datetime.now(timezone.utc)
        except ValueError:
            expires_ok = None

    if status == 404:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "security.txt не опубликован (HTTP 404).",
            "recommendation": "Опубликовать /.well-known/security.txt с Contact и Expires (RFC 9116).",
        }
    if status != 200:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": f"security.txt отвечает HTTP {status} вместо 200.",
            "recommendation": "Разместить /.well-known/security.txt (RFC 9116) или 301 на актуальный адрес.",
        }
    if not contacts:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "security.txt доступен, но поле Contact отсутствует.",
            "recommendation": "Добавить Contact (https:// или mailto:) и Expires (RFC 9116).",
        }
    if not expires_values:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "security.txt: Contact указан, поле Expires отсутствует.",
            "recommendation": "Добавить Expires в формате ISO 8601 (RFC 9116); обновлять до истечения.",
        }
    if expires_ok is False:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": f"security.txt: срок Expires истёк ({expires_text}).",
            "recommendation": "Обновить Expires; истёкший security.txt считается недействительным.",
        }
    if expires_ok is None:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": f"security.txt: Contact указан, Expires не распознан ({expires_text or 'пусто'}).",
            "recommendation": "Указать Expires в формате ISO 8601 UTC, например 2027-01-01T00:00:00Z.",
        }
    extra = []
    if fields.get("canonical"):
        extra.append("Canonical указан")
    if fields.get("preferred-languages"):
        extra.append("Preferred-Languages указан")
    if fields.get("policy"):
        extra.append("Policy указан")
    suffix = ("; " + ", ".join(extra)) if extra else ""
    return {
        "status": "pass",
        "severity": "low",
        "evidence": f"security.txt доступен (HTTP 200): Contact указан, Expires действителен до {expires_text}{suffix}.",
        "recommendation": "",
    }


# ---------------------------------------------------------------------------
# Информационные заголовки


_INFO_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-debug-token",
    "x-debug-token-link",
    "x-runtime",
)


def server_info_analysis(headers: Headers) -> dict[str, Any]:
    issues: list[str] = []
    server = _first(headers, "server") or ""
    if re.search(r"\d+\.\d+", server):
        issues.append(f"Server: {clean_value(server, 80)}")
    for name in _INFO_HEADERS:
        value = _first(headers, name)
        if value:
            issues.append(f"{name}: {clean_value(value, 80)}")
    if issues:
        return {
            "status": "warn",
            "severity": "low",
            "evidence": "; ".join(issues[:6]),
            "recommendation": "Скрыть версии и технические заголовки (server_tokens off, убрать X-Powered-By и отладочные заголовки).",
        }
    return {
        "status": "pass",
        "severity": "info",
        "evidence": "Версии ПО и технические заголовки в ответе не раскрыты.",
        "recommendation": "",
    }
