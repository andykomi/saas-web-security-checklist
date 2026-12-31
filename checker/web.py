"""Локальный веб-сервис: Flask UI + API + ограниченная очередь проверок."""

from __future__ import annotations

import logging
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from . import __version__
from .checklist import Checklist
from .config import (
    DEFAULT_TIMEOUT,
    MAX_PENDING_JOBS,
    MAX_TIMEOUT,
    MAX_WORKERS,
    MIN_TIMEOUT,
    default_data_dir,
)
from .engine import DISCLAIMER, run_audit
from .report import build_json, build_markdown
from .store import AUDIT_ID_RE, AuditStore, new_audit_id

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
PERMISSIONS_POLICY = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), "
    "fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), "
    "midi=(), payment=(), picture-in-picture=(), usb=(), xr-spatial-tracking=()"
)
MAX_CONTENT_LENGTH = 64 * 1024
ALLOWED_POST_FIELDS = {"url", "source_dir", "active", "authorized", "timeout"}


def _hostname(host_header: str) -> str:
    value = (host_header or "").strip().lower()
    if not value:
        return ""
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return ""
        return value[1:end]
    return value.split(":", 1)[0].rstrip(".")


def _api_request() -> bool:
    return request.path.startswith("/api/")


def _error(status: int, message: str, *, headers: dict[str, str] | None = None):
    if _api_request() or request.path in ("/healthz",):
        response = jsonify({"error": message})
        response.status_code = status
    else:
        response = Response(message, status=status, mimetype="text/plain")
    if headers:
        for key, value in headers.items():
            response.headers[key] = value
    return response


def _same_origin(value: str) -> bool:
    if not value:
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        req = urllib.parse.urlsplit(f"{request.scheme}://{request.host}")
    except ValueError:
        return False
    if parsed.scheme.lower() != request.scheme.lower():
        return False
    if not parsed.hostname or not req.hostname:
        return False
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    try:
        parsed_port = parsed.port or default_port
        req_port = req.port or default_port
    except ValueError:
        return False
    return parsed.hostname.lower() == req.hostname.lower() and parsed_port == req_port


def create_app(
    store: AuditStore | None = None,
    *,
    testing: bool = False,
    sync_jobs: bool = False,
    allowed_hosts: set[str] | list[str] | None = None,
    checklist: Checklist | None = None,
) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    app.config["TESTING"] = bool(testing)
    app.json.ensure_ascii = False
    app.logger.setLevel(logging.INFO if not testing else logging.WARNING)

    data_dir = default_data_dir()
    if store is None:
        store = AuditStore(data_dir / "audits.sqlite3")
    store.mark_stale()

    checklist_obj = checklist or Checklist.load()

    hosts = {"127.0.0.1", "localhost", "::1"}
    if allowed_hosts:
        hosts.update(str(h).strip().strip("[]").lower() for h in allowed_hosts if str(h).strip())
    if testing:
        hosts.add("testserver")

    limiter = threading.BoundedSemaphore(MAX_PENDING_JOBS)
    executor: ThreadPoolExecutor | None = None if sync_jobs else ThreadPoolExecutor(
        max_workers=MAX_WORKERS, thread_name_prefix="audit"
    )

    app.extensions["checker_store"] = store
    app.extensions["checker_limiter"] = limiter
    app.extensions["checker_executor"] = executor
    app.extensions["checker_checklist"] = checklist_obj
    app.config["CHECKER_ALLOWED_HOSTS"] = hosts
    app.config["CHECKER_SYNC_JOBS"] = bool(sync_jobs)

    # ------------------------------------------------------------- guards

    @app.before_request
    def guard_request():
        hostname = _hostname(request.headers.get("Host", ""))
        if hostname not in hosts:
            return _error(400, "Недопустимый заголовок Host")

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.headers.get("X-Requested-With", "") != "saas-checker":
                return _error(403, "Запрос отклонён: отсутствует обязательный заголовок X-Requested-With")
            if request.mimetype != "application/json":
                return _error(415, "Ожидается Content-Type: application/json")
            origin = request.headers.get("Origin", "")
            referer = request.headers.get("Referer", "")
            if origin:
                if not _same_origin(origin):
                    return _error(403, "Запрос отклонён: Origin не совпадает с адресом сервиса")
            elif referer:
                if not _same_origin(referer):
                    return _error(403, "Запрос отклонён: Referer не совпадает с адресом сервиса")
            else:
                return _error(403, "Запрос отклонён: отсутствует Origin/Referer")
        return None

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = PERMISSIONS_POLICY
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response

    # ------------------------------------------------------- error handlers

    @app.errorhandler(400)
    def handle_400(_err):
        return _error(400, "Некорректный запрос")

    @app.errorhandler(403)
    def handle_403(_err):
        return _error(403, "Доступ запрещён")

    @app.errorhandler(404)
    def handle_404(_err):
        return _error(404, "Не найдено")

    @app.errorhandler(405)
    def handle_405(_err):
        return _error(405, "Метод не поддерживается")

    @app.errorhandler(413)
    def handle_413(_err):
        return _error(413, "Слишком большой запрос")

    @app.errorhandler(415)
    def handle_415(_err):
        return _error(415, "Неподдерживаемый тип содержимого")

    @app.errorhandler(500)
    def handle_500(_err):
        return _error(500, "Внутренняя ошибка сервера")

    # ------------------------------------------------------------- страницы

    @app.get("/")
    def index():
        return render_template("index.html", version=__version__)

    @app.get("/audits/<audit_id>")
    def audit_page(audit_id: str):
        if not AUDIT_ID_RE.match(audit_id) or store.get_audit(audit_id) is None:
            return _error(404, "Аудит не найден")
        return render_template("audit.html", audit_id=audit_id, version=__version__)

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok", "version": __version__})

    # ---------------------------------------------------------------- meta

    @app.get("/api/meta")
    def api_meta():
        return jsonify(
            {
                "tool": {
                    "name": "SaaS Web Security Checklist local checker",
                    "version": __version__,
                },
                "checklist": {
                    **checklist_obj.summary(),
                    "sections_list": checklist_obj.sections_meta(),
                },
                "limits": {
                    "timeout_min": MIN_TIMEOUT,
                    "timeout_max": MAX_TIMEOUT,
                    "timeout_default": DEFAULT_TIMEOUT,
                    "max_pending_jobs": MAX_PENDING_JOBS,
                    "max_workers": MAX_WORKERS,
                    "max_request_bytes": MAX_CONTENT_LENGTH,
                },
                "active_checks_available": True,
                "requires_authorization": True,
                "disclaimer": DISCLAIMER,
            }
        )

    # -------------------------------------------------------------- audits

    @app.get("/api/audits")
    def api_list_audits():
        raw_limit = request.args.get("limit", "50")
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            return _error(400, "Параметр limit должен быть целым числом")
        if not (1 <= limit <= 100):
            return _error(400, "Параметр limit должен быть в диапазоне 1..100")
        return jsonify({"audits": store.list_audits(limit=limit)})

    def _run_job(audit_id: str, params: dict[str, Any]) -> None:
        try:
            store.set_progress(audit_id, 1, "Запуск проверки")
            result = run_audit(
                checklist_obj,
                params["url"],
                source_dir=params["source_dir"],
                active_checks=params["active"],
                authorized=params["authorized"],
                timeout=params["timeout"],
                progress=lambda p, label: store.set_progress(audit_id, p, label),
            )
            store.complete(audit_id, result)
        except ValueError as exc:
            store.fail(audit_id, str(exc))
        except Exception as exc:  # noqa: BLE001
            app.logger.exception("audit job failed: %s", type(exc).__name__)
            store.fail(audit_id, "Внутренняя ошибка проверки: " + type(exc).__name__)
        finally:
            limiter.release()

    @app.post("/api/audits")
    def api_create_audit():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error(400, "Тело запроса должно быть JSON-объектом")
        unknown = sorted(set(payload.keys()) - ALLOWED_POST_FIELDS)
        if unknown:
            return _error(400, "Неизвестное поле: " + ", ".join(str(u) for u in unknown[:5]))

        raw_url = payload.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return _error(400, "Поле url обязательно и должно быть строкой")
        if len(raw_url) > 2048:
            return _error(400, "URL слишком длинный")

        raw_source = payload.get("source_dir")
        source_dir: str | None = None
        if raw_source is not None:
            if not isinstance(raw_source, str):
                return _error(400, "Поле source_dir должно быть строкой")
            candidate = raw_source.strip()
            if candidate:
                if len(candidate) > 1024:
                    return _error(400, "Путь к исходникам слишком длинный")
                path = Path(candidate).expanduser()
                if not path.exists() or not path.is_dir():
                    return _error(400, "Каталог исходников не найден или не является каталогом")
                source_dir = str(path.resolve())

        active = payload.get("active", False)
        authorized = payload.get("authorized", False)
        if not isinstance(active, bool) or not isinstance(authorized, bool):
            return _error(400, "Поля active и authorized должны быть bool")
        if active and not authorized:
            return _error(400, "Активные проверки требуют подтверждения авторизации (authorized=true)")

        timeout_raw = payload.get("timeout", DEFAULT_TIMEOUT)
        if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
            return _error(400, "Поле timeout должно быть числом")
        timeout = float(timeout_raw)
        if not (MIN_TIMEOUT <= timeout <= MAX_TIMEOUT):
            return _error(400, f"Таймаут должен быть в диапазоне {MIN_TIMEOUT:g}..{MAX_TIMEOUT:g} секунд")

        from .checks_web import validate_target_url

        try:
            normalized_url = validate_target_url(raw_url)
        except ValueError as exc:
            return _error(400, str(exc))
        from .checks_web import public_target_url

        target_url = public_target_url(normalized_url)

        if not limiter.acquire(blocking=False):
            return _error(
                429,
                "Очередь проверок заполнена. Повторите попытку позже.",
                headers={"Retry-After": "10"},
            )

        audit_id = new_audit_id()
        try:
            store.create_audit(
                audit_id,
                target_url=target_url,
                source_provided=bool(source_dir),
                active=active,
                authorized=authorized,
                timeout=timeout,
            )
        except Exception:
            limiter.release()
            raise

        params = {
            "url": normalized_url,
            "source_dir": source_dir,
            "active": active,
            "authorized": authorized,
            "timeout": timeout,
        }
        if sync_jobs or executor is None:
            _run_job(audit_id, params)
        else:
            try:
                executor.submit(_run_job, audit_id, params)
            except RuntimeError:
                limiter.release()
                store.fail(audit_id, "Очередь проверок недоступна")
                return _error(503, "Очередь проверок недоступна")

        created = store.get_audit(audit_id)
        return (
            jsonify(
                {
                    "id": audit_id,
                    "status": created["status"] if created else "queued",
                    "progress": created["progress"] if created else 0,
                    "location": f"/audits/{audit_id}",
                }
            ),
            202,
        )

    @app.get("/api/audits/<audit_id>")
    def api_get_audit(audit_id: str):
        meta = store.get_audit(audit_id)
        if meta is None:
            return _error(404, "Аудит не найден")
        return jsonify(meta)

    @app.get("/api/audits/<audit_id>/report.md")
    def api_report_md(audit_id: str):
        meta = store.get_audit(audit_id)
        if meta is None:
            return _error(404, "Аудит не найден")
        result = meta.get("result")
        if meta.get("status") != "done" or not isinstance(result, dict):
            return _error(409, "Отчёт ещё не готов")
        body = build_markdown(result, report_id=audit_id)
        response = Response(body, mimetype="text/markdown")
        response.headers["Content-Disposition"] = f'attachment; filename="audit-{audit_id}.md"'
        return response

    @app.get("/api/audits/<audit_id>/report.json")
    def api_report_json(audit_id: str):
        meta = store.get_audit(audit_id)
        if meta is None:
            return _error(404, "Аудит не найден")
        result = meta.get("result")
        if meta.get("status") != "done" or not isinstance(result, dict):
            return _error(409, "Отчёт ещё не готов")
        body = build_json(result, report_id=audit_id)
        response = Response(body, mimetype="application/json")
        response.headers["Content-Disposition"] = f'attachment; filename="audit-{audit_id}.json"'
        return response

    return app
