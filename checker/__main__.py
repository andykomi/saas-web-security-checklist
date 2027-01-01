"""CLI локального сервиса проверки сайта по SaaS Web Security Checklist."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from . import __version__
from .checklist import Checklist
from .config import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_TIMEOUT, MAX_TIMEOUT, MIN_TIMEOUT, default_data_dir
from .engine import run_audit
from .report import build_json, build_markdown
from .store import AuditStore, new_audit_id


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _is_loopback(host: str) -> bool:
    value = host.strip().strip("[]").lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_wildcard(host: str) -> bool:
    return host.strip().strip("[]").lower() in {"0.0.0.0", "::"}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m checker",
        description="Локальная проверка самописного сайта по чек-листу SaaS Web Security Checklist.",
    )
    parser.add_argument("--version", action="version", version=f"checker {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="КОМАНДА")

    # ---------------------------------------------------------------- serve
    serve = sub.add_parser("serve", help="запустить локальный веб-сервис (Flask)")
    serve.add_argument("--host", default=DEFAULT_HOST, help=f"адрес прослушивания (по умолчанию {DEFAULT_HOST})")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"порт (по умолчанию {DEFAULT_PORT})")
    serve.add_argument(
        "--data-dir",
        default=None,
        help="каталог данных SQLite (по умолчанию CHECKER_DATA_DIR или checker_data в корне репозитория)",
    )
    serve.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="разрешить привязку не к loopback (не рекомендуется без дополнительной защиты)",
    )
    serve.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="разрешить дополнительный Host-заголовок (можно повторять)",
    )

    # ---------------------------------------------------------------- audit
    audit = sub.add_parser("audit", help="выполнить проверку из командной строки")
    audit.add_argument("--url", required=True, help="URL сайта (http:// или https://)")
    audit.add_argument("--source", default=None, metavar="DIR", help="каталог исходников сайта (необязательно)")
    audit.add_argument("--active", action="store_true", help="включить активные проверки периметра")
    audit.add_argument(
        "--authorized",
        action="store_true",
        help="подтверждение права на активные проверки (только свой сайт или письменное разрешение)",
    )
    audit.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"таймаут сетевых запросов, секунд ({MIN_TIMEOUT:g}–{MAX_TIMEOUT:g})",
    )
    audit.add_argument("--format", choices=("md", "json"), default="md", help="формат отчёта (по умолчанию md)")
    audit.add_argument("--out", default=None, metavar="FILE", help="записать отчёт в файл (иначе — в stdout)")
    audit.add_argument(
        "--data-dir",
        default=None,
        help="каталог данных SQLite (по умолчанию CHECKER_DATA_DIR или checker_data в корне репозитория)",
    )
    audit.add_argument("--no-save", action="store_true", help="не сохранять результат в локальную БД")

    # ------------------------------------------------------------ checklist
    checklist = sub.add_parser("checklist", help="показать сведения о чек-листе")
    checklist.add_argument("--json", action="store_true", help="вывести в JSON")

    return parser


def _cmd_serve(args: argparse.Namespace) -> int:
    host = args.host.strip()
    if not _is_loopback(host) and not args.allow_non_loopback:
        print(
            "Ошибка: сервис по умолчанию слушает только loopback (127.0.0.1 / localhost / ::1). "
            "Для другого адреса укажите --allow-non-loopback осознанно и добавьте защиту (VPN/SSH-туннель/прокси).",
            file=sys.stderr,
        )
        return 2
    if not (1 <= args.port <= 65535):
        print("Ошибка: порт должен быть в диапазоне 1..65535.", file=sys.stderr)
        return 2

    data_dir = Path(args.data_dir).expanduser().resolve() if args.data_dir else default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    store = AuditStore(data_dir / "audits.sqlite3")

    allowed_hosts = list(args.allow_host)
    if args.allow_non_loopback:
        if _is_wildcard(host):
            print(
                "Предупреждение: сервис слушает все интерфейсы. Доступ по IP/домену будет отклонён, "
                "если не передан --allow-host с нужным именем или адресом.",
                file=sys.stderr,
            )
        else:
            allowed_hosts.append(host)
        print(
            "Предупреждение: сервис доступен не только с localhost. Не публикуйте его в интернет без TLS и аутентификации.",
            file=sys.stderr,
        )

    from .web import create_app

    app = create_app(store=store, allowed_hosts=allowed_hosts or None)
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    print(f"SaaS Web Security Checklist: локальный сервис v{__version__}", file=sys.stderr)
    print(f"URL: http://{display_host}:{args.port}/", file=sys.stderr)
    print(f"Данные: {data_dir / 'audits.sqlite3'}", file=sys.stderr)
    print("Остановка: Ctrl+C. Наружу сервис не публикуется без явной настройки.", file=sys.stderr)
    try:
        app.run(host=host, port=args.port, debug=False, use_reloader=False, threaded=True)
    except KeyboardInterrupt:
        pass
    finally:
        # Отменяем задачи в очереди. Уже выполняющийся аудит не прерывается:
        # ThreadPoolExecutor не умеет остановить поток, и интерпретатор
        # дождётся его завершения при выходе (wait=False не делает поток daemon).
        executor = app.extensions.get("checker_executor")
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)
    return 0


def _save_to_store(args: argparse.Namespace, result: dict) -> tuple[str | None, Path | None]:
    data_dir = Path(args.data_dir).expanduser().resolve() if args.data_dir else default_data_dir()
    store = AuditStore(data_dir / "audits.sqlite3")
    audit_id = new_audit_id()
    source_provided = bool(args.source)
    try:
        store.create_audit(
            audit_id,
            target_url=result["target"]["url"],
            source_provided=source_provided,
            active=bool(args.active),
            authorized=bool(args.authorized),
            timeout=float(args.timeout),
        )
        store.complete(audit_id, result)
    except Exception as exc:  # noqa: BLE001
        print(f"Предупреждение: не удалось сохранить аудит в локальную БД: {type(exc).__name__}", file=sys.stderr)
        return None, None
    return audit_id, data_dir / "audits.sqlite3"


def _cmd_audit(args: argparse.Namespace) -> int:
    if args.active and not args.authorized:
        print(
            "Ошибка: активные проверки требуют явного подтверждения --authorized "
            "(только свой сайт или письменное разрешение владельца инфраструктуры).",
            file=sys.stderr,
        )
        return 2
    if args.authorized and not args.active:
        print("Примечание: --authorized передан без --active; активные проверки не выполняются.", file=sys.stderr)

    try:
        checklist = Checklist.load()
        last = [-100]

        def progress(percent: int, label: str) -> None:
            if percent >= last[0] + 5 or percent >= 100:
                last[0] = percent
                print(f"[{percent:3d}%] {label}", file=sys.stderr, flush=True)

        result = run_audit(
            checklist,
            args.url,
            source_dir=args.source,
            active_checks=bool(args.active),
            authorized=bool(args.authorized),
            timeout=args.timeout,
            progress=progress,
        )
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"Ошибка выполнения проверки: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    report_id: str | None = None
    if not args.no_save:
        report_id, db_path = _save_to_store(args, result)
        if report_id and db_path:
            print(f"Аудит сохранён локально: id={report_id}, БД={db_path}", file=sys.stderr)

    if args.format == "json":
        body = build_json(result, report_id=report_id)
    else:
        body = build_markdown(result, report_id=report_id)

    if args.out:
        out_path = Path(args.out).expanduser()
        try:
            if out_path.parent and not out_path.parent.exists():
                out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(body, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"Ошибка записи отчёта: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        print(f"Отчёт записан: {out_path} ({len(body.encode('utf-8'))} байт)", file=sys.stderr)
    else:
        try:
            sys.stdout.write(body)
            if not body.endswith("\n"):
                sys.stdout.write("\n")
            sys.stdout.flush()
        except BrokenPipeError:
            return 0
    return 0


def _cmd_checklist(args: argparse.Namespace) -> int:
    try:
        checklist = Checklist.load()
    except OSError as exc:
        print(f"Ошибка чтения CHECKLIST.md: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(
            json.dumps(
                {"summary": checklist.summary(), "sections": checklist.sections_meta()},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    print(f"SaaS Web Security Checklist v{checklist.version} (дата: {checklist.date or 'н/д'})")
    level_counts = checklist.level_counts()
    print(
        f"Разделов: {len(checklist.sections)}, пунктов: {checklist.total_items} "
        f"(MVP: {level_counts['MVP']}, Growth: {level_counts['Growth']}"
        + (f", без метки: {level_counts['unlabeled']}" if level_counts["unlabeled"] else "")
        + ")"
    )
    print()
    for section in checklist.sections:
        section_levels = {level: 0 for level in ("MVP", "Growth")}
        for item in section.items:
            if item.level in section_levels:
                section_levels[item.level] += 1
        print(
            f"{section.number:>2}. {section.title} — пунктов: {len(section.items)} "
            f"(MVP: {section_levels['MVP']}, Growth: {section_levels['Growth']})"
        )
    print()
    print("Автоматические проверки покрывают часть пунктов; остальные требуют ручной проверки.")
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "checklist":
        return _cmd_checklist(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
