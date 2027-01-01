"""Тесты локального сервиса проверки сайта (stdlib unittest, без внешней сети)."""

from __future__ import annotations

import ast
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from checker import __version__
from checker import automation as automation_mod
from checker import checks_source, checks_web, web_policy
from checker import remediation as remediation_mod
from checker.checklist import Checklist
from checker.checks_source import (
    _is_link_or_junction,
    _safe_requirement_url,
    run_source_checks,
    validate_source_dir,
)
from checker.checks_web import (
    _blocked_ip,
    _caa_has_issue,
    _check_legacy_tls,
    _check_robots,
    _check_sensitive_paths,
    _domain_variants,
    _organizational_domain,
    _redirect_check,
    _spf_lookup_count,
    fetch_url,
    public_target_url,
    run_web_checks,
    validate_target_url,
)
from checker.config import MAX_PENDING_JOBS
from checker.engine import run_audit
from checker.models import make_check, summarize
from checker.report import build_json, build_markdown
from checker.store import AuditStore, new_audit_id
from checker.web import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]

GOOD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


class SiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # noqa: D401 - тишина в тестах
        return

    def version_string(self) -> str:
        if getattr(self.server, "mode", "good") == "good":
            return "nginx"
        return "nginx/1.18.0 (Ubuntu)"

    def _send(self, status: int, body: bytes = b"", headers=None, content_type="text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def do_TRACE(self):  # noqa: N802
        if getattr(self.server, "mode", "good") == "bad":
            self._send(200, b"TRACE / HTTP/1.1", content_type="message/http")
        else:
            self._send(405, b"", content_type="text/plain")

    def do_GET(self):  # noqa: N802
        mode = getattr(self.server, "mode", "good")
        path = urlsplit(self.path).path
        if path in ("/.env", "/.git/HEAD", "/server-status"):
            exposed = bool(getattr(self.server, "expose_sensitive", False))
            if mode == "bad" and exposed and path in ("/.env", "/.git/HEAD"):
                body = b"SECRET=1" if path == "/.env" else b"ref: refs/heads/main"
                self._send(200, body, content_type="text/plain")
            else:
                self._send(404, b"not found", content_type="text/plain")
            return
        if path == "/robots.txt":
            if mode == "bad":
                self._send(200, b"User-agent: *\nDisallow: /admin\nDisallow: /api/\n", content_type="text/plain")
            elif mode == "robots500":
                self._send(500, b"Internal error", content_type="text/plain")
            elif mode == "robotshtml":
                self._send(200, b"<!doctype html><html><body>SPA fallback</body></html>")
            else:
                self._send(404, b"not found", content_type="text/plain")
            return
        if path == "/.well-known/security.txt":
            if mode == "bad":
                self._send(404, b"not found", content_type="text/plain")
            else:
                body = (
                    "Contact: mailto:security@example.com\n"
                    "Expires: 2099-01-01T00:00:00Z\n"
                    "Preferred-Languages: ru, en\n"
                ).encode("utf-8")
                self._send(200, body, content_type="text/plain; charset=utf-8")
            return
        if path == "/":
            if mode == "auth":
                self._send(401, b"auth required")
            elif mode == "good":
                headers = [
                    ("Content-Security-Policy", GOOD_CSP),
                    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                    ("Cross-Origin-Opener-Policy", "same-origin"),
                    ("Cross-Origin-Resource-Policy", "same-origin"),
                    ("Set-Cookie", "sid=abc123; Secure; HttpOnly; SameSite=Lax; Path=/"),
                ]
                self._send(200, b"<!doctype html><title>ok</title>", headers=headers)
            else:
                origin = self.headers.get("Origin") or "*"
                headers = [
                    ("Set-Cookie", "sessionid=abc123; Path=/"),
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("X-Powered-By", "Flask/3.1"),
                ]
                self._send(500, b"Internal error", headers=headers)
            return
        self._send(404, b"not found", content_type="text/plain")


def start_site(mode: str = "good", expose_sensitive: bool = False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    server.daemon_threads = True
    server.mode = mode  # type: ignore[attr-defined]
    server.expose_sensitive = expose_sensitive  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def checks_by_id(checks):
    return {c["id"]: c for c in checks}


# ===========================================================================


class TestChecklist(unittest.TestCase):
    def test_checklist_parsed(self):
        checklist = Checklist.load()
        self.assertEqual(checklist.version, "1.2.0")
        self.assertEqual(len(checklist.sections), 23)
        self.assertEqual(checklist.total_items, 276)
        self.assertEqual(checklist.find_item(4, "f-строки и конкатенация").id, "S4-I01")
        self.assertEqual(checklist.find_item(14, "Чувствительные пути").id, "S14-I05")
        self.assertIsNone(checklist.find_item(14, "нет такого пункта"))
        summary = checklist.summary()
        self.assertEqual(summary["items"], 276)
        self.assertEqual(summary["levels"], {"MVP": 209, "Growth": 67, "unlabeled": 0})
        self.assertEqual(len(checklist.sections_meta()), 23)

    def test_checklist_items_have_levels(self):
        checklist = Checklist.load()
        items = [item for section in checklist.sections for item in section.items]
        self.assertEqual(len(items), 276)
        for item in items:
            with self.subTest(item=item.id):
                self.assertIn(item.level, ("MVP", "Growth"))
                self.assertFalse(item.text.startswith("["), item.text[:40])
        growth = sum(item.level == "Growth" for item in items)
        self.assertEqual(growth, 67)
        self.assertEqual(checklist.find_item(11, "HTTPS обязателен").level, "MVP")
        self.assertEqual(
            checklist.find_item(11, "Внешний WAF/защита периметра").level, "Growth"
        )
        self.assertEqual(sum(s["levels"]["Growth"] for s in checklist.sections_meta()), 67)

    def test_checker_literal_item_references_resolve(self):
        checklist = Checklist.load()
        files = (
            REPO_ROOT / "checker" / "checks_web.py",
            REPO_ROOT / "checker" / "checks_source.py",
            REPO_ROOT / "checker" / "engine.py",
        )
        checked = 0
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = (
                    func.id
                    if isinstance(func, ast.Name)
                    else func.attr
                    if isinstance(func, ast.Attribute)
                    else ""
                )
                if name != "make_check":
                    continue
                kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                item_id = kwargs.get("item_id")
                if isinstance(item_id, ast.Constant) and isinstance(item_id.value, str):
                    with self.subTest(file=path.name, line=node.lineno, item_id=item_id.value):
                        self.assertIsNotNone(checklist.get_item(item_id.value))
                    checked += 1
                hint = kwargs.get("item_hint")
                section = kwargs.get("section")
                if (
                    isinstance(hint, ast.Constant)
                    and isinstance(hint.value, str)
                    and isinstance(section, ast.Constant)
                    and isinstance(section.value, int)
                ):
                    with self.subTest(file=path.name, line=node.lineno, hint=hint.value):
                        self.assertIsNotNone(
                            checklist.find_item(section.value, hint.value),
                            f"{path.name}:{node.lineno}: {hint.value!r}",
                        )
                    checked += 1
        self.assertGreater(checked, 50)


class TestWebPolicy(unittest.TestCase):
    def test_csp_strict_passes(self):
        result = web_policy.analyze_csp_headers([("Content-Security-Policy", GOOD_CSP)])
        self.assertTrue(result["enforcing"])
        self.assertEqual(result["major"], [])
        self.assertEqual(result["minor"], [])
        self.assertTrue(result["frame_ancestors_restricted"])

    def test_csp_unsafe_and_broad(self):
        policy = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *; "
            "object-src *; style-src 'unsafe-inline'; frame-ancestors *"
        )
        result = web_policy.analyze_csp_headers([("Content-Security-Policy", policy)])
        joined = " ".join(result["major"])
        self.assertIn("unsafe-inline", joined)
        self.assertIn("unsafe-eval", joined)
        self.assertIn("широкие источники", joined)
        self.assertFalse(result["frame_ancestors_restricted"])
        self.assertTrue(any("style-src" in m for m in result["minor"]))

    def test_csp_report_only(self):
        result = web_policy.analyze_csp_headers(
            [("Content-Security-Policy-Report-Only", "default-src 'self'")]
        )
        self.assertFalse(result["enforcing"])
        self.assertTrue(result["report_only"])
        self.assertTrue(result["notes"])

    def test_csp_nonce_strict_dynamic(self):
        policy = (
            "default-src 'none'; script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline'; "
            "style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        result = web_policy.analyze_csp_headers([("Content-Security-Policy", policy)])
        self.assertEqual(result["major"], [])
        self.assertEqual(result["minor"], [])

    def test_csp_duplicate_and_unknown(self):
        policy = "default-src 'none'; default-src 'self'; script-src 'self'; weird-directive 'none'"
        result = web_policy.analyze_csp_headers([("Content-Security-Policy", policy)])
        self.assertTrue(any("дублирующаяся" in m for m in result["minor"]))
        self.assertTrue(any("неизвестная директива" in m for m in result["minor"]))

    def test_csp_multiple_policies(self):
        strict = (
            "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        loose = (
            "default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'self'"
        )
        combined = strict + ", " + loose
        result = web_policy.analyze_csp_headers([("Content-Security-Policy", combined)])
        self.assertEqual(result["policies"], 2)
        self.assertTrue(result["frame_ancestors_restricted"])
        self.assertEqual(result["major"], [])

        open_policy = "default-src 'none'; frame-ancestors *"
        result = web_policy.analyze_csp_headers(
            [("Content-Security-Policy", strict), ("Content-Security-Policy", open_policy)]
        )
        self.assertEqual(result["policies"], 2)
        self.assertFalse(result["frame_ancestors_restricted"])

        unsafe = "default-src 'none'; script-src 'unsafe-inline'; frame-ancestors 'none'"
        result = web_policy.analyze_csp_headers(
            [("Content-Security-Policy", strict + ", " + unsafe)]
        )
        self.assertEqual(result["policies"], 2)
        self.assertTrue(any("unsafe-inline" in m for m in result["major"]))
        self.assertTrue(result["frame_ancestors_restricted"])

    def test_hsts(self):
        self.assertEqual(web_policy.hsts_analysis([], False)["status"], "fail")
        self.assertEqual(web_policy.hsts_analysis([], True)["status"], "fail")
        good = web_policy.hsts_analysis(
            [("Strict-Transport-Security", "max-age=31536000; includeSubDomains")], True
        )
        self.assertEqual(good["status"], "pass")
        self.assertEqual(
            web_policy.hsts_analysis([("Strict-Transport-Security", "max-age=0")], True)["status"], "fail"
        )
        short = web_policy.hsts_analysis(
            [("Strict-Transport-Security", "max-age=86400")], True
        )
        self.assertEqual(short["status"], "fail")
        six_months = web_policy.hsts_analysis(
            [("Strict-Transport-Security", "max-age=16000000")], True
        )
        self.assertEqual(six_months["status"], "warn")
        invalid = web_policy.hsts_analysis(
            [("Strict-Transport-Security", "includeSubDomains")], True
        )
        self.assertEqual(invalid["status"], "fail")

    def test_referrer_policy(self):
        self.assertEqual(
            web_policy.referrer_policy_analysis([("Referrer-Policy", "no-referrer")])["status"], "pass"
        )
        self.assertEqual(
            web_policy.referrer_policy_analysis([("Referrer-Policy", "unsafe-url")])["status"], "fail"
        )
        self.assertEqual(web_policy.referrer_policy_analysis([])["status"], "warn")
        self.assertEqual(
            web_policy.referrer_policy_analysis([("Referrer-Policy", "bogus")])["status"], "warn"
        )

    def test_xfo_with_csp(self):
        csp_none = web_policy.analyze_csp_headers(
            [("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")]
        )
        self.assertEqual(web_policy.xfo_analysis([], csp_none)["status"], "pass")
        csp_open = web_policy.analyze_csp_headers([("Content-Security-Policy", "default-src 'none'")])
        self.assertEqual(web_policy.xfo_analysis([], csp_open)["status"], "fail")
        self.assertEqual(
            web_policy.xfo_analysis([("X-Frame-Options", "DENY")], csp_open)["status"], "pass"
        )
        self.assertEqual(
            web_policy.xfo_analysis([("X-Frame-Options", "ALLOW-FROM https://x")], csp_open)["status"],
            "warn",
        )
        self.assertEqual(
            web_policy.xfo_analysis([("X-Frame-Options", "BOGUS")], csp_open)["status"], "fail"
        )

    def test_coop_corp(self):
        self.assertEqual(
            web_policy.coop_analysis([("Cross-Origin-Opener-Policy", "same-origin")])["status"], "pass"
        )
        self.assertEqual(
            web_policy.coop_analysis([("Cross-Origin-Opener-Policy", "unsafe-none")])["status"], "warn"
        )
        self.assertEqual(web_policy.coop_analysis([])["status"], "warn")
        self.assertEqual(
            web_policy.corp_analysis([("Cross-Origin-Resource-Policy", "same-site")])["status"], "pass"
        )
        self.assertEqual(
            web_policy.corp_analysis([("Cross-Origin-Resource-Policy", "cross-origin")])["status"], "warn"
        )
        self.assertEqual(web_policy.corp_analysis([])["status"], "warn")

    def test_cors(self):
        origin = "https://saas-checker.invalid"
        self.assertIsNone(web_policy.cors_analysis([], origin))
        wildcard = web_policy.cors_analysis(
            [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")], origin
        )
        self.assertEqual(wildcard["status"], "fail")
        public = web_policy.cors_analysis([("Access-Control-Allow-Origin", "*")], origin)
        self.assertEqual(public["status"], "warn")
        reflected = web_policy.cors_analysis(
            [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")], origin
        )
        self.assertEqual(reflected["status"], "fail")
        restricted = web_policy.cors_analysis(
            [("Access-Control-Allow-Origin", "https://app.example.com"), ("Access-Control-Allow-Credentials", "true")],
            origin,
        )
        self.assertEqual(restricted["status"], "pass")

    def test_cookies(self):
        good = web_policy.cookie_analysis(
            [("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/")], "example.com"
        )
        self.assertEqual(good["status"], "pass")
        bad = web_policy.cookie_analysis(
            [("Set-Cookie", "sessionid=abc; Path=/")], "example.com"
        )
        self.assertEqual(bad["status"], "fail")
        self.assertTrue(any("Secure" in f for f in bad["fails"]))
        self.assertTrue(any("HttpOnly" in f for f in bad["fails"]))
        self.assertTrue(any("SameSite" in f for f in bad["fails"]))
        theme = web_policy.cookie_analysis(
            [("Set-Cookie", "theme=dark; Secure; Path=/")], "example.com"
        )
        self.assertEqual(theme["status"], "warn")
        host_prefix = web_policy.cookie_analysis(
            [("Set-Cookie", "__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com")],
            "example.com",
        )
        self.assertEqual(host_prefix["status"], "fail")
        self.assertTrue(any("__Host-" in f for f in host_prefix["fails"]))
        insecure_none = web_policy.cookie_analysis(
            [("Set-Cookie", "sid=abc; HttpOnly; SameSite=None; Path=/")], "example.com"
        )
        self.assertTrue(any("SameSite=None без Secure" in f for f in insecure_none["fails"]))

    def test_security_txt(self):
        body = "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"
        self.assertEqual(web_policy.security_txt_analysis(200, body)["status"], "pass")
        self.assertEqual(web_policy.security_txt_analysis(404, "")["status"], "warn")
        self.assertEqual(web_policy.security_txt_analysis(500, "")["status"], "warn")
        expired = "Contact: mailto:sec@example.com\nExpires: 2000-01-01T00:00:00Z\n"
        self.assertEqual(web_policy.security_txt_analysis(200, expired)["status"], "warn")
        no_expires = "Contact: mailto:sec@example.com\n"
        self.assertEqual(web_policy.security_txt_analysis(200, no_expires)["status"], "warn")
        no_contact = "Expires: 2099-01-01T00:00:00Z\n"
        self.assertEqual(web_policy.security_txt_analysis(200, no_contact)["status"], "warn")
        bogus = "Contact: mailto:sec@example.com\nExpires: soon\n"
        self.assertEqual(web_policy.security_txt_analysis(200, bogus)["status"], "warn")

    def test_server_info(self):
        self.assertEqual(web_policy.server_info_analysis([("Server", "nginx")])["status"], "pass")
        versioned = web_policy.server_info_analysis([("Server", "nginx/1.18.0 (Ubuntu)")])
        self.assertEqual(versioned["status"], "warn")
        powered = web_policy.server_info_analysis([("Server", "nginx"), ("X-Powered-By", "Express")])
        self.assertEqual(powered["status"], "warn")


# ===========================================================================


GOOD_APP_PY = '''\
import os
from flask import Flask, jsonify

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.get("/items/<int:item_id>")
def item(item_id):
    cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))
    return jsonify(ok=True)
'''

GOOD_APP_JS = 'document.getElementById("out").textContent = window.location.pathname;\n'
GOOD_INDEX_HTML = '<!doctype html><html lang="ru"><body><div id="out"></div></body></html>\n'
GOOD_REQUIREMENTS = "Flask==3.1.3\nrequests==2.32.3\n"
GOOD_WORKFLOW = (
    "on: push\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
    "      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065\n"
)
GOOD_NGINX = (
    "server {\n"
    "    listen 80;\n"
    "    server_tokens off;\n"
    "    client_max_body_size 1m;\n"
    "    limit_req_zone $binary_remote_addr zone=one:10m rate=5r/s;\n"
    "    location / {\n"
    "        limit_req zone=one burst=10 nodelay;\n"
    "        proxy_pass http://127.0.0.1:8000;\n"
    "    }\n"
    "}\n"
)

BAD_APP_PY = '''\
import hashlib
import subprocess
import requests
from flask import Flask, Markup, redirect, render_template_string, request

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = False
env = Environment(autoescape=False)
SECRET_KEY = "s3cr3t-K3y-9f8a7b6c"
API_KEY = "a8f5f167f44f4964e6c998dee827110c"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----"
algorithms = ["none"]


def handler(cursor, cmd, data, url):
    cursor.execute(f"SELECT * FROM users WHERE id = {data}")
    subprocess.run(cmd, shell=True)
    eval(data)
    hashlib.md5(data.encode())
    requests.get(url, verify=False)
    response = make_response("ok")
    response.headers["Access-Control-Allow-Origin"] = "*"
    return render_template_string(data), Markup(data), redirect(request.args.get("next"))


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
'''

BAD_TEMPLATE = '<div>{{ user_html|safe }}</div>\n'
BAD_JS = (
    'document.querySelector("#out").innerHTML = location.hash;\n'
    'localStorage.setItem("auth_token", token);\n'
    'eval("1");\n'
)
BAD_REQUIREMENTS = "flask>=3.0\nrequests==2.32.3\n"
BAD_WORKFLOW = (
    "on: push\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    "      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065\n"
)
BAD_NGINX = "server {\n    listen 80;\n    autoindex on;\n}\n"


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")


class TestSourceChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.checklist = Checklist.load()

    def test_good_tree_all_pass(self):
        write_tree(
            self.root,
            {
                "app.py": GOOD_APP_PY,
                "static/app.js": GOOD_APP_JS,
                "templates/index.html": GOOD_INDEX_HTML,
                "requirements.txt": GOOD_REQUIREMENTS,
                ".gitignore": ".env\n*.pem\n",
                ".env.example": "SECRET_KEY=example\n",
                ".github/workflows/ci.yml": GOOD_WORKFLOW,
                "deploy/nginx.conf": GOOD_NGINX,
            },
        )
        checks, meta = run_source_checks(self.checklist, self.root)
        self.assertTrue(meta["provided"])
        self.assertGreater(meta["files_scanned"], 5)
        by_id = checks_by_id(checks)
        not_pass = [(c["id"], c["status"], c["evidence"]) for c in checks if c["status"] != "pass"]
        self.assertEqual(not_pass, [])
        self.assertEqual(by_id["SRC-REQ-PIN-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-CI-PIN-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-NGINX-TOKENS-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-NGINX-LIMITS-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-NGINX-BODY-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-NGINX-AUTOINDEX-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-GITIGNORE-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-SENSITIVE-FILES-001"]["status"], "pass")
        self.assertEqual(by_id["SRC-SECRET-AWS-001"]["status"], "pass")

    def test_bad_tree_findings_and_secret_masking(self):
        write_tree(
            self.root,
            {
                "app.py": BAD_APP_PY,
                "templates/page.html": BAD_TEMPLATE,
                "static/app.js": BAD_JS,
                "requirements.txt": BAD_REQUIREMENTS,
                ".github/workflows/ci.yml": BAD_WORKFLOW,
                "deploy/nginx.conf": BAD_NGINX,
                ".env": "SECRET=1\n",
            },
        )
        checks, _meta = run_source_checks(self.checklist, self.root)
        by_id = checks_by_id(checks)

        expected_status = {
            "SRC-SQL-001": "fail",
            "SRC-CMD-SHELL-001": "fail",
            "SRC-PY-EVAL-001": "fail",
            "SRC-PY-DESER-001": "pass",
            "SRC-JS-EVAL-001": "fail",
            "SRC-XSS-SAFE-001": "warn",
            "SRC-AUTOESCAPE-001": "fail",
            "SRC-PY-SSTI-001": "warn",
            "SRC-XSS-DOM-001": "fail",
            "SRC-OPEN-REDIRECT-001": "fail",
            "SRC-TLS-VERIFY-001": "fail",
            "SRC-COOKIE-001": "fail",
            "SRC-FLASK-DEBUG-001": "fail",
            "SRC-BIND-001": "warn",
            "SRC-CORS-WILD-001": "fail",
            "SRC-JWT-001": "fail",
            "SRC-STORAGE-TOKEN-001": "warn",
            "SRC-SECRET-HARDCODED-001": "fail",
            "SRC-CRYPTO-WEAK-001": "warn",
            "SRC-SECRET-PRIVKEY-001": "fail",
            "SRC-SECRET-AWS-001": "fail",
            "SRC-SECRET-GENERIC-001": "fail",
            "SRC-SENSITIVE-FILES-001": "fail",
            "SRC-GITIGNORE-001": "fail",
            "SRC-PY-MAX-CONTENT-001": "warn",
            "SRC-HDR-APP-001": "warn",
            "SRC-REQ-PIN-001": "warn",
            "SRC-CI-PIN-001": "warn",
            "SRC-NGINX-TOKENS-001": "warn",
            "SRC-NGINX-LIMITS-001": "warn",
            "SRC-NGINX-BODY-001": "warn",
            "SRC-NGINX-AUTOINDEX-001": "fail",
        }
        for check_id, status in expected_status.items():
            with self.subTest(check_id=check_id):
                self.assertIn(check_id, by_id)
                self.assertEqual(by_id[check_id]["status"], status, by_id[check_id]["evidence"])
                self.assertIsNotNone(by_id[check_id]["item_id"], "пункт чек-листа должен быть найден")

        all_text = "\n".join(
            f"{c['title']} {c['evidence']} {c['recommendation']}" for c in checks
        )
        for secret in (
            "s3cr3t-K3y-9f8a7b6c",
            "a8f5f167f44f4964e6c998dee827110c",
            "AKIAIOSFODNN7EXAMPLE",
            "BEGIN RSA PRIVATE KEY",
            "SECRET=1",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, all_text)

        self.assertIn("templates/page.html:1", by_id["SRC-XSS-SAFE-001"]["evidence"])
        self.assertIn(".env", by_id["SRC-SENSITIVE-FILES-001"]["evidence"])
        self.assertIn("actions/checkout@v4", by_id["SRC-CI-PIN-001"]["evidence"])

    def test_missing_or_invalid_dir(self):
        with self.assertRaises(ValueError):
            run_source_checks(self.checklist, self.root / "нет-такого-каталога")
        file_path = self.root / "file.txt"
        file_path.write_text("x", encoding="utf-8")
        with self.assertRaises(ValueError):
            run_source_checks(self.checklist, file_path)

    def test_empty_dir_gives_manual(self):
        checks, meta = run_source_checks(self.checklist, self.root)
        self.assertEqual(meta["files_scanned"], 0)
        self.assertTrue(all(c["status"] == "manual" for c in checks))

    def test_binary_and_large_files_skipped(self):
        (self.root / "blob.dat").write_bytes(b"\x00\x01\x02" * 100)
        (self.root / "huge.py").write_text("#" * (600 * 1024), encoding="utf-8")
        checks, meta = run_source_checks(self.checklist, self.root)
        self.assertGreaterEqual(meta["skipped_binary"], 1)
        self.assertGreaterEqual(meta["skipped_large"], 1)
        self.assertTrue(meta["walk_truncated"] is False)
        self.assertTrue(all(c["status"] == "manual" for c in checks))

    def test_safe_requirement_url_strips_credentials_and_query(self):
        self.assertEqual(
            _safe_requirement_url("git+https://user:secret@github.com/org/repo.git@main#egg=pkg"),
            "git+https://github.com/org/repo.git@main",
        )
        self.assertEqual(
            _safe_requirement_url("pkg @ https://user:secret@example.com/pkg.tar.gz?token=SECRET"),
            "https://example.com/pkg.tar.gz",
        )
        self.assertEqual(_safe_requirement_url("http://[broken"), "URL")

        write_tree(
            self.root,
            {
                "requirements.txt": (
                    "flask>=3.0\n"
                    "pkg @ git+https://user:secret@github.com/org/repo.git@main\n"
                )
            },
        )
        checks, _meta = run_source_checks(self.checklist, self.root)
        check = checks_by_id(checks)["SRC-REQ-PIN-001"]
        self.assertEqual(check["status"], "warn")
        self.assertIn("github.com/org/repo.git@main", check["evidence"])
        self.assertNotIn("secret", check["evidence"])
        self.assertNotIn("user", check["evidence"])

    def test_validate_source_dir_rejects_unc(self):
        for bad in (
            r"\\server\share",
            "//server/share",
            r"/\server/share",
            r"\/server/share",
            r"\\?\UNC\server\share",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_source_dir(bad)
        self.assertEqual(validate_source_dir(self.root), self.root.resolve())

    def test_junction_not_followed(self):
        if os.name != "nt":
            self.skipTest("junctions проверяются только на Windows")
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside = Path(outside_tmp.name)
        (outside / "app.py").write_text(BAD_APP_PY, encoding="utf-8")
        link = self.root / "linked"
        try:
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode != 0:
                self.skipTest("mklink /J недоступен: " + proc.stderr.strip())
            self.assertTrue(_is_link_or_junction(link))
            checks, meta = run_source_checks(self.checklist, self.root)
            self.assertEqual(meta["files_scanned"], 0)
            self.assertEqual(meta["files_total"], 0)
            self.assertTrue(all(c["status"] == "manual" for c in checks))
            self.assertTrue((outside / "app.py").exists())
        finally:
            try:
                link.rmdir()
            except OSError:
                pass


# ===========================================================================


class TestWebChecksIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checklist = Checklist.load()
        cls.good_server, cls.good_url = start_site("good")
        cls.bad_server, cls.bad_url = start_site("bad", expose_sensitive=True)

    @classmethod
    def tearDownClass(cls):
        for server in (cls.good_server, cls.bad_server):
            server.shutdown()
            server.server_close()

    def test_validate_target_url(self):
        self.assertEqual(
            validate_target_url("192.0.2.10/path?x=1#frag"), "https://192.0.2.10/path?x=1"
        )
        self.assertEqual(validate_target_url("http://192.0.2.10"), "http://192.0.2.10/")
        self.assertEqual(
            validate_target_url("https://пример.рф/путь?q=значение"),
            "https://xn--e1afmkfd.xn--p1ai/%D0%BF%D1%83%D1%82%D1%8C?q=%D0%B7%D0%BD%D0%B0%D1%87%D0%B5%D0%BD%D0%B8%D0%B5",
        )
        for bad in (
            "",
            "ftp://192.0.2.10",
            "http://user:pass@192.0.2.10/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://100.100.100.200/",
            "http://metadata.google.internal/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/",
            "https://192.0.2.10:99999/",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_target_url(bad)
        self.assertEqual(public_target_url("https://Example.COM/path?token=secret#x"), "https://example.com/path")

    def test_blocked_ip_and_caa_helpers(self):
        self.assertTrue(_blocked_ip("::ffff:169.254.169.254"))
        self.assertTrue(_blocked_ip("100.100.100.200"))
        self.assertTrue(_blocked_ip("169.254.169.254"))
        self.assertFalse(_blocked_ip("192.0.2.10"))
        self.assertTrue(_caa_has_issue(['0 issue "letsencrypt.org"']))
        self.assertTrue(_caa_has_issue(['0 issuewild "letsencrypt.org"']))
        self.assertFalse(_caa_has_issue(['0 iodef "mailto:security@example.com"']))
        self.assertFalse(_caa_has_issue(["0 issue=letsencrypt.org"]))
        self.assertFalse(_caa_has_issue([]))

    def test_organizational_domain_and_variants(self):
        self.assertEqual(_organizational_domain("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(_organizational_domain("app.example.co.uk"), "example.co.uk")
        self.assertEqual(_organizational_domain("example.com"), "example.com")
        self.assertEqual(_organizational_domain("foo.github.io"), "foo.github.io")
        variants = _domain_variants("www.bbc.co.uk")
        self.assertIn("bbc.co.uk", variants)
        self.assertNotIn("co.uk", variants)
        variants = _domain_variants("www.foo.github.io")
        self.assertIn("foo.github.io", variants)
        self.assertNotIn("github.io", variants)

    def test_good_site_passive(self):
        checks = run_web_checks(self.checklist, self.good_url, timeout=3.0, active_checks=False)
        by_id = checks_by_id(checks)
        expected = {
            "WEB-HDR-CSP-001": "pass",
            "WEB-HDR-XCTO-001": "pass",
            "WEB-HDR-XFO-001": "pass",
            "WEB-HDR-REF-001": "pass",
            "WEB-HDR-PERM-001": "pass",
            "WEB-HDR-COOP-001": "pass",
            "WEB-HDR-CORP-001": "pass",
            "WEB-HDR-INFO-001": "pass",
            "WEB-STATUS-001": "pass",
            "WEB-COOKIE-001": "pass",
            "WEB-CORS-001": "manual",  # на главной CORS нет; API/preflight не проверены
            "WEB-ROBOTS-001": "pass",
            "WEB-SECURITY-TXT-001": "pass",
            "WEB-TLS-001": "fail",  # локальный сервер без HTTPS
            "WEB-REDIRECT-001": "fail",  # HTTP не перенаправляется на HTTPS
            "WEB-HDR-HSTS-001": "fail",  # HSTS не действует без HTTPS
            "WEB-ACTIVE-001": "manual",
        }
        for check_id, status in expected.items():
            with self.subTest(check_id=check_id):
                self.assertIn(check_id, by_id)
                self.assertEqual(by_id[check_id]["status"], status, by_id[check_id]["evidence"])
        # DNS для IP-адреса не выполняется и честно помечается manual
        self.assertEqual(by_id["DNS-SPF-001"]["status"], "manual")
        self.assertEqual(by_id["DNS-DNSSEC-001"]["status"], "manual")
        # Точные пункты чек-листа для HSTS и нестандартных статусов
        self.assertEqual(by_id["WEB-HDR-HSTS-001"]["item_id"], "S11-I14")
        for check in checks:
            self.assertIsNotNone(self.checklist.get_item(check["item_id"]), check)
            self.assertTrue(check["item_id"].startswith(f"S{check['section']}-"), check["id"])

    def test_bad_site_passive_and_active(self):
        passive = run_web_checks(self.checklist, self.bad_url, timeout=3.0, active_checks=False)
        by_id = checks_by_id(passive)
        self.assertEqual(by_id["WEB-HDR-CSP-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-HDR-XCTO-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-HDR-XFO-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-HDR-INFO-001"]["status"], "warn")
        self.assertEqual(by_id["WEB-COOKIE-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-CORS-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-ROBOTS-001"]["status"], "warn")
        self.assertEqual(by_id["WEB-SECURITY-TXT-001"]["status"], "warn")
        self.assertEqual(by_id["WEB-STATUS-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-ACTIVE-001"]["status"], "manual")
        self.assertNotIn("SECRET=1", json.dumps(passive, ensure_ascii=False))

        active = run_web_checks(self.checklist, self.bad_url, timeout=3.0, active_checks=True)
        by_active = checks_by_id(active)
        self.assertEqual(by_active["WEB-SENSITIVE-PATHS-001"]["status"], "fail")
        self.assertIn("/.env", by_active["WEB-SENSITIVE-PATHS-001"]["evidence"])
        self.assertNotIn("SECRET=1", by_active["WEB-SENSITIVE-PATHS-001"]["evidence"])
        self.assertEqual(by_active["WEB-TRACE-001"]["status"], "fail")

    def test_good_site_active(self):
        checks = run_web_checks(self.checklist, self.good_url, timeout=3.0, active_checks=True)
        by_id = checks_by_id(checks)
        self.assertEqual(by_id["WEB-SENSITIVE-PATHS-001"]["status"], "pass")
        self.assertEqual(by_id["WEB-TRACE-001"]["status"], "pass")

    def test_unreachable_site(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        checks = run_web_checks(self.checklist, f"http://127.0.0.1:{port}/", timeout=3.0)
        by_id = checks_by_id(checks)
        self.assertEqual(len(checks), 2)
        self.assertEqual(by_id["WEB-CONNECT-001"]["status"], "fail")
        self.assertEqual(by_id["WEB-CONNECT-MANUAL"]["status"], "manual")

    def test_robots_unexpected_status_or_html_is_manual(self):
        for mode in ("robots500", "robotshtml"):
            with self.subTest(mode=mode):
                server, url = start_site(mode)
                try:
                    check = _check_robots(self.checklist, url + "/", 3.0)
                finally:
                    server.shutdown()
                    server.server_close()
                self.assertEqual(check["status"], "manual", check["evidence"])

    def test_robots_prefix_matches_only_on_path_boundary(self):
        def robots_res(body: bytes):
            return {
                "error": None,
                "status": 200,
                "headers": [("Content-Type", "text/plain")],
                "body": body,
            }

        benign = b"User-agent: *\nDisallow: /apple-touch-icon.png\nDisallow: /application/\nDisallow: /api-docs\n"
        with mock.patch.object(checks_web, "fetch_url", return_value=robots_res(benign)):
            check = _check_robots(self.checklist, "http://127.0.0.1:9/", 1.0)
        self.assertEqual(check["status"], "pass", check["evidence"])

        for body in (
            b"User-agent: *\nDisallow: /app/\n",
            b"User-agent: *\nDisallow: /api\n",
            b"User-agent: *\nDisallow: /admin*\n",
        ):
            with self.subTest(body=body):
                with mock.patch.object(checks_web, "fetch_url", return_value=robots_res(body)):
                    check = _check_robots(self.checklist, "http://127.0.0.1:9/", 1.0)
                self.assertEqual(check["status"], "warn", check["evidence"])

    def test_spf_lookup_count_counts_qualified_mechanisms(self):
        self.assertEqual(_spf_lookup_count("v=spf1 +include:spf.example.com -all"), 1)
        self.assertEqual(_spf_lookup_count("v=spf1 +a ~mx ?exists:%{i}.example.com -all"), 3)
        self.assertEqual(_spf_lookup_count("v=spf1 redirect=_spf.example.com"), 1)
        self.assertEqual(_spf_lookup_count("v=spf1 ip4:192.0.2.0/24 -all"), 0)

    def test_active_checks_use_final_origin_after_http_to_https_redirect(self):
        main = {
            "error": None,
            "final_url": "https://127.0.0.1:9/",
            "status": 200,
            "headers": [("Content-Type", "text/html")],
            "body": b"<html>ok</html>",
            "history": [],
            "tls_verified": True,
            "tls_cert": None,
            "tls_version": "TLSv1.3",
            "tls_error": None,
        }

        def fake_fetch(url, **kwargs):
            if kwargs.get("follow_redirects"):
                return main
            return {
                "error": None,
                "status": 404,
                "headers": [],
                "body": b"",
                "final_url": url,
                "history": [],
            }

        redirect_check = make_check(
            checklist=self.checklist,
            check_id="WEB-REDIRECT-001",
            section=11,
            title="HTTP перенаправляется на HTTPS (301/308)",
            status="pass",
        )
        with mock.patch.object(checks_web, "fetch_url", side_effect=fake_fetch), mock.patch.object(
            checks_web, "_check_legacy_tls", return_value={"status": "pass", "evidence": "ok"}
        ), mock.patch.object(checks_web, "_check_tls13", return_value=True), mock.patch.object(
            checks_web, "_redirect_check", return_value=redirect_check
        ), mock.patch.object(checks_web, "_check_dns", return_value=[]), mock.patch.object(
            checks_web, "_check_sensitive_paths", return_value=[]
        ) as active_mock:
            run_web_checks(self.checklist, "http://127.0.0.1:9/", timeout=1.0, active_checks=True)
        active_mock.assert_called_once()
        self.assertEqual(active_mock.call_args[0][1], "https://127.0.0.1:9/")

    def test_auth_protected_root_item_id(self):
        server, url = start_site("auth")
        try:
            checks = run_web_checks(self.checklist, url, timeout=3.0)
        finally:
            server.shutdown()
            server.server_close()
        status_check = checks_by_id(checks)["WEB-STATUS-001"]
        self.assertEqual(status_check["status"], "manual")
        self.assertEqual(status_check["section"], 16)
        self.assertEqual(status_check["item_id"], "S16-I05")

    def test_make_check_item_id_priority(self):
        item = self.checklist.get_item("S11-I01")
        self.assertIsNotNone(item)
        check = make_check(
            checklist=self.checklist,
            check_id="TEST-001",
            section=11,
            title="TLS 1.3",
            status="pass",
            item_hint="Приложение слушает",
            item_id="S11-I01",
        )
        self.assertEqual(check["item_id"], "S11-I01")
        self.assertEqual(check["item_text"], item.text)
        self.assertEqual(check["item_level"], "MVP")
        growth = make_check(
            checklist=self.checklist,
            check_id="TEST-002",
            section=11,
            title="WAF",
            status="warn",
            item_id="S11-I13",
        )
        self.assertEqual(growth["item_level"], "Growth")
        unknown = make_check(
            checklist=self.checklist,
            check_id="TEST-003",
            section=11,
            title="Без пункта",
            status="manual",
        )
        self.assertIsNone(unknown["item_level"])

    def test_summarize_pass_rate_excludes_growth(self):
        checks = [
            {"status": "pass", "item_level": "MVP", "severity": "info"},
            {"status": "fail", "item_level": "MVP", "severity": "high"},
            {"status": "fail", "item_level": "Growth", "severity": "high"},
            {"status": "manual", "item_level": "Growth", "severity": "info"},
        ]
        summary = summarize(checks, self.checklist)
        self.assertEqual(summary["pass_rate_pct"], 50.0)
        self.assertEqual(summary["pass_rate_all_pct"], 33.3)
        self.assertEqual(summary["by_level"]["MVP"]["total"], 2)
        self.assertEqual(summary["by_level"]["MVP"]["pass_rate_pct"], 50.0)
        self.assertEqual(summary["by_level"]["Growth"]["total"], 2)
        self.assertEqual(summary["by_level"]["Growth"]["fail"], 1)
        self.assertEqual(summary["by_level"]["Growth"]["pass_rate_pct"], 0.0)

    def test_sensitive_paths_partial_errors_are_error(self):
        def fake_fetch(url, **kwargs):
            if "/.env" in url:
                return {"status": None, "headers": [], "body": b"", "error": "timeout"}
            return {
                "status": 404,
                "headers": [("Content-Type", "text/plain")],
                "body": b"not found",
                "error": None,
            }

        with mock.patch.object(checks_web, "fetch_url", side_effect=fake_fetch), mock.patch.object(
            checks_web, "_single_request", return_value={"error": "timeout", "status": None}
        ):
            checks = _check_sensitive_paths(self.checklist, "http://127.0.0.1:9/", 1.0)
        by_id = checks_by_id(checks)
        self.assertEqual(by_id["WEB-SENSITIVE-PATHS-001"]["status"], "error")
        self.assertIn("/.env", by_id["WEB-SENSITIVE-PATHS-001"]["evidence"])
        self.assertIn("pass не подтверждён", by_id["WEB-SENSITIVE-PATHS-001"]["evidence"])

    def test_sensitive_paths_baseline_error_is_not_critical_fail(self):
        def fake_fetch(url, **kwargs):
            if "__checker_missing_" in url:
                return {"status": None, "headers": [], "body": b"", "error": "timeout"}
            if "/.env" in url:
                return {
                    "status": 200,
                    "headers": [("Content-Type", "text/html")],
                    "body": b"<html>spa</html>",
                    "error": None,
                }
            return {
                "status": 404,
                "headers": [("Content-Type", "text/plain")],
                "body": b"not found",
                "error": None,
            }

        with mock.patch.object(checks_web, "fetch_url", side_effect=fake_fetch), mock.patch.object(
            checks_web, "_single_request", return_value={"error": "timeout", "status": None}
        ):
            checks = _check_sensitive_paths(self.checklist, "http://127.0.0.1:9/", 1.0)
        check = checks_by_id(checks)["WEB-SENSITIVE-PATHS-001"]
        self.assertEqual(check["status"], "error")
        self.assertIn("/.env", check["evidence"])
        self.assertNotEqual(check["status"], "fail")

    def test_trace_200_without_echo_is_manual(self):
        def fake_fetch(url, **kwargs):
            return {
                "status": 404,
                "headers": [("Content-Type", "text/plain")],
                "body": b"not found",
                "error": None,
            }

        with mock.patch.object(checks_web, "fetch_url", side_effect=fake_fetch), mock.patch.object(
            checks_web,
            "_single_request",
            return_value={"error": None, "status": 200, "body": b"<html>ok</html>"},
        ):
            checks = _check_sensitive_paths(self.checklist, "http://127.0.0.1:9/", 1.0)
        self.assertEqual(checks_by_id(checks)["WEB-TRACE-001"]["status"], "manual")

        with mock.patch.object(checks_web, "fetch_url", side_effect=fake_fetch), mock.patch.object(
            checks_web,
            "_single_request",
            return_value={
                "error": None,
                "status": 200,
                "body": b"TRACE / HTTP/1.1\r\nHost: x\r\n\r\n",
            },
        ):
            checks = _check_sensitive_paths(self.checklist, "http://127.0.0.1:9/", 1.0)
        self.assertEqual(checks_by_id(checks)["WEB-TRACE-001"]["status"], "fail")

    def test_tls13_network_error_is_unknown(self):
        with mock.patch.object(checks_web.socket, "create_connection", side_effect=OSError("refused")):
            self.assertIsNone(checks_web._check_tls13("127.0.0.1", 443, 1.0))
        with mock.patch.object(checks_web.socket, "create_connection", side_effect=ssl.SSLError("protocol")):
            self.assertFalse(checks_web._check_tls13("127.0.0.1", 443, 1.0))

    def test_legacy_tls_result_mapping(self):
        fake_ctx = mock.MagicMock()
        with mock.patch.object(checks_web, "_legacy_tls_context", return_value=None):
            res = _check_legacy_tls("127.0.0.1", 443, 1.0)
        self.assertEqual(res["status"], "manual")
        self.assertTrue(res["recommendation"])

        with mock.patch.object(
            checks_web, "_client_supports_legacy_tls", return_value=True
        ), mock.patch.object(
            checks_web, "_legacy_tls_context", return_value=fake_ctx
        ), mock.patch.object(
            checks_web.socket, "create_connection", side_effect=ssl.SSLError("tlsv1 alert protocol version")
        ):
            res = _check_legacy_tls("127.0.0.1", 443, 1.0)
        self.assertEqual(res["status"], "pass")

        with mock.patch.object(
            checks_web, "_client_supports_legacy_tls", return_value=True
        ), mock.patch.object(
            checks_web, "_legacy_tls_context", return_value=fake_ctx
        ), mock.patch.object(
            checks_web.socket, "create_connection", side_effect=OSError("connection refused")
        ):
            res = _check_legacy_tls("127.0.0.1", 443, 1.0)
        self.assertEqual(res["status"], "error")

        with mock.patch.object(
            checks_web, "_client_supports_legacy_tls", return_value=True
        ), mock.patch.object(
            checks_web, "_legacy_tls_context", return_value=fake_ctx
        ), mock.patch.object(
            checks_web.socket, "create_connection", return_value=mock.MagicMock()
        ):
            res = _check_legacy_tls("127.0.0.1", 443, 1.0)
        self.assertEqual(res["status"], "fail")

    def test_legacy_tls_closed_port_is_error(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        fake_ctx = mock.MagicMock()
        with mock.patch.object(
            checks_web, "_client_supports_legacy_tls", return_value=True
        ), mock.patch.object(checks_web, "_legacy_tls_context", return_value=fake_ctx):
            res = _check_legacy_tls("127.0.0.1", port, 1.0)
        self.assertEqual(res["status"], "error")

    def test_invalid_location_is_warn(self):
        parsed = urlsplit("http://192.0.2.10/")
        history = [
            {
                "url": "http://192.0.2.10/",
                "status": 301,
                "headers": [("Location", "http://[broken")],
            }
        ]
        check = _redirect_check(self.checklist, parsed, "https", "192.0.2.10", 443, history, 1.0)
        self.assertEqual(check["status"], "warn")
        self.assertIn("Location", check["evidence"])

        probe = {
            "status": 302,
            "headers": [("Location", "http://[broken")],
            "error": None,
        }
        https_parsed = urlsplit("https://192.0.2.10/")
        with mock.patch.object(checks_web, "fetch_url", return_value=probe):
            check = _redirect_check(self.checklist, https_parsed, "https", "192.0.2.10", 443, [], 1.0)
        self.assertEqual(check["status"], "warn")
        self.assertIn("Location", check["evidence"])

    def test_fetch_url_invalid_location_returns_error(self):
        step = {
            "url": "http://127.0.0.1:9/",
            "status": 302,
            "headers": [("Location", "http://[broken")],
            "body": b"",
            "tls_version": None,
            "tls_cert": None,
            "tls_verified": False,
            "tls_error": None,
            "error": None,
        }
        with mock.patch.object(checks_web, "_single_request", return_value=step):
            res = fetch_url("http://127.0.0.1:9/", timeout=1.0)
        self.assertTrue(res["error"])

    def test_fetch_url_total_deadline_against_slow_trickle(self):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def trickle():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Content-Length: 100000\r\nConnection: close\r\n\r\n"
                )
                while not stop.is_set():
                    conn.sendall(b"x")
                    time.sleep(0.05)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        try:
            with mock.patch.object(checks_web, "MAX_RESPONSE_SECONDS", 0.5):
                started = time.monotonic()
                res = fetch_url(
                    f"http://127.0.0.1:{port}/",
                    timeout=3.0,
                    max_bytes=4096,
                    follow_redirects=False,
                )
                elapsed = time.monotonic() - started
        finally:
            stop.set()
            listener.close()
            thread.join(timeout=2)
        self.assertIsNotNone(res["error"], res)
        self.assertLess(elapsed, 2.5)

    def test_engine_internal_value_error_becomes_runtime_check(self):
        with mock.patch("checker.engine.run_web_checks", side_effect=ValueError("boom")):
            result = run_audit(self.checklist, self.good_url, timeout=3.0)
        by_id = checks_by_id(result["checks"])
        self.assertIn("WEB-RUNTIME-001", by_id)
        self.assertEqual(by_id["WEB-RUNTIME-001"]["status"], "error")
        self.assertIn("ValueError", by_id["WEB-RUNTIME-001"]["evidence"])

        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "checker.engine.run_source_checks", side_effect=ValueError("boom-src")
        ):
            result = run_audit(self.checklist, self.good_url, source_dir=tmp, timeout=3.0)
        by_id = checks_by_id(result["checks"])
        self.assertIn("SRC-RUNTIME-001", by_id)
        self.assertEqual(by_id["SRC-RUNTIME-001"]["status"], "error")
        self.assertIn("ValueError", by_id["SRC-RUNTIME-001"]["evidence"])

    def test_engine_authorization_and_validation(self):
        with self.assertRaises(ValueError):
            run_audit(self.checklist, self.good_url, active_checks=True, authorized=False, timeout=3.0)
        with self.assertRaises(ValueError):
            run_audit(self.checklist, self.good_url, timeout=1.0)
        with self.assertRaises(ValueError):
            run_audit(self.checklist, self.good_url, timeout=31.0)
        with self.assertRaises(ValueError):
            run_audit(self.checklist, "ftp://example.com/", timeout=5.0)
        with self.assertRaises(ValueError):
            run_audit(self.checklist, self.good_url, source_dir=str(self._missing_dir()), timeout=3.0)
        with self.assertRaises(ValueError):
            run_audit(self.checklist, self.good_url, source_dir=r"\\server\share", timeout=3.0)

    def _missing_dir(self) -> Path:
        return Path(tempfile.gettempdir()) / "checker_definitely_missing_dir_xyz"

    def test_engine_result_shape_and_coverage(self):
        result = run_audit(
            self.checklist,
            self.good_url + "/?token=supersecrettoken",
            timeout=3.0,
            active_checks=False,
        )
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["tool"]["version"], __version__)
        self.assertEqual(result["target"]["url"], self.good_url + "/")
        self.assertNotIn("supersecrettoken", json.dumps(result["target"]))
        self.assertFalse(result["options"]["active_checks"])
        self.assertFalse(result["source"]["provided"])
        self.assertEqual(result["checklist"]["items"], 276)
        self.assertEqual(result["summary"]["total"], len(result["checks"]))
        self.assertEqual(
            result["summary"]["total"],
            sum(result["summary"][k] for k in ("pass", "fail", "warn", "manual", "error")),
        )
        coverage = result["coverage"]
        self.assertEqual(coverage["items_total"], 276)
        self.assertGreater(coverage["items_referenced"], 0)
        self.assertGreater(coverage["items_automated"], 0)
        self.assertEqual(coverage["sections_total"], 23)
        self.assertEqual(coverage["levels"]["MVP"]["items_total"], 209)
        self.assertEqual(coverage["levels"]["Growth"]["items_total"], 67)
        self.assertEqual(coverage["levels"]["unlabeled"]["items_total"], 0)
        self.assertEqual(
            sum(v["items_referenced"] for v in coverage["levels"].values()),
            coverage["items_referenced"],
        )
        self.assertEqual(result["checklist"]["levels"], {"MVP": 209, "Growth": 67, "unlabeled": 0})
        self.assertIn(1, coverage["sections_manual_only"])
        self.assertIn(13, coverage["sections_manual_only"])
        manual_ids = {c["id"] for c in result["checks"] if c["status"] == "manual"}
        self.assertIn("MANUAL-S01", manual_ids)
        self.assertIn("MANUAL-S13", manual_ids)
        seen_item_ids = set()
        for check in result["checks"]:
            self.assertIn(check["status"], ("pass", "fail", "warn", "manual", "error"))
            if check["item_id"]:
                item = self.checklist.get_item(check["item_id"])
                self.assertIsNotNone(item, check["id"])
                self.assertEqual(check["item_level"], item.level, check["id"])
                self.assertTrue(check["item_id"].startswith(f"S{check['section']}-"), check["id"])
                seen_item_ids.add(check["item_id"])
        self.assertEqual(coverage["items_referenced"], len(seen_item_ids))
        self.assertEqual(coverage["manual_items_remaining"], 276 - len(seen_item_ids))
        self.assertIn("не является сертификацией", result["disclaimer"])

    def test_engine_with_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(
                root,
                {
                    "app.py": BAD_APP_PY,
                    "static/app.js": BAD_JS,
                    "templates/page.html": BAD_TEMPLATE,
                    "deploy/nginx.conf": BAD_NGINX,
                },
            )
            result = run_audit(self.checklist, self.good_url, source_dir=str(root), timeout=3.0)
        self.assertTrue(result["source"]["provided"])
        self.assertGreater(result["source"]["files_scanned"], 0)
        self.assertNotIn(str(root), json.dumps(result, ensure_ascii=False))
        ids = checks_by_id(result["checks"])
        self.assertEqual(ids["SRC-SQL-001"]["status"], "fail")
        self.assertEqual(ids["SRC-XSS-DOM-001"]["status"], "fail")
        self.assertNotIn("a8f5f167f44f4964e6c998dee827110c", json.dumps(result, ensure_ascii=False))

    def test_engine_active_authorized(self):
        result = run_audit(
            self.checklist,
            self.good_url,
            timeout=3.0,
            active_checks=True,
            authorized=True,
        )
        self.assertTrue(result["options"]["active_checks"])
        self.assertTrue(result["options"]["authorized"])
        ids = checks_by_id(result["checks"])
        self.assertEqual(ids["WEB-SENSITIVE-PATHS-001"]["status"], "pass")
        self.assertEqual(ids["WEB-TRACE-001"]["status"], "pass")


# ===========================================================================


class TestRemediationAndAutomation(unittest.TestCase):
    def test_knowledge_bases_are_well_formed(self):
        self.assertGreater(len(remediation_mod.REMEDIATION), 30)
        for check_id, options in remediation_mod.REMEDIATION.items():
            with self.subTest(check_id=check_id):
                self.assertGreaterEqual(len(options), 1)
                for title, how in options:
                    self.assertTrue(title.strip())
                    self.assertTrue(how.strip())
        self.assertGreater(len(automation_mod.AUTOMATION), 25)
        for check_id, options in automation_mod.AUTOMATION.items():
            with self.subTest(automation_id=check_id):
                self.assertGreaterEqual(len(options), 1)
                for title, how in options:
                    self.assertTrue(title.strip())
                    self.assertTrue(how.strip())

    def test_remediation_fallback_for_unknown_id(self):
        check = {
            "id": "UNKNOWN-999",
            "status": "fail",
            "recommendation": "Сделать <что-то> & проверить",
        }
        options = remediation_mod.remediation_for(check)
        self.assertGreaterEqual(len(options), 1)
        self.assertEqual(options[0]["title"], "Выполнить рекомендацию проверки")
        self.assertEqual(options[0]["how"], "Сделать <что-то> & проверить")
        no_rec = remediation_mod.remediation_for({"id": "UNKNOWN-998", "status": "warn"})
        self.assertGreaterEqual(len(no_rec), 1)
        self.assertTrue(no_rec[0]["title"] and no_rec[0]["how"])

    def test_apply_remediation_only_for_findings(self):
        checks = [
            {"id": "WEB-HDR-CSP-001", "status": "fail"},
            {"id": "WEB-HDR-HSTS-001", "status": "warn"},
            {"id": "WEB-HDR-XCTO-001", "status": "pass"},
            {"id": "WEB-COOKIE-001", "status": "manual"},
            {"id": "WEB-RUNTIME-001", "status": "error"},
        ]
        remediation_mod.apply_remediation(checks)
        self.assertIn("remediation", checks[0])
        self.assertIn("remediation", checks[1])
        for check in checks[2:]:
            self.assertNotIn("remediation", check)
        for check in checks[:2]:
            self.assertTrue(check["remediation"])
            for option in check["remediation"]:
                self.assertEqual(set(option), {"title", "how"})
                self.assertTrue(option["title"] and option["how"])

    def test_apply_automation_only_for_manual(self):
        checks = [
            {"id": "MANUAL-S02", "status": "manual"},
            {"id": "DNS-DKIM-001", "status": "manual"},
            {"id": "UNKNOWN-777", "status": "manual"},
            {"id": "MANUAL-S01", "status": "pass"},
        ]
        automation_mod.apply_automation(checks)
        for check in checks[:3]:
            self.assertTrue(check["manual_reason"].strip())
            self.assertGreaterEqual(len(check["automation"]), 1)
            for option in check["automation"]:
                self.assertEqual(set(option), {"title", "how"})
                self.assertTrue(option["title"] and option["how"])
        self.assertNotIn("automation", checks[3])
        self.assertNotIn("manual_reason", checks[3])


class TestEngineGuidance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checklist = Checklist.load()
        cls.bad_server, cls.bad_url = start_site("bad", expose_sensitive=True)

    @classmethod
    def tearDownClass(cls):
        cls.bad_server.shutdown()
        cls.bad_server.server_close()

    def test_findings_have_remediation_and_manual_have_automation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(root, {"app.py": BAD_APP_PY, "static/app.js": BAD_JS})
            result = run_audit(self.checklist, self.bad_url, source_dir=str(root), timeout=3.0)
        findings = [c for c in result["checks"] if c["status"] in ("fail", "warn")]
        manual = [c for c in result["checks"] if c["status"] == "manual"]
        self.assertTrue(findings)
        self.assertTrue(manual)
        for check in findings:
            with self.subTest(check_id=check["id"]):
                self.assertTrue(check.get("remediation"))
                for option in check["remediation"]:
                    self.assertTrue(option["title"])
                    self.assertTrue(option["how"])
        for check in manual:
            with self.subTest(manual_id=check["id"]):
                self.assertTrue(check.get("manual_reason"))
                self.assertTrue(check.get("automation"))
        for check in result["checks"]:
            if check["status"] not in ("fail", "warn"):
                self.assertNotIn("remediation", check)
            if check["status"] != "manual":
                self.assertNotIn("automation", check)
                self.assertNotIn("manual_reason", check)

        md = build_markdown(result, report_id="20261231-000000-abcdef12")
        self.assertIn("**Варианты исправления:**", md)
        self.assertIn("**Почему вручную:**", md)
        self.assertIn("**Как автоматизировать:**", md)
        payload = json.loads(build_json(result))
        for check in payload["checks"]:
            if check["status"] in ("fail", "warn"):
                self.assertIn("remediation", check)
            if check["status"] == "manual":
                self.assertIn("manual_reason", check)
                self.assertIn("automation", check)

    def test_empty_source_dir_manual_checks_have_automation(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_audit(self.checklist, self.bad_url, source_dir=tmp, timeout=3.0)
        manual = [c for c in result["checks"] if c["status"] == "manual"]
        src_manual = [c for c in manual if c["id"].startswith("SRC-")]
        self.assertTrue(src_manual)
        for check in src_manual:
            with self.subTest(check_id=check["id"]):
                self.assertTrue(check.get("manual_reason"))
                self.assertTrue(check.get("automation"))
        manual_sections = [c for c in manual if c["id"].startswith("MANUAL-S")]
        self.assertTrue(manual_sections)
        for check in manual_sections:
            with self.subTest(section_check=check["id"]):
                self.assertTrue(check.get("manual_reason"))
                self.assertTrue(check.get("automation"))


# ===========================================================================


class TestReport(unittest.TestCase):
    def _sample(self):
        return {
            "schema_version": 1,
            "tool": {"name": "checker", "version": "1.0.0"},
            "created_at": "2026-12-31T10:00:00Z",
            "duration_ms": 1234,
            "target": {"url": "https://example.com/", "host": "example.com", "active_checks": False, "authorized": False},
            "source": {"provided": False},
            "options": {"timeout_seconds": 8.0, "active_checks": False, "authorized": False, "source_provided": False},
            "checklist": {"version": "1.2.0", "sections": 23, "items": 276},
            "summary": {
                "total": 4, "pass": 1, "fail": 1, "warn": 0, "manual": 1, "error": 1,
                "pass_rate_pct": 0.0, "pass_rate_all_pct": 50.0, "by_severity": {"high": 1},
                "by_level": {
                    "MVP": {"total": 1, "pass": 0, "fail": 1, "warn": 0, "manual": 0, "error": 0, "pass_rate_pct": 0.0},
                    "Growth": {"total": 1, "pass": 1, "fail": 0, "warn": 0, "manual": 0, "error": 0, "pass_rate_pct": 100.0},
                    "unlabeled": {"total": 2, "pass": 0, "fail": 0, "warn": 0, "manual": 1, "error": 1, "pass_rate_pct": None},
                },
            },
            "coverage": {
                "items_total": 276, "items_referenced": 3, "items_automated": 2, "items_covered_pct": 1.2,
                "manual_items_remaining": 273, "sections_total": 23,
                "sections_with_automated_results": [5, 11], "sections_automated_count": 2,
                "sections_manual_only": [1, 2], "sections_manual_only_count": 2,
                "levels": {
                    "MVP": {"items_total": 209, "items_referenced": 2, "items_automated": 1, "manual_items_remaining": 207, "items_covered_pct": 1.0},
                    "Growth": {"items_total": 67, "items_referenced": 1, "items_automated": 1, "manual_items_remaining": 66, "items_covered_pct": 1.5},
                    "unlabeled": {"items_total": 0, "items_referenced": 0, "items_automated": 0, "manual_items_remaining": 0, "items_covered_pct": 0.0},
                },
            },
            "disclaimer": "Не является сертификацией.",
            "checks": [
                {
                    "id": "WEB-X-001", "section": 5, "section_title": "XSS <headers>", "item_id": "S5-I03",
                    "item_text": "CSP | unsafe-inline\nline2", "item_level": "MVP",
                    "title": "CSP <script>alert(1)</script> | test",
                    "status": "fail", "severity": "high", "automated": True,
                    "evidence": "Заголовок <img src=x onerror=alert(1)>\n## Fake heading | pipe",
                    "recommendation": "Включить CSP & проверить", "reference": "CHECKLIST.md",
                    "remediation": [
                        {"title": "Вариант <b>1</b> & проверить", "how": "Сделать <img src=x onerror=alert(1)>\n## Fake"},
                        {"title": "Вариант 2", "how": "Простое действие"},
                    ],
                },
                {
                    "id": "WEB-Y-001", "section": 11, "section_title": "Веб-сервер", "item_id": "S11-I01",
                    "item_text": "HTTPS", "item_level": "Growth", "title": "HTTPS pass", "status": "pass", "severity": "high",
                    "automated": True, "evidence": "ok | fine", "recommendation": "", "reference": "",
                },
                {
                    "id": "MANUAL-S01", "section": 1, "section_title": "Модель угроз", "item_id": None,
                    "item_text": None, "title": "Ручная проверка", "status": "manual", "severity": "info",
                    "automated": True, "evidence": "вручную", "recommendation": "проверить", "reference": "",
                    "manual_reason": "Нужны <данные> и доступ",
                    "automation": [
                        {"title": "Тест <x>", "how": "Запускать pytest & CI\n## Fake"},
                    ],
                },
                {
                    "id": "WEB-ERR-001", "section": 11, "section_title": "Веб-сервер", "item_id": None,
                    "item_text": None, "title": "Ошибка", "status": "error", "severity": "high",
                    "automated": True, "evidence": "timeout", "recommendation": "", "reference": "",
                },
            ],
        }

    def test_markdown_escapes_and_structure(self):
        md = build_markdown(self._sample(), report_id="20261231-100000-abcdef12")
        self.assertIn("# Отчёт о проверке безопасности сайта", md)
        self.assertIn("20261231-100000-abcdef12", md)
        self.assertIn("## Покрытие чек-листа", md)
        self.assertIn("## Замечания и предупреждения", md)
        self.assertIn("## Ошибки выполнения проверок", md)
        self.assertIn("## Требуют ручной проверки", md)
        self.assertIn("## Пройденные проверки", md)
        self.assertNotIn("<script>", md)
        self.assertNotIn("<img src=x", md)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", md)
        self.assertNotIn("\n## Fake heading", md)
        self.assertIn("\\|", md)
        self.assertIn("XSS &lt;headers&gt;", md)
        self.assertIn("Включить CSP &amp; проверить", md)
        self.assertIn("CSP | unsafe-inline line2", md)
        self.assertIn("`[MVP]` S5-I03 — CSP | unsafe-inline line2", md)
        self.assertIn("без `[Growth]`", md)
        self.assertIn("По уровням: `[MVP]` — проверок 1", md)
        self.assertIn("`[Growth]` — сопоставлено 1 из 67", md)
        self.assertIn("| Всего проверок | 4 |", md)
        self.assertIn("**Варианты исправления:**", md)
        self.assertIn("1. **Вариант &lt;b&gt;1&lt;/b&gt; &amp; проверить.**", md)
        self.assertIn("2. **Вариант 2.** Простое действие", md)
        self.assertIn("**Почему вручную:** Нужны &lt;данные&gt; и доступ", md)
        self.assertIn("**Как автоматизировать:**", md)
        self.assertIn("1. **Тест &lt;x&gt;.** Запускать pytest &amp; CI ## Fake", md)
        self.assertNotIn("<b>", md)
        self.assertNotIn("<данные>", md)

    def test_markdown_empty_sections(self):
        sample = self._sample()
        sample["checks"] = []
        sample["summary"] = {"total": 0, "pass": 0, "fail": 0, "warn": 0, "manual": 0, "error": 0, "by_severity": {}}
        md = build_markdown(sample)
        self.assertIn("Замечаний и предупреждений по автоматическим проверкам нет.", md)
        self.assertIn("Ошибок выполнения проверок нет.", md)
        self.assertIn("Пройденных автоматических проверок нет.", md)

    def test_markdown_escapes_links_and_emphasis(self):
        sample = self._sample()
        sample["checks"][0]["evidence"] = (
            "[click](https://evil.example) *bold* _it_ `code` a\\b"
        )
        md = build_markdown(sample, report_id="20261231-100000-abcdef12")
        self.assertIn("\\[click\\](https://evil.example)", md)
        self.assertIn("\\*bold\\*", md)
        self.assertIn("\\_it\\_", md)
        self.assertIn("\\`code\\`", md)
        self.assertIn("a\\\\b", md)
        self.assertNotIn("[click](", md)

    def test_markdown_walk_truncated_notice(self):
        sample = self._sample()
        sample["options"]["source_provided"] = True
        sample["source"] = {
            "provided": True,
            "files_scanned": 1,
            "files_total": 1,
            "bytes_scanned": 10,
            "walk_truncated": True,
        }
        md = build_markdown(sample)
        self.assertIn("достигнут лимит файлов", md)
        sample["source"]["walk_truncated"] = False
        self.assertNotIn("достигнут лимит файлов", build_markdown(sample))

    def test_json_report(self):
        payload = json.loads(build_json(self._sample(), report_id="rid-123"))
        self.assertEqual(payload["report_id"], "rid-123")
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(len(payload["checks"]), 4)
        self.assertEqual(payload["checks"][0]["remediation"][0]["title"], "Вариант <b>1</b> & проверить")
        self.assertEqual(payload["checks"][2]["manual_reason"], "Нужны <данные> и доступ")
        self.assertTrue(payload["checks"][2]["automation"])


# ===========================================================================


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = AuditStore(Path(self.tmp.name) / "data" / "audits.sqlite3")

    def test_lifecycle(self):
        audit_id = new_audit_id()
        self.assertRegex(audit_id, r"^[0-9a-z-]{8,40}$")
        self.store.create_audit(
            audit_id, target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0
        )
        meta = self.store.get_audit(audit_id)
        self.assertEqual(meta["status"], "queued")
        self.assertIsNone(meta["result"])
        self.store.set_progress(audit_id, 42, "Идёт проверка")
        meta = self.store.get_audit(audit_id)
        self.assertEqual(meta["status"], "running")
        self.assertEqual(meta["progress"], 42)
        result = {"summary": {"total": 1, "fail": 0}, "coverage": {"items_total": 276}, "duration_ms": 12}
        self.store.complete(audit_id, result)
        meta = self.store.get_audit(audit_id)
        self.assertEqual(meta["status"], "done")
        self.assertEqual(meta["progress"], 100)
        self.assertEqual(meta["result"]["duration_ms"], 12)
        self.assertEqual(meta["summary"]["total"], 1)
        listing = self.store.list_audits()
        self.assertEqual(len(listing), 1)
        self.assertNotIn("result", listing[0])
        self.assertIsNone(self.store.get_audit("../etc/passwd"))
        self.assertIsNone(self.store.get_audit("nonexistent-id"))
        self.assertEqual(self.store.list_audits(limit=1), listing[:1])

    def test_fail_and_mark_stale(self):
        first = new_audit_id()
        self.store.create_audit(first, target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0)
        self.store.fail(first, "тестовая ошибка")
        self.assertEqual(self.store.get_audit(first)["status"], "error")
        self.assertIn("тестовая", self.store.get_audit(first)["error"])

        second = new_audit_id()
        self.store.create_audit(second, target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0)
        self.store.set_progress(second, 10, "работает")
        stale = self.store.mark_stale()
        self.assertGreaterEqual(stale, 1)
        meta = self.store.get_audit(second)
        self.assertEqual(meta["status"], "error")
        self.assertIn("перезапуском", meta["error"])

    def test_invalid_id_rejected(self):
        with self.assertRaises(ValueError):
            self.store.create_audit("BAD ID!", target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0)
        with self.assertRaises(ValueError):
            self.store.create_audit("abcdefgh\n", target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0)
        self.assertIsNone(self.store.get_audit("abcdefgh\n"))


# ===========================================================================


class TestWebApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good_server, cls.good_url = start_site("good")

    @classmethod
    def tearDownClass(cls):
        cls.good_server.shutdown()
        cls.good_server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = AuditStore(Path(self.tmp.name) / "audits.sqlite3")
        self.checklist = Checklist.load()
        self.app = create_app(store=self.store, testing=True, sync_jobs=True, checklist=self.checklist)
        self.client = self.app.test_client()

    def _headers(self, **overrides):
        headers = {
            "X-Requested-With": "saas-checker",
            "Origin": "http://localhost",
            "Content-Type": "application/json",
        }
        headers.update(overrides)
        return headers

    def _post_audit(self, payload, **header_overrides):
        return self.client.post("/api/audits", json=payload, headers=self._headers(**header_overrides))

    # ------------------------------------------------------------ basics

    def test_pages_and_security_headers(self):
        for path in ("/", "/healthz", "/api/meta"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                csp = response.headers.get("Content-Security-Policy", "")
                self.assertIn("default-src 'none'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertNotIn("unsafe-inline", csp)
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(response.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
                self.assertEqual(response.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                self.assertIsNotNone(response.headers.get("Permissions-Policy"))
                self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

        index_html = self.client.get("/").get_data(as_text=True)
        self.assertIn("audit-form", index_html)
        self.assertNotIn("<script>", index_html.replace('<script src="/static/app.js" defer></script>', ""))
        meta = self.client.get("/api/meta").get_json()
        self.assertEqual(meta["tool"]["version"], __version__)
        self.assertEqual(meta["checklist"]["items"], 276)
        self.assertEqual(meta["checklist"]["sections"], 23)
        self.assertEqual(meta["checklist"]["levels"], {"MVP": 209, "Growth": 67, "unlabeled": 0})
        self.assertEqual(meta["limits"]["timeout_min"], 3.0)
        self.assertEqual(meta["limits"]["timeout_max"], 30.0)
        self.assertEqual(self.client.get("/healthz").get_json()["status"], "ok")

    def test_host_allowlist(self):
        self.assertEqual(self.client.get("/", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(self.client.get("/api/meta", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(self.client.get("/", headers={"Host": "127.0.0.1:8765"}).status_code, 200)
        self.assertEqual(self.client.get("/", headers={"Host": "localhost:8765"}).status_code, 200)

    def test_404_and_405(self):
        response = self.client.get("/api/audits/nope-nope-nope")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.get_json())
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")

        response = self.client.get("/api/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIsInstance(response.get_json(), dict)

        response = self.client.get("/audits/does-not-exist")
        self.assertEqual(response.status_code, 404)

        response = self.client.post("/api/meta", json={}, headers=self._headers())
        self.assertEqual(response.status_code, 405)
        self.assertIn("error", response.get_json())

        response = self.client.get("/audits/..%2Fetc")
        self.assertIn(response.status_code, (404, 400))

    # ------------------------------------------------------------- CSRF

    def test_post_requires_csrf_headers(self):
        payload = {"url": self.good_url, "timeout": 3}
        # без X-Requested-With
        response = self.client.post(
            "/api/audits", json=payload, headers={"Origin": "http://localhost", "Content-Type": "application/json"}
        )
        self.assertEqual(response.status_code, 403)
        # неверный Content-Type
        response = self.client.post(
            "/api/audits",
            data=json.dumps(payload),
            headers={"X-Requested-With": "saas-checker", "Origin": "http://localhost", "Content-Type": "text/plain"},
        )
        self.assertEqual(response.status_code, 415)
        # без Origin/Referer
        response = self.client.post(
            "/api/audits",
            json=payload,
            headers={"X-Requested-With": "saas-checker", "Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 403)
        # чужой Origin
        response = self._post_audit(payload, Origin="https://evil.example")
        self.assertEqual(response.status_code, 403)
        # некорректный Origin с нечисловым портом не должен давать 500
        response = self._post_audit(payload, Origin="http://localhost:notaport")
        self.assertEqual(response.status_code, 403)
        # чужой Referer
        response = self.client.post(
            "/api/audits",
            json=payload,
            headers={
                "X-Requested-With": "saas-checker",
                "Referer": "https://evil.example/page",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.store.list_audits(), [])

    def test_post_accepts_referer_instead_of_origin(self):
        response = self.client.post(
            "/api/audits",
            json={"url": self.good_url, "timeout": 3},
            headers={
                "X-Requested-With": "saas-checker",
                "Referer": "http://localhost/",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        self.assertEqual(response.get_json()["status"], "done")

    # --------------------------------------------------------- validation

    def test_post_validation_errors(self):
        valid = {"url": self.good_url, "timeout": 3}
        cases = [
            ({"url": self.good_url, "unknown": 1}, 400),
            ({"url": self.good_url, "timeout": "5"}, 400),
            ({"url": self.good_url, "timeout": True}, 400),
            ({"url": self.good_url, "timeout": 2}, 400),
            ({"url": self.good_url, "timeout": 31}, 400),
            ({"url": self.good_url, "active": "yes"}, 400),
            ({"url": self.good_url, "active": True, "authorized": False}, 400),
            ({"url": self.good_url, "active": True}, 400),
            ({"url": self.good_url, "source_dir": 123}, 400),
            ({"url": self.good_url, "source_dir": str(Path(self.tmp.name) / "missing")}, 400),
            ({"url": self.good_url, "source_dir": r"\\server\share"}, 400),
            ({"url": self.good_url, "source_dir": "//server/share"}, 400),
            ({"url": "ftp://example.com/"}, 400),
            ({"url": "http://169.254.169.254/"}, 400),
            ({"url": "http://user:pass@example.com/"}, 400),
            ({"url": ""}, 400),
            ({"timeout": 3}, 400),
            ({"url": "x" * 3000}, 400),
        ]
        for payload, status in cases:
            with self.subTest(payload=payload):
                response = self._post_audit(payload)
                self.assertEqual(response.status_code, status, response.get_data(as_text=True))
                self.assertIn("error", response.get_json())
        # не объект JSON
        response = self.client.post("/api/audits", json=["a"], headers=self._headers())
        self.assertEqual(response.status_code, 400)
        # битый JSON
        response = self.client.post(
            "/api/audits", data="{not json", headers=self._headers()
        )
        self.assertEqual(response.status_code, 400)
        # слишком большое тело
        big = json.dumps({"url": self.good_url, "pad": "a" * 70000})
        response = self.client.post("/api/audits", data=big, headers=self._headers())
        self.assertEqual(response.status_code, 413)
        self.assertIn("error", response.get_json())
        self.assertEqual(self.store.list_audits(), [])

    # ------------------------------------------------------------- audit

    def test_sync_audit_end_to_end(self):
        response = self._post_audit({"url": self.good_url, "timeout": 3})
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        created = response.get_json()
        audit_id = created["id"]
        self.assertEqual(created["status"], "done")
        self.assertEqual(created["location"], f"/audits/{audit_id}")

        page = self.client.get(f"/audits/{audit_id}")
        self.assertEqual(page.status_code, 200)
        page_html = page.get_data(as_text=True)
        self.assertIn(f'data-audit-id="{audit_id}"', page_html)

        meta = self.client.get(f"/api/audits/{audit_id}").get_json()
        self.assertEqual(meta["status"], "done")
        self.assertEqual(meta["progress"], 100)
        self.assertEqual(meta["target_url"], self.good_url + "/")
        self.assertIsNotNone(meta["result"])
        self.assertFalse(meta["result"]["options"]["active_checks"])
        self.assertIn("checks", meta["result"])
        self.assertNotIn("source_dir", meta)

        listed = self.client.get("/api/audits").get_json()
        self.assertEqual(len(listed["audits"]), 1)
        self.assertEqual(listed["audits"][0]["id"], audit_id)
        self.assertEqual(self.client.get("/api/audits?limit=0").status_code, 400)
        self.assertEqual(self.client.get("/api/audits?limit=abc").status_code, 400)

        md = self.client.get(f"/api/audits/{audit_id}/report.md")
        self.assertEqual(md.status_code, 200)
        self.assertTrue(md.headers["Content-Type"].startswith("text/markdown"))
        self.assertIn("attachment", md.headers.get("Content-Disposition", ""))
        md_text = md.get_data(as_text=True)
        self.assertIn("# Отчёт о проверке безопасности сайта", md_text)
        self.assertIn(audit_id, md_text)
        self.assertIn("Покрытие чек-листа", md_text)
        self.assertEqual(md.headers.get("X-Content-Type-Options"), "nosniff")

        js = self.client.get(f"/api/audits/{audit_id}/report.json")
        self.assertEqual(js.status_code, 200)
        self.assertTrue(js.headers["Content-Type"].startswith("application/json"))
        payload = json.loads(js.get_data(as_text=True))
        self.assertEqual(payload["report_id"], audit_id)
        self.assertEqual(payload["schema_version"], 1)
        result_checks = meta["result"]["checks"]
        findings = [c for c in result_checks if c["status"] in ("fail", "warn")]
        manual = [c for c in result_checks if c["status"] == "manual"]
        self.assertTrue(findings)
        self.assertTrue(manual)
        self.assertTrue(all(c.get("remediation") for c in findings))
        self.assertTrue(all(c.get("manual_reason") and c.get("automation") for c in manual))
        self.assertIn("**Варианты исправления:**", md_text)
        self.assertIn("**Почему вручную:**", md_text)
        self.assertIn("**Как автоматизировать:**", md_text)

    def test_active_requires_authorization(self):
        response = self._post_audit({"url": self.good_url, "active": True, "authorized": False, "timeout": 3})
        self.assertEqual(response.status_code, 400)
        response = self._post_audit({"url": self.good_url, "active": True, "authorized": True, "timeout": 3})
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        audit_id = response.get_json()["id"]
        meta = self.client.get(f"/api/audits/{audit_id}").get_json()
        self.assertTrue(meta["result"]["options"]["active_checks"])
        ids = checks_by_id(meta["result"]["checks"])
        self.assertEqual(ids["WEB-SENSITIVE-PATHS-001"]["status"], "pass")

    def test_report_not_ready_returns_409(self):
        audit_id = new_audit_id()
        self.store.create_audit(
            audit_id, target_url="https://example.com/", source_provided=False, active=False, authorized=False, timeout=8.0
        )
        response = self.client.get(f"/api/audits/{audit_id}/report.md")
        self.assertEqual(response.status_code, 409)
        self.assertIn("error", response.get_json())
        self.assertEqual(self.client.get(f"/api/audits/{audit_id}/report.json").status_code, 409)
        self.assertEqual(self.client.get("/api/audits/unknown-id/report.md").status_code, 404)

        self.store.complete(audit_id, {"summary": {}, "coverage": {}, "checks": []})
        self.assertEqual(self.client.get("/api/audits/unknown-id/report.json").status_code, 404)
        self.assertEqual(self.client.get(f"/api/audits/{audit_id}/report.md").status_code, 200)

    def test_limiter_returns_429(self):
        limiter = self.app.extensions["checker_limiter"]
        for _ in range(MAX_PENDING_JOBS):
            self.assertTrue(limiter.acquire(blocking=False))
        try:
            response = self._post_audit({"url": self.good_url, "timeout": 3})
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers.get("Retry-After"), "10")
            self.assertIn("error", response.get_json())
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        finally:
            for _ in range(MAX_PENDING_JOBS):
                limiter.release()
        self.assertEqual(self.client.get("/api/audits").status_code, 200)

    def test_cache_control_and_error_headers(self):
        response = self.client.get("/api/audits/does-not-exist-id")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertEqual(response.headers.get("Content-Security-Policy", "").count("default-src 'none'"), 1)

    def test_async_job_polls_to_done(self):
        async_store = AuditStore(Path(self.tmp.name) / "async" / "audits.sqlite3")
        async_app = create_app(store=async_store, testing=True, sync_jobs=False, checklist=self.checklist)
        executor = async_app.extensions["checker_executor"]
        client = async_app.test_client()
        try:
            response = client.post(
                "/api/audits",
                json={"url": self.good_url, "timeout": 3},
                headers=self._headers(),
            )
            self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
            created = response.get_json()
            self.assertIn(created["status"], ("queued", "running", "done"))
            audit_id = created["id"]
            deadline = time.monotonic() + 15
            meta = None
            while time.monotonic() < deadline:
                meta = client.get(f"/api/audits/{audit_id}").get_json()
                if meta["status"] in ("done", "error"):
                    break
                time.sleep(0.05)
            self.assertIsNotNone(meta)
            self.assertEqual(meta["status"], "done", meta.get("error"))
            self.assertEqual(meta["result"]["target"]["url"], self.good_url + "/")
        finally:
            if executor is not None:
                executor.shutdown(wait=True)


# ===========================================================================


class TestCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good_server, cls.good_url = start_site("good")
        cls.env = {**os.environ, "PYTHONIOENCODING": "utf-8"}

    @classmethod
    def tearDownClass(cls):
        cls.good_server.shutdown()
        cls.good_server.server_close()

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "checker", *args],
            cwd=str(REPO_ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )

    def test_checklist_command(self):
        result = self._run("checklist", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["summary"]["version"], "1.2.0")
        self.assertEqual(data["summary"]["levels"], {"MVP": 209, "Growth": 67, "unlabeled": 0})
        self.assertEqual(len(data["sections"]), 23)
        self.assertEqual(sum(s["levels"]["Growth"] for s in data["sections"]), 67)
        result = self._run("checklist")
        self.assertEqual(result.returncode, 0)
        self.assertIn("SaaS Web Security Checklist v1.2.0", result.stdout)
        self.assertIn("MVP: 209, Growth: 67", result.stdout)

    def test_active_without_authorization_rejected(self):
        result = self._run("audit", "--url", self.good_url, "--active", "--no-save")
        self.assertEqual(result.returncode, 2)
        self.assertIn("authorized", result.stderr)

    def test_invalid_url_rejected(self):
        result = self._run("audit", "--url", "ftp://example.com/", "--no-save")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Ошибка", result.stderr)

    def test_audit_json_stdout_no_save(self):
        result = self._run("audit", "--url", self.good_url, "--format", "json", "--no-save", "--timeout", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["target"]["url"], self.good_url + "/")
        self.assertFalse(data["options"]["active_checks"])
        self.assertNotIn("report_id", data)

    def test_audit_out_file_and_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_file = root / "reports" / "report.md"
            data_dir = root / "data"
            result = self._run(
                "audit", "--url", self.good_url, "--format", "md", "--out", str(out_file),
                "--data-dir", str(data_dir), "--timeout", "3",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(out_file.exists())
            text = out_file.read_text(encoding="utf-8")
            self.assertIn("# Отчёт о проверке безопасности сайта", text)
            self.assertIn("Идентификатор отчёта", text)
            store = AuditStore(data_dir / "audits.sqlite3")
            audits = store.list_audits()
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]["status"], "done")
            self.assertIn(audits[0]["id"], text)

    def test_serve_refuses_non_loopback(self):
        result = self._run("serve", "--host", "0.0.0.0", "--port", "8765", "--data-dir", str(Path(tempfile.gettempdir()) / "checker_cli_test_data"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("--allow-non-loopback", result.stderr)


if __name__ == "__main__":
    unittest.main()
