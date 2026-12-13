"""Comprehensive deployment & security hardening verification suite.

Covers:
- Static & path-traversal isolation (including URL-encoded and /static/.. probes)
- Directory listing / backup / source-map / disallowed fixture hygiene
- Replay dataset allowlisting & path-traversal rejection
- Exhaustive Flask route classification & auth/CSRF enforcement guard
- Session rotation, failure lockout, ProxyFix IP/HTTPS handling, and same-origin CORS
- Strict HTTP security headers (CSP without unsafe-inline scripts, HSTS, Cache-Control)
- Request size cap (413), JSON content-type enforcement (415), generic error JSON, and log redaction
- .dockerignore coverage and CG_DEMO_MODE=1 startup safety invariants
"""

from pathlib import Path
import logging
import re

import pytest
from app import app as flask_app
from backend.aws_guard import validate_demo_mode_invariants
from backend.security import (
    AUTH_HEADER,
    CSRF_HEADER,
    SESSION_COOKIE_NAME,
    get_active_api_key,
    install_log_redaction_filter,
    login_rate_limiter,
    SensitiveDataLogFilter,
    session_store,
)


EXPECTED_ROUTE_ACCESS_POLICY = {
    ("/", ("GET",)): "public",
    ("/favicon.ico", ("GET",)): "public",
    ("/healthz", ("GET",)): "public",
    ("/static/<path:filename>", ("GET",)): "public",
    ("/api/auth/session", ("GET",)): "public",
    ("/api/auth/login", ("POST",)): "public",
    ("/api/auth/logout", ("POST",)): "public",
    ("/api/alerts", ("GET",)): "demo-allowed",
    ("/api/alerts/<alert_id>", ("GET",)): "demo-allowed",
    ("/api/alerts/stats", ("GET",)): "demo-allowed",
    ("/api/architecture", ("GET",)): "demo-allowed",
    ("/api/audit", ("GET",)): "demo-allowed",
    ("/api/cost/demo-scenario", ("GET",)): "demo-allowed",
    ("/api/cost/overview", ("GET",)): "demo-allowed",
    ("/api/cost/pricing", ("GET",)): "demo-allowed",
    ("/api/cost/reports", ("GET",)): "demo-allowed",
    ("/api/cost/reports/<report_id>", ("GET",)): "demo-allowed",
    ("/api/datasets", ("GET",)): "demo-allowed",
    ("/api/demo", ("GET",)): "demo-allowed",
    ("/api/events", ("GET",)): "demo-allowed",
    ("/api/finding/<k>", ("GET",)): "demo-allowed",
    ("/api/graph", ("GET",)): "demo-allowed",
    ("/api/graph/all-paths", ("GET",)): "demo-allowed",
    ("/api/graph/blast-radius/<path:target_id>", ("GET",)): "demo-allowed",
    ("/api/graph/paths/<path:principal_id>", ("GET",)): "demo-allowed",
    ("/api/graph/stats", ("GET",)): "demo-allowed",
    ("/api/incidents", ("GET",)): "demo-allowed",
    ("/api/incidents/<incident_id>", ("GET",)): "demo-allowed",
    ("/api/metrics", ("GET",)): "demo-allowed",
    ("/api/ml", ("GET",)): "demo-allowed",
    ("/api/remediations", ("GET",)): "demo-allowed",
    ("/api/remediations/<rem_id>", ("GET",)): "demo-allowed",
    ("/api/remediations/stats", ("GET",)): "demo-allowed",
    ("/api/replay/datasets", ("GET",)): "demo-allowed",
    ("/api/rules", ("GET",)): "demo-allowed",
    ("/api/scenarios", ("GET",)): "demo-allowed",
    ("/api/scenarios/<scenario_id>", ("GET",)): "demo-allowed",
    ("/api/scenarios/runs/<run_id>", ("GET",)): "demo-allowed",
    ("/api/state", ("GET",)): "demo-allowed",
    ("/api/alerts/<alert_id>/action", ("POST",)): "admin-only",
    ("/api/alerts/<alert_id>/escalate", ("POST",)): "admin-only",
    ("/api/attack/<k>", ("POST",)): "admin-only",
    ("/api/cost/demo-scenario/load", ("POST",)): "admin-only",
    ("/api/cost/demo-scenario/reset", ("POST",)): "admin-only",
    ("/api/cost/findings/<finding_id>/remediate", ("POST",)): "admin-only",
    ("/api/cost/reports/generate", ("POST",)): "admin-only",
    ("/api/decide/<k>/<d>", ("POST",)): "admin-only",
    ("/api/incidents", ("POST",)): "admin-only",
    ("/api/incidents/<incident_id>/action", ("POST",)): "admin-only",
    ("/api/remediations/<rem_id>/apply", ("POST",)): "admin-only",
    ("/api/remediations/<rem_id>/approve", ("POST",)): "admin-only",
    ("/api/remediations/<rem_id>/rollback", ("POST",)): "admin-only",
    ("/api/remediations/<rem_id>/verify", ("POST",)): "admin-only",
    ("/api/replay/<dataset_id>", ("POST",)): "admin-only",
    ("/api/rollback/<k>", ("POST",)): "admin-only",
    ("/api/scenarios/<scenario_id>/launch", ("POST",)): "admin-only",
    ("/api/scenarios/custom", ("POST",)): "admin-only",
    ("/api/scenarios/runs/<run_id>/analyze", ("POST",)): "admin-only",
    ("/api/scenarios/runs/<run_id>/remediate", ("POST",)): "admin-only",
    ("/api/scenarios/runs/<run_id>/reset", ("POST",)): "admin-only",
    ("/api/scenarios/runs/<run_id>/verify", ("POST",)): "admin-only",
    ("/api/scenarios/validate-policy", ("POST",)): "admin-only",
}


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    session_store.clear()
    login_rate_limiter.clear()
    with flask_app.test_client() as c:
        yield c
    session_store.clear()
    login_rate_limiter.clear()


def test_static_and_sensitive_paths_blocked(client):
    """Requests for source files, configs, secrets, DBs, and path traversals never expose files."""
    assert Path(flask_app.static_folder).name == "static"

    blocked_paths = [
        "/app.py",
        "/backend/security.py",
        "/.env",
        "/.git/config",
        "/.cg_key",
        "/requirements.txt",
        "/models/baseline_v2.joblib",
        "/cg_audit.db",
        "/docs/private/CODEBASE_EXPLANATION.md",
        "/../app.py",
        "/%2e%2e/app.py",
        "/static/../app.py",
        "/static/%2e%2e/app.py",
        "/static/..%2fapp.py",
        "/static/.env",
        "/static/.git/config",
        "/static/",
    ]
    for path in blocked_paths:
        resp = client.get(path)
        assert resp.status_code in {403, 404}, f"Unexpected status {resp.status_code} for {path}"
        assert b"def run_server" not in resp.data
        assert b"RE_VALID_KEY_FORMAT" not in resp.data
        assert b"Flask==" not in resp.data


def test_no_backup_swap_sourcemap_or_inline_scripts_in_static():
    """Verify static/ has no editor backups/maps and index.html uses no inline JS."""
    static_dir = Path("static")
    for p in static_dir.rglob("*"):
        if p.is_file():
            assert not p.name.endswith((".bak", ".swp", ".swo", ".tmp"))
            assert p.name != ".DS_Store"
            assert not p.name.endswith(".map")

    html = (static_dir / "index.html").read_text(encoding="utf-8")
    inline_scripts = [
        s for s in re.findall(r"<script[^>]*>", html, flags=re.IGNORECASE) if "src=" not in s.lower()
    ]
    assert inline_scripts == []
    assert not re.search(r"<[^>]*\bonclick\s*=", html, flags=re.IGNORECASE)

    views_js = (static_dir / "views.js").read_text(encoding="utf-8")
    assert not re.search(r"<[^>]*\bonclick\s*=", views_js, flags=re.IGNORECASE)
    app_js = (static_dir / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"<[^>]*\bonclick\s*=", app_js, flags=re.IGNORECASE)


def test_replay_endpoint_allowlist_and_traversal_blocked(client):
    """Replay endpoint rejects unknown datasets and path-traversal attempts."""
    hdrs = {AUTH_HEADER: get_active_api_key()}
    for bad in [
        "..%2f..%2fapp.py",
        "../requirements.txt",
        "datasets/raw/new/splunk_security_scanner",
        "unknown_id",
    ]:
        resp = client.post(f"/api/replay/{bad}", headers=hdrs)
        assert resp.status_code == 404
        assert resp.get_json()["ok"] is False


def test_all_registered_routes_classified_and_protected(client):
    """Every Flask route must be explicitly classified and every admin route must enforce auth+CSRF."""
    discovered = {}
    for rule in flask_app.url_map.iter_rules():
        methods = tuple(sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS")))
        discovered[(rule.rule, methods)] = rule.endpoint

    assert set(discovered.keys()) == set(EXPECTED_ROUTE_ACCESS_POLICY.keys()), (
        f"Unclassified or mismatched routes: "
        f"extra={set(discovered.keys()) - set(EXPECTED_ROUTE_ACCESS_POLICY.keys())}, "
        f"missing={set(EXPECTED_ROUTE_ACCESS_POLICY.keys()) - set(discovered.keys())}"
    )

    for (rule_str, methods), role in EXPECTED_ROUTE_ACCESS_POLICY.items():
        if role == "admin-only":
            endpoint = discovered[(rule_str, methods)]
            vf = flask_app.view_functions[endpoint]
            assert getattr(vf, "__wrapped__", None) is not None, (
                f"Admin route {rule_str} {methods} is missing @require_auth!"
            )
            concrete_path = (
                rule_str.replace("<path:target_id>", "test-id")
                .replace("<path:principal_id>", "test-id")
                .replace("<alert_id>", "ALT-9999")
                .replace("<incident_id>", "INC-9999")
                .replace("<rem_id>", "REM-9999")
                .replace("<scenario_id>", "privesc-excessive-iam")
                .replace("<run_id>", "run-9999")
                .replace("<dataset_id>", "splunk_bedrock")
                .replace("<finding_id>", "cost-9999")
                .replace("<k>", "s3")
                .replace("<d>", "ok")
            )
            unauth = client.post(concrete_path)
            assert unauth.status_code == 401, f"Expected 401 for unauth {concrete_path}, got {unauth.status_code}"


def test_session_rotation_and_lockout_and_cors(client):
    """Login rotates session IDs, enforces failure lockout, and omits wildcard CORS."""
    key = get_active_api_key()
    r1 = client.post("/api/auth/login", json={"key": key})
    assert r1.status_code == 200
    cookie_1 = r1.headers.get("Set-Cookie", "")
    sid_1 = cookie_1.split(f"{SESSION_COOKIE_NAME}=", 1)[1].split(";", 1)[0]
    assert session_store.get_session(sid_1) is not None

    # Second login rotates session ID and invalidates old session ID
    r2 = client.post("/api/auth/login", json={"key": key})
    assert r2.status_code == 200
    cookie_2 = r2.headers.get("Set-Cookie", "")
    sid_2 = cookie_2.split(f"{SESSION_COOKIE_NAME}=", 1)[1].split(";", 1)[0]
    assert sid_2 != sid_1
    assert session_store.get_session(sid_1) is None
    assert session_store.get_session(sid_2) is not None

    # No permissive CORS wildcard
    r_cors = client.get("/api/state", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in r_cors.headers

    # Lockout works behind ProxyFix (X-Forwarded-For single hop)
    spoof_hdr = {"X-Forwarded-For": "198.51.100.77"}
    for _ in range(5):
        bad = client.post("/api/auth/login", json={"key": "wrong-secret"}, headers=spoof_hdr)
        assert bad.status_code == 401
    locked = client.post("/api/auth/login", json={"key": key}, headers=spoof_hdr)
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


def test_security_headers_csp_hsts_cache_and_errors(client, monkeypatch):
    """All responses carry strict security headers, HSTS under HTTPS, and generic error JSON."""
    for url in ("/", "/api/state", "/static/app.js"):
        resp = client.get(url)
        assert resp.status_code == 200
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "no-referrer"
        assert "camera=()" in resp.headers.get("Permissions-Policy", "")
        assert "microphone=()" in resp.headers.get("Permissions-Policy", "")
        assert "geolocation=()" in resp.headers.get("Permissions-Policy", "")
        assert "Server" not in resp.headers
        assert "Strict-Transport-Security" not in resp.headers

    # Behind TLS reverse proxy (X-Forwarded-Proto: https via ProxyFix)
    https_resp = client.get("/api/auth/session", headers={"X-Forwarded-Proto": "https"})
    assert https_resp.status_code == 200
    assert "max-age=31536000" in https_resp.headers.get("Strict-Transport-Security", "")
    assert https_resp.headers.get("Cache-Control") == "no-store"

    # Authenticated API responses disable caching
    auth_api = client.get("/api/state", headers={AUTH_HEADER: get_active_api_key()})
    assert auth_api.headers.get("Cache-Control") == "no-store"

    # Non-JSON non-empty POST -> 415 generic JSON
    r415 = client.post(
        "/api/auth/login",
        data="key=abc",
        content_type="application/x-www-form-urlencoded",
    )
    assert r415.status_code == 415
    assert r415.get_json()["ok"] is False

    # Oversized body (> 1 MiB) -> 413 generic JSON
    r413 = client.post(
        "/api/auth/login",
        data=b"{" + b"a" * (1024 * 1024 + 32) + b"}",
        content_type="application/json",
    )
    assert r413.status_code == 413
    assert r413.get_json()["ok"] is False

    # Generic 404 without paths or stack traces
    r404 = client.get("/api/does-not-exist")
    assert r404.status_code == 404
    body_text = r404.get_data(as_text=True)
    assert "Traceback" not in body_text
    assert "Werkzeug" not in body_text
    assert "cloudguardian" not in body_text.lower()


def test_logging_filter_redacts_api_keys_and_sessions(caplog):
    """Logger filter installed on root handlers scrubs active API keys and session/CSRF tokens."""
    assert any(
        isinstance(f, SensitiveDataLogFilter)
        for h in logging.getLogger().handlers
        for f in h.filters
    )
    caplog.set_level(logging.INFO, logger="threatguard.security_test")
    install_log_redaction_filter()
    key = get_active_api_key()
    sid, csrf = session_store.create_session(role="operator")
    try:
        test_logger = logging.getLogger("threatguard.security_test")
        test_logger.info(
            "Leak probe api_key=%s Cookie cg_session=%s CSRF=%s account=123456789012",
            key,
            sid,
            csrf,
        )
        assert key not in caplog.text
        assert sid not in caplog.text
        assert csrf not in caplog.text
        assert "123456789012" not in caplog.text
        assert "<redacted-api-key>" in caplog.text
        assert "<redacted-session>" in caplog.text
    finally:
        session_store.invalidate_session(sid)


def test_demo_mode_startup_invariants(monkeypatch):
    """CG_DEMO_MODE=1 refuses real AWS creds, non-loopback endpoint, or CG_ALLOW_LIVE_SETUP=1."""
    monkeypatch.setenv("CG_DEMO_MODE", "1")
    monkeypatch.delenv("CG_ALLOW_LIVE_SETUP", raising=False)
    monkeypatch.delenv("CG_LIVE_AWS", raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:5000")
    validate_demo_mode_invariants()

    monkeypatch.setenv("CG_ALLOW_LIVE_SETUP", "1")
    with pytest.raises(RuntimeError, match="CG_ALLOW_LIVE_SETUP"):
        validate_demo_mode_invariants()
    monkeypatch.delenv("CG_ALLOW_LIVE_SETUP", raising=False)

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAREALCREDSEXAMPLE")
    with pytest.raises(RuntimeError, match="AWS_ACCESS_KEY_ID"):
        validate_demo_mode_invariants()
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)

    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://ec2.amazonaws.com")
    with pytest.raises(ValueError, match="Unsafe AWS endpoint"):
        validate_demo_mode_invariants()


def test_dockerignore_excludes_sensitive_and_keeps_runtime():
    """Verify .dockerignore rules cover required exclusions while leaving runtime files included."""
    lines = [
        ln.strip()
        for ln in Path(".dockerignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    for expected_excl in (
        ".git",
        ".venv",
        "datasets/raw",
        "docs/evaluation",
        "docs/private",
        "reports",
        "tests",
        "scripts/experiments",
        "*.db",
        ".env",
        ".cg_key",
    ):
        assert expected_excl in lines, f"Missing '{expected_excl}' in .dockerignore"

    # Must NOT exclude whole docs/ or datasets/ or runtime assets
    for must_not_excl in ("docs", "docs/", "datasets", "datasets/", "models", "models/", "static", "static/", "backend", "backend/", "data", "data/"):
        assert must_not_excl not in lines, f"Overbroad exclusion '{must_not_excl}' in .dockerignore"
