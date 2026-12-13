"""Unit tests for ThreatGuard security module:
- Authentication & tokens
- Telegram user verification and callback payload validation
- Sensitive data redaction
"""
import os
import stat
import pytest
from flask import Flask, request

from backend.security import (
    AUTH_HEADER,
    MAX_KEY_FILE_BYTES,
    RE_VALID_KEY_FORMAT,
    SESSION_COOKIE_NAME,
    _KEY_INIT_STATE,
    _init_active_api_key,
    emit_key_startup_notice,
    extract_token_from_request,
    get_active_api_key,
    is_authenticated,
    is_csrf_valid,
    is_telegram_user_authorized,
    load_api_key_from_file,
    redact_sensitive_data,
    set_active_api_key,
    validate_telegram_callback_data,
    verify_operator_credential,
)


@pytest.fixture
def app():
    app = Flask(__name__)
    return app


def test_auth_extraction_from_api_key_header(app):
    with app.test_request_context(headers={AUTH_HEADER: "test-secret-key-123"}):
        token = extract_token_from_request(request)
        assert token == "test-secret-key-123"


def test_auth_extraction_from_bearer_token(app):
    with app.test_request_context(headers={"Authorization": "Bearer bearer-token-xyz"}):
        token = extract_token_from_request(request)
        assert token == "bearer-token-xyz"


def test_auth_extraction_from_session_cookie(app):
    with app.test_request_context(headers={"Cookie": f"{SESSION_COOKIE_NAME}=cookie-token-abc"}):
        token = extract_token_from_request(request)
        assert token == "cookie-token-abc"


def test_auth_extraction_empty_when_no_token(app):
    with app.test_request_context():
        token = extract_token_from_request(request)
        assert token is None


def test_is_authenticated_with_valid_key(app):
    active_key = get_active_api_key()
    with app.test_request_context(headers={AUTH_HEADER: active_key}):
        assert is_authenticated(request) is True


def test_is_authenticated_with_invalid_key(app):
    with app.test_request_context(headers={AUTH_HEADER: "wrong-invalid-key"}):
        assert is_authenticated(request) is False


def test_is_authenticated_missing_token(app):
    with app.test_request_context():
        assert is_authenticated(request) is False


# ---- Telegram Authorization Tests ----

def test_telegram_authorized_primary_chat(monkeypatch):
    monkeypatch.setenv("TG_CHAT_ID", "987654321")
    monkeypatch.delenv("TG_ALLOWED_USERS", raising=False)
    assert is_telegram_user_authorized("987654321") is True
    assert is_telegram_user_authorized(987654321) is True
    assert is_telegram_user_authorized("111222333") is False


def test_telegram_authorized_multiple_users(monkeypatch):
    monkeypatch.setenv("TG_CHAT_ID", "100")
    monkeypatch.setenv("TG_ALLOWED_USERS", "200, 300, 400")
    assert is_telegram_user_authorized("100") is True
    assert is_telegram_user_authorized("200") is True
    assert is_telegram_user_authorized("300") is True
    assert is_telegram_user_authorized("500") is False


def test_telegram_unauthorized_when_no_users_configured(monkeypatch):
    monkeypatch.delenv("TG_CHAT_ID", raising=False)
    monkeypatch.delenv("TG_ALLOWED_USERS", raising=False)
    assert is_telegram_user_authorized("123") is False


# ---- Telegram Callback Validation Tests ----

def test_validate_telegram_callback_valid():
    valid_keys = {"s3", "ct", "sg", "key"}
    ok, action, key = validate_telegram_callback_data("ok:s3", valid_keys)
    assert ok is True
    assert action == "ok"
    assert key == "s3"

    ok, action, key = validate_telegram_callback_data("no:key", valid_keys)
    assert ok is True
    assert action == "no"
    assert key == "key"


def test_validate_telegram_callback_invalid_action():
    valid_keys = {"s3", "ct"}
    ok, action, key = validate_telegram_callback_data("maybe:s3", valid_keys)
    assert ok is False
    assert action is None
    assert key is None


def test_validate_telegram_callback_invalid_key():
    valid_keys = {"s3", "ct"}
    ok, action, key = validate_telegram_callback_data("ok:unknown_res", valid_keys)
    assert ok is False


def test_validate_telegram_callback_malformed():
    valid_keys = {"s3"}
    assert validate_telegram_callback_data("", valid_keys)[0] is False
    assert validate_telegram_callback_data("justtext", valid_keys)[0] is False
    assert validate_telegram_callback_data("a:b:c", valid_keys)[0] is False


# ---- Redaction Tests ----

def test_redact_masks_account_id():
    text = "Error in AWS account 123456789012 during scan."
    redacted = redact_sensitive_data(text)
    assert "123456789012" not in redacted
    assert "************" in redacted


def test_redact_masks_access_key():
    text = "Key AKIAIOSFODNN7EXAMPLE used from RU"
    redacted = redact_sensitive_data(text)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "AKIA****************" in redacted


def test_redact_masks_telegram_token():
    text = "Bot token 123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ012345678 configured"
    redacted = redact_sensitive_data(text)
    assert "123456789:ABCdef" not in redacted
    assert "<telegram-token>" in redacted


def test_redact_disabled():
    text = "Account 123456789012 and key AKIAIOSFODNN7EXAMPLE"
    assert redact_sensitive_data(text, mask_enabled=False) == text


def test_load_api_key_missing_file(tmp_path):
    """Verify loading from non-existent key file returns None."""
    missing = tmp_path / "non_existent.key"
    assert load_api_key_from_file(str(missing)) is None


def test_load_api_key_empty_file(tmp_path):
    """Verify empty key file (0 bytes) returns None."""
    empty_file = tmp_path / "empty.key"
    empty_file.write_text("", encoding="utf-8")
    assert load_api_key_from_file(str(empty_file)) is None


def test_load_api_key_oversized_file(tmp_path):
    """Verify key file exceeding MAX_KEY_FILE_BYTES boundary is rejected."""
    oversized = tmp_path / "oversized.key"
    oversized.write_text("A" * (MAX_KEY_FILE_BYTES + 50), encoding="utf-8")
    assert load_api_key_from_file(str(oversized)) is None


def test_load_api_key_malformed_chars(tmp_path):
    """Verify key file containing invalid characters is rejected."""
    malformed = tmp_path / "malformed.key"
    malformed.write_text("invalid key with spaces & symbols!@#$", encoding="utf-8")
    assert load_api_key_from_file(str(malformed)) is None


def test_load_api_key_valid_file(tmp_path):
    """Verify valid key file is loaded correctly."""
    valid_file = tmp_path / "valid.key"
    expected_key = "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0"
    valid_file.write_text(f"  {expected_key}\n", encoding="utf-8")
    assert load_api_key_from_file(str(valid_file)) == expected_key


def test_init_active_api_key_fallback_on_corrupt(tmp_path, monkeypatch):
    """Verify _init_active_api_key generates and saves a new token_urlsafe(32) key when file is corrupted."""
    saved_state = dict(_KEY_INIT_STATE)
    monkeypatch.delenv("CG_API_KEY", raising=False)
    monkeypatch.delenv("CG_DEMO_MODE", raising=False)
    corrupted_file = tmp_path / "corrupt.key"
    corrupted_file.write_text("bad\nkey", encoding="utf-8")
    try:
        new_key = _init_active_api_key(key_file=str(corrupted_file))
        assert len(new_key) >= 43  # secrets.token_urlsafe(32) produces 43 URL-safe chars
        assert RE_VALID_KEY_FORMAT.match(new_key)
        assert load_api_key_from_file(str(corrupted_file)) == new_key
    finally:
        _KEY_INIT_STATE.clear()
        _KEY_INIT_STATE.update(saved_state)


def test_init_active_api_key_env_overrides_file(tmp_path, monkeypatch):
    """Verify CG_API_KEY environment variable takes precedence over .cg_key."""
    saved_state = dict(_KEY_INIT_STATE)
    key_file = tmp_path / ".cg_key"
    file_key = "FileKeyValue_0123456789_abcdef"
    env_key = "EnvOverrideKey_0123456789_abcdef"
    key_file.write_text(file_key, encoding="utf-8")
    monkeypatch.setenv("CG_API_KEY", env_key)
    monkeypatch.delenv("CG_DEMO_MODE", raising=False)
    try:
        resolved = _init_active_api_key(key_file=str(key_file))
        assert resolved == env_key
        assert load_api_key_from_file(str(key_file)) == file_key
    finally:
        _KEY_INIT_STATE.clear()
        _KEY_INIT_STATE.update(saved_state)


def test_first_run_prints_key_once_and_second_run_does_not_reprint_or_regenerate(
    tmp_path, monkeypatch, capsys
):
    """Verify first-run creation generates a 43+ char random key, prints it once, and subsequent starts never reprint it."""
    saved_state = dict(_KEY_INIT_STATE)
    saved_active = get_active_api_key()
    key_file = tmp_path / ".cg_key"
    monkeypatch.delenv("CG_API_KEY", raising=False)
    monkeypatch.delenv("CG_DEMO_MODE", raising=False)

    try:
        # First start: no .cg_key exists yet
        first_key = _init_active_api_key(key_file=str(key_file))
        set_active_api_key(first_key)
        assert key_file.exists()
        assert len(first_key) >= 43
        assert RE_VALID_KEY_FORMAT.match(first_key)
        if os.name != "nt":
            mode = stat.S_IMODE(key_file.stat().st_mode)
            assert mode == 0o600

        emit_key_startup_notice()
        out_first = capsys.readouterr().out
        assert str(key_file) in out_first
        assert "scripts/show_key.py" in out_first
        assert first_key in out_first

        # Calling notice again in same process must not reprint key
        emit_key_startup_notice()
        assert capsys.readouterr().out == ""

        # Second start: .cg_key already exists
        second_key = _init_active_api_key(key_file=str(key_file))
        set_active_api_key(second_key)
        assert second_key == first_key

        emit_key_startup_notice()
        out_second = capsys.readouterr().out
        assert str(key_file) in out_second
        assert "scripts/show_key.py" in out_second
        assert second_key not in out_second
    finally:
        set_active_api_key(saved_active)
        _KEY_INIT_STATE.clear()
        _KEY_INIT_STATE.update(saved_state)


def test_demo_mode_without_cg_api_key_does_not_create_file_and_rejects_empty_auth(
    tmp_path, monkeypatch, app
):
    """Verify CG_DEMO_MODE=1 skips creating .cg_key and refuses operator/API-key auth when CG_API_KEY is unset."""
    saved_state = dict(_KEY_INIT_STATE)
    saved_active = get_active_api_key()
    key_file = tmp_path / ".cg_key"
    monkeypatch.setenv("CG_DEMO_MODE", "1")
    monkeypatch.delenv("CG_API_KEY", raising=False)

    try:
        resolved = _init_active_api_key(key_file=str(key_file))
        assert resolved == ""
        assert not key_file.exists()

        set_active_api_key(resolved)
        assert verify_operator_credential("") is False
        assert verify_operator_credential("   ") is False
        assert verify_operator_credential("any-secret-token") is False

        with app.test_request_context(method="POST", headers={AUTH_HEADER: "   "}):
            assert is_authenticated(request) is False
            assert is_csrf_valid(request) is False

        with app.test_request_context(method="POST", headers={"Authorization": "Bearer   "}):
            assert is_authenticated(request) is False
            assert is_csrf_valid(request) is False
    finally:
        set_active_api_key(saved_active)
        _KEY_INIT_STATE.clear()
        _KEY_INIT_STATE.update(saved_state)


def test_show_and_generate_key_scripts(tmp_path, monkeypatch, capsys):
    """Verify helper scripts read existing env/file keys without creating files and generate valid fresh keys."""
    from scripts.generate_key import generate_api_key
    from scripts.show_key import resolve_existing_key

    fresh = generate_api_key()
    assert len(fresh) >= 43
    assert RE_VALID_KEY_FORMAT.match(fresh)

    # Missing both env and .cg_key must NOT create .cg_key
    monkeypatch.delenv("CG_API_KEY", raising=False)
    missing_key, _ = resolve_existing_key(project_root=tmp_path)
    assert missing_key == ""
    assert not (tmp_path / ".cg_key").exists()

    # Reads .cg_key when present
    file_secret = "LocalFileKey_0123456789_abcdef"
    (tmp_path / ".cg_key").write_text(file_secret, encoding="utf-8")
    resolved_file_key, _ = resolve_existing_key(project_root=tmp_path)
    assert resolved_file_key == file_secret

    # CG_API_KEY env var overrides .cg_key
    env_secret = "EnvPriorityKey_0123456789_abcdef"
    monkeypatch.setenv("CG_API_KEY", env_secret)
    resolved_env_key, _ = resolve_existing_key(project_root=tmp_path)
    assert resolved_env_key == env_secret


# ---- Session Store & CSRF Unit Tests ----

def test_session_store_create_and_get():
    """Verify SessionStore registers session and retrieves valid session details."""
    from backend.security import SessionStore
    store = SessionStore(session_ttl_seconds=3600)
    sid, csrf = store.create_session(role="operator")
    assert len(sid) == 64
    assert len(csrf) == 48

    sess = store.get_session(sid)
    assert sess is not None
    assert sess["session_id"] == sid
    assert sess["csrf_token"] == csrf
    assert sess["role"] == "operator"


def test_session_store_invalidation():
    """Verify session can be invalidated on logout."""
    from backend.security import SessionStore
    store = SessionStore()
    sid, _ = store.create_session()
    assert store.get_session(sid) is not None

    assert store.invalidate_session(sid) is True
    assert store.get_session(sid) is None
    assert store.invalidate_session("non-existent-sid") is False


def test_session_store_expiry():
    """Verify expired sessions return None."""
    from backend.security import SessionStore
    import time
    store = SessionStore(session_ttl_seconds=-1)  # expired immediately
    sid, _ = store.create_session()
    assert store.get_session(sid) is None


def test_verify_operator_credential():
    """Verify operator credential verification matches active key."""
    from backend.security import verify_operator_credential, get_active_api_key
    active_key = get_active_api_key()
    assert verify_operator_credential(active_key) is True
    assert verify_operator_credential("wrong-key") is False
    assert verify_operator_credential("") is False
    assert verify_operator_credential(None) is False


def test_is_csrf_valid_api_key_exempt(app):
    """Verify requests with X-API-Key or Bearer header are CSRF-exempt."""
    from backend.security import is_csrf_valid, AUTH_HEADER, get_active_api_key
    active_key = get_active_api_key()
    with app.test_request_context(method="POST", headers={AUTH_HEADER: active_key}):
        assert is_csrf_valid(request) is True

    with app.test_request_context(method="POST", headers={"Authorization": f"Bearer {active_key}"}):
        assert is_csrf_valid(request) is True


def test_is_csrf_valid_session_cookie(app):
    """Verify session cookie requests require valid X-CSRF-Token matching session."""
    from backend.security import is_csrf_valid, session_store, SESSION_COOKIE_NAME, CSRF_HEADER
    sid, csrf = session_store.create_session()

    # Without CSRF header -> False
    with app.test_request_context(method="POST", headers={"Cookie": f"{SESSION_COOKIE_NAME}={sid}"}):
        assert is_csrf_valid(request) is False

    # With mismatched CSRF header -> False
    with app.test_request_context(
        method="POST",
        headers={"Cookie": f"{SESSION_COOKIE_NAME}={sid}", CSRF_HEADER: "mismatched-token"},
    ):
        assert is_csrf_valid(request) is False

    # With matching CSRF header -> True
    with app.test_request_context(
        method="POST",
        headers={"Cookie": f"{SESSION_COOKIE_NAME}={sid}", CSRF_HEADER: csrf},
    ):
        assert is_csrf_valid(request) is True
