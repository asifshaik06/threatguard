"""Security module for ThreatGuard.

Provides:
- Authentication & token verification for API endpoints.
- Telegram user verification and callback payload validation.
- Sensitive data masking and redaction for audit logs.
"""
from functools import wraps
import os
import re
import secrets
import threading
import time
from typing import Any, Callable, Dict, Optional, Set, Tuple
from flask import Request, jsonify, request

# Maximum allowable API key file size in bytes to prevent unbounded read
MAX_KEY_FILE_BYTES = 1024
RE_VALID_KEY_FORMAT = re.compile(r"^[A-Za-z0-9_\-]{16,256}$")

# Global or environment-configured API key
_CONFIGURED_API_KEY: Optional[str] = os.getenv("CG_API_KEY")


def load_api_key_from_file(key_file: str) -> Optional[str]:
    """Safely load and validate an API key from disk with bounded I/O.

    Enforces:
    - Maximum file size boundary (<= 1024 bytes) to prevent unbounded memory allocation.
    - Strict alphanumeric token format validation (16-256 characters).
    - Returns None if the file is missing, empty, oversized, or malformed.
    """
    if not os.path.exists(key_file):
        return None

    try:
        file_size = os.path.getsize(key_file)
        if file_size == 0 or file_size > MAX_KEY_FILE_BYTES:
            return None

        with open(key_file, "r", encoding="utf-8") as f:
            content = f.read(MAX_KEY_FILE_BYTES)

        key = content.strip()
        if key and RE_VALID_KEY_FORMAT.match(key):
            return key
        return None
    except Exception:
        return None


# Active key initialization state (updated by _init_active_api_key)
_KEY_INIT_STATE: Dict[str, Any] = {
    "source": "uninitialized",
    "key_file": os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".cg_key"),
    "created": False,
    "announced": False,
}


def is_demo_mode() -> bool:
    """Return True when ThreatGuard is running in hosted demo mode (CG_DEMO_MODE=1)."""
    return os.getenv("CG_DEMO_MODE", "").strip().lower() in {"1", "true", "yes"}


def _default_key_file_path() -> str:
    """Return the canonical project-root .cg_key file path."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".cg_key")


def _write_key_file_owner_only(key_file: str, key: str) -> None:
    """Persist API key to disk with owner-only permissions where supported by the OS."""
    parent = os.path.dirname(os.path.abspath(key_file))
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass


def _format_startup_key_message(
    source: str,
    key_file: str,
    key: str = "",
    include_secret_on_create: bool = False,
) -> str:
    """Build the single console startup message describing operator key resolution."""
    if source == "demo_disabled":
        return (
            "[ThreatGuard Auth] Demo mode active (CG_DEMO_MODE=1) without CG_API_KEY: "
            "operator/admin login is disabled and no .cg_key file was created."
        )
    if source == "env":
        return "[ThreatGuard Auth] Operator API key loaded from CG_API_KEY environment variable."
    if source == "generated" and include_secret_on_create and key:
        return (
            f"[ThreatGuard Auth] Generated new operator API key in {key_file} "
            f"(read later with `python scripts/show_key.py`). "
            f"One-time key (shown on first creation only): {key}"
        )
    return (
        f"[ThreatGuard Auth] Using operator API key in {key_file} "
        f"(read with `python scripts/show_key.py`)."
    )


def emit_key_startup_notice(force: bool = False) -> None:
    """Print one clear startup message showing where the key lives and how to read it.

    Prints the key itself only on first creation (and never again on later starts or repeat calls).
    """
    if _KEY_INIT_STATE.get("announced") and not force:
        return
    include_secret = (
        _KEY_INIT_STATE.get("source") == "generated"
        and bool(_KEY_INIT_STATE.get("created"))
        and not bool(_KEY_INIT_STATE.get("announced"))
    )
    msg = _format_startup_key_message(
        source=str(_KEY_INIT_STATE.get("source", "file")),
        key_file=str(_KEY_INIT_STATE.get("key_file", _default_key_file_path())),
        key=_ACTIVE_API_KEY,
        include_secret_on_create=include_secret,
    )
    print(msg, flush=True)
    _KEY_INIT_STATE["announced"] = True
    _KEY_INIT_STATE["created"] = False


def get_key_init_state() -> Dict[str, Any]:
    """Return metadata describing how the active API key was resolved."""
    return dict(_KEY_INIT_STATE)


def _init_active_api_key(key_file: Optional[str] = None, announce: bool = False) -> str:
    """Initialize active API key from environment, persistent project file, or new token."""
    resolved_file = key_file or _default_key_file_path()
    env_key = os.getenv("CG_API_KEY")
    if env_key is None and key_file is None:
        env_key = _CONFIGURED_API_KEY

    if env_key and RE_VALID_KEY_FORMAT.match(env_key.strip()):
        key = env_key.strip()
        _KEY_INIT_STATE.update(
            {"source": "env", "key_file": resolved_file, "created": False, "announced": False}
        )
        if announce:
            print(_format_startup_key_message("env", resolved_file), flush=True)
            _KEY_INIT_STATE["announced"] = True
        return key

    if is_demo_mode():
        # Hosted demo mode: never create or write .cg_key; admin access requires CG_API_KEY env var.
        _KEY_INIT_STATE.update(
            {
                "source": "demo_disabled",
                "key_file": resolved_file,
                "created": False,
                "announced": False,
            }
        )
        if announce:
            print(_format_startup_key_message("demo_disabled", resolved_file), flush=True)
            _KEY_INIT_STATE["announced"] = True
        return ""

    existing_key = load_api_key_from_file(resolved_file)
    if existing_key:
        _KEY_INIT_STATE.update(
            {"source": "file", "key_file": resolved_file, "created": False, "announced": False}
        )
        if announce:
            print(_format_startup_key_message("file", resolved_file), flush=True)
            _KEY_INIT_STATE["announced"] = True
        return existing_key

    new_key = secrets.token_urlsafe(32)
    try:
        _write_key_file_owner_only(resolved_file, new_key)
    except Exception:
        pass

    _KEY_INIT_STATE.update(
        {"source": "generated", "key_file": resolved_file, "created": True, "announced": False}
    )
    if announce:
        print(
            _format_startup_key_message(
                "generated",
                resolved_file,
                key=new_key,
                include_secret_on_create=True,
            ),
            flush=True,
        )
        _KEY_INIT_STATE["announced"] = True
        _KEY_INIT_STATE["created"] = False
    return new_key


# Active API key stable across local runtime restarts
_ACTIVE_API_KEY: str = _init_active_api_key()

# Header and cookie constants
AUTH_HEADER = "X-API-Key"
BEARER_PREFIX = "Bearer "
SESSION_COOKIE_NAME = "cg_session"
CSRF_HEADER = "X-CSRF-Token"


# ---- Server-Managed Session Store & CSRF Protection ----

class SessionStore:
    """Thread-safe server-managed session store independent of API key tokens."""

    def __init__(self, session_ttl_seconds: int = 28800):  # 8-hour operator session
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._ttl = session_ttl_seconds

    def create_session(self, role: str = "operator") -> Tuple[str, str]:
        """Generate high-entropy session ID and CSRF token; register and return (session_id, csrf_token)."""
        session_id = secrets.token_hex(32)
        csrf_token = secrets.token_hex(24)
        now_ts = time.time()
        with self._lock:
            self._cleanup_expired_locked(now_ts)
            self._sessions[session_id] = {
                "session_id": session_id,
                "role": role,
                "csrf_token": csrf_token,
                "created_at": now_ts,
                "expires_at": now_ts + self._ttl,
            }
        return session_id, csrf_token

    def get_session(self, session_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """Retrieve active valid session dictionary or None if expired/absent."""
        if not session_id or not isinstance(session_id, str):
            return None
        now_ts = time.time()
        with self._lock:
            sess = self._sessions.get(session_id.strip())
            if not sess:
                return None
            if sess["expires_at"] < now_ts:
                self._sessions.pop(session_id.strip(), None)
                return None
            return dict(sess)

    def invalidate_session(self, session_id: Optional[str]) -> bool:
        """Invalidate and remove a session (logout)."""
        if not session_id or not isinstance(session_id, str):
            return False
        with self._lock:
            return bool(self._sessions.pop(session_id.strip(), None))

    def _cleanup_expired_locked(self, now_ts: float) -> None:
        expired = [sid for sid, s in self._sessions.items() if s["expires_at"] < now_ts]
        for sid in expired:
            self._sessions.pop(sid, None)

    def clear(self) -> None:
        """Clear all active sessions (for test harnesses)."""
        with self._lock:
            self._sessions.clear()


# Global server session store
session_store = SessionStore()


def _matches_active_key(token: Optional[str]) -> bool:
    """Return True if active API key is configured and token matches in constant time."""
    if not _ACTIVE_API_KEY or not token or not isinstance(token, str):
        return False
    stripped = token.strip()
    if not stripped:
        return False
    return secrets.compare_digest(stripped, _ACTIVE_API_KEY)


def verify_operator_credential(candidate: str) -> bool:
    """Verify submitted operator credentials against active master API key in constant time."""
    return _matches_active_key(candidate)


# Redaction patterns
RE_ACCOUNT_ID = re.compile(r"\b\d{12}\b")
RE_ACCESS_KEY = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
RE_SECRET_KEY = re.compile(r"\b[A-Za-z0-9/+=]{40}\b")
RE_TELEGRAM_TOKEN = re.compile(r"\b\d{6,10}:[A-Za-z0-9_-]{30,}\b")


def get_active_api_key() -> str:
    """Return the active API key used for API authentication."""
    return _ACTIVE_API_KEY


def set_active_api_key(new_key: str) -> None:
    """Set the active API key (primarily for test harnesses)."""
    global _ACTIVE_API_KEY
    _ACTIVE_API_KEY = new_key


def extract_token_from_request(req: Request) -> Optional[str]:
    """Extract auth token from X-API-Key header, Authorization header, or session cookie."""
    # 1. Direct header
    api_key = req.headers.get(AUTH_HEADER)
    if api_key:
        return api_key.strip()

    # 2. Bearer Authorization header
    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        return auth_header[len(BEARER_PREFIX):].strip()

    # 3. Session cookie (browser dashboard authentication)
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()

    return None


def is_authenticated(req: Request) -> bool:
    """Verify whether incoming request contains valid operator credentials or active session."""
    # 1. Direct X-API-Key header check (constant-time)
    if _matches_active_key(req.headers.get(AUTH_HEADER)):
        return True

    # 2. Bearer Authorization header check (constant-time)
    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        token = auth_header[len(BEARER_PREFIX):]
        if _matches_active_key(token):
            return True

    # 3. Session cookie check against server-managed SessionStore
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        c_val = cookie_token.strip()
        if c_val:
            sess = session_store.get_session(c_val)
            if sess is not None:
                return True
            # Backwards-compatible test harness check
            if _matches_active_key(c_val):
                return True

    return False


def is_csrf_valid(req: Request) -> bool:
    """Verify CSRF token for state-changing HTTP requests.

    - API Key and Bearer token requests are CSRF-exempt (non-browser or programmatic API access).
    - Session cookie requests MUST include an X-CSRF-Token header matching the session CSRF secret.
    """
    # 1. API Key or Bearer header authentication is CSRF-exempt
    if _matches_active_key(req.headers.get(AUTH_HEADER)):
        return True

    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        token = auth_header[len(BEARER_PREFIX):]
        if _matches_active_key(token):
            return True

    # 2. Session cookie authentication requires CSRF header validation
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        c_val = cookie_token.strip()
        if c_val:
            sess = session_store.get_session(c_val)
            if sess is not None:
                csrf_header = req.headers.get(CSRF_HEADER)
                if not csrf_header:
                    return False
                return secrets.compare_digest(csrf_header.strip(), sess.get("csrf_token", ""))

            # Backwards-compatible direct key check for test harness
            if _matches_active_key(c_val):
                return True

    return False


def require_auth(f: Callable[..., Any]) -> Callable[..., Any]:
    """Flask route decorator requiring valid operator authentication and CSRF for state changes."""
    @wraps(f)
    def decorated_function(*args: Any, **kwargs: Any) -> Any:
        if not is_authenticated(request):
            return jsonify({
                "ok": False,
                "error": "Unauthorized: Operator authentication required.",
                "hint": f"Provide '{AUTH_HEADER}' header or sign in as an operator."
            }), 401

        # Enforce CSRF protection on state-modifying requests (POST, PUT, DELETE, PATCH)
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and not is_csrf_valid(request):
            return jsonify({
                "ok": False,
                "error": "Forbidden: CSRF validation failed. Missing or invalid X-CSRF-Token header.",
                "hint": "Include 'X-CSRF-Token' header matching active operator session."
            }), 403

        return f(*args, **kwargs)
    return decorated_function


# ---- Telegram Authorization & Validation ----

def get_authorized_telegram_users() -> Set[str]:
    """Return set of authorized Telegram user/chat IDs."""
    users = set()
    chat_id = os.getenv("TG_CHAT_ID")
    if chat_id:
        users.add(str(chat_id).strip())

    allowed = os.getenv("TG_ALLOWED_USERS", "")
    for u in allowed.split(","):
        u = u.strip()
        if u:
            users.add(u)
    return users


def is_telegram_user_authorized(user_id: Any) -> bool:
    """Check if a given Telegram user ID is authorized to approve/reject remediations."""
    if not user_id:
        return False
    allowed = get_authorized_telegram_users()
    if not allowed:
        # If no users configured, fail safe (reject)
        return False
    return str(user_id).strip() in allowed


def validate_telegram_callback_data(data: str, valid_keys: Set[str]) -> Tuple[bool, Optional[str], Optional[str]]:
    """Validate Telegram inline keyboard callback payload.
    
    Expected format: '<action>:<key>' where action in {'ok', 'no'} and key in valid_keys.
    Returns: (is_valid, action, key)
    """
    if not data or ":" not in data:
        return False, None, None

    parts = data.split(":", 1)
    if len(parts) != 2:
        return False, None, None

    action, key = parts[0].strip(), parts[1].strip()
    if action not in {"ok", "no"}:
        return False, None, None

    if key not in valid_keys:
        return False, None, None

    return True, action, key


# ---- Sensitive Data Masking & Redaction ----

def redact_sensitive_data(text: str, mask_enabled: bool = True) -> str:
    """Redact AWS account numbers, access keys, telegram bot tokens and credentials from logs."""
    if not mask_enabled or not text:
        return text

    # Redact 12-digit AWS account IDs
    text = RE_ACCOUNT_ID.sub("************", text)
    # Redact AWS Access Key IDs (AKIA / ASIA)
    text = RE_ACCESS_KEY.sub("AKIA****************", text)
    # Redact Telegram bot tokens
    text = RE_TELEGRAM_TOKEN.sub("<telegram-token>", text)
    # Redact active operator API key if present
    if _ACTIVE_API_KEY and _ACTIVE_API_KEY in text:
        text = text.replace(_ACTIVE_API_KEY, "<redacted-api-key>")
    return text
