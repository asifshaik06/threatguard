"""
File: backend/security.py

Purpose:
Implements authentication, server-side operator session management, CSRF validation,
Telegram callback authorization, and sensitive-data redaction for ThreatGuard.

Why this file is used:
ThreatGuard exposes a public read-only dashboard alongside privileged mutation endpoints
(attack simulation, remediation approval, rollback, scenario execution). This module ensures
only authenticated operators can mutate state while preventing credential exposure and CSRF attacks.

Project module:
Backend Security & Access Control Layer (`backend`)

Interactions with other modules:
- `app.py`: Uses `require_auth`, `session_store`, `is_authenticated`, `verify_operator_credential`,
  `is_telegram_user_authorized`, `validate_telegram_callback_data`, and `redact_sensitive_data`.
- `backend/dashboard_api.py`, `backend/replay.py`, `backend/scenarios/api.py`,
  `backend/soc/api.py`, `backend/cost/api.py`: Decorate state-changing routes with `@require_auth`.
"""

# Standard library imports: functools.wraps preserves route function metadata for Flask,
# secrets provides cryptographic random tokens and constant-time comparison (compare_digest).
from collections import deque
from functools import wraps
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Callable, Deque, Dict, Optional, Set, Tuple

# Third-party Flask imports for request inspection and JSON error responses.
from flask import Request, jsonify, request

# Maximum allowable API key file size in bytes to prevent unbounded memory reads.
MAX_KEY_FILE_BYTES = 1024
RE_VALID_KEY_FORMAT = re.compile(r"^[A-Za-z0-9_\-]{16,256}$")

# Environment-configured API key (optional override for local or automated runs).
_CONFIGURED_API_KEY: Optional[str] = os.getenv("CG_API_KEY")


def load_api_key_from_file(key_file: str) -> Optional[str]:
    """
    Safely load and validate an API key from disk with bounded I/O.

    Why bounds are enforced:
    Reading an arbitrary file without a size limit could exhaust memory; enforcing
    `<= 1024` bytes and an alphanumeric regex ensures only valid key tokens are accepted.

    Args:
        key_file: Filesystem path to the local `.cg_key` file.

    Returns:
        Validated API key string, or None if missing, empty, oversized, or malformed.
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


def is_secure_cookies_enabled() -> bool:
    """Return True when Secure session cookies are forced via CG_SECURE_COOKIES=1."""
    return os.getenv("CG_SECURE_COOKIES", "").strip().lower() in {"1", "true", "yes"}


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
    """
    Resolve the active operator API key from environment, local `.cg_key`, or fresh generation.

    Args:
        key_file: Optional path override for the local key file.
        announce: Whether to immediately print the startup notice to stdout.

    Returns:
        Active operator API key string used for server-side verification (or `""` in
        demo mode when `CG_API_KEY` is unset).
    """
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

    # Generate a 32-byte URL-safe cryptographic key if none is configured.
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


# Active API key kept stable across local runtime restarts.
_ACTIVE_API_KEY: str = _init_active_api_key()

# HTTP header and cookie names shared with the frontend and test suite.
AUTH_HEADER = "X-API-Key"
BEARER_PREFIX = "Bearer "
SESSION_COOKIE_NAME = "cg_session"
CSRF_HEADER = "X-CSRF-Token"


# ---- Server-Managed Session Store & CSRF Protection ----


class SessionStore:
    """
    Thread-safe in-memory store for authenticated browser operator sessions.

    Why sessions exist separately from the API key:
    Browser users authenticate once via `/api/auth/login` and receive an HttpOnly
    session cookie (`cg_session`) plus a per-session CSRF token, so the master API
    key is never stored in browser JavaScript or cookies.
    """

    def __init__(self, session_ttl_seconds: int = 3600) -> None:
        """
        Initialize the session registry with a 1-hour default session lifetime.

        Args:
            session_ttl_seconds: Session expiration duration in seconds (default 3600 = 1h).
        """
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._ttl = session_ttl_seconds

    def create_session(self, role: str = "operator") -> Tuple[str, str]:
        """
        Create a new authenticated session with high-entropy session and CSRF tokens.

        Args:
            role: Role label assigned to the session (default "operator").

        Returns:
            Tuple of `(session_id, csrf_token)`.
        """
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
        """
        Retrieve an active session dictionary, purging it if expired.

        Args:
            session_id: Cookie token supplied by the client.

        Returns:
            Copy of the session dictionary if valid; otherwise None.
        """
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
        """
        Remove an active session on operator logout.

        Args:
            session_id: Session token to invalidate.

        Returns:
            True if a session existed and was removed; False otherwise.
        """
        if not session_id or not isinstance(session_id, str):
            return False
        with self._lock:
            return bool(self._sessions.pop(session_id.strip(), None))

    def _cleanup_expired_locked(self, now_ts: float) -> None:
        """Purge expired session entries while holding `self._lock`."""
        expired = [sid for sid, s in self._sessions.items() if s["expires_at"] < now_ts]
        for sid in expired:
            self._sessions.pop(sid, None)

    def clear(self) -> None:
        """Clear all active sessions (used by test harnesses)."""
        with self._lock:
            self._sessions.clear()


# Global singleton session store used across Flask routes.
session_store = SessionStore()


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter and temporary lockout for operator logins."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: float = 60.0,
        lockout_seconds: float = 300.0,
    ) -> None:
        self._lock = threading.Lock()
        self._max_attempts = max_attempts
        self._window = window_seconds
        self._lockout_seconds = lockout_seconds
        self._attempts: Dict[str, Deque[float]] = {}
        self._failures: Dict[str, Deque[float]] = {}
        self._locked_until: Dict[str, float] = {}

    def check_and_record(self, client_ip: str) -> Tuple[bool, int]:
        """Record an attempt for client_ip and return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self._window
        key = (client_ip or "unknown").strip() or "unknown"
        with self._lock:
            lock_exp = self._locked_until.get(key, 0.0)
            if lock_exp > now:
                return False, max(1, int(lock_exp - now) + 1)
            q = self._attempts.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._max_attempts:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def record_failure(self, client_ip: str) -> None:
        """Record a failed login attempt and apply temporary lockout after repeated failures."""
        now = time.monotonic()
        cutoff = now - self._window
        key = (client_ip or "unknown").strip() or "unknown"
        with self._lock:
            fq = self._failures.setdefault(key, deque())
            while fq and fq[0] <= cutoff:
                fq.popleft()
            fq.append(now)
            if len(fq) >= self._max_attempts:
                self._locked_until[key] = now + self._lockout_seconds

    def record_success(self, client_ip: str) -> None:
        """Clear failure counter and lockout upon successful authentication."""
        key = (client_ip or "unknown").strip() or "unknown"
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def clear(self) -> None:
        """Clear tracked login attempts and lockouts (intended for test isolation)."""
        with self._lock:
            self._attempts.clear()
            self._failures.clear()
            self._locked_until.clear()


# Global login rate limiter enforcing 5 attempts/minute per IP with 5-minute failure lockout.
login_rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=60.0, lockout_seconds=300.0)


class WriteRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter for write/mutation endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: float = 60.0) -> None:
        self._lock = threading.Lock()
        self._max_requests = max_requests
        self._window = window_seconds
        self._requests: Dict[str, Deque[float]] = {}

    def check_and_record(self, client_ip: str) -> Tuple[bool, int]:
        """Record a write attempt for client_ip; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self._window
        key = (client_ip or "unknown").strip() or "unknown"
        with self._lock:
            q = self._requests.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._max_requests:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def clear(self) -> None:
        """Reset tracked write counters (primarily for test isolation)."""
        with self._lock:
            self._requests.clear()


write_rate_limiter = WriteRateLimiter(max_requests=30, window_seconds=60.0)


class HeavyOpConcurrencyGuard:
    """Global non-blocking semaphore capping concurrent heavy simulation/ML operations."""

    def __init__(self, max_concurrent: int = 2) -> None:
        self._max = max(1, max_concurrent)
        self._sem = threading.BoundedSemaphore(self._max)

    def acquire(self) -> bool:
        """Attempt non-blocking slot acquisition; returns False when saturated."""
        return self._sem.acquire(blocking=False)

    def release(self) -> None:
        """Release an acquired heavy-operation slot."""
        try:
            self._sem.release()
        except ValueError:
            pass


heavy_op_guard = HeavyOpConcurrencyGuard(max_concurrent=2)


def run_with_heavy_op_limit(fn: Callable[[], Any]) -> Any:
    """Execute callable inside heavy_op_guard, returning HTTP 429 JSON if saturated."""
    if not heavy_op_guard.acquire():
        resp = jsonify(
            {
                "ok": False,
                "error": "Server busy: too many concurrent heavy operations. Please retry shortly.",
            }
        )
        resp.status_code = 429
        resp.headers["Retry-After"] = "2"
        return resp
    try:
        return fn()
    finally:
        heavy_op_guard.release()


def _matches_active_key(token: Optional[str]) -> bool:
    """Return True if active API key is configured and token matches in constant time."""
    if not _ACTIVE_API_KEY or not token or not isinstance(token, str):
        return False
    stripped = token.strip()
    if not stripped:
        return False
    return secrets.compare_digest(stripped, _ACTIVE_API_KEY)


def verify_operator_credential(candidate: str) -> bool:
    """
    Verify a submitted credential against the active API key in constant time.

    Why `secrets.compare_digest` is used:
    Standard `==` string comparison returns early on the first mismatched byte, which
    can leak key characters via timing side channels. `compare_digest` runs in constant time.

    Args:
        candidate: Credential string submitted by the user.

    Returns:
        True if the credential matches `_ACTIVE_API_KEY`; False otherwise.
    """
    return _matches_active_key(candidate)


# Precompiled regex patterns for masking sensitive cloud identifiers in audit logs.
RE_ACCOUNT_ID = re.compile(r"\b\d{12}\b")
RE_ACCESS_KEY = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
RE_SECRET_KEY = re.compile(r"\b[A-Za-z0-9/+=]{40}\b")
RE_TELEGRAM_TOKEN = re.compile(r"\b\d{6,10}:[A-Za-z0-9_-]{30,}\b")
RE_SESSION_COOKIE = re.compile(r"(cg_session=)[^;\s]+")
RE_CSRF_HEADER = re.compile(r"(?i)(X-CSRF-Token\s*[:=]\s*)[^\s,;]+")


def get_active_api_key() -> str:
    """Return the active API key used for programmatic API authentication."""
    return _ACTIVE_API_KEY


def set_active_api_key(new_key: str) -> None:
    """Override the active API key (intended primarily for isolated unit tests)."""
    global _ACTIVE_API_KEY
    _ACTIVE_API_KEY = new_key


def extract_token_from_request(req: Request) -> Optional[str]:
    """
    Extract an authentication token from headers or the session cookie.

    Args:
        req: Incoming Flask `Request` object.

    Returns:
        Extracted token string if found; otherwise None.
    """
    # 1. Direct X-API-Key header.
    api_key = req.headers.get(AUTH_HEADER)
    if api_key:
        return api_key.strip()

    # 2. Bearer Authorization header.
    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        return auth_header[len(BEARER_PREFIX) :].strip()

    # 3. Session cookie (browser dashboard authentication).
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()

    return None


def get_request_session(req: Request) -> Optional[Dict[str, Any]]:
    """Return active SessionStore record for incoming cookie, or None."""
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if not cookie_token:
        return None
    c_val = cookie_token.strip()
    if not c_val:
        return None
    return session_store.get_session(c_val)


def get_request_session_id(req: Request) -> Optional[str]:
    """Return active session_id for the incoming request cookie, or None."""
    sess = get_request_session(req)
    return sess.get("session_id") if sess else None


def get_request_role(req: Request) -> str:
    """Resolve effective role ('operator', 'demo', or 'viewer') for incoming request."""
    if _matches_active_key(req.headers.get(AUTH_HEADER)):
        return "operator"
    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        if _matches_active_key(auth_header[len(BEARER_PREFIX):]):
            return "operator"
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        c_val = cookie_token.strip()
        if c_val:
            sess = session_store.get_session(c_val)
            if sess is not None:
                return str(sess.get("role", "operator"))
            if _matches_active_key(c_val):
                return "operator"
    return "viewer"


def is_admin_authenticated(req: Request) -> bool:
    """Return True if caller holds admin/operator credentials or an operator session."""
    return get_request_role(req) == "operator"


def is_authenticated(req: Request, allow_demo: bool = False) -> bool:
    """Verify whether incoming HTTP request carries valid credentials or permitted session."""
    role = get_request_role(req)
    if role == "operator":
        return True
    if allow_demo and is_demo_mode() and role == "demo":
        return True
    return False


def is_csrf_valid(req: Request) -> bool:
    """
    Verify CSRF protection for state-changing browser requests.

    Why API-key requests are CSRF-exempt while cookie requests are not:
    Browsers automatically attach cookies on cross-site requests (enabling CSRF),
    so cookie-authenticated mutations must prove same-origin JS access by sending
    the matching `X-CSRF-Token` header. Explicit API-key/Bearer headers are never
    auto-attached by browsers.

    Args:
        req: Incoming Flask `Request` object.

    Returns:
        True if request is CSRF-safe; False otherwise.
    """
    # 1. API Key or Bearer header authentication is CSRF-exempt.
    if _matches_active_key(req.headers.get(AUTH_HEADER)):
        return True

    auth_header = req.headers.get("Authorization")
    if auth_header and auth_header.startswith(BEARER_PREFIX):
        token = auth_header[len(BEARER_PREFIX):]
        if _matches_active_key(token):
            return True

    # 2. Session cookie authentication requires matching X-CSRF-Token header.
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        c_val = cookie_token.strip()
        if c_val:
            sess = session_store.get_session(c_val)
            if sess is not None:
                csrf_header = req.headers.get(CSRF_HEADER)
                if not csrf_header:
                    return False
                return secrets.compare_digest(
                    csrf_header.strip(),
                    sess.get("csrf_token", ""),
                )

            # Backwards-compatible direct key check for test harness.
            if _matches_active_key(c_val):
                return True

    return False


def require_auth(
    _func: Optional[Callable[..., Any]] = None,
    *,
    allow_demo: bool = False,
) -> Callable[..., Any]:
    """
    Flask route decorator enforcing authentication, role policy, and CSRF validation.

    - `allow_demo=False` (default): Admin/operator authentication required (`403` for demo role, `401` if unauthenticated).
    - `allow_demo=True`: Permits `demo` visitor sessions when `CG_DEMO_MODE=1` (as well as `operator` admins), still requiring `X-CSRF-Token`.
    """

    def decorator(f: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(f)
        def decorated_function(*args: Any, **kwargs: Any) -> Any:
            role = get_request_role(request)
            if role == "viewer":
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Unauthorized: Operator authentication required.",
                            "hint": f"Provide '{AUTH_HEADER}' header or sign in as an operator.",
                        }
                    ),
                    401,
                )

            if role == "demo" and (not is_demo_mode() or not allow_demo):
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Forbidden: Admin operator privileges required for this action.",
                        }
                    ),
                    403,
                )

            # Enforce CSRF protection on state-modifying HTTP methods.
            if request.method in ("POST", "PUT", "DELETE", "PATCH") and not is_csrf_valid(
                request
            ):
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Forbidden: CSRF validation failed. Missing or invalid X-CSRF-Token header.",
                            "hint": "Include 'X-CSRF-Token' header matching active session.",
                        }
                    ),
                    403,
                )

            return f(*args, **kwargs)

        setattr(
            decorated_function,
            "__cg_auth_policy__",
            "demo-allowed" if allow_demo else "admin-only",
        )
        return decorated_function

    if _func is not None:
        return decorator(_func)
    return decorator


# ---- Telegram Authorization & Validation ----


def get_authorized_telegram_users() -> Set[str]:
    """Return the set of Telegram user/chat IDs permitted to approve or reject fixes."""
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
    """
    Verify that a Telegram sender ID is on the authorized allowlist (fail-closed).

    Args:
        user_id: Numeric or string Telegram user ID from `callback_query.from.id`.

    Returns:
        True only if an allowlist exists and `user_id` is in it; False otherwise.
    """
    if not user_id:
        return False
    allowed = get_authorized_telegram_users()
    if not allowed:
        # Fail safe: reject all callbacks if no authorized Telegram users are configured.
        return False
    return str(user_id).strip() in allowed


def validate_telegram_callback_data(
    data: str,
    valid_keys: Set[str],
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate and parse a Telegram inline keyboard callback payload (`<action>:<key>`).

    Args:
        data: Raw callback_data string from Telegram update.
        valid_keys: Set of known rule keys (e.g., {"s3", "ct", "sg", "key"}).

    Returns:
        Tuple of `(is_valid, action, key)` where `action` is "ok" or "no".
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
    """
    Mask 12-digit AWS account IDs, AWS access keys, and Telegram bot tokens in logs.

    Args:
        text: Raw log or audit message string.
        mask_enabled: Toggle controlling whether redaction is applied.

    Returns:
        Redacted text safe for storing in SQLite audit logs and displaying in UI.
    """
    if not mask_enabled or not text:
        return text

    # Redact 12-digit AWS account IDs.
    text = RE_ACCOUNT_ID.sub("************", text)
    # Redact AWS Access Key IDs (AKIA / ASIA).
    text = RE_ACCESS_KEY.sub("AKIA****************", text)
    # Redact Telegram bot tokens.
    text = RE_TELEGRAM_TOKEN.sub("<telegram-token>", text)
    # Redact session cookie and CSRF header tokens.
    text = RE_SESSION_COOKIE.sub(r"\1<redacted-session>", text)
    text = RE_CSRF_HEADER.sub(r"\1<redacted-csrf>", text)
    # Redact active session IDs/CSRF tokens currently held in SessionStore.
    with session_store._lock:
        for sid, sdata in session_store._sessions.items():
            if sid and sid in text:
                text = text.replace(sid, "<redacted-session>")
            csrf_tok = sdata.get("csrf_token", "")
            if csrf_tok and csrf_tok in text:
                text = text.replace(csrf_tok, "<redacted-csrf>")
    # Redact active operator API key if present
    if _ACTIVE_API_KEY and _ACTIVE_API_KEY in text:
        text = text.replace(_ACTIVE_API_KEY, "<redacted-api-key>")
    return text


class SensitiveDataLogFilter(logging.Filter):
    """Logging filter that scrubs secrets, keys, and session tokens from all log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_sensitive_data(rendered, mask_enabled=True)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
        except Exception:
            pass
        return True


def install_log_redaction_filter() -> SensitiveDataLogFilter:
    """Attach SensitiveDataLogFilter to root logger and all registered root handlers."""
    flt = SensitiveDataLogFilter()
    root_logger = logging.getLogger()
    if not any(isinstance(f, SensitiveDataLogFilter) for f in root_logger.filters):
        root_logger.addFilter(flt)
    for handler in root_logger.handlers:
        if not any(isinstance(f, SensitiveDataLogFilter) for f in handler.filters):
            handler.addFilter(flt)
    return flt
