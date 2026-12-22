"""Security primitives: password hashing, CSRF, rate limiting, validation, and sanitization."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any

from app.config import SENSITIVE_FIELDS

# Regex validators
USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$")
STUDENT_ID_RE = re.compile(r"^[A-Z0-9_-]{3,24}$")
COURSE_CODE_RE = re.compile(r"^[A-Z0-9_-]{2,16}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PHONE_RE = re.compile(r"^[0-9+\-() ]{0,24}$")

# Precomputed dummy hash parameters for constant-time missing-user login checks
_DUMMY_SALT = b"0" * 16


def _scrypt_available() -> bool:
    return hasattr(hashlib, "scrypt")


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Hash a password with memory-hard scrypt (fallback: PBKDF2-HMAC-SHA256)."""
    if salt_hex is None:
        salt = secrets.token_bytes(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    pw_bytes = password.encode("utf-8")
    if _scrypt_available():
        dk = hashlib.scrypt(pw_bytes, salt=salt, n=16384, r=8, p=1, dklen=32)
        return f"scrypt${dk.hex()}", salt_hex
    dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt, 600_000, dklen=32)
    return f"pbkdf2${dk.hex()}", salt_hex


def verify_password(password: str, stored_hash: str | None, salt_hex: str | None) -> bool:
    """Verify a password in constant time. Safe even when user does not exist."""
    if not stored_hash or not salt_hex:
        # Execute a dummy derivation so timing does not leak account existence
        hash_password(password, _DUMMY_SALT.hex())
        return False
    try:
        computed, _ = hash_password(password, salt_hex)
    except ValueError:
        return False
    return hmac.compare_digest(computed, stored_hash)


def validate_password_strength(password: str) -> str | None:
    """Return an error message if password does not meet strength policy, else None."""
    if not isinstance(password, str):
        return "Password must be text."
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password must be at most 128 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character."
    return None


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(24)


def hash_token(token: str) -> str:
    """Hash session tokens with SHA-256 before storing in the NoSQL database."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a, b)


def redact_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Strip or redact sensitive authentication fields before returning documents."""
    cleaned: dict[str, Any] = {}
    for key, value in doc.items():
        if key in SENSITIVE_FIELDS:
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = value
    return cleaned


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    """Return safe user profile fields for API responses."""
    return {
        "_id": user.get("_id"),
        "username": user.get("username"),
        "full_name": user.get("full_name"),
        "email": user.get("email"),
        "role": user.get("role"),
        "is_active": bool(user.get("is_active", True)),
        "failed_attempts": int(user.get("failed_attempts", 0)),
        "locked_until": user.get("locked_until"),
        "last_login_at": user.get("last_login_at"),
        "created_at": user.get("created_at"),
        "updated_at": user.get("updated_at"),
    }


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in exported CSV files."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def parse_iso_datetime(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        return None


def validate_date_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not DATE_RE.match(s):
        return None
    try:
        dt.date.fromisoformat(s)
    except ValueError:
        return None
    return s


def today_str() -> str:
    return dt.date.today().isoformat()


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


class RateLimiter:
    """Simple thread-safe sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
