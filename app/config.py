"""Application configuration loaded from environment variables with safe defaults."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, value)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _is_serverless() -> bool:
    return bool(os.getenv("VERCEL") or os.getenv("AWS_LAMBDA_FUNCTION_NAME"))


def _default_data_dir() -> Path:
    raw = os.getenv("DATA_DIR")
    if raw:
        return Path(raw)
    if _is_serverless():
        return Path(tempfile.gettempdir()) / "attendlock_data"
    return BASE_DIR / "data"


@dataclass(frozen=True)
class Config:
    host: str = field(default_factory=lambda: os.getenv("APP_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("APP_PORT", 8080, 1))

    # Database backend: "embedded" (default JSON document NoSQL) or "mongodb" (requires pymongo)
    db_backend: str = field(default_factory=lambda: os.getenv("DB_BACKEND", "embedded").strip().lower())
    data_dir: Path = field(default_factory=_default_data_dir)
    db_file_name: str = field(default_factory=lambda: os.getenv("DB_FILE_NAME", "attendance_nosql.json"))
    mongo_uri: str = field(default_factory=lambda: os.getenv("MONGO_URI", "mongodb://localhost:27017"))
    mongo_db_name: str = field(default_factory=lambda: os.getenv("MONGO_DB", "student_attendance"))
    is_serverless: bool = field(default_factory=_is_serverless)

    # Security & Lockout settings
    session_cookie_name: str = "attend_session"
    force_secure_cookie: bool = field(default_factory=lambda: _env_bool("FORCE_SECURE_COOKIE", _is_serverless()))
    max_failed_attempts: int = _env_int("MAX_FAILED_ATTEMPTS", 5, 1)
    lockout_seconds: int = _env_int("LOCKOUT_SECONDS", 900, 10)  # 15 minutes
    idle_lock_seconds: int = _env_int("IDLE_LOCK_SECONDS", 300, 10)  # 5 minutes auto-lock
    idle_expire_seconds: int = _env_int("IDLE_EXPIRE_SECONDS", 1800, 30)  # 30 minutes auto-logout
    max_session_seconds: int = _env_int("MAX_SESSION_SECONDS", 28800, 60)  # 8 hours absolute
    ip_rate_limit_max: int = _env_int("IP_RATE_LIMIT_MAX", 25, 3)
    ip_rate_limit_window_seconds: int = _env_int("IP_RATE_LIMIT_WINDOW_SECONDS", 300, 10)
    max_request_body_bytes: int = _env_int("MAX_REQUEST_BODY_BYTES", 1024 * 1024, 1024)  # 1 MB

    # Static frontend assets live in public/ so Vercel Edge CDN serves them directly.
    static_dir: Path = BASE_DIR / "public"

    @property
    def db_path(self) -> Path:
        return self.data_dir / self.db_file_name

    @property
    def ephemeral_storage(self) -> bool:
        return self.is_serverless and self.db_backend != "mongodb"


ALLOWED_ROLES = ("admin", "teacher", "viewer")
ALLOWED_ATTENDANCE_STATUSES = ("Present", "Absent", "Late", "Excused")
ALLOWED_STUDENT_STATUSES = ("Active", "Inactive")
SENSITIVE_FIELDS = frozenset({"password_hash", "password_salt", "token_hash", "csrf_token"})
