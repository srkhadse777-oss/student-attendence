"""Thread-safe shared bootstrapper for both local server (app.py) and Vercel (api/index.py)."""

from __future__ import annotations

import threading

from app.config import Config
from app.nosql_db import create_database, ensure_indexes
from app.seed import seed_initial_data
from app.services import AttendanceAppService

_init_lock = threading.Lock()
_cached_bundle: tuple[Config, AttendanceAppService] | None = None


def build_app(config: Config | None = None) -> tuple[Config, AttendanceAppService]:
    """Create a fresh Config + initialized NoSQL DB + AttendanceAppService."""
    cfg = config or Config()
    db = create_database(
        backend=cfg.db_backend,
        file_path=cfg.db_path,
        mongo_uri=cfg.mongo_uri,
        mongo_db_name=cfg.mongo_db_name,
    )
    ensure_indexes(db)
    seed_initial_data(db, include_sample_academics=True)
    return cfg, AttendanceAppService(db, cfg)


def get_shared_app() -> tuple[Config, AttendanceAppService]:
    """Lazily initialize and reuse the app singleton across warm serverless invocations."""
    global _cached_bundle
    if _cached_bundle is None:
        with _init_lock:
            if _cached_bundle is None:
                _cached_bundle = build_app()
    return _cached_bundle
