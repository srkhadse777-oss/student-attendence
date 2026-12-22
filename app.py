"""Entry point for running AttendLock locally (python app.py)."""

from __future__ import annotations

import signal
import sys

from app.bootstrap import build_app
from app.server import AttendanceHTTPServer


def main() -> int:
    config, service = build_app()
    db = service.db
    server = AttendanceHTTPServer((config.host, config.port), service, config)

    url = f"http://{config.host}:{config.port}"
    print("=" * 64)
    print("  AttendLock — Student Attendance Management System")
    print("=" * 64)
    print(f"  Server URL     : {url}")
    print(f"  NoSQL Backend  : {db.backend_name}")
    if config.db_backend != "mongodb":
        print(f"  NoSQL File     : {config.db_path}")
    print(f"  Lockout Policy : {config.max_failed_attempts} failed attempts -> {config.lockout_seconds // 60} min lock")
    print(f"  Idle Auto-Lock : {config.idle_lock_seconds // 60} min | Idle Logout: {config.idle_expire_seconds // 60} min")
    print("-" * 64)
    print("  Demo Accounts (change passwords after first login):")
    print("    admin   / Admin@12345!  (Full access + NoSQL Explorer)")
    print("    teacher / Teach@12345!  (Attendance + Students)")
    print("    viewer  / View@12345!   (Read-only reports)")
    print("=" * 64)

    def _shutdown(signum: int, _frame: object) -> None:
        print(f"\nShutting down cleanly (signal {signum})...")
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
