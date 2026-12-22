"""Vercel Python serverless function entrypoint for all /api/* routes."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.bootstrap import get_shared_app
from app.server import AttendanceRequestHandler


class handler(AttendanceRequestHandler):
    """Serverless HTTP handler discovered by Vercel's @vercel/python runtime."""

    def _ensure_initialized(self) -> None:
        if self._default_service is None or self._default_config is None:
            cfg, svc = get_shared_app()
            type(self)._default_config = cfg
            type(self)._default_service = svc

    def _dispatch(self, method: str) -> None:
        self._ensure_initialized()
        super()._dispatch(method)
