"""Threaded HTTP server exposing the REST API and strict-CSP static frontend."""

from __future__ import annotations

import http.cookies
import http.server
import json
import mimetypes
import re
import urllib.parse
from pathlib import Path
from typing import Any

from app.config import Config
from app.security import constant_time_equals
from app.services import AppError, AttendanceAppService

mimetypes.add_type("application/javascript; charset=utf-8", ".js")
mimetypes.add_type("text/css; charset=utf-8", ".css")
mimetypes.add_type("image/svg+xml", ".svg")


class AttendanceHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: AttendanceAppService,
        config: Config,
    ) -> None:
        self.service = service
        self.config = config
        super().__init__(server_address, AttendanceRequestHandler)


class AttendanceRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _default_service: AttendanceAppService | None = None
    _default_config: Config | None = None

    @property
    def app_service(self) -> AttendanceAppService:
        srv = getattr(self, "server", None)
        if srv is not None and hasattr(srv, "service"):
            return srv.service
        if self._default_service is not None:
            return self._default_service
        raise RuntimeError("AttendanceAppService is not initialized.")

    @property
    def app_config(self) -> Config:
        srv = getattr(self, "server", None)
        if srv is not None and hasattr(srv, "config"):
            return srv.config
        if self._default_config is not None:
            return self._default_config
        raise RuntimeError("Config is not initialized.")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Concise server log (never logs bodies, cookies, or credentials)
        print(f"[HTTP] {self._client_ip()} - {format % args}")

    # ------------------------------------------------------------ Helpers
    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Vercel-Forwarded-For") or self.headers.get("X-Forwarded-For")
        if forwarded:
            first = forwarded.split(",", 1)[0].strip()
            if first:
                return first
        addr = getattr(self, "client_address", None)
        return addr[0] if addr else "unknown"

    def _is_secure_request(self) -> bool:
        if self.app_config.force_secure_cookie:
            return True
        proto = self.headers.get("X-Forwarded-Proto", "")
        return proto.split(",", 1)[0].strip().lower() == "https"

    def _apply_security_headers(self, *, is_api: bool = False) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; "
            "form-action 'self'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        if is_api:
            self.send_header("Cache-Control", "no-store, private")
            self.send_header("Pragma", "no-cache")
        else:
            self.send_header("Cache-Control", "no-store")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        set_cookie: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers(is_api=True)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if status >= 400 or (not getattr(self, "_body_read", False) and self.headers.get("Content-Length", "0") != "0"):
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_download(
        self, content: str, content_type: str, filename: str
    ) -> None:
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", filename)
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers(is_api=True)
        self.end_headers()
        self.wfile.write(body)

    def _build_session_cookie(self, token: str, *, clear: bool = False) -> str:
        name = self.app_config.session_cookie_name
        parts = [f"{name}={'deleted' if clear else token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if clear:
            parts.append("Max-Age=0")
        else:
            parts.append(f"Max-Age={self.app_config.max_session_seconds}")
        if self._is_secure_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _get_session_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(cookie_header)
        except http.cookies.CookieError:
            return None
        morsel = jar.get(self.app_config.session_cookie_name)
        return morsel.value if morsel and morsel.value else None

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise AppError(400, "Invalid Content-Length header.", code="BAD_REQUEST") from exc
        if length < 0 or length > self.app_config.max_request_body_bytes:
            raise AppError(413, "Request payload is too large.", code="PAYLOAD_TOO_LARGE")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        self._body_read = True
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AppError(400, "Request body must be valid JSON.", code="INVALID_JSON") from exc
        if not isinstance(parsed, dict):
            raise AppError(400, "JSON payload must be an object.", code="INVALID_JSON")
        return parsed

    def _check_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            return
        parsed = urllib.parse.urlparse(origin)
        raw_host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
        host = raw_host.split(",", 1)[0].strip()
        if parsed.netloc and host and parsed.netloc.lower() != host.lower():
            raise AppError(403, "Cross-origin request rejected.", code="CSRF_ORIGIN_MISMATCH")

    def _require_auth(
        self,
        *,
        roles: tuple[str, ...] | None = None,
        allow_locked: bool = False,
        require_csrf: bool = False,
        touch_activity: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        session, user = self.app_service.authenticate_session(
            self._get_session_token(),
            allow_locked=allow_locked,
            touch_activity=touch_activity,
        )
        if require_csrf:
            self._check_origin()
            header_token = self.headers.get("X-CSRF-Token")
            if not constant_time_equals(header_token, session.get("csrf_token")):
                raise AppError(403, "Invalid or missing CSRF token.", code="CSRF_INVALID")
        if roles is not None and user.get("role") not in roles:
            raise AppError(
                403,
                "You do not have permission to perform this action.",
                code="FORBIDDEN",
            )
        return session, user

    # ------------------------------------------------------------- Static
    def _serve_static(self, raw_path: str) -> None:
        static_dir = self.app_config.static_dir.resolve()
        rel = raw_path.lstrip("/")
        if not rel or rel == "/":
            rel = "index.html"
        # Prevent path traversal
        candidate = (static_dir / rel).resolve()
        try:
            candidate.relative_to(static_dir)
        except ValueError:
            self._send_json(403, {"error": "Forbidden path."})
            return

        if not candidate.exists() or not candidate.is_file():
            # SPA fallback for non-API routes without extension
            if "." not in Path(rel).name:
                candidate = static_dir / "index.html"
            else:
                self._send_json(404, {"error": "Not found."})
                return

        data = candidate.read_bytes()
        mime, _ = mimetypes.guess_type(str(candidate))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") and "charset" not in content_type:
            content_type += "; charset=utf-8"

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._apply_security_headers(is_api=False)
        self.end_headers()
        self.wfile.write(data)

    # ------------------------------------------------------------ Dispatch
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        self._body_read = False
        parsed = urllib.parse.urlparse(self.path)
        raw_path = parsed.path or "/"
        path = raw_path.rstrip("/") if raw_path != "/" else "/"
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        if path != "/api" and not path.startswith("/api/"):
            if method != "GET":
                self._send_json(405, {"error": "Method not allowed."})
                return
            self._serve_static(raw_path)
            return

        try:
            self._route_api(method, path, qs)
        except AppError as exc:
            headers = {}
            if exc.status == 429 and "retry_after" in exc.extra:
                headers["Retry-After"] = str(exc.extra["retry_after"])
            payload = {"error": exc.message, "code": exc.code, **exc.extra}
            self._send_json(exc.status, payload, extra_headers=headers)
        except Exception as exc:  # pragma: no cover - defensive catch
            print(f"[ERROR] Unhandled exception on {method} {path}: {exc!r}")
            self._send_json(500, {"error": "Internal server error.", "code": "SERVER_ERROR"})

    def _route_api(self, method: str, path: str, qs: dict[str, str]) -> None:
        svc = self.app_service
        cfg = self.app_config
        ip = self._client_ip()
        ua = self.headers.get("User-Agent", "")

        # --- Health ---
        if method == "GET" and path in ("/api", "/api/index", "/api/index.py", "/api/health"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "backend": svc.db.backend_name,
                    "ephemeral_storage": cfg.ephemeral_storage,
                },
            )
            return

        # --- Auth ---
        if method == "POST" and path == "/api/auth/login":
            self._check_origin()
            body = self._read_json_body()
            result = svc.login(body.get("username"), body.get("password"), ip, ua)
            cookie = self._build_session_cookie(result["raw_token"])
            self._send_json(
                200,
                {
                    "user": result["user"],
                    "session": result["session"],
                    "csrf_token": result["csrf_token"],
                    "backend": svc.db.backend_name,
                },
                set_cookie=cookie,
            )
            return

        if method == "GET" and path == "/api/auth/me":
            # allow_locked=True so page refresh while locked shows the Lock Screen!
            session, user = self._require_auth(allow_locked=True, touch_activity=False)
            self._send_json(
                200,
                {
                    "user": {
                        "_id": user["_id"],
                        "username": user["username"],
                        "full_name": user["full_name"],
                        "email": user["email"],
                        "role": user["role"],
                        "last_login_at": user.get("last_login_at"),
                    },
                    "session": svc._public_session(session),
                    "csrf_token": session.get("csrf_token"),
                    "backend": svc.db.backend_name,
                },
            )
            return

        if method == "POST" and path == "/api/auth/lock":
            session, user = self._require_auth(allow_locked=True, require_csrf=True, touch_activity=False)
            body = self._read_json_body()
            reason = str(body.get("reason", "manual"))
            pub = svc.lock_session(session, user, ip, reason=reason)
            self._send_json(200, {"session": pub, "message": "Session locked."})
            return

        if method == "POST" and path == "/api/auth/unlock":
            session, user = self._require_auth(allow_locked=True, require_csrf=True, touch_activity=False)
            body = self._read_json_body()
            pub = svc.unlock_session(session, user, body.get("password"), ip)
            self._send_json(200, {"session": pub, "message": "Session unlocked."})
            return

        if method == "POST" and path == "/api/auth/logout":
            # Always allow logout even if locked
            session, user = self._require_auth(allow_locked=True, require_csrf=True, touch_activity=False)
            svc.logout(session, user, ip)
            self._send_json(
                200,
                {"message": "Signed out safely."},
                set_cookie=self._build_session_cookie("", clear=True),
            )
            return

        if method == "POST" and path == "/api/auth/logout-all":
            session, user = self._require_auth(require_csrf=True)
            count = svc.logout_all(user, ip)
            self._send_json(
                200,
                {"revoked": count, "message": "Signed out from all devices."},
                set_cookie=self._build_session_cookie("", clear=True),
            )
            return

        if method == "POST" and path == "/api/auth/change-password":
            session, user = self._require_auth(require_csrf=True)
            body = self._read_json_body()
            svc.change_password(
                user, session, body.get("current_password"), body.get("new_password"), ip
            )
            self._send_json(200, {"message": "Password changed successfully."})
            return

        # --- Dashboard ---
        if method == "GET" and path == "/api/dashboard":
            _, user = self._require_auth()
            self._send_json(200, svc.get_dashboard(role=user.get("role", "viewer")))
            return

        # --- Students ---
        if method == "GET" and path == "/api/students/export":
            self._require_auth()
            csv_data = svc.export_students_csv()
            self._send_download(csv_data, "text/csv; charset=utf-8", "students_export.csv")
            return

        if method == "GET" and path == "/api/students":
            self._require_auth()
            students = svc.list_students(
                search=qs.get("search", ""),
                department=qs.get("department", ""),
                status=qs.get("status", ""),
            )
            self._send_json(200, {"students": students})
            return

        if method == "POST" and path == "/api/students":
            _, user = self._require_auth(roles=("admin", "teacher"), require_csrf=True)
            created = svc.create_student(self._read_json_body(), user, ip)
            self._send_json(201, {"student": created})
            return

        m_stu = re.fullmatch(r"/api/students/([a-fA-F0-9]{12,32})", path)
        if m_stu:
            sid = m_stu.group(1)
            if method == "GET":
                self._require_auth()
                self._send_json(200, svc.get_student_profile(sid))
                return
            if method == "PUT":
                _, user = self._require_auth(roles=("admin", "teacher"), require_csrf=True)
                updated = svc.update_student(sid, self._read_json_body(), user, ip)
                self._send_json(200, {"student": updated})
                return
            if method == "DELETE":
                _, user = self._require_auth(roles=("admin",), require_csrf=True)
                self._send_json(200, svc.delete_student(sid, user, ip))
                return

        # --- Courses ---
        if method == "GET" and path == "/api/courses":
            self._require_auth()
            self._send_json(200, {"courses": svc.list_courses()})
            return

        if method == "POST" and path == "/api/courses":
            _, user = self._require_auth(roles=("admin",), require_csrf=True)
            created = svc.create_course(self._read_json_body(), user, ip)
            self._send_json(201, {"course": created})
            return

        m_course = re.fullmatch(r"/api/courses/([a-fA-F0-9]{12,32})", path)
        if m_course:
            cid = m_course.group(1)
            if method == "PUT":
                _, user = self._require_auth(roles=("admin",), require_csrf=True)
                updated = svc.update_course(cid, self._read_json_body(), user, ip)
                self._send_json(200, {"course": updated})
                return
            if method == "DELETE":
                _, user = self._require_auth(roles=("admin",), require_csrf=True)
                self._send_json(200, svc.delete_course(cid, user, ip))
                return

        # --- Attendance ---
        if method == "GET" and path == "/api/attendance/sheet":
            self._require_auth()
            sheet = svc.get_attendance_sheet(qs.get("course_code", ""), qs.get("date", ""))
            self._send_json(200, sheet)
            return

        if method == "POST" and path == "/api/attendance/bulk":
            _, user = self._require_auth(roles=("admin", "teacher"), require_csrf=True)
            res = svc.save_bulk_attendance(self._read_json_body(), user, ip)
            self._send_json(200, res)
            return

        if method == "GET" and path == "/api/attendance/export":
            self._require_auth()
            csv_data = svc.export_attendance_csv(
                course_code=qs.get("course_code", ""),
                status=qs.get("status", ""),
                from_date=qs.get("from_date", ""),
                to_date=qs.get("to_date", ""),
                search=qs.get("search", ""),
            )
            self._send_download(csv_data, "text/csv; charset=utf-8", "attendance_report.csv")
            return

        if method == "GET" and path == "/api/attendance":
            self._require_auth()
            res = svc.list_attendance_records(
                course_code=qs.get("course_code", ""),
                status=qs.get("status", ""),
                from_date=qs.get("from_date", ""),
                to_date=qs.get("to_date", ""),
                search=qs.get("search", ""),
            )
            self._send_json(200, res)
            return

        m_att = re.fullmatch(r"/api/attendance/([a-fA-F0-9]{12,32})", path)
        if m_att and method == "DELETE":
            _, user = self._require_auth(roles=("admin", "teacher"), require_csrf=True)
            self._send_json(200, svc.delete_attendance_record(m_att.group(1), user, ip))
            return

        # --- Admin: Users & Audit ---
        if method == "GET" and path == "/api/users":
            self._require_auth(roles=("admin",))
            self._send_json(200, {"users": svc.list_users()})
            return

        if method == "POST" and path == "/api/users":
            _, user = self._require_auth(roles=("admin",), require_csrf=True)
            created = svc.create_user(self._read_json_body(), user, ip)
            self._send_json(201, {"user": created})
            return

        m_unlock = re.fullmatch(r"/api/users/([a-fA-F0-9]{12,32})/unlock", path)
        if m_unlock and method == "POST":
            _, user = self._require_auth(roles=("admin",), require_csrf=True)
            self._send_json(200, {"user": svc.unlock_user_account(m_unlock.group(1), user, ip)})
            return

        m_status = re.fullmatch(r"/api/users/([a-fA-F0-9]{12,32})/status", path)
        if m_status and method == "POST":
            _, user = self._require_auth(roles=("admin",), require_csrf=True)
            body = self._read_json_body()
            is_active = bool(body.get("is_active", True))
            self._send_json(200, {"user": svc.toggle_user_active(m_status.group(1), is_active, user, ip)})
            return

        if method == "GET" and path == "/api/audit-logs":
            self._require_auth(roles=("admin",))
            try:
                limit = int(qs.get("limit", "120"))
            except ValueError:
                limit = 120
            self._send_json(200, {"logs": svc.list_audit_logs(limit=limit)})
            return

        # --- Admin: NoSQL Explorer ---
        if method == "GET" and path == "/api/nosql/stats":
            self._require_auth(roles=("admin",))
            self._send_json(200, svc.nosql_overview())
            return

        if method == "POST" and path == "/api/nosql/query":
            self._require_auth(roles=("admin",), require_csrf=True)
            body = self._read_json_body()
            col = str(body.get("collection", "")).strip()
            flt = body.get("filter", {})
            try:
                limit = int(body.get("limit", 50))
            except (TypeError, ValueError):
                limit = 50
            self._send_json(200, svc.nosql_query(col, flt, limit=limit))
            return

        if method == "GET" and path == "/api/nosql/export":
            _, user = self._require_auth(roles=("admin",))
            snapshot = svc.nosql_export_snapshot(user, ip)
            self._send_download(
                snapshot, "application/json; charset=utf-8", "nosql_backup_sanitized.json"
            )
            return

        raise AppError(404, f"API endpoint not found: {method} {path}", code="NOT_FOUND")
