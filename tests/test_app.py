"""Comprehensive automated tests for NoSQL DB, attendance CRUD, RBAC, and login/logout/locks."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Config
from app.nosql_db import (
    DuplicateKeyError,
    EmbeddedNoSQLDatabase,
    InvalidQueryError,
    ensure_indexes,
    validate_query_filter,
)
from app.security import hash_password, sanitize_csv_cell, verify_password
from app.seed import seed_initial_data
from app.server import AttendanceHTTPServer
from app.services import AttendanceAppService


class TestClient:
    """Tiny stateful HTTP client with cookie + CSRF handling."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.cookies: dict[str, str] = {}
        self.csrf_token: str | None = None

    def request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        headers: dict[str, str] | None = None,
        include_csrf: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        hdrs: dict[str, str] = {}
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if include_csrf and self.csrf_token and method in ("POST", "PUT", "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf_token
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        # Update cookies
        for k, v in resp.getheaders():
            if k.lower() == "set-cookie":
                pair = v.split(";", 1)[0]
                if "=" in pair:
                    cname, cval = pair.split("=", 1)
                    if "Max-Age=0" in v:
                        self.cookies.pop(cname.strip(), None)
                    else:
                        self.cookies[cname.strip()] = cval.strip()
        conn.close()
        return resp.status, resp_headers, data

    def json_req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        headers: dict[str, str] | None = None,
        include_csrf: bool = True,
    ) -> tuple[int, dict[str, str], dict]:
        status, hdrs, raw = self.request(method, path, body, headers=headers, include_csrf=include_csrf)
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return status, hdrs, parsed


class NoSQLDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_nosql.json"
        self.db = EmbeddedNoSQLDatabase(self.db_path)
        ensure_indexes(self.db)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_crud_operators_and_persistence(self) -> None:
        col = self.db.collection("students")
        doc = col.insert_one(
            {"student_id": "STU-001", "full_name": "Alice Smith", "score": 90, "tags": ["cs"]}
        )
        self.assertEqual(len(doc["_id"]), 24)

        # Unique index enforcement
        with self.assertRaises(DuplicateKeyError):
            col.insert_one({"student_id": "STU-001", "full_name": "Duplicate"})

        # Query operators
        self.assertIsNotNone(col.find_one({"student_id": "STU-001"}))
        self.assertEqual(col.count_documents({"score": {"$gte": 85}}), 1)
        self.assertEqual(col.count_documents({"full_name": {"$regex": "alice"}}), 1)
        self.assertEqual(col.count_documents({"$or": [{"student_id": "X"}, {"score": 90}]}), 1)

        # $inc and $set update
        updated = col.update_one({"_id": doc["_id"]}, {"$inc": {"score": 5}, "$set": {"status": "Active"}})
        self.assertEqual(updated["score"], 95)

        # Reload from disk to verify atomic persistence
        reloaded = EmbeddedNoSQLDatabase(self.db_path)
        self.assertEqual(reloaded.collection("students").find_one({"student_id": "STU-001"})["score"], 95)

        # Upsert compound key
        att = self.db.collection("attendance")
        r1 = att.update_one(
            {"student_ref_id": doc["_id"], "course_code": "CS101", "date": "2026-01-01"},
            {"$set": {"status": "Present"}},
            upsert=True,
        )
        r2 = att.update_one(
            {"student_ref_id": doc["_id"], "course_code": "CS101", "date": "2026-01-01"},
            {"$set": {"status": "Late"}},
            upsert=True,
        )
        self.assertEqual(r1["_id"], r2["_id"])
        self.assertEqual(att.count_documents({}), 1)
        self.assertEqual(r2["status"], "Late")

    def test_query_filter_blocks_unsafe_operators(self) -> None:
        for bad in [{"$where": "1==1"}, {"__proto__": {"x": 1}}, {"score": {"$expr": 1}}, {"name": {"$regex": "["}}]:
            with self.assertRaises(InvalidQueryError):
                validate_query_filter(bad)

    def test_password_hashing_and_csv_neutralization(self) -> None:
        h, s = hash_password("Strong@123")
        self.assertTrue(h.startswith("scrypt$") or h.startswith("pbkdf2$"))
        self.assertTrue(verify_password("Strong@123", h, s))
        self.assertFalse(verify_password("Wrong@123", h, s))
        self.assertFalse(verify_password("Wrong@123", None, None))
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+2"), "'+1+2")
        self.assertEqual(sanitize_csv_cell("Normal Name"), "Normal Name")


class AttendanceAPISecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.config = Config(
            host="127.0.0.1",
            port=0,
            data_dir=Path(self.tmpdir.name),
            db_file_name="api_test.json",
            max_failed_attempts=3,
            lockout_seconds=60,
            idle_lock_seconds=120,
            idle_expire_seconds=600,
            ip_rate_limit_max=100,
        )
        self.db = EmbeddedNoSQLDatabase(self.config.db_path)
        ensure_indexes(self.db)
        seed_initial_data(self.db, include_sample_academics=True)
        self.service = AttendanceAppService(self.db, self.config)
        self.server = AttendanceHTTPServer(("127.0.0.1", 0), self.service, self.config)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmpdir.cleanup()

    def _login(self, username: str, password: str) -> TestClient:
        c = TestClient("127.0.0.1", self.port)
        st, hdrs, data = c.json_req("POST", "/api/auth/login", {"username": username, "password": password})
        self.assertEqual(st, 200, f"Login failed: {data}")
        self.assertIn("HttpOnly", hdrs.get("set-cookie", ""))
        self.assertIn("SameSite=Strict", hdrs.get("set-cookie", ""))
        c.csrf_token = data["csrf_token"]
        return c

    def test_security_headers_and_path_traversal_protection(self) -> None:
        c = TestClient("127.0.0.1", self.port)
        st, hdrs, body = c.request("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("AttendLock", body.decode("utf-8"))
        self.assertIn("script-src 'self'", hdrs["content-security-policy"])
        self.assertEqual(hdrs["x-content-type-options"], "nosniff")
        self.assertEqual(hdrs["x-frame-options"], "DENY")

        # Traversal attempt blocked
        st2, _, _ = c.request("GET", "/../app.py")
        self.assertIn(st2, (403, 404))

    def test_unauthenticated_and_csrf_protection(self) -> None:
        c = TestClient("127.0.0.1", self.port)
        st, _, _ = c.json_req("GET", "/api/dashboard")
        self.assertEqual(st, 401)

        admin = self._login("admin", "Admin@12345!")
        # Missing CSRF token rejected
        st2, _, data2 = admin.json_req(
            "POST",
            "/api/students",
            {
                "student_id": "STU-9999",
                "full_name": "No CSRF",
                "email": "nocsrf@school.edu",
                "department": "CS",
                "year": "1st",
            },
            include_csrf=False,
        )
        self.assertEqual(st2, 403)
        self.assertEqual(data2["code"], "CSRF_INVALID")

    def test_manual_lock_unlock_and_logout_flow(self) -> None:
        admin = self._login("admin", "Admin@12345!")
        # Dashboard works while unlocked
        st, _, _ = admin.json_req("GET", "/api/dashboard")
        self.assertEqual(st, 200)

        # Lock session
        st, _, lock_res = admin.json_req("POST", "/api/auth/lock", {"reason": "manual"})
        self.assertEqual(st, 200)
        self.assertTrue(lock_res["session"]["locked"])

        # All data APIs return 423 SESSION_LOCKED
        st, _, data = admin.json_req("GET", "/api/students")
        self.assertEqual(st, 423)
        self.assertEqual(data["code"], "SESSION_LOCKED")

        # Wrong password does NOT unlock
        st, _, data = admin.json_req("POST", "/api/auth/unlock", {"password": "WrongPassword!"})
        self.assertEqual(st, 401)

        # Correct password unlocks
        st, _, unlock_res = admin.json_req("POST", "/api/auth/unlock", {"password": "Admin@12345!"})
        self.assertEqual(st, 200)
        self.assertFalse(unlock_res["session"]["locked"])

        # Access restored
        st, _, _ = admin.json_req("GET", "/api/students")
        self.assertEqual(st, 200)

        # Lock again, verify logout still works even when locked!
        admin.json_req("POST", "/api/auth/lock", {"reason": "manual"})
        st, _, _ = admin.json_req("POST", "/api/auth/logout")
        self.assertEqual(st, 200)
        st, _, _ = admin.json_req("GET", "/api/dashboard")
        self.assertEqual(st, 401)

    def test_server_side_idle_auto_lock(self) -> None:
        admin = self._login("admin", "Admin@12345!")
        # Simulate inactivity by backdating last_activity_at in the NoSQL sessions collection
        old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=300)).isoformat()
        self.db.collection("sessions").update_many({}, {"$set": {"last_activity_at": old_ts}})

        st, _, data = admin.json_req("GET", "/api/dashboard")
        self.assertEqual(st, 423)
        self.assertEqual(data["code"], "SESSION_LOCKED")

    def test_brute_force_lockout_and_admin_unlock(self) -> None:
        attacker = TestClient("127.0.0.1", self.port)
        # max_failed_attempts is 3 in test config
        st1, _, _ = attacker.json_req("POST", "/api/auth/login", {"username": "teacher", "password": "bad"})
        st2, _, _ = attacker.json_req("POST", "/api/auth/login", {"username": "teacher", "password": "bad"})
        st3, _, d3 = attacker.json_req("POST", "/api/auth/login", {"username": "teacher", "password": "bad"})
        self.assertEqual((st1, st2, st3), (401, 401, 423))
        self.assertEqual(d3["code"], "ACCOUNT_LOCKED")

        # Even valid password is rejected while locked
        st4, _, d4 = attacker.json_req("POST", "/api/auth/login", {"username": "teacher", "password": "Teach@12345!"})
        self.assertEqual(st4, 423)
        self.assertEqual(d4["code"], "ACCOUNT_LOCKED")

        # Admin unlocks teacher
        admin = self._login("admin", "Admin@12345!")
        st_u, _, users_res = admin.json_req("GET", "/api/users")
        self.assertEqual(st_u, 200)
        teacher_doc = next(u for u in users_res["users"] if u["username"] == "teacher")
        self.assertTrue(teacher_doc["is_locked"])

        st_un, _, _ = admin.json_req("POST", f"/api/users/{teacher_doc['_id']}/unlock")
        self.assertEqual(st_un, 200)

        # Now teacher can log in normally
        teacher = self._login("teacher", "Teach@12345!")
        st_ok, _, _ = teacher.json_req("GET", "/api/dashboard")
        self.assertEqual(st_ok, 200)

    def test_rbac_enforcement(self) -> None:
        viewer = self._login("viewer", "View@12345!")
        teacher = self._login("teacher", "Teach@12345!")

        # Viewer can read dashboard & students
        self.assertEqual(viewer.json_req("GET", "/api/students")[0], 200)
        # Viewer cannot add student or access NoSQL explorer or users
        self.assertEqual(
            viewer.json_req(
                "POST",
                "/api/students",
                {
                    "student_id": "STU-5555",
                    "full_name": "Blocked",
                    "email": "b@school.edu",
                    "department": "CS",
                    "year": "1st",
                },
            )[0],
            403,
        )
        self.assertEqual(viewer.json_req("GET", "/api/nosql/stats")[0], 403)
        self.assertEqual(viewer.json_req("GET", "/api/users")[0], 403)

        # Teacher can add student & take attendance, but cannot access NoSQL explorer or delete students
        st, _, created = teacher.json_req(
            "POST",
            "/api/students",
            {
                "student_id": "STU-7777",
                "full_name": "Test Student",
                "email": "test77@school.edu",
                "department": "Computer Science",
                "year": "2nd Year",
            },
        )
        self.assertEqual(st, 201)
        sid = created["student"]["_id"]
        self.assertEqual(teacher.json_req("GET", "/api/nosql/stats")[0], 403)
        self.assertEqual(teacher.json_req("DELETE", f"/api/students/{sid}")[0], 403)

    def test_student_course_attendance_crud_and_nosql_redaction(self) -> None:
        admin = self._login("admin", "Admin@12345!")

        # Create course
        st, _, c_res = admin.json_req(
            "POST",
            "/api/courses",
            {"code": "AI401", "name": "Applied AI", "instructor": "Dr. Rao", "schedule": "Thu 15:00"},
        )
        self.assertEqual(st, 201)
        cid = c_res["course"]["_id"]

        # Create student
        st, _, s_res = admin.json_req(
            "POST",
            "/api/students",
            {
                "student_id": "STU-8888",
                "full_name": "Zara Khan",
                "email": "zara@school.edu",
                "department": "AI",
                "year": "4th Year",
                "phone": "+1-555-8888",
            },
        )
        self.assertEqual(st, 201)
        sid = s_res["student"]["_id"]

        # Duplicate rejected
        st_dup, _, _ = admin.json_req(
            "POST",
            "/api/students",
            {
                "student_id": "STU-8888",
                "full_name": "Dup",
                "email": "dup@school.edu",
                "department": "AI",
                "year": "4th Year",
            },
        )
        self.assertEqual(st_dup, 409)

        # Save bulk attendance (twice -> idempotent upsert, no duplicate!)
        today = dt.date.today().isoformat()
        st, _, save1 = admin.json_req(
            "POST",
            "/api/attendance/bulk",
            {
                "course_code": "AI401",
                "date": today,
                "records": [{"student_ref_id": sid, "status": "Present", "remarks": "On time"}],
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(save1["saved"], 1)

        st, _, _ = admin.json_req(
            "POST",
            "/api/attendance/bulk",
            {
                "course_code": "AI401",
                "date": today,
                "records": [{"student_ref_id": sid, "status": "Late", "remarks": "5 min late"}],
            },
        )
        self.assertEqual(st, 200)

        # Verify upsert kept exactly 1 record and updated status to Late
        st, _, att_res = admin.json_req("GET", f"/api/attendance?course_code=AI401&from_date={today}&to_date={today}")
        self.assertEqual(st, 200)
        self.assertEqual(att_res["total_matched"], 1)
        self.assertEqual(att_res["records"][0]["status"], "Late")

        # Profile endpoint works
        st, _, prof = admin.json_req("GET", f"/api/students/{sid}")
        self.assertEqual(st, 200)
        self.assertEqual(prof["summary"]["late"], 1)

        # CSV export works
        st, hdrs, csv_bytes = admin.request("GET", "/api/attendance/export?course_code=AI401")
        self.assertEqual(st, 200)
        self.assertIn("text/csv", hdrs["content-type"])
        self.assertIn("Zara Khan", csv_bytes.decode("utf-8"))

        # NoSQL Explorer redacts sensitive password hashes and session tokens
        st, _, q_users = admin.json_req("POST", "/api/nosql/query", {"collection": "users", "filter": "{}"})
        self.assertEqual(st, 200)
        self.assertEqual(q_users["documents"][0]["password_hash"], "[REDACTED]")
        self.assertEqual(q_users["documents"][0]["password_salt"], "[REDACTED]")

        st, _, q_sess = admin.json_req("POST", "/api/nosql/query", {"collection": "sessions", "filter": "{}"})
        self.assertEqual(st, 200)
        self.assertEqual(q_sess["documents"][0]["token_hash"], "[REDACTED]")
        self.assertEqual(q_sess["documents"][0]["csrf_token"], "[REDACTED]")

        # Unsafe query rejected in explorer
        st, _, _ = admin.json_req("POST", "/api/nosql/query", {"collection": "users", "filter": '{"$where":"true"}'})
        self.assertEqual(st, 400)

        # Clean up student & course
        self.assertEqual(admin.json_req("DELETE", f"/api/students/{sid}")[0], 200)
        self.assertEqual(admin.json_req("DELETE", f"/api/courses/{cid}")[0], 200)

    def test_change_password_and_session_revocation(self) -> None:
        s1 = self._login("viewer", "View@12345!")
        s2 = self._login("viewer", "View@12345!")

        # s1 changes password -> s2 must be revoked immediately!
        st, _, _ = s1.json_req(
            "POST",
            "/api/auth/change-password",
            {"current_password": "View@12345!", "new_password": "NewView@999!"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(s1.json_req("GET", "/api/dashboard")[0], 200)
        self.assertEqual(s2.json_req("GET", "/api/dashboard")[0], 401)

        # Weak password rejected
        st_w, _, _ = s1.json_req(
            "POST",
            "/api/auth/change-password",
            {"current_password": "NewView@999!", "new_password": "weak"},
        )
        self.assertEqual(st_w, 400)

    def test_vercel_serverless_handler_standalone(self) -> None:
        """Verify api/index.py works without a custom ThreadingHTTPServer wrapper."""
        import http.server
        import os

        os.environ["DATA_DIR"] = self.tmpdir.name
        os.environ["DB_FILE_NAME"] = "vercel_test.json"
        import importlib
        import app.bootstrap as bootstrap_mod
        import api.index as vercel_mod

        bootstrap_mod._cached_bundle = None
        vercel_mod.handler._default_config = None
        vercel_mod.handler._default_service = None
        importlib.reload(vercel_mod)
        # Plain HTTPServer has NO .service or .config attributes, matching Vercel's shim
        plain_server = http.server.HTTPServer(("127.0.0.1", 0), vercel_mod.handler)
        v_port = plain_server.server_address[1]
        v_thread = threading.Thread(target=plain_server.serve_forever, daemon=True)
        v_thread.start()
        try:
            c = TestClient("127.0.0.1", v_port)
            st, hdrs, data = c.json_req("GET", "/api/health")
            self.assertEqual(st, 200)
            self.assertEqual(data["status"], "ok")
            self.assertIn("nosniff", hdrs.get("x-content-type-options", ""))

            # Rewrite fallback paths (/api and /api/index) return health OK
            st_idx, _, data_idx = c.json_req("GET", "/api/index")
            self.assertEqual(st_idx, 200)
            self.assertEqual(data_idx["status"], "ok")

            # HTTPS proxy headers set Secure cookie & honor X-Forwarded-Host
            st_l, hdrs_l, login_data = c.json_req(
                "POST",
                "/api/auth/login",
                {"username": "admin", "password": "Admin@12345!"},
                headers={
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "attendlock.vercel.app",
                    "Origin": "https://attendlock.vercel.app",
                    "X-Forwarded-For": "203.0.113.10, 10.0.0.1",
                },
            )
            self.assertEqual(st_l, 200, f"Vercel login failed: {login_data}")
            self.assertIn("Secure", hdrs_l.get("set-cookie", ""))
            c.csrf_token = login_data["csrf_token"]

            # Cross-origin rejected even behind proxy
            st_x, _, _ = c.json_req(
                "POST",
                "/api/auth/lock",
                {"reason": "manual"},
                headers={
                    "X-Forwarded-Host": "attendlock.vercel.app",
                    "Origin": "https://evil.example",
                },
            )
            self.assertEqual(st_x, 403)
        finally:
            plain_server.shutdown()
            plain_server.server_close()
            v_thread.join(timeout=2)
            os.environ.pop("DATA_DIR", None)
            os.environ.pop("DB_FILE_NAME", None)
            bootstrap_mod._cached_bundle = None
            vercel_mod.handler._default_config = None
            vercel_mod.handler._default_service = None


if __name__ == "__main__":
    unittest.main(verbosity=2)
