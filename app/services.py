"""Business logic layer for authentication, locking, students, courses, attendance, and NoSQL explorer."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import math
from typing import Any

from app.config import (
    ALLOWED_ATTENDANCE_STATUSES,
    ALLOWED_ROLES,
    ALLOWED_STUDENT_STATUSES,
    Config,
)
from app.nosql_db import (
    DuplicateKeyError,
    EmbeddedNoSQLDatabase,
    InvalidQueryError,
    MongoNoSQLDatabase,
    utc_now_iso,
    validate_query_filter,
)
from app.security import (
    COURSE_CODE_RE,
    EMAIL_RE,
    PHONE_RE,
    STUDENT_ID_RE,
    USERNAME_RE,
    RateLimiter,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token,
    parse_iso_datetime,
    public_user,
    redact_document,
    sanitize_csv_cell,
    today_str,
    utc_now,
    validate_date_str,
    validate_password_strength,
    verify_password,
)

Database = EmbeddedNoSQLDatabase | MongoNoSQLDatabase


class AppError(Exception):
    """Structured domain error mapped directly to HTTP status codes."""

    def __init__(
        self,
        status: int,
        message: str,
        *,
        code: str = "ERROR",
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.extra = extra or {}


class AttendanceAppService:
    def __init__(self, db: Database, config: Config) -> None:
        self.db = db
        self.config = config
        self.login_limiter = RateLimiter(
            config.ip_rate_limit_max, config.ip_rate_limit_window_seconds
        )

    # ------------------------------------------------------------------ Audit
    def audit(
        self,
        actor: str,
        role: str,
        action: str,
        target: str,
        details: str,
        ip_address: str = "",
    ) -> None:
        self.db.collection("audit_logs").insert_one(
            {
                "actor": actor,
                "role": role,
                "action": action,
                "target": target,
                "details": details[:400],
                "ip_address": ip_address,
                "timestamp": utc_now_iso(),
            }
        )

    def _remaining_lock_seconds(self, user: dict[str, Any]) -> int:
        locked_until = parse_iso_datetime(user.get("locked_until"))
        if not locked_until:
            return 0
        diff = (locked_until - utc_now()).total_seconds()
        return max(0, int(math.ceil(diff)))

    def _record_failed_attempt(
        self, user: dict[str, Any], ip_address: str, action: str
    ) -> tuple[bool, int, int]:
        """Increment failed login counter and lock account once threshold is reached.

        Returns (is_now_locked, remaining_attempts, retry_after_seconds).
        """
        users = self.db.collection("users")
        attempts = int(user.get("failed_attempts", 0)) + 1
        if attempts >= self.config.max_failed_attempts:
            locked_until = (
                utc_now() + dt.timedelta(seconds=self.config.lockout_seconds)
            ).isoformat()
            users.update_one(
                {"_id": user["_id"]},
                {"$set": {"failed_attempts": attempts, "locked_until": locked_until}},
            )
            # Revoke any active sessions for safety on brute-force lockout
            self.db.collection("sessions").update_many(
                {"user_id": user["_id"], "revoked": False},
                {"$set": {"revoked": True, "revoked_reason": "account_locked"}},
            )
            self.audit(
                user["username"],
                user["role"],
                "ACCOUNT_LOCKED",
                user["username"],
                f"Account locked for {self.config.lockout_seconds}s after {attempts} failed attempts.",
                ip_address,
            )
            return True, 0, self.config.lockout_seconds

        users.update_one({"_id": user["_id"]}, {"$set": {"failed_attempts": attempts}})
        remaining = self.config.max_failed_attempts - attempts
        self.audit(
            user["username"],
            user["role"],
            action,
            user["username"],
            f"Failed attempt {attempts}/{self.config.max_failed_attempts}.",
            ip_address,
        )
        return False, remaining, 0

    # --------------------------------------------------------- Auth & Sessions
    def login(
        self, username: Any, password: Any, ip_address: str, user_agent: str
    ) -> dict[str, Any]:
        allowed, retry_after = self.login_limiter.allow(ip_address)
        if not allowed:
            self.audit(
                str(username or "unknown")[:32],
                "anonymous",
                "RATE_LIMITED",
                ip_address,
                f"Too many login attempts from IP. Retry in {retry_after}s.",
                ip_address,
            )
            raise AppError(
                429,
                f"Too many login attempts. Please wait {retry_after} seconds and try again.",
                code="RATE_LIMITED",
                extra={"retry_after": retry_after},
            )

        clean_user = username.strip().lower() if isinstance(username, str) else ""
        pw = password if isinstance(password, str) else ""
        if not clean_user or not pw:
            raise AppError(400, "Username and password are required.", code="VALIDATION_ERROR")

        users = self.db.collection("users")
        user = users.find_one({"username": clean_user})
        if not user:
            # Constant-time dummy derivation to prevent username timing oracle
            verify_password(pw, None, None)
            self.audit(
                clean_user[:32],
                "anonymous",
                "LOGIN_FAILED",
                clean_user[:32],
                "Unknown username login attempt.",
                ip_address,
            )
            raise AppError(401, "Invalid username or password.", code="INVALID_CREDENTIALS")

        lock_remaining = self._remaining_lock_seconds(user)
        if lock_remaining > 0:
            mins = max(1, math.ceil(lock_remaining / 60))
            self.audit(
                user["username"],
                user["role"],
                "LOGIN_BLOCKED_LOCKED",
                user["username"],
                f"Blocked login while account is locked ({lock_remaining}s remaining).",
                ip_address,
            )
            raise AppError(
                423,
                f"Account is temporarily locked due to repeated failed attempts. Try again in {mins} min.",
                code="ACCOUNT_LOCKED",
                extra={"retry_after": lock_remaining, "locked_until": user.get("locked_until")},
            )

        if not verify_password(pw, user.get("password_hash"), user.get("password_salt")):
            is_locked, remaining, lock_secs = self._record_failed_attempt(
                user, ip_address, "LOGIN_FAILED"
            )
            if is_locked:
                mins = max(1, math.ceil(lock_secs / 60))
                raise AppError(
                    423,
                    f"Too many failed attempts. Account locked for {mins} minutes.",
                    code="ACCOUNT_LOCKED",
                    extra={"retry_after": lock_secs},
                )
            raise AppError(
                401,
                f"Invalid username or password. {remaining} attempt(s) left before account lock.",
                code="INVALID_CREDENTIALS",
                extra={"attempts_remaining": remaining},
            )

        if not user.get("is_active", True):
            self.audit(
                user["username"],
                user["role"],
                "LOGIN_BLOCKED_INACTIVE",
                user["username"],
                "Login attempt on deactivated account.",
                ip_address,
            )
            raise AppError(
                403,
                "Your account has been deactivated. Contact an administrator.",
                code="ACCOUNT_DISABLED",
            )

        now = utc_now()
        users.update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "failed_attempts": 0,
                    "locked_until": None,
                    "last_login_at": now.isoformat(),
                }
            },
        )
        self.login_limiter.reset(ip_address)

        raw_token = generate_session_token()
        csrf_token = generate_csrf_token()
        session = self.db.collection("sessions").insert_one(
            {
                "token_hash": hash_token(raw_token),
                "csrf_token": csrf_token,
                "user_id": user["_id"],
                "username": user["username"],
                "role": user["role"],
                "ip_address": ip_address,
                "user_agent": (user_agent or "")[:200],
                "locked": False,
                "locked_at": None,
                "lock_reason": None,
                "revoked": False,
                "last_activity_at": now.isoformat(),
                "expires_at": (
                    now + dt.timedelta(seconds=self.config.max_session_seconds)
                ).isoformat(),
            }
        )
        refreshed_user = users.find_one({"_id": user["_id"]}) or user
        self.audit(
            user["username"],
            user["role"],
            "LOGIN_SUCCESS",
            user["username"],
            "Authenticated and created new NoSQL session.",
            ip_address,
        )
        return {
            "raw_token": raw_token,
            "csrf_token": csrf_token,
            "session": self._public_session(session),
            "user": public_user(refreshed_user),
        }

    def _public_session(self, session: dict[str, Any]) -> dict[str, Any]:
        return {
            "_id": session.get("_id"),
            "locked": bool(session.get("locked", False)),
            "locked_at": session.get("locked_at"),
            "lock_reason": session.get("lock_reason"),
            "last_activity_at": session.get("last_activity_at"),
            "expires_at": session.get("expires_at"),
            "idle_lock_seconds": self.config.idle_lock_seconds,
            "idle_expire_seconds": self.config.idle_expire_seconds,
        }

    def authenticate_session(
        self,
        raw_token: str | None,
        *,
        allow_locked: bool = False,
        touch_activity: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if not raw_token:
            raise AppError(401, "Authentication required.", code="UNAUTHENTICATED")

        sessions = self.db.collection("sessions")
        session = sessions.find_one({"token_hash": hash_token(raw_token)})
        if not session or session.get("revoked"):
            raise AppError(401, "Session is invalid or signed out.", code="UNAUTHENTICATED")

        now = utc_now()
        expires_at = parse_iso_datetime(session.get("expires_at"))
        last_activity = parse_iso_datetime(session.get("last_activity_at")) or now

        if expires_at and now >= expires_at:
            sessions.update_one(
                {"_id": session["_id"]},
                {"$set": {"revoked": True, "revoked_reason": "absolute_expiry"}},
            )
            raise AppError(401, "Session expired. Please sign in again.", code="SESSION_EXPIRED")

        if (now - last_activity).total_seconds() >= self.config.idle_expire_seconds:
            sessions.update_one(
                {"_id": session["_id"]},
                {"$set": {"revoked": True, "revoked_reason": "idle_expiry"}},
            )
            raise AppError(
                401,
                "Session expired due to prolonged inactivity. Please sign in again.",
                code="SESSION_EXPIRED",
            )

        user = self.db.collection("users").find_one({"_id": session.get("user_id")})
        if not user or not user.get("is_active", True):
            sessions.update_one(
                {"_id": session["_id"]},
                {"$set": {"revoked": True, "revoked_reason": "user_inactive"}},
            )
            raise AppError(401, "Account is no longer active.", code="UNAUTHENTICATED")

        # Server-side automatic idle lock check
        if (
            not session.get("locked")
            and (now - last_activity).total_seconds() >= self.config.idle_lock_seconds
        ):
            session = (
                sessions.update_one(
                    {"_id": session["_id"]},
                    {
                        "$set": {
                            "locked": True,
                            "locked_at": now.isoformat(),
                            "lock_reason": "inactivity",
                        }
                    },
                )
                or session
            )
            self.audit(
                user["username"],
                user["role"],
                "SESSION_AUTO_LOCKED",
                user["username"],
                f"Session auto-locked after {self.config.idle_lock_seconds}s of inactivity.",
                session.get("ip_address", ""),
            )

        if session.get("locked") and not allow_locked:
            raise AppError(
                423,
                "Your session is locked. Re-enter your password to unlock.",
                code="SESSION_LOCKED",
                extra={
                    "user": public_user(user),
                    "session": self._public_session(session),
                },
            )

        if touch_activity and not session.get("locked"):
            session = (
                sessions.update_one(
                    {"_id": session["_id"]},
                    {"$set": {"last_activity_at": now.isoformat()}},
                )
                or session
            )

        return session, user

    def lock_session(
        self, session: dict[str, Any], user: dict[str, Any], ip_address: str, reason: str = "manual"
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        clean_reason = "inactivity" if reason == "inactivity" else "manual"
        updated = (
            self.db.collection("sessions").update_one(
                {"_id": session["_id"]},
                {
                    "$set": {
                        "locked": True,
                        "locked_at": now_iso,
                        "lock_reason": clean_reason,
                    }
                },
            )
            or session
        )
        self.audit(
            user["username"],
            user["role"],
            "SESSION_LOCKED",
            user["username"],
            f"Session locked ({clean_reason}).",
            ip_address,
        )
        return self._public_session(updated)

    def unlock_session(
        self, session: dict[str, Any], user: dict[str, Any], password: Any, ip_address: str
    ) -> dict[str, Any]:
        pw = password if isinstance(password, str) else ""
        if not pw:
            raise AppError(400, "Password is required to unlock.", code="VALIDATION_ERROR")

        lock_remaining = self._remaining_lock_seconds(user)
        if lock_remaining > 0:
            raise AppError(
                423,
                "Account is locked due to repeated failed attempts.",
                code="ACCOUNT_LOCKED",
                extra={"retry_after": lock_remaining},
            )

        if not verify_password(pw, user.get("password_hash"), user.get("password_salt")):
            is_locked, remaining, lock_secs = self._record_failed_attempt(
                user, ip_address, "UNLOCK_FAILED"
            )
            if is_locked:
                mins = max(1, math.ceil(lock_secs / 60))
                raise AppError(
                    423,
                    f"Too many wrong passwords. Account locked for {mins} minutes and sessions revoked.",
                    code="ACCOUNT_LOCKED",
                    extra={"retry_after": lock_secs},
                )
            raise AppError(
                401,
                f"Incorrect password. {remaining} attempt(s) left before account lock.",
                code="INVALID_PASSWORD",
                extra={"attempts_remaining": remaining},
            )

        now_iso = utc_now_iso()
        self.db.collection("users").update_one(
            {"_id": user["_id"]}, {"$set": {"failed_attempts": 0, "locked_until": None}}
        )
        updated = (
            self.db.collection("sessions").update_one(
                {"_id": session["_id"]},
                {
                    "$set": {
                        "locked": False,
                        "locked_at": None,
                        "lock_reason": None,
                        "last_activity_at": now_iso,
                    }
                },
            )
            or session
        )
        self.audit(
            user["username"],
            user["role"],
            "SESSION_UNLOCKED",
            user["username"],
            "Session unlocked with password re-verification.",
            ip_address,
        )
        return self._public_session(updated)

    def logout(self, session: dict[str, Any], user: dict[str, Any], ip_address: str) -> None:
        self.db.collection("sessions").update_one(
            {"_id": session["_id"]},
            {"$set": {"revoked": True, "revoked_reason": "user_logout"}},
        )
        self.audit(
            user["username"],
            user["role"],
            "LOGOUT",
            user["username"],
            "User signed out and session revoked.",
            ip_address,
        )

    def logout_all(self, user: dict[str, Any], ip_address: str) -> int:
        count = self.db.collection("sessions").update_many(
            {"user_id": user["_id"], "revoked": False},
            {"$set": {"revoked": True, "revoked_reason": "logout_all"}},
        )
        self.audit(
            user["username"],
            user["role"],
            "LOGOUT_ALL",
            user["username"],
            f"Revoked {count} active session(s) across all devices.",
            ip_address,
        )
        return count

    def change_password(
        self,
        user: dict[str, Any],
        current_session: dict[str, Any],
        current_password: Any,
        new_password: Any,
        ip_address: str,
    ) -> None:
        if not isinstance(current_password, str) or not verify_password(
            current_password, user.get("password_hash"), user.get("password_salt")
        ):
            raise AppError(401, "Current password is incorrect.", code="INVALID_PASSWORD")
        err = validate_password_strength(new_password)
        if err:
            raise AppError(400, err, code="WEAK_PASSWORD")
        if new_password == current_password:
            raise AppError(
                400,
                "New password must be different from your current password.",
                code="VALIDATION_ERROR",
            )
        pw_hash, pw_salt = hash_password(new_password)
        self.db.collection("users").update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "password_hash": pw_hash,
                    "password_salt": pw_salt,
                    "failed_attempts": 0,
                    "locked_until": None,
                }
            },
        )
        # Invalidate all other sessions so stolen tokens stop working immediately
        other_sessions = self.db.collection("sessions").find(
            {"user_id": user["_id"], "revoked": False}
        )
        revoked = 0
        for s in other_sessions:
            if s["_id"] != current_session["_id"]:
                self.db.collection("sessions").update_one(
                    {"_id": s["_id"]},
                    {"$set": {"revoked": True, "revoked_reason": "password_changed"}},
                )
                revoked += 1
        self.audit(
            user["username"],
            user["role"],
            "PASSWORD_CHANGED",
            user["username"],
            f"Password updated. Revoked {revoked} other active session(s).",
            ip_address,
        )

    # -------------------------------------------------------------- Dashboard
    def get_dashboard(self, role: str = "admin") -> dict[str, Any]:
        today = today_str()
        students = self.db.collection("students").find({})
        courses = self.db.collection("courses").find({})
        all_att = self.db.collection("attendance").find({})

        active_students = [s for s in students if s.get("status") == "Active"]
        today_records = [r for r in all_att if r.get("date") == today]
        today_counts = {s: 0 for s in ALLOWED_ATTENDANCE_STATUSES}
        for r in today_records:
            st = r.get("status")
            if st in today_counts:
                today_counts[st] += 1
        today_total = len(today_records)
        today_attended = today_counts["Present"] + today_counts["Late"] + today_counts["Excused"]
        today_rate = round((today_attended / today_total) * 100, 1) if today_total else 0.0

        # Overall attendance % per student (for low-attendance alerts)
        stu_stats: dict[str, dict[str, int]] = {}
        for r in all_att:
            ref = r.get("student_ref_id")
            if not ref:
                continue
            bucket = stu_stats.setdefault(ref, {"total": 0, "present": 0, "absent": 0})
            bucket["total"] += 1
            if r.get("status") in ("Present", "Late", "Excused"):
                bucket["present"] += 1
            elif r.get("status") == "Absent":
                bucket["absent"] += 1

        low_alerts: list[dict[str, Any]] = []
        for s in active_students:
            st = stu_stats.get(s["_id"])
            if not st or st["total"] == 0:
                continue
            pct = round((st["present"] / st["total"]) * 100, 1)
            if pct < 75.0:
                low_alerts.append(
                    {
                        "_id": s["_id"],
                        "student_id": s["student_id"],
                        "full_name": s["full_name"],
                        "department": s.get("department", ""),
                        "total": st["total"],
                        "absent": st["absent"],
                        "rate": pct,
                    }
                )
        low_alerts.sort(key=lambda x: x["rate"])

        # 7-day trend
        base_date = dt.date.today()
        trend: list[dict[str, Any]] = []
        for offset in range(6, -1, -1):
            d = base_date - dt.timedelta(days=offset)
            iso = d.isoformat()
            recs = [r for r in all_att if r.get("date") == iso]
            total = len(recs)
            present_like = sum(1 for r in recs if r.get("status") in ("Present", "Late", "Excused"))
            absent = sum(1 for r in recs if r.get("status") == "Absent")
            rate = round((present_like / total) * 100, 1) if total else 0.0
            trend.append(
                {
                    "date": iso,
                    "label": d.strftime("%a"),
                    "total": total,
                    "present": present_like,
                    "absent": absent,
                    "rate": rate,
                }
            )

        # Locked accounts count for security awareness
        users = self.db.collection("users").find({})
        locked_users = sum(1 for u in users if self._remaining_lock_seconds(u) > 0)
        active_sessions = self.db.collection("sessions").count_documents({"revoked": False})

        all_recent = self.db.collection("audit_logs").find(
            {}, sort_by="timestamp", descending=True, limit=40
        )
        if role == "admin":
            recent_logs = all_recent[:8]
        else:
            academic_actions = {
                "ATTENDANCE_SAVED",
                "ATTENDANCE_DELETED",
                "STUDENT_CREATED",
                "STUDENT_UPDATED",
                "COURSE_CREATED",
                "COURSE_UPDATED",
            }
            recent_logs = [l for l in all_recent if l.get("action") in academic_actions][:8]

        return {
            "today": today,
            "kpis": {
                "total_students": len(students),
                "active_students": len(active_students),
                "total_courses": len(courses),
                "today_marked": today_total,
                "today_rate": today_rate,
                "today_counts": today_counts,
                "low_attendance_count": len(low_alerts),
                "locked_accounts": locked_users,
                "active_sessions": active_sessions,
            },
            "trend_7d": trend,
            "low_attendance_alerts": low_alerts[:6],
            "recent_activity": recent_logs,
            "db_stats": self.db.stats(),
        }

    # --------------------------------------------------------------- Students
    def _validate_student_payload(self, data: dict[str, Any], *, partial: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if not partial or "student_id" in data:
            sid = str(data.get("student_id", "")).strip().upper()
            if not STUDENT_ID_RE.match(sid):
                raise AppError(
                    400,
                    "Student ID must be 3-24 characters (A-Z, 0-9, '-' or '_').",
                    code="VALIDATION_ERROR",
                )
            out["student_id"] = sid
        if not partial or "full_name" in data:
            name = str(data.get("full_name", "")).strip()
            if not (2 <= len(name) <= 80):
                raise AppError(400, "Full name must be 2-80 characters.", code="VALIDATION_ERROR")
            out["full_name"] = name
        if not partial or "email" in data:
            email = str(data.get("email", "")).strip().lower()
            if not EMAIL_RE.match(email):
                raise AppError(400, "Please enter a valid email address.", code="VALIDATION_ERROR")
            out["email"] = email
        if not partial or "department" in data:
            dept = str(data.get("department", "")).strip()
            if not (2 <= len(dept) <= 60):
                raise AppError(400, "Department must be 2-60 characters.", code="VALIDATION_ERROR")
            out["department"] = dept
        if not partial or "year" in data:
            year = str(data.get("year", "")).strip()
            if not (1 <= len(year) <= 24):
                raise AppError(400, "Academic year/term is required.", code="VALIDATION_ERROR")
            out["year"] = year
        if "phone" in data or not partial:
            phone = str(data.get("phone", "")).strip()
            if not PHONE_RE.match(phone):
                raise AppError(400, "Phone contains invalid characters.", code="VALIDATION_ERROR")
            out["phone"] = phone
        if "status" in data or not partial:
            status = str(data.get("status", "Active")).strip()
            if status not in ALLOWED_STUDENT_STATUSES:
                raise AppError(400, "Status must be Active or Inactive.", code="VALIDATION_ERROR")
            out["status"] = status
        return out

    def list_students(
        self, search: str = "", department: str = "", status: str = ""
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {}
        if department:
            query["department"] = department
        if status in ALLOWED_STUDENT_STATUSES:
            query["status"] = status
        students = self.db.collection("students").find(query, sort_by="student_id")
        if search:
            q = search.strip().lower()
            students = [
                s
                for s in students
                if q in s.get("student_id", "").lower()
                or q in s.get("full_name", "").lower()
                or q in s.get("email", "").lower()
                or q in s.get("department", "").lower()
            ]
        # Attach quick attendance rate for each student
        all_att = self.db.collection("attendance").find({})
        by_ref: dict[str, list[dict[str, Any]]] = {}
        for r in all_att:
            by_ref.setdefault(r.get("student_ref_id", ""), []).append(r)
        for s in students:
            recs = by_ref.get(s["_id"], [])
            total = len(recs)
            attended = sum(1 for r in recs if r.get("status") in ("Present", "Late", "Excused"))
            s["attendance_total"] = total
            s["attendance_rate"] = round((attended / total) * 100, 1) if total else None
        return students

    def get_student_profile(self, student_ref_id: str) -> dict[str, Any]:
        student = self.db.collection("students").find_one({"_id": student_ref_id})
        if not student:
            raise AppError(404, "Student not found.", code="NOT_FOUND")
        records = self.db.collection("attendance").find(
            {"student_ref_id": student_ref_id}, sort_by="date", descending=True
        )
        per_course: dict[str, dict[str, Any]] = {}
        for r in records:
            code = r.get("course_code", "UNKNOWN")
            b = per_course.setdefault(
                code, {"course_code": code, "total": 0, "Present": 0, "Absent": 0, "Late": 0, "Excused": 0}
            )
            b["total"] += 1
            st = r.get("status")
            if st in ALLOWED_ATTENDANCE_STATUSES:
                b[st] += 1
        course_breakdown = []
        for code, b in sorted(per_course.items()):
            attended = b["Present"] + b["Late"] + b["Excused"]
            b["rate"] = round((attended / b["total"]) * 100, 1) if b["total"] else 0.0
            course_breakdown.append(b)
        total = len(records)
        attended_all = sum(1 for r in records if r.get("status") in ("Present", "Late", "Excused"))
        return {
            "student": student,
            "summary": {
                "total": total,
                "present": sum(1 for r in records if r.get("status") == "Present"),
                "absent": sum(1 for r in records if r.get("status") == "Absent"),
                "late": sum(1 for r in records if r.get("status") == "Late"),
                "excused": sum(1 for r in records if r.get("status") == "Excused"),
                "rate": round((attended_all / total) * 100, 1) if total else 0.0,
            },
            "per_course": course_breakdown,
            "history": records[:60],
        }

    def create_student(
        self, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        doc = self._validate_student_payload(payload, partial=False)
        try:
            created = self.db.collection("students").insert_one(doc)
        except DuplicateKeyError as exc:
            raise AppError(
                409, f"Student ID '{doc['student_id']}' already exists.", code="DUPLICATE"
            ) from exc
        self.audit(
            actor["username"],
            actor["role"],
            "STUDENT_CREATED",
            created["student_id"],
            f"Added student {created['full_name']} ({created['department']}).",
            ip_address,
        )
        return created

    def update_student(
        self, student_ref_id: str, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        existing = self.db.collection("students").find_one({"_id": student_ref_id})
        if not existing:
            raise AppError(404, "Student not found.", code="NOT_FOUND")
        updates = self._validate_student_payload(payload, partial=True)
        if not updates:
            raise AppError(400, "No valid fields provided for update.", code="VALIDATION_ERROR")
        try:
            updated = self.db.collection("students").update_one(
                {"_id": student_ref_id}, {"$set": updates}
            )
        except DuplicateKeyError as exc:
            raise AppError(
                409, f"Student ID '{updates.get('student_id')}' already exists.", code="DUPLICATE"
            ) from exc
        assert updated is not None
        # Keep denormalized display fields in attendance synchronized
        if "student_id" in updates or "full_name" in updates:
            self.db.collection("attendance").update_many(
                {"student_ref_id": student_ref_id},
                {
                    "$set": {
                        "student_id": updated["student_id"],
                        "student_name": updated["full_name"],
                    }
                },
            )
        self.audit(
            actor["username"],
            actor["role"],
            "STUDENT_UPDATED",
            updated["student_id"],
            f"Updated student profile for {updated['full_name']}.",
            ip_address,
        )
        return updated

    def delete_student(
        self, student_ref_id: str, actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        existing = self.db.collection("students").find_one({"_id": student_ref_id})
        if not existing:
            raise AppError(404, "Student not found.", code="NOT_FOUND")
        removed_att = self.db.collection("attendance").delete_many({"student_ref_id": student_ref_id})
        self.db.collection("students").delete_one({"_id": student_ref_id})
        self.audit(
            actor["username"],
            actor["role"],
            "STUDENT_DELETED",
            existing["student_id"],
            f"Deleted student {existing['full_name']} and {removed_att} attendance record(s).",
            ip_address,
        )
        return {"deleted": True, "removed_attendance": removed_att}

    def export_students_csv(self) -> str:
        students = self.list_students()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Student ID", "Full Name", "Email", "Department", "Year", "Phone", "Status", "Attendance %"])
        for s in students:
            rate = "" if s.get("attendance_rate") is None else f"{s['attendance_rate']:.1f}%"
            writer.writerow(
                [
                    sanitize_csv_cell(s.get("student_id")),
                    sanitize_csv_cell(s.get("full_name")),
                    sanitize_csv_cell(s.get("email")),
                    sanitize_csv_cell(s.get("department")),
                    sanitize_csv_cell(s.get("year")),
                    sanitize_csv_cell(s.get("phone")),
                    sanitize_csv_cell(s.get("status")),
                    sanitize_csv_cell(rate),
                ]
            )
        return buf.getvalue()

    # ---------------------------------------------------------------- Courses
    def _validate_course_payload(self, data: dict[str, Any], *, partial: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if not partial or "code" in data:
            code = str(data.get("code", "")).strip().upper()
            if not COURSE_CODE_RE.match(code):
                raise AppError(
                    400, "Course code must be 2-16 chars (A-Z, 0-9, '-' or '_').", code="VALIDATION_ERROR"
                )
            out["code"] = code
        if not partial or "name" in data:
            name = str(data.get("name", "")).strip()
            if not (2 <= len(name) <= 100):
                raise AppError(400, "Course name must be 2-100 characters.", code="VALIDATION_ERROR")
            out["name"] = name
        if not partial or "instructor" in data:
            instructor = str(data.get("instructor", "")).strip()
            if not (2 <= len(instructor) <= 80):
                raise AppError(400, "Instructor name must be 2-80 characters.", code="VALIDATION_ERROR")
            out["instructor"] = instructor
        if "schedule" in data or not partial:
            schedule = str(data.get("schedule", "")).strip()
            if len(schedule) > 80:
                raise AppError(400, "Schedule must be 80 characters or fewer.", code="VALIDATION_ERROR")
            out["schedule"] = schedule
        return out

    def list_courses(self) -> list[dict[str, Any]]:
        courses = self.db.collection("courses").find({}, sort_by="code")
        all_att = self.db.collection("attendance").find({})
        counts: dict[str, int] = {}
        dates: dict[str, set[str]] = {}
        for r in all_att:
            c = r.get("course_code", "")
            counts[c] = counts.get(c, 0) + 1
            dates.setdefault(c, set()).add(r.get("date", ""))
        for course in courses:
            c = course["code"]
            course["total_records"] = counts.get(c, 0)
            course["total_sessions"] = len(dates.get(c, set()))
        return courses

    def create_course(
        self, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        doc = self._validate_course_payload(payload, partial=False)
        try:
            created = self.db.collection("courses").insert_one(doc)
        except DuplicateKeyError as exc:
            raise AppError(
                409, f"Course code '{doc['code']}' already exists.", code="DUPLICATE"
            ) from exc
        self.audit(
            actor["username"],
            actor["role"],
            "COURSE_CREATED",
            created["code"],
            f"Added course {created['name']}.",
            ip_address,
        )
        return created

    def update_course(
        self, course_id: str, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        existing = self.db.collection("courses").find_one({"_id": course_id})
        if not existing:
            raise AppError(404, "Course not found.", code="NOT_FOUND")
        updates = self._validate_course_payload(payload, partial=True)
        if not updates:
            raise AppError(400, "No valid fields provided for update.", code="VALIDATION_ERROR")
        try:
            updated = self.db.collection("courses").update_one({"_id": course_id}, {"$set": updates})
        except DuplicateKeyError as exc:
            raise AppError(
                409, f"Course code '{updates.get('code')}' already exists.", code="DUPLICATE"
            ) from exc
        assert updated is not None
        if "code" in updates and updates["code"] != existing["code"]:
            self.db.collection("attendance").update_many(
                {"course_code": existing["code"]}, {"$set": {"course_code": updates["code"]}}
            )
        self.audit(
            actor["username"],
            actor["role"],
            "COURSE_UPDATED",
            updated["code"],
            f"Updated course {updated['name']}.",
            ip_address,
        )
        return updated

    def delete_course(self, course_id: str, actor: dict[str, Any], ip_address: str) -> dict[str, Any]:
        existing = self.db.collection("courses").find_one({"_id": course_id})
        if not existing:
            raise AppError(404, "Course not found.", code="NOT_FOUND")
        removed = self.db.collection("attendance").delete_many({"course_code": existing["code"]})
        self.db.collection("courses").delete_one({"_id": course_id})
        self.audit(
            actor["username"],
            actor["role"],
            "COURSE_DELETED",
            existing["code"],
            f"Deleted course {existing['name']} and {removed} attendance record(s).",
            ip_address,
        )
        return {"deleted": True, "removed_attendance": removed}

    # ------------------------------------------------------------- Attendance
    def get_attendance_sheet(self, course_code: str, date_str: str) -> dict[str, Any]:
        code = course_code.strip().upper()
        clean_date = validate_date_str(date_str)
        if not code or not clean_date:
            raise AppError(400, "Valid course_code and date (YYYY-MM-DD) are required.", code="VALIDATION_ERROR")
        course = self.db.collection("courses").find_one({"code": code})
        if not course:
            raise AppError(404, f"Course '{code}' not found.", code="NOT_FOUND")
        students = self.db.collection("students").find({"status": "Active"}, sort_by="student_id")
        existing = self.db.collection("attendance").find({"course_code": code, "date": clean_date})
        by_ref = {r["student_ref_id"]: r for r in existing}
        rows = []
        for s in students:
            rec = by_ref.get(s["_id"])
            rows.append(
                {
                    "student_ref_id": s["_id"],
                    "student_id": s["student_id"],
                    "full_name": s["full_name"],
                    "department": s.get("department", ""),
                    "year": s.get("year", ""),
                    "status": rec["status"] if rec else "Present",
                    "remarks": rec.get("remarks", "") if rec else "",
                    "marked": rec is not None,
                    "marked_by": rec.get("marked_by") if rec else None,
                    "updated_at": rec.get("updated_at") if rec else None,
                }
            )
        return {
            "course": course,
            "date": clean_date,
            "already_saved": len(existing) > 0,
            "rows": rows,
        }

    def save_bulk_attendance(
        self, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        code = str(payload.get("course_code", "")).strip().upper()
        clean_date = validate_date_str(payload.get("date"))
        records = payload.get("records")
        if not code or not clean_date:
            raise AppError(400, "Valid course_code and date (YYYY-MM-DD) are required.", code="VALIDATION_ERROR")
        if not isinstance(records, list) or len(records) == 0:
            raise AppError(400, "Attendance records list cannot be empty.", code="VALIDATION_ERROR")
        if len(records) > 500:
            raise AppError(400, "Too many records in a single batch (max 500).", code="VALIDATION_ERROR")

        course = self.db.collection("courses").find_one({"code": code})
        if not course:
            raise AppError(404, f"Course '{code}' not found.", code="NOT_FOUND")

        students_col = self.db.collection("students")
        att_col = self.db.collection("attendance")
        saved = 0
        for item in records:
            if not isinstance(item, dict):
                raise AppError(400, "Invalid record format.", code="VALIDATION_ERROR")
            ref_id = str(item.get("student_ref_id", "")).strip()
            status = str(item.get("status", "")).strip()
            remarks = str(item.get("remarks", "")).strip()[:200]
            if status not in ALLOWED_ATTENDANCE_STATUSES:
                raise AppError(400, f"Invalid status '{status}'.", code="VALIDATION_ERROR")
            stu = students_col.find_one({"_id": ref_id})
            if not stu:
                raise AppError(404, f"Student reference '{ref_id}' not found.", code="NOT_FOUND")
            att_col.update_one(
                {"student_ref_id": ref_id, "course_code": code, "date": clean_date},
                {
                    "$set": {
                        "student_ref_id": ref_id,
                        "student_id": stu["student_id"],
                        "student_name": stu["full_name"],
                        "course_code": code,
                        "date": clean_date,
                        "status": status,
                        "remarks": remarks,
                        "marked_by": actor["username"],
                    }
                },
                upsert=True,
            )
            saved += 1

        self.audit(
            actor["username"],
            actor["role"],
            "ATTENDANCE_SAVED",
            f"{code}@{clean_date}",
            f"Saved attendance for {saved} student(s).",
            ip_address,
        )
        return {"saved": saved, "course_code": code, "date": clean_date}

    def list_attendance_records(
        self,
        *,
        course_code: str = "",
        status: str = "",
        from_date: str = "",
        to_date: str = "",
        search: str = "",
    ) -> dict[str, Any]:
        query: dict[str, Any] = {}
        if course_code:
            query["course_code"] = course_code.strip().upper()
        if status in ALLOWED_ATTENDANCE_STATUSES:
            query["status"] = status
        date_filter: dict[str, str] = {}
        if from_date:
            d = validate_date_str(from_date)
            if not d:
                raise AppError(400, "Invalid from_date format.", code="VALIDATION_ERROR")
            date_filter["$gte"] = d
        if to_date:
            d = validate_date_str(to_date)
            if not d:
                raise AppError(400, "Invalid to_date format.", code="VALIDATION_ERROR")
            date_filter["$lte"] = d
        if date_filter:
            query["date"] = date_filter

        records = self.db.collection("attendance").find(query, sort_by="date", descending=True)
        if search:
            q = search.strip().lower()
            records = [
                r
                for r in records
                if q in r.get("student_id", "").lower()
                or q in r.get("student_name", "").lower()
                or q in r.get("course_code", "").lower()
                or q in r.get("remarks", "").lower()
            ]

        # Build per-student summary over the filtered dataset
        summary_map: dict[str, dict[str, Any]] = {}
        for r in records:
            ref = r.get("student_ref_id", r.get("student_id", ""))
            entry = summary_map.setdefault(
                ref,
                {
                    "student_ref_id": r.get("student_ref_id"),
                    "student_id": r.get("student_id"),
                    "student_name": r.get("student_name"),
                    "total": 0,
                    "Present": 0,
                    "Absent": 0,
                    "Late": 0,
                    "Excused": 0,
                },
            )
            entry["total"] += 1
            st = r.get("status")
            if st in ALLOWED_ATTENDANCE_STATUSES:
                entry[st] += 1

        summary = []
        for entry in sorted(summary_map.values(), key=lambda x: x["student_id"] or ""):
            attended = entry["Present"] + entry["Late"] + entry["Excused"]
            entry["rate"] = round((attended / entry["total"]) * 100, 1) if entry["total"] else 0.0
            summary.append(entry)

        return {"records": records[:500], "total_matched": len(records), "summary": summary}

    def export_attendance_csv(self, **filters: str) -> str:
        data = self.list_attendance_records(**filters)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Date", "Course", "Student ID", "Student Name", "Status", "Remarks", "Marked By"])
        for r in data["records"]:
            writer.writerow(
                [
                    sanitize_csv_cell(r.get("date")),
                    sanitize_csv_cell(r.get("course_code")),
                    sanitize_csv_cell(r.get("student_id")),
                    sanitize_csv_cell(r.get("student_name")),
                    sanitize_csv_cell(r.get("status")),
                    sanitize_csv_cell(r.get("remarks")),
                    sanitize_csv_cell(r.get("marked_by")),
                ]
            )
        return buf.getvalue()

    def delete_attendance_record(
        self, record_id: str, actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        existing = self.db.collection("attendance").find_one({"_id": record_id})
        if not existing:
            raise AppError(404, "Attendance record not found.", code="NOT_FOUND")
        self.db.collection("attendance").delete_one({"_id": record_id})
        self.audit(
            actor["username"],
            actor["role"],
            "ATTENDANCE_DELETED",
            f"{existing['course_code']}@{existing['date']}",
            f"Deleted record for {existing['student_id']} ({existing['status']}).",
            ip_address,
        )
        return {"deleted": True}

    # ------------------------------------------------- Admin: Users & Security
    def list_users(self) -> list[dict[str, Any]]:
        users = self.db.collection("users").find({}, sort_by="username")
        out = []
        for u in users:
            pu = public_user(u)
            pu["is_locked"] = self._remaining_lock_seconds(u) > 0
            pu["lock_remaining_seconds"] = self._remaining_lock_seconds(u)
            out.append(pu)
        return out

    def create_user(
        self, payload: dict[str, Any], actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        username = str(payload.get("username", "")).strip().lower()
        full_name = str(payload.get("full_name", "")).strip()
        email = str(payload.get("email", "")).strip().lower()
        role = str(payload.get("role", "viewer")).strip().lower()
        password = payload.get("password", "")

        if not USERNAME_RE.match(username):
            raise AppError(
                400, "Username must be 3-32 chars (letters, digits, '.', '_', '-').", code="VALIDATION_ERROR"
            )
        if not (2 <= len(full_name) <= 80):
            raise AppError(400, "Full name must be 2-80 characters.", code="VALIDATION_ERROR")
        if not EMAIL_RE.match(email):
            raise AppError(400, "Please enter a valid email address.", code="VALIDATION_ERROR")
        if role not in ALLOWED_ROLES:
            raise AppError(400, "Role must be admin, teacher, or viewer.", code="VALIDATION_ERROR")
        pw_err = validate_password_strength(password)
        if pw_err:
            raise AppError(400, pw_err, code="WEAK_PASSWORD")

        pw_hash, pw_salt = hash_password(password)
        try:
            created = self.db.collection("users").insert_one(
                {
                    "username": username,
                    "full_name": full_name,
                    "email": email,
                    "role": role,
                    "password_hash": pw_hash,
                    "password_salt": pw_salt,
                    "is_active": True,
                    "failed_attempts": 0,
                    "locked_until": None,
                    "last_login_at": None,
                }
            )
        except DuplicateKeyError as exc:
            raise AppError(
                409, "A user with that username or email already exists.", code="DUPLICATE"
            ) from exc
        self.audit(
            actor["username"],
            actor["role"],
            "USER_CREATED",
            username,
            f"Created user '{username}' with role '{role}'.",
            ip_address,
        )
        return public_user(created)

    def unlock_user_account(
        self, user_id: str, actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        target = self.db.collection("users").find_one({"_id": user_id})
        if not target:
            raise AppError(404, "User not found.", code="NOT_FOUND")
        updated = self.db.collection("users").update_one(
            {"_id": user_id}, {"$set": {"failed_attempts": 0, "locked_until": None}}
        )
        assert updated is not None
        self.audit(
            actor["username"],
            actor["role"],
            "ACCOUNT_UNLOCKED",
            target["username"],
            "Administrator manually unlocked account and reset failed attempts.",
            ip_address,
        )
        pu = public_user(updated)
        pu["is_locked"] = False
        pu["lock_remaining_seconds"] = 0
        return pu

    def toggle_user_active(
        self, user_id: str, is_active: bool, actor: dict[str, Any], ip_address: str
    ) -> dict[str, Any]:
        target = self.db.collection("users").find_one({"_id": user_id})
        if not target:
            raise AppError(404, "User not found.", code="NOT_FOUND")
        if target["_id"] == actor["_id"] and not is_active:
            raise AppError(400, "You cannot deactivate your own active account.", code="VALIDATION_ERROR")
        updated = self.db.collection("users").update_one(
            {"_id": user_id}, {"$set": {"is_active": bool(is_active)}}
        )
        assert updated is not None
        if not is_active:
            self.db.collection("sessions").update_many(
                {"user_id": user_id, "revoked": False},
                {"$set": {"revoked": True, "revoked_reason": "account_deactivated"}},
            )
        self.audit(
            actor["username"],
            actor["role"],
            "USER_ACTIVATED" if is_active else "USER_DEACTIVATED",
            target["username"],
            f"Set is_active={bool(is_active)}.",
            ip_address,
        )
        return public_user(updated)

    def list_audit_logs(self, limit: int = 120) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 300))
        return self.db.collection("audit_logs").find(
            {}, sort_by="timestamp", descending=True, limit=safe_limit
        )

    # ------------------------------------------------- Admin: NoSQL Explorer
    def nosql_overview(self) -> dict[str, Any]:
        return self.db.stats()

    def nosql_query(
        self, collection_name: str, filter_raw: str | dict[str, Any] | None, limit: int = 50
    ) -> dict[str, Any]:
        allowed = set(self.db.list_collections())
        if collection_name not in allowed:
            raise AppError(404, f"Collection '{collection_name}' does not exist.", code="NOT_FOUND")
        if isinstance(filter_raw, str):
            text = filter_raw.strip()
            if not text:
                parsed: dict[str, Any] = {}
            else:
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise AppError(400, f"Invalid JSON filter: {exc}", code="INVALID_QUERY") from exc
        else:
            parsed = filter_raw or {}
        try:
            validated = validate_query_filter(parsed)
        except InvalidQueryError as exc:
            raise AppError(400, str(exc), code="INVALID_QUERY") from exc

        safe_limit = max(1, min(int(limit), 100))
        col = self.db.collection(collection_name)
        docs = col.find(validated, sort_by="updated_at", descending=True, limit=safe_limit)
        total = col.count_documents(validated)
        return {
            "collection": collection_name,
            "filter": validated,
            "total_matched": total,
            "returned": len(docs),
            "documents": [redact_document(d) for d in docs],
        }

    def nosql_export_snapshot(self, actor: dict[str, Any], ip_address: str) -> str:
        snapshot: dict[str, list[dict[str, Any]]] = {}
        for name in self.db.list_collections():
            docs = self.db.collection(name).find({})
            snapshot[name] = [redact_document(d) for d in docs]
        self.audit(
            actor["username"],
            actor["role"],
            "NOSQL_BACKUP_EXPORT",
            "database",
            "Exported sanitized NoSQL JSON snapshot.",
            ip_address,
        )
        return json.dumps(
            {"exported_at": utc_now_iso(), "stats": self.db.stats(), "collections": snapshot},
            indent=2,
            ensure_ascii=False,
        )
