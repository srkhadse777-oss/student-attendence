"""Idempotent first-run seed data for users, courses, students, and sample attendance."""

from __future__ import annotations

import datetime as dt

from app.nosql_db import EmbeddedNoSQLDatabase, MongoNoSQLDatabase, utc_now_iso
from app.security import hash_password

Database = EmbeddedNoSQLDatabase | MongoNoSQLDatabase


def seed_initial_data(db: Database, *, include_sample_academics: bool = True) -> None:
    """Populate initial demo accounts and optional sample academic records if empty."""
    users = db.collection("users")
    if users.count_documents({}) == 0:
        demo_users = [
            ("admin", "System Administrator", "admin@school.local", "admin", "Admin@12345!"),
            ("teacher", "Dr. Maya Patel", "teacher@school.local", "teacher", "Teach@12345!"),
            ("viewer", "Academic Auditor", "viewer@school.local", "viewer", "View@12345!"),
        ]
        for username, full_name, email, role, password in demo_users:
            pw_hash, pw_salt = hash_password(password)
            users.insert_one(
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
        db.collection("audit_logs").insert_one(
            {
                "actor": "system",
                "role": "system",
                "action": "SEED_USERS",
                "target": "users",
                "details": "Initialized default admin, teacher, and viewer accounts.",
                "ip_address": "127.0.0.1",
                "timestamp": utc_now_iso(),
            }
        )

    if not include_sample_academics:
        return

    courses = db.collection("courses")
    if courses.count_documents({}) == 0:
        sample_courses = [
            ("CS101", "Data Structures & Algorithms", "Dr. Maya Patel", "Mon / Wed 09:30"),
            ("DB204", "NoSQL & Distributed Databases", "Prof. Daniel Kim", "Tue / Thu 11:00"),
            ("MATH110", "Discrete Mathematics", "Dr. Elena Morales", "Mon / Wed 14:00"),
            ("SEC301", "Web Application Security", "Prof. Arjun Nair", "Fri 10:00"),
        ]
        for code, name, instructor, schedule in sample_courses:
            courses.insert_one(
                {
                    "code": code,
                    "name": name,
                    "instructor": instructor,
                    "schedule": schedule,
                }
            )

    students = db.collection("students")
    if students.count_documents({}) == 0:
        sample_students = [
            ("STU-1001", "Aarav Sharma", "aarav.sharma@student.edu", "Computer Science", "2nd Year", "+1-555-0101"),
            ("STU-1002", "Sofia Garcia", "sofia.garcia@student.edu", "Computer Science", "2nd Year", "+1-555-0102"),
            ("STU-1003", "Liam O'Connor", "liam.oconnor@student.edu", "Data Science", "3rd Year", "+1-555-0103"),
            ("STU-1004", "Priya Verma", "priya.verma@student.edu", "Cybersecurity", "3rd Year", "+1-555-0104"),
            ("STU-1005", "Noah Williams", "noah.williams@student.edu", "Computer Science", "1st Year", "+1-555-0105"),
            ("STU-1006", "Amara Okafor", "amara.okafor@student.edu", "Data Science", "2nd Year", "+1-555-0106"),
            ("STU-1007", "Kenji Takahashi", "kenji.t@student.edu", "Cybersecurity", "4th Year", "+1-555-0107"),
            ("STU-1008", "Hannah Brooks", "hannah.brooks@student.edu", "Information Systems", "1st Year", "+1-555-0108"),
            ("STU-1009", "Omar Hassan", "omar.hassan@student.edu", "Computer Science", "3rd Year", "+1-555-0109"),
            ("STU-1010", "Chloe Bennett", "chloe.bennett@student.edu", "Data Science", "4th Year", "+1-555-0110"),
        ]
        for sid, name, email, dept, year, phone in sample_students:
            students.insert_one(
                {
                    "student_id": sid,
                    "full_name": name,
                    "email": email,
                    "department": dept,
                    "year": year,
                    "phone": phone,
                    "status": "Active",
                }
            )

    attendance = db.collection("attendance")
    if attendance.count_documents({}) == 0:
        all_students = students.find({}, sort_by="student_id")
        all_courses = courses.find({}, sort_by="code")
        today = dt.date.today()
        # Deterministic realistic pattern across the past 7 days
        course_codes = [c["code"] for c in all_courses]
        for offset in range(6, -1, -1):
            day = (today - dt.timedelta(days=offset)).isoformat()
            for c_idx, code in enumerate(course_codes):
                # Rotate 2 courses per day so data looks natural and rich, plus all courses today
                if offset != 0 and (offset + c_idx) % 2 != 0:
                    continue
                for s_idx, stu in enumerate(all_students):
                    val = (s_idx * 7 + offset * 3 + c_idx * 5) % 19
                    # Make one student clearly low-attendance so the alert widget shows real data
                    if stu["student_id"] == "STU-1005" and val % 3 != 0:
                        status = "Absent"
                        remarks = "Unexcused absence"
                    elif val in (0, 1):
                        status = "Absent"
                        remarks = "No prior notice"
                    elif val == 2:
                        status = "Late"
                        remarks = "Arrived 12 min late"
                    elif val == 3:
                        status = "Excused"
                        remarks = "Medical leave"
                    else:
                        status = "Present"
                        remarks = ""
                    attendance.insert_one(
                        {
                            "student_ref_id": stu["_id"],
                            "student_id": stu["student_id"],
                            "student_name": stu["full_name"],
                            "course_code": code,
                            "date": day,
                            "status": status,
                            "remarks": remarks,
                            "marked_by": "teacher",
                        }
                    )
