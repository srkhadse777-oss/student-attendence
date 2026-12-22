# AttendLock — Student Attendance Management System (NoSQL)

A secure, self-contained **Student Attendance Management System** integrated with a **NoSQL document database** and hardened with **login, logout, brute-force account locks, manual screen lock, and automatic idle session locks**.

Built with Python 3.14 standard library (`hashlib.scrypt`, `hmac`, `secrets`, `ThreadingHTTPServer`) and a modern, strict-CSP vanilla web UI — **zero external dependencies required** to run out of the box, with a built-in adapter to switch to live **MongoDB** (`pymongo`) anytime.

---

## Features

### 1. NoSQL Document Database Integration
- **Default Backend (`DB_BACKEND=embedded`)**: Atomic, thread-safe JSON document NoSQL engine (`app/nosql_db.py`) stored at `data/attendance_nosql.json`.
  - MongoDB-style 24-character hex `_id` document IDs.
  - Collections: `users`, `students`, `courses`, `attendance`, `sessions`, `audit_logs`.
  - Unique indexes on `users.username`, `users.email`, `students.student_id`, `courses.code`, `sessions.token_hash`, and compound unique key `attendance(student_ref_id, course_code, date)`.
  - Supports query operators: `$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$regex`, `$exists`, `$and`, `$or`.
  - Supports update operators: `$set`, `$unset`, `$inc`.
  - Crash-safe atomic persistence (`tempfile` + `fsync` + `os.replace`) protected by `threading.RLock`.
- **Optional Live MongoDB Backend (`DB_BACKEND=mongodb`)**: Drop-in `pymongo` adapter sharing the exact same API.
- **Built-in NoSQL Explorer (Admin only)**: Browse collections, run safe JSON queries, view formatted documents (sensitive auth fields redacted), and export a sanitized JSON backup snapshot.

### 2. Core Student Attendance Functionalities
- **Dashboard**: Real-time KPIs, 7-day attendance trend SVG bar chart, today's breakdown progress meters, low-attendance alerts (`< 75%`), and recent security/audit activity.
- **Take Attendance**: Select course & date, mark each student `Present`, `Absent`, `Late`, or `Excused` with optional remarks, quick bulk buttons (`Mark All Present` / `Mark All Absent`), idempotent upsert into NoSQL.
- **Students (CRUD)**: Add, edit, delete, search, filter by status, view full Student Attendance Profile (per-course breakdown + history), and export CSV.
- **Courses (CRUD)**: Add, edit, delete courses with session & record counters.
- **Records & Reports**: Filter by course, status, date range, and search; toggle between Student Summary Report and Detailed Logs; export formula-safe CSV.

### 3. Security: Login, Logout, Locks & Hardening
- **Password Hashing**: Memory-hard `scrypt` with unique 16-byte random salt per user and constant-time verification (`hmac.compare_digest`).
- **Brute-Force Account Lockout**: 5 consecutive failed login/unlock attempts automatically lock the account for 15 minutes and revoke active sessions. Admins can manually unlock accounts.
- **Per-IP Rate Limiting**: Sliding-window rate limit against login flooding.
- **Session Lock (Manual + Automatic Idle Lock)**:
  - Click **Lock Now** / **Lock** at any time to immediately lock the session server-side in NoSQL.
  - Automatic idle lock after **5 minutes** of inactivity (live countdown shown in top bar).
  - Locked sessions reject all data APIs with HTTP `423 Locked` — refreshing the page keeps the lock overlay active until password re-verification succeeds (logout remains accessible).
- **Session Expiry & Logout**: Opaque 256-bit tokens stored strictly as SHA-256 hashes in the `sessions` collection; `HttpOnly; SameSite=Strict` cookies; idle logout after **30 minutes**; absolute expiry after **8 hours**; single-session **Logout** and **Logout All Devices**.
- **CSRF & Origin Protection**: Per-session `X-CSRF-Token` verified in constant time on all state-changing requests, plus `Origin` vs `Host` checks.
- **Role-Based Access Control (RBAC)**:
  - `admin`: Full access, NoSQL Explorer, User Management, Account Unlocks, Audit Logs.
  - `teacher`: Students (read/add/edit), Courses (read), Take/edit attendance, Reports.
  - `viewer`: Read-only dashboard, students, courses, reports, and CSV exports.
- **Hardening**: Strict CSP (`script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, safe DOM rendering (no dynamic `innerHTML`), CSV formula-injection neutralization, path-traversal protection, and complete audit logging.

---

## Quick Start

```powershell
cd C:\Users\LOQ\.gemini\antigravity\scratch\student-attendance-app
python app.py
```

Open **http://127.0.0.1:8080** in your browser.

### Default Demo Accounts (seeded on first run)
| Username | Password | Role | Access |
| :--- | :--- | :--- | :--- |
| `admin` | `Admin@12345!` | Admin | Full access + NoSQL Explorer + Security & Users |
| `teacher` | `Teach@12345!` | Teacher | Attendance + Students + Reports |
| `viewer` | `View@12345!` | Viewer | Read-only access + CSV exports |

> Change these passwords immediately via **Change Password** before any shared or production use.

---

## Deploying to Vercel

AttendLock is pre-configured for **Vercel** via `vercel.json`, `api/index.py`, and `public/`:

1. Import this repository in Vercel (**Framework Preset**: `Other`, **Root Directory**: `./`).
2. Click **Deploy** — Vercel serves `public/` from its Edge CDN and routes `/api/*` to the Python serverless handler `api/index.py`.
3. **Important for Persistent Storage on Vercel:**
   - Without extra configuration, the embedded JSON NoSQL engine writes to `/tmp/attendlock_data/attendance_nosql.json` (writable, but **ephemeral** across serverless cold starts).
   - For **persistent** production storage, create a free MongoDB Atlas cluster and add these Vercel Environment Variables (`pymongo` is already listed in `requirements.txt`):
     - `DB_BACKEND=mongodb`
     - `MONGO_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority`
     - `MONGO_DB=student_attendance`
     - `FORCE_SECURE_COOKIE=true`

---

## Switching to Live MongoDB Locally (Optional)

1. Start a local MongoDB instance (or prepare a MongoDB Atlas URI) and install `pymongo`:
   ```powershell
   pip install pymongo
   ```
2. Run with environment variables:
   ```powershell
   $env:DB_BACKEND="mongodb"
   $env:MONGO_URI="mongodb://localhost:27017"
   $env:MONGO_DB="student_attendance"
   python app.py
   ```

---

## Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```
