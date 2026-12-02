"""SQLite persistence for SSO users and administrators in the standalone PQC stack."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_PATH = Path(os.getenv("WSS_DB_PATH", "/data/wss.db"))
COMPANY_CHOICES = {
    "Exclusive Networks Thailand",
    "F5 Networks",
    "VST ECS (Thailand) Co., Ltd",
    "Westcon Group (Thailand) Co., Ltd.",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    global DB_PATH
    try:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not os.access(DB_PATH.parent, os.W_OK):
            raise PermissionError("DB directory not writable")
    except OSError:
        DB_PATH = Path("/tmp/wss.db")
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=10000")
    try:
        yield db
        db.commit()
    finally:
        db.close()


def initialise() -> None:
    with connect() as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending', 'allowed', 'blocked')),
                first_seen_at TEXT NOT NULL,
                last_login_at TEXT NOT NULL,
                approved_at TEXT,
                approved_by TEXT
            );
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                admin_user_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
        """)
        columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "company" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN company TEXT")
        if "approval_requested_at" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN approval_requested_at TEXT")
        if "encrypted_recon_key" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN encrypted_recon_key TEXT")
        if "recon_key_updated_at" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN recon_key_updated_at TEXT")

        db.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (utc_now(),))


def _derive_password(password: str, salt: bytes) -> str:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=2**15, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024
    ).hex()


def bootstrap_admin_from_secret() -> bool:
    """Create the first local admin from a mounted secret file or env var."""
    username = os.getenv("ADMIN_BOOTSTRAP_USER", "admin").strip()
    secret_path = os.getenv("ADMIN_BOOTSTRAP_PASSWORD_FILE", "").strip()
    password = os.getenv("ADMIN_BOOTSTRAP_PASSWORD", "").strip()
    if not password and secret_path and Path(secret_path).exists():
        password = Path(secret_path).read_text(encoding="utf-8").rstrip("\r\n")
    if not password:
        return False
    with connect() as db:
        if db.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone():
            return False
    if len(password) < 12:
        raise RuntimeError("admin bootstrap password must contain at least 12 characters")
    salt = secrets.token_bytes(16)
    digest = _derive_password(password, salt)
    with connect() as db:
        db.execute(
            "INSERT OR IGNORE INTO admin_users(username,password_hash,salt,created_at) VALUES(?,?,?,?)",
            (username, digest, salt.hex(), utc_now()),
        )
    password = ""
    return True


def verify_admin(username: str, password: str):
    with connect() as db:
        row = db.execute(
            "SELECT id,username,password_hash,salt FROM admin_users WHERE username=?", (username,)
        ).fetchone()
        if not row:
            _derive_password(password, b"\0" * 16)
            return None
        candidate = _derive_password(password, bytes.fromhex(row["salt"]))
        if not hmac.compare_digest(candidate, row["password_hash"]):
            return None
        db.execute("UPDATE admin_users SET last_login_at=? WHERE id=?", (utc_now(), row["id"]))
        return dict(row)


def create_admin_session(admin_id: int, hours: int = 8) -> str:
    token = secrets.token_urlsafe(32)
    created = datetime.now(timezone.utc)
    expires = created + timedelta(hours=hours)
    with connect() as db:
        db.execute(
            "INSERT INTO admin_sessions(token_hash,admin_user_id,created_at,expires_at) VALUES(?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), admin_id,
             created.isoformat(timespec="seconds"), expires.isoformat(timespec="seconds")),
        )
    return token


def get_admin_session(token: str):
    with connect() as db:
        row = db.execute("""
            SELECT a.id,a.username,s.expires_at FROM admin_sessions s
            JOIN admin_users a ON a.id=s.admin_user_id
            WHERE s.token_hash=? AND s.expires_at>?
        """, (hashlib.sha256(token.encode()).hexdigest(), utc_now())).fetchone()
        return dict(row) if row else None


def delete_admin_session(token: str) -> None:
    with connect() as db:
        db.execute("DELETE FROM admin_sessions WHERE token_hash=?",
                   (hashlib.sha256(token.encode()).hexdigest(),))


def record_login(email: str):
    email = email.strip().lower()
    now = utc_now()
    with connect() as db:
        db.execute("""
            INSERT INTO users(email,status,first_seen_at,last_login_at)
            VALUES(?, 'pending', ?, ?)
            ON CONFLICT(email) DO UPDATE SET last_login_at=excluded.last_login_at
        """, (email, now, now))
        return dict(db.execute(
            "SELECT id,email,company,status,approval_requested_at FROM users WHERE email=?",
            (email,),
        ).fetchone())


def record_standalone_user(email: str):
    email = email.strip().lower()
    org_name = (os.getenv("ONPREM_ORG_NAME", "") or "On-Premise").strip() or "On-Premise"
    now = utc_now()
    with connect() as db:
        db.execute("""
            INSERT INTO users(email,status,company,first_seen_at,last_login_at,approved_at,approved_by)
            VALUES(?, 'allowed', ?, ?, ?, ?, 'standalone')
            ON CONFLICT(email) DO UPDATE SET
                status='allowed',
                company=COALESCE(NULLIF(users.company, ''), excluded.company),
                last_login_at=excluded.last_login_at
        """, (email, org_name, now, now, now))
        return dict(db.execute(
            "SELECT id,email,company,status,approval_requested_at FROM users WHERE email=?",
            (email,),
        ).fetchone())


def request_access(user_id: int, company: str) -> dict | None:
    company = " ".join(company.strip().split())
    if company.lower() in {"f5 network", "f5 networks"}:
        company = "F5 Networks"
    if company not in COMPANY_CHOICES:
        return None
    with connect() as db:
        row = db.execute("SELECT status FROM users WHERE id=?", (user_id,)).fetchone()
        if not row or row["status"] == "blocked":
            return None
        db.execute(
            "UPDATE users SET company=?,approval_requested_at=? WHERE id=?",
            (company, utc_now(), user_id),
        )
        return dict(db.execute(
            "SELECT id,email,company,status,approval_requested_at FROM users WHERE id=?",
            (user_id,),
        ).fetchone())


def set_user_recon_key(user_id: int, encrypted_key: str | None) -> None:
    with connect() as db:
        if encrypted_key:
            db.execute(
                "UPDATE users SET encrypted_recon_key=?, recon_key_updated_at=? WHERE id=?",
                (encrypted_key, utc_now(), user_id)
            )
        else:
            db.execute(
                "UPDATE users SET encrypted_recon_key=NULL, recon_key_updated_at=NULL WHERE id=?",
                (user_id,)
            )


def get_user_recon_key(user_id: int) -> dict:
    with connect() as db:
        row = db.execute("SELECT encrypted_recon_key, recon_key_updated_at FROM users WHERE id=?", (user_id,)).fetchone()
        return dict(row) if row else {"encrypted_recon_key": None, "recon_key_updated_at": None}


def list_users(status: str | None = None):
    with connect() as db:
        sql = ("SELECT id,email,company,status,approval_requested_at,first_seen_at,"
               "last_login_at,approved_at,approved_by FROM users")
        args: tuple = ()
        if status in {"pending", "allowed", "blocked"}:
            sql += " WHERE status=?"
            args = (status,)
        sql += (" ORDER BY CASE WHEN status='pending' AND approval_requested_at IS NOT NULL THEN 0 "
                "WHEN status='pending' THEN 1 WHEN status='allowed' THEN 2 ELSE 3 END,"
                "last_login_at DESC")
        return [dict(row) for row in db.execute(sql, args)]


def set_user_status(user_id: int, status: str, admin_username: str) -> bool:
    if status not in {"pending", "allowed", "blocked"}:
        return False
    with connect() as db:
        sql = "UPDATE users SET status=?,approved_at=?,approved_by=? WHERE id=?"
        args: tuple = (status, utc_now() if status == "allowed" else None,
                       admin_username if status == "allowed" else None, user_id)
        if status == "allowed":
            sql += " AND company IS NOT NULL AND length(trim(company))>=2 AND approval_requested_at IS NOT NULL"
        cur = db.execute(sql, args)
        return cur.rowcount == 1


def delete_user(user_id: int) -> bool:
    with connect() as db:
        cur = db.execute("DELETE FROM users WHERE id=?", (user_id,))
        return cur.rowcount == 1

