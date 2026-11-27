"""SQLite storage layer."""
import datetime as dt
import glob
import json
import os
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "inventory.db"))
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
BACKUP_KEEP = int(os.environ.get("BACKUP_KEEP", "30"))

# Per-request audit context (set by middleware): ip, user agent, display name
AUDIT_CTX: ContextVar[dict] = ContextVar("AUDIT_CTX", default={})

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    pw_hash TEXT,
    role TEXT NOT NULL DEFAULT 'viewer',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS workstations (
    id INTEGER PRIMARY KEY,
    hostname TEXT, tag_number TEXT, ownership TEXT, owner TEXT, department TEXT, location TEXT,
    created_date TEXT, modified_date TEXT, notes TEXT, ticket_number TEXT,
    status TEXT NOT NULL DEFAULT 'Active', retired_date TEXT, retired_reason TEXT,
    sheet_row INTEGER, updated_at TEXT, updated_by TEXT
);
CREATE INDEX IF NOT EXISTS ix_ws_host ON workstations(hostname);
CREATE INDEX IF NOT EXISTS ix_ws_tag ON workstations(tag_number);
CREATE INDEX IF NOT EXISTS ix_ws_status ON workstations(status);
CREATE TABLE IF NOT EXISTS stock_items (
    id INTEGER PRIMARY KEY,
    device TEXT UNIQUE NOT NULL COLLATE NOCASE,
    available INTEGER NOT NULL DEFAULT 0,
    item_group TEXT,
    category TEXT NOT NULL DEFAULT 'Stock',
    threshold INTEGER NOT NULL DEFAULT 5,
    sort_order INTEGER, updated_at TEXT, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS stock_log (
    id INTEGER PRIMARY KEY,
    item_id INTEGER REFERENCES stock_items(id) ON DELETE CASCADE,
    ts TEXT, username TEXT, delta INTEGER, new_qty INTEGER, reason TEXT, ticket TEXT
);
CREATE TABLE IF NOT EXISTS frequent_buys (
    id INTEGER PRIMARY KEY, category TEXT, item TEXT, url TEXT, comment TEXT, sort_order INTEGER
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT, username TEXT, entity TEXT, entity_id INTEGER, action TEXT, details TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_entity ON audit_log(entity, entity_id);
CREATE TABLE IF NOT EXISTS import_runs (
    id INTEGER PRIMARY KEY, ts TEXT, username TEXT, source TEXT, filename TEXT, summary TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS saml_requests (
    id TEXT PRIMARY KEY, created REAL NOT NULL, relay_state TEXT, used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS saml_assertions (id TEXT PRIMARY KEY, expires REAL NOT NULL);
"""

# Columns added after v1 (idempotent migrations, safe on an existing DB)
MIGRATIONS = [
    ("users", "display_name", "TEXT"),
    ("users", "email", "TEXT"),
    ("users", "entra_oid", "TEXT"),
    ("users", "auth_source", "TEXT NOT NULL DEFAULT 'local'"),
    ("audit_log", "actor_name", "TEXT"),
    ("audit_log", "ip", "TEXT"),
    ("audit_log", "user_agent", "TEXT"),
]

# Audit log is append-only: UPDATE/DELETE are blocked inside the database itself
POST_MIGRATION = """
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_oid ON users(entra_oid) WHERE entra_oid IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit_log(username);
"""

WS_FIELDS = ["hostname", "tag_number", "ownership", "owner", "department", "location",
             "created_date", "modified_date", "notes", "ticket_number"]


def now_iso() -> str:
    return dt.datetime.now().replace(microsecond=0).isoformat(sep=" ")


def today_iso() -> str:
    return dt.date.today().isoformat()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def get_db():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with get_db() as conn:
        conn.executescript(SCHEMA)
        for table, col, decl in MIGRATIONS:
            cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        conn.executescript(POST_MIGRATION)


def audit(conn, username, entity, entity_id, action, details=None, actor_name=None):
    ctx = AUDIT_CTX.get()
    conn.execute(
        "INSERT INTO audit_log(ts, username, entity, entity_id, action, details, actor_name, ip, user_agent) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (now_iso(), username, entity, entity_id, action,
         json.dumps(details, default=str) if details is not None else None,
         actor_name or ctx.get("actor_name"), ctx.get("ip"), (ctx.get("user_agent") or "")[:200] or None),
    )


def get_setting(key, default=None):
    with get_db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key, value):
    with get_db() as conn:
        conn.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def backup(label="manual") -> str:
    """Online, consistent copy of the DB using the SQLite backup API."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(BACKUP_DIR, f"inventory-{stamp}-{label}.db")
    src = _connect()
    dst = sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    files = sorted(glob.glob(os.path.join(BACKUP_DIR, "inventory-*.db")))
    for old in files[:-BACKUP_KEEP]:
        try:
            os.remove(old)
        except OSError:
            pass
    return path
