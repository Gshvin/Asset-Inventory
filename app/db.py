"""SQLite storage layer.

Timestamps are stored in UTC ("YYYY-MM-DD HH:MM:SS") and converted to local time
(LOCAL_TZ, default America/Indiana/Vincennes) only when displayed or exported.
"""
import datetime as dt
import glob
import json
import os
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from zoneinfo import ZoneInfo

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "inventory.db"))
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
BACKUP_KEEP = int(os.environ.get("BACKUP_KEEP", "30"))
LOCAL_TZ = ZoneInfo(os.environ.get("LOCAL_TZ") or os.environ.get("TZ") or "America/Indiana/Vincennes")
TS_FMT = "%Y-%m-%d %H:%M:%S"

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

-- Manual warning flags on workstations (one active flag per workstation; history kept)
CREATE TABLE IF NOT EXISTS ws_flags (
    id INTEGER PRIMARY KEY,
    ws_id INTEGER NOT NULL,
    reason TEXT NOT NULL,
    ticket TEXT,
    follow_up TEXT,
    flagged_at TEXT, flagged_by TEXT, flagged_by_name TEXT,
    updated_at TEXT, updated_by TEXT,
    cleared_at TEXT, cleared_by TEXT, cleared_by_name TEXT, resolution TEXT,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_flags_ws ON ws_flags(ws_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_flags_active ON ws_flags(ws_id) WHERE active = 1;
"""

MIGRATIONS = [
    ("users", "display_name", "TEXT"),
    ("users", "email", "TEXT"),
    ("users", "entra_oid", "TEXT"),
    ("users", "auth_source", "TEXT NOT NULL DEFAULT 'local'"),
    ("audit_log", "actor_name", "TEXT"),
    ("audit_log", "ip", "TEXT"),
    ("audit_log", "user_agent", "TEXT"),
]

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


# ------------------------------------------------------------------ time helpers
def now_iso() -> str:
    """Current time in UTC, for storage. Independent of the container's TZ."""
    return dt.datetime.now(dt.timezone.utc).strftime(TS_FMT)


def today_iso() -> str:
    """Today's date in local time (for Created/Modified/Retired/Follow-up dates)."""
    return dt.datetime.now(LOCAL_TZ).date().isoformat()


def local_now_str() -> str:
    return dt.datetime.now(LOCAL_TZ).strftime(TS_FMT)


def to_local(value):
    """Convert a stored UTC timestamp string to local time. Other values are returned unchanged."""
    if not isinstance(value, str) or len(value) < 19:
        return value
    try:
        utc = dt.datetime.strptime(value[:19].replace("T", " "), TS_FMT).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return value
    return utc.astimezone(LOCAL_TZ).strftime(TS_FMT)


def local_date_to_utc(date_str: str, end_of_day=False) -> str | None:
    try:
        d = dt.date.fromisoformat(date_str)
    except (TypeError, ValueError):
        return None
    if end_of_day:
        d = d + dt.timedelta(days=1)
    local = dt.datetime(d.year, d.month, d.day, tzinfo=LOCAL_TZ)
    return local.astimezone(dt.timezone.utc).strftime(TS_FMT)


# ------------------------------------------------------------------ db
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
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = dt.datetime.now(LOCAL_TZ).strftime("%Y%m%d-%H%M%S")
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
