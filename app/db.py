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
-- Stock page sections (an item's section = its item_group)
CREATE TABLE IF NOT EXISTS stock_groups (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL COLLATE NOCASE,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT, created_by TEXT
);
CREATE TABLE IF NOT EXISTS stock_log (
    id INTEGER PRIMARY KEY,
    item_id INTEGER REFERENCES stock_items(id) ON DELETE CASCADE,
    ts TEXT, username TEXT, delta INTEGER, new_qty INTEGER, reason TEXT, ticket TEXT
);
CREATE INDEX IF NOT EXISTS ix_stock_log_ts ON stock_log(ts);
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
-- "Ordered" marks on stock items (one open order per item; history kept)
CREATE TABLE IF NOT EXISTS stock_orders (
    id INTEGER PRIMARY KEY,
    item_id INTEGER NOT NULL REFERENCES stock_items(id) ON DELETE CASCADE,
    ordered_date TEXT NOT NULL,
    po TEXT NOT NULL,
    qty INTEGER,
    expected TEXT,
    ordered_by TEXT, ordered_by_name TEXT,
    created_at TEXT, updated_at TEXT, updated_by TEXT,
    received_note TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    cleared_at TEXT, cleared_by TEXT, cleared_by_name TEXT,
    clear_kind TEXT,          -- 'received' (automatic) or 'manual' (unticked)
    clear_reason TEXT
);
CREATE INDEX IF NOT EXISTS ix_orders_item ON stock_orders(item_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_orders_active ON stock_orders(item_id) WHERE active = 1;
"""

MIGRATIONS = [
    ("users", "display_name", "TEXT"),
    ("users", "email", "TEXT"),
    ("users", "entra_oid", "TEXT"),
    ("users", "auth_source", "TEXT NOT NULL DEFAULT 'local'"),
    ("audit_log", "actor_name", "TEXT"),
    ("audit_log", "ip", "TEXT"),
    ("audit_log", "user_agent", "TEXT"),
    ("ws_flags", "category", "TEXT"),
    ("stock_items", "purchase_url", "TEXT"),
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

# Default Stock page sections, created the first time the app starts with this version
DEFAULT_GROUPS = ["Desktop", "Laptop", "Monitor", "Phone", "Accessory"]

# One-time starter purchase links (applied once, only to items that don't already have a link).
SEED_PURCHASE_URLS = {
    "Mouse": "https://www.cdwg.com/product/logitech-b100-mouse-usb/2086051",
    "Desktop Speaker": "https://www.cdwg.com/product/cyber-acoustics-ca-2014usb-speakers-for-pc/8055847",
    "USB-A CD-ROM": "https://www.cdwg.com/product/asus-sdrw-08d2s-u-dvd-rw-r-dl-dvd-ram-drive-usb-2.0-external/8292465",
}

WS_FIELDS = ["hostname", "tag_number", "ownership", "owner", "department", "location",
             "created_date", "modified_date", "notes", "ticket_number"]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime(TS_FMT)


def today_iso() -> str:
    return dt.datetime.now(LOCAL_TZ).date().isoformat()


def local_now_str() -> str:
    return dt.datetime.now(LOCAL_TZ).strftime(TS_FMT)


def to_local(value):
    if not isinstance(value, str) or len(value) < 19:
        return value
    try:
        utc = dt.datetime.strptime(value[:19].replace("T", " "), TS_FMT).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return value
    return utc.astimezone(LOCAL_TZ).strftime(TS_FMT)


def local_date_to_utc(date_str: str, end_of_day=False) -> str | None:
    """Local calendar date (YYYY-MM-DD) -> UTC timestamp bound for filtering."""
    try:
        d = dt.date.fromisoformat(date_str)
    except (TypeError, ValueError):
        return None
    if end_of_day:
        d = d + dt.timedelta(days=1)
    local = dt.datetime(d.year, d.month, d.day, tzinfo=LOCAL_TZ)
    return local.astimezone(dt.timezone.utc).strftime(TS_FMT)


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
        seed_groups(conn)
        seed_purchase_urls(conn)


# ------------------------------------------------------------------ stock sections (groups)
def seed_groups(conn):
    """Create the default sections once, then make sure every group used by an item has a section."""
    if not get_setting_conn(conn, "groups_seeded"):
        for name in DEFAULT_GROUPS:
            ensure_group(conn, name, by="system")
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('groups_seeded','1')")
    for r in conn.execute("SELECT DISTINCT item_group FROM stock_items WHERE item_group IS NOT NULL AND item_group != ''").fetchall():
        ensure_group(conn, r["item_group"], by="system")


def list_groups(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM stock_groups ORDER BY sort_order, id")]


def ensure_group(conn, name: str, by: str = "system") -> str:
    """Return the existing section's exact name (case-insensitive match) or create it at the end."""
    name = " ".join((name or "").split())
    row = conn.execute("SELECT name FROM stock_groups WHERE name=?", (name,)).fetchone()
    if row:
        return row["name"]
    order = conn.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM stock_groups").fetchone()[0]
    conn.execute("INSERT INTO stock_groups(name, sort_order, created_at, created_by) VALUES(?,?,?,?)",
                 (name, order, now_iso(), by))
    return name


def get_setting_conn(conn, key):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def seed_purchase_urls(conn):
    """Apply SEED_PURCHASE_URLS once per item; never overwrites a link someone set or cleared."""
    done = {r["value"] for r in conn.execute("SELECT value FROM settings WHERE key LIKE 'seed_url:%'")}
    for device, url in SEED_PURCHASE_URLS.items():
        if device.lower() in done:
            continue
        row = conn.execute("SELECT id, purchase_url FROM stock_items WHERE device=?", (device,)).fetchone()
        if not row:
            continue
        if not row["purchase_url"]:
            conn.execute("UPDATE stock_items SET purchase_url=?, updated_at=?, updated_by=? WHERE id=?",
                         (url, now_iso(), "system", row["id"]))
            audit(conn, "system", "stock", row["id"], "purchase_link_set",
                  {"device": device, "purchase_url": [None, url], "via": "starter links"})
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                     (f"seed_url:{device.lower()}", device.lower()))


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


