"""Accounts, password hashing (break-glass/local), roles, login throttling, SSO provisioning."""
import hashlib
import hmac
import os
import secrets
import time

from . import db

ROLES = ["viewer", "editor", "admin"]
_ITER = 600_000
_failures: dict[str, list[float]] = {}
MAX_FAILS = 5
LOCK_SECONDS = 15 * 60


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITER)
    return f"pbkdf2_sha256${_ITER}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:
        return False


def role_at_least(role: str | None, needed: str) -> bool:
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


def is_locked(key: str) -> bool:
    now = time.time()
    attempts = [t for t in _failures.get(key, []) if now - t < LOCK_SECONDS]
    _failures[key] = attempts
    return len(attempts) >= MAX_FAILS


def record_failure(key: str):
    _failures.setdefault(key, []).append(time.time())


def clear_failures(key: str):
    _failures.pop(key, None)


def authenticate(username: str, password: str, admins_only: bool = False):
    """Local password login. In SAML mode this is the break-glass path (admins only)."""
    with db.get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=? AND active=1 AND auth_source='local'",
                           (username,)).fetchone()
        if row and verify_password(password, row["pw_hash"]):
            if admins_only and row["role"] != "admin":
                return None
            conn.execute("UPDATE users SET last_login=? WHERE id=?", (db.now_iso(), row["id"]))
            return dict(row)
    return None


def ensure_bootstrap_admin():
    """Create the first local admin (break-glass account) if no local users exist."""
    username = os.environ.get("ADMIN_USERNAME", "breakglass-admin")
    password = os.environ.get("ADMIN_PASSWORD")
    with db.get_db() as conn:
        if conn.execute("SELECT COUNT(*) FROM users WHERE auth_source='local'").fetchone()[0]:
            return None
        generated = not password
        if generated:
            password = secrets.token_urlsafe(18)
        conn.execute("INSERT INTO users(username,pw_hash,role,created_at,auth_source,display_name) VALUES(?,?,?,?,?,?)",
                     (username, hash_password(password), "admin", db.now_iso(), "local", "Break-glass admin"))
        db.audit(conn, "system", "user", None, "bootstrap_admin", {"username": username})
    if generated:
        print(f"[asset-tracker] Created local admin '{username}' with generated password: {password}", flush=True)
    return username


def upsert_saml_user(ident: dict, role: str | None, role_source: str, default_role: str):
    """Provision/refresh an Entra user on SAML login.

    ident: {upn, oid, name, email}. Users are matched on Entra object ID (stable even if the
    UPN changes), falling back to UPN. Returns (user_dict | None, reason).
    """
    with db.get_db() as conn:
        row = None
        if ident.get("oid"):
            row = conn.execute("SELECT * FROM users WHERE entra_oid=?", (ident["oid"],)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM users WHERE username=? AND auth_source='saml'", (ident["upn"],)).fetchone()

        if role_source == "entra":
            if role is None:
                return None, "no_role"
            new_role = role
        else:  # roles managed in the app
            new_role = row["role"] if row else default_role

        now = db.now_iso()
        if row:
            if not row["active"]:
                return None, "disabled"
            changes = {}
            for col, val in (("username", ident["upn"]), ("display_name", ident.get("name")),
                             ("email", ident.get("email")), ("entra_oid", ident.get("oid")), ("role", new_role)):
                if val is not None and row[col] != val:
                    changes[col] = [row[col], val]
            conn.execute("UPDATE users SET username=?, display_name=?, email=?, entra_oid=COALESCE(?, entra_oid), "
                         "role=?, last_login=? WHERE id=?",
                         (ident["upn"], ident.get("name"), ident.get("email"), ident.get("oid"), new_role, now, row["id"]))
            if changes:
                db.audit(conn, ident["upn"], "user", row["id"], "sso_profile_updated", changes)
            uid = row["id"]
        else:
            cur = conn.execute(
                "INSERT INTO users(username,pw_hash,role,created_at,last_login,display_name,email,entra_oid,auth_source) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (ident["upn"], None, new_role, now, now, ident.get("name"), ident.get("email"), ident.get("oid"), "saml"))
            uid = cur.lastrowid
            db.audit(conn, ident["upn"], "user", uid, "sso_provisioned", {"role": new_role, "oid": ident.get("oid")})
        return dict(conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()), "ok"
