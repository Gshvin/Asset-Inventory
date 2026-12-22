"""Workstation Asset Tracker — FastAPI app (system of record, Entra ID SAML SSO, full audit trail)."""
import asyncio
import datetime as dt
import hmac
import json
import logging
import os
import secrets
import urllib.parse
from collections import Counter, defaultdict
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import auth, db, duplicates, exporter, importer, quality, saml, tickets

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("asset-tracker")

BASE = os.path.dirname(__file__)
APP_TITLE = os.environ.get("APP_TITLE", "Workstation Asset Tracker")
ORG_NAME = os.environ.get("ORG_NAME", "Good Samaritan — Infrastructure Services")
API_TOKEN = os.environ.get("API_TOKEN", "")
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "20"))
SSO = saml.enabled()
# Stored UTC timestamps that are shown to users in local time
TS_KEYS = {"ts", "last_login", "created_at", "updated_at", "flagged_at", "cleared_at"}
# Workstation form: everything is required except Ticket Number, Replaces hostname and Notes
REQUIRED_FIELDS = {
    "hostname": "Hostname", "tag_number": "Tag Number", "ownership": "Ownership",
    "owner": "Owner (name or username)", "department": "Department", "location": "Location",
    "created_date": "Created Date", "modified_date": "Last Modified Date",
}
# Stock page: how many recent movements to show
MOVE_LIMITS = (50, 100, 200)
SECTION_NAME_MAX = 40
PO_MAX = 60


def _localize(obj):
    if isinstance(obj, dict):
        return {k: (db.to_local(v) if k in TS_KEYS else _localize(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_localize(v) for v in obj]
    return obj


def _secret_key() -> str:
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    os.makedirs(db.DATA_DIR, exist_ok=True)
    path = os.path.join(db.DATA_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_urlsafe(48))
        os.chmod(path, 0o600)
    with open(path) as f:
        return f.read().strip()


async def _metadata_refresh_loop():
    """Re-read Entra federation metadata every 12h so signing-certificate rollovers are picked up."""
    while True:
        await asyncio.sleep(12 * 3600)
        try:
            await asyncio.to_thread(saml.settings, True)
            log.info("Refreshed Entra IdP metadata")
        except Exception:
            log.exception("IdP metadata refresh failed (keeping previous settings)")


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    auth.ensure_bootstrap_admin()
    log.info("Display time zone: %s (local now %s)", db.LOCAL_TZ.key, db.local_now_str())
    task = None
    if SSO:
        try:
            await asyncio.to_thread(saml.settings, True)
            log.info("SAML SSO enabled. SP entity ID: %s  ACS: %s/saml/acs", saml.sp_entity_id(), saml.base_url())
        except Exception:
            log.exception("SAML configuration failed — SSO sign-in will error until fixed")
        task = asyncio.create_task(_metadata_refresh_loop())
    yield
    if task:
        task.cancel()


app = FastAPI(title=APP_TITLE, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware, secret_key=_secret_key(), session_cookie="at_session",
    max_age=int(os.environ.get("SESSION_HOURS", "8")) * 3600, same_site="lax",
    https_only=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
)
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE, "templates"))
templates.env.filters["ticket"] = tickets.html
templates.env.filters["ticket_url"] = tickets.url


def _host(url):
    try:
        h = urllib.parse.urlparse(url).hostname or ""
        return h[4:] if h.startswith("www.") else h
    except ValueError:
        return ""


templates.env.filters["host"] = _host


def _mdy(v, short=False):
    try:
        d = dt.date.fromisoformat(str(v)[:10])
    except (TypeError, ValueError):
        return v or ""
    return d.strftime("%m/%d" if short else "%m/%d/%Y")


templates.env.filters["mdy"] = _mdy


@app.middleware("http")
async def request_context(request: Request, call_next):
    # Client IP is the real user IP when uvicorn trusts the reverse proxy (FORWARDED_ALLOW_IPS)
    db.AUDIT_CTX.set({"ip": request.client.host if request.client else None,
                      "user_agent": request.headers.get("user-agent")})
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self' https://login.microsoftonline.com")
    if not request.url.path.startswith("/static"):
        resp.headers["Cache-Control"] = "no-store"  # live inventory: never serve pages from cache
    return resp


# ------------------------------------------------------------------ helpers
def redirect(url: str):
    return RedirectResponse(url, status_code=303)


def wants_json(request: Request) -> bool:
    return "application/json" in request.headers.get("accept", "")


def safe_next(nxt: str | None) -> str:
    return nxt if nxt and nxt.startswith("/") and not nxt.startswith("//") and not nxt.startswith("/\\") else "/"


def flash(request: Request, msg: str, kind: str = "ok"):
    request.session.setdefault("flash", []).append([kind, msg])


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return request.session["csrf"]


async def form_checked(request: Request):
    form = await request.form()
    if not hmac.compare_digest(str(form.get("csrf", "")), request.session.get("csrf", "")):
        raise HTTPException(400, "Invalid or expired form token — reload the page and try again.")
    return form


def imports_locked() -> bool:
    return db.get_setting("imports_locked") == "1"


def current_user(request: Request):
    u = request.session.get("user")
    if not u:
        return None
    with db.get_db() as conn:  # re-checked every request: deactivation/role changes apply immediately
        row = conn.execute("SELECT id, username, role, active, display_name, auth_source FROM users WHERE id=?",
                           (u["id"],)).fetchone()
    if not row or not row["active"]:
        request.session.clear()
        return None
    if SSO and row["auth_source"] == "local" and not saml.allow_local_breakglass():
        request.session.clear()
        return None
    user = {"id": row["id"], "username": row["username"], "role": row["role"],
            "name": row["display_name"] or row["username"], "source": row["auth_source"]}
    ctx = dict(db.AUDIT_CTX.get())
    ctx["actor_name"] = user["name"]
    db.AUDIT_CTX.set(ctx)
    return user


def require(request: Request, role: str = "viewer"):
    u = current_user(request)
    if not u:
        if wants_json(request):
            raise HTTPException(401, "Your session expired. Reload the page and sign in again.")
        raise HTTPException(303, headers={"Location": "/login?" + urllib.parse.urlencode({"next": request.url.path})})
    if not auth.role_at_least(u["role"], role):
        raise HTTPException(403, f"This action requires the '{role}' role. Ask an Asset Tracker admin "
                                 f"{'(or have your Entra app-role assignment changed)' if SSO else ''}.")
    return u


def render(request: Request, name: str, user=None, **ctx):
    ctx = _localize(ctx)  # all displayed timestamps → local time
    ctx.update(user=user, app_title=APP_TITLE, org_name=ORG_NAME, sso=SSO,
               csrf=csrf_token(request), flashes=request.session.pop("flash", []), path=request.url.path,
               today=db.today_iso())
    return templates.TemplateResponse(request, name, ctx)


@app.exception_handler(HTTPException)
async def http_exc(request: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], status_code=303)
    if request.url.path.startswith("/api/") or wants_json(request):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
    return templates.TemplateResponse(request, "error.html", {
        "code": exc.status_code, "detail": exc.detail, "user": None, "app_title": APP_TITLE,
        "org_name": ORG_NAME, "sso": SSO, "flashes": [], "path": ""}, status_code=exc.status_code)


def active_rows(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM workstations WHERE status='Active'")]


def norm_key(s):
    return " ".join((s or "").split()).lower()


def department_options(conn):
    counts = defaultdict(Counter)
    for r in conn.execute("SELECT department FROM workstations WHERE department IS NOT NULL"):
        counts[norm_key(r["department"])][r["department"].strip()] += 1
    return sorted(((k, c.most_common(1)[0][0]) for k, c in counts.items()), key=lambda x: x[1].lower())


def clean_form_ws(form, *, is_new: bool) -> dict:
    rec = {f: ((form.get(f) or "").strip() or None) for f in db.WS_FIELDS}
    if rec["hostname"]:
        rec["hostname"] = rec["hostname"].replace(" ", "").upper()
    required = dict(REQUIRED_FIELDS)
    if not is_new:
        required.pop("modified_date")  # set automatically on save
    missing = [label for f, label in required.items() if not rec[f]]
    if missing:
        raise HTTPException(400, "Required field(s) missing: " + ", ".join(missing) + ".")
    for f in ("created_date", "modified_date"):
        if rec[f]:
            try:
                dt.date.fromisoformat(rec[f])
            except ValueError:
                raise HTTPException(400, f"Invalid date for {f}: {rec[f]}")
    if rec["ownership"] not in ("Individual", "Shared"):
        raise HTTPException(400, "Ownership must be Individual or Shared.")
    if not tickets.valid(rec["ticket_number"]):
        raise HTTPException(400, "Ticket Number must be a ticket number or a link starting with https://")
    return rec


def clean_url(value) -> str | None:
    """Optional http(s) link. Returns None for blank; raises 400 for anything else."""
    v = (value or "").strip()
    if not v:
        return None
    if not v.lower().startswith(("http://", "https://")) or len(v) > 2000 or any(c.isspace() for c in v):
        raise HTTPException(400, "Purchase link must be a full web address starting with https://")
    return v


def date_range(params) -> tuple[str | None, str | None]:
    """Validated local-calendar date range from ?from=YYYY-MM-DD&to=YYYY-MM-DD (either may be blank)."""
    out = []
    for key in ("from", "to"):
        v = (params.get(key) or "").strip()
        if v:
            try:
                dt.date.fromisoformat(v)
            except ValueError:
                raise HTTPException(400, f"Invalid '{key}' date: {v}. Use the date picker.")
        out.append(v or None)
    if out[0] and out[1] and out[0] > out[1]:
        raise HTTPException(400, "The 'From' date is after the 'To' date.")
    return out[0], out[1]


def range_suffix(start, end) -> str:
    if start and end:
        return f"{start}_to_{end}"
    if start:
        return f"from-{start}"
    if end:
        return f"through-{end}"
    return db.today_iso()


def start_session(request: Request, u: dict, method: str):
    request.session.clear()
    request.session["user"] = {"id": u["id"], "username": u["username"], "role": u["role"]}
    request.session["auth"] = method


# ------------------------------------------------------------------ flags
def active_flags(conn) -> dict:
    """{ws_id: flag dict} for every active flag, with an 'overdue' marker."""
    today = db.today_iso()
    out = {}
    for r in conn.execute("SELECT * FROM ws_flags WHERE active=1"):
        f = dict(r)
        f["overdue"] = bool(f["follow_up"] and f["follow_up"] < today)
        f["category"] = f.get("category") or "Other"
        out[f["ws_id"]] = f
    return out


def _same_host_active(conn, ws_id):
    """Other active records sharing this workstation's hostname (a duplicate group)."""
    row = conn.execute("SELECT hostname FROM workstations WHERE id=?", (ws_id,)).fetchone()
    if not row or not row["hostname"]:
        return []
    return [r["id"] for r in conn.execute(
        "SELECT id FROM workstations WHERE status='Active' AND hostname=? AND id!=?", (row["hostname"], ws_id))]


# ------------------------------------------------------------------ stock "Ordered" marks
def active_orders(conn) -> dict:
    """{item_id: open order dict} for every stock item currently marked Ordered."""
    return {r["item_id"]: dict(r) for r in conn.execute("SELECT * FROM stock_orders WHERE active=1")}


def _opt_date(value, label):
    v = (value or "").strip()
    if not v:
        return None
    try:
        dt.date.fromisoformat(v)
    except ValueError:
        raise HTTPException(400, f"Invalid {label}: {v}. Use the date picker.")
    return v


def clean_order_form(form) -> dict:
    po = " ".join((form.get("po") or "").split())
    if not po:
        raise HTTPException(400, "A PO number is required to mark an item as ordered.")
    if len(po) > PO_MAX:
        raise HTTPException(400, f"PO number can be at most {PO_MAX} characters.")
    qty = (form.get("qty") or "").strip()
    if qty:
        try:
            qty = int(qty)
        except ValueError:
            raise HTTPException(400, "Quantity ordered must be a whole number.")
        if qty <= 0:
            raise HTTPException(400, "Quantity ordered must be greater than zero.")
    return {"ordered_date": _opt_date(form.get("ordered_date"), "ordered date") or db.today_iso(),
            "po": po, "qty": qty or None, "expected": _opt_date(form.get("expected"), "expected arrival date")}


def category_groups():
    return {"Data Quality issue types": quality.AUTO_CHECKS,
            "Other categories": [k for k in quality.CHECKS if k in quality.MANUAL_ONLY]}


# ------------------------------------------------------------------ auth routes
@app.get("/healthz")
def healthz():
    with db.get_db() as conn:
        conn.execute("SELECT 1")
    return PlainTextResponse("ok")


@app.get("/login")
def login_page(request: Request, next: str = "/"):
    if current_user(request):
        return redirect(safe_next(next))
    return render(request, "login.html", next=safe_next(next), show_local=not SSO, breakglass=False)


@app.get("/login/local")
def login_local_page(request: Request, next: str = "/"):
    """Break-glass local admin login (SSO mode) — e.g. during an Entra outage."""
    if SSO and not saml.allow_local_breakglass():
        raise HTTPException(404, "Not found")
    return render(request, "login.html", next=safe_next(next), show_local=True, breakglass=SSO)


@app.post("/login")
async def login(request: Request):
    if SSO and not saml.allow_local_breakglass():
        raise HTTPException(404, "Not found")
    form = await form_checked(request)
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""
    nxt = safe_next(form.get("next"))
    back = "/login/local" if SSO else "/login"
    key = f"{request.client.host if request.client else '?'}:{username.lower()}"
    if auth.is_locked(key):
        flash(request, "Too many failed attempts. Try again in 15 minutes.", "error")
        return redirect(back)
    u = auth.authenticate(username, password, admins_only=SSO)
    with db.get_db() as conn:
        if not u:
            auth.record_failure(key)
            db.audit(conn, username or "?", "auth", None, "login_failed", {"method": "local"})
            flash(request, "Invalid username or password.", "error")
            return redirect(back)
        db.audit(conn, u["username"], "auth", u["id"], "breakglass_login" if SSO else "login",
                 {"method": "local"}, actor_name=u.get("display_name"))
    auth.clear_failures(key)
    start_session(request, u, "local")
    if SSO:
        flash(request, "Signed in with the break-glass account. This sign-in has been recorded.", "warn")
    return redirect(nxt)


@app.get("/saml/login")
def saml_login(request: Request, next: str = "/"):
    if not SSO:
        raise HTTPException(404, "Not found")
    try:
        return RedirectResponse(saml.start_login(safe_next(next)), status_code=303)
    except Exception as e:
        log.exception("SAML start failed")
        raise HTTPException(503, f"Single sign-on is not configured correctly: {e}")


@app.post("/saml/acs")
async def saml_acs(request: Request):
    """Assertion Consumer Service — Entra posts the signed SAMLResponse here (no CSRF token by design)."""
    if not SSO:
        raise HTTPException(404, "Not found")
    form = await request.form()
    post = {k: v for k, v in form.items() if isinstance(v, str)}
    try:
        ident, role_values, nxt = await asyncio.to_thread(saml.finish_login, post)
    except saml.SamlError as e:
        log.warning("SAML login rejected: %s", e.log_detail)
        with db.get_db() as conn:
            db.audit(conn, "?", "auth", None, "sso_login_rejected", {"reason": e.log_detail[:500]})
        raise HTTPException(401, e.user_message)
    except Exception as e:
        log.exception("SAML processing error")
        raise HTTPException(500, f"Sign-in failed: {type(e).__name__}")
    role = saml.map_role(role_values)
    u, reason = auth.upsert_saml_user(ident, role, saml.role_source(), saml.default_role())
    if not u:
        with db.get_db() as conn:  # commit the audit row BEFORE raising
            db.audit(conn, ident["upn"], "auth", None, "sso_login_denied",
                     {"reason": reason, "oid": ident.get("oid"), "claims": role_values[:20]}, actor_name=ident.get("name"))
        msg = ("Your account is not assigned a role for the Asset Tracker. Ask an admin to assign you "
               "Viewer, Editor, or Admin in Entra ID." if reason == "no_role" else
               "Your Asset Tracker access has been disabled. Contact an admin.")
        raise HTTPException(403, msg)
    with db.get_db() as conn:
        db.audit(conn, u["username"], "auth", u["id"], "sso_login",
                 {"role": u["role"], "oid": ident.get("oid")}, actor_name=u.get("display_name"))
    start_session(request, u, "saml")
    return redirect(nxt)


@app.get("/saml/metadata")
def saml_metadata():
    if not SSO:
        raise HTTPException(404, "Not found")
    return Response(saml.sp_metadata_xml(), media_type="application/samlmetadata+xml")


@app.post("/logout")
async def logout(request: Request):
    await form_checked(request)
    u = current_user(request)
    if u:
        with db.get_db() as conn:
            db.audit(conn, u["username"], "auth", u["id"], "logout")
    request.session.clear()
    return render(request, "signed_out.html")


@app.get("/account")
def account(request: Request):
    user = require(request)
    return render(request, "account.html", user)


@app.post("/account/password")
async def change_password(request: Request):
    user = require(request)
    if user["source"] != "local":
        raise HTTPException(400, "Your password is managed by Microsoft Entra ID.")
    form = await form_checked(request)
    new = form.get("new_password") or ""
    if len(new) < 14:
        flash(request, "Password must be at least 14 characters.", "error")
        return redirect("/account")
    if new != form.get("confirm_password"):
        flash(request, "Passwords do not match.", "error")
        return redirect("/account")
    with db.get_db() as conn:
        row = conn.execute("SELECT pw_hash FROM users WHERE id=?", (user["id"],)).fetchone()
        if not auth.verify_password(form.get("current_password") or "", row["pw_hash"]):
            flash(request, "Current password is incorrect.", "error")
            return redirect("/account")
        conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(new), user["id"]))
        db.audit(conn, user["username"], "user", user["id"], "password_changed")
    flash(request, "Password updated.")
    return redirect("/account")


# ------------------------------------------------------------------ dashboard
def group_totals_ordered(conn, stock):
    """Units on hand per section (Stock category only), in section order."""
    totals = defaultdict(int)
    for s in stock:
        if s["category"] == "Stock":
            totals[s["item_group"] or "Other"] += s["available"]
    order = [g["name"] for g in db.list_groups(conn)]
    out = {g: totals[g] for g in order if g in totals}
    out.update({g: n for g, n in totals.items() if g not in out})
    return out


@app.get("/")
def dashboard(request: Request):
    user = require(request)
    today = dt.date.fromisoformat(db.today_iso())
    with db.get_db() as conn:
        rows = active_rows(conn)
        retired = conn.execute("SELECT COUNT(*) FROM workstations WHERE status='Retired'").fetchone()[0]
        all_created = [r["created_date"] for r in conn.execute("SELECT created_date FROM workstations WHERE created_date IS NOT NULL")]
        stock = [dict(r) for r in conn.execute("SELECT * FROM stock_items ORDER BY sort_order, device")]
        group_totals = group_totals_ordered(conn, stock)
        orders = active_orders(conn)
        activity = [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE entity IN ('workstation','stock','import','frequent_buy') ORDER BY id DESC LIMIT 12")]
        last_import = conn.execute("SELECT * FROM import_runs ORDER BY id DESC LIMIT 1").fetchone()
        flags = active_flags(conn)
        flagged = []
        if flags:
            ids = ",".join(str(i) for i in flags)
            for r in conn.execute(f"SELECT id, hostname, tag_number, department, status FROM workstations WHERE id IN ({ids})"):
                f = dict(flags[r["id"]])
                f.update(hostname=r["hostname"], tag_number=r["tag_number"], department=r["department"], ws_status=r["status"])
                flagged.append(f)
    flagged.sort(key=lambda f: (not f["overdue"], f["follow_up"] or "9999", f["hostname"] or ""))
    issues, _ = quality.find_issues(rows, flags)
    d30 = (today - dt.timedelta(days=30)).isoformat()
    d7 = (today - dt.timedelta(days=7)).isoformat()
    months = []
    for i in range(11, -1, -1):
        y, m = today.year, today.month - i
        while m <= 0:
            m += 12
            y -= 1
        months.append(f"{y:04d}-{m:02d}")
    per_month = Counter(c[:7] for c in all_created)
    month_series = [(m, per_month.get(m, 0)) for m in months]
    mmax = max([c for _, c in month_series] + [1])
    dept = defaultdict(Counter)
    for r in rows:
        dept[norm_key(r["department"]) or "(blank)"][(r["department"] or "(blank)").strip()] += 1
    top_depts = sorted(((c.most_common(1)[0][0], sum(c.values())) for c in dept.values()), key=lambda x: -x[1])[:12]
    dmax = max([c for _, c in top_depts] + [1])
    low = [s for s in stock if s["category"] == "Stock" and s["available"] < s["threshold"]]
    # Same rule as the Stock page's "Getting low" badge: at/above threshold but under 2x threshold
    getting_low = [s for s in stock if s["category"] == "Stock"
                   and s["threshold"] <= s["available"] < s["threshold"] * 2]
    sev = Counter(i["severity"] for i in issues)
    kpi = {
        "active": len(rows), "retired": retired,
        "shared": sum(1 for r in rows if r["ownership"] == "Shared"),
        "individual": sum(1 for r in rows if r["ownership"] == "Individual"),
        "last30": sum(1 for r in rows if (r["created_date"] or "") >= d30),
        "last7": sum(1 for r in rows if (r["created_date"] or "") >= d7),
        "issues_high": sev.get("high", 0), "issues_total": len(issues), "low_stock": len(low), "since30": d30,
        "flagged": len(flagged), "flagged_overdue": sum(1 for f in flagged if f["overdue"]),
        "low_not_ordered": sum(1 for s in low if s["id"] not in orders),
    }
    return render(request, "dashboard.html", user, kpi=kpi, month_series=month_series, mmax=mmax,
                  top_depts=top_depts, dmax=dmax, low=low, getting_low=getting_low,
                  group_totals=group_totals, activity=activity,
                  last_import=dict(last_import) if last_import else None, locked=imports_locked(),
                  flagged=flagged[:15], orders=orders)


# ------------------------------------------------------------------ workstations
SORTABLE = {"hostname", "tag_number", "ownership", "owner", "department", "location",
            "created_date", "modified_date", "ticket_number", "retired_date", "updated_at"}


def query_workstations(conn, params, paginate=True):
    status = params.get("status", "Active")
    where, args = [], []
    if status in ("Active", "Retired"):
        where.append("status=?")
        args.append(status)
    q = (params.get("q") or "").strip()
    if q:
        cols = ("hostname", "tag_number", "owner", "department", "location", "notes", "ticket_number")
        where.append("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")")
        args += [f"%{q}%"] * len(cols)
    if params.get("department"):
        where.append("lower(trim(department))=?")
        args.append(params["department"])
    if params.get("ownership") in ("Individual", "Shared"):
        where.append("ownership=?")
        args.append(params["ownership"])
    if params.get("since"):
        where.append("created_date>=?")
        args.append(params["since"])
    # Date range on Created Date (used by the ranged exports)
    if params.get("created_from"):
        where.append("created_date>=?")
        args.append(params["created_from"])
    if params.get("created_to"):
        where.append("created_date<=?")
        args.append(params["created_to"])
    if params.get("flagged") == "1":
        where.append("id IN (SELECT ws_id FROM ws_flags WHERE active=1)")
    elif params.get("flagged") == "overdue":
        where.append("id IN (SELECT ws_id FROM ws_flags WHERE active=1 AND follow_up IS NOT NULL AND follow_up < ?)")
        args.append(db.today_iso())
    sort = params.get("sort") if params.get("sort") in SORTABLE else "created_date"
    direction = "ASC" if params.get("dir") == "asc" else "DESC"
    sql_where = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM workstations {sql_where}", args).fetchone()[0]
    sql = f"SELECT * FROM workstations {sql_where} ORDER BY {sort} IS NULL, {sort} COLLATE NOCASE {direction}, id DESC"
    if paginate:
        try:
            per = min(max(int(params.get("per") or 50), 10), 500)
            page = max(int(params.get("page") or 1), 1)
        except ValueError:
            per, page = 50, 1
        sql += f" LIMIT {per} OFFSET {(page - 1) * per}"
    else:
        per, page = total, 1
    return [dict(r) for r in conn.execute(sql, args)], total, page, per, sort, direction


@app.get("/workstations")
def workstations(request: Request):
    user = require(request)
    params = dict(request.query_params)
    with db.get_db() as conn:
        rows, total, page, per, sort, direction = query_workstations(conn, params)
        depts = department_options(conn)
        flags = active_flags(conn)
        issues, _ = quality.find_issues(active_rows(conn), flags)
    pages = max((total + per - 1) // per, 1)
    base_q = {k: v for k, v in params.items() if k != "page" and v}
    return render(request, "workstations.html", user, rows=rows, total=total, page=page, pages=pages, per=per,
                  sort=sort, direction=direction, params=params, depts=depts, imap=quality.issue_map(issues),
                  base_q=base_q, flags=flags)


def _new_ws_form(request: Request, user, conn, ws: dict, replaces: str = "", form_error: str | None = None):
    """Render the Add workstation form (blank, or re-shown with the user's input after a rejected save)."""
    return render(request, "workstation_form.html", user, ws=ws, depts=department_options(conn), history=[],
                  related=[], flag=None, flag_history=[], ws_issues=[], issue_kinds=[], group_ids=[],
                  categories=category_groups(), checks=quality.CHECKS, flag_cat=None,
                  replaces=replaces, form_error=form_error)


@app.get("/workstations/new")
def ws_new(request: Request):
    user = require(request, "editor")
    blank = {f: None for f in db.WS_FIELDS}
    blank.update(created_date=db.today_iso(), modified_date=db.today_iso(), id=None, status="Active")
    with db.get_db() as conn:
        return _new_ws_form(request, user, conn, blank)


@app.get("/workstations/check-duplicates")
def ws_check_duplicates(request: Request, hostname: str = "", tag: str = "", replaces: str = ""):
    """Live duplicate check for the Add workstation form (editors and admins; read-only users get 403)."""
    require(request, "editor")
    with db.get_db() as conn:
        result = duplicates.check(conn, hostname, tag, replaces)
    return JSONResponse(result)


@app.post("/workstations/new")
async def ws_create(request: Request):
    user = require(request, "editor")
    form = await form_checked(request)
    rec = clean_form_ws(form, is_new=True)
    replaces = duplicates.norm_host(form.get("replaces_hostname"))
    with db.get_db() as conn:
        if replaces and not form.get("confirm_replace"):
            # Retiring a record is a real change: the replacement must be confirmed (tick box on the form).
            resp = _new_ws_form(request, user, conn, dict(rec, id=None, status="Active"), replaces,
                                f"Tick the box to confirm this workstation replaces {replaces}, or clear "
                                "Replaces hostname if it isn't a replacement. Nothing was saved.")
            resp.status_code = 400
            return resp
        dup = duplicates.check(conn, rec["hostname"], rec["tag_number"], replaces)
        cols = db.WS_FIELDS + ["status", "updated_at", "updated_by"]
        cur = conn.execute(f"INSERT INTO workstations({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                           [rec[f] for f in db.WS_FIELDS] + ["Active", db.now_iso(), user["username"]])
        new_id = cur.lastrowid
        db.audit(conn, user["username"], "workstation", new_id, "create", rec)
        active_dups = [m for m in dup["matches"] if m["status"] == "Active"]
        if active_dups:
            db.audit(conn, user["username"], "workstation", new_id, "saved_with_duplicates",
                     {"hostname": rec["hostname"], "tag_number": rec["tag_number"], "replaces": replaces or None,
                      "matches": [{"id": m["id"], "hostname": m["hostname"], "tag_number": m["tag_number"],
                                   "match": m["match"]} for m in active_dups]})
        if replaces:
            old = conn.execute("SELECT id FROM workstations WHERE status='Active' AND hostname=? AND id!=?",
                               (replaces, new_id)).fetchall()
            reason = f"Replaced by {rec['hostname']} / tag {rec['tag_number'] or '—'}"
            for o in old:
                conn.execute("UPDATE workstations SET status='Retired', retired_date=?, retired_reason=?, updated_at=?, updated_by=? WHERE id=?",
                             (db.today_iso(), reason, db.now_iso(), user["username"], o["id"]))
                db.audit(conn, user["username"], "workstation", o["id"], "retire", {"reason": reason, "replaced_by_id": new_id})
            if old:
                flash(request, f"Retired {len(old)} older record(s) for {replaces}.")
            else:
                flash(request, f"No active workstation named {replaces} was found, so nothing was retired.", "warn")
    flash(request, f"Added {rec['hostname']}.")
    return redirect(f"/workstations/{new_id}")


@app.get("/workstations/{ws_id}")
def ws_detail(request: Request, ws_id: int, flag_cat: str = ""):
    user = require(request)
    with db.get_db() as conn:
        row = conn.execute("SELECT * FROM workstations WHERE id=?", (ws_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Workstation not found.")
        history = [dict(h) for h in conn.execute(
            "SELECT * FROM audit_log WHERE entity='workstation' AND entity_id=? ORDER BY id DESC", (ws_id,))]
        related = []
        if row["hostname"] or row["tag_number"]:
            related = [dict(r) for r in conn.execute(
                "SELECT id, hostname, tag_number, owner, location, created_date, status, ticket_number FROM workstations "
                "WHERE id!=? AND ((hostname=? AND hostname IS NOT NULL) OR (tag_number=? AND tag_number IS NOT NULL)) "
                "ORDER BY created_date DESC", (ws_id, row["hostname"], row["tag_number"]))]
        depts = department_options(conn)
        flags = active_flags(conn)
        flag_history = [dict(f) for f in conn.execute(
            "SELECT * FROM ws_flags WHERE ws_id=? AND active=0 ORDER BY id DESC", (ws_id,))]
        auto_issues, _ = quality.find_issues(active_rows(conn))  # automatic checks only
        group_ids = _same_host_active(conn, ws_id) if row["status"] == "Active" else []
    for h in history:
        h["details_obj"] = json.loads(h["details"]) if h["details"] else None
    for r in related:
        r["flagged"] = r["id"] in flags
    ws_issues = [i for i in auto_issues if i["id"] == ws_id]
    flag = flags.get(ws_id)
    if flag_cat not in quality.CHECKS:
        flag_cat = None
    kinds = sorted({i["kind"] for i in ws_issues})
    default_cat = flag_cat or (flag["category"] if flag else None) or (kinds[0] if len(kinds) == 1 else None)
    return render(request, "workstation_form.html", user, ws=dict(row), depts=depts, history=history, related=related,
                  flag=flag, flag_history=flag_history, ws_issues=ws_issues, issue_kinds=kinds,
                  group_ids=group_ids, group_flagged=sum(1 for g in group_ids if g in flags),
                  categories=category_groups(), checks=quality.CHECKS, flag_cat=default_cat)


@app.post("/workstations/{ws_id}")
async def ws_update(request: Request, ws_id: int):
    user = require(request, "editor")
    form = await form_checked(request)
    rec = clean_form_ws(form, is_new=False)
    with db.get_db() as conn:
        old = conn.execute("SELECT * FROM workstations WHERE id=?", (ws_id,)).fetchone()
        if not old:
            raise HTTPException(404, "Workstation not found.")
        changes = {f: [old[f], rec[f]] for f in db.WS_FIELDS if (old[f] or None) != rec[f] and f != "modified_date"}
        if not changes:
            flash(request, "No changes.")
            return redirect(f"/workstations/{ws_id}")
        rec["modified_date"] = db.today_iso()
        conn.execute(f"UPDATE workstations SET {', '.join(f + '=?' for f in db.WS_FIELDS)}, updated_at=?, updated_by=? WHERE id=?",
                     [rec[f] for f in db.WS_FIELDS] + [db.now_iso(), user["username"], ws_id])
        db.audit(conn, user["username"], "workstation", ws_id, "update", changes)
    flash(request, "Saved.")
    return redirect(f"/workstations/{ws_id}")


@app.post("/workstations/{ws_id}/flag")
async def ws_flag(request: Request, ws_id: int):
    """Set or update the warning flag. Applies to the whole duplicate-hostname group when checked."""
    user = require(request, "editor")
    form = await form_checked(request)
    category = (form.get("category") or "").strip()
    reason = (form.get("reason") or "").strip()
    ticket = (form.get("ticket") or "").strip() or None
    follow_up = (form.get("follow_up") or "").strip() or None
    if category not in quality.CHECKS:
        raise HTTPException(400, "Choose a category for the flag.")
    if not reason:
        raise HTTPException(400, "A reason is required to flag a workstation.")
    if not tickets.valid(ticket):
        raise HTTPException(400, "Ticket must be a ticket number or a link starting with https://")
    if follow_up:
        try:
            dt.date.fromisoformat(follow_up)
        except ValueError:
            raise HTTPException(400, "Invalid follow-up date.")
    now = db.now_iso()
    with db.get_db() as conn:
        if not conn.execute("SELECT 1 FROM workstations WHERE id=?", (ws_id,)).fetchone():
            raise HTTPException(404, "Workstation not found.")
        targets = [ws_id] + (_same_host_active(conn, ws_id) if form.get("apply_group") else [])
        created = updated = 0
        for tid in targets:
            cur = conn.execute("SELECT * FROM ws_flags WHERE ws_id=? AND active=1", (tid,)).fetchone()
            via = {} if tid == ws_id else {"via_group_of": ws_id}
            new_vals = (("category", category), ("reason", reason), ("ticket", ticket), ("follow_up", follow_up))
            if cur:
                changes = {k: [cur[k], v] for k, v in new_vals if (cur[k] or None) != v}
                if not changes:
                    continue
                conn.execute("UPDATE ws_flags SET category=?, reason=?, ticket=?, follow_up=?, updated_at=?, updated_by=? WHERE id=?",
                             (category, reason, ticket, follow_up, now, user["username"], cur["id"]))
                db.audit(conn, user["username"], "workstation", tid, "flag_updated", {**changes, **via})
                updated += 1
            else:
                conn.execute("INSERT INTO ws_flags(ws_id, category, reason, ticket, follow_up, flagged_at, flagged_by, flagged_by_name, active) "
                             "VALUES(?,?,?,?,?,?,?,?,1)",
                             (tid, category, reason, ticket, follow_up, now, user["username"], user["name"]))
                db.audit(conn, user["username"], "workstation", tid, "flag_set",
                         {"category": category, "reason": reason, "ticket": ticket, "follow_up": follow_up, **via})
                created += 1
    parts = []
    if created:
        parts.append(f"flagged {created} record(s) as “{category}”")
    if updated:
        parts.append(f"updated {updated} flag(s)")
    flash(request, ("Flag saved: " + ", ".join(parts) + ". It now appears on the Data Quality page.") if parts
          else "No changes to the flag.")
    return redirect(f"/workstations/{ws_id}")


@app.post("/workstations/{ws_id}/flag/clear")
async def ws_flag_clear(request: Request, ws_id: int):
    user = require(request, "editor")
    form = await form_checked(request)
    resolution = (form.get("resolution") or "").strip()
    if not resolution:
        raise HTTPException(400, "Enter a resolution note to clear the flag.")
    now = db.now_iso()
    with db.get_db() as conn:
        targets = [ws_id] + (_same_host_active(conn, ws_id) if form.get("apply_group") else [])
        cleared = 0
        for tid in targets:
            cur = conn.execute("SELECT * FROM ws_flags WHERE ws_id=? AND active=1", (tid,)).fetchone()
            if not cur:
                continue
            conn.execute("UPDATE ws_flags SET active=0, cleared_at=?, cleared_by=?, cleared_by_name=?, resolution=? WHERE id=?",
                         (now, user["username"], user["name"], resolution, cur["id"]))
            db.audit(conn, user["username"], "workstation", tid, "flag_cleared",
                     {"resolution": resolution, "was": cur["reason"], "category": cur["category"],
                      **({} if tid == ws_id else {"via_group_of": ws_id})})
            cleared += 1
    flash(request, f"Flag cleared on {cleared} record(s)." if cleared else "No active flag to clear.")
    return redirect(f"/workstations/{ws_id}")


@app.post("/workstations/{ws_id}/retire")
async def ws_retire(request: Request, ws_id: int):
    user = require(request, "editor")
    form = await form_checked(request)
    reason = (form.get("reason") or "").strip() or "Retired"
    date = (form.get("retired_date") or "").strip() or db.today_iso()
    with db.get_db() as conn:
        conn.execute("UPDATE workstations SET status='Retired', retired_date=?, retired_reason=?, updated_at=?, updated_by=? WHERE id=?",
                     (date, reason, db.now_iso(), user["username"], ws_id))
        db.audit(conn, user["username"], "workstation", ws_id, "retire", {"reason": reason, "date": date})
    flash(request, "Marked as retired/disposed.")
    return redirect(f"/workstations/{ws_id}")


@app.post("/workstations/{ws_id}/reactivate")
async def ws_reactivate(request: Request, ws_id: int):
    user = require(request, "editor")
    await form_checked(request)
    with db.get_db() as conn:
        conn.execute("UPDATE workstations SET status='Active', retired_date=NULL, retired_reason=NULL, updated_at=?, updated_by=? WHERE id=?",
                     (db.now_iso(), user["username"], ws_id))
        db.audit(conn, user["username"], "workstation", ws_id, "reactivate")
    flash(request, "Reactivated.")
    return redirect(f"/workstations/{ws_id}")


@app.post("/workstations/{ws_id}/delete")
async def ws_delete(request: Request, ws_id: int):
    user = require(request, "admin")
    await form_checked(request)
    with db.get_db() as conn:
        old = conn.execute("SELECT * FROM workstations WHERE id=?", (ws_id,)).fetchone()
        conn.execute("DELETE FROM workstations WHERE id=?", (ws_id,))
        conn.execute("UPDATE ws_flags SET active=0, cleared_at=?, cleared_by=?, cleared_by_name=?, resolution=? "
                     "WHERE ws_id=? AND active=1", (db.now_iso(), user["username"], user["name"], "Record deleted", ws_id))
        db.audit(conn, user["username"], "workstation", ws_id, "delete", dict(old) if old else None)
    flash(request, "Record deleted permanently (full copy kept in the audit log).")
    return redirect("/workstations")


# ------------------------------------------------------------------ data quality
@app.get("/quality")
def quality_page(request: Request, kind: str = ""):
    user = require(request)
    with db.get_db() as conn:
        flags = active_flags(conn)
        issues, dup_groups = quality.find_issues(active_rows(conn), flags)
    for g in dup_groups:
        g["flagged"] = sum(1 for r in g["records"] if r["id"] in flags)
        for r in g["records"]:
            r["flag"] = flags.get(r["id"])
    counts = Counter(i["kind"] for i in issues)
    ack_counts = Counter(i["kind"] for i in issues if i["flag"])
    shown = [i for i in issues if not kind or i["kind"] == kind]
    acknowledged = sum(1 for i in issues if i["flag"])
    manual = sum(1 for i in issues if i["manual"])
    return render(request, "quality.html", user, issues=shown[:1000], counts=counts, ack_counts=ack_counts,
                  checks=quality.CHECKS, manual_only=quality.MANUAL_ONLY, kind=kind, dup_groups=dup_groups,
                  total=len(issues), acknowledged=acknowledged, manual=manual, checked_at=db.local_now_str())


@app.post("/quality/resolve-duplicate")
async def resolve_duplicate(request: Request):
    user = require(request, "editor")
    form = await form_checked(request)
    try:
        keep_id = int(form.get("keep_id"))
    except (TypeError, ValueError):
        raise HTTPException(400, "Select a record to keep.")
    with db.get_db() as conn:
        keep = conn.execute("SELECT * FROM workstations WHERE id=?", (keep_id,)).fetchone()
        if not keep or not keep["hostname"]:
            raise HTTPException(400, "Record to keep not found.")
        others = conn.execute("SELECT id FROM workstations WHERE status='Active' AND hostname=? AND id!=?",
                              (keep["hostname"], keep_id)).fetchall()
        reason = f"Superseded by record #{keep_id} (tag {keep['tag_number'] or '—'}, created {keep['created_date'] or '—'})"
        for o in others:
            conn.execute("UPDATE workstations SET status='Retired', retired_date=?, retired_reason=?, updated_at=?, updated_by=? WHERE id=?",
                         (db.today_iso(), reason, db.now_iso(), user["username"], o["id"]))
            db.audit(conn, user["username"], "workstation", o["id"], "retire", {"reason": reason, "via": "duplicate resolution"})
    flash(request, f"{keep['hostname']}: kept 1 record, retired {len(others)}.")
    return redirect("/quality#duplicates")


# ------------------------------------------------------------------ stock
def stock_moves_query(conn, start=None, end=None, limit=None):
    """Stock movements, newest first. start/end are local calendar dates (inclusive)."""
    where, args = [], []
    s = db.local_date_to_utc(start) if start else None
    e = db.local_date_to_utc(end, end_of_day=True) if end else None
    if s:
        where.append("l.ts >= ?")
        args.append(s)
    if e:
        where.append("l.ts < ?")
        args.append(e)
    sql = ("SELECT l.*, s.device, s.item_group, u.display_name FROM stock_log l "
           "JOIN stock_items s ON s.id=l.item_id LEFT JOIN users u ON u.username=l.username "
           f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY l.id DESC")
    if limit:
        sql += f" LIMIT {int(limit)}"
    return [dict(r) for r in conn.execute(sql, args)]


def resolve_group(conn, name) -> str | None:
    """Exact stored section name for `name` (case-insensitive), or None if no such section."""
    row = conn.execute("SELECT name FROM stock_groups WHERE name=?", (" ".join((name or "").split()),)).fetchone()
    return row["name"] if row else None


@app.get("/stock")
def stock_page(request: Request, moves: int = 50):
    user = require(request)
    if moves not in MOVE_LIMITS:
        moves = MOVE_LIMITS[0]
    with db.get_db() as conn:
        items = [dict(r) for r in conn.execute("SELECT * FROM stock_items ORDER BY sort_order, device")]
        for s in items:  # any item whose group has no section yet gets one (keeps every item visible)
            s["item_group"] = db.ensure_group(conn, s["item_group"] or "Accessory")
        groups = db.list_groups(conn)
        logs = stock_moves_query(conn, limit=moves)
        total_moves = conn.execute("SELECT COUNT(*) FROM stock_log").fetchone()[0]
        totals = group_totals_ordered(conn, items)
        orders = active_orders(conn)
    by_group = defaultdict(list)
    for s in items:
        by_group[s["item_group"].lower()].append(s)
    sections = []
    for g in groups:
        members = by_group.get(g["name"].lower(), [])
        sections.append({"id": g["id"], "name": g["name"], "rows": members, "count": len(members),
                         "units": sum(s["available"] for s in members if s["category"] == "Stock")})
    low_no_link = sum(1 for s in items if s["category"] == "Stock" and s["available"] < s["threshold"]
                      and not s.get("purchase_url"))
    return render(request, "stock.html", user, sections=sections, groups=[g["name"] for g in groups],
                  logs=logs, totals=totals, low_no_link=low_no_link, moves=moves, move_limits=MOVE_LIMITS,
                  total_moves=total_moves, orders=orders)


@app.post("/stock/{item_id}/adjust")
async def stock_adjust(request: Request, item_id: int):
    user = require(request, "editor")
    form = await form_checked(request)
    try:
        qty = abs(int(form.get("qty") or 0))
    except ValueError:
        raise HTTPException(400, "Quantity must be a whole number.")
    mode = form.get("mode")
    reason = (form.get("reason") or "").strip()
    ticket = (form.get("ticket") or "").strip() or None
    if not tickets.valid(ticket):
        raise HTTPException(400, "Ticket must be a ticket number or a link starting with https://")
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(404, "Item not found.")
        if mode == "set":
            new_qty, reason = qty, reason or "Recount"
        elif mode == "remove":
            new_qty, reason = item["available"] - qty, reason or "Deployed / issued"
        else:
            new_qty, reason = item["available"] + qty, reason or "Received"
        if new_qty < 0:
            flash(request, f"Cannot go below zero ({item['device']} has {item['available']}).", "error")
            return redirect("/stock")
        delta = new_qty - item["available"]
        conn.execute("UPDATE stock_items SET available=?, updated_at=?, updated_by=? WHERE id=?",
                     (new_qty, db.now_iso(), user["username"], item_id))
        conn.execute("INSERT INTO stock_log(item_id,ts,username,delta,new_qty,reason,ticket) VALUES(?,?,?,?,?,?,?)",
                     (item_id, db.now_iso(), user["username"], delta, new_qty, reason, ticket))
        db.audit(conn, user["username"], "stock", item_id, "adjust",
                 {"device": item["device"], "from": item["available"], "to": new_qty, "reason": reason, "ticket": ticket})
        order = conn.execute("SELECT * FROM stock_orders WHERE item_id=? AND active=1", (item_id,)).fetchone()
        order_msg = None
        if order and mode not in ("set", "remove") and delta > 0:
            # "Received": clears the Ordered mark once stock is back at/above the reorder threshold.
            if item["category"] != "Stock" or new_qty >= item["threshold"]:
                note = f"Received +{delta} (now {new_qty})"
                conn.execute("UPDATE stock_orders SET active=0, cleared_at=?, cleared_by=?, cleared_by_name=?, "
                             "clear_kind='received', clear_reason=? WHERE id=?",
                             (db.now_iso(), user["username"], user["name"], note, order["id"]))
                db.audit(conn, user["username"], "stock", item_id, "order_received",
                         {"device": item["device"], "po": order["po"], "ordered_date": order["ordered_date"],
                          "received": delta, "new_qty": new_qty, "ticket": ticket})
                order_msg = (f"Order received: the Ordered mark (PO {order['po']}) was cleared because "
                             f"{item['device']} is back at or above its reorder level.", "ok")
            else:
                part = f"+{delta} received {dt.date.fromisoformat(db.today_iso()).strftime('%m/%d')}"
                notes = "; ".join(filter(None, [order["received_note"], part]))
                conn.execute("UPDATE stock_orders SET received_note=?, updated_at=?, updated_by=? WHERE id=?",
                             (notes, db.now_iso(), user["username"], order["id"]))
                db.audit(conn, user["username"], "stock", item_id, "order_partial",
                         {"device": item["device"], "po": order["po"], "received": delta, "new_qty": new_qty,
                          "threshold": item["threshold"]})
                order_msg = (f"Partial delivery noted on PO {order['po']}. {item['device']} is still below its reorder "
                             f"level ({new_qty} < {item['threshold']}), so it stays marked Ordered.", "warn")
        elif order and mode == "set":
            order_msg = (f"Recount saved. {item['device']} is still marked Ordered (PO {order['po']}) — a recount "
                         "doesn't clear it. If the order arrived, use + Receive; if it was cancelled, untick Ordered.", "warn")
    flash(request, f"{item['device']}: {item['available']} → {new_qty}.")
    if order_msg:
        flash(request, *order_msg)
    return redirect(f"/stock#item-{item_id}")


@app.post("/stock/save")
async def stock_save(request: Request):
    """Add a new item (no id) or edit an existing item's details, including its section and purchase link."""
    user = require(request, "editor")
    form = await form_checked(request)
    device = (form.get("device") or "").strip()
    if not device:
        raise HTTPException(400, "Device name is required.")
    category = "Non-stock" if form.get("category") == "Non-stock" else "Stock"
    purchase_url = clean_url(form.get("purchase_url"))
    try:
        threshold = max(int(form.get("threshold") or 5), 0)
    except ValueError:
        threshold = 5
    item_id = form.get("id")
    with db.get_db() as conn:
        group = resolve_group(conn, form.get("item_group"))
        if not group:
            raise HTTPException(400, "Choose an existing section.")
        if item_id:
            old = conn.execute("SELECT * FROM stock_items WHERE id=?", (int(item_id),)).fetchone()
            if not old:
                raise HTTPException(404, "Item not found.")
            sort_order = old["sort_order"]
            if (old["item_group"] or "").lower() != group.lower():  # moved: put it at the end of the new section
                sort_order = conn.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM stock_items").fetchone()[0]
            conn.execute("UPDATE stock_items SET device=?, item_group=?, category=?, threshold=?, purchase_url=?, sort_order=?, updated_at=?, updated_by=? WHERE id=?",
                         (device, group, category, threshold, purchase_url, sort_order, db.now_iso(), user["username"], int(item_id)))
            changes = {k: [old[k], v] for k, v in (("device", device), ("item_group", group), ("category", category),
                                                   ("threshold", threshold), ("purchase_url", purchase_url))
                       if (old[k] or None) != (v or None)}
            if changes:
                db.audit(conn, user["username"], "stock", int(item_id), "edit", changes)
            target = int(item_id)
        else:
            try:
                qty = max(int(form.get("available") or 0), 0)
            except ValueError:
                qty = 0
            order = conn.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM stock_items").fetchone()[0]
            cur = conn.execute("INSERT INTO stock_items(device,available,item_group,category,threshold,sort_order,purchase_url,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?,?)",
                               (device, qty, group, category, threshold, order, purchase_url, db.now_iso(), user["username"]))
            conn.execute("INSERT INTO stock_log(item_id,ts,username,delta,new_qty,reason) VALUES(?,?,?,?,?,?)",
                         (cur.lastrowid, db.now_iso(), user["username"], qty, qty, "Item created"))
            db.audit(conn, user["username"], "stock", cur.lastrowid, "create",
                     {"device": device, "qty": qty, "group": group, "purchase_url": purchase_url})
            target = cur.lastrowid
    flash(request, f"Saved {device}.")
    return redirect(f"/stock#item-{target}")


@app.post("/stock/{item_id}/move")
async def stock_move(request: Request, item_id: int):
    """Drag-and-drop: move an item to another section (updates its group). Returns JSON for the page script."""
    user = require(request, "editor")
    form = await form_checked(request)
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(404, "Item not found.")
        group = resolve_group(conn, form.get("group"))
        if not group:
            raise HTTPException(400, "That section no longer exists. Reload the page.")
        old = item["item_group"]
        if (old or "").lower() != group.lower():
            order = conn.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM stock_items").fetchone()[0]
            conn.execute("UPDATE stock_items SET item_group=?, sort_order=?, updated_at=?, updated_by=? WHERE id=?",
                         (group, order, db.now_iso(), user["username"], item_id))
            db.audit(conn, user["username"], "stock", item_id, "edit",
                     {"device": item["device"], "item_group": [old, group], "via": "drag and drop"})
    msg = f"Moved {item['device']} to {group}."
    if wants_json(request):
        return JSONResponse({"ok": True, "device": item["device"], "from": old, "to": group, "message": msg})
    flash(request, msg)
    return redirect(f"/stock#item-{item_id}")


@app.post("/stock/sections/add")
async def stock_section_add(request: Request):
    user = require(request, "editor")
    form = await form_checked(request)
    name = " ".join((form.get("name") or "").split())
    if not name:
        raise HTTPException(400, "Enter a section name.")
    if len(name) > SECTION_NAME_MAX:
        raise HTTPException(400, f"Section names can be at most {SECTION_NAME_MAX} characters.")
    with db.get_db() as conn:
        if resolve_group(conn, name):
            flash(request, f"A section named “{name}” already exists.", "error")
            return redirect("/stock")
        db.ensure_group(conn, name, by=user["username"])
        gid = conn.execute("SELECT id FROM stock_groups WHERE name=?", (name,)).fetchone()["id"]
        db.audit(conn, user["username"], "stock", None, "section_created", {"section": name})
    flash(request, f"Added section “{name}”. Drag items into it.")
    return redirect(f"/stock#section-{gid}")


@app.post("/stock/sections/{gid}/delete")
async def stock_section_delete(request: Request, gid: int):
    """Delete a section. Items in it are moved to the chosen section first."""
    user = require(request, "admin")
    form = await form_checked(request)
    with db.get_db() as conn:
        sec = conn.execute("SELECT * FROM stock_groups WHERE id=?", (gid,)).fetchone()
        if not sec:
            raise HTTPException(404, "Section not found.")
        if conn.execute("SELECT COUNT(*) FROM stock_groups").fetchone()[0] <= 1:
            raise HTTPException(400, "You can't delete the last section.")
        members = conn.execute("SELECT id, device FROM stock_items WHERE item_group=? COLLATE NOCASE",
                               (sec["name"],)).fetchall()
        target = None
        if members:
            target = resolve_group(conn, form.get("move_to"))
            if not target or target.lower() == sec["name"].lower():
                raise HTTPException(400, "Choose another section to move this section's items into.")
            for m in members:
                conn.execute("UPDATE stock_items SET item_group=?, updated_at=?, updated_by=? WHERE id=?",
                             (target, db.now_iso(), user["username"], m["id"]))
                db.audit(conn, user["username"], "stock", m["id"], "edit",
                         {"device": m["device"], "item_group": [sec["name"], target], "via": "section deleted"})
        conn.execute("DELETE FROM stock_groups WHERE id=?", (gid,))
        db.audit(conn, user["username"], "stock", None, "section_deleted",
                 {"section": sec["name"], "items_moved": len(members), "moved_to": target})
    flash(request, f"Deleted section “{sec['name']}”" + (f"; {len(members)} item(s) moved to {target}." if members else "."))
    return redirect("/stock")


@app.post("/stock/{item_id}/link")
async def stock_link(request: Request, item_id: int):
    """Quick add/change/remove of just the purchase link."""
    user = require(request, "editor")
    form = await form_checked(request)
    url = None if form.get("remove") else clean_url(form.get("purchase_url"))
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(404, "Item not found.")
        if (item["purchase_url"] or None) == url:
            flash(request, "No change to the purchase link.")
            return redirect(f"/stock#item-{item_id}")
        conn.execute("UPDATE stock_items SET purchase_url=?, updated_at=?, updated_by=? WHERE id=?",
                     (url, db.now_iso(), user["username"], item_id))
        db.audit(conn, user["username"], "stock", item_id, "purchase_link_removed" if url is None else "purchase_link_set",
                 {"device": item["device"], "purchase_url": [item["purchase_url"], url]})
    flash(request, f"{item['device']}: purchase link {'removed' if url is None else 'saved'}.")
    return redirect(f"/stock#item-{item_id}")


@app.post("/stock/{item_id}/order")
async def stock_order(request: Request, item_id: int):
    """Mark an item as Ordered (or edit the open order): ordered date, PO (required), qty, expected arrival."""
    user = require(request, "editor")
    form = await form_checked(request)
    vals = clean_order_form(form)
    nxt = safe_next(form.get("next") or f"/stock#item-{item_id}")
    now = db.now_iso()
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(404, "Item not found.")
        cur = conn.execute("SELECT * FROM stock_orders WHERE item_id=? AND active=1", (item_id,)).fetchone()
        if cur:
            changes = {k: [cur[k], v] for k, v in vals.items() if (cur[k] or None) != (v or None)}
            if not changes:
                flash(request, "No changes to the order.")
                return redirect(nxt)
            conn.execute("UPDATE stock_orders SET ordered_date=?, po=?, qty=?, expected=?, updated_at=?, updated_by=? WHERE id=?",
                         (vals["ordered_date"], vals["po"], vals["qty"], vals["expected"], now, user["username"], cur["id"]))
            db.audit(conn, user["username"], "stock", item_id, "order_updated", {"device": item["device"], **changes})
            flash(request, f"{item['device']}: order updated (PO {vals['po']}).")
        else:
            conn.execute("INSERT INTO stock_orders(item_id, ordered_date, po, qty, expected, ordered_by, ordered_by_name, "
                         "created_at, active) VALUES(?,?,?,?,?,?,?,?,1)",
                         (item_id, vals["ordered_date"], vals["po"], vals["qty"], vals["expected"],
                          user["username"], user["name"], now))
            db.audit(conn, user["username"], "stock", item_id, "order_marked", {"device": item["device"], **vals})
            flash(request, f"{item['device']} marked as ordered (PO {vals['po']}).")
    return redirect(nxt)


@app.post("/stock/{item_id}/order/clear")
async def stock_order_clear(request: Request, item_id: int):
    """Manual untick (cancelled order / entered by mistake). Requires a reason; audited."""
    user = require(request, "editor")
    form = await form_checked(request)
    reason = " ".join((form.get("reason") or "").split())
    if not reason:
        raise HTTPException(400, "Enter a reason to clear the Ordered mark (e.g., Cancelled, Wrong item).")
    nxt = safe_next(form.get("next") or f"/stock#item-{item_id}")
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        cur = conn.execute("SELECT * FROM stock_orders WHERE item_id=? AND active=1", (item_id,)).fetchone()
        if not item or not cur:
            flash(request, "That item is not marked as ordered.", "warn")
            return redirect(nxt)
        conn.execute("UPDATE stock_orders SET active=0, cleared_at=?, cleared_by=?, cleared_by_name=?, "
                     "clear_kind='manual', clear_reason=? WHERE id=?",
                     (db.now_iso(), user["username"], user["name"], reason, cur["id"]))
        db.audit(conn, user["username"], "stock", item_id, "order_cleared",
                 {"device": item["device"], "po": cur["po"], "ordered_date": cur["ordered_date"], "reason": reason})
    flash(request, f"{item['device']}: Ordered mark cleared ({reason}).", "warn")
    return redirect(nxt)


@app.post("/stock/{item_id}/delete")
async def stock_delete(request: Request, item_id: int):
    user = require(request, "admin")
    await form_checked(request)
    with db.get_db() as conn:
        item = conn.execute("SELECT * FROM stock_items WHERE id=?", (item_id,)).fetchone()
        conn.execute("DELETE FROM stock_items WHERE id=?", (item_id,))
        db.audit(conn, user["username"], "stock", item_id, "delete", dict(item) if item else None)
    flash(request, "Item deleted.")
    return redirect("/stock")


# ------------------------------------------------------------------ frequent buys
@app.get("/buys")
def buys_page(request: Request):
    user = require(request)
    with db.get_db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM frequent_buys ORDER BY category, sort_order")]
    for r in rows:
        if r["url"] and not r["url"].lower().startswith(("http://", "https://")):
            r["url"] = None  # never render javascript:/file: links
    grouped = defaultdict(list)
    for r in rows:
        grouped[(r["category"] or "Other").strip()].append(r)
    return render(request, "buys.html", user, grouped=dict(sorted(grouped.items())))


@app.post("/buys/save")
async def buys_save(request: Request):
    user = require(request, "editor")
    form = await form_checked(request)
    vals = {k: (form.get(k) or "").strip() or None for k in ("category", "item", "url", "comment")}
    if vals["url"] and not vals["url"].lower().startswith(("http://", "https://")):
        raise HTTPException(400, "URL must start with http:// or https://")
    with db.get_db() as conn:
        if form.get("id"):
            conn.execute("UPDATE frequent_buys SET category=?, item=?, url=?, comment=? WHERE id=?",
                         (vals["category"], vals["item"], vals["url"], vals["comment"], int(form.get("id"))))
            db.audit(conn, user["username"], "frequent_buy", int(form.get("id")), "edit", vals)
        else:
            cur = conn.execute("INSERT INTO frequent_buys(category,item,url,comment,sort_order) VALUES(?,?,?,?,?)",
                               (vals["category"], vals["item"], vals["url"], vals["comment"], 9999))
            db.audit(conn, user["username"], "frequent_buy", cur.lastrowid, "create", vals)
    flash(request, "Saved.")
    return redirect("/buys")


@app.post("/buys/{buy_id}/delete")
async def buys_delete(request: Request, buy_id: int):
    user = require(request, "editor")
    await form_checked(request)
    with db.get_db() as conn:
        old = conn.execute("SELECT * FROM frequent_buys WHERE id=?", (buy_id,)).fetchone()
        conn.execute("DELETE FROM frequent_buys WHERE id=?", (buy_id,))
        db.audit(conn, user["username"], "frequent_buy", buy_id, "delete", dict(old) if old else None)
    flash(request, "Deleted.")
    return redirect("/buys")


# ------------------------------------------------------------------ import / export / cutover
@app.get("/data")
def data_page(request: Request):
    user = require(request)
    start, end = date_range(request.query_params)
    if not start and not end:  # default range: last 30 days
        end = db.today_iso()
        start = (dt.date.fromisoformat(end) - dt.timedelta(days=30)).isoformat()
    with db.get_db() as conn:
        runs = [dict(r) for r in conn.execute("SELECT * FROM import_runs ORDER BY id DESC LIMIT 15")]
        edits_since = 0
        if runs:
            edits_since = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE entity IN ('workstation','stock','frequent_buy') AND ts > ?",
                (runs[0]["ts"],)).fetchone()[0]
        s_utc, e_utc = db.local_date_to_utc(start), db.local_date_to_utc(end, end_of_day=True)
        range_counts = {
            "workstations": conn.execute("SELECT COUNT(*) FROM workstations WHERE created_date>=? AND created_date<=?",
                                         (start, end)).fetchone()[0],
            "moves": conn.execute("SELECT COUNT(*) FROM stock_log WHERE ts>=? AND ts<?", (s_utc, e_utc)).fetchone()[0],
            "audit": conn.execute("SELECT COUNT(*) FROM audit_log WHERE ts>=? AND ts<?", (s_utc, e_utc)).fetchone()[0],
        }
    for r in runs:
        r["summary_obj"] = json.loads(r["summary"]) if r["summary"] else {}
    rq = urllib.parse.urlencode({"from": start, "to": end})
    return render(request, "data.html", user, runs=runs, locked=imports_locked(), edits_since=edits_since,
                  locked_info=db.get_setting("imports_locked_info"), range_from=start, range_to=end,
                  range_counts=range_counts, rq=rq,
                  ws_rq=urllib.parse.urlencode({"status": "all", "created_from": start, "created_to": end}))


@app.post("/data/import")
async def data_import(request: Request):
    user = require(request, "admin")
    form = await form_checked(request)
    if imports_locked():
        raise HTTPException(409, "Imports are locked: the app is the system of record. Unlock on the Import / Export page first.")
    upload = form.get("file")
    if upload is None or not getattr(upload, "filename", ""):
        flash(request, "Choose an .xlsx file first.", "error")
        return redirect("/data")
    if not upload.filename.lower().endswith(".xlsx"):
        flash(request, "Only .xlsx files are supported.", "error")
        return redirect("/data")
    with db.get_db() as conn:
        has_data = conn.execute("SELECT COUNT(*) FROM workstations").fetchone()[0] > 0
    if has_data and form.get("do_workstations") and (form.get("confirm") or "").strip().upper() != "REPLACE":
        flash(request, "Workstations already exist. Type REPLACE to confirm overwriting them.", "error")
        return redirect("/data")
    content = await upload.read()
    if len(content) > MAX_UPLOAD_MB * 1024 * 1024:
        flash(request, f"File exceeds {MAX_UPLOAD_MB} MB.", "error")
        return redirect("/data")
    try:
        summary = await asyncio.to_thread(
            importer.import_workbook, content, upload.filename, user["username"], "upload",
            bool(form.get("do_workstations")), bool(form.get("do_stock")), bool(form.get("do_buys")))
    except Exception as e:
        log.exception("Import failed")
        flash(request, f"Import failed: {e}", "error")
        return redirect("/data")
    with db.get_db() as conn:
        db.seed_purchase_urls(conn)  # newly imported stock items may match a starter link
        if form.get("do_workstations"):
            # Workstation rows were replaced (IDs changed): retire flags that pointed at old IDs
            n = conn.execute("UPDATE ws_flags SET active=0, cleared_at=?, cleared_by=?, cleared_by_name=?, "
                             "resolution='Cleared by spreadsheet re-import' WHERE active=1",
                             (db.now_iso(), user["username"], user["name"])).rowcount
            if n:
                db.audit(conn, user["username"], "system", None, "flags_cleared_by_import", {"count": n})
    parts = []
    if "workstations_imported" in summary:
        parts.append(f"{summary['workstations_imported']} workstations")
    if "stock_added" in summary:
        parts.append(f"{summary['stock_added'] + summary['stock_updated']} stock items")
    if "frequent_buys_imported" in summary:
        parts.append(f"{summary['frequent_buys_imported']} frequent buys")
    flash(request, "Imported " + ", ".join(parts) + f". {len(summary['warnings'])} warning(s). Backup saved first.")
    return redirect("/data")


@app.post("/data/lock")
async def data_lock(request: Request):
    """Finalize cutover: the app becomes the system of record; spreadsheet imports are disabled."""
    user = require(request, "admin")
    await form_checked(request)
    path = db.backup("cutover")
    info = f"{db.local_now_str()} by {user['name']}"
    db.set_setting("imports_locked", "1")
    db.set_setting("imports_locked_info", info)
    with db.get_db() as conn:
        db.audit(conn, user["username"], "system", None, "cutover_finalized", {"backup": os.path.basename(path)})
    flash(request, "Cutover finalized. The app is now the system of record and spreadsheet imports are locked.")
    return redirect("/data")


@app.post("/data/unlock")
async def data_unlock(request: Request):
    user = require(request, "admin")
    form = await form_checked(request)
    reason = (form.get("reason") or "").strip()
    if len(reason) < 5:
        flash(request, "Enter a reason for unlocking imports.", "error")
        return redirect("/data")
    db.set_setting("imports_locked", "0")
    with db.get_db() as conn:
        db.audit(conn, user["username"], "system", None, "imports_unlocked", {"reason": reason})
    flash(request, "Imports unlocked. Re-lock when finished.", "warn")
    return redirect("/data")


@app.post("/data/backup")
async def data_backup(request: Request):
    user = require(request, "admin")
    await form_checked(request)
    path = db.backup("manual")
    with db.get_db() as conn:
        db.audit(conn, user["username"], "backup", None, "manual", {"path": os.path.basename(path)})
    flash(request, f"Backup written: {os.path.basename(path)}")
    return redirect("/data")


def _ws_export_name(params, ext):
    if params.get("created_from") or params.get("created_to"):
        return f"workstations-created-{range_suffix(params.get('created_from'), params.get('created_to'))}.{ext}"
    return f"workstations-{db.today_iso()}.{ext}"


@app.get("/export/workstations.csv")
def export_csv(request: Request):
    user = require(request)
    params = dict(request.query_params)
    for k in ("created_from", "created_to"):
        if params.get(k):
            date_range({"from": params[k]})  # validates the date
    with db.get_db() as conn:
        rows, *_ = query_workstations(conn, params, paginate=False)
        db.audit(conn, user["username"], "export", None, "workstations_csv", {"rows": len(rows), "filters": params})
    for r in rows:  # CSV can't hold hyperlinks: export the full ticket URL
        r["ticket_number"] = tickets.url(r["ticket_number"]) or r["ticket_number"]
    return Response(exporter.workstations_csv(_localize(rows)), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{_ws_export_name(params, "csv")}"'})


@app.get("/export/inventory.xlsx")
def export_xlsx(request: Request):
    user = require(request)
    params = dict(request.query_params)
    params.setdefault("status", "Active")
    with db.get_db() as conn:
        rows, *_ = query_workstations(conn, params, paginate=False)
        stock = [dict(r) for r in conn.execute("SELECT * FROM stock_items ORDER BY item_group, sort_order")]
        buys = [dict(r) for r in conn.execute("SELECT * FROM frequent_buys ORDER BY category, sort_order")]
        db.audit(conn, user["username"], "export", None, "inventory_xlsx", {"rows": len(rows)})
    return Response(exporter.full_workbook(rows, stock, buys),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="Workstation Inventory export {db.today_iso()}.xlsx"'})


@app.get("/export/stock-movements.csv")
def export_stock_moves(request: Request):
    """All stock movements, or only those in ?from=&to= (local calendar dates, inclusive)."""
    user = require(request)
    start, end = date_range(request.query_params)
    with db.get_db() as conn:
        rows = stock_moves_query(conn, start, end)
        db.audit(conn, user["username"], "export", None, "stock_movements_csv",
                 {"rows": len(rows), "from": start, "to": end})
    for r in rows:
        r["ticket"] = tickets.url(r["ticket"]) or r["ticket"]
        r["display_name"] = r.get("display_name") or r["username"]
    name = "stock-movements-" + (range_suffix(start, end) if (start or end) else f"all-{db.today_iso()}")
    return Response(exporter.stock_moves_csv(_localize(rows)), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


# ------------------------------------------------------------------ audit log
AUDIT_TYPES = ["workstation", "stock", "frequent_buy", "import", "export", "user", "auth", "system", "backup"]


def audit_query(conn, p, limit=None):
    where, args = [], []
    if p.get("entity") in AUDIT_TYPES:
        where.append("entity=?")
        args.append(p["entity"])
    if p.get("who"):
        where.append("(username LIKE ? OR actor_name LIKE ?)")
        args += [f"%{p['who']}%"] * 2
    if p.get("q"):
        where.append("(details LIKE ? OR action LIKE ? OR CAST(entity_id AS TEXT)=?)")
        args += [f"%{p['q']}%", f"%{p['q']}%", p["q"]]
    start = db.local_date_to_utc(p.get("from")) if p.get("from") else None
    end = db.local_date_to_utc(p.get("to"), end_of_day=True) if p.get("to") else None
    if start:
        where.append("ts >= ?")
        args.append(start)
    if end:
        where.append("ts < ?")
        args.append(end)
    sql = f"SELECT * FROM audit_log {'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY id DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    return [dict(r) for r in conn.execute(sql, args)]


@app.get("/activity")
def activity(request: Request):
    user = require(request)
    p = dict(request.query_params)
    with db.get_db() as conn:
        rows = audit_query(conn, p, limit=500)
    for r in rows:
        try:
            r["details_obj"] = json.loads(r["details"]) if r["details"] else None
        except ValueError:
            r["details_obj"] = None
        d = r["details_obj"] if isinstance(r["details_obj"], dict) else {}
        r["ticket"] = d.get("ticket") or (d.get("ticket_number") if not isinstance(d.get("ticket_number"), list) else None)
    return render(request, "activity.html", user, rows=rows, p=p, types=AUDIT_TYPES,
                  qs=urllib.parse.urlencode({k: v for k, v in p.items() if v}))


@app.get("/export/audit.csv")
def export_audit(request: Request):
    user = require(request, "admin")
    p = dict(request.query_params)
    start, end = date_range(p)
    with db.get_db() as conn:
        rows = audit_query(conn, p)
        db.audit(conn, user["username"], "export", None, "audit_csv", {"rows": len(rows), "filters": p})
    name = "asset-tracker-audit-" + (range_suffix(start, end) if (start or end) else f"all-{db.today_iso()}")
    return Response(exporter.audit_csv(_localize(rows)), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})


# ------------------------------------------------------------------ users
@app.get("/users")
def users_page(request: Request):
    user = require(request, "admin")
    with db.get_db() as conn:
        users = [dict(r) for r in conn.execute(
            "SELECT id, username, display_name, email, entra_oid, auth_source, role, active, created_at, last_login "
            "FROM users ORDER BY auth_source DESC, username")]
    return render(request, "users.html", user, users=users, roles=auth.ROLES,
                  role_source=saml.role_source() if SSO else "app")


@app.post("/users/save")
async def users_save(request: Request):
    user = require(request, "admin")
    form = await form_checked(request)
    role = form.get("role") if form.get("role") in auth.ROLES else "viewer"
    pw = form.get("password") or ""
    uid = form.get("id")
    with db.get_db() as conn:
        if uid:
            uid = int(uid)
            target = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not target:
                raise HTTPException(404, "User not found.")
            active = 1 if form.get("active") else 0
            if uid == user["id"] and (role != "admin" or not active):
                raise HTTPException(400, "You can't remove your own admin role or deactivate yourself.")
            if target["auth_source"] == "saml" and SSO and saml.role_source() == "entra":
                role = target["role"]  # roles come from Entra app-role assignments
            if target["auth_source"] == "local" and SSO:
                role = "admin"  # local accounts are break-glass admins only
            conn.execute("UPDATE users SET role=?, active=? WHERE id=?", (role, active, uid))
            if pw:
                if target["auth_source"] != "local":
                    raise HTTPException(400, "SSO users don't have local passwords.")
                if len(pw) < 14:
                    raise HTTPException(400, "Password must be at least 14 characters.")
                conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(pw), uid))
            changes = {k: [target[k], v] for k, v in (("role", role), ("active", active)) if target[k] != v}
            if pw:
                changes["password_reset"] = True
            db.audit(conn, user["username"], "user", uid, "update", changes)
        else:
            username = (form.get("username") or "").strip()
            if not username:
                raise HTTPException(400, "Username is required.")
            if len(pw) < 14:
                raise HTTPException(400, "Password must be at least 14 characters.")
            if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise HTTPException(400, "That username already exists.")
            if SSO:
                role = "admin"
            cur = conn.execute("INSERT INTO users(username,pw_hash,role,created_at,auth_source,display_name) VALUES(?,?,?,?,?,?)",
                               (username, auth.hash_password(pw), role, db.now_iso(), "local",
                                (form.get("display_name") or "").strip() or None))
            db.audit(conn, user["username"], "user", cur.lastrowid, "create", {"username": username, "role": role, "source": "local"})
    flash(request, "User saved.")
    return redirect("/users")


# ------------------------------------------------------------------ JSON API (read-only) & lookup
def api_auth(request: Request):
    hdr = request.headers.get("Authorization", "")
    if API_TOKEN and hdr.startswith("Bearer ") and hmac.compare_digest(hdr[7:], API_TOKEN):
        return {"username": "api-token", "role": "viewer"}
    u = current_user(request)
    if not u:
        raise HTTPException(401, "Authentication required (session or Bearer API token).")
    return u


def _with_extras(conn, rows):
    flags = active_flags(conn)
    for r in rows:
        r["ticket_url"] = tickets.url(r.get("ticket_number"))
        f = flags.get(r["id"])
        r["flag"] = {k: f[k] for k in ("category", "reason", "ticket", "follow_up", "flagged_at", "flagged_by", "overdue")} if f else None
    return rows


@app.get("/api/workstations")
def api_workstations(request: Request):
    api_auth(request)
    with db.get_db() as conn:
        rows, total, *_ = query_workstations(conn, dict(request.query_params), paginate=False)
        rows = _with_extras(conn, rows)
    return {"total": total, "items": _localize(rows)}


@app.get("/api/lookup")
def api_lookup(request: Request, hostname: str = "", tag: str = ""):
    api_auth(request)
    if not hostname and not tag:
        raise HTTPException(400, "Provide hostname or tag.")
    with db.get_db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM workstations WHERE (?!='' AND hostname=?) OR (?!='' AND tag_number=?) "
            "ORDER BY status='Active' DESC, created_date DESC",
            (hostname, hostname.replace(" ", "").upper(), tag, tag.strip()))]
        rows = _with_extras(conn, rows)
    return {"count": len(rows), "items": _localize(rows)}


@app.get("/api/stock")
def api_stock(request: Request):
    api_auth(request)
    with db.get_db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT id, device, available, item_group, category, threshold, purchase_url FROM stock_items ORDER BY sort_order")]
        orders = active_orders(conn)
    for r in rows:
        r["low"] = r["category"] == "Stock" and r["available"] < r["threshold"]
        o = orders.get(r["id"])
        r["ordered"] = {k: o[k] for k in ("ordered_date", "po", "qty", "expected", "ordered_by_name", "received_note")} if o else None
    return {"items": rows}


@app.get("/lookup")
def lookup_redirect(request: Request, q: str = ""):
    """Deep link for Service Desk: /lookup?q=GSH061000138 → record (or search results)."""
    require(request)
    q = q.strip()
    with db.get_db() as conn:
        rows = conn.execute("SELECT id FROM workstations WHERE hostname=? OR tag_number=? ORDER BY status='Active' DESC, created_date DESC",
                            (q.replace(" ", "").upper(), q)).fetchall()
    if len(rows) == 1:
        return redirect(f"/workstations/{rows[0]['id']}")
    return redirect("/workstations?" + urllib.parse.urlencode({"status": "all", "q": q}))

