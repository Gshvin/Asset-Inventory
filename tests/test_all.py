"""End-to-end test of the full app against a simulated Entra ID IdP (SAML mode).

Run:  python tests/make_sample.py tests/sample.xlsx && python tests/test_all.py
"""
import base64, csv, datetime as dt, io, os, re, shutil, sqlite3, sys, tempfile, urllib.parse, zlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
DATA = tempfile.mkdtemp(prefix="at-test-")
import fake_idp
KEY, CERT = fake_idp.make_keypair()
open(f"{DATA}/idp.xml", "w").write(fake_idp.metadata(CERT))
BASE = "https://assets.gshvin.org"
os.environ.update(DATA_DIR=DATA, AUTH_MODE="saml", SAML_SP_BASE_URL=BASE, SAML_IDP_METADATA_FILE=f"{DATA}/idp.xml",
                  ADMIN_USERNAME="breakglass-admin", ADMIN_PASSWORD="BreakGlassPassw0rd!!", API_TOKEN="tok123")
from fastapi.testclient import TestClient
from app.main import app
from app import db
ACS, AUD = f"{BASE}/saml/acs", f"{BASE}/saml/metadata"
SAMPLE = os.path.join(ROOT, "tests/sample.xlsx")
n = 0


def ok(cond, label):
    global n
    assert cond, label
    n += 1
    print("OK ", label)


def csrf(h): return re.search(r'name="csrf" value="([^"]+)"', h).group(1)


def start(c, nxt="/"):
    r = c.get(f"/saml/login?next={urllib.parse.quote(nxt)}", follow_redirects=False)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["location"]).query)
    xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
    return re.search(r'ID="([^"]+)"', xml).group(1)


def sso(c, upn="jzeng@gshvin.org", name="Joey Zeng", roles=("Admin",), nxt="/", **kw):
    return c.post("/saml/acs", data={"SAMLResponse": fake_idp.response(
        KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c, nxt), upn=upn, name=name, roles=roles, **kw)},
        follow_redirects=False)


def cnt(html, k):
    return int(re.search(r'data-name="' + re.escape(k) + r'">[^<]*<b>(\d+)</b>', html).group(1))


def csv_rows(resp):
    return list(csv.DictReader(io.StringIO(resp.content.decode("utf-8-sig"))))


with TestClient(app, base_url=BASE) as c:
    # ---- SSO + security
    lp = c.get("/login").text
    ok("Sign in with Microsoft" in lp and "Break-glass sign-in" in lp, "login page: Microsoft button + break-glass link")
    ok(f'entityID="{AUD}"' in c.get("/saml/metadata").text, "SP metadata")
    r = sso(c, nxt="/stock"); ok(r.status_code == 303 and r.headers["location"] == "/stock", "SSO login + deep link")
    resp = fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c))
    c.post("/saml/acs", data={"SAMLResponse": resp})
    ok(c.post("/saml/acs", data={"SAMLResponse": resp}, follow_redirects=False).status_code == 401, "replay rejected")
    ok(c.post("/saml/acs", data={"SAMLResponse": fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c),
             roles=("Editor",), tamper=("Editor", "Admin"))}).status_code == 401, "tampered assertion rejected")
    k2, c2 = fake_idp.make_keypair()
    ok(c.post("/saml/acs", data={"SAMLResponse": fake_idp.response(k2, c2, acs=ACS, audience=AUD, in_response_to=start(c))}).status_code == 401, "foreign cert rejected")
    ok(c.post("/saml/acs", data={"SAMLResponse": fake_idp.response(KEY, CERT, acs=ACS, audience=AUD)}).status_code == 401, "unsolicited rejected")
    r = sso(c, upn="norole@gshvin.org", roles=()); ok(r.status_code == 403, "no app role → 403")

    # ---- import + cutover
    sso(c)
    t = csrf(c.get("/data").text)
    with open(SAMPLE, "rb") as f:
        r = c.post("/data/import", data={"csrf": t, "do_workstations": "on", "do_stock": "on", "do_buys": "on"},
                   files={"file": ("Workstation Inventory.xlsx", f, "application/octet-stream")})
    ok("Imported 309 workstations" in r.text, "initial import")
    with db.get_db() as conn:
        links = {r["device"]: r["purchase_url"] for r in conn.execute("SELECT device, purchase_url FROM stock_items")}
    ok(links["Mouse"] and links["Desktop Speaker"] and links["USB-A CD-ROM"] and not links["Keyboard"], "starter purchase links applied after import")
    r = c.post("/data/lock", data={"csrf": t}); ok("system of record" in r.text, "cutover locked")
    with open(SAMPLE, "rb") as f:
        ok(c.post("/data/import", data={"csrf": t, "do_workstations": "on", "confirm": "REPLACE"},
                  files={"file": ("x.xlsx", f, "application/octet-stream")}).status_code == 409, "import blocked after cutover")

    # ---- every page renders
    for p in ["/", "/workstations", "/workstations?flagged=1", "/workstations?sort=hostname&dir=asc&per=25&page=2",
              "/stock", "/stock?moves=100", "/stock?moves=200", "/stock?moves=7", "/quality", "/quality?kind=Hardware+issue",
              "/buys", "/data", "/data?from=2026-01-01&to=2026-12-31", "/activity",
              "/activity?entity=stock&from=2020-01-01&to=2099-01-01", "/users", "/account", "/workstations/new",
              "/workstations/1", "/export/inventory.xlsx", "/export/workstations.csv", "/export/audit.csv",
              "/export/stock-movements.csv"]:
        r = c.get(p); ok(r.status_code == 200, f"GET {p}")

    # ---- stock page: purchase links editable here
    s = c.get("/stock").text; t = csrf(s)
    ok("+ Add link" in s and '/link"' in s and "🛒 Reorder" in s, "Stock page has Buy column + Add link forms")
    kb = re.search(r'id="item-(\d+)"[^>]*>\s*<td>Keyboard', s).group(1)
    hs = re.search(r'id="item-(\d+)"[^>]*>\s*<td>Headset', s).group(1)
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "https://www.cdwg.com/product/kb/1"})
    ok("purchase link saved" in r.text, "add link from Stock page")
    ok(c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "javascript:alert(1)"}).status_code == 400, "bad link rejected")
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "remove": "1"}); ok("removed" in r.text, "remove link")

    # ---- NEW: recent stock movements dropdown (50 / 100 / 200)
    tk = "https://gshvin.samanage.com/incidents/206762489"
    for i in range(230):  # create 230 movements
        c.post(f"/stock/{kb}/adjust", data={"csrf": t, "qty": "1", "mode": "add" if i % 2 else "remove",
                                             "reason": f"move {i}", "ticket": tk if i == 229 else ""})
    def shown(moves=None):
        h = c.get("/stock" + (f"?moves={moves}" if moves else "")).text
        body = h.split('id="movements"')[1].split("</table>")[0]
        return body.count("<tr><td class=\"nowrap muted\">"), h
    k50, h = shown()
    ok(k50 == 50 and 'value="50" selected' in h, "movements: default shows 50")
    ok(shown(100)[0] == 100, "movements: 100")
    k200, h = shown(200); ok(k200 == 200 and 'value="200" selected' in h, "movements: 200")
    ok(shown(999)[0] == 50, "movements: invalid value falls back to 50")
    ok("move 229" in h.split('id="movements"')[1].split("</tr>")[1], "movements: newest first")
    ok(re.search(r"showing 200 of \d+", h) is not None, "movements: 'showing X of Y' label")

    # ---- NEW: Import/Export date range + ranged exports
    today = db.today_iso()
    d = c.get("/data").text
    ok('id="range"' in d and "Export by date range" in d and "Full exports" in d, "data page: range + full export sections")
    ok(d.index("Export by date range") < d.index("Full exports"), "full exports below the ranged section")
    ok(d.count("/export/stock-movements.csv") >= 2, "stock movements CSV in both sections")
    m = re.search(r'name="from" value="([\d-]+)"', d); ok(m and m.group(1) == (dt.date.fromisoformat(today) - dt.timedelta(days=30)).isoformat(),
                                                             "default range = last 30 days")
    r = c.get(f"/export/stock-movements.csv?from={today}&to={today}")
    rows = csv_rows(r)
    ok(r.status_code == 200 and len(rows) >= 230 and f"stock-movements-{today}_to_{today}.csv" in r.headers["content-disposition"],
       "ranged stock movements export (today)")
    ok(set(rows[0]) >= {"Timestamp", "User (UPN)", "Display Name", "Device", "Change", "New Quantity", "Reason", "Ticket"}, "stock CSV columns")
    ok(rows[0]["Display Name"] == "Joey Zeng" and rows[0]["Ticket"] == tk, "stock CSV: display name + full ticket URL")
    with db.get_db() as conn:
        utc_ts = conn.execute("SELECT ts FROM stock_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    ok(rows[0]["Timestamp"] == db.to_local(utc_ts), "stock CSV timestamp converted to local time")
    old = csv_rows(c.get("/export/stock-movements.csv?from=2020-01-01&to=2020-12-31"))
    ok(len(old) == 0, "ranged stock export excludes outside range")
    allm = csv_rows(c.get("/export/stock-movements.csv"))
    with db.get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM stock_log").fetchone()[0]
    ok(len(allm) == total, "full stock movements export = all rows")
    wr = csv_rows(c.get("/export/workstations.csv?status=all&created_from=2026-06-01&created_to=2026-06-30"))
    ok(wr and all("2026-06-01" <= x["Created Date"] <= "2026-06-30" for x in wr), "ranged workstations CSV by Created Date")
    r = c.get("/export/inventory.xlsx?status=all&created_from=2026-06-01&created_to=2026-06-30")
    ok(r.status_code == 200 and r.content[:2] == b"PK", "ranged workstations XLSX")
    ar = csv_rows(c.get(f"/export/audit.csv?from={today}&to={today}"))
    ok(ar and all(x["Timestamp"].startswith(today) for x in ar), "ranged audit CSV")
    ok(c.get("/export/stock-movements.csv?from=2026-12-31&to=2026-01-01").status_code == 400, "from > to rejected")
    ok(c.get("/export/stock-movements.csv?from=garbage").status_code == 400, "bad date rejected")
    d = c.get(f"/data?from={today}&to={today}").text
    ok(re.search(r"Stock movements</b>.*?<td class=\"num\">(\d+)</td>", d, re.S).group(1) == str(len(rows)), "range row count matches export")

    # ---- dashboard stock sections
    d = c.get("/").text
    ok("Below reorder threshold" in d and "Getting low" in d, "dashboard: below threshold + getting low")

    # ---- workstation required fields + ticket link
    t = csrf(c.get("/workstations/new").text)
    ok(c.post("/workstations/new", data={"csrf": t, "hostname": "GSH000000001"}).status_code == 400, "required fields enforced")
    wtk = "https://gshvin.samanage.com/incidents/218004-new-pc"
    r = c.post("/workstations/new", data={"csrf": t, "hostname": "gsh092300117", "tag_number": "99999", "ownership": "Individual",
               "owner": "A. User", "department": "ISD", "location": "4CTE", "created_date": "2026-11-23",
               "modified_date": "2026-11-23", "ticket_number": wtk})
    ok("#218004 ↗" in r.text, "ticket link clickable on record")
    wid = int(re.search(r'action="/workstations/(\d+)/flag"', r.text).group(1))

    # ---- data quality recount + flags with categories
    q = c.get("/quality").text; dup0 = cnt(q, "Duplicate hostname"); hw0 = cnt(q, "Hardware issue")
    t = csrf(q)
    c.post("/workstations/new", data={"csrf": t, "hostname": "GSH092300117", "tag_number": "88888", "ownership": "Shared",
           "owner": "x", "department": "ISD", "location": "4CTE", "created_date": "2026-11-24", "modified_date": "2026-11-24"})
    ok(cnt(c.get("/quality").text, "Duplicate hostname") == dup0 + 1, "manual duplicate counted on re-run")
    clean = c.get("/api/lookup?hostname=GSH472000200").json()["items"][0]["id"]
    r = c.post(f"/workstations/{clean}/flag", data={"csrf": t, "category": "Hardware issue", "reason": "Fan noise, RMA"})
    ok("as “Hardware issue”" in r.text, "flag with category")
    ok(cnt(c.get("/quality").text, "Hardware issue") == hw0 + 1, "flag appears on Data Quality under its category")
    c.post(f"/workstations/{wid}/flag", data={"csrf": t, "category": "Duplicate hostname", "reason": "Confirming", "apply_group": "on"})
    ok("⚑ Acknowledged" in c.get("/quality").text, "auto issue acknowledged")
    c.post(f"/workstations/{clean}/flag/clear", data={"csrf": t, "resolution": "Fan replaced"})
    ok(cnt(c.get("/quality").text, "Hardware issue") == hw0, "cleared flag drops off")

    # ---- local time + audit immutability
    with db.get_db() as conn:
        utc = conn.execute("SELECT ts FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    ok(db.to_local(utc) in c.get("/activity").text, "audit log shows local time")
    con = sqlite3.connect(f"{DATA}/inventory.db")
    try:
        con.execute("DELETE FROM audit_log"); con.commit(); ok(False, "audit delete")
    except sqlite3.IntegrityError:
        con.rollback(); ok(True, "audit log append-only")
    con.close()

with TestClient(app, base_url=BASE) as v:
    sso(v, upn="viewer@gshvin.org", name="Viewer", roles=("Viewer",))
    s = v.get("/stock?moves=100").text; t = csrf(s)
    ok("🛒" in s and "+ Add link" not in s and "100 most recent" in s, "viewer sees links + dropdown, can't add")
    ok(v.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "https://x.com"}).status_code == 403, "viewer link edit 403")
    d = v.get("/data").text
    ok("/export/stock-movements.csv" in d and "/export/audit.csv" not in d, "viewer: stock export yes, audit export hidden")
    ok(v.get(f"/export/stock-movements.csv?from={today}&to={today}").status_code == 200, "viewer can export stock movements")
    ok(v.get("/export/audit.csv").status_code == 403, "viewer blocked from audit export")
    ok(v.get("/users").status_code == 403, "viewer blocked from users")

with TestClient(app, base_url=BASE) as b:
    t = csrf(b.get("/login/local").text)
    r = b.post("/login", data={"csrf": t, "username": "breakglass-admin", "password": "BreakGlassPassw0rd!!"})
    ok("break-glass" in r.text, "break-glass login")

shutil.rmtree(DATA, ignore_errors=True)
print(f"\nALL {n} CHECKS PASSED")
