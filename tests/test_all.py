"""End-to-end test of the full app against a simulated Entra ID IdP (SAML mode).

Run:  python tests/make_sample.py tests/sample.xlsx && python tests/test_all.py
"""
import base64, os, re, shutil, sqlite3, sys, tempfile, urllib.parse, zlib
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
              "/stock", "/quality", "/quality?kind=Hardware+issue", "/buys", "/data", "/activity",
              "/activity?entity=stock&from=2020-01-01&to=2099-01-01", "/users", "/account", "/workstations/new",
              "/workstations/1", "/export/inventory.xlsx", "/export/workstations.csv", "/export/audit.csv"]:
        r = c.get(p); ok(r.status_code == 200, f"GET {p}")

    # ---- stock page: purchase links editable here
    s = c.get("/stock").text; t = csrf(s)
    ok("+ Add link" in s and 'action="/stock/' in s and '/link"' in s and "🛒 Reorder" in s, "Stock page has Buy column + Add link forms")
    kb = [m for m in re.finditer(r'id="item-(\d+)"[^>]*>\s*<td>Keyboard', s)][0].group(1)
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "https://www.cdwg.com/product/kb/1"})
    ok("purchase link saved" in r.text and "cdwg.com/product/kb/1" in r.text, "add link from Stock page")
    ok(c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "javascript:alert(1)"}).status_code == 400, "bad link rejected")
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "remove": "1"}); ok("removed" in r.text, "remove link")

    # ---- dashboard stock sections
    d = c.get("/").text
    ok("Below reorder threshold" in d and "Getting low" in d, "dashboard: below threshold + getting low")
    gl = d.split("Getting low")[1].split("</table>")[0]
    ok("Headset" in gl and "Keyboard" not in gl, "getting low = threshold..2x threshold")

    # ---- workstation required fields + ticket link
    t = csrf(c.get("/workstations/new").text)
    ok(c.post("/workstations/new", data={"csrf": t, "hostname": "GSH000000001"}).status_code == 400, "required fields enforced")
    tk = "https://gshvin.samanage.com/incidents/218004-new-pc"
    r = c.post("/workstations/new", data={"csrf": t, "hostname": "gsh092300117", "tag_number": "99999", "ownership": "Individual",
               "owner": "A. User", "department": "ISD", "location": "4CTE", "created_date": "2026-11-23",
               "modified_date": "2026-11-23", "ticket_number": tk})
    ok("#218004 ↗" in r.text, "ticket link clickable on record")
    wid = int(re.search(r'action="/workstations/(\d+)/flag"', r.text).group(1))
    ok(tk in c.get("/workstations").text, "ticket link in list")

    # ---- data quality recount + flags with categories
    q = c.get("/quality").text; dup0 = cnt(q, "Duplicate hostname"); hw0 = cnt(q, "Hardware issue")
    t = csrf(q)
    c.post("/workstations/new", data={"csrf": t, "hostname": "GSH092300117", "tag_number": "88888", "ownership": "Shared",
           "owner": "x", "department": "ISD", "location": "4CTE", "created_date": "2026-11-24", "modified_date": "2026-11-24"})
    ok(cnt(c.get("/quality").text, "Duplicate hostname") == dup0 + 1, "manual duplicate counted on re-run")
    clean = c.get("/api/lookup?hostname=GSH472000200").json()["items"][0]["id"]
    r = c.post(f"/workstations/{clean}/flag", data={"csrf": t, "category": "Hardware issue", "reason": "Fan noise, RMA"})
    ok("as “Hardware issue”" in r.text, "flag with category")
    q = c.get("/quality").text
    ok(cnt(q, "Hardware issue") == hw0 + 1 and "Flagged manually" in q, "flag appears on Data Quality under its category")
    ok(c.post(f"/workstations/{clean}/flag", data={"csrf": t, "reason": "x"}).status_code == 400, "flag category required")
    r = c.post(f"/workstations/{wid}/flag", data={"csrf": t, "category": "Duplicate hostname", "reason": "Confirming", "apply_group": "on"})
    ok("flagged" in r.text, "flag duplicate group")
    ok("⚑ Acknowledged" in c.get("/quality").text, "auto issue acknowledged")
    c.post(f"/workstations/{clean}/flag/clear", data={"csrf": t, "resolution": "Fan replaced"})
    ok(cnt(c.get("/quality").text, "Hardware issue") == hw0, "cleared flag drops off")

    # ---- local time display
    with db.get_db() as conn:
        utc = conn.execute("SELECT ts FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()[0]
    ok(db.to_local(utc) in c.get("/activity").text, "audit log shows local time")

    # ---- audit immutability + roles
    con = sqlite3.connect(f"{DATA}/inventory.db")
    try:
        con.execute("DELETE FROM audit_log"); con.commit(); ok(False, "audit delete")
    except sqlite3.IntegrityError:
        con.rollback(); ok(True, "audit log append-only")
    con.close()

with TestClient(app, base_url=BASE) as v:
    sso(v, upn="viewer@gshvin.org", name="Viewer", roles=("Viewer",))
    s = v.get("/stock").text; t = csrf(s)
    ok("🛒" in s and "+ Add link" not in s, "viewer sees links, can't add")
    ok(v.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "https://x.com"}).status_code == 403, "viewer link edit 403")
    ok(v.get("/users").status_code == 403, "viewer blocked from users")

with TestClient(app, base_url=BASE) as b:
    t = csrf(b.get("/login/local").text)
    r = b.post("/login", data={"csrf": t, "username": "breakglass-admin", "password": "BreakGlassPassw0rd!!"})
    ok("break-glass" in r.text, "break-glass login")

shutil.rmtree(DATA, ignore_errors=True)
print(f"\nALL {n} CHECKS PASSED")
