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
JSON = {"Accept": "application/json"}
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


def item_id(html, device):
    return re.search(r'id="item-(\d+)"[^>]*data-device="' + re.escape(device) + '"', html).group(1)


def section_of(html, device):
    """Name of the section (tbody) that contains the item row."""
    for m in re.finditer(r'<tbody class="stocksection" id="section-\d+" data-group="([^"]+)">(.*?)</tbody>', html, re.S):
        if f'data-device="{device}"' in m.group(2):
            return m.group(1)
    return None


def section_names(html):
    return re.findall(r'<tbody class="stocksection" id="section-\d+" data-group="([^"]+)">', html)


def group_in_db(device):
    with db.get_db() as conn:
        return conn.execute("SELECT item_group FROM stock_items WHERE device=?", (device,)).fetchone()[0]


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

    # ---- NEW: stock sections
    s = c.get("/stock").text; t = csrf(s)
    ok(section_names(s) == ["Desktop", "Laptop", "Monitor", "Phone", "Accessory"], "default sections in order")
    ok(section_of(s, "Tiny") == "Desktop" and section_of(s, "Surface") == "Laptop" and section_of(s, "Monitor") == "Monitor"
       and section_of(s, "Avaya 9608") == "Phone" and section_of(s, "Mouse") == "Accessory", "items grouped into their sections")
    ok(section_of(s, "SpeechMike") == "Accessory" and "Non-stock</span>" in s, "non-stock items still in their section, badged")
    ok('class="draghandle"' in s and "data-dnd" in s, "drag handles + drag-and-drop enabled for editors")
    acc = re.search(r'data-group="Accessory">.*?data-count>([^<]+)<', s, re.S).group(1)
    ok(acc == "9 items · 103 on hand", f"section item count ({acc})")

    # create section
    r = c.post("/stock/sections/add", data={"csrf": t, "name": "  Cables   &  Adapters "})
    ok("Added section “Cables &amp; Adapters”" in r.text, "create section (whitespace normalised)")
    s = c.get("/stock").text
    ok(section_names(s)[-1] == "Cables &amp; Adapters" and "No items yet — drag items here." in s, "new section shown at end, empty placeholder")
    r = c.post("/stock/sections/add", data={"csrf": t, "name": "cables & adapters"})
    ok("already exists" in r.text, "duplicate section name rejected (case-insensitive)")
    ok(c.post("/stock/sections/add", data={"csrf": t, "name": "x" * 41}).status_code == 400, "too-long section name rejected")
    ok(c.post("/stock/sections/add", data={"csrf": t, "name": "   "}).status_code == 400, "blank section name rejected")

    # drag-and-drop move (JSON)
    dp = item_id(s, "USB-C to DP")
    r = c.post(f"/stock/{dp}/move", data={"csrf": t, "group": "cables & adapters"}, headers=JSON)
    ok(r.status_code == 200 and r.json()["to"] == "Cables & Adapters" and r.json()["from"] == "Accessory", "move via drag-and-drop (JSON)")
    ok(group_in_db("USB-C to DP") == "Cables & Adapters", "group updated in database")
    s = c.get("/stock").text
    ok(section_of(s, "USB-C to DP") == "Cables &amp; Adapters", "item shows in new section after reload")
    ok(re.search(r'data-edit-for="' + dp + r'".*?<option selected>Cables &amp; Adapters</option>', s, re.S), "edit row section dropdown matches")
    with db.get_db() as conn:
        a = conn.execute("SELECT details FROM audit_log WHERE entity='stock' AND entity_id=? ORDER BY id DESC LIMIT 1", (dp,)).fetchone()[0]
    ok('"item_group": ["Accessory", "Cables & Adapters"]' in a and "drag and drop" in a, "move recorded in audit log")
    r = c.post(f"/stock/{dp}/move", data={"csrf": t, "group": "Nope"}, headers=JSON)
    ok(r.status_code == 400 and "no longer exists" in r.json()["error"], "move to missing section → JSON error")
    ok(c.post(f"/stock/{dp}/move", data={"csrf": "bad", "group": "Desktop"}, headers=JSON).status_code == 400, "move CSRF enforced")
    ok(c.post("/stock/99999/move", data={"csrf": t, "group": "Desktop"}, headers=JSON).status_code == 404, "move unknown item → 404")
    # move via Edit row (non-drag path)
    kb = item_id(s, "Keyboard")
    c.post("/stock/save", data={"csrf": t, "id": kb, "device": "Keyboard", "item_group": "Cables & Adapters",
                                "category": "Stock", "threshold": "5"})
    ok(group_in_db("Keyboard") == "Cables & Adapters", "change section from Edit row")
    ok(c.post("/stock/save", data={"csrf": t, "id": kb, "device": "Keyboard", "item_group": "Ghost",
                                   "category": "Stock", "threshold": "5"}).status_code == 400, "Edit row rejects unknown section")
    # add item into a chosen section
    c.post("/stock/save", data={"csrf": t, "device": "HDMI Cable 6ft", "available": "12", "item_group": "Cables & Adapters",
                                "category": "Stock", "threshold": "5"})
    ok(group_in_db("HDMI Cable 6ft") == "Cables & Adapters", "new item lands in chosen section")
    # dashboard chips follow section order + reflect moves
    d = c.get("/").text
    ok("Cables &amp; Adapters" in d.split("Stock on hand")[1].split("</div>")[0], "dashboard totals include new section")

    # delete section
    s = c.get("/stock").text; t = csrf(s)
    cid = re.search(r'id="section-(\d+)" data-group="Cables &amp; Adapters"', s).group(1)
    ok(c.post(f"/stock/sections/{cid}/delete", data={"csrf": t}).status_code == 400, "delete non-empty section needs a target")
    ok(c.post(f"/stock/sections/{cid}/delete", data={"csrf": t, "move_to": "Cables & Adapters"}).status_code == 400, "can't move into itself")
    r = c.post(f"/stock/sections/{cid}/delete", data={"csrf": t, "move_to": "Accessory"})
    ok("3 item(s) moved to Accessory" in r.text, "delete section moves its items")
    ok(group_in_db("USB-C to DP") == group_in_db("Keyboard") == group_in_db("HDMI Cable 6ft") == "Accessory", "items reassigned in DB")
    ok("Cables &amp; Adapters" not in c.get("/stock").text, "section gone")
    c.post("/stock/sections/add", data={"csrf": t, "name": "Empty One"})
    eid = re.search(r'id="section-(\d+)" data-group="Empty One"', c.get("/stock").text).group(1)
    r = c.post(f"/stock/sections/{eid}/delete", data={"csrf": t}); ok("Deleted section “Empty One”." in r.text, "delete empty section")
    with db.get_db() as conn:
        acts = [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'section_%'")]
    ok(acts.count("section_created") == 2 and acts.count("section_deleted") == 2, "section create/delete audited")

    # ---- stock page: purchase links editable here
    s = c.get("/stock").text; t = csrf(s)
    ok("+ Add link" in s and '/link"' in s and "🛒 Reorder" in s, "Stock page has Buy column + Add link forms")
    kb = item_id(s, "Keyboard")
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "https://www.cdwg.com/product/kb/1"})
    ok("purchase link saved" in r.text, "add link from Stock page")
    ok(c.post(f"/stock/{kb}/link", data={"csrf": t, "purchase_url": "javascript:alert(1)"}).status_code == 400, "bad link rejected")
    r = c.post(f"/stock/{kb}/link", data={"csrf": t, "remove": "1"}); ok("removed" in r.text, "remove link")

    # ---- recent stock movements dropdown (50 / 100 / 200)
    tk = "https://gshvin.samanage.com/incidents/206762489"
    for i in range(230):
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

    # ---- date range + exports
    today = db.today_iso()
    d = c.get("/data").text
    ok(d.index("Export by date range") < d.index("Full exports") and d.count("/export/stock-movements.csv") >= 2,
       "data page: range section above full exports, stock CSV in both")
    r = c.get(f"/export/stock-movements.csv?from={today}&to={today}")
    rows = csv_rows(r)
    ok(r.status_code == 200 and len(rows) >= 230, "ranged stock movements export (today)")
    ok(rows[0]["Display Name"] == "Joey Zeng" and rows[0]["Ticket"] == tk and rows[0]["Group"] == "Accessory",
       "stock CSV: display name, full ticket URL, current group")
    ok(len(csv_rows(c.get("/export/stock-movements.csv?from=2020-01-01&to=2020-12-31"))) == 0, "ranged export excludes outside range")
    wr = csv_rows(c.get("/export/workstations.csv?status=all&created_from=2026-06-01&created_to=2026-06-30"))
    ok(wr and all("2026-06-01" <= x["Created Date"] <= "2026-06-30" for x in wr), "ranged workstations CSV by Created Date")
    ok(c.get("/export/stock-movements.csv?from=2026-12-31&to=2026-01-01").status_code == 400, "from > to rejected")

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

    # ---- data quality + flags
    q = c.get("/quality").text; dup0 = cnt(q, "Duplicate hostname"); hw0 = cnt(q, "Hardware issue")
    t = csrf(q)
    c.post("/workstations/new", data={"csrf": t, "hostname": "GSH092300117", "tag_number": "88888", "ownership": "Shared",
           "owner": "x", "department": "ISD", "location": "4CTE", "created_date": "2026-11-24", "modified_date": "2026-11-24"})
    ok(cnt(c.get("/quality").text, "Duplicate hostname") == dup0 + 1, "manual duplicate counted on re-run")
    clean = c.get("/api/lookup?hostname=GSH472000200").json()["items"][0]["id"]
    r = c.post(f"/workstations/{clean}/flag", data={"csrf": t, "category": "Hardware issue", "reason": "Fan noise, RMA"})
    ok("as “Hardware issue”" in r.text and cnt(c.get("/quality").text, "Hardware issue") == hw0 + 1, "flag with category shows on DQ")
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

# ---- editor (not admin): can create/move, can't delete sections
with TestClient(app, base_url=BASE) as e:
    sso(e, upn="editor@gshvin.org", name="Ed Itor", roles=("Editor",))
    s = e.get("/stock").text; t = csrf(s)
    ok("+ Add section" in s and "draghandle" in s and "Delete section" not in s, "editor: add/drag yes, delete-section hidden")
    r = e.post("/stock/sections/add", data={"csrf": t, "name": "Peripherals"}); ok("Added section" in r.text, "editor can add section")
    pid = re.search(r'id="section-(\d+)" data-group="Peripherals"', e.get("/stock").text).group(1)
    ok(e.post(f"/stock/{item_id(s, 'Headset')}/move", data={"csrf": t, "group": "Peripherals"}, headers=JSON).status_code == 200, "editor can move")
    ok(e.post(f"/stock/sections/{pid}/delete", data={"csrf": t, "move_to": "Accessory"}).status_code == 403, "editor can't delete section")

with TestClient(app, base_url=BASE) as v:
    sso(v, upn="viewer@gshvin.org", name="Viewer", roles=("Viewer",))
    s = v.get("/stock?moves=100").text; t = csrf(s)
    ok("🛒" in s and "+ Add link" not in s and "100 most recent" in s, "viewer sees links + dropdown, can't add")
    ok("draghandle" not in s and "+ Add section" not in s and "data-dnd" not in s and "Peripherals" in s,
       "viewer sees sections but no drag/add/delete")
    ok(v.post(f"/stock/{item_id(s, 'Mouse')}/move", data={"csrf": t, "group": "Desktop"}, headers=JSON).status_code == 403, "viewer move 403")
    ok(v.post("/stock/sections/add", data={"csrf": t, "name": "Nope"}).status_code == 403, "viewer add section 403")
    ok(v.get("/export/stock-movements.csv").status_code == 200 and v.get("/export/audit.csv").status_code == 403, "viewer exports: stock yes, audit no")

with TestClient(app, base_url=BASE) as b:
    t = csrf(b.get("/login/local").text)
    r = b.post("/login", data={"csrf": t, "username": "breakglass-admin", "password": "BreakGlassPassw0rd!!"})
    ok("break-glass" in r.text, "break-glass login")

shutil.rmtree(DATA, ignore_errors=True)
print(f"\nALL {n} CHECKS PASSED")


