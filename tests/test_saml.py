"""SAML SSO tests against a simulated Entra ID IdP."""
import base64, os, re, shutil, sys, urllib.parse, zlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
DATA = "/home/claude/testdata-saml"
shutil.rmtree(DATA, ignore_errors=True); os.makedirs(DATA)
import fake_idp
KEY, CERT = fake_idp.make_keypair()
open(f"{DATA}/idp.xml", "w").write(fake_idp.metadata(CERT))
BASE = "https://assets.gshvin.org"
os.environ.update(DATA_DIR=DATA, AUTH_MODE="saml", SAML_SP_BASE_URL=BASE, SAML_IDP_METADATA_FILE=f"{DATA}/idp.xml",
                  ADMIN_USERNAME="breakglass-admin", ADMIN_PASSWORD="BreakGlassPassw0rd!!", SAML_ROLE_SOURCE="entra")
from fastapi.testclient import TestClient
from app.main import app
ACS, AUD = f"{BASE}/saml/acs", f"{BASE}/saml/metadata"


def start(c, nxt="/"):
    r = c.get(f"/saml/login?next={urllib.parse.quote(nxt)}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(fake_idp.SSO_URL), r.text[:300]
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["location"]).query)
    xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
    assert f'AssertionConsumerServiceURL="{ACS}"' in xml and "RequestedAuthnContext" not in xml
    return re.search(r'ID="([^"]+)"', xml).group(1)


def post(c, saml_resp):
    return c.post("/saml/acs", data={"SAMLResponse": saml_resp}, follow_redirects=False)


def csrf(html): return re.search(r'name="csrf" value="([^"]+)"', html).group(1)
def ok(cond, label): assert cond, label; print("OK ", label)


with TestClient(app, base_url=BASE) as c:
    ok("Sign in with Microsoft" in c.get("/login").text, "login page shows Microsoft button")
    md = c.get("/saml/metadata").text
    ok(f'entityID="{AUD}"' in md and f'Location="{ACS}"' in md, "SP metadata has entity ID + ACS")

    # 1. valid SP-initiated login as Editor, deep-link preserved
    rid = start(c, "/stock")
    r = post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=rid, roles=("Editor",)))
    ok(r.status_code == 303 and r.headers["location"] == "/stock", "valid assertion → session, redirected to /stock")
    page = c.get("/").text
    ok("Jane Doe" in page and ">editor<" in page, "display name + editor role from Entra app role")

    # 2. replay the exact same response
    resp = fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c))
    ok(post(c, resp).status_code == 303, "fresh response accepted")
    ok(post(c, resp).status_code == 401, "replayed response rejected")

    # 3. tampered (privilege escalation Editor→Admin after signing)
    r = post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c), tamper=("Editor", "Admin")))
    ok(r.status_code == 401, "tampered assertion rejected (signature)")

    # 4. signed by a different key (attacker IdP)
    k2, c2 = fake_idp.make_keypair()
    ok(post(c, fake_idp.response(k2, c2, acs=ACS, audience=AUD, in_response_to=start(c))).status_code == 401, "foreign signing cert rejected")

    # 5. wrong audience / wrong issuer / expired
    ok(post(c, fake_idp.response(KEY, CERT, acs=ACS, audience="https://other-app", in_response_to=start(c))).status_code == 401, "wrong audience rejected")
    ok(post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c), issuer="https://sts.windows.net/evil/")).status_code == 401, "wrong issuer rejected")
    ok(post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c), not_after_min=-10)).status_code == 401, "expired assertion rejected")

    # 6. unsolicited & unknown InResponseTo
    ok(post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD)).status_code == 401, "unsolicited (IdP-initiated) rejected by default")
    ok(post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to="_forged")).status_code == 401, "unknown InResponseTo rejected")

    # 7. user with no app role
    r = post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c), upn="norole@gshvin.org", name="No Role", roles=()))
    ok(r.status_code == 403 and "not assigned a role" in r.text, "no app-role assignment → 403")

with TestClient(app, base_url=BASE) as admin:
    rid = start(admin)
    post(admin, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=rid, upn="jzeng@gshvin.org", name="Joey Zeng", roles=("Admin",)))
    t = csrf(admin.get("/data").text)
    with open(os.path.join(ROOT, "tests/sample.xlsx"), "rb") as f:
        r = admin.post("/data/import", data={"csrf": t, "do_workstations": "on", "do_stock": "on", "do_buys": "on"},
                       files={"file": ("Workstation Inventory.xlsx", f, "application/octet-stream")})
    ok("Imported 309 workstations" in r.text, "admin (via SSO) runs initial import")
    ok("Finalize cutover" in r.text, "cutover button offered after import")
    with open(os.path.join(ROOT, "tests/sample.xlsx"), "rb") as f:
        r = admin.post("/data/import", data={"csrf": t, "do_workstations": "on"}, files={"file": ("x.xlsx", f, "application/octet-stream")})
    ok("Type REPLACE" in r.text, "second import requires typing REPLACE")
    r = admin.post("/data/lock", data={"csrf": t}); ok("system of record" in r.text, "cutover finalized")
    with open(os.path.join(ROOT, "tests/sample.xlsx"), "rb") as f:
        r = admin.post("/data/import", data={"csrf": t, "do_workstations": "on", "confirm": "REPLACE"}, files={"file": ("x.xlsx", f, "application/octet-stream")})
    ok(r.status_code == 409, "imports blocked after cutover (409)")

    # editor (Jane) edits a workstation; verify who-did-what
    j = admin.get("/api/lookup?hostname=GSH472000200").json(); wid = j["items"][0]["id"]

with TestClient(app, base_url=BASE, headers={"X-Forwarded-For": "10.50.1.23"}) as ed:
    post(ed, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(ed), roles=("Editor",)))
    page = ed.get(f"/workstations/{wid}").text; t = csrf(page)
    r = ed.post(f"/workstations/{wid}", data={"csrf": t, "hostname": "GSH472000200", "tag_number": "61960", "ownership": "Shared",
                "owner": "Jane Doe", "department": "GSPN Diabetology", "location": "MAB Suite 210", "created_date": "2026-06-02"})
    ok("Jane Doe</b> update" in r.text and "<s>MAB Suite</s>" in r.text, "record history shows Entra display name + field diff")
    sid = ed.get("/api/stock").json()["items"][0]["id"]
    ed.post(f"/stock/{sid}/adjust", data={"csrf": t, "qty": "2", "mode": "remove", "ticket": "221700", "reason": "Deploy CDU"})
    ok(ed.post("/data/lock", data={"csrf": t}).status_code == 403, "editor cannot finalize/unlock (403)")
    ok(ed.get("/users").status_code == 403, "editor cannot manage users")
    ok(ed.get("/export/audit.csv").status_code == 403, "editor cannot export audit log")

with TestClient(app, base_url=BASE) as admin2:
    post(admin2, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(admin2), upn="jzeng@gshvin.org", name="Joey Zeng", roles=("Admin",)))
    csv = admin2.get("/export/audit.csv?who=jdoe").text
    ok("jdoe@gshvin.org" in csv and "Jane Doe" in csv and '"221700"' in csv.replace("221700", '"221700"'), "audit CSV: UPN, display name, ticket")
    act = admin2.get("/activity?entity=auth").text
    ok("sso_login_rejected" in act and "sso_login_denied" in act, "rejected/denied SSO attempts are audited")
    users = admin2.get("/users").text
    ok("Entra SSO" in users and "Managed by Entra" in users, "users page shows SSO accounts")

    # audit log immutability at the DB level
    import sqlite3
    con = sqlite3.connect(f"{DATA}/inventory.db")
    for stmt in ("UPDATE audit_log SET username='x'", "DELETE FROM audit_log"):
        try: con.execute(stmt); con.commit(); raise SystemExit(f"FAIL {stmt}")
        except sqlite3.IntegrityError as e: con.rollback()
    ok(True, "audit_log UPDATE/DELETE blocked by DB triggers")
    ips = {r[0] for r in con.execute("SELECT DISTINCT ip FROM audit_log WHERE username='jdoe@gshvin.org'")}
    print("    audit IPs for jdoe:", ips)
    roles = dict(con.execute("SELECT username, role FROM users").fetchall()); print("    users:", roles)
    con.close()

    # role downgrade in Entra takes effect at next login
with TestClient(app, base_url=BASE) as c:
    post(c, fake_idp.response(KEY, CERT, acs=ACS, audience=AUD, in_response_to=start(c), roles=("Viewer",)))
    ok(">viewer<" in c.get("/").text, "role change in Entra applied at next sign-in")
    ok(c.get("/workstations/new").status_code == 403, "viewer cannot add workstations")

# break-glass
with TestClient(app, base_url=BASE) as b:
    t = csrf(b.get("/login/local").text)
    r = b.post("/login", data={"csrf": t, "username": "breakglass-admin", "password": "BreakGlassPassw0rd!!"})
    ok("break-glass" in r.text and "recorded" in r.text, "break-glass local admin can sign in (flagged)")
    t = csrf(b.get("/login").text)
    r = b.post("/login", data={"csrf": t, "username": "jdoe@gshvin.org", "password": "anything"})
    ok("Invalid" in r.text, "SSO user cannot use local password form")
print("ALL SAML TESTS PASSED")
