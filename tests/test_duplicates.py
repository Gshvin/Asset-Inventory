"""v13: live duplicate check on the Add workstation form + confirmed replacements.

Runs in local-auth mode (no SAML libraries needed):  python tests/test_duplicates.py
"""
import os, re, shutil, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DATA = tempfile.mkdtemp(prefix="at-dup-")
os.environ.update(DATA_DIR=DATA, AUTH_MODE="local", ADMIN_USERNAME="admin", ADMIN_PASSWORD="AdminPassw0rd!!xx")
from fastapi.testclient import TestClient
from app.main import app
from app import auth, db

JSON = {"Accept": "application/json"}
n = 0


def ok(cond, label):
    global n
    assert cond, label
    n += 1
    print("OK ", label)


def csrf(h):
    return re.search(r'name="csrf" value="([^"]+)"', h).group(1)


def login(c, user, pw):
    t = csrf(c.get("/login").text)
    c.post("/login", data={"csrf": t, "username": user, "password": pw})


def ws(c, t, host, tag, **extra):
    data = {"csrf": t, "hostname": host, "tag_number": tag, "ownership": "Individual", "owner": "x",
            "department": "ISD", "location": "4CTE", "created_date": "2026-11-23", "modified_date": "2026-11-23"}
    data.update(extra)
    return c.post("/workstations/new", data=data)


def check(c, **q):
    return c.get("/workstations/check-duplicates", params=q, headers=JSON)


def status_of(host_or_id):
    with db.get_db() as conn:
        return [r[0] for r in conn.execute("SELECT status FROM workstations WHERE hostname=? ORDER BY id", (host_or_id,))]


with TestClient(app) as c:
    login(c, "admin", "AdminPassw0rd!!xx")
    with db.get_db() as conn:
        for u, role in (("ed", "editor"), ("vi", "viewer")):
            conn.execute("INSERT INTO users(username,pw_hash,role,created_at,auth_source) VALUES(?,?,?,?, 'local')",
                         (u, auth.hash_password("Passw0rd!!Passw0rd"), role, db.now_iso()))
    f = c.get("/workstations/new").text
    t = csrf(f)
    ok('data-dupcheck="/workstations/check-duplicates"' in f and "/static/dupcheck.js?v=13" in f, "add form wired for live check")
    ok('id="dupcheck"' in f and 'aria-live="polite"' in f and 'id="confirmreplace"' in f, "warning panel + confirm tick present")
    ok(c.get("/static/dupcheck.js?v=13").status_code == 200 and c.get("/static/dupcheck.css?v=13").status_code == 200, "static files served")

    # seed: active A (tag 001234), active B (tag 61592), retired R (tag 70000)
    ws(c, t, "GSH100000001", "001234"); ws(c, t, "GSH100000002", "61592"); ws(c, t, "GSH100000009", "70000")
    with db.get_db() as conn:
        rid = conn.execute("SELECT id FROM workstations WHERE hostname='GSH100000009'").fetchone()[0]
    c.post(f"/workstations/{rid}/retire", data={"csrf": t, "reason": "old"})

    d = check(c, hostname="GSH999999999", tag="55555").json()
    ok(d["matches"] == [] and d["suggest_replaces"] is None, "no match → nothing shown")
    d = check(c, hostname=" gsh1000 00001 ").json()
    ok(len(d["matches"]) == 1 and d["matches"][0]["match"] == "hostname" and d["suggest_replaces"] == "GSH100000001",
       "hostname match (spaces/case ignored) → prefill suggested")
    ok(d["matches"][0]["url"] == f"/workstations/{d['matches'][0]['id']}", "match includes link to the record")
    ok(check(c, tag="1234").json()["matches"] == [], "tag 1234 does NOT match 001234 (leading zeros matter)")
    d = check(c, tag=" 001234 ").json()
    ok(len(d["matches"]) == 1 and d["matches"][0]["match"] == "tag" and d["suggest_replaces"] is None,
       "tag-only match → shown as duplicated tag, no auto-prefill")
    d = check(c, hostname="GSH100000001", tag="001234").json()
    ok(d["matches"][0]["match"] == "both", "hostname + tag on same record → 'both'")
    d = check(c, hostname="GSH100000001", tag="61592").json()
    ok({m["match"] for m in d["matches"]} == {"hostname", "tag"} and d["suggest_replaces"] == "GSH100000001",
       "hostname and tag on different records → both listed, hostname one suggested")
    d = check(c, hostname="GSH100000009", tag="70000").json()
    ok(d["matches"][0]["status"] == "Retired" and d["suggest_replaces"] is None, "retired match listed, never suggested")
    ok(check(c, replaces="GSH100000002").json()["replaces_active"] == 1, "replaces count: 1 active")
    ok(check(c, replaces="GSH100000009").json()["replaces_active"] == 0, "replaces count: retired → 0")
    with db.get_db() as conn:
        ws(c, t, "GSH100000003", "80000")
        conn.execute("UPDATE workstations SET status='Retired' WHERE hostname='GSH100000003'")
    ws(c, t, "GSH100000003", "80001")
    d = check(c, hostname="GSH100000003").json()
    ok([m["status"] for m in d["matches"]] == ["Active", "Retired"], "active matches listed first")

    # replacement must be confirmed
    r = ws(c, t, "GSH100000010", "90000", replaces_hostname="gsh100000002")
    ok(r.status_code == 400 and "Tick the box to confirm" in r.text and "Nothing was saved" in r.text, "replace without tick → rejected")
    ok('value="GSH100000010"' in r.text and 'value="GSH100000002"' in r.text and 'class="checkline confirmreplace "' in r.text,
       "rejected form keeps the user's input + shows the tick")
    ok(status_of("GSH100000010") == [] and status_of("GSH100000002") == ["Active"], "nothing saved or retired")
    r = ws(c, t, "GSH100000010", "90000", replaces_hostname="gsh100000002", confirm_replace="1")
    ok(r.status_code == 200 and "Retired 1 older record(s) for GSH100000002" in r.text, "replace with tick → old record retired")
    ok(status_of("GSH100000002") == ["Retired"], "old record now Retired")
    r = ws(c, t, "GSH100000011", "90001", replaces_hostname="GSH123123123", confirm_replace="1")
    ok("No active workstation named GSH123123123" in r.text, "replacing a name with no active record → warning")
    r = ws(c, t, "GSH100000012", "90002")
    ok(r.status_code == 200 and "Added GSH100000012" in r.text, "normal add (no replacement) unchanged")

    # saving despite a duplicate is allowed and audited
    r = ws(c, t, "GSH100000013", "001234")
    ok("Added GSH100000013" in r.text and "saved despite duplicate warning" in r.text, "duplicate tag save audited on record")
    with db.get_db() as conn:
        a = conn.execute("SELECT details FROM audit_log WHERE action='saved_with_duplicates' ORDER BY id DESC").fetchone()[0]
    ok('"GSH100000001"' in a and '"match": "tag"' in a, "audit lists the duplicate it was saved against")

    # edit form is unchanged (no live check, no replaces)
    e = c.get(f"/workstations/{rid}").text
    ok("data-dupcheck" not in e and "dupcheck.js" not in e and "confirm_replace" not in e, "edit form has no duplicate check")

with TestClient(app) as e:
    login(e, "ed", "Passw0rd!!Passw0rd")
    ok(e.get("/workstations/check-duplicates", params={"hostname": "GSH100000001"}, headers=JSON).status_code == 200, "editor can use check")
with TestClient(app) as v:
    login(v, "vi", "Passw0rd!!Passw0rd")
    r = v.get("/workstations/check-duplicates", params={"hostname": "GSH100000001"}, headers=JSON)
    ok(r.status_code == 403 and "error" in r.json(), "read-only user → 403")
    ok("data-dupcheck" not in v.get(f"/workstations/{rid}").text, "viewer never gets the script")
with TestClient(app) as anon:
    ok(anon.get("/workstations/check-duplicates", params={"hostname": "x"}, headers=JSON).status_code == 401, "signed out → 401 JSON")

shutil.rmtree(DATA, ignore_errors=True)
print(f"\nALL {n} DUPLICATE-CHECK TESTS PASSED")

