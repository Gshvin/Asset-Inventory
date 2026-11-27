"""End-to-end regression test in local-auth mode."""
import os, re, shutil, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = "/home/claude/testdata-local"; shutil.rmtree(DATA, ignore_errors=True)
os.environ.update(DATA_DIR=DATA, ADMIN_USERNAME="admin", ADMIN_PASSWORD="TestPassword1234!", API_TOKEN="tok123", AUTH_MODE="local")
sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app

def csrf(html): return re.search(r'name="csrf" value="([^"]+)"', html).group(1)
def ok(r, label): assert r.status_code == 200, (label, r.status_code, r.text[:500]); print("OK ", label)

with TestClient(app) as c:
    r = c.get("/", follow_redirects=False); assert r.status_code == 303; print("OK  redirect to login")
    t = csrf(c.get("/login").text)
    assert "Invalid" in c.post("/login", data={"username":"admin","password":"wrong","csrf":t}).text; print("OK  bad password rejected")
    t = csrf(c.get("/login").text)
    r = c.post("/login", data={"username":"admin","password":"TestPassword1234!","csrf":t}); ok(r, "login"); t = csrf(r.text)
    assert c.post("/data/backup", data={"csrf":"nope"}).status_code == 400; print("OK  csrf enforced")
    with open(f"{ROOT}/tests/sample.xlsx","rb") as f:
        r = c.post("/data/import", data={"csrf":t,"do_workstations":"on","do_stock":"on","do_buys":"on"}, files={"file":("Workstation Inventory.xlsx", f, "application/octet-stream")})
    ok(r, "import"); print("   ", re.search(r'Imported[^<]+', r.text).group(0))
    for p in ["/", "/workstations", "/workstations?status=all&q=GSH0923", "/workstations?sort=hostname&dir=asc&per=25&page=2",
              "/workstations?department=cbo", "/workstations?per=abc", "/stock", "/quality", "/quality?kind=Duplicate%20hostname",
              "/buys", "/data", "/activity", "/activity?entity=import&from=2020-01-01&to=2099-01-01", "/users", "/account",
              "/workstations/new", "/workstations/1"]:
        ok(c.get(p), p)
    assert "javascript:alert" not in c.get("/buys").text; print("OK  unsafe link suppressed")
    j = c.get("/api/lookup?hostname=GSH472000200").json(); assert j["items"][0]["created_date"] == "2026-06-02"; print("OK  serial date 46175 -> 2026-06-02")
    assert c.get("/api/lookup?hostname=gsh094100109").json()["count"] == 1; print("OK  hostname normalized")
    c2 = TestClient(app); assert c2.get("/api/stock").status_code == 401
    s = c2.get("/api/stock", headers={"Authorization":"Bearer tok123"}).json()
    print("OK  api token; low stock:", [i["device"] for i in s["items"] if i["low"]], "| items:", len(s["items"]))
    t = csrf(c.get("/workstations/new").text)
    r = c.post("/workstations/new", data={"csrf":t,"hostname":"gsh092300117","tag_number":"99999","ownership":"Individual","owner":"A. User",
               "department":"ISD","location":"4CTE","created_date":"2026-11-23","replaces_hostname":"GSH092300117"})
    ok(r, "create w/ replaces"); assert "Retired 2 older" in r.text
    wid = int(re.search(r'action="/workstations/(\d+)"', r.text).group(1)); t = csrf(r.text)
    r = c.post(f"/workstations/{wid}", data={"csrf":t,"hostname":"GSH092300117","tag_number":"99999","ownership":"Individual","owner":"A. User",
               "department":"ISD","location":"4CTE Cube 9","created_date":"2026-11-23","notes":"moved"}); assert "<s>4CTE</s>" in r.text; print("OK  update + diff")
    c.post("/workstations/new", data={"csrf":t,"hostname":"GSH092300117","tag_number":"88888","created_date":"2026-11-24"})
    r = c.post("/quality/resolve-duplicate", data={"csrf":t,"keep_id":str(wid)}); assert "kept 1 record, retired 1" in r.text; print("OK  duplicate resolution")
    sid = [i for i in s["items"] if i["device"]=="Headset"][0]["id"]
    c.post(f"/stock/{sid}/adjust", data={"csrf":t,"qty":"10","mode":"add","reason":"PO 1234"})
    assert "below zero" in c.post(f"/stock/{sid}/adjust", data={"csrf":t,"qty":"50","mode":"remove"}).text; print("OK  stock adjust + negative blocked")
    r = c.get("/export/inventory.xlsx?status=all"); assert r.content[:2]==b"PK"; open(f"{DATA}/export.xlsx","wb").write(r.content); print("OK  xlsx export")
    assert c.get("/export/workstations.csv").text.lstrip("\ufeff").startswith("Hostname,"); print("OK  csv export")
    assert "Timestamp,User (UPN)" in c.get("/export/audit.csv").text.lstrip("\ufeff"); print("OK  audit csv export")
    with open(f"{DATA}/export.xlsx","rb") as f:
        r = c.post("/data/import", data={"csrf":t,"do_workstations":"on","do_stock":"on","do_buys":"on","confirm":"REPLACE"}, files={"file":("export.xlsx", f, "application/octet-stream")})
    print("OK  round-trip re-import:", re.search(r'Imported[^<]+', r.text).group(0))
    assert c.get("/api/workstations?status=Retired").json()["total"] == 3; print("OK  retired records survive round-trip")
    t = csrf(c.get("/users").text)
    c.post("/users/save", data={"csrf":t,"username":"viewer1","role":"viewer","password":"ViewerPassword12!"})
    v = TestClient(app); t2 = csrf(v.get("/login").text); v.post("/login", data={"username":"viewer1","password":"ViewerPassword12!","csrf":t2})
    t2 = csrf(v.get("/").text)
    assert v.post(f"/stock/{sid}/adjust", data={"csrf":t2,"qty":"1","mode":"add"}).status_code == 403; print("OK  viewer blocked (403)")
    assert c.get("/lookup?q=GSH472000200", follow_redirects=False).headers["location"].startswith("/workstations/"); print("OK  /lookup deep link")
print("ALL LOCAL TESTS PASSED")
