"""v14: "Ordered" marks on stock items (Dashboard + Stock page).

Runs in local-auth mode (no SAML libraries needed):  python tests/test_orders.py
"""
import os, re, shutil, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DATA = tempfile.mkdtemp(prefix="at-ord-")
os.environ.update(DATA_DIR=DATA, AUTH_MODE="local", ADMIN_USERNAME="admin", ADMIN_PASSWORD="AdminPassw0rd!!xx")
from fastapi.testclient import TestClient
from app.main import app
from app import auth, db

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


def order_row(item_id, active=1):
    with db.get_db() as conn:
        r = conn.execute("SELECT * FROM stock_orders WHERE item_id=? AND active=? ORDER BY id DESC", (item_id, active)).fetchone()
        return dict(r) if r else None


def actions(item_id):
    with db.get_db() as conn:
        return [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE entity='stock' AND entity_id=? ORDER BY id", (item_id,))]


def cell(html, item_id, prefix):
    """The Ordered cell for an item on a page (dashboard prefix 'd', stock page 's')."""
    m = re.search(r'<td class="ordcell">(.*?)</td>', html.split(f'id="ordnew-{prefix}-{item_id}"')[0][-3000:]
                  if f'id="ordnew-{prefix}-{item_id}"' in html else html.split(f'id="ordedit-{prefix}-{item_id}"')[0][-3000:], re.S)
    return m.group(1) if m else ""


with TestClient(app) as c:
    login(c, "admin", "AdminPassw0rd!!xx")
    with db.get_db() as conn:
        for u, role in (("ed", "editor"), ("vi", "viewer")):
            conn.execute("INSERT INTO users(username,pw_hash,role,created_at,auth_source,display_name) VALUES(?,?,?,?, 'local', ?)",
                         (u, auth.hash_password("Passw0rd!!Passw0rd"), role, db.now_iso(), "Ed Itor" if u == "ed" else "Vi"))
    t = csrf(c.get("/stock").text)
    for dev, qty, thr in (("Monitor (HDMI)", 3, 15), ("USB Hub", 1, 5), ("Webcam", 6, 5), ("Keyboard", 40, 5)):
        c.post("/stock/save", data={"csrf": t, "device": dev, "available": str(qty), "item_group": "Accessory",
                                    "category": "Stock", "threshold": str(thr)})
    with db.get_db() as conn:
        ids = {r["device"]: r["id"] for r in conn.execute("SELECT id, device FROM stock_items")}
    mon, hub, cam, kb = ids["Monitor (HDMI)"], ids["USB Hub"], ids["Webcam"], ids["Keyboard"]

    # ---- columns render
    d = c.get("/").text
    ok("<th>Ordered</th>" in d and d.count("<th>Ordered</th>") == 2, "dashboard: Ordered column on both low tables")
    ok(f'id="ordnew-d-{mon}"' in d and "☐ Mark ordered" in d, "dashboard: Mark ordered control for editors/admins")
    ok(d.count("Not ordered</span>") == 2 and "(2 not ordered)" in d, "dashboard: below-threshold items badged Not ordered + KPI")
    s = c.get("/stock").text
    ok("<th>Buy</th><th>Ordered</th><th>Adjust</th>" in s, "stock page: Ordered column between Buy and Adjust")
    ok(f'id="ordnew-s-{kb}"' in s, "stock page: every item can be marked ordered")

    # ---- validation
    ok(c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "  "}).status_code == 400, "PO is required")
    ok(c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "1", "qty": "0"}).status_code == 400, "qty must be > 0")
    ok(c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "1", "expected": "soon"}).status_code == 400, "bad date rejected")
    ok(c.post(f"/stock/{mon}/order", data={"csrf": "bad", "po": "1"}).status_code == 400, "CSRF enforced")
    ok(c.post("/stock/99999/order", data={"csrf": t, "po": "1"}).status_code == 404, "unknown item → 404")

    # ---- mark ordered (from the dashboard → returns to dashboard)
    r = c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "PO-45123", "qty": "15", "expected": "2026-12-15",
                                            "next": "/#stockcard"}, follow_redirects=False)
    ok(r.status_code == 303 and r.headers["location"] == "/#stockcard", "save from dashboard returns to dashboard")
    o = order_row(mon)
    ok(o and o["po"] == "PO-45123" and o["qty"] == 15 and o["ordered_date"] == db.today_iso() and o["ordered_by"] == "admin",
       "order saved with today's date, user, PO, qty")
    d = c.get("/").text
    ok(f'id="ordedit-d-{mon}"' in d and "PO <span class=\"mono\">PO-45123</span>" in d and "ETA 12/15" in d, "dashboard shows ✔ date, PO, ETA")
    ok(d.count("Not ordered</span>") == 1 and "(1 not ordered)" in d, "Not ordered badge/KPI drop for the ordered item")
    ok(c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "javascript:x", "next": "//evil.com"},
              follow_redirects=False).headers["location"] == "/", "open redirect blocked on next")
    r = c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "PO-45123", "qty": "15", "expected": "2026-12-15"})
    ok("order updated" in r.text, "edit open order")
    ok(actions(mon).count("order_marked") == 1 and "order_updated" in actions(mon), "mark + edit audited")
    with db.get_db() as conn:
        ok(conn.execute("SELECT COUNT(*) FROM stock_orders WHERE item_id=? AND active=1", (mon,)).fetchone()[0] == 1,
           "only one open order per item")
    c.post(f"/stock/{mon}/order", data={"csrf": t, "po": "PO-45123", "qty": "15", "expected": "2026-12-15"})

    # ---- recount (set) never clears; warns
    s = c.get("/stock").text
    ok(f'data-ordered="PO PO-45123' in s and "Recount won't clear the Ordered mark" in s, "stock page: recount warning wired for ordered item")
    ok(c.get("/static/app.js?v=14").status_code == 200 and "does NOT clear the Ordered mark" in c.get("/static/app.js?v=14").text,
       "recount confirm prompt in app.js")
    r = c.post(f"/stock/{mon}/adjust", data={"csrf": t, "qty": "20", "mode": "set"})
    ok(order_row(mon) and "doesn" in r.text and "clear it" in r.text, "recount above threshold does NOT clear; server warns")
    c.post(f"/stock/{mon}/adjust", data={"csrf": t, "qty": "3", "mode": "set"})
    # ---- issue (remove) never clears
    c.post(f"/stock/{mon}/adjust", data={"csrf": t, "qty": "1", "mode": "remove"})
    ok(order_row(mon) is not None, "issue/remove does not clear")

    # ---- partial delivery keeps mark, adds note
    r = c.post(f"/stock/{mon}/adjust", data={"csrf": t, "qty": "5", "mode": "add"})
    o = order_row(mon)
    ok(o and o["received_note"].startswith("+5 received") and "Partial delivery noted" in r.text, "partial receive: stays ordered + note")
    ok("Partial: +5 received" in c.get("/").text, "partial note visible on dashboard")
    ok("order_partial" in actions(mon), "partial receive audited")

    # ---- full receive clears automatically
    r = c.post(f"/stock/{mon}/adjust", data={"csrf": t, "qty": "10", "mode": "add", "reason": "Received"})
    ok(order_row(mon) is None and "Order received" in r.text, "receive to threshold → Ordered mark cleared automatically")
    o = order_row(mon, active=0)
    ok(o["clear_kind"] == "received" and "Received +10" in o["clear_reason"], "history kept: cleared as received")
    ok("order_received" in actions(mon), "auto-clear audited")

    # ---- ordered ahead of time (not low): first Add clears
    c.post(f"/stock/{kb}/order", data={"csrf": t, "po": "PO-1"})
    c.post(f"/stock/{kb}/adjust", data={"csrf": t, "qty": "1", "mode": "add"})
    ok(order_row(kb) is None, "item not low: first Receive clears")

    # ---- manual untick needs reason; confirm prompt present
    c.post(f"/stock/{hub}/order", data={"csrf": t, "po": "PO-777"})
    s = c.get("/stock").text
    ok(f'id="ordclear-s-{hub}"' in s and "data-confirm=\"Clear the Ordered mark for USB Hub?" in s, "untick has an are-you-sure confirm")
    ok(c.post(f"/stock/{hub}/order/clear", data={"csrf": t, "reason": " "}).status_code == 400, "untick requires a reason")
    r = c.post(f"/stock/{hub}/order/clear", data={"csrf": t, "reason": "Cancelled by vendor"})
    o = order_row(hub, active=0)
    ok(order_row(hub) is None and o["clear_kind"] == "manual" and o["clear_reason"] == "Cancelled by vendor", "manual untick saved")
    ok("order_cleared" in actions(hub), "manual untick audited")
    ok("Cancelled by vendor" in c.get("/activity?entity=stock").text, "untick reason visible in Audit Log")

    # ---- API
    c.post(f"/stock/{cam}/order", data={"csrf": t, "po": "PO-9"})
    api = {i["device"]: i for i in c.get("/api/stock").json()["items"]}
    ok(api["Webcam"]["ordered"]["po"] == "PO-9" and api["USB Hub"]["ordered"] is None, "API /api/stock includes ordered")

    # ---- deleting an item removes its orders
    t2 = csrf(c.get("/stock").text)
    c.post(f"/stock/{cam}/delete", data={"csrf": t2})
    with db.get_db() as conn:
        ok(conn.execute("SELECT COUNT(*) FROM stock_orders WHERE item_id=?", (cam,)).fetchone()[0] == 0, "item delete cascades orders")

with TestClient(app) as e:
    login(e, "ed", "Passw0rd!!Passw0rd")
    t = csrf(e.get("/stock").text)
    r = e.post(f"/stock/{hub}/order", data={"csrf": t, "po": "PO-ED"})
    ok("marked as ordered" in r.text and order_row(hub)["ordered_by_name"] == "Ed Itor", "editor can mark ordered (name recorded)")
    ok("Ed Itor" in e.get("/").text, "dashboard shows who ordered")

with TestClient(app) as v:
    login(v, "vi", "Passw0rd!!Passw0rd")
    s = v.get("/stock").text
    t = csrf(s)
    ok("PO-ED" in s and "☐ Mark ordered" not in s and "ordclear-" not in s and "ordedit-" not in s, "viewer sees Ordered, no controls")
    ok(v.post(f"/stock/{hub}/order", data={"csrf": t, "po": "X"}).status_code == 403, "viewer can't mark ordered")
    ok(v.post(f"/stock/{hub}/order/clear", data={"csrf": t, "reason": "x"}).status_code == 403, "viewer can't untick")
    ok("☐ Mark ordered" not in v.get("/").text, "viewer dashboard: no controls")

shutil.rmtree(DATA, ignore_errors=True)
print(f"\nALL {n} ORDERED-COLUMN TESTS PASSED")
