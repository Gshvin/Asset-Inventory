"""Import 'Workstation Inventory.xlsx' (Active / Stock / Frequent Buys tabs)."""
import datetime as dt
import io
import json
import re

from openpyxl import load_workbook
from openpyxl.utils.datetime import from_excel

from . import db

HEADER_MAP = {
    "hostname": "hostname", "host name": "hostname", "computer name": "hostname",
    "tag number": "tag_number", "tag": "tag_number", "asset tag": "tag_number",
    "ownership": "ownership",
    "owner (name or username)": "owner", "owner": "owner",
    "department": "department", "location": "location",
    "created date": "created_date",
    "last modified date": "modified_date", "modified date": "modified_date",
    "notes": "notes",
    "ticket number": "ticket_number", "ticket": "ticket_number",
    "status": "status", "retired date": "retired_date", "retired reason": "retired_reason",
}


def _norm_header(v) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip().lower()


def clean_text(v):
    if v is None:
        return None
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if isinstance(v, (dt.datetime, dt.date)):
        return v.strftime("%Y-%m-%d")
    s = re.sub(r"\s+", " ", str(v)).strip()
    return s or None


def clean_hostname(v):
    s = clean_text(v)
    return s.replace(" ", "").upper() if s else None


def clean_ownership(v):
    s = clean_text(v)
    if not s:
        return None
    low = s.lower()
    if low.startswith("indiv"):
        return "Individual"
    if low.startswith("shared"):
        return "Shared"
    return s


def clean_date(v, warnings=None, ctx=""):
    if v is None or v == "":
        return None
    if isinstance(v, dt.datetime):
        return v.date().isoformat()
    if isinstance(v, dt.date):
        return v.isoformat()
    if isinstance(v, (int, float)) and 20000 < v < 80000:
        return from_excel(v).date().isoformat()
    s = str(v).strip()
    if s.isdigit() and 20000 < int(s) < 80000:
        return from_excel(int(s)).date().isoformat()
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%m/%d/%y", "%Y-%m-%d %H:%M:%S", "%m-%d-%Y"):
        try:
            return dt.datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            pass
    if warnings is not None:
        warnings.append(f"{ctx}: unrecognized date '{s}' (left blank)")
    return None


def _find_sheet(wb, preferred, must_have_header):
    if preferred in wb.sheetnames:
        return wb[preferred]
    for ws in wb.worksheets:
        for row in ws.iter_rows(min_row=1, max_row=10, values_only=True):
            if any(_norm_header(c) == must_have_header for c in row):
                return ws
    return None


def _header_row(ws, must_have, max_scan=10):
    for idx, row in enumerate(ws.iter_rows(min_row=1, max_row=max_scan, values_only=True), start=1):
        normed = [_norm_header(c) for c in row]
        if must_have in normed:
            return idx, normed
    return None, None


def parse_active(wb):
    warnings = []
    ws = _find_sheet(wb, "Active", "hostname")
    if ws is None:
        raise ValueError("Could not find the 'Active' sheet (or any sheet with a 'Hostname' header).")
    hdr_idx, headers = _header_row(ws, "hostname")
    colmap = {i: HEADER_MAP[h] for i, h in enumerate(headers) if h in HEADER_MAP}
    missing = {"hostname", "tag_number", "department", "location"} - set(colmap.values())
    if missing:
        warnings.append(f"Active sheet is missing expected columns: {', '.join(sorted(missing))}")
    rows, blank = [], 0
    for r_idx, cells in enumerate(ws.iter_rows(min_row=hdr_idx + 1), start=hdr_idx + 1):
        rec = {}
        for i, field in colmap.items():
            cell = cells[i] if i < len(cells) else None
            v = cell.value if cell is not None else None
            ctx = f"Active!row {r_idx}"
            if field == "hostname":
                rec[field] = clean_hostname(v)
            elif field == "ownership":
                rec[field] = clean_ownership(v)
            elif field in ("created_date", "modified_date", "retired_date"):
                rec[field] = clean_date(v, warnings, ctx)
            elif field == "ticket_number":
                link = cell.hyperlink.target if cell is not None and cell.hyperlink is not None else None
                rec[field] = link.strip() if link and link.lower().startswith(("http://", "https://")) else clean_text(v)
            else:
                rec[field] = clean_text(v)
        if not any(rec.values()):
            blank += 1
            continue
        status = (rec.pop("status", None) or "Active").title()
        rec["status"] = "Retired" if status.startswith(("Retir", "Dispos")) else "Active"
        rec["sheet_row"] = r_idx
        rows.append(rec)
    return rows, blank, warnings


def infer_group(name: str) -> str:
    n = name.lower()
    if "monitor" in n:
        return "Monitor"
    if "speaker" not in n and "dock" not in n and any(
            k in n for k in ("tiny", "mini", "gmk", "misc desktop", "ace magic", "acemagic", "desktop")):
        return "Desktop"
    if n in ("surface", "laptop") or n.startswith("laptop"):
        return "Laptop"
    if "avaya" in n or "phone" in n:
        return "Phone"
    return "Accessory"


def parse_stock(wb):
    warnings = []
    ws = _find_sheet(wb, "Stock", "device")
    if ws is None:
        return None, ["No 'Stock' sheet found; stock not imported."]
    hdr_idx, headers = _header_row(ws, "device")
    try:
        c_dev, c_av = headers.index("device"), headers.index("available")
    except ValueError:
        return None, ["Stock sheet needs 'Device' and 'Available' headers; stock not imported."]
    c_cat = headers.index("category") if "category" in headers else None
    c_grp = headers.index("group") if "group" in headers else None
    c_thr = headers.index("threshold") if "threshold" in headers else None
    c_url = headers.index("purchase link") if "purchase link" in headers else None
    items, category, order = [], "Stock", 0
    for r_idx, row in enumerate(ws.iter_rows(min_row=hdr_idx + 1, values_only=True), start=hdr_idx + 1):
        dev = clean_text(row[c_dev]) if c_dev < len(row) else None
        qty = row[c_av] if c_av < len(row) else None
        if not dev:
            continue
        if qty in (None, "") and "non-stock" in dev.lower():
            category = "Non-stock"
            continue
        if qty in (None, ""):
            continue
        try:
            qty_i = int(float(qty))
        except (TypeError, ValueError):
            warnings.append(f"Stock!row {r_idx}: non-numeric count '{qty}' for {dev} (set to 0)")
            qty_i = 0
        order += 1
        item = {"device": dev, "available": qty_i, "sort_order": order,
                "category": clean_text(row[c_cat]) if c_cat is not None and row[c_cat] else category,
                "item_group": clean_text(row[c_grp]) if c_grp is not None and row[c_grp] else infer_group(dev)}
        if c_thr is not None and row[c_thr] not in (None, ""):
            try:
                item["threshold"] = int(row[c_thr])
            except (TypeError, ValueError):
                pass
        if c_url is not None and c_url < len(row):
            u = clean_text(row[c_url])
            if u and u.lower().startswith(("http://", "https://")):
                item["purchase_url"] = u
        items.append(item)
    return items, warnings


def parse_frequent_buys(wb):
    ws = next((wb[n] for n in wb.sheetnames if n.strip().lower() == "frequent buys"), None)
    if ws is None:
        return None, ["No 'Frequent Buys' sheet found; skipped."]
    out, order = [], 0
    for row in ws.iter_rows(min_row=2):
        if len(row) < 2:
            continue
        cat, item = clean_text(row[0].value), row[1]
        text = clean_text(item.value)
        if not (cat or text):
            continue
        url = item.hyperlink.target if item.hyperlink is not None and item.hyperlink.target else None
        if not url and text and text.lower().startswith(("http://", "https://")):
            url = text
        comment = clean_text(row[2].value) if len(row) > 2 else None
        order += 1
        out.append({"category": cat, "item": text, "url": url, "comment": comment, "sort_order": order})
    return out, []


def import_workbook(content: bytes, filename: str, username: str, source="upload",
                    do_workstations=True, do_stock=True, do_buys=True) -> dict:
    wb = load_workbook(io.BytesIO(content), data_only=True)
    summary = {"filename": filename, "warnings": []}
    ws_rows = stock_items = buys = None
    if do_workstations:
        ws_rows, blank, w = parse_active(wb)
        summary["warnings"] += w
        summary["blank_rows_skipped"] = blank
    if do_stock:
        stock_items, w = parse_stock(wb)
        summary["warnings"] += w
    if do_buys:
        buys, w = parse_frequent_buys(wb)
        summary["warnings"] += w

    summary["backup"] = db.backup("pre-import")
    now = db.now_iso()
    with db.get_db() as conn:
        if ws_rows is not None:
            before = conn.execute("SELECT COUNT(*) FROM workstations").fetchone()[0]
            conn.execute("DELETE FROM workstations")
            cols = db.WS_FIELDS + ["status", "retired_date", "retired_reason", "sheet_row", "updated_at", "updated_by"]
            for r in ws_rows:
                vals = [r.get(c) for c in db.WS_FIELDS] + [
                    r.get("status", "Active"), r.get("retired_date"), r.get("retired_reason"),
                    r.get("sheet_row"), now, f"import:{username}"]
                conn.execute(f"INSERT INTO workstations({','.join(cols)}) VALUES({','.join('?' * len(cols))})", vals)
            summary["workstations_replaced"] = before
            summary["workstations_imported"] = len(ws_rows)

        if stock_items is not None:
            added = updated = 0
            for it in stock_items:
                it["item_group"] = db.ensure_group(conn, it["item_group"], by=f"import:{username}")
                ex = conn.execute("SELECT * FROM stock_items WHERE device=?", (it["device"],)).fetchone()
                if ex:
                    delta = it["available"] - ex["available"]
                    conn.execute("UPDATE stock_items SET available=?, category=?, sort_order=?, "
                                 "item_group=COALESCE(item_group, ?), threshold=COALESCE(?, threshold), "
                                 "purchase_url=COALESCE(purchase_url, ?), updated_at=?, updated_by=? WHERE id=?",
                                 (it["available"], it["category"], it["sort_order"], it["item_group"],
                                  it.get("threshold"), it.get("purchase_url"), now, f"import:{username}", ex["id"]))
                    if delta:
                        conn.execute("INSERT INTO stock_log(item_id,ts,username,delta,new_qty,reason) VALUES(?,?,?,?,?,?)",
                                     (ex["id"], now, username, delta, it["available"], f"Imported from {filename}"))
                    updated += 1
                else:
                    cur = conn.execute("INSERT INTO stock_items(device,available,item_group,category,threshold,sort_order,purchase_url,updated_at,updated_by) "
                                       "VALUES(?,?,?,?,?,?,?,?,?)",
                                       (it["device"], it["available"], it["item_group"], it["category"],
                                        it.get("threshold", 5), it["sort_order"], it.get("purchase_url"), now, f"import:{username}"))
                    conn.execute("INSERT INTO stock_log(item_id,ts,username,delta,new_qty,reason) VALUES(?,?,?,?,?,?)",
                                 (cur.lastrowid, now, username, it["available"], it["available"], f"Initial import from {filename}"))
                    added += 1
            summary["stock_added"], summary["stock_updated"] = added, updated

        if buys is not None:
            conn.execute("DELETE FROM frequent_buys")
            for b in buys:
                conn.execute("INSERT INTO frequent_buys(category,item,url,comment,sort_order) VALUES(?,?,?,?,?)",
                             (b["category"], b["item"], b["url"], b["comment"], b["sort_order"]))
            summary["frequent_buys_imported"] = len(buys)

        summary["warnings"] = summary["warnings"][:200]
        conn.execute("INSERT INTO import_runs(ts,username,source,filename,summary) VALUES(?,?,?,?,?)",
                     (now, username, source, filename, json.dumps(summary)))
        db.audit(conn, username, "import", None, source, {k: v for k, v in summary.items() if k != "warnings"})
    return summary


