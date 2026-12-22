"""CSV / XLSX export. XLSX mirrors the source sheet layout so it can be re-imported."""
import csv
import datetime as dt
import io

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from . import tickets

WS_HEADERS = [
    ("Hostname", "hostname"), ("Tag Number", "tag_number"), ("Ownership", "ownership"),
    ("Owner (name or username)", "owner"), ("Department", "department"), ("Location", "location"),
    ("Created Date", "created_date"), ("Last Modified Date", "modified_date"), ("Notes", "notes"),
    ("Ticket Number", "ticket_number"), ("Status", "status"), ("Retired Date", "retired_date"),
    ("Retired Reason", "retired_reason"), ("Last Updated By", "updated_by"),
]
AUDIT_HEADERS = [("Timestamp", "ts"), ("User (UPN)", "username"), ("Display Name", "actor_name"),
                 ("IP Address", "ip"), ("Type", "entity"), ("Record ID", "entity_id"),
                 ("Action", "action"), ("Details", "details"), ("User Agent", "user_agent")]
STOCK_MOVE_HEADERS = [("Timestamp", "ts"), ("User (UPN)", "username"), ("Display Name", "display_name"),
                      ("Device", "device"), ("Group", "item_group"), ("Change", "delta"), ("New Quantity", "new_qty"),
                      ("Reason", "reason"), ("Ticket", "ticket")]
DATE_FIELDS = {"created_date", "modified_date", "retired_date"}
HDR_FONT = Font(name="Arial", bold=True, color="FFFFFF")
HDR_FILL = PatternFill("solid", fgColor="4472C4")
BODY_FONT = Font(name="Arial", size=10)
LINK_FONT = Font(name="Arial", size=10, color="467886", underline="single")
LOW_FILL = PatternFill("solid", fgColor="FFC7CE")


def _csv(headers, rows) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([h for h, _ in headers])
    for r in rows:
        w.writerow(["" if r.get(f) is None else r.get(f) for _, f in headers])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM so Excel opens UTF-8 cleanly


def workstations_csv(rows) -> bytes:
    return _csv(WS_HEADERS, rows)


def audit_csv(rows) -> bytes:
    return _csv(AUDIT_HEADERS, rows)


def stock_moves_csv(rows) -> bytes:
    """Stock movement log. Expects local-time 'ts' and full ticket URLs already applied."""
    return _csv(STOCK_MOVE_HEADERS, rows)


def _style_header(ws, ncols):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=1, column=c)
        cell.font, cell.fill = HDR_FONT, HDR_FILL
        cell.alignment = Alignment(horizontal="center")
    ws.freeze_panes = "A2"


def _to_date(v):
    try:
        return dt.date.fromisoformat(v) if v else None
    except ValueError:
        return v


def full_workbook(ws_rows, stock_rows, buy_rows) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Active"
    ws.append([h for h, _ in WS_HEADERS])
    ticket_col = [f for _, f in WS_HEADERS].index("ticket_number") + 1
    for r in ws_rows:
        ws.append([_to_date(r[f]) if f in DATE_FIELDS else r[f] for _, f in WS_HEADERS])
        link = tickets.url(r["ticket_number"])
        if link:
            cell = ws.cell(row=ws.max_row, column=ticket_col)
            cell.value = tickets.label(r["ticket_number"]).lstrip("#") if tickets.is_url(r["ticket_number"]) else r["ticket_number"]
            cell.hyperlink = link
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.font = LINK_FONT if cell.hyperlink else BODY_FONT
            if isinstance(cell.value, dt.date):
                cell.number_format = "mm/dd/yyyy"
    _style_header(ws, len(WS_HEADERS))
    ws.auto_filter.ref = f"A1:{get_column_letter(len(WS_HEADERS))}{max(ws.max_row, 2)}"
    for i, wdt in enumerate([16, 11, 11, 26, 26, 38, 13, 13, 40, 13, 9, 12, 30, 28], start=1):
        ws.column_dimensions[get_column_letter(i)].width = wdt

    st = wb.create_sheet("Stock")
    st.append(["Device", "Available", "Group", "Category", "Threshold", "Purchase Link"])
    for s in stock_rows:
        st.append([s["device"], s["available"], s["item_group"], s["category"], s["threshold"], s.get("purchase_url")])
        if s.get("purchase_url"):
            st.cell(row=st.max_row, column=6).hyperlink = s["purchase_url"]
        if s["category"] == "Stock" and s["available"] < s["threshold"]:
            for c in range(1, 7):
                st.cell(row=st.max_row, column=c).fill = LOW_FILL
    for row in st.iter_rows(min_row=2):
        for cell in row:
            cell.font = LINK_FONT if cell.hyperlink else BODY_FONT
    _style_header(st, 6)
    for col, wdt in zip("ABCDEF", (32, 11, 12, 12, 11, 60)):
        st.column_dimensions[col].width = wdt
    st.cell(row=1, column=8, value="Rows shaded red are below their reorder threshold.").font = Font(name="Arial", italic=True, size=9)

    fb = wb.create_sheet("Frequent Buys")
    fb.append(["Category", "Item", "Comment"])
    for b in buy_rows:
        fb.append([b["category"], b["item"], b["comment"]])
        if b["url"] and b["url"].lower().startswith(("http://", "https://")):
            fb.cell(row=fb.max_row, column=2).hyperlink = b["url"]
    for row in fb.iter_rows(min_row=2):
        for cell in row:
            cell.font = LINK_FONT if cell.hyperlink else BODY_FONT
    _style_header(fb, 3)
    for col, wdt in zip("ABC", (14, 70, 40)):
        fb.column_dimensions[col].width = wdt
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


