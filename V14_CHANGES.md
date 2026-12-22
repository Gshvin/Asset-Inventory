# Asset Tracker v14: "Ordered" column for stock

This is the **complete v14 project** (all files). It builds on v13; only the files below changed or were added.

| File | Change |
|---|---|
| app/db.py | New `stock_orders` table (created automatically on start; keeps order history) |
| app/main.py | Mark/edit/untick routes, auto-clear on receive, partial-delivery notes, recount warning, `/api/stock` includes `ordered` |
| app/templates/_ordered.html | **New**: the Ordered cell (shared by Dashboard and Stock) |
| app/templates/dashboard.html | Ordered column on both low-stock tables, "Not ordered" badge, KPI count |
| app/templates/stock.html | Ordered column between Buy and Adjust, recount hint |
| app/static/app.js, style.css | Recount confirmation prompt, Ordered styles |
| app/templates/base.html | Cache-busting `?v=14` |
| tests/test_orders.py | **New**: 42 checks (`python tests/test_orders.py`) |

## Behavior
* **Mark ordered** (editors and admins): PO number (required), ordered date (defaults to today), quantity and expected arrival (optional). The signed-in user is recorded.
* **Shows:** ✔ date · who ordered, plus PO, qty and ETA. Read-only users see it without controls.
* **Auto-clear:** a **+ Receive** that brings Available up to the reorder level or above clears the mark (logged as `order_received`). For an item that wasn't low, the first Receive clears it.
* **Partial delivery:** a Receive that leaves the item below its reorder level keeps the mark and adds a note, such as "+5 received 12/05".
* **Recount (= Recount) never clears.** On an ordered item, choosing Recount shows a warning, and Apply asks for confirmation. The server also warns after saving.
* **Issue (− Issue) and spreadsheet imports never clear.**
* **Untick:** asks "are you sure" and requires a reason; logged as `order_cleared`.
* Below-threshold items without an order show **Not ordered**; the dashboard KPI shows how many.
