# Workstation Asset Tracker

A containerized system of record for workstation inventory, stock, and standard-issue purchasing.
It replaces **Workstation Inventory.xlsx**: import the sheet once, then all changes happen in the app,
with Microsoft Entra ID SAML single sign-on and a full audit trail of who changed what.

Stack: Python 3.12 · FastAPI · python3-saml · SQLite (single file in a Docker volume). No external CDNs.

## Repository layout

```
Dockerfile                      image build (compiles lxml + xmlsec against the same libxml2)
docker-compose.portainer.yml    Portainer Git-repository stack (reads stack.env)
docker-compose.yml              plain Docker Compose on the CLI (reads .env)
.env.example                    every setting, with placeholders
requirements.txt
app/
  main.py        routes and pages
  db.py          SQLite schema, automatic migrations, stock sections, UTC→local time, backups
  auth.py        roles, break-glass login, Entra user provisioning
  saml.py        Entra ID SAML sign-in
  quality.py     Data Quality checks and flag categories
  importer.py    spreadsheet import
  exporter.py    CSV / XLSX export
  tickets.py     clickable ticket links
  templates/     14 HTML pages
  static/        style.css, app.js
docs/ENTRA_SAML_SETUP.md        Entra enterprise app, app roles, assignments
tests/                          sample workbook generator, fake Entra IdP, end-to-end test
```

## Features

| Area | What it does |
|---|---|
| Dashboard | Counts, deployments by month, top departments, flagged workstations, stock below threshold and getting low (with Buy links), recent changes |
| Workstations | Search, filter (department, ownership, status, flagged, created since), sort, export CSV/XLSX. Highlighted rows for flagged records |
| Workstation record | Required fields (all except Ticket, Replaces hostname, Notes); clickable ticket link; retire/reactivate; change history; flag panel |
| Flags | Flag with a **category**, reason, ticket, follow-up date. Applies to duplicate groups. Shows on Data Quality, the list and the dashboard |
| Data Quality | Re-scans the database on every load; change counters since your last check; one-click duplicate resolution |
| Stock | **Sections by group** (create / delete, **drag items between sections** to change their group); issue / receive / recount with ticket and reason; reorder thresholds; purchase link per item; Recent stock movements with a 50 / 100 / 200 selector |
| Import / Export | Cutover workflow; Export by date range (stock movements, workstations created, audit log); Full exports |
| Frequent Buys | Purchasing reference by category |
| Audit log | Append-only (enforced by database triggers); filter by type, user, text, date; CSV export (admins) |
| Time | Stored in UTC, shown and exported in America/Indiana/Vincennes |

### Stock sections
* Each item's **section is its group** (Desktop, Laptop, Monitor, Phone, Accessory, plus any you add).
* **Move an item:** drag it by the ⠿ handle onto another section — the group is saved immediately.
  Or open the item's **Edit** row and pick a **Section** (works on touch screens / without drag).
* **Add a section:** type a name next to **+ Add section** (editors and admins). New sections appear at the bottom.
* **Delete a section** (admins): open **Delete section** in the section header. If it still has items,
  choose where to move them first. The last remaining section can't be deleted.
* Every move, add and delete is in the audit log. Imports create a section automatically for any new group.

### Exports
| Export | Range section | Full section | Who |
|---|---|---|---|
| Stock movements (.csv) | ✔ (movement date) | ✔ | Everyone |
| Workstations (.csv / .xlsx) | ✔ (by Created Date, active + retired) | ✔ | Everyone |
| Full workbook (.xlsx) | — | ✔ (active, or incl. retired) | Everyone |
| Audit log (.csv) | ✔ | ✔ | Admins |

## Roles (Entra app roles)

| Role | Can |
|---|---|
| Viewer | View, search, export (except audit log); click ticket and purchase links |
| Editor | All Viewer rights, plus workstations, flags, stock adjustments, purchase links, **add stock sections and move items between them**, Frequent Buys |
| Admin | All Editor rights, plus import, cutover lock/unlock, permanent deletes, **delete stock sections**, Users page, audit export, backups |

## Deploying with Portainer (Git repository stack)

1. **Stacks → Add stack → Repository**
   * Repository URL: this repo · Reference: `refs/heads/main`
   * **Compose path:** `docker-compose.portainer.yml`
   * Authentication: on, with a read-only token if the repo is private
2. **Environment variables → Advanced mode:** paste `.env.example` with your values.
3. **Deploy the stack.** The first build takes a few minutes. Check:
   * Containers → `asset-tracker` shows **healthy**
   * Logs show `SAML SSO enabled` and `Display time zone: America/Indiana/Vincennes`
   * `curl http://127.0.0.1:8081/healthz` on the host returns `ok`

### Updating
1. Commit changes to `main`.
2. Stacks → asset-tracker → **Pull and redeploy** (the compose file rebuilds from the new code every time).
3. CSS/JS links are versioned (`?v=12`), so browsers pick up changes automatically.
4. Data lives in the `asset-tracker_asset-data` volume. **Never select "Remove volumes".**

Database changes are applied automatically at startup (new tables/columns are added; existing data is untouched).

### When uploading files to GitHub
Upload the **contents** of the zip so paths match exactly, e.g. `app/templates/stock.html`, not
`stock.html` at the repo root or `app/app/...`. After redeploying, verify on the host:
```bash
docker exec asset-tracker grep -c "stock_groups" /app/app/db.py                 # > 0
docker exec asset-tracker grep -c "Add section" /app/app/templates/stock.html  # > 0
```

## Settings worth knowing

| Variable | Purpose |
|---|---|
| `FORWARDED_ALLOW_IPS` | Reverse proxy IP as the container sees it, so the audit log records the real client IP |
| `TZ` | Display time zone (default `America/Indiana/Vincennes`) |
| `TICKET_URL_TEMPLATE` | Optional. Makes plain ticket numbers clickable, e.g. `https://<swsd-url>/incidents/{ticket}` |
| `ALLOW_LOCAL_BREAKGLASS` | Break-glass local admin at `/login/local` (every use is flagged in the audit log) |

## Service Desk / API
* Deep link: `/lookup?q=GSH061000138`
* Read-only JSON with `Authorization: Bearer $API_TOKEN`: `/api/lookup?hostname=…`, `/api/workstations?q=…`, `/api/stock`

## Backup & restore
Automatic backups before every import and at cutover, plus **Import / Export → Take database backup now**.
Stored in `/data/backups` (last `BACKUP_KEEP`). Include the `asset-tracker_asset-data` volume in host backups.
To restore: stop the container, copy a backup over `inventory.db` in the volume, start it again.

## Tests
```bash
pip install -r requirements.txt
python tests/make_sample.py tests/sample.xlsx   # synthetic workbook (no real data)
python tests/test_all.py                        # end-to-end: SSO security, import, cutover, every page,
                                                # stock sections + moves, links, movement selector,
                                                # ranged/full exports, flags, Data Quality, roles, audit log
```


