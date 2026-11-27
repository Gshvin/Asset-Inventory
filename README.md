# Workstation Asset Tracker

A containerized system of record for workstation inventory, stock, and standard-issue purchasing. It replaces
**Workstation Inventory.xlsx**: you import the sheet once, then all changes happen in the app, with Entra ID
SAML single sign-on and a full audit trail of who changed what.

Stack: Python 3.12 · FastAPI · python3-saml · SQLite (single file in a Docker volume). No external CDNs.

## Rollout
1. **Entra:** follow [docs/ENTRA_SAML_SETUP.md](docs/ENTRA_SAML_SETUP.md). This creates the enterprise app, the
   Admin/Editor/Viewer app roles, and the assignments.
2. **Deploy:** `cp .env.example .env`, fill it in, then run `docker compose up -d --build` behind your TLS reverse proxy.
3. **Initial import:** sign in as an Admin, go to **Import / Export**, and upload the sheet (Active, Stock, Frequent Buys).
4. **Clean up:** use the **Data Quality** page to resolve duplicate hostnames and tags, missing fields, and similar issues.
5. **Finalize cutover:** this takes a backup and locks spreadsheet imports, and the app becomes the system of record.
   Unlocking later requires an admin and a reason, and both are audited.
6. **Retire the sheet:** make the SharePoint file read-only or archive it. Point Service Desk to
   `https://assets.gshvin.org/lookup?q=<hostname or tag>`.

## Audit trail
* Every change is recorded: workstation create, update (with field-by-field before and after), retire,
  reactivate, and delete (with a full copy of the record); stock issue, receive, and recount (with ticket number
  and reason); Frequent Buys edits; imports; exports; user and role changes; cutover lock and unlock; backups;
  and every sign-in, sign-out, failed or denied sign-in, and break-glass use.
* Each event stores the **timestamp, Entra UPN, display name, client IP, user agent**, and details.
* The log is **append-only**: database triggers block UPDATE and DELETE on the audit table, and the app has no
  way to edit it.
* **Audit Log** page: filter by type, user, text (hostname, tag, ticket, record #), and date range.
  Admins can export the filtered view to CSV. Each workstation page shows its own change history.

## Roles
| Role | Can |
|---|---|
| Viewer | View, search, and export inventory and stock |
| Editor | All Viewer rights, plus add, edit, and retire workstations, resolve duplicates, adjust stock, and edit Frequent Buys |
| Admin | All Editor rights, plus import, cutover lock/unlock, permanent deletes, the Users page, audit export, and backups |

Roles come from Entra app-role assignments by default (`SAML_ROLE_SOURCE=entra`). Set `SAML_ROLE_SOURCE=app` to
manage roles on the Users page instead.

## Reverse proxy
Terminate TLS at the proxy and forward to `127.0.0.1:8080` with `X-Forwarded-For` and `X-Forwarded-Proto`. Set
`FORWARDED_ALLOW_IPS` to the proxy's IP as the container sees it; otherwise the audit log records the proxy's IP
instead of the user's. NGINX example:
```nginx
location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto https;
  client_max_body_size 25m;
}
```

## Service Desk / API
* Deep link: `/lookup?q=GSH061000138`
* Read-only JSON with `Authorization: Bearer $API_TOKEN`: `/api/lookup?hostname=…` or `?tag=…`, `/api/workstations?q=…`, `/api/stock`

## Backup & restore
The database is backed up automatically before every import and at cutover. You can also take a manual backup
from Import / Export. Backups are stored in `/data/backups` (the last `BACKUP_KEEP` are kept). Include the
`asset-data` volume in your Veeam or host backups. To restore: stop the container, copy a backup over
`/data/inventory.db`, and start it again.

## Tests
```bash
pip install -r requirements.txt
python tests/make_sample.py tests/sample.xlsx   # synthetic workbook (no real data)
python tests/smoke.py                           # end-to-end, local auth
python tests/test_saml.py                       # SAML vs. a simulated Entra IdP: valid, tampered, replayed,
                                                # wrong audience/issuer, expired, unsolicited, no-role, break-glass
```
