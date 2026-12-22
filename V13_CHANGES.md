# Asset Tracker v13 — duplicate check on Add workstation

This is the **complete v13 project** (all files). Compared with v12, only the files below changed or were added; every other file is identical to v12.

| File | Change |
|---|---|
| app/main.py | Replaced: new `GET /workstations/check-duplicates` (editors and admins only); Add workstation requires the confirmation tick when Replaces hostname is filled; saves despite a duplicate are audited (`saved_with_duplicates`); warning shown if Replaces hostname matches no active record |
| app/duplicates.py | **New**: matching rules |
| app/templates/workstation_form.html | Replaced: warning panel, Replaces helper, confirmation tick, history entry for duplicate saves |
| app/static/dupcheck.js | **New**: live check (debounced, CSP-safe) |
| app/static/dupcheck.css | **New**: panel styles |
| tests/test_duplicates.py | **New**: 28 checks, runs without SAML (`python tests/test_duplicates.py`) |

## Behavior
* Typing a Hostname or Tag Number checks the database after about 0.35 s.
* **Active hostname match:** the panel shows the record (link opens in a new tab), and **Replaces hostname is filled in** with the note "Duplicate found…". Choose **Not a replacement** to clear it.
* **Tag-only match on an active record:** the panel says **Duplicated tag** and offers **Use as replacement**. Nothing is filled in automatically.
* **Retired matches:** listed with a **Retired** badge and never used to fill Replaces hostname.
* Tags must match exactly (`001234` ≠ `1234`). Hostname matching ignores spaces and case.
* When Replaces hostname has a value, a **required confirmation tick** appears. The server also rejects the save without it and keeps everything you typed.
* Only values the script filled in are cleared automatically; values you typed or picked are left alone.
* The edit form, Viewer role, and all other pages are unchanged.

## Verify after redeploy
docker exec asset-tracker grep -c "check-duplicates" /app/app/main.py   # > 0
docker exec asset-tracker ls /app/app/static/dupcheck.js

