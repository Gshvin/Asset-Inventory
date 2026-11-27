# Workstation Asset Tracker

A containerized system of record for workstation inventory, stock, and standard-issue purchasing. It replaces
**Workstation Inventory.xlsx**: you import the sheet once, then all changes happen in the app, with Entra ID
SAML single sign-on and a full audit trail of who changed what.

Stack: Python 3.12 · FastAPI · python3-saml · SQLite (single file in a Docker volume). No external CDNs.

## Rollout

Steps 1 and 3–6 are the same whichever way you deploy. For step 2, use **Docker Compose** (2a) or **Portainer** (2b).

1. **Entra:** follow [docs/ENTRA_SAML_SETUP.md](docs/ENTRA_SAML_SETUP.md). This creates the enterprise app, the
   Admin/Editor/Viewer app roles, and the assignments.
2. **Deploy** the container behind your TLS reverse proxy, using [2a. Docker Compose](#2a-deploy-with-docker-compose)
   or [2b. Portainer](#2b-deploy-with-portainer).
3. **Initial import:** sign in as an Admin, go to **Import / Export**, and upload the sheet (Active, Stock, Frequent Buys).
4. **Clean up:** use the **Data Quality** page to resolve duplicate hostnames and tags, missing fields, and similar issues.
5. **Finalize cutover:** this takes a backup and locks spreadsheet imports, and the app becomes the system of record.
   Unlocking later requires an admin and a reason, and both are audited.
6. **Retire the sheet:** make the SharePoint file read-only or archive it. Point Service Desk to
   `https://assets.gshvin.org/lookup?q=<hostname or tag>`.

### 2a. Deploy with Docker Compose

```bash
cp .env.example .env          # fill in SECRET_KEY, SAML_*, FORWARDED_ALLOW_IPS, ADMIN_PASSWORD
docker compose up -d --build
docker compose logs -f        # look for "SAML SSO enabled"
```

### 2b. Deploy with Portainer

The repo's `docker-compose.yml` uses `build: .` and `env_file: .env`, and the Portainer **Web editor** can't use
either one. Build the image first, then deploy a stack that references it.

#### Step 1: Build the image (choose one)

**Option A: Build in Portainer (no registry needed)**
1. Repack the project as a `.tar.gz`. Portainer's image upload doesn't accept `.zip`. Run this on any machine:
   ```bash
   unzip asset-tracker-v2.zip
   tar -czf asset-tracker.tar.gz -C asset-tracker .
   ```
   The `Dockerfile` must be at the root of the archive. The `-C asset-tracker .` part handles that.
2. In Portainer, select the target **environment**, then go to **Images → Build a new image**.
3. Name the image `gsh/asset-tracker:2.0`, choose **Upload**, select `asset-tracker.tar.gz`, and keep the
   Dockerfile path as `Dockerfile`.
4. Click **Build the image**. The first build compiles `lxml` and `xmlsec` and takes a few minutes. A successful
   build log includes `saml libs ok`.

**Option B: Build and push to an internal registry**
```bash
docker build -t <registry>/gsh/asset-tracker:2.0 .
docker push <registry>/gsh/asset-tracker:2.0
```
Add the registry under **Registries** in Portainer, then use `<registry>/gsh/asset-tracker:2.0` as the image name
in the stack below.

**Option C: Git repository stack**
Push the project to an internal Git repo, such as Azure DevOps. Then go to **Stacks → Add stack → Repository**,
point it at the repo, and set the compose path to `docker-compose.yml`. Portainer builds from the `Dockerfile`, and
**Pull and redeploy** picks up later changes. In the stack editor, change `env_file: .env` to `env_file: stack.env`
and enter the variables as described in Step 2.

#### Step 2: Create the stack
1. Go to **Stacks → Add stack**, name it `asset-tracker`, and choose **Web editor**.
2. Paste this:
   ```yaml
   services:
     asset-tracker:
       image: gsh/asset-tracker:2.0     # or <registry>/gsh/asset-tracker:2.0
       container_name: asset-tracker
       restart: unless-stopped
       env_file: stack.env              # Portainer writes the "Environment variables" section to this file
       ports:
         - "8080:8080"                  # use "127.0.0.1:8080:8080" if the reverse proxy is on this host
       volumes:
         - asset-data:/data
       read_only: true
       tmpfs:
         - /tmp
       security_opt:
         - no-new-privileges:true
       cap_drop:
         - ALL

   volumes:
     asset-data:
   ```
3. Under **Environment variables**, click **Advanced mode** and paste the contents of `.env.example` with your
   values filled in. At a minimum, set these:
   `SECRET_KEY`, `COOKIE_SECURE=true`, `FORWARDED_ALLOW_IPS`, `AUTH_MODE=saml`, `SAML_SP_BASE_URL`,
   `SAML_IDP_METADATA_URL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`.
4. Click **Deploy the stack**.

#### Step 3: Verify
- In **Containers**, `asset-tracker` should change to **healthy** within about 30 seconds. The image has a
  built-in healthcheck on `/healthz`.
- Open the container's **Logs** and confirm you see `SAML SSO enabled. SP entity ID: …`. If SAML is misconfigured,
  this log shows the error.
- Browse to `https://assets.gshvin.org/saml/metadata`. You should see the SP metadata XML that Entra uses.

#### Updating the app in Portainer
1. Build the new image with a new tag, such as `gsh/asset-tracker:2.1`, using Option A or B above.
2. Under **Stacks → asset-tracker → Editor**, change the `image:` tag and click **Update the stack**.
   For Option C, use **Pull and redeploy** instead.
3. Your data is kept in the `asset-data` volume. Don't select **Remove volumes** when updating or deleting the
   stack, or the inventory and audit log will be deleted.
4. Before upgrading, take a backup from **Import / Export → Take database backup now**.

#### Portainer-specific notes
- **Secrets visibility:** Stack environment variables, including `SECRET_KEY` and `ADMIN_PASSWORD`, are visible
  to anyone with access to the stack in that Portainer environment. Restrict access to IS admins using Portainer
  teams and roles, or rotate the break-glass password from the app's Users page after the first start.
- **Real client IPs in the audit log:** Set `FORWARDED_ALLOW_IPS` to the reverse proxy's IP *as the container sees it*.
  - Proxy on the Docker host: usually the bridge gateway, for example `172.17.0.1`. Check it under
    **Networks → bridge → Gateway**.
  - Proxy running as another container: put both containers on the same user-defined network and use the proxy
    container's IP on that network, or the network's subnet.
  - If this is wrong, every audit entry records the proxy's IP instead of the user's.
- **Standalone Docker only:** Deploy to a standalone Docker environment, not Docker Swarm. The app uses SQLite and
  must run as a **single container**. Don't scale it to multiple replicas.
- **Read-only container:** The stack mounts the container filesystem read-only, and only `/data` and `/tmp` are
  writable. If you edit the stack, keep the `asset-data` volume mounted at `/data`.
- **Backups:** Include the `asset-data` volume's host path in your Veeam or host backups. To find the path, go to
  **Volumes → asset-tracker_asset-data → Mount path**.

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
Terminate TLS at the proxy and forward to the container on port 8080 with `X-Forwarded-For` and
`X-Forwarded-Proto`. Set `FORWARDED_ALLOW_IPS` to the proxy's IP as the container sees it; otherwise the audit log
records the proxy's IP instead of the user's. NGINX example:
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
`asset-data` volume in your Veeam or host backups.

To restore:
* **Docker Compose:** stop the container, copy a backup over `/data/inventory.db`, and start it again.
* **Portainer:** stop the `asset-tracker` container. Copy the backup file over `inventory.db` in the volume's
  mount path on the host (**Volumes → asset-tracker_asset-data**), then start the container.

## Tests
```bash
pip install -r requirements.txt
python tests/make_sample.py tests/sample.xlsx   # synthetic workbook (no real data)
python tests/smoke.py                           # end-to-end, local auth
python tests/test_saml.py                       # SAML vs. a simulated Entra IdP: valid, tampered, replayed,
                                                # wrong audience/issuer, expired, unsolicited, no-role, break-glass
```
