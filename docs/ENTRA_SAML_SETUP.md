# Entra ID SAML setup: Workstation Asset Tracker

Replace `assets.gshvin.org` with the DNS name you publish the app on.

## 1. Create the enterprise application
1. **Entra admin center → Enterprise applications → New application → Create your own application.**
2. Name it `Workstation Asset Tracker` and choose **Integrate any other application you don't find in the gallery (Non-gallery)**.

## 2. Configure SAML
**Single sign-on → SAML → Basic SAML Configuration**

| Field | Value |
|---|---|
| Identifier (Entity ID) | `https://assets.gshvin.org/saml/metadata` |
| Reply URL (ACS) | `https://assets.gshvin.org/saml/acs` |
| Sign on URL | `https://assets.gshvin.org/saml/login` |
| Relay State / Logout URL | leave blank |

You can instead **Upload metadata file** from `https://assets.gshvin.org/saml/metadata` once the container is running.

**Attributes & Claims:** keep the defaults (Unique User Identifier = `user.userprincipalname`).
The app also reads the object ID, display name, and email claims that Entra adds automatically. Users are matched
by **object ID**, so a UPN or name change doesn't create a second account and doesn't split audit history.

**SAML Certificates:** keep **Sign SAML assertion** with **SHA-256**, which are the defaults. Copy the
**App Federation Metadata Url** into `SAML_IDP_METADATA_URL`.

## 3. Create the app roles (they drive permissions)
**App registrations → All applications → Workstation Asset Tracker → App roles → Create app role.** Create three roles:

| Display name | Allowed member types | Value | Description |
|---|---|---|---|
| Asset Tracker Admin | Users/Groups | `Admin` | Users, cutover/imports, deletes, audit export |
| Asset Tracker Editor | Users/Groups | `Editor` | Add/edit/retire workstations, adjust stock |
| Asset Tracker Viewer | Users/Groups | `Viewer` | Read, search, and export inventory |

The **Value** column must match `SAML_ADMIN_VALUES`, `SAML_EDITOR_VALUES`, and `SAML_VIEWER_VALUES` in `.env`.

## 4. Assign people and lock it down
1. **Enterprise app → Properties → Assignment required? = Yes**, so only assigned users can get a token.
2. **Users and groups → Add user/group.** Pick a user or group and assign one role. Suggested mapping:
   * Desktop Support / Infrastructure Services → **Editor**
   * Service Desk → **Viewer**, or Editor if they'll update locations
   * IS managers → **Admin**
   (Assigning groups requires Entra ID P1. If someone is assigned more than one role, they get the highest.)
3. Recommended: add a **Conditional Access** policy for this app that requires MFA and/or a compliant or
   hybrid-joined device.

## 5. Configure the container
In `.env`, set `AUTH_MODE=saml`, `SAML_SP_BASE_URL=https://assets.gshvin.org`, `SAML_IDP_METADATA_URL=…`,
`COOKIE_SECURE=true`, and `FORWARDED_ALLOW_IPS=<reverse-proxy IP>`. Then run `docker compose up -d --build`.
Check the log for `SAML SSO enabled`.

## Behavior to know
* **Roles refresh at every sign-in** from Entra. Removing someone's assignment blocks their next sign-in.
  To cut off access immediately, uncheck **Active** on the app's Users page as well; that takes effect on their next request.
* **Sessions** last `SESSION_HOURS` (default 8). Signing out of the app does not sign the user out of Microsoft 365.
* **Signing-certificate rollover:** the app re-reads the metadata URL every 12 hours and on restart. When you rotate
  the Entra SAML certificate, restart the container right after activating the new one, or wait up to 12 hours.
* **Break-glass:** a local admin (`ADMIN_USERNAME` / `ADMIN_PASSWORD`) can sign in at `/login/local` if Entra is
  unavailable. Every use is flagged in the audit log. Keep the password in your vault, or set
  `ALLOW_LOCAL_BREAKGLASS=false` to disable it.
* **Rejected or denied sign-ins** (bad signature, replay, no role assigned, etc.) are written to the audit log as
  `sso_login_rejected` or `sso_login_denied`.
