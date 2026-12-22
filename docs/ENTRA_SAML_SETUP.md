# Entra ID SAML setup: Workstation Asset Tracker

Replace `assets.gshvin.org` with your hostname if different.

## 1. Enterprise application
Entra admin center → Enterprise applications → New application → Create your own application →
**Integrate any other application you don't find in the gallery (Non-gallery)**.

## 2. SAML — Basic SAML Configuration
| Field | Value |
|---|---|
| Identifier (Entity ID) | `https://assets.gshvin.org/saml/metadata` |
| Reply URL (ACS) | `https://assets.gshvin.org/saml/acs` |
| Sign on URL | `https://assets.gshvin.org/saml/login` |

Keep default claims (Unique User Identifier = `user.userprincipalname`). Signing: *Sign SAML assertion*, SHA-256.
Copy **App Federation Metadata Url** into `SAML_IDP_METADATA_URL`.

## 3. App roles (App registrations → the same app → App roles)
| Display name | Allowed member types | Value |
|---|---|---|
| Asset Tracker Admin | Users/Groups | `Admin` |
| Asset Tracker Editor | Users/Groups | `Editor` |
| Asset Tracker Viewer | Users/Groups | `Viewer` |

Leave the built-in **User** and **msiam_access** roles alone.

## 4. Assignments
* Enterprise app → Properties → **Assignment required? = Yes**
* Users and groups → assign each person **one of the three roles** (not "User" — that sends no role and the app denies sign-in).
* Group assignment requires Entra ID P1; nested groups don't pass roles.

## 5. Troubleshooting
The app's **Audit Log (type: auth)** records every rejected or denied sign-in with the reason.
`sso_login_denied` with `"claims": []` means no app role was sent — fix the role assignment.

## Notes
* Roles refresh at every sign-in. Unchecking **Active** on the Users page blocks someone immediately.
* After rotating the Entra SAML signing certificate, restart the container (it also re-reads metadata every 12 hours).


