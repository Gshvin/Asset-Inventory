"""Microsoft Entra ID SAML 2.0 single sign-on (SP-initiated) using python3-saml.

Security controls (in addition to python3-saml's strict validation of signature, issuer,
audience, destination/recipient, and time conditions):
  * Assertions must be signed (SHA-256; deprecated algorithms rejected).
  * InResponseTo must match an AuthnRequest this app issued in the last 10 minutes, and each
    request ID is single-use. Unsolicited (IdP-initiated) responses are rejected unless
    SAML_ALLOW_IDP_INITIATED=true.
  * Assertion IDs are cached until NotOnOrAfter to block replay.
  * URLs are built from SAML_SP_BASE_URL, never from request Host headers.
"""
import logging
import os
import time
import urllib.parse

import httpx
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.constants import OneLogin_Saml2_Constants as C
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser as MetaParser

from . import db

log = logging.getLogger("asset-tracker.saml")

CLAIM_OID = "http://schemas.microsoft.com/identity/claims/objectidentifier"
CLAIM_NAME = "http://schemas.microsoft.com/identity/claims/displayname"
CLAIM_EMAIL = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
CLAIM_UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
CLAIM_GIVEN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
CLAIM_SURNAME = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"
CLAIM_ROLE = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
CLAIM_GROUPS = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"

REQUEST_TTL = 600
_settings_cache: dict | None = None


def enabled() -> bool:
    return os.environ.get("AUTH_MODE", "local").lower() == "saml"


def base_url() -> str:
    url = os.environ.get("SAML_SP_BASE_URL", "").rstrip("/")
    if not url:
        raise RuntimeError("SAML_SP_BASE_URL is required when AUTH_MODE=saml (e.g. https://assets.gshvin.org)")
    return url


def sp_entity_id() -> str:
    return os.environ.get("SAML_SP_ENTITY_ID") or f"{base_url()}/saml/metadata"


def role_source() -> str:
    return "app" if os.environ.get("SAML_ROLE_SOURCE", "entra").lower() == "app" else "entra"


def default_role() -> str:
    r = os.environ.get("SAML_DEFAULT_ROLE", "viewer").lower()
    return r if r in ("viewer", "editor", "admin") else "viewer"


def allow_local_breakglass() -> bool:
    return os.environ.get("ALLOW_LOCAL_BREAKGLASS", "true").lower() in ("1", "true", "yes")


def _csv_env(name, default):
    return {v.strip().lower() for v in os.environ.get(name, default).split(",") if v.strip()}


def map_role(values: list[str]) -> str | None:
    """Highest matching role from Entra app-role values and/or group object IDs."""
    vals = {v.strip().lower() for v in values if v}
    if vals & _csv_env("SAML_ADMIN_VALUES", "Admin"):
        return "admin"
    if vals & _csv_env("SAML_EDITOR_VALUES", "Editor"):
        return "editor"
    if vals & _csv_env("SAML_VIEWER_VALUES", "Viewer"):
        return "viewer"
    return None


# ------------------------------------------------------------------ IdP metadata
def _metadata_cache_path():
    return os.path.join(db.DATA_DIR, "idp-metadata.xml")


def _load_idp_metadata_xml() -> str:
    path_env = os.environ.get("SAML_IDP_METADATA_FILE")
    if path_env:
        with open(path_env, encoding="utf-8") as f:
            return f.read()
    url = os.environ.get("SAML_IDP_METADATA_URL")
    if not url:
        raise RuntimeError("Set SAML_IDP_METADATA_URL (Entra 'App Federation Metadata Url') or SAML_IDP_METADATA_FILE")
    try:
        r = httpx.get(url, timeout=20)
        r.raise_for_status()
        xml = r.text
        with open(_metadata_cache_path(), "w", encoding="utf-8") as f:
            f.write(xml)
        return xml
    except Exception as e:
        if os.path.exists(_metadata_cache_path()):
            log.warning("IdP metadata fetch failed (%s); using cached copy", e)
            with open(_metadata_cache_path(), encoding="utf-8") as f:
                return f.read()
        raise


def settings(refresh: bool = False) -> dict:
    global _settings_cache
    if _settings_cache is not None and not refresh:
        return _settings_cache
    base = base_url()
    s = {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": sp_entity_id(),
            "assertionConsumerService": {"url": f"{base}/saml/acs", "binding": C.BINDING_HTTP_POST},
            "NameIDFormat": C.NAMEID_UNSPECIFIED,
            "x509cert": "",
            "privateKey": "",
        },
        "security": {
            "authnRequestsSigned": False,
            "wantAssertionsSigned": True,
            "wantMessagesSigned": False,
            "wantNameId": True,
            # Must be False for Entra: otherwise MFA/passwordless/WHfB logins are refused
            "requestedAuthnContext": False,
            "signatureAlgorithm": C.RSA_SHA256,
            "digestAlgorithm": C.SHA256,
            "rejectDeprecatedAlgorithm": True,
            "allowRepeatAttributeName": True,
        },
    }
    try:
        idp = MetaParser.parse(_load_idp_metadata_xml(), required_sso_binding=C.BINDING_HTTP_REDIRECT)
    except Exception:
        if _settings_cache is not None:
            return _settings_cache  # keep last good config
        raise
    if not (idp.get("idp", {}).get("x509cert") or idp.get("idp", {}).get("x509certMulti")):
        raise RuntimeError("IdP metadata has no signing certificate")
    _settings_cache = MetaParser.merge_settings(s, idp)
    return _settings_cache


def _request_data(path: str, get_data=None, post_data=None) -> dict:
    u = urllib.parse.urlparse(base_url())
    return {
        "https": "on" if u.scheme == "https" else "off",
        "http_host": u.hostname,
        "server_port": str(u.port or (443 if u.scheme == "https" else 80)),
        "script_name": (u.path or "") + path,
        "get_data": get_data or {},
        "post_data": post_data or {},
    }


def sp_metadata_xml() -> str:
    auth = OneLogin_Saml2_Auth(_request_data("/saml/metadata"), settings())
    sp_settings = auth.get_settings()
    xml = sp_settings.get_sp_metadata()
    errors = sp_settings.validate_metadata(xml)
    if errors:
        raise RuntimeError(f"Invalid SP metadata: {errors}")
    return xml


# ------------------------------------------------------------------ flows
def start_login(next_path: str) -> str:
    """Return the Entra redirect URL and remember the AuthnRequest ID server-side.

    The ID is stored in the DB (not the session) because the ACS POST arrives cross-site from
    login.microsoftonline.com, where a SameSite=Lax session cookie is not sent.
    """
    auth = OneLogin_Saml2_Auth(_request_data("/saml/login"), settings())
    url = auth.login(return_to=None)
    req_id = auth.get_last_request_id()
    now = time.time()
    with db.get_db() as conn:
        conn.execute("DELETE FROM saml_requests WHERE created < ?", (now - REQUEST_TTL * 6,))
        conn.execute("DELETE FROM saml_assertions WHERE expires < ?", (now,))
        conn.execute("INSERT INTO saml_requests(id, created, relay_state) VALUES(?,?,?)", (req_id, now, next_path))
    return url


class SamlError(Exception):
    def __init__(self, user_message: str, log_detail: str = ""):
        super().__init__(user_message)
        self.user_message = user_message
        self.log_detail = log_detail


def finish_login(post_data: dict) -> tuple[dict, list[str], str]:
    """Validate the SAMLResponse. Returns (identity, role_values, next_path)."""
    auth = OneLogin_Saml2_Auth(_request_data("/saml/acs", post_data=post_data), settings())
    auth.process_response()
    errors = auth.get_errors()
    if errors or not auth.is_authenticated():
        raise SamlError("Sign-in could not be verified.", f"{errors}: {auth.get_last_error_reason()}")

    now = time.time()
    in_resp = auth.get_last_response_in_response_to()
    next_path = "/"
    with db.get_db() as conn:
        if in_resp:
            cur = conn.execute("UPDATE saml_requests SET used=1 WHERE id=? AND used=0 AND created>=?",
                               (in_resp, now - REQUEST_TTL))
            if cur.rowcount != 1:
                raise SamlError("This sign-in response has expired or was already used. Please sign in again.",
                                f"unknown/used/expired InResponseTo {in_resp}")
            row = conn.execute("SELECT relay_state FROM saml_requests WHERE id=?", (in_resp,)).fetchone()
            rs = row["relay_state"] if row else "/"
            if rs and rs.startswith("/") and not rs.startswith("//"):
                next_path = rs
        elif os.environ.get("SAML_ALLOW_IDP_INITIATED", "false").lower() not in ("1", "true", "yes"):
            raise SamlError("Please start sign-in from the Asset Tracker page.", "unsolicited response rejected")

        assertion_id = auth.get_last_assertion_id()
        expires = auth.get_last_assertion_not_on_or_after() or (now + 3600)
        try:
            conn.execute("INSERT INTO saml_assertions(id, expires) VALUES(?,?)", (assertion_id, float(expires)))
        except Exception:
            raise SamlError("This sign-in response was already used.", f"replayed assertion {assertion_id}")

    attrs = auth.get_attributes()

    def first(claim):
        v = attrs.get(claim) or []
        return v[0].strip() if v and v[0] else None

    upn = (auth.get_nameid() or first(CLAIM_UPN) or "").strip().lower()
    if not upn:
        raise SamlError("Your account did not provide a username.", "empty NameID")
    name = first(CLAIM_NAME) or " ".join(filter(None, [first(CLAIM_GIVEN), first(CLAIM_SURNAME)])) or upn
    ident = {"upn": upn, "oid": first(CLAIM_OID), "name": name, "email": (first(CLAIM_EMAIL) or "").lower() or None}
    role_values = list(attrs.get(CLAIM_ROLE, [])) + list(attrs.get(CLAIM_GROUPS, []))
    return ident, role_values, next_path
