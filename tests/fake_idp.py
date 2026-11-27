"""A minimal fake Entra ID IdP for tests: self-signed cert, metadata, and signed SAML Responses."""
import base64, datetime as dt, os, uuid
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from onelogin.saml2.utils import OneLogin_Saml2_Utils as U
from onelogin.saml2.constants import OneLogin_Saml2_Constants as C

TENANT = "11111111-2222-3333-4444-555555555555"
ISSUER = f"https://sts.windows.net/{TENANT}/"
SSO_URL = f"https://login.microsoftonline.com/{TENANT}/saml2"


def make_keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Microsoft Azure Federated SSO Certificate")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365)).sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return key_pem, cert_pem


def metadata(cert_pem):
    b64 = "".join(l for l in cert_pem.splitlines() if "CERTIFICATE" not in l)
    return f"""<?xml version="1.0" encoding="utf-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{ISSUER}">
 <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{b64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
  <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SSO_URL}"/>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SSO_URL}"/>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{SSO_URL}"/>
 </IDPSSODescriptor>
</EntityDescriptor>"""


def ts(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def response(key_pem, cert_pem, *, acs, audience, in_response_to=None, upn="jdoe@gshvin.org",
             name="Jane Doe", oid=None, roles=("Editor",), groups=(), not_after_min=5, issuer=ISSUER, tamper=None):
    now = dt.datetime.now(dt.timezone.utc)
    aid, rid = "_" + uuid.uuid4().hex, "_" + uuid.uuid4().hex
    oid = oid or str(uuid.uuid5(uuid.NAMESPACE_DNS, upn))
    irt = f' InResponseTo="{in_response_to}"' if in_response_to else ""

    def attr(n, vals):
        return f'<Attribute Name="{n}">' + "".join(f"<AttributeValue>{v}</AttributeValue>" for v in vals) + "</Attribute>"

    attrs = (attr("http://schemas.microsoft.com/identity/claims/tenantid", [TENANT])
             + attr("http://schemas.microsoft.com/identity/claims/objectidentifier", [oid])
             + attr("http://schemas.microsoft.com/identity/claims/displayname", [name])
             + attr("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", [upn])
             + attr("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", [upn])
             + (attr("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", roles) if roles else "")
             + (attr("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", groups) if groups else ""))
    assertion = f"""<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" IssueInstant="{ts(now)}" Version="2.0"><Issuer>{issuer}</Issuer><Subject><NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{upn}</NameID><SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><SubjectConfirmationData{irt} NotOnOrAfter="{ts(now + dt.timedelta(minutes=not_after_min))}" Recipient="{acs}"/></SubjectConfirmation></Subject><Conditions NotBefore="{ts(now - dt.timedelta(minutes=5))}" NotOnOrAfter="{ts(now + dt.timedelta(minutes=not_after_min))}"><AudienceRestriction><Audience>{audience}</Audience></AudienceRestriction></Conditions><AttributeStatement>{attrs}</AttributeStatement><AuthnStatement AuthnInstant="{ts(now)}" SessionIndex="{aid}"><AuthnContext><AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</AuthnContextClassRef></AuthnContext></AuthnStatement></Assertion>"""
    signed = U.add_sign(assertion, key_pem, cert_pem, sign_algorithm=C.RSA_SHA256, digest_algorithm=C.SHA256)
    signed = signed.decode() if isinstance(signed, bytes) else signed
    signed = signed.replace('<?xml version="1.0"?>', "").strip()
    if tamper:
        signed = signed.replace(*tamper)
    resp = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="{rid}" Version="2.0" IssueInstant="{ts(now)}" Destination="{acs}"{irt}><Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed}</samlp:Response>"""
    return base64.b64encode(resp.encode()).decode()
