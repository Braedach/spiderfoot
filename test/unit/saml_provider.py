"""A small SAML identity provider for the tests: it signs what it is told to, right or wrong."""
from __future__ import annotations

import base64
import datetime
import time
import uuid
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ENTITY = "https://idp.example.invalid/saml"
SSO_URL = "https://idp.example.invalid/saml/sso"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"


def key_and_cert(name: str = "provider", bits: int = 2048) -> tuple[str, str]:
    return _key_and_cert(name, bits)


@lru_cache(maxsize=None)
def _key_and_cert(name: str, bits: int) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode(),
            cert.public_bytes(serialization.Encoding.PEM).decode())


def stamp(offset: float) -> str:
    return datetime.datetime.fromtimestamp(time.time() + offset, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign(xml: str, signer: str = "provider", algorithm: str = RSA_SHA256, digest: str = SHA256) -> str:
    from onelogin.saml2.utils import OneLogin_Saml2_Utils
    signed = OneLogin_Saml2_Utils.add_sign(xml, *key_and_cert(signer), sign_algorithm=algorithm, digest_algorithm=digest)
    return signed.decode() if isinstance(signed, bytes) else signed


def assertion_xml(provider, request_id, subject="user-1", attributes=None, name_format=PERSISTENT, issuer=ENTITY,
                  audience=None, recipient=None, in_response_to=None, seconds=300, assertion_id=None,
                  omit=()) -> str:
    """``omit``: parts to leave out, of audience, recipient, in_response_to, expiry."""
    data = {"Recipient": ("recipient", recipient or provider.sp_acs_url),
            "InResponseTo": ("in_response_to", in_response_to or request_id),
            "NotOnOrAfter": ("expiry", stamp(seconds))}
    confirm = " ".join(f'{k}="{v}"' for k, (part, v) in data.items() if part not in omit)
    values = "".join(
        f'<saml:Attribute Name="{name}">' + "".join(f"<saml:AttributeValue>{v}</saml:AttributeValue>" for v in vs)
        + "</saml:Attribute>" for name, vs in (attributes or {}).items())
    restriction = "" if "audience" in omit else (
        f"<saml:AudienceRestriction><saml:Audience>{audience or provider.sp_entity_id}</saml:Audience></saml:AudienceRestriction>")
    return (
        f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id or "_a" + uuid.uuid4().hex}" '
        f'Version="2.0" IssueInstant="{stamp(-1)}"><saml:Issuer>{issuer}</saml:Issuer>'
        f'<saml:Subject><saml:NameID Format="{name_format}">{subject}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData {confirm}/>'
        f'</saml:SubjectConfirmation></saml:Subject>'
        f'<saml:Conditions NotBefore="{stamp(min(seconds, 0) - 60)}" NotOnOrAfter="{stamp(seconds)}">{restriction}</saml:Conditions>'
        f'<saml:AuthnStatement AuthnInstant="{stamp(-1)}"><saml:AuthnContext><saml:AuthnContextClassRef>'
        f'urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
        + (f"<saml:AttributeStatement>{values}</saml:AttributeStatement>" if values else "") + "</saml:Assertion>")


def response_xml(provider, request_id, assertion, destination=None, issuer=ENTITY, response_id=None, status="Success") -> str:
    return (
        f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        f'ID="{response_id or "_r" + uuid.uuid4().hex}" Version="2.0" IssueInstant="{stamp(-1)}" '
        f'Destination="{destination or provider.sp_acs_url}" InResponseTo="{request_id}"><saml:Issuer>{issuer}</saml:Issuer>'
        f'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:{status}"/></samlp:Status>'
        f'{assertion}</samlp:Response>')


def encode(xml: str) -> str:
    return base64.b64encode(xml.encode()).decode()


def answer(provider, request_id, signer="provider", **kwargs) -> str:
    """A good answer, or one with a single thing wrong."""
    return encode(response_xml(provider, request_id, sign(assertion_xml(provider, request_id, **kwargs), signer)))
