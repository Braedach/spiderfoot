# -*- coding: utf-8 -*-
"""
SAML 2.0 sign-in: SpiderFoot as a service provider (under development).

python3-saml builds the requests and verifies the signature, the schema, the issuer and the dates of an answer. This
module holds what SpiderFoot asks on top of that, and nothing here depends on the web request: the address an answer must
be meant for comes from the provider's saved settings, never from a request header.

An answer is accepted only when all of this is true:

* it answers one sign-in that this server started (no provider-initiated sign-in);
* its one assertion is signed with SHA-2 by a certificate saved for the provider;
* the assertion names this SpiderFoot as audience and recipient, and has not expired.

The flow, the one-time storage and the cookie are in ``saml_routes.py``; the account is chosen in ``service.py``.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree

from spiderfoot.auth.models import SSOProvider
from spiderfoot.auth.rbac import Role, parse_role

ROUTES = "/api/v1/auth/sso/saml"
MAX_RESPONSE_BYTES = 256 * 1024
CLOCK_DRIFT_SECONDS = 120

_NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
_XENC = "http://www.w3.org/2001/04/xmlenc#"
_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
_NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
_NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

_CANONICAL = frozenset({
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
})
_TRANSFORMS = _CANONICAL | {"http://www.w3.org/2000/09/xmldsig#enveloped-signature"}
_SIGNATURES = frozenset(f"http://www.w3.org/2001/04/xmldsig-more#{kind}-sha{size}"
                        for kind in ("rsa", "ecdsa") for size in (256, 384, 512))
_DIGESTS = frozenset({
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
})
_KEY_INFO = frozenset({"X509Data", "KeyName", "KeyValue"})

# What the attribute is called at Entra, Google Workspace (chosen by the administrator), Authentik and Keycloak
_CLAIMS = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"
_EMAIL_NAMES = ("email", "mail", _CLAIMS + "emailaddress", "urn:oid:0.9.2342.19200300.100.1.3",
                "urn:oid:1.2.840.113549.1.9.1")
_NAME_NAMES = ("displayName", "http://schemas.microsoft.com/identity/claims/displayname",
               "urn:oid:2.16.840.1.113730.3.1.241", "name", _CLAIMS + "name")
_GROUP_NAMES = ("groups", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                "http://schemas.xmlsoap.org/claims/Group", "memberOf")


class SamlError(ValueError):
    """An answer or a setting that cannot be used. The text is for the log and for administrators, not for the user."""


@dataclass
class SamlIdentity:
    """Who the provider says has signed in, taken from the signed assertion."""
    subject: str
    email: str = ""
    name: str = ""
    groups: list[str] = field(default_factory=list)
    assertion_id: str = ""
    expires_at: float = 0.0


# ---------- Settings ----------

def service_urls(public_url: str, provider_id: str) -> dict[str, str]:
    """The entity ID and the answer address (ACS URL) of this SpiderFoot, from the address people open it at."""
    parts = urlsplit(public_url.strip())
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.path.strip("/") \
            or parts.query or parts.fragment:
        raise SamlError("The SpiderFoot address must look like https://spiderfoot.example.com")
    base = f"{parts.scheme}://{parts.netloc.lower()}"
    return {
        "sp_entity_id": f"{base}{ROUTES}/metadata/{provider_id}",
        "sp_acs_url": f"{base}{ROUTES}/acs/{provider_id}",
    }


def certificates(text: str) -> list[str]:
    """The provider's signing certificates as single-line base64. Takes PEM (several when it is changing keys) or bare base64."""
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text or "", re.S) or [text or ""]
    found = []
    for block in blocks:
        try:
            cert = x509.load_der_x509_certificate(base64.b64decode("".join(block.split()), validate=True))
            key = cert.public_key()
        except (ValueError, binascii.Error) as e:
            raise SamlError("The provider's certificate cannot be read: paste the X.509 signing certificate (PEM)") from e
        if not (isinstance(key, ec.EllipticCurvePublicKey) or (isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048)):
            raise SamlError("The provider's certificate must have an RSA key of 2048 bits or more, or an EC key")
        found.append(base64.b64encode(cert.public_bytes(Encoding.DER)).decode())
    return found


def attribute_mapping(provider: SSOProvider) -> dict[str, Any]:
    try:
        mapping = json.loads(provider.attribute_mapping or "{}")
    except ValueError as e:
        raise SamlError("The attribute mapping is not valid JSON") from e
    if not isinstance(mapping, dict) or not isinstance(mapping.get("group_role_map", {}), dict):
        raise SamlError("The attribute mapping must be a JSON object")
    return mapping


def check_provider(provider: SSOProvider) -> None:
    """Refuse settings that could not work or that would make every new user an administrator."""
    if not provider.idp_entity_id.strip():
        raise SamlError("Enter the provider's entity ID (issuer)")
    sso = urlsplit(provider.idp_sso_url.strip())
    if sso.scheme not in ("https", "http") or not sso.hostname:
        raise SamlError("The provider's sign-in URL must be a full web address")
    if not provider.sp_acs_url or not provider.sp_entity_id:
        raise SamlError("Enter the address people open SpiderFoot at")
    certificates(provider.idp_certificate)
    if parse_role(provider.default_role).level >= Role.ADMIN.level:
        raise SamlError("The default role cannot be administrator: name an administrator group instead")
    for role in attribute_mapping(provider).get("group_role_map", {}).values():
        parse_role(str(role))


def _library_settings(provider: SSOProvider) -> dict[str, Any]:
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": provider.sp_entity_id,
            "assertionConsumerService": {
                "url": provider.sp_acs_url,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        },
        "idp": {
            "entityId": provider.idp_entity_id.strip(),
            "singleSignOnService": {
                "url": provider.idp_sso_url.strip(),
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "x509certMulti": {"signing": certificates(provider.idp_certificate)},
        },
        "security": {
            "wantAssertionsSigned": True,
            "wantNameId": True,
            "wantAttributeStatement": False,      # a name ID alone is enough to sign in
            "allowRepeatAttributeName": True,     # Keycloak repeats the attribute once per group
            "rejectDeprecatedAlgorithm": True,
            "requestedAuthnContext": False,       # the provider decides how it checks the person
            "allowSingleLabelDomains": True,      # http://keycloak:8080 on a home network
        },
    }


def _library_auth(provider: SSOProvider, post: dict[str, str] | None = None):
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    acs = urlsplit(provider.sp_acs_url)
    request = {
        "https": "on" if acs.scheme == "https" else "off",
        "http_host": acs.netloc,
        "script_name": acs.path,
        "get_data": {},
        "post_data": post or {},
    }
    return OneLogin_Saml2_Auth(request, _library_settings(provider))


def login_url(provider: SSOProvider, relay_state: str) -> tuple[str, str]:
    """Where to send the browser to sign in, and the ID of the request that the answer must name."""
    auth = _library_auth(provider)
    return auth.login(return_to=relay_state), auth.get_last_request_id()


def metadata(provider: SSOProvider) -> bytes:
    """This SpiderFoot's description, for a provider that can import it."""
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    settings = OneLogin_Saml2_Settings(_library_settings(provider), sp_validation_only=True)
    xml = settings.get_sp_metadata()
    return xml if isinstance(xml, bytes) else xml.encode()


# ---------- Answers ----------

def _tag(prefix: str, name: str) -> str:
    return f"{{{_NS[prefix]}}}{name}"


def _check_signature(signature) -> None:
    signed = signature.getparent()
    if signed.tag not in (_tag("samlp", "Response"), _tag("saml", "Assertion")):
        raise SamlError("A signature is in an unexpected place")
    info = signature.find("ds:SignedInfo", _NS)
    references = signature.findall(".//ds:Reference", _NS)
    if info is None or len(references) != 1 or references[0].getparent() is not info:
        raise SamlError("A signature must cover exactly one element")
    if not signed.get("ID") or references[0].get("URI") != "#" + signed.get("ID"):
        raise SamlError("A signature does not cover the element it is in")
    if signature.find(".//ds:Object", _NS) is not None:
        raise SamlError("A signature carries an embedded object")
    for path, allowed in ((".//ds:CanonicalizationMethod", _CANONICAL), (".//ds:Transform", _TRANSFORMS),
                          (".//ds:SignatureMethod", _SIGNATURES), (".//ds:DigestMethod", _DIGESTS)):
        for node in signature.iterfind(path, _NS):
            if node.get("Algorithm") not in allowed:
                raise SamlError(f"A signature uses an algorithm that is not accepted: {node.get('Algorithm')}")
    for node in signature.iterfind("ds:KeyInfo/*", _NS):
        name = etree.QName(node)
        if name.namespace != _NS["ds"] or name.localname not in _KEY_INFO:
            raise SamlError(f"A signature names its key in a way that is not accepted: {name.localname}")


def _check_shape(encoded: str) -> None:
    """Accept only a plain answer, before the signature is worked out: nothing in it may make the parser or the signature
    library fetch, expand or transform anything, and there is one possible reading of what was signed."""
    if len(encoded) > MAX_RESPONSE_BYTES * 4 // 3 + 4:
        raise SamlError("The answer is too large")
    try:
        raw = base64.b64decode("".join(encoded.split()), validate=True)
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            raise SamlError("The answer contains a document type")
        root = etree.fromstring(raw, etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                                                     dtd_validation=False, huge_tree=False))
    except (binascii.Error, etree.XMLSyntaxError) as e:
        raise SamlError("The answer is not readable XML") from e
    if root.getroottree().docinfo.doctype:
        raise SamlError("The answer contains a document type")
    if root.tag != _tag("samlp", "Response"):
        raise SamlError("This is not a SAML response")

    ids: set[str] = set()
    for node in root.iter():
        if not isinstance(node.tag, str):
            raise SamlError("The answer contains a comment or a processing instruction")
        if etree.QName(node).namespace == _XENC or node.tag in (_tag("saml", "EncryptedAssertion"), _tag("saml", "EncryptedID")):
            raise SamlError("The assertion is encrypted: turn assertion encryption off at the provider")
        if node.get("ID"):
            if node.get("ID") in ids:
                raise SamlError("Two elements have the same ID")
            ids.add(node.get("ID"))
    for signature in root.iter(_tag("ds", "Signature")):
        _check_signature(signature)
    assertions = list(root.iter(_tag("saml", "Assertion")))
    if len(assertions) > 1 or any(a.getparent() is not root for a in assertions):
        raise SamlError("The answer must contain one assertion")


def _time(text: str | None) -> float:
    from onelogin.saml2.utils import OneLogin_Saml2_Utils
    return float(OneLogin_Saml2_Utils.parse_SAML_to_time(text)) if text else 0.0


def _confirmed_until(assertion, provider: SSOProvider, request_id: str) -> float:
    """The library accepts an assertion that leaves these out. They tie it to this server and to one sign-in, so ask for them."""
    audiences = [a.text for a in assertion.iterfind("saml:Conditions/saml:AudienceRestriction/saml:Audience", _NS)]
    if provider.sp_entity_id not in audiences:
        raise SamlError("The assertion is meant for another service (audience)")
    reason = "The assertion does not confirm its subject"
    for confirmation in assertion.iterfind("saml:Subject/saml:SubjectConfirmation", _NS):
        data = confirmation.find("saml:SubjectConfirmationData", _NS)
        if confirmation.get("Method") != _BEARER or data is None:
            continue
        until = _time(data.get("NotOnOrAfter"))
        if data.get("Recipient") != provider.sp_acs_url:
            reason = "The assertion is meant for another address (recipient)"
        elif data.get("InResponseTo") != request_id:
            reason = "The assertion answers another sign-in"
        elif until + CLOCK_DRIFT_SECONDS <= time.time():
            reason = "The assertion has expired"
        else:
            return until + CLOCK_DRIFT_SECONDS
    raise SamlError(reason)


def _first(attributes: dict[str, list], names: tuple[str, ...]) -> str:
    for name in names:
        for value in attributes.get(name) or []:
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def read_response(provider: SSOProvider, encoded: str, request_id: str) -> SamlIdentity:
    """Verify a provider's answer to ``request_id`` and return who signed in. Raises SamlError for anything else."""
    if not request_id:
        raise SamlError("The answer belongs to no sign-in")
    _check_shape(encoded)
    try:
        auth = _library_auth(provider, {"SAMLResponse": encoded})
        auth.process_response(request_id=request_id)
        if auth.get_errors() or not auth.is_authenticated():
            raise SamlError(auth.get_last_error_reason() or "The answer was refused")
        document = etree.fromstring(auth.get_last_response_xml().encode(),
                                    etree.XMLParser(resolve_entities=False, no_network=True))
        assertion = document.find("saml:Assertion", _NS)
        until = _confirmed_until(assertion, provider, request_id)
        subject, subject_format = (auth.get_nameid() or "").strip(), auth.get_nameid_format() or ""
        attributes = auth.get_attributes()
    except SamlError:
        raise
    except Exception as e:      # the library has many exception types, and a malformed answer can raise others
        raise SamlError(f"The answer could not be checked: {e}") from e

    if document.get("Destination") not in (None, provider.sp_acs_url):
        raise SamlError("The answer was sent to another address (destination)")
    if not subject or len(subject) > 255:
        raise SamlError("The provider sent no usable user id (NameID)")
    if subject_format == _NAMEID_TRANSIENT:
        raise SamlError("The provider sends a new user id every time: set its NameID format to persistent or email")

    mapping = attribute_mapping(provider)
    email = _first(attributes, (mapping["email"],) if mapping.get("email") else _EMAIL_NAMES)
    if not email and (subject_format == _NAMEID_EMAIL or "@" in subject):
        email = subject
    names = (provider.group_attribute,) if provider.group_attribute not in ("", "groups") else _GROUP_NAMES
    groups = [str(g).strip() for name in names for g in attributes.get(name) or [] if g]
    return SamlIdentity(
        subject=subject,
        email=email[:255],
        name=_first(attributes, (mapping["name"],) if mapping.get("name") else _NAME_NAMES)[:255],
        groups=groups,
        assertion_id=assertion.get("ID"),
        expires_at=until,
    )


# ---------- Role ----------

def _same_group(a: str, b: str) -> bool:
    return a.strip().lstrip("/").casefold() == b.strip().lstrip("/").casefold()


def role_for(provider: SSOProvider, groups: list[str]) -> tuple[str, bool]:
    """The role for these groups, and whether the provider decides it at every sign-in (it does once a group is named here).

    Group names must match exactly (not by part of the name); only a named group can make an administrator.
    """
    default = provider.default_role
    if parse_role(default).level >= Role.ADMIN.level:
        default = Role.VIEWER.value
    admin_groups = [g for g in provider.admin_group.split(",") if g.strip()]
    group_roles = attribute_mapping(provider).get("group_role_map", {})
    if any(_same_group(g, a) for g in groups for a in admin_groups):
        return Role.ADMIN.value, True
    matched = [parse_role(str(role)) for name, role in group_roles.items() if any(_same_group(g, name) for g in groups)]
    best = max(matched, key=lambda r: r.level).value if matched else default
    return best, bool(admin_groups or group_roles)
