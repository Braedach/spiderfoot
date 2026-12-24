"""SAML sign-in: which answers are believed, and what an answer can give. No network and no database."""
from __future__ import annotations

import base64
import copy
import dataclasses
import json
import re
import time
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest
from lxml import etree

from spiderfoot.auth import saml
from spiderfoot.auth.models import SSOProvider
from test.unit import saml_provider as idp

REQUEST = "ONELOGIN_request1"
NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion", "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}


@pytest.fixture()
def provider():
    p = SSOProvider(id="p1", name="Test", protocol="saml", enabled=True, idp_entity_id=idp.ENTITY, idp_sso_url=idp.SSO_URL,
                    idp_certificate=idp.key_and_cert()[1], **saml.service_urls("https://sf.example.invalid", "p1"))
    saml.check_provider(p)
    return p


def refused(provider, encoded, match=".", request=REQUEST):
    with pytest.raises(saml.SamlError, match=match):
        saml.read_response(provider, encoded, request)


# ---------- What is accepted ----------

def test_a_good_answer_is_accepted(provider):
    who = saml.read_response(provider, idp.answer(provider, REQUEST, attributes={
        "email": ["a@example.invalid"], "displayName": ["Pat Example"], "groups": ["one", "two"]}), REQUEST)
    assert (who.subject, who.email, who.name, who.groups) == ("user-1", "a@example.invalid", "Pat Example", ["one", "two"])
    assert who.assertion_id.startswith("_a") and time.time() < who.expires_at < time.time() + 600


def test_an_answer_with_both_parts_signed_is_accepted(provider):
    inner = idp.sign(idp.assertion_xml(provider, REQUEST))
    assert saml.read_response(provider, idp.encode(idp.sign(idp.response_xml(provider, REQUEST, inner))), REQUEST).subject == "user-1"


def test_two_certificates_while_the_provider_changes_keys(provider):
    provider.idp_certificate = idp.key_and_cert("old")[1] + "\n" + idp.key_and_cert("new")[1]
    for signer in ("old", "new"):
        assert saml.read_response(provider, idp.answer(provider, REQUEST, signer=signer), REQUEST).subject == "user-1"
    refused(provider, idp.answer(provider, REQUEST, signer="provider"), "[Ss]ignature")


def test_the_request_names_this_service(provider):
    url, request_id = saml.login_url(provider, "relay")
    query = parse_qs(urlsplit(url).query)
    xml = etree.fromstring(zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15))
    assert url.startswith(idp.SSO_URL + "?") and query["RelayState"] == ["relay"]
    assert xml.get("ID") == request_id and xml.get("AssertionConsumerServiceURL") == provider.sp_acs_url
    assert xml.findtext("saml:Issuer", namespaces=NS) == provider.sp_entity_id
    assert saml.login_url(provider, "relay")[1] != request_id


def test_metadata_can_be_imported(provider):
    xml = etree.fromstring(saml.metadata(provider))
    descriptor = xml.find("{*}SPSSODescriptor")
    assert xml.get("entityID") == provider.sp_entity_id
    assert descriptor.get("WantAssertionsSigned") == "true" and descriptor.get("AuthnRequestsSigned") == "false"
    assert descriptor.find("{*}AssertionConsumerService").get("Location") == provider.sp_acs_url


# The attribute names each service sends by default (from their documentation; Keycloak's are also checked against the real one)
ENTRA = {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": ["pat@example.invalid"],
         "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": ["pat@example.invalid"],
         "http://schemas.microsoft.com/identity/claims/displayname": ["Pat Example"],
         "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups": ["0f5e-group"]}
AUTHENTIK = {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": ["pat@example.invalid"],
             "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": ["Pat Example"],
             "http://schemas.xmlsoap.org/claims/Group": ["0f5e-group"]}
KEYCLOAK = {"urn:oid:1.2.840.113549.1.9.1": ["pat@example.invalid"], "displayName": ["Pat Example"], "groups": ["0f5e-group"]}
GOOGLE = {"email": ["pat@example.invalid"], "displayName": ["Pat Example"], "groups": ["0f5e-group"]}


@pytest.mark.parametrize("sent", [ENTRA, AUTHENTIK, KEYCLOAK, GOOGLE], ids=["entra", "authentik", "keycloak", "google"])
def test_the_usual_attribute_names_need_no_mapping(provider, sent):
    who = saml.read_response(provider, idp.answer(provider, REQUEST, attributes=sent), REQUEST)
    assert (who.email, who.name, who.groups) == ("pat@example.invalid", "Pat Example", ["0f5e-group"])


def test_attribute_names_can_be_mapped_and_a_name_id_can_be_the_email(provider):
    provider.attribute_mapping = json.dumps({"email": "x-mail", "name": "x-name"})
    provider.group_attribute = "x-groups"
    who = saml.read_response(provider, idp.answer(provider, REQUEST, attributes={
        "x-mail": ["b@example.invalid"], "x-name": ["B"], "x-groups": ["g"], "email": ["no"], "groups": ["no"]}), REQUEST)
    assert (who.email, who.name, who.groups) == ("b@example.invalid", "B", ["g"])
    provider.attribute_mapping = ""
    assert saml.read_response(provider, idp.answer(provider, REQUEST, subject="c@example.invalid"), REQUEST).email == "c@example.invalid"


# ---------- Signature ----------

def test_an_unsigned_answer_is_refused(provider):
    refused(provider, idp.encode(idp.response_xml(provider, REQUEST, idp.assertion_xml(provider, REQUEST))), "[Ss]ign")


def test_an_unsigned_assertion_in_a_signed_response_is_refused(provider):
    refused(provider, idp.encode(idp.sign(idp.response_xml(provider, REQUEST, idp.assertion_xml(provider, REQUEST)))), "not signed")


def test_another_key_is_refused_even_when_it_brings_its_own_certificate(provider):
    refused(provider, idp.answer(provider, REQUEST, signer="attacker"), "[Ss]ignature")


@pytest.mark.parametrize("old,new", [("user-1", "user-2"), ("one@", "two@"), ("viewers", "admins!")])
def test_an_altered_answer_is_refused(provider, old, new):
    xml = base64.b64decode(idp.answer(provider, REQUEST, attributes={"email": ["one@example.invalid"], "groups": ["viewers"]})).decode()
    assert old in xml
    refused(provider, idp.encode(xml.replace(old, new)), "[Ss]ignature")


def test_a_removed_or_emptied_signature_is_refused(provider):
    xml = base64.b64decode(idp.answer(provider, REQUEST)).decode()
    refused(provider, idp.encode(re.sub(r"<ds:Signature .*?</ds:Signature>", "", xml, flags=re.S)))
    refused(provider, idp.encode(re.sub(r"<ds:SignatureValue>.*?</ds:SignatureValue>", "<ds:SignatureValue></ds:SignatureValue>", xml, flags=re.S)))


def test_sha1_is_refused(provider):
    for kwargs in ({"algorithm": idp.RSA_SHA1}, {"digest": idp.SHA1}):
        signed = idp.sign(idp.assertion_xml(provider, REQUEST), **kwargs)
        refused(provider, idp.encode(idp.response_xml(provider, REQUEST, signed)), "algorithm")


@pytest.mark.parametrize("path,algorithm", [
    ("SignatureMethod", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"),
    ("CanonicalizationMethod", "http://www.w3.org/TR/1999/REC-xslt-19991116"),
    ("Transform", "http://www.w3.org/TR/1999/REC-xslt-19991116"),
    ("Transform", "http://www.w3.org/TR/1999/REC-xpath-19991116"),
    ("Transform", "http://www.w3.org/2000/09/xmldsig#base64"),
])
def test_an_unusual_algorithm_is_refused_before_it_is_run(provider, path, algorithm, monkeypatch):
    monkeypatch.setattr(saml, "_library_auth", lambda *a: pytest.fail("the library was reached"))
    root = etree.fromstring(base64.b64decode(idp.answer(provider, REQUEST)))
    root.find(f".//ds:{path}", NS).set("Algorithm", algorithm)
    refused(provider, idp.encode(etree.tostring(root).decode()), "algorithm")


@pytest.mark.parametrize("uri", ["", "#other", "file:///etc/passwd", "http://127.0.0.1/x", "#xpointer(/)"])
def test_a_signature_over_something_else_is_refused(provider, uri, monkeypatch):
    monkeypatch.setattr(saml, "_library_auth", lambda *a: pytest.fail("the library was reached"))
    root = etree.fromstring(base64.b64decode(idp.answer(provider, REQUEST)))
    root.find(".//ds:Reference", NS).set("URI", uri)
    refused(provider, idp.encode(etree.tostring(root).decode()), "cover")


def _parts(provider):
    """A good answer, and a forged copy of its assertion without a signature."""
    root = etree.fromstring(base64.b64decode(idp.answer(provider, REQUEST)))
    good = root.find("saml:Assertion", NS)
    forged = copy.deepcopy(good)
    forged.remove(forged.find("ds:Signature", NS))
    forged.find("saml:Subject/saml:NameID", NS).text = "admin"
    return root, good, forged


def _wrapped(kind, provider):
    root, good, forged = _parts(provider)
    signature = good.find("ds:Signature", NS)
    if kind == "forged first":
        good.addprevious(forged)
        forged.set("ID", "_evil")
    elif kind == "forged last":
        good.addnext(forged)
        forged.set("ID", "_evil")
    elif kind == "same ID twice":
        good.addprevious(forged)
    elif kind == "good one inside the forged one":
        forged.set("ID", "_evil")
        root.replace(good, forged)
        forged.append(good)
    elif kind == "good one inside the signature":
        forged.set("ID", "_evil")
        root.replace(good, forged)
        good.remove(signature)
        forged.insert(1, signature)
        obj = etree.SubElement(signature, "{%s}Object" % NS["ds"])
        obj.append(good)
    elif kind == "good one inside the signature, reference changed":
        forged.set("ID", "_evil")
        root.replace(good, forged)
        good.remove(signature)
        forged.insert(1, signature)
        signature.find(".//ds:Reference", NS).set("URI", "#_evil")
        etree.SubElement(signature, "{%s}Object" % NS["ds"]).append(good)
    elif kind == "good one in the extensions":
        forged.set("ID", "_evil")
        root.replace(good, forged)
        box = etree.Element("{%s}Extensions" % NS["samlp"])
        root.find("saml:Issuer", NS).addnext(box)
        box.append(good)
    elif kind == "good response inside a forged one":
        outer = copy.deepcopy(root)
        outer.set("ID", "_outer")
        outer.replace(outer.find("saml:Assertion", NS), forged)
        forged.set("ID", "_evil")
        box = etree.Element("{%s}Extensions" % NS["samlp"])
        outer.find("saml:Issuer", NS).addnext(box)
        box.append(root)
        root = outer
    elif kind == "signature beside the assertion":
        forged.set("ID", "_evil")
        root.replace(good, forged)
        root.append(signature)
    return idp.encode(etree.tostring(root).decode())


@pytest.mark.parametrize("kind", [
    "forged first", "forged last", "same ID twice", "good one inside the forged one", "good one inside the signature",
    "good one inside the signature, reference changed", "good one in the extensions", "good response inside a forged one",
    "signature beside the assertion"])
@pytest.mark.parametrize("own_checks", [True, False], ids=["all checks", "library alone"])
def test_signature_wrapping_is_refused(provider, kind, own_checks, monkeypatch):
    """Two layers, each of which must hold by itself."""
    if not own_checks:
        monkeypatch.setattr(saml, "_check_shape", lambda encoded: None)
    refused(provider, _wrapped(kind, provider))


# ---------- XML ----------

def test_a_comment_cannot_cut_a_name_short(provider):
    # Canonicalization leaves comments out, so the signature stays good with one added
    xml = base64.b64decode(idp.answer(provider, REQUEST, subject="admin@example.invalid.attacker.invalid")).decode()
    refused(provider, idp.encode(xml.replace("admin@example.invalid.", "admin@example.invalid<!---->.")), "comment")


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>',
    '<!DOCTYPE r SYSTEM "http://127.0.0.1/x.dtd">'])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_a_document_type_is_refused(provider, doctype, encoding):
    xml = doctype + base64.b64decode(idp.answer(provider, REQUEST)).decode()
    refused(provider, base64.b64encode(xml.encode(encoding)).decode(), "document type")


def test_encrypted_oversized_and_broken_answers_are_refused(provider):
    xml = idp.response_xml(provider, REQUEST, "<saml:EncryptedAssertion/>")
    refused(provider, idp.encode(xml), "encrypted")
    refused(provider, "A" * (saml.MAX_RESPONSE_BYTES * 2), "too large")
    for bad in ("", "%%%", idp.encode("<a"), idp.encode("<a/>"), idp.encode(idp.assertion_xml(provider, REQUEST))):
        refused(provider, bad)
    refused(provider, idp.encode(idp.response_xml(provider, REQUEST, "")))


# ---------- Who it is for, and when ----------

@pytest.mark.parametrize("wrong", [
    {"audience": "https://other.example.invalid"}, {"recipient": "https://other.example.invalid/acs"},
    {"recipient": "https://sf.example.invalid/api/v1/auth/sso/saml/acs/p1/more"}, {"in_response_to": "ONELOGIN_other"},
    {"issuer": "https://other.example.invalid"}, {"seconds": -3600}, {"seconds": -400},
    {"omit": ("audience",)}, {"omit": ("recipient",)}, {"omit": ("in_response_to",)}, {"omit": ("expiry",)},
], ids=str)
def test_an_assertion_for_someone_or_some_time_else_is_refused(provider, wrong):
    refused(provider, idp.answer(provider, REQUEST, **wrong))


def test_an_assertion_that_is_not_valid_yet_is_refused(provider):
    xml = re.sub(r'NotBefore="[^"]+"', f'NotBefore="{idp.stamp(1800)}"', idp.assertion_xml(provider, REQUEST, seconds=3600))
    refused(provider, idp.encode(idp.response_xml(provider, REQUEST, idp.sign(xml))))


def test_the_unsigned_envelope_is_checked_too(provider):
    def with_(**kwargs):
        return idp.encode(idp.response_xml(provider, REQUEST, idp.sign(idp.assertion_xml(provider, REQUEST)), **kwargs))
    refused(provider, with_(destination="https://other.example.invalid"))
    refused(provider, with_(destination=provider.sp_acs_url + "/more"), "destination")
    refused(provider, with_(issuer="https://other.example.invalid"))
    refused(provider, with_(status="AuthnFailed"))


def test_an_answer_to_no_request_is_refused(provider):
    good = idp.answer(provider, REQUEST)
    refused(provider, good, request="")
    refused(provider, good, request="ONELOGIN_other")


def test_a_user_id_that_changes_every_time_is_refused(provider):
    refused(provider, idp.answer(provider, REQUEST, name_format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"), "NameID")


# ---------- Settings ----------

def test_the_address_is_checked():
    assert saml.service_urls("https://SF.example.invalid:8443/", "x")["sp_acs_url"] == \
        "https://sf.example.invalid:8443/api/v1/auth/sso/saml/acs/x"
    for bad in ("", "sf.example.invalid", "javascript:alert(1)", "https://a@b.invalid", "https://a.invalid/path", "https://a.invalid?x"):
        with pytest.raises(saml.SamlError):
            saml.service_urls(bad, "x")


@pytest.mark.parametrize("change", [
    {"idp_entity_id": " "}, {"idp_sso_url": "javascript:alert(1)"}, {"idp_certificate": ""}, {"idp_certificate": "nonsense"},
    {"sp_acs_url": ""}, {"default_role": "admin"}, {"default_role": "root"}, {"attribute_mapping": "{"},
    {"attribute_mapping": "[]"}, {"attribute_mapping": '{"group_role_map": {"a": "root"}}'}], ids=str)
def test_unusable_settings_are_refused(provider, change):
    with pytest.raises(ValueError):
        saml.check_provider(dataclasses.replace(provider, **change))


def test_a_weak_key_is_refused_and_bare_base64_is_read():
    with pytest.raises(saml.SamlError, match="2048"):
        saml.certificates(idp.key_and_cert("weak", 1024)[1])
    pem = idp.key_and_cert()[1]
    assert saml.certificates("".join(pem.splitlines()[1:-1])) == saml.certificates(pem)


# ---------- Role ----------

def test_only_a_named_group_makes_an_administrator(provider):
    assert saml.role_for(provider, ["admin", "administrators"]) == ("viewer", False)
    provider.admin_group = "SF-Admins, /other"
    assert saml.role_for(provider, ["sf-admins"]) == ("admin", True)
    assert saml.role_for(provider, ["/SF-Admins"]) == ("admin", True)
    assert saml.role_for(provider, ["not-sf-admins", "sf-admins-pending", "x/sf-admins", ""]) == ("viewer", True)


def test_the_highest_mapped_role_wins_and_a_stored_admin_default_does_not(provider):
    provider.attribute_mapping = json.dumps({"group_role_map": {"a": "analyst", "o": "operator"}})
    assert saml.role_for(provider, ["a", "o"]) == ("operator", True)
    assert saml.role_for(provider, []) == ("viewer", True)
    provider.default_role = "admin"
    assert saml.role_for(provider, []) == ("viewer", True)
