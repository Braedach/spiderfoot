"""Reading uploaded files (spiderfoot/documents): every format, and files made to do harm. No network."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import zipfile

import docx
import openpyxl
import pptx
import pytest

from spiderfoot.documents import extraction
from spiderfoot.documents.extraction import ExtractionError, extract


def pdf(text: str = "", link: str = "", password: str = "") -> bytes:
    """A small PDF with one line of text and one link."""
    from pypdf import PdfWriter
    from pypdf.annotations import Link
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    w = PdfWriter()
    page = w.add_blank_page(612, 792)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): w._add_object(font)})})
    if text:
        stream = DecodedStreamObject()
        stream.set_data(b"BT /F1 12 Tf 72 720 Td (" + text.encode() + b") Tj ET")
        page[NameObject("/Contents")] = w._add_object(stream)
    if link:
        w.add_annotation(0, Link(rect=(0, 0, 9, 9), url=link))
    w.add_metadata({"/Author": "Pat Example", "/Producer": "Example Writer 1.0"})
    if password:
        w.encrypt(password)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def zipped(parts: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in parts.items():
            z.writestr(name, data)
    return out.getvalue()


def saved(document) -> bytes:
    out = io.BytesIO()
    document.save(out)
    return out.getvalue()


# --------------------------------------------------------------------------------------------------- ordinary files

def test_pdf_text_links_and_details():
    got = extract(pdf("Contact pat@example.com", "https://portal.example.com/login"), "a.pdf")
    assert (got.kind, got.pages, got.warnings) == ("pdf", 1, [])
    assert "pat@example.com" in got.text and "https://portal.example.com/login" in got.text
    assert got.metadata["Author"] == "Pat Example"


def test_pdf_without_text_says_it_is_probably_a_scan():
    assert any("probably a scan" in w for w in extract(pdf(), "scan.pdf").warnings)


def test_word_body_table_header_and_details():
    d = docx.Document()
    d.add_paragraph("Server is ").add_run("vpn.example.com")
    d.add_table(1, 2).rows[0].cells[1].text = "192.0.2.10"
    d.sections[0].header.paragraphs[0].text = "Header secret.example.com"
    d.core_properties.author = "Pat Example"
    got = extract(saved(d), "a.docx")
    assert got.kind == "docx" and got.metadata["Author"] == "Pat Example"
    for wanted in ("Server is vpn.example.com", "192.0.2.10", "Header secret.example.com"):
        assert wanted in got.text


def test_excel_rows_stay_rows():
    wb = openpyxl.Workbook()
    wb.active.append(["host", "address", 42])
    wb.active.append(["mail.example.com", "192.0.2.25"])
    wb.create_sheet("Second").append(["second.example.com"])
    got = extract(saved(wb), "a.xlsx")
    assert (got.kind, got.pages) == ("xlsx", 2)
    assert "host\taddress\t42" in got.text and "mail.example.com\t192.0.2.25" in got.text
    assert "second.example.com" in got.text


def test_powerpoint_slides_and_notes():
    p = pptx.Presentation()
    slide = p.slides.add_slide(p.slide_layouts[0])
    slide.shapes.title.text = "Plan for example.com"
    slide.notes_slide.notes_text_frame.text = "Ask pat@example.com"
    got = extract(saved(p), "a.pptx")
    assert (got.kind, got.pages) == ("pptx", 1)
    assert "Plan for example.com" in got.text and "Ask pat@example.com" in got.text


def test_opendocument_text():
    ns = 'xmlns:office="o" xmlns:text="t" xmlns:xlink="http://www.w3.org/1999/xlink"'
    got = extract(zipped({
        "mimetype": b"application/vnd.oasis.opendocument.text",
        "content.xml": f'<office:body {ns}><text:p>See <text:a xlink:href="https://example.com/x">this</text:a> page'
                       '</text:p></office:body>'.encode()}), "a.odt")
    assert got.kind == "odf" and "See this page" in got.text and "https://example.com/x" in got.text


def test_rich_text():
    got = extract(rb"{\rtf1\ansi{\fonttbl{\f0 Arial;}}Ask pat@example.com\par caf\'e9 \u8364?5}", "a.rtf")
    assert got.kind == "rtf" and got.text == "Ask pat@example.com\ncaf\u00e9 \u20ac5"


def test_web_page_text_and_links_without_scripts():
    got = extract(b"<html><title>T</title><script>var a='no.example.com'</script><p>Hello <a href='https://example.com/a'>"
                  b"you</a></p></html>", "a.html")
    assert got.kind == "html" and got.metadata == {"Title": "T"}
    assert "Hello you" in got.text and "https://example.com/a" in got.text and "no.example.com" not in got.text


def test_email_headers_body_and_attachments():
    got = extract(b"Received: from mx.example.net (192.0.2.9) by mail.example.com\r\nFrom: Pat <pat@example.com>\r\n"
                  b"Subject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
                  b"Content-Type: text/plain; charset=utf-8\r\n\r\nSee www.example.com\r\n--b\r\nContent-Type: "
                  b"application/pdf\r\nContent-Disposition: attachment; filename=bill.pdf\r\n\r\nx\r\n--b--\r\n", "m.eml")
    assert got.kind == "email" and got.metadata["Attachments"] == "bill.pdf"
    assert "mx.example.net" in got.text and "See www.example.com" in got.text
    assert any("not opened" in w for w in got.warnings)


def test_photo_position():
    from PIL import Image
    img, exif = Image.new("RGB", (8, 8)), Image.Exif()
    exif[271] = "ExampleCam"
    exif[34853] = {1: "S", 2: (31.0, 57.0, 0.0), 3: "E", 4: (115.0, 51.0, 36.0)}
    out = io.BytesIO()
    img.save(out, "JPEG", exif=exif)
    got = extract(out.getvalue(), "a.jpg")
    assert got.kind == "image" and got.metadata["Coordinates"] == "-31.950000,115.860000"
    assert got.metadata["Image Make"] == "ExampleCam"


@pytest.mark.parametrize("data", ["caf\u00e9 example.com".encode(), "caf\u00e9 example.com".encode("cp1252"),
                                  "caf\u00e9 example.com".encode("utf-16")])
def test_plain_text_in_any_common_encoding(data):
    assert extract(data, "notes.txt").text == "caf\u00e9 example.com"


# --------------------------------------------------------------------------------------------------- refused files

@pytest.mark.parametrize("data, name, code", [
    (b"\x7fELF" + bytes(500), "tool.txt", "unsupported"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600), "old.doc", "old_office"),
    (zipped({"a.txt": b"x"}), "files.zip", "archive"),
    (zipped({"a.txt": b"x"})[:40], "cut.docx", "damaged"),
    (b"%PDF-1.7\nnot really", "bad.pdf", "damaged"),
])
def test_files_that_cannot_be_read_say_why(data, name, code):
    with pytest.raises(ExtractionError) as e:
        extract(data, name)
    assert e.value.code == code and len(str(e.value)) > 20


def test_pdf_with_a_password():
    with pytest.raises(ExtractionError) as e:
        extract(pdf("secret", password="pw"), "a.pdf")
    assert e.value.code == "password"


def test_a_zip_bomb_is_stopped():
    bomb = zipped({"[Content_Types].xml": b"", "word/document.xml": b"<a>" + b" " * (200 * 1024 * 1024) + b"</a>"})
    assert len(bomb) < 1024 * 1024
    with pytest.raises(ExtractionError) as e:
        extract(bomb, "bomb.docx")
    assert e.value.code == "too_big"


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE a [<!ENTITY l "lol"><!ENTITY l1 "' + "&l;" * 10 + '"><!ENTITY l2 "' + "&l1;" * 10 + '"><!ENTITY x "'
    + "&l2;" * 10 + '">]>',
])
def test_xml_entities_are_not_expanded(doctype):
    body = doctype + '<w xmlns:w="w"><w:p><w:t>before</w:t><w:t>&x;</w:t></w:p></w>'
    got = extract(zipped({"word/document.xml": body.encode()}), "xxe.docx")
    assert "root:" not in got.text and "lol" not in got.text


def test_deep_nesting_does_not_crash():
    deep = b"<html>" + b"<div>" * 200_000 + b"example.com"
    assert "example.com" in extract(deep, "deep.html").text


def test_the_reader_has_no_secrets_and_cannot_write(monkeypatch, tmp_path):
    """The process that opens the file gets an empty environment and may not write files."""
    monkeypatch.setenv("SF_JWT_SECRET", "do-not-leak")
    probe = tmp_path / "probe.py"
    probe.write_text(
        f"import sys, json, os\nsys.path.insert(0, {str(extraction.WORKER.parent)!r})\nimport extract_worker as w\n"
        "w.limit_self()\n"
        f"p = {str(tmp_path / 'out')!r}\n"
        "import signal; signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
        "try:\n    f = open(p, 'w'); f.write('x'); f.close(); wrote = True\nexcept OSError:\n    wrote = False\n"
        "print(json.dumps({'ok': True, 'kind': 'text', 'text': json.dumps([sorted(os.environ), wrote]), 'pages': 0, "
        "'metadata': {}, 'warnings': []}))\n")
    monkeypatch.setattr(extraction, "WORKER", probe)
    env, wrote = json.loads(extract(b"x", "x.txt").text)
    assert not any(k.startswith("SF_") for k in env) and wrote is False


def test_a_file_that_takes_too_long_is_stopped(monkeypatch, tmp_path):
    slow = tmp_path / "slow.py"
    slow.write_text("import time; time.sleep(30)")
    monkeypatch.setattr(extraction, "WORKER", slow)
    monkeypatch.setattr(extraction, "TIMEOUT_SECONDS", 1)
    with pytest.raises(ExtractionError) as e:
        extract(b"x", "x.txt")
    assert e.value.code == "timeout"
    monkeypatch.undo()
    assert extract(b"still works", "x.txt").text == "still works"


def test_memory_is_limited():
    code = (f"import sys; sys.path.insert(0, {str(extraction.WORKER.parent)!r}); import extract_worker as w; "
            "w.limit_self(); bytearray(w.MEMORY_LIMIT)")
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)
    assert "MemoryError" in done.stderr
