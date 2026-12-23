"""Read the text and metadata out of one untrusted file. Run as a separate process, never imported by the application.

    python -I extract_worker.py <file name>  < file  > result.json

The parent (``extraction.py``) starts it with an empty environment, so no key or password is within reach, and limits its
time. This process limits itself further before it reads a byte: memory, processor time, no new files and no core dump.
It imports only the standard library and the parsers, not SpiderFoot. Nothing here opens a network connection, runs a
macro or follows a link in the file: XML is read without entities or external references.

The answer is one JSON object: ``{"ok": true, "kind", "text", "pages", "metadata", "warnings"}`` or
``{"ok": false, "code", "error"}``, where ``error`` is a sentence for the person who uploaded the file.
"""
from __future__ import annotations

import io
import json
import re
import sys
import zipfile
from html.parser import HTMLParser

MEMORY_LIMIT = 768 * 1024 * 1024       # address space of this process
CPU_SECONDS = 45
MAX_TEXT = 2_000_000                   # characters kept
MAX_UNZIPPED = 150 * 1024 * 1024       # what an Office file may unpack to, in all the parts that are read
MAX_PARTS = 3000
MAX_PAGES = 2000
MAX_META_VALUE = 500

KINDS = {
    "pdf": "PDF", "docx": "Word document", "xlsx": "Excel workbook", "pptx": "PowerPoint presentation",
    "odf": "OpenDocument file", "rtf": "Rich text", "html": "Web page", "email": "Email message",
    "image": "Image", "text": "Text",
}


class Unreadable(Exception):
    """The file cannot be read; ``message`` is shown to the person."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


class Text:
    """Collects text up to MAX_TEXT characters."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.size = 0
        self.cut = False

    @property
    def full(self) -> bool:
        return self.size >= MAX_TEXT

    def add(self, text: str) -> None:
        if not text or self.cut:
            return
        room = MAX_TEXT - self.size
        if len(text) > room:
            text, self.cut = text[:room], True
        self.parts.append(text)
        self.size += len(text)

    def get(self) -> str:
        return "".join(self.parts)


# ---------------------------------------------------------------------------------------------------- what is it?

def detect(data: bytes, name: str) -> str:
    """The kind of file, from its content. The name only tells plain text formats apart."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        return _zip_kind(data)
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise Unreadable("old_office", "This is an older Office file (.doc, .xls, .ppt), an Outlook .msg, or a "
                                       "password-protected Office file. Save it as .docx, .xlsx, .pptx, .eml or PDF, "
                                       "without a password, and upload that.")
    if data[:5] == b"{\\rtf":
        return "rtf"
    if (data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:4] in (b"II*\0", b"MM\0*")
            or (data[:4] == b"RIFF" and data[8:12] == b"WEBP") or data[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1")):
        return "image"
    sample = data[:65536]
    utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    odd = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13, 27))
    if not utf16 and (b"\0" in sample or odd > len(sample) * 0.02):
        raise Unreadable("unsupported", "This kind of file cannot be read. Upload a PDF, a Word, Excel, PowerPoint or "
                                        "OpenDocument file, an email (.eml), a web page, a photo, or plain text.")
    head = sample[:2048].lstrip().lower()
    if ext == "eml" or (re.match(rb"(received|return-path|delivered-to|from|message-id|mime-version|x-[\w-]+): ", head)
                        and re.search(rb"\n(subject|message-id|mime-version|date): ", head)):
        return "email"
    if ext in ("html", "htm", "xhtml") or head.startswith((b"<!doctype html", b"<html")):
        return "html"
    return "text"


def _zip_kind(data: bytes) -> str:
    try:
        names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
    except Exception:
        raise Unreadable("damaged", "The file is damaged and cannot be opened.") from None
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    if "content.xml" in names and "mimetype" in names:
        return "odf"
    raise Unreadable("archive", "Archives are not opened. Unpack it and upload the documents inside.")


# ---------------------------------------------------------------------------------------------------- Office files

class Package:
    """An Office or OpenDocument file: a zip of XML parts, read within MAX_UNZIPPED."""

    def __init__(self, data: bytes) -> None:
        self.zip = zipfile.ZipFile(io.BytesIO(data))
        infos = self.zip.infolist()
        if len(infos) > MAX_PARTS:
            raise Unreadable("too_big", "The file has too many parts to be an ordinary document.")
        self.names = [i.filename for i in infos]
        self.left = MAX_UNZIPPED

    def matching(self, pattern: str) -> list[str]:
        """Parts whose name matches, in natural order (slide2 before slide10)."""
        found = {n for n in self.names if re.fullmatch(pattern, n)}
        return sorted(found, key=lambda n: [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", n)])

    def read(self, name: str) -> bytes:
        """A part's bytes. The size is counted as it unpacks: the size a zip declares can be a lie."""
        if name not in self.names:
            return b""
        with self.zip.open(name) as part:
            data = part.read(self.left + 1)
        if len(data) > self.left:
            raise Unreadable("too_big", "The file unpacks to far more than an ordinary document would (a \"zip bomb\"), "
                                        "so it was not read.")
        self.left -= len(data)
        return data

    def walk(self, name: str):
        """(event, tag without namespace, element) for a part, freeing each element once it has ended."""
        from lxml import etree
        data = self.read(name)
        if not data:
            return
        events = etree.iterparse(io.BytesIO(data), events=("start", "end"), resolve_entities=False, no_network=True,
                                 load_dtd=False, huge_tree=False, recover=True)
        for event, el in events:
            tag = el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""
            yield event, tag, el
            # Paragraphs, rows and shared strings: done with, so let their memory go
            if event == "end" and tag in ("p", "row", "si", "Relationship", "h", "table-row"):
                el.clear()

    def links(self, pattern: str) -> list[str]:
        """The web and mail addresses the document links to (they are stored apart from the text)."""
        found: dict[str, None] = {}
        for rels in self.matching(pattern):
            for event, tag, el in self.walk(rels):
                target = el.get("Target") or ""
                if event == "end" and tag == "Relationship" and re.match(r"(?i)(https?://|mailto:)", target):
                    found[target] = None
        return list(found)

    def properties(self) -> dict[str, str]:
        labels = {"creator": "Author", "lastModifiedBy": "Last modified by", "title": "Title", "subject": "Subject",
                  "description": "Comments", "keywords": "Keywords", "category": "Category", "created": "Created",
                  "modified": "Modified", "Application": "Application", "AppVersion": "Application version",
                  "Company": "Company", "Manager": "Manager", "Template": "Template", "initial-creator": "Author",
                  "generator": "Application", "date": "Modified", "creation-date": "Created"}
        out: dict[str, str] = {}
        for part in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
            for event, tag, el in self.walk(part):
                if event == "end" and tag in labels and el.text and el.text.strip():
                    out.setdefault(labels[tag], el.text.strip())
        return out


def _paragraphs(pkg: Package, part: str, text: Text) -> None:
    """The text of a Word or PowerPoint part, one line per paragraph."""
    for event, tag, el in pkg.walk(part):
        if text.full:
            return
        if event == "end":
            if tag in ("t", "delText", "instrText"):          # instrText holds a field's HYPERLINK "address"
                text.add(el.text or "")
            elif tag == "tab":
                text.add("\t")
            elif tag in ("p", "br", "cr"):
                text.add("\n")


def read_docx(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    pkg = Package(data)
    for part in (pkg.matching(r"word/document\.xml") + pkg.matching(r"word/(header|footer)\d*\.xml")
                 + pkg.matching(r"word/(footnotes|endnotes|comments)\.xml")):
        _paragraphs(pkg, part, text)
    _add_links(text, pkg.links(r"word/_rels/.*\.rels"))
    if any(n.endswith("vbaProject.bin") for n in pkg.names):
        warnings.append("The document contains macros. They were not run or read.")
    return 0, pkg.properties()


def read_pptx(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    pkg = Package(data)
    slides = pkg.matching(r"ppt/slides/slide\d+\.xml")
    for part in slides + pkg.matching(r"ppt/notesSlides/notesSlide\d+\.xml") + pkg.matching(r"ppt/comments/.*\.xml"):
        _paragraphs(pkg, part, text)
        text.add("\n")
    _add_links(text, pkg.links(r"ppt/(slides|notesSlides)/_rels/.*\.rels"))
    if any(n.endswith("vbaProject.bin") for n in pkg.names):
        warnings.append("The presentation contains macros. They were not run or read.")
    return len(slides), pkg.properties()


def read_xlsx(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    pkg = Package(data)
    shared: list[str] = []
    size = 0
    current: list[str] = []
    for event, tag, el in pkg.walk("xl/sharedStrings.xml"):
        if event != "end":
            continue
        if tag == "t":
            current.append(el.text or "")
        elif tag == "si":
            shared.append("".join(current))
            size += len(shared[-1])
            current = []
            if size > MAX_TEXT * 4:
                break
    sheets = pkg.matching(r"xl/worksheets/sheet\d+\.xml")
    for part in sheets:
        cells: list[str] = []
        inline: list[str] = []
        for event, tag, el in pkg.walk(part):
            if text.full:
                break
            if event != "end":
                continue
            if tag == "t":
                inline.append(el.text or "")
            elif tag == "c":
                value = next((v.text for v in el if isinstance(v.tag, str) and v.tag.endswith("}v")), None) or ""
                if el.get("t") == "s":
                    value = shared[int(value)] if value.isdigit() and int(value) < len(shared) else ""
                elif el.get("t") == "inlineStr":
                    value = "".join(inline)
                inline = []
                if value:
                    cells.append(value)
            elif tag == "row":
                if cells:
                    text.add("\t".join(cells) + "\n")
                cells = []
        text.add("\n")
    for part in pkg.matching(r"xl/(comments\d*|threadedComments/.*)\.xml"):
        for event, tag, el in pkg.walk(part):
            if event == "end" and tag in ("t", "text") and el.text:
                text.add(el.text + "\n")
    _add_links(text, pkg.links(r"xl/worksheets/_rels/.*\.rels"))
    if any(n.endswith("vbaProject.bin") for n in pkg.names):
        warnings.append("The workbook contains macros. They were not run or read.")
    return len(sheets), pkg.properties()


def read_odf(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    pkg = Package(data)
    if b"encryption-data" in pkg.read("META-INF/manifest.xml"):
        raise Unreadable("password", "The file is protected with a password. Remove the password and upload it again.")
    links: dict[str, None] = {}
    for event, tag, el in pkg.walk("content.xml"):
        if text.full:
            break
        if event == "start":
            href = next((v for k, v in el.attrib.items() if k.endswith("}href")), "")
            if re.match(r"(?i)(https?://|mailto:)", href):
                links[href] = None
        elif tag in ("p", "h"):
            text.add("".join(el.itertext()) + "\n")
    _add_links(text, list(links))
    return 0, pkg.properties()


def _add_links(text: Text, links: list[str]) -> None:
    if links:
        text.add("\n\nLinks in the document:\n" + "\n".join(links) + "\n")


# ---------------------------------------------------------------------------------------------------- the other kinds

def read_pdf(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        raise Unreadable("password", "The PDF is protected with a password. Remove the password and upload it again.")
    pages = len(reader.pages)
    links: dict[str, None] = {}
    failed = 0
    for number, page in enumerate(reader.pages):
        if text.full:
            break
        if number >= MAX_PAGES:
            warnings.append(f"Only the first {MAX_PAGES} pages were read.")
            break
        try:
            text.add((page.extract_text() or "") + "\n\n")
        except MemoryError:
            raise
        except Exception:
            failed += 1
        try:
            for ref in page.get("/Annots") or []:
                uri = ((ref.get_object() or {}).get("/A") or {}).get("/URI")
                if uri:
                    links[str(uri)[:2000]] = None
        except MemoryError:
            raise
        except Exception:                                      # a damaged annotation is no reason to lose the text
            continue
    if failed:
        warnings.append(f"{failed} of {pages} pages could not be read.")
    if not text.get().strip():
        warnings.append("No text was found. The PDF is probably a scan: its pages are pictures, which are not read (there "
                        "is no text recognition).")
    _add_links(text, list(links))
    try:
        info = {str(k).lstrip("/"): str(v) for k, v in (reader.metadata or {}).items() if v is not None}
    except Exception:
        info = {}
    names = {"CreationDate": "Created", "ModDate": "Modified", "Creator": "Application"}
    return pages, {names.get(k, k): v for k, v in info.items()}


class _Html(HTMLParser):
    BLOCKS = frozenset("p div br h1 h2 h3 h4 h5 h6 li tr table section article header footer pre blockquote".split())

    def __init__(self, text: Text) -> None:
        super().__init__(convert_charrefs=True)
        self.text, self.links, self.skip, self.title, self.in_title = text, {}, 0, "", False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif tag == "title":
            self.in_title = True
        elif tag in self.BLOCKS:
            self.text.add("\n")
        elif tag == "td" or tag == "th":
            self.text.add("\t")
        for key, value in attrs:
            if key in ("href", "src", "action") and value and re.match(r"(?i)(https?://|mailto:)", value):
                self.links[value[:2000]] = None

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1
        elif tag == "title":
            self.in_title = False
        elif tag in self.BLOCKS:
            self.text.add("\n")

    def handle_data(self, data):
        if self.in_title:
            self.title = (self.title + data)[:MAX_META_VALUE]
        elif not self.skip:
            self.text.add(data)


def _html(source: str, text: Text) -> dict:
    parser = _Html(text)
    for start in range(0, len(source), 65536):
        parser.feed(source[start:start + 65536])
        if text.full:
            break
    _add_links(text, list(parser.links))
    return {"Title": parser.title.strip()} if parser.title.strip() else {}


def read_html(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    return 0, _html(decode(data), text)


def read_rtf(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    """The text of an RTF file: control words dropped, the groups that hold no text (fonts, pictures ...) skipped."""
    source = data.decode("latin-1")
    token = re.compile(r"\\([a-z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)")
    silent = {"fonttbl", "colortbl", "stylesheet", "pict", "object", "themedata", "colorschememapping", "datastore",
              "latentstyles", "listtable", "listoverridetable", "rsidtbl", "generator", "xmlnstbl", "filetbl"}
    stack: list[bool] = []
    skip, after_unicode = False, False
    for match in token.finditer(source):
        word, number, hexa, symbol, brace, plain = match.groups()
        if brace == "{":
            stack.append(skip)
        elif brace == "}":
            skip = stack.pop() if stack else False
        elif word in silent:
            skip = True
        elif skip or text.full:
            continue
        elif word in ("par", "line", "row", "sect", "page"):
            text.add("\n")
        elif word in ("tab", "cell"):
            text.add("\t")
        elif word == "u" and number:
            code = int(number) % 65536
            text.add(chr(code) if not 0xD800 <= code <= 0xDFFF else "\ufffd")
            after_unicode = True
            continue
        elif hexa and not after_unicode:
            text.add(bytes.fromhex(hexa).decode("cp1252", "replace"))
        elif symbol in ("\\", "{", "}"):
            text.add(symbol)
        elif symbol == "~":
            text.add(" ")
        elif plain:
            # one plain character after \uN is the fallback for readers without Unicode
            text.add(plain[1:] if after_unicode and plain.startswith("?") else plain)
        after_unicode = False
    return 0, {}


def read_email(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    from email import policy
    from email.parser import BytesParser
    message = BytesParser(policy=policy.default).parsebytes(data)
    meta: dict[str, str] = {}
    for name in ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "X-Mailer", "User-Agent"):
        try:
            value = message.get(name)
        except Exception:                                      # a header the parser cannot make sense of
            continue
        if value:
            meta[name] = str(value)
    for name, value in message.raw_items():                    # every header, with the servers the message came through
        text.add(f"{name}: {value}\n")
    text.add("\n")
    attached = []
    for number, part in enumerate(message.walk()):
        if number > 200 or text.full:
            break
        if part.is_multipart():
            continue
        if part.get_filename() or part.get_content_disposition() == "attachment":
            attached.append(str(part.get_filename() or "unnamed"))
            continue
        payload = part.get_payload(decode=True) or b""
        if part.get_content_type() == "text/plain":
            text.add(decode(payload, part.get_content_charset()) + "\n")
        elif part.get_content_type() == "text/html":
            _html(decode(payload, part.get_content_charset()), text)
    if attached:
        meta["Attachments"] = ", ".join(attached[:20])
        warnings.append(f"{len(attached)} attachment(s) were not opened. Save them and upload them on their own.")
    return 0, meta


def read_image(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    import exifread
    tags = exifread.process_file(io.BytesIO(data), details=False) or {}
    meta = {str(k): str(v).strip() for k, v in tags.items()
            if not str(k).startswith(("Thumbnail", "JPEGThumbnail", "EXIF MakerNote")) and str(v).strip()}
    place = _gps(tags)
    if place:
        meta = {"Coordinates": place, **meta}
    if not meta:
        warnings.append("The picture has no hidden details (camera, date, location).")
    warnings.append("Only the details stored with a picture are read, not the words in it (there is no text recognition).")
    return 0, meta


def _gps(tags: dict) -> str:
    def degrees(key: str) -> float:
        d, m, s = (float(v.num) / float(v.den) for v in tags[key].values)
        return d + m / 60 + s / 3600
    try:
        lat, lon = degrees("GPS GPSLatitude"), degrees("GPS GPSLongitude")
        lat = -lat if str(tags.get("GPS GPSLatitudeRef")).strip().upper() == "S" else lat
        lon = -lon if str(tags.get("GPS GPSLongitudeRef")).strip().upper() == "W" else lon
    except Exception:                                          # no position, or a nonsense one
        return ""
    return f"{lat:.6f},{lon:.6f}" if abs(lat) <= 90 and abs(lon) <= 180 and (lat or lon) else ""


def decode(data: bytes, charset: str | None = None) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    for name in (charset, "utf-8-sig"):
        try:
            if name:
                return data.decode(name)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("cp1252", "replace")


def read_text(data: bytes, text: Text, warnings: list[str]) -> tuple[int, dict]:
    text.add(decode(data[:MAX_TEXT * 4]))
    return 0, {}


READERS = {"pdf": read_pdf, "docx": read_docx, "xlsx": read_xlsx, "pptx": read_pptx, "odf": read_odf, "rtf": read_rtf,
           "html": read_html, "email": read_email, "image": read_image, "text": read_text}

# Characters a database text column or a page cannot hold
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")


def clean(value: str) -> str:
    return _CONTROL.sub("", value.replace("\r\n", "\n").replace("\r", "\n"))


def extract(data: bytes, name: str) -> dict:
    kind = detect(data, name)
    text, warnings = Text(), []
    pages, metadata = READERS[kind](data, text, warnings)
    if text.cut:
        warnings.append(f"The document is very long: only the first {MAX_TEXT:,} characters were read.")
    body = re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \xa0]+\n", "\n", clean(text.get()))).strip()
    if not body and not metadata and kind not in ("image", "pdf"):
        warnings.append("No text was found in the file.")
    meta = {clean(str(k))[:80]: clean(str(v))[:MAX_META_VALUE] for k, v in list(metadata.items())[:80] if str(v).strip()}
    return {"ok": True, "kind": kind, "text": body, "pages": pages, "metadata": meta, "warnings": warnings}


def limit_self() -> None:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS + 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))          # it writes to a pipe; it has no business with files
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def main() -> int:
    limit_self()
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    data = sys.stdin.buffer.read()
    out = sys.stdout.buffer
    sys.stdout = sys.stderr                                    # a parser that prints must not spoil the answer
    try:
        result = extract(data, name)
    except Unreadable as e:
        result = {"ok": False, "code": e.code, "error": e.message}
    except (MemoryError, RecursionError):
        result = {"ok": False, "code": "too_big", "error": "Reading the file needs more memory than is allowed for one "
                                                           "document, so it was stopped."}
    except Exception as e:
        result = {"ok": False, "code": "damaged", "error": "The file is damaged or not what its name says, and cannot be "
                                                           "read.", "detail": type(e).__name__}
    out.write(json.dumps(result).encode())
    out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
