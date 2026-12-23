# Uploaded documents

How a file becomes scan results. For using it, see [Documents](../guide/documents.md).

## What was known and what was inferred

The feature is new, but based on code that was already here: a scan module (`sfp_document_analyzer`) and two unused
services from upstream. No sample file, example scan or requirement came with them.

| | |
|---|---|
| **Known from the code** | A file is uploaded, turned into text, and searched for IP addresses, domains, emails, links, hashes, CVE numbers, crypto addresses and phone numbers, which join the scan. It names PDF, Office, HTML, RTF, text and images. The upload service describes "documents/reports as investigation starting points", indicator lists and external reports. |
| **Inferred** | The typical document (a report, inventory, supplier list or email), the page and its layout, that a document is kept apart from scans and can be reused, and that findings outside the target are affiliates. |
| **Changed on purpose** | Apache Tika is not used, so there is no text recognition. The text goes to the AI provider only when asked. CVE mentions are not reported as vulnerabilities. The file is not kept. |

## The path of a file

1. `POST /api/v1/documents` checks the size and name, and returns the stored document when the same file (by SHA-256) is
   already there.
2. `spiderfoot/documents/extraction.py` starts `extract_worker.py`, which works out the file type from its content and
   reads the text and details.
3. `indicators.py` finds what can be investigated.
4. `store.py` saves the text, details and findings in `tbl_documents` (created at start-up). The file is dropped.
5. A scan stores the ids it was given in its settings (`_documents`), and `dispatch_scan` adds the module whenever there
   are any, so reruns, clones and retries need nothing extra.
6. `sfp_document_analyzer` reads the stored text in the scan worker. It never sees the file.

## Reading untrusted files

A document can be built to crash or take over its reader, so the reader is a separate process with nothing to steal:

- `python -I` with an empty environment: no keys, passwords or database address;
- at most 768 MB of memory, 45 seconds of processor time and 60 seconds in all, and it cannot write files;
- one file at a time in each API process, and others are told to try again;
- unpacked size and number of parts are limited (zip bombs), and XML entities and external references are off;
- no macro runs and no link is opened.

It is a process limit, not a full sandbox: the reader still runs as the API container's user.

**Memory.** No container is added. The reader runs inside `sf-api`, within that container's existing limit (2,560 MB in
the supplied stack), and its memory is returned when it ends. A 4 MB workbook of 200,000 rows and a 19 MB text file both
peaked at 187 MB. Apache Tika would have been another container, always running.
