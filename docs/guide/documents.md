# Documents

Upload a report, contract, spreadsheet, email or photo, see which host names, addresses, people and accounts it gives
away, and scan them.

> **New, and its design is inferred.** This feature is new, but it is based on document code that was already in
> SpiderFoot and never worked: nothing could upload a file, and the reading service it needed was not in the stack. That
> code does not say which documents it was meant for or what they were expected to contain, so the file types, what is
> looked for and how a scan uses the results were worked out from it
> ([what was known and what was inferred](../design/documents.md#what-was-known-and-what-was-inferred)). Check what it
> finds against the document.

## Upload a file

Open **Documents** and drop files on the box, or choose them. Uploading needs the analyst role, deleting the operator role.

| Read | Not read |
|---|---|
| PDF, Word (.docx), Excel (.xlsx), PowerPoint (.pptx), OpenDocument, RTF, email (.eml), web pages, plain text, CSV, JSON and similar | older Office files (.doc, .xls, .ppt): save them in the newer format first |
| photos: the details stored in the file, including where it was taken | words inside a picture, and scanned pages: there is no text recognition |
| | archives, programs and password-protected files |

Limits: 20 MB a file, 2 million characters of text, 500 stored documents, and 500 findings of each kind.

## What it shows

- **Found**: email addresses, host names, public and private IP addresses, web links, phone numbers, file hashes, CVE
  numbers, Bitcoin and Ethereum addresses, and photo coordinates. Addresses written to be harmless (`hxxps://bad[.]example`)
  are read as the real ones. **Scan** beside a finding opens New Scan with it as the target and the document attached.
- **File details**: title, author, software and dates, as the file states them. These can be wrong or faked.
- **Text**: what was read. **Summarise with AI** sends up to the first 20,000 characters to the provider set on AI
  Connections. Nothing is sent to it unless you press the button.

## Use it in a scan

Press **Use in a scan**, or attach up to 10 documents on New Scan. The Document Analyzer module then runs whichever
modules you chose, and reports what is in the documents so that the other modules can follow it up:

- Findings that belong to the target are reported as the target's.
- Everything else is kept and reported as an affiliate (hash, phone and similar findings have no affiliate form). Turn this
  off with the module's option for unrelated findings.
- When the target is a person, username, email address or phone number, no host in a document is called the target's.
- A CVE number in a document is listed on the Documents page only. A mention does not mean the target is vulnerable.

A rerun uses the same documents. If one has been deleted, the scan log says so and the scan carries on without it.

## What is kept, and where it goes

The file is read once, on this server, and is not kept. Its text, details and findings stay in the database, visible to
everyone who can see scans, until you delete the document. A scan keeps its own copy of what it took, including up to
200,000 characters of the text; delete the scan to remove that. The modules in a scan send findings, such as a host name,
to the services they query, and an AI report on that scan can quote the text.

## If an upload is refused

| Message | What to do |
|---|---|
| This kind of file cannot be read | convert it to one of the types above |
| Reading the file took too much time or memory | split it into smaller files |
| Other documents are still being read | try again in a minute: one file is read at a time |
| 413, or a size error under 20 MB | a reverse proxy in front of SpiderFoot has a lower upload limit: raise it there |
