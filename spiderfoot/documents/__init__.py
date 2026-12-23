"""Uploaded documents: read the text out of a file, find what can be investigated in it, and keep it for scans.

* ``extract_worker`` reads one file in a separate, restricted process (the file is untrusted input);
* ``extraction`` starts that process and turns its answer into an :class:`~spiderfoot.documents.extraction.Extracted`;
* ``indicators`` finds host names, addresses, emails, hashes and so on in the text;
* ``store`` keeps the text and the findings in Postgres. The file itself is never kept.

See docs/guide/documents.md and docs/design/documents.md.
"""
