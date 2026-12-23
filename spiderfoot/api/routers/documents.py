"""Documents to investigate: upload, list, read, delete.

A file is read once, in a separate restricted process (spiderfoot/documents), and only its text and what was found in it
are kept. A scan takes documents by id (``documents`` in POST /api/v1/scans).
"""
from __future__ import annotations

import logging
from collections.abc import Generator

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool

from spiderfoot.documents import extraction, indicators
from spiderfoot.documents.store import MAX_DOCUMENTS, MAX_PER_SCAN, PREVIEW_CHARS, DocumentStore
from spiderfoot.security.upload_validation import sanitize_filename

from ..dependencies import get_api_key, get_app_config

log = logging.getLogger("spiderfoot.api.documents")
router = APIRouter()

_STATUS = {"busy": 503, "timeout": 422, "unsupported": 415, "old_office": 415, "archive": 415}


def get_document_store() -> Generator[DocumentStore, None, None]:
    """A document store on its own database handle, returned to the pool after the request."""
    from spiderfoot.db.repositories import RepositoryFactory, get_repository_factory
    dbh = (get_repository_factory() or RepositoryFactory(get_app_config().get_config())).create_dbh()
    try:
        yield DocumentStore(dbh)
    finally:
        dbh.close()


@router.get("/documents", summary="List the uploaded documents")
def list_documents(_: str = Depends(get_api_key), store: DocumentStore = Depends(get_document_store)) -> dict:
    """Every document, newest first, with what was found in it and the limits that apply to uploads."""
    return {
        "documents": store.list(),
        "indicator_types": indicators.TYPES,
        "limits": {"file_bytes": extraction.MAX_FILE_BYTES, "documents": MAX_DOCUMENTS, "per_scan": MAX_PER_SCAN},
    }


@router.post("/documents", status_code=201, summary="Upload a document")
async def upload_document(
    request: Request,
    response: Response,
    file: UploadFile = File(..., description="PDF, Word, Excel, PowerPoint, OpenDocument, RTF, email (.eml), web page, "
                                             "photo or plain text, up to 20 MB"),
    _: str = Depends(get_api_key),
    store: DocumentStore = Depends(get_document_store),
) -> dict:
    """Read a file and keep its text, its details and what was found in it. The file itself is not kept.

    A file that was uploaded before is not read again: the answer is the stored document, with status 200.
    """
    data = await file.read(extraction.MAX_FILE_BYTES + 1)
    if len(data) > extraction.MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail=f"The file is larger than {extraction.MAX_FILE_BYTES // 1024 ** 2} MB.")
    if not data:
        raise HTTPException(status_code=422, detail="The file is empty.")
    user = getattr(request.state, "user", None)
    document, new = await run_in_threadpool(_read_and_keep, store, sanitize_filename(file.filename), data,
                                            str(getattr(user, "username", "") or ""))
    if not new:
        response.status_code = 200
    return {**document, "already_uploaded": not new}


def _read_and_keep(store: DocumentStore, name: str, data: bytes, username: str) -> tuple[dict, bool]:
    import hashlib
    known = store.with_hash(hashlib.sha256(data).hexdigest())
    if known:
        return known, False
    if store.count() >= MAX_DOCUMENTS:
        raise HTTPException(status_code=409, detail=f"{MAX_DOCUMENTS} documents are stored, which is the most allowed. "
                                                    "Delete some first.")
    try:
        read = extraction.extract(data, name)
    except extraction.ExtractionError as e:
        raise HTTPException(status_code=_STATUS.get(e.code, 422), detail=e.reason) from e
    found, notes = indicators.limit(indicators.find(read.text, read.metadata))
    read.warnings += notes
    return store.add(name, data, read, found, username), True


@router.get("/documents/{doc_id}", summary="One document, with the start of its text")
def get_document(doc_id: str, _: str = Depends(get_api_key),
                 store: DocumentStore = Depends(get_document_store)) -> dict:
    """A document with the first 20,000 characters of its text."""
    document = store.get(doc_id)
    if document is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return {**document, "text": store.text(doc_id, PREVIEW_CHARS)}


@router.delete("/documents/{doc_id}", summary="Delete a document")
def delete_document(doc_id: str, _: str = Depends(get_api_key),
                    store: DocumentStore = Depends(get_document_store)) -> dict:
    """Delete a document's text and findings. Results that scans already took from it stay in those scans."""
    if not store.delete(doc_id):
        raise HTTPException(status_code=404, detail="Document not found")
    return {"message": "Document deleted"}
