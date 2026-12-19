"""Firebase Cloud Storage for PDFs: users/{uid}/documents/{document_id}/{filename}.

Every operation re-checks ownership through Firestore metadata AND verifies the storage path
sits inside the caller's own folder. Nothing is written to Streamlit's local filesystem.
"""
from __future__ import annotations

import logging
from datetime import timedelta

from google.api_core import exceptions as gexc

from modules import database
from modules.firebase_config import get_bucket
from modules.utils import MAX_DOCUMENTS_PER_USER, ValidationError, require_uid, validate_pdf

log = logging.getLogger(__name__)
SIGNED_URL_MINUTES = 15


class StorageError(RuntimeError):
    """Storage failure. The message is safe to show to the user."""


def _path(uid: str, doc_id: str, filename: str) -> str:
    return f"users/{uid}/documents/{doc_id}/{filename}"


def _assert_in_user_folder(uid: str, path: str) -> None:
    if not isinstance(path, str) or ".." in path or not path.startswith(f"users/{uid}/documents/"):
        raise StorageError("Access denied.")


def _delete_blob_quietly(blob) -> None:
    try:
        blob.delete()
    except gexc.NotFound:
        pass
    except gexc.GoogleAPIError as exc:
        log.warning("Orphaned blob cleanup failed: %s", exc.__class__.__name__)


def upload_document(uid: str, filename: str, data: bytes, category: str = "General") -> dict:
    """Validate, store the PDF in Cloud Storage, then create the Firestore metadata record."""
    uid = require_uid(uid)
    safe_name = validate_pdf(filename, data)
    if database.count_records("documents", uid) >= MAX_DOCUMENTS_PER_USER:
        raise ValidationError(f"You can store up to {MAX_DOCUMENTS_PER_USER} documents. Delete one to add more.")

    doc_id = database.new_id("documents")
    path = _path(uid, doc_id, safe_name)
    blob = get_bucket().blob(path)
    try:
        blob.upload_from_string(data, content_type="application/pdf")
    except gexc.GoogleAPIError as exc:
        log.error("Upload failed: %s", exc.__class__.__name__)
        raise StorageError("Could not upload the file. Please try again.") from None

    try:
        database.create("documents", uid, {
            "filename": safe_name, "storage_path": path, "size_bytes": len(data),
            "content_type": "application/pdf", "status": "Uploaded",
            "page_count": 0, "chunk_count": 0, "category": category or "General",
        }, doc_id=doc_id)
    except Exception:
        _delete_blob_quietly(blob)  # no orphan files if the metadata write fails
        raise
    database.log_activity(uid, "document_uploaded", safe_name)
    return database.get("documents", uid, doc_id)  # type: ignore[return-value]


def _owned_record(uid: str, doc_id: str) -> dict:
    uid = require_uid(uid)
    rec = database.get("documents", uid, doc_id)  # ownership enforced here
    if rec is None:
        raise StorageError("Document not found.")
    _assert_in_user_folder(uid, rec.get("storage_path", ""))
    return rec


def download_document(uid: str, doc_id: str) -> bytes:
    rec = _owned_record(uid, doc_id)
    try:
        return get_bucket().blob(rec["storage_path"]).download_as_bytes()
    except gexc.NotFound:
        raise StorageError("The stored file is missing.") from None
    except gexc.GoogleAPIError as exc:
        log.error("Download failed: %s", exc.__class__.__name__)
        raise StorageError("Could not read the file. Please try again.") from None


def get_signed_url(uid: str, doc_id: str, minutes: int = SIGNED_URL_MINUTES) -> str:
    rec = _owned_record(uid, doc_id)
    try:
        return get_bucket().blob(rec["storage_path"]).generate_signed_url(
            version="v4", expiration=timedelta(minutes=max(1, min(minutes, 60))), method="GET")
    except Exception as exc:  # noqa: BLE001
        log.error("Signed URL failed: %s", exc.__class__.__name__)
        raise StorageError("Could not create a secure link.") from None


def delete_document(uid: str, doc_id: str) -> None:
    """Delete the stored PDF and its metadata. (Vector data is dropped by rag_engine in Phase 2.)"""
    rec = _owned_record(uid, doc_id)
    _delete_blob_quietly(get_bucket().blob(rec["storage_path"]))
    database.delete("documents", uid, doc_id)
    database.log_activity(uid, "document_deleted", rec.get("filename", ""))
