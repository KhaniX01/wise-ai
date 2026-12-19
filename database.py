"""Firestore data layer.

SECURITY MODEL: the Admin SDK bypasses Firestore Security Rules, so EVERY function here
(1) takes the uid derived from a verified Firebase ID token (never from a form/browser),
(2) validates it, and (3) either filters by user_id == uid or checks doc.user_id == uid
before touching an existing record. A record owned by someone else behaves exactly like a
record that does not exist (NotFoundError), so ids cannot be probed.
"""
from __future__ import annotations

import functools
import logging
from typing import Any, Iterable

from firebase_admin import firestore
from google.api_core import exceptions as gexc
from google.cloud.firestore_v1.base_query import FieldFilter

from modules.firebase_config import get_db
from modules.utils import ValidationError, require_id, require_uid

log = logging.getLogger(__name__)
SERVER_TS = firestore.SERVER_TIMESTAMP


class DatabaseError(RuntimeError):
    """Database failure. The message is safe to show to the user."""


class NotFoundError(DatabaseError):
    """Record does not exist OR belongs to another user (deliberately indistinguishable)."""


DOC_STATUSES = ("Uploaded", "Processing", "Indexed", "Failed")
APP_STATUSES = ("Planning", "In Progress", "Submitted", "Accepted", "Rejected")
ACTIVE_APP_STATUSES = ("Planning", "In Progress", "Submitted")
CHAT_ROLES = ("user", "assistant")
AI_MODES = ("platform", "personal")

# Collections that hold exactly one record per user (document id == uid).
SINGLETONS = {"users", "user_profiles", "user_ai_settings"}

# Whitelist of client-writable fields. user_id / created_at / updated_at are server-controlled,
# and no field exists for API keys, so a personal Groq key can never be written to Firestore.
SCHEMAS: dict[str, dict[str, set[str]]] = {
    "users": {"fields": {"email", "display_name", "last_login_at"}, "required": {"email"}},
    "user_profiles": {
        "fields": {"display_name", "full_name", "education_level", "degree_program",
                   "current_semester", "cgpa", "country", "graduation_year"},
        "required": set(),
    },
    "documents": {
        "fields": {"filename", "storage_path", "size_bytes", "content_type", "status",
                   "page_count", "chunk_count", "category", "error_message"},
        "required": {"filename", "storage_path", "status"},
    },
    "chat_sessions": {"fields": {"title", "document_ids"}, "required": {"title"}},
    "chat_messages": {"fields": {"session_id", "role", "content", "citations"},
                      "required": {"session_id", "role", "content"}},
    "saved_opportunities": {
        "fields": {"opportunity_id", "title", "organization", "country", "deadline", "kind", "source"},
        "required": {"opportunity_id", "title"},
    },
    "applications": {
        "fields": {"opportunity_name", "organization", "deadline", "status", "progress", "notes"},
        "required": {"opportunity_name", "status"},
    },
    "activity_logs": {"fields": {"action", "detail"}, "required": {"action"}},
    "user_ai_settings": {"fields": {"mode", "model"}, "required": set()},
}

_INT_RANGES = {
    "size_bytes": (0, 10**9), "page_count": (0, 100_000), "chunk_count": (0, 1_000_000),
    "current_semester": (0, 30), "graduation_year": (1950, 2100),
}
_LONG_TEXT = {"notes": 5000, "content": 20000, "error_message": 1000}
_ORDERABLE = {"created_at", "updated_at"}


# ------------------------------------------------------------------ plumbing
def _wrap(fn):
    @functools.wraps(fn)
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (DatabaseError, ValidationError):
            raise
        except gexc.AlreadyExists:
            raise DatabaseError("That record already exists.") from None
        except gexc.FailedPrecondition as exc:
            log.error("Missing Firestore index or precondition failed: %s", exc)
            raise DatabaseError(
                "This query needs a Firestore index. Deploy firestore.indexes.json "
                "(firebase deploy --only firestore:indexes); the server log has a direct link."
            ) from None
        except gexc.GoogleAPIError as exc:
            log.error("Firestore error in %s: %s", fn.__name__, exc.__class__.__name__)
            raise DatabaseError("The database request failed. Please try again.") from None

    return inner


def _check_value(collection: str, key: str, value: Any) -> Any:
    if value is SERVER_TS:  # internal use only
        return value
    if key == "status":
        allowed = DOC_STATUSES if collection == "documents" else APP_STATUSES
        if value not in allowed:
            raise ValidationError(f"Status must be one of: {', '.join(allowed)}.")
        return value
    if key == "role":
        if value not in CHAT_ROLES:
            raise ValidationError("Invalid message role.")
        return value
    if key == "mode":
        if value not in AI_MODES:
            raise ValidationError("Invalid AI mode.")
        return value
    if key == "progress":
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
            raise ValidationError("Progress must be a whole number from 0 to 100.")
        return value
    if key == "cgpa":
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10:
            raise ValidationError("CGPA must be a number between 0 and 10.")
        return float(value)
    if key in _INT_RANGES:
        if value is None:
            return None
        lo, hi = _INT_RANGES[key]
        if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
            raise ValidationError(f"{key.replace('_', ' ').title()} must be a whole number between {lo} and {hi}.")
        return value
    if key == "document_ids":
        if not isinstance(value, list) or len(value) > 50:
            raise ValidationError("Invalid document list.")
        return [require_id(v, "document id") for v in value]
    if key == "citations":
        if not isinstance(value, list) or len(value) > 20:
            raise ValidationError("Invalid citations.")
        out = []
        for c in value:
            if not isinstance(c, dict):
                raise ValidationError("Invalid citation.")
            out.append({
                "document_id": str(c.get("document_id", ""))[:128],
                "filename": str(c.get("filename", ""))[:200],
                "page": int(c.get("page", 0) or 0),
                "snippet": str(c.get("snippet", ""))[:500],
            })
        return out
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{key.replace('_', ' ').title()} must be text.")
    value = value.strip()
    if len(value) > _LONG_TEXT.get(key, 500):
        raise ValidationError(f"{key.replace('_', ' ').title()} is too long.")
    return value


def _validate(collection: str, data: dict, *, creating: bool) -> dict:
    if collection not in SCHEMAS:
        raise ValidationError("Unknown collection.")
    if not isinstance(data, dict):
        raise ValidationError("Invalid data.")
    schema = SCHEMAS[collection]
    unknown = set(data) - schema["fields"]
    if unknown:
        raise ValidationError(f"Unexpected field(s): {', '.join(sorted(unknown))}.")
    if creating:
        missing = [f for f in schema["required"] if data.get(f) in (None, "")]
        if missing:
            raise ValidationError(f"Missing required field(s): {', '.join(sorted(missing))}.")
    return {k: _check_value(collection, k, v) for k, v in data.items()}


def _to_dict(snap) -> dict:
    d = snap.to_dict() or {}
    d["id"] = snap.id
    return d


def _owned(collection: str, uid: str, doc_id: str):
    """Return (ref, snapshot) only if the record exists AND belongs to uid."""
    uid = require_uid(uid)
    ref = get_db().collection(collection).document(require_id(doc_id, "record id"))
    snap = ref.get()
    if not snap.exists or (snap.to_dict() or {}).get("user_id") != uid:
        raise NotFoundError("Record not found.")
    return ref, snap


def new_id(collection: str) -> str:
    if collection not in SCHEMAS:
        raise ValidationError("Unknown collection.")
    return get_db().collection(collection).document().id


# ---------------------------------------------------------------------- CRUD
@_wrap
def create(collection: str, uid: str, data: dict, doc_id: str | None = None) -> str:
    uid = require_uid(uid)
    clean = _validate(collection, data, creating=True)
    if collection in SINGLETONS:
        doc_id = uid
    col = get_db().collection(collection)
    ref = col.document(require_id(doc_id, "record id")) if doc_id else col.document()
    clean.update(user_id=uid, created_at=SERVER_TS, updated_at=SERVER_TS)
    ref.create(clean)  # raises AlreadyExists rather than overwrite
    return ref.id


@_wrap
def get(collection: str, uid: str, doc_id: str) -> dict | None:
    try:
        _, snap = _owned(collection, uid, doc_id)
    except NotFoundError:
        return None
    return _to_dict(snap)


@_wrap
def update(collection: str, uid: str, doc_id: str, changes: dict) -> None:
    clean = _validate(collection, changes, creating=False)
    ref, _ = _owned(collection, uid, doc_id)
    if clean:
        ref.update({**clean, "updated_at": SERVER_TS})


@_wrap
def delete(collection: str, uid: str, doc_id: str) -> None:
    ref, _ = _owned(collection, uid, doc_id)
    ref.delete()


def _user_query(collection: str, uid: str, filters: Iterable[tuple[str, Any]] | None):
    if collection not in SCHEMAS:
        raise ValidationError("Unknown collection.")
    uid = require_uid(uid)
    q = get_db().collection(collection).where(filter=FieldFilter("user_id", "==", uid))
    for field, value in filters or ():
        if field not in SCHEMAS[collection]["fields"]:
            raise ValidationError("Invalid filter.")
        q = q.where(filter=FieldFilter(field, "==", value))
    return q


@_wrap
def list_records(collection: str, uid: str, *, order_by: str | None = "created_at",
                 descending: bool = True, limit: int = 100,
                 filters: Iterable[tuple[str, Any]] | None = None) -> list[dict]:
    q = _user_query(collection, uid, filters)
    if order_by:
        if order_by not in _ORDERABLE:
            raise ValidationError("Invalid sort field.")
        q = q.order_by(order_by, direction=firestore.Query.DESCENDING if descending
                       else firestore.Query.ASCENDING)
    return [_to_dict(s) for s in q.limit(max(1, min(int(limit), 500))).stream()]


@_wrap
def count_records(collection: str, uid: str, filters: Iterable[tuple[str, Any]] | None = None) -> int:
    result = _user_query(collection, uid, filters).count().get()
    return int(result[0][0].value)


def _delete_query(q) -> None:
    db = get_db()
    while True:
        snaps = list(q.limit(400).stream())
        if not snaps:
            return
        batch = db.batch()
        for s in snaps:
            batch.delete(s.reference)
        batch.commit()


# ------------------------------------------------------------- user bootstrap
@_wrap
def ensure_user_records(uid: str, email: str, display_name: str = "") -> None:
    """Idempotently create users / user_profiles / user_ai_settings records for a verified uid."""
    uid = require_uid(uid)
    db = get_db()
    base = {"user_id": uid}

    uref = db.collection("users").document(uid)
    if uref.get().exists:
        uref.update({"email": email, "last_login_at": SERVER_TS, "updated_at": SERVER_TS})
    else:
        uref.set({**base, "email": email, "display_name": display_name,
                  "last_login_at": SERVER_TS, "created_at": SERVER_TS, "updated_at": SERVER_TS})

    defaults = {
        "user_profiles": {"display_name": display_name, "full_name": display_name, "education_level": "",
                          "degree_program": "", "current_semester": None, "cgpa": None,
                          "country": "", "graduation_year": None},
        "user_ai_settings": {"mode": "platform", "model": ""},
    }
    for coll, values in defaults.items():
        ref = db.collection(coll).document(uid)
        if not ref.get().exists:
            ref.set({**base, **values, "created_at": SERVER_TS, "updated_at": SERVER_TS})


def get_singleton(collection: str, uid: str) -> dict | None:
    if collection not in SINGLETONS:
        raise ValidationError("Not a per-user record.")
    return get(collection, uid, uid)


def update_singleton(collection: str, uid: str, changes: dict) -> None:
    if collection not in SINGLETONS:
        raise ValidationError("Not a per-user record.")
    update(collection, uid, uid, changes)


# ----------------------------------------------------------------- documents
def set_document_status(uid: str, doc_id: str, status: str, **extra: Any) -> None:
    update("documents", uid, doc_id, {"status": status, **extra})


# ---------------------------------------------------------------------- chat
def create_chat_session(uid: str, title: str = "New chat", document_ids: list[str] | None = None) -> str:
    return create("chat_sessions", uid, {"title": title or "New chat", "document_ids": document_ids or []})


@_wrap
def add_chat_message(uid: str, session_id: str, role: str, content: str,
                     citations: list[dict] | None = None) -> str:
    ref, _ = _owned("chat_sessions", uid, session_id)  # session must belong to uid
    data = {"session_id": session_id, "role": role, "content": content}
    if citations:
        data["citations"] = citations
    msg_id = create("chat_messages", uid, data)
    ref.update({"updated_at": SERVER_TS})
    return msg_id


def list_chat_messages(uid: str, session_id: str, limit: int = 200) -> list[dict]:
    if get("chat_sessions", uid, session_id) is None:
        raise NotFoundError("Chat not found.")
    return list_records("chat_messages", uid, order_by="created_at", descending=False,
                        limit=limit, filters=[("session_id", session_id)])


@_wrap
def clear_chat_messages(uid: str, session_id: str) -> None:
    _owned("chat_sessions", uid, session_id)
    _delete_query(_user_query("chat_messages", uid, [("session_id", session_id)]))


@_wrap
def delete_chat_session(uid: str, session_id: str) -> None:
    ref, _ = _owned("chat_sessions", uid, session_id)
    _delete_query(_user_query("chat_messages", uid, [("session_id", session_id)]))
    ref.delete()


# ------------------------------------------------------------ activity & stats
def log_activity(uid: str, action: str, detail: str = "") -> None:
    """Best-effort audit trail; never breaks the calling feature."""
    try:
        create("activity_logs", uid, {"action": action, "detail": detail})
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not write activity log: %s", exc.__class__.__name__)


def dashboard_stats(uid: str) -> dict[str, int]:
    """'Active' applications = Planning + In Progress + Submitted (not yet decided)."""
    return {
        "documents": count_records("documents", uid),
        "questions": count_records("chat_messages", uid, [("role", "user")]),
        "saved": count_records("saved_opportunities", uid),
        "active_applications": sum(
            count_records("applications", uid, [("status", s)]) for s in ACTIVE_APP_STATUSES
        ),
    }
