"""Shared helpers: secrets access, input validation, formatting."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any

import streamlit as st
from dotenv import load_dotenv

load_dotenv()  # local development convenience; harmless on Streamlit Cloud


class ValidationError(ValueError):
    """Invalid user input. The message is safe to show to the user."""


DEFAULT_MAX_UPLOAD_MB = 10
MAX_DOCUMENTS_PER_USER = 50

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")


# ----------------------------------------------------------------- secrets
def get_secret(key: str, default: Any = None) -> Any:
    """Read from Streamlit secrets, falling back to environment variables (.env)."""
    value = None
    try:
        value = st.secrets[key]
    except Exception:  # missing key or no secrets file
        value = None
    if value in (None, ""):
        value = os.getenv(key, default)
    return value


def get_max_upload_mb() -> int:
    try:
        return max(1, min(50, int(get_secret("MAX_UPLOAD_MB", DEFAULT_MAX_UPLOAD_MB))))
    except (TypeError, ValueError):
        return DEFAULT_MAX_UPLOAD_MB


def mask_key(key: str) -> str:
    """Never show a full API key; show only the last 4 characters."""
    if not key:
        return ""
    return "••••" + key[-4:] if len(key) > 8 else "••••"


# -------------------------------------------------------------- validation
def require_id(value: Any, label: str = "identifier") -> str:
    """Strict check for Firebase UIDs and document IDs (they are used to build paths)."""
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValidationError(f"Invalid {label}.")
    return value


def require_uid(uid: Any) -> str:
    return require_id(uid, "user identity")


def validate_email(email: str) -> str:
    email = (email or "").strip().lower()
    if len(email) > 254 or not _EMAIL_RE.match(email):
        raise ValidationError("Please enter a valid email address.")
    return email


def validate_password(password: str) -> str:
    password = password or ""
    if len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("Password must be at most 128 characters long.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise ValidationError("Password must contain at least one letter and one number.")
    return password


def validate_display_name(name: str) -> str:
    name = re.sub(r"\s+", " ", (name or "").strip())
    if not 2 <= len(name) <= 60:
        raise ValidationError("Name must be between 2 and 60 characters.")
    return name


def sanitize_filename(name: str) -> str:
    base = os.path.basename((name or "").replace("\\", "/"))
    stem, _ = os.path.splitext(base)
    stem = re.sub(r"[^A-Za-z0-9._ \-]+", "_", stem).strip(" ._") or "document"
    return f"{stem[:100]}.pdf"


def validate_pdf(filename: str, data: bytes) -> str:
    """Validate an upload (extension, size, PDF magic bytes). Returns a safe filename."""
    if not filename or not filename.lower().endswith(".pdf"):
        raise ValidationError("Only PDF files are allowed.")
    if not data:
        raise ValidationError("The file is empty.")
    max_mb = get_max_upload_mb()
    if len(data) > max_mb * 1024 * 1024:
        raise ValidationError(
            f"File is too large ({format_bytes(len(data))}). The maximum allowed size is {max_mb} MB."
        )
    if b"%PDF-" not in data[:1024]:
        raise ValidationError("This file does not look like a valid PDF.")
    return sanitize_filename(filename)


# -------------------------------------------------------------- formatting
def format_bytes(n: int) -> str:
    size = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def format_dt(value: Any) -> str:
    if not isinstance(value, datetime):
        return "—"
    return _aware(value).strftime("%d %b %Y")


def time_ago(value: Any) -> str:
    if not isinstance(value, datetime):
        return "—"
    seconds = int((datetime.now(timezone.utc) - _aware(value)).total_seconds())
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 86400:
        return f"{seconds // 3600} h ago"
    if seconds < 86400 * 30:
        return f"{seconds // 86400} d ago"
    return format_dt(value)
