"""Firebase Admin SDK initialisation (server-side only). Credentials come from Streamlit Secrets."""
from __future__ import annotations

import json

import firebase_admin
import streamlit as st
from firebase_admin import credentials, firestore, storage

from modules.utils import get_secret


class ConfigError(RuntimeError):
    """Missing or malformed configuration. The message never contains secret values."""


REQUIRED_SECRETS = (
    "FIREBASE_API_KEY",
    "FIREBASE_PROJECT_ID",
    "FIREBASE_STORAGE_BUCKET",
    "FIREBASE_SERVICE_ACCOUNT",
)
_SA_REQUIRED = ("type", "project_id", "private_key", "client_email")


def missing_config() -> list[str]:
    """Names of required secrets that are not set (for a friendly setup screen)."""
    return [k for k in REQUIRED_SECRETS if not get_secret(k)]


def get_service_account() -> dict:
    raw = get_secret("FIREBASE_SERVICE_ACCOUNT")
    if not raw:
        raise ConfigError("FIREBASE_SERVICE_ACCOUNT is not configured in Streamlit Secrets.")
    if isinstance(raw, str):
        try:
            info = json.loads(raw, strict=False)  # strict=False tolerates raw newlines in private_key
        except json.JSONDecodeError:
            raise ConfigError("FIREBASE_SERVICE_ACCOUNT is not valid JSON.") from None
    else:
        try:
            info = dict(raw)  # a TOML table
        except (TypeError, ValueError):
            raise ConfigError("FIREBASE_SERVICE_ACCOUNT has an unsupported format.") from None
    missing = [f for f in _SA_REQUIRED if not info.get(f)]
    if missing:
        raise ConfigError(f"FIREBASE_SERVICE_ACCOUNT is missing fields: {', '.join(missing)}.")
    if isinstance(info["private_key"], str):
        info["private_key"] = info["private_key"].replace("\\n", "\n")
    return info


@st.cache_resource(show_spinner=False)
def init_firebase() -> firebase_admin.App:
    if firebase_admin._apps:
        return firebase_admin.get_app()
    info = get_service_account()
    bucket = get_secret("FIREBASE_STORAGE_BUCKET")
    if not bucket:
        raise ConfigError("FIREBASE_STORAGE_BUCKET is not configured.")
    try:
        return firebase_admin.initialize_app(
            credentials.Certificate(info),
            {"storageBucket": bucket, "projectId": info["project_id"]},
        )
    except ValueError:
        raise ConfigError("Firebase service account credentials were rejected. Check the JSON.") from None


@st.cache_resource(show_spinner=False)
def get_db():
    init_firebase()
    return firestore.client()


def get_bucket():
    init_firebase()
    return storage.bucket()


def get_web_api_key() -> str:
    key = get_secret("FIREBASE_API_KEY")
    if not key:
        raise ConfigError("FIREBASE_API_KEY is not configured.")
    return str(key)
