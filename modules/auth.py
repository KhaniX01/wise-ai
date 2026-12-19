"""Firebase Authentication (email/password) via the Identity Toolkit REST API.

Passwords go straight to Google over HTTPS and are never stored by this app. Every protected
render calls current_user(), which refreshes the token when needed and VERIFIES the ID token
server-side with the Admin SDK; the uid is taken only from the verified token.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import requests
import streamlit as st
from firebase_admin import auth as fb_auth

from modules import database
from modules.firebase_config import get_web_api_key, init_firebase
from modules.utils import (ValidationError, validate_display_name, validate_email,
                           validate_password)

log = logging.getLogger(__name__)

SESSION_KEY = "_auth"
_IDT = "https://identitytoolkit.googleapis.com/v1"
_STS = "https://securetoken.googleapis.com/v1/token"
_REFRESH_MARGIN = 300  # refresh when < 5 minutes remain

_ERRORS = {
    "EMAIL_EXISTS": "An account with this email already exists. Try logging in instead.",
    "INVALID_LOGIN_CREDENTIALS": "Incorrect email or password.",
    "INVALID_PASSWORD": "Incorrect email or password.",
    "EMAIL_NOT_FOUND": "Incorrect email or password.",
    "USER_DISABLED": "This account has been disabled. Please contact support.",
    "TOO_MANY_ATTEMPTS_TRY_LATER": "Too many attempts. Please wait a few minutes and try again.",
    "WEAK_PASSWORD": "That password is too weak. Use at least 8 characters with letters and numbers.",
    "INVALID_EMAIL": "Please enter a valid email address.",
    "OPERATION_NOT_ALLOWED": "Email/password sign-in is not enabled for this Firebase project.",
    "TOKEN_EXPIRED": "Your session expired. Please log in again.",
    "INVALID_REFRESH_TOKEN": "Your session expired. Please log in again.",
    "USER_NOT_FOUND": "Your session expired. Please log in again.",
}


class AuthError(Exception):
    """Authentication failure. The message is safe to show to the user."""


@dataclass(frozen=True)
class AuthUser:
    uid: str
    email: str
    display_name: str


def _post(url: str, payload: dict, *, form: bool = False) -> dict:
    params = {"key": get_web_api_key()}  # kept out of the URL string so it can't leak via errors
    try:
        resp = requests.post(url, params=params, timeout=15,
                             **({"data": payload} if form else {"json": payload}))
    except requests.RequestException:
        raise AuthError("Network error while contacting the authentication service.") from None
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if resp.status_code != 200:
        code = str(body.get("error", {}).get("message", "UNKNOWN")).split(" :")[0].strip()
        log.info("Firebase auth call rejected: %s", code)
        raise AuthError(_ERRORS.get(code, "Authentication failed. Please try again."))
    return body


def _verify(id_token: str) -> dict:
    init_firebase()
    try:
        return fb_auth.verify_id_token(id_token, clock_skew_seconds=10)
    except Exception:  # expired, revoked, malformed, cert fetch failure ...
        raise AuthError("Your session is no longer valid. Please log in again.") from None


def _start_session(body: dict, display_name: str = "") -> AuthUser:
    decoded = _verify(body["idToken"])
    uid = decoded["uid"]
    email = decoded.get("email") or body.get("email", "")
    name = display_name or decoded.get("name") or body.get("displayName") or email.split("@")[0]
    st.session_state[SESSION_KEY] = {
        "uid": uid, "email": email, "display_name": name,
        "id_token": body["idToken"], "refresh_token": body["refreshToken"],
        "expires_at": time.time() + int(body.get("expiresIn", 3600)),
    }
    try:
        database.ensure_user_records(uid, email, name)
    except Exception:
        st.session_state.pop(SESSION_KEY, None)
        raise AuthError("Signed in, but your account data could not be loaded. Please try again.") from None
    return AuthUser(uid, email, name)


# ----------------------------------------------------------------- public API
def sign_up(email: str, password: str, display_name: str) -> AuthUser:
    try:
        email = validate_email(email)
        password = validate_password(password)
        display_name = validate_display_name(display_name)
    except ValidationError as exc:
        raise AuthError(str(exc)) from None
    body = _post(f"{_IDT}/accounts:signUp",
                 {"email": email, "password": password, "returnSecureToken": True})
    try:  # best effort: store display name on the Firebase user
        _post(f"{_IDT}/accounts:update",
              {"idToken": body["idToken"], "displayName": display_name, "returnSecureToken": False})
    except AuthError:
        pass
    user = _start_session(body, display_name)
    database.log_activity(user.uid, "signed_up")
    return user


def login(email: str, password: str) -> AuthUser:
    try:
        email = validate_email(email)
    except ValidationError as exc:
        raise AuthError(str(exc)) from None
    if not password:
        raise AuthError("Please enter your password.")
    body = _post(f"{_IDT}/accounts:signInWithPassword",
                 {"email": email, "password": password, "returnSecureToken": True})
    user = _start_session(body)
    database.log_activity(user.uid, "logged_in")
    return user


def send_password_reset(email: str) -> None:
    """Always succeeds from the caller's view for unknown emails (prevents account enumeration)."""
    try:
        email = validate_email(email)
    except ValidationError as exc:
        raise AuthError(str(exc)) from None
    try:
        _post(f"{_IDT}/accounts:sendOobCode", {"requestType": "PASSWORD_RESET", "email": email})
    except AuthError as exc:
        if str(exc) != _ERRORS["EMAIL_NOT_FOUND"]:
            raise


def _refresh(session: dict) -> None:
    body = _post(_STS, {"grant_type": "refresh_token", "refresh_token": session["refresh_token"]}, form=True)
    session["id_token"] = body["id_token"]
    session["refresh_token"] = body.get("refresh_token", session["refresh_token"])
    session["expires_at"] = time.time() + int(body.get("expires_in", 3600))


def current_user() -> AuthUser | None:
    """Return the verified user for this session, or None (and clear the session) if invalid."""
    session = st.session_state.get(SESSION_KEY)
    if not session:
        return None
    try:
        if time.time() >= session["expires_at"] - _REFRESH_MARGIN:
            _refresh(session)
        decoded = _verify(session["id_token"])
        if decoded["uid"] != session["uid"]:
            raise AuthError("Session mismatch.")
    except (AuthError, KeyError):
        logout()
        return None
    return AuthUser(decoded["uid"], decoded.get("email") or session["email"], session.get("display_name", ""))


def require_user() -> AuthUser:
    """Gate for protected pages: stops the script if nobody is logged in."""
    user = current_user()
    if user is None:
        st.warning("Please log in to continue.")
        st.stop()
    return user


def logout() -> None:
    """Clear the auth session and every per-user cache held in session state."""
    for key in list(st.session_state.keys()):
        del st.session_state[key]


def update_display_name(new_name: str) -> AuthUser:
    user = require_user()
    try:
        new_name = validate_display_name(new_name)
    except ValidationError as exc:
        raise AuthError(str(exc)) from None
    session = st.session_state[SESSION_KEY]
    _post(f"{_IDT}/accounts:update",
          {"idToken": session["id_token"], "displayName": new_name, "returnSecureToken": False})
    session["display_name"] = new_name
    database.update_singleton("users", user.uid, {"display_name": new_name})
    database.update_singleton("user_profiles", user.uid, {"display_name": new_name})
    return AuthUser(user.uid, user.email, new_name)
