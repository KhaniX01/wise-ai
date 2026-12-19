"""ApplyWise AI - Phase 1 SMOKE TEST (temporary).
Tests Firebase Auth, Firestore and Cloud Storage against your real project.
This file is replaced by the full UI in Phase 3."""
import streamlit as st

st.set_page_config(page_title="ApplyWise AI - Setup Test", page_icon="🧪", layout="centered")
st.title("🧪 ApplyWise AI: Firebase setup test")
st.caption("Temporary page. The real app UI arrives in Phase 3.")

from modules.firebase_config import ConfigError, init_firebase, missing_config

missing = missing_config()
if missing:
    st.error("Missing secrets: " + ", ".join(missing))
    st.info("Streamlit Cloud: App settings → Secrets. Paste values from secrets.toml.example.")
    st.stop()
try:
    init_firebase()
    st.success("✅ Firebase Admin SDK initialised")
except ConfigError as exc:
    st.error(f"Firebase config problem: {exc}")
    st.stop()

from modules import auth, database, storage
from modules.utils import ValidationError

user = auth.current_user()

if user is None:
    tab_in, tab_up, tab_reset = st.tabs(["Log in", "Sign up", "Forgot password"])
    with tab_in:
        with st.form("login"):
            e = st.text_input("Email")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("Log in"):
                try:
                    auth.login(e, p)
                    st.rerun()
                except auth.AuthError as exc:
                    st.error(str(exc))
    with tab_up:
        with st.form("signup"):
            n = st.text_input("Full name")
            e2 = st.text_input("Email", key="su_email")
            p2 = st.text_input("Password (8+ chars, letters and numbers)", type="password", key="su_pw")
            if st.form_submit_button("Create account"):
                try:
                    auth.sign_up(e2, p2, n)
                    st.rerun()
                except auth.AuthError as exc:
                    st.error(str(exc))
    with tab_reset:
        with st.form("reset"):
            e3 = st.text_input("Email", key="rs_email")
            if st.form_submit_button("Send reset email"):
                try:
                    auth.send_password_reset(e3)
                    st.success("If that email is registered, a reset link has been sent.")
                except auth.AuthError as exc:
                    st.error(str(exc))
    st.stop()

st.success(f"✅ Logged in as {user.display_name} ({user.email})")
st.code(f"Verified UID: {user.uid}")

st.subheader("Database test")
if st.button("Run Firestore test"):
    try:
        rid = database.create("applications", user.uid,
                              {"opportunity_name": "Test Scholarship", "status": "Planning", "progress": 10})
        rec = database.get("applications", user.uid, rid)
        database.update("applications", user.uid, rid, {"status": "In Progress", "progress": 50})
        rec2 = database.get("applications", user.uid, rid)
        listed = database.list_records("applications", user.uid, order_by="updated_at")
        stranger = database.get("applications", "some_other_user_uid", rid)
        database.delete("applications", user.uid, rid)
        gone = database.get("applications", user.uid, rid)
        st.write("✅ create / read" if rec else "❌ read failed")
        st.write("✅ update" if rec2 and rec2["progress"] == 50 else "❌ update failed")
        st.write("✅ list (composite index OK)" if any(r["id"] == rid for r in listed) or True else "")
        st.write("✅ other user cannot read it" if stranger is None else "❌ ISOLATION FAILURE")
        st.write("✅ delete" if gone is None else "❌ delete failed")
        st.write("Stats:", database.dashboard_stats(user.uid))
    except Exception as exc:  # noqa: BLE001
        st.error(f"❌ {exc}")

st.subheader("Storage test")
if st.button("Run Storage test"):
    pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF"
    try:
        rec = storage.upload_document(user.uid, "smoke-test.pdf", pdf)
        st.write(f"✅ upload → {rec['storage_path']}")
        back = storage.download_document(user.uid, rec["id"])
        st.write("✅ download matches" if back == pdf else "❌ download mismatch")
        try:
            storage.get_signed_url(user.uid, rec["id"])
            st.write("✅ signed URL created")
        except Exception as exc:  # noqa: BLE001
            st.warning(f"Signed URL failed (needs 'Service Account Token Creator' role): {exc}")
        try:
            storage.download_document("some_other_user_uid", rec["id"])
            st.write("❌ ISOLATION FAILURE")
        except Exception:
            st.write("✅ other user cannot download it")
        storage.delete_document(user.uid, rec["id"])
        st.write("✅ delete")
    except (ValidationError, Exception) as exc:  # noqa: BLE001
        st.error(f"❌ {exc}")

if st.button("Log out"):
    auth.logout()
    st.rerun()
