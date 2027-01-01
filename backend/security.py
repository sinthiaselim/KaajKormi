"""Secure Session Management, Two-Step Authentication (2FA), CSRF, and RBAC.

Every session token is stored ONLY as a SHA-256 hash in the database, bound to
IP/User-Agent HMAC hashes, protected by an HMAC-SHA256 row tag, rotated on login
and privilege changes, and enforced with idle + absolute expiration timeouts.
"""

import os
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import flash, g, redirect, request, session as flask_session, url_for

from crypto.kms import (
    compute_mac,
    encrypt_pii,
    log_audit_event,
    mac_for_challenge,
    mac_for_session,
    mac_for_user,
    safe_decrypt_pii,
)
from crypto.sha256_utils import (
    constant_time_equals,
    hash_otp,
    hmac_sha256_hex,
    random_hex,
    random_otp,
    random_token,
    sha256_hex,
    verify_otp_hash,
)
from db import get_db_connection

SESSION_COOKIE_NAME = "kk_session_token"
PENDING_2FA_COOKIE_NAME = "kk_2fa_challenge"
IDLE_TIMEOUT_MINUTES = int(os.environ.get("SESSION_IDLE_MINUTES", "30"))
ABSOLUTE_TIMEOUT_MINUTES = int(os.environ.get("SESSION_ABSOLUTE_MINUTES", "120"))
OTP_TTL_MINUTES = int(os.environ.get("OTP_TTL_MINUTES", "5"))
OTP_MAX_ATTEMPTS = 5
STRICT_IP_BINDING = os.environ.get("STRICT_IP_BINDING", "false").lower() == "true"
DEMO_SHOW_OTP = os.environ.get("DEMO_SHOW_OTP", "false").lower() == "true"
SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"

# Role-Based Access Control (RBAC) permission matrix
ROLE_PERMISSIONS = {
    "customer": {
        "view_workers",
        "request_service",
        "make_payment",
        "submit_review",
        "manage_own_posts",
        "manage_own_profile",
        "send_messages",
    },
    "worker": {
        "view_workers",
        "manage_assigned_requests",
        "confirm_payment",
        "manage_own_posts",
        "manage_own_profile",
        "send_messages",
    },
    "admin": {
        "view_workers",
        "manage_own_posts",
        "manage_any_post",
        "manage_own_profile",
        "manage_users",
        "manage_kms",
        "rotate_keys",
        "view_audit_logs",
        "manage_sessions",
        "verify_integrity",
        "send_messages",
    },
}


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role or "", set())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_dt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_dt(s) -> datetime:
    if isinstance(s, datetime):
        return s if s.tzinfo else s.replace(tzinfo=timezone.utc)
    return datetime.strptime(str(s)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def client_ua() -> str:
    return request.headers.get("User-Agent", "unknown")


def hash_client_context(binding_salt: str):
    """Bind IP and User-Agent with a per-session/per-challenge salt so DB MAC key
    rotation does not falsely trigger session-hijack revocation, while preventing
    cross-session correlation of client fingerprints."""
    ip_hash = hmac_sha256_hex(binding_salt, f"sess_ip:{client_ip()}")
    ua_hash = hmac_sha256_hex(binding_salt, f"sess_ua:{client_ua()}")
    return ip_hash, ua_hash


# --- Server-Side Secure Session Management ---

def create_session(conn, user_id: int, role: str) -> tuple:
    """Create a fresh server-side session token (rotation prevents fixation)."""
    raw_token = random_token(32)
    token_hash = sha256_hex(raw_token)
    csrf_token = random_hex(32)
    ip_hash, ua_hash = hash_client_context(csrf_token)
    now = _utc_now()
    expires_at = _fmt_dt(now + timedelta(minutes=ABSOLUTE_TIMEOUT_MINUTES))
    now_str = _fmt_dt(now)

    row_data = {
        "token_hash": token_hash,
        "user_id": user_id,
        "role": role,
        "csrf_token": csrf_token,
        "ip_address_hash": ip_hash,
        "browser_hash": ua_hash,
        "expires_at": expires_at,
        "is_revoked": 0,
    }
    integrity_tag = mac_for_session(conn, row_data)

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO sessions
            (token_hash, user_id, role, csrf_token, ip_address_hash, browser_hash,
             created_at, last_activity, expires_at, is_revoked, integrity_tag)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s)
        """,
        (token_hash, user_id, role, csrf_token, ip_hash, ua_hash, now_str, now_str, expires_at, integrity_tag),
    )
    cur.close()
    return raw_token, csrf_token, expires_at


def attach_session_cookie(response, raw_token: str):
    response.set_cookie(
        SESSION_COOKIE_NAME,
        raw_token,
        httponly=True,
        samesite="Lax",
        secure=SESSION_COOKIE_SECURE,
        max_age=ABSOLUTE_TIMEOUT_MINUTES * 60,
        path="/",
    )
    return response


def clear_session_cookie(response):
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(PENDING_2FA_COOKIE_NAME, path="/")
    return response


def revoke_session_by_token(conn, raw_token: str):
    if not raw_token:
        return
    token_hash = sha256_hex(raw_token)
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM sessions WHERE token_hash = %s", (token_hash,))
    row = cur.fetchone()
    if row:
        row["is_revoked"] = 1
        new_mac = mac_for_session(conn, row)
        cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (new_mac, row["id"]))
    cur.close()


def revoke_session_by_id(conn, session_id: int, actor_id=None, owner_only_user_id=None) -> bool:
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM sessions WHERE id = %s", (session_id,))
    row = cur.fetchone()
    if not row:
        cur.close()
        return False
    if owner_only_user_id is not None and row["user_id"] != owner_only_user_id:
        cur.close()
        return False
    row["is_revoked"] = 1
    new_mac = mac_for_session(conn, row)
    cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (new_mac, session_id))
    cur.close()
    log_audit_event(conn, actor_id, "session_revoked", f"session:{session_id}", f"Revoked session for user_id={row['user_id']}", client_ip())
    conn.commit()
    return True


def revoke_all_user_sessions(conn, user_id: int, actor_id=None):
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM sessions WHERE user_id = %s AND is_revoked = 0", (user_id,))
    for row in cur.fetchall():
        row["is_revoked"] = 1
        new_mac = mac_for_session(conn, row)
        cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (new_mac, row["id"]))
    cur.close()
    log_audit_event(conn, actor_id, "sessions_revoked_all", f"user:{user_id}", "All active sessions revoked", client_ip())


def load_current_session():
    """Validate incoming server-side session cookie, MAC, timeouts, and UA/IP binding."""
    g.current_user = None
    g.current_session = None
    g.csrf_token = flask_session.get("_anon_csrf")
    if not g.csrf_token:
        g.csrf_token = random_hex(32)
        flask_session["_anon_csrf"] = g.csrf_token

    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        # Clear any stale Flask display mirrors
        flask_session.pop("user_id", None)
        flask_session.pop("user_name", None)
        flask_session.pop("role", None)
        return

    conn = get_db_connection()
    if conn is None:
        return

    try:
        token_hash = sha256_hex(raw_token)
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM sessions WHERE token_hash = %s", (token_hash,))
        sess_row = cur.fetchone()
        if not sess_row or sess_row.get("is_revoked"):
            cur.close()
            _clear_display_session()
            return

        # 1. Verify HMAC integrity of session row
        expected_mac = mac_for_session(conn, sess_row)
        if not constant_time_equals(expected_mac, sess_row.get("integrity_tag") or ""):
            sess_row["is_revoked"] = 1
            rev_mac = mac_for_session(conn, sess_row)
            cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (rev_mac, sess_row["id"]))
            log_audit_event(conn, sess_row["user_id"], "mac_tamper_detected", f"session:{sess_row['id']}", "Session row HMAC mismatch", client_ip())
            conn.commit()
            cur.close()
            _clear_display_session()
            return

        # 2. Check absolute and idle expiration
        now = _utc_now()
        expires_at = _parse_dt(sess_row["expires_at"])
        last_activity = _parse_dt(sess_row["last_activity"])
        if now > expires_at or (now - last_activity) > timedelta(minutes=IDLE_TIMEOUT_MINUTES):
            sess_row["is_revoked"] = 1
            rev_mac = mac_for_session(conn, sess_row)
            cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (rev_mac, sess_row["id"]))
            conn.commit()
            cur.close()
            _clear_display_session()
            return

        # 3. Anti-hijacking binding checks (User-Agent always, IP optional via STRICT_IP_BINDING)
        ip_hash, ua_hash = hash_client_context(sess_row["csrf_token"])
        ua_ok = constant_time_equals(ua_hash, sess_row["browser_hash"])
        ip_ok = constant_time_equals(ip_hash, sess_row["ip_address_hash"])
        if not ua_ok or (STRICT_IP_BINDING and not ip_ok):
            sess_row["is_revoked"] = 1
            rev_mac = mac_for_session(conn, sess_row)
            cur.execute("UPDATE sessions SET is_revoked = 1, integrity_tag = %s WHERE id = %s", (rev_mac, sess_row["id"]))
            log_audit_event(
                conn,
                sess_row["user_id"],
                "session_hijack_detected",
                f"session:{sess_row['id']}",
                f"Binding mismatch (ua_ok={ua_ok}, ip_ok={ip_ok})",
                client_ip(),
            )
            conn.commit()
            cur.close()
            _clear_display_session()
            return

        # 4. Load user and verify active + HMAC
        cur.execute("SELECT * FROM users WHERE id = %s", (sess_row["user_id"],))
        user_row = cur.fetchone()
        if not user_row or not user_row.get("is_active"):
            cur.close()
            _clear_display_session()
            return

        user_mac_ok = constant_time_equals(mac_for_user(conn, user_row), user_row.get("integrity_tag") or "")
        dec_name = safe_decrypt_pii(conn, user_row["name"], "[MAC/DECRYPT ERROR]")
        dec_email = safe_decrypt_pii(conn, user_row["email"], "[MAC/DECRYPT ERROR]")
        dec_phone = safe_decrypt_pii(conn, user_row["phone"], "") if user_row.get("phone") else ""
        dec_address = safe_decrypt_pii(conn, user_row["address"], "") if user_row.get("address") else ""

        # Touch last_activity periodically (> 60s) to limit DB write churn
        if (now - last_activity).total_seconds() >= 60:
            cur.execute("UPDATE sessions SET last_activity = %s WHERE id = %s", (_fmt_dt(now), sess_row["id"]))
            conn.commit()

        cur.close()

        g.current_session = sess_row
        g.csrf_token = sess_row["csrf_token"]
        g.current_user = {
            "id": user_row["id"],
            "name": dec_name,
            "email": dec_email,
            "phone": dec_phone,
            "address": dec_address,
            "role": user_row["role"],
            "loyalty_points": user_row.get("loyalty_points", 0),
            "mac_valid": user_mac_ok,
        }
        # Mirror display-only info into flask session so existing Jinja snippets stay clean
        # (Authorization NEVER trusts flask_session — it only trusts g.current_user/g.current_session!)
        flask_session["user_id"] = user_row["id"]
        flask_session["user_name"] = dec_name
        flask_session["role"] = user_row["role"]
    finally:
        conn.close()


def _clear_display_session():
    flask_session.pop("user_id", None)
    flask_session.pop("user_name", None)
    flask_session.pop("role", None)


def validate_csrf() -> bool:
    """Validate CSRF token on state-changing requests."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return True
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    expected = getattr(g, "csrf_token", "") or ""
    if not expected or not submitted:
        return False
    return constant_time_equals(submitted, expected)


# --- Two-Step Authentication (2FA) ---

def create_2fa_challenge(conn, user_id: int) -> dict:
    """Create a short-lived 2FA OTP challenge (salted hash + RSA-encrypted reference)."""
    raw_challenge_token = random_token(32)
    challenge_token_hash = sha256_hex(raw_challenge_token)
    otp = random_otp(6)
    otp_salt, otp_hash = hash_otp(otp)
    otp_encrypted = encrypt_pii(conn, otp)
    ip_hash, ua_hash = hash_client_context(challenge_token_hash)
    now = _utc_now()
    expires_at = _fmt_dt(now + timedelta(minutes=OTP_TTL_MINUTES))
    now_str = _fmt_dt(now)

    row_data = {
        "challenge_token_hash": challenge_token_hash,
        "user_id": user_id,
        "otp_salt": otp_salt,
        "otp_hash": otp_hash,
        "encrypted_otp": otp_encrypted,
        "expires_at": expires_at,
        "used": 0,
    }
    integrity_tag = mac_for_challenge(conn, row_data)

    pending_cur = conn.cursor(dictionary=True)
    pending_cur.execute("SELECT * FROM two_factor_challenges WHERE user_id = %s AND used = 0", (user_id,))
    pending_challenges = pending_cur.fetchall()
    pending_cur.close()

    cur = conn.cursor()
    for pending in pending_challenges:
        if not constant_time_equals(mac_for_challenge(conn, pending), pending.get("integrity_tag") or ""):
            cur.close()
            raise RuntimeError(f"Cannot replace challenge {pending['id']}: integrity check failed.")
        pending["used"] = 1
        pending_tag = mac_for_challenge(conn, pending)
        cur.execute(
            "UPDATE two_factor_challenges SET used = 1, integrity_tag = %s WHERE id = %s",
            (pending_tag, pending["id"]),
        )

    cur.execute(
        """
        INSERT INTO two_factor_challenges
            (challenge_token_hash, user_id, otp_salt, otp_hash, encrypted_otp,
             attempts, expires_at, used, ip_address_hash, browser_hash, created_at, integrity_tag)
        VALUES (%s, %s, %s, %s, %s, 0, %s, 0, %s, %s, %s, %s)
        """,
        (challenge_token_hash, user_id, otp_salt, otp_hash, otp_encrypted, expires_at, ip_hash, ua_hash, now_str, integrity_tag),
    )
    cur.close()
    log_audit_event(conn, user_id, "2fa_sent", f"user:{user_id}", "2FA OTP challenge generated (RSA-encrypted)", client_ip())
    conn.commit()

    # Out-of-band simulation: print OTP to server console
    print(f"[2FA] Verification code for user_id={user_id}: {otp} (expires in {OTP_TTL_MINUTES} min)")

    return {
        "raw_challenge_token": raw_challenge_token,
        "otp": otp,
        "expires_at": expires_at,
    }


def verify_2fa_challenge(conn, raw_challenge_token: str, submitted_code: str) -> tuple:
    """Verify the salted one-time code before creating an authenticated session."""
    if not raw_challenge_token or not submitted_code:
        return False, None, "Verification code is required."

    token_hash = sha256_hex(raw_challenge_token)
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM two_factor_challenges WHERE challenge_token_hash = %s", (token_hash,))
    ch = cur.fetchone()
    if not ch or ch.get("used"):
        cur.close()
        return False, None, "Invalid or already used verification session. Please log in again."

    # Verify HMAC tag on challenge row
    if not constant_time_equals(mac_for_challenge(conn, ch), ch.get("integrity_tag") or ""):
        cur.close()
        log_audit_event(conn, ch["user_id"], "mac_tamper_detected", f"2fa:{ch['id']}", "2FA challenge row HMAC mismatch", client_ip())
        conn.commit()
        return False, None, "Security integrity alert on verification challenge. Please log in again."

    if _utc_now() > _parse_dt(ch["expires_at"]):
        ch["used"] = 1
        cur.execute(
            "UPDATE two_factor_challenges SET used = 1, integrity_tag = %s WHERE id = %s",
            (mac_for_challenge(conn, ch), ch["id"]),
        )
        cur.close()
        conn.commit()
        return False, None, "Verification code expired. Please log in again."

    if int(ch.get("attempts") or 0) >= OTP_MAX_ATTEMPTS:
        cur.close()
        return False, None, "Too many failed attempts. Please log in again."

    # Browser binding check on 2FA step
    _, ua_hash = hash_client_context(ch["challenge_token_hash"])
    if not constant_time_equals(ua_hash, ch.get("browser_hash") or ""):
        cur.close()
        log_audit_event(conn, ch["user_id"], "session_hijack_detected", f"2fa:{ch['id']}", "UA mismatch during 2FA", client_ip())
        conn.commit()
        return False, None, "Client mismatch detected. Please log in again."

    code = submitted_code.strip()
    otp_ok = verify_otp_hash(code, ch["otp_salt"], ch["otp_hash"])
    cur.execute("SELECT * FROM users WHERE id = %s", (ch["user_id"],))
    user_row = cur.fetchone()

    if not otp_ok or not user_row:
        new_attempts = int(ch.get("attempts") or 0) + 1
        cur.execute("UPDATE two_factor_challenges SET attempts = %s WHERE id = %s", (new_attempts, ch["id"]))
        log_audit_event(conn, ch["user_id"], "2fa_fail", f"user:{ch['user_id']}", f"Invalid 2FA code (attempt {new_attempts})", client_ip())
        conn.commit()
        cur.close()
        return False, None, f"Invalid verification code ({OTP_MAX_ATTEMPTS - new_attempts} attempts left)."

    # Mark challenge used
    ch["used"] = 1
    cur.execute(
        "UPDATE two_factor_challenges SET used = 1, integrity_tag = %s WHERE id = %s",
        (mac_for_challenge(conn, ch), ch["id"]),
    )
    cur.close()
    log_audit_event(conn, ch["user_id"], "2fa_success", f"user:{ch['user_id']}", "2FA verification succeeded", client_ip())
    return True, user_row, "OK"


# --- Decorators for Authentication & RBAC ---

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not getattr(g, "current_user", None):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def role_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not user:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if user["role"] not in allowed_roles:
                conn = get_db_connection()
                if conn:
                    try:
                        log_audit_event(
                            conn,
                            user["id"],
                            "rbac_denied",
                            request.path,
                            f"Role '{user['role']}' denied; requires {allowed_roles}",
                            client_ip(),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                flash("Access denied: insufficient privileges.", "danger")
                if user["role"] == "admin":
                    return redirect(url_for("admin_dashboard"))
                elif user["role"] == "worker":
                    return redirect(url_for("worker_dashboard"))
                return redirect(url_for("customer_dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if getattr(g, "current_user", None):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response
