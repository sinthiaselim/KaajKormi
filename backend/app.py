"""KaajKormi — Hardened Flask Application (CSE447 Lab Project).

Security architecture:
- Exclusively from-scratch asymmetric encryption (RSA + ECC-ElGamal over secp256k1)
  with ZERO symmetric ciphers used anywhere.
- From-scratch SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 (salted password hashing),
  and RFC 6238 TOTP.
- Full Key Management Module (generation, distribution, cross-wrapped encrypted storage,
  rotation with live re-encryption, revocation).
- Two-step authentication (2FA), server-side secure session management with anti-hijacking
  binding, CSRF protection, RBAC (customer/worker/admin), and tamper-evident audit logs.
"""

import os
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session as flask_session,
    url_for,
)

from crypto.kms import (
    compute_blind_index,
    decrypt_content,
    decrypt_pii,
    encrypt_content,
    encrypt_pii,
    ensure_initialized,
    generate_and_store_key,
    get_active_key,
    get_public_keys_bundle,
    log_audit_event,
    mac_for_message,
    mac_for_payment,
    mac_for_post,
    mac_for_request,
    mac_for_review,
    mac_for_user,
    mac_for_worker,
    provision_user_keys,
    revoke_key,
    rotate_keys,
    safe_decrypt_content,
    safe_decrypt_pii,
    verify_all_integrity,
)
from crypto.sha256_utils import (
    constant_time_equals,
    generate_totp,
    hash_password,
    random_bytes,
    random_hex,
    verify_password,
)
from db import get_active_engine, get_db_connection, init_db
from security import (
    DEMO_SHOW_OTP,
    PENDING_2FA_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_SECURE,
    apply_security_headers,
    attach_session_cookie,
    clear_session_cookie,
    client_ip,
    create_2fa_challenge,
    create_session,
    load_current_session,
    login_required,
    revoke_all_user_sessions,
    revoke_session_by_id,
    revoke_session_by_token,
    role_required,
    validate_csrf,
    verify_2fa_challenge,
)

try:
    import stripe
except ImportError:
    stripe = None

app = Flask(__name__)
# Never hardcode production secrets in source code
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or random_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE

if stripe is not None:
    stripe_key = os.environ.get("STRIPE_API_KEY", "")
    if stripe_key:
        stripe.api_key = stripe_key


def _bootstrap():
    """Ensure DB schema and KMS active keys exist before serving requests."""
    try:
        init_db()
        conn = get_db_connection()
        if conn:
            try:
                ensure_initialized(conn)
            finally:
                conn.close()
    except Exception as exc:
        print(f"[Bootstrap Warning] {exc}")


_bootstrap()


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _redirect_for_role(role: str):
    if role == "admin":
        return redirect(url_for("admin_dashboard"))
    if role == "worker":
        return redirect(url_for("worker_dashboard"))
    return redirect(url_for("customer_dashboard"))


def _decrypt_user_summary(conn, row: dict) -> dict:
    mac_ok = constant_time_equals(mac_for_user(conn, row), row.get("integrity_tag") or "")
    return {
        "id": row["id"],
        "name": safe_decrypt_pii(conn, row["name"]),
        "email": safe_decrypt_pii(conn, row["email"]),
        "phone": safe_decrypt_pii(conn, row["phone"]) if row.get("phone") else "",
        "address": safe_decrypt_pii(conn, row["address"]) if row.get("address") else "",
        "role": row["role"],
        "is_active": bool(row.get("is_active", 1)),
        "loyalty_points": row.get("loyalty_points", 0),
        "created_at": row.get("created_at"),
        "mac_valid": mac_ok,
    }


def _validate_password_strength(pw: str):
    if len(pw) < 8:
        return False, "Password must be at least 8 characters long."
    has_upper = any(c.isupper() for c in pw)
    has_lower = any(c.islower() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    if not (has_upper and has_lower and has_digit):
        return False, "Password must include uppercase, lowercase, and numeric characters."
    return True, "OK"


# --- Hooks & Context Processors ---

@app.before_request
def before_request_security():
    if request.endpoint == "static":
        return None
    load_current_session()
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not validate_csrf():
            flash("Invalid or missing CSRF security token. Please try again.", "danger")
            return redirect(request.referrer or url_for("index")), 400
    return None


@app.after_request
def after_request_security(response):
    return apply_security_headers(response)


@app.context_processor
def utility_processor():
    def get_worker_image(worker_name, worker_id=0):
        name_lower = (worker_name or "").lower()
        female_keywords = [
            "begum", "akter", "khatun", "sultana", "parvin", "ara",
            "fatima", "salma", "sufia", "nasrin", "rina", "jasmine",
            "fahmida", "sabina", "monira", "nusrat",
        ]
        is_female = any(keyword in name_lower for keyword in female_keywords)
        img_pool = [2, 4, 6] if is_female else [1, 3, 5]
        img_id = img_pool[worker_id % len(img_pool)]
        return url_for("static", filename=f"img/workers/worker_{img_id}.png")

    return dict(
        get_worker_image=get_worker_image,
        csrf_token=getattr(g, "csrf_token", ""),
        current_user=getattr(g, "current_user", None),
        demo_show_otp=DEMO_SHOW_OTP,
    )


# --- Public Key Distribution API (No private keys ever exposed) ---

@app.route("/api/kms/public-keys")
def api_public_keys():
    conn = get_db_connection()
    try:
        ensure_initialized(conn)
        bundle = get_public_keys_bundle(conn)
        return jsonify({
            "note": "Active asymmetric public keys distributed by KaajKormi KMS (private keys are never exposed).",
            "algorithms": ["RSA (from scratch)", "ECC-ElGamal secp256k1 (from scratch)"],
            "keys": bundle,
        })
    finally:
        conn.close()


# --- Landing & Authentication Routes ---

@app.route("/")
def index():
    user = getattr(g, "current_user", None)
    if user:
        return _redirect_for_role(user["role"])
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if getattr(g, "current_user", None):
        return _redirect_for_role(g.current_user["role"])

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        try:
            ensure_initialized(conn)
            email_blind = compute_blind_index(conn, email, "email")
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM users WHERE email_lookup_hash = %s", (email_blind,))
            user = cur.fetchone()
            cur.close()

            if not user:
                log_audit_event(conn, None, "login_fail", "email_lookup", "Unknown account login attempt", client_ip())
                conn.commit()
                flash("Invalid email or password.", "danger")
                return render_template("auth/login.html")

            # Verify HMAC integrity of user record before trusting it
            if not constant_time_equals(mac_for_user(conn, user), user.get("integrity_tag") or ""):
                log_audit_event(conn, user["id"], "mac_tamper_detected", f"user:{user['id']}", "User row HMAC mismatch on login", client_ip())
                conn.commit()
                flash("Security integrity check failed for this account. Contact administrator.", "danger")
                return render_template("auth/login.html")

            if not user.get("is_active", 1):
                log_audit_event(conn, user["id"], "login_fail", f"user:{user['id']}", "Disabled account attempted login", client_ip())
                conn.commit()
                flash("This account has been disabled by an administrator.", "danger")
                return render_template("auth/login.html")

            if not verify_password(password, user["password"]):
                log_audit_event(conn, user["id"], "login_fail", f"user:{user['id']}", "Invalid password", client_ip())
                conn.commit()
                flash("Invalid email or password.", "danger")
                return render_template("auth/login.html")

            # Step 1 passed -> create Step 2 (2FA OTP) challenge
            challenge = create_2fa_challenge(conn, user["id"])
            has_totp = bool(user.get("encrypted_totp_secret"))

            if DEMO_SHOW_OTP:
                flask_session["_demo_otp"] = challenge["otp"]
            else:
                flask_session.pop("_demo_otp", None)
            flask_session["_2fa_has_totp"] = has_totp

            resp = redirect(url_for("verify_2fa"))
            resp.set_cookie(
                PENDING_2FA_COOKIE_NAME,
                challenge["raw_challenge_token"],
                httponly=True,
                samesite="Lax",
                secure=SESSION_COOKIE_SECURE,
                max_age=300,
                path="/",
            )
            flash("Primary credentials verified. Complete Step 2 verification to sign in.", "info")
            return resp
        finally:
            conn.close()

    return render_template("auth/login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    if getattr(g, "current_user", None):
        return _redirect_for_role(g.current_user["role"])

    raw_ch = request.cookies.get(PENDING_2FA_COOKIE_NAME)
    if not raw_ch:
        flash("Please sign in first to begin two-step verification.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        conn = get_db_connection()
        try:
            ok, user_row, msg = verify_2fa_challenge(conn, raw_ch, code)
            if not ok:
                flash(msg, "danger")
                if "log in again" in msg.lower():
                    resp = redirect(url_for("login"))
                    resp.delete_cookie(PENDING_2FA_COOKIE_NAME, path="/")
                    flask_session.pop("_demo_otp", None)
                    return resp
                return render_template(
                    "auth/verify_2fa.html",
                    demo_otp=flask_session.get("_demo_otp") if DEMO_SHOW_OTP else None,
                    has_totp=flask_session.get("_2fa_has_totp", False),
                )

            # Rotate into a brand-new server-side session token (prevents fixation)
            old_token = request.cookies.get(SESSION_COOKIE_NAME)
            if old_token:
                revoke_session_by_token(conn, old_token)
            raw_session_token, _, _ = create_session(conn, user_row["id"], user_row["role"])
            log_audit_event(conn, user_row["id"], "login_success", f"user:{user_row['id']}", f"Role={user_row['role']} signed in via 2FA", client_ip())
            conn.commit()

            flask_session.pop("_demo_otp", None)
            flask_session.pop("_2fa_has_totp", None)
            resp = _redirect_for_role(user_row["role"])
            resp.delete_cookie(PENDING_2FA_COOKIE_NAME, path="/")
            attach_session_cookie(resp, raw_session_token)
            flash("Two-step verification complete. Welcome back!", "success")
            return resp
        finally:
            conn.close()

    return render_template(
        "auth/verify_2fa.html",
        demo_otp=flask_session.get("_demo_otp") if DEMO_SHOW_OTP else None,
        has_totp=flask_session.get("_2fa_has_totp", False),
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        # Strictly prevent self-assignment of admin role
        role = request.form.get("role", "customer")
        if role not in ("customer", "worker"):
            role = "customer"

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        phone = request.form.get("phone", "").strip()
        address = request.form.get("address", "").strip()

        if not name or not email or not password or not phone:
            flash("All required fields must be completed.", "danger")
            return render_template("auth/register.html")

        pw_ok, pw_msg = _validate_password_strength(password)
        if not pw_ok:
            flash(pw_msg, "danger")
            return render_template("auth/register.html")

        conn = get_db_connection()
        cur = conn.cursor()
        try:
            ensure_initialized(conn)
            email_blind = compute_blind_index(conn, email, "email")
            cur.execute("SELECT id FROM users WHERE email_lookup_hash = %s", (email_blind,))
            if cur.fetchone():
                flash("An account with this email already exists.", "danger")
                return render_template("auth/register.html")

            # Encrypt ALL user PII with from-scratch RSA before storage
            enc_name = encrypt_pii(conn, name)
            enc_email = encrypt_pii(conn, email)
            enc_phone = encrypt_pii(conn, phone)
            enc_address = encrypt_pii(conn, address)
            # Hash & salt password with from-scratch PBKDF2-HMAC-SHA256
            pw_hash = hash_password(password)
            now_str = _utc_now_str()

            cur.execute(
                """
                INSERT INTO users
                    (name, email, email_lookup_hash, password, role, phone, address,
                     loyalty_points, encrypted_totp_secret, is_active, updated_at, integrity_tag)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 0, NULL, 1, %s, 'PENDING')
                """,
                (enc_name, enc_email, email_blind, pw_hash, role, enc_phone, enc_address, now_str),
            )
            user_id = cur.lastrowid

            u_row = {
                "id": user_id,
                "name": enc_name,
                "email": enc_email,
                "email_lookup_hash": email_blind,
                "password": pw_hash,
                "role": role,
                "phone": enc_phone,
                "address": enc_address,
                "loyalty_points": 0,
                "encrypted_totp_secret": None,
                "is_active": 1,
            }
            cur.execute("UPDATE users SET integrity_tag = %s WHERE id = %s", (mac_for_user(conn, u_row), user_id))

            if role == "worker":
                job_category = request.form.get("job_category", "electrician")
                wage = float(request.form.get("wage") or 0)
                skills = request.form.get("skills", "").strip()
                experience = int(request.form.get("experience") or 0)
                # Encrypt worker skills with from-scratch ECC-ElGamal
                enc_skills = encrypt_content(conn, skills)
                w_row = {
                    "user_id": user_id,
                    "job_category": job_category,
                    "wage": wage,
                    "experience": experience,
                    "skills": enc_skills,
                    "availability": 1,
                }
                cur.execute(
                    """
                    INSERT INTO workers (user_id, job_category, wage, experience, skills, availability, rating_avg, integrity_tag)
                    VALUES (%s, %s, %s, %s, %s, 1, 0.00, %s)
                    """,
                    (user_id, job_category, wage, experience, enc_skills, mac_for_worker(conn, w_row)),
                )

            # Distribute per-user RSA & ECC keypairs (cross-wrapped in DB)
            provision_user_keys(conn, user_id)
            log_audit_event(conn, user_id, "register", f"user:{user_id}", f"Registered {role} with RSA-encrypted PII & user keypairs", client_ip())
            conn.commit()
            flash("Registration successful! Your profile data is RSA-encrypted and your password is salted & hashed. Please login.", "success")
            return redirect(url_for("login"))
        except Exception as err:
            conn.rollback()
            flash(f"Registration error: {err}", "danger")
        finally:
            cur.close()
            conn.close()

    return render_template("auth/register.html")


@app.route("/logout", methods=["POST"])
def logout():
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    conn = get_db_connection()
    if conn:
        try:
            if raw_token:
                revoke_session_by_token(conn, raw_token)
            if getattr(g, "current_user", None):
                log_audit_event(conn, g.current_user["id"], "logout", f"user:{g.current_user['id']}", "User logged out", client_ip())
            conn.commit()
        finally:
            conn.close()
    flask_session.clear()
    resp = redirect(url_for("login"))
    clear_session_cookie(resp)
    flash("You have been logged out securely.", "info")
    return resp


# --- Profile View & Update Module (Highlighted Requirement) ---

@app.route("/profile")
@login_required
def view_profile():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (g.current_user["id"],))
        user_row = cur.fetchone()
        profile = _decrypt_user_summary(conn, user_row)
        profile["has_totp"] = bool(user_row.get("encrypted_totp_secret"))

        worker_profile = None
        if user_row["role"] == "worker":
            cur.execute("SELECT * FROM workers WHERE user_id = %s", (user_row["id"],))
            w = cur.fetchone()
            if w:
                worker_profile = dict(w)
                worker_profile["skills_dec"] = safe_decrypt_content(conn, w["skills"]) if w.get("skills") else ""
                worker_profile["mac_valid"] = constant_time_equals(mac_for_worker(conn, w), w.get("integrity_tag") or "")

        cur.execute("SELECT * FROM user_keys WHERE user_id = %s", (user_row["id"],))
        user_keys = cur.fetchone()

        cur.execute(
            "SELECT id, created_at, last_activity, expires_at, is_revoked, integrity_tag FROM sessions WHERE user_id = %s AND is_revoked = 0 ORDER BY last_activity DESC",
            (user_row["id"],),
        )
        active_sessions = cur.fetchall()
        current_sess_id = g.current_session["id"] if g.current_session else None
        cur.close()

        return render_template(
            "profile/view.html",
            profile=profile,
            worker_profile=worker_profile,
            user_keys=user_keys,
            active_sessions=active_sessions,
            current_sess_id=current_sess_id,
        )
    finally:
        conn.close()


@app.route("/profile/edit", methods=["GET", "POST"])
@login_required
def edit_profile():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (g.current_user["id"],))
        user_row = cur.fetchone()
        worker_row = None
        if user_row["role"] == "worker":
            cur.execute("SELECT * FROM workers WHERE user_id = %s", (user_row["id"],))
            worker_row = cur.fetchone()

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()
            address = request.form.get("address", "").strip()

            if not name or not email or not phone:
                flash("Name, email, and phone are required.", "danger")
            else:
                new_blind = compute_blind_index(conn, email, "email")
                if new_blind != user_row["email_lookup_hash"]:
                    cur.execute("SELECT id FROM users WHERE email_lookup_hash = %s AND id != %s", (new_blind, user_row["id"]))
                    if cur.fetchone():
                        flash("That email address is already in use.", "danger")
                        cur.close()
                        return redirect(url_for("edit_profile"))

                # Re-encrypt updated profile PII with fresh RSA padding
                user_row["name"] = encrypt_pii(conn, name)
                user_row["email"] = encrypt_pii(conn, email)
                user_row["email_lookup_hash"] = new_blind
                user_row["phone"] = encrypt_pii(conn, phone)
                user_row["address"] = encrypt_pii(conn, address)
                user_row["integrity_tag"] = mac_for_user(conn, user_row)
                now_str = _utc_now_str()

                cur.execute(
                    """
                    UPDATE users
                    SET name=%s, email=%s, email_lookup_hash=%s, phone=%s, address=%s,
                        updated_at=%s, integrity_tag=%s
                    WHERE id=%s
                    """,
                    (
                        user_row["name"], user_row["email"], user_row["email_lookup_hash"],
                        user_row["phone"], user_row["address"], now_str, user_row["integrity_tag"], user_row["id"],
                    ),
                )

                if user_row["role"] == "worker" and worker_row is not None:
                    worker_row["job_category"] = request.form.get("job_category", worker_row["job_category"])
                    worker_row["wage"] = float(request.form.get("wage") or worker_row["wage"])
                    worker_row["experience"] = int(request.form.get("experience") or 0)
                    worker_row["availability"] = 1 if request.form.get("availability") == "1" else 0
                    skills = request.form.get("skills", "").strip()
                    worker_row["skills"] = encrypt_content(conn, skills)
                    worker_row["integrity_tag"] = mac_for_worker(conn, worker_row)
                    cur.execute(
                        """
                        UPDATE workers
                        SET job_category=%s, wage=%s, experience=%s, skills=%s, availability=%s, integrity_tag=%s
                        WHERE user_id=%s
                        """,
                        (
                            worker_row["job_category"], worker_row["wage"], worker_row["experience"],
                            worker_row["skills"], worker_row["availability"], worker_row["integrity_tag"], user_row["id"],
                        ),
                    )

                log_audit_event(conn, user_row["id"], "profile_updated", f"user:{user_row['id']}", "Profile re-encrypted with RSA/ECC & HMAC refreshed", client_ip())
                conn.commit()
                cur.close()
                flash("Profile updated and automatically re-encrypted!", "success")
                return redirect(url_for("view_profile"))

        profile = _decrypt_user_summary(conn, user_row)
        worker_dec = None
        if worker_row:
            worker_dec = dict(worker_row)
            worker_dec["skills_dec"] = safe_decrypt_content(conn, worker_row["skills"]) if worker_row.get("skills") else ""
        cur.close()
        return render_template("profile/edit.html", profile=profile, worker_profile=worker_dec)
    finally:
        conn.close()


@app.route("/profile/password", methods=["POST"])
@login_required
def change_password():
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")

    if new_pw != confirm_pw:
        flash("New passwords do not match.", "danger")
        return redirect(url_for("view_profile"))

    ok, msg = _validate_password_strength(new_pw)
    if not ok:
        flash(msg, "danger")
        return redirect(url_for("view_profile"))

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (g.current_user["id"],))
        user_row = cur.fetchone()
        if not verify_password(current_pw, user_row["password"]):
            cur.close()
            flash("Current password is incorrect.", "danger")
            return redirect(url_for("view_profile"))

        user_row["password"] = hash_password(new_pw)
        user_row["integrity_tag"] = mac_for_user(conn, user_row)
        cur.execute(
            "UPDATE users SET password=%s, updated_at=%s, integrity_tag=%s WHERE id=%s",
            (user_row["password"], _utc_now_str(), user_row["integrity_tag"], user_row["id"]),
        )
        cur.close()

        # Revoke all old sessions & rotate current session after credential change
        revoke_all_user_sessions(conn, user_row["id"], actor_id=user_row["id"])
        new_token, _, _ = create_session(conn, user_row["id"], user_row["role"])
        log_audit_event(conn, user_row["id"], "password_changed", f"user:{user_row['id']}", "Password re-hashed with fresh salt & sessions rotated", client_ip())
        conn.commit()

        resp = redirect(url_for("view_profile"))
        attach_session_cookie(resp, new_token)
        flash("Password changed and all previous sessions rotated.", "success")
        return resp
    finally:
        conn.close()


@app.route("/profile/totp/setup", methods=["POST"])
@login_required
def setup_totp():
    conn = get_db_connection()
    try:
        secret_hex = random_bytes(20).hex()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (g.current_user["id"],))
        user_row = cur.fetchone()
        user_row["encrypted_totp_secret"] = encrypt_pii(conn, secret_hex)
        user_row["integrity_tag"] = mac_for_user(conn, user_row)
        cur.execute(
            "UPDATE users SET encrypted_totp_secret=%s, integrity_tag=%s WHERE id=%s",
            (user_row["encrypted_totp_secret"], user_row["integrity_tag"], user_row["id"]),
        )
        cur.close()
        log_audit_event(conn, user_row["id"], "totp_configured", f"user:{user_row['id']}", "RFC 6238 TOTP secret stored RSA-encrypted", client_ip())
        conn.commit()
        current_code = generate_totp(bytes.fromhex(secret_hex))
        flash(f"TOTP enabled (encrypted with RSA in DB). Secret (hex): {secret_hex} — current code: {current_code}", "success")
        return redirect(url_for("view_profile"))
    finally:
        conn.close()


@app.route("/profile/sessions/<int:sess_id>/revoke", methods=["POST"])
@login_required
def revoke_own_session(sess_id):
    conn = get_db_connection()
    try:
        ok = revoke_session_by_id(conn, sess_id, actor_id=g.current_user["id"], owner_only_user_id=g.current_user["id"])
        flash("Session revoked." if ok else "Session not found.", "success" if ok else "danger")
        return redirect(url_for("view_profile"))
    finally:
        conn.close()


@app.route("/profile/sessions/revoke-all", methods=["POST"])
@login_required
def revoke_all_own_sessions():
    conn = get_db_connection()
    try:
        revoke_all_user_sessions(conn, g.current_user["id"], actor_id=g.current_user["id"])
        new_token, _, _ = create_session(conn, g.current_user["id"], g.current_user["role"])
        conn.commit()
        resp = redirect(url_for("view_profile"))
        attach_session_cookie(resp, new_token)
        flash("All other sessions revoked and current session rotated.", "success")
        return resp
    finally:
        conn.close()


# --- Encrypted Posts Module (Create, View, Edit, Delete) ---

@app.route("/posts")
@login_required
def list_posts():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT p.*, u.name AS author_name_enc, u.role AS author_role
            FROM posts p
            JOIN users u ON p.author_id = u.id
            ORDER BY p.id DESC
            """
        )
        rows = cur.fetchall()
        cur.close()

        posts = []
        for r in rows:
            mac_ok = constant_time_equals(mac_for_post(conn, r), r.get("integrity_tag") or "")
            posts.append({
                "id": r["id"],
                "author_id": r["author_id"],
                "author_name": safe_decrypt_pii(conn, r["author_name_enc"]),
                "author_role": r["author_role"],
                "title": safe_decrypt_content(conn, r["title"]),
                "content": safe_decrypt_content(conn, r["content"]),
                "category": r["category"],
                "key_id": r["key_id"],
                "created_at": r["created_at"],
                "updated_at": r.get("updated_at"),
                "mac_valid": mac_ok,
                "can_edit": r["author_id"] == g.current_user["id"] or g.current_user["role"] == "admin",
            })
        return render_template("posts/list.html", posts=posts)
    finally:
        conn.close()


@app.route("/posts/new", methods=["GET", "POST"])
@login_required
def create_post():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        category = request.form.get("category", "general").strip() or "general"
        if not title or not content:
            flash("Title and content are required.", "danger")
            return render_template("posts/form.html", mode="create", post=None)

        conn = get_db_connection()
        try:
            active_ecc = get_active_key(conn, "ECC")
            enc_title = encrypt_content(conn, title)
            enc_content = encrypt_content(conn, content)
            now_str = _utc_now_str()

            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO posts (author_id, title, content, category, key_id, updated_at, integrity_tag)
                VALUES (%s, %s, %s, %s, %s, %s, 'PENDING')
                """,
                (g.current_user["id"], enc_title, enc_content, category, active_ecc["key_id"], now_str),
            )
            post_id = cur.lastrowid
            integrity_tag = mac_for_post(conn, {
                "id": post_id,
                "author_id": g.current_user["id"],
                "title": enc_title,
                "content": enc_content,
                "category": category,
                "key_id": active_ecc["key_id"],
            })
            cur.execute("UPDATE posts SET integrity_tag = %s WHERE id = %s", (integrity_tag, post_id))
            cur.close()
            log_audit_event(conn, g.current_user["id"], "post_created", f"post:{post_id}", f"Created ECC-ElGamal encrypted post (key={active_ecc['key_id']})", client_ip())
            conn.commit()
            flash("Post created and encrypted with ECC-ElGamal + HMAC-SHA256!", "success")
            return redirect(url_for("view_post", post_id=post_id))
        finally:
            conn.close()

    return render_template("posts/form.html", mode="create", post=None)


@app.route("/posts/<int:post_id>")
@login_required
def view_post(post_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT p.*, u.name AS author_name_enc, u.role AS author_role
            FROM posts p
            JOIN users u ON p.author_id = u.id
            WHERE p.id = %s
            """,
            (post_id,),
        )
        r = cur.fetchone()
        cur.close()
        if not r:
            flash("Post not found.", "danger")
            return redirect(url_for("list_posts"))

        mac_ok = constant_time_equals(mac_for_post(conn, r), r.get("integrity_tag") or "")
        post = {
            "id": r["id"],
            "author_id": r["author_id"],
            "author_name": safe_decrypt_pii(conn, r["author_name_enc"]),
            "author_role": r["author_role"],
            "title": safe_decrypt_content(conn, r["title"]),
            "content": safe_decrypt_content(conn, r["content"]),
            "category": r["category"],
            "key_id": r["key_id"],
            "integrity_tag": r["integrity_tag"],
            "title_cipher_preview": (r["title"] or "")[:90] + "...",
            "created_at": r["created_at"],
            "updated_at": r.get("updated_at"),
            "mac_valid": mac_ok,
            "can_edit": r["author_id"] == g.current_user["id"] or g.current_user["role"] == "admin",
        }
        return render_template("posts/detail.html", post=post)
    finally:
        conn.close()


@app.route("/posts/<int:post_id>/edit", methods=["GET", "POST"])
@login_required
def edit_post(post_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM posts WHERE id = %s", (post_id,))
        r = cur.fetchone()
        if not r:
            cur.close()
            flash("Post not found.", "danger")
            return redirect(url_for("list_posts"))

        if r["author_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
            cur.close()
            log_audit_event(conn, g.current_user["id"], "rbac_denied", f"post:{post_id}/edit", "Attempted to edit another user's post", client_ip())
            conn.commit()
            flash("You do not have permission to edit this post.", "danger")
            return redirect(url_for("view_post", post_id=post_id))

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            content = request.form.get("content", "").strip()
            category = request.form.get("category", r["category"]).strip() or "general"
            if not title or not content:
                flash("Title and content are required.", "danger")
            else:
                active_ecc = get_active_key(conn, "ECC")
                r["title"] = encrypt_content(conn, title)
                r["content"] = encrypt_content(conn, content)
                r["category"] = category
                r["key_id"] = active_ecc["key_id"]
                r["integrity_tag"] = mac_for_post(conn, r)
                now_str = _utc_now_str()
                cur.execute(
                    "UPDATE posts SET title=%s, content=%s, category=%s, key_id=%s, updated_at=%s, integrity_tag=%s WHERE id=%s",
                    (r["title"], r["content"], r["category"], r["key_id"], now_str, r["integrity_tag"], post_id),
                )
                cur.close()
                log_audit_event(conn, g.current_user["id"], "post_edited", f"post:{post_id}", f"Post updated & re-encrypted with {active_ecc['key_id']}", client_ip())
                conn.commit()
                flash("Post updated and re-encrypted with ECC-ElGamal!", "success")
                return redirect(url_for("view_post", post_id=post_id))

        cur.close()
        post = {
            "id": r["id"],
            "title": safe_decrypt_content(conn, r["title"]),
            "content": safe_decrypt_content(conn, r["content"]),
            "category": r["category"],
        }
        return render_template("posts/form.html", mode="edit", post=post)
    finally:
        conn.close()


@app.route("/posts/<int:post_id>/delete", methods=["POST"])
@login_required
def delete_post(post_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM posts WHERE id = %s", (post_id,))
        r = cur.fetchone()
        if not r:
            cur.close()
            flash("Post not found.", "danger")
            return redirect(url_for("list_posts"))
        if r["author_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
            cur.close()
            flash("Permission denied.", "danger")
            return redirect(url_for("view_post", post_id=post_id))

        cur.execute("DELETE FROM posts WHERE id = %s", (post_id,))
        cur.close()
        log_audit_event(conn, g.current_user["id"], "post_deleted", f"post:{post_id}", "Post deleted", client_ip())
        conn.commit()
        flash("Post deleted.", "info")
        return redirect(url_for("list_posts"))
    finally:
        conn.close()


# --- Customer Routes ---

@app.route("/customer_dashboard")
@role_required("customer")
def customer_dashboard():
    return render_template("customer/dashboard.html")


@app.route("/workers")
@login_required
def browse_workers():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        category_filter = request.args.get("category")
        search_query = (request.args.get("q") or "").strip().lower()
        min_rating = request.args.get("rating")
        max_wage = request.args.get("wage")

        query = """
            SELECT u.name, u.phone, u.address, w.user_id, w.job_category, w.wage,
                   w.experience, w.skills, w.rating_avg
            FROM users u
            JOIN workers w ON u.id = w.user_id
            WHERE w.availability = 1 AND u.is_active = 1
        """
        params = []
        if category_filter:
            query += " AND w.job_category = %s"
            params.append(category_filter)
        if min_rating:
            query += " AND w.rating_avg >= %s"
            params.append(float(min_rating))
        if max_wage:
            query += " AND w.wage <= %s"
            params.append(float(max_wage))

        cur.execute(query, tuple(params))
        raw_workers = cur.fetchall()
        cur.close()

        # Decrypt RSA PII & ECC skills in Python, then apply text search cleanly
        workers = []
        for w in raw_workers:
            name_dec = safe_decrypt_pii(conn, w["name"])
            phone_dec = safe_decrypt_pii(conn, w["phone"]) if w.get("phone") else ""
            addr_dec = safe_decrypt_pii(conn, w["address"]) if w.get("address") else ""
            skills_dec = safe_decrypt_content(conn, w["skills"]) if w.get("skills") else ""
            if search_query:
                haystack = f"{name_dec} {addr_dec} {w['job_category']} {skills_dec}".lower()
                if search_query not in haystack:
                    continue
            workers.append({
                "user_id": w["user_id"],
                "name": name_dec,
                "phone": phone_dec,
                "address": addr_dec,
                "job_category": w["job_category"],
                "wage": w["wage"],
                "experience": w["experience"],
                "skills": skills_dec,
                "rating_avg": w["rating_avg"],
            })

        return render_template("customer/worker_list.html", workers=workers)
    finally:
        conn.close()


@app.route("/worker/<int:worker_id>")
@login_required
def worker_profile(worker_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT u.name, u.phone, u.address, w.user_id, w.job_category, w.wage,
                   w.experience, w.skills, w.rating_avg
            FROM users u
            JOIN workers w ON u.id = w.user_id
            WHERE w.user_id = %s
            """,
            (worker_id,),
        )
        w = cur.fetchone()
        if not w:
            cur.close()
            flash("Worker not found.", "danger")
            return redirect(url_for("customer_dashboard"))

        worker = {
            "user_id": w["user_id"],
            "name": safe_decrypt_pii(conn, w["name"]),
            "phone": safe_decrypt_pii(conn, w["phone"]) if w.get("phone") else "",
            "address": safe_decrypt_pii(conn, w["address"]) if w.get("address") else "",
            "job_category": w["job_category"],
            "wage": w["wage"],
            "experience": w["experience"],
            "skills": safe_decrypt_content(conn, w["skills"]) if w.get("skills") else "",
            "rating_avg": w["rating_avg"],
        }

        cur.execute(
            """
            SELECT r.id, r.request_id, r.rating, r.comment, r.created_at, r.integrity_tag
            FROM reviews r
            JOIN requests req ON r.request_id = req.id
            WHERE req.worker_id = %s
            ORDER BY r.created_at DESC
            """,
            (worker_id,),
        )
        reviews = []
        for rv in cur.fetchall():
            reviews.append({
                "rating": rv["rating"],
                "comment": safe_decrypt_content(conn, rv["comment"]) if rv.get("comment") else "",
                "created_at": rv["created_at"],
                "mac_valid": constant_time_equals(mac_for_review(conn, rv), rv.get("integrity_tag") or ""),
            })

        can_review = None
        if g.current_user["role"] == "customer":
            cur.execute(
                """
                SELECT req.id
                FROM requests req
                LEFT JOIN reviews r ON req.id = r.request_id
                WHERE req.customer_id = %s AND req.worker_id = %s AND req.status = 'completed' AND r.id IS NULL
                LIMIT 1
                """,
                (g.current_user["id"], worker_id),
            )
            can_review = cur.fetchone()

        cur.close()
        return render_template("customer/worker_profile.html", worker=worker, reviews=reviews, can_review=can_review)
    finally:
        conn.close()


@app.route("/submit_review/<int:request_id>", methods=["GET", "POST"])
@role_required("customer")
def submit_review(request_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT r.id, r.customer_id, r.worker_id, r.status, u.name AS worker_name_enc, w.job_category
            FROM requests r
            JOIN users u ON r.worker_id = u.id
            JOIN workers w ON u.id = w.user_id
            WHERE r.id = %s
            """,
            (request_id,),
        )
        req_data = cur.fetchone()
        if not req_data or req_data["customer_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found or access denied.", "danger")
            return redirect(url_for("customer_dashboard"))

        if request.method == "POST":
            rating = int(request.form.get("rating", 5))
            rating = max(1, min(5, rating))
            comment = request.form.get("comment", "").strip()
            enc_comment = encrypt_content(conn, comment)

            cur.execute(
                "INSERT INTO reviews (request_id, rating, comment, integrity_tag) VALUES (%s, %s, %s, 'PENDING')",
                (request_id, rating, enc_comment),
            )
            rev_id = cur.lastrowid
            rv_mac = mac_for_review(conn, {"id": rev_id, "request_id": request_id, "rating": rating, "comment": enc_comment})
            cur.execute("UPDATE reviews SET integrity_tag = %s WHERE id = %s", (rv_mac, rev_id))

            # Recalculate average rating portably (works on both MySQL and SQLite)
            cur.execute(
                """
                SELECT AVG(r.rating) AS avg_rating
                FROM reviews r
                JOIN requests req ON r.request_id = req.id
                WHERE req.worker_id = %s
                """,
                (req_data["worker_id"],),
            )
            avg_row = cur.fetchone()
            avg_val = round(float(avg_row["avg_rating"] or 0), 2)
            cur.execute("UPDATE workers SET rating_avg = %s WHERE user_id = %s", (avg_val, req_data["worker_id"]))
            cur.close()
            conn.commit()
            flash("Review submitted and encrypted with ECC-ElGamal!", "success")
            return redirect(url_for("customer_dashboard"))

        cur.close()
        req_view = {
            "id": req_data["id"],
            "worker_name": safe_decrypt_pii(conn, req_data["worker_name_enc"]),
            "job_category": req_data["job_category"],
        }
        return render_template("customer/review.html", request_id=request_id, req_data=req_view)
    finally:
        conn.close()


@app.route("/my_requests")
@role_required("customer")
def my_requests():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT r.id, r.status, r.request_date, u.name AS worker_name_enc, w.job_category,
                   p.status AS payment_status
            FROM requests r
            JOIN users u ON r.worker_id = u.id
            JOIN workers w ON u.id = w.user_id
            LEFT JOIN payments p ON r.id = p.request_id
            WHERE r.customer_id = %s
            ORDER BY r.request_date DESC
            """,
            (g.current_user["id"],),
        )
        rows = cur.fetchall()
        cur.close()

        requests_list = []
        for r in rows:
            requests_list.append({
                "id": r["id"],
                "status": r["status"],
                "request_date": r["request_date"],
                "worker_name": safe_decrypt_pii(conn, r["worker_name_enc"]),
                "job_category": r["job_category"],
                "payment_status": r["payment_status"],
            })
        return render_template("customer/my_requests.html", my_requests=requests_list)
    finally:
        conn.close()


@app.route("/request_service/<int:worker_id>", methods=["POST"])
@role_required("customer")
def request_service(worker_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        sched = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            "INSERT INTO requests (customer_id, worker_id, status, scheduled_date, integrity_tag) VALUES (%s, %s, 'pending', %s, 'PENDING')",
            (g.current_user["id"], worker_id, sched),
        )
        req_id = cur.lastrowid
        cur.execute(
            "UPDATE requests SET integrity_tag = %s WHERE id = %s",
            (mac_for_request(conn, {"id": req_id, "customer_id": g.current_user["id"], "worker_id": worker_id, "status": "pending"}), req_id),
        )
        cur.close()
        conn.commit()
        flash("Service request sent!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error sending request: {e}", "danger")
    finally:
        conn.close()
    return redirect(url_for("customer_dashboard"))


@app.route("/pay_now/<int:request_id>")
@role_required("customer")
def pay_now(request_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT w.wage, r.id, r.customer_id
            FROM requests r
            JOIN workers w ON r.worker_id = w.user_id
            WHERE r.id = %s
            """,
            (request_id,),
        )
        req_data = cur.fetchone()
        if not req_data or req_data["customer_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found.", "danger")
            return redirect(url_for("customer_dashboard"))

        cur.execute("SELECT status FROM payments WHERE request_id = %s", (request_id,))
        payment = cur.fetchone()
        cur.close()
        if payment and payment["status"] == "paid":
            flash("Already paid!", "info")
            return redirect(url_for("customer_dashboard"))
        return render_template("customer/payment_selection.html", request_id=request_id, amount=req_data["wage"])
    finally:
        conn.close()


@app.route("/process_payment/<int:request_id>", methods=["POST"])
@role_required("customer")
def process_payment(request_id):
    payment_method = request.form.get("payment_method", "cash")
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT r.id, r.customer_id, r.worker_id, r.status, w.wage, w.job_category, u.name AS worker_name_enc
            FROM requests r
            JOIN workers w ON r.worker_id = w.user_id
            JOIN users u ON w.user_id = u.id
            WHERE r.id = %s
            """,
            (request_id,),
        )
        req_data = cur.fetchone()
        if not req_data or req_data["customer_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found or access denied.", "danger")
            return redirect(url_for("my_requests"))

        if payment_method in ("cash", "bkash"):
            sender_name = (request.form.get("holder_name") or "").strip()
            sender_number = (request.form.get("phone_number") or "").strip()
            transaction_id = (request.form.get("reference_id") or "").strip()

            enc_sn = encrypt_content(conn, sender_name) if sender_name else None
            enc_num = encrypt_content(conn, sender_number) if sender_number else None
            enc_tx = encrypt_content(conn, transaction_id) if transaction_id else None

            cur.execute(
                """
                INSERT INTO payments
                    (request_id, amount_paid, payment_method, status, sender_name, sender_number, transaction_id, integrity_tag)
                VALUES (%s, %s, %s, 'pending', %s, %s, %s, 'PENDING')
                """,
                (request_id, req_data["wage"], payment_method, enc_sn, enc_num, enc_tx),
            )
            pid = cur.lastrowid
            p_mac = mac_for_payment(conn, {
                "id": pid, "request_id": request_id, "amount_paid": req_data["wage"],
                "payment_method": payment_method, "status": "pending",
                "sender_name": enc_sn, "sender_number": enc_num, "transaction_id": enc_tx,
            })
            cur.execute("UPDATE payments SET integrity_tag = %s WHERE id = %s", (p_mac, pid))

            if req_data["status"] == "pending":
                req_mac = mac_for_request(conn, {"id": request_id, "customer_id": req_data["customer_id"], "worker_id": req_data["worker_id"], "status": "accepted"})
                cur.execute("UPDATE requests SET status = 'accepted', integrity_tag = %s WHERE id = %s", (req_mac, request_id))

            cur.close()
            conn.commit()
            flash("Payment details encrypted and recorded!", "info")
            return redirect(url_for("submit_review", request_id=request_id))

        # Stripe card payment (only if STRIPE_API_KEY env var is configured)
        if stripe is None or not os.environ.get("STRIPE_API_KEY"):
            cur.close()
            flash("Stripe is not configured on this server (set STRIPE_API_KEY). Please use Cash or bKash.", "warning")
            return redirect(url_for("pay_now", request_id=request_id))

        worker_name = safe_decrypt_pii(conn, req_data["worker_name_enc"])
        checkout_session = stripe.checkout.Session.create(
            payment_method_types=["card"],
            line_items=[{
                "price_data": {
                    "currency": "bdt",
                    "product_data": {"name": f"Service: {req_data['job_category']} by {worker_name}"},
                    "unit_amount": int(float(req_data["wage"]) * 100),
                },
                "quantity": 1,
            }],
            mode="payment",
            success_url=url_for("payment_success", request_id=request_id, _external=True) + "?session_id={CHECKOUT_SESSION_ID}&pm=card",
            cancel_url=url_for("payment_cancel", _external=True),
        )
        cur.close()
        return redirect(checkout_session.url, code=303)
    except Exception as e:
        conn.rollback()
        flash(f"Payment error: {e}", "danger")
        return redirect(url_for("my_requests"))
    finally:
        conn.close()


@app.route("/payment_success/<int:request_id>")
@role_required("customer")
def payment_success(request_id):
    payment_method = request.args.get("pm", "card")
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT r.customer_id, r.worker_id, w.wage FROM requests r JOIN workers w ON r.worker_id = w.user_id WHERE r.id = %s",
            (request_id,),
        )
        res = cur.fetchone()
        if not res or res["customer_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found.", "danger")
            return redirect(url_for("my_requests"))

        cur.execute(
            "INSERT INTO payments (request_id, amount_paid, payment_method, status, integrity_tag) VALUES (%s, %s, %s, 'paid', 'PENDING')",
            (request_id, res["wage"], payment_method),
        )
        pid = cur.lastrowid
        p_mac = mac_for_payment(conn, {
            "id": pid, "request_id": request_id, "amount_paid": res["wage"],
            "payment_method": payment_method, "status": "paid",
            "sender_name": None, "sender_number": None, "transaction_id": None,
        })
        cur.execute("UPDATE payments SET integrity_tag = %s WHERE id = %s", (p_mac, pid))
        req_mac = mac_for_request(conn, {"id": request_id, "customer_id": res["customer_id"], "worker_id": res["worker_id"], "status": "accepted"})
        cur.execute("UPDATE requests SET status = 'accepted', integrity_tag = %s WHERE id = %s", (req_mac, request_id))
        cur.close()
        conn.commit()
        flash("Payment successful!", "success")
    finally:
        conn.close()
    return redirect(url_for("submit_review", request_id=request_id))


@app.route("/payment_cancel")
@login_required
def payment_cancel():
    flash("Payment cancelled.", "info")
    return redirect(url_for("my_requests"))


# --- Encrypted Chat Routes ---

@app.route("/chat/<int:other_user_id>")
@login_required
def chat(other_user_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, role FROM users WHERE id = %s", (other_user_id,))
        ou = cur.fetchone()
        if not ou:
            cur.close()
            flash("User not found.", "danger")
            return redirect(url_for("index"))

        other_user = {
            "id": ou["id"],
            "name": safe_decrypt_pii(conn, ou["name"]),
            "role": ou["role"],
        }

        uid = g.current_user["id"]
        cur.execute(
            """
            SELECT * FROM messages
            WHERE (sender_id = %s AND receiver_id = %s)
               OR (sender_id = %s AND receiver_id = %s)
            ORDER BY id ASC
            """,
            (uid, other_user_id, other_user_id, uid),
        )
        messages = []
        for m in cur.fetchall():
            messages.append({
                "id": m["id"],
                "sender_id": m["sender_id"],
                "receiver_id": m["receiver_id"],
                "message": safe_decrypt_content(conn, m["message"]),
                "timestamp": m["timestamp"],
                "mac_valid": constant_time_equals(mac_for_message(conn, m), m.get("integrity_tag") or ""),
            })
        cur.close()
        return render_template("chat.html", other_user=other_user, messages=messages)
    finally:
        conn.close()


@app.route("/send_message", methods=["POST"])
@login_required
def send_message():
    sender_id = g.current_user["id"]
    receiver_id = int(request.form.get("receiver_id", 0))
    message = request.form.get("message", "").strip()
    if not message or not receiver_id:
        return redirect(url_for("chat", other_user_id=receiver_id or sender_id))

    conn = get_db_connection()
    try:
        enc_msg = encrypt_content(conn, message)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO messages (sender_id, receiver_id, message, integrity_tag) VALUES (%s, %s, %s, 'PENDING')",
            (sender_id, receiver_id, enc_msg),
        )
        mid = cur.lastrowid
        m_mac = mac_for_message(conn, {"id": mid, "sender_id": sender_id, "receiver_id": receiver_id, "message": enc_msg})
        cur.execute("UPDATE messages SET integrity_tag = %s WHERE id = %s", (m_mac, mid))
        cur.close()
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("chat", other_user_id=receiver_id))


@app.route("/messages")
@login_required
def view_messages():
    conn = get_db_connection()
    try:
        uid = g.current_user["id"]
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT u.id, u.name, u.role, m.message AS last_message, m.timestamp
            FROM users u
            JOIN (
                SELECT CASE WHEN sender_id = %s THEN receiver_id ELSE sender_id END AS other_id,
                       MAX(id) AS max_msg_id
                FROM messages
                WHERE sender_id = %s OR receiver_id = %s
                GROUP BY other_id
            ) latest ON u.id = latest.other_id
            JOIN messages m ON m.id = latest.max_msg_id
            ORDER BY m.id DESC
            """,
            (uid, uid, uid),
        )
        conversations = []
        for c in cur.fetchall():
            conversations.append({
                "id": c["id"],
                "name": safe_decrypt_pii(conn, c["name"]),
                "role": c["role"],
                "last_message": safe_decrypt_content(conn, c["last_message"]),
                "timestamp": c["timestamp"],
            })
        cur.close()
        return render_template("my_messages.html", conversations=conversations)
    finally:
        conn.close()


# --- Worker Routes ---

@app.route("/worker_dashboard")
@role_required("worker")
def worker_dashboard():
    return render_template("worker/dashboard.html")


@app.route("/worker/requests")
@role_required("worker")
def worker_requests():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT r.id, r.status, r.request_date, u.name AS customer_name_enc,
                   u.address AS addr_enc, u.phone AS phone_enc
            FROM requests r
            JOIN users u ON r.customer_id = u.id
            WHERE r.worker_id = %s AND r.status = 'pending'
            ORDER BY r.id DESC
            """,
            (g.current_user["id"],),
        )
        incoming = []
        for r in cur.fetchall():
            incoming.append({
                "id": r["id"],
                "status": r["status"],
                "request_date": r["request_date"],
                "customer_name": safe_decrypt_pii(conn, r["customer_name_enc"]),
                "address": safe_decrypt_pii(conn, r["addr_enc"]) if r.get("addr_enc") else "",
                "phone": safe_decrypt_pii(conn, r["phone_enc"]) if r.get("phone_enc") else "",
            })
        cur.close()
        return render_template("worker/requests.html", incoming_requests=incoming)
    finally:
        conn.close()


@app.route("/worker/history")
@role_required("worker")
def worker_history():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT r.id, r.status, r.request_date, u.name AS customer_name_enc,
                   p.payment_method, p.amount_paid, p.status AS payment_status,
                   p.sender_name, p.sender_number, p.transaction_id
            FROM requests r
            JOIN users u ON r.customer_id = u.id
            LEFT JOIN payments p ON r.id = p.request_id
            WHERE r.worker_id = %s AND r.status != 'pending'
            ORDER BY r.id DESC
            """,
            (g.current_user["id"],),
        )
        history = []
        for j in cur.fetchall():
            history.append({
                "id": j["id"],
                "status": j["status"],
                "request_date": j["request_date"],
                "customer_name": safe_decrypt_pii(conn, j["customer_name_enc"]),
                "payment_method": j["payment_method"],
                "amount_paid": j["amount_paid"],
                "payment_status": j["payment_status"],
                "sender_name": safe_decrypt_content(conn, j["sender_name"]) if j.get("sender_name") else "",
                "sender_number": safe_decrypt_content(conn, j["sender_number"]) if j.get("sender_number") else "",
                "transaction_id": safe_decrypt_content(conn, j["transaction_id"]) if j.get("transaction_id") else "",
            })
        cur.close()
        return render_template("worker/history.html", history=history)
    finally:
        conn.close()


@app.route("/update_request/<int:request_id>/<status>", methods=["POST"])
@role_required("worker")
def update_request(request_id, status):
    if status not in ("accepted", "rejected", "completed"):
        return redirect(url_for("worker_dashboard"))
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM requests WHERE id = %s", (request_id,))
        req_row = cur.fetchone()
        if not req_row or req_row["worker_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found or access denied.", "danger")
            return redirect(url_for("worker_requests"))
        req_row["status"] = status
        cur.execute(
            "UPDATE requests SET status = %s, integrity_tag = %s WHERE id = %s",
            (status, mac_for_request(conn, req_row), request_id),
        )
        cur.close()
        conn.commit()
        flash(f"Request {status}!", "success")
    finally:
        conn.close()
    return redirect(url_for("worker_requests"))


@app.route("/confirm_payment/<int:request_id>", methods=["POST"])
@role_required("worker")
def confirm_payment(request_id):
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM requests WHERE id = %s", (request_id,))
        req_row = cur.fetchone()
        if not req_row or req_row["worker_id"] != g.current_user["id"]:
            cur.close()
            flash("Request not found or access denied.", "danger")
            return redirect(url_for("worker_history"))

        cur.execute("SELECT * FROM payments WHERE request_id = %s", (request_id,))
        for p in cur.fetchall():
            p["status"] = "paid"
            cur.execute("UPDATE payments SET status = 'paid', integrity_tag = %s WHERE id = %s", (mac_for_payment(conn, p), p["id"]))

        req_row["status"] = "completed"
        cur.execute("UPDATE requests SET status = 'completed', integrity_tag = %s WHERE id = %s", (mac_for_request(conn, req_row), request_id))
        cur.close()
        conn.commit()
        flash("Payment confirmed! Job marked as completed.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Error confirming payment: {e}", "danger")
    finally:
        conn.close()
    return redirect(url_for("worker_history"))


# --- Admin Console (RBAC: admin role ONLY) ---

@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        stats = {}
        for tbl in ("users", "workers", "posts", "encryption_keys", "sessions", "audit_logs", "messages", "reviews"):
            cur.execute(f"SELECT COUNT(*) FROM {tbl}")
            stats[tbl] = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM sessions WHERE is_revoked = 0")
        stats["active_sessions"] = cur.fetchone()[0]
        cur.close()

        integrity = verify_all_integrity(conn)
        pub_keys = get_public_keys_bundle(conn)
        return render_template(
            "admin/dashboard.html",
            stats=stats,
            integrity=integrity,
            pub_keys=pub_keys,
            db_engine=get_active_engine(),
        )
    finally:
        conn.close()


@app.route("/admin/users")
@role_required("admin")
def admin_users():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users ORDER BY id ASC")
        users = [_decrypt_user_summary(conn, r) for r in cur.fetchall()]
        cur.close()
        return render_template("admin/users.html", users=users)
    finally:
        conn.close()


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@role_required("admin")
def admin_update_role(user_id):
    new_role = request.form.get("role", "")
    if new_role not in ("customer", "worker", "admin"):
        flash("Invalid role.", "danger")
        return redirect(url_for("admin_users"))
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
        u = cur.fetchone()
        if not u:
            cur.close()
            flash("User not found.", "danger")
            return redirect(url_for("admin_users"))
        old_role = u["role"]
        u["role"] = new_role
        u["integrity_tag"] = mac_for_user(conn, u)
        cur.execute("UPDATE users SET role=%s, updated_at=%s, integrity_tag=%s WHERE id=%s", (new_role, _utc_now_str(), u["integrity_tag"], user_id))
        cur.close()
        # Revoke target user's sessions to enforce new role on next login
        revoke_all_user_sessions(conn, user_id, actor_id=g.current_user["id"])
        log_audit_event(conn, g.current_user["id"], "user_role_changed", f"user:{user_id}", f"{old_role} -> {new_role}", client_ip())
        conn.commit()
        flash(f"Updated user #{user_id} role to {new_role} and revoked old sessions.", "success")
        return redirect(url_for("admin_users"))
    finally:
        conn.close()


@app.route("/admin/users/<int:user_id>/toggle-active", methods=["POST"])
@role_required("admin")
def admin_toggle_user_active(user_id):
    if user_id == g.current_user["id"]:
        flash("You cannot disable your own admin account.", "warning")
        return redirect(url_for("admin_users"))
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
        u = cur.fetchone()
        if not u:
            cur.close()
            flash("User not found.", "danger")
            return redirect(url_for("admin_users"))
        u["is_active"] = 0 if u.get("is_active", 1) else 1
        u["integrity_tag"] = mac_for_user(conn, u)
        cur.execute("UPDATE users SET is_active=%s, integrity_tag=%s WHERE id=%s", (u["is_active"], u["integrity_tag"], user_id))
        cur.close()
        if not u["is_active"]:
            revoke_all_user_sessions(conn, user_id, actor_id=g.current_user["id"])
        log_audit_event(conn, g.current_user["id"], "user_status_changed", f"user:{user_id}", f"is_active={u['is_active']}", client_ip())
        conn.commit()
        flash(f"User #{user_id} {'enabled' if u['is_active'] else 'disabled'}.", "success")
        return redirect(url_for("admin_users"))
    finally:
        conn.close()


@app.route("/admin/kms")
@role_required("admin")
def admin_kms():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM encryption_keys ORDER BY algorithm ASC, version DESC")
        keys = cur.fetchall()
        cur.close()
        pub_keys = get_public_keys_bundle(conn)
        return render_template("admin/kms.html", keys=keys, pub_keys=pub_keys)
    finally:
        conn.close()


@app.route("/admin/kms/generate", methods=["POST"])
@role_required("admin")
def admin_kms_generate():
    alg = request.form.get("algorithm", "RSA").upper()
    conn = get_db_connection()
    try:
        new_k = generate_and_store_key(conn, alg, actor_id=g.current_user["id"], status="retired")
        log_audit_event(conn, g.current_user["id"], "key_generated", new_k["key_id"], f"Generated standby {alg} v{new_k['version']}", client_ip())
        conn.commit()
        flash(f"Generated new {alg} keypair ({new_k['key_id']}), cross-wrapped and stored encrypted in DB.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Key generation failed: {e}", "danger")
    finally:
        conn.close()
    return redirect(url_for("admin_kms"))


@app.route("/admin/kms/rotate", methods=["POST"])
@role_required("admin")
def admin_kms_rotate():
    alg = request.form.get("algorithm", "ALL").upper()
    conn = get_db_connection()
    try:
        report = rotate_keys(conn, algorithm=alg, actor_id=g.current_user["id"])
        summary = ", ".join(f"{r['algorithm']} -> v{r['version']}" for r in report["rotated"])
        counts = ", ".join(f"{k}: {v}" for k, v in report["reencrypted_counts"].items())
        flash(f"Key rotation complete ({summary}). Re-encrypted records: {counts or 'none'}.", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Key rotation failed: {e}", "danger")
    finally:
        conn.close()
    return redirect(url_for("admin_kms"))


@app.route("/admin/kms/revoke/<key_id>", methods=["POST"])
@role_required("admin")
def admin_kms_revoke(key_id):
    conn = get_db_connection()
    try:
        ok, msg = revoke_key(conn, key_id, actor_id=g.current_user["id"])
        flash(msg, "success" if ok else "warning")
    finally:
        conn.close()
    return redirect(url_for("admin_kms"))


@app.route("/admin/integrity")
@role_required("admin")
def admin_integrity():
    conn = get_db_connection()
    try:
        report = verify_all_integrity(conn)
        return render_template("admin/integrity.html", report=report)
    finally:
        conn.close()


@app.route("/admin/db-inspector")
@role_required("admin")
def admin_db_inspector():
    """Shows side-by-side raw DB ciphertext vs. decrypted value (proof of zero plaintext)."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, email, phone, password, role, integrity_tag FROM users ORDER BY id ASC LIMIT 10")
        users_preview = []
        for u in cur.fetchall():
            users_preview.append({
                "id": u["id"],
                "role": u["role"],
                "name_enc": u["name"][:65] + "...",
                "name_dec": safe_decrypt_pii(conn, u["name"]),
                "email_enc": u["email"][:65] + "...",
                "email_dec": safe_decrypt_pii(conn, u["email"]),
                "password_hash": u["password"][:45] + "...",
                "integrity_tag": u["integrity_tag"][:20] + "...",
            })

        cur.execute("SELECT id, title, content, key_id, integrity_tag FROM posts ORDER BY id DESC LIMIT 10")
        posts_preview = []
        for p in cur.fetchall():
            posts_preview.append({
                "id": p["id"],
                "key_id": p["key_id"],
                "title_enc": p["title"][:65] + "...",
                "title_dec": safe_decrypt_content(conn, p["title"]),
                "integrity_tag": p["integrity_tag"][:20] + "...",
            })

        cur.execute("SELECT key_id, algorithm, version, status, encrypted_by_algorithm, encrypted_private_key, integrity_tag FROM encryption_keys ORDER BY id DESC LIMIT 12")
        keys_preview = [
            {
                "key_id": k["key_id"],
                "algorithm": k["algorithm"],
                "version": k["version"],
                "status": k["status"],
                "encrypted_by_algorithm": k["encrypted_by_algorithm"],
                "priv_enc": k["encrypted_private_key"][:65] + "...",
                "integrity_tag": k["integrity_tag"][:20] + "...",
            }
            for k in cur.fetchall()
        ]
        cur.close()
        return render_template("admin/db_inspector.html", users_preview=users_preview, posts_preview=posts_preview, keys_preview=keys_preview)
    finally:
        conn.close()


@app.route("/admin/sessions")
@role_required("admin")
def admin_sessions():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT s.id, s.user_id, s.role, s.token_hash, s.created_at,
                   s.last_activity, s.expires_at, s.is_revoked, u.name AS name_enc
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            ORDER BY s.id DESC
            LIMIT 50
            """
        )
        sessions = []
        for s in cur.fetchall():
            sessions.append({
                "id": s["id"],
                "user_id": s["user_id"],
                "user_name": safe_decrypt_pii(conn, s["name_enc"]),
                "role": s["role"],
                "token_hash": s["token_hash"][:18] + "...",
                "created_at": s["created_at"],
                "last_activity": s["last_activity"],
                "expires_at": s["expires_at"],
                "is_revoked": bool(s["is_revoked"]),
            })
        cur.close()
        return render_template("admin/sessions.html", sessions=sessions)
    finally:
        conn.close()


@app.route("/admin/sessions/<int:sess_id>/revoke", methods=["POST"])
@role_required("admin")
def admin_revoke_session(sess_id):
    conn = get_db_connection()
    try:
        ok = revoke_session_by_id(conn, sess_id, actor_id=g.current_user["id"])
        flash("Session revoked." if ok else "Session not found.", "success" if ok else "danger")
        return redirect(url_for("admin_sessions"))
    finally:
        conn.close()


@app.route("/admin/audit")
@role_required("admin")
def admin_audit():
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100")
        rows = cur.fetchall()
        cur.close()

        logs = []
        for r in rows:
            logs.append({
                "id": r["id"],
                "actor_id": r["actor_id"],
                "event_type": r["event_type"],
                "target": r["target"],
                "details": safe_decrypt_content(conn, r["encrypted_details"]) if r.get("encrypted_details") else "",
                "previous_integrity_tag": (r.get("previous_integrity_tag") or "")[:14] + "...",
                "integrity_tag": (r.get("integrity_tag") or "")[:14] + "...",
                "created_at": r["created_at"],
            })
        return render_template("admin/audit.html", logs=logs)
    finally:
        conn.close()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
