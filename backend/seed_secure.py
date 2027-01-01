"""Idempotent secure database initializer & seeder for KaajKormi (CSE447).

Initializes schema, generates/loads root + DB KMS keys (cross-wrapped RSA/ECC),
and seeds demo Admin, Customer, Worker, Post, Request, Review, and Message records
— all encrypted with from-scratch RSA & ECC-ElGamal and signed with HMAC-SHA256.
"""

import os
from datetime import datetime, timedelta, timezone

from crypto.kms import (
    encrypt_content,
    encrypt_pii,
    ensure_initialized,
    get_active_key,
    log_audit_event,
    mac_for_message,
    mac_for_post,
    mac_for_request,
    mac_for_review,
    mac_for_user,
    mac_for_worker,
    provision_user_keys,
    safe_decrypt_pii,
)
from crypto.sha256_utils import hash_password
from db import get_db_connection, init_db, migrate_removed_security_features


def _create_user_if_missing(conn, name, email, password, role, phone, address, worker_info=None):
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM users")
    for existing in cur.fetchall():
        existing_email = safe_decrypt_pii(conn, existing["email"], fallback=None)
        if existing_email and existing_email.strip().lower() == email.strip().lower():
            cur.close()
            return existing["id"], False

    enc_name = encrypt_pii(conn, name)
    enc_email = encrypt_pii(conn, email.strip().lower())
    enc_phone = encrypt_pii(conn, phone)
    enc_address = encrypt_pii(conn, address)
    pw_hash = hash_password(password)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    cur.execute(
        """
        INSERT INTO users
            (name, email, password, role, phone, address,
             loyalty_points, is_active, updated_at, integrity_tag)
        VALUES (%s, %s, %s, %s, %s, %s, 0, 1, %s, 'PENDING')
        """,
        (enc_name, enc_email, pw_hash, role, enc_phone, enc_address, now_str),
    )
    user_id = cur.lastrowid

    u_row = {
        "id": user_id,
        "name": enc_name,
        "email": enc_email,
        "password": pw_hash,
        "role": role,
        "phone": enc_phone,
        "address": enc_address,
        "loyalty_points": 0,
        "is_active": 1,
    }
    cur.execute("UPDATE users SET integrity_tag = %s WHERE id = %s", (mac_for_user(conn, u_row), user_id))

    if role == "worker" and worker_info:
        enc_skills = encrypt_content(conn, worker_info.get("skills", ""))
        w_row = {
            "user_id": user_id,
            "job_category": worker_info["job_category"],
            "wage": worker_info["wage"],
            "experience": worker_info.get("experience", 3),
            "skills": enc_skills,
            "availability": 1,
        }
        cur.execute(
            """
            INSERT INTO workers (user_id, job_category, wage, experience, skills, availability, rating_avg, integrity_tag)
            VALUES (%s, %s, %s, %s, %s, 1, %s, %s)
            """,
            (
                user_id,
                w_row["job_category"],
                w_row["wage"],
                w_row["experience"],
                enc_skills,
                worker_info.get("rating_avg", 4.5),
                mac_for_worker(conn, w_row),
            ),
        )
    cur.close()

    # Provision per-user distributed RSA + ECC keypairs (cross-wrapped in DB)
    provision_user_keys(conn, user_id)
    log_audit_event(conn, user_id, "register", f"user:{user_id}", f"Seeded {role} account with RSA PII & user keypairs")
    conn.commit()
    return user_id, True


def seed():
    init_db()
    conn = get_db_connection()
    if not conn:
        raise RuntimeError("Could not connect to database.")

    try:
        ensure_initialized(conn)
        migrate_removed_security_features(conn)

        admin_pw = os.environ.get("DEFAULT_ADMIN_PASSWORD", "Admin@12345!")
        admin_id, admin_created = _create_user_if_missing(
            conn,
            "System Administrator",
            "admin@kaajkormi.local",
            admin_pw,
            "admin",
            "01700000000",
            "KaajKormi HQ, Dhaka",
        )
        cust_id, cust_created = _create_user_if_missing(
            conn,
            "Nusrat Jahan",
            "customer@kaajkormi.local",
            "Customer@123!",
            "customer",
            "01711112222",
            "Dhanmondi 27, Dhaka",
        )
        w1_id, _ = _create_user_if_missing(
            conn,
            "Kamrul Islam",
            "kamrul@kaajkormi.local",
            "Worker@123!",
            "worker",
            "01822223333",
            "Mirpur 10, Dhaka",
            {"job_category": "electrician", "wage": 550.00, "experience": 6, "skills": "Wiring, circuit breakers, IPS & AC line diagnostics", "rating_avg": 4.8},
        )
        w2_id, _ = _create_user_if_missing(
            conn,
            "Salma Akter",
            "salma@kaajkormi.local",
            "Worker@123!",
            "worker",
            "01933334444",
            "Uttara Sector 7, Dhaka",
            {"job_category": "cleaner", "wage": 400.00, "experience": 4, "skills": "Deep home cleaning, kitchen sanitization, sofa wash", "rating_avg": 4.6},
        )
        w3_id, _ = _create_user_if_missing(
            conn,
            "Rafiqul Hasan",
            "rafiq@kaajkormi.local",
            "Worker@123!",
            "worker",
            "01644445555",
            "Banani, Dhaka",
            {"job_category": "plumber", "wage": 500.00, "experience": 5, "skills": "Pipe leak repair, bathroom fittings, water pump service", "rating_avg": 4.7},
        )

        # Seed encrypted community/job posts if empty
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM posts")
        if cur.fetchone()[0] == 0:
            ecc_key_id = get_active_key(conn, "ECC")["key_id"]
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            sample_posts = [
                (cust_id, "Need Electrician for Apartment Wiring", "Looking for a certified electrician in Dhanmondi to inspect two circuit breakers and install ceiling fan regulators this weekend.", "electrician"),
                (w1_id, "Monsoon Electrical Safety Checklist", "Check earthing connections, avoid overloaded multi-plugs, and install RCCBs in damp areas before heavy rain starts.", "safety"),
                (w2_id, "Weekend Deep Cleaning Slots Available", "Taking bookings in Uttara and Banani for full-apartment eco-friendly deep cleaning packages.", "cleaner"),
            ]
            for author_id, title, content, category in sample_posts:
                enc_title = encrypt_content(conn, title)
                enc_content = encrypt_content(conn, content)
                cur.execute(
                    "INSERT INTO posts (author_id, title, content, category, key_id, updated_at, integrity_tag) VALUES (%s, %s, %s, %s, %s, %s, 'PENDING')",
                    (author_id, enc_title, enc_content, category, ecc_key_id, now_str),
                )
                pid = cur.lastrowid
                pmac = mac_for_post(conn, {"id": pid, "author_id": author_id, "title": enc_title, "content": enc_content, "category": category, "key_id": ecc_key_id})
                cur.execute("UPDATE posts SET integrity_tag = %s WHERE id = %s", (pmac, pid))
            conn.commit()

        # Seed a completed request + encrypted review + encrypted message if empty
        cur.execute("SELECT COUNT(*) FROM requests")
        if cur.fetchone()[0] == 0:
            sched = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
            cur.execute(
                "INSERT INTO requests (customer_id, worker_id, status, scheduled_date, integrity_tag) VALUES (%s, %s, 'completed', %s, 'PENDING')",
                (cust_id, w1_id, sched),
            )
            req_id = cur.lastrowid
            cur.execute(
                "UPDATE requests SET integrity_tag = %s WHERE id = %s",
                (mac_for_request(conn, {"id": req_id, "customer_id": cust_id, "worker_id": w1_id, "status": "completed"}), req_id),
            )
            enc_comment = encrypt_content(conn, "Punctual, diagnosed the short circuit quickly, and explained everything clearly.")
            cur.execute(
                "INSERT INTO reviews (request_id, rating, comment, integrity_tag) VALUES (%s, 5, %s, 'PENDING')",
                (req_id, enc_comment),
            )
            rev_id = cur.lastrowid
            cur.execute(
                "UPDATE reviews SET integrity_tag = %s WHERE id = %s",
                (mac_for_review(conn, {"id": rev_id, "request_id": req_id, "rating": 5, "comment": enc_comment}), rev_id),
            )
            enc_msg = encrypt_content(conn, "Assalamu Alaikum! Are you available tomorrow at 10 AM for electrical inspection?")
            cur.execute(
                "INSERT INTO messages (sender_id, receiver_id, message, integrity_tag) VALUES (%s, %s, %s, 'PENDING')",
                (cust_id, w1_id, enc_msg),
            )
            msg_id = cur.lastrowid
            cur.execute(
                "UPDATE messages SET integrity_tag = %s WHERE id = %s",
                (mac_for_message(conn, {"id": msg_id, "sender_id": cust_id, "receiver_id": w1_id, "message": enc_msg}), msg_id),
            )
            conn.commit()
        cur.close()

        print("=== KaajKormi Secure Seeding Complete ===")
        print(f"DB Engine: {conn.engine}")
        print(f"Admin:    admin@kaajkormi.local     / {admin_pw}" + (" (created)" if admin_created else " (exists)"))
        print("Customer: customer@kaajkormi.local  / Customer@123!" + (" (created)" if cust_created else " (exists)"))
        print("Worker:   kamrul@kaajkormi.local    / Worker@123!")
        print("Worker:   salma@kaajkormi.local     / Worker@123!")
        print("Worker:   rafiq@kaajkormi.local     / Worker@123!")
    finally:
        conn.close()


if __name__ == "__main__":
    seed()
