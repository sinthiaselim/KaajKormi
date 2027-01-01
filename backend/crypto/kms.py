"""Key Management Module (KMS) for KaajKormi.

Handles:
- Key Generation (from-scratch RSA and ECC-secp256k1 keypairs, plus MAC & blind-index keys)
- Key Distribution (public key bundles, fingerprints, per-user cross-wrapped keypairs)
- Encrypted Key Storage (NO plaintext keys in DB: RSA private keys are encrypted with ECC,
  ECC private keys are encrypted with RSA, MAC/blind-index keys wrapped asymmetrically)
- Key Rotation (generates new key version, retires old key, re-encrypts all affected DB records,
  and refreshes HMAC-SHA256 integrity tags atomically)
- Integrity Verification & Tamper Detection across all critical database tables
"""

import json
import os
import threading
from datetime import datetime, timezone

from .ecc_from_scratch import (
    ecc_decrypt,
    ecc_decrypt_bytes,
    ecc_encrypt,
    ecc_encrypt_bytes,
    ecc_key_fingerprint,
    generate_ecc_keypair,
)
from .rsa_from_scratch import (
    DEFAULT_RSA_BITS,
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_decrypt_bytes,
    rsa_encrypt,
    rsa_encrypt_bytes,
    rsa_key_fingerprint,
)
from .sha256_utils import (
    compute_record_mac,
    constant_time_equals,
    hmac_sha256_hex,
    random_bytes,
    random_hex,
    sha256_hex,
    verify_record_mac,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KMS_STORE_DIR = os.environ.get("KMS_STORE_DIR", os.path.join(BASE_DIR, "kms_store"))
ROOT_KEY_FILE = os.path.join(KMS_STORE_DIR, "root_keys.json")

_lock = threading.RLock()
_root_keys_cache = None
_key_cache = {}  # key_id -> unwrapped key dict
_active_cache = {}  # algorithm -> key_id


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _load_or_create_root_keys() -> dict:
    """Load root Key-Encryption Keys (KEKs) stored outside the database."""
    global _root_keys_cache
    with _lock:
        if _root_keys_cache is not None:
            return _root_keys_cache

        if os.path.exists(ROOT_KEY_FILE):
            with open(ROOT_KEY_FILE, "r", encoding="utf-8") as f:
                _root_keys_cache = json.load(f)
                return _root_keys_cache

        os.makedirs(KMS_STORE_DIR, exist_ok=True)
        root_rsa = generate_rsa_keypair(bits=DEFAULT_RSA_BITS)
        root_ecc = generate_ecc_keypair()
        # Separate HMAC key protecting the root keystore file itself / encryption_keys rows
        root_mac_hex = random_hex(32)
        root_data = {
            "version": 1,
            "created_at": _utc_now_str(),
            "root_rsa": root_rsa,
            "root_ecc": root_ecc,
            "root_mac_hex": root_mac_hex,
        }
        # Self-integrity tag for root keystore
        root_data["keystore_mac"] = compute_record_mac(
            bytes.fromhex(root_mac_hex),
            "ROOT_KEYSTORE",
            root_data["version"],
            json.dumps(root_rsa["public"], sort_keys=True),
            json.dumps(root_ecc["public"], sort_keys=True),
        )

        with open(ROOT_KEY_FILE, "w", encoding="utf-8") as f:
            json.dump(root_data, f, indent=2)
        try:
            os.chmod(ROOT_KEY_FILE, 0o600)
        except OSError:
            pass

        _root_keys_cache = root_data
        return _root_keys_cache


def clear_cache():
    """Clear in-memory key caches (e.g. after rotation or in tests)."""
    with _lock:
        _key_cache.clear()
        _active_cache.clear()


def _root_mac_key() -> bytes:
    return bytes.fromhex(_load_or_create_root_keys()["root_mac_hex"])


def _wrap_private_material(algorithm: str, secret_json: str):
    """Cross-algorithm asymmetric wrapping for keys stored in DB.

    - RSA private keys are encrypted with ROOT ECC (EC-ElGamal).
    - ECC private keys are encrypted with ROOT RSA.
    - MAC keys are encrypted with ROOT RSA.
    - BLIND_IDX keys are encrypted with ROOT ECC (EC-ElGamal).
    """
    roots = _load_or_create_root_keys()
    if algorithm in ("RSA", "BLIND_IDX"):
        wrapped = ecc_encrypt(secret_json, roots["root_ecc"]["public"])
        return "ROOT-ECC", wrapped
    else:
        wrapped = rsa_encrypt(secret_json, roots["root_rsa"]["public"])
        return "ROOT-RSA", wrapped


def _unwrap_private_material(wrapped_by: str, encrypted_blob: str) -> str:
    roots = _load_or_create_root_keys()
    if wrapped_by == "ROOT-ECC":
        return ecc_decrypt(encrypted_blob, roots["root_ecc"]["private"])
    elif wrapped_by == "ROOT-RSA":
        return rsa_decrypt(encrypted_blob, roots["root_rsa"]["private"])
    raise ValueError(f"Unknown key wrapper: {wrapped_by}")


def _key_row_mac(key_id, algorithm, version, status, encrypted_by_algorithm, public_key, encrypted_private_key, key_fingerprint) -> str:
    return compute_record_mac(
        _root_mac_key(),
        "encryption_keys",
        key_id,
        algorithm,
        str(version),
        status,
        encrypted_by_algorithm,
        public_key,
        encrypted_private_key,
        key_fingerprint,
    )


def _next_key_version(conn, algorithm: str) -> int:
    cursor = conn.cursor()
    cursor.execute("SELECT MAX(version) FROM encryption_keys WHERE algorithm = %s", (algorithm,))
    row = cursor.fetchone()
    cursor.close()
    max_v = row[0] if row and row[0] is not None else 0
    return int(max_v) + 1


def generate_and_store_key(conn, algorithm: str, actor_id=None, status: str = "active") -> dict:
    """Generate a new key, cross-wrap its secret material, and store in DB with HMAC."""
    algorithm = algorithm.upper()
    if algorithm not in ("RSA", "ECC", "MAC", "BLIND_IDX"):
        raise ValueError(f"Unsupported key algorithm: {algorithm}")

    version = _next_key_version(conn, algorithm)
    key_id = f"{algorithm.lower()}-v{version}-{random_hex(4)}"

    if algorithm == "RSA":
        kp = generate_rsa_keypair(bits=DEFAULT_RSA_BITS)
        public_json = json.dumps(kp["public"], sort_keys=True)
        private_json = json.dumps(kp["private"], sort_keys=True)
        fingerprint = rsa_key_fingerprint(kp["public"])
    elif algorithm == "ECC":
        kp = generate_ecc_keypair()
        public_json = json.dumps(kp["public"], sort_keys=True)
        private_json = json.dumps(kp["private"], sort_keys=True)
        fingerprint = ecc_key_fingerprint(kp["public"])
    else:
        secret_hex = random_hex(32)
        public_json = json.dumps({"type": algorithm, "bits": 256}, sort_keys=True)
        private_json = json.dumps({"key_hex": secret_hex}, sort_keys=True)
        digest = sha256_hex(f"{algorithm}:{key_id}:{version}")
        fingerprint = ":".join(digest[i : i + 4].upper() for i in range(0, 32, 4))

    wrapped_by, encrypted_private = _wrap_private_material(algorithm, private_json)
    created_at = _utc_now_str()
    integrity_tag = _key_row_mac(key_id, algorithm, version, status, wrapped_by, public_json, encrypted_private, fingerprint)

    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO encryption_keys
            (key_id, algorithm, version, status, encrypted_by_algorithm, public_key,
             encrypted_private_key, key_fingerprint, created_by, created_at, integrity_tag)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (key_id, algorithm, version, status, wrapped_by, public_json, encrypted_private, fingerprint, actor_id, created_at, integrity_tag),
    )
    cursor.close()

    unwrapped = {
        "key_id": key_id,
        "algorithm": algorithm,
        "version": version,
        "status": status,
        "wrapped_by": wrapped_by,
        "public": json.loads(public_json),
        "private": json.loads(private_json),
        "fingerprint": fingerprint,
    }
    with _lock:
        _key_cache[key_id] = unwrapped
        if status == "active":
            _active_cache[algorithm] = key_id
    return unwrapped


def ensure_initialized(conn):
    """Ensure root keystore and initial active RSA, ECC, MAC, and BLIND_IDX keys exist."""
    _load_or_create_root_keys()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT algorithm, key_id FROM encryption_keys WHERE status = 'active'")
    existing = {row["algorithm"] for row in cursor.fetchall()}
    cursor.close()

    changed = False
    for alg in ("RSA", "ECC", "MAC", "BLIND_IDX"):
        if alg not in existing:
            generate_and_store_key(conn, alg, actor_id=None, status="active")
            changed = True
    if changed:
        conn.commit()


def _load_key_row(conn, row: dict) -> dict:
    expected_mac = _key_row_mac(
        row["key_id"],
        row["algorithm"],
        row["version"],
        row["status"],
        row["encrypted_by_algorithm"],
        row["public_key"],
        row["encrypted_private_key"],
        row["key_fingerprint"],
    )
    if not constant_time_equals(expected_mac, row["integrity_tag"]):
        raise RuntimeError(f"Key integrity check failed (HMAC mismatch) for key_id={row['key_id']}")

    private_json = _unwrap_private_material(row["encrypted_by_algorithm"], row["encrypted_private_key"])
    return {
        "key_id": row["key_id"],
        "algorithm": row["algorithm"],
        "version": row["version"],
        "status": row["status"],
        "wrapped_by": row["encrypted_by_algorithm"],
        "public": json.loads(row["public_key"]),
        "private": json.loads(private_json),
        "fingerprint": row["key_fingerprint"],
    }


def get_key_by_id(conn, key_id: str) -> dict:
    with _lock:
        if key_id in _key_cache:
            return _key_cache[key_id]

    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM encryption_keys WHERE key_id = %s", (key_id,))
    row = cursor.fetchone()
    cursor.close()
    if not row:
        raise ValueError(f"Key not found: {key_id}")
    if row["status"] == "revoked":
        raise RuntimeError(f"Key has been revoked: {key_id}")

    key_obj = _load_key_row(conn, row)
    with _lock:
        _key_cache[key_id] = key_obj
    return key_obj


def get_active_key(conn, algorithm: str) -> dict:
    algorithm = algorithm.upper()
    with _lock:
        cached_id = _active_cache.get(algorithm)
        if cached_id and cached_id in _key_cache:
            return _key_cache[cached_id]

    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT * FROM encryption_keys WHERE algorithm = %s AND status = 'active' ORDER BY version DESC LIMIT 1",
        (algorithm,),
    )
    row = cursor.fetchone()
    cursor.close()
    if not row:
        return generate_and_store_key(conn, algorithm, status="active")

    key_obj = _load_key_row(conn, row)
    with _lock:
        _key_cache[key_obj["key_id"]] = key_obj
        _active_cache[algorithm] = key_obj["key_id"]
    return key_obj


def get_public_keys_bundle(conn) -> dict:
    """Return active public keys for Key Distribution (no private keys ever exposed)."""
    bundle = {}
    for alg in ("RSA", "ECC"):
        k = get_active_key(conn, alg)
        bundle[alg] = {
            "key_id": k["key_id"],
            "algorithm": k["algorithm"],
            "version": k["version"],
            "fingerprint": k["fingerprint"],
            "public_key": k["public"],
        }
    return bundle


# --- High-level Asymmetric Encryption Helpers ---

def encrypt_pii(conn, plaintext: str) -> str:
    """Encrypt user PII (name, email, phone, address) using active from-scratch RSA key."""
    if plaintext is None:
        return None
    key = get_active_key(conn, "RSA")
    blob = rsa_encrypt(str(plaintext), key["public"])
    return f"RSA:{key['key_id']}:{blob}"


def decrypt_pii(conn, envelope: str) -> str:
    """Decrypt RSA-encrypted PII envelope, resolving key_id dynamically."""
    if envelope is None:
        return None
    if not isinstance(envelope, str) or not envelope.startswith("RSA:"):
        raise ValueError("Invalid RSA ciphertext envelope")
    _, key_id, blob = envelope.split(":", 2)
    key = get_key_by_id(conn, key_id)
    return rsa_decrypt(blob, key["private"])


def encrypt_content(conn, plaintext: str) -> str:
    """Encrypt posts, messages, reviews, skills, payments using active from-scratch ECC-ElGamal key."""
    if plaintext is None:
        return None
    key = get_active_key(conn, "ECC")
    blob = ecc_encrypt(str(plaintext), key["public"])
    return f"ECC:{key['key_id']}:{blob}"


def decrypt_content(conn, envelope: str) -> str:
    """Decrypt ECC-ElGamal ciphertext envelope, resolving key_id dynamically."""
    if envelope is None:
        return None
    if not isinstance(envelope, str) or not envelope.startswith("ECC:"):
        raise ValueError("Invalid ECC ciphertext envelope")
    _, key_id, blob = envelope.split(":", 2)
    key = get_key_by_id(conn, key_id)
    return ecc_decrypt(blob, key["private"])


def extract_key_id(envelope: str):
    if isinstance(envelope, str) and (envelope.startswith("RSA:") or envelope.startswith("ECC:")):
        parts = envelope.split(":", 2)
        if len(parts) == 3:
            return parts[1]
    return None


def safe_decrypt_pii(conn, envelope: str, fallback: str = "[DECRYPTION ERROR]") -> str:
    if envelope is None:
        return ""
    try:
        return decrypt_pii(conn, envelope)
    except Exception:
        return fallback


def safe_decrypt_content(conn, envelope: str, fallback: str = "[DECRYPTION ERROR]") -> str:
    if envelope is None:
        return ""
    try:
        return decrypt_content(conn, envelope)
    except Exception:
        return fallback


# --- MAC & Blind Indexing Helpers ---

def get_mac_key(conn) -> bytes:
    key = get_active_key(conn, "MAC")
    return bytes.fromhex(key["private"]["key_hex"])


def get_blind_index_key(conn) -> bytes:
    key = get_active_key(conn, "BLIND_IDX")
    return bytes.fromhex(key["private"]["key_hex"])


def compute_blind_index(conn, value: str, purpose: str = "email") -> str:
    """Compute keyed deterministic HMAC-SHA256 blind index for searching encrypted fields."""
    norm = (value or "").strip().lower()
    return hmac_sha256_hex(get_blind_index_key(conn), f"{purpose}:{norm}")


def compute_mac(conn, *parts) -> str:
    return compute_record_mac(get_mac_key(conn), *parts)


def verify_mac(conn, expected_tag: str, *parts) -> bool:
    return verify_record_mac(get_mac_key(conn), expected_tag, *parts)


# --- Canonical Per-Table MAC Definitions ---

def mac_for_user(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "users",
        row["id"],
        row["name"],
        row["email"],
        row["email_lookup_hash"],
        row["password"],
        row["role"],
        row.get("phone"),
        row.get("address"),
        row.get("loyalty_points", 0),
        row.get("encrypted_totp_secret"),
        int(bool(row.get("is_active", 1))),
    )


def mac_for_worker(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "workers",
        row["user_id"],
        row["job_category"],
        f"{float(row['wage']):.2f}",
        int(row.get("experience") or 0),
        row.get("skills"),
        int(bool(row.get("availability", 1))),
    )


def mac_for_post(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "posts",
        row["id"],
        row["author_id"],
        row["title"],
        row["content"],
        row.get("category") or "general",
        row.get("key_id") or "",
    )


def mac_for_message(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "messages",
        row["id"],
        row["sender_id"],
        row["receiver_id"],
        row["message"],
    )


def mac_for_review(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "reviews",
        row["id"],
        row["request_id"],
        int(row["rating"]),
        row.get("comment") or "",
    )


def mac_for_payment(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "payments",
        row["id"],
        row["request_id"],
        f"{float(row['amount_paid']):.2f}",
        row["payment_method"],
        row["status"],
        row.get("sender_name"),
        row.get("sender_number"),
        row.get("transaction_id"),
    )


def mac_for_request(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "requests",
        row["id"],
        row["customer_id"],
        row["worker_id"],
        row["status"],
    )


def mac_for_session(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "sessions",
        row["token_hash"],
        row["user_id"],
        row["role"],
        row["csrf_token"],
        row["ip_address_hash"],
        row["browser_hash"],
        str(row["expires_at"]),
        int(bool(row.get("is_revoked", 0))),
    )


def mac_for_user_keys(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "user_keys",
        row["user_id"],
        row["rsa_public_key"],
        row["encrypted_rsa_private_key"],
        row["rsa_fingerprint"],
        row["ecc_public_key"],
        row["encrypted_ecc_private_key"],
        row["ecc_fingerprint"],
    )


def mac_for_challenge(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "two_factor_challenges",
        row["challenge_token_hash"],
        row["user_id"],
        row["otp_salt"],
        row["otp_hash"],
        row["encrypted_otp"],
        str(row["expires_at"]),
        int(bool(row.get("used", 0))),
    )


def mac_for_audit(conn, row: dict) -> str:
    return compute_mac(
        conn,
        "audit_logs",
        row["id"],
        row.get("actor_id"),
        row["event_type"],
        row.get("target") or "",
        row.get("encrypted_details") or "",
        row.get("ip_address_hash") or "",
        row.get("previous_integrity_tag") or "GENESIS",
    )


# --- Per-User Key Provisioning (Key Distribution) ---

def provision_user_keys(conn, user_id: int) -> dict:
    """Generate per-user RSA + ECC keypairs and cross-encrypt private keys using active KMS keys."""
    rsa_kp = generate_rsa_keypair(bits=DEFAULT_RSA_BITS)
    ecc_kp = generate_ecc_keypair()

    rsa_pub_json = json.dumps(rsa_kp["public"], sort_keys=True)
    ecc_pub_json = json.dumps(ecc_kp["public"], sort_keys=True)

    # Cross-algorithm wrapping: user RSA private key wrapped with system ECC;
    # user ECC private key wrapped with system RSA!
    rsa_priv_enc = encrypt_content(conn, json.dumps(rsa_kp["private"], sort_keys=True))
    ecc_priv_enc = encrypt_pii(conn, json.dumps(ecc_kp["private"], sort_keys=True))

    rsa_fp = rsa_key_fingerprint(rsa_kp["public"])
    ecc_fp = ecc_key_fingerprint(ecc_kp["public"])

    row_data = {
        "user_id": user_id,
        "rsa_public_key": rsa_pub_json,
        "encrypted_rsa_private_key": rsa_priv_enc,
        "rsa_fingerprint": rsa_fp,
        "ecc_public_key": ecc_pub_json,
        "encrypted_ecc_private_key": ecc_priv_enc,
        "ecc_fingerprint": ecc_fp,
    }
    integrity_tag = mac_for_user_keys(conn, row_data)
    now = _utc_now_str()

    cursor = conn.cursor()
    cursor.execute("SELECT id FROM user_keys WHERE user_id = %s", (user_id,))
    exists = cursor.fetchone()
    if exists:
        cursor.execute(
            """
            UPDATE user_keys
            SET rsa_public_key=%s, encrypted_rsa_private_key=%s, rsa_fingerprint=%s,
                ecc_public_key=%s, encrypted_ecc_private_key=%s, ecc_fingerprint=%s,
                updated_at=%s, integrity_tag=%s
            WHERE user_id=%s
            """,
            (rsa_pub_json, rsa_priv_enc, rsa_fp, ecc_pub_json, ecc_priv_enc, ecc_fp, now, integrity_tag, user_id),
        )
    else:
        cursor.execute(
            """
            INSERT INTO user_keys
                (user_id, rsa_public_key, encrypted_rsa_private_key, rsa_fingerprint,
                 ecc_public_key, encrypted_ecc_private_key, ecc_fingerprint, created_at, updated_at, integrity_tag)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (user_id, rsa_pub_json, rsa_priv_enc, rsa_fp, ecc_pub_json, ecc_priv_enc, ecc_fp, now, now, integrity_tag),
        )
    cursor.close()
    return row_data


# --- Tamper-Evident Audit Logging ---

def log_audit_event(conn, actor_id, event_type: str, target: str = "", details: str = "", ip_address: str = ""):
    """Insert an ECC-encrypted, HMAC-chained security audit event."""
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT integrity_tag FROM audit_logs ORDER BY id DESC LIMIT 1")
    prev = cursor.fetchone()
    prev_mac = prev["integrity_tag"] if prev and prev.get("integrity_tag") else "GENESIS"

    details_enc = encrypt_content(conn, details or "")
    ip_hash = compute_mac(conn, "ip", ip_address or "unknown") if ip_address else ""
    now = _utc_now_str()

    cursor.execute(
        """
        INSERT INTO audit_logs (actor_id, event_type, target, encrypted_details, ip_address_hash, previous_integrity_tag, created_at, integrity_tag)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (actor_id, event_type, target[:128], details_enc, ip_hash, prev_mac, now, "PENDING"),
    )
    log_id = cursor.lastrowid
    row_data = {
        "id": log_id,
        "actor_id": actor_id,
        "event_type": event_type,
        "target": target[:128],
        "encrypted_details": details_enc,
        "ip_address_hash": ip_hash,
        "previous_integrity_tag": prev_mac,
    }
    integrity_tag = mac_for_audit(conn, row_data)
    cursor.execute("UPDATE audit_logs SET integrity_tag = %s WHERE id = %s", (integrity_tag, log_id))
    cursor.close()
    return log_id


# --- Key Rotation with Live Re-Encryption ---

def rotate_keys(conn, algorithm: str = "ALL", actor_id=None) -> dict:
    """Rotate RSA, ECC, MAC, BLIND_IDX (or ALL) keys and re-encrypt affected DB records."""
    algorithm = algorithm.upper()
    if algorithm == "ALL":
        targets = ["RSA", "ECC", "MAC", "BLIND_IDX"]
    elif algorithm in ("RSA", "ECC", "MAC", "BLIND_IDX"):
        targets = [algorithm]
    else:
        raise ValueError(f"Invalid rotation algorithm: {algorithm}")

    report = {"rotated": [], "reencrypted_counts": {}}
    now = _utc_now_str()

    # Track old active keys before switching
    old_active = {}
    for alg in targets:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT * FROM encryption_keys WHERE algorithm = %s AND status = 'active' ORDER BY version DESC",
            (alg,),
        )
        old_active[alg] = cur.fetchall()
        cur.close()

    # Decrypt everything that needs re-encryption BEFORE swapping active keys
    reenc_users = []
    reenc_user_keys = []
    reenc_workers = []
    reenc_posts = []
    reenc_messages = []
    reenc_reviews = []
    reenc_payments = []
    reenc_requests = []
    reenc_sessions = []
    reenc_audits = []
    reenc_challenges = []

    cursor = conn.cursor(dictionary=True)

    if any(a in targets for a in ("RSA", "MAC", "BLIND_IDX")):
        cursor.execute("SELECT * FROM users")
        for r in cursor.fetchall():
            item = dict(r)
            if "RSA" in targets or "BLIND_IDX" in targets:
                item["_name"] = safe_decrypt_pii(conn, r["name"], fallback=None)
                item["_email"] = safe_decrypt_pii(conn, r["email"], fallback=None)
                item["_phone"] = safe_decrypt_pii(conn, r["phone"], fallback=None) if r.get("phone") is not None else None
                item["_address"] = safe_decrypt_pii(conn, r["address"], fallback=None) if r.get("address") is not None else None
                item["_totp"] = safe_decrypt_pii(conn, r["encrypted_totp_secret"], fallback=None) if r.get("encrypted_totp_secret") is not None else None
            reenc_users.append(item)

    if any(a in targets for a in ("RSA", "ECC", "MAC")):
        cursor.execute("SELECT * FROM user_keys")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets:
                item["_rsa_priv"] = safe_decrypt_content(conn, r["encrypted_rsa_private_key"], fallback=None)
            if "RSA" in targets:
                item["_ecc_priv"] = safe_decrypt_pii(conn, r["encrypted_ecc_private_key"], fallback=None)
            reenc_user_keys.append(item)

    if any(a in targets for a in ("ECC", "MAC")):
        cursor.execute("SELECT * FROM workers")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets and r.get("skills") is not None:
                item["_skills"] = safe_decrypt_content(conn, r["skills"], fallback=None)
            reenc_workers.append(item)

        cursor.execute("SELECT * FROM posts")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets:
                item["_title"] = safe_decrypt_content(conn, r["title"], fallback=None)
                item["_content"] = safe_decrypt_content(conn, r["content"], fallback=None)
            reenc_posts.append(item)

        cursor.execute("SELECT * FROM messages")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets:
                item["_message"] = safe_decrypt_content(conn, r["message"], fallback=None)
            reenc_messages.append(item)

        cursor.execute("SELECT * FROM reviews")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets and r.get("comment") is not None:
                item["_comment"] = safe_decrypt_content(conn, r["comment"], fallback=None)
            reenc_reviews.append(item)

        cursor.execute("SELECT * FROM payments")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets:
                item["_sender_name"] = safe_decrypt_content(conn, r["sender_name"], fallback=None) if r.get("sender_name") is not None else None
                item["_sender_number"] = safe_decrypt_content(conn, r["sender_number"], fallback=None) if r.get("sender_number") is not None else None
                item["_transaction_id"] = safe_decrypt_content(conn, r["transaction_id"], fallback=None) if r.get("transaction_id") is not None else None
            reenc_payments.append(item)

        cursor.execute("SELECT * FROM audit_logs ORDER BY id ASC")
        for r in cursor.fetchall():
            item = dict(r)
            if "ECC" in targets and r.get("encrypted_details") is not None:
                item["_details"] = safe_decrypt_content(conn, r["encrypted_details"], fallback=None)
            reenc_audits.append(item)

    if any(a in targets for a in ("RSA", "MAC")):
        cursor.execute("SELECT * FROM two_factor_challenges")
        for r in cursor.fetchall():
            item = dict(r)
            if "RSA" in targets and r.get("encrypted_otp") is not None:
                item["_otp"] = safe_decrypt_pii(conn, r["encrypted_otp"], fallback=None)
            reenc_challenges.append(item)

    if "MAC" in targets:
        cursor.execute("SELECT * FROM requests")
        reenc_requests = [dict(r) for r in cursor.fetchall()]
        cursor.execute("SELECT * FROM sessions")
        reenc_sessions = [dict(r) for r in cursor.fetchall()]

    # Retire old active keys and generate new active versions
    for alg in targets:
        for old in old_active[alg]:
            new_mac = _key_row_mac(
                old["key_id"], old["algorithm"], old["version"], "retired",
                old["encrypted_by_algorithm"], old["public_key"], old["encrypted_private_key"], old["key_fingerprint"],
            )
            cursor.execute(
                "UPDATE encryption_keys SET status = 'retired', rotated_at = %s, integrity_tag = %s WHERE id = %s",
                (now, new_mac, old["id"]),
            )
        new_k = generate_and_store_key(conn, alg, actor_id=actor_id, status="active")
        report["rotated"].append({"algorithm": alg, "new_key_id": new_k["key_id"], "version": new_k["version"], "fingerprint": new_k["fingerprint"]})

    # Re-encrypt & re-MAC records
    if reenc_users:
        for u in reenc_users:
            if "RSA" in targets:
                if u.get("_name") is not None:
                    u["name"] = encrypt_pii(conn, u["_name"])
                if u.get("_email") is not None:
                    u["email"] = encrypt_pii(conn, u["_email"])
                if u.get("_phone") is not None:
                    u["phone"] = encrypt_pii(conn, u["_phone"])
                if u.get("_address") is not None:
                    u["address"] = encrypt_pii(conn, u["_address"])
                if u.get("_totp") is not None:
                    u["encrypted_totp_secret"] = encrypt_pii(conn, u["_totp"])
            if "BLIND_IDX" in targets and u.get("_email") is not None:
                u["email_lookup_hash"] = compute_blind_index(conn, u["_email"], "email")
            u["integrity_tag"] = mac_for_user(conn, u)
            cursor.execute(
                """
                UPDATE users
                SET name=%s, email=%s, email_lookup_hash=%s, phone=%s, address=%s,
                    encrypted_totp_secret=%s, updated_at=%s, integrity_tag=%s
                WHERE id=%s
                """,
                (u["name"], u["email"], u["email_lookup_hash"], u["phone"], u["address"], u["encrypted_totp_secret"], now, u["integrity_tag"], u["id"]),
            )
        report["reencrypted_counts"]["users"] = len(reenc_users)

    if reenc_user_keys:
        for uk in reenc_user_keys:
            if "ECC" in targets and uk.get("_rsa_priv") is not None:
                uk["encrypted_rsa_private_key"] = encrypt_content(conn, uk["_rsa_priv"])
            if "RSA" in targets and uk.get("_ecc_priv") is not None:
                uk["encrypted_ecc_private_key"] = encrypt_pii(conn, uk["_ecc_priv"])
            uk["integrity_tag"] = mac_for_user_keys(conn, uk)
            cursor.execute(
                "UPDATE user_keys SET encrypted_rsa_private_key=%s, encrypted_ecc_private_key=%s, updated_at=%s, integrity_tag=%s WHERE id=%s",
                (uk["encrypted_rsa_private_key"], uk["encrypted_ecc_private_key"], now, uk["integrity_tag"], uk["id"]),
            )
        report["reencrypted_counts"]["user_keys"] = len(reenc_user_keys)

    if reenc_workers:
        for w in reenc_workers:
            if "ECC" in targets and w.get("_skills") is not None:
                w["skills"] = encrypt_content(conn, w["_skills"])
            w["integrity_tag"] = mac_for_worker(conn, w)
            cursor.execute("UPDATE workers SET skills=%s, integrity_tag=%s WHERE user_id=%s", (w["skills"], w["integrity_tag"], w["user_id"]))
        report["reencrypted_counts"]["workers"] = len(reenc_workers)

    if reenc_posts:
        active_ecc_id = get_active_key(conn, "ECC")["key_id"]
        for p in reenc_posts:
            if "ECC" in targets:
                if p.get("_title") is not None:
                    p["title"] = encrypt_content(conn, p["_title"])
                if p.get("_content") is not None:
                    p["content"] = encrypt_content(conn, p["_content"])
                p["key_id"] = active_ecc_id
            p["integrity_tag"] = mac_for_post(conn, p)
            cursor.execute(
                "UPDATE posts SET title=%s, content=%s, key_id=%s, integrity_tag=%s WHERE id=%s",
                (p["title"], p["content"], p["key_id"], p["integrity_tag"], p["id"]),
            )
        report["reencrypted_counts"]["posts"] = len(reenc_posts)

    if reenc_messages:
        for m in reenc_messages:
            if "ECC" in targets and m.get("_message") is not None:
                m["message"] = encrypt_content(conn, m["_message"])
            m["integrity_tag"] = mac_for_message(conn, m)
            cursor.execute("UPDATE messages SET message=%s, integrity_tag=%s WHERE id=%s", (m["message"], m["integrity_tag"], m["id"]))
        report["reencrypted_counts"]["messages"] = len(reenc_messages)

    if reenc_reviews:
        for rv in reenc_reviews:
            if "ECC" in targets and rv.get("_comment") is not None:
                rv["comment"] = encrypt_content(conn, rv["_comment"])
            rv["integrity_tag"] = mac_for_review(conn, rv)
            cursor.execute("UPDATE reviews SET comment=%s, integrity_tag=%s WHERE id=%s", (rv["comment"], rv["integrity_tag"], rv["id"]))
        report["reencrypted_counts"]["reviews"] = len(reenc_reviews)

    if reenc_payments:
        for py in reenc_payments:
            if "ECC" in targets:
                if py.get("_sender_name") is not None:
                    py["sender_name"] = encrypt_content(conn, py["_sender_name"])
                if py.get("_sender_number") is not None:
                    py["sender_number"] = encrypt_content(conn, py["_sender_number"])
                if py.get("_transaction_id") is not None:
                    py["transaction_id"] = encrypt_content(conn, py["_transaction_id"])
            py["integrity_tag"] = mac_for_payment(conn, py)
            cursor.execute(
                "UPDATE payments SET sender_name=%s, sender_number=%s, transaction_id=%s, integrity_tag=%s WHERE id=%s",
                (py["sender_name"], py["sender_number"], py["transaction_id"], py["integrity_tag"], py["id"]),
            )
        report["reencrypted_counts"]["payments"] = len(reenc_payments)

    if reenc_challenges:
        for ch in reenc_challenges:
            if "RSA" in targets and ch.get("_otp") is not None:
                ch["encrypted_otp"] = encrypt_pii(conn, ch["_otp"])
            ch["integrity_tag"] = mac_for_challenge(conn, ch)
            cursor.execute(
                "UPDATE two_factor_challenges SET encrypted_otp=%s, integrity_tag=%s WHERE id=%s",
                (ch["encrypted_otp"], ch["integrity_tag"], ch["id"]),
            )
        report["reencrypted_counts"]["two_factor_challenges"] = len(reenc_challenges)

    if reenc_requests:
        for rq in reenc_requests:
            rq["integrity_tag"] = mac_for_request(conn, rq)
            cursor.execute("UPDATE requests SET integrity_tag=%s WHERE id=%s", (rq["integrity_tag"], rq["id"]))
        report["reencrypted_counts"]["requests"] = len(reenc_requests)

    if reenc_sessions:
        for s in reenc_sessions:
            s["integrity_tag"] = mac_for_session(conn, s)
            cursor.execute("UPDATE sessions SET integrity_tag=%s WHERE id=%s", (s["integrity_tag"], s["id"]))
        report["reencrypted_counts"]["sessions"] = len(reenc_sessions)

    if reenc_audits:
        prev_mac = "GENESIS"
        for a in reenc_audits:
            if "ECC" in targets and a.get("_details") is not None:
                a["encrypted_details"] = encrypt_content(conn, a["_details"])
            a["previous_integrity_tag"] = prev_mac
            a["integrity_tag"] = mac_for_audit(conn, a)
            prev_mac = a["integrity_tag"]
            cursor.execute(
                "UPDATE audit_logs SET encrypted_details=%s, previous_integrity_tag=%s, integrity_tag=%s WHERE id=%s",
                (a["encrypted_details"], a["previous_integrity_tag"], a["integrity_tag"], a["id"]),
            )
        report["reencrypted_counts"]["audit_logs"] = len(reenc_audits)

    cursor.close()
    log_audit_event(conn, actor_id, "key_rotated", f"algorithm={algorithm}", json.dumps(report))
    conn.commit()
    return report


def revoke_key(conn, key_id: str, actor_id=None) -> tuple:
    """Revoke a non-active key (active keys must be rotated before revocation)."""
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM encryption_keys WHERE key_id = %s", (key_id,))
    row = cursor.fetchone()
    if not row:
        cursor.close()
        return False, "Key not found."
    if row["status"] == "active":
        cursor.close()
        return False, "Cannot revoke the active key. Rotate it first."
    if row["status"] == "revoked":
        cursor.close()
        return False, "Key is already revoked."

    new_mac = _key_row_mac(
        row["key_id"], row["algorithm"], row["version"], "revoked",
        row["encrypted_by_algorithm"], row["public_key"], row["encrypted_private_key"], row["key_fingerprint"],
    )
    cursor.execute(
        "UPDATE encryption_keys SET status = 'revoked', integrity_tag = %s WHERE key_id = %s",
        (new_mac, key_id),
    )
    cursor.close()
    with _lock:
        _key_cache.pop(key_id, None)
    log_audit_event(conn, actor_id, "key_revoked", key_id, f"Revoked {row['algorithm']} v{row['version']}")
    conn.commit()
    return True, f"Key {key_id} revoked."


# --- Database-Wide Integrity Scanner ---

def verify_all_integrity(conn) -> dict:
    """Verify HMAC-SHA256 integrity tags across every critical table."""
    results = {}
    cursor = conn.cursor(dictionary=True)

    checks = [
        ("encryption_keys", "SELECT * FROM encryption_keys", "id", lambda r: _key_row_mac(
            r["key_id"], r["algorithm"], r["version"], r["status"],
            r["encrypted_by_algorithm"], r["public_key"], r["encrypted_private_key"], r["key_fingerprint"],
        )),
        ("users", "SELECT * FROM users", "id", lambda r: mac_for_user(conn, r)),
        ("user_keys", "SELECT * FROM user_keys", "id", lambda r: mac_for_user_keys(conn, r)),
        ("workers", "SELECT * FROM workers", "user_id", lambda r: mac_for_worker(conn, r)),
        ("posts", "SELECT * FROM posts", "id", lambda r: mac_for_post(conn, r)),
        ("requests", "SELECT * FROM requests", "id", lambda r: mac_for_request(conn, r)),
        ("payments", "SELECT * FROM payments", "id", lambda r: mac_for_payment(conn, r)),
        ("reviews", "SELECT * FROM reviews", "id", lambda r: mac_for_review(conn, r)),
        ("messages", "SELECT * FROM messages", "id", lambda r: mac_for_message(conn, r)),
        ("two_factor_challenges", "SELECT * FROM two_factor_challenges", "id", lambda r: mac_for_challenge(conn, r)),
        ("sessions", "SELECT * FROM sessions", "id", lambda r: mac_for_session(conn, r)),
    ]

    total_checked = 0
    total_tampered = 0
    for table, sql, pk, mac_fn in checks:
        cursor.execute(sql)
        rows = cursor.fetchall()
        tampered_ids = []
        for r in rows:
            expected = mac_fn(r)
            if not constant_time_equals(expected, r.get("integrity_tag") or ""):
                tampered_ids.append(r[pk])
        results[table] = {
            "total": len(rows),
            "verified": len(rows) - len(tampered_ids),
            "tampered_ids": tampered_ids,
        }
        total_checked += len(rows)
        total_tampered += len(tampered_ids)

    # Audit log chain check
    cursor.execute("SELECT * FROM audit_logs ORDER BY id ASC")
    audit_rows = cursor.fetchall()
    expected_prev = "GENESIS"
    audit_tampered = []
    for r in audit_rows:
        chain_ok = constant_time_equals(expected_prev, r.get("previous_integrity_tag") or "")
        mac_ok = constant_time_equals(mac_for_audit(conn, r), r.get("integrity_tag") or "")
        if not (chain_ok and mac_ok):
            audit_tampered.append(r["id"])
        expected_prev = r.get("integrity_tag") or ""
    results["audit_logs"] = {
        "total": len(audit_rows),
        "verified": len(audit_rows) - len(audit_tampered),
        "tampered_ids": audit_tampered,
    }
    total_checked += len(audit_rows)
    total_tampered += len(audit_tampered)

    cursor.close()
    return {
        "tables": results,
        "total_checked": total_checked,
        "total_tampered": total_tampered,
        "all_valid": total_tampered == 0,
    }
