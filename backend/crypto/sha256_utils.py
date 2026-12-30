"""From-scratch SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, and TOTP.

Implements FIPS 180-4 (SHA-256), RFC 2104 (HMAC), RFC 2898 (PBKDF2),
and RFC 6238 (TOTP) in pure Python without using hashlib or hmac.
Only os.urandom / secrets are used for cryptographically secure randomness.
"""

import os
import secrets
import struct
import time

# SHA-256 initial hash values (first 32 bits of fractional parts of sqrt of first 8 primes)
_H0 = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

# SHA-256 round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_MASK32 = 0xFFFFFFFF
_DEFAULT_PBKDF2_ITERS = int(os.environ.get("PBKDF2_ITERATIONS", "10000"))


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _to_bytes(data) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    return str(data).encode("utf-8")


def random_bytes(n: int) -> bytes:
    """Return n cryptographically secure random bytes from the OS CSPRNG."""
    return os.urandom(n)


def random_hex(n_bytes: int) -> str:
    return random_bytes(n_bytes).hex()


def random_token(n_bytes: int = 32) -> str:
    """Return a URL-safe random token."""
    return secrets.token_urlsafe(n_bytes)


def random_otp(digits: int = 6) -> str:
    """Return a cryptographically random numeric OTP string."""
    upper = 10 ** digits
    return str(secrets.randbelow(upper)).zfill(digits)


def constant_time_equals(a, b) -> bool:
    """Pure-Python constant-time comparison to resist timing side-channels."""
    ba = _to_bytes(a)
    bb = _to_bytes(b)
    if len(ba) != len(bb):
        # Still do work proportional to len(ba) before returning False
        diff = 1
        for x in ba:
            diff |= x ^ x
        return False if diff >= 0 else False
    diff = 0
    for x, y in zip(ba, bb):
        diff |= x ^ y
    return diff == 0


def sha256_bytes(data) -> bytes:
    """Compute SHA-256 digest (32 bytes) from scratch."""
    msg = bytearray(_to_bytes(data))
    bit_len = len(msg) * 8

    # Padding: 0x80, then zero bytes until len % 64 == 56, then 64-bit big-endian bit length
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(struct.pack(">Q", bit_len))

    h0, h1, h2, h3, h4, h5, h6, h7 = _H0
    k = _K

    for offset in range(0, len(msg), 64):
        chunk = msg[offset : offset + 64]
        w = list(struct.unpack(">16I", chunk))
        w.extend([0] * 48)
        for i in range(16, 64):
            w15 = w[i - 15]
            w2 = w[i - 2]
            s0 = ((w15 >> 7) | (w15 << 25)) ^ ((w15 >> 18) | (w15 << 14)) ^ (w15 >> 3)
            s1 = ((w2 >> 17) | (w2 << 15)) ^ ((w2 >> 19) | (w2 << 13)) ^ (w2 >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK32

        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for i in range(64):
            S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))
            ch = (e & f) ^ ((~e & _MASK32) & g)
            temp1 = (h + S1 + ch + k[i] + w[i]) & _MASK32
            S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & _MASK32

            h = g
            g = f
            f = e
            e = (d + temp1) & _MASK32
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & _MASK32

        h0 = (h0 + a) & _MASK32
        h1 = (h1 + b) & _MASK32
        h2 = (h2 + c) & _MASK32
        h3 = (h3 + d) & _MASK32
        h4 = (h4 + e) & _MASK32
        h5 = (h5 + f) & _MASK32
        h6 = (h6 + g) & _MASK32
        h7 = (h7 + h) & _MASK32

    return struct.pack(">8I", h0, h1, h2, h3, h4, h5, h6, h7)


def sha256_hex(data) -> str:
    """Compute SHA-256 hex digest from scratch."""
    return sha256_bytes(data).hex()


def hmac_sha256_bytes(key, message) -> bytes:
    """Compute HMAC-SHA256 (32 bytes) from scratch per RFC 2104."""
    block_size = 64
    key_b = _to_bytes(key)
    msg_b = _to_bytes(message)

    if len(key_b) > block_size:
        key_b = sha256_bytes(key_b)
    if len(key_b) < block_size:
        key_b = key_b + b"\x00" * (block_size - len(key_b))

    o_key_pad = bytes(b ^ 0x5C for b in key_b)
    i_key_pad = bytes(b ^ 0x36 for b in key_b)

    return sha256_bytes(o_key_pad + sha256_bytes(i_key_pad + msg_b))


def hmac_sha256_hex(key, message) -> str:
    """Compute HMAC-SHA256 hex digest from scratch."""
    return hmac_sha256_bytes(key, message).hex()


def pbkdf2_hmac_sha256(password, salt: bytes, iterations: int = _DEFAULT_PBKDF2_ITERS, dk_len: int = 32) -> bytes:
    """Compute PBKDF2-HMAC-SHA256 from scratch per RFC 2898."""
    pw = _to_bytes(password)
    hlen = 32
    blocks = (dk_len + hlen - 1) // hlen
    derived = bytearray()

    for block_idx in range(1, blocks + 1):
        u = hmac_sha256_bytes(pw, salt + struct.pack(">I", block_idx))
        t = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac_sha256_bytes(pw, u)
            for j in range(hlen):
                t[j] ^= u[j]
        derived.extend(t)

    return bytes(derived[:dk_len])


def hash_password(password: str, iterations: int = _DEFAULT_PBKDF2_ITERS) -> str:
    """Hash and salt a password with from-scratch PBKDF2-HMAC-SHA256."""
    salt = random_bytes(16)
    dk = pbkdf2_hmac_sha256(password, salt, iterations=iterations, dk_len=32)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored pbkdf2_sha256 hash in constant time."""
    if not stored_hash or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_hex = parts[3]
    except ValueError:
        return False
    if iterations < 1 or len(salt) < 8:
        return False
    actual_hex = pbkdf2_hmac_sha256(password, salt, iterations=iterations, dk_len=32).hex()
    return constant_time_equals(actual_hex, expected_hex)


def hash_otp(otp: str, salt_hex: str = None):
    """Hash and salt a short-lived 2FA OTP code using iterated SHA-256."""
    if salt_hex is None:
        salt_hex = random_hex(16)
    digest = pbkdf2_hmac_sha256(otp, bytes.fromhex(salt_hex), iterations=200, dk_len=32).hex()
    return salt_hex, digest


def verify_otp_hash(otp: str, salt_hex: str, expected_hex: str) -> bool:
    if not otp or not salt_hex or not expected_hex:
        return False
    try:
        _, actual = hash_otp(otp.strip(), salt_hex=salt_hex)
    except ValueError:
        return False
    return constant_time_equals(actual, expected_hex)


def canonicalize_parts(*parts) -> bytes:
    """Length-prefixed unambiguous encoding for MAC inputs."""
    out = bytearray()
    for p in parts:
        b = b"<NULL>" if p is None else _to_bytes(p)
        out.extend(struct.pack(">I", len(b)))
        out.extend(b)
    return bytes(out)


def compute_record_mac(key_bytes: bytes, *parts) -> str:
    """Compute HMAC-SHA256 tag over length-prefixed record fields."""
    return hmac_sha256_hex(key_bytes, canonicalize_parts(*parts))


def verify_record_mac(key_bytes: bytes, expected_tag: str, *parts) -> bool:
    """Verify HMAC-SHA256 tag in constant time."""
    if not expected_tag:
        return False
    actual = compute_record_mac(key_bytes, *parts)
    return constant_time_equals(actual, expected_tag)


def generate_totp(secret_bytes: bytes, time_step: int = 30, digits: int = 6, timestamp: int = None) -> str:
    """Generate RFC 6238 TOTP code using from-scratch HMAC-SHA256."""
    if timestamp is None:
        timestamp = int(time.time())
    counter = timestamp // time_step
    msg = struct.pack(">Q", counter)
    digest = hmac_sha256_bytes(secret_bytes, msg)
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def verify_totp(secret_bytes: bytes, code: str, window: int = 1, time_step: int = 30, digits: int = 6) -> bool:
    """Verify a TOTP code allowing +/- window steps of clock drift."""
    if not code:
        return False
    code = code.strip()
    now = int(time.time())
    matched = False
    for delta in range(-window, window + 1):
        candidate = generate_totp(secret_bytes, time_step=time_step, digits=digits, timestamp=now + delta * time_step)
        if constant_time_equals(candidate, code):
            matched = True
    return matched
