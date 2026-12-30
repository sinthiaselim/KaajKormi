"""From-scratch RSA asymmetric encryption implementation.

Features:
- Prime generation with trial division + Miller-Rabin primality testing
- Extended Euclidean Algorithm for modular multiplicative inverse
- PKCS#1 v1.5 (type-2) randomized padding for semantic variability
- Chunked encryption/decryption supporting arbitrary-length UTF-8 text and bytes
- Zero third-party or built-in cryptographic libraries used
"""

import os
import secrets

# Precompute small primes for fast composite filtering
_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
    521, 523, 541,
)

DEFAULT_RSA_BITS = int(os.environ.get("RSA_BITS", "1024"))


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _egcd(a: int, b: int):
    old_r, r = a, b
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_r, old_s


def mod_inverse(a: int, m: int) -> int:
    g, x = _egcd(a % m, m)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def is_probable_prime(n: int, rounds: int = 24) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = d * 2^s
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # [2, n - 2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a prime integer of exact bit length `bits`."""
    if bits < 16:
        raise ValueError("Prime bit length too small")
    while True:
        candidate = secrets.randbits(bits)
        # Ensure exact bit length (top 2 bits set so p*q has exact length) and odd
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(bits: int = DEFAULT_RSA_BITS, e: int = 65537) -> dict:
    """Generate a fresh RSA keypair represented with hex integer strings."""
    if bits < 256:
        raise ValueError("RSA key size must be at least 256 bits")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if _gcd(e, phi) == 1:
            n = p * q
            d = mod_inverse(e, phi)
            return {
                "algorithm": "RSA",
                "bits": bits,
                "public": {"n": format(n, "x"), "e": format(e, "x")},
                "private": {
                    "n": format(n, "x"),
                    "e": format(e, "x"),
                    "d": format(d, "x"),
                    "p": format(p, "x"),
                    "q": format(q, "x"),
                },
            }


def _nonzero_random_bytes(length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        chunk = os.urandom(length - len(out) + 8)
        for b in chunk:
            if b != 0:
                out.append(b)
                if len(out) == length:
                    break
    return bytes(out)


def _pkcs1_v15_pad(message: bytes, k: int) -> bytes:
    """Pad message with PKCS#1 v1.5 type-2 block: 0x00 || 0x02 || PS || 0x00 || M."""
    ps_len = k - len(message) - 3
    if ps_len < 8:
        raise ValueError("Message block too long for RSA modulus")
    ps = _nonzero_random_bytes(ps_len)
    return b"\x00\x02" + ps + b"\x00" + message


def _pkcs1_v15_unpad(block: bytes) -> bytes:
    if len(block) < 11 or block[0] != 0x00 or block[1] != 0x02:
        raise ValueError("Invalid RSA padding")
    sep = block.find(b"\x00", 2)
    if sep == -1 or sep < 10:
        raise ValueError("Invalid RSA padding separator")
    return block[sep + 1 :]


def rsa_encrypt_bytes(data: bytes, public_key: dict) -> str:
    """Encrypt arbitrary bytes with RSA public key using chunked PKCS#1 v1.5 padding."""
    n = int(public_key["n"], 16)
    e = int(public_key["e"], 16)
    k = (n.bit_length() + 7) // 8
    max_chunk = k - 11
    if max_chunk <= 0:
        raise ValueError("RSA modulus too small for padding")

    if len(data) == 0:
        chunks = [b""]
    else:
        chunks = [data[i : i + max_chunk] for i in range(0, len(data), max_chunk)]

    enc_blocks = []
    for chunk in chunks:
        padded = _pkcs1_v15_pad(chunk, k)
        m_int = int.from_bytes(padded, "big")
        c_int = pow(m_int, e, n)
        enc_blocks.append(c_int.to_bytes(k, "big").hex())

    return ".".join(enc_blocks)


def rsa_decrypt_bytes(ciphertext: str, private_key: dict) -> bytes:
    """Decrypt chunked RSA ciphertext using private key (with CRT speedup)."""
    n = int(private_key["n"], 16)
    d = int(private_key["d"], 16)
    p = int(private_key["p"], 16) if "p" in private_key else None
    q = int(private_key["q"], 16) if "q" in private_key else None
    k = (n.bit_length() + 7) // 8

    if p and q:
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = mod_inverse(q, p)
    else:
        dp = dq = qinv = None

    if not ciphertext:
        return b""

    out = bytearray()
    for block_hex in ciphertext.split("."):
        c_int = int(block_hex, 16)
        if c_int < 0 or c_int >= n:
            raise ValueError("RSA ciphertext block out of range")
        if dp is not None:
            m1 = pow(c_int, dp, p)
            m2 = pow(c_int, dq, q)
            h = (qinv * (m1 - m2)) % p
            m_int = m2 + h * q
        else:
            m_int = pow(c_int, d, n)
        padded = m_int.to_bytes(k, "big")
        out.extend(_pkcs1_v15_unpad(padded))

    return bytes(out)


def rsa_encrypt(plaintext: str, public_key: dict) -> str:
    """Encrypt a UTF-8 string with RSA."""
    return rsa_encrypt_bytes(plaintext.encode("utf-8"), public_key)


def rsa_decrypt(ciphertext: str, private_key: dict) -> str:
    """Decrypt an RSA ciphertext into a UTF-8 string."""
    return rsa_decrypt_bytes(ciphertext, private_key).decode("utf-8")


def rsa_key_fingerprint(public_key: dict) -> str:
    """Return a short human-readable identifier from modulus hex."""
    from .sha256_utils import sha256_hex

    digest = sha256_hex(f"RSA:{public_key['n']}:{public_key['e']}")
    return ":".join(digest[i : i + 4].upper() for i in range(0, 32, 4))
