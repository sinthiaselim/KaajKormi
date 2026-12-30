"""From-scratch Elliptic Curve ElGamal (EC-ElGamal) over secp256k1.

Pure asymmetric encryption — NO symmetric cipher (no AES, no XOR stream cipher,
no KDF masking) is used anywhere. Every plaintext block is encoded directly
onto a curve point M using Koblitz's method, encrypted as (C1, C2) = (kG, M + kQ)
with a fresh ephemeral scalar k, and decrypted as M = C2 - d*C1.

Uses Jacobian projective coordinates (X, Y, Z) to keep scalar multiplication fast
in pure Python (only a single modular inverse per scalar multiplication).
"""

import secrets

# secp256k1 domain parameters: y^2 = x^3 + 7 (mod P)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (GX, GY)

# Since P % 4 == 3, sqrt(a) mod P is simply pow(a, (P + 1) // 4, P)
_SQRT_EXP = (P + 1) // 4

# Koblitz encoding parameter: x = m * K + j, 0 <= j < K
# Max chunk: 30 bytes -> [len_byte (1)] + [payload (<= 29 bytes)] -> m < 2^240
# m * 256 + j < 2^248 << P (~2^256)
_KOBLITZ_K = 256
_MAX_CHUNK_BYTES = 29


def _inv(a: int) -> int:
    return pow(a % P, P - 2, P)


def _jacobian_double(pt):
    if pt is None:
        return None
    X, Y, Z = pt
    if Y == 0 or Z == 0:
        return None
    # For a = 0 (secp256k1)
    Y2 = (Y * Y) % P
    S = (4 * X * Y2) % P
    M = (3 * X * X) % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % P
    Z3 = (2 * Y * Z) % P
    return (X3, Y3, Z3)


def _jacobian_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    if Z1 == 0:
        return p2
    if Z2 == 0:
        return p1

    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P

    if U1 == U2:
        if S1 != S2:
            return None
        return _jacobian_double(p1)

    H = (U2 - U1) % P
    R = (S2 - S1) % P
    HH = (H * H) % P
    HHH = (H * HH) % P
    U1HH = (U1 * HH) % P

    X3 = (R * R - HHH - 2 * U1HH) % P
    Y3 = (R * (U1HH - X3) - S1 * HHH) % P
    Z3 = (H * Z1 * Z2) % P
    return (X3, Y3, Z3)


def _to_jacobian(pt):
    if pt is None:
        return None
    return (pt[0] % P, pt[1] % P, 1)


def _to_affine(pt):
    if pt is None:
        return None
    X, Y, Z = pt
    if Z == 0:
        return None
    z_inv = _inv(Z)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((X * z_inv2) % P, (Y * z_inv3) % P)


def point_add(p1, p2):
    """Add two affine points on secp256k1."""
    return _to_affine(_jacobian_add(_to_jacobian(p1), _to_jacobian(p2)))


def point_neg(pt):
    if pt is None:
        return None
    return (pt[0] % P, (-pt[1]) % P)


def scalar_mul(k: int, pt):
    """Compute k * pt on secp256k1 using double-and-add in Jacobian coordinates."""
    k = k % N
    if k == 0 or pt is None:
        return None
    result = None
    addend = _to_jacobian(pt)
    while k:
        if k & 1:
            result = _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        k >>= 1
    return _to_affine(result)


def is_on_curve(pt) -> bool:
    if pt is None:
        return True
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y) % P == (x * x * x + A * x + B) % P


def _random_scalar() -> int:
    return secrets.randbelow(N - 1) + 1


def generate_ecc_keypair() -> dict:
    """Generate a fresh secp256k1 keypair represented with hex strings."""
    d = _random_scalar()
    Q = scalar_mul(d, G)
    return {
        "algorithm": "ECC-secp256k1",
        "curve": "secp256k1",
        "public": {"x": format(Q[0], "064x"), "y": format(Q[1], "064x")},
        "private": {"d": format(d, "064x")},
    }


def _encode_chunk_to_point(chunk: bytes):
    """Encode <= 29 bytes onto a secp256k1 point via Koblitz's method."""
    if len(chunk) > _MAX_CHUNK_BYTES:
        raise ValueError("ECC message chunk too large")
    # Prefix with exact chunk length byte so zero bytes and boundaries survive losslessly
    framed = bytes([len(chunk)]) + chunk
    m = int.from_bytes(framed, "big")
    base_x = m * _KOBLITZ_K
    for j in range(_KOBLITZ_K):
        x = base_x + j
        if x >= P:
            raise ValueError("Encoded coordinate exceeded field prime")
        rhs = (pow(x, 3, P) + B) % P
        y = pow(rhs, _SQRT_EXP, P)
        if (y * y) % P == rhs:
            return (x, y)
    raise ValueError("Failed to encode message chunk onto elliptic curve")


def _decode_point_to_chunk(pt) -> bytes:
    """Recover original bytes from a Koblitz-encoded curve point."""
    if pt is None:
        raise ValueError("Decoded point is at infinity")
    x, _ = pt
    m = x // _KOBLITZ_K
    byte_len = (m.bit_length() + 7) // 8
    raw = m.to_bytes(max(byte_len, 1), "big")
    length = raw[0]
    payload = raw[1:]
    if length < len(payload):
        raise ValueError("Corrupted ECC plaintext framing")
    # Preserve any leading zero bytes stripped by integer conversion
    if len(payload) < length:
        payload = b"\x00" * (length - len(payload)) + payload
    return payload


def _point_to_hex(pt) -> str:
    return f"{pt[0]:064x}{pt[1]:064x}"


def _hex_to_point(h: str):
    if len(h) != 128:
        raise ValueError("Invalid encoded EC point length")
    pt = (int(h[:64], 16), int(h[64:], 16))
    if not is_on_curve(pt):
        raise ValueError("EC point is not on secp256k1 curve")
    return pt


def ecc_encrypt_bytes(data: bytes, public_key: dict) -> str:
    """Encrypt arbitrary bytes with pure EC-ElGamal (C1 = kG, C2 = M + kQ)."""
    Q = (int(public_key["x"], 16), int(public_key["y"], 16))
    if not is_on_curve(Q):
        raise ValueError("Invalid ECC public key")

    if len(data) == 0:
        chunks = [b""]
    else:
        chunks = [data[i : i + _MAX_CHUNK_BYTES] for i in range(0, len(data), _MAX_CHUNK_BYTES)]

    blocks = []
    for chunk in chunks:
        M = _encode_chunk_to_point(chunk)
        k = _random_scalar()
        C1 = scalar_mul(k, G)
        kQ = scalar_mul(k, Q)
        C2 = point_add(M, kQ)
        blocks.append(f"{_point_to_hex(C1)}:{_point_to_hex(C2)}")

    return ".".join(blocks)


def ecc_decrypt_bytes(ciphertext: str, private_key: dict) -> bytes:
    """Decrypt pure EC-ElGamal ciphertext (M = C2 - d*C1)."""
    d = int(private_key["d"], 16)
    if not ciphertext:
        return b""

    out = bytearray()
    for block in ciphertext.split("."):
        c1_hex, c2_hex = block.split(":")
        C1 = _hex_to_point(c1_hex)
        C2 = _hex_to_point(c2_hex)
        shared = scalar_mul(d, C1)
        M = point_add(C2, point_neg(shared))
        out.extend(_decode_point_to_chunk(M))

    return bytes(out)


def ecc_encrypt(plaintext: str, public_key: dict) -> str:
    """Encrypt a UTF-8 string using pure EC-ElGamal."""
    return ecc_encrypt_bytes(plaintext.encode("utf-8"), public_key)


def ecc_decrypt(ciphertext: str, private_key: dict) -> str:
    """Decrypt a pure EC-ElGamal ciphertext back to a UTF-8 string."""
    return ecc_decrypt_bytes(ciphertext, private_key).decode("utf-8")


def ecc_key_fingerprint(public_key: dict) -> str:
    from .sha256_utils import sha256_hex

    digest = sha256_hex(f"ECC:{public_key['x']}:{public_key['y']}")
    return ":".join(digest[i : i + 4].upper() for i in range(0, 32, 4))
