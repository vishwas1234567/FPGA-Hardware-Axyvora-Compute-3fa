"""Minimal NIST P-256 (secp256r1) ECDSA, pure Python standard library.

verify() is what the server uses: every input is public, so plain affine
arithmetic is fine. sign() exists for the device simulator and the tests.
It uses RFC 6979 deterministic nonces, like the firmware, and is not
constant time. Never use it with a key that matters.
"""
import hashlib
import hmac

P  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A  = P - 3
B  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G  = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    acc, add = None, pt
    while k:
        if k & 1:
            acc = _add(acc, add)
        add = _add(add, add)
        k >>= 1
    return acc


def on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def decode_point(b: bytes):
    """65-byte uncompressed SEC1 point -> (x, y); raises ValueError."""
    if len(b) != 65 or b[0] != 0x04:
        raise ValueError("public key must be 65-byte uncompressed point")
    pt = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    if not on_curve(pt):
        raise ValueError("point not on P-256")
    return pt


def encode_point(pt) -> bytes:
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def pub_from_priv(d: int) -> bytes:
    if not 1 <= d < N:
        raise ValueError("private scalar out of range")
    return encode_point(_mul(d, G))


def verify(pub: bytes, digest: bytes, sig: bytes) -> bool:
    """ECDSA verify of a 32-byte digest with a raw 64-byte r||s signature."""
    try:
        Q = decode_point(pub)
    except ValueError:
        return False
    if len(digest) != 32 or len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(digest, "big") % N
    w = pow(s, -1, N)
    X = _add(_mul(e * w % N, G), _mul(r * w % N, Q))
    return X is not None and X[0] % N == r


def _rfc6979_k(d: int, digest: bytes) -> int:
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign(d: int, digest: bytes) -> bytes:
    """Deterministic (RFC 6979) ECDSA over a 32-byte digest -> raw r||s."""
    e = int.from_bytes(digest, "big") % N
    k = _rfc6979_k(d, digest)
    r = _mul(k, G)[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
