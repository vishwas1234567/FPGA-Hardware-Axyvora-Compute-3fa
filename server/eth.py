"""Ethereum pieces for Sign-In with Ethereum (EIP-4361), standard library only.

keccak256 (the original Keccak padding, NOT hashlib.sha3_256), secp256k1
public-key recovery, EIP-55 checksum addresses, EIP-191 personal_sign hashing,
and EIP-4361 message building and parsing. sign() exists for tests and the
device simulator only (not constant time).
"""
import hashlib
import hmac
import re

# ----------------------------------------------------------- keccak-256 --
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\x00" * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        blk = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


# -------------------------------------------------------------- secp256k1 --
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, pt)
        pt = _add(pt, pt)
        k >>= 1
    return acc


def recover(digest: bytes, sig65: bytes):
    """r||s||v (v = 0/1 or 27/28) -> 64-byte public key (x||y), or None."""
    if len(digest) != 32 or len(sig65) != 65:
        return None
    r = int.from_bytes(sig65[:32], "big")
    s = int.from_bytes(sig65[32:64], "big")
    v = sig65[64]
    v = v - 27 if v >= 27 else v
    if v not in (0, 1) or not (1 <= r < N and 1 <= s <= N // 2):   # low-S only (EIP-2)
        return None
    y2 = (pow(r, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    if y & 1 != v:
        y = P - y
    R = (r, y)
    e = int.from_bytes(digest, "big") % N
    rinv = pow(r, -1, N)
    Q = _add(_mul(s * rinv % N, R), _mul((-e) * rinv % N, G))
    if Q is None:
        return None
    return Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")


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
    """Test helper: RFC 6979, low-S, returns r||s||v with v in {27, 28}."""
    e = int.from_bytes(digest, "big") % N
    k = _rfc6979_k(d, digest)
    R = _mul(k, G)
    r = R[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    v = R[1] & 1
    if s > N // 2:
        s, v = N - s, v ^ 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + v])


def pub_from_priv(d: int) -> bytes:
    Q = _mul(d, G)
    return Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")


# -------------------------------------------------------------- addresses --
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def address_of(pub64: bytes) -> str:
    return checksum("0x" + keccak256(pub64)[12:].hex())


def checksum(addr: str) -> str:
    """EIP-55 mixed-case checksum."""
    a = addr.lower().removeprefix("0x")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(a))


def valid_address(addr) -> bool:
    if not isinstance(addr, str) or not ADDR_RE.fullmatch(addr):
        return False
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return True                                   # no checksum to check
    return checksum(addr) == addr


def personal_hash(message: bytes) -> bytes:
    """EIP-191 version 0x45: what personal_sign / eth_sign actually sign."""
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(message)).encode() + message)


def recover_personal(message: bytes, sig65: bytes):
    pub = recover(personal_hash(message), sig65)
    return address_of(pub) if pub else None


# ------------------------------------------------------------- EIP-4361 --
def siwe_message(domain, address, uri, chain_id, nonce, issued_at, expiration, statement) -> str:
    return (f"{domain} wants you to sign in with your Ethereum account:\n{address}\n\n{statement}\n\n"
            f"URI: {uri}\nVersion: 1\nChain ID: {chain_id}\nNonce: {nonce}\n"
            f"Issued At: {issued_at}\nExpiration Time: {expiration}")


_SIWE_RE = re.compile(
    r"^(?P<domain>[^\s/]+) wants you to sign in with your Ethereum account:\n"
    r"(?P<address>0x[0-9a-fA-F]{40})\n\n(?:(?P<statement>[^\n]*)\n)?\n"
    r"URI: (?P<uri>\S+)\nVersion: (?P<version>1)\nChain ID: (?P<chain>\d+)\n"
    r"Nonce: (?P<nonce>[A-Za-z0-9]{8,})\nIssued At: (?P<issued>\S+)"
    r"(?:\nExpiration Time: (?P<exp>\S+))?(?:\nNot Before: (?P<nbf>\S+))?"
    r"(?:\nRequest ID: (?P<rid>[^\n]*))?(?:\nResources:(?P<res>(?:\n- \S+)+))?$")


def parse_siwe(text: str) -> dict:
    m = _SIWE_RE.match(text)
    if not m:
        raise ValueError("not an EIP-4361 message")
    return m.groupdict()
