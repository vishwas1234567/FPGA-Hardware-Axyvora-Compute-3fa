"""ShrikeFi security-key protocol: the single source of truth.

The board acts as a WebAuthn-style authenticator over USB serial. The
firmware (ShrikeFi_3FA_Wallet.ino, "sk" commands) implements the device side,
and tools/device_sim.py mirrors it in Python for tests.

Serial commands, one line each:
    sk info
        -> SK OK info fw=<v> device=<hex32|none> attpub=<hex130|none> counter=<n> ready=<0|1>
    sk register <rpIdHash hex64> <clientDataHash hex64>
        -> SK EVT approve code=<6 digits>        (waits for the FPGA button)
        -> SK OK reg cred=<hex64> pub=<hex130> attpub=<hex130> attsig=<hex128> sig=<hex128> code=<6>
    sk auth <rpIdHash hex64> <clientDataHash hex64> <credId hex64>
        -> SK EVT approve code=<6 digits>
        -> SK OK auth cred=<hex64> counter=<n> bootpub=<hex130> sig=<hex128> code=<6>
    sk ping <rpIdHash hex64> <nonce hex64>          (no PIN / button: proves presence)
        -> SK OK ping boot=<hex8> sig=<hex128>
    errors -> SK ERR <reason>
    events -> SK EVT ready | SK EVT locked | SK EVT boot id=<hex8>

Per-power-on boot keys:
    boot seed       = 32 random bytes generated at every power-on, RAM only, never stored
    boot key (site) = HMAC(bootSeed, "SK-boot" || rpIdHash || ctr) -> scalar
                      A new random key every power cycle and a different one per
                      application (rpId). It is vouched for by the registered
                      credential inside the auth digest, so the server can trust it.
    ping digest     = SHA256("ShrikeFi-ping" || rpIdHash || nonce32), signed by the boot key.
                      The server requires a fresh ping every PRESENCE_TTL seconds. A
                      reboot or unplug changes the boot key and ends the session.

Cryptography (P-256 ECDSA, SHA-256, raw r||s signatures):
    credential id   = nonce16 || HMAC(master, "SK-id" || rpIdHash || nonce16)[:16]
                      The device can tell its own credentials apart and rejects
                      a credential that was made for a different site (rpIdHash)
                      or by a different device. The keys must match.
    credential key  = HMAC(master, "SK-key" || rpIdHash || nonce16 || ctr) -> scalar
    attestation key = HMAC(master, "SK-att" || ctr) -> scalar
    device id       = SHA256(attestation public key)[:16]
    register digest = SHA256(0x00 || rpIdHash || clientDataHash || credId || credPub)
                      signed by BOTH the attestation key and the new credential key
    auth digest     = SHA256(rpIdHash || flags || counter_be32 || clientDataHash || bootPub65)
                      flags = 0x15 (0x01 user present via button, 0x04 user verified
                      via PIN, 0x10 boot key bound)
    match code      = uint32_be(SHA256("ShrikeFi-match" || rpIdHash || clientDataHash)[:4])
                      mod 10^6, shown by the server AND by the device before the button press
"""
import hashlib
import json

FLAGS_UP_UV_BOOT = 0x15
LINE_MAX = 2047          # longest command line the firmware accepts (lineBuf[2048] incl. NUL)


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def rp_id_hash(rp_id: str) -> bytes:
    return sha256(rp_id.encode())


def client_data(kind: str, challenge_b64: str, origin: str, rp_id: str) -> bytes:
    """Canonical client data. The server builds it, so the device and browser only see its hash."""
    return json.dumps({"type": kind, "challenge": challenge_b64, "origin": origin, "rpId": rp_id},
                      sort_keys=True, separators=(",", ":")).encode()


def match_code(rp_hash: bytes, cd_hash: bytes) -> str:
    h = sha256(b"ShrikeFi-match", rp_hash, cd_hash)
    return f"{int.from_bytes(h[:4], 'big') % 1_000_000:06d}"


def register_digest(rp_hash: bytes, cd_hash: bytes, cred_id: bytes, cred_pub: bytes) -> bytes:
    return sha256(b"\x00", rp_hash, cd_hash, cred_id, cred_pub)


def auth_digest(rp_hash: bytes, counter: int, cd_hash: bytes, boot_pub: bytes,
                flags: int = FLAGS_UP_UV_BOOT) -> bytes:
    return sha256(rp_hash, bytes([flags]), counter.to_bytes(4, "big"), cd_hash, boot_pub)


def ping_digest(rp_hash: bytes, nonce: bytes) -> bytes:
    return sha256(b"ShrikeFi-ping", rp_hash, nonce)


def device_id(att_pub: bytes) -> str:
    return sha256(att_pub)[:16].hex()


def boot_id(boot_pub: bytes) -> str:
    """Short fingerprint of a per-power-on, per-site boot key (shown on page and board)."""
    return sha256(boot_pub)[:4].hex()


def parse_line(line: str) -> dict:
    """'SK OK reg a=1 b=2' -> {'status':'OK','op':'reg','a':'1','b':'2'}"""
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != "SK":
        raise ValueError("not an SK line")
    out = {"status": parts[1]}
    rest = parts[2:]
    if out["status"] == "ERR":
        out["reason"] = " ".join(rest)
        return out
    if rest and "=" not in rest[0]:
        out["op"] = rest.pop(0)
    for kv in rest:
        k, _, v = kv.partition("=")
        out[k] = v
    return out
