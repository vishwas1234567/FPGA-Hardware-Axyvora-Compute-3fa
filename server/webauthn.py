"""WebAuthn (W3C Level 2) relying-party checks, standard library only.

Supports ES256 (P-256) credentials: the Shrike-fi board in FIDO2 mode,
YubiKeys and other security keys, and platform passkeys (iCloud Keychain,
Google Password Manager, Windows Hello). Attestation is "none": the server
does not trust or require any vendor certificate. A "packed" self-attestation
is checked when present; other formats are accepted as "none".
"""
import base64
import hashlib
import json

import cbor
import p256

ALG_ES256 = -7
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80


class WebAuthnError(ValueError):
    pass


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s) -> bytes:
    if not isinstance(s, str) or len(s) > 8192:
        raise WebAuthnError("bad base64url field")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        raise WebAuthnError("bad base64url field")


def der_to_raw(sig: bytes) -> bytes:
    """ASN.1 DER ECDSA signature -> 64-byte r||s."""
    try:
        if sig[0] != 0x30 or sig[1] != len(sig) - 2:
            raise ValueError
        i = 2
        out = b""
        for _ in range(2):
            if sig[i] != 0x02:
                raise ValueError
            n = sig[i + 1]
            v = sig[i + 2:i + 2 + n]
            if len(v) != n or n == 0 or n > 33:
                raise ValueError
            out += int.from_bytes(v, "big").to_bytes(32, "big")
            i += 2 + n
        if i != len(sig):
            raise ValueError
        return out
    except (IndexError, ValueError, OverflowError):
        raise WebAuthnError("bad DER signature")


def raw_to_der(raw: bytes) -> bytes:
    def enc(x: bytes):
        x = x.lstrip(b"\x00") or b"\x00"
        if x[0] & 0x80:
            x = b"\x00" + x
        return b"\x02" + bytes([len(x)]) + x
    body = enc(raw[:32]) + enc(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def cose_to_point(cose: dict) -> bytes:
    if not isinstance(cose, dict) or cose.get(1) != 2 or cose.get(3) != ALG_ES256 or cose.get(-1) != 1:
        raise WebAuthnError("only ES256 (P-256) credentials are supported")
    x, y = cose.get(-2), cose.get(-3)
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
        raise WebAuthnError("bad COSE key")
    pt = b"\x04" + x + y
    try:
        p256.decode_point(pt)
    except ValueError:
        raise WebAuthnError("COSE key is not on P-256")
    return pt


def point_to_cose(pt: bytes) -> dict:
    return {1: 2, 3: ALG_ES256, -1: 1, -2: pt[1:33], -3: pt[33:65]}


def parse_auth_data(ad: bytes) -> dict:
    if len(ad) < 37:
        raise WebAuthnError("authenticator data too short")
    out = {"rpIdHash": ad[:32], "flags": ad[32], "signCount": int.from_bytes(ad[33:37], "big")}
    i = 37
    if out["flags"] & FLAG_AT:
        if len(ad) < i + 18:
            raise WebAuthnError("attested credential data truncated")
        out["aaguid"] = ad[i:i + 16]
        n = int.from_bytes(ad[i + 16:i + 18], "big")
        i += 18
        if n == 0 or n > 1023 or len(ad) < i + n:
            raise WebAuthnError("bad credential id length")
        out["credId"] = ad[i:i + n]
        i += n
        try:
            cose, used = cbor.decode_prefix(ad[i:])
        except cbor.CBORError as e:
            raise WebAuthnError(f"bad credential key: {e}")
        out["publicKey"] = cose_to_point(cose)
        i += used
    if out["flags"] & FLAG_ED:
        try:
            _, used = cbor.decode_prefix(ad[i:])
        except cbor.CBORError:
            raise WebAuthnError("bad extensions")
        i += used
    if i != len(ad):
        raise WebAuthnError("trailing bytes in authenticator data")
    return out


def check_client_data(cdj: bytes, typ: str, challenge: bytes, origins) -> dict:
    try:
        cd = json.loads(cdj.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise WebAuthnError("clientDataJSON is not JSON")
    if not isinstance(cd, dict) or cd.get("type") != typ:
        raise WebAuthnError(f"clientData type must be {typ}")
    if cd.get("challenge") != b64u(challenge):
        raise WebAuthnError("challenge mismatch")
    if cd.get("origin") not in origins:
        raise WebAuthnError(f"origin {cd.get('origin')!r} not allowed")
    if cd.get("crossOrigin") is True:
        raise WebAuthnError("cross-origin requests not allowed")
    return cd


def _rp_and_flags(ad: dict, rp_id: str, require_uv: bool):
    if ad["rpIdHash"] != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("credential was made for a different site (rpId)")
    if not ad["flags"] & FLAG_UP:
        raise WebAuthnError("user presence (button / touch) missing")
    if require_uv and not ad["flags"] & FLAG_UV:
        raise WebAuthnError("user verification (PIN / biometric) required")


def verify_registration(rp_id, origins, challenge, client_data_json: bytes, attestation_object: bytes,
                        require_uv=False) -> dict:
    check_client_data(client_data_json, "webauthn.create", challenge, origins)
    try:
        att = cbor.decode(attestation_object)
    except cbor.CBORError as e:
        raise WebAuthnError(f"attestationObject: {e}")
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes):
        raise WebAuthnError("attestationObject missing authData")
    ad = parse_auth_data(att["authData"])
    _rp_and_flags(ad, rp_id, require_uv)
    if "credId" not in ad:
        raise WebAuthnError("no attested credential")
    fmt = att.get("fmt")
    stmt = att.get("attStmt") or {}
    if fmt == "packed" and isinstance(stmt, dict) and "x5c" not in stmt:
        # self attestation: signed by the new credential itself
        if stmt.get("alg") != ALG_ES256 or not isinstance(stmt.get("sig"), bytes):
            raise WebAuthnError("bad packed self-attestation")
        msg = att["authData"] + hashlib.sha256(client_data_json).digest()
        if not p256.verify(ad["publicKey"], hashlib.sha256(msg).digest(), der_to_raw(stmt["sig"])):
            raise WebAuthnError("self-attestation signature invalid")
    return {"credId": ad["credId"], "publicKey": ad["publicKey"], "signCount": ad["signCount"],
            "aaguid": ad["aaguid"].hex(), "uv": bool(ad["flags"] & FLAG_UV),
            "backupEligible": bool(ad["flags"] & FLAG_BE), "fmt": fmt}


def verify_assertion(rp_id, origins, challenge, public_key: bytes, stored_count: int,
                     client_data_json: bytes, authenticator_data: bytes, signature: bytes,
                     require_uv=False) -> dict:
    check_client_data(client_data_json, "webauthn.get", challenge, origins)
    ad = parse_auth_data(authenticator_data)
    _rp_and_flags(ad, rp_id, require_uv)
    msg = authenticator_data + hashlib.sha256(client_data_json).digest()
    if not p256.verify(public_key, hashlib.sha256(msg).digest(), der_to_raw(signature)):
        raise WebAuthnError("signature invalid")
    n = ad["signCount"]
    if (n or stored_count) and n <= stored_count:
        raise WebAuthnError("signature counter did not increase - possible cloned authenticator")
    return {"signCount": n, "uv": bool(ad["flags"] & FLAG_UV)}
