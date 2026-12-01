"""Software WebAuthn authenticator for tests: behaves like the Shrike-fi board in
FIDO2 mode (or any ES256 security key / passkey) as seen through a browser."""
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
import cbor      # noqa: E402
import p256      # noqa: E402
import webauthn as wa  # noqa: E402

SHRIKE_AAGUID = bytes.fromhex("5348524b4146492d33464131000000a1")   # "SHRKAFI-3FA1" + id


class SoftAuthenticator:
    def __init__(self, aaguid=SHRIKE_AAGUID, uv=False, fmt="packed", origin="http://localhost:9999"):
        self.aaguid, self.uv, self.fmt, self.origin = aaguid, uv, fmt, origin
        self.creds = {}          # cred_id -> [priv, counter]

    def _cdj(self, typ, challenge_b64u, origin=None):
        return json.dumps({"type": typ, "challenge": challenge_b64u,
                           "origin": origin or self.origin, "crossOrigin": False}).encode()

    def _flags(self, at=False, up=True):
        return (0x01 if up else 0) | (0x04 if self.uv else 0) | (0x40 if at else 0)

    def create(self, options, origin=None, rp_id=None, up=True):
        pk = options["publicKey"]
        rp = rp_id or pk["rp"]["id"]
        d = int.from_bytes(os.urandom(32), "big") % (p256.N - 1) + 1
        cred = os.urandom(32)
        self.creds[cred] = [d, 0]
        pub = p256.pub_from_priv(d)
        ad = (hashlib.sha256(rp.encode()).digest() + bytes([self._flags(at=True, up=up)]) + (0).to_bytes(4, "big")
              + self.aaguid + len(cred).to_bytes(2, "big") + cred + cbor.encode(wa.point_to_cose(pub)))
        cdj = self._cdj("webauthn.create", pk["challenge"], origin)
        if self.fmt == "packed":
            sig = p256.sign(d, hashlib.sha256(ad + hashlib.sha256(cdj).digest()).digest())
            att = {"fmt": "packed", "attStmt": {"alg": -7, "sig": wa.raw_to_der(sig)}, "authData": ad}
        else:
            att = {"fmt": "none", "attStmt": {}, "authData": ad}
        return {"id": wa.b64u(cred), "clientDataJSON": wa.b64u(cdj),
                "attestationObject": wa.b64u(cbor.encode(att)), "transports": ["usb"]}

    def get(self, options, origin=None, rp_id=None, counter_override=None):
        pk = options["publicKey"]
        ids = [wa.b64u_dec(c["id"]) for c in pk["allowCredentials"]]
        cred = next((c for c in ids if c in self.creds), None)
        if cred is None:
            raise LookupError("no matching credential on this authenticator")
        d, n = self.creds[cred]
        n = n + 1 if counter_override is None else counter_override
        self.creds[cred][1] = n
        ad = hashlib.sha256((rp_id or pk["rpId"]).encode()).digest() + bytes([self._flags()]) + n.to_bytes(4, "big")
        cdj = self._cdj("webauthn.get", pk["challenge"], origin)
        sig = p256.sign(d, hashlib.sha256(ad + hashlib.sha256(cdj).digest()).digest())
        return {"id": wa.b64u(cred), "clientDataJSON": wa.b64u(cdj), "authenticatorData": wa.b64u(ad),
                "signature": wa.b64u(wa.raw_to_der(sig))}
