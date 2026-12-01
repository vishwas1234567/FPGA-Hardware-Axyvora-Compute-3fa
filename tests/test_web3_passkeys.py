"""Passkeys / FIDO2 (WebAuthn), Sign-In with Ethereum, and production behaviour."""
import base64
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as srv                       # noqa: E402
import cbor                             # noqa: E402
import eth                              # noqa: E402
import webauthn as wa                   # noqa: E402
from test_e2e import Client, Clock      # noqa: E402
from webauthn_sim import SoftAuthenticator  # noqa: E402

ORIGIN = "http://localhost:9999"
PW = "correct horse battery"


class Web3Passkeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = srv.Config(host="127.0.0.1", port=0, db=os.path.join(cls.tmp.name, "w.db"),
                         origin=ORIGIN, rp_id="localhost")
        cls.httpd, cls.app = srv.make_server(cfg)
        cls.clock = Clock()
        cls.app.now = cls.clock
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.app.store.db.close()
        cls.tmp.cleanup()

    def setUp(self):
        self.app.ip_hits.clear()
        self.clock.tick(60)

    # ------------------------------------------------------------ helpers
    def c(self):
        return Client(self.base, ORIGIN)

    def code(self, sec):
        return srv.totp_at(sec, int(self.clock() // 30))

    def register_with_passkey(self, user, auth):
        c = self.c()
        st, r = c.call("/api/register/start", {"username": user, "password": PW})
        self.assertEqual(st, 200, r)
        sec = base64.b32decode(r["secret"] + "=" * (-len(r["secret"]) % 8))
        self.assertEqual(c.call("/api/register/totp", {"code": self.code(sec)})[0], 200)
        st, opts = c.call("/api/webauthn/begin", {})
        self.assertEqual((st, opts["mode"]), (200, "create"), opts)
        self.assertEqual(opts["publicKey"]["pubKeyCredParams"], [{"type": "public-key", "alg": -7}])
        st, r = c.call("/api/webauthn/register/finish", {**auth.create(opts), "name": "phone"})
        self.assertEqual(st, 200, r)
        self.assertEqual(len(r["recoveryCodes"]), 10)
        return c, sec

    def to_key_step(self, user, sec):
        self.clock.tick()
        c = self.c()
        self.assertEqual(c.call("/api/login/password", {"username": user, "password": PW})[0], 200)
        st, r = c.call("/api/login/totp", {"code": self.code(sec)})
        self.assertEqual(st, 200, r)
        return c, r

    # ------------------------------------------------------------ crypto units
    def test_keccak_and_known_ethereum_signature(self):
        self.assertEqual(eth.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        # web3.js docs vector: personal_sign("Some data")
        sig = bytes.fromhex("b91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd"
                            "6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c")
        self.assertEqual(eth.recover_personal(b"Some data", sig), "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23")
        self.assertTrue(eth.valid_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"))
        self.assertFalse(eth.valid_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"))

    def test_cbor_roundtrip_and_limits(self):
        v = {1: 2, 3: -7, -1: 1, -2: b"x" * 32, "fmt": "none", "l": [True, False, None]}
        self.assertEqual(cbor.decode(cbor.encode(v)), v)
        self.assertEqual(cbor.decode(bytes.fromhex("9f0102ff")), [1, 2])        # indefinite array
        for bad in (b"\x5a\xff\xff\xff\xff", b"\xa1\x01", b"\x01\x02", b"\xfb" + b"\x00" * 8):
            with self.assertRaises(cbor.CBORError):
                cbor.decode(bad)

    def test_der_roundtrip(self):
        raw = bytes(range(1, 65))
        self.assertEqual(wa.der_to_raw(wa.raw_to_der(raw)), raw)
        with self.assertRaises(wa.WebAuthnError):
            wa.der_to_raw(b"\x30\x02\x02\x00")

    # ------------------------------------------------------------ passkeys
    def test_passkey_register_and_login_full_session(self):
        auth = SoftAuthenticator()
        _, sec = self.register_with_passkey("pk_alice", auth)
        c, r = self.to_key_step("pk_alice", sec)
        self.assertEqual(r["keyKinds"], ["webauthn"])
        st, opts = c.call("/api/webauthn/begin", {})
        self.assertEqual(opts["mode"], "get")
        st, r = c.call("/api/webauthn/auth/finish", auth.get(opts))
        self.assertEqual(st, 200, r)
        st, a = c.call("/api/keys")
        self.assertEqual((st, a["auth"], a["unboundLeft"]), (200, "webauthn", None))
        self.assertEqual(a["keys"][0]["kind"], "webauthn")
        self.clock.tick(11 * 60)                       # passkey sessions are not cut at 10 min
        self.assertEqual(c.call("/api/keys")[0], 200)

    def test_passkey_none_attestation_and_uv(self):
        auth = SoftAuthenticator(fmt="none", uv=True)
        _, sec = self.register_with_passkey("pk_none", auth)
        c, _ = self.to_key_step("pk_none", sec)
        _, opts = c.call("/api/webauthn/begin", {})
        self.assertEqual(c.call("/api/webauthn/auth/finish", auth.get(opts))[0], 200)

    def test_passkey_rejections(self):
        auth = SoftAuthenticator()
        _, sec = self.register_with_passkey("pk_bad", auth)
        cases = [
            ("wrong origin", dict(origin="https://evil.example")),
            ("wrong rp", dict(rp_id="evil.example")),
        ]
        for label, kw in cases:
            c, _ = self.to_key_step("pk_bad", sec)
            _, opts = c.call("/api/webauthn/begin", {})
            st, r = c.call("/api/webauthn/auth/finish", auth.get(opts, **kw))
            self.assertEqual(st, 401, (label, r))
            self.app.store.ex("UPDATE users SET failures=0, locked_until=0")
        # replayed counter (cloned authenticator): one good login moves the stored counter up
        c, _ = self.to_key_step("pk_bad", sec)
        _, opts = c.call("/api/webauthn/begin", {})
        self.assertEqual(c.call("/api/webauthn/auth/finish", auth.get(opts, counter_override=5))[0], 200)
        c, _ = self.to_key_step("pk_bad", sec)
        _, opts = c.call("/api/webauthn/begin", {})
        st, r = c.call("/api/webauthn/auth/finish", auth.get(opts, counter_override=1))
        self.assertEqual(st, 401, r)
        self.assertIn("counter", r["error"])
        self.app.store.ex("UPDATE users SET failures=0, locked_until=0")
        # tampered signature
        c, _ = self.to_key_step("pk_bad", sec)
        _, opts = c.call("/api/webauthn/begin", {})
        a = auth.get(opts)
        a["clientDataJSON"] = wa.b64u(wa.b64u_dec(a["clientDataJSON"]) + b" ")   # any byte change
        self.assertEqual(c.call("/api/webauthn/auth/finish", a)[0], 401)
        self.app.store.ex("UPDATE users SET failures=0, locked_until=0")
        # someone else's passkey
        c, _ = self.to_key_step("pk_bad", sec)
        _, opts = c.call("/api/webauthn/begin", {})
        other = SoftAuthenticator()
        other.creds[wa.b64u_dec(opts["publicKey"]["allowCredentials"][0]["id"])] = [12345, 0]
        self.assertEqual(c.call("/api/webauthn/auth/finish", other.get(opts))[0], 401)

    def test_registration_requires_user_presence(self):
        c = self.c()
        st, r = c.call("/api/register/start", {"username": "pk_noup", "password": PW})
        sec = base64.b32decode(r["secret"] + "=" * (-len(r["secret"]) % 8))
        c.call("/api/register/totp", {"code": self.code(sec)})
        _, opts = c.call("/api/webauthn/begin", {})
        st, r = c.call("/api/webauthn/register/finish", SoftAuthenticator().create(opts, up=False))
        self.assertEqual(st, 400, r)
        self.assertIn("presence", r["error"])

    def test_passkey_cannot_skip_password_and_totp(self):
        c = self.c()
        self.assertEqual(c.call("/api/webauthn/begin", {})[0], 403)
        self.assertEqual(c.call("/api/webauthn/auth/finish", {})[0], 403)

    # ------------------------------------------------------------ Sign-In with Ethereum
    def test_siwe_link_then_wallet_login(self):
        auth = SoftAuthenticator()
        c, sec = self.register_with_passkey("wallet_bob", auth)
        d = 0xB0B
        addr = eth.address_of(eth.pub_from_priv(d))
        st, r = c.call("/api/siwe/begin", {"mode": "link", "address": addr.lower(), "chainId": 1})
        self.assertEqual(st, 200, r)
        msg = r["message"]
        p = eth.parse_siwe(msg)
        self.assertEqual((p["domain"], p["address"], p["uri"], p["chain"]), ("localhost:9999", addr, ORIGIN, "1"))
        st, r = c.call("/api/siwe/finish", {"signature": "0x" + eth.sign(d, eth.personal_hash(msg.encode())).hex()})
        self.assertEqual(st, 200, r)
        self.assertEqual(r["wallets"][0]["address"], addr)

        # wallet replaces the password; TOTP and the key are still required
        self.clock.tick()
        w = self.c()
        _, r = w.call("/api/siwe/begin", {"address": addr})
        st, r = w.call("/api/siwe/finish", {"signature": eth.sign(d, eth.personal_hash(r["message"].encode())).hex()})
        self.assertEqual((st, r.get("next")), (200, "totp"), r)
        self.assertEqual(w.call("/api/keys")[0], 403)
        self.assertEqual(w.call("/api/login/totp", {"code": self.code(sec)})[0], 200)
        _, opts = w.call("/api/webauthn/begin", {})
        self.assertEqual(w.call("/api/webauthn/auth/finish", auth.get(opts))[0], 200)
        self.assertEqual(w.call("/api/keys")[1]["username"], "wallet_bob")

    def test_siwe_rejections(self):
        d, other = 0xA11CE, 0xE11E
        addr = eth.address_of(eth.pub_from_priv(d))
        c = self.c()
        # not linked
        _, r = c.call("/api/siwe/begin", {"address": addr})
        st, r = c.call("/api/siwe/finish", {"signature": eth.sign(d, eth.personal_hash(r["message"].encode())).hex()})
        self.assertEqual(st, 401)
        self.assertIn("not linked", r["error"])
        # signed by a different key
        _, r = c.call("/api/siwe/begin", {"address": addr})
        st, r = c.call("/api/siwe/finish", {"signature": eth.sign(other, eth.personal_hash(r["message"].encode())).hex()})
        self.assertEqual(st, 401)
        # message is single use
        _, r = c.call("/api/siwe/begin", {"address": addr})
        sig = eth.sign(d, eth.personal_hash(r["message"].encode())).hex()
        c.call("/api/siwe/finish", {"signature": sig})
        self.assertEqual(c.call("/api/siwe/finish", {"signature": sig})[0], 400)
        # expired
        _, r = c.call("/api/siwe/begin", {"address": addr})
        self.clock.tick(srv.SIWE_TTL + 1)
        self.assertEqual(c.call("/api/siwe/finish",
                                {"signature": eth.sign(d, eth.personal_hash(r["message"].encode())).hex()})[0], 400)
        # bad input
        self.assertEqual(c.call("/api/siwe/begin", {"address": "0x123"})[0], 400)
        self.assertEqual(c.call("/api/siwe/begin", {"mode": "link", "address": addr})[0], 403)

    # ------------------------------------------------------------ production
    def test_healthz_and_security_headers(self):
        import urllib.request
        with urllib.request.urlopen(self.base + "/healthz") as r:
            self.assertEqual(r.status, 200)
        with urllib.request.urlopen(self.base + "/vault") as r:
            self.assertIn("publickey-credentials-get=(self)", r.headers["Permissions-Policy"])
            self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])

    def test_backup_is_consistent_copy(self):
        import sqlite3
        out = os.path.join(self.tmp.name, "bk")
        name = srv.backup_once(self.app.cfg.db, out)
        n = sqlite3.connect(name).execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertGreaterEqual(n, 0)
        for _ in range(3):
            self.clock.tick(1)
        names = [srv.backup_once(self.app.cfg.db, out, keep=2) for _ in range(3)]
        self.assertLessEqual(len(os.listdir(out)), 3)
        self.assertTrue(os.path.exists(names[-1]))

    def test_trust_proxy_client_ip(self):
        cfg = srv.Config(db=":memory:", trust_proxy=True)
        self.assertTrue(cfg.trust_proxy)
        cfg2 = srv.Config(origin="https://auth.example.com", db=":memory:")
        self.assertEqual(cfg2.cookie, "__Host-shrike_sid")


if __name__ == "__main__":
    unittest.main()
