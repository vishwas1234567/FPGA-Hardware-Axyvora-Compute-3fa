"""End-to-end tests: real HTTP server + simulated Shrike-fi security keys.

    python3 -m unittest discover -s tests -v
"""
import http.cookiejar
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import app as srv            # noqa: E402
import sk_protocol as skp    # noqa: E402
from device_sim import SimDevice  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def tick(self, s=31):
        self.t += s


class Client:
    def __init__(self, base, origin):
        self.base, self.origin = base, origin
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, path, body=None, method=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method or ("POST" if data else "GET"))
        if data is not None:
            req.add_header("Content-Type", "application/json")
            req.add_header("X-Shrike", "1")
            req.add_header("Origin", self.origin)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with self.op.open(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())


class E2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = srv.Config(host="127.0.0.1", port=0, db=os.path.join(cls.tmp.name, "t.db"),
                         origin="http://localhost:9999", rp_id="localhost")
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
    def client(self):
        return Client(self.base, "http://localhost:9999")

    def totp(self, secret_b32):
        import base64
        sec = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
        return srv.totp_at(sec, int(self.clock() // 30)), sec

    def dev_register(self, c, dev, name="key"):
        st, ch = c.call("/api/key/begin", {})
        self.assertEqual(st, 200, ch)
        line = dev.register(ch["rpIdHash"], ch["clientDataHash"])
        r = skp.parse_line(line)
        self.assertEqual(r["code"], ch["matchCode"])        # code matching
        return c.call("/api/key/register/finish", {**{k: r[k] for k in
                      ("cred", "pub", "attpub", "attsig", "sig", "code")}, "name": name})

    def register(self, username, dev, password="correct horse battery"):
        c = self.client()
        st, r = c.call("/api/register/start", {"username": username, "password": password})
        self.assertEqual(st, 200, r)
        code, sec = self.totp(r["secret"])
        st, r2 = c.call("/api/register/totp", {"code": code})
        self.assertEqual(st, 200, r2)
        st, r3 = self.dev_register(c, dev, "primary")
        self.assertEqual(st, 200, r3)
        self.assertEqual(len(r3["recoveryCodes"]), 10)
        return c, sec, r3

    def login_to_key(self, username, sec, password="correct horse battery"):
        self.clock.tick()
        c = self.client()
        st, r = c.call("/api/login/password", {"username": username, "password": password})
        self.assertEqual(st, 200, r)
        st, r = c.call("/api/login/totp", {"code": srv.totp_at(sec, int(self.clock() // 30))})
        self.assertEqual(st, 200, r)
        st, ch = c.call("/api/key/begin", {})
        self.assertEqual(st, 200, ch)
        return c, ch

    def key_auth(self, c, ch, dev, cred=None):
        cred = cred or ch["allow"][0]["credId"]
        line = dev.auth(ch["rpIdHash"], ch["clientDataHash"], cred)
        r = skp.parse_line(line)
        if r["status"] != "OK":
            return None, r
        return c.call("/api/key/auth/finish", {"cred": r["cred"], "counter": int(r["counter"]),
                                               "sig": r["sig"], "code": r["code"],
                                               "bootpub": r["bootpub"]})

    def ping(self, c, dev):
        st, b = c.call("/api/presence/begin", {})
        if st != 200:
            return st, b
        r = skp.parse_line(dev.ping(b["rpIdHash"], b["nonce"]))
        return c.call("/api/presence/finish", {"sig": r["sig"]})

    # ------------------------------------------------------------ tests
    def test_full_register_and_login(self):
        dev = SimDevice()
        _, sec, _ = self.register("alice", dev)
        c, ch = self.login_to_key("alice", sec)
        self.assertEqual(len(ch["allow"]), 1)
        st, r = self.key_auth(c, ch, dev)
        self.assertEqual(st, 200, r)
        st, r = c.call("/api/keys")
        self.assertEqual(st, 200)
        self.assertEqual(r["keys"][0]["counter"], 1)
        self.assertEqual(r["recoveryLeft"], 10)

    def test_factors_cannot_be_skipped(self):
        dev = SimDevice()
        self.register("bob", dev)
        c = self.client()
        st, _ = c.call("/api/login/totp", {"code": "123456"})
        self.assertEqual(st, 403)
        st, _ = c.call("/api/key/begin", {})
        self.assertEqual(st, 403)
        st, _ = c.call("/api/keys")
        self.assertEqual(st, 403)

    def test_wrong_password_and_lockout(self):
        dev = SimDevice()
        _, sec, _ = self.register("carol", dev)
        c = self.client()
        for _ in range(5):
            st, _ = c.call("/api/login/password", {"username": "carol", "password": "wrong password!"})
            self.assertEqual(st, 401)
        st, r = c.call("/api/login/password", {"username": "carol", "password": "correct horse battery"})
        self.assertEqual(st, 429, r)
        self.clock.tick(120)
        self.login_to_key("carol", sec)        # unlocks after the lock-out window

    def test_totp_wrong_and_replay(self):
        dev = SimDevice()
        _, sec, _ = self.register("dave", dev)
        self.clock.tick()
        c = self.client()
        c.call("/api/login/password", {"username": "dave", "password": "correct horse battery"})
        st, _ = c.call("/api/login/totp", {"code": "000000" if srv.totp_at(sec, int(self.clock() // 30)) != "000000" else "111111"})
        self.assertEqual(st, 401)
        code = srv.totp_at(sec, int(self.clock() // 30))
        st, _ = c.call("/api/login/totp", {"code": code})
        self.assertEqual(st, 200)
        c2 = self.client()                       # same code again = replay
        c2.call("/api/login/password", {"username": "dave", "password": "correct horse battery"})
        st, _ = c2.call("/api/login/totp", {"code": code})
        self.assertEqual(st, 401)

    def test_other_device_key_rejected(self):
        mine, other = SimDevice(), SimDevice()
        _, sec, _ = self.register("erin", mine)
        c, ch = self.login_to_key("erin", sec)
        # the attacker's board cannot use erin's credential: MAC check on device
        _, r = self.key_auth(c, ch, other)
        self.assertEqual(r["reason"], "unknown-credential")
        # a credential the attacker registered elsewhere is not on erin's account
        c3 = self.client()
        st, r = c3.call("/api/register/start", {"username": "mallory", "password": "mallory password 1"})
        code, _ = self.totp(r["secret"])
        c3.call("/api/register/totp", {"code": code})
        st, r = self.dev_register(c3, other)
        mal_cred = r["keys"][0]["credId"]
        st, r = self.key_auth(c, ch, other, cred=mal_cred)
        self.assertEqual(st, 401)
        self.assertIn("not registered", r["error"])

    def test_tampered_signature_and_code(self):
        dev = SimDevice()
        _, sec, _ = self.register("frank", dev)
        c, ch = self.login_to_key("frank", sec)
        r = skp.parse_line(dev.auth(ch["rpIdHash"], ch["clientDataHash"], ch["allow"][0]["credId"]))
        bad = r["sig"][:-2] + ("00" if r["sig"][-2:] != "00" else "01")
        st, out = c.call("/api/key/auth/finish", {"cred": r["cred"], "counter": int(r["counter"]),
                                                  "sig": bad, "code": r["code"], "bootpub": r["bootpub"]})
        self.assertEqual(st, 401, out)
        # challenge was consumed: replaying the genuine response fails too
        st, out = c.call("/api/key/auth/finish", {"cred": r["cred"], "counter": int(r["counter"]),
                                                  "sig": r["sig"], "code": r["code"],
                                                  "bootpub": r["bootpub"]})
        self.assertEqual(st, 400, out)
        # signature for a different challenge (wrong code) is rejected
        st, ch = c.call("/api/key/begin", {})
        r = skp.parse_line(dev.auth(ch["rpIdHash"], "11" * 32, ch["allow"][0]["credId"]))
        st, out = c.call("/api/key/auth/finish", {"cred": r["cred"], "counter": int(r["counter"]),
                                                  "sig": r["sig"], "code": r["code"],
                                                  "bootpub": r["bootpub"]})
        self.assertEqual(st, 401)
        self.assertIn("match code", out["error"])

    def test_cloned_key_counter_regression(self):
        dev = SimDevice()
        _, sec, _ = self.register("grace", dev)
        clone = SimDevice(master=dev.master)     # attacker copied the secret
        c, ch = self.login_to_key("grace", sec)
        self.assertEqual(self.key_auth(c, ch, dev)[0], 200)
        self.assertEqual(self.key_auth(*self.login_to_key("grace", sec), dev)[0], 200)
        c, ch = self.login_to_key("grace", sec)
        st, r = self.key_auth(c, ch, clone)      # clone's counter is 1 <= 2
        self.assertEqual(st, 401)
        self.assertIn("cloned", r["error"])

    def test_multiple_keys_add_login_remove(self):
        d1, d2 = SimDevice(), SimDevice()
        c, sec, _ = self.register("heidi", d1)
        st, r = self.dev_register(c, d2, "backup board")
        self.assertEqual(st, 200, r)
        self.assertEqual(len(r["keys"]), 2)
        st, r = self.dev_register(c, d1, "second on same board")
        self.assertIn("note", r)                 # warned: same board is not a backup
        c2, ch = self.login_to_key("heidi", sec)
        self.assertEqual(len(ch["allow"]), 3)
        st, _ = self.key_auth(c2, ch, d2, cred=ch["allow"][1]["credId"])
        self.assertEqual(st, 200)
        keys = c2.call("/api/keys")[1]["keys"]
        for k in keys[1:]:
            self.assertEqual(c2.call("/api/keys/delete", {"id": k["id"]})[0], 200)
        st, r = c2.call("/api/keys/delete", {"id": keys[0]["id"]})
        self.assertEqual(st, 400)                # last key cannot be removed

    def test_recovery_code_single_use(self):
        dev = SimDevice()
        _, sec, reg = self.register("ivan", dev)
        rc = reg["recoveryCodes"][0]
        c, _ = self.login_to_key("ivan", sec)
        st, r = c.call("/api/login/recovery", {"code": rc.upper()})
        self.assertEqual(st, 200, r)
        self.assertEqual(r["recoveryLeft"], 9)
        c, _ = self.login_to_key("ivan", sec)
        st, _ = c.call("/api/login/recovery", {"code": rc})
        self.assertEqual(st, 401)

    def test_csrf_and_origin(self):
        c = self.client()
        st, _ = c.call("/api/login/password", {"username": "x", "password": "y"},
                       headers={"Origin": "https://evil.example"})
        self.assertIn(st, (403,))
        req = urllib.request.Request(self.base + "/api/logout", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        self.assertEqual(e.exception.code, 403)

    def test_allowed_devices_policy(self):
        dev, stranger = SimDevice(), SimDevice()
        self.app.cfg.allowed_devices = {skp.device_id(dev.att_pub)}
        try:
            c = self.client()
            st, r = c.call("/api/register/start", {"username": "judy", "password": "judy password 1"})
            code, _ = self.totp(r["secret"])
            c.call("/api/register/totp", {"code": code})
            st, r = self.dev_register(c, stranger)
            self.assertEqual(st, 403, r)
            st, r = self.dev_register(c, dev)
            self.assertEqual(st, 200, r)
        finally:
            self.app.cfg.allowed_devices = set()

    def test_challenge_expiry(self):
        dev = SimDevice()
        _, sec, _ = self.register("kim", dev)
        c, ch = self.login_to_key("kim", sec)
        self.clock.tick(srv.CHALLENGE_TTL + 1)
        st, _ = self.key_auth(c, ch, dev)
        self.assertEqual(st, 400)

    def test_device_rejects_wrong_site(self):
        dev = SimDevice()
        reg = skp.parse_line(dev.register(skp.rp_id_hash("localhost").hex(), "22" * 32))
        r = skp.parse_line(dev.auth(skp.rp_id_hash("evil.example").hex(), "33" * 32, reg["cred"]))
        self.assertEqual(r["reason"], "unknown-credential")

    # ------------------------------------------------ per-power-on boot keys
    def test_boot_key_is_random_per_power_on_and_per_app(self):
        dev = SimDevice()
        rp_a, rp_b = skp.rp_id_hash("bank.example"), skp.rp_id_hash("mail.example")
        a1, b1 = dev.boot_pub(rp_a), dev.boot_pub(rp_b)
        self.assertNotEqual(a1, b1)                 # different key per application
        self.assertEqual(a1, dev.boot_pub(rp_a))    # stable within one power-on
        dev.reboot()
        self.assertNotEqual(a1, dev.boot_pub(rp_a))  # new random key after power-on

    def test_presence_keeps_session_alive(self):
        dev = SimDevice()
        _, sec, _ = self.register("liam", dev)
        c, ch = self.login_to_key("liam", sec)
        st, r = self.key_auth(c, ch, dev)
        self.assertEqual(st, 200, r)
        self.assertEqual(r["bootId"], skp.boot_id(dev.boot_pub(bytes.fromhex(ch["rpIdHash"]))))
        for _ in range(5):                          # 5 x 50 s > PRESENCE_TTL, kept alive by pings
            self.clock.tick(50)
            st, r = self.ping(c, dev)
            self.assertEqual(st, 200, r)
        st, r = c.call("/api/keys")
        self.assertEqual(st, 200, r)
        self.assertEqual(r["bootId"], skp.boot_id(dev.boot_pub(bytes.fromhex(ch["rpIdHash"]))))

    def test_reboot_ends_session(self):
        dev = SimDevice()
        _, sec, _ = self.register("mia", dev)
        c, ch = self.login_to_key("mia", sec)
        self.assertEqual(self.key_auth(c, ch, dev)[0], 200)
        dev.reboot()                                # power cycle -> new random boot key
        st, r = self.ping(c, dev)
        self.assertEqual(st, 401, r)
        self.assertIn("boot key changed", r["error"])
        self.assertEqual(c.call("/api/keys")[0], 403)   # session is gone
        c2, ch2 = self.login_to_key("mia", sec)     # a fresh login binds the new boot key
        self.assertEqual(self.key_auth(c2, ch2, dev)[0], 200)
        self.assertEqual(self.ping(c2, dev)[0], 200)

    def test_unplugged_board_times_out(self):
        dev = SimDevice()
        _, sec, _ = self.register("noah", dev)
        c, ch = self.login_to_key("noah", sec)
        self.assertEqual(self.key_auth(c, ch, dev)[0], 200)
        self.clock.tick(srv.PRESENCE_TTL + 1)       # no pings: board unplugged
        st, r = c.call("/api/keys")
        self.assertEqual(st, 401, r)
        self.assertIn("unplugged", r["error"])

    def test_other_board_cannot_answer_presence(self):
        dev, other = SimDevice(), SimDevice()
        _, sec, _ = self.register("olga", dev)
        c, ch = self.login_to_key("olga", sec)
        self.assertEqual(self.key_auth(c, ch, dev)[0], 200)
        st, _ = self.ping(c, other)
        self.assertEqual(st, 401)

    def test_substituted_boot_key_rejected(self):
        dev, attacker = SimDevice(), SimDevice()
        _, sec, _ = self.register("pete", dev)
        c, ch = self.login_to_key("pete", sec)
        r = skp.parse_line(dev.auth(ch["rpIdHash"], ch["clientDataHash"], ch["allow"][0]["credId"]))
        evil = attacker.boot_pub(bytes.fromhex(ch["rpIdHash"]))
        st, out = c.call("/api/key/auth/finish", {"cred": r["cred"], "counter": int(r["counter"]),
                                                  "sig": r["sig"], "code": r["code"],
                                                  "bootpub": evil.hex()})
        self.assertEqual(st, 401, out)              # credential signature covers the boot key

    def test_unbound_session_is_short(self):
        dev = SimDevice()
        c, _, _ = self.register("quinn", dev)       # registration session: no boot key yet
        self.assertEqual(c.call("/api/keys")[0], 200)
        self.clock.tick(srv.FRESH_TTL + 1)
        st, r = c.call("/api/keys")
        self.assertEqual(st, 401, r)


    # ------------------------------------------------- multiple connectivity
    def test_many_users_and_boards_at_once(self):
        """Several people sign in with their own boards at the same time; each
        stays bound to its own board, and keys never cross over."""
        users = []
        for i in range(4):
            dev = SimDevice()
            _, sec, _ = self.register(f"multi{i}", dev)
            users.append((f"multi{i}", sec, dev))
        self.clock.tick()
        self.app.ip_hits.clear()
        errors, clients = [], {}

        def one(name, sec, dev):
            try:
                c = self.client()
                st, r = c.call("/api/login/password", {"username": name, "password": "correct horse battery"})
                assert st == 200, r
                st, r = c.call("/api/login/totp", {"code": srv.totp_at(sec, int(self.clock() // 30))})
                assert st == 200, r
                st, ch = c.call("/api/key/begin", {})
                assert st == 200, ch
                st, r = self.key_auth(c, ch, dev)
                assert st == 200, r
                for _ in range(3):
                    st, r = self.ping(c, dev)
                    assert st == 200, r
                clients[name] = c
            except Exception as e:  # noqa: BLE001
                errors.append(f"{name}: {e}")

        threads = [threading.Thread(target=one, args=u) for u in users]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        for name, c in clients.items():
            st, a = c.call("/api/keys")
            self.assertEqual((st, a.get("username")), (200, name), a)
        # another user's board answering my presence check ends my session, nobody else's
        st, r = self.ping(clients["multi0"], users[1][2])
        self.assertNotEqual(st, 200, r)
        self.assertEqual(clients["multi0"].call("/api/keys")[0], 403)
        self.assertEqual(clients["multi1"].call("/api/keys")[0], 200)

    def test_localhost_and_127_origins_both_work(self):
        c = Client(self.base, "http://127.0.0.1:9999")
        st, r = c.call("/api/login/password", {"username": "nobody-here", "password": "x" * 12})
        self.assertNotEqual(r.get("error"), "bad origin")
        c = Client(self.base, "http://evil.example")
        st, r = c.call("/api/login/password", {"username": "nobody-here", "password": "x" * 12})
        self.assertEqual((st, r.get("error")), (403, "bad origin"))


    def test_commands_fit_firmware_line_buffer(self):
        """Regression: 'sk auth' is 202 chars and overflowed the old 200-byte buffer."""
        dev = SimDevice()
        rp, cdh = skp.rp_id_hash("localhost").hex(), os.urandom(32).hex()
        reg = skp.parse_line(dev.command(f"sk register {rp} {cdh}"))
        line = f"sk auth {rp} {cdh} {reg['cred']}"
        self.assertGreater(len(line), 199)
        self.assertEqual(skp.parse_line(dev.command(line))["status"], "OK")
        # the longest Sign-In with Ethereum message the server can produce, hex-encoded
        import eth
        msg = eth.siwe_message("a" * 253, "0x" + "a" * 40, "https://" + "a" * 253, 2 ** 53 - 1,
                               "f" * 24, "2026-12-01T00:00:00Z", "2026-12-01T00:05:00Z",
                               "x" * 120).encode()
        self.assertLessEqual(len("eth sign " + msg.hex()), skp.LINE_MAX)
        self.assertEqual(dev.command("x" * (skp.LINE_MAX + 1)), "SK ERR line-too-long")


if __name__ == "__main__":
    unittest.main()
