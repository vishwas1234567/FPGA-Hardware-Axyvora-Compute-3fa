"""The firmware's FIDO2 core (ctap_core.cpp) and keccak.c, compiled for this Mac
and driven over simulated HID reports. Every response is checked with the
server's own WebAuthn verifier, so board and server agree byte for byte.
Skipped where clang / Apple's Security framework are not available."""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "server"))
import cbor             # noqa: E402
import eth              # noqa: E402
import webauthn as wa   # noqa: E402

FW = os.path.join(ROOT, "firmware", "ShrikeFi_3FA_Wallet")
ORIGIN, RP = "https://auth.example.com", "auth.example.com"


@unittest.skipUnless(platform.system() == "Darwin" and shutil.which("clang++"), "needs clang on macOS")
class FidoCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        exe = os.path.join(cls.tmp.name, "ctap_host")
        cmds = [
            ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-c", os.path.join(FW, "keccak.c"),
             "-o", os.path.join(cls.tmp.name, "k.o")],
            ["clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-c",
             os.path.join(FW, "ctap_core.cpp"), "-o", os.path.join(cls.tmp.name, "c.o")],
            ["clang++", "-std=c++17", "-Wno-unused-parameter", os.path.join(ROOT, "tests", "native", "ctap_host.cpp"),
             os.path.join(cls.tmp.name, "c.o"), os.path.join(cls.tmp.name, "k.o"),
             "-framework", "Security", "-framework", "CoreFoundation", "-o", exe],
        ]
        for c in cmds:
            r = subprocess.run(c, capture_output=True, text=True)
            if r.returncode:
                raise AssertionError(f"build failed: {' '.join(c)}\n{r.stderr}")
        cls.proc = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.proc.stdin.close()
        cls.proc.wait(5)
        cls.tmp.cleanup()

    # ------------------------------------------------------------ helpers
    def cmd(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        out = []
        while True:
            ln = self.proc.stdout.readline().strip()
            if ln == "end":
                return out
            out.append(ln)

    def msg(self, cid, cmd, payload: bytes):
        out = self.cmd(f"msg {cid:08x} {cmd:02x} {payload.hex()}")
        resps = [ln.split() for ln in out if ln.startswith("resp")]
        keep = int(next(ln.split()[1] for ln in out if ln.startswith("keepalives")))
        return [(int(r[1], 16), int(r[2], 16), bytes.fromhex(r[3]) if len(r) > 3 else b"") for r in resps], keep

    def channel(self):
        (resp,), _ = self.msg(0xFFFFFFFF, 0x86, b"12345678")
        self.assertEqual(resp[2][:8], b"12345678")
        return int.from_bytes(resp[2][8:12], "big")

    def cbor_req(self, cid, command, params=None):
        body = bytes([command]) + (cbor.encode(params) if params is not None else b"")
        resps, keep = self.msg(cid, 0x90, body)
        self.assertEqual(len(resps), 1, resps)
        _, cmd, data = resps[0]
        self.assertEqual(cmd, 0x90)
        return data[0], (cbor.decode(data[1:]) if len(data) > 1 else None), keep

    def make_cred(self, cid, rp=RP, challenge=b"c" * 32, extra=None):
        cdj = json.dumps({"type": "webauthn.create", "challenge": wa.b64u(challenge),
                          "origin": ORIGIN, "crossOrigin": False}).encode()
        params = {1: hashlib.sha256(cdj).digest(), 2: {"id": rp, "name": "ShrikeFi"},
                  3: {"id": b"\x01" * 16, "name": "alice"},
                  4: [{"alg": -7, "type": "public-key"}]}
        params.update(extra or {})
        st, out, keep = self.cbor_req(cid, 0x01, params)
        return st, out, cdj, keep

    def get_assert(self, cid, cred_ids, rp=RP, challenge=b"g" * 32, extra=None):
        cdj = json.dumps({"type": "webauthn.get", "challenge": wa.b64u(challenge),
                          "origin": ORIGIN, "crossOrigin": False}).encode()
        params = {1: rp, 2: hashlib.sha256(cdj).digest(),
                  3: [{"id": c, "type": "public-key"} for c in cred_ids]}
        params.update(extra or {})
        st, out, keep = self.cbor_req(cid, 0x02, params)
        return st, out, cdj, keep

    def register(self, cid):
        self.cmd("up approve")
        st, out, cdj, _ = self.make_cred(cid)
        self.assertEqual(st, 0)
        att = cbor.encode({"fmt": out[1], "attStmt": out[3], "authData": out[2]})
        reg = wa.verify_registration(RP, {ORIGIN}, b"c" * 32, cdj, att)
        return reg

    # ------------------------------------------------------------ tests
    def test_keccak_c_matches_python(self):
        for data in (b"", b"abc", b"x" * 135, b"y" * 136, b"z" * 137, os.urandom(1000)):
            self.assertEqual(self.cmd(f"keccak {data.hex()}")[0], eth.keccak256(data).hex())

    def test_get_info(self):
        cid = self.channel()
        st, info, _ = self.cbor_req(cid, 0x04)
        self.assertEqual(st, 0)
        self.assertEqual(info[1], ["FIDO_2_0"])
        self.assertEqual(len(info[3]), 16)
        self.assertEqual(info[4], {"rk": False, "up": True, "plat": False})
        self.assertEqual(info[10], [{"alg": -7, "type": "public-key"}])

    def test_register_then_sign_in_verified_by_server_code(self):
        cid = self.channel()
        reg = self.register(cid)
        self.assertEqual(reg["fmt"], "packed")          # self-attestation was verified
        self.assertEqual(len(reg["credId"]), 32)
        count = reg["signCount"]
        for i in range(3):
            st, out, cdj, keep = self.get_assert(cid, [os.urandom(32), reg["credId"]], challenge=bytes([i]) * 32)
            self.assertEqual(st, 0)
            self.assertGreater(keep, 0, "keepalives while waiting for the button")
            self.assertEqual(out[1], {"id": reg["credId"], "type": "public-key"})
            r = wa.verify_assertion(RP, {ORIGIN}, bytes([i]) * 32, reg["publicKey"], count, cdj, out[2], out[3])
            self.assertGreater(r["signCount"], count)
            count = r["signCount"]

    def test_credential_is_bound_to_site(self):
        cid = self.channel()
        reg = self.register(cid)
        st, _, _, _ = self.get_assert(cid, [reg["credId"]], rp="evil.example.com")
        self.assertEqual(st, 0x2E)                        # NO_CREDENTIALS: the MAC binds rpId
        st, _, _, _ = self.get_assert(cid, [b"\x00" * 32])
        self.assertEqual(st, 0x2E)

    def test_exclude_list_and_options(self):
        cid = self.channel()
        reg = self.register(cid)
        st, _, _, _ = self.make_cred(cid, extra={5: [{"id": reg["credId"], "type": "public-key"}]})
        self.assertEqual(st, 0x19)                        # CREDENTIAL_EXCLUDED
        self.assertEqual(self.make_cred(cid, extra={7: {"rk": True}})[0], 0x2B)
        self.assertEqual(self.make_cred(cid, extra={4: [{"alg": -257, "type": "public-key"}]})[0], 0x26)
        self.assertEqual(self.make_cred(cid, extra={8: b""})[0], 0x35)        # touch-to-select probe
        self.assertEqual(self.cbor_req(cid, 0x01, {1: b"x" * 32})[0], 0x14)

    def test_user_presence_cancel_and_timeout(self):
        cid = self.channel()
        reg = self.register(cid)
        self.cmd("up cancel")
        self.assertEqual(self.get_assert(cid, [reg["credId"]])[0], 0x2D)  # KEEPALIVE_CANCEL
        self.cmd("up timeout")
        self.assertEqual(self.get_assert(cid, [reg["credId"]])[0], 0x2F)
        self.cmd("up approve")
        st, out, _, _ = self.get_assert(cid, [reg["credId"]], extra={5: {"up": False}})
        self.assertEqual(st, 0)
        self.assertEqual(out[2][32] & 1, 0)               # silent assertion: no UP flag

    def test_ctaphid_framing(self):
        cid = self.channel()
        big = os.urandom(1000)                            # 1 init + 17 continuation reports
        (resp,), _ = self.msg(cid, 0x81, big)
        self.assertEqual(resp[2], big)
        (err,), _ = self.msg(cid, 0x83, b"\x00")          # U2F MSG not supported
        self.assertEqual((err[1], err[2]), (0xBF, b"\x01"))
        (err,), _ = self.msg(0xFFFFFFFF, 0x90, b"\x04")    # CBOR on the broadcast channel
        self.assertEqual(err[2], b"\x0b")
        # wrong continuation sequence
        first = cid.to_bytes(4, "big") + bytes([0x81, 0, 100]) + b"a" * 57
        self.cmd(f"raw {first.hex()}")
        out = self.cmd(f"raw {(cid.to_bytes(4, 'big') + bytes([5]) + b'b' * 59).hex()}")
        self.assertIn("bf 04", " ".join(out))             # ERR_INVALID_SEQ
        # message timeout
        self.cmd(f"raw {first.hex()}")
        out = self.cmd("tick 1000")
        self.assertIn("bf 05", " ".join(out))             # ERR_MSG_TIMEOUT


if __name__ == "__main__":
    unittest.main()
