"""Software model of the Shrike-fi security key, for testing without hardware.

It mirrors the firmware's `sk` commands byte for byte: the same derivations,
messages and output lines (see server/sk_protocol.py). The button press is
simulated by `approve=True`.

    python3 tools/device_sim.py      # prints a sample register/auth exchange
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
import eth                       # noqa: E402
import p256                      # noqa: E402
import sk_protocol as skp        # noqa: E402


class SimDevice:
    FW = "2.3-sim"

    def __init__(self, master: bytes | None = None):
        self.master = master or os.urandom(32)
        self.counter = 0
        self.unlocked = True          # PIN + button already done on the FPGA
        self.wallet_d = int.from_bytes(hashlib.sha256(b"wallet" + self.master).digest(), "big") % (eth.N - 1) + 1
        self.reboot()

    def reboot(self):
        """Power cycle: a brand-new random boot seed (RAM only on the real board)."""
        self.boot_seed = os.urandom(32)

    def boot_priv(self, rp: bytes) -> int:
        for ctr in range(16):
            d = int.from_bytes(hmac.new(self.boot_seed, b"SK-boot" + rp + bytes([ctr]),
                                        hashlib.sha256).digest(), "big")
            if 1 <= d < p256.N:
                return d
        raise RuntimeError("derivation failed")

    def boot_pub(self, rp: bytes) -> bytes:
        return p256.pub_from_priv(self.boot_priv(rp))

    # ---- derivations (match firmware skDerive / skCredMac) ----
    def _scalar(self, label: bytes, *parts: bytes) -> int:
        for ctr in range(16):
            d = int.from_bytes(hmac.new(self.master, label + b"".join(parts) + bytes([ctr]),
                                        hashlib.sha256).digest(), "big")
            if 1 <= d < p256.N:
                return d
        raise RuntimeError("derivation failed")

    def _mac(self, rp: bytes, nonce: bytes) -> bytes:
        return hmac.new(self.master, b"SK-id" + rp + nonce, hashlib.sha256).digest()[:16]

    @property
    def att_priv(self) -> int:
        return self._scalar(b"SK-att")

    @property
    def att_pub(self) -> bytes:
        return p256.pub_from_priv(self.att_priv)

    # ---- commands: return the exact SK line the firmware would print ----
    def info(self) -> str:
        return (f"SK OK info fw={self.FW} name=axyvoracomputelabs device={skp.device_id(self.att_pub)} "
                f"attpub={self.att_pub.hex()} counter={self.counter} ready={int(self.unlocked)}")

    def register(self, rp_hex: str, cdh_hex: str, approve: bool = True) -> str:
        if not self.unlocked:
            return "SK ERR device-locked"
        try:
            rp, cdh = bytes.fromhex(rp_hex), bytes.fromhex(cdh_hex)
            assert len(rp) == 32 and len(cdh) == 32
        except (ValueError, AssertionError):
            return "SK ERR bad-args"
        if not approve:
            return "SK ERR not-approved"
        nonce = os.urandom(16)
        cred = nonce + self._mac(rp, nonce)
        d = self._scalar(b"SK-key", rp, nonce)
        pub = p256.pub_from_priv(d)
        dig = skp.register_digest(rp, cdh, cred, pub)
        return (f"SK OK reg cred={cred.hex()} pub={pub.hex()} attpub={self.att_pub.hex()} "
                f"attsig={p256.sign(self.att_priv, dig).hex()} sig={p256.sign(d, dig).hex()} "
                f"code={skp.match_code(rp, cdh)}")

    def auth(self, rp_hex: str, cdh_hex: str, cred_hex: str, approve: bool = True) -> str:
        if not self.unlocked:
            return "SK ERR device-locked"
        try:
            rp, cdh, cred = bytes.fromhex(rp_hex), bytes.fromhex(cdh_hex), bytes.fromhex(cred_hex)
            assert len(rp) == 32 and len(cdh) == 32 and len(cred) == 32
        except (ValueError, AssertionError):
            return "SK ERR bad-args"
        nonce, mac = cred[:16], cred[16:]
        if not hmac.compare_digest(mac, self._mac(rp, nonce)):
            return "SK ERR unknown-credential"
        if not approve:
            return "SK ERR not-approved"
        self.counter += 1
        d = self._scalar(b"SK-key", rp, nonce)
        bpub = self.boot_pub(rp)
        sig = p256.sign(d, skp.auth_digest(rp, self.counter, cdh, bpub))
        return (f"SK OK auth cred={cred.hex()} counter={self.counter} bootpub={bpub.hex()} "
                f"sig={sig.hex()} code={skp.match_code(rp, cdh)}")

    # ---- the firmware's serial dispatcher, including its line-length limit ----
    def command(self, line: str, approve: bool = True) -> str:
        if len(line) > skp.LINE_MAX:
            return "SK ERR line-too-long"
        t = line.split()
        if t[:2] == ["sk", "info"]:
            return self.info()
        if t[:2] == ["sk", "register"] and len(t) == 4:
            return self.register(t[2], t[3], approve)
        if t[:2] == ["sk", "auth"] and len(t) == 5:
            return self.auth(t[2], t[3], t[4], approve)
        if t[:2] == ["sk", "ping"] and len(t) == 4:
            return self.ping(t[2], t[3])
        if t[:2] == ["eth", "addr"]:
            return f"SK OK eth addr={eth.address_of(eth.pub_from_priv(self.wallet_d))}"
        if t[:2] == ["eth", "sign"] and len(t) == 3:
            if not self.unlocked:
                return "SK ERR device-locked"
            try:
                msg = bytes.fromhex(t[2])
                assert 0 < len(msg) <= 1000
            except (ValueError, AssertionError):
                return "SK ERR bad-args"
            if not approve:
                return "SK ERR not-approved"
            sig = eth.sign(self.wallet_d, eth.personal_hash(msg))
            return f"SK OK eth sig=0x{sig.hex()} addr={eth.address_of(eth.pub_from_priv(self.wallet_d))}"
        return "SK ERR unknown-command"

    def ping(self, rp_hex: str, nonce_hex: str) -> str:
        try:
            rp, nonce = bytes.fromhex(rp_hex), bytes.fromhex(nonce_hex)
            assert len(rp) == 32 and len(nonce) == 32
        except (ValueError, AssertionError):
            return "SK ERR bad-args"
        sig = p256.sign(self.boot_priv(rp), skp.ping_digest(rp, nonce))
        return f"SK OK ping boot={skp.boot_id(self.boot_pub(rp))} sig={sig.hex()}"


if __name__ == "__main__":
    dev = SimDevice()
    rp = skp.rp_id_hash("localhost").hex()
    cdh = os.urandom(32).hex()
    print(dev.info())
    reg = skp.parse_line(dev.register(rp, cdh))
    print("register ->", reg["cred"], "code", reg["code"])
    print(dev.auth(rp, cdh, reg["cred"])[:120], "...")
    print("ping ->", dev.ping(rp, os.urandom(32).hex())[:60], "...")
    dev.reboot()
    print("after reboot ->", dev.ping(rp, os.urandom(32).hex())[:60], "...  (new boot key)")
