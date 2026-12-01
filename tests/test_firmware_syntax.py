"""Type-check the whole Arduino sketch on this computer.

The .ino tabs are joined the way the Arduino IDE joins them and compiled with
`clang++ -fsyntax-only` against declaration-only stand-ins for the Arduino-ESP32,
ESP-IDF, BLE, USB and mbedtls headers (tests/native/stubs). This catches undeclared
names, typos and type errors before the real ESP32 build; it does not replace it.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FW = os.path.join(ROOT, "firmware", "ShrikeFi_3FA_Wallet")
STUBS = os.path.join(ROOT, "tests", "native", "stubs")
TABS = ["ble_link.ino", "fido_usb.ino", "web3_vault.ino"]      # IDE order: main tab, then A-Z


@unittest.skipUnless(shutil.which("clang++"), "needs clang++")
class FirmwareSyntax(unittest.TestCase):
    def joined(self):
        parts = ["#include <Arduino.h>\n", '#line 1 "ShrikeFi_3FA_Wallet.ino"\n',
                 open(os.path.join(FW, "ShrikeFi_3FA_Wallet.ino")).read()]
        for t in sorted(TABS):
            parts += [f'\n#line 1 "{t}"\n', open(os.path.join(FW, t)).read()]
        return "".join(parts)

    def check(self, *defines):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "sketch.cpp")
            with open(src, "w") as f:
                f.write(self.joined())
            cmd = ["clang++", "-std=gnu++17", "-fsyntax-only", "-Wall", "-Wextra",
                   "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
                   "-Wno-unused-const-variable", "-Wno-missing-field-initializers",
                   "-I", STUBS, "-I", FW, *[f"-D{x}" for x in defines], src]
            r = subprocess.run(cmd, capture_output=True, text=True)
            problems = [ln for ln in r.stderr.splitlines() if "error" in ln or "warning" in ln]
            self.assertEqual(problems, [], r.stderr[:4000])

    def test_default_build_bluetooth(self):
        self.check("SHRIKE_BLE=1", "SHRIKE_FIDO_USB=0")

    def test_fido_usb_build(self):
        self.check("SHRIKE_BLE=1", "SHRIKE_FIDO_USB=1")

    def test_minimal_build(self):
        self.check("SHRIKE_BLE=0", "SHRIKE_FIDO_USB=0")

    def test_ctap_core_and_keccak_compile_cleanly(self):
        for src, std, cc in (("ctap_core.cpp", "c++17", "clang++"), ("keccak.c", "c11", "clang")):
            r = subprocess.run([cc, f"-std={std}", "-fsyntax-only", "-Wall", "-Wextra", "-Werror",
                                "-Wno-unused-parameter", os.path.join(FW, src)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
