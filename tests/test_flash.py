"""Tests for tools/flash_shrike.py: partition parsing, generated config, dry run,
and the post-flash check against a fake board on a pseudo-terminal."""
import contextlib
import io
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import flash_shrike as fs  # noqa: E402

DEFAULT_CSV = """# Name,   Type, SubType, Offset,  Size, Flags
nvs,      data, nvs,     0x9000,  0x5000,
otadata,  data, ota,     0xe000,  0x2000,
app0,     app,  ota_0,   0x10000, 0x140000,
app1,     app,  ota_1,   0x150000,0x140000,
spiffs,   data, spiffs,  0x290000,0x160000,
coredump, data, coredump,0x3F0000,0x10000,
"""


def fake_board(master_fd, boot_lines, info_line, stop):
    """Answers like the firmware: boot log, then 'sk info' replies."""
    time.sleep(0.3)
    for ln in boot_lines:
        os.write(master_fd, (ln + "\r\n").encode())
    buf = b""
    while not stop.is_set():
        try:
            buf += os.read(master_fd, 1024)
        except BlockingIOError:
            time.sleep(0.05)
            continue
        except OSError:
            return
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip() == b"sk info":
                os.write(master_fd, (info_line + "\r\n").encode())


class FlashTests(unittest.TestCase):
    def test_parse_partitions(self):
        self.assertEqual(fs.parse_partitions(DEFAULT_CSV), (0x290000, 0x160000))
        with self.assertRaises(fs.FlashError):
            fs.parse_partitions("nvs, data, nvs, 0x9000, 0x5000\n")

    def test_config_header(self):
        with tempfile.TemporaryDirectory() as d:
            fs.CONFIG_H = Path(d) / "shrike_config.h"
            fs.write_config("axyvoracomputelabs", 'my "wifi"', "p\\w", "ab" * 32, dry=False)
            t = fs.CONFIG_H.read_text()
            self.assertIn('#define SHRIKE_DEVICE_NAME "axyvoracomputelabs"', t)
            self.assertIn('#define SHRIKE_BITSTREAM_SHA256 "' + "ab" * 32 + '"', t)
            self.assertIn(r'#define SHRIKE_WIFI_SSID "my \"wifi\""', t)
            self.assertIn(r'#define SHRIKE_WIFI_PASS "p\\w"', t)
            self.assertEqual(os.stat(fs.CONFIG_H).st_mode & 0o777, 0o600)
            with self.assertRaises(fs.FlashError):
                fs.write_config("has space", "", "", "", dry=True)

    def test_fido_build_switches_usb_mode(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "data"
            data.mkdir()
            (data / "FPGA_bitstream_MCU.bin").write_bytes(b"\x02" * 10)
            fs.DATA, fs.BITSTREAM = data, data / "FPGA_bitstream_MCU.bin"
            fs.CONFIG_H, fs.BUILD = Path(d) / "shrike_config.h", Path(d) / "build"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = fs.main(["--dry-run", "--fido", "--port", "/dev/cu.usbserial-TEST"])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("USBMode=default", out.getvalue())
            self.assertIn("fido2-usb=on", out.getvalue())

    def test_dry_run_plan(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d) / "data"
            data.mkdir()
            (data / "FPGA_bitstream_MCU.bin").write_bytes(b"\x01" * 100)
            fs.DATA, fs.BITSTREAM = data, data / "FPGA_bitstream_MCU.bin"
            fs.CONFIG_H, fs.BUILD = Path(d) / "shrike_config.h", Path(d) / "build"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = fs.main(["--dry-run", "--port", "/dev/cu.usbserial-TEST"])
            text = out.getvalue()
            self.assertEqual(rc, 0, text)
            for want in ("compile --fqbn esp32:esp32:esp32s3:PartitionScheme=huge_app", "mklittlefs -c", "write_flash 0x310000",
                         "upload --fqbn", "/dev/cu.usbserial-TEST"):
                self.assertIn(want, text)

    def _verify_with(self, boot_lines, info_line):
        master, slave = os.openpty()
        os.set_blocking(master, False)
        path = os.ttyname(slave)
        stop = threading.Event()
        t = threading.Thread(target=fake_board, args=(master, boot_lines, info_line, stop), daemon=True)
        t.start()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return fs.verify_board(path, "axyvoracomputelabs", reset=True, timeout=10)
        finally:
            stop.set()
            os.close(slave)
            os.close(master)

    def test_verify_good_board(self):
        r = self._verify_with(
            ["* FPGA configured", "* FPGA link OK (status 0x80 info 0x05)", "SK EVT boot id=3fa1c29e"],
            "SK OK info fw=2.2 name=axyvoracomputelabs device=none attpub=none counter=0 ready=0 boot=3fa1c29e")
        self.assertTrue(r["link"])
        self.assertEqual(r["boot"], "3fa1c29e")
        self.assertEqual(r["info"]["name"], "axyvoracomputelabs")

    def test_verify_bad_link(self):
        r = self._verify_with(
            ["* FPGA link FAILED (status 0xFF info 0xFF)",
             "! FPGA not answering with v2 frames - check bitstream / IO planner GPIO3-6"],
            "")
        self.assertFalse(r["link"])
        self.assertIsNone(r["info"])


if __name__ == "__main__":
    unittest.main()
