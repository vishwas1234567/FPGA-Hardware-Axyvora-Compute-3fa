#!/usr/bin/env python3
"""flash_shrike.py - build and flash Shrike-fi boards as ShrikeFi security keys.

One command does everything except the FPGA synthesis, which only Renesas Go
Configure can do:
  1. writes firmware/.../shrike_config.h: device name, Wi-Fi, and the bitstream
     SHA-256 (pinned automatically, so a swapped bitstream refuses to load);
  2. compiles the sketch with arduino-cli;
  3. builds a LittleFS image of data/ (it holds the FPGA bitstream, which the
     firmware loads into the FPGA at every power-on);
  4. writes the image and the firmware to every selected board;
  5. resets each board, waits for "FPGA link OK" and the boot key, and checks
     that it answers as a security key ("sk info").

    python3 tools/flash_shrike.py                    # the one board that is plugged in
    python3 tools/flash_shrike.py --all              # every board plugged in
    python3 tools/flash_shrike.py --port /dev/cu.usbserial-XXXX
    python3 tools/flash_shrike.py --install          # first time: install the ESP32 core + Shrike library
    python3 tools/flash_shrike.py --verify-only      # just check boards that are already flashed
    python3 tools/flash_shrike.py --list             # show the ports it would use
    python3 tools/flash_shrike.py --fido             # also act as a FIDO2/passkey USB key
                                                     #   (needs the native USB pins wired)
    python3 tools/flash_shrike.py --no-ble           # build without Bluetooth LE

Wi-Fi (optional, only for the wallet TOTP clock): --wifi-ssid/--wifi-pass, or the
SHRIKE_WIFI_SSID / SHRIKE_WIFI_PASS environment variables.
Standard library only. Needs arduino-cli (brew install arduino-cli).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKETCH = ROOT / "firmware" / "ShrikeFi_3FA_Wallet"
DATA = SKETCH / "data"
BITSTREAM = DATA / "FPGA_bitstream_MCU.bin"
CONFIG_H = SKETCH / "shrike_config.h"
BUILD = ROOT / "build" / "firmware"
BOARD_URL = "https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json"
# huge_app: 3 MB app (Wi-Fi + Bluetooth + crypto do not fit 1.25 MB) + LittleFS for the bitstream
DEFAULT_FQBN = "esp32:esp32:esp32s3:PartitionScheme=huge_app,CDCOnBoot=default"
FIDO_FQBN_OPT = "USBMode=default"            # USB-OTG (TinyUSB), needed for the FIDO2 HID key
DEFAULT_NAME = "axyvoracomputelabs"
PORT_GLOBS = ["/dev/cu.usbserial*", "/dev/cu.usbmodem*", "/dev/cu.wchusbserial*", "/dev/cu.SLAB*",
              "/dev/ttyUSB*", "/dev/ttyACM*"]


class FlashError(Exception):
    pass


def say(msg: str) -> None:
    print(msg, flush=True)


def run(cmd: list[str], dry: bool = False) -> None:
    say("  $ " + " ".join(cmd))
    if dry:
        return
    r = subprocess.run(cmd)
    if r.returncode != 0:
        raise FlashError(f"command failed ({r.returncode}): {cmd[0]}")


# ------------------------------------------------------------------ tools --
def arduino_cli() -> str:
    exe = shutil.which("arduino-cli") or next((p for p in ("/opt/homebrew/bin/arduino-cli",
                                                           "/usr/local/bin/arduino-cli") if os.path.exists(p)), None)
    if not exe:
        raise FlashError("arduino-cli not found. Install it with:  brew install arduino-cli")
    return exe


def arduino_data_dirs() -> list[Path]:
    return [Path.home() / "Library" / "Arduino15", Path.home() / ".arduino15",
            Path(os.environ.get("LOCALAPPDATA", "/nonexistent")) / "Arduino15"]


def find_tool(name: str, patterns: list[str]) -> str:
    for base in arduino_data_dirs():
        hits = []
        for pat in patterns:
            hits += glob.glob(str(base / "packages" / "esp32" / "tools" / pat))
        hits = [h for h in hits if os.path.isfile(h) and os.access(h, os.X_OK)]
        if hits:
            return sorted(hits)[-1]                       # newest version folder
    exe = shutil.which(name)
    if exe:
        return exe
    raise FlashError(f"{name} not found - run with --install (installs the ESP32 core and its tools)")


def install(cli: str, dry: bool) -> None:
    say("== installing ESP32 core + Shrike library")
    run([cli, "core", "update-index", "--additional-urls", BOARD_URL], dry)
    run([cli, "core", "install", "esp32:esp32", "--additional-urls", BOARD_URL], dry)
    run([cli, "lib", "install", "Shrike"], dry)


# --------------------------------------------------------------- config --
def c_str(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_config(name: str, ssid: str, pw: str, sha: str, dry: bool, ble: bool = True, fido: bool = False) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", name):
        raise FlashError("device name: 1-32 characters, letters/digits/_ . - only (no spaces)")
    text = ("// generated by tools/flash_shrike.py - do not commit (may hold your Wi-Fi password)\n"
            "#pragma once\n"
            f"#define SHRIKE_DEVICE_NAME {c_str(name)}\n"
            f"#define SHRIKE_BITSTREAM_SHA256 {c_str(sha)}\n"
            f"#define SHRIKE_BLE {1 if ble else 0}\n"
            f"#define SHRIKE_FIDO_USB {1 if fido else 0}\n")
    if ssid:
        text += f"#define SHRIKE_WIFI_SSID {c_str(ssid)}\n#define SHRIKE_WIFI_PASS {c_str(pw)}\n"
    say(f"== config: name={name} bitstream sha256={sha[:16]}... wifi={'yes' if ssid else 'no'} "
        f"bluetooth={'on' if ble else 'off'} fido2-usb={'on' if fido else 'off'}")
    if not dry:
        CONFIG_H.write_text(text)
        os.chmod(CONFIG_H, 0o600)


def parse_partitions(text: str) -> tuple[int, int]:
    """offset, size of the LittleFS (spiffs subtype) data partition from a partitions.csv"""
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        f = [x.strip() for x in line.split(",")]
        if len(f) >= 5 and f[1] == "data" and f[2] in ("spiffs", "littlefs"):
            return int(f[3], 0), int(f[4], 0)
    raise FlashError("no spiffs/littlefs partition in the partition table - pick a scheme that has one")


# ---------------------------------------------------------------- ports --
def list_ports() -> list[str]:
    ports = []
    for g in PORT_GLOBS:
        ports += glob.glob(g)
    return sorted(set(ports))


def pick_ports(args) -> list[str]:
    if args.port:
        return args.port
    ports = list_ports()
    if not ports:
        raise FlashError("no board found - plug the Shrike-fi in with a data USB cable")
    if len(ports) > 1 and not args.all:
        raise FlashError("several boards/ports found:\n    " + "\n    ".join(ports) +
                         "\n  choose with --port <port> (repeatable) or flash them all with --all")
    return ports


# --------------------------------------------------------------- serial --
class Serial:
    """Minimal raw serial port (macOS/Linux) without pyserial."""

    def __init__(self, path: str, baud: int = 115200):
        import termios
        self.t = termios
        deadline = time.time() + 8
        while True:                                           # native USB re-enumerates after reset
            try:
                self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.25)
        a = termios.tcgetattr(self.fd)
        a[0] = 0                                              # iflag
        a[1] = 0                                              # oflag
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL   # cflag (no HUPCL: closing must not reset)
        a[3] = 0                                              # lflag
        speed = getattr(termios, f"B{baud}")
        a[4] = a[5] = speed
        a[6][termios.VMIN] = 0
        a[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, a)
        self.buf = b""

    def _bits(self, on: int, off: int) -> None:
        import fcntl
        import struct
        t = self.t
        if on:
            fcntl.ioctl(self.fd, t.TIOCMBIS, struct.pack("I", on))
        if off:
            fcntl.ioctl(self.fd, t.TIOCMBIC, struct.pack("I", off))

    def reset(self) -> None:
        """EN pulse through the usual DTR/RTS auto-reset circuit, with GPIO0 kept high."""
        try:
            t = self.t
            self._bits(t.TIOCM_RTS, t.TIOCM_DTR)              # RTS on -> EN low, DTR off -> IO0 high
            time.sleep(0.12)
            self._bits(0, t.TIOCM_RTS)                        # release EN -> run firmware
        except (OSError, AttributeError):
            pass                                              # adapters without modem lines

    def write(self, data: bytes) -> None:
        os.write(self.fd, data)

    def lines(self, until: float):
        while time.time() < until:
            r, _, _ = select.select([self.fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    chunk = b""
                self.buf += chunk
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                yield line.decode("utf-8", "replace").rstrip("\r")

    def close(self) -> None:
        os.close(self.fd)


def verify_board(port: str, name: str, reset: bool = True, timeout: float = 35.0) -> dict:
    say(f"== verifying {port}")
    s = Serial(port)
    out = {"port": port, "link": None, "boot": None, "info": None, "errors": []}
    try:
        if reset:
            s.reset()
        end = time.time() + timeout
        next_probe = time.time() + (6 if reset else 0)
        while time.time() < end and not out["info"]:
            for line in s.lines(min(end, time.time() + 1.0)):
                if line.strip():
                    say("   | " + line)
                if "FPGA link OK" in line:
                    out["link"] = True
                if "FPGA link FAILED" in line or line.startswith("! FPGA not answering"):
                    out["link"] = False
                if line.startswith("! ") and any(k in line for k in ("HALT", "MISMATCH", "failed", "missing", "refusing")):
                    out["errors"].append(line[2:])
                m = re.match(r"SK EVT boot id=(\w+)", line)
                if m:
                    out["boot"] = m.group(1)
                    next_probe = time.time()
                if line.startswith("SK OK info"):
                    out["info"] = dict(kv.split("=", 1) for kv in line.split()[3:] if "=" in kv)
                    break
            if out["errors"] or out["link"] is False:
                break
            if not out["info"] and time.time() >= next_probe:
                s.write(b"\nsk info\n")
                next_probe = time.time() + 2.5
    finally:
        s.close()
    info = out["info"]
    if info:
        ok_name = info.get("name") == name
        say(f"   OK  name={info.get('name')}  fw={info.get('fw')}  device={info.get('device')}  "
            f"boot key={info.get('boot')}" + ("" if ok_name else f"   (expected name {name})"))
    else:
        reason = "; ".join(out["errors"]) or ("FPGA link failed - check the IO planner GPIO3-6 mapping"
                                              if out["link"] is False else "no answer to 'sk info'")
        say(f"   FAILED: {reason}")
    return out


# ----------------------------------------------------------------- main --
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build and flash Shrike-fi boards as ShrikeFi security keys.")
    ap.add_argument("--port", action="append", help="serial port (repeatable)")
    ap.add_argument("--all", action="store_true", help="flash every board that is plugged in")
    ap.add_argument("--name", default=os.environ.get("SHRIKE_DEVICE_NAME", DEFAULT_NAME), help="device/key name")
    ap.add_argument("--wifi-ssid", default=os.environ.get("SHRIKE_WIFI_SSID", ""))
    ap.add_argument("--wifi-pass", default=os.environ.get("SHRIKE_WIFI_PASS", ""))
    ap.add_argument("--fqbn", default=os.environ.get("SHRIKE_FQBN", DEFAULT_FQBN))
    ap.add_argument("--baud", type=int, default=921600, help="upload speed")
    ap.add_argument("--fido", action="store_true", help="FIDO2 security key over native USB (TinyUSB)")
    ap.add_argument("--no-ble", action="store_true", help="build without Bluetooth LE")
    ap.add_argument("--install", action="store_true", help="install the ESP32 core + Shrike library first")
    ap.add_argument("--no-data", action="store_true", help="skip the LittleFS/bitstream image")
    ap.add_argument("--no-verify", action="store_true", help="skip the post-flash check")
    ap.add_argument("--verify-only", action="store_true", help="only check boards that are already flashed")
    ap.add_argument("--list", action="store_true", help="list candidate ports and exit")
    ap.add_argument("--dry-run", action="store_true", help="print the commands without running them")
    args = ap.parse_args(argv)

    try:
        if args.list:
            ports = list_ports()
            say("\n".join(ports) if ports else "no boards found")
            return 0
        if args.verify_only:
            results = [verify_board(p, args.name) for p in pick_ports(args)]
            return 0 if all(r["info"] for r in results) else 1

        cli = arduino_cli()
        if args.install:
            install(cli, args.dry_run)

        if not BITSTREAM.is_file():
            raise FlashError(f"missing {BITSTREAM.relative_to(ROOT)} - build it in Go Configure (README section 2) "
                             "and copy FPGA_bitstream_MCU.bin there")
        sha = hashlib.sha256(BITSTREAM.read_bytes()).hexdigest()
        write_config(args.name, args.wifi_ssid, args.wifi_pass, sha, args.dry_run,
                     ble=not args.no_ble, fido=args.fido)
        if args.fido and "USBMode=" not in args.fqbn:
            args.fqbn += "," + FIDO_FQBN_OPT

        say("== compiling")
        BUILD.mkdir(parents=True, exist_ok=True)
        run([cli, "compile", "--fqbn", args.fqbn, "--build-path", str(BUILD), str(SKETCH)], args.dry_run)

        image = None
        if not args.no_data:
            say("== building LittleFS image (FPGA bitstream)")
            parts = BUILD / "partitions.csv"
            if args.dry_run and not parts.exists():
                offset, size = 0x310000, 0xE0000       # huge_app layout
            else:
                offset, size = parse_partitions(parts.read_text())
            mk = find_tool("mklittlefs", ["mklittlefs/*/mklittlefs", "mklittlefs/*/mklittlefs.exe"]) \
                if not args.dry_run else "mklittlefs"
            image = BUILD / "littlefs.bin"
            run([mk, "-c", str(DATA), "-p", "256", "-b", "4096", "-s", str(size), str(image)], args.dry_run)

        esptool = find_tool("esptool", ["esptool_py/*/esptool", "esptool_py/*/esptool.py"]) \
            if image and not args.dry_run else "esptool"
        ports = pick_ports(args) if not args.dry_run else (args.port or list_ports() or ["<port>"])
        results = []
        for port in ports:
            say(f"== flashing {port}")
            if image:
                run([esptool, "--chip", "esp32s3", "--port", port, "--baud", str(args.baud),
                     "write_flash", hex(offset), str(image)], args.dry_run)
            run([cli, "upload", "--fqbn", args.fqbn, "--input-dir", str(BUILD), "-p", port], args.dry_run)
            if not args.no_verify and not args.dry_run:
                time.sleep(1.0)
                results.append(verify_board(port, args.name))

        if results:
            good = [r for r in results if r["info"]]
            say(f"\n== {len(good)}/{len(results)} board(s) ready as '{args.name}' security keys")
            for r in good:
                say(f"   {r['port']}: device id {r['info'].get('device')}"
                    + ("  (created at first unlock)" if r["info"].get("device") == "none" else ""))
            if len(good) != len(results):
                return 1
        say("\nNext: python3 server/app.py, open http://localhost:8080 in Chrome/Edge and connect the board.")
        return 0
    except FlashError as e:
        say(f"\n!! {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
