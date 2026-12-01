# ShrikeFi 3FA: hardware-backed sign-in and authenticator

The Shrike-fi board (Vicharak, ESP32-S3 + Renesas ForgeFPGA), named **axyvoracomputelabs**, is a three-factor key that replaces Google Authenticator and phone-only passkeys:

* **Sign-in app** (`server/`, `https://your-domain/`). Every account needs all three factors:

  | # | Factor | Options |
  |---|---|---|
  | 1 | Something you know or own | password, **or** Sign-In with Ethereum (MetaMask, Rabby, Coinbase Wallet, or the board's own wallet) |
  | 2 | Authenticator code | 6-digit TOTP from any authenticator app, or the board's vault |
  | 3 | Hardware key | the Shrike-fi board (device PIN in the FPGA + button + signature, bound to this power-on), **or** a passkey / FIDO2 key (the board in FIDO2 mode, a YubiKey, iCloud/Google passkeys) |

* **Authenticator vault** (`/vault`). TOTP secrets for your other accounts (Google, GitHub, exchanges…) live encrypted on the board, not on your phone. Import them in one go from Google Authenticator's "Export accounts" QR. The page is installable as an app and works offline.
* **Crypto wallet.** A secp256k1 key sealed on the board. It signs transactions only after PIN + button + TOTP, plus a button press per signature.
* **Reusable.** Every app (RP id) gets its own unlinkable keys from the same board. See "Use this board in your next apps" below.

## Which device can do what

| | Board over USB | Board over Bluetooth | Board as FIDO2 key (USB-C) | Phone/laptop passkey | Ethereum wallet |
|---|---|---|---|---|---|
| Chrome / Edge on Windows, macOS, Linux | ✅ Web Serial | ✅ Web Bluetooth | ✅ | ✅ | ✅ extension |
| Chrome on Android | ⚠️ depends on USB-serial chip | ✅ | ✅ USB-C OTG | ✅ | ✅ MetaMask app (deep link) |
| Safari / any browser on iPhone & iPad | ❌ (no Web Serial/Bluetooth) | ❌ | ✅ USB-C (iPhone 15+, iPad) | ✅ | ✅ MetaMask app |
| Firefox / Safari on desktop | ❌ | ❌ | ✅ | ✅ | ✅ |

So the **FIDO2 mode is what makes the board work everywhere**. It needs the ESP32-S3's *native* USB pins (GPIO19/20) wired to a USB connector. The port you use today (`/dev/cu.usbserial-…`) is most likely a USB-to-serial bridge chip, which can't act as a security key; check the Shrike-fi schematic. Without native USB, the board still works over USB serial and Bluetooth, and any passkey covers iPhone.

## Quick start (local)

```
python3 server/app.py                         # standard library only, no pip install
open http://localhost:8080                    # sign-in app      http://localhost:8080/vault  authenticator
python3 tools/flash_shrike.py                 # build + flash + check the board (section 3a)
```

## Production deployment (Docker + automatic HTTPS)

```
cp deploy/.env.example .env      # set SHRIKE_DOMAIN (e.g. auth.example.com) and ACME_EMAIL
docker compose up -d --build     # Caddy gets a Let's Encrypt certificate automatically
docker compose logs -f app
```

* **What runs:** two containers.
  * `app`: the Python server, non-root, read-only filesystem, all capabilities dropped. It has a `/healthz` health check and SQLite (WAL) on the `shrike-data` volume, with hourly online backups to `/data/backups` (48 kept).
  * `caddy`: TLS, HTTP/3 and compression. It sets the real client IP for rate limiting.
* **RP id:** `SHRIKE_DOMAIN` is also the WebAuthn / security-key relying-party id. Credentials are bound to it, so choose it once.
* **Scale:** the server is single-instance (in-memory sessions; a restart signs everyone out), which is ample for thousands of users on one small VPS. Running several instances behind a load balancer would need a shared session store, which isn't built.
* **Restore:** stop `app`, copy a backup over `/data/shrike3fa.db` in the volume, then start it.
* **Other settings:** `SHRIKE_ALLOWED_DEVICES` (only your boards can register), `SHRIKE_REQUIRE_UV=1` (passkeys must also check a PIN/biometric), `SHRIKE_EXTRA_ORIGINS`. All settings are listed at the top of `server/app.py`.

## Passkeys and FIDO2 (WebAuthn)

* **ES256 (P-256) credentials only.** This covers every security key and Apple/Google passkeys. Windows Hello keys that only offer RS256 aren't accepted.
* **Attestation "none".** The server doesn't require vendor certificates. A packed self-attestation (as the board sends) is verified.
* **Clone check.** Signature counters must increase. Synced passkeys that always report 0 are allowed.
* **Session length.** A passkey session follows the normal 15-minute idle and 8-hour limit. A session bound to the board over USB/Bluetooth also ends when the board is unplugged or restarted.
* **The board in FIDO2 mode** (`fido_usb.ino`, `ctap_core.cpp`):
  * protocol: CTAP2 over USB HID; `getInfo`, `makeCredential`, `getAssertion`, `selection`;
  * credentials are non-discoverable (the credential id carries the key);
  * user presence is a fresh press of the FPGA button, using the new presence-only FPGA command `CMD_TOUCH 0x08`.
  * No device PIN is involved, like a YubiKey without a PIN. Turn on flash encryption so the credential master can't be read out.

## Sign-In with Ethereum (EIP-4361)

* **Link a wallet.** On the account page, link a wallet with MetaMask or another wallet, or with the board's own wallet. After that, *Sign in with Ethereum wallet* replaces the password. The authenticator code and hardware key are still required.
* **Message checks.** The server builds the message (domain, URI, chain id, nonce, 5-minute expiry) and verifies the EIP-191 signature with low-S. A message can be used once.
* **Contract wallets (Safe, smart accounts, EIP-1271)** aren't supported yet.
* **On the board:** it only signs Sign-In with Ethereum messages for its own address. It hashes the text itself, so it can't be tricked into signing a transaction. It needs unlock + a button press. `eth addr` and `eth sign` work over Bluetooth; raw-hash `sign` is USB-only.

## Authenticator vault

* **Opening it:** open `/vault`, connect the board (USB or Bluetooth), then enter the device PIN and press the button. Codes are shown for the 60-second unlock window; unlock again for more.
* **Adding accounts:** paste an `otpauth://` link, scan a QR code (camera, Chrome on Android/macOS), or import Google Authenticator's export QR (`otpauth-migration://`). Adding or removing an account needs a button press.
* **Storage:**
  * up to 32 accounts;
  * SHA1/SHA256/SHA512, 6-8 digits, 10-300 s periods;
  * AES-256-GCM, keyed from the PIN-sealed master secret.
* **Clock:** codes need the right time. With Wi-Fi configured, the board syncs over NTP. Otherwise *Set it from this device* sets the clock for this power-on (button press required).

## Connecting the board to the page

* **USB (Web Serial)** works in desktop Chrome/Edge. **Bluetooth LE (Web Bluetooth)** works in Chrome on Android, Windows, macOS and Linux.
* **Bluetooth pairing:** the first connection pairs the phone or PC with the board (LE Secure Connections, bonded), so the PIN is never sent in the clear.
* **USB-only commands:** commands that reveal or replace keys (`backup`, `restore`, `create`, `rewrap`, `wipe`, raw `sign`…) only work over USB. Replies to USB commands are never sent over the radio.
* **Plug in, then sign in.** When the board connects, the sign-in form opens with your last username. After the PIN and button press, the key step runs by itself. Reconnects after unplug, reset or Bluetooth drop are automatic. A late reply can't be confused with the next one (`sk sync`).

## Use this board in your next apps

1. **Browser side.** Copy `server/static/shrike-key.js` (board over USB or Bluetooth), `webauthn-client.js` (passkeys + wallets) and `otpauth.js` (authenticator links). None has dependencies.
2. **Server side.** Copy `server/sk_protocol.py`, `p256.py`, `webauthn.py`, `cbor.py` and `eth.py` (standard library only). Use the routes in `server/app.py` as the reference.
3. **Give each app its own RP id.** The same board then holds separate keys for it.

## Tests

```
python3 -m unittest discover -s tests -v      # 53 tests: server, passkeys, SIWE, many users at once,
                                              #   flasher, firmware FIDO2 core + keccak (built with clang),
                                              #   whole-sketch type check against ESP32 header stand-ins
node --test tests/shrike_key.test.mjs tests/otpauth.test.mjs   # board driver (USB+Bluetooth), vault import
node tests/browser_e2e.mjs                    # real Chrome + virtual FIDO2 key: sign up and sign in
```

## 1. Hardware

* Push button between a **free FPGA header GPIO** and **GND**.
* **10 kΩ pull-up** from that same GPIO to **3.3 V**. You can skip it if you enable a pull-up for the pin in the IO planner.
* Do not use FPGA GPIO 3, 4, 5, 6 (ESP32 link) or GPIO 16 (LED) for the button.

## 2. Build the bitstream (Renesas Go Configure Software Hub)

1. **Change `PIN_BCD`** at the top of `shrikefi_3fa_gate.v`. For example, PIN 482915 is `24'h482915`.
2. Go Configure → *Develop* → *Forge FPGA* → double-click **SLG47910 (BB)** → create the project (pick the first option in each Project Settings box).
3. Open the **FPGA Core** block and paste the Verilog into `main.v`. Click **Synthesize** (bottom left) and wait for the green tick.
4. Open the **IO Planner** and map the ports:

| Verilog port | IO planner signal |
|---|---|
| `clk` | `OSC_CLK` |
| `clk_en` | `OSC_EN` |
| `spi_sclk` | `GPIO3_IN` |
| `spi_ss_n` | `GPIO4_IN` |
| `spi_mosi` | `GPIO5_IN` |
| `spi_miso` | `GPIO6_OUT` |
| `spi_miso_oe` | `GPIO6_OE` |
| `btn_n` | `GPIOx_IN` (the header pin your button uses) |
| `led` | `GPIO16_OUT` |
| `led_en` | `GPIO16_OE` |

   The design assumes the oscillator runs at **50 MHz**, the default used in Vicharak's blink example. If you set a different OSC frequency, change `CLK_HZ` to match.
5. Save the IO plan, then click **Generate Bitstream**.
6. Copy **`ffpga/build/bitstream/FPGA_bitstream_MCU.bin`** (only this file works) into `firmware/ShrikeFi_3FA_Wallet/data/`.

## 3a. Automated flashing (one command, any number of boards)

After the bitstream is in `data/` (section 2):

```
python3 tools/flash_shrike.py --install      # first time only: ESP32 core + Shrike library via arduino-cli
python3 tools/flash_shrike.py                # build + flash the board that is plugged in, then check it
python3 tools/flash_shrike.py --all          # flash every Shrike-fi plugged in (a set of keys)
python3 tools/flash_shrike.py --fido         # also a FIDO2 USB security key (native USB pins required)
python3 tools/flash_shrike.py --no-ble       # without Bluetooth
python3 tools/flash_shrike.py --verify-only  # just check boards that are already flashed
```

For each board, the script:
1. writes `shrike_config.h`: the name (`--name`, default `axyvoracomputelabs`), optional Wi-Fi, the Bluetooth/FIDO2 switches, and the bitstream SHA-256, pinned automatically;
2. compiles with the **Huge APP** partition scheme;
3. builds the LittleFS image that holds the FPGA bitstream and writes it;
4. uploads the firmware;
5. resets the board and confirms `FPGA link OK`, the new boot key and `sk info`.

The firmware loads the bitstream into the FPGA at every power-on, so this one step also programs the FPGA. Only synthesis (Go Configure) stays manual. `shrike_config.h` can hold your Wi-Fi password and is git-ignored.

## 3. Flash the ESP32-S3 manually (Arduino IDE 2.x)

1. Boards Manager URL: `https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json`. Install **esp32 by Espressif Systems**.
2. Library Manager: install **Shrike** (by Vicharak).
3. Install the **LittleFS upload** plugin (arduino-littlefs-upload).
4. Open the sketch and set `WIFI_SSID` / `WIFI_PASS`. Wi-Fi is used only to get NTP time for TOTP.
5. Board: **ESP32S3 Dev Module**. Partition Scheme: **Huge APP (3MB No OTA/1MB SPIFFS)**. Wi-Fi + Bluetooth + crypto do not fit the default 1.25 MB app slot. For FIDO2 also set USB Mode: **USB-OTG (TinyUSB)** and `#define SHRIKE_FIDO_USB 1`.
6. Upload the **data folder**: `Ctrl+Shift+P` → *Upload LittleFS to Pico/ESP8266/ESP32*. Close the Serial Monitor first.
7. **Upload** the sketch. If the board does not enter download mode, hold BOOT, tap reset, then release BOOT.

## 4. First run

Open the Serial Monitor at 115200 baud with line ending set to *Newline*:

```
* bitstream sha256: 3f9a...                 <- copy into BITSTREAM_SHA256, re-upload sketch
* FPGA configured
* FPGA link OK (status 0x80 info 0x05)      <- v2 frames, checksum OK
=== TOTP ENROLMENT ===
secret: JBSWY3DP....                        <- add to authenticator app
enroll 123456                               <- prove it with a live code
pin 482915 -> [press button] -> totp 654321
create                                      <- press the button to approve
backup                                      <- press the button; write the key on paper
```

The firmware halts (fails closed) if the FPGA link does not return valid
checksummed frames, or if `BITSTREAM_SHA256` is set and does not match.
Check the IO planner mapping for GPIO3-6 if you see `link FAILED`.

## 5. Using it

```
pin 482915           -> "PIN OK. Press the FPGA button within 10 s"  (LED 4 Hz)
[press button]       -> "Button OK. Now enter: totp ..."              (LED solid)
totp 123456          -> "ALL 3 FACTORS OK", key decrypted, pubkey printed
sign 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
                     -> ">>> APPROVE ..."  (LED 8 Hz) -> [press button]
                     -> signature r||s + recovery id
logout
```

| Command | Needs | Button approval |
|---|---|---|
| `pin`, `totp`, `enroll`, `pub`, `status`, `logout`, `help` | none | no |
| `sign <hash>` | session + key | **yes, per signature** |
| `create`, `restore <hex>` | session, no wallet yet | yes |
| `backup` | session + key (once per wallet) | yes |
| `rewrap <newpin>` | session + key | yes (then rebuild bitstream with the new PIN) |
| `newtotp`, `wipe` | session | yes |

* **FPGA LED**: off = idle, 4 Hz = press to log in, solid = session, 8 Hz = press to approve, 1 Hz = LOCKED (power-cycle).
* PIN and TOTP failures share one budget. The FPGA backs off 2/4/8/16 s and locks after 5. Its counter only clears after a full 3-factor success.
* The ESP32 writes its failure counter to NVS **before** each attempt. After 3 failures it enforces 30 s, 1 min, 2 min ... up to about 8.5 h. A reboot restarts the wait and never skips it. Set `WIPE_AFTER_FAILS` to erase the wallet after N failures.
* Each TOTP code works once, and this is enforced across reboots.

## Security model (v2)

* **Link integrity.** Every SPI frame carries a checksum. Unlock is bound to the FPGA session id, and any bad frame locks the wallet.
* **Key at rest.** AES-256-GCM with KEK = PBKDF2-SHA256(PIN, salt, 30 000). The key is decrypted only during a session and zeroised afterwards. With `USE_EFUSE_HMAC 1`, the KEK also mixes in a read-protected eFuse HMAC key, which binds the key to this chip. This is irreversible, so read the sketch comment first.
* **Signing.** RFC 6979 deterministic ECDSA with low-S. It prints the recovery id. A compromised host cannot sign without a physical button press, but the device has no screen, so check the hash you approve on a machine you trust.
* **Bitstream pinning.** With `BITSTREAM_SHA256` set, a swapped bitstream (for example one that always reports AUTH) refuses to load.
* **Radio.** Wi-Fi is on only during NTP syncs at boot and every 6 h, and never during a session.

## Security notes (read before holding real funds)

* **Bluetooth.** Pairing uses LE Secure Connections "Just Works", because the board has no screen. That protects against eavesdropping but not against an active attacker in radio range during the very first pairing. Pair somewhere private, or build with `--no-ble`. Every action still needs the PIN and a physical button press.
* **FIDO2 credential master.** It is stored without the PIN, because security keys work without one. Enable ESP32 flash encryption, and optionally `USE_EFUSE_HMAC`.
* **Unverified parts.** The Verilog `CMD_TOUCH` change, the Bluetooth and USB-HID glue, and the whole firmware build have not run on hardware yet. The protocol cores are tested on a computer (see Tests).

This is a working learning and prototype design, **not** a certified hardware wallet:

* **The PIN is in the bitstream**, and the bitstream sits in ESP32 flash. Enable ESP32-S3 **Flash Encryption + Secure Boot + NVS encryption**. Without them, anyone with the board can read the PIN, the TOTP secret and the encrypted key. A 6-digit PIN only slows offline guessing, it does not stop it, unless the eFuse HMAC binding is on.
* The ESP32 makes the final decision, so the FPGA cannot stop malicious ESP32 firmware. That is why secure boot matters.
* `backup` prints the raw 32-byte key once. Store it offline. If NVS is erased without a backup, the funds are gone. Test with testnet or small amounts first.
* `sign` takes a 32-byte hash you compute yourself (for example a Keccak-256 hash of an Ethereum transaction or a Bitcoin sighash). It returns low-S `r||s` and the recovery id. You build the final transaction on the host.
