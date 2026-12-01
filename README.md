# Shrike-fi Three-Factor Crypto Wallet

**v2**: checksummed FPGA link, per-signature button approval, encrypted key at rest, replay-proof TOTP, reboot-proof back-off. Use the v2 Verilog and sketch together.

| Factor | What | Checked by |
|---|---|---|
| 1. Knowledge | 6-digit PIN, 2 s back-off after each miss, lock after 5 misses | **FPGA** (Verilog) |
| 2. Presence | Fresh press of a physical button wired to the FPGA within 10 s | **FPGA** (Verilog) |
| 3. Possession | 6-digit TOTP from your phone (Google Authenticator, Authy, etc.) | ESP32-S3, only while the FPGA reports AUTH |

The wallet (a secp256k1 key in ESP32 NVS) signs only during a session where all three factors passed. The session lasts 60 s and is timed by the FPGA.

```
rtl/shrikefi_3fa_gate.v                          FPGA design
firmware/ShrikeFi_3FA_Wallet/ShrikeFi_3FA_Wallet.ino   ESP32-S3 sketch
firmware/ShrikeFi_3FA_Wallet/data/               put the bitstream .bin here
```

## 0. Web login with the board as a hardware security key (v2.1)

The board is also factor 3 of a website login served by `server/app.py`:

| # | Factor | Checked by |
|---|---|---|
| 1 | Password (scrypt hashed) | server |
| 2 | 6-digit TOTP from Google Authenticator / Authy | server (replay-proof, ±30 s) |
| 3 | Shrike-fi board: device PIN in the FPGA, a button press, then a P-256 challenge signature | board signs, server verifies |

```
python3 server/app.py                         # standard library only, no pip install
open http://localhost:8080 in Chrome or Edge  # Web Serial talks to the board over USB
python3 -m unittest discover -s tests -v      # 27 tests: server end-to-end, many users at once, flasher
node --test tests/shrike_key.test.mjs         # 7 tests: board driver (reconnect, resets, several boards)
```

The board identifies itself as **axyvoracomputelabs** (`DEVICE_NAME` in the sketch). That name is the default key name when you register it, and you can rename it on the account page.

How the keys work:
* **Unlimited keys.** The board derives a separate P-256 key pair for every site and every registration from one sealed master secret. One account can register several boards and works with any of them. Register two boards so you have a backup.
* **Keys must match.** A login only succeeds if all of these hold:
  * the credential belongs to this account;
  * the signature verifies against the public key stored at registration;
  * the board recognises the credential as its own, made for this site (an HMAC inside the credential id);
  * the signature counter has gone up, which catches cloned boards.
* **Code matching.** Before every registration and sign-in, the page and the board each show a 6-digit match code derived from the challenge. Press the board's button only if the two codes match.
* **A fresh random key at every power-on.**
  * At boot, the board generates a random 32-byte seed. It is kept only in RAM and never written to flash.
  * Each application (RP id) gets its own boot key derived from that seed, so sites can't link them.
  * At sign-in, the registered credential signs that boot key, so the server can trust it.
  * While you're signed in, the page has the board sign a fresh server challenge with the boot key every 25 s (`sk ping`, no button needed).
  * If the server goes 75 s without a valid proof, or the boot key changes because the board was unplugged, restarted or swapped, the session ends.
  * Sessions created without a board (registration, recovery codes) aren't bound to a boot key and last 10 minutes at most.
* **Optional allow-list.** Set `SHRIKE_ALLOWED_DEVICES=<device id>,...` so only your own boards can register. The device id is shown in the page's board panel.
* **Recovery codes.** Ten single-use codes are issued at sign-up. Each one replaces only the hardware-key step. The password and authenticator are still required.
* **Server protections.** Lock-out after 5 failures (1 min, doubling, up to 1 h), per-IP rate limits, session rotation, a 10-minute "fresh login" requirement before removing keys, CSRF and Origin checks, a strict CSP, and an audit log.

Board flow, all driven by the page: `pin` → press the button (board unlocked for 60 s) → `sk register` / `sk auth` → compare the codes → press the button again. The wallet TOTP on the board is optional and only needed for the crypto wallet commands. The protocol is specified in `server/sk_protocol.py`, and `tools/device_sim.py` is a software model of the board.

For deployment beyond localhost: put the server behind HTTPS, then set `SHRIKE_ORIGIN=https://your.host` and `SHRIKE_RP_ID=your.host`. Credentials are bound to the RP id, so keep it stable.

### Connecting and signing in

* **Plug in, then sign in.** When the board connects, the page opens the sign-in form with your last username filled in. Sign-in goes: password, then authenticator code, then board PIN and button press. The key step starts by itself; you only compare the match codes and press the button again.
* **Reconnects by itself.** Once Chrome has permission for the board, unplugging or replugging it, a board reset or a dropped connection reconnects with no clicks. A reset gives the board a new boot key, so a signed-in session bound to the old key ends.
* **Several boards.** With several boards plugged in, the page uses the first one that answers. *Use a different board* switches to another. Many people can sign in at the same time, each with their own board. Another person's board cannot keep your session alive.
* **Busy port.** If Arduino's Serial Monitor or another tab holds the board, the page tells you so instead of hanging.
* **Late replies are dropped.** After any timeout, the page re-synchronises with the board (`sk sync`), so a late reply can never be mistaken for the next one.
* **Both local addresses work.** `localhost` and `127.0.0.1` are both accepted. Add others with `SHRIKE_EXTRA_ORIGINS`.

### Use this board as the key in your next 3FA apps

Every app gets its own independent key pair from the same board, because keys are derived per RP id (site name), and apps can't link one another's keys. To add the board to a new app:

1. **Browser.** Copy `server/static/shrike-key.js`. It is one file with no dependencies: `new ShrikeKey()`, `autoConnect()`, `unlock(pin)`, `register(rpIdHash, cdh)`, `authenticate(rpIdHash, cdh, credIds)` and `ping(rpIdHash, nonce)`, plus `state`/`approve`/`boot` events.
2. **Server.** Copy `server/sk_protocol.py` and `server/p256.py` (standard library only). Follow `server/app.py` for the routes: `/api/key/begin`, `/register/finish`, `/auth/finish` and `/presence/*`.
3. **App identity.** Give the app its own `SHRIKE_RP_ID`, for example `wallet.example.com`. The same physical board then holds a separate key for it.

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
python3 tools/flash_shrike.py --verify-only  # just check boards that are already flashed
```

For each board, the script:
1. writes `shrike_config.h`: the name (`--name`, default `axyvoracomputelabs`), optional Wi-Fi (`--wifi-ssid/--wifi-pass`), and the bitstream SHA-256, pinned automatically;
2. compiles the sketch;
3. builds the LittleFS image that holds the FPGA bitstream and writes it;
4. uploads the firmware;
5. resets the board and confirms `FPGA link OK`, the new boot key and `sk info`.

The firmware loads the bitstream into the FPGA at every power-on, so this one step also programs the FPGA. Only synthesis (Go Configure) stays manual. `shrike_config.h` can hold your Wi-Fi password and is git-ignored.

## 3. Flash the ESP32-S3 manually (Arduino IDE 2.x)

1. Boards Manager URL: `https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json`. Install **esp32 by Espressif Systems**.
2. Library Manager: install **Shrike** (by Vicharak).
3. Install the **LittleFS upload** plugin (arduino-littlefs-upload).
4. Open the sketch and set `WIFI_SSID` / `WIFI_PASS`. Wi-Fi is used only to get NTP time for TOTP.
5. Board: **ESP32S3 Dev Module**. Pick a partition scheme that includes a SPIFFS/LittleFS partition.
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

This is a working learning and prototype design, **not** a certified hardware wallet:

* **The PIN is in the bitstream**, and the bitstream sits in ESP32 flash. Enable ESP32-S3 **Flash Encryption + Secure Boot + NVS encryption**. Without them, anyone with the board can read the PIN, the TOTP secret and the encrypted key. A 6-digit PIN only slows offline guessing, it does not stop it, unless the eFuse HMAC binding is on.
* The ESP32 makes the final decision, so the FPGA cannot stop malicious ESP32 firmware. That is why secure boot matters.
* `backup` prints the raw 32-byte key once. Store it offline. If NVS is erased without a backup, the funds are gone. Test with testnet or small amounts first.
* `sign` takes a 32-byte hash you compute yourself (for example a Keccak-256 hash of an Ethereum transaction or a Bitcoin sighash). It returns low-S `r||s` and the recovery id. You build the final transaction on the host.
