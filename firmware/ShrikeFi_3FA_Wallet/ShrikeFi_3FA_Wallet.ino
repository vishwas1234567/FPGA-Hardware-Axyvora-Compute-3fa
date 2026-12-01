/* ============================================================================
 *  ShrikeFi_3FA_Wallet.ino  (v2.1)
 *  Vicharak Shrike-fi (ESP32-S3 + ForgeFPGA SLG47910)
 *
 *  Two jobs on one board, both gated by the FPGA (device PIN + button):
 *
 *  A) HARDWARE SECURITY KEY for the ShrikeFi 3FA server (server/app.py).
 *     The board is factor 3 of a website login (password, authenticator TOTP,
 *     this key). It creates an unlimited number of per-site P-256 credentials
 *     derived from one sealed master secret. Every registration and every
 *     login signature shows a 6-digit MATCH CODE and needs a button press.
 *     Protocol: server/sk_protocol.py ("sk ..." commands, "SK ..." replies).
 *     Every power-on also creates a fresh random BOOT KEY per application
 *     (RAM only). Sign-in binds the website session to it, and the page keeps
 *     proving presence with "sk ping". Unplug or restart = signed out everywhere.
 *
 *  B) secp256k1 WALLET that signs only after PIN + button + on-device TOTP,
 *     plus a button press for every signature.
 *
 *  Device login:  pin <6>  ->  press FPGA button  ->  (security key ready)
 *                                                   ->  totp <6>  (wallet only)
 *
 *  Hardening:
 *    - Checksummed FPGA frames; unlock bound to the FPGA session id; fail closed.
 *    - Wallet key and security-key master encrypted at rest with AES-256-GCM,
 *      KEK = PBKDF2(PIN, salt) [+ optional eFuse HMAC]; zeroised after the session.
 *    - Failure counters written to NVS BEFORE each attempt; PIN and TOTP have
 *      separate counters so a correct PIN cannot reset the TOTP guess budget.
 *    - Reboot-proof back-off, optional wipe after N failures.
 *    - TOTP replay protection in NVS; RFC 6979 signatures; bitstream pinning.
 *
 *  Board package : "esp32 by Espressif Systems" 3.x, board "ESP32S3 Dev Module"
 *  Library       : "Shrike" (Vicharak)
 *  FPGA design   : rtl/shrikefi_3fa_gate.v v2 (6-byte frames).
 * ==========================================================================*/

// ================================================================ settings ==
// tools/flash_shrike.py writes shrike_config.h (name, Wi-Fi, bitstream hash) so
// automated builds need no edits here. Without that file the defaults below apply.
#if __has_include("shrike_config.h")
#include "shrike_config.h"
#endif
#ifndef SHRIKE_WIFI_SSID
#define SHRIKE_WIFI_SSID "YOUR_WIFI"
#endif
#ifndef SHRIKE_WIFI_PASS
#define SHRIKE_WIFI_PASS "YOUR_PASSWORD"
#endif
#ifndef SHRIKE_BITSTREAM_SHA256
#define SHRIKE_BITSTREAM_SHA256 ""
#endif
#ifndef SHRIKE_DEVICE_NAME
#define SHRIKE_DEVICE_NAME "axyvoracomputelabs"
#endif

static const char* WIFI_SSID = SHRIKE_WIFI_SSID;  // only used for NTP (wallet TOTP)
static const char* WIFI_PASS = SHRIKE_WIFI_PASS;
static const char* NTP1      = "pool.ntp.org";
static const char* NTP2      = "time.google.com";
static const char* BITSTREAM = "/FPGA_bitstream_MCU.bin";

// SHA-256 of FPGA_bitstream_MCU.bin (64 hex). Boot prints it; paste it here.
static const char* BITSTREAM_SHA256 = SHRIKE_BITSTREAM_SHA256;

#define FW_VERSION            "2.3"
#define DEVICE_NAME           SHRIKE_DEVICE_NAME     // key name shown on the web page (no spaces)
#define POLL_MS               20      // FPGA status poll; 20 ms = instant button response

// Links to the browser / phone. Bluetooth LE: Web Bluetooth on Android + desktop Chrome.
// FIDO2 over USB: the board becomes a standard security key (passkey) for any site and
// any OS incl. iPhone/iPad over USB-C. It needs the ESP32-S3's NATIVE USB pins (GPIO19/20)
// wired to a USB connector and Tools > USB Mode = "USB-OTG (TinyUSB)".
#ifndef SHRIKE_BLE
#define SHRIKE_BLE            1
#endif
#ifndef SHRIKE_FIDO_USB
#define SHRIKE_FIDO_USB       0
#endif
#define VAULT_SLOTS           32      // authenticator accounts stored on the board
#define PBKDF2_ITERS          30000   // ~1 s on ESP32-S3
#define FREE_FAILS            3       // failures before the persistent back-off starts
#define WIPE_AFTER_FAILS      0       // 0 = never; e.g. 20 = erase everything after 20 failures
#define ALLOW_REPEAT_BACKUP   0       // 0 = wallet 'backup' works once
#define CONFIRM_TIMEOUT_MS    15000   // must match CONFIRM_MS in the Verilog
#define NTP_RESYNC_MS         (6UL * 3600UL * 1000UL)

// Optional: bind secrets to this chip with an eFuse HMAC key (IRREVERSIBLE).
#define USE_EFUSE_HMAC        0
#define EFUSE_HMAC_KEY_ID     HMAC_KEY4

// ================================================================ includes ==
#include <Arduino.h>
#include <SPI.h>
#include <LittleFS.h>
#include <WiFi.h>
#include <Preferences.h>
#include <time.h>
#include <ShrikeFlash.h>
#include "esp_random.h"
#include "esp_sntp.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "mbedtls/gcm.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/bignum.h"
#include "mbedtls/platform_util.h"
#include "keccak.h"
#include "ctap_core.h"
#include "shrike_types.h"      // types used in function signatures (Arduino prototype pitfall)

// ---- output: everything goes to USB serial; protocol lines also go over Bluetooth ----
enum CmdSource : uint8_t { SRC_USB = 0, SRC_BLE = 1 };
CmdSource cmdSource = SRC_USB;          // where the command being handled came from
bool bleLinkUp();                       // ble_link.ino
void bleSendLine(const char* s, size_t n);

class TeeOut : public Print {
 public:
  size_t write(uint8_t c) override {
    Serial.write(c);
    if (n < sizeof(line) - 1) line[n++] = (char)c;
    if (c == '\n') flushLine();
    return 1;
  }
  size_t write(const uint8_t* b, size_t len) override {
    for (size_t i = 0; i < len; i++) write(b[i]);
    return len;
  }
 private:
  // Bluetooth gets: async events (SK EVT ...) always, and everything printed while
  // handling a command that came in over Bluetooth. Replies to USB commands (which
  // can include secrets, e.g. 'backup') never leave over the radio.
  void flushLine() {
    bool evt = n >= 6 && memcmp(line, "SK EVT", 6) == 0;
    if (bleLinkUp() && (evt || cmdSource == SRC_BLE)) bleSendLine(line, n);
    n = 0;
  }
  char line[4608];                      // longest reply: "otp list" with 32 accounts
  size_t n = 0;
};
TeeOut Out;
#if USE_EFUSE_HMAC
#include "esp_hmac.h"
#endif

#define PIN_FPGA_EN    9
#define PIN_FPGA_PWR   8
#define PIN_FPGA_SS   10
#define PIN_FPGA_SCK  12
#define PIN_FPGA_MOSI 11
#define PIN_FPGA_MISO 13
#define PIN_MCU_LED   21
#define FPGA_SPI_HZ   1000000

#define CMD_VERIFY   0x01
#define CMD_STATUS   0x02
#define CMD_LOGOUT   0x03
#define CMD_PENALIZE 0x04
#define CMD_SUCCESS  0x05
#define CMD_ARM      0x06
#define CMD_CONSUME  0x07
#define CMD_TOUCH    0x08   // presence-only confirmation (FIDO2 "user present"), no PIN needed

#define ST_ALIVE   0x80
#define ST_LOCKED  0x08
#define ST_BTN     0x04
#define ST_AUTH    0x02
#define ST_WAIT    0x01
#define INF_BACKOFF 0x80
#define INF_CONFIRM 0x10
#define INF_ARMED   0x08
#define INF_MAGIC   0x05

#define BLOB_VER   2
#define BLOB_LEN   (1 + 16 + 12 + 32 + 16)    // ver | salt | nonce | ct | tag
static const char AAD_TAG[] = "ShrikeFi-3FA-v2";

// ================================================================= globals ==
ShrikeFlash fpga(PIN_FPGA_EN, PIN_FPGA_PWR, PIN_FPGA_SS,
                 PIN_FPGA_SCK, PIN_FPGA_MOSI, PIN_FPGA_MISO);
Preferences prefs;

uint8_t  totpKey[20];
bool     enrolled        = false;

char     pendingPin[7]   = {0};    // held from PIN OK until the device session ends
bool     pinPending      = false;
uint8_t  pinSid          = 0;
bool     devAuth         = false;  // PIN + button passed (security-key session)
uint8_t  devSid          = 0;
bool     sessionOk       = false;  // + on-device TOTP (wallet session)
bool     keyLoaded       = false;
bool     bitstreamPinned = false;

uint8_t  skMaster[32];
bool     skLoaded        = false;

// New random seed at EVERY power-on, kept only in RAM and never written to flash.
// Each application (rpId) gets its own boot key derived from it; the registered
// credential vouches for that key at sign-in, and the server then requires
// presence proofs from it. Power off = key gone = every session ends.
uint8_t  bootSeed[32];
char     bootTag[9];       // short id of this power-on, for display

uint32_t penaltyUntil    = 0;
uint8_t  lastStatus      = 0;
uint32_t lastNtpMs       = 0;

mbedtls_ecp_group grp;     // secp256k1 (wallet)
mbedtls_ecp_group grpR;    // secp256r1 / P-256 (security key)
mbedtls_mpi       privD;
mbedtls_ecp_point pubQ;

char   lineBuf[2048];                // = sk_protocol.LINE_MAX; sk auth is 202 chars, eth sign up to ~1.9 kB
size_t lineLen = 0;
bool   lineOverflow = false;

// ================================================================= helpers ==
static void wipe(void* p, size_t n) { mbedtls_platform_zeroize(p, n); }

static int hwRng(void*, unsigned char* out, size_t len) {
  esp_fill_random(out, len);
  return 0;
}
static void radioOn()  { WiFi.mode(WIFI_STA); delay(50); }
static void radioOff() { WiFi.disconnect(true); WiFi.mode(WIFI_OFF); }

[[noreturn]] static void halt(const char* msg) {
  Out.println(msg);
  while (true) delay(1000);
}

static void printHex(const char* label, const uint8_t* b, size_t n) {
  if (label) Out.print(label);
  for (size_t i = 0; i < n; i++) Out.printf("%02x", b[i]);
  Out.println();
}
static void hexOut(const uint8_t* b, size_t n) {
  for (size_t i = 0; i < n; i++) Out.printf("%02x", b[i]);
}

static int hexNib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool hexToBytes(const char* h, uint8_t* out, size_t n) {
  if (strlen(h) != n * 2) return false;
  for (size_t i = 0; i < n; i++) {
    int a = hexNib(h[2 * i]), b = hexNib(h[2 * i + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = (uint8_t)((a << 4) | b);
  }
  return true;
}

// split "a b c" into up to n tokens (modifies buffer)
static int splitArgs(char* s, char** tok, int n) {
  int k = 0;
  while (*s && k < n) {
    while (*s == ' ') s++;
    if (!*s) break;
    tok[k++] = s;
    while (*s && *s != ' ') s++;
    if (*s) *s++ = 0;
  }
  return k;
}

static bool parse6(const char* s, char out[7]) {
  if (strlen(s) != 6) return false;
  for (int i = 0; i < 6; i++) { if (s[i] < '0' || s[i] > '9') return false; out[i] = s[i]; }
  out[6] = 0;
  return true;
}

static void skErr(const char* reason) { Out.printf("SK ERR %s\n", reason); }

// ========================================================= SHA-256 / HMAC ==
static void sha256(const uint8_t* const* parts, const size_t* lens, int n, uint8_t out[32]) {
  mbedtls_sha256_context c; mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0);
  for (int i = 0; i < n; i++) mbedtls_sha256_update(&c, parts[i], lens[i]);
  mbedtls_sha256_finish(&c, out); mbedtls_sha256_free(&c);
}

static void hmac256(const uint8_t* key, size_t klen, const uint8_t* const* parts,
                    const size_t* lens, int n, uint8_t out[32]) {
  mbedtls_md_context_t c; mbedtls_md_init(&c);
  mbedtls_md_setup(&c, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&c, key, klen);
  for (int i = 0; i < n; i++) mbedtls_md_hmac_update(&c, parts[i], lens[i]);
  mbedtls_md_hmac_finish(&c, out);
  mbedtls_md_free(&c);
}

// =============================================================== FPGA link ==

FpgaResp fpgaXfer(uint8_t cmd, uint32_t arg24) {
  uint8_t tx[6] = { cmd, (uint8_t)(arg24 >> 16), (uint8_t)(arg24 >> 8), (uint8_t)arg24, 0, 0 };
  tx[4] = 0xA5 ^ tx[0] ^ tx[1] ^ tx[2] ^ tx[3];
  uint8_t rx[6];
  SPI.beginTransaction(SPISettings(FPGA_SPI_HZ, MSBFIRST, SPI_MODE0));
  digitalWrite(PIN_FPGA_SS, LOW);
  delayMicroseconds(5);
  for (int i = 0; i < 6; i++) rx[i] = SPI.transfer(tx[i]);
  delayMicroseconds(5);
  digitalWrite(PIN_FPGA_SS, HIGH);
  SPI.endTransaction();
  wipe(tx, sizeof(tx));
  delayMicroseconds(50);

  uint8_t chk = 0x5A ^ rx[0] ^ rx[1] ^ rx[2] ^ rx[3] ^ rx[4];
  FpgaResp r;
  r.status  = rx[0];
  r.info    = rx[1];
  r.sid     = rx[2];
  r.timerMs = (uint16_t)((rx[3] << 8) | rx[4]);
  r.ok      = (rx[0] & ST_ALIVE) && ((rx[1] & 0x07) == INF_MAGIC) && (rx[5] == chk);
  return r;
}

FpgaResp fpgaStatus() { return fpgaXfer(CMD_STATUS); }
FpgaResp fpgaCommand(uint8_t cmd) { fpgaXfer(cmd); return fpgaStatus(); }

bool devLive(const FpgaResp& r) {
  return devAuth && r.ok && (r.status & ST_AUTH) && r.sid == devSid;
}
bool sessionLive(const FpgaResp& r) { return sessionOk && devLive(r); }

// ============================================================ NVS counters ==
uint32_t pinFails()  { return prefs.getUInt("fails", 0); }
uint32_t totpFails() { return prefs.getUInt("tfails", 0); }

uint32_t penaltyFor(uint32_t f) {               // 30 s, 1 min, 2 min ... ~8.5 h
  if (f < FREE_FAILS) return 0;
  uint32_t sh = f - FREE_FAILS; if (sh > 10) sh = 10;
  return 30000UL << sh;
}

void armPenalty() {
  uint32_t a = penaltyFor(pinFails()), b = penaltyFor(totpFails());
  uint32_t p = a > b ? a : b;
  penaltyUntil = p ? millis() + p : 0;
}

uint32_t penaltyLeftMs() {
  if (penaltyUntil == 0) return 0;
  int32_t left = (int32_t)(penaltyUntil - millis());
  if (left <= 0) { penaltyUntil = 0; return 0; }
  return (uint32_t)left;
}

void factoryWipe(const char* why) {
  Out.printf("!!! %s - erasing wallet, security-key master, TOTP secret and counters\n", why);
  fpgaXfer(CMD_LOGOUT);
  prefs.clear();
  delay(200);
  ESP.restart();
}

void checkWipe() {
#if WIPE_AFTER_FAILS > 0
  if (pinFails() + totpFails() >= WIPE_AFTER_FAILS) factoryWipe("failure limit reached");
#endif
}

// ============================================================ session end ==
void endSession(const char* msg) {
  bool wasDev = devAuth;
  wipe(pendingPin, sizeof(pendingPin));
  wipe(skMaster, sizeof(skMaster));
  pinPending = devAuth = sessionOk = skLoaded = false;
  if (keyLoaded) { mbedtls_mpi_free(&privD); mbedtls_mpi_init(&privD); keyLoaded = false; }
  digitalWrite(PIN_MCU_LED, LOW);
  if (msg) Out.println(msg);
  if (wasDev) Out.println("SK EVT locked");
}

void logout(const char* msg) {
  FpgaResp r = fpgaCommand(CMD_LOGOUT);
  if (r.ok && (r.status & (ST_AUTH | ST_WAIT))) fpgaXfer(CMD_LOGOUT);
  endSession(msg);
}

// called once when the FPGA reports the button press for our PIN
static bool skEnsureMaster();
void bleBegin(); void blePoll(); void fidoBegin(); void fidoPoll();
void onDeviceAuth(const FpgaResp& r) {
  devAuth = true;
  devSid  = r.sid;
  prefs.putUInt("fails", 0);               // PIN + presence proven
  fpgaXfer(CMD_SUCCESS);
  Out.printf("Button OK - board unlocked for %u s. Security key ready.\n", r.timerMs / 1000);
  if (enrolled) Out.println("For the wallet also enter:  totp <6 digits>");
  Out.println("SK EVT ready");
  digitalWrite(PIN_MCU_LED, HIGH);
  // decrypt the key master now (PBKDF2 ~1 s) so register/sign-in answer instantly
  if (prefs.isKey("skm")) skEnsureMaster();
}

// =================================================================== TOTP ==
uint32_t totpAt(uint64_t step) {
  uint8_t msg[8];
  for (int i = 7; i >= 0; i--) { msg[i] = step & 0xFF; step >>= 8; }
  uint8_t h[20];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1),
                  totpKey, sizeof(totpKey), msg, 8, h);
  int o = h[19] & 0x0F;
  uint32_t bin = ((uint32_t)(h[o] & 0x7F) << 24) | ((uint32_t)h[o + 1] << 16) |
                 ((uint32_t)h[o + 2] << 8) | h[o + 3];
  wipe(h, sizeof(h));
  return bin % 1000000;
}

bool timeValid() { return time(nullptr) > 1700000000; }

bool totpMatch(uint32_t code, uint64_t& matched) {
  uint64_t now  = (uint64_t)time(nullptr) / 30;
  uint64_t last = prefs.getULong64("tstep", 0);
  bool hit = false;
  for (int d = -1; d <= 1; d++) {
    uint64_t step = now + d;
    uint32_t diff = totpAt(step) ^ code;
    bool eq = (diff == 0) & (step > last);
    if (eq && !hit) { hit = true; matched = step; }
  }
  return hit;
}

String base32(const uint8_t* d, size_t n) {
  const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  String s; uint32_t buf = 0; int bits = 0;
  for (size_t i = 0; i < n; i++) {
    buf = (buf << 8) | d[i]; bits += 8;
    while (bits >= 5) { s += A[(buf >> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) s += A[(buf << (5 - bits)) & 31];
  return s;
}

void showTotpSecret() {
  String b = base32(totpKey, sizeof(totpKey));
  Out.println("\n=== WALLET TOTP ENROLMENT (only needed for the wallet) ===");
  Out.print("secret: "); Out.println(b);
  Out.print("otpauth://totp/ShrikeFi:wallet?secret="); Out.print(b);
  Out.println("&issuer=ShrikeFi&algorithm=SHA1&digits=6&period=30");
  Out.println("Then:  enroll <6-digit code from the app>\n");
}

void totpInit() {
  if (prefs.getBytes("totp", totpKey, 20) != 20) {
    esp_fill_random(totpKey, 20);                  // radio is on during setup()
    prefs.putBytes("totp", totpKey, 20);
    prefs.putBool("enrolled", false);
  }
  enrolled = prefs.getBool("enrolled", false);
  if (!enrolled && prefs.getBool("totpShown", false)) {   // migrate v1
    enrolled = true;
    prefs.putBool("enrolled", true);
    prefs.remove("totpShown");
  }
  if (prefs.isKey("pfails")) prefs.remove("pfails");
  if (!enrolled) showTotpSecret();
}

// ====================================================== sealed secrets ==
static bool pbkdf2(const uint8_t* pw, size_t pwLen, const uint8_t* salt, size_t saltLen,
                   uint32_t iters, uint8_t out[32]) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_context_t c;
  mbedtls_md_init(&c);
  if (mbedtls_md_setup(&c, md, 1) != 0) { mbedtls_md_free(&c); return false; }
  uint8_t u[32];
  const uint8_t blk[4] = { 0, 0, 0, 1 };
  mbedtls_md_hmac_starts(&c, pw, pwLen);
  mbedtls_md_hmac_update(&c, salt, saltLen);
  mbedtls_md_hmac_update(&c, blk, 4);
  mbedtls_md_hmac_finish(&c, u);
  memcpy(out, u, 32);
  for (uint32_t i = 1; i < iters; i++) {
    mbedtls_md_hmac_reset(&c);
    mbedtls_md_hmac_update(&c, u, 32);
    mbedtls_md_hmac_finish(&c, u);
    for (int j = 0; j < 32; j++) out[j] ^= u[j];
    if ((i & 1023) == 0) yield();
  }
  wipe(u, sizeof(u));
  mbedtls_md_free(&c);
  return true;
}

static bool deriveKek(const char* pin, const uint8_t salt[16], uint8_t kek[32]) {
#if USE_EFUSE_HMAC
  uint8_t msg[16 + 6], pw[32];
  memcpy(msg, salt, 16); memcpy(msg + 16, pin, 6);
  bool ok = esp_hmac_calculate(EFUSE_HMAC_KEY_ID, msg, sizeof(msg), pw) == ESP_OK;
  wipe(msg, sizeof(msg));
  if (!ok) { Out.println("! eFuse HMAC failed (key not burned?)"); return false; }
  ok = pbkdf2(pw, 32, salt, 16, PBKDF2_ITERS, kek);
  wipe(pw, sizeof(pw));
  return ok;
#else
  return pbkdf2((const uint8_t*)pin, 6, salt, 16, PBKDF2_ITERS, kek);
#endif
}

// AAD = tag || nvs name || extra  (binds each blob to its purpose)
static size_t buildAad(const char* name, const uint8_t* x, size_t xl, uint8_t* aad) {
  size_t n = sizeof(AAD_TAG) - 1, nl = strlen(name);
  memcpy(aad, AAD_TAG, n);
  memcpy(aad + n, name, nl); n += nl;
  if (x && xl) { memcpy(aad + n, x, xl); n += xl; }
  return n;
}

bool unsealBlob(const char* name, const char* pin, uint8_t out[32], const uint8_t* x, size_t xl) {
  uint8_t blob[BLOB_LEN], kek[32], aad[96];
  if (prefs.getBytes(name, blob, BLOB_LEN) != BLOB_LEN || blob[0] != BLOB_VER) return false;
  bool ok = deriveKek(pin, blob + 1, kek);
  if (ok) {
    size_t al = buildAad(name, x, xl, aad);
    mbedtls_gcm_context g; mbedtls_gcm_init(&g);
    ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, kek, 256) == 0 &&
         mbedtls_gcm_auth_decrypt(&g, 32, blob + 17, 12, aad, al, blob + 61, 16, blob + 29, out) == 0;
    mbedtls_gcm_free(&g);
  }
  wipe(kek, sizeof(kek));
  wipe(blob, sizeof(blob));
  if (!ok) wipe(out, 32);
  return ok;
}

// encrypt under this PIN with a fresh salt + nonce, single atomic NVS write, read back
bool sealBlob(const char* name, const char* pin, const uint8_t d[32], const uint8_t* x, size_t xl) {
  uint8_t blob[BLOB_LEN], kek[32], aad[96], chk[32];
  blob[0] = BLOB_VER;
  esp_fill_random(blob + 1, 16 + 12);
  bool ok = deriveKek(pin, blob + 1, kek);
  if (ok) {
    size_t al = buildAad(name, x, xl, aad);
    mbedtls_gcm_context g; mbedtls_gcm_init(&g);
    ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, kek, 256) == 0 &&
         mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, 32, blob + 17, 12,
                                   aad, al, d, blob + 29, 16, blob + 61) == 0;
    mbedtls_gcm_free(&g);
  }
  wipe(kek, sizeof(kek));
  ok = ok && prefs.putBytes(name, blob, BLOB_LEN) == BLOB_LEN;
  wipe(blob, sizeof(blob));
  ok = ok && unsealBlob(name, pin, chk, x, xl) && memcmp(chk, d, 32) == 0;
  wipe(chk, sizeof(chk));
  return ok;
}

// ================================================================ wallet ==
bool walletExists() { return prefs.isKey("wkey") || prefs.isKey("priv"); }

bool pubFromPriv(mbedtls_ecp_group* g, const mbedtls_mpi* d, mbedtls_ecp_point* Q, uint8_t pub[65]) {
  size_t len = 0;
  return mbedtls_ecp_mul(g, Q, d, &g->G, hwRng, nullptr) == 0 &&
         mbedtls_ecp_point_write_binary(g, Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, pub, 65) == 0 &&
         len == 65;
}

bool unsealKey(const char* pin) {
  uint8_t pub[65], d[32], chk[65];
  if (prefs.getBytes("pub", pub, 65) != 65) { Out.println("! wallet record corrupt"); return false; }
  Out.println("* decrypting wallet key...");
  bool ok = unsealBlob("wkey", pin, d, pub, 65);
  if (ok) {
    mbedtls_mpi_free(&privD); mbedtls_mpi_init(&privD);
    ok = mbedtls_mpi_read_binary(&privD, d, 32) == 0 &&
         mbedtls_ecp_check_privkey(&grp, &privD) == 0 &&
         pubFromPriv(&grp, &privD, &pubQ, chk) && memcmp(chk, pub, 65) == 0;
    if (!ok) { mbedtls_mpi_free(&privD); mbedtls_mpi_init(&privD); }
  }
  wipe(d, sizeof(d));
  keyLoaded = ok;
  return ok;
}

bool sealKey(const char* pin, const uint8_t d[32]) {
  mbedtls_mpi tmp; mbedtls_mpi_init(&tmp);
  mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
  uint8_t pub[65];
  bool ok = mbedtls_mpi_read_binary(&tmp, d, 32) == 0 &&
            mbedtls_ecp_check_privkey(&grp, &tmp) == 0 &&
            pubFromPriv(&grp, &tmp, &Q, pub);
  mbedtls_mpi_free(&tmp);
  mbedtls_ecp_point_free(&Q);
  if (!ok) { Out.println("! invalid private key"); return false; }
  Out.println("* encrypting wallet key...");
  ok = prefs.putBytes("pub", pub, 65) == 65 && sealBlob("wkey", pin, d, pub, 65);
  if (!ok) { Out.println("! could not store wallet key"); return false; }
  prefs.remove("priv");                       // drop any v1 plaintext key
  return unsealKey(pin);
}

bool migrateLegacyKey(const char* pin) {
  uint8_t d[32];
  if (prefs.getBytes("priv", d, 32) != 32) return false;
  Out.println("* found v1 plaintext key - encrypting it with your PIN");
  bool ok = sealKey(pin, d);
  wipe(d, sizeof(d));
  return ok;
}

// ============================================================ approvals ==
bool buttonConfirm(const char* what) {
  fpgaXfer(CMD_CONSUME);
  FpgaResp r = fpgaCommand(CMD_ARM);
  if (!devLive(r) || !(r.info & INF_ARMED)) {
    Out.println("! could not arm approval (session ended?)");
    return false;
  }
  Out.printf(">>> APPROVE: %s\n>>> press the FPGA button within %d s "
                "(LED fast blink). Send any line to cancel.\n", what, CONFIRM_TIMEOUT_MS / 1000);
  uint32_t t0 = millis();
  bool approved = false;
  while (millis() - t0 < CONFIRM_TIMEOUT_MS + 500) {
    if (Serial.available()) {
      while (Serial.available()) Serial.read();
      Out.println("* cancelled");
      break;
    }
    r = fpgaStatus();
    if (!devLive(r)) { Out.println("! session ended"); break; }
    if (r.info & INF_CONFIRM) { approved = true; break; }
    if (!(r.info & INF_ARMED)) { Out.println("! approval timed out"); break; }
    delay(20);
  }
  r = fpgaCommand(CMD_CONSUME);
  return approved && devLive(r);
}

// ======================================================= wallet ECDSA ==
int recoveryId(const mbedtls_mpi* r, const mbedtls_mpi* s, const uint8_t hash[32]) {
  mbedtls_mpi e, rinv, u1, u2, alpha, beta, y, ex;
  mbedtls_ecp_point R, Q;
  mbedtls_mpi* all[] = { &e, &rinv, &u1, &u2, &alpha, &beta, &y, &ex };
  for (auto m : all) mbedtls_mpi_init(m);
  mbedtls_ecp_point_init(&R); mbedtls_ecp_point_init(&Q);
  int out = -1, rc = 0;

  rc |= mbedtls_mpi_read_binary(&e, hash, 32);
  rc |= mbedtls_mpi_mod_mpi(&e, &e, &grp.N);
  rc |= mbedtls_mpi_inv_mod(&rinv, r, &grp.N);
  rc |= mbedtls_mpi_mul_mpi(&u1, s, &rinv);   rc |= mbedtls_mpi_mod_mpi(&u1, &u1, &grp.N);
  rc |= mbedtls_mpi_mul_mpi(&u2, &e, &rinv);  rc |= mbedtls_mpi_mod_mpi(&u2, &u2, &grp.N);
  rc |= mbedtls_mpi_sub_mpi(&u2, &grp.N, &u2); rc |= mbedtls_mpi_mod_mpi(&u2, &u2, &grp.N);
  rc |= mbedtls_mpi_mul_mpi(&alpha, r, r);     rc |= mbedtls_mpi_mod_mpi(&alpha, &alpha, &grp.P);
  rc |= mbedtls_mpi_mul_mpi(&alpha, &alpha, r); rc |= mbedtls_mpi_add_int(&alpha, &alpha, 7);
  rc |= mbedtls_mpi_mod_mpi(&alpha, &alpha, &grp.P);
  rc |= mbedtls_mpi_add_int(&ex, &grp.P, 1);   rc |= mbedtls_mpi_shift_r(&ex, 2);
  rc |= mbedtls_mpi_exp_mod(&beta, &alpha, &ex, &grp.P, nullptr);

  for (int rec = 0; rc == 0 && rec < 2; rec++) {
    mbedtls_mpi_copy(&y, &beta);
    if (mbedtls_mpi_get_bit(&y, 0) != rec) mbedtls_mpi_sub_mpi(&y, &grp.P, &y);
    uint8_t pt[65]; pt[0] = 0x04;
    if (mbedtls_mpi_write_binary(r, pt + 1, 32) || mbedtls_mpi_write_binary(&y, pt + 33, 32)) break;
    if (mbedtls_ecp_point_read_binary(&grp, &R, pt, 65)) continue;
    if (mbedtls_ecp_muladd(&grp, &Q, &u1, &R, &u2, &grp.G)) continue;
    if (mbedtls_ecp_point_cmp(&Q, &pubQ) == 0) { out = rec; break; }
  }
  for (auto m : all) mbedtls_mpi_free(m);
  mbedtls_ecp_point_free(&R); mbedtls_ecp_point_free(&Q);
  return out;
}

// ======================================================== security key ==
// scalar = HMAC(master, label || [rp32] || [nonce16] || ctr), first one in [1, n-1]
static bool skDerive(const char* label, const uint8_t* rp, const uint8_t* nonce, mbedtls_mpi* d) {
  for (uint8_t ctr = 0; ctr < 16; ctr++) {
    const uint8_t* parts[4]; size_t lens[4]; int n = 0;
    parts[n] = (const uint8_t*)label; lens[n++] = strlen(label);
    if (rp)    { parts[n] = rp;    lens[n++] = 32; }
    if (nonce) { parts[n] = nonce; lens[n++] = 16; }
    parts[n] = &ctr; lens[n++] = 1;
    uint8_t out[32];
    hmac256(skMaster, 32, parts, lens, n, out);
    int rc = mbedtls_mpi_read_binary(d, out, 32);
    wipe(out, sizeof(out));
    if (rc == 0 && mbedtls_ecp_check_privkey(&grpR, d) == 0) return true;
  }
  return false;
}

// per-power-on, per-application boot key: HMAC(bootSeed, "SK-boot" || rp || ctr)
static bool skBootKey(const uint8_t rp[32], mbedtls_mpi* d, uint8_t pub[65]) {
  const char* label = "SK-boot";
  for (uint8_t ctr = 0; ctr < 16; ctr++) {
    const uint8_t* parts[3] = { (const uint8_t*)label, rp, &ctr };
    size_t lens[3] = { strlen(label), 32, 1 };
    uint8_t out[32];
    hmac256(bootSeed, 32, parts, lens, 3, out);
    int rc = mbedtls_mpi_read_binary(d, out, 32);
    wipe(out, sizeof(out));
    if (rc == 0 && mbedtls_ecp_check_privkey(&grpR, d) == 0) {
      mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
      bool ok = pubFromPriv(&grpR, d, &Q, pub);
      mbedtls_ecp_point_free(&Q);
      return ok;
    }
  }
  return false;
}

static void bootIdOf(const uint8_t pub[65], char out[9]) {
  uint8_t h[32];
  const uint8_t* p[1] = { pub }; size_t l[1] = { 65 };
  sha256(p, l, 1, h);
  snprintf(out, 9, "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
}

static void skCredMac(const uint8_t rp[32], const uint8_t nonce[16], uint8_t mac[16]) {
  const char* label = "SK-id";
  const uint8_t* parts[3] = { (const uint8_t*)label, rp, nonce };
  size_t lens[3] = { strlen(label), 32, 16 };
  uint8_t out[32];
  hmac256(skMaster, 32, parts, lens, 3, out);
  memcpy(mac, out, 16);
  wipe(out, sizeof(out));
}

static bool skSign(const mbedtls_mpi* d, const uint8_t digest[32], uint8_t sig[64]) {
  mbedtls_mpi r, s; mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
  bool ok = mbedtls_ecdsa_sign_det_ext(&grpR, &r, &s, d, digest, 32, MBEDTLS_MD_SHA256, hwRng, nullptr) == 0 &&
            mbedtls_mpi_write_binary(&r, sig, 32) == 0 && mbedtls_mpi_write_binary(&s, sig + 32, 32) == 0;
  mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
  return ok;
}

static void matchCode(const uint8_t rp[32], const uint8_t cdh[32], char out[7]) {
  const char* tag = "ShrikeFi-match";
  const uint8_t* parts[3] = { (const uint8_t*)tag, rp, cdh };
  size_t lens[3] = { strlen(tag), 32, 32 };
  uint8_t h[32];
  sha256(parts, lens, 3, h);
  uint32_t v = ((uint32_t)h[0] << 24) | ((uint32_t)h[1] << 16) | ((uint32_t)h[2] << 8) | h[3];
  snprintf(out, 7, "%06lu", (unsigned long)(v % 1000000UL));
}

// unseal the master secret, creating it (and the attestation key) on first use
static bool skEnsureMaster() {
  if (skLoaded) return true;
  if (prefs.isKey("skm")) {
    Out.println("* decrypting security-key master...");
    skLoaded = unsealBlob("skm", pendingPin, skMaster, nullptr, 0);
    if (!skLoaded) Out.println("! master did not decrypt with this PIN (bitstream PIN changed?)");
    return skLoaded;
  }
  Out.println("* first use: creating security-key master secret");
  radioOn();
  esp_fill_random(skMaster, 32);
  radioOff();
  if (!sealBlob("skm", pendingPin, skMaster, nullptr, 0)) { wipe(skMaster, 32); return false; }
  mbedtls_mpi a; mbedtls_mpi_init(&a);
  mbedtls_ecp_point A; mbedtls_ecp_point_init(&A);
  uint8_t attpub[65];
  bool ok = skDerive("SK-att", nullptr, nullptr, &a) && pubFromPriv(&grpR, &a, &A, attpub) &&
            prefs.putBytes("skatt", attpub, 65) == 65;
  mbedtls_mpi_free(&a); mbedtls_ecp_point_free(&A);
  skLoaded = ok;
  return ok;
}

void skInfo() {
  uint8_t attpub[65], did[32];
  bool have = prefs.getBytes("skatt", attpub, 65) == 65;
  Out.printf("SK OK info fw=%s name=%s device=", FW_VERSION, DEVICE_NAME);
  if (have) {
    const uint8_t* p[1] = { attpub }; size_t l[1] = { 65 };
    sha256(p, l, 1, did);
    hexOut(did, 16);
    Out.print(" attpub="); hexOut(attpub, 65);
  } else {
    Out.print("none attpub=none");
  }
  Out.printf(" counter=%lu ready=%d boot=%s\n", (unsigned long)prefs.getUInt("skctr", 0),
                devLive(fpgaStatus()) ? 1 : 0, bootTag);
}

// sk register <rpIdHash> <clientDataHash>
void skRegister(char* args) {
  char* t[3];
  uint8_t rp[32], cdh[32];
  if (splitArgs(args, t, 3) != 2 || !hexToBytes(t[0], rp, 32) || !hexToBytes(t[1], cdh, 32))
    return skErr("bad-args");
  if (!devLive(fpgaStatus())) return skErr("device-locked");
  if (!skEnsureMaster()) return skErr("master-unavailable");

  char code[7]; matchCode(rp, cdh, code);
  Out.printf("SK EVT approve code=%s\n", code);
  char what[80];
  snprintf(what, sizeof(what), "REGISTER security key - match code %.3s %.3s", code, code + 3);
  if (!buttonConfirm(what)) return skErr("not-approved");

  uint8_t cred[32], pub[65], attpub[65], dig[32], sig[64], attsig[64];
  esp_fill_random(cred, 16);
  skCredMac(rp, cred, cred + 16);

  mbedtls_mpi d, a; mbedtls_mpi_init(&d); mbedtls_mpi_init(&a);
  mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
  bool ok = skDerive("SK-key", rp, cred, &d) && pubFromPriv(&grpR, &d, &Q, pub) &&
            skDerive("SK-att", nullptr, nullptr, &a) &&
            prefs.getBytes("skatt", attpub, 65) == 65;
  if (ok) {
    const uint8_t zero = 0x00;
    const uint8_t* parts[5] = { &zero, rp, cdh, cred, pub };
    size_t lens[5] = { 1, 32, 32, 32, 65 };
    sha256(parts, lens, 5, dig);
    ok = skSign(&a, dig, attsig) && skSign(&d, dig, sig);
  }
  mbedtls_mpi_free(&d); mbedtls_mpi_free(&a); mbedtls_ecp_point_free(&Q);
  if (!ok) return skErr("crypto-failed");

  Out.print("SK OK reg cred="); hexOut(cred, 32);
  Out.print(" pub=");    hexOut(pub, 65);
  Out.print(" attpub="); hexOut(attpub, 65);
  Out.print(" attsig="); hexOut(attsig, 64);
  Out.print(" sig=");    hexOut(sig, 64);
  Out.printf(" code=%s\n", code);
}

// sk auth <rpIdHash> <clientDataHash> <credId>
void skAuth(char* args) {
  char* t[4];
  uint8_t rp[32], cdh[32], cred[32], mac[16];
  if (splitArgs(args, t, 4) != 3 || !hexToBytes(t[0], rp, 32) || !hexToBytes(t[1], cdh, 32) ||
      !hexToBytes(t[2], cred, 32))
    return skErr("bad-args");
  if (!devLive(fpgaStatus())) return skErr("device-locked");
  if (!skEnsureMaster()) return skErr("master-unavailable");

  // the key must match: made by THIS board for THIS site
  skCredMac(rp, cred, mac);
  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) diff |= mac[i] ^ cred[16 + i];
  if (diff) return skErr("unknown-credential");

  char code[7]; matchCode(rp, cdh, code);
  Out.printf("SK EVT approve code=%s\n", code);
  char what[80];
  snprintf(what, sizeof(what), "SIGN IN - match code %.3s %.3s", code, code + 3);
  if (!buttonConfirm(what)) return skErr("not-approved");

  uint32_t ctr = prefs.getUInt("skctr", 0) + 1;
  if (prefs.putUInt("skctr", ctr) == 0) return skErr("nvs-failed");   // counter first

  // this power-on's boot key for this application, vouched for by the credential
  uint8_t bootPub[65];
  mbedtls_mpi b; mbedtls_mpi_init(&b);
  bool bok = skBootKey(rp, &b, bootPub);
  mbedtls_mpi_free(&b);
  if (!bok) return skErr("boot-key-failed");

  uint8_t flags = 0x15, ctrBe[4] = { (uint8_t)(ctr >> 24), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 8), (uint8_t)ctr };
  const uint8_t* parts[5] = { rp, &flags, ctrBe, cdh, bootPub };
  size_t lens[5] = { 32, 1, 4, 32, 65 };
  uint8_t dig[32], sig[64];
  sha256(parts, lens, 5, dig);

  mbedtls_mpi d; mbedtls_mpi_init(&d);
  bool ok = skDerive("SK-key", rp, cred, &d) && skSign(&d, dig, sig);
  mbedtls_mpi_free(&d);
  if (!ok) return skErr("crypto-failed");

  char bid[9]; bootIdOf(bootPub, bid);
  Out.printf("* signed in; this power-on's key for the site: %s\n", bid);
  Out.print("SK OK auth cred="); hexOut(cred, 32);
  Out.printf(" counter=%lu bootpub=", (unsigned long)ctr); hexOut(bootPub, 65);
  Out.print(" sig="); hexOut(sig, 64);
  Out.printf(" code=%s\n", code);
}

// sk ping <rpIdHash> <nonce>: presence proof with this power-on's boot key.
// No PIN or button: it can only keep alive a session that a full 3FA login created.
void skPing(char* args) {
  char* t[3];
  uint8_t rp[32], nonce[32], pub[65], dig[32], sig[64];
  if (splitArgs(args, t, 3) != 2 || !hexToBytes(t[0], rp, 32) || !hexToBytes(t[1], nonce, 32))
    return skErr("bad-args");
  const char* tag = "ShrikeFi-ping";
  const uint8_t* parts[3] = { (const uint8_t*)tag, rp, nonce };
  size_t lens[3] = { strlen(tag), 32, 32 };
  sha256(parts, lens, 3, dig);
  mbedtls_mpi d; mbedtls_mpi_init(&d);
  bool ok = skBootKey(rp, &d, pub) && skSign(&d, dig, sig);
  mbedtls_mpi_free(&d);
  if (!ok) return skErr("crypto-failed");
  char bid[9]; bootIdOf(pub, bid);
  Out.printf("SK OK ping boot=%s sig=", bid); hexOut(sig, 64);
  Out.println();
}

void cmdSk(char* args) {
  char* sub = args;
  while (*sub == ' ') sub++;
  char* rest = sub;
  while (*rest && *rest != ' ') rest++;
  if (*rest) *rest++ = 0;
  if      (!strcmp(sub, "info"))     skInfo();
  else if (!strcmp(sub, "register")) skRegister(rest);
  else if (!strcmp(sub, "auth"))     skAuth(rest);
  else if (!strcmp(sub, "ping"))     skPing(rest);
  else if (!strcmp(sub, "sync")) {                    // host re-aligns replies after a timeout
    char n[17] = {0};
    for (int i = 0; i < 16 && isalnum((unsigned char)rest[i]); i++) n[i] = rest[i];
    Out.printf("SK OK sync n=%s\n", n);
  }
  else skErr("unknown-command");
}

// ================================================================ commands ==
bool requireSession() {
  if (!sessionLive(fpgaStatus())) { Out.println("! wallet locked - pin, button, then totp"); return false; }
  return true;
}

bool requireKey() {
  if (!requireSession()) return false;
  if (!keyLoaded) { Out.println("! no wallet loaded - use create or restore"); return false; }
  return true;
}

void cmdPub() {
  uint8_t pub[65];
  if (keyLoaded) {
    size_t len = 0;
    mbedtls_ecp_point_write_binary(&grp, &pubQ, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, pub, 65);
  } else if (prefs.getBytes("pub", pub, 65) != 65) {
    Out.println(walletExists() ? "* v1 wallet: log in once to encrypt it and show the key"
                                  : "* no wallet yet (optional): log in with totp, then create");
    return;
  }
  uint8_t comp[33]; comp[0] = (pub[64] & 1) ? 0x03 : 0x02; memcpy(comp + 1, pub + 1, 32);
  printHex("wallet pubkey uncompressed: ", pub, 65);
  printHex("wallet pubkey compressed:   ", comp, 33);
}

void cmdEnroll(const char* arg) {
  if (enrolled) { Out.println("* already enrolled"); return; }
  char code[7];
  if (!parse6(arg, code)) { Out.println("! enroll <6 digits>"); return; }
  if (!timeValid()) { Out.println("! clock not synced - set Wi-Fi and reboot"); return; }
  uint64_t step;
  if (!totpMatch((uint32_t)atol(code), step)) { Out.println("! code does not match - check the app / clock"); return; }
  prefs.putULong64("tstep", step);
  prefs.putBool("enrolled", true);
  enrolled = true;
  Out.println("* wallet TOTP enrolled. The secret will never be shown again.");
}

void cmdPin(const char* arg) {
  char pin[7];
  if (!parse6(arg, pin)) { Out.println("! PIN must be 6 digits"); return skErr("bad-pin-format"); }
  uint32_t left = penaltyLeftMs();
  if (left) {
    wipe(pin, sizeof(pin));
    Out.printf("! too many failures - wait %lu s (rebooting restarts the wait)\n", (unsigned long)(left / 1000) + 1);
    return skErr("back-off-active");
  }
  FpgaResp r = fpgaStatus();
  const char* err = !r.ok ? "fpga-link-error" : (r.status & ST_LOCKED) ? "fpga-locked-power-cycle" :
                    (r.info & INF_BACKOFF) ? "fpga-back-off" :
                    (r.status & (ST_WAIT | ST_AUTH)) ? "session-in-progress-logout-first" : nullptr;
  if (err) { wipe(pin, sizeof(pin)); return skErr(err); }

  uint32_t f = pinFails();
  prefs.putUInt("fails", f + 1);                // counted BEFORE the attempt

  uint32_t bcd = 0;
  for (int i = 0; i < 6; i++) bcd = (bcd << 4) | (uint32_t)(pin[i] - '0');
  fpgaXfer(CMD_VERIFY, bcd);
  bcd = 0;
  r = fpgaStatus();

  if (r.ok && (r.status & ST_WAIT)) {
    prefs.putUInt("fails", f);                  // cleared fully once the button is pressed
    memcpy(pendingPin, pin, sizeof(pendingPin));
    pinPending = true;
    pinSid     = r.sid;
    Out.printf("PIN OK. Press the FPGA button within %u s (LED blinking)\n", r.timerMs / 1000);
    Out.println("SK OK pin");
  } else {
    armPenalty();
    Out.printf("! wrong PIN (FPGA failures %u/5, stored %lu)\n",
                  r.ok ? (r.status >> 4) & 7 : 0, (unsigned long)pinFails());
    skErr(r.ok && (r.status & ST_LOCKED) ? "wrong-pin-fpga-now-locked" : "wrong-pin");
    checkWipe();
  }
  wipe(pin, sizeof(pin));
}

void cmdTotp(const char* arg) {
  if (!enrolled) { Out.println("! wallet TOTP not enrolled (see enroll)"); return; }
  FpgaResp r = fpgaStatus();
  if (sessionOk) { Out.println("* already unlocked"); return; }
  if (!devLive(r)) { Out.println("! do pin + button first"); return; }
  char code[7];
  if (!parse6(arg, code)) { Out.println("! TOTP is 6 digits"); return; }
  if (!timeValid()) { Out.println("! clock not synced - no attempt counted"); return; }

  uint32_t f = totpFails();
  prefs.putUInt("tfails", f + 1);               // counted BEFORE the check
  uint64_t step = 0;
  bool good = totpMatch((uint32_t)atol(code), step);
  wipe(code, sizeof(code));

  if (!good) {
    r = fpgaCommand(CMD_PENALIZE);
    if (r.ok && (r.status & ST_AUTH)) fpgaXfer(CMD_LOGOUT);
    endSession("! wrong TOTP - session ended, start again with pin");
    armPenalty();
    checkWipe();
    return;
  }
  prefs.putULong64("tstep", step);
  prefs.putUInt("tfails", 0);
  penaltyUntil = 0;
  if (!devLive(fpgaStatus())) { endSession("! session expired during login"); return; }
  sessionOk = true;
  Out.printf("ALL 3 FACTORS OK - wallet session open for %u s\n", fpgaStatus().timerMs / 1000);

  if (prefs.isKey("wkey")) {
    if (!unsealKey(pendingPin)) {
      logout("! key did not decrypt with this PIN. The bitstream PIN differs from the one\n"
             "  the key was sealed with: flash the matching bitstream or restore a backup.");
      return;
    }
  } else if (prefs.isKey("priv")) {
    if (!migrateLegacyKey(pendingPin)) { logout("! migration failed"); return; }
  } else {
    Out.println("* no wallet yet. Type  create  or  restore <64 hex>");
    return;
  }
  Out.println("* wallet unlocked");
  cmdPub();
}

void cmdCreate() {
  if (!requireSession()) return;
  if (walletExists()) { Out.println("! a wallet already exists (wipe first)"); return; }
  if (!buttonConfirm("create a NEW wallet key")) return;
  uint8_t d[32];
  mbedtls_mpi k; mbedtls_mpi_init(&k);
  radioOn();
  int rc = mbedtls_ecp_gen_privkey(&grp, &k, hwRng, nullptr);
  radioOff();
  rc |= mbedtls_mpi_write_binary(&k, d, 32);
  mbedtls_mpi_free(&k);
  bool ok = rc == 0 && sealKey(pendingPin, d);
  wipe(d, sizeof(d));
  if (!ok) { Out.println("! create failed"); return; }
  Out.println("* wallet created. Run  backup  NOW - there is no other copy.");
  cmdPub();
}

void cmdRestore(const char* hex) {
  if (!requireSession()) return;
  if (walletExists()) { Out.println("! a wallet already exists (wipe first)"); return; }
  uint8_t d[32];
  if (!hexToBytes(hex, d, 32)) { Out.println("! restore <64 hex private key>"); return; }
  bool ok = buttonConfirm("restore wallet from the given key") && sealKey(pendingPin, d);
  wipe(d, sizeof(d));
  if (!ok) { Out.println("! restore failed"); return; }
  prefs.putBool("bkdone", true);
  Out.println("* wallet restored");
  cmdPub();
}

void cmdSign(const char* hex) {
  if (!requireKey()) return;
  uint8_t hash[32];
  if (!hexToBytes(hex, hash, 32)) { Out.println("! sign <64 hex chars = 32-byte hash>"); return; }
  char what[96];
  snprintf(what, sizeof(what), "sign hash %.16s...%.16s", hex, hex + 48);
  if (!buttonConfirm(what)) { Out.println("! not signed"); return; }

  mbedtls_mpi r, s, half;
  mbedtls_mpi_init(&r); mbedtls_mpi_init(&s); mbedtls_mpi_init(&half);
  int rc = mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &privD, hash, 32, MBEDTLS_MD_SHA256, hwRng, nullptr);
  if (rc == 0) {
    mbedtls_mpi_copy(&half, &grp.N);
    mbedtls_mpi_shift_r(&half, 1);
    if (mbedtls_mpi_cmp_mpi(&s, &half) > 0) mbedtls_mpi_sub_mpi(&s, &grp.N, &s);   // low-S
    uint8_t sig[64];
    mbedtls_mpi_write_binary(&r, sig, 32);
    mbedtls_mpi_write_binary(&s, sig + 32, 32);
    int v = recoveryId(&r, &s, hash);
    printHex("signature r||s: ", sig, 64);
    if (v >= 0) Out.printf("recovery id: %d   (Ethereum legacy v = %d)\n", v, 27 + v);
    else        Out.println("recovery id: unknown");
  } else {
    Out.printf("! sign failed (%d)\n", rc);
  }
  mbedtls_mpi_free(&r); mbedtls_mpi_free(&s); mbedtls_mpi_free(&half);
}

void cmdBackup() {
  if (!requireKey()) return;
  if (!ALLOW_REPEAT_BACKUP && prefs.getBool("bkdone", false)) {
    Out.println("! backup was already shown once (set ALLOW_REPEAT_BACKUP to allow again)");
    return;
  }
  if (!buttonConfirm("REVEAL the wallet private key on this serial port")) return;
  uint8_t d[32];
  mbedtls_mpi_write_binary(&privD, d, 32);
  Out.println("=== PRIVATE KEY - write it on paper, never store it digitally ===");
  printHex("", d, 32);
  Out.println("=== clear this terminal now ===");
  wipe(d, sizeof(d));
  prefs.putBool("bkdone", true);
}

// re-encrypt every sealed secret under a new PIN
void cmdRewrap(const char* arg) {
  if (!devLive(fpgaStatus())) { Out.println("! do pin + button first"); return; }
  if (walletExists() && !keyLoaded) { Out.println("! enter totp first so the wallet can be resealed too"); return; }
  char np[7];
  if (!parse6(arg, np)) { Out.println("! rewrap <new 6-digit PIN>"); return; }
  if (memcmp(np, pendingPin, 6) == 0) { Out.println("! that is the current PIN"); wipe(np, sizeof(np)); return; }
  if (prefs.isKey("skm") && !skEnsureMaster()) { wipe(np, sizeof(np)); return; }
  if (!buttonConfirm("re-encrypt all secrets under a NEW PIN")) { wipe(np, sizeof(np)); return; }
  bool ok = true;
  if (keyLoaded) {
    uint8_t d[32];
    mbedtls_mpi_write_binary(&privD, d, 32);
    ok = sealKey(np, d);
    wipe(d, sizeof(d));
  }
  if (ok && skLoaded) ok = sealBlob("skm", np, skMaster, nullptr, 0);
  if (!ok) {
    wipe(np, sizeof(np));
    Out.println("! rewrap FAILED part-way. Check status; keep the old bitstream until resolved.");
    return;
  }
  Out.printf("* secrets now sealed under the new PIN. Next:\n"
                "  1. set  PIN_BCD = 24'h%s  in shrikefi_3fa_gate.v\n"
                "  2. rebuild the bitstream, update BITSTREAM_SHA256, upload data/\n"
                "  Until then the old PIN opens the FPGA but secrets will not decrypt.\n", np);
  wipe(np, sizeof(np));
  logout("* logged out");
}

void cmdNewTotp() {
  if (!requireSession()) return;
  if (!buttonConfirm("replace the wallet TOTP secret (new phone)")) return;
  radioOn();
  esp_fill_random(totpKey, 20);
  radioOff();
  prefs.putBytes("totp", totpKey, 20);
  prefs.putBool("enrolled", false);
  prefs.putULong64("tstep", 0);
  enrolled = false;
  logout("* old TOTP secret destroyed");
  showTotpSecret();
}

void cmdWipe() {
  if (!devLive(fpgaStatus())) { Out.println("! do pin + button first"); return; }
  if (!buttonConfirm("ERASE wallet, ALL security keys and TOTP secret (irreversible)")) return;
  factoryWipe("wipe requested");
}

void cmdStatus() {
  FpgaResp r = fpgaStatus();
  Out.printf("FPGA: %s  status=0x%02X info=0x%02X sid=%u  fails=%u locked=%d wait_btn=%d "
                "auth=%d button_now=%d backoff=%d  timer=%u ms\n",
                r.ok ? "ok" : "BAD FRAME", r.status, r.info, r.sid,
                (r.status >> 4) & 7, !!(r.status & ST_LOCKED), !!(r.status & ST_WAIT),
                !!(r.status & ST_AUTH), !!(r.status & ST_BTN), !!(r.info & INF_BACKOFF), r.timerMs);
  Out.printf("Board: %s   Security key: %s, counter %lu   Wallet: %s (%s)\n",
                devLive(r) ? "UNLOCKED" : "locked",
                prefs.isKey("skm") ? "initialised" : "not yet used",
                (unsigned long)prefs.getUInt("skctr", 0),
                sessionLive(r) ? (keyLoaded ? "UNLOCKED" : "session, no key") : "locked",
                walletExists() ? "exists" : "none");
  Out.printf("Wallet TOTP: %s  clock: %s (%lld)\n", enrolled ? "enrolled" : "not enrolled",
                timeValid() ? "synced" : "NOT synced", (long long)time(nullptr));
  Out.printf("Failures: PIN %lu, TOTP %lu  back-off: %lu s  bitstream: %s  eFuse binding: %s\n",
                (unsigned long)pinFails(), (unsigned long)totpFails(),
                (unsigned long)(penaltyLeftMs() / 1000), bitstreamPinned ? "hash pinned" : "NOT pinned",
                USE_EFUSE_HMAC ? "on" : "off");
}

void cmdHelp() {
  Out.println(
    "Unlock:   pin <6>  -> press FPGA button   (security key ready; web page drives 'sk' commands)\n"
    "Wallet:   totp <6> | pub | sign <64 hex> | create | restore <64 hex> | backup | enroll <6>\n"
    "Admin:    rewrap <new pin> | newtotp | wipe | status | logout\n"
    "Web3:     eth addr | eth sign <hex of a Sign-In with Ethereum message>\n"
    "Vault:    otp list | otp code all | otp add ... | otp del <n> | otp time <unix>\n"
    "Every key registration, sign-in, signature and admin action needs a button press.");
}

// ================================================================ time sync ==
void syncTime() {
  if (!strlen(WIFI_SSID) || !strcmp(WIFI_SSID, "YOUR_WIFI")) {
    Out.println("* Wi-Fi not configured - wallet TOTP disabled (security key unaffected)");
    lastNtpMs = millis();
    return;
  }
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  configTime(0, 0, NTP1, NTP2);
  uint32_t t0 = millis();
  while (millis() - t0 < 8000 && sntp_get_sync_status() != SNTP_SYNC_STATUS_COMPLETED) delay(200);
  bool ok = sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED || timeValid();
  radioOff();
  lastNtpMs = millis();
  Out.printf("* clock %s\n", ok ? "synced (Wi-Fi now off)" : "NOT synced");
}

// =================================================================== serial ==
bool readLine() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r' || c == '\n') {
      if (lineLen == 0 && !lineOverflow) continue;
      lineBuf[lineLen] = 0;
      bool ok = !lineOverflow;
      lineLen = 0; lineOverflow = false;
      if (ok) return true;
      wipe(lineBuf, sizeof(lineBuf));
      Out.println("! line too long");
      skErr("line-too-long");
      continue;
    }
    if (lineLen < sizeof(lineBuf) - 1) lineBuf[lineLen++] = c;
    else lineOverflow = true;
  }
  return false;
}

static bool cmdIs(char* line, const char* cmd, char** arg) {
  size_t n = strlen(cmd);
  if (strncmp(line, cmd, n) != 0) return false;
  if (line[n] == 0)   { *arg = line + n; return true; }
  if (line[n] == ' ') { *arg = line + n + 1; return true; }
  return false;
}

void cmdEth(char* a);          // web3_vault.ino
void cmdOtp(char* a);
static bool usbOnly(char* line) {
  // never over the radio: commands that reveal or replace keys, or sign raw hashes
  static const char* const USB_ONLY[] = {"backup", "restore", "create", "rewrap", "newtotp",
                                         "enroll", "wipe", "sign"};
  for (const char* c : USB_ONLY) {
    size_t n = strlen(c);
    if (!strncmp(line, c, n) && (line[n] == 0 || line[n] == ' ')) return true;
  }
  return false;
}

void dispatch(char* line) {
  char* a;
  if (cmdSource == SRC_BLE && usbOnly(line)) {
    Out.println("! this command only works over USB");
    skErr("usb-only");
    return;
  }
  if      (cmdIs(line, "sk", &a))      cmdSk(a);
  else if (cmdIs(line, "eth", &a))     cmdEth(a);
  else if (cmdIs(line, "otp", &a))     cmdOtp(a);
  else if (cmdIs(line, "pin", &a))     cmdPin(a);
  else if (cmdIs(line, "totp", &a))    cmdTotp(a);
  else if (cmdIs(line, "sign", &a))    cmdSign(a);
  else if (cmdIs(line, "pub", &a))     cmdPub();
  else if (cmdIs(line, "create", &a))  cmdCreate();
  else if (cmdIs(line, "restore", &a)) cmdRestore(a);
  else if (cmdIs(line, "backup", &a))  cmdBackup();
  else if (cmdIs(line, "rewrap", &a))  cmdRewrap(a);
  else if (cmdIs(line, "newtotp", &a)) cmdNewTotp();
  else if (cmdIs(line, "wipe", &a))    cmdWipe();
  else if (cmdIs(line, "enroll", &a))  cmdEnroll(a);
  else if (cmdIs(line, "status", &a))  cmdStatus();
  else if (cmdIs(line, "logout", &a))  logout("* logged out");
  else if (cmdIs(line, "help", &a))    cmdHelp();
  else Out.println("? unknown command (help)");
}

// ============================================================== setup/loop ==
void setup() {
  Serial.begin(115200);
  while (!Serial && millis() < 3000) {}
  pinMode(PIN_MCU_LED, OUTPUT);
  digitalWrite(PIN_MCU_LED, LOW);

  // 1) verify + load the FPGA bitstream
  if (!LittleFS.begin(false)) halt("! LittleFS mount failed - upload data/ first");
  {
    File f = LittleFS.open(BITSTREAM, "r");
    if (!f) halt("! bitstream missing - upload data/ first");
    mbedtls_sha256_context c; mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0);
    uint8_t buf[512]; int n;
    while ((n = f.read(buf, sizeof(buf))) > 0) mbedtls_sha256_update(&c, buf, n);
    uint8_t h[32]; mbedtls_sha256_finish(&c, h); mbedtls_sha256_free(&c);
    f.close();
    printHex("* bitstream sha256: ", h, 32);
    if (strlen(BITSTREAM_SHA256)) {
      uint8_t want[32];
      if (!hexToBytes(BITSTREAM_SHA256, want, 32) || memcmp(h, want, 32) != 0)
        halt("! BITSTREAM HASH MISMATCH - refusing to run");
      bitstreamPinned = true;
    } else {
      Out.println("! WARNING: BITSTREAM_SHA256 not set - paste the hash above into the sketch");
    }
  }
  if (!fpga.begin())          halt("! Shrike init failed");
  if (!fpga.flash(BITSTREAM)) halt("! FPGA flash failed");
  Out.println("* FPGA configured");
  delay(50);

  // 2) re-use the config SPI lines as the ESP32 <-> FPGA link
  SPI.end();
  SPI.begin(PIN_FPGA_SCK, PIN_FPGA_MISO, PIN_FPGA_MOSI, -1);
  pinMode(PIN_FPGA_SS, OUTPUT);
  digitalWrite(PIN_FPGA_SS, HIGH);
  FpgaResp r = fpgaStatus();
  Out.printf("* FPGA link %s (status 0x%02X info 0x%02X)\n", r.ok ? "OK" : "FAILED", r.status, r.info);
  if (!r.ok) halt("! FPGA not answering with v2 frames - check bitstream / IO planner GPIO3-6");

  // 3) crypto + persistent state
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_group_init(&grpR);
  mbedtls_mpi_init(&privD);
  mbedtls_ecp_point_init(&pubQ);
  if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256K1) != 0) halt("! secp256k1 unavailable");
  if (mbedtls_ecp_group_load(&grpR, MBEDTLS_ECP_DP_SECP256R1) != 0) halt("! P-256 unavailable");
  prefs.begin("shrike3fa", false);
  radioOn();
  totpInit();

  // 3b) fresh random boot seed for this power-on (radio on = true RNG)
  esp_fill_random(bootSeed, sizeof(bootSeed));
  {
    const char* tag = "ShrikeFi-boot";
    const uint8_t* p[2] = { (const uint8_t*)tag, bootSeed };
    size_t l[2] = { strlen(tag), sizeof(bootSeed) };
    uint8_t h[32]; sha256(p, l, 2, h);
    snprintf(bootTag, sizeof(bootTag), "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
  }
  Out.printf("* %s - new random boot key for this power-on: %s\n", DEVICE_NAME, bootTag);

  // 4) clock for the wallet TOTP, then radio off
  syncTime();

  // 5) a reboot never shortens a pending back-off: it restarts it
  armPenalty();
  checkWipe();
  if (penaltyUntil) Out.printf("! recorded failures - back-off %lu s active\n", (unsigned long)(penaltyLeftMs() / 1000));

  bleBegin();
  fidoBegin();
  cmdHelp();
  Out.printf("SK EVT boot id=%s\n", bootTag);
}

void loop() {
  static uint32_t lastPoll = 0;
  if (millis() - lastPoll >= POLL_MS) {
    lastPoll = millis();
    FpgaResp r = fpgaStatus();

    if (pinPending && !devAuth) {
      bool waiting = r.ok && (r.status & ST_WAIT) && r.sid == pinSid;
      bool authed  = r.ok && (r.status & ST_AUTH) && r.sid == (uint8_t)(pinSid + 1);
      if (authed) onDeviceAuth(r);
      else if (!waiting)
        endSession(r.ok && (lastStatus & ST_WAIT) ? "! button window expired" : "* login aborted");
    }
    if (devAuth && !devLive(r)) endSession("* session ended - board locked");
    if (r.ok) lastStatus = r.status;
  }

  if (!pinPending && !devAuth && millis() - lastNtpMs > NTP_RESYNC_MS) syncTime();

  if (readLine()) {
    cmdSource = SRC_USB;
    dispatch(lineBuf);
    wipe(lineBuf, sizeof(lineBuf));
  }
  blePoll();                     // Bluetooth lines -> dispatch() with cmdSource = SRC_BLE
  fidoPoll();                    // FIDO2 HID reports
}
