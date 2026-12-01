// fido_usb.ino - the board as a standard FIDO2 security key (passkeys / WebAuthn).
//
// Works with any website that supports security keys (Google, GitHub, Microsoft,
// exchanges, this project's server) in every browser and OS, including iPhone and
// iPad over USB-C, with no driver or app. The protocol logic is ctap_core.cpp
// (tested on the host in tests/test_fido_native.py); this tab supplies the
// hardware: USB HID reports, P-256 keys from mbedtls, and the FPGA button.
//
// Build requirements (SHRIKE_FIDO_USB 1):
//   * the ESP32-S3 native USB pins (GPIO19 = D-, GPIO20 = D+) wired to a USB
//     connector. A USB-to-UART bridge (CH340 / CP210x) cannot do HID.
//   * Arduino IDE: Tools > USB Mode = "USB-OTG (TinyUSB)".
//
// User presence = a fresh press of the FPGA button (CMD_TOUCH). No device PIN is
// involved, exactly like a YubiKey without a PIN. The credential master secret is
// therefore not PIN-sealed: enable flash encryption (and optionally USE_EFUSE_HMAC)
// so it cannot be read out of a stolen board.

#if SHRIKE_FIDO_USB
#if defined(ARDUINO_USB_MODE) && ARDUINO_USB_MODE == 1
#error "FIDO2 needs Tools > USB Mode = USB-OTG (TinyUSB) (and the native USB pins wired)"
#endif
#include "USB.h"
#include "USBHID.h"

static const uint8_t FIDO_REPORT_DESC[] = {
  0x06, 0xD0, 0xF1,        // Usage Page (FIDO Alliance)
  0x09, 0x01,              // Usage (U2F Authenticator Device)
  0xA1, 0x01,              // Collection (Application)
  0x09, 0x20,              //   Usage (Input Report Data)
  0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40,
  0x81, 0x02,              //   Input (Data, Var, Abs) 64 bytes
  0x09, 0x21,              //   Usage (Output Report Data)
  0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40,
  0x91, 0x02,              //   Output (Data, Var, Abs) 64 bytes
  0xC0                     // End Collection
};

class FidoHid : public USBHIDDevice {
 public:
  FidoHid() {
    static bool added = false;
    if (!added) { added = true; USBHID::addDevice(this, sizeof(FIDO_REPORT_DESC)); }
    q = xQueueCreate(48, CTAP_PKT);
  }
  void begin() { hid.begin(); }
  uint16_t _onGetDescriptor(uint8_t* buf) override {
    memcpy(buf, FIDO_REPORT_DESC, sizeof(FIDO_REPORT_DESC));
    return sizeof(FIDO_REPORT_DESC);
  }
  // USB task context: copy the report into a queue for the main loop
  void _onOutput(uint8_t, const uint8_t* buf, uint16_t len) override {
    uint8_t p[CTAP_PKT] = {0};
    memcpy(p, buf, len > CTAP_PKT ? CTAP_PKT : len);
    xQueueSend(q, p, 0);
  }
  bool recv(uint8_t* p) { return xQueueReceive(q, p, 0) == pdTRUE; }
  void send(const uint8_t* p) { hid.SendReport(0, p, CTAP_PKT, 200); }
 private:
  USBHID hid;
  QueueHandle_t q;
};

static FidoHid* fidoHid = nullptr;
static uint8_t fidoMaster[32];
static bool fidoReady = false;
static CtapPlatform fidoP;

static void f_send(void*, const uint8_t pkt[CTAP_PKT]) { fidoHid->send(pkt); }
static bool f_recv(void*, uint8_t pkt[CTAP_PKT]) { return fidoHid->recv(pkt); }
static uint32_t f_millis(void*) { return millis(); }
static void f_random(void*, uint8_t* out, size_t n) { esp_fill_random(out, n); }
static void f_sha256(void*, const uint8_t* in, size_t n, uint8_t out[32]) {
  const uint8_t* p[1] = {in}; size_t l[1] = {n};
  sha256(p, l, 1, out);
}
static void f_wink(void*) {
  for (int i = 0; i < 6; i++) { digitalWrite(PIN_MCU_LED, i & 1); delay(80); }
  digitalWrite(PIN_MCU_LED, devAuth ? HIGH : LOW);
}

static void f_mac(void*, const uint8_t rp[32], const uint8_t nonce[16], uint8_t mac16[16]) {
  const char* label = "FIDO-id";
  const uint8_t* parts[3] = {(const uint8_t*)label, rp, nonce};
  size_t lens[3] = {strlen(label), 32, 16};
  uint8_t out[32];
  hmac256(fidoMaster, 32, parts, lens, 3, out);
  memcpy(mac16, out, 16);
  wipe(out, sizeof(out));
}

// private key = first valid HMAC(master, "FIDO-key" || rpIdHash || nonce || ctr)
static bool fidoKey(const uint8_t rp[32], const uint8_t nonce[16], mbedtls_mpi* d) {
  const char* label = "FIDO-key";
  for (uint8_t ctr = 0; ctr < 16; ctr++) {
    const uint8_t* parts[4] = {(const uint8_t*)label, rp, nonce, &ctr};
    size_t lens[4] = {strlen(label), 32, 16, 1};
    uint8_t out[32];
    hmac256(fidoMaster, 32, parts, lens, 4, out);
    int rc = mbedtls_mpi_read_binary(d, out, 32);
    wipe(out, sizeof(out));
    if (rc == 0 && mbedtls_ecp_check_privkey(&grpR, d) == 0) return true;
  }
  return false;
}

static bool f_pub(void*, const uint8_t rp[32], const uint8_t nonce[16], uint8_t pub[65]) {
  mbedtls_mpi d; mbedtls_mpi_init(&d);
  mbedtls_ecp_point Q; mbedtls_ecp_point_init(&Q);
  bool ok = fidoKey(rp, nonce, &d) && pubFromPriv(&grpR, &d, &Q, pub);
  mbedtls_mpi_free(&d); mbedtls_ecp_point_free(&Q);
  return ok;
}

static size_t derInt(const uint8_t v[32], uint8_t* out) {
  int i = 0;
  while (i < 31 && v[i] == 0) i++;
  size_t n = 32 - i;
  bool pad = v[i] & 0x80;
  out[0] = 0x02;
  out[1] = (uint8_t)(n + pad);
  if (pad) out[2] = 0;
  memcpy(out + 2 + pad, v + i, n);
  return 2 + pad + n;
}

static size_t f_sign(void*, const uint8_t rp[32], const uint8_t nonce[16], const uint8_t* msg, size_t len,
                     uint8_t* der, size_t max) {
  uint8_t h[32];
  const uint8_t* p[1] = {msg}; size_t l[1] = {len};
  sha256(p, l, 1, h);
  mbedtls_mpi d, r, s;
  mbedtls_mpi_init(&d); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
  uint8_t rb[32], sb[32];
  bool ok = fidoKey(rp, nonce, &d) &&
            mbedtls_ecdsa_sign_det_ext(&grpR, &r, &s, &d, h, 32, MBEDTLS_MD_SHA256, hwRng, nullptr) == 0 &&
            mbedtls_mpi_write_binary(&r, rb, 32) == 0 && mbedtls_mpi_write_binary(&s, sb, 32) == 0;
  mbedtls_mpi_free(&d); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
  if (!ok || max < 72) return 0;
  uint8_t body[70];
  size_t bn = derInt(rb, body);
  bn += derInt(sb, body + bn);
  der[0] = 0x30;
  der[1] = (uint8_t)bn;
  memcpy(der + 2, body, bn);
  return 2 + bn;
}

static uint32_t f_counter(void*) {
  uint32_t c = prefs.getUInt("fctr", 0) + 1;
  prefs.putUInt("fctr", c);                       // persisted before it is used
  return c;
}

// User presence: arm a presence-only touch in the FPGA and wait for the press
static uint8_t f_up(void*) {
  Out.println(">>> FIDO2: touch the board's button to confirm (LED fast blink)");
  uint32_t t0 = millis();
  while (millis() - t0 < 30000) {
    fpgaXfer(CMD_CONSUME);
    FpgaResp r = fpgaCommand(CMD_TOUCH);
    if (!r.ok) return CTAP2_ERR_OPERATION_DENIED;
    if (!(r.info & INF_ARMED)) {
      // FPGA busy (PIN entered, waiting for the login press) or locked
      Out.println("! FIDO2: board is busy or locked - finish or cancel the PIN login first");
      return CTAP2_ERR_OPERATION_DENIED;
    }
    uint32_t armed = millis();
    while (millis() - armed < CONFIRM_TIMEOUT_MS) {
      uint8_t st = ctap_wait_tick();              // keepalives + host CANCEL
      if (st) { fpgaXfer(CMD_CONSUME); return st; }
      r = fpgaStatus();
      if (r.ok && (r.info & INF_CONFIRM)) { fpgaXfer(CMD_CONSUME); return CTAP2_OK; }
      if (!(r.info & INF_ARMED)) break;           // window over: re-arm
      if (millis() - t0 >= 30000) break;
      delay(20);
    }
  }
  fpgaXfer(CMD_CONSUME);
  return CTAP2_ERR_USER_ACTION_TIMEOUT;
}

static bool fidoLoadMaster() {
  uint8_t seed[32];
  if (prefs.getBytes("fidom", seed, 32) != 32) {
    esp_fill_random(seed, 32);
    if (prefs.putBytes("fidom", seed, 32) != 32) return false;
  }
#if USE_EFUSE_HMAC
  bool ok = esp_hmac_calculate(EFUSE_HMAC_KEY_ID, seed, 32, fidoMaster) == ESP_OK;   // bound to this chip
#else
  memcpy(fidoMaster, seed, 32);
  bool ok = true;
#endif
  wipe(seed, sizeof(seed));
  return ok;
}

void fidoBegin() {
  if (!fidoLoadMaster()) { Out.println("! FIDO2: could not create the credential master"); return; }
  fidoHid = new FidoHid();
  fidoP.send = f_send; fidoP.recv = f_recv; fidoP.millis = f_millis;
  fidoP.userPresence = f_up; fidoP.wink = f_wink;
  fidoP.random = f_random; fidoP.sha256 = f_sha256; fidoP.credMac = f_mac;
  fidoP.credPublic = f_pub; fidoP.credSign = f_sign; fidoP.nextCounter = f_counter;
  fidoP.ctx = nullptr;
  memcpy(fidoP.aaguid, "SHRKAFI-3FA1\x00\x00\x00\xa1", 16);
  ctap_init(&fidoP);
  USB.productName(DEVICE_NAME);
  USB.manufacturerName("Axyvora Compute Labs");
  fidoHid->begin();
  USB.begin();
  fidoReady = true;
  Out.println("* FIDO2 security key ready on native USB (passkeys / WebAuthn)");
}

void fidoPoll() { if (fidoReady) ctap_poll(); }

#else   // FIDO2 disabled at build time
void fidoBegin() {}
void fidoPoll() {}
#endif
