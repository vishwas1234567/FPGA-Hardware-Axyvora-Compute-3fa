// ctap_core.h - FIDO2 / CTAP2 authenticator core for the Shrike-fi board.
//
// Portable C++ (no Arduino, no mbedtls): CTAPHID framing over 64-byte HID
// reports, CBOR, and the CTAP2 commands getInfo, makeCredential, getAssertion
// and selection. Everything platform-specific (crypto, the physical button,
// the USB link, persistent counter) is a callback in CtapPlatform, so the same
// code runs on the ESP32-S3 and in the host test harness (tests/native).
//
// Credentials are not stored on the device ("non-discoverable"): the 32-byte
// credential id is nonce16 || HMAC(master, "FIDO-id" || rpIdHash || nonce)[:16],
// and the private key is re-derived from it. User presence is the FPGA button.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define CTAP_PKT 64
#define CTAP_MAX_MSG 2048
#define CTAP_CRED_ID_LEN 32

// CTAP2 status codes used here
#define CTAP2_OK 0x00
#define CTAP1_ERR_INVALID_COMMAND 0x01
#define CTAP1_ERR_INVALID_PARAMETER 0x02
#define CTAP1_ERR_INVALID_LENGTH 0x03
#define CTAP1_ERR_OTHER 0x7F
#define CTAP2_ERR_CBOR_UNEXPECTED_TYPE 0x11
#define CTAP2_ERR_INVALID_CBOR 0x12
#define CTAP2_ERR_MISSING_PARAMETER 0x14
#define CTAP2_ERR_CREDENTIAL_EXCLUDED 0x19
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x26
#define CTAP2_ERR_OPERATION_DENIED 0x27
#define CTAP2_ERR_UNSUPPORTED_OPTION 0x2B
#define CTAP2_ERR_KEEPALIVE_CANCEL 0x2D
#define CTAP2_ERR_NO_CREDENTIALS 0x2E
#define CTAP2_ERR_USER_ACTION_TIMEOUT 0x2F
#define CTAP2_ERR_PIN_INVALID 0x31
#define CTAP2_ERR_PIN_NOT_SET 0x35

struct CtapPlatform {
  // --- link ---
  void (*send)(void* ctx, const uint8_t pkt[CTAP_PKT]);          // device -> host report
  bool (*recv)(void* ctx, uint8_t pkt[CTAP_PKT]);                // host -> device, non-blocking
  uint32_t (*millis)(void* ctx);
  // --- user presence: arm the button, then return CTAP2_OK once pressed. While
  //     waiting it must call ctap_wait_tick() often (keepalives + cancel) and give up
  //     with its return code if that is non-zero, or with USER_ACTION_TIMEOUT.
  uint8_t (*userPresence)(void* ctx);
  void (*wink)(void* ctx);
  // --- crypto ---
  void (*random)(void* ctx, uint8_t* out, size_t n);
  void (*sha256)(void* ctx, const uint8_t* in, size_t n, uint8_t out[32]);
  void (*credMac)(void* ctx, const uint8_t rpIdHash[32], const uint8_t nonce[16], uint8_t mac16[16]);
  bool (*credPublic)(void* ctx, const uint8_t rpIdHash[32], const uint8_t nonce[16], uint8_t pub65[65]);
  // ECDSA P-256 over SHA-256(msg); writes a DER signature, returns its length (0 = failure)
  size_t (*credSign)(void* ctx, const uint8_t rpIdHash[32], const uint8_t nonce[16],
                     const uint8_t* msg, size_t len, uint8_t* der, size_t derMax);
  uint32_t (*nextCounter)(void* ctx);                            // persistent, strictly increasing
  void* ctx;
  uint8_t aaguid[16];
};

void ctap_init(CtapPlatform* p);
// feed every host -> device report here (from the main loop, not an interrupt)
void ctap_on_packet(const uint8_t pkt[CTAP_PKT]);
// drain p->recv() and handle reports; call from the main loop
void ctap_poll(void);
// for userPresence(): sends keepalives, answers other channels "busy", notices CANCEL.
// Returns 0 to keep waiting or CTAP2_ERR_KEEPALIVE_CANCEL.
uint8_t ctap_wait_tick(void);

// exposed for tests: run one CTAP2 CBOR request (cmd byte + params) -> status + CBOR
size_t ctap2_process(const uint8_t* req, size_t len, uint8_t* resp, size_t respMax);
