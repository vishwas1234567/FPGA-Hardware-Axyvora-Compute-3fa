// shrike_types.h - types that appear in function signatures of the .ino tabs.
// The Arduino IDE generates function prototypes near the top of the joined sketch,
// so every type they mention must already be declared there: hence this header.
#pragma once
#include <stdint.h>

struct FpgaResp { bool ok; uint8_t status, info, sid; uint16_t timerMs; };

struct VaultEntry {                 // one authenticator account, stored AES-GCM encrypted
  char label[49];
  char issuer[33];
  uint8_t secret[64];
  uint8_t secretLen;
  uint8_t digits;
  uint16_t period;
  uint8_t alg;                      // 1 SHA1, 2 SHA256, 3 SHA512
};

// declared here (with its default argument) so the IDE's generated prototype is not needed
FpgaResp fpgaXfer(uint8_t cmd, uint32_t arg24 = 0);
