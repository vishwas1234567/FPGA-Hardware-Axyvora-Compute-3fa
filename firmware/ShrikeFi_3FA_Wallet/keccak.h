// keccak.h - Keccak-256 as used by Ethereum (original Keccak padding 0x01, not SHA3-256).
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint64_t a[25];
  uint8_t buf[136];
  size_t n;
} keccak_ctx;

void keccak256_init(keccak_ctx* c);
void keccak256_update(keccak_ctx* c, const uint8_t* d, size_t len);
void keccak256_final(keccak_ctx* c, uint8_t out[32]);
void keccak256(const uint8_t* d, size_t len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
