// keccak.c - see keccak.h. Compact reference implementation of Keccak-f[1600].
#include "keccak.h"

#include <string.h>

static const uint64_t RC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
  0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
  0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
  0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
  0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
  0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const unsigned ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const unsigned PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static inline uint64_t rol(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }

static void keccakf(uint64_t s[25]) {
  uint64_t bc[5], t;
  for (int r = 0; r < 24; r++) {
    for (int i = 0; i < 5; i++) bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
    for (int i = 0; i < 5; i++) {
      t = bc[(i + 4) % 5] ^ rol(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) s[j + i] ^= t;
    }
    t = s[1];
    for (int i = 0; i < 24; i++) {
      unsigned j = PILN[i];
      bc[0] = s[j];
      s[j] = rol(t, ROTC[i]);
      t = bc[0];
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++) bc[i] = s[j + i];
      for (int i = 0; i < 5; i++) s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    s[0] ^= RC[r];
  }
}

static void absorb(keccak_ctx* c) {
  for (int i = 0; i < 17; i++) {
    uint64_t v = 0;
    for (int b = 7; b >= 0; b--) v = (v << 8) | c->buf[8 * i + b];
    c->a[i] ^= v;
  }
  keccakf(c->a);
  c->n = 0;
}

void keccak256_init(keccak_ctx* c) { memset(c, 0, sizeof(*c)); }

void keccak256_update(keccak_ctx* c, const uint8_t* d, size_t len) {
  while (len--) {
    c->buf[c->n++] = *d++;
    if (c->n == sizeof(c->buf)) absorb(c);
  }
}

void keccak256_final(keccak_ctx* c, uint8_t out[32]) {
  memset(c->buf + c->n, 0, sizeof(c->buf) - c->n);
  c->buf[c->n] ^= 0x01;
  c->buf[sizeof(c->buf) - 1] ^= 0x80;
  absorb(c);
  for (int i = 0; i < 4; i++)
    for (int b = 0; b < 8; b++) out[8 * i + b] = (uint8_t)(c->a[i] >> (8 * b));
  memset(c, 0, sizeof(*c));
}

void keccak256(const uint8_t* d, size_t len, uint8_t out[32]) {
  keccak_ctx c;
  keccak256_init(&c);
  keccak256_update(&c, d, len);
  keccak256_final(&c, out);
}
