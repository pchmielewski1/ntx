/* SHA3-256/384/512 + SHAKE128/256 per FIPS 202 (Keccak-f[1600], 24 rounds).
 * Domain separation: 0x06 (SHA3), 0x1F (SHAKE). Lane (x,y) is st[x+5y],
 * little-endian bytes. All rates used (72/104/136/168) are multiples of 8. */
#include "ntx_sha3.h"
#include <assert.h>
#include <string.h>

/* n must be in [1,63]; RHO table has a 0 entry (lane (0,0)), so guard it --
 * a bare (x >> 64) would be UB. */
#define ROL64(x, n) ((n) ? (((x) << (n)) | ((x) >> (64 - (n)))) : (x))

/* Round constants derived from the FIPS 202 LFSR (x^8+x^6+x^5+x^4+1, 0x71). */
static const uint64_t RC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
  0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
  0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
  0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
  0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* rho offsets indexed by x + 5y. */
static const unsigned RHO[25] = {
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14
};

static void keccakf(uint64_t A[25]) {
  for (int r = 0; r < 24; r++) {
    uint64_t C[5], D[5], B[25];
    for (int x = 0; x < 5; x++)
      C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    for (int x = 0; x < 5; x++)
      D[x] = C[(x + 4) % 5] ^ ROL64(C[(x + 1) % 5], 1);
    for (int i = 0; i < 25; i++) A[i] ^= D[i % 5];
    for (int x = 0; x < 5; x++)
      for (int y = 0; y < 5; y++)
        B[y + 5 * ((2 * x + 3 * y) % 5)] = ROL64(A[x + 5 * y], RHO[x + 5 * y]);
    for (int y = 0; y < 5; y++)
      for (int x = 0; x < 5; x++)
        A[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y]);
    A[0] ^= RC[r];
  }
}

static void xor_block(uint64_t st[25], const uint8_t *p, size_t rate) {
  for (size_t i = 0; i < rate; i += 8) {
    uint64_t v = 0;
    for (int k = 7; k >= 0; k--) v = (v << 8) | p[i + (size_t)k];
    st[i / 8] ^= v;
  }
}

static uint8_t st_byte(const uint64_t st[25], size_t i) {
  return (uint8_t)(st[i >> 3] >> (8 * (i & 7)));
}

static void absorb_raw(uint64_t st[25], uint8_t *buf, size_t *pos,
                       const uint8_t *p, size_t n, unsigned rate) {
  if (*pos) {
    size_t t = rate - *pos;
    if (t > n) t = n;
    memcpy(buf + *pos, p, t);
    p += t; n -= t; *pos += t;
    if (*pos < rate) return;
    xor_block(st, buf, rate);
    keccakf(st);
    *pos = 0;
  }
  while (n >= rate) {
    xor_block(st, p, rate);
    keccakf(st);
    p += rate; n -= rate;
  }
  if (n) { memcpy(buf, p, n); *pos = n; }
}

static void keccak_oneshot(const void *in, size_t n, uint8_t *out, size_t outlen,
                           unsigned rate, uint8_t pad) {
  uint64_t st[25] = {0};
  uint8_t blk[200];
  const uint8_t *p = (const uint8_t *)in;
  assert(outlen <= rate); /* fixed-output SHA3 only; > rate needs squeeze-permute */
  while (n >= rate) {
    xor_block(st, p, rate);
    keccakf(st);
    p += rate; n -= rate;
  }
  memset(blk, 0, rate);
  memcpy(blk, p, n);
  blk[n] |= pad;
  blk[rate - 1] |= 0x80;
  xor_block(st, blk, rate);
  keccakf(st);
  for (size_t i = 0; i < outlen; i++) out[i] = st_byte(st, i);
}

void ntx_sha3_256(const void *in, size_t n, uint8_t out[32]) {
  keccak_oneshot(in, n, out, 32, 200 - 2 * 32, 0x06);
}
void ntx_sha3_384(const void *in, size_t n, uint8_t out[48]) {
  keccak_oneshot(in, n, out, 48, 200 - 2 * 48, 0x06);
}
void ntx_sha3_512(const void *in, size_t n, uint8_t out[64]) {
  keccak_oneshot(in, n, out, 64, 200 - 2 * 64, 0x06);
}

static void shake_init(ntx_shake *s, unsigned rate) {
  memset(s, 0, sizeof *s);
  s->rate = rate;
}

/* No-op after final(): the sponge has switched to squeeze mode. */
static void shake_absorb(ntx_shake *s, const void *d, size_t n) {
  if (s->finalized) return;
  absorb_raw(s->st, s->buf, &s->pos, (const uint8_t *)d, n, s->rate);
}

static void shake_final(ntx_shake *s) {
  assert(!s->finalized); /* single final per lifecycle */
  memset(s->buf + s->pos, 0, s->rate - s->pos);
  s->buf[s->pos] |= 0x1F;
  s->buf[s->rate - 1] |= 0x80;
  xor_block(s->st, s->buf, s->rate);
  keccakf(s->st);
  s->pos = 0;
  s->finalized = 1;
}

static void shake_squeeze(ntx_shake *s, void *out, size_t n) {
  uint8_t *o = (uint8_t *)out;
  while (n) {
    if (s->pos == s->rate) {
      keccakf(s->st);
      s->pos = 0;
    }
    size_t t = s->rate - s->pos;
    if (t > n) t = n;
    for (size_t i = 0; i < t; i++) o[i] = st_byte(s->st, s->pos + i);
    o += t; n -= t; s->pos += t;
  }
}

void ntx_shake256_init(ntx_shake *s) { shake_init(s, 200 - 2 * 32); /* 136 */ }
void ntx_shake256_absorb(ntx_shake *s, const void *d, size_t n) { shake_absorb(s, d, n); }
void ntx_shake256_final(ntx_shake *s) { shake_final(s); }
void ntx_shake256_squeeze(ntx_shake *s, void *out, size_t n) { shake_squeeze(s, out, n); }

void ntx_shake256_oneshot(const void *in, size_t n, void *out, size_t outlen) {
  ntx_shake s;
  shake_init(&s, 200 - 2 * 32);
  shake_absorb(&s, in, n);
  shake_final(&s);
  shake_squeeze(&s, out, outlen);
}

/* Streams through the sponge so outlen may exceed the 168-byte rate. */
void ntx_shake128_oneshot(const void *in, size_t n, void *out, size_t outlen) {
  ntx_shake s;
  shake_init(&s, 200 - 2 * 16); /* rate 168 */
  shake_absorb(&s, in, n);
  shake_final(&s);
  shake_squeeze(&s, out, outlen);
}

void ntx_shake128_init(ntx_shake *s) { shake_init(s, 200 - 2 * 16); /* 168 */ }
void ntx_shake128_absorb(ntx_shake *s, const void *d, size_t n) { shake_absorb(s, d, n); }
void ntx_shake128_final(ntx_shake *s) { shake_final(s); }
void ntx_shake128_squeeze(ntx_shake *s, void *out, size_t n) { shake_squeeze(s, out, n); }
