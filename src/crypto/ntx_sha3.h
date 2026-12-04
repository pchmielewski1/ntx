#ifndef NTX_SHA3_H
#define NTX_SHA3_H
#include <stdint.h>
#include <stddef.h>

void ntx_sha3_256(const void *in, size_t n, uint8_t out[32]);
void ntx_sha3_384(const void *in, size_t n, uint8_t out[48]);
void ntx_sha3_512(const void *in, size_t n, uint8_t out[64]);

typedef struct { /* lane state, rate, absorb buf, pos */
  uint64_t st[25];
  uint8_t buf[200];
  size_t pos;        /* bytes buffered (absorb) or emitted (squeeze) */
  unsigned rate;     /* bytes */
  int finalized;     /* final() applied padding and switched to squeeze */
} ntx_shake;

/* SHAKE streaming lifecycle: init -> absorb* -> final -> squeeze*
 * (squeeze is resumable; call final exactly once; absorb after final is a
 * documented no-op; double final trips an assert). */
void ntx_shake256_init(ntx_shake *s);
void ntx_shake256_absorb(ntx_shake *s, const void *d, size_t n); /* no-op after final */
void ntx_shake256_final(ntx_shake *s);                 /* switch to squeeze */
void ntx_shake256_squeeze(ntx_shake *s, void *out, size_t n); /* resumable */
void ntx_shake256_oneshot(const void *in, size_t n, void *out, size_t outlen);
void ntx_shake128_oneshot(const void *in, size_t n, void *out, size_t outlen); /* FIPS 204 ML-DSA G1(); outlen may exceed the 168-B rate */

/* SHAKE128 streaming (FIPS 203 SampleNTT). Same lifecycle as SHAKE256 above. */
void ntx_shake128_init(ntx_shake *s);
void ntx_shake128_absorb(ntx_shake *s, const void *d, size_t n); /* no-op after final */
void ntx_shake128_final(ntx_shake *s);
void ntx_shake128_squeeze(ntx_shake *s, void *out, size_t n); /* resumable */

#endif
