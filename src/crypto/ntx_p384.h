#ifndef NTX_P384_H
#define NTX_P384_H
#include <stdint.h>

/* P-384 (FIPS 186-4 D.2.4) ECDH per SP 800-56A Rev.3, with the full RFC 9846
 * §4.2.8.2 peer validation (tag 0x04, coords in [0,p), on-curve, not infinity)
 * and RFC 10024 §4.2-4.3 rejection of an all-zero ECDH output. Field
 * arithmetic runs on the ntx_bignum Montgomery core; the scalar multiplication
 * is a Montgomery ladder (x-only), constant-time with respect to the private
 * scalar. Callers map -1 to illegal_parameter semantics. */

/* priv = (d64 mod (n-1)) + 1; pub = 0x04||X||Y; returns 0 ok, -1 on RNG/domain failure */
int p384_keypair(uint8_t priv[48], uint8_t pub97[97], const uint8_t d64[64]);

/* 1 iff tag 0x04, X,Y < p, on-curve, not infinity */
int p384_valid_pub(const uint8_t pub97[97]);

/* validates peer; rejects zero X; 0 ok, -1 reject (no partial write of x48 on fail — zeroize) */
int p384_ecdh(const uint8_t priv[48], const uint8_t peer97[97], uint8_t x48[48]);

#endif
