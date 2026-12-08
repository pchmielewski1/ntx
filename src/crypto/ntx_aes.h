#ifndef NTX_AES_H
#define NTX_AES_H

#include <stdint.h>
#include <stddef.h>

/* ---- AES-256-GCM (FIPS 197 Nk=8/Nr=14 + SP 800-38D, 96-bit IV, 128-bit tag) --
 * CNSA 2.0 uses AES-256 for information protection; the AES-128 GCM/CTR modes
 * were deleted in the Task 12 primitive audit (zero consumers after the Task 11
 * CNSA cutover — advisory: do not keep non-approved algorithms around "in case").
 * NONCE CONTRACT: a (key, nonce) pair must NEVER be used for two different
 * plaintexts - reuse breaks both confidentiality and authenticity. Uniqueness is
 * the caller's job: derive the nonce from a per-key counter that is consumed
 * before use and is never allowed to wrap (see rec_send in ntx_tls_rec.c, and
 * the TLS 1.3 record code in ntx_tls13.c).
 * RETURN CONVENTION: 0 on success, nonzero on failure. open verifies the tag
 * (constant-time) BEFORE decrypting and, on authentication failure, zeroizes
 * out[0..len) and returns nonzero. In-place operation (in == out) is allowed.
 * len is limited to 2^36-32 bytes.
 * Side channels: MixColumns and GHASH are constant-time; the S-box is a 256-byte
 * table, so AES is NOT cache-timing safe against a co-resident attacker. */
typedef struct { uint8_t rk[240]; uint8_t h[16]; } ntx_aes256_gcm; /* 15 round keys × 16 */

void ntx_aes256_gcm_init(ntx_aes256_gcm *g, const uint8_t key[32]);
int  ntx_aes256_gcm_seal(const ntx_aes256_gcm *g, const uint8_t nonce[12],
                         const uint8_t *aad, size_t alen,
                         const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]);
int  ntx_aes256_gcm_open(const ntx_aes256_gcm *g, const uint8_t nonce[12],
                         const uint8_t *aad, size_t alen,
                         const uint8_t *in, size_t len, uint8_t *out, const uint8_t tag[16]);

#endif
