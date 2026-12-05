#ifndef NTX_HMAC_H
#define NTX_HMAC_H

#include <stdint.h>
#include <stddef.h>
#include "ntx_sha256.h"
#include "ntx_sha512.h"

/* One-shot. key may be NULL only with klen == 0 (HMAC of the empty key). */
void ntx_hmac_sha1(const uint8_t *key, size_t klen, const void *msg, size_t n, uint8_t out[20]);
void ntx_hmac_sha256(const uint8_t *key, size_t klen, const void *msg, size_t n, uint8_t out[32]);

/* Incremental HMAC-SHA256. A keyed context can be copied (plain struct assignment) to
 * start many MACs under one key without redoing the key schedule - HKDF-Expand and the
 * TLS 1.2 PRF do exactly that. _final() wipes the context it is given. */
typedef struct {
    ntx_sha256_ctx in;  /* inner hash, already fed K ^ ipad */
    ntx_sha256_ctx out; /* outer hash, already fed K ^ opad */
} ntx_hmac_sha256_ctx;

void ntx_hmac_sha256_init(ntx_hmac_sha256_ctx *c, const uint8_t *key, size_t klen);
void ntx_hmac_sha256_update(ntx_hmac_sha256_ctx *c, const void *msg, size_t n);
void ntx_hmac_sha256_final(ntx_hmac_sha256_ctx *c, uint8_t out[32]);

/* ---- SHA-384 (block size 128) — CNSA 2.0 TLS 1.3 profile (Task 8). Same
 * semantics as the SHA-256 trio above; keys longer than 128 B are hashed with
 * SHA-384 first. The SHA-256 APIs above are byte-for-byte unchanged.
 * The implementations in ntx_hmac.c compile only when NTX_WITH_SHA384 is
 * defined (they need the ntx_sha512.c primitives); unity consumers must also
 * include ntx_sha512.c and define the macro before including ntx_hmac.c. */
void ntx_hmac_sha384(const uint8_t *key, size_t klen, const void *msg, size_t n, uint8_t out[48]);

typedef struct {
    ntx_sha512_ctx in;  /* inner hash, already fed K ^ ipad (128 B) */
    ntx_sha512_ctx out; /* outer hash, already fed K ^ opad (128 B) */
} ntx_hmac_sha384_ctx;

void ntx_hmac_sha384_init(ntx_hmac_sha384_ctx *c, const uint8_t *key, size_t klen);
void ntx_hmac_sha384_update(ntx_hmac_sha384_ctx *c, const void *msg, size_t n);
void ntx_hmac_sha384_final(ntx_hmac_sha384_ctx *c, uint8_t out[48]);

#endif
