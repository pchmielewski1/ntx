#ifndef NTX_SHA512_H
#define NTX_SHA512_H
#include <stdint.h>
#include <stddef.h>

typedef struct { uint64_t h[8]; uint8_t blk[128]; uint64_t total; int is384; } ntx_sha512_ctx;

void ntx_sha512_init(ntx_sha512_ctx *c);            /* SHA-512 */
void ntx_sha384_init(ntx_sha512_ctx *c);            /* SHA-384 */
void ntx_sha512_update(ntx_sha512_ctx *c, const void *d, size_t n);
void ntx_sha512_final(ntx_sha512_ctx *c, uint8_t *out); /* 64 B SHA-512, 48 B SHA-384 */
void ntx_sha512_oneshot(const void *d, size_t n, uint8_t out[64]);
void ntx_sha384_oneshot(const void *d, size_t n, uint8_t out[48]);

#endif
