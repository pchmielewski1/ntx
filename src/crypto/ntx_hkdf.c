#include "ntx_hkdf.h"
#include "ntx_ct.h"
#include "ntx_hmac.h"
#include <string.h>

void ntx_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len, uint8_t out[32]) {
    uint8_t zero[32];
    if (!salt || salt_len == 0) {
        memset(zero, 0, sizeof zero);
        salt = zero;
        salt_len = sizeof zero;
    }
    ntx_hmac_sha256(salt, salt_len, ikm, ikm_len, out);
}

int ntx_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                    size_t L, uint8_t *okm) {
    if (!prk || !okm) return -1;
    if (L == 0 || L > NTX_HKDF_MAX_OKM) return -1;
    if (!info && info_len != 0) return -1;

    ntx_hmac_sha256_ctx base, c;
    ntx_hmac_sha256_init(&base, prk, 32); /* key schedule once, copied per block */
    uint8_t t[32];
    size_t tlen = 0, done = 0;
    for (unsigned i = 1; done < L; i++) {
        uint8_t ctr = (uint8_t)i;
        c = base;
        if (tlen) ntx_hmac_sha256_update(&c, t, tlen);
        if (info_len) ntx_hmac_sha256_update(&c, info, info_len);
        ntx_hmac_sha256_update(&c, &ctr, 1);
        ntx_hmac_sha256_final(&c, t);
        tlen = 32;
        size_t n = L - done < 32 ? L - done : 32;
        memcpy(okm + done, t, n);
        done += n;
    }
    ntx_wipe(t, sizeof t);
    ntx_wipe(&base, sizeof base);
    return 0;
}

/* ---- SHA-384 (HashLen = 48) -----------------------------------------------
 * Gated with the same NTX_WITH_SHA384 flag as the ntx_hmac.c SHA-384 section
 * (this code calls ntx_hmac_sha384*, which needs the ntx_sha512.c primitives).
 * Consumers that include ntx_sha512.c define the macro; ntx_hkdf.h declares
 * the API either way. */
#ifdef NTX_WITH_SHA384

void ntx_hkdf_extract_sha384(const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len, uint8_t prk[48]) {
    uint8_t zero[48];
    if (!salt || salt_len == 0) {
        memset(zero, 0, sizeof zero);
        salt = zero;
        salt_len = sizeof zero;
    }
    ntx_hmac_sha384(salt, salt_len, ikm, ikm_len, prk);
}

int ntx_hkdf_expand_sha384(const uint8_t prk[48], const uint8_t *info, size_t info_len,
                           size_t okm_len, uint8_t *okm) {
    if (!prk || !okm) return -1;
    if (okm_len == 0 || okm_len > NTX_HKDF_SHA384_MAX_OKM) return -1;
    if (!info && info_len != 0) return -1;

    ntx_hmac_sha384_ctx base, c;
    ntx_hmac_sha384_init(&base, prk, 48); /* key schedule once, copied per block */
    uint8_t t[48];
    size_t tlen = 0, done = 0;
    for (unsigned i = 1; done < okm_len; i++) {
        uint8_t ctr = (uint8_t)i;
        c = base;
        if (tlen) ntx_hmac_sha384_update(&c, t, tlen);
        if (info_len) ntx_hmac_sha384_update(&c, info, info_len);
        ntx_hmac_sha384_update(&c, &ctr, 1);
        ntx_hmac_sha384_final(&c, t);
        tlen = 48;
        size_t n = okm_len - done < 48 ? okm_len - done : 48;
        memcpy(okm + done, t, n);
        done += n;
    }
    ntx_wipe(t, sizeof t);
    ntx_wipe(&base, sizeof base);
    return 0;
}
#endif /* NTX_WITH_SHA384 */
