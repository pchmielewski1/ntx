/* AES-256-GCM (SP 800-38D) KATs: NIST cases 12-16 exact ct+tag.
 * Cases 12-15 (96-bit IV) run through the public API; case 16 uses the
 * 60-byte IV of the SP 800-38D appendix, which the 12-byte-nonce API cannot
 * take, so it is driven through the internal GHASH/CTR helpers (the same
 * ones the public path uses) exactly as SP 800-38D §7.1 defines J0 for
 * |IV| != 96. Expected values: NIST SP 800-38D (cases 12-15 dual-verified
 * against Go crypto/cipher FIPS GCM and python cryptography; case 16 against
 * python cryptography and an independent textbook GCM).
 * open returns 0 on success and nonzero on failure (tag mismatch), zeroizing
 * out on failure. */
#include "../src/crypto/ntx_aes.c"
#include "../src/ui/ntx_diag.c"
#include "util.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(const char *name, const uint8_t *got, const uint8_t *exp, size_t n) {
    if (memcmp(got, exp, n) != 0) {
        printf("FAIL %s\n", name);
        for (size_t k = 0; k < n; k++) printf("%02X ", got[k]);
        putchar(10);
        exit(1);
    }
    printf("PASS %s\n", name);
}

static void check_int(const char *name, int got, int exp) {
    if (got != exp) {
        printf("FAIL %s (got %d want %d)\n", name, got, exp);
        exit(1);
    }
    printf("PASS %s\n", name);
}

/* SP 800-38D §7.1 J0 for an arbitrary-length IV, via the internal helpers. */
static void gcm_j0_long_iv(const ntx_aes256_gcm *g, const uint8_t *iv, size_t ivn, uint8_t j0[16]) {
    ghash_t gh;
    ghash_init(&gh, g->h);
    ghash_update(&gh, iv, ivn);
    uint8_t blk[16];
    memset(blk, 0, 16);
    st64be(blk + 8, (uint64_t)ivn * 8);
    ghash_block(&gh, blk);
    st64be(j0, gh.y1);
    st64be(j0 + 8, gh.y0);
}

int main(void) {
    uint8_t key[32], nonce[12], aad[64], pt[64], ct[64], out[64], tag[16], exp[64];
    ntx_aes256_gcm g;

    /* case 12: K=0, IV=0, no AAD, no P */
    memset(key, 0, 32);
    memset(nonce, 0, 12);
    ntx_aes256_gcm_init(&g, key);
    hex_to_bytes("530f8afbc74536b9a963b4f1c4cb738b", exp, 16);
    check_int("gcm12-seal", ntx_aes256_gcm_seal(&g, nonce, NULL, 0, NULL, 0, NULL, tag), 0);
    check("gcm12-tag", tag, exp, 16);
    check_int("gcm12-open", ntx_aes256_gcm_open(&g, nonce, NULL, 0, NULL, 0, NULL, tag), 0);

    /* case 13: K=0, IV=0, P=0^16 */
    hex_to_bytes("00000000000000000000000000000000", pt, 16);
    check_int("gcm13-seal", ntx_aes256_gcm_seal(&g, nonce, NULL, 0, pt, 16, ct, tag), 0);
    hex_to_bytes("cea7403d4d606b6e074ec5d3baf39d18", exp, 16);
    check("gcm13-ct", ct, exp, 16);
    hex_to_bytes("d0d1c8a799996bf0265b98b5d48ab919", exp, 16);
    check("gcm13-tag", tag, exp, 16);

    /* case 14: multi-block (60 B), no AAD */
    hex_to_bytes("feffe9928665731c6d3a84fb12b6d0acfeffe9928665731c6d3a84fb12b6d0ac", key, 32);
    hex_to_bytes("cafebabefacedbaddecaf888", nonce, 12);
    hex_to_bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", pt, 60);
    ntx_aes256_gcm_init(&g, key);
    check_int("gcm14-seal", ntx_aes256_gcm_seal(&g, nonce, NULL, 0, pt, 60, ct, tag), 0);
    hex_to_bytes("cb0b742714c450b420e76a257ea2923a57cc20cdcbb5c7648d9bc338727db209537c45dad3b49eb0d02d119581cc1d956194a7330de8414b970f387b", exp, 60);
    check("gcm14-ct", ct, exp, 60);
    hex_to_bytes("911b797444471a9ab29812a7dcf4a695", exp, 16);
    check("gcm14-tag", tag, exp, 16);

    /* case 15: same + 20 B AAD */
    hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, 20);
    check_int("gcm15-seal", ntx_aes256_gcm_seal(&g, nonce, aad, 20, pt, 60, ct, tag), 0);
    hex_to_bytes("cb0b742714c450b420e76a257ea2923a57cc20cdcbb5c7648d9bc338727db209537c45dad3b49eb0d02d119581cc1d956194a7330de8414b970f387b", exp, 60);
    check("gcm15-ct", ct, exp, 60);
    hex_to_bytes("16ea0bdaeaba340e477388d7e3e48a74", exp, 16);
    check("gcm15-tag", tag, exp, 16);
    check_int("gcm15-open", ntx_aes256_gcm_open(&g, nonce, aad, 20, ct, 60, out, tag), 0);
    check("gcm15-open-pt", out, pt, 60);

    /* case 16: 60-byte IV (SP 800-38D appendix) via the internal GHASH/CTR
     * helpers — the public API's nonce is fixed at 12 bytes by contract. */
    {
        uint8_t iv16[60];
        uint8_t ct16[60], tag16[16], j0[16], ctr[16], ks[16], y[16];
        hex_to_bytes("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525410aedf50aa0de657ba637b39", iv16, 60);
        gcm_j0_long_iv(&g, iv16, 60, j0);
        memcpy(ctr, j0, 16);
        for (size_t o = 0; o < 60; o += 16) {
            gcm_inc32(ctr);
            aes_encrypt_block_n(g.rk, 14, ctr, ks);
            size_t m = 60 - o < 16 ? 60 - o : 16;
            for (size_t i = 0; i < m; i++) ct16[o + i] = (uint8_t)(pt[o + i] ^ ks[i]);
        }
        ghash_t gh;
        ghash_init(&gh, g.h);
        ghash_update(&gh, aad, 20);
        ghash_update(&gh, ct16, 60);
        ghash_final(&gh, 20, 60, y);
        aes_encrypt_block_n(g.rk, 14, j0, ks);
        for (int i = 0; i < 16; i++) tag16[i] = (uint8_t)(y[i] ^ ks[i]);
        hex_to_bytes("47670d75d47089d23579950e06136673c0d7abc91c71a1650b9bf2f0d31615de1e81c584944b11942f95e8067e521b0b1b4b1c08682d1c82f7df844b", exp, 60);
        check("gcm16-ct", ct16, exp, 60);
        hex_to_bytes("26bbd9b5bbe4c0e7fae60b11292f8e2f", exp, 16);
        check("gcm16-tag", tag16, exp, 16);
    }

    /* tampered tag: open fails (nonzero) and out is zeroized */
    check_int("gcm-tamper-open-ok", ntx_aes256_gcm_open(&g, nonce, aad, 20, ct, 60, out, tag), 0);
    uint8_t badtag[16];
    memcpy(badtag, tag, 16);
    badtag[0] ^= 0x01;
    memset(out, 0xAA, 60);
    check_int("gcm-tamper-tag", ntx_aes256_gcm_open(&g, nonce, aad, 20, ct, 60, out, badtag), 1);
    for (int i = 0; i < 60; i++) assert(out[i] == 0);
    printf("PASS gcm-tamper-tag-zeroized\n");

    /* single-bit flips in ct and aad are rejected */
    uint8_t badct[60], badaad[20];
    memcpy(badct, ct, 60);
    badct[33] ^= 0x08;
    memset(out, 0xAA, 60);
    check_int("gcm-tamper-ct", ntx_aes256_gcm_open(&g, nonce, aad, 20, badct, 60, out, tag), 1);
    for (int i = 0; i < 60; i++) assert(out[i] == 0);
    memcpy(badaad, aad, 20);
    badaad[7] ^= 0x40;
    memset(out, 0xAA, 60);
    check_int("gcm-tamper-aad", ntx_aes256_gcm_open(&g, nonce, badaad, 20, ct, 60, out, tag), 1);
    for (int i = 0; i < 60; i++) assert(out[i] == 0);
    printf("PASS gcm-tamper-ct-aad-zeroized\n");

    /* in-place seal then in-place open */
    uint8_t buf[60];
    memcpy(buf, pt, 60);
    check_int("gcm-inplace-seal", ntx_aes256_gcm_seal(&g, nonce, aad, 20, buf, 60, buf, tag), 0);
    check_int("gcm-inplace-open", ntx_aes256_gcm_open(&g, nonce, aad, 20, buf, 60, buf, tag), 0);
    check("gcm-inplace-pt", buf, pt, 60);

    return 0;
}
