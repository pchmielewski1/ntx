/* HMAC-SHA384 / HKDF-SHA384 (RFC 2104 + RFC 5869 with Hash = SHA-384) and the
 * TLS 1.3 key-schedule building blocks the CNSA profile uses (RFC 9846 §7.1).
 * Expected values were computed with an independent implementation (CPython
 * hashlib/hmac) — see .superpowers/sdd/2026-12-03-ntx-pqc-cnsa2/task-8-report.md.
 * The SHA-256 paths are covered by t_hmac.c / t_hmac_sha256.c / t_hkdf.c and
 * must stay byte-compatible (Task 8 constraint). */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define NTX_WITH_SHA384 1 /* compile the SHA-384 sections of ntx_hmac.c / ntx_hkdf.c (ntx_sha512.c included below) */

#include "../src/crypto/ntx_hkdf.c"
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_sha1.c"
#define K sha256_K /* ntx_sha256.c and ntx_sha512.c both name their round table K */
#include "../src/crypto/ntx_sha256.c"
#undef K
#define K sha512_K
#include "../src/crypto/ntx_sha512.c"
#undef K

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void hex_to_bin(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hexval((unsigned char)hex[2 * i]);
        int lo = hexval((unsigned char)hex[2 * i + 1]);
        assert(hi >= 0 && lo >= 0);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

#define HMAC384_TC1 "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
#define HMAC384_TC2 "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
#define HKDF384_PRK "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade"
#define HKDF384_OKM42 "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"
#define HKDF384_OKM80 "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a68c6ce5d56116a52005b3f122b88b39b7"
#define HKDF384_OKM48_NOINFO "0a8c436c47640798993780b9e4ef9044fe307889e84bdd401a33a7abdb6d5c36205e215a7c43f1939a35372e73e9669f"
#define HKDF384_PRK_ZEROSALT "10e40cf072a4c5626e43dd22c1cf727d4bb140975c9ad0cbc8e45b40068f8f0ba57cdb598af9dfa6963a96899af047e5"

int main(void) {
    /* ---- HMAC-SHA384 (RFC 4231 TC1/TC2 shapes, SHA-384) ---- */
    {
        uint8_t key[20], out[48], exp[48];
        memset(key, 0x0b, sizeof key);
        ntx_hmac_sha384(key, sizeof key, "Hi There", 8, out);
        hex_to_bin(HMAC384_TC1, exp, 48);
        assert(memcmp(out, exp, 48) == 0);
        ntx_hmac_sha384((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
        hex_to_bin(HMAC384_TC2, exp, 48);
        assert(memcmp(out, exp, 48) == 0);
        printf("PASS hmac-sha384 kat\n");
    }

    /* long key (> 128 B block) must equal HMAC over H(key) */
    {
        uint8_t bigkey[200], out[48], out2[48], hkey[48];
        for (int i = 0; i < 200; i++) bigkey[i] = (uint8_t)i;
        ntx_hmac_sha384(bigkey, sizeof bigkey, "msg", 3, out);
        ntx_sha384_oneshot(bigkey, sizeof bigkey, hkey);
        ntx_hmac_sha384(hkey, 48, "msg", 3, out2);
        assert(memcmp(out, out2, 48) == 0);
        printf("PASS hmac-sha384 long-key\n");
    }

    /* streaming API == one-shot; keyed ctx copy gives same MAC */
    {
        uint8_t key[16];
        for (int i = 0; i < 16; i++) key[i] = (uint8_t)(0xA0 + i);
        uint8_t one[48], two[48], three[48];
        ntx_hmac_sha384(key, 16, "abcdefgh", 8, one);
        ntx_hmac_sha384_ctx c;
        ntx_hmac_sha384_init(&c, key, 16);
        ntx_hmac_sha384_update(&c, "abcd", 4);
        ntx_hmac_sha384_update(&c, "efgh", 4);
        ntx_hmac_sha384_final(&c, two);
        assert(memcmp(one, two, 48) == 0);
        ntx_hmac_sha384_ctx base, d;
        ntx_hmac_sha384_init(&base, key, 16);
        d = base; /* copy a keyed context: same key schedule */
        ntx_hmac_sha384_update(&d, "abcdefgh", 8);
        ntx_hmac_sha384_final(&d, three);
        assert(memcmp(one, three, 48) == 0);
        ntx_wipe(&base, sizeof base);
        printf("PASS hmac-sha384 streaming/ctx-copy\n");
    }

    /* ---- HKDF-SHA384 (RFC 5869 A.1 shapes with SHA-384) ---- */
    {
        uint8_t ikm[22], salt[13], info[10], prk[48], exp[48];
        memset(ikm, 0x0b, sizeof ikm);
        for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);

        ntx_hkdf_extract_sha384(salt, 13, ikm, 22, prk);
        hex_to_bin(HKDF384_PRK, exp, 48);
        assert(memcmp(prk, exp, 48) == 0);

        uint8_t prk0[48], exp0[48];
        ntx_hkdf_extract_sha384(NULL, 0, ikm, 22, prk0);
        hex_to_bin(HKDF384_PRK_ZEROSALT, exp0, 48);
        assert(memcmp(prk0, exp0, 48) == 0);
        printf("PASS hkdf-sha384 extract\n");

        uint8_t okm42[42], okm80[80], exp80[80];
        assert(ntx_hkdf_expand_sha384(prk, info, 10, 42, okm42) == 0);
        hex_to_bin(HKDF384_OKM42, exp80, 42); /* reuse buffer: 42 of it */
        assert(memcmp(okm42, exp80, 42) == 0);
        assert(ntx_hkdf_expand_sha384(prk, info, 10, 80, okm80) == 0); /* 2 blocks */
        hex_to_bin(HKDF384_OKM80, exp80, 80);
        assert(memcmp(okm80, exp80, 80) == 0);
        assert(memcmp(okm80, okm42, 42) == 0); /* prefix property */
        uint8_t okm48[48], exp48[48];
        assert(ntx_hkdf_expand_sha384(prk, NULL, 0, 48, okm48) == 0);
        hex_to_bin(HKDF384_OKM48_NOINFO, exp48, 48);
        assert(memcmp(okm48, exp48, 48) == 0);
        printf("PASS hkdf-sha384 expand\n");

        /* edges */
        uint8_t scratch[64];
        assert(ntx_hkdf_expand_sha384(prk, info, 10, 0, scratch) == -1);
        assert(ntx_hkdf_expand_sha384(prk, info, 10, NTX_HKDF_SHA384_MAX_OKM + 1, scratch) == -1);
        assert(ntx_hkdf_expand_sha384(NULL, info, 10, 48, scratch) == -1);
        assert(ntx_hkdf_expand_sha384(prk, info, 10, 48, NULL) == -1);
        assert(ntx_hkdf_expand_sha384(prk, NULL, 5, 48, scratch) == -1);
        assert(ntx_hkdf_expand_sha384(prk, info, 10, NTX_HKDF_SHA384_MAX_OKM, NULL) == -1);
        printf("PASS hkdf-sha384 edges\n");
    }

    /* SHA-256 paths unchanged: RFC 5869 A.1 case 1 still extracts the known PRK */
    {
        uint8_t ikm[22], salt[13], prk[32];
        memset(ikm, 0x0b, sizeof ikm);
        for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        ntx_hkdf_extract(salt, 13, ikm, 22, prk);
        /* value from t_hkdf.c's pinned vector: rfc5869-case1-extract */
        static const char *want =
            "077709362c2e32df0ddc3f0dc47bba63"
            "90b6c73bb50f9c3122ec844ad7c2b3e5";
        uint8_t exp[32];
        hex_to_bin(want, exp, 32);
        assert(memcmp(prk, exp, 32) == 0);
        printf("PASS sha256-path-intact\n");
    }

    printf("t_hkdf384: ALL PASS\n");
    return 0;
}
