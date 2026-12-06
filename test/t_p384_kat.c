/* P-384 ECDH (SP 800-56A + RFC 9846 §4.2.8.2) KATs.
 * Vectors: test/fixtures/pqc/p384/ecdh/vectors.txt — wycheproof
 * ecdh_secp384r1 (pinned commit, see gen_acvp_p384.py) dual-verified against
 * Go crypto/ecdh. Missing fixtures are FAILURES (no soft-skip).
 * Covers: exact shared X (965 vectors), invalid-point rejection with zeroized
 * output (22 vectors), G-based sanity (priv=1 ⇒ pub=G, ECDH(1,G)=X(G)),
 * tag/coordinate/on-curve/infinity negatives, zero-output rejection
 * (priv=n ⇒ n·G = O ⇒ x48 zero, -1), degenerate A=-G keypair rejection
 * (d64=n-2), SP 800-56A priv-range validation (priv=n+5 rejected,
 * priv=n-1 accepted), keypair validity and DH agreement. */
#include "../src/crypto/ntx_bignum.c"
#define P ntx_p384_P
#define CURVE_B ntx_p384_CURVE_B
#define GX ntx_p384_GX
#define GY ntx_p384_GY
#define N ntx_p384_N
#define ONE ntx_p384_ONE
#define fe_add ntx_p384_fe_add
#define fe_inv ntx_p384_fe_inv
#define fe_mul ntx_p384_fe_mul
#define fe_sqr ntx_p384_fe_sqr
#define fe_sub ntx_p384_fe_sub
#include "../src/crypto/ntx_p384.c"
#undef P
#undef CURVE_B
#undef GX
#undef GY
#undef N
#undef ONE
#undef fe_add
#undef fe_inv
#undef fe_mul
#undef fe_sqr
#undef fe_sub
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t TGX[48] = {
    0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD, 0x74,
    0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A, 0x38,
    0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A, 0xB7};
static const uint8_t TGY[48] = {
    0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC, 0x29,
    0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8, 0xC0,
    0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E, 0x5F};
static const uint8_t TP48[48] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t TN48[48] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73};

static int all_zero(const uint8_t *a, size_t n) {
    uint8_t z = 0;
    for (size_t i = 0; i < n; i++) z |= a[i];
    return z == 0;
}

static void fail(const char *what, const char *label) {
    fprintf(stderr, "FAIL %s (%s)\n", what, label ? label : "");
    exit(1);
}

int main(void) {
    static char line[1024];
    uint8_t priv[48], pub[97], shared[48], x[48];
    int naccept = 0, nreject = 0;

    /* (a) fixture KATs: exact shared X / rejection with zeroized output */
    FILE *f = fopen("test/fixtures/pqc/p384/ecdh/vectors.txt", "r");
    if (!f) fail("open fixtures (run from repo root)", NULL);
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char op[8], privh[97], pubh[195], shh[97], label[64];
        int want;
        if (sscanf(line, "%7s %96s %194s %96s %d %63s", op, privh, pubh, shh, &want, label) != 6 ||
            strcmp(op, "ecdh") != 0) {
            fclose(f);
            fail("parse line", NULL);
        }
        hex_to_bytes(privh, priv, 48);
        hex_to_bytes(pubh, pub, 97);
        hex_to_bytes(shh, shared, 48);
        memset(x, 0xAA, sizeof x);
        int got = p384_ecdh(priv, pub, x);
        if (want == 1) {
            if (got != 0) { fclose(f); fail("ecdh rejected valid peer", label); }
            if (memcmp(x, shared, 48) != 0) { fclose(f); fail("shared X mismatch", label); }
            if (p384_valid_pub(pub) != 1) { fclose(f); fail("valid_pub rejected", label); }
            naccept++;
        } else {
            if (got != -1) { fclose(f); fail("ecdh accepted invalid peer", label); }
            if (!all_zero(x, 48)) { fclose(f); fail("x48 not zeroized on reject", label); }
            nreject++;
        }
    }
    fclose(f);
    if (naccept < 900 || nreject < 20) fail("too few vectors", NULL);
    printf("PASS p384-kat (accept=%d reject=%d)\n", naccept, nreject);

    /* (b) d64=0 ⇒ priv = (0 mod (n-1)) + 1 = 1 ⇒ pub = 0x04||GX||GY; ECDH(1, G) = X(G) */
    uint8_t d64[64], pk[48], pub97[97];
    memset(d64, 0, sizeof d64);
    if (p384_keypair(pk, pub97, d64) != 0) fail("keypair d64=0", NULL);
    if (!all_zero(pk, 47) || pk[47] != 1) fail("priv != 1", NULL);
    if (pub97[0] != 0x04 || memcmp(pub97 + 1, TGX, 48) != 0 || memcmp(pub97 + 49, TGY, 48) != 0)
        fail("pub(1) != G", NULL);
    uint8_t g97[97];
    g97[0] = 0x04;
    memcpy(g97 + 1, TGX, 48);
    memcpy(g97 + 49, TGY, 48);
    if (p384_ecdh(pk, g97, x) != 0 || memcmp(x, TGX, 48) != 0) fail("ECDH(1,G) != X(G)", NULL);
    if (p384_valid_pub(g97) != 1) fail("valid_pub(G)", NULL);
    printf("PASS p384-g-sanity\n");

    /* (c) validation negatives */
    uint8_t bad[97];
    memcpy(bad, g97, 97);
    bad[0] = 0x02;
    if (p384_valid_pub(bad) != 0) fail("tag 0x02 accepted", NULL);
    bad[0] = 0x03;
    if (p384_valid_pub(bad) != 0) fail("tag 0x03 accepted", NULL);
    bad[0] = 0x04;
    memcpy(bad, g97, 97);
    memcpy(bad + 1, TP48, 48); /* X == p */
    if (p384_valid_pub(bad) != 0) fail("X == p accepted", NULL);
    bad[43] = 0x01; /* X = p + 1 (p's low limbs are ...0000 FFFFFFFF) */
    bad[44] = bad[45] = bad[46] = bad[47] = 0x00;
    if (p384_valid_pub(bad) != 0) fail("X > p accepted", NULL);
    memcpy(bad, g97, 97);
    bad[96] ^= 0x01; /* off-curve: Y ^ 1 */
    if (p384_valid_pub(bad) != 0) fail("off-curve accepted", NULL);
    memcpy(bad, g97, 97);
    memset(bad + 1, 0, 96); /* infinity (0,0) */
    if (p384_valid_pub(bad) != 0) fail("infinity accepted", NULL);
    printf("PASS p384-valid-negatives\n");

    /* (d) ecdh with an invalid peer rejects and leaves x48 all-zero */
    memcpy(bad, g97, 97);
    bad[0] = 0x02;
    memset(x, 0xAA, sizeof x);
    if (p384_ecdh(pk, bad, x) != -1 || !all_zero(x, 48)) fail("ecdh tag-0x02", NULL);
    memcpy(bad, g97, 97);
    bad[96] ^= 0x01;
    memset(x, 0xAA, sizeof x);
    if (p384_ecdh(pk, bad, x) != -1 || !all_zero(x, 48)) fail("ecdh off-curve", NULL);

    /* (e) constructed share with X = 0: priv = n ⇒ n·G = O ⇒ reject (RFC 10024) */
    memset(x, 0xAA, sizeof x);
    if (p384_ecdh(TN48, g97, x) != -1 || !all_zero(x, 48)) fail("ecdh priv=n", NULL);
    uint8_t zero48[48];
    memset(zero48, 0, sizeof zero48);
    memset(x, 0xAA, sizeof x);
    if (p384_ecdh(zero48, g97, x) != -1 || !all_zero(x, 48)) fail("ecdh priv=0", NULL);
    printf("PASS p384-zero-output\n");

    /* (f) degenerate Y-recovery: d64 = n-2 ⇒ priv = n-1 ⇒ A = -G ⇒ x_A == x_G,
     * chord recovery degenerates to Y = +GY (wrong). Must be rejected. */
    uint8_t dn2[64];
    memset(dn2, 0, 16);
    memcpy(dn2 + 16, TN48, 48);
    dn2[63] = (uint8_t)(TN48[47] - 2); /* d64 = n - 2 ⇒ priv = n - 1 ⇒ A = -G */
    if (p384_keypair(pk, pub97, dn2) != -1) fail("keypair d64=n-2 (A=-G) accepted", NULL);
    printf("PASS p384-degenerate-negG\n");

    /* (g) SP 800-56A 5.6.4.1.2: p384_ecdh priv must be in [1, n-1] */
    uint8_t pn5[48];
    memcpy(pn5, TN48, 48);
    pn5[47] = (uint8_t)(TN48[47] + 5); /* priv = n + 5 ⇒ reject + zeroize */
    memset(x, 0xAA, sizeof x);
    if (p384_ecdh(pn5, g97, x) != -1 || !all_zero(x, 48)) fail("ecdh priv=n+5 accepted", NULL);
    uint8_t pn1[48];
    memcpy(pn1, TN48, 48);
    pn1[47] = (uint8_t)(TN48[47] - 1); /* priv = n - 1 is valid: (n-1)·G = -G, X = X(G) */
    if (p384_ecdh(pn1, g97, x) != 0 || memcmp(x, TGX, 48) != 0) fail("ecdh priv=n-1", NULL);
    printf("PASS p384-priv-range\n");

    /* keypair validity + DH agreement over random entropy */
    uint64_t st = 0x9E3779B97F4A7C15ULL;
    for (int t = 0; t < 8; t++) {
        for (int i = 0; i < 64; i++) {
            st ^= st << 13; st ^= st >> 7; st ^= st << 17;
            d64[i] = (uint8_t)(st >> 32);
        }
        uint8_t a[48], b[48], pa[97], pb[97], s1[48], s2[48];
        if (p384_keypair(a, pa, d64) != 0) fail("keypair", NULL);
        for (int i = 0; i < 64; i++) {
            st ^= st << 13; st ^= st >> 7; st ^= st << 17;
            d64[i] = (uint8_t)(st >> 32);
        }
        if (p384_keypair(b, pb, d64) != 0) fail("keypair 2", NULL);
        if (p384_valid_pub(pa) != 1 || p384_valid_pub(pb) != 1) fail("keypair pub invalid", NULL);
        if (p384_ecdh(a, pb, s1) != 0 || p384_ecdh(b, pa, s2) != 0) fail("ecdh agreement", NULL);
        if (memcmp(s1, s2, 48) != 0) fail("shared secrets differ", NULL);
        if (p384_ecdh(a, g97, s1) != 0 || memcmp(s1, pa + 1, 48) != 0) fail("pub X mismatch", NULL);
    }
    printf("PASS p384-keypair-agreement\n");
    return 0;
}
