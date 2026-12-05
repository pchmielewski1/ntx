#include "ntx_p384.h"

#include "ntx_bignum.h"
#include "ntx_ct.h"

#include <string.h>

/* P-384 domain parameters (FIPS 186-4 D.2.4), big-endian, 48 bytes.
 * a = -3 mod p; p ≡ 3 (mod 4) so sqrt(c) = c^((p+1)/4). */
#define P384_BYTES 48

static const uint8_t P[P384_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t N[P384_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73};
static const uint8_t CURVE_B[P384_BYTES] = {
    0xB3, 0x31, 0x2F, 0xA7, 0xE2, 0x3E, 0xE7, 0xE4, 0x98, 0x8E, 0x05, 0x6B, 0xE3, 0xF8, 0x2D, 0x19,
    0x18, 0x1D, 0x9C, 0x6E, 0xFE, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8F, 0x50, 0x13, 0x87, 0x5A,
    0xC6, 0x56, 0x39, 0x8D, 0x8A, 0x2E, 0xD1, 0x9D, 0x2A, 0x85, 0xC8, 0xED, 0xD3, 0xEC, 0x2A, 0xEF};
static const uint8_t GX[P384_BYTES] = {
    0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD, 0x74,
    0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A, 0x38,
    0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A, 0xB7};
static const uint8_t GY[P384_BYTES] = {
    0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC, 0x29,
    0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8, 0xC0,
    0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E, 0x5F};
static const uint8_t ONE[P384_BYTES] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
/* p - 2 (inversion exponent) and (p + 1) / 4 (sqrt exponent; p ≡ 3 mod 4). Both public. */
static const uint8_t INV_E[P384_BYTES] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFD};
static const uint8_t SQRT_E[P384_BYTES] = {
    0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBF, 0xFF, 0xFF, 0xFF, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00};

/* ---- field arithmetic (48-byte big-endian, values < p) ---------------------- */

/* r = a + b mod p, branch-free (a, b < p ⇒ a + b < 2p). r may alias a or b. */
static void fe_add(uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES], const uint8_t b[P384_BYTES]) {
    uint8_t t[P384_BYTES], d[P384_BYTES];
    unsigned c = 0, br = 0;
    for (int i = P384_BYTES - 1; i >= 0; i--) {
        unsigned s = (unsigned)a[i] + b[i] + c;
        t[i] = (uint8_t)s;
        c = s >> 8;
    }
    for (int i = P384_BYTES - 1; i >= 0; i--) {
        int v = (int)t[i] - (int)P[i] - (int)br;
        d[i] = (uint8_t)v;
        br = (v < 0);
    }
    uint8_t mask = (uint8_t)(0u - (c | (br ^ 1u))); /* sum >= p */
    for (int i = 0; i < P384_BYTES; i++) r[i] = (uint8_t)((d[i] & mask) | (t[i] & (uint8_t)~mask));
}

/* r = a - b mod p, branch-free. r may alias a or b. */
static void fe_sub(uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES], const uint8_t b[P384_BYTES]) {
    uint8_t t[P384_BYTES], d[P384_BYTES];
    int br = 0;
    for (int i = P384_BYTES - 1; i >= 0; i--) {
        int v = (int)a[i] - (int)b[i] - br;
        t[i] = (uint8_t)v;
        br = (v < 0);
    }
    unsigned c = 0;
    for (int i = P384_BYTES - 1; i >= 0; i--) {
        unsigned s = (unsigned)t[i] + (unsigned)P[i] + c;
        d[i] = (uint8_t)s;
        c = s >> 8;
    }
    uint8_t mask = (uint8_t)(0u - (unsigned)br); /* a < b: add p back */
    for (int i = 0; i < P384_BYTES; i++) r[i] = (uint8_t)((d[i] & mask) | (t[i] & (uint8_t)~mask));
}

/* r = a * b mod p on the Montgomery core (context pre-built once per call). */
static void fe_mul(const ntx_mont *mc, uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES],
                   const uint8_t b[P384_BYTES]) {
    uint32_t al[NTX_MONT_MAX_LIMBS], bl[NTX_MONT_MAX_LIMBS];
    ntx_mont_from_be(mc, al, a, P384_BYTES);
    ntx_mont_from_be(mc, bl, b, P384_BYTES);
    ntx_mont_mul(mc, al, al, mc->rr); /* a*R mod m (reduces a even if a >= m) */
    ntx_mont_mul(mc, al, al, bl);     /* (a*R)*b*R^-1 = a*b mod m */
    ntx_mont_to_be(mc, r, P384_BYTES, al);
    ntx_wipe(al, sizeof al);
    ntx_wipe(bl, sizeof bl);
}

static void fe_sqr(const ntx_mont *mc, uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES]) {
    fe_mul(mc, r, a, a);
}

/* r = a^(p-2) mod p (public exponent; a may be secret). */
static void fe_inv(const ntx_mont *mc, uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES]) {
    ntx_mont_exp(mc, r, P384_BYTES, a, P384_BYTES, INV_E, P384_BYTES);
}

static void fe_sqrt(const ntx_mont *mc, uint8_t r[P384_BYTES], const uint8_t a[P384_BYTES]) {
    ntx_mont_exp(mc, r, P384_BYTES, a, P384_BYTES, SQRT_E, P384_BYTES);
}

static int fe_is_zero(const uint8_t a[P384_BYTES]) {
    uint8_t z = 0;
    for (int i = 0; i < P384_BYTES; i++) z |= a[i];
    return z == 0;
}

/* rhs = x^3 - 3x + b (the curve right-hand side). */
static void curve_rhs(const ntx_mont *mc, uint8_t rhs[P384_BYTES], const uint8_t x[P384_BYTES]) {
    uint8_t x2[P384_BYTES], t[P384_BYTES];
    fe_sqr(mc, x2, x);
    fe_mul(mc, rhs, x2, x); /* x^3 */
    fe_add(t, x, x);
    fe_add(t, t, x);        /* 3x */
    fe_sub(rhs, rhs, t);
    fe_add(rhs, rhs, CURVE_B);
}

/* 1 iff x, y are canonical and y^2 = x^3 - 3x + b. All checks run
 * unconditionally; the verdict is a single branch on the accumulated flags. */
static int point_on_curve(const ntx_mont *mc, const uint8_t x[P384_BYTES],
                          const uint8_t y[P384_BYTES]) {
    uint8_t lhs[P384_BYTES], rhs[P384_BYTES];
    unsigned flags = 0;
    flags |= (unsigned)(ntx_bn_cmp(x, P, P384_BYTES) >= 0);
    flags |= (unsigned)(ntx_bn_cmp(y, P, P384_BYTES) >= 0);
    fe_sqr(mc, lhs, y);
    curve_rhs(mc, rhs, x);
    flags |= (unsigned)(ntx_ct_eq(lhs, rhs, P384_BYTES) == 0);
    return flags == 0;
}

/* ---- x-only Montgomery ladder (Montgomery 1987, Weierstrass form, a = -3) ---
 * Points are projective x = X/Z; the identity is (1, 0). xDBL:
 *   X' = (X^2 - aZ^2)^2 - 8bXZ^3,  Z' = 4Z(X^3 + aXZ^2 + bZ^3)
 * xADD (given the affine x0 of the constant difference P1-P2):
 *   X' = 2(X1X2 + aZ1Z2)(X1Z2 + X2Z1) + 4b(Z1Z2)^2 - x0(X1Z2 - X2Z1)^2,
 *   Z' = (X1Z2 - X2Z1)^2
 * Both are branch-free and handle the identity (Z = 0) correctly, which is what
 * makes the ladder constant-time: every bit runs one xADD + one xDBL and a
 * masked conditional swap; nothing branches or indexes on the scalar. */

typedef struct {
    uint8_t X[P384_BYTES], Z[P384_BYTES];
} xpt;

static void xpt_cswap(xpt *a, xpt *b, uint32_t bit) {
    uint8_t mask = (uint8_t)(0u - bit);
    for (int i = 0; i < P384_BYTES; i++) {
        uint8_t d = (uint8_t)((a->X[i] ^ b->X[i]) & mask);
        a->X[i] ^= d;
        b->X[i] ^= d;
        d = (uint8_t)((a->Z[i] ^ b->Z[i]) & mask);
        a->Z[i] ^= d;
        b->Z[i] ^= d;
    }
}

static void xdbl(const ntx_mont *mc, xpt *out, const xpt *p) {
    uint8_t X2[P384_BYTES], Z2[P384_BYTES], t1[P384_BYTES], t2[P384_BYTES], t3[P384_BYTES],
        t4[P384_BYTES], t5[P384_BYTES], threeZ2[P384_BYTES];
    fe_sqr(mc, X2, p->X);
    fe_sqr(mc, Z2, p->Z);
    fe_add(threeZ2, Z2, Z2);
    fe_add(threeZ2, threeZ2, Z2); /* 3Z^2 */
    fe_add(t1, X2, threeZ2);      /* X^2 - aZ^2  (a = -3) */
    fe_sub(t2, X2, threeZ2);      /* X^2 + aZ^2 */
    fe_mul(mc, t3, t2, p->X);     /* X^3 + aXZ^2 */
    fe_mul(mc, t4, Z2, p->Z);
    fe_mul(mc, t4, t4, CURVE_B);  /* bZ^3 */
    fe_add(t3, t3, t4);           /* X^3 + aXZ^2 + bZ^3 */
    fe_mul(mc, t5, t3, p->Z);
    fe_add(out->Z, t5, t5);
    fe_add(out->Z, out->Z, out->Z); /* 4Z(X^3 + aXZ^2 + bZ^3) */
    fe_sqr(mc, t1, t1);             /* (X^2 - aZ^2)^2 */
    fe_mul(mc, t5, p->X, t4);
    fe_add(t5, t5, t5);
    fe_add(t5, t5, t5);
    fe_add(t5, t5, t5);           /* 8bXZ^3 */
    fe_sub(out->X, t1, t5);
    ntx_wipe(X2, sizeof X2);
    ntx_wipe(Z2, sizeof Z2);
    ntx_wipe(t1, sizeof t1);
    ntx_wipe(t2, sizeof t2);
    ntx_wipe(t3, sizeof t3);
    ntx_wipe(t4, sizeof t4);
    ntx_wipe(t5, sizeof t5);
    ntx_wipe(threeZ2, sizeof threeZ2);
}

static void xadd(const ntx_mont *mc, xpt *out, const xpt *p1, const xpt *p2,
                 const uint8_t x0[P384_BYTES]) {
    uint8_t Z1Z2[P384_BYTES], T[P384_BYTES], S[P384_BYTES], D[P384_BYTES], D2[P384_BYTES],
        num[P384_BYTES], threeZ1Z2[P384_BYTES], tmp[P384_BYTES];
    fe_mul(mc, Z1Z2, p1->Z, p2->Z);
    fe_mul(mc, T, p1->X, p2->X);
    fe_add(threeZ1Z2, Z1Z2, Z1Z2);
    fe_add(threeZ1Z2, threeZ1Z2, Z1Z2);
    fe_sub(T, T, threeZ1Z2); /* X1X2 + aZ1Z2 (a = -3) */
    fe_mul(mc, S, p1->X, p2->Z);
    fe_mul(mc, tmp, p2->X, p1->Z);
    fe_add(S, S, tmp);       /* X1Z2 + X2Z1 */
    fe_sub(D, S, tmp);       /* X1Z2 - X2Z1 (S - 2·X2Z1 = S - tmp - tmp) */
    fe_sub(D, D, tmp);
    fe_sqr(mc, D2, D);
    fe_mul(mc, num, T, S);
    fe_add(num, num, num); /* 2(T)(S) */
    fe_sqr(mc, tmp, Z1Z2);
    fe_mul(mc, tmp, tmp, CURVE_B);
    fe_add(tmp, tmp, tmp);
    fe_add(tmp, tmp, tmp); /* 4b(Z1Z2)^2 */
    fe_add(num, num, tmp);
    fe_mul(mc, tmp, x0, D2);
    fe_sub(out->X, num, tmp);
    memcpy(out->Z, D2, P384_BYTES);
    ntx_wipe(Z1Z2, sizeof Z1Z2);
    ntx_wipe(T, sizeof T);
    ntx_wipe(S, sizeof S);
    ntx_wipe(D, sizeof D);
    ntx_wipe(D2, sizeof D2);
    ntx_wipe(num, sizeof num);
    ntx_wipe(threeZ1Z2, sizeof threeZ1Z2);
    ntx_wipe(tmp, sizeof tmp);
}

/* out = x(k · P) for the affine point (xP, ·) and 384-bit scalar k.
 * Constant-time w.r.t. k; wipes every scalar-dependent temporary. */
static void ladder_x(const ntx_mont *mc, const uint8_t xP[P384_BYTES],
                     const uint8_t k[P384_BYTES], uint8_t out[P384_BYTES]) {
    xpt p0, p1, tmp;
    memset(p0.X, 0, P384_BYTES);
    p0.X[P384_BYTES - 1] = 1; /* identity (1:0) */
    memset(p0.Z, 0, P384_BYTES);
    memcpy(p1.X, xP, P384_BYTES);
    memset(p1.Z, 0, P384_BYTES);
    p1.Z[P384_BYTES - 1] = 1;
    for (int bi = 0; bi < 8 * P384_BYTES; bi++) {
        uint32_t bit = (uint32_t)((k[bi / 8] >> (7 - (bi % 8))) & 1);
        xpt_cswap(&p0, &p1, bit);
        xadd(mc, &tmp, &p1, &p0, xP); /* P1 = P0 + P1 */
        p1 = tmp;
        xdbl(mc, &tmp, &p0); /* P0 = 2·P0 */
        p0 = tmp;
        xpt_cswap(&p0, &p1, bit);
    }
    /* x = X/Z; Z = 0 (identity) yields x = 0 via 0^(p-2) = 0. */
    fe_inv(mc, tmp.Z, p0.Z);
    fe_mul(mc, out, p0.X, tmp.Z);
    ntx_wipe(&p0, sizeof p0);
    ntx_wipe(&p1, sizeof p1);
    ntx_wipe(&tmp, sizeof tmp);
}

/* ---- RFC 9846 §4.2.8.2 peer validation --------------------------------------
 * Every rejection reason is accumulated; a single branch reads the verdict. */
static unsigned peer_reject_flags(const ntx_mont *mc, const uint8_t pub97[97],
                                  uint8_t x[P384_BYTES], uint8_t y[P384_BYTES]) {
    unsigned flags = 0;
    flags |= (unsigned)(pub97[0] != 0x04);
    memcpy(x, pub97 + 1, P384_BYTES);
    memcpy(y, pub97 + 1 + P384_BYTES, P384_BYTES);
    flags |= (unsigned)(ntx_bn_cmp(x, P, P384_BYTES) >= 0);
    flags |= (unsigned)(ntx_bn_cmp(y, P, P384_BYTES) >= 0);
    flags |= (unsigned)(fe_is_zero(x) & fe_is_zero(y));
    flags |= (unsigned)(point_on_curve(mc, x, y) == 0);
    return flags;
}

int p384_valid_pub(const uint8_t pub97[97]) {
    if (!pub97) return 0;
    ntx_mont mc;
    if (ntx_mont_init(&mc, P, P384_BYTES) != 0) return 0;
    uint8_t x[P384_BYTES], y[P384_BYTES];
    return peer_reject_flags(&mc, pub97, x, y) == 0 ? 1 : 0;
}

int p384_ecdh(const uint8_t priv[48], const uint8_t peer97[97], uint8_t x48[48]) {
    if (!priv || !peer97 || !x48) return -1;
    /* SP 800-56A Rev.3 5.6.4.1.2: the private scalar must be in [1, n-1]. */
    if (fe_is_zero(priv) || ntx_bn_cmp(priv, N, P384_BYTES) >= 0) {
        memset(x48, 0, P384_BYTES);
        return -1;
    }
    ntx_mont mc;
    if (ntx_mont_init(&mc, P, P384_BYTES) != 0) {
        memset(x48, 0, P384_BYTES);
        return -1;
    }
    uint8_t x[P384_BYTES], y[P384_BYTES];
    if (peer_reject_flags(&mc, peer97, x, y) != 0) {
        memset(x48, 0, P384_BYTES); /* no partial write on failure */
        return -1;
    }
    ladder_x(&mc, x, priv, x48);
    if (fe_is_zero(x48)) { /* RFC 10024: zero ECDH output → illegal_parameter */
        memset(x48, 0, P384_BYTES);
        return -1;
    }
    return 0;
}

/* ---- keypair ----------------------------------------------------------------- */

/* r = d64 mod (n - 1), constant-time shift-and-masked-subtract (n - 1 is even,
 * so the Montgomery core cannot be used for this reduction). */
static void sc_reduce_d64(uint8_t r[P384_BYTES], const uint8_t d64[64]) {
    uint8_t m[P384_BYTES], d[P384_BYTES];
    ntx_bn_sub(m, P384_BYTES, N, ONE); /* n - 1 */
    memset(r, 0, P384_BYTES);
    for (int bi = 0; bi < 8 * 64; bi++) {
        uint8_t bit = (uint8_t)((d64[bi / 8] >> (7 - (bi % 8))) & 1);
        uint8_t carry = bit;
        for (int i = P384_BYTES - 1; i >= 0; i--) { /* r = 2r + bit */
            uint8_t nc = (uint8_t)(r[i] >> 7);
            r[i] = (uint8_t)((r[i] << 1) | carry);
            carry = nc;
        }
        int br = 0; /* r -= m if r >= m (r < 2m, one subtraction suffices) */
        for (int i = P384_BYTES - 1; i >= 0; i--) {
            int v = (int)r[i] - (int)m[i] - br;
            d[i] = (uint8_t)v;
            br = (v < 0);
        }
        uint8_t mask = (uint8_t)(0u - (unsigned)(br ^ 1));
        for (int i = 0; i < P384_BYTES; i++) r[i] = (uint8_t)((d[i] & mask) | (r[i] & (uint8_t)~mask));
    }
    ntx_wipe(m, sizeof m);
    ntx_wipe(d, sizeof d);
}

/* r += 1 (public carry chain; r < n - 1 ⇒ no overflow). */
static void sc_inc(uint8_t r[P384_BYTES]) {
    unsigned c = 1;
    for (int i = P384_BYTES - 1; i >= 0; i--) {
        unsigned s = (unsigned)r[i] + c;
        r[i] = (uint8_t)s;
        c = s >> 8;
    }
}

int p384_keypair(uint8_t priv[48], uint8_t pub97[97], const uint8_t d64[64]) {
    if (!priv || !pub97 || !d64) return -1;
    ntx_mont mc;
    if (ntx_mont_init(&mc, P, P384_BYTES) != 0) return -1;

    uint8_t d[P384_BYTES], dp1[P384_BYTES], X[P384_BYTES], x1[P384_BYTES], lam2[P384_BYTES],
        lam[P384_BYTES], dxa[P384_BYTES], c[P384_BYTES], y1[P384_BYTES], y2[P384_BYTES],
        f[P384_BYTES], yy[P384_BYTES];
    unsigned fail = 0;

    sc_reduce_d64(d, d64); /* d = d64 mod (n-1), in [0, n-2] */
    memcpy(priv, d, P384_BYTES);
    sc_inc(priv); /* priv = d + 1, in [1, n-1] */

    ladder_x(&mc, GX, priv, X);
    fail |= (unsigned)fe_is_zero(X);

    /* Recover Y from X without touching the scalar again: with A = priv·G, the
     * x-only ladder on (G, priv+1) gives x(A+G); the chord relation
     * x(A+G) = λ² − x(A) − x(G), λ = (y_A − y_G)/(x_A − x_G), yields two
     * candidates y = ±λ(x_A − x_G) + y_G, exactly one of which is on the curve
     * (they coincide only when λ(x_A − x_G) = 0, where the single candidate is
     * accepted if it verifies). */
    memcpy(dp1, priv, P384_BYTES);
    sc_inc(dp1);
    ladder_x(&mc, GX, dp1, x1);
    fe_add(lam2, x1, X);
    fe_add(lam2, lam2, GX); /* λ² = x(A+G) + x(A) + x(G) */
    fe_sqrt(&mc, lam, lam2);
    fe_sub(dxa, X, GX);
    fe_mul(&mc, c, lam, dxa);
    fe_add(y1, c, GY);
    fe_sub(y2, GY, c);
    curve_rhs(&mc, f, X);
    fe_sqr(&mc, yy, y1);
    unsigned ok1 = (unsigned)ntx_ct_eq(yy, f, P384_BYTES);
    fe_sqr(&mc, yy, y2);
    unsigned ok2 = (unsigned)ntx_ct_eq(yy, f, P384_BYTES);
    unsigned eq = (unsigned)ntx_ct_eq(y1, y2, P384_BYTES);
    fail |= (unsigned)((ok1 | ok2) == 0);
    fail |= (unsigned)(ok1 & ok2 & (eq ^ 1u));
    /* Degenerate chord: x_A == x_G means A = ±G, where both candidates collapse
     * to +GY. Only A = +G (priv == 1) recovers correctly; A = -G must be
     * rejected rather than emit the wrong public key. */
    fail |= (unsigned)(fe_is_zero(dxa) & (ntx_ct_eq(priv, ONE, P384_BYTES) ^ 1u));
    uint8_t mask = (uint8_t)(0u - ok1); /* both-ok implies eq here, so either select works */
    for (int i = 0; i < P384_BYTES; i++)
        y1[i] = (uint8_t)((y2[i] & ~mask) | (y1[i] & mask));
    if (fail) {
        ntx_wipe(d, sizeof d);
        ntx_wipe(dp1, sizeof dp1);
        ntx_wipe(priv, P384_BYTES);
        ntx_wipe(X, sizeof X);
        ntx_wipe(x1, sizeof x1);
        ntx_wipe(lam2, sizeof lam2);
        ntx_wipe(lam, sizeof lam);
        ntx_wipe(dxa, sizeof dxa);
        ntx_wipe(c, sizeof c);
        ntx_wipe(y1, sizeof y1);
        ntx_wipe(y2, sizeof y2);
        ntx_wipe(f, sizeof f);
        ntx_wipe(yy, sizeof yy);
        return -1;
    }
    pub97[0] = 0x04;
    memcpy(pub97 + 1, X, P384_BYTES);
    memcpy(pub97 + 1 + P384_BYTES, y1, P384_BYTES);
    ntx_wipe(d, sizeof d);
    ntx_wipe(dp1, sizeof dp1);
    ntx_wipe(X, sizeof X);
    ntx_wipe(x1, sizeof x1);
    ntx_wipe(lam2, sizeof lam2);
    ntx_wipe(lam, sizeof lam);
    ntx_wipe(dxa, sizeof dxa);
    ntx_wipe(c, sizeof c);
    ntx_wipe(y1, sizeof y1);
    ntx_wipe(y2, sizeof y2);
    ntx_wipe(f, sizeof f);
    ntx_wipe(yy, sizeof yy);
    return 0;
}
