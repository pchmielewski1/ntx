/* ML-DSA-87 (FIPS 204) — pure variant (empty context: mu = H(tr || msg),
 * i.e. Algorithm 7/8 Sign_internal/Verify_internal with M' = msg).
 * Structured per FIPS 204 pseudocode; validated against ACVP-Server fixtures
 * (test/fixtures/pqc/README.md). Consumes ntx_sha3.h SHAKE128/256. */
#include "ntx_mldsa.h"
#include "ntx_sha3.h"

#include <assert.h>
#include <string.h>

#define Q 8380417u
#define N 256
#define NK 8
#define NL 7
#define ETA 2
#define TAU 60
#define BETA 120
#define GAMMA1 (1u << 19)
#define GAMMA2 261888u          /* (q-1)/32 */
#define TWOG2 523776u           /* 2*gamma2 */
#define OMEGA 75
#define D13 13
#define CL 64                   /* c-tilde bytes = lambda/4 */
#define INV256 8347681u         /* 256^{-1} mod q */
#define ZETA 1753u              /* 512th primitive root of unity */

typedef uint32_t poly[N];       /* coefficients in [0, Q) */

static uint32_t ZT[N];          /* ZT[m] = ZETA^BitRev8(m) mod q, m = 1..255 */
static int zt_ready;

static uint32_t modq(uint64_t x) { return (uint32_t)(x % Q); }
static uint32_t modqs(int64_t x) {
  int64_t r = x % (int64_t)Q;
  return (uint32_t)(r < 0 ? r + (int64_t)Q : r);
}
static int32_t cent(uint32_t x) { return x <= Q / 2 ? (int32_t)x : (int32_t)x - (int32_t)Q; }

static uint32_t powmod(uint32_t a, uint32_t e) {
  uint64_t r = 1, b = a;
  while (e) {
    if (e & 1) r = r * b % Q;
    b = b * b % Q;
    e >>= 1;
  }
  return (uint32_t)r;
}

static unsigned bitrev8(unsigned m) {
  unsigned r = 0;
  for (unsigned i = 0; i < 8; i++) { r = (r << 1) | (m & 1); m >>= 1; }
  return r;
}

static void zetas_init(void) {
  if (zt_ready) return;
  for (unsigned m = 1; m < N; m++) ZT[m] = powmod(ZETA, bitrev8(m));
  zt_ready = 1;
}

/* FIPS 204 Algorithm 41 (NTT) / 42 (NTT^-1), int32 domain. */
static void poly_ntt(poly f) {
  unsigned i = 1;
  for (unsigned t = 128; t >= 1; t >>= 1) {
    for (unsigned start = 0; start < N; start += 2 * t) {
      uint32_t z = ZT[i++];
      for (unsigned j = start; j < start + t; j++) {
        uint32_t w = modq((uint64_t)z * f[j + t]);
        f[j + t] = modq((uint64_t)f[j] + Q - w);
        f[j] = modq((uint64_t)f[j] + w);
      }
    }
  }
}

static void poly_invntt(poly f) {
  unsigned i = N;
  for (unsigned t = 1; t < N; t <<= 1) {
    for (unsigned start = 0; start < N; start += 2 * t) {
      uint32_t z = Q - ZT[--i];
      for (unsigned j = start; j < start + t; j++) {
        uint32_t t0 = f[j];
        f[j] = modq((uint64_t)t0 + f[j + t]);
        f[j + t] = modq((uint64_t)z * (t0 + Q - f[j + t]));
      }
    }
  }
  for (unsigned j = 0; j < N; j++) f[j] = modq((uint64_t)f[j] * INV256);
}

static void poly_pointwise(poly h, const poly a, const poly b) {
  for (unsigned j = 0; j < N; j++) h[j] = modq((uint64_t)a[j] * b[j]);
}

/* FIPS 204 rounding / hints (Alg. 35-40). */
static void power2round(uint32_t r, uint32_t *r1, int32_t *r0) {
  uint32_t rp = r % Q;
  int32_t lo = (int32_t)(rp & ((1u << D13) - 1));
  if (lo > (1 << (D13 - 1))) lo -= 1 << D13;
  *r0 = lo;
  *r1 = (rp - (uint32_t)(int64_t)lo) >> D13;
}

static void decompose(uint32_t r, uint32_t *r1, int32_t *r0) {
  uint32_t rp = r % Q;
  int32_t lo = (int32_t)(rp % TWOG2);
  if (lo > (int32_t)GAMMA2) lo -= (int32_t)TWOG2;
  if (rp - (uint32_t)(int64_t)lo == Q - 1) { *r1 = 0; *r0 = lo - 1; return; }
  *r0 = lo;
  *r1 = (rp - (uint32_t)(int64_t)lo) / TWOG2;
}

static uint32_t highbits(uint32_t r) {
  uint32_t r1; int32_t r0;
  decompose(r, &r1, &r0);
  return r1;
}

static int32_t lowbits(uint32_t r) {
  uint32_t r1; int32_t r0;
  decompose(r, &r1, &r0);
  return r0;
}

static uint8_t makehint(uint32_t z, uint32_t r) {
  return highbits(r) != highbits((uint32_t)(((uint64_t)r + z) % Q)) ? 1 : 0;
}

static uint32_t usehint(uint8_t h, uint32_t r) {
  const uint32_t m = (Q - 1) / TWOG2;   /* 16 */
  uint32_t r1; int32_t r0;
  decompose(r, &r1, &r0);
  if (h && r0 > 0) return (r1 + 1) % m;
  if (h && r0 <= 0) return (r1 + m - 1) % m;
  return r1;
}

/* ---------- bit packing (LSB-first within bytes) ---------- */

typedef struct { uint8_t *out; size_t bit; } bitw;
static void bitw_put(bitw *w, uint32_t v, unsigned bits) {
  for (unsigned i = 0; i < bits; i++) {
    if ((v >> i) & 1) w->out[w->bit >> 3] |= (uint8_t)(1u << (w->bit & 7));
    w->bit++;
  }
}

typedef struct { const uint8_t *in; size_t bit; } bitr;
static uint32_t bitr_get(bitr *r, unsigned bits) {
  uint32_t v = 0;
  for (unsigned i = 0; i < bits; i++) {
    if ((r->in[r->bit >> 3] >> (r->bit & 7)) & 1) v |= 1u << i;
    r->bit++;
  }
  return v;
}

static unsigned bitlen_u32(uint32_t b) {
  unsigned n = 0;
  while (b) { n++; b >>= 1; }
  return n;
}

static void simplebitpack(uint8_t *out, const poly p, uint32_t b) {
  bitw w = { out, 0 };
  unsigned bits = bitlen_u32(b);
  for (unsigned j = 0; j < N; j++) bitw_put(&w, p[j], bits);
}

static void simplebitunpack(poly p, const uint8_t *in, uint32_t b) {
  bitr r = { in, 0 };
  unsigned bits = bitlen_u32(b);
  for (unsigned j = 0; j < N; j++) p[j] = bitr_get(&r, bits);
}

/* BitPack (FIPS 204 Alg. 17): writes b - w_i in bitlen(a+b) bits. */
static void bitpack(uint8_t *out, const int32_t *w, uint32_t a, uint32_t b) {
  bitw p = { out, 0 };
  unsigned bits = bitlen_u32(a + b);
  for (unsigned j = 0; j < N; j++) bitw_put(&p, b - (uint32_t)(int64_t)w[j], bits);
}

static void bitunpack(int32_t *w, const uint8_t *in, uint32_t a, uint32_t b) {
  bitr r = { in, 0 };
  unsigned bits = bitlen_u32(a + b);
  for (unsigned j = 0; j < N; j++) w[j] = (int32_t)(b - bitr_get(&r, bits));
}

static void hintbitpack(uint8_t *y, const uint8_t h[NK][N]) {
  unsigned index = 0;
  memset(y, 0, OMEGA + NK);
  for (unsigned i = 0; i < NK; i++) {
    for (unsigned j = 0; j < N; j++)
      if (h[i][j]) y[index++] = (uint8_t)j;
    y[OMEGA + i] = (uint8_t)index;
  }
}

static int hintbitunpack(uint8_t h[NK][N], const uint8_t *y) {
  unsigned index = 0;
  memset(h, 0, NK * N);
  for (unsigned i = 0; i < NK; i++) {
    if (y[OMEGA + i] < index || y[OMEGA + i] > OMEGA) return 0;
    unsigned first = index;
    while (index < y[OMEGA + i]) {
      if (index > first && y[index - 1] >= y[index]) return 0;
      h[i][y[index]] = 1;
      index++;
    }
  }
  for (unsigned i = index; i < OMEGA; i++)
    if (y[i]) return 0;
  return 1;
}

/* ---------- sampling ---------- */

/* RejNTTPoly: SHAKE128, 3-byte CoeffFromThreeBytes (top bit of b2 cleared). */
static void rej_ntt_poly(poly p, const uint8_t *seed, size_t seedlen) {
  ntx_shake s;
  unsigned j = 0;
  ntx_shake128_init(&s);
  ntx_shake128_absorb(&s, seed, seedlen);
  ntx_shake128_final(&s);
  while (j < N) {
    uint8_t b[3];
    ntx_shake128_squeeze(&s, b, 3);
    uint32_t t = (uint32_t)(b[2] & 0x7F) << 16 | (uint32_t)b[1] << 8 | b[0];
    if (t < Q) p[j++] = t;
  }
}

/* RejBoundedPoly: SHAKE256 halfbytes, eta=2 -> 2 - (hb mod 5) for hb < 15. */
static void rej_bounded_poly(int32_t *w, const uint8_t *seed, size_t seedlen) {
  ntx_shake s;
  unsigned j = 0;
  ntx_shake256_init(&s);
  ntx_shake256_absorb(&s, seed, seedlen);
  ntx_shake256_final(&s);
  while (j < N) {
    uint8_t b;
    ntx_shake256_squeeze(&s, &b, 1);
    for (unsigned k = 0; k < 2 && j < N; k++) {
      unsigned hb = k ? (b >> 4) : (b & 15);
      if (hb < 15) w[j++] = (int32_t)ETA - (int32_t)(hb % 5);
    }
  }
}

static void expand_a(poly ahat[NK][NL], const uint8_t rho[32]) {
  uint8_t seed[34];
  memcpy(seed, rho, 32);
  for (unsigned r = 0; r < NK; r++)
    for (unsigned s = 0; s < NL; s++) {
      seed[32] = (uint8_t)s;
      seed[33] = (uint8_t)r;
      rej_ntt_poly(ahat[r][s], seed, 34);
    }
}

static void expand_s(int32_t s1[NL][N], int32_t s2[NK][N], const uint8_t rhoprime[64]) {
  uint8_t seed[66];
  memcpy(seed, rhoprime, 64);
  for (unsigned r = 0; r < NL; r++) {
    seed[64] = (uint8_t)r;
    seed[65] = 0;
    rej_bounded_poly(s1[r], seed, 66);
  }
  for (unsigned r = 0; r < NK; r++) {
    seed[64] = (uint8_t)(r + NL);
    seed[65] = 0;
    rej_bounded_poly(s2[r], seed, 66);
  }
}

static void expand_mask(int32_t y[NL][N], const uint8_t rhpp[64], uint16_t kappa) {
  uint8_t seed[66];
  memcpy(seed, rhpp, 64);
  for (unsigned r = 0; r < NL; r++) {
    uint16_t nonce = (uint16_t)(kappa + r);
    seed[64] = (uint8_t)nonce;
    seed[65] = (uint8_t)(nonce >> 8);
    uint8_t buf[640];
    ntx_shake256_oneshot(seed, sizeof seed, buf, sizeof buf);
    bitunpack(y[r], buf, GAMMA1 - 1, GAMMA1);
  }
}

/* SampleInBall (Alg. 20): 8 sign bytes first, then 1-byte j draws. */
static void sample_in_ball(int32_t *c, const uint8_t *ct) {
  ntx_shake s;
  uint8_t signs[8];
  ntx_shake256_init(&s);
  ntx_shake256_absorb(&s, ct, CL);
  ntx_shake256_final(&s);
  ntx_shake256_squeeze(&s, signs, 8);
  memset(c, 0, N * sizeof c[0]);
  for (unsigned i = N - TAU; i < N; i++) {
    uint8_t jb;
    do {
      ntx_shake256_squeeze(&s, &jb, 1);
    } while (jb > i);
    c[i] = c[jb];
    unsigned k = i + TAU - N;
    c[jb] = ((signs[k >> 3] >> (k & 7)) & 1) ? -1 : 1;
  }
}

static void w1_encode(uint8_t *out, const uint32_t w1[NK][N]) {
  const uint32_t m = (Q - 1) / TWOG2 - 1;   /* 15 */
  for (unsigned i = 0; i < NK; i++) simplebitpack(out + 128 * i, w1[i], m);
}

/* ---------- key encoding ---------- */

static void pk_encode(uint8_t *pk, const uint8_t rho[32], const uint32_t t1[NK][N]) {
  memset(pk, 0, NTX_MLDSA87_PK);
  memcpy(pk, rho, 32);
  for (unsigned i = 0; i < NK; i++)
    simplebitpack(pk + 32 + 320 * i, t1[i], (1u << (23 - D13)) - 1);
}

static int pk_decode(uint8_t rho[32], uint32_t t1[NK][N], const uint8_t *pk) {
  memcpy(rho, pk, 32);
  for (unsigned i = 0; i < NK; i++)
    simplebitunpack(t1[i], pk + 32 + 320 * i, (1u << (23 - D13)) - 1);
  return 1;
}

static void sk_encode(uint8_t *sk, const uint8_t rho[32], const uint8_t key[32],
                      const uint8_t tr[64], const int32_t s1[NL][N],
                      const int32_t s2[NK][N], const int32_t t0[NK][N]) {
  uint8_t *p = sk;
  memset(sk, 0, NTX_MLDSA87_SK);
  memcpy(p, rho, 32); p += 32;
  memcpy(p, key, 32); p += 32;
  memcpy(p, tr, 64); p += 64;
  for (unsigned i = 0; i < NL; i++) { bitpack(p, s1[i], ETA, ETA); p += 96; }
  for (unsigned i = 0; i < NK; i++) { bitpack(p, s2[i], ETA, ETA); p += 96; }
  for (unsigned i = 0; i < NK; i++) { bitpack(p, t0[i], (1u << (D13 - 1)) - 1, 1u << (D13 - 1)); p += 416; }
}

static void sk_decode(uint8_t rho[32], uint8_t key[32], uint8_t tr[64],
                      int32_t s1[NL][N], int32_t s2[NK][N], int32_t t0[NK][N],
                      const uint8_t *sk) {
  const uint8_t *p = sk;
  memcpy(rho, p, 32); p += 32;
  memcpy(key, p, 32); p += 32;
  memcpy(tr, p, 64); p += 64;
  for (unsigned i = 0; i < NL; i++) { bitunpack(s1[i], p, ETA, ETA); p += 96; }
  for (unsigned i = 0; i < NK; i++) { bitunpack(s2[i], p, ETA, ETA); p += 96; }
  for (unsigned i = 0; i < NK; i++) { bitunpack(t0[i], p, (1u << (D13 - 1)) - 1, 1u << (D13 - 1)); p += 416; }
}

static void sig_encode(uint8_t *sig, const uint8_t *ct, const int32_t z[NL][N],
                       const uint8_t h[NK][N]) {
  uint8_t *p = sig;
  memcpy(p, ct, CL); p += CL;
  memset(p, 0, 640 * NL);
  for (unsigned i = 0; i < NL; i++) { bitpack(p, z[i], GAMMA1 - 1, GAMMA1); p += 640; }
  hintbitpack(p, h);
}

/* ---------- matrix-vector in NTT domain ---------- */

static void matrixvec_ntt(poly w[NK], const poly ahat[NK][NL], const poly yh[NL]) {
  for (unsigned i = 0; i < NK; i++) {
    poly acc, p;
    memset(acc, 0, sizeof acc);
    for (unsigned j = 0; j < NL; j++) {
      poly_pointwise(p, ahat[i][j], yh[j]);
      for (unsigned k = 0; k < N; k++) acc[k] = modq((uint64_t)acc[k] + p[k]);
    }
    memcpy(w[i], acc, sizeof acc);
  }
}

/* ---------- public API ---------- */

void mldsa87_keypair(uint8_t pk[NTX_MLDSA87_PK], uint8_t sk[NTX_MLDSA87_SK],
                     const uint8_t seed[32]) {
  uint8_t h[128], rho[32], rhoprime[64], key[32];
  int32_t s1[NL][N], s2[NK][N];
  uint32_t t1[NK][N];
  int32_t t0[NK][N];
  poly ahat[NK][NL];

  zetas_init();
  uint8_t xib[34];
  memcpy(xib, seed, 32);
  xib[32] = NK;
  xib[33] = NL;
  ntx_shake256_oneshot(xib, 34, h, sizeof h);
  memcpy(rho, h, 32);
  memcpy(rhoprime, h + 32, 64);
  memcpy(key, h + 96, 32);

  expand_a(ahat, rho);
  expand_s(s1, s2, rhoprime);

  for (unsigned i = 0; i < NK; i++) {
    poly acc, p;
    memset(acc, 0, sizeof acc);
    for (unsigned j = 0; j < NL; j++) {
      poly f;
      for (unsigned k = 0; k < N; k++) f[k] = modqs(s1[j][k]);
      poly_ntt(f);
      poly_pointwise(p, ahat[i][j], f);
      for (unsigned k = 0; k < N; k++) acc[k] = modq((uint64_t)acc[k] + p[k]);
    }
    poly_invntt(acc);
    for (unsigned k = 0; k < N; k++) acc[k] = modq((uint64_t)acc[k] + modqs(s2[i][k]));
    for (unsigned k = 0; k < N; k++) power2round(acc[k], &t1[i][k], &t0[i][k]);
  }

  pk_encode(pk, rho, t1);
  uint8_t tr[64];
  ntx_shake256_oneshot(pk, NTX_MLDSA87_PK, tr, 64);
  sk_encode(sk, rho, key, tr, s1, s2, t0);
}

void mldsa87_sign(const uint8_t sk[NTX_MLDSA87_SK], uint8_t sig[NTX_MLDSA87_SIG],
                  const uint8_t *msg, size_t mlen, const uint8_t *rnd) {
  static const uint8_t zeros[32];
  uint8_t rho[32], key[32], tr[64];
  int32_t s1[NL][N], s2[NK][N], t0[NK][N];
  poly ahat[NK][NL];
  poly s1h[NL], s2h[NK], t0h[NK];
  uint8_t mu[64], rhpp[64];
  int32_t y[NL][N], z[NL][N];
  uint8_t h[NK][N];
  uint16_t kappa = 0;

  zetas_init();
  if (!rnd) rnd = zeros;
  sk_decode(rho, key, tr, s1, s2, t0, sk);
  for (unsigned i = 0; i < NL; i++) {
    for (unsigned k = 0; k < N; k++) s1h[i][k] = modqs(s1[i][k]);
    poly_ntt(s1h[i]);
  }
  for (unsigned i = 0; i < NK; i++) {
    for (unsigned k = 0; k < N; k++) s2h[i][k] = modqs(s2[i][k]);
    poly_ntt(s2h[i]);
  }
  for (unsigned i = 0; i < NK; i++) {
    for (unsigned k = 0; k < N; k++) t0h[i][k] = modqs(t0[i][k]);
    poly_ntt(t0h[i]);
  }
  expand_a(ahat, rho);

  {
    ntx_shake hs;
    ntx_shake256_init(&hs);
    ntx_shake256_absorb(&hs, tr, 64);
    ntx_shake256_absorb(&hs, msg, mlen);
    ntx_shake256_final(&hs);
    ntx_shake256_squeeze(&hs, mu, 64);
    ntx_shake256_init(&hs);
    ntx_shake256_absorb(&hs, key, 32);
    ntx_shake256_absorb(&hs, rnd, 32);
    ntx_shake256_absorb(&hs, mu, 64);
    ntx_shake256_final(&hs);
    ntx_shake256_squeeze(&hs, rhpp, 64);
  }

  for (;;) {
    poly yh[NL], w[NK], ch;
    int32_t c[N];
    uint32_t w1[NK][N];
    uint8_t ct[CL], enc[NK * 128];
    int accepted = 1;
    memset(enc, 0, sizeof enc);

    assert(kappa < 40000);
    expand_mask(y, rhpp, kappa);
    for (unsigned i = 0; i < NL; i++) {
      for (unsigned k = 0; k < N; k++) yh[i][k] = modqs(y[i][k]);
      poly_ntt(yh[i]);
    }
    matrixvec_ntt(w, ahat, yh);
    for (unsigned i = 0; i < NK; i++) poly_invntt(w[i]);
    for (unsigned i = 0; i < NK; i++)
      for (unsigned k = 0; k < N; k++) w1[i][k] = highbits(w[i][k]);
    w1_encode(enc, w1);
    {
      ntx_shake hs;
      ntx_shake256_init(&hs);
      ntx_shake256_absorb(&hs, mu, 64);
      ntx_shake256_absorb(&hs, enc, sizeof enc);
      ntx_shake256_final(&hs);
      ntx_shake256_squeeze(&hs, ct, CL);
    }
    sample_in_ball(c, ct);
    for (unsigned k = 0; k < N; k++) ch[k] = modqs(c[k]);
    poly_ntt(ch);

    /* z = y + c*s1 ; reject ||z||_inf >= gamma1 - beta */
    for (unsigned j = 0; j < NL; j++) {
      poly cs, cs1;
      poly_pointwise(cs, ch, s1h[j]);
      memcpy(cs1, cs, sizeof cs1);
      poly_invntt(cs1);
      for (unsigned k = 0; k < N; k++) z[j][k] = modq((uint64_t)modqs(y[j][k]) + cs1[k]);
    }
    for (unsigned j = 0; j < NL && accepted; j++)
      for (unsigned k = 0; k < N; k++)
        if ((uint32_t)(cent(z[j][k]) < 0 ? -cent(z[j][k]) : cent(z[j][k])) >= GAMMA1 - BETA) {
          accepted = 0;
          break;
        }
    if (!accepted) { kappa += NL; continue; }

    /* r0 = LowBits(w - c*s2) ; reject ||r0||_inf >= gamma2 - beta */
    for (unsigned i = 0; i < NK && accepted; i++) {
      poly cs, cs2;
      poly_pointwise(cs, ch, s2h[i]);
      memcpy(cs2, cs, sizeof cs2);
      poly_invntt(cs2);
      for (unsigned k = 0; k < N; k++) {
        int32_t r0 = lowbits(modq((uint64_t)w[i][k] + Q - cs2[k]));
        uint32_t a = (uint32_t)(r0 < 0 ? -r0 : r0);
        if (a >= GAMMA2 - BETA) { accepted = 0; break; }
      }
    }
    if (!accepted) { kappa += NL; continue; }

    /* ct0 = c*t0 ; reject ||ct0||_inf >= gamma2 ; h = MakeHint */
    for (unsigned i = 0; i < NK; i++) {
      poly cs, ct0;
      poly_pointwise(cs, ch, t0h[i]);
      memcpy(ct0, cs, sizeof ct0);
      poly_invntt(ct0);
      for (unsigned k = 0; k < N; k++) {
        uint32_t a = (uint32_t)(cent(ct0[k]) < 0 ? -cent(ct0[k]) : cent(ct0[k]));
        if (a >= GAMMA2) accepted = 0;
      }
      (void)ct0;
    }
    if (!accepted) { kappa += NL; continue; }

    unsigned pop = 0;
    for (unsigned i = 0; i < NK; i++) {
      poly cs, cs2, cs0;
      poly_pointwise(cs, ch, s2h[i]);
      memcpy(cs2, cs, sizeof cs2);
      poly_invntt(cs2);
      poly_pointwise(cs, ch, t0h[i]);
      memcpy(cs0, cs, sizeof cs0);
      poly_invntt(cs0);
      for (unsigned k = 0; k < N; k++) {
        uint32_t m1 = modq((uint64_t)w[i][k] + Q - cs2[k] + cs0[k]);
        h[i][k] = makehint(modq((uint64_t)Q - cs0[k]), m1);
        pop += h[i][k];
      }
    }
    if (pop > OMEGA) { kappa += NL; continue; }

    /* z mod+- q centered, then encode */
    int32_t zc[NL][N];
    for (unsigned j = 0; j < NL; j++)
      for (unsigned k = 0; k < N; k++) zc[j][k] = cent(z[j][k]);
    sig_encode(sig, ct, zc, h);
    return;
  }
}

int mldsa87_verify(const uint8_t pk[NTX_MLDSA87_PK], const uint8_t *msg,
                   size_t mlen, const uint8_t sig[NTX_MLDSA87_SIG]) {
  uint8_t rho[32];
  uint32_t t1[NK][N];
  poly ahat[NK][NL];
  int32_t z[NL][N];
  uint8_t h[NK][N];
  const uint8_t *ct = sig;
  int32_t c[N];
  poly ch;
  uint8_t mu[64], tr[64];

  zetas_init();
  if (!pk_decode(rho, t1, pk)) return 0;
  for (unsigned i = 0; i < NL; i++)
    bitunpack(z[i], sig + CL + 640 * i, GAMMA1 - 1, GAMMA1);
  if (!hintbitunpack(h, sig + CL + 640 * NL)) return 0;
  for (unsigned j = 0; j < NL; j++)
    for (unsigned k = 0; k < N; k++) {
      uint32_t a = (uint32_t)(z[j][k] < 0 ? -z[j][k] : z[j][k]);
      if (a >= GAMMA1 - BETA) return 0;
    }

  expand_a(ahat, rho);
  ntx_shake256_oneshot(pk, NTX_MLDSA87_PK, tr, 64);
  {
    ntx_shake hs;
    ntx_shake256_init(&hs);
    ntx_shake256_absorb(&hs, tr, 64);
    ntx_shake256_absorb(&hs, msg, mlen);
    ntx_shake256_final(&hs);
    ntx_shake256_squeeze(&hs, mu, 64);
  }
  sample_in_ball(c, ct);
  for (unsigned k = 0; k < N; k++) ch[k] = modqs(c[k]);
  poly_ntt(ch);

  poly w1p[NK];   /* t1*2^d in NTT domain */
  for (unsigned i = 0; i < NK; i++) {
    poly f;
    for (unsigned k = 0; k < N; k++) f[k] = modq((uint64_t)t1[i][k] << D13);
    poly_ntt(f);
    memcpy(w1p[i], f, sizeof f);
  }

  uint32_t w1[NK][N];
  uint8_t enc[NK * 128];
  memset(enc, 0, sizeof enc);
  for (unsigned i = 0; i < NK; i++) {
    poly acc, p, wap;
    memset(acc, 0, sizeof acc);
    for (unsigned j = 0; j < NL; j++) {
      poly f;
      for (unsigned k = 0; k < N; k++) f[k] = modqs(z[j][k]);
      poly_ntt(f);
      poly_pointwise(p, ahat[i][j], f);
      for (unsigned k = 0; k < N; k++) acc[k] = modq((uint64_t)acc[k] + p[k]);
    }
    poly_pointwise(p, ch, w1p[i]);
    for (unsigned k = 0; k < N; k++) acc[k] = modq((uint64_t)acc[k] + Q - p[k]);
    memcpy(wap, acc, sizeof wap);
    poly_invntt(wap);
    for (unsigned k = 0; k < N; k++) w1[i][k] = usehint(h[i][k], wap[k]);
  }
  w1_encode(enc, w1);
  uint8_t ct2[CL];
  {
    ntx_shake hs;
    ntx_shake256_init(&hs);
    ntx_shake256_absorb(&hs, mu, 64);
    ntx_shake256_absorb(&hs, enc, sizeof enc);
    ntx_shake256_final(&hs);
    ntx_shake256_squeeze(&hs, ct2, CL);
  }
  return memcmp(ct, ct2, CL) == 0;
}
