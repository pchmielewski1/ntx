/* ML-KEM-1024 (FIPS 203): k=4, n=256, q=3329, eta1=eta2=2, du=11, dv=5.
 * Primitives per FIPS 203 section 4.1: G := SHA3-512, H := SHA3-256,
 * J := SHAKE256(.,256), PRF_eta(s,b) := SHAKE256(s||b, 64*eta bytes),
 * SampleNTT := SHAKE128 3-byte 12+12-bit rejection (Alg 7).
 * NTT per Algs 9/10/11 with zeta_256 = 17: ZT[k] = 17^BitRev7(k) * R mod q
 * (R = 2^16, consumed via fqmul), GT[i] = 17^(2*BitRev7(i)+1) * R mod q.
 * Tables derived from the definitions (see task-3-report), verified against
 * NIST ACVP ML-KEM-1024 vectors. Keys are in NTT domain on the wire:
 * ek = ByteEncode12(t_hat) || rho, dk = ByteEncode12(s_hat) || ek || H(ek) || z.
 * Decapsulation uses implicit rejection (Alg 18): ss = J(z||c) on mismatch;
 * no error path. No internal RNG: keypair takes d||z[64], encap takes m[32]. */
#include "ntx_mlkem.h"
#include "ntx_sha3.h"
#include <string.h>

#define Q 3329
#define K 4
#define MU1 1665 /* Decompress_1(1) = (q+1)/2 */

/* ZT[k] = 17^BitRev7(k) * 65536 mod 3329, k = 0..127 (Alg 9/10 zeta table). */
static const int16_t ZT[128] = {
   2285,  2571,  2970,  1812,  1493,  1422,   287,   202,  3158,   622,  1577,   182,
    962,  2127,  1855,  1468,   573,  2004,   264,   383,  2500,  1458,  1727,  3199,
   2648,  1017,   732,   608,  1787,   411,  3124,  1758,  1223,   652,  2777,  1015,
   2036,  1491,  3047,  1785,   516,  3321,  3009,  2663,  1711,  2167,   126,  1469,
   2476,  3239,  3058,   830,   107,  1908,  3082,  2378,  2931,   961,  1821,  2604,
    448,  2264,   677,  2054,  2226,   430,   555,   843,  2078,   871,  1550,   105,
    422,   587,   177,  3094,  3038,  2869,  1574,  1653,  3083,   778,  1159,  3182,
   2552,  1483,  2727,  1119,  1739,   644,  2457,   349,   418,   329,  3173,  3254,
    817,  1097,   603,   610,  1322,  2044,  1864,   384,  2114,  3193,  1218,  1994,
   2455,   220,  2142,  1670,  2144,  1799,  2051,   794,  1819,  2475,  2459,   478,
   3221,  3021,   996,   991,   958,  1869,  1522,  1628
};

/* GT[i] = 17^(2*BitRev7(i)+1) * 65536 mod 3329 (BaseCaseMultiply, Alg 11). */
static const int16_t GT[128] = {
   2226,  1103,   430,  2899,   555,  2774,   843,  2486,  2078,  1251,   871,  2458,
   1550,  1779,   105,  3224,   422,  2907,   587,  2742,   177,  3152,  3094,   235,
   3038,   291,  2869,   460,  1574,  1755,  1653,  1676,  3083,   246,   778,  2551,
   1159,  2170,  3182,   147,  2552,   777,  1483,  1846,  2727,   602,  1119,  2210,
   1739,  1590,   644,  2685,  2457,   872,   349,  2980,   418,  2911,   329,  3000,
   3173,   156,  3254,    75,   817,  2512,  1097,  2232,   603,  2726,   610,  2719,
   1322,  2007,  2044,  1285,  1864,  1465,   384,  2945,  2114,  1215,  3193,   136,
   1218,  2111,  1994,  1335,  2455,   874,   220,  3109,  2142,  1187,  1670,  1659,
   2144,  1185,  1799,  1530,  2051,  1278,   794,  2535,  1819,  1510,  2475,   854,
   2459,   870,   478,  2851,  3221,   108,  3021,   308,   996,  2333,   991,  2338,
    958,  2371,  1869,  1460,  1522,  1807,  1628,  1701
};

/* 128^{-1} * R mod q, applied via fqmul at the end of invntt. */
#define INV128_MONT 512

/* Kyber-style Barrett reduction: a in [-2^15, 2^15] -> (-q/2, q/2]. */
static int16_t barrett(int32_t a) {
  int32_t t = ((int32_t)a * 20159) >> 26; /* 20159 = floor((2^26 + q/2)/q) */
  return (int16_t)(a - t * Q);
}

static int16_t montgomery(int32_t a) {
  int16_t u = (int16_t)a * 62209;
  int32_t t = (int32_t)u * Q;
  return (int16_t)((a - t) >> 16);
}

static int16_t fqmul(int16_t a, int16_t b) { return barrett(montgomery((int32_t)a * b)); }

/* Constant-time reduction to canonical [0, q); requires |x| < 2^15. */
static int16_t canon(int16_t x) {
  int32_t r = barrett(x); /* in (-q/2, q/2] up to rounding */
  r += (r >> 31) & Q;     /* add q if negative */
  if (r >= Q) r -= Q;
  return (int16_t)r;
}

/* Go crypto/mlkem-style Barrett mul: exact for canonical inputs in [0, q). */
static uint16_t pmul(uint16_t a, uint16_t b) {
  uint32_t x = (uint32_t)a * b;
  uint32_t t = (uint32_t)(((uint64_t)x * 5039u) >> 24); /* 5039 = round(2^24/q) */
  uint32_t r = x - t * Q;
  if (r >= Q) r -= Q;
  return (uint16_t)r;
}

/* FIPS 203 Algorithm 9 (NTT). */
static void ntt(int16_t f[256]) {
  unsigned i = 1;
  for (unsigned t = 128; t >= 2; t >>= 1) {
    for (unsigned m = 0; m < 256; m += 2 * t) {
      int16_t zeta = ZT[i++];
      for (unsigned j = m; j < m + t; j++) {
        int16_t w = fqmul(zeta, f[j + t]);
        f[j + t] = (int16_t)(f[j] - w);
        f[j] = (int16_t)(f[j] + w);
      }
    }
  }
}

/* FIPS 203 Algorithm 10 (inverse NTT), incl. 128^{-1} scaling. */
static void invntt(int16_t f[256]) {
  unsigned i = 127;
  for (unsigned t = 2; t <= 128; t <<= 1) {
    for (unsigned m = 0; m < 256; m += 2 * t) {
      int16_t zeta = ZT[i--];
      for (unsigned j = m; j < m + t; j++) {
        int16_t w = f[j];
        f[j] = barrett((int32_t)w + f[j + t]);
        f[j + t] = fqmul(zeta, (int16_t)(f[j + t] - w));
      }
    }
  }
  for (int j = 0; j < 256; j++) f[j] = fqmul(f[j], INV128_MONT);
}

/* FIPS 203 Algorithm 11 (MultiplyNTTs): pair (2i, 2i+1) is a degree-1
 * polynomial mod x^2 - gamma_i. Plain-domain (no residual Montgomery
 * factor): outputs canonical [0, q). gamma_i = GT[i] * R^-1 mod q. */
static void mul_ntt(int16_t h[256], const int16_t a[256], const int16_t b[256]) {
  for (int i = 0; i < 256; i += 2) {
    uint16_t a0 = (uint16_t)canon(a[i]), a1 = (uint16_t)canon(a[i + 1]);
    uint16_t b0 = (uint16_t)canon(b[i]), b1 = (uint16_t)canon(b[i + 1]);
    uint16_t g = (uint16_t)canon(fqmul(GT[i / 2], 1));
    uint32_t h0 = (uint32_t)pmul(a0, b0) + pmul(pmul(a1, b1), g);
    uint32_t h1 = (uint32_t)pmul(a0, b1) + pmul(a1, b0);
    if (h0 >= Q) h0 -= Q;
    if (h1 >= Q) h1 -= Q;
    h[i] = (int16_t)h0;
    h[i + 1] = (int16_t)h1;
  }
}

/* FIPS 203 Algorithm 8 (SamplePolyCBD) for eta = 2: 128 input bytes. */
static void cbd2(int16_t r[256], const uint8_t *b) {
  for (int i = 0; i < 32; i++) { /* 32 groups x 8 coeffs x 2eta(=4) bits = 128 B */
    uint32_t d = (uint32_t)b[4 * i] | ((uint32_t)b[4 * i + 1] << 8) |
                 ((uint32_t)b[4 * i + 2] << 16) | ((uint32_t)b[4 * i + 3] << 24);
    for (int j = 0; j < 8; j++) {
      int s = 4 * j;
      r[8 * i + j] = (int16_t)(((d >> s) & 1u) + ((d >> (s + 1)) & 1u) -
                               ((d >> (s + 2)) & 1u) - ((d >> (s + 3)) & 1u));
    }
  }
}

/* PRF_2(seed, n) = SHAKE256(seed || n, 128 B). */
static void prf2(uint8_t out[128], const uint8_t seed[32], uint8_t n) {
  uint8_t in[33];
  memcpy(in, seed, 32);
  in[32] = n;
  ntx_shake256_oneshot(in, 33, out, 128);
}

/* FIPS 203 Algorithm 7 (SampleNTT) over SHAKE128: 3 bytes -> two 12-bit
 * candidates d1 = C[0] + 256*(C[1] mod 16), d2 = C[1]/16 + 16*C[2], reject >= q. */
static void sample_ntt(int16_t r[256], const uint8_t *seed, size_t seedlen) {
  ntx_shake s;
  ntx_shake128_init(&s);
  ntx_shake128_absorb(&s, seed, seedlen);
  ntx_shake128_final(&s);
  unsigned j = 0;
  while (j < 256) {
    uint8_t c[3];
    ntx_shake128_squeeze(&s, c, 3);
    uint16_t d1 = (uint16_t)(c[0] + 256u * (c[1] & 15u));
    uint16_t d2 = (uint16_t)(c[1] / 16u + 16u * c[2]);
    if (d1 < Q) r[j++] = (int16_t)d1;
    if (j == 256) break;
    if (d2 < Q) r[j++] = (int16_t)d2;
  }
}

/* ByteEncode/Decode_12: 2 coefficients per 3 bytes, little-endian 12-bit. */
static void enc12(uint8_t *out, const int16_t f[256]) {
  for (int i = 0; i < 256; i += 2) {
    uint32_t v = (uint32_t)f[i] | ((uint32_t)f[i + 1] << 12);
    out[3 * i / 2] = (uint8_t)v;
    out[3 * i / 2 + 1] = (uint8_t)(v >> 8);
    out[3 * i / 2 + 2] = (uint8_t)(v >> 16);
  }
}

static void dec12(int16_t f[256], const uint8_t *in) {
  for (int i = 0; i < 256; i += 2) {
    uint32_t v = (uint32_t)in[3 * i / 2] | ((uint32_t)in[3 * i / 2 + 1] << 8) |
                 ((uint32_t)in[3 * i / 2 + 2] << 16);
    f[i] = (int16_t)(v & 0xFFFu);
    f[i + 1] = (int16_t)(v >> 12);
  }
}

/* ByteEncode/Decode_11: 8 coefficients per 11 bytes (du = 11).
 * 8 x 11 = 88 bits exceeds uint64_t, so pack into lo (bits 0-63) + hi
 * (bits 64-87) halves. */
static void enc11(uint8_t *out, const int16_t f[256]) {
  for (int i = 0; i < 256; i += 8) {
    uint64_t lo = 0, hi = 0;
    for (int k = 0; k < 8; k++) {
      uint64_t c = (uint32_t)f[i + k];
      int s = 11 * k;
      if (s < 64) {
        lo |= c << s;
        if (s + 11 > 64) hi |= c >> (64 - s);
      } else {
        hi |= c << (s - 64);
      }
    }
    for (int k = 0; k < 8; k++) out[11 * i / 8 + k] = (uint8_t)(lo >> (8 * k));
    for (int k = 8; k < 11; k++) out[11 * i / 8 + k] = (uint8_t)(hi >> (8 * (k - 8)));
  }
}

static void dec11(int16_t f[256], const uint8_t *in) {
  for (int i = 0; i < 256; i += 8) {
    uint64_t lo = 0, hi = 0;
    for (int k = 0; k < 8; k++) lo |= (uint64_t)in[11 * i / 8 + k] << (8 * k);
    for (int k = 8; k < 11; k++) hi |= (uint64_t)in[11 * i / 8 + k] << (8 * (k - 8));
    for (int k = 0; k < 8; k++) {
      int s = 11 * k;
      uint32_t c;
      if (s >= 64) c = (uint32_t)((hi >> (s - 64)) & 0x7FFu);
      else if (s + 11 <= 64) c = (uint32_t)((lo >> s) & 0x7FFu);
      else c = (uint32_t)(((lo >> s) | (hi << (64 - s))) & 0x7FFu);
      f[i + k] = (int16_t)c;
    }
  }
}

/* ByteEncode/Decode_5: 8 coefficients per 5 bytes (dv = 5). */
static void enc5(uint8_t *out, const int16_t f[256]) {
  for (int i = 0; i < 256; i += 8) {
    uint64_t v = 0;
    for (int k = 0; k < 8; k++) v |= (uint64_t)(uint32_t)f[i + k] << (5 * k);
    for (int k = 0; k < 5; k++) out[5 * i / 8 + k] = (uint8_t)(v >> (8 * k));
  }
}

static void dec5(int16_t f[256], const uint8_t *in) {
  for (int i = 0; i < 256; i += 8) {
    uint64_t v = 0;
    for (int k = 0; k < 5; k++) v |= (uint64_t)in[5 * i / 8 + k] << (8 * k);
    for (int k = 0; k < 8; k++) f[i + k] = (int16_t)((v >> (5 * k)) & 31u);
  }
}

/* Compress_d(x) = ceil(2^d x / q) mod 2^d (wrap at 2^d is essential near q). */
static int16_t compress11(int16_t x) { return (int16_t)(((uint32_t)x * 2048u + 1664u) / Q % 2048u); }
static int16_t compress5(int16_t x) { return (int16_t)(((uint32_t)x * 32u + 1664u) / Q % 32u); }
static int16_t compress1(int16_t x) { return (int16_t)(((uint32_t)x * 2u + 1664u) / Q % 2u); }

static int16_t decompress11(int16_t y) { return (int16_t)(((int32_t)Q * y + 1024) >> 11); }
static int16_t decompress5(int16_t y) { return (int16_t)(((int32_t)Q * y + 16) >> 5); }

static void poly_add_reduce(int16_t *r, const int16_t *a, const int16_t *b) {
  for (int i = 0; i < 256; i++) r[i] = canon((int16_t)((int32_t)a[i] + b[i]));
}

/* K-PKE.Encrypt (Alg 14) with explicit randomness r; ek_pke = dk[1536:3104]
 * or the full ek (same 1568 bytes). */
static void pke_encrypt(const uint8_t ek_pke[NTX_MLKEM1024_EK], const uint8_t m[32],
                        const uint8_t r[32], uint8_t ct[NTX_MLKEM1024_CT]) {
  const uint8_t *rho = ek_pke + 1536;
  int16_t that[K][256];
  for (int i = 0; i < K; i++) dec12(that[i], ek_pke + 384 * i);

  int16_t yhat[K][256], e1[K][256], e2[256];
  uint8_t buf[128];
  for (int i = 0; i < K; i++) {
    int16_t y[256];
    prf2(buf, r, (uint8_t)i);
    cbd2(y, buf);
    memcpy(yhat[i], y, sizeof y);
    ntt(yhat[i]);
  }
  for (int i = 0; i < K; i++) {
    prf2(buf, r, (uint8_t)(i + K));
    cbd2(e1[i], buf);
  }
  prf2(buf, r, (uint8_t)(2 * K));
  cbd2(e2, buf);

  for (int i = 0; i < K; i++) {
    int16_t acc[256] = {0}, p[256];
    for (int j = 0; j < K; j++) {
      uint8_t seed[34];
      memcpy(seed, rho, 32);
      seed[32] = (uint8_t)i; /* u uses A^T: SampleNTT(rho || i || j) */
      seed[33] = (uint8_t)j;
      int16_t a[256];
      sample_ntt(a, seed, 34);
      mul_ntt(p, a, yhat[j]);
      for (int n = 0; n < 256; n++) acc[n] = (int16_t)(acc[n] + p[n]);
    }
    invntt(acc);
    poly_add_reduce(acc, acc, e1[i]);
    int16_t c[256];
    for (int n = 0; n < 256; n++) c[n] = compress11(acc[n]);
    enc11(ct + 352 * i, c);
  }
  {
    int16_t acc[256] = {0}, p[256];
    for (int j = 0; j < K; j++) {
      mul_ntt(p, that[j], yhat[j]);
      for (int n = 0; n < 256; n++) acc[n] = (int16_t)(acc[n] + p[n]);
    }
    invntt(acc);
    int16_t c[256];
    for (int n = 0; n < 256; n++) {
      int16_t mu = (int16_t)((m[n >> 3] >> (n & 7)) & 1u) * MU1;
      c[n] = compress5(canon((int16_t)((int32_t)acc[n] + e2[n] + mu)));
    }
    enc5(ct + 1408, c);
  }
}

void mlkem1024_keypair(uint8_t ek[NTX_MLKEM1024_EK], uint8_t dk[NTX_MLKEM1024_DK],
                       const uint8_t d[64]) {
  uint8_t g[64], dk4[33], buf[128];
  memcpy(dk4, d, 32);
  dk4[32] = K; /* G(d || k), k = 4 (Alg 13 step 1); z is not hashed */
  ntx_sha3_512(dk4, 33, g);
  const uint8_t *rho = g, *sigma = g + 32;

  int16_t shat[K][256], ehat[K][256], t[K][256];
  for (int i = 0; i < K; i++) {
    int16_t s[256];
    prf2(buf, sigma, (uint8_t)i);
    cbd2(s, buf);
    memcpy(shat[i], s, sizeof s);
    ntt(shat[i]);
  }
  for (int i = 0; i < K; i++) {
    int16_t e[256];
    prf2(buf, sigma, (uint8_t)(i + K));
    cbd2(e, buf);
    memcpy(ehat[i], e, sizeof e);
    ntt(ehat[i]);
  }
  for (int i = 0; i < K; i++) {
    int16_t acc[256] = {0}, p[256];
    for (int j = 0; j < K; j++) {
      uint8_t seed[34];
      memcpy(seed, rho, 32);
      seed[32] = (uint8_t)j; /* A[i][j] = SampleNTT(rho || j || i) */
      seed[33] = (uint8_t)i;
      int16_t a[256];
      sample_ntt(a, seed, 34);
      mul_ntt(p, a, shat[j]);
      for (int n = 0; n < 256; n++) acc[n] = (int16_t)(acc[n] + p[n]);
    }
    poly_add_reduce(t[i], acc, ehat[i]);
  }

  for (int i = 0; i < K; i++) {
    int16_t s[256], tt[256];
    for (int n = 0; n < 256; n++) { s[n] = canon(shat[i][n]); tt[n] = canon(t[i][n]); }
    enc12(ek + 384 * i, tt);
    enc12(dk + 384 * i, s);
  }
  memcpy(ek + 1536, rho, 32);
  memcpy(dk + 1536, ek, NTX_MLKEM1024_EK); /* dk = s_hat || ek || H(ek) || z */
  ntx_sha3_256(ek, NTX_MLKEM1024_EK, dk + 3104);
  memcpy(dk + 3136, d + 32, 32);
}

void mlkem1024_encap(const uint8_t ek[NTX_MLKEM1024_EK], uint8_t ct[NTX_MLKEM1024_CT],
                     uint8_t ss[NTX_MLKEM1024_SS], const uint8_t m[32]) {
  uint8_t in[64], g[64];
  memcpy(in, m, 32);
  ntx_sha3_256(ek, NTX_MLKEM1024_EK, in + 32); /* G(m || H(ek)) (Alg 17) */
  ntx_sha3_512(in, 64, g);
  memcpy(ss, g, 32);
  pke_encrypt(ek, m, g + 32, ct);
}

void mlkem1024_decap(const uint8_t dk[NTX_MLKEM1024_DK], const uint8_t ct[NTX_MLKEM1024_CT],
                     uint8_t ss[NTX_MLKEM1024_SS]) {
  int16_t shat[K][256];
  for (int i = 0; i < K; i++) dec12(shat[i], dk + 384 * i);
  const uint8_t *ek_pke = dk + 1536, *h = dk + 3104, *z = dk + 3136;

  /* K-PKE.Decrypt (Alg 15): m' = ByteEncode1(Compress1(v' - NTT^-1(s_hat . NTT(u')))) */
  int16_t acc[256] = {0}, p[256];
  int16_t v[256];
  dec5(v, ct + 1408);
  for (int i = 0; i < 256; i++) v[i] = decompress5(v[i]);
  for (int i = 0; i < K; i++) {
    int16_t u[256];
    dec11(u, ct + 352 * i);
    for (int n = 0; n < 256; n++) u[n] = decompress11(u[n]);
    ntt(u);
    mul_ntt(p, shat[i], u);
    for (int n = 0; n < 256; n++) acc[n] = (int16_t)(acc[n] + p[n]);
  }
  invntt(acc);
  uint8_t mp[32] = {0};
  for (int n = 0; n < 256; n++) {
    int16_t w = compress1(canon((int16_t)((int32_t)v[n] - acc[n])));
    mp[n >> 3] |= (uint8_t)(w << (n & 7));
  }

  /* (K', r') = G(m' || h); re-encrypt; implicit rejection K_bar = J(z || c). */
  uint8_t in[64], g[64];
  memcpy(in, mp, 32);
  memcpy(in + 32, h, 32);
  ntx_sha3_512(in, 64, g);

  uint8_t ct2[NTX_MLKEM1024_CT];
  pke_encrypt(ek_pke, mp, g + 32, ct2);

  uint8_t diff = 0;
  for (int i = 0; i < NTX_MLKEM1024_CT; i++) diff |= (uint8_t)(ct[i] ^ ct2[i]);
  int d = diff;
  diff = (uint8_t)(((d | (-d)) >> 7) & 1); /* 1 on mismatch */

  uint8_t rej[32], jin[32 + NTX_MLKEM1024_CT];
  memcpy(jin, z, 32);
  memcpy(jin + 32, ct, NTX_MLKEM1024_CT);
  ntx_shake256_oneshot(jin, sizeof jin, rej, 32);

  uint8_t mask = (uint8_t)(0 - diff); /* 0xFF on rejection */
  for (int i = 0; i < 32; i++) ss[i] = (uint8_t)((mask & rej[i]) | (~mask & g[i]));
}

int mlkem1024_check_ek(const uint8_t ek[NTX_MLKEM1024_EK]) {
  for (int i = 0; i < 1536; i += 3) {
    uint32_t v = (uint32_t)ek[i] | ((uint32_t)ek[i + 1] << 8) | ((uint32_t)ek[i + 2] << 16);
    if ((v & 0xFFFu) >= Q) return 0;
    if ((v >> 12) >= Q) return 0;
  }
  return 1;
}
