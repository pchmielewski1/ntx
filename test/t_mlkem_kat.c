/* ML-KEM-1024 (FIPS 203) KATs against ACVP-Server fixtures (see
 * test/fixtures/pqc/README.md for pinned provenance) plus roundtrip and
 * implicit-rejection properties.
 * Fixture contract: missing files are FAILURES (no soft-skip).
 * dk layout (verified against fixtures): ByteEncode12(s) || ByteEncode12(t)
 * || rho || H(ek) || z; ek = ByteEncode12(t1) || rho. */
#include "../src/crypto/ntx_sha3.c"
#include "../src/crypto/ntx_mlkem.c"
#include "util.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIX "test/fixtures/pqc/mlkem1024/"

static void load(const char *rel, void *out, size_t n) {
  char path[512];
  snprintf(path, sizeof path, FIX "%s", rel);
  FILE *f = fopen(path, "rb");
  if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
  size_t got = fread(out, 1, n, f);
  int extra = fgetc(f);
  fclose(f);
  assert(got == n && extra == EOF);
}

static void load_index(const char *rel, char lines[64][256], size_t max, size_t *cnt) {
  char path[512];
  snprintf(path, sizeof path, FIX "%s", rel);
  FILE *f = fopen(path, "rb");
  if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
  *cnt = 0;
  while (*cnt < max && fgets(lines[*cnt], 256, f)) {
    size_t l = strlen(lines[*cnt]);
    if (l && lines[*cnt][l - 1] == '\n') lines[*cnt][l - 1] = 0;
    if (lines[*cnt][0]) (*cnt)++;
  }
  fclose(f);
  assert(*cnt >= 4);
}

static uint64_t rng_state = 0x243F6A8885A308D3ULL;
static uint8_t rng_byte(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (uint8_t)(rng_state >> 24);
}

int main(void) {
  static char lines[64][256];
  size_t n, i;
  static uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
  static uint8_t ct[NTX_MLKEM1024_CT], ss[NTX_MLKEM1024_SS];
  static uint8_t ref[NTX_MLKEM1024_DK], m[32], d[64], ss2[32];

  /* (a) keyGen: exact ek/dk for every vector */
  load_index("keygen/index.txt", lines, 64, &n);
  for (i = 0; i < n; i++) {
    char name[64], seed_hex[129], ekp[128], dkp[128];
    assert(sscanf(lines[i], "%63s %128s %127s %127s", name, seed_hex, ekp, dkp) == 4);
    hex_to_bytes(seed_hex, d, 64);
    load(ekp, ref, NTX_MLKEM1024_EK);
    mlkem1024_keypair(ek, dk, d);
    assert(memcmp(ek, ref, NTX_MLKEM1024_EK) == 0);
    load(dkp, ref, NTX_MLKEM1024_DK);
    assert(memcmp(dk, ref, NTX_MLKEM1024_DK) == 0);
  }
  printf("PASS mlkem1024-keygen x%zu\n", n);

  /* (b) encap: exact ct/ss given ek+m */
  load_index("encap/index.txt", lines, 64, &n);
  for (i = 0; i < n; i++) {
    char name[64], m_hex[65], ekp[128], ctp[128], ssp[128];
    assert(sscanf(lines[i], "%63s %64s %127s %127s %127s", name, m_hex, ekp, ctp, ssp) == 5);
    hex_to_bytes(m_hex, m, 32);
    load(ekp, ek, NTX_MLKEM1024_EK);
    mlkem1024_encap(ek, ct, ss, m);
    load(ctp, ref, NTX_MLKEM1024_CT);
    assert(memcmp(ct, ref, NTX_MLKEM1024_CT) == 0);
    load(ssp, ref, 32);
    assert(memcmp(ss, ref, 32) == 0);
  }
  printf("PASS mlkem1024-encap x%zu\n", n);

  /* (c) decap: exact ss given dk+ct */
  load_index("decap/index.txt", lines, 64, &n);
  for (i = 0; i < n; i++) {
    char name[64], dkp[128], ctp[128], ssp[128];
    assert(sscanf(lines[i], "%63s %127s %127s %127s", name, dkp, ctp, ssp) == 4);
    load(dkp, dk, NTX_MLKEM1024_DK);
    load(ctp, ct, NTX_MLKEM1024_CT);
    mlkem1024_decap(dk, ct, ss);
    load(ssp, ref, 32);
    assert(memcmp(ss, ref, 32) == 0);
  }
  printf("PASS mlkem1024-decap x%zu\n", n);

  /* (d) property: 20x random d/m roundtrip */
  for (i = 0; i < 20; i++) {
    for (size_t j = 0; j < 64; j++) d[j] = rng_byte();
    for (size_t j = 0; j < 32; j++) m[j] = rng_byte();
    mlkem1024_keypair(ek, dk, d);
    mlkem1024_encap(ek, ct, ss, m);
    mlkem1024_decap(dk, ct, ss2);
    assert(memcmp(ss, ss2, 32) == 0);
  }
  printf("PASS mlkem1024-roundtrip x20\n");

  /* (e) check_ek: fixture verdicts + all-zero ek */
  load_index("checkek/index.txt", lines, 64, &n);
  size_t nvalid = 0;
  for (i = 0; i < n; i++) {
    char name[64], ekp[128];
    int want;
    assert(sscanf(lines[i], "%63s %127s %d", name, ekp, &want) == 3);
    load(ekp, ek, NTX_MLKEM1024_EK);
    assert(mlkem1024_check_ek(ek) == want);
    if (want) nvalid++;
  }
  assert(nvalid >= 1 && nvalid < n); /* fixture must cover both verdicts */
  /* FIPS 203 section 7.2 is *only* the modulus check: every 12-bit
   * coefficient of t1 must be < q. An all-zero ek has all-zero
   * coefficients (0 < q) and is therefore VALID (returns 1). */
  memset(ek, 0, NTX_MLKEM1024_EK);
  assert(mlkem1024_check_ek(ek) == 1);
  /* Genuinely invalid: first coefficient = q (12-bit value 3329 >= q). */
  uint32_t v = 3329;
  ek[0] = (uint8_t)v; ek[1] = (uint8_t)(v >> 8); ek[2] = (uint8_t)(v >> 16);
  assert(mlkem1024_check_ek(ek) == 0);
  /* second coefficient of first triple = q */
  memset(ek, 0, NTX_MLKEM1024_EK);
  v = 3329u << 12;
  ek[0] = (uint8_t)v; ek[1] = (uint8_t)(v >> 8); ek[2] = (uint8_t)(v >> 16);
  assert(mlkem1024_check_ek(ek) == 0);
  printf("PASS mlkem1024-checkek x%zu (%zu valid)\n", n, nvalid);

  /* (f) implicit rejection (FIPS 203 Alg 18): flipped ct must yield
   * ss = J(z || ct') = SHAKE256(z || ct', 32 B), != honest ss, no crash. */
  {
    load_index("decap/index.txt", lines, 64, &n);
    char name[64], dkp[128], ctp[128], ssp[128];
    assert(sscanf(lines[0], "%63s %127s %127s %127s", name, dkp, ctp, ssp) == 4);
    load(dkp, dk, NTX_MLKEM1024_DK);
    load(ctp, ct, NTX_MLKEM1024_CT);
    load(ssp, ref, 32);
    mlkem1024_decap(dk, ct, ss);
    assert(memcmp(ss, ref, 32) == 0); /* honest baseline */
    ct[0] ^= 0x01;
    mlkem1024_decap(dk, ct, ss2);
    assert(memcmp(ss2, ref, 32) != 0);
    static uint8_t jin[32 + NTX_MLKEM1024_CT], exp[32];
    memcpy(jin, dk + 3168 - 32, 32);          /* z = last 32 B of dk */
    memcpy(jin + 32, ct, NTX_MLKEM1024_CT);   /* tampered ct */
    ntx_shake256_oneshot(jin, sizeof jin, exp, 32); /* J = SHAKE256, 256-bit out */
    assert(memcmp(ss2, exp, 32) == 0);
  }
  printf("PASS mlkem1024-implicit-rejection\n");

  printf("all ML-KEM-1024 KATs passed\n");
  return 0;
}
