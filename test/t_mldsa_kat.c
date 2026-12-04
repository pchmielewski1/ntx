/* ML-DSA-87 (FIPS 204) KATs against ACVP-Server fixtures (see
 * test/fixtures/pqc/README.md for pinned provenance) plus mutation negatives
 * and hedged roundtrip properties.
 * Fixture contract: missing files are FAILURES (no soft-skip).
 * Internal interface (FIPS 204 Alg. 7/8): mu = H(tr || msg), no ctx prefix. */
#include "../src/crypto/ntx_sha3.c"
#include "../src/crypto/ntx_mldsa.c"
#include "util.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIX "test/fixtures/pqc/mldsa87/"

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
}

static uint64_t rng_state = 0x243F6A8885A308D3ULL;
static uint8_t rng_byte(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (uint8_t)(rng_state >> 24);
}

static char lines[64][256];
static size_t n, i;
static uint8_t pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK], sig[NTX_MLDSA87_SIG];
static uint8_t pk2[NTX_MLDSA87_PK], sk2[NTX_MLDSA87_SK], sig2[NTX_MLDSA87_SIG];
static uint8_t msg[8192], rnd[32];

int main(void) {
  /* (a) keyGen: exact pk/sk for every vector */
  load_index("keygen/index.txt", lines, 64, &n);
  assert(n >= 4);
  for (i = 0; i < n; i++) {
    char name[64], seedhex[80], pkpath[96], skpath[96];
    assert(sscanf(lines[i], "%63s %79s %95s %95s", name, seedhex, pkpath, skpath) == 4);
    uint8_t seed[32];
    hex_to_bytes(seedhex, seed, 32);
    load(pkpath, pk2, NTX_MLDSA87_PK);
    load(skpath, sk2, NTX_MLDSA87_SK);
    mldsa87_keypair(pk, sk, seed);
    if (memcmp(pk, pk2, NTX_MLDSA87_PK) || memcmp(sk, sk2, NTX_MLDSA87_SK)) {
      fprintf(stderr, "keyGen mismatch: %s\n", name);
      exit(1);
    }
  }
  printf("keyGen: %zu vectors OK\n", n);

  /* (b) sigGen: exact signature; deterministic lines use rnd=NULL,
   * hedged lines use the 32-byte rnd from the index. Covers msg lengths
   * 0, 1, 1023, 1024 (extras) and up to 8192 (ACVP). */
  load_index("siggen/index.txt", lines, 64, &n);
  assert(n >= 4);
  for (i = 0; i < n; i++) {
    char name[64], rndhex[80], skpath[96], msgpath[96], sigpath[96];
    assert(sscanf(lines[i], "%63s %79s %95s %95s %95s", name, rndhex, skpath, msgpath, sigpath) == 5);
    hex_to_bytes(rndhex, rnd, 32);
    load(skpath, sk, NTX_MLDSA87_SK);
    size_t mlen = 0;
    {
      char path[512];
      snprintf(path, sizeof path, FIX "%s", msgpath);
      FILE *f = fopen(path, "rb");
      if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
      mlen = fread(msg, 1, sizeof msg, f);
      assert(fgetc(f) == EOF);
      fclose(f);
    }
    load(sigpath, sig2, NTX_MLDSA87_SIG);
    const uint8_t *rp = rnd;
    static const uint8_t zeros[32];
    int deterministic = memcmp(rnd, zeros, 32) == 0;
    if (deterministic) rp = NULL; /* rnd == NULL -> deterministic */
    mldsa87_sign(sk, sig, msg, mlen, rp);
    if (memcmp(sig, sig2, NTX_MLDSA87_SIG)) {
      fprintf(stderr, "sigGen mismatch: %s (mlen %zu)\n", name, mlen);
      exit(1);
    }
    if (rp == NULL) { /* NULL and 0^32 must agree */
      mldsa87_sign(sk, sig, msg, mlen, zeros);
      assert(memcmp(sig, sig2, NTX_MLDSA87_SIG) == 0);
    }
  }
  printf("sigGen: %zu vectors OK\n", n);

  /* (b2) oracle-generated extras: msg lengths 0, 1023, 1024 */
  load_index("extra-siggen/index.txt", lines, 64, &n);
  assert(n == 3);
  for (i = 0; i < n; i++) {
    char name[64], rndhex[80], skpath[96], msgpath[96], sigpath[96];
    assert(sscanf(lines[i], "%63s %79s %95s %95s %95s", name, rndhex, skpath, msgpath, sigpath) == 5);
    load(skpath, sk, NTX_MLDSA87_SK);
    size_t mlen = 0;
    {
      char path[512];
      snprintf(path, sizeof path, FIX "%s", msgpath);
      FILE *f = fopen(path, "rb");
      if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
      mlen = fread(msg, 1, sizeof msg, f);
      assert(fgetc(f) == EOF);
      fclose(f);
    }
    load(sigpath, sig2, NTX_MLDSA87_SIG);
    mldsa87_sign(sk, sig, msg, mlen, NULL);
    if (memcmp(sig, sig2, NTX_MLDSA87_SIG)) {
      fprintf(stderr, "extra sigGen mismatch: %s (mlen %zu)\n", name, mlen);
      exit(1);
    }
  }
  printf("extra-sigGen: %zu vectors OK\n", n);

  /* (c) sigVer: exact verdicts */
  load_index("sigver/index.txt", lines, 64, &n);
  assert(n >= 4);
  size_t nvalid = 0;
  for (i = 0; i < n; i++) {
    char name[64], pkpath[96], msgpath[96], sigpath[96];
    int want;
    assert(sscanf(lines[i], "%63s %95s %95s %95s %d", name, pkpath, msgpath, sigpath, &want) == 5);
    load(pkpath, pk, NTX_MLDSA87_PK);
    load(sigpath, sig, NTX_MLDSA87_SIG);
    size_t mlen = 0;
    {
      char path[512];
      snprintf(path, sizeof path, FIX "%s", msgpath);
      FILE *f = fopen(path, "rb");
      if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
      mlen = fread(msg, 1, sizeof msg, f);
      assert(fgetc(f) == EOF);
      fclose(f);
    }
    int got = mldsa87_verify(pk, msg, mlen, sig);
    if (got != want) {
      fprintf(stderr, "sigVer mismatch: %s want %d got %d\n", name, want, got);
      exit(1);
    }
    if (want) nvalid++;
  }
  assert(nvalid >= 1);
  printf("sigVer: %zu vectors OK\n", n);

  /* (c2) oracle-generated negatives */
  load_index("extra-sigver/index.txt", lines, 64, &n);
  assert(n == 3);
  for (i = 0; i < n; i++) {
    char name[64], pkpath[96], msgpath[96], sigpath[96];
    int want;
    assert(sscanf(lines[i], "%63s %95s %95s %95s %d", name, pkpath, msgpath, sigpath, &want) == 5);
    load(pkpath, pk, NTX_MLDSA87_PK);
    load(sigpath, sig, NTX_MLDSA87_SIG);
    size_t mlen = 0;
    {
      char path[512];
      snprintf(path, sizeof path, FIX "%s", msgpath);
      FILE *f = fopen(path, "rb");
      if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
      mlen = fread(msg, 1, sizeof msg, f);
      assert(fgetc(f) == EOF);
      fclose(f);
    }
    assert(mldsa87_verify(pk, msg, mlen, sig) == want);
  }
  printf("extra-sigVer: %zu vectors OK\n", n);

  /* (d) runtime mutations of the first valid sigVer vector:
   * flip each of the first 32 sig bytes (c-tilde) -> 0; flip a msg byte -> 0;
   * flip a pk byte -> 0. */
  {
    static char mpath[96], mpmsg[96], msig[96];
    size_t j;
    /* first valid vector from sigver index */
    load_index("sigver/index.txt", lines, 64, &n);
    int found = 0;
    for (i = 0; i < n; i++) {
      char name[64];
      int want;
      assert(sscanf(lines[i], "%63s %95s %95s %95s %d", name, mpath, mpmsg, msig, &want) == 5);
      if (want) { found = 1; break; }
    }
    assert(found);
    load(mpath, pk, NTX_MLDSA87_PK);
    load(msig, sig, NTX_MLDSA87_SIG);
    size_t mlen = 0;
    {
      char path[512];
      snprintf(path, sizeof path, FIX "%s", mpmsg);
      FILE *f = fopen(path, "rb");
      if (!f) { fprintf(stderr, "MISSING FIXTURE: %s\n", path); exit(1); }
      mlen = fread(msg, 1, sizeof msg, f);
      assert(fgetc(f) == EOF);
      fclose(f);
    }
    assert(mlen >= 1);
    assert(mldsa87_verify(pk, msg, mlen, sig) == 1);
    for (j = 0; j < 32; j++) {
      memcpy(sig2, sig, NTX_MLDSA87_SIG);
      sig2[j] ^= 0x01;
      if (mldsa87_verify(pk, msg, mlen, sig2) != 0) {
        fprintf(stderr, "flip sig byte %zu accepted\n", j);
        exit(1);
      }
    }
    msg[0] ^= 0x01;
    assert(mldsa87_verify(pk, msg, mlen, sig) == 0);
    msg[0] ^= 0x01;
    pk[32] ^= 0x01;
    assert(mldsa87_verify(pk, msg, mlen, sig) == 0);
    printf("mutation negatives OK\n");
  }

  /* (e) property: 50x hedged sign/verify on 64-byte msgs, fresh rnd each time */
  for (i = 0; i < 50; i++) {
    uint8_t seed[32];
    size_t j;
    for (j = 0; j < 32; j++) seed[j] = rng_byte();
    mldsa87_keypair(pk, sk, seed);
    for (j = 0; j < 64; j++) msg[j] = rng_byte();
    for (j = 0; j < 32; j++) rnd[j] = rng_byte();
    mldsa87_sign(sk, sig, msg, 64, rnd);
    assert(mldsa87_verify(pk, msg, 64, sig) == 1);
    mldsa87_sign(sk, sig2, msg, 64, rnd);
    assert(memcmp(sig, sig2, NTX_MLDSA87_SIG) == 0); /* same rnd -> same sig */
    msg[63] ^= 0x80;
    assert(mldsa87_verify(pk, msg, 64, sig) == 0);
    msg[63] ^= 0x80;
    sig[0] ^= 0x01;
    assert(mldsa87_verify(pk, msg, 64, sig) == 0);
    sig[0] ^= 0x01;
  }
  printf("hedged property: 50 rounds OK\n");

  printf("t_mldsa_kat: ALL PASS\n");
  return 0;
}
