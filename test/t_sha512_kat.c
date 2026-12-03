/* SHA-384/SHA-512 KATs (FIPS 180-4, April 2015).
 * Vector sources: RFC 6234 (Eastlake & Hansen, Informational, mirrors
 * FIPS 180-4) Appendix A.3/A.4 official test suite:
 *  - "", "abc";
 *  - the 896-bit "abcdefghbcdefghi...nopqrstu" message (TEST2_2, 112 B) — the
 *    padding edge where 0x80 + the 128-bit length field no longer fit in the
 *    partially-filled block, forcing an extra compression;
 *  - the 640-byte "01234567..."x10 message (TEST4) — the exact-multiple-of-
 *    block-size edge (5 full data blocks + a pure padding block);
 *  - 1e6 x 'a' (TEST3).
 * All digests cross-checked against CPython 3 hashlib on this machine. */
#include "../src/crypto/ntx_sha512.c"
#include "util.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void hexdump(const char *tag, const uint8_t *d, size_t n) {
  fprintf(stderr, "%s: ", tag);
  for (size_t i = 0; i < n; i++) fprintf(stderr, "%02x", d[i]);
  fprintf(stderr, "\n");
}

static void check(const char *name, int is384, const uint8_t *msg, size_t n, const char *exp_hex) {
  size_t dn = is384 ? 48 : 64;
  uint8_t out[64], exp[64];
  if (is384) ntx_sha384_oneshot(msg, n, out);
  else ntx_sha512_oneshot(msg, n, out);
  hex_to_bytes(exp_hex, exp, dn);
  if (memcmp(out, exp, dn) != 0) {
    hexdump("got", out, dn);
    hexdump("exp", exp, dn);
  }
  assert(memcmp(out, exp, dn) == 0);
  printf("PASS %s-%s\n", is384 ? "sha384" : "sha512", name);
}

static void check_stream(const char *name, int is384, const uint8_t *msg, size_t n,
                         size_t chunk, const char *exp_hex) {
  size_t dn = is384 ? 48 : 64;
  ntx_sha512_ctx c;
  if (is384) ntx_sha384_init(&c); else ntx_sha512_init(&c);
  for (size_t off = 0; off < n; off += chunk) {
    size_t t = chunk < n - off ? chunk : n - off;
    ntx_sha512_update(&c, msg + off, t);
  }
  uint8_t out[64], exp[64];
  ntx_sha512_final(&c, out);
  hex_to_bytes(exp_hex, exp, dn);
  assert(memcmp(out, exp, dn) == 0);
  printf("PASS %s-%s-stream%zu\n", is384 ? "sha384" : "sha512", name, chunk);
}

/* RFC 6234 TEST2_2: block i starts at 'a'+i, 14 blocks = 112 B (896 bits). */
static void pattern(uint8_t *m, size_t n) {
  for (size_t i = 0; i < n; i++) m[i] = (uint8_t)('a' + (int)((i / 8 + i % 8) % 26));
}

int main(void) {
  static const char *S512_EMPTY =
      "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
      "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
  static const char *S512_ABC =
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
  static const char *S512_M896 =
      "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa1"
      "7299aeadb6889018501d289e4900f7e4331b99dec4b5433a"
      "c7d329eeb6dd26545e96e55b874be909";
  static const char *S512_T4 =
      "89d05ba632c699c31231ded4ffc127d5a894dad412c0e024"
      "db872d1abd2ba8141a0f85072a9be1e2aa04cf33c765cb51"
      "0813a39cd5a84c4acaa64d3f3fb7bae9";
  static const char *S512_MA =
      "e718483d0ce769644e2e42c7bc15b4638e1f98b13b204428"
      "5632a803afa973ebde0ff244877ea60a4cb0432ce577c31b"
      "eb009c5c2c49aa2e4eadb217ad8cc09b";
  static const char *S384_EMPTY =
      "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf"
      "63f6e1da274edebfe76f65fbd51ad2f14898b95b";
  static const char *S384_ABC =
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a"
      "43ff5bed8086072ba1e7cc2358baeca134c825a7";
  static const char *S384_M896 =
      "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2"
      "2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039";
  static const char *S384_T4 =
      "2fc64a4f500ddb6828f6a3430b8dd72a368eb7f3a8322a70"
      "bc84275b9c0b3ab00d27a5cc3c2d224aa6b61a0d79fb4596";
  static const char *S384_MA =
      "9d0e1809716474cb086e834e310a4a1ced149e9c00f24852"
      "7972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985";

  static uint8_t m112[112];
  pattern(m112, 112);
  /* sanity: pattern equals the published RFC 6234 TEST2_2 string */
  assert(memcmp(m112, "abcdefghbcdefghicdefghijdefghijkefghijklfghijklm", 48) == 0);
  assert(memcmp(m112 + 48, "ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 64) == 0);

  static uint8_t t4[640];
  for (int r = 0; r < 10; r++)
    memcpy(t4 + 64 * r, "0123456701234567012345670123456701234567012345670123456701234567", 64);

  check("empty", 0, (const uint8_t *)"", 0, S512_EMPTY);
  check("abc", 0, (const uint8_t *)"abc", 3, S512_ABC);
  check("m896", 0, m112, 112, S512_M896);
  check("t640", 0, t4, 640, S512_T4);

  check("empty", 1, (const uint8_t *)"", 0, S384_EMPTY);
  check("abc", 1, (const uint8_t *)"abc", 3, S384_ABC);
  check("m896", 1, m112, 112, S384_M896);
  check("t640", 1, t4, 640, S384_T4);

  static uint8_t ma[1000000];
  memset(ma, 'a', sizeof ma);
  check("million_a", 0, ma, sizeof ma, S512_MA);
  check("million_a", 1, ma, sizeof ma, S384_MA);

  check_stream("abc", 0, (const uint8_t *)"abc", 3, 1, S512_ABC);
  check_stream("m896", 0, m112, 112, 1, S512_M896);
  check_stream("t640", 0, t4, 640, 13, S512_T4);
  check_stream("m896", 1, m112, 112, 7, S384_M896);
  check_stream("million_a", 0, ma, sizeof ma, 1000, S512_MA);

  printf("all SHA-384/SHA-512 KATs passed\n");
  return 0;
}
