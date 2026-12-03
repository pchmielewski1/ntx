/* SHA3-256/384/512 + SHAKE128/256 KATs (FIPS 202).
 * Vector sources:
 *  - SHA3-256 of "", "abc", the 896-bit "abcdefghbcdefghi...nopqrstu" message
 *    (112 B) and the 1600-bit continuation of that pattern (200 B), plus the
 *    SHAKE128/SHAKE256 leading outputs for "" and "abc": match the Keccak
 *    team's published SHA-3 examples (keccak.team "Examples" document);
 *  - SHA3-384/512 long-message and remaining SHAKE cases: locally selected
 *    messages (absorb-boundary coverage: 112 B crosses the 72/104/136-byte
 *    rates unevenly, 200 B crosses several blocks).
 * Every digest embedded below was verified against TWO independent
 * implementations on this machine before embedding: CPython 3 hashlib
 * (OpenSSL) and Go crypto/sha3 (Go stdlib). Note: the task brief suggested
 * RFC 8904 for SHAKE vectors, but RFC 8904 is "DNS Whitelist (DNSWL)" — not
 * crypto; no RFC SHAKE vectors were used.
 * Streaming/multi-squeeze checks compare against the oneshot API. */
#include "../src/crypto/ntx_sha3.c"
#include "util.h"

#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void hexdump(const char *tag, const uint8_t *d, size_t n) {
  fprintf(stderr, "%s: ", tag);
  for (size_t i = 0; i < n; i++) fprintf(stderr, "%02x", d[i]);
  fprintf(stderr, "\n");
}

static void eq(const char *name, const uint8_t *got, const char *exp_hex, size_t n) {
  uint8_t exp[64];
  assert(n <= sizeof exp);
  hex_to_bytes(exp_hex, exp, n);
  if (memcmp(got, exp, n) != 0) {
    hexdump("got", got, n);
    hexdump("exp", exp, n);
  }
  assert(memcmp(got, exp, n) == 0);
  printf("PASS %s\n", name);
}

/* Keccak-team example pattern: block i starts at 'a'+i (mod 26). */
static void pattern(uint8_t *m, size_t n) {
  for (size_t i = 0; i < n; i++) m[i] = (uint8_t)('a' + (int)((i / 8 + i % 8) % 26));
}

int main(void) {
  static uint8_t m112[112], m200[200];
  pattern(m112, 112);
  pattern(m200, 200);
  /* sanity: first/last blocks of the published 1600-bit example */
  assert(memcmp(m200, "abcdefgh", 8) == 0);
  assert(memcmp(m200 + 192, "yzabcdef", 8) == 0);

  uint8_t out[64];

  ntx_sha3_256("", 0, out);
  eq("sha3-256-empty", out,
     "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", 32);
  ntx_sha3_256("abc", 3, out);
  eq("sha3-256-abc", out,
     "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", 32);
  ntx_sha3_256(m112, 112, out);
  eq("sha3-256-m896", out,
     "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18", 32);
  ntx_sha3_256(m200, 200, out);
  eq("sha3-256-m1600", out,
     "2948186b573ca2cdba2bff9b7c477db8adabc342ebfb4aff742f646d53513f20", 32);

  ntx_sha3_384("", 0, out);
  eq("sha3-384-empty", out,
     "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"
     "c3713831264adb47fb6bd1e058d5f004", 48);
  ntx_sha3_384("abc", 3, out);
  eq("sha3-384-abc", out,
     "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"
     "98d88cea927ac7f539f1edf228376d25", 48);
  ntx_sha3_384(m200, 200, out);
  eq("sha3-384-m1600", out,
     "a9c703b171c8c93bac04507d6217df137142abd3c716bc05919b25990cb5b0b2"
     "0152a0d9b56e6e2d11904b8f04cebb1c", 48);

  ntx_sha3_512("", 0, out);
  eq("sha3-512-empty", out,
     "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
     "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", 64);
  ntx_sha3_512("abc", 3, out);
  eq("sha3-512-abc", out,
     "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
     "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", 64);
  ntx_sha3_512(m200, 200, out);
  eq("sha3-512-m1600", out,
     "b776dd7c778b56d5b1a507182a922040e988d0275f924eae590aa2c40c584df6"
     "947f69ed1f47961fb5b1d8d61ed62998d1e1425befa2ed449697ec459c3beefd", 64);

  ntx_shake128_oneshot("", 0, out, 32);
  eq("shake128-empty32", out,
     "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", 32);
  ntx_shake128_oneshot("abc", 3, out, 32);
  eq("shake128-abc32", out,
     "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8", 32);
  /* 400-B SHAKE128 squeeze crosses the 168-B rate boundary twice: pins the
   * streaming fix (a rate-limited oneshot would read stale lanes past 168).
   * Digest cross-verified against CPython hashlib and Go crypto/sha3. */
  {
    static uint8_t big128[1000], ref400[400];
    static const char *h400 =
      "e666e4224e1a10753e9267e04c93764c4380baad17313529724720d9fca679af"
      "826492f91bcec4a81f460b694e8ce8366952c07efc0d5f158bb4a62ab2adbe1e"
      "d2b97aa1aab06b5b59aedbd836addb8365473895ce720cae21a3298c3bdc9647"
      "afb0f0ceeb6e12b4e5f19daa3bb3af6f363c89abf3dc0f4064d47e9a58acbb39"
      "8bd959972b608cd0085c78023a144b6c742adf39a7067ff95521bffcffe12acf"
      "62a92e80eb5de7204c4ef09864c24a54ffa92efe00da634291d262cd9905bc95"
      "71a6e081b7367cad7e8443cf17bda7469e939e049564b9fe9c827eb1b892e478"
      "4a11bde0684ecbc7d93966385bb48721286177fb91dbaa2425944b77f945329a"
      "457d999945a54219f943746c9c01f0490fc1d1b393cc1385428cdfb93f5f716e"
      "c95473656b5618d720cc5fa8c2430f4ffe823893278fa2353cb220adca72d8ae"
      "5ea00647aa0a0a69ccba893ea5f55ba7fa140b62e9aad115829fac55f452b556"
      "5d94ae0292616876b9123001da0dec02b838e7cd0d267864dd018a494591cebc"
      "b0cae05d1a094ff60d2bd12e334a557e";
    for (size_t i = 0; i < sizeof big128; i++) big128[i] = (uint8_t)(i * 7u + 3u);
    assert(strlen(h400) / 2 == 400);
    hex_to_bytes(h400, ref400, 400);
    static uint8_t got400[400];
    ntx_shake128_oneshot(big128, sizeof big128, got400, 400);
    if (memcmp(got400, ref400, 400) != 0) { hexdump("g400", got400, 64); hexdump("e400", ref400, 64); }
    assert(memcmp(got400, ref400, 400) == 0);
    printf("PASS shake128-big400\n");
  }
  ntx_shake256_oneshot("", 0, out, 64);
  eq("shake256-empty64", out,
     "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
     "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be", 64);
  ntx_shake256_oneshot("abc", 3, out, 64);
  eq("shake256-abc64", out,
     "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
     "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4", 64);

  /* streaming == oneshot: 1000-B input absorbed in odd-sized chunks */
  static uint8_t big[1000], a[200], b[200];
  for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7u + 3u);
  static const size_t chunks[] = {0, 1, 7, 13, 71, 136, 137, 272, 333, 30};
  ntx_shake256_oneshot(big, sizeof big, a, 200);
  ntx_shake s;
  ntx_shake256_init(&s);
  size_t off = 0;
  for (size_t i = 0; i < sizeof chunks / sizeof chunks[0]; i++) {
    size_t t = chunks[i] < sizeof big - off ? chunks[i] : sizeof big - off;
    ntx_shake256_absorb(&s, big + off, t);
    off += t;
  }
  assert(off == sizeof big);
  ntx_shake256_final(&s);
  ntx_shake256_squeeze(&s, b, 200);
  if (memcmp(a, b, 200) != 0) { hexdump("stream", b, 200); hexdump("oneshot", a, 200); }
  assert(memcmp(a, b, 200) == 0);
  printf("PASS shake256-stream1000\n");

  /* multi-squeeze continuation: split squeezes == single big squeeze */
  ntx_shake256_init(&s);
  ntx_shake256_absorb(&s, big, sizeof big);
  ntx_shake256_final(&s);
  size_t p = 0;
  static const size_t sq[] = {1, 15, 67, 103, 14};
  for (size_t i = 0; i < sizeof sq / sizeof sq[0]; i++) {
    size_t t = sq[i] < sizeof b - p ? sq[i] : sizeof b - p;
    ntx_shake256_squeeze(&s, b + p, t);
    p += t;
  }
  assert(p == 200);
  assert(memcmp(a, b, 200) == 0);
  printf("PASS shake256-multisqueeze\n");

  /* misuse guards: absorb after final is a documented no-op */
  ntx_shake256_init(&s);
  ntx_shake256_absorb(&s, big, sizeof big);
  ntx_shake256_final(&s);
  ntx_shake256_absorb(&s, "junk-after-final-junk", 19); /* must be ignored */
  ntx_shake256_squeeze(&s, b, 200);
  assert(memcmp(a, b, 200) == 0);
  printf("PASS shake256-absorb-after-final-noop\n");

  /* double final trips the assert (SIGABRT in the child) */
  fflush(stdout);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    ntx_shake m;
    ntx_shake256_init(&m);
    ntx_shake256_absorb(&m, big, sizeof big);
    ntx_shake256_final(&m);
    ntx_shake256_final(&m); /* must abort */
    _exit(0);
  }
  int st = 0;
  assert(waitpid(pid, &st, 0) == pid);
  assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT);
  printf("PASS shake256-double-final-aborts\n");

  printf("all SHA3/SHAKE KATs passed\n");
  return 0;
}
