/*
 * Generator for the Task 9 CNSA TLS handshake identity fixtures
 * (test/fixtures/pqc/tls/). Run once; outputs are committed.
 *
 *   cc -O2 -std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L \
 *      -o /tmp/gen_pqc_tls_fixtures test/support/gen_pqc_tls_fixtures.c -lm \
 *   && /tmp/gen_pqc_tls_fixtures test/fixtures/pqc/tls
 *
 * Emits:
 *   mldsa87_seed.bin  32 B  ML-DSA-87 keygen seed (0xC0+i, same seed the
 *                          Task 8 certverify fixture uses)
 *   mldsa87_pk.bin  2592 B  ML-DSA-87 public key = mldsa87_keypair(seed)
 *   spki.der          ~2.6 KB  SubjectPublicKeyInfo DER (id-ml-dsa-87
 *                          AlgorithmIdentifier 2.16.840.1.101.3.4.3.19 +
 *                          BIT STRING pk) as the handshake cert carries it
 *   spki_sha384.hex   96 chars  SHA-384(spki.der) pin (CNSA digest)
 *
 * Deterministic: rerunning reproduces byte-identical files.
 */
#include <stdio.h>
#include <string.h>

#include "../../src/crypto/ntx_sha3.c"
#include "../../src/crypto/ntx_mlkem.c"
#undef Q
#undef K
#undef MU1
#undef INV128_MONT
#define ZT ntx_mldsa_ZT
#include "../../src/crypto/ntx_mldsa.c"
#undef ZT
#undef Q
#undef N
#undef NK
#undef NL
#undef ETA
#undef TAU
#undef BETA
#undef GAMMA1
#undef GAMMA2
#undef TWOG2
#undef OMEGA
#undef D13
#undef CL
#undef INV256
#undef ZETA
#include "../../src/crypto/ntx_sha512.c"

static const uint8_t ALGID_MLDSA87[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                                          0x03, 0x04, 0x03, 0x13};

/* SPKI DER exactly as the handshake Certificate leaf embeds it (same shape as
 * test/t_tls13_cnsa.c build_cert and ntx_tls_rec.c's find_spki walk). */
static size_t build_spki(uint8_t *out, size_t cap, const uint8_t *pk, size_t pk_len) {
    size_t o = 0;
    memcpy(out + o, ALGID_MLDSA87, sizeof ALGID_MLDSA87);
    o += sizeof ALGID_MLDSA87;
    size_t bs = 1 + pk_len;
    out[o++] = 0x03;
    out[o++] = 0x82;
    out[o++] = (uint8_t)(bs >> 8);
    out[o++] = (uint8_t)bs;
    out[o++] = 0x00;
    memcpy(out + o, pk, pk_len);
    o += pk_len;
    if (4 + o > cap) return 0;
    uint8_t tmp[3200];
    memcpy(tmp, out, o);
    out[0] = 0x30;
    out[1] = 0x82;
    out[2] = (uint8_t)(o >> 8);
    out[3] = (uint8_t)o;
    memcpy(out + 4, tmp, o);
    return 4 + o;
}

static int write_bin(const char *path, const uint8_t *b, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(b, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "test/fixtures/pqc/tls";
    char path[512];

    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0xC0 + i);
    uint8_t pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK];
    mldsa87_keypair(pk, sk, seed);
    (void)sk;

    static uint8_t spki[3200];
    size_t spki_len = build_spki(spki, sizeof spki, pk, NTX_MLDSA87_PK);
    if (!spki_len) return 1;
    uint8_t pin[48];
    ntx_sha384_oneshot(spki, spki_len, pin);

    snprintf(path, sizeof path, "%s/mldsa87_seed.bin", dir);
    if (write_bin(path, seed, sizeof seed)) return 1;
    snprintf(path, sizeof path, "%s/mldsa87_pk.bin", dir);
    if (write_bin(path, pk, sizeof pk)) return 1;
    snprintf(path, sizeof path, "%s/spki.der", dir);
    if (write_bin(path, spki, spki_len)) return 1;

    char hex[97];
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 48; i++) {
        hex[2 * i] = hx[pin[i] >> 4];
        hex[2 * i + 1] = hx[pin[i] & 0xF];
    }
    hex[96] = '\n';
    snprintf(path, sizeof path, "%s/spki_sha384.hex", dir);
    if (write_bin(path, (const uint8_t *)hex, 97)) return 1;

    printf("wrote 4 fixtures to %s (spki %zu B, pin ", dir, spki_len);
    fwrite(hex, 1, 96, stdout);
    printf(")\n");
    return 0;
}
