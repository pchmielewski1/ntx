/* CNSA-shaped x509 fuzzer — restores the coverage the TLS 1.2-era fuzz_x509.c
 * carried before Task 11 deleted it with the stack (controller ruling owed
 * since Task 11): the DER/SPKI walk in src/net/ntx_tls_rec.c (find_spki /
 * ntx_tls_spki_from_cert) survived and is load-bearing for every handshake's
 * pin + certverify path. Drives the walk, the id-ml-dsa-87 SPKI gate
 * (mldsa87_spki_pk in ntx_tls13.c) and ML-DSA verify on whatever survives it.
 * Corpus seeds (run_fuzz.sh): spki.der, a valid ML-DSA-87 cert, and the two
 * real leaf certs under test/vectors/tls_spki/. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define NTX_WITH_SHA384 1 /* SHA-384 sections of ntx_hmac.c / ntx_hkdf.c and the
                           * CNSA section of ntx_tls13.c (Task 8 macro contract) */

#include "../../src/ui/ntx_diag.c"
#include "../../src/crypto/ntx_sha1.c"
#include "../../src/crypto/ntx_aes.c"
#include "../../src/crypto/ntx_hmac.c"
#include "../../src/crypto/ntx_hkdf.c"
#include "../../src/crypto/ntx_rng.c"
#include "../../src/crypto/ntx_bignum.c"
#include "../../src/net/ntx_tls_rec.c"
#include "../support/pqc_link.inc"
#define K sha256_K
#include "../../src/crypto/ntx_sha256.c"
#undef K
#include "../../src/net/ntx_tls13.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len) {
    const uint8_t *spki = NULL;
    size_t spki_len = 0;
    uint8_t dig[48];

    (void)ntx_tls_spki_sha384(data, len, dig);
    (void)ntx_tls13_cnsa_spki_sha384(data, len, dig);
    if (ntx_tls_spki_from_cert(data, len, &spki, &spki_len) == 0) {
        const uint8_t *pk = NULL;
        if (mldsa87_spki_pk(spki, spki_len, &pk) == 0) {
            /* pk points into data with exactly NTX_MLDSA87_PK bytes behind it
             * (the gate enforces the BIT STRING length before handing it out).
             * A fixed-pattern sig keeps the verify path reachable without
             * pretending to be a signature. */
            uint8_t sig[NTX_MLDSA87_SIG];
            memset(sig, 0xa5, sizeof sig);
            (void)mldsa87_verify(pk, (const uint8_t *)"fuzz", 4, sig);
        }
    }
    return 0;
}
