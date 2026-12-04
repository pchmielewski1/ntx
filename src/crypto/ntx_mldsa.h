#ifndef NTX_MLDSA_H
#define NTX_MLDSA_H
#include <stddef.h>
#include <stdint.h>

/* ML-DSA-87 (FIPS 204), pure variant (empty context: mu = H(tr || msg)).
 * Sizes per FIPS 204 Table 2. NOTE: the task brief listed PK as 4627 —
 * that is the SIG size; the correct ML-DSA-87 pk size is 2592. */
#define NTX_MLDSA87_PK  2592
#define NTX_MLDSA87_SK  4896
#define NTX_MLDSA87_SIG 4627

void mldsa87_keypair(uint8_t pk[NTX_MLDSA87_PK], uint8_t sk[NTX_MLDSA87_SK],
                     const uint8_t seed[32]);
/* rnd == NULL -> deterministic (rnd = 0^32); rnd 32 B -> hedged. */
void mldsa87_sign(const uint8_t sk[NTX_MLDSA87_SK], uint8_t sig[NTX_MLDSA87_SIG],
                  const uint8_t *msg, size_t mlen, const uint8_t *rnd);
/* 1 valid, 0 invalid. */
int mldsa87_verify(const uint8_t pk[NTX_MLDSA87_PK], const uint8_t *msg,
                   size_t mlen, const uint8_t sig[NTX_MLDSA87_SIG]);

#endif
