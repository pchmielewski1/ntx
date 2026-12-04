#ifndef NTX_MLKEM_H
#define NTX_MLKEM_H
#include <stdint.h>
#include <stddef.h>

/* ML-KEM-1024 (FIPS 203), k=4. No internal RNG: seeds are explicit. */
#define NTX_MLKEM1024_EK 1568
#define NTX_MLKEM1024_DK 3168
#define NTX_MLKEM1024_CT 1568
#define NTX_MLKEM1024_SS 32

void mlkem1024_keypair(uint8_t ek[1568], uint8_t dk[3168], const uint8_t d[64]);
void mlkem1024_encap(const uint8_t ek[1568], uint8_t ct[1568], uint8_t ss[32], const uint8_t m[32]);
void mlkem1024_decap(const uint8_t dk[3168], const uint8_t ct[1568], uint8_t ss[32]); /* always writes 32 B; never error return */
int  mlkem1024_check_ek(const uint8_t ek[1568]); /* FIPS 203 §7.2 modulus check: 1 ok, 0 invalid */

#endif
