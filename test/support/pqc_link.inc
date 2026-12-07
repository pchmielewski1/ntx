/* pqc_link.inc — the PQC / SHA-384 link stack for unity tests that link the
 * CNSA TLS 1.3 client (src/net/ntx_tls13.c driver, Task 11).
 *
 * The caller must:
 *   - #define NTX_WITH_SHA384 1 at the top of the TU, BEFORE including
 *     ntx_hmac.c / ntx_hkdf.c (Task 8 macro contract);
 *   - already include ntx_sha256.c, ntx_sha1.c, ntx_aes.c, ntx_hmac.c,
 *     ntx_rng.c, ntx_bignum.c, ntx_diag.c, ntx_tls_rec.c (none of these
 *     files may be included by this snippet, to avoid duplicate
 *     definitions);
 *   - not include ntx_sha3.c / ntx_mlkem.c / ntx_mldsa.c / ntx_p384.c /
 *     ntx_sha512.c itself.
 *
 * Same #undef / #define rename dance the session unity tests use inline
 * (file-scope name collisions across the in-tree crypto units). */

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
#define P ntx_p384_P
#define CURVE_B ntx_p384_CURVE_B
#define GX ntx_p384_GX
#define GY ntx_p384_GY
#define N ntx_p384_N
#define ONE ntx_p384_ONE
#define fe_add ntx_p384_fe_add
#define fe_inv ntx_p384_fe_inv
#define fe_mul ntx_p384_fe_mul
#define fe_sqr ntx_p384_fe_sqr
#define fe_sub ntx_p384_fe_sub
#include "../../src/crypto/ntx_p384.c"
#undef P
#undef CURVE_B
#undef GX
#undef GY
#undef N
#undef ONE
#undef fe_add
#undef fe_inv
#undef fe_mul
#undef fe_sqr
#undef fe_sub
#define K sha512_K
#include "../../src/crypto/ntx_sha512.c"
#undef K
