#ifndef PQC_TLS_SERVER_H
#define PQC_TLS_SERVER_H

/*
 * In-process CNSA 2.0 TLS 1.3 test server (Task 9, test-only — NEVER under
 * src/). Drives the server side of the handshake over a caller-provided fd
 * (a socketpair in the tests) using the SAME shared building blocks as the
 * real ntx client in src/net/ntx_tls13.c: the single SHA-384 key schedule
 * (hs_secrets384 / app_secrets384 / finished_data384 / derive_secret384),
 * the AES-256-GCM record layer (ntx_tls13_cnsa_dir + seal/open) and
 * mldsa87_sign for CertificateVerify. One implementation, no copies.
 *
 * The consumer TU must define NTX_WITH_SHA384 and include the crypto /
 * ntx_tls13.c implementations before including pqc_tls_server.c (unity-test
 * style, like test/t_tls13_cnsa.c).
 *
 * Server policy (CNSA profile §5): the ClientHello must carry exactly the
 * suite [0x1302], groups subset {0x0202, 0x11ED}, sigalgs including 0x0906,
 * supported_versions {0x0304} and no early_data; any violation answers
 * alert illegal_parameter(47) and stops (PQC_TLS_SRV_ALERT47).
 */

#include <stddef.h>
#include <stdint.h>

#include "../../src/crypto/ntx_sha512.h"
#include "../../src/net/ntx_tls13.h"

#define PQC_TLS_SRV_OK 0
#define PQC_TLS_SRV_ALERT47 1    /* CH rejected per profile: alert 47 sent */
#define PQC_TLS_SRV_IO (-1)      /* transport failure / EOF */
#define PQC_TLS_SRV_BAD_STATE (-2)
#define PQC_TLS_SRV_FINISHED_FAIL (-3) /* client Finished missing/bad */

/* Negative / policy modes (task-9 brief Step 2, parameterized). */
enum {
    PQC_TLS_MODE_NORMAL = 0,
    PQC_TLS_MODE_TLS12,      /* SH without supported_versions -> client sees TLS <= 1.2 */
    PQC_TLS_MODE_BAD_FINISHED,/* server Finished verify_data tampered */
    PQC_TLS_MODE_BAD_CV,     /* CertificateVerify signature tampered */
    PQC_TLS_MODE_WRONG_GROUP,/* SH key_share labelled forced_group (e.g. 0x11EB) */
    PQC_TLS_MODE_MLEK_BAD    /* ML-KEM ct produced for the WRONG ek (implicit rejection) */
};

typedef struct {
    uint16_t group;             /* policy: NTX_TLS13_GROUP_MLKEM1024 or _SECP384R1_MLKEM1024 */
    int mode;                   /* PQC_TLS_MODE_* */
    const uint8_t *pk;          /* ML-DSA-87 pk (2592 B), must match cert SPKI */
    const uint8_t *sk;          /* ML-DSA-87 sk (4896 B) */
    const uint8_t *cert_der;    /* leaf DER carrying the SPKI for pk */
    size_t cert_len;
    uint16_t forced_group;      /* advertised group in MODE_WRONG_GROUP */
} pqc_tls_srv_cfg;

typedef struct {
    int fd;
    pqc_tls_srv_cfg cfg;
    int state;                  /* 0 = init, 1 = flight sent, 2 = app keys */
    uint16_t group;             /* negotiated group */
    uint8_t sid[32];            /* echoed legacy_session_id */
    uint8_t client_ek[97 + NTX_MLKEM1024_EK]; /* share for the chosen group */
    int have_plain, have_hyb;
    ntx_sha512_ctx tx;          /* transcript Hash(ClientHello..) */
    uint8_t ss[NTX_TLS13_CNSA_SS_HYBRID];
    size_t ss_len;
    uint8_t hs_secret[48], c_hs[48], s_hs[48];
    ntx_tls13_cnsa_dir w;       /* server write: s_hs during handshake, s_ap after */
    ntx_tls13_cnsa_dir r;       /* server read:   c_hs during handshake, c_ap after */
} pqc_tls_srv;

/* Read + enforce the CH, compute the server share, send ServerHello .. Finished
 * (all encrypted under s_hs). Returns PQC_TLS_SRV_OK / _ALERT47 / _IO. */
int pqc_tls_srv_accept(pqc_tls_srv *s, int fd, const pqc_tls_srv_cfg *cfg);

/* Read + verify the client Finished, derive and install the app secrets.
 * Returns PQC_TLS_SRV_OK / _FINISHED_FAIL / _IO / _BAD_STATE. */
int pqc_tls_srv_expect_finished(pqc_tls_srv *s);

/* Application data under the app traffic keys (inner type 23). */
int pqc_tls_srv_send(pqc_tls_srv *s, const uint8_t *data, size_t n);
int pqc_tls_srv_recv(pqc_tls_srv *s, uint8_t *out, size_t cap, size_t *out_len);

void pqc_tls_srv_close(pqc_tls_srv *s);

#endif /* PQC_TLS_SERVER_H */
