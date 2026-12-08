/* NSEC handshake + record-layer fuzzer (Task 12 slice 3): drives the raw-byte
 * paths of src/proto/ntx_nsec.c — the responder AWAIT_A leg, the initiator
 * AWAIT_B leg, and the ESTAB AEAD open/seal path. All randomness is pinned
 * through ntx_nsec_test_seeds / ntx_nsec_test_establish (deterministic, no
 * CSPRNG draws), so the only entropy is the fuzz input itself. Corpus seeds
 * (run_fuzz.sh): NTXSEC header skeletons plus ML-DSA pk material from the
 * Task 10 identity fixtures, which is the bulk of real A/B traffic. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NTX_WITH_SHA384 1 /* SHA-384 sections of ntx_hmac.c / ntx_hkdf.c (Task 8 macro contract) */

/* the in-tree units use colliding file-scope names (Q, K, N, ZT, P, ...);
 * isolate each include with #undef / #define renames (t_nsec_kat.c block). */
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
#include "../../src/crypto/ntx_bignum.c"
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
#define K sha256_K
#include "../../src/crypto/ntx_sha256.c"
#undef K
#include "../../src/crypto/ntx_sha1.c"
#include "../../src/crypto/ntx_aes.c"
#include "../../src/crypto/ntx_hmac.c"
#include "../../src/crypto/ntx_hkdf.c"
#include "../../src/crypto/ntx_rng.c"
#include "../../src/proto/ntx_nsec.c"

/* link support: netx I/O stubs (the harness passes netx = NULL and uses raw
 * socketpair fds, same as t_nsec_kat.c / t_nsec_neg.c) */
#include "../../src/net/ntx_netx.h"
ssize_t ntx_netx_read(ntx_netx *n, int fd, uint8_t *buf, size_t cap) {
    (void)n;
    return recv(fd, buf, cap, 0);
}
ssize_t ntx_netx_write(ntx_netx *n, int fd, const uint8_t *buf, size_t len) {
    (void)n;
    return send(fd, buf, len, 0);
}

static const uint8_t IH[20] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
                               0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c};
static uint8_t NKEMD[64], NECD[64], NSIG[32], NN[32], NKEMM[32];
static int seeds_ready;

static void fill_seeds(void) {
    if (seeds_ready) return;
    for (int i = 0; i < 64; i++) {
        NKEMD[i] = (uint8_t)(0x11 * 4 + i);
        NECD[i] = (uint8_t)(0x22 * 4 + i);
    }
    for (int i = 0; i < 32; i++) {
        NSIG[i] = (uint8_t)(0x44 * 4 + i);
        NN[i] = (uint8_t)(0x55 * 4 + i);
        NKEMM[i] = (uint8_t)(0x66 * 4 + i);
    }
    seeds_ready = 1;
}

/* push the fuzz bytes as the peer stream, then half-close so every step sees
 * EOF instead of blocking (max_len keeps the write inside the socket buffer) */
static void feed(int peer, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(peer, data + off, len - off, 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
    shutdown(peer, SHUT_WR);
}

static void drive(ntx_nsec *n) {
    for (int i = 0; i < 16; i++) {
        if (ntx_nsec_step(n) != NTX_NSEC_OK) break;
    }
}

static void open_record(ntx_nsec *n, const uint8_t *data, size_t len) {
    static uint8_t pt[NTX_NSEC_MAX_RECORD];
    size_t ptl = 0;
    (void)ntx_nsec_open(n, data, len < sizeof pt ? len : sizeof pt, pt, sizeof pt, &ptl);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len) {
    int fd[2];
    fill_seeds();

    /* 1) responder: the fuzz bytes are the peer's Msg A (and whatever follows) */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0) {
        ntx_nsec res;
        if (ntx_nsec_init(&res, NTX_NSEC_RESPONDER, fd[0]) == 0) {
            ntx_nsec_set_infohash(&res, IH);
            ntx_nsec_test_seeds(&res, NKEMD, NKEMM, NECD, NSIG, NN);
            feed(fd[1], data, len);
            drive(&res);
            open_record(&res, data, len);
            ntx_nsec_free(&res);
        }
        close(fd[0]);
        close(fd[1]);
    }

    /* 2) initiator: emits its own A from the pinned seeds, then the fuzz
     * bytes arrive as Msg B (+ trailing bytes for the stash path) */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0) {
        ntx_nsec ini;
        if (ntx_nsec_init(&ini, NTX_NSEC_INITIATOR, fd[0]) == 0) {
            ntx_nsec_set_infohash(&ini, IH);
            ntx_nsec_test_seeds(&ini, NKEMD, NKEMM, NECD, NSIG, NN);
            (void)ntx_nsec_step(&ini); /* build + emit A into the socket buffer */
            feed(fd[1], data, len);
            drive(&ini);
            open_record(&ini, data, len);
            ntx_nsec_free(&ini);
        }
        close(fd[0]);
        close(fd[1]);
    }

    /* 3) ESTAB record path without the state machine: fixed keys, fuzz record */
    {
        ntx_nsec est;
        if (ntx_nsec_init(&est, NTX_NSEC_RESPONDER, -1) == 0) {
            uint8_t keys[88];
            static uint8_t out[NTX_NSEC_MAX_RECORD];
            for (int i = 0; i < 88; i++) keys[i] = (uint8_t)(i * 7 + 1);
            ntx_nsec_test_establish(&est, keys);
            open_record(&est, data, len);
            (void)ntx_nsec_seal(&est, data, len < NTX_NSEC_MAX_PLAIN ? len : NTX_NSEC_MAX_PLAIN,
                                out, sizeof out);
            ntx_nsec_free(&est);
        }
    }
    return 0;
}
