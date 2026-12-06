/* Task 10 Step 2: NSEC negative tests. Every rejection closes the connection
 * (never plaintext service — Review Focus 1) with a distinct diag reason the
 * session logs as `nsec reject <reason> from <addr>` (advisory action 6) and
 * bumps the live-detection counter.
 *
 * Cases: garbage magic (legacy MSE / junk), ver 0x0001, group != 0x11ED,
 * suite != 0x1302, truncated A, bad sig/confirm, ct bitflip == wrong-key
 * close (ML-KEM implicit rejection indistinguishability), record replay /
 * seq jump / ct bitflip (all one reason), record length violations.
 *
 * Ordering note: the initiator checks confirm_r BEFORE verifying sig_r, so a
 * tampered ct (which changes ts and therefore every derived key, exactly like
 * a ciphertext for the wrong key) always closes as "confirm_r" — a decap
 * failure is indistinguishable from a wrong-key / bad-confirm close.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>

#define NTX_WITH_SHA384 1 /* SHA-384 sections of ntx_hmac.c / ntx_hkdf.c (Task 8 macro contract) */

/* Full-session TU (same #include block as t_priv_bep27.c): the coalesced
 * post-handshake case has to run through the REAL session glue
 * (sp_nsec_finish / sp_nsec_pump / sp_bths_try), not just the module. */
#include "../src/core/ntx_session.c"
#include "../src/core/ntx_torrent_meta.c"
#include "../src/core/ntx_torrent_v2.c"
#include "../src/core/ntx_torrent_v2_layers.c"
#include "../src/core/ntx_merkle.c"
#include "../src/core/ntx_hash_msg.c"
#include "../src/core/ntx_session_trk.c"
#include "../src/core/ntx_session_peer.c"
#include "../src/core/ntx_pex_tx.c"
#include "../src/core/ntx_session_data.c"
#include "../src/core/ntx_torrent.c"
#include "../src/core/ntx_peer.c"
#include "../src/core/ntx_store.c"
#include "../src/net/ntx_netx.c"
#include "../src/net/ntx_sock.c"
#include "../src/net/ntx_addr.c"
#include "../src/net/ntx_proxy.c"
#include "../src/net/ntx_tunnel.c"
#include "../src/crypto/ntx_aes.c"
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_sha256.c"
#include "../src/proto/ntx_bencode.c"
#include "../src/crypto/ntx_sha1.c"
#include "../src/crypto/ntx_rng.c"
#include "../src/proto/ntx_nsec.c"
#include "../src/crypto/ntx_sha3.c"
#include "../src/crypto/ntx_mlkem.c"
#undef Q
#undef K
#undef MU1
#undef INV128_MONT
#define ZT ntx_mldsa_ZT
#include "../src/crypto/ntx_mldsa.c"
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
#include "../src/crypto/ntx_p384.c"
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
#include "../src/crypto/ntx_sha512.c"
#undef K
#include "../src/proto/ntx_ext.c"
#include "../src/proto/ntx_holepunch.c"
#include "../src/proto/ntx_pex.c"
#include "../src/proto/ntx_http.c"
#include "../src/proto/ntx_http_url.c"
#include "../src/proto/ntx_https.c"
#include "../src/proto/ntx_https_pin.c"
#include "../src/net/ntx_tls.c"
#include "../src/net/ntx_tls_rec.c"
#include "../src/net/ntx_tls13.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/crypto/ntx_x25519_fe.c"
#include "../src/crypto/ntx_x25519.c"
#include "../src/crypto/ntx_bignum.c"
#include "../src/crypto/ntx_p256.c"
#include "../src/crypto/ntx_rsa_pkcs1.c"
#include "../src/proto/ntx_tracker.c"
#include "../src/proto/ntx_magnet.c"
#include "../src/proto/ntx_dht_rt.c"
#include "../src/proto/ntx_dht_lookup.c"
#include "../src/proto/ntx_dht_tid.c"
#include "../src/proto/ntx_dht_token.c"
#include "../src/proto/ntx_dht_msg.c"
#include "../src/proto/ntx_dht.c"
#include "../src/ui/ntx_diag.c"

#include "../src/core/ntx_session_stats.c"
#include "../src/core/ntx_pieceblk.c"
#include "../src/core/ntx_session_webseed.c"
#include "../src/core/ntx_session_pex.c"
#include "../src/core/ntx_session_meta.c"
#include "../src/core/ntx_session_vlog.c"
#include "../src/core/ntx_session_pe.c"
#include "../src/core/ntx_session_bt_hs.c"
#include "../src/proto/ntx_btmsg.c"
#include "../src/proto/ntx_utmeta.c"

#include "../src/core/ntx_share.c"
#include "../src/core/ntx_share_meta.c"
#include "../src/core/ntx_share_out.c"
#include "../src/core/ntx_session_priv.c"
#include "../src/core/ntx_session_portmap.c"
#include "../src/proto/ntx_share_trackers.c"
#include "../src/proto/ntx_pcp.c"

/* Produced by Task B1 in ntx_session.c. Declared here because the prototype
 * belongs in ntx_session_internal.h, which Task 1 owns. */
int ntx_session_add_peer_src(struct ntx_session *s, int ti, const ntx_addr *a,
                             uint16_t port, uint8_t src);

static int fails_;
static int fail(const char *what, int line) {
    fprintf(stderr, "FAIL %s (line %d)\n", what, line);
    fails_++;
    return 1;
}
#define CHECK(cond, what)                                                                            \
    do {                                                                                             \
        if (!(cond)) return fail(what, __LINE__);                                                    \
    } while (0)

static void set_nb(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static const uint8_t IH[20] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
                               0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c};
static const uint8_t IH2[20] = {0xde, 0xad, 0xbe, 0xef, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
                                0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c};

/* fixed identities so A/B/C captured once can be replayed against fresh
 * module instances with identical derived keys */
static uint8_t NKEMD[64], NECD_I[64], NSIG_I[32], NN_I[32];
static uint8_t NKEMM_R[32], NECD_R[64], NSIG_R[32], NN_R[32];
static void mk_neg_seeds(void) {
    for (int i = 0; i < 64; i++) {
        NKEMD[i] = (uint8_t)(0x11 * 4 + i);
        NECD_I[i] = (uint8_t)(0x22 * 4 + i);
        NECD_R[i] = (uint8_t)(0x33 * 4 + i);
    }
    for (int i = 0; i < 32; i++) {
        NSIG_I[i] = (uint8_t)(0x44 * 4 + i);
        NN_I[i] = (uint8_t)(0x55 * 4 + i);
        NKEMM_R[i] = (uint8_t)(0x66 * 4 + i);
        NSIG_R[i] = (uint8_t)(0x77 * 4 + i);
        NN_R[i] = (uint8_t)(0x88 * 4 + i);
    }
}
static void seed_ini(ntx_nsec *n) {
    ntx_nsec_test_seeds(n, NKEMD, NULL, NECD_I, NSIG_I, NN_I);
}
static void seed_res(ntx_nsec *n) {
    ntx_nsec_test_seeds(n, NULL, NKEMM_R, NECD_R, NSIG_R, NN_R);
}

#define A_OFF_PUB (12 + 1568)
#define B_OFF_PUB 1568
#define B_OFF_CONF (1568 + 97 + 2592 + 32 + 4627)
#define C_OFF_CONF 4627

/* ---- honest pair over one socketpair (no relay): step both until done ---- */
typedef struct {
    int a[2];
    ntx_nsec ini, res;
} pair_ctx;

static int pair_estab(pair_ctx *p) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, p->a) != 0) return -1;
    set_nb(p->a[0]);
    set_nb(p->a[1]);
    if (ntx_nsec_init(&p->ini, NTX_NSEC_INITIATOR, p->a[0]) != 0) return -1;
    if (ntx_nsec_init(&p->res, NTX_NSEC_RESPONDER, p->a[1]) != 0) return -1;
    ntx_nsec_set_infohash(&p->ini, IH);
    ntx_nsec_set_infohash(&p->res, IH);
    for (int iter = 0; iter < 20000; iter++) {
        int a = ntx_nsec_step(&p->ini);
        int b = ntx_nsec_step(&p->res);
        if (a == NTX_NSEC_DONE && b == NTX_NSEC_DONE) return 0;
        if (a == NTX_NSEC_FAIL || b == NTX_NSEC_FAIL) return -1;
    }
    return -1;
}

static void pair_close(pair_ctx *p) {
    ntx_nsec_free(&p->ini);
    ntx_nsec_free(&p->res);
    close(p->a[0]);
    close(p->a[1]);
}

/* Feed crafted bytes to a fresh responder (initialised into *res — the struct
 * holds a heap scratch pointer, so it is never copied); return the terminal
 * step result. Caller frees with ntx_nsec_free(). */
static int responder_feed(uint8_t *buf, size_t n, int close_write, ntx_nsec *res) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return -99;
    set_nb(fd[0]);
    if (ntx_nsec_init(res, NTX_NSEC_RESPONDER, fd[0]) != 0) {
        close(fd[0]);
        close(fd[1]);
        return -99;
    }
    ntx_nsec_set_infohash(res, IH);
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd[1], buf + off, n - off, 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
    if (close_write) close(fd[1]);
    int r = NTX_NSEC_OK;
    for (int iter = 0; iter < 1000; iter++) {
        r = ntx_nsec_step(res);
        if (r != NTX_NSEC_OK) break;
    }
    close(fd[0]);
    if (!close_write) close(fd[1]);
    return r;
}

/* Capture an honest A (initiator side only, responder fake via socketpair). */
static int capture_a(uint8_t A[NTX_NSEC_A_LEN]) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return -1;
    set_nb(fd[0]);
    ntx_nsec ini;
    if (ntx_nsec_init(&ini, NTX_NSEC_INITIATOR, fd[0]) != 0) {
        close(fd[0]);
        close(fd[1]);
        return -1;
    }
    ntx_nsec_set_infohash(&ini, IH);
    seed_ini(&ini);
    size_t got = 0;
    for (int iter = 0; iter < 1000 && got < NTX_NSEC_A_LEN; iter++) {
        ntx_nsec_step(&ini);
        ssize_t k;
        while (got < NTX_NSEC_A_LEN && (k = recv(fd[1], A + got, NTX_NSEC_A_LEN - got, MSG_DONTWAIT)) > 0)
            got += (size_t)k;
    }
    close(fd[0]);
    close(fd[1]);
    ntx_nsec_free(&ini);
    return got == NTX_NSEC_A_LEN ? 0 : -1;
}

/* Feed A to a fresh responder, capture its B. Returns 0 on success. */
static int capture_b(const uint8_t A[NTX_NSEC_A_LEN], uint8_t B[NTX_NSEC_B_LEN], int alt_keys) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return -1;
    set_nb(fd[0]);
    ntx_nsec res;
    if (ntx_nsec_init(&res, NTX_NSEC_RESPONDER, fd[0]) != 0) {
        close(fd[0]);
        close(fd[1]);
        return -1;
    }
    ntx_nsec_set_infohash(&res, IH);
    if (!alt_keys) seed_res(&res);
    if (alt_keys) {
        static uint8_t alt_m[32], alt_ec[64], alt_sig[32], alt_n[32];
        for (int i = 0; i < 32; i++) alt_m[i] = (uint8_t)(0x5a ^ i);
        for (int i = 0; i < 64; i++) alt_ec[i] = (uint8_t)(0x33 + i);
        for (int i = 0; i < 32; i++) alt_sig[i] = (uint8_t)(0x77 ^ i);
        for (int i = 0; i < 32; i++) alt_n[i] = (uint8_t)(0x9c + i);
        ntx_nsec_test_seeds(&res, NULL, alt_m, alt_ec, alt_sig, alt_n);
    }
    size_t off = 0;
    while (off < NTX_NSEC_A_LEN) {
        ssize_t w = send(fd[1], A + off, NTX_NSEC_A_LEN - off, 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
    size_t got = 0;
    for (int iter = 0; iter < 1000 && got < NTX_NSEC_B_LEN; iter++) {
        if (ntx_nsec_step(&res) == NTX_NSEC_FAIL) break;
        ssize_t k;
        while (got < NTX_NSEC_B_LEN &&
               (k = recv(fd[1], B + got, NTX_NSEC_B_LEN - got, MSG_DONTWAIT)) > 0)
            got += (size_t)k;
    }
    close(fd[0]);
    close(fd[1]);
    ntx_nsec_free(&res);
    return got == NTX_NSEC_B_LEN ? 0 : -1;
}

/* Feed crafted B to a fresh initiator (fixed identity) that already emitted A,
 * initialising it into *ini (never copied — heap scratch pointer). Optionally
 * capture the emitted C (valid only when the handshake completes). Caller
 * frees with ntx_nsec_free() when it keeps the struct. */
static int initiator_feed_ex(const uint8_t B[NTX_NSEC_B_LEN], ntx_nsec *ini_keep,
                             uint8_t *C_out) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return -99;
    set_nb(fd[0]);
    ntx_nsec local;
    ntx_nsec *ini = ini_keep ? ini_keep : &local;
    if (ntx_nsec_init(ini, NTX_NSEC_INITIATOR, fd[0]) != 0) {
        close(fd[0]);
        close(fd[1]);
        return -99;
    }
    ntx_nsec_set_infohash(ini, IH);
    seed_ini(ini);
    (void)ntx_nsec_step(ini); /* build + emit A */
    size_t off = 0;
    while (off < NTX_NSEC_B_LEN) {
        ssize_t w = send(fd[1], B + off, NTX_NSEC_B_LEN - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    int r = NTX_NSEC_OK;
    for (int iter = 0; iter < 1000; iter++) {
        r = ntx_nsec_step(ini);
        if (r != NTX_NSEC_OK) break;
    }
    if (C_out) {
        uint8_t sink[NTX_NSEC_A_LEN + NTX_NSEC_C_LEN];
        size_t got = 0;
        ssize_t k;
        while (got < sizeof sink &&
               (k = recv(fd[1], sink + got, sizeof sink - got, MSG_DONTWAIT)) > 0)
            got += (size_t)k;
        if (got == sizeof sink)
            memcpy(C_out, sink + NTX_NSEC_A_LEN, NTX_NSEC_C_LEN);
        else
            r = -98;
    }
    close(fd[0]);
    if (!ini_keep) ntx_nsec_free(ini);
    close(fd[1]);
    return r;
}

static int initiator_feed(const uint8_t B[NTX_NSEC_B_LEN], ntx_nsec *ini_out) {
    return initiator_feed_ex(B, ini_out, NULL);
}

static const char *reason_or(const ntx_nsec *n, const char *dflt) {
    const char *r = ntx_nsec_reject_reason(n);
    return r && r[0] ? r : dflt;
}

/* Drive a fresh responder (initialised into *res): feed A, drain its B, feed
 * (possibly mutated) C. Caller frees with ntx_nsec_free(). */
static int feed_ac_ih(const uint8_t A[NTX_NSEC_A_LEN], const uint8_t C[NTX_NSEC_C_LEN],
                      ntx_nsec *res, int wrong_ih) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return -99;
    set_nb(fd[0]);
    if (ntx_nsec_init(res, NTX_NSEC_RESPONDER, fd[0]) != 0) {
        close(fd[0]);
        close(fd[1]);
        return -99;
    }
    ntx_nsec_set_infohash(res, wrong_ih ? IH2 : IH);
    seed_res(res);
    const uint8_t *msgs[2] = {A, C};
    const size_t lens[2] = {NTX_NSEC_A_LEN, NTX_NSEC_C_LEN};
    int mi = 0;
    size_t off = 0;
    int r = NTX_NSEC_OK;
    for (int iter = 0; iter < 4000 && mi < 2; iter++) {
        while (off < lens[mi]) {
            ssize_t w = send(fd[1], msgs[mi] + off, lens[mi] - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += (size_t)w;
        }
        r = ntx_nsec_step(res);
        if (r != NTX_NSEC_OK) break;
        uint8_t sink[NTX_NSEC_B_LEN];
        size_t got = 0;
        ssize_t k;
        while (got < NTX_NSEC_B_LEN &&
               (k = recv(fd[1], sink + got, NTX_NSEC_B_LEN - got, MSG_DONTWAIT)) > 0)
            got += (size_t)k;
        if (mi == 0 && got == NTX_NSEC_B_LEN) {
            mi = 1;
            off = 0;
        }
    }
    close(fd[0]);
    close(fd[1]);
    return r;
}

static int feed_ac(const uint8_t A[NTX_NSEC_A_LEN], const uint8_t C[NTX_NSEC_C_LEN],
                   ntx_nsec *res_out) {
    return feed_ac_ih(A, C, res_out, 0);
}

/* ---- session-level coalesced post-handshake case (Task 10 fix round 1) ----
 *
 * The hazard: a TCP-coalescing initiator delivers Msg C and its sealed BT
 * handshake in ONE recv. nsec_estab stashes the bytes read past C — those are
 * ENCRYPTED records, not plaintext. If sp_nsec_finish hands the stash to
 * peer_buf directly, sp_bths_try finds no magic in the ciphertext and drops
 * the peer with bths_bad_magic (review round 0, Important finding 1). This
 * test drives the REAL session glue: A and B are relayed normally; then C and
 * the sealed record are written to the session's socket in a SINGLE write;
 * the peer must reach PH_OK with the handshake consumed as plaintext (before
 * the fix the peer is dropped instead).
 */
static const char *COAL_MAGNET =
    "magnet:?xt=urn:btih:0123456789abcdeffedcba98765432100f1e2d3c&dn=coal"
    "&tr=udp://tracker.example.com:6969";

/* Move everything readable on `from` to `to` (both non-blocking). */
static ssize_t relay_nb(int from, int to, uint8_t *tmp, size_t cap) {
    ssize_t total = 0;
    for (;;) {
        ssize_t r = recv(from, tmp, cap, MSG_DONTWAIT);
        if (r <= 0) return total;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = send(to, tmp + off, (size_t)r - off, MSG_NOSIGNAL);
            if (w <= 0) return total;
            off += (size_t)w;
        }
        total += r;
    }
}

static int test_coalesce(void) {
    if (mkdir("test/.scratch", 0755) != 0 && errno != EEXIST) return fail("scratch", __LINE__);
    if (mkdir("test/.scratch/nsec_neg", 0755) != 0 && errno != EEXIST)
        return fail("scratch_dir", __LINE__);
    ntx_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.store_dir = "test/.scratch/nsec_neg";
    cfg.port_lo = 6881;
    cfg.port_hi = 6891;
    cfg.max_peers = 50;
    ntx_netx *n = ntx_netx_init(&cfg);
    if (!n) return fail("coal-netx", __LINE__);
    ntx_session *s = ntx_session_init(n, &cfg);
    if (!s) return fail("coal-session", __LINE__);
    if (ntx_session_add_magnet(s, COAL_MAGNET) != 0) return fail("coal-magnet", __LINE__);

    int sfd[2], ifd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sfd) < 0) return fail("coal-sfd", __LINE__);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ifd) < 0) return fail("coal-ifd", __LINE__);
    set_nb(sfd[0]);
    set_nb(sfd[1]);
    set_nb(ifd[0]);
    set_nb(ifd[1]);

    ntx_session_accept_cb(s, n, sfd[0], NULL);
    int pi = -1;
    for (int i = 0; i < NTX_SESSION_MAX_PEERS; i++)
        if (s->peers[i].fd == sfd[0]) pi = i;
    if (pi < 0) return fail("coal-slot", __LINE__);
    if (s->peer_phase[pi] != PH_NSEC) return fail("coal-phase", __LINE__);
    s->peer_tts[pi] = 0; /* what the BT-handshake hash match assigns */

    ntx_nsec ini;
    if (ntx_nsec_init(&ini, NTX_NSEC_INITIATOR, ifd[0]) != 0) return fail("coal-ini", __LINE__);
    seed_ini(&ini);
    ntx_nsec_set_infohash(&ini, IH);

    uint8_t tmp[NTX_NSEC_MAX_RECORD];
    void *ctx = (void *)(intptr_t)(pi + 1);

    /* A: initiator -> relay -> session; B: session -> relay -> initiator. */
    ntx_nsec_step(&ini); /* generates A and starts writing it */
    for (int it = 0; it < 64 && ntx_nsec_out_pending(&ini); it++) ntx_nsec_step(&ini);
    relay_nb(ifd[1], sfd[1], tmp, sizeof tmp);
    ntx_session_peer_on_rw(s, sfd[0], ctx);
    relay_nb(sfd[1], ifd[1], tmp, sizeof tmp);
    for (int it = 0; it < 400 && !ntx_nsec_done(&ini); it++) ntx_nsec_step(&ini);
    if (!ntx_nsec_done(&ini)) return fail("coal-ini-done", __LINE__);
    for (int it = 0; it < 64 && ntx_nsec_out_pending(&ini); it++) ntx_nsec_step(&ini);

    /* Collect C from the relay queue so the test controls delivery. */
    uint8_t coal[NTX_NSEC_C_LEN];
    ssize_t cn = 0;
    for (;;) {
        ssize_t r = recv(ifd[1], coal + cn, (size_t)NTX_NSEC_C_LEN - (size_t)cn, MSG_DONTWAIT);
        if (r <= 0) break;
        cn += r;
        if (cn == NTX_NSEC_C_LEN) break;
    }
    if (cn != NTX_NSEC_C_LEN) return fail("coal-C", __LINE__);

    /* Seal the BT handshake with the initiator's fresh send keys. */
    uint8_t hs68[68];
    memset(hs68, 0, sizeof hs68);
    hs68[0] = 19;
    memcpy(hs68 + 1, "BitTorrent protocol", 19);
    memcpy(hs68 + 28, IH, 20);
    memset(hs68 + 48, 0x77, 20);
    uint8_t rec[NTX_NSEC_MAX_RECORD];
    int rl = ntx_nsec_seal(&ini, hs68, 68, rec, sizeof rec);
    if (rl != 2 + 68 + 16) return fail("coal-seal", __LINE__);

    /* THE coalesced delivery: Msg C and the sealed record in ONE write. */
    uint8_t wire[NTX_NSEC_C_LEN + NTX_NSEC_MAX_RECORD];
    memcpy(wire, coal, (size_t)cn);
    memcpy(wire + cn, rec, (size_t)rl);
    size_t off = 0;
    while (off < (size_t)cn + (size_t)rl) {
        ssize_t w = send(sfd[1], wire + off, (size_t)cn + (size_t)rl - off, MSG_NOSIGNAL);
        if (w <= 0) return fail("coal-write", __LINE__);
        off += (size_t)w;
    }
    ntx_session_peer_on_rw(s, sfd[0], ctx);

    /* (a) handshake ESTAB, (b) the sealed handshake reached the BTHS layer as
     * PLAINTEXT and was consumed (PH_OK), (c) no ciphertext ever entered
     * peer_buf: a plaintext-dumped stash fails the magic scan and drops the
     * peer with bths_bad_magic (fd == -1) — which is exactly what a
     * pre-fix build does here. */
    if (s->peers[pi].fd == -1) return fail("coal-peer-dropped-bths_bad_magic", __LINE__);
    if (s->nsec[pi].state != NTX_NSEC_ST_ESTAB) return fail("coal-estab", __LINE__);
    if (s->peer_phase[pi] != PH_OK) return fail("coal-ph_ok", __LINE__);
    if (s->nsec[pi].recv_seq != 1) return fail("coal-recv-seq", __LINE__);
    relay_nb(sfd[1], ifd[1], tmp, sizeof tmp); /* drain our sealed handshake */
    ntx_nsec_free(&ini);
    ntx_session_free(s);
    ntx_netx_free(n);
    return 0;
}

int main(void) {
    uint8_t A[NTX_NSEC_A_LEN], B[NTX_NSEC_B_LEN];
    mk_neg_seeds();
    CHECK(test_coalesce() == 0, "coalesced-post-handshake");
    const char *reasons[16];
    const char *names[16];
    int nreasons = 0;
    uint64_t cnt0 = ntx_nsec_reject_count();

    CHECK(capture_a(A) == 0, "capture-A");
    CHECK(capture_b(A, B, 0) == 0, "capture-B");

    /* sanity: honest feed of A to responder reaches SEND_B (not terminal) */
    {
        ntx_nsec res;
        int fd[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, fd);
        set_nb(fd[0]);
        ntx_nsec_init(&res, NTX_NSEC_RESPONDER, fd[0]);
        ntx_nsec_set_infohash(&res, IH);
        send(fd[1], A, NTX_NSEC_A_LEN, MSG_NOSIGNAL);
        int r = ntx_nsec_step(&res);
        r = ntx_nsec_step(&res);
        CHECK(r == NTX_NSEC_OK, "honest-A-progress");
        ntx_nsec_free(&res);
        close(fd[0]);
        close(fd[1]);
    }

    /* ---- responder-input negatives ---- */
    struct {
        const char *name;
        int mutate; /* 0 magic, 1 ver, 2 group, 3 suite, 4 trunc */
        const char *want;
    } negs[] = {
        {"magic", 0, "magic"},
        {"version", 1, "version"},
        {"group", 2, "group"},
        {"suite", 3, "suite"},
        {"truncated", 4, "eof"},
    };
    for (size_t i = 0; i < sizeof negs / sizeof negs[0]; i++) {
        uint8_t buf[NTX_NSEC_A_LEN];
        memcpy(buf, A, sizeof buf);
        size_t n = NTX_NSEC_A_LEN;
        int closew = 0;
        switch (negs[i].mutate) {
        case 0: memset(buf, 0x77, 6); break;                            /* legacy-MSE-ish junk */
        case 1: buf[7] = 0x01; break;                                    /* ver 0x0001 */
        case 2: buf[8] = 0x11; buf[9] = 0xEB; break;                     /* 0x11EB */
        case 3: buf[11] = 0x01; break;                                   /* suite 0x1301 */
        case 4: n = NTX_NSEC_A_LEN - 1; closew = 1; break;               /* truncated A */
        }
        ntx_nsec res;
        int r = responder_feed(buf, n, closew, &res);
        CHECK(r == NTX_NSEC_FAIL, negs[i].name);
        CHECK(strcmp(reason_or(&res, "?"), negs[i].want) == 0, negs[i].name);
        reasons[nreasons] = negs[i].want;
        names[nreasons] = negs[i].name;
        nreasons++;
        ntx_nsec_free(&res);
    }

    /* ---- ek / pub_i negatives ---- */
    {
        uint8_t buf[NTX_NSEC_A_LEN];
        memcpy(buf, A, sizeof buf);
        memset(buf + 12, 0xFF, 1568); /* 12-bit coeffs 0xFFF > q: check_ek must fail */
        ntx_nsec res;
        int r = responder_feed(buf, NTX_NSEC_A_LEN, 0, &res);
        /* a bitflip in the ek either fails check_ek ("ek") or, if it decodes,
         * changes ss -> the handshake dies later; require the immediate close */
        CHECK(r == NTX_NSEC_FAIL, "ek-reject");
        CHECK(strcmp(reason_or(&res, "?"), "ek") == 0, "ek-reason");
        ntx_nsec_free(&res);

        memcpy(buf, A, sizeof buf);
        buf[A_OFF_PUB] = 0x05; /* bad uncompressed tag */
        r = responder_feed(buf, NTX_NSEC_A_LEN, 0, &res);
        CHECK(r == NTX_NSEC_FAIL, "pub-reject");
        CHECK(strcmp(reason_or(&res, "?"), "pub_i") == 0, "pub-reason");
        ntx_nsec_free(&res);
    }

    /* ---- initiator-input negatives (bad B) ---- */
    {
        uint8_t buf[NTX_NSEC_B_LEN];
        memcpy(buf, B, sizeof buf);
        buf[1568 + 97 + 2592 + 32] ^= 0x01; /* sig_r bit 0 */
        ntx_nsec ini;
        int r = initiator_feed(buf, &ini);
        CHECK(r == NTX_NSEC_FAIL, "sig-r-reject");
        ntx_nsec_free(&ini);

        memcpy(buf, B, sizeof buf);
        buf[B_OFF_CONF] ^= 0x01;
        r = initiator_feed(buf, &ini);
        CHECK(r == NTX_NSEC_FAIL, "confirm-r-reject");
        CHECK(strcmp(reason_or(&ini, "?"), "confirm_r") == 0, "confirm-r-reason");
        ntx_nsec_free(&ini);

        memcpy(buf, B, sizeof buf);
        buf[7] ^= 0x80; /* ct bitflip -> implicit rejection -> wrong keys */
        ntx_nsec ini_ct;
        r = initiator_feed(buf, &ini_ct);
        CHECK(r == NTX_NSEC_FAIL, "ct-bitflip-reject");

        /* wrong-key analogue: ct is a valid ML-KEM ciphertext for a FOREIGN ek
         * (the responder's ss cannot equal the initiator's decap output) — the
         * close must be identical to the tampered-ct close (implicit rejection
         * indistinguishability, Review Focus 3) */
        uint8_t B2[NTX_NSEC_B_LEN];
        memcpy(B2, B, sizeof B2);
        {
            uint8_t ek2[1568], dk2[3168], m2[32], ss2[32], d2[64];
            for (int i = 0; i < 64; i++) d2[i] = (uint8_t)(0x9e + i);
            for (int i = 0; i < 32; i++) m2[i] = (uint8_t)(0x2b ^ i);
            mlkem1024_keypair(ek2, dk2, d2);
            mlkem1024_encap(ek2, B2, ss2, m2); /* ct for the WRONG ek */
            ntx_wipe(dk2, sizeof dk2);
            ntx_wipe(ss2, sizeof ss2);
        }
        ntx_nsec ini_wk;
        int r2 = initiator_feed(B2, &ini_wk);
        CHECK(r2 == NTX_NSEC_FAIL, "wrong-key-reject");
        CHECK(strcmp(reason_or(&ini_ct, "?"), reason_or(&ini_wk, "?")) == 0,
              "ct-bitflip-same-as-wrong-key");
        CHECK(strcmp(reason_or(&ini_ct, "?"), "confirm_r") == 0, "ct-bitflip-reason");
        ntx_nsec_free(&ini_ct);
        ntx_nsec_free(&ini_wk);

        memcpy(buf, B, sizeof buf);
        buf[B_OFF_PUB] = 0x03; /* bad responder pub tag */
        r = initiator_feed(buf, &ini);
        CHECK(r == NTX_NSEC_FAIL, "pub-r-reject");
        CHECK(strcmp(reason_or(&ini, "?"), "pub_r") == 0, "pub-r-reason");
        ntx_nsec_free(&ini);

        reasons[nreasons] = "sig_r";
        names[nreasons] = "sig";
        nreasons++;
        reasons[nreasons] = "confirm_r";
        names[nreasons] = "confirm";
        nreasons++;
        reasons[nreasons] = "pub_r";
        names[nreasons] = "pub_r";
        nreasons++;
    }

    /* ---- responder-input negatives on C (bad sig_i / confirm_i / infohash) ---- */
    {
        uint8_t Cbuf[NTX_NSEC_C_LEN];
        /* honest C: same fixed initiator identity fed the honest B; capture its C */
        CHECK(initiator_feed_ex(B, NULL, Cbuf) == NTX_NSEC_DONE, "capture-C");

        uint8_t buf[NTX_NSEC_C_LEN];
        memcpy(buf, Cbuf, sizeof buf);
        buf[0] ^= 0x01; /* sig_i bit */
        ntx_nsec res2;
        int r = feed_ac(A, buf, &res2);
        CHECK(r == NTX_NSEC_FAIL, "sig-i-reject");
        CHECK(strcmp(reason_or(&res2, "?"), "sig_i") == 0, "sig-i-reason");
        ntx_nsec_free(&res2);

        memcpy(buf, Cbuf, sizeof buf);
        buf[C_OFF_CONF] ^= 0x01;
        r = feed_ac(A, buf, &res2);
        CHECK(r == NTX_NSEC_FAIL, "confirm-i-reject");
        CHECK(strcmp(reason_or(&res2, "?"), "confirm_i") == 0, "confirm-i-reason");
        ntx_nsec_free(&res2);

        /* infohash mismatch: valid handshake, responder with a different hash
         * closes AFTER the confirms (Review Focus: no oracle before completion) */
        r = feed_ac_ih(A, Cbuf, &res2, 1);
        CHECK(r == NTX_NSEC_FAIL, "infohash-reject");
        CHECK(strcmp(reason_or(&res2, "?"), "infohash") == 0, "infohash-reason");
        ntx_nsec_free(&res2);

        reasons[nreasons] = "sig_i";
        names[nreasons] = "sig_i";
        nreasons++;
        reasons[nreasons] = "confirm_i";
        names[nreasons] = "confirm_i";
        nreasons++;
        reasons[nreasons] = "infohash";
        names[nreasons] = "infohash";
        nreasons++;
    }

    /* ---- record layer: replay / seq jump / ct bitflip share one reason ---- */
    {
        pair_ctx p;
        CHECK(pair_estab(&p) == 0, "estab-records");
        uint8_t pl[13] = {0x00, 0x0d, 0x06, 0, 0, 0, 1, 0, 0, 0x20, 0, 0, 0x10};
        uint8_t r0[NTX_NSEC_MAX_RECORD], r1[NTX_NSEC_MAX_RECORD];
        int l0 = ntx_nsec_seal(&p.ini, pl, sizeof pl, r0, sizeof r0);
        int l1 = ntx_nsec_seal(&p.ini, pl, sizeof pl, r1, sizeof r1);
        CHECK(l0 == 31 && l1 == 31, "seal-two");
        uint8_t pt[64];
        size_t pln = 0;
        CHECK(ntx_nsec_open(&p.res, r0, (size_t)l0, pt, sizeof pt, &pln) == 0, "open-0");

        /* replay of r0 -> close */
        CHECK(ntx_nsec_open(&p.res, r0, (size_t)l0, pt, sizeof pt, &pln) == -1, "replay-fail");
        CHECK(ntx_nsec_failed(&p.res), "replay-closes");
        const char *rr = ntx_nsec_reject_reason(&p.res);
        CHECK(rr && strcmp(rr, "record_auth") == 0, "replay-reason");
        reasons[nreasons] = "record_auth";
        names[nreasons] = "record";
        nreasons++;
        pair_close(&p);

        /* seq jump: deliver r1 first */
        pair_ctx q;
        CHECK(pair_estab(&q) == 0, "estab-jump");
        l0 = ntx_nsec_seal(&q.ini, pl, sizeof pl, r0, sizeof r0);
        l1 = ntx_nsec_seal(&q.ini, pl, sizeof pl, r1, sizeof r1);
        (void)l0;
        CHECK(ntx_nsec_open(&q.res, r1, (size_t)l1, pt, sizeof pt, &pln) == -1, "jump-fail");
        CHECK(ntx_nsec_failed(&q.res), "jump-closes");
        CHECK(strcmp(reason_or(&q.res, "?"), "record_auth") == 0, "jump-reason");
        pair_close(&q);

        /* ct bitflip: same reason as replay/jump (indistinguishable) */
        pair_ctx s;
        CHECK(pair_estab(&s) == 0, "estab-bitflip");
        l0 = ntx_nsec_seal(&s.ini, pl, sizeof pl, r0, sizeof r0);
        r0[2 + 5] ^= 0x40;
        CHECK(ntx_nsec_open(&s.res, r0, (size_t)l0, pt, sizeof pt, &pln) == -1, "bitflip-fail");
        CHECK(strcmp(reason_or(&s.res, "?"), "record_auth") == 0, "bitflip-reason");
        pair_close(&s);
    }

    /* ---- record length violations: distinct reason, close ---- */
    {
        pair_ctx p;
        CHECK(pair_estab(&p) == 0, "estab-len");
        uint8_t junk[64];
        memset(junk, 0xA5, sizeof junk);
        size_t pln = 0;
        uint8_t pt[64];
        junk[0] = 0; junk[1] = 0; /* len = 0 */
        CHECK(ntx_nsec_open(&p.res, junk, 18, pt, sizeof pt, &pln) == -1, "len0-fail");
        CHECK(strcmp(reason_or(&p.res, "?"), "record_len") == 0, "len0-reason");
        pair_close(&p);

        pair_ctx q;
        CHECK(pair_estab(&q) == 0, "estab-len2");
        memset(junk, 0x5A, sizeof junk);
        junk[0] = 0x40; junk[1] = 0x01; /* len = 16385 > 16384 */
        CHECK(ntx_nsec_open(&q.res, junk, 64, pt, sizeof pt, &pln) == -1, "len-big-fail");
        CHECK(strcmp(reason_or(&q.res, "?"), "record_len") == 0, "len-big-reason");
        pair_close(&q);

        pair_ctx s;
        CHECK(pair_estab(&s) == 0, "estab-len3");
        memset(junk, 0x3C, sizeof junk);
        junk[0] = 0x00; junk[1] = 0x20; /* len 32 but reclen 20: framing mismatch */
        CHECK(ntx_nsec_open(&s.res, junk, 20, pt, sizeof pt, &pln) == -1, "len-mismatch-fail");
        CHECK(strcmp(reason_or(&s.res, "?"), "record_len") == 0, "len-mismatch-reason");
        pair_close(&s);
    }

    /* ---- distinct diag reasons across classes (advisory action 6) ---- */
    for (int i = 0; i < nreasons; i++)
        for (int j = i + 1; j < nreasons; j++)
            if (strcmp(reasons[i], reasons[j]) == 0) {
                fprintf(stderr, "reasons not distinct: %s vs %s = %s\n", names[i], names[j],
                        reasons[i]);
                return fail("distinct-reasons", __LINE__);
            }

    /* ---- detection counter bumped on every reject ---- */
    CHECK(ntx_nsec_reject_count() > cnt0, "reject-count");

    if (fails_) return 1;
    printf("t_nsec_neg: PASS\n");
    return 0;
}
