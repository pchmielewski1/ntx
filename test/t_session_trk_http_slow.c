#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#define NTX_WITH_SHA384 1 /* SHA-384 sections: Task 8 macro contract */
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
#include "../src/proto/ntx_pex.c"
#include "../src/proto/ntx_http.c"
#include "../src/proto/ntx_http_url.c"
#include "../src/proto/ntx_https.c"
#include "../src/proto/ntx_https_pin.c"
#include "../src/net/ntx_tls_rec.c"
#include "../src/net/ntx_tls13.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/crypto/ntx_bignum.c"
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

#include <netinet/in.h>

#include "tscale.h" /* the harness only runs natively; see main() */

/* Task 11: the forked python TLS tracker spoke classic TLS 1.3 with an EC-P-256
 * certificate — dead with the classical profile. The in-process CNSA harness
 * (ML-DSA-87 / ML-KEM-1024, same wire as the client) replaces it. */
#include "support/pqc_tls_server.c"
#include "support/pqc_http_trk.h"

/* V01 (docs/superpowers review §9.2): NTX_TRK_HTTP_BUDGET_MS was validated only against
 * a DEAD loopback listener (t_session_trk_http_stall.c — 30.7 s to 964 ms). Nobody ever
 * measured a HEALTHY announce. Measured with the shipped HTTPS stack against the pinned
 * share pool, one whole successful announce (DoH + connect + TLS 1.3 + request + reply)
 * costs up to 1303 ms, and 981 ms of that is the wait for the reply AFTER the request is
 * already on the wire (docs/network.md). At the 900 ms the budget had, that announce — a
 * SUCCESSFUL one — was killed, struck, and after NTX_TRK_MAX_FAIL the tracker was
 * dropped, so `--share` could never reach READY.
 *
 * This is the missing half of the gate: a pinned loopback HTTPS tracker that does the
 * TLS handshake, answers the announce, and sleeps in each phase
 * (test/interop/share/tracker_https_slow.py). Three cases:
 *
 *   A  a fixed 1500 ms announce — the measured healthy worst case — must SUCCEED.
 *      RED against the old 900 ms budget, GREEN now.
 *   B  65 % of the budget must SUCCEED: the bound may not sit under its own budget.
 *   C  the budget plus 800 ms must FAIL, and stop AT the bound rather than at the
 *      tracker's own reply: the bound is real, not deleted.
 *
 * Where the sleeps go matters. The tight leg (NTX_TRK_HTTP_PRE_REPLY_MS) is armed only
 * until the request is written, so the accept/handshake sleeps ride it and stay small;
 * the request/response sleeps ride the whole NTX_TRK_HTTP_BUDGET_MS. The dead-host trap
 * of t_session_trk_http_stall.c never gets past the pre-reply leg, so it keeps its
 * 900 ms bound: a live tracker gets the whole budget, a silent one still costs the
 * tight leg.
 *
 * Non-vacuity: A and B assert the compact peer from the reply really reached the session
 * and that the wall time really is the sleep time; C asserts both the failure and that
 * the fetch stopped inside budget + slack. A tracker that stopped being slow trips the
 * floor in A.
 */

#define TRK_IP "127.0.0.2"   /* not 127.0.0.1: the built-in dev pin owns that host */
#define HEALTHY_MS 1500      /* case A: the measured worst successful announce */
#define BUDGET_FRACTION 65   /* case B: percent of NTX_TRK_HTTP_BUDGET_MS */
#define OVER_MS 800          /* case C: how far past the bound to sleep */
#define PRE_SLEEP 100        /* accept + handshake sleeps; both ride the tight leg */

static int fail(const char *m) {
    printf("FAIL %s\n", m);
    return 1;
}

static void on_alarm(int sig) {
    (void)sig;
    printf("FAIL slow_announce_timeout\n");
    _exit(1);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ---- the in-process slow tracker --------------------------------------------- */

typedef pqc_http_trk slow_trk;

static void trk_kill(slow_trk *t) {
    pqc_http_trk_stop(t);
}

static int trk_start(slow_trk *t, int accept_ms, int handshake_ms, int request_ms,
                     int response_ms) {
    int rc = pqc_http_trk_start(t, TRK_IP);
    if (rc != 0) { pqc_http_trk_stop(t); return -2; }
    t->accept_ms = accept_ms;
    t->handshake_ms = handshake_ms;
    t->request_ms = request_ms;
    t->response_ms = response_ms;
    return 0;
}

/* ---- the session --------------------------------------------------------------- */

static ntx_netx *g_n;
static ntx_session *g_s;

static void session_new(void) {
    static ntx_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.max_peers = 8;
    cfg.allow_local_peers = 1; /* the reply's peer is 127.0.0.1: the dial must not be refused */
    g_n = ntx_netx_init(&cfg);
    g_s = ntx_session_init(g_n, &cfg);
    uint8_t ih[20] = {7};
    g_s->n_tts = 1;
    ntx_torrent_init_meta(&g_s->tts[0], ih);
    g_s->tts[0].state = NTX_TTS_META;
    g_s->trk_fd = ntx_sock_udp4();
    ntx_sock_bind0(g_s->trk_fd);
}

static void session_free(void) {
    ntx_session_free(g_s);
    ntx_netx_free(g_n);
    g_s = NULL;
    g_n = NULL;
}

/* The compact peer the tracker hands back: proof that the reply was fetched AND parsed. */
static int peer_seen(const slow_trk *t) {
    ntx_addr want;
    ntx_addr_set_v4(&want, htonl(0x7f000001u)); /* the tracker answers with 127.0.0.1, network order */
    for (int pi = 0; pi < NTX_SESSION_MAX_PEERS; pi++)
        if (g_s->peers[pi].fd != -1 && g_s->peers[pi].port == t->peer_port &&
            ntx_addr_eq(&g_s->peers[pi].addr, &want))
            return 1;
    return 0;
}

/* One production loop iteration's worth of HTTPS announces, timed. */
static uint64_t pump_one(slow_trk *t) {
    snprintf(g_s->trk_urls[0][0], sizeof g_s->trk_urls[0][0], "https://%s:%u/announce", TRK_IP,
             (unsigned)t->port);
    g_s->trk_n[0] = 1;
    g_s->trk_fail[0][0] = 0;
    g_s->trk_started_ok[0] = 0;
    g_s->trk_http_pending[0][0] = 1;
    g_s->trk_http_due[0][0] = 0;
    g_s->trk_http_event[0] = NTX_TRACKER_EVENT_STARTED;
    uint64_t t0 = now_ms();
    ntx_session_trk_pump_http(g_s, 1);
    return now_ms() - t0;
}

static int case_healthy(int total, int fraction, const char *tag) {
    slow_trk t;
    memset(&t, 0, sizeof t);
    t.listener = -1;
    t.peer_sink = -1;
    int half = total / 2;
    int rc = trk_start(&t, PRE_SLEEP, PRE_SLEEP, half, total - half - PRE_SLEEP);
    if (rc != 0) { trk_kill(&t); return rc; }
    session_new();
    uint64_t ms = pump_one(&t);
    int ok = g_s->trk_fail[0][0] == 0 && g_s->trk_started_ok[0] == 1 && peer_seen(&t);
    printf("%s: %d ms of sleeps (%d%% of the %u ms budget) -> %llu ms, fail=%u started_ok=%u "
           "peer=%d -> %s\n",
           tag, total, fraction, (unsigned)NTX_TRK_HTTP_BUDGET_MS, (unsigned long long)ms,
           (unsigned)g_s->trk_fail[0][0], (unsigned)g_s->trk_started_ok[0], peer_seen(&t),
           ok ? "accepted" : "KILLED");
    session_free();
    trk_kill(&t);
    if (!ok) return fail("slow_healthy_announce_killed");
    if (ms < (uint64_t)total / 2) { /* the sleeps must really have happened */
        printf("%s: returned after %llu ms — the tracker never delayed us\n", tag,
               (unsigned long long)ms);
        return fail("slow_healthy_not_really_slow");
    }
    printf("PASS %s\n", tag);
    return 0;
}

static int case_healthy_fixed(void) { return case_healthy(HEALTHY_MS, 100, "A"); }

static int case_healthy_fraction(void) {
    return case_healthy((int)(NTX_TRK_HTTP_BUDGET_MS * BUDGET_FRACTION / 100u), BUDGET_FRACTION,
                        "B");
}

/* C: past the budget it must still fail, and stop AT the bound. */
static int case_over_budget(void) {
    slow_trk t;
    memset(&t, 0, sizeof t);
    t.listener = -1;
    t.peer_sink = -1;
    int total = (int)NTX_TRK_HTTP_BUDGET_MS + OVER_MS;
    int half = total / 2;
    int rc = trk_start(&t, PRE_SLEEP, PRE_SLEEP, half, total - half - PRE_SLEEP);
    if (rc != 0) { trk_kill(&t); return rc; }
    session_new();
    uint64_t ms = pump_one(&t);
    int failed = g_s->trk_fail[0][0] == 1 && g_s->trk_started_ok[0] == 0 && !peer_seen(&t);
    printf("C: %d ms of sleeps (budget %u + %d) -> %llu ms, fail=%u started_ok=%u peer=%d -> %s\n",
           total, (unsigned)NTX_TRK_HTTP_BUDGET_MS, OVER_MS, (unsigned long long)ms,
           (unsigned)g_s->trk_fail[0][0], (unsigned)g_s->trk_started_ok[0], peer_seen(&t),
           failed ? "failed as expected" : "NOT BOUNDED");
    session_free();
    trk_kill(&t);
    if (!failed) return fail("over_budget_announce_not_failed");
    if (ms < (uint64_t)NTX_TRK_HTTP_BUDGET_MS * 8 / 10) {
        printf("C gave up after %llu ms, before its %u ms budget\n",
               (unsigned long long)ms, (unsigned)NTX_TRK_HTTP_BUDGET_MS);
        return fail("budget_expired_early");
    }
    if (ms > (uint64_t)NTX_TRK_HTTP_BUDGET_MS + OVER_MS + 1500) {
        printf("C ran %llu ms — the bound never expired the fetch\n",
               (unsigned long long)ms);
        return fail("budget_not_enforced");
    }
    printf("PASS over_budget_fails\n");
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGALRM, on_alarm);
    alarm(240);
    ntx_rng_init();
    mkdir("test/.scratch", 0755);

    /* The harness is an in-process TLS server timed against wall clock, so it
     * belongs to the native suite. Under qemu-user
     * (mipsel, riscv64 — both export NTX_TEST_TIMEOUT_SCALE=4) the child is the guest
     * binary and the wall-clock sleeps are TCG-slowed; print SKIP the way the IPv6 cases
     * do rather than assert on an emulated stopwatch. */
    if (ntx_test_timeout_scale() != 1) {
        printf("SKIP trk_http_slow (TCG run: the timing harness is native-only)\n");
        return 0;
    }

    struct { int (*fn)(void); const char *name; } cases[] = {
        { case_healthy_fixed, "A_healthy_measured" },
        { case_healthy_fraction, "B_healthy_65pct" },
        { case_over_budget, "C_over_budget" },
    };
    int rc = 0, skipped = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int r = cases[i].fn();
        if (r == -1) {
            printf("SKIP %s (tracker harness unavailable)\n", cases[i].name);
            skipped++;
        } else if (r == -2) {
            printf("FAIL %s_harness_came_up\n", cases[i].name);
            rc = 1;
        } else if (r != 0) {
            rc = 1;
        }
    }
    /* The harness is in-process C over the committed ML-DSA fixtures
     * (test/fixtures/pqc/tls/) — a missing fixture is a hard FAIL, like in
     * t_tls13_pqc_handshake.c. The SKIP arm stays for a future harness that can
     * legitimately be absent; the dead-host half of the bound is gated
     * unconditionally by t_session_trk_http_stall.c. */
    if (skipped == (int)(sizeof cases / sizeof cases[0]))
        printf("SKIP trk_http_slow — nothing was asserted\n");
    if (rc == 0)
        printf("PASS trk_http_slow (budget %u ms, pre-reply leg %u ms)\n",
               (unsigned)NTX_TRK_HTTP_BUDGET_MS, (unsigned)NTX_TRK_HTTP_PRE_REPLY_MS);
    return rc;
}
