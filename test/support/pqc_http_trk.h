#ifndef PQC_HTTP_TRK_H
#define PQC_HTTP_TRK_H
/*
 * In-process CNSA HTTPS tracker harness (Task 11).
 *
 * Replaces the forked python TLS trackers (test/interop/share/tracker_https*.py)
 * for tests that need a REAL fetch over the wire (timing, budget, request-on-the-
 * wire assertions) after the classical TLS profile — and with it python's ssl
 * EC-P-256 certificates — was deleted. The server side is pqc_tls_server.c
 * (ML-DSA-87 CertificateVerify, ML-KEM-1024, Suite 1302), the same building
 * blocks the real client in src/net/ntx_tls13.c speaks.
 *
 * Consumer TU requirements (unity style, like the session tests):
 *   - #define NTX_WITH_SHA384 1 before the crypto units;
 *   - include the full announce stack (ntx_session_trk.c, ntx_https.c,
 *     ntx_https_pin.c, ntx_tls13.c, ntx_tls_rec.c) and the PQC crypto units
 *     (sha3, mlkem, mldsa, p384, sha512) plus "support/pqc_tls_server.c"
 *     BEFORE this header;
 *   - link -lpthread (the suite's pthread tests already do).
 *
 * Identity is the committed fixture pair under test/fixtures/pqc/tls/
 * (mldsa87_seed.bin + spki.der); the SPKI's SHA-384 (CNSA pin digest,
 * Task 12) goes into the test pin pool for the bind address, mirroring what
 * the python harness printed as SPKI=.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PQC_HTTP_TRK_FIXDIR "test/fixtures/pqc/tls"

typedef struct {
    int listener;        /* HTTPS port (accepted by the server thread)      */
    int peer_sink;       /* plain TCP listener the reply advertises (dial survives) */
    pthread_t th;
    int started;
    int stop;
    uint16_t port;
    uint16_t peer_port;
    int accept_ms;       /* sleep after accept(), before the handshake */
    int handshake_ms;    /* sleep after the handshake, before reading the request */
    int request_ms;      /* sleep after the request, before the response */
    int response_ms;     /* sleep inside the response write */
    int black_hole;      /* answer TCP + TLS, then never answer the request */
    int n_served;
    char last_request[2048];
    char body[512];      /* bencoded announce reply */
    size_t body_len;
} pqc_http_trk;

static int pqc_http_trk_load(const char *name, uint8_t *buf, size_t cap, size_t *out) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", PQC_HTTP_TRK_FIXDIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap, f);
    int err = ferror(f);
    fclose(f);
    if (err) return -1;
    *out = n;
    return 0;
}

/* same shape as t_tls13_pqc_handshake.c's build_cert / t_tls13_cnsa.c */
static const uint8_t pqc_http_trk_ALGID[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                               0x65, 0x03, 0x04, 0x03, 0x13};
static size_t pqc_http_trk_build_cert(uint8_t *out, size_t cap, const uint8_t *pk, size_t pk_len) {
    static uint8_t spki[3000], spki_seq[3010], tbs[3200], tbs_seq[3220];
    size_t so = 0;
    memcpy(spki + so, pqc_http_trk_ALGID, sizeof pqc_http_trk_ALGID);
    so += sizeof pqc_http_trk_ALGID;
    size_t bs = 1 + pk_len;
    spki[so++] = 0x03;
    spki[so++] = 0x82;
    spki[so++] = (uint8_t)(bs >> 8);
    spki[so++] = (uint8_t)bs;
    spki[so++] = 0x00;
    memcpy(spki + so, pk, pk_len);
    so += pk_len;
    spki_seq[0] = 0x30; spki_seq[1] = 0x82;
    spki_seq[2] = (uint8_t)(so >> 8); spki_seq[3] = (uint8_t)so;
    memcpy(spki_seq + 4, spki, so);
    size_t spki_seq_len = 4 + so;
    size_t to = 0;
    tbs[to++] = 0x02; tbs[to++] = 0x01; tbs[to++] = 0x01;
    memcpy(tbs + to, pqc_http_trk_ALGID, sizeof pqc_http_trk_ALGID); to += sizeof pqc_http_trk_ALGID;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    memcpy(tbs + to, spki_seq, spki_seq_len); to += spki_seq_len;
    tbs_seq[0] = 0x30; tbs_seq[1] = 0x82;
    tbs_seq[2] = (uint8_t)(to >> 8); tbs_seq[3] = (uint8_t)to;
    memcpy(tbs_seq + 4, tbs, to);
    size_t tbs_len = 4 + to;
    size_t inner = tbs_len + sizeof pqc_http_trk_ALGID + 3;
    if (4 + inner > cap) return 0;
    out[0] = 0x30; out[1] = 0x82;
    out[2] = (uint8_t)(inner >> 8); out[3] = (uint8_t)inner;
    size_t o = 4;
    memcpy(out + o, tbs_seq, tbs_len); o += tbs_len;
    memcpy(out + o, pqc_http_trk_ALGID, sizeof pqc_http_trk_ALGID); o += sizeof pqc_http_trk_ALGID;
    out[o++] = 0x03; out[o++] = 0x01; out[o++] = 0x00;
    return o;
}

static uint8_t pqc_http_trk_pk[NTX_MLDSA87_PK];
static uint8_t pqc_http_trk_sk[NTX_MLDSA87_SK];
static uint8_t pqc_http_trk_cert[3400];
static size_t pqc_http_trk_cert_len;
static int pqc_http_trk_identity_ready;

static int pqc_http_trk_identity(void) {
    if (pqc_http_trk_identity_ready) return 0;
    uint8_t seed[32], spki[3000];
    size_t n;
    if (pqc_http_trk_load("mldsa87_seed.bin", seed, sizeof seed, &n) != 0 || n != 32) return -1;
    if (pqc_http_trk_load("spki.der", spki, sizeof spki, &n) != 0 || n == 0) return -1;
    mldsa87_keypair(pqc_http_trk_pk, pqc_http_trk_sk, seed);
    pqc_http_trk_cert_len = pqc_http_trk_build_cert(pqc_http_trk_cert, sizeof pqc_http_trk_cert,
                                                    pqc_http_trk_pk, NTX_MLDSA87_PK);
    if (pqc_http_trk_cert_len == 0) return -1;
    pqc_http_trk_identity_ready = 1;
    return 0;
}

/* The pin the client must hold for this harness: SHA-384(SPKI) of the fixture
 * (CNSA pin digest, Task 12). */
static int pqc_http_trk_pin(uint8_t pin[48]) {
    uint8_t spki[3000];
    size_t n;
    if (pqc_http_trk_load("spki.der", spki, sizeof spki, &n) != 0 || n == 0) return -1;
    ntx_sha384_oneshot(spki, n, pin);
    return 0;
}

static void pqc_http_trk_serve_conn(pqc_http_trk *t, int fd) {
    if (t->accept_ms > 0) usleep((useconds_t)t->accept_ms * 1000u);
    pqc_tls_srv srv;
    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = NTX_TLS13_GROUP_MLKEM1024;
    cfg.mode = PQC_TLS_MODE_NORMAL;
    cfg.pk = pqc_http_trk_pk;
    cfg.sk = pqc_http_trk_sk;
    cfg.cert_der = pqc_http_trk_cert;
    cfg.cert_len = pqc_http_trk_cert_len;
    int arc = pqc_tls_srv_accept(&srv, fd, &cfg);
    if (arc != PQC_TLS_SRV_OK) { fprintf(stderr, "pqc_http_trk: accept=%d\n", arc); close(fd); return; }
    int fin = pqc_tls_srv_expect_finished(&srv);
    if (fin != PQC_TLS_SRV_OK) { fprintf(stderr, "pqc_http_trk: fin=%d\n", fin); close(fd); return; }
    if (t->handshake_ms > 0) usleep((useconds_t)t->handshake_ms * 1000u);

    /* read the request line + headers (GET /announce?... HTTP/1.1) */
    size_t rn = 0;
    t->last_request[0] = 0;
    for (;;) {
        uint8_t tmp[1024];
        size_t got = 0;
        if (pqc_tls_srv_recv(&srv, tmp, sizeof tmp, &got) != 0 || got == 0) break;
        if (rn + got < sizeof t->last_request - 1) {
            memcpy(t->last_request + rn, tmp, got);
            rn += got;
            t->last_request[rn] = 0;
        }
        if (strstr(t->last_request, "\r\n\r\n")) break;
    }
    if (t->request_ms > 0) usleep((useconds_t)t->request_ms * 1000u);
    if (t->black_hole) {
        /* never answer: the client's fetch budget ends the announce. The fd
         * stays open (a closed socket would fail instantly, not stall). */
        return;
    }
    if (t->response_ms > 0) usleep((useconds_t)t->response_ms * 1000u);
    char head[128];
    int hl = snprintf(head, sizeof head,
                      "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                      t->body_len);
    if (hl > 0) pqc_tls_srv_send(&srv, (const uint8_t *)head, (size_t)hl);
    if (t->body_len) pqc_tls_srv_send(&srv, (const uint8_t *)t->body, t->body_len);
    t->n_served++;
    close(fd);
}

static void *pqc_http_trk_thread(void *arg) {
    pqc_http_trk *t = (pqc_http_trk *)arg;
    while (!t->stop) {
        struct sockaddr_in ca;
        socklen_t cl = sizeof ca;
        int c = accept(t->listener, (struct sockaddr *)&ca, &cl);
        if (c < 0) break;
        pqc_http_trk_serve_conn(t, c);
    }
    return NULL;
}

/* Start the harness: binds the HTTPS listener + the peer sink on bind_ip,
 * installs the SPKI pin for bind_ip into the test pin pool. 0=ok, -1=unavailable. */
static int pqc_http_trk_start(pqc_http_trk *t, const char *bind_ip) {
    /* The over-budget case closes the client side while the server still holds
     * the request open; the late response write would raise SIGPIPE. */
    signal(SIGPIPE, SIG_IGN);
    memset(t, 0, sizeof *t);
    t->listener = -1;
    t->peer_sink = -1;
    if (pqc_http_trk_identity() != 0) { fprintf(stderr, "pqc_http_trk: identity\n"); return -1; }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) { fprintf(stderr, "pqc_http_trk: ip\n"); return -1; }

    t->peer_sink = socket(AF_INET, SOCK_STREAM, 0);
    if (t->peer_sink < 0) return -1;
    if (bind(t->peer_sink, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(t->peer_sink, 8) != 0) { fprintf(stderr, "pqc_http_trk: peer bind\n"); return -1; }
    socklen_t sl = sizeof sa;
    if (getsockname(t->peer_sink, (struct sockaddr *)&sa, &sl) != 0) return -1;
    t->peer_port = ntohs(sa.sin_port);
    sa.sin_port = 0; /* getsockname wrote the peer sink's port back — do not reuse it */

    t->listener = socket(AF_INET, SOCK_STREAM, 0);
    if (t->listener < 0) return -1;
    if (bind(t->listener, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(t->listener, 8) != 0) { fprintf(stderr, "pqc_http_trk: bind\n"); return -1; }
    if (getsockname(t->listener, (struct sockaddr *)&sa, &sl) != 0) return -1;
    t->port = ntohs(sa.sin_port);

    /* default reply: 30-minute interval + the peer sink, compact (BEP3) */
    uint8_t compact[6];
    compact[0] = 127; compact[1] = 0; compact[2] = 0; compact[3] = 1;
    compact[4] = (uint8_t)(t->peer_port >> 8);
    compact[5] = (uint8_t)(t->peer_port & 0xFF);
    int bl = snprintf(t->body, sizeof t->body,
                      "d8:intervali1800e5:peers6:%c%c%c%c%c%ce",
                      compact[0], compact[1], compact[2], compact[3], compact[4], compact[5]);
    if (bl <= 0 || (size_t)bl >= sizeof t->body) { fprintf(stderr, "pqc_http_trk: body\n"); return -1; }
    t->body_len = (size_t)bl;

    uint8_t pin[48];
    if (pqc_http_trk_pin(pin) != 0) { fprintf(stderr, "pqc_http_trk: pin\n"); return -1; }
    ntx_https_pin_test_pool_clear();
    ntx_https_pin_set_file(NULL);
    ntx_https_tofu_set_enabled(0);
    if (ntx_https_pin_test_pool_add(bind_ip, pin) != 1) { fprintf(stderr, "pqc_http_trk: pool_add\n"); return -1; }

    t->started = 1;
    if (pthread_create(&t->th, NULL, pqc_http_trk_thread, t) != 0) {
        t->started = 0;
        return -1;
    }
    return 0;
}

static void pqc_http_trk_stop(pqc_http_trk *t) {
    if (t->started) {
        t->stop = 1;
        if (t->listener >= 0) { shutdown(t->listener, SHUT_RDWR); close(t->listener); t->listener = -1; }
        pthread_join(t->th, NULL);
        t->started = 0;
    }
    if (t->listener >= 0) { close(t->listener); t->listener = -1; }
    if (t->peer_sink >= 0) { close(t->peer_sink); t->peer_sink = -1; }
}

#endif /* PQC_HTTP_TRK_H */
