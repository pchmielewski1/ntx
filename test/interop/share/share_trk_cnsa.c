/* CNSA 2.0 HTTPS share tracker for the private-share end-to-end test
 * (Task 12 slice 5). Test-only: lives under test/, never links into the
 * shipped binary (the gate `find src -name '*pqc_tls*'` stays empty — this
 * file #includes test/support/pqc_tls_server.c, the same in-process CNSA
 * server the session tests use).
 *
 * Replaces test/interop/share/tracker_https.py, whose python-ssl EC-P-256
 * certificate a CNSA-only client (ML-DSA-87 0x0906 over suite 0x1302 only)
 * can never accept — the accepted EXPECTED FAIL marker on make test-share.
 *
 *   usage: share_trk_cnsa LOGFILE BIND_IPS
 *
 * BIND_IPS is a comma-separated list of loopback addresses; they share one
 * OS-assigned port, printed once as `PORT=<n>` on stdout once every listener
 * is up (`PORT=ERR <reason>` + exit 1 on failure). Identity is the committed
 * fixture pair under test/fixtures/pqc/tls/ (mldsa87_seed.bin + spki.der):
 * the caller pins SHA-384(spki.der) in the rendered trackers.inc, so the pin
 * and the served certificate cannot drift apart.
 *
 * Wire contract identical to tracker_https.py (share_e2e.sh greps it):
 *   ANN <ih-hex> <ip> <port> <event> peer_id=<hex> seed=<0|1> n=<others>
 *   ANN_BAD <ih-hex> <reason>
 *   SCRAPE_NOHASH <query>
 *   OTHER <method> <path> <status>
 * One line per request, flushed, so the harness can poll while peers run.
 * BEP 3: /announce answers a compact peer list minus the announcing peer;
 * /scrape without info_hash is 400; unknown paths 404.
 *
 * Build (see share_e2e.sh): unity TU like test/t_tls13_cnsa.c —
 *   cc -O2 -std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L \
 *      -DNTX_WITH_SHA384 -o share_trk_cnsa test/interop/share/share_trk_cnsa.c \
 *      -lpthread -lm
 */
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#define NTX_WITH_SHA384 1 /* Task 8 macro contract: SHA-384 sections + CNSA TLS */

/* The in-tree units use colliding file-scope names (Q, K, N, ZT, P, ...);
 * isolate each include with #undef / #define renames (t_tls13_cnsa.c block). */
#include "../../../src/crypto/ntx_sha3.c"
#include "../../../src/crypto/ntx_mlkem.c"
#undef Q
#undef K
#undef MU1
#undef INV128_MONT
#define ZT ntx_mldsa_ZT
#include "../../../src/crypto/ntx_mldsa.c"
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
#include "../../../src/crypto/ntx_bignum.c"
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
#include "../../../src/crypto/ntx_p384.c"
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
#include "../../../src/crypto/ntx_sha512.c"
#undef K
#define K sha256_K
#include "../../../src/crypto/ntx_sha256.c"
#undef K
#include "../../../src/crypto/ntx_sha1.c"
#include "../../../src/crypto/ntx_aes.c"
#include "../../../src/crypto/ntx_hmac.c"
#include "../../../src/crypto/ntx_hkdf.c"
#include "../../../src/net/ntx_tls13.c"
#include "../../../src/crypto/ntx_rng.c"
#include "../../../src/net/ntx_tls_rec.c"
#include "../../../src/ui/ntx_diag.c"

#include "../../support/pqc_tls_server.c"

#define FIXDIR "test/fixtures/pqc/tls"
#define MAX_HASHES 16
#define MAX_PEERS 32

/* ------------------------------------------------------------------ log ---- */
static FILE *g_log;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

static void trk_log(const char *fmt, ...) {
    va_list ap;
    pthread_mutex_lock(&g_log_mu);
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    pthread_mutex_unlock(&g_log_mu);
}

/* ------------------------------------------------------------- identity ---- */
static int load_fixture(const char *name, uint8_t *buf, size_t cap, size_t *out) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", FIXDIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap, f);
    int err = ferror(f);
    fclose(f);
    if (err) return -1;
    *out = n;
    return 0;
}

/* same shape as test/support/pqc_http_trk.h's build_cert (find_spki's happy path) */
static const uint8_t ALGID[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                  0x65, 0x03, 0x04, 0x03, 0x13};
static size_t build_cert(uint8_t *out, size_t cap, const uint8_t *pk, size_t pk_len) {
    static uint8_t spki[3000], spki_seq[3010], tbs[3200], tbs_seq[3220];
    size_t so = 0;
    memcpy(spki + so, ALGID, sizeof ALGID);
    so += sizeof ALGID;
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
    memcpy(tbs + to, ALGID, sizeof ALGID); to += sizeof ALGID;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    memcpy(tbs + to, spki_seq, spki_seq_len); to += spki_seq_len;
    tbs_seq[0] = 0x30; tbs_seq[1] = 0x82;
    tbs_seq[2] = (uint8_t)(to >> 8); tbs_seq[3] = (uint8_t)to;
    memcpy(tbs_seq + 4, tbs, to);
    size_t tbs_len = 4 + to;
    size_t inner = tbs_len + sizeof ALGID + 3;
    if (4 + inner > cap) return 0;
    out[0] = 0x30; out[1] = 0x82;
    out[2] = (uint8_t)(inner >> 8); out[3] = (uint8_t)inner;
    size_t o = 4;
    memcpy(out + o, tbs_seq, tbs_len); o += tbs_len;
    memcpy(out + o, ALGID, sizeof ALGID); o += sizeof ALGID;
    out[o++] = 0x03; out[o++] = 0x01; out[o++] = 0x00;
    return o;
}

static uint8_t g_pk[NTX_MLDSA87_PK], g_sk[NTX_MLDSA87_SK];
static uint8_t g_cert[3400];
static size_t g_cert_len;

static int make_identity(void) {
    uint8_t seed[32];
    size_t n;
    if (load_fixture("mldsa87_seed.bin", seed, sizeof seed, &n) != 0 || n != 32) return -1;
    mldsa87_keypair(g_pk, g_sk, seed);
    g_cert_len = build_cert(g_cert, sizeof g_cert, g_pk, NTX_MLDSA87_PK);
    return g_cert_len == 0 ? -1 : 0;
}

/* ------------------------------------------------------------ peer table --- */
typedef struct {
    char ip[46];
    int port;
    uint8_t pid[20];
    int seed;
} peer_t;

typedef struct {
    uint8_t ih[20];
    int used;
    peer_t peers[MAX_PEERS];
    int n;
} swarm_t;

static swarm_t g_swarms[MAX_HASHES];
static pthread_mutex_t g_swarm_mu = PTHREAD_MUTEX_INITIALIZER;

static swarm_t *swarm_for(const uint8_t ih[20], int create) {
    for (int i = 0; i < MAX_HASHES; i++)
        if (g_swarms[i].used && memcmp(g_swarms[i].ih, ih, 20) == 0) return &g_swarms[i];
    if (!create) return NULL;
    for (int i = 0; i < MAX_HASHES; i++)
        if (!g_swarms[i].used) {
            g_swarms[i].used = 1;
            memcpy(g_swarms[i].ih, ih, 20);
            g_swarms[i].n = 0;
            return &g_swarms[i];
        }
    return NULL;
}

/* --------------------------------------------------------------- HTTP ------ */
static int hexn(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* percent-decode one query value into raw bytes; returns length or -1 */
static int qval(const char *req, const char *key, uint8_t *out, size_t cap) {
    const char *q = strchr(req, '?');
    size_t klen = strlen(key);
    const char *p = q ? q + 1 : req;
    while (*p && *p != ' ') {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > klen && p[klen] == '=' && strncmp(p, key, klen) == 0) {
            const char *v = p + klen + 1;
            size_t vend = seg - klen - 1, o = 0;
            for (size_t i = 0; i < vend && o < cap; i++) {
                if (v[i] == '%' && i + 2 < vend) {
                    int hi = hexn(v[i + 1]), lo = hexn(v[i + 2]);
                    if (hi < 0 || lo < 0) return -1;
                    out[o++] = (uint8_t)((hi << 4) | lo);
                    i += 2;
                } else {
                    out[o++] = (uint8_t)v[i];
                }
            }
            return (int)o;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return -1;
}

static int qint(const char *req, const char *key, long dflt) {
    uint8_t buf[32];
    int n = qval(req, key, buf, sizeof buf - 1);
    if (n <= 0) return (int)dflt;
    buf[n] = 0;
    char *end = NULL;
    long v = strtol((char *)buf, &end, 10);
    return (end && *end == 0) ? (int)v : (int)dflt;
}

/* send an HTTP/1.1 response and close (same header shape the in-process
 * pqc_http_trk.h uses against the real client). */
static void respond(pqc_tls_srv *srv, int code, const char *status, const uint8_t *body, size_t bl) {
    char head[192];
    int hl = snprintf(head, sizeof head,
                      "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      code, status, bl);
    if (hl > 0) pqc_tls_srv_send(srv, (const uint8_t *)head, (size_t)hl);
    if (bl) pqc_tls_srv_send(srv, body, bl);
}

static void reply_fail(pqc_tls_srv *srv, const char *reason) {
    char body[192];
    int n = snprintf(body, sizeof body, "d14:failure reason%zu:%s e", strlen(reason), reason);
    if (n > 0 && (size_t)n < sizeof body) respond(srv, 200, "OK", (const uint8_t *)body, (size_t)n);
}

static void hexify(const uint8_t *b, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[b[i] >> 4];
        out[2 * i + 1] = hx[b[i] & 15];
    }
    out[2 * n] = 0;
}

/* --------------------------------------------------------------- serve ----- */
static void serve_conn(int fd) {
    pqc_tls_srv srv;
    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = NTX_TLS13_GROUP_MLKEM1024;
    cfg.mode = PQC_TLS_MODE_NORMAL;
    cfg.pk = g_pk;
    cfg.sk = g_sk;
    cfg.cert_der = g_cert;
    cfg.cert_len = g_cert_len;
    if (pqc_tls_srv_accept(&srv, fd, &cfg) != PQC_TLS_SRV_OK) { close(fd); return; }
    if (pqc_tls_srv_expect_finished(&srv) != PQC_TLS_SRV_OK) { close(fd); return; }

    char req[4096];
    size_t rn = 0;
    req[0] = 0;
    for (;;) {
        uint8_t tmp[1024];
        size_t got = 0;
        if (pqc_tls_srv_recv(&srv, tmp, sizeof tmp, &got) != 0 || got == 0) break;
        if (rn + got < sizeof req - 1) {
            memcpy(req + rn, tmp, got);
            rn += got;
            req[rn] = 0;
        }
        if (strstr(req, "\r\n\r\n")) break;
    }

    char method[8] = "-", path[1024] = "-";
    if (sscanf(req, "%7s %1023s", method, path) != 2) { close(fd); return; }
    char *qmark = strchr(path, '?');
    char *query = qmark ? qmark + 1 : NULL;
    if (qmark) *qmark = 0;

    if (strcmp(method, "GET") == 0 && strcmp(path, "/announce") == 0) {
        uint8_t ih[20], pid[20];
        if (qval(req, "info_hash", ih, sizeof ih) != 20) {
            uint8_t junk[64];
            int n = qval(req, "info_hash", junk, sizeof junk);
            char ihx[129] = "";
            if (n > 0 && n < (int)sizeof junk) hexify(junk, (size_t)n, ihx);
            trk_log("ANN_BAD %s bad-info-hash-len=%d", ihx, n < 0 ? -1 : n);
            reply_fail(&srv, "bad info_hash");
        } else if (qval(req, "peer_id", pid, sizeof pid) != 20) {
            char ihx[41];
            hexify(ih, 20, ihx);
            trk_log("ANN_BAD %s bad-peer-id-len", ihx);
            reply_fail(&srv, "bad peer_id");
        } else {
            int port = qint(req, "port", 0);
            int left = qint(req, "left", 0);
            struct sockaddr_in ca;
            socklen_t cl = sizeof ca;
            char ip[46] = "?";
            if (getpeername(fd, (struct sockaddr *)&ca, &cl) == 0)
                inet_ntop(AF_INET, &ca.sin_addr, ip, sizeof ip);
            if (port < 1 || port > 65535) {
                char ihx[41];
                hexify(ih, 20, ihx);
                trk_log("ANN_BAD %s bad-port=%d", ihx, port);
                reply_fail(&srv, "bad port");
            } else {
                char ev[16] = "none";
                uint8_t evb[16];
                int evn = qval(req, "event", evb, sizeof evb - 1);
                if (evn > 0) { evb[evn] = 0; snprintf(ev, sizeof ev, "%s", (char *)evb); }
                char ihx[41], pidhx[41];
                hexify(ih, 20, ihx);
                hexify(pid, 20, pidhx);
                pthread_mutex_lock(&g_swarm_mu);
                swarm_t *sw = swarm_for(ih, 1);
                int others = 0, complete = 0, incomplete = 0;
                uint8_t compact[MAX_PEERS * 6];
                int cn = 0;
                if (sw) {
                    int self = -1;
                    for (int i = 0; i < sw->n; i++)
                        if (sw->peers[i].port == port && strcmp(sw->peers[i].ip, ip) == 0) self = i;
                    if (strcmp(ev, "stopped") == 0) {
                        if (self >= 0) {
                            sw->peers[self] = sw->peers[sw->n - 1];
                            sw->n--;
                        }
                    } else if (self >= 0) {
                        sw->peers[self].seed = (left == 0);
                        memcpy(sw->peers[self].pid, pid, 20);
                    } else if (sw->n < MAX_PEERS) {
                        snprintf(sw->peers[sw->n].ip, sizeof sw->peers[sw->n].ip, "%s", ip);
                        sw->peers[sw->n].port = port;
                        sw->peers[sw->n].seed = (left == 0);
                        memcpy(sw->peers[sw->n].pid, pid, 20);
                        sw->n++;
                    }
                    for (int i = 0; i < sw->n; i++) {
                        if (sw->peers[i].seed) complete++; else incomplete++;
                        if (sw->peers[i].port == port && strcmp(sw->peers[i].ip, ip) == 0) continue;
                        if (cn < MAX_PEERS) {
                            struct in_addr a;
                            inet_pton(AF_INET, sw->peers[i].ip, &a);
                            memcpy(compact + cn * 6, &a.s_addr, 4);
                            compact[cn * 6 + 4] = (uint8_t)(sw->peers[i].port >> 8);
                            compact[cn * 6 + 5] = (uint8_t)(sw->peers[i].port & 0xff);
                            cn++;
                        }
                    }
                    others = cn;
                }
                pthread_mutex_unlock(&g_swarm_mu);
                trk_log("ANN %s %s %d %s peer_id=%s seed=%d n=%d", ihx, ip, port, ev, pidhx,
                     left == 0 ? 1 : 0, others);
                char body[512];
                int o = snprintf(body, sizeof body, "d8:interval");
                o += snprintf(body + o, sizeof body - (size_t)o,
                              "i30e8:completei%de10:incompletei%de5:peers", complete, incomplete);
                o += snprintf(body + o, sizeof body - (size_t)o, "%d:", cn * 6);
                if (o + cn * 6 + 2 <= (int)sizeof body) {
                    memcpy(body + o, compact, (size_t)cn * 6);
                    o += cn * 6;
                    body[o++] = 'e';
                    respond(&srv, 200, "OK", (const uint8_t *)body, (size_t)o);
                } else {
                    reply_fail(&srv, "swarm too large");
                }
            }
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/scrape") == 0) {
        uint8_t ih[20];
        if (query && qval(req, "info_hash", ih, sizeof ih) == 20) {
            const char *body = "d5:filese";
            respond(&srv, 200, "OK", (const uint8_t *)body, strlen(body));
        } else {
            trk_log("SCRAPE_NOHASH %s", query ? query : "-");
            respond(&srv, 400, "Bad Request", (const uint8_t *)"scrape needs info_hash\n", 25);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        trk_log("OTHER GET / 200");
        respond(&srv, 200, "OK", (const uint8_t *)"ntx-sharetest tracker\n", 22);
    } else {
        trk_log("OTHER %s %s 404", method, path);
        respond(&srv, 404, "Not Found", (const uint8_t *)"not found\n", 10);
    }
    close(fd);
}

typedef struct { int fd; } conn_arg;

static void *conn_thread(void *arg) {
    conn_arg *ca = (conn_arg *)arg;
    serve_conn(ca->fd);
    free(ca);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("PORT=ERR usage: share_trk_cnsa LOGFILE BIND_IPS\n");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    g_log = fopen(argv[1], "a");
    if (!g_log) {
        printf("PORT=ERR cannot open log %s\n", argv[1]);
        return 1;
    }
    if (make_identity() != 0) {
        printf("PORT=ERR identity fixtures missing under %s (run from the repo root)\n", FIXDIR);
        return 1;
    }

    int listeners[8];
    int nl = 0;
    int port = 0;
    char ips[256];
    snprintf(ips, sizeof ips, "%s", argv[2]);
    char *save = NULL;
    for (char *tok = strtok_r(ips, ",", &save); tok && nl < 8; tok = strtok_r(NULL, ",", &save)) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        if (inet_pton(AF_INET, tok, &sa.sin_addr) != 1) {
            printf("PORT=ERR bad bind ip %s\n", tok);
            return 1;
        }
        sa.sin_port = (uint16_t)htons((uint16_t)port);
        int l = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(l, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(l, 16) != 0) {
            printf("PORT=ERR bind %s: %s\n", tok, strerror(errno));
            return 1;
        }
        socklen_t sl = sizeof sa;
        if (getsockname(l, (struct sockaddr *)&sa, &sl) != 0) {
            printf("PORT=ERR getsockname: %s\n", strerror(errno));
            return 1;
        }
        int got = ntohs(sa.sin_port);
        if (port == 0) port = got;
        else if (got != port) {
            printf("PORT=ERR cannot reuse port %d on %s\n", port, tok);
            return 1;
        }
        listeners[nl++] = l;
    }
    if (nl == 0) {
        printf("PORT=ERR empty BIND_IPS\n");
        return 1;
    }

    printf("PORT=%d\n", port);
    fflush(stdout);

    /* The magnet carries a tr= row for EVERY bind address, so every listener
     * must answer — poll() across all of them, accept, hand the socket to a
     * detached worker. */
    for (;;) {
        struct pollfd pfd[8];
        for (int i = 0; i < nl; i++) {
            pfd[i].fd = listeners[i];
            pfd[i].events = POLLIN;
            pfd[i].revents = 0;
        }
        int r = poll(pfd, (nfds_t)nl, -1);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nl && r > 0; i++) {
            if (!(pfd[i].revents & POLLIN)) continue;
            struct sockaddr_in ca;
            socklen_t cl = sizeof ca;
            int c = accept(listeners[i], (struct sockaddr *)&ca, &cl);
            if (c < 0) continue;
            conn_arg *arg = malloc(sizeof *arg);
            if (!arg) { close(c); continue; }
            arg->fd = c;
            pthread_t th;
            pthread_attr_t at;
            pthread_attr_init(&at);
            pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&th, &at, conn_thread, arg) != 0) {
                close(c);
                free(arg);
            }
            pthread_attr_destroy(&at);
        }
    }
    return 0;
}
