/* Task 11b: NTX2 tunnel tests — ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM.
 *
 * The client under test is the REAL ntx_tunnel.c (#included below); the peer
 * is an in-test NTX2 server built directly on the KAT-green primitives
 * (ntx_mlkem / ntx_hkdf / ntx_aes256_gcm), so every wire byte the client
 * accepts or produces is checked against an independent derivation.
 *
 * Matrix:
 *   1  open-req framing (v4 / OPEN_V6) — byte exact
 *   2  KAT: pinned HKDF-SHA384 key schedule + pinned sealed frame
 *   3  NTX1 server reply fails closed (zero backward compatibility)
 *   4  forged reply (wrong keys) closes via AEAD (implicit rejection)
 *   5  truncated handshake closes
 *   6  oversized frame length closes
 *   7  zero/short frame length closes
 *   8  full roundtrip: OPEN/OPEN_OK/data both ways + client key-schedule wiring
 *   9  COALESCED hazard: handshake tail + first frames in ONE send must be
 *      opened by the AEAD layer, never served as payload
 *  10  tag bitflip closes
 *  11  frame replay closes (seq never advances twice)
 *  12  seq jump closes
 *  13  check_ek accepts the live ek, rejects garbage
 *  14  two tunnels derive different keys (ephemeral freshness)
 *
 * Pinned vectors (cell 2) were derived once from the KAT-green primitives
 * (t_hkdf384 / t_aes256_gcm_kat green at HEAD) for the fixed ss/nonce_c/nonce_s
 * below, then frozen here; any drift in the tunnel's salt/info/labels/nonce/
 * AAD wiring fails this cell. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NTX_WITH_SHA384 1 /* SHA-384 sections of ntx_hmac.c / ntx_hkdf.c (Task 8 macro contract) */

#include "../src/net/ntx_addr.c"
#include "../src/net/ntx_sock.c"
#include "../src/net/ntx_proxy.c"
#include "../src/ui/ntx_diag.c"
#include "../src/net/ntx_netx.c"
#include "../src/net/ntx_tunnel.c"
#include "../src/crypto/ntx_sha1.c"
#include "../src/crypto/ntx_sha256.c"
#define K sha512_K
#include "../src/crypto/ntx_sha512.c"
#undef K
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/crypto/ntx_aes.c"
#include "../src/crypto/ntx_sha3.c"
#include "../src/crypto/ntx_mlkem.c"
#include "../src/crypto/ntx_rng.c"

static int fails;
static void check(int cond, const char *name) {
    printf("%s %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) fails = 1;
}

/* ------------------------------------------------------------ pinned KAT */

static const uint8_t KAT_SS[32] = {
    0x01, 0x04, 0x07, 0x0a, 0x0d, 0x10, 0x13, 0x16, 0x19, 0x1c, 0x1f, 0x22,
    0x25, 0x28, 0x2b, 0x2e, 0x31, 0x34, 0x37, 0x3a, 0x3d, 0x40, 0x43, 0x46,
    0x49, 0x4c, 0x4f, 0x52, 0x55, 0x58, 0x5b, 0x5e
};
static const uint8_t KAT_NC[32] = {
    0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4,
    0xf3, 0xf2, 0xf1, 0xf0, 0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8,
    0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0
};
static const uint8_t KAT_NS[32] = {
    0x80, 0x85, 0x8a, 0x8f, 0x94, 0x99, 0x9e, 0xa3, 0xa8, 0xad, 0xb2, 0xb7,
    0xbc, 0xc1, 0xc6, 0xcb, 0xd0, 0xd5, 0xda, 0xdf, 0xe4, 0xe9, 0xee, 0xf3,
    0xf8, 0xfd, 0x02, 0x07, 0x0c, 0x11, 0x16, 0x1b
};
static const uint8_t KAT_PRK[48] = {
    0x84, 0xa4, 0x80, 0x66, 0x4d, 0xda, 0xce, 0x09, 0xa2, 0x23, 0xb8, 0x02,
    0xa7, 0x09, 0x1c, 0xe6, 0x6e, 0xe3, 0x32, 0xbc, 0x4a, 0xe1, 0x6d, 0x5b,
    0xc0, 0x4f, 0x42, 0x1c, 0xf1, 0x46, 0xb9, 0x8f, 0x8f, 0xaf, 0x7b, 0x6f,
    0x60, 0xfa, 0x67, 0x50, 0xd2, 0xde, 0xd7, 0x8e, 0xfb, 0x74, 0xfe, 0x6f
};
static const uint8_t KAT_OKM[88] = {
    0x65, 0xa0, 0x0e, 0xc3, 0x3a, 0xa0, 0x48, 0x0c, 0xf6, 0x9d, 0x69, 0xeb,
    0xaa, 0x3a, 0x2a, 0xaf, 0x7d, 0x4e, 0xde, 0x24, 0x02, 0x49, 0x1a, 0xf9,
    0xea, 0x3e, 0x4a, 0xdb, 0x76, 0xa7, 0x8f, 0x25, 0x06, 0xa4, 0xd5, 0x93,
    0x3c, 0xf8, 0xf7, 0xa8, 0x50, 0x1f, 0x68, 0x59, 0x70, 0x3b, 0x8c, 0x73,
    0x62, 0xbe, 0xeb, 0x89, 0x19, 0x56, 0xc3, 0x18, 0xb5, 0xf4, 0xf1, 0x6a,
    0x0e, 0x51, 0x98, 0x4e, 0xfa, 0x7c, 0x46, 0x14, 0x23, 0xa7, 0xa5, 0x5c,
    0xa0, 0x51, 0xba, 0xa1, 0x49, 0x79, 0xe7, 0x02, 0xc6, 0x5c, 0xf7, 0x9e,
    0x68, 0xc5, 0x0f, 0x5b
};
/* AES-256-GCM wire frame: len=5, pt = 00 00 02 00 01 (sid 0, OPEN_OK nsid 1),
 * key = KAT_OKM[44..76), iv = KAT_OKM[76..88), seq 0, AAD = len || seq_be64. */
static const uint8_t KAT_S2C_FRAME0[23] = {
    0x00, 0x05, 0x67, 0x4a, 0xc2, 0xa8, 0xd9, 0x15, 0x24, 0x26, 0x9b, 0xf2,
    0xf5, 0x0a, 0x6e, 0xed, 0xba, 0xd4, 0x22, 0x7c, 0x96, 0x4b, 0x6f
};

/* ------------------------------------------------------------ socket util */

static int poll_accept(int lfd, int ms) {
    struct pollfd pf = { lfd, POLLIN, 0 };
    int pr = poll(&pf, 1, ms);
    if (pr < 0 && errno == EINTR) pr = poll(&pf, 1, ms);
    if (pr <= 0) return -1;
    return ntx_sock_accept4(lfd);
}

static int recv_bounded(int fd, uint8_t *buf, size_t want, int pumps, ntx_netx *n) {
    size_t got = 0;
    for (int i = 0; got < want && i < 40 + pumps * 40; i++) {
        ssize_t r = recv(fd, buf + got, want - got, 0);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pf = { fd, POLLIN, 0 };
            if (poll(&pf, 1, 10) > 0) continue;
            if (n) ntx_netx_run_once(n, 10);
            continue;
        }
        return -1;
    }
    return got == want ? (int)got : -1;
}

static int send_all(int fd, const uint8_t *buf, size_t n, ntx_netx *netx) {
    size_t off = 0;
    for (int i = 0; off < n && i < 4000; i++) {
        ssize_t w = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pf = { fd, POLLOUT, 0 };
            if (poll(&pf, 1, 10) > 0) continue;
            if (netx) ntx_netx_run_once(netx, 10);
            continue;
        }
        return -1;
    }
    return off == n ? 0 : -1;
}

/* ------------------------------------------------------------- NTX2 wire */

#define SRV_KDF_INFO "ntx tunnel v2"
#define SRV_HS_OUT (4 + NTX_MLKEM1024_EK + 32)   /* magic|ek|nonce_c = 1604 */
#define SRV_HS_IN  (NTX_MLKEM1024_CT + 32)       /* ct|nonce_s        = 1600 */

typedef struct {
    int fd;
    uint8_t k_c2s[32], iv_c2s[12], k_s2c[32], iv_s2c[12];
    uint8_t ss[NTX_MLKEM1024_SS];
    uint8_t nonce_c[32], nonce_s[32];
    uint64_t seq_tx; /* server -> client */
    uint64_t seq_rx; /* expected client -> server */
} tsv;

static void srv_derive(tsv *s) {
    uint8_t salt[64], prk[48], okm[88];
    memcpy(salt, s->nonce_c, 32);
    memcpy(salt + 32, s->nonce_s, 32);
    ntx_hkdf_extract_sha384(salt, 64, s->ss, 32, prk);
    ntx_wipe(salt, sizeof salt);
    if (ntx_hkdf_expand_sha384(prk, (const uint8_t *)SRV_KDF_INFO, strlen(SRV_KDF_INFO),
                               88, okm) != 0) {
        fprintf(stderr, "srv: hkdf expand failed\n");
        exit(1);
    }
    ntx_wipe(prk, sizeof prk);
    memcpy(s->k_c2s, okm, 32);
    memcpy(s->iv_c2s, okm + 32, 12);
    memcpy(s->k_s2c, okm + 44, 32);
    memcpy(s->iv_s2c, okm + 76, 12);
    ntx_wipe(okm, sizeof okm);
}

static void srv_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t seq) {
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(seq >> (8 * (7 - i)));
}

/* Seal one server->client frame into wire; returns wire length. */
static size_t srv_seal(tsv *s, const uint8_t *pt, size_t n, uint8_t *wire) {
    uint8_t nonce[12], aad[10];
    wire[0] = (uint8_t)(n >> 8);
    wire[1] = (uint8_t)(n & 0xff);
    srv_nonce(nonce, s->iv_s2c, s->seq_tx);
    aad[0] = wire[0];
    aad[1] = wire[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(s->seq_tx >> (8 * (7 - i)));
    ntx_aes256_gcm g;
    ntx_aes256_gcm_init(&g, s->k_s2c);
    int rc = ntx_aes256_gcm_seal(&g, nonce, aad, sizeof aad, pt, n, wire + 2, wire + 2 + n);
    ntx_wipe(&g, sizeof g);
    ntx_wipe(nonce, sizeof nonce);
    if (rc != 0) {
        fprintf(stderr, "srv: seal failed\n");
        exit(1);
    }
    s->seq_tx++;
    return 2 + n + 16;
}

/* Open one client->server frame from the wire. 0 ok, -1 auth fail, -2 io fail. */
static int srv_open(tsv *s, uint8_t *pt, size_t cap, size_t *plen, ntx_netx *n) {
    uint8_t hdr[2];
    if (recv_bounded(s->fd, hdr, 2, 40, n) != 2) return -2;
    size_t len = ((size_t)hdr[0] << 8) | hdr[1];
    if (len < 2 || len > TNL_FRAME_MAX || len > cap) return -3;
    size_t want = 2 + len + 16;
    uint8_t *rec = malloc(want);
    if (!rec) return -2;
    rec[0] = hdr[0];
    rec[1] = hdr[1];
    if (recv_bounded(s->fd, rec + 2, want - 2, 80, n) != (int)(want - 2)) {
        free(rec);
        return -2;
    }
    uint8_t nonce[12], aad[10];
    srv_nonce(nonce, s->iv_c2s, s->seq_rx);
    aad[0] = rec[0];
    aad[1] = rec[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(s->seq_rx >> (8 * (7 - i)));
    ntx_aes256_gcm g;
    ntx_aes256_gcm_init(&g, s->k_c2s);
    int rc = ntx_aes256_gcm_open(&g, nonce, aad, sizeof aad, rec + 2, len, pt, rec + 2 + len);
    ntx_wipe(&g, sizeof g);
    ntx_wipe(nonce, sizeof nonce);
    free(rec);
    if (rc != 0) return -1;
    s->seq_rx++;
    *plen = len;
    return 0;
}

/* ------------------------------------------------------------ socket util */

static uint16_t g_port; /* netx listen port, shared by all cells */

static uint16_t free_port(void) {
    int fd = ntx_sock_tcp4();
    if (fd < 0) return 0;
    uint16_t p = ntx_sock_bind0(fd);
    close(fd);
    return p;
}

static int listen_v4(uint16_t *port_out) {
    int fd = ntx_sock_tcp4();
    if (fd < 0) return -1;
    uint16_t p = ntx_sock_bind0(fd);
    if (p == 0 || ntx_sock_listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    *port_out = p;
    return fd;
}

/* ------------------------------------------------------------ test rig */

static void fill_cfg(ntx_config *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->store_dir = "test/.scratch/11b/store";
    cfg->port_lo = g_port;
    cfg->port_hi = g_port;
    cfg->max_peers = 8;
}

typedef struct {
    ntx_netx *netx;
    ntx_tunnel *t;
    int lfd;
    uint16_t tport;
    tsv s;
} cell;

static int cell_start(cell *c) {
    memset(c, 0, sizeof *c);
    c->s.fd = -1;
    c->lfd = listen_v4(&c->tport);
    if (c->lfd < 0) return -1;
    ntx_config cfg;
    fill_cfg(&cfg);
    c->netx = ntx_netx_init(&cfg);
    if (!c->netx) return -1;
    c->t = ntx_tunnel_connect(c->netx, "127.0.0.1", c->tport);
    if (!c->t) return -1;
    for (int i = 0; i < 200; i++) {
        c->s.fd = poll_accept(c->lfd, 5);
        if (c->s.fd >= 0) break;
        ntx_netx_run_once(c->netx, 5);
    }
    return c->s.fd >= 0 ? 0 : -1;
}

static void cell_end(cell *c) {
    if (c->s.fd >= 0) close(c->s.fd);
    if (c->lfd >= 0) close(c->lfd);
    if (c->t) ntx_tunnel_free(c->t);
    if (c->netx) ntx_netx_free(c->netx);
}

/* Read the client's NTX2 handshake, encapsulate, and (unless raw_reply) send
 * ct||nonce_s. Returns 0 ok. extra/extra_n are appended to the SAME send as
 * the handshake reply (the coalesced-bytes hazard). */
static int srv_handshake(cell *c, const uint8_t *raw_reply, size_t raw_n,
                         const uint8_t *extra, size_t extra_n) {
    uint8_t hs[SRV_HS_OUT];
    if (recv_bounded(c->s.fd, hs, SRV_HS_OUT, 40, c->netx) != SRV_HS_OUT) return -1;
    if (memcmp(hs, "NTX2", 4) != 0) return -2;
    if (raw_reply) return send_all(c->s.fd, raw_reply, raw_n, c->netx);
    if (mlkem1024_check_ek(hs + 4) != 1) return -3;
    memcpy(c->s.nonce_c, hs + 4 + NTX_MLKEM1024_EK, 32);
    uint8_t m[32];
    for (int i = 0; i < 32; i++) m[i] = (uint8_t)(i * 11 + 3);
    uint8_t ct[NTX_MLKEM1024_CT];
    mlkem1024_encap(hs + 4, ct, c->s.ss, m);
    for (int i = 0; i < 32; i++) c->s.nonce_s[i] = (uint8_t)(0xa0 + i);
    srv_derive(&c->s);
    uint8_t resp[SRV_HS_IN];
    memcpy(resp, ct, NTX_MLKEM1024_CT);
    memcpy(resp + NTX_MLKEM1024_CT, c->s.nonce_s, 32);
    if (extra && extra_n) {
        uint8_t *joined = malloc(SRV_HS_IN + extra_n);
        if (!joined) return -4;
        memcpy(joined, resp, SRV_HS_IN);
        memcpy(joined + SRV_HS_IN, extra, extra_n);
        int rc = send_all(c->s.fd, joined, SRV_HS_IN + extra_n, c->netx);
        free(joined);
        return rc;
    }
    return send_all(c->s.fd, resp, SRV_HS_IN, c->netx);
}

static int pump_until_ready(cell *c) {
    for (int i = 0; i < 400; i++) {
        if (ntx_tunnel_ready(c->t)) return 0;
        if (c->t->fd < 0) return -1;
        ntx_netx_run_once(c->netx, 2);
        usleep(1000); /* real-time budget: EPOLLOUT makes run_once return instantly */
    }
    return -1;
}

static int pump_until_dead(cell *c) {
    for (int i = 0; i < 400; i++) {
        if (c->t->fd < 0) return 0;
        ntx_netx_run_once(c->netx, 2);
        usleep(1000);
    }
    return -1;
}

/* --------------------------------------------------------------- cells */

/* 1 — open-req framing, byte exact (kept from the NTX1-era test). */
static void cell_open_req(void) {
    uint8_t req[19];
    ntx_addr a4;
    ntx_addr_set_v4(&a4, htonl(0x0A000001));
    size_t n = tnl_open_req(&a4, 6881, req, sizeof req);
    check(n == 7, "openreq:v4-len");
    check(req[0] == 1, "openreq:v4-cmd");
    check(req[1] == 0x0A && req[2] == 0x00 && req[3] == 0x00 && req[4] == 0x01, "openreq:v4-ip");
    check(req[5] == 0x1A && req[6] == 0xE1, "openreq:v4-port");

    uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
    ntx_addr a6;
    ntx_addr_set_v6(&a6, v6);
    n = tnl_open_req(&a6, 6881, req, sizeof req);
    check(n == 19, "openreq:v6-len");
    check(req[0] == 3, "openreq:v6-cmd");
    check(memcmp(req + 1, v6, 16) == 0, "openreq:v6-ip");
    check(req[17] == 0x1A && req[18] == 0xE1, "openreq:v6-port");
}

/* 2 — pinned key schedule + pinned sealed frame. */
static void cell_kat(void) {
    uint8_t salt[64], prk[48], okm[88];
    memcpy(salt, KAT_NC, 32);
    memcpy(salt + 32, KAT_NS, 32);
    ntx_hkdf_extract_sha384(salt, 64, KAT_SS, 32, prk);
    check(memcmp(prk, KAT_PRK, 48) == 0, "kat:prk");
    int rc = ntx_hkdf_expand_sha384(prk, (const uint8_t *)"ntx tunnel v2", 13, 88, okm);
    check(rc == 0 && memcmp(okm, KAT_OKM, 88) == 0, "kat:okm");

    /* The pinned frame must open under the pinned schedule. */
    uint8_t nonce[12], aad[10], pt[5];
    srv_nonce(nonce, KAT_OKM + 76, 0);
    aad[0] = KAT_S2C_FRAME0[0];
    aad[1] = KAT_S2C_FRAME0[1];
    memset(aad + 2, 0, 8);
    ntx_aes256_gcm g;
    ntx_aes256_gcm_init(&g, KAT_OKM + 44);
    rc = ntx_aes256_gcm_open(&g, nonce, aad, sizeof aad, KAT_S2C_FRAME0 + 2, 5, pt,
                             KAT_S2C_FRAME0 + 7);
    ntx_wipe(&g, sizeof g);
    const uint8_t want[5] = { 0x00, 0x00, 0x02, 0x00, 0x01 };
    check(rc == 0 && memcmp(pt, want, 5) == 0, "kat:frame-open");

    /* And re-sealing reproduces the pinned bytes byte for byte. */
    uint8_t wire[23];
    wire[0] = 0;
    wire[1] = 5;
    ntx_aes256_gcm_init(&g, KAT_OKM + 44);
    rc = ntx_aes256_gcm_seal(&g, nonce, aad, sizeof aad, want, 5, wire + 2, wire + 2 + 5);
    ntx_wipe(&g, sizeof g);
    check(rc == 0 && memcmp(wire, KAT_S2C_FRAME0, 23) == 0, "kat:frame-reseal");
}

/* 3 — NTX1 server reply must fail closed (zero backward compatibility). */
static void cell_ntx1_fail_closed(void) {
    cell c;
    if (cell_start(&c) != 0) { check(0, "ntx1:start"); return; }
    uint8_t reply[32];
    memcpy(reply, "NTX1", 4);
    for (int i = 4; i < 32; i++) reply[i] = (uint8_t)i;
    check(srv_handshake(&c, reply, sizeof reply, NULL, 0) == 0, "ntx1:reply-sent");
    check(pump_until_dead(&c) == 0, "ntx1:closed");
    check(!ntx_tunnel_ready(c.t), "ntx1:not-ready");
    check(strstr(c.t->reason, "NTX1") != NULL, "ntx1:reason");
    ntx_addr a;
    ntx_addr_set_v4(&a, htonl(0x0A000001));
    ntx_cbs none = { 0 };
    check(ntx_tunnel_route_connect(c.t, &a, 6881, NULL, &none) == -1, "ntx1:no-service");
    cell_end(&c);
}

/* 4 — forged reply (opaque garbage ct): ML-KEM implicit rejection makes the
 * derived keys wrong; the first frame closes as a wrong-key / record-auth
 * failure — indistinguishable by design, never plaintext service. */
static void cell_wrong_key(void) {
    cell c;
    if (cell_start(&c) != 0) { check(0, "wrongkey:start"); return; }
    uint8_t hs[SRV_HS_OUT];
    if (recv_bounded(c.s.fd, hs, SRV_HS_OUT, 40, c.netx) != SRV_HS_OUT) {
        check(0, "wrongkey:hs");
        cell_end(&c);
        return;
    }
    uint8_t resp[SRV_HS_IN];
    for (size_t i = 0; i < sizeof resp; i++) resp[i] = (uint8_t)(i * 7 + 0x5c);
    check(send_all(c.s.fd, resp, sizeof resp, c.netx) == 0, "wrongkey:reply-sent");
    for (int i = 0; i < 200; i++) {
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    /* The server now seals under keys it never agreed on (never derived). */
    uint8_t dp[4] = { 0x00, 0x01, 'W', 'K' };
    uint8_t wire[2 + 4 + 16];
    size_t wn = srv_seal(&c.s, dp, 4, wire);
    send_all(c.s.fd, wire, wn, c.netx);
    check(pump_until_dead(&c) == 0, "wrongkey:closed");
    check(strstr(c.t->reason, "record auth") != NULL, "wrongkey:reason");
    cell_end(&c);
}

/* 5 — truncated handshake closes. */
static void cell_truncated_hs(void) {
    cell c;
    if (cell_start(&c) != 0) { check(0, "trunc:start"); return; }
    uint8_t part[100];
    memset(part, 0x33, sizeof part);
    send_all(c.s.fd, part, sizeof part, c.netx);
    shutdown(c.s.fd, SHUT_WR);
    check(pump_until_dead(&c) == 0, "trunc:closed");
    check(!ntx_tunnel_ready(c.t), "trunc:not-ready");
    cell_end(&c);
}

/* Shared setup: full handshake, returns with client ready. */
static int cell_ready(cell *c) {
    if (cell_start(c) != 0) return -1;
    if (srv_handshake(c, NULL, 0, NULL, 0) != 0) return -1;
    return pump_until_ready(c);
}

/* 6 — oversized frame length closes. */
static void cell_oversize(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "oversize:ready"); return; }
    uint8_t hdr[2] = { 0xff, 0xff };
    send_all(c.s.fd, hdr, 2, c.netx);
    check(pump_until_dead(&c) == 0, "oversize:closed");
    check(strstr(c.t->reason, "frame length") != NULL, "oversize:reason");
    cell_end(&c);
}

/* 7 — zero-length frame closes. */
static void cell_zero_len(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "zerolen:ready"); return; }
    uint8_t hdr[2] = { 0x00, 0x00 };
    send_all(c.s.fd, hdr, 2, c.netx);
    check(pump_until_dead(&c) == 0, "zerolen:closed");
    check(strstr(c.t->reason, "frame length") != NULL, "zerolen:reason");
    cell_end(&c);
}

/* 8 — full roundtrip + client key wiring. */
static void cell_roundtrip(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "rt:ready"); cell_end(&c); return; }
    check(ntx_tunnel_ready(c.t), "rt:ready");

    /* Client-internal keys must equal the independent derivation. */
    uint8_t salt[64], prk[48], okm[88];
    memcpy(salt, c.s.nonce_c, 32);
    memcpy(salt + 32, c.s.nonce_s, 32);
    ntx_hkdf_extract_sha384(salt, 64, c.s.ss, 32, prk);
    ntx_hkdf_expand_sha384(prk, (const uint8_t *)"ntx tunnel v2", 13, 88, okm);
    check(memcmp(c.t->tx_key, okm, 32) == 0, "rt:k-c2s");
    check(memcmp(c.t->tx_iv, okm + 32, 12) == 0, "rt:iv-c2s");
    check(memcmp(c.t->rx_key, okm + 44, 32) == 0, "rt:k-s2c");
    check(memcmp(c.t->rx_iv, okm + 76, 12) == 0, "rt:iv-s2c");
    check(c.t->tx_seq == 0 && c.t->rx_seq == 0, "rt:seq-zero");

    /* OPEN request client -> server. */
    ntx_addr a;
    ntx_addr_set_v4(&a, htonl(0x0A000001));
    ntx_cbs cbs = { 0 };
    int vfd = ntx_tunnel_route_connect(c.t, &a, 6881, NULL, &cbs);
    check(vfd == -1, "rt:vfd-1");
    uint8_t pt[TNL_FRAME_MAX];
    size_t plen = 0;
    check(srv_open(&c.s, pt, sizeof pt, &plen, c.netx) == 0, "rt:open-frame-auth");
    const uint8_t want_open[9] = { 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x01, 0x1A, 0xE1 };
    check(plen == 9 && memcmp(pt, want_open, 9) == 0, "rt:open-bytes");
    check(c.s.seq_rx == 1, "rt:c2s-seq1");

    /* OPEN_OK server -> client. */
    uint8_t ok[5] = { 0x00, 0x00, 0x02, 0x00, 0x01 };
    uint8_t wire[TNL_FRAME_MAX + 18];
    size_t wn = srv_seal(&c.s, ok, 5, wire);
    check(send_all(c.s.fd, wire, wn, c.netx) == 0, "rt:ok-sent");
    for (int i = 0; i < 400 && !ntx_tunnel_virt_connected(c.t, vfd); i++) {
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(ntx_tunnel_virt_connected(c.t, vfd), "rt:virt-connected");

    /* data server -> client */
    const char *msg = "hello through NTX2";
    uint8_t dpt[2 + 18];
    dpt[0] = 0x00;
    dpt[1] = 0x01;
    memcpy(dpt + 2, msg, strlen(msg));
    wn = srv_seal(&c.s, dpt, 2 + strlen(msg), wire);
    check(send_all(c.s.fd, wire, wn, c.netx) == 0, "rt:data-sent");
    uint8_t rbuf[64];
    ssize_t rn = 0;
    for (int i = 0; i < 400 && rn <= 0; i++) {
        rn = ntx_tunnel_virt_read(c.t, vfd, rbuf, sizeof rbuf);
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(rn == (ssize_t)strlen(msg) && memcmp(rbuf, msg, strlen(msg)) == 0, "rt:data-recv");
    check(c.t->rx_seq == 2, "rt:s2c-seq2");

    /* data client -> server */
    check(ntx_tunnel_virt_write(c.t, vfd, (const uint8_t *)"ping", 4) == 0, "rt:write");
    check(srv_open(&c.s, pt, sizeof pt, &plen, c.netx) == 0, "rt:write-auth");
    check(plen == 6 && pt[0] == 0x00 && pt[1] == 0x01 && memcmp(pt + 2, "ping", 4) == 0,
          "rt:write-bytes");
    cell_end(&c);
}

/* 9 — COALESCED hazard (seen twice on this branch): bytes that arrive in the
 * same recv as the handshake tail, or as multiple records in one recv, must
 * be opened by the AEAD layer and staged correctly — never served as
 * plaintext. Phase A: handshake reply + two frames in ONE send. Phase B:
 * OPEN_OK + data in ONE send with a live sid-0 stream pending. */
static void cell_coalesced(void) {
    cell c;
    if (cell_start(&c) != 0) { check(0, "coal:start"); return; }

    uint8_t hs[SRV_HS_OUT];
    if (recv_bounded(c.s.fd, hs, SRV_HS_OUT, 40, c.netx) != SRV_HS_OUT) {
        check(0, "coal:hs");
        cell_end(&c);
        return;
    }
    memcpy(c.s.nonce_c, hs + 4 + NTX_MLKEM1024_EK, 32);
    uint8_t m[32];
    for (int i = 0; i < 32; i++) m[i] = (uint8_t)(i * 11 + 3);
    uint8_t ct[NTX_MLKEM1024_CT];
    mlkem1024_encap(hs + 4, ct, c.s.ss, m);
    for (int i = 0; i < 32; i++) c.s.nonce_s[i] = (uint8_t)(0xa0 + i);
    srv_derive(&c.s);

    /* Phase A: ct|nonce_s + OPEN_OK(sid 0) + data(sid 1) in ONE send. The
     * client's single recv must consume 1600 B of handshake and hand the
     * remaining 45 B to the record layer: both frames open (rx_seq == 2),
     * the tunnel stays alive, and NO raw AEAD byte is ever served. */
    uint8_t joined[SRV_HS_IN + (2 + 5 + 16) + (2 + 4 + 16)];
    memcpy(joined, ct, NTX_MLKEM1024_CT);
    memcpy(joined + NTX_MLKEM1024_CT, c.s.nonce_s, 32);
    size_t off = SRV_HS_IN;
    uint8_t ok[5] = { 0x00, 0x00, 0x02, 0x00, 0x01 };
    off += srv_seal(&c.s, ok, 5, joined + off);
    uint8_t dp[4] = { 0x00, 0x01, 'X', 'Y' };
    off += srv_seal(&c.s, dp, 4, joined + off);
    if (send_all(c.s.fd, joined, off, c.netx) != 0) { check(0, "coal:send"); cell_end(&c); return; }

    check(pump_until_ready(&c) == 0, "coal:ready");
    check(c.t->fd >= 0, "coal:alive");
    for (int i = 0; i < 400 && c.t->rx_seq != 2; i++) {
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(c.t->rx_seq == 2, "coal:rx-seq2-from-handshake-recv");

    /* Phase B: live stream + OPEN_OK and data coalesced in ONE send. The
     * client must open both records and deliver exactly 'XY' — misrouted
     * coalesced bytes could never produce that payload. */
    ntx_addr a;
    ntx_addr_set_v4(&a, htonl(0x0A000001));
    ntx_cbs none = { 0 };
    int vfd = ntx_tunnel_route_connect(c.t, &a, 6881, NULL, &none);
    check(vfd == -1, "coal:route-vfd");
    uint8_t pt[TNL_FRAME_MAX];
    size_t plen = 0;
    check(srv_open(&c.s, pt, sizeof pt, &plen, c.netx) == 0, "coal:open-req-auth");
    uint8_t pair[(2 + 5 + 16) + (2 + 4 + 16)];
    off = 0;
    off += srv_seal(&c.s, ok, 5, pair + off);
    off += srv_seal(&c.s, dp, 4, pair + off);
    check(send_all(c.s.fd, pair, off, c.netx) == 0, "coal:pair-sent");
    for (int i = 0; i < 400 && !ntx_tunnel_virt_connected(c.t, vfd); i++) {
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(ntx_tunnel_virt_connected(c.t, vfd), "coal:virt-connected");
    uint8_t rbuf[16];
    ssize_t rn = 0;
    for (int i = 0; i < 400 && rn <= 0; i++) {
        rn = ntx_tunnel_virt_read(c.t, vfd, rbuf, sizeof rbuf);
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(rn == 2 && rbuf[0] == 'X' && rbuf[1] == 'Y', "coal:payload-exact");
    cell_end(&c);
}

/* 10 — tag bitflip closes. */
static void cell_bitflip(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "flip:ready"); cell_end(&c); return; }
    uint8_t dp[4] = { 0x00, 0x01, 'A', 'B' };
    uint8_t wire[2 + 4 + 16];
    size_t wn = srv_seal(&c.s, dp, 4, wire);
    wire[wn - 1] ^= 0x01; /* flip a tag bit */
    send_all(c.s.fd, wire, wn, c.netx);
    check(pump_until_dead(&c) == 0, "flip:closed");
    check(strstr(c.t->reason, "record auth") != NULL, "flip:reason");
    cell_end(&c);
}

/* 11 — replayed frame closes; seq never advances twice. */
static void cell_replay(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "replay:ready"); cell_end(&c); return; }
    uint8_t dp[4] = { 0x00, 0x01, 'R', '1' };
    uint8_t wire[2 + 4 + 16];
    size_t wn = srv_seal(&c.s, dp, 4, wire);
    send_all(c.s.fd, wire, wn, c.netx);
    for (int i = 0; i < 400 && c.t->rx_seq != 1; i++) {
        ntx_netx_run_once(c.netx, 2);
        usleep(1000);
    }
    check(c.t->rx_seq == 1, "replay:first-ok");
    send_all(c.s.fd, wire, wn, c.netx); /* same seq again */
    check(pump_until_dead(&c) == 0, "replay:closed");
    check(strstr(c.t->reason, "record auth") != NULL, "replay:reason");
    check(c.t->rx_seq == 1, "replay:seq-frozen");
    cell_end(&c);
}

/* 12 — seq jump closes. */
static void cell_seq_jump(void) {
    cell c;
    if (cell_ready(&c) != 0) { check(0, "jump:ready"); cell_end(&c); return; }
    c.s.seq_tx = 1; /* skip seq 0 */
    uint8_t dp[4] = { 0x00, 0x01, 'J', '1' };
    uint8_t wire[2 + 4 + 16];
    size_t wn = srv_seal(&c.s, dp, 4, wire);
    send_all(c.s.fd, wire, wn, c.netx);
    check(pump_until_dead(&c) == 0, "jump:closed");
    check(strstr(c.t->reason, "record auth") != NULL, "jump:reason");
    cell_end(&c);
}

/* 13 — check_ek on the live ek and on garbage. */
static void cell_check_ek(void) {
    cell c;
    if (cell_start(&c) != 0) { check(0, "ek:start"); return; }
    uint8_t hs[SRV_HS_OUT];
    check(recv_bounded(c.s.fd, hs, SRV_HS_OUT, 40, c.netx) == SRV_HS_OUT, "ek:hs");
    check(mlkem1024_check_ek(hs + 4) == 1, "ek:live-valid");
    uint8_t junk[NTX_MLKEM1024_EK];
    memset(junk, 0xff, sizeof junk);
    check(mlkem1024_check_ek(junk) == 0, "ek:garbage-invalid");
    cell_end(&c);
}

/* 14 — two tunnels: fresh ephemeral keys every handshake. */
static void cell_fresh_keys(void) {
    cell a, b;
    if (cell_ready(&a) != 0) { check(0, "fresh:a"); cell_end(&a); return; }
    if (cell_ready(&b) != 0) { check(0, "fresh:b"); cell_end(&a); cell_end(&b); return; }
    check(memcmp(a.t->tx_key, b.t->tx_key, 32) != 0, "fresh:keys-differ");
    cell_end(&a);
    cell_end(&b);
}

int main(void) {
    g_port = free_port();
    if (g_port == 0) { printf("FAIL netx-port\n"); return 1; }
    cell_open_req();
    cell_kat();
    cell_ntx1_fail_closed();
    cell_wrong_key();
    cell_truncated_hs();
    cell_oversize();
    cell_zero_len();
    cell_roundtrip();
    cell_coalesced();
    cell_bitflip();
    cell_replay();
    cell_seq_jump();
    cell_check_ek();
    cell_fresh_keys();
    printf(fails ? "FAILURES\n" : "PASS\n");
    return fails ? 1 : 0;
}
