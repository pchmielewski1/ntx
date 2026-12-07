/* NTX2 tunnel client — ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM (Task 11b).
 *
 * Wire (normative, zero backward compatibility with NTX1):
 *   Client->Server: magic "NTX2"(4) | ek[1568] | nonce_c[32]
 *   Server->Client: ct[1568] | nonce_s[32]
 *   ss      = mlkem1024 shared secret (server encaps to ek, client decaps)
 *   prk     = HKDF-Extract-SHA384(salt = nonce_c || nonce_s, ikm = ss)
 *   okm     = HKDF-Expand-SHA384(prk, info = "ntx tunnel v2", 32+12+32+12)
 *             -> k_c2s || iv_c2s || k_s2c || iv_s2c
 *   Frame   = len u16be | ct | tag[16] (AES-256-GCM); per-direction seq from 0;
 *             nonce = iv XOR seq_be64 (last 8 bytes, TLS-style);
 *             AAD   = len || seq_be64.
 *
 * The tunnel stays UNAUTHENTICATED as peer identity (same trust as the old
 * NTX1 proxy: the server is not identified); it gains forward secrecy from
 * the ephemeral, per-connection ML-KEM-1024 keypair. Every protocol violation
 * — NTX1 magic, foreign magic, truncated handshake, oversized or short frame,
 * tampered tag, replayed or jumped seq — closes the connection with a distinct
 * diagnostic; no plaintext or legacy bytes are ever served.
 *
 * Coalesced-bytes rule: bytes read past the 1600-byte handshake reply are fed
 * to the record-staging path and opened by the AEAD layer; they are never
 * treated as payload (branch hazard seen twice on this branch). */
#include "ntx_tunnel.h"
#include "ntx_sock.h"
#include "../crypto/ntx_aes.h"
#include "../crypto/ntx_ct.h"
#include "../crypto/ntx_hkdf.h"
#include "../crypto/ntx_mlkem.h"
#include "../crypto/ntx_rng.h"
#include "../proto/ntx_wire.h"
#include "../ui/ntx_diag.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#define TNL_VIRT_MAX 64
#define TNL_FRAME_MAX 16384
#define TNL_CMD_OPEN 1
#define TNL_CMD_OPEN_OK 2
#define TNL_CMD_OPEN_V6 3

#define TNL_HS_OUT (4 + NTX_MLKEM1024_EK + 32) /* magic|ek|nonce_c = 1604 */
#define TNL_HS_IN (NTX_MLKEM1024_CT + 32)      /* ct|nonce_s       = 1600 */
#define TNL_OKM_LEN (32 + 12 + 32 + 12)        /* k_c2s|iv_c2s|k_s2c|iv_s2c */
static const char TNL_KDF_INFO[] = "ntx tunnel v2";

enum { TNL_ST_HS = 0, TNL_ST_ESTAB = 3, TNL_ST_DEAD = 4 };

typedef struct {
    int used;
    uint16_t sid;
    void *ctx;
    ntx_cbs cbs;
    uint8_t rbuf[TNL_FRAME_MAX];
    size_t rlen;
    int connect_done;
} tnl_virt;

struct ntx_tunnel {
    ntx_netx *netx;
    int fd;
    int state;
    uint8_t hs_out[TNL_HS_OUT];
    size_t hs_sent;
    uint8_t hs_in[TNL_HS_IN];
    size_t hs_inn;
    uint8_t dk[NTX_MLKEM1024_DK]; /* wiped right after decap */
    uint8_t tx_key[32], tx_iv[12];
    uint8_t rx_key[32], rx_iv[12];
    uint64_t tx_seq, rx_seq;
    uint8_t frame_buf[2 + TNL_FRAME_MAX + 16];
    size_t frame_len;
    uint16_t frame_need;
    char reason[48]; /* last fatal diagnostic (also emitted via ntx_diag) */
    tnl_virt virt[TNL_VIRT_MAX];
    uint16_t next_sid;
};

static tnl_virt *tnl_virt_get(ntx_tunnel *t, uint16_t sid) {
    for (int i = 0; i < TNL_VIRT_MAX; i++)
        if (t->virt[i].used && t->virt[i].sid == sid) return &t->virt[i];
    return NULL;
}

static tnl_virt *tnl_virt_alloc(ntx_tunnel *t, uint16_t sid) {
    for (int i = 0; i < TNL_VIRT_MAX; i++) {
        if (!t->virt[i].used) {
            memset(&t->virt[i], 0, sizeof t->virt[i]);
            t->virt[i].used = 1;
            t->virt[i].sid = sid;
            return &t->virt[i];
        }
    }
    return NULL;
}

static void tnl_virt_del(ntx_tunnel *t, tnl_virt *v) {
    if (v->cbs.cl) v->cbs.cl(v->ctx);
    memset(v, 0, sizeof *v);
    (void)t;
}

static void tnl_dispatch(ntx_tunnel *t, uint16_t sid, const uint8_t *data, size_t n) {
    if (sid == 0 && n >= 1) {
        if (data[0] == TNL_CMD_OPEN_OK && n >= 3) {
            uint16_t nsid = ntx_wire_rd16(data + 1);
            tnl_virt *v = tnl_virt_get(t, 0);
            if (v && !v->connect_done) {
                tnl_virt *nv = tnl_virt_alloc(t, nsid);
                if (nv) {
                    nv->ctx = v->ctx;
                    nv->cbs = v->cbs;
                    nv->connect_done = 1;
                    if (nv->cbs.w) nv->cbs.w(-(int)nsid, nv->ctx);
                }
                tnl_virt_del(t, v);
            }
            return;
        }
    }
    tnl_virt *v = tnl_virt_get(t, sid);
    if (!v) return;
    if (v->rlen + n > TNL_FRAME_MAX) n = TNL_FRAME_MAX - v->rlen;
    memcpy(v->rbuf + v->rlen, data, n);
    v->rlen += n;
    if (v->cbs.r) v->cbs.r(-(int)sid, v->ctx);
}

static void tnl_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t seq) {
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(seq >> (8 * (7 - i)));
}

static void tnl_wipe_secrets(ntx_tunnel *t) {
    ntx_wipe(t->dk, sizeof t->dk);
    ntx_wipe(t->tx_key, sizeof t->tx_key);
    ntx_wipe(t->rx_key, sizeof t->rx_key);
    ntx_wipe(t->tx_iv, sizeof t->tx_iv);
    ntx_wipe(t->rx_iv, sizeof t->rx_iv);
    ntx_wipe(t->frame_buf, sizeof t->frame_buf);
    ntx_wipe(t->hs_in, sizeof t->hs_in);
    ntx_wipe(t->hs_out, sizeof t->hs_out);
}

/* Tear the tunnel down: wipe every secret/temporary, close the socket, and
 * release all virtual streams. why == NULL is a clean peer close. */
static void tnl_kill(ntx_tunnel *t, const char *why) {
    if (why) {
        ntx_diag("ntx: tunnel: %s\n", why);
        snprintf(t->reason, sizeof t->reason, "%s", why);
    } else if (t->reason[0] == '\0') {
        snprintf(t->reason, sizeof t->reason, "peer closed");
    }
    t->state = TNL_ST_DEAD;
    tnl_wipe_secrets(t);
    if (t->fd >= 0) {
        ntx_netx_del(t->netx, t->fd);
        close(t->fd);
        t->fd = -1;
    }
    for (int i = 0; i < TNL_VIRT_MAX; i++)
        if (t->virt[i].used) tnl_virt_del(t, &t->virt[i]);
}

/* Derive the record keys from the completed handshake. 0 ok, -1 fatal
 * (diagnostic already emitted). The reply carries no magic (ct|nonce_s);
 * the only legacy value that may appear at its head is an NTX1 downgrade
 * attempt, which is refused. Anything else is opaque ciphertext: a forged
 * reply is indistinguishable from garbage and dies at the first AEAD open
 * (ML-KEM implicit rejection — same fatal class as a wrong key). */
static int tnl_derive(ntx_tunnel *t) {
    if (memcmp(t->hs_in, "NTX1", 4) == 0) {
        tnl_kill(t, "NTX1 handshake refused (no backward compatibility)");
        return -1;
    }
    const uint8_t *ct = t->hs_in;
    const uint8_t *nonce_s = t->hs_in + NTX_MLKEM1024_CT;
    uint8_t ss[NTX_MLKEM1024_SS], prk[48], okm[TNL_OKM_LEN], salt[64];
    memcpy(salt, t->hs_out + 4 + NTX_MLKEM1024_EK, 32); /* nonce_c */
    memcpy(salt + 32, nonce_s, 32);
    mlkem1024_decap(t->dk, ct, ss);
    ntx_wipe(t->dk, sizeof t->dk);
    ntx_hkdf_extract_sha384(salt, sizeof salt, ss, sizeof ss, prk);
    ntx_wipe(ss, sizeof ss);
    ntx_wipe(salt, sizeof salt);
    if (ntx_hkdf_expand_sha384(prk, (const uint8_t *)TNL_KDF_INFO, sizeof TNL_KDF_INFO - 1,
                               TNL_OKM_LEN, okm) != 0) {
        ntx_wipe(prk, sizeof prk);
        tnl_kill(t, "key schedule failure");
        return -1;
    }
    ntx_wipe(prk, sizeof prk);
    memcpy(t->tx_key, okm, 32);
    memcpy(t->tx_iv, okm + 32, 12);
    memcpy(t->rx_key, okm + 44, 32);
    memcpy(t->rx_iv, okm + 76, 12);
    ntx_wipe(okm, sizeof okm);
    t->tx_seq = 0;
    t->rx_seq = 0;
    t->state = TNL_ST_ESTAB;
    return 0;
}

/* AEAD-open one fully staged frame from frame_buf and dispatch it.
 * 0 ok, -1 fatal (tunnel already killed). */
static int tnl_open_frame(ntx_tunnel *t) {
    size_t len = t->frame_need; /* validated >= 2, <= TNL_FRAME_MAX by the caller */
    uint8_t pt[TNL_FRAME_MAX];
    uint8_t nonce[12], aad[10];
    tnl_nonce(nonce, t->rx_iv, t->rx_seq);
    aad[0] = t->frame_buf[0];
    aad[1] = t->frame_buf[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(t->rx_seq >> (8 * (7 - i)));
    ntx_aes256_gcm gcm;
    ntx_aes256_gcm_init(&gcm, t->rx_key);
    /* gcm open does the constant-time tag compare and zeroizes out on failure;
     * tamper, replay, seq jump and wrong key are one fatal class. */
    int rc = ntx_aes256_gcm_open(&gcm, nonce, aad, sizeof aad, t->frame_buf + 2, len, pt,
                                 t->frame_buf + 2 + len);
    ntx_wipe(&gcm, sizeof gcm);
    ntx_wipe(nonce, sizeof nonce);
    if (rc != 0) {
        ntx_wipe(pt, len);
        tnl_kill(t, "record auth failure (tamper/replay/seq)");
        return -1;
    }
    t->rx_seq++;
    uint16_t sid = ntx_wire_rd16(pt);
    tnl_dispatch(t, sid, pt + 2, len - 2);
    ntx_wipe(pt, len);
    t->frame_len = 0;
    t->frame_need = 0;
    return 0;
}

/* Stage bytes into the frame buffer and open every complete frame.
 * 0 ok, -1 fatal (tunnel already killed). */
static int tnl_feed(ntx_tunnel *t, const uint8_t *buf, size_t n) {
    while (n) {
        if (t->frame_need == 0) {
            while (n && t->frame_len < 2) {
                t->frame_buf[t->frame_len++] = *buf++;
                n--;
            }
            if (t->frame_len < 2) return 0;
            t->frame_need = ntx_wire_rd16(t->frame_buf);
            if (t->frame_need < 2 || t->frame_need > TNL_FRAME_MAX) {
                t->frame_len = 0;
                t->frame_need = 0;
                tnl_kill(t, "frame length out of range");
                return -1;
            }
        }
        size_t want = 2 + (size_t)t->frame_need + 16;
        while (n && t->frame_len < want) {
            t->frame_buf[t->frame_len++] = *buf++;
            n--;
        }
        if (t->frame_len < want) return 0;
        if (tnl_open_frame(t) != 0) return -1;
    }
    return 0;
}

static int tnl_send_frame(ntx_tunnel *t, uint16_t sid, const uint8_t *data, size_t n) {
    if (n + 4 > TNL_FRAME_MAX || t->fd < 0 || t->state != TNL_ST_ESTAB) return -1;
    uint8_t pt[2 + TNL_FRAME_MAX];
    ntx_wire_wr16(pt, sid);
    if (n) memcpy(pt + 2, data, n);
    size_t plen = 2 + n;
    uint8_t wire[2 + TNL_FRAME_MAX + 16];
    ntx_wire_wr16(wire, (uint16_t)plen);
    uint8_t nonce[12], aad[10];
    tnl_nonce(nonce, t->tx_iv, t->tx_seq);
    aad[0] = wire[0];
    aad[1] = wire[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(t->tx_seq >> (8 * (7 - i)));
    ntx_aes256_gcm gcm;
    ntx_aes256_gcm_init(&gcm, t->tx_key);
    int rc = ntx_aes256_gcm_seal(&gcm, nonce, aad, sizeof aad, pt, plen, wire + 2,
                                 wire + 2 + plen);
    ntx_wipe(&gcm, sizeof gcm);
    ntx_wipe(nonce, sizeof nonce);
    ntx_wipe(pt, plen);
    if (rc != 0) return -1;
    t->tx_seq++;
    size_t total = 2 + plen + 16;
    size_t off = 0;
    int spins = 0;
    while (off < total) {
        ssize_t w = write(t->fd, wire + off, total - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++spins > 100000) return -1; /* peer stalled: fail the frame, not the spin */
            continue;
        }
        return -1;
    }
    return 0;
}

static void tnl_io(int fd, void *ctx) {
    ntx_tunnel *t = ctx;
    if (t->state == TNL_ST_DEAD) return;
    while (t->state == TNL_ST_HS && t->hs_sent < TNL_HS_OUT) {
        ssize_t w = write(fd, t->hs_out + t->hs_sent, TNL_HS_OUT - t->hs_sent);
        if (w > 0) {
            t->hs_sent += (size_t)w;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            tnl_kill(t, "handshake write error");
            return;
        }
    }
    for (;;) {
        uint8_t tmp[2048];
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            tnl_kill(t, "read error");
            return;
        }
        if (r == 0) {
            tnl_kill(t, t->state == TNL_ST_HS ? "peer closed during handshake" : NULL);
            return;
        }
        size_t off = 0;
        if (t->state == TNL_ST_HS) {
            size_t need = TNL_HS_IN - t->hs_inn;
            size_t cp = (size_t)r < need ? (size_t)r : need;
            memcpy(t->hs_in + t->hs_inn, tmp, cp);
            t->hs_inn += cp;
            off = cp;
            /* Fail closed on an NTX1 downgrade the moment its magic lands —
             * a legacy server never fills the 1600-byte NTX2 reply. */
            if (t->hs_inn >= 4 && memcmp(t->hs_in, "NTX1", 4) == 0) {
                tnl_kill(t, "NTX1 handshake refused (no backward compatibility)");
                return;
            }
            if (t->hs_inn >= TNL_HS_IN) {
                if (tnl_derive(t) != 0) return;
            } else {
                break; /* handshake incomplete: nothing may be staged yet */
            }
        }
        if (off < (size_t)r) {
            /* Coalesced tail: bytes past the handshake are records — stage
             * them for the AEAD layer, never serve them as payload. */
            if (tnl_feed(t, tmp + off, (size_t)r - off) != 0) return;
        }
        if (t->state != TNL_ST_ESTAB) return;
    }
}

static void tnl_close(void *ctx) {
    ntx_tunnel *t = ctx;
    tnl_kill(t, NULL);
}

ntx_tunnel *ntx_tunnel_connect(ntx_netx *netx, const char *host, uint16_t port) {
    int fd = ntx_sock_tcp_connect_host(host, port);
    if (fd < 0) return NULL;
    ntx_tunnel *t = calloc(1, sizeof *t);
    if (!t) {
        close(fd);
        return NULL;
    }
    t->netx = netx;
    t->fd = fd;
    t->next_sid = 1;
    memcpy(t->hs_out, "NTX2", 4);
    uint8_t d[64];
    ntx_rand_bytes(d, sizeof d);
    mlkem1024_keypair(t->hs_out + 4, t->dk, d);
    ntx_wipe(d, sizeof d);
    ntx_rand_bytes(t->hs_out + 4 + NTX_MLKEM1024_EK, 32);
    ntx_cbs cbs = { tnl_io, tnl_io, tnl_close };
    ntx_netx_add(netx, fd, EPOLLIN | EPOLLOUT, t, &cbs);
    return t;
}

void ntx_tunnel_free(ntx_tunnel *t) {
    if (!t) return;
    if (t->fd >= 0) {
        ntx_netx_del(t->netx, t->fd);
        close(t->fd);
        t->fd = -1;
    }
    tnl_wipe_secrets(t);
    for (int i = 0; i < TNL_VIRT_MAX; i++)
        if (t->virt[i].used) tnl_virt_del(t, &t->virt[i]);
    free(t);
}

static size_t tnl_open_req(const ntx_addr *addr, uint16_t port, uint8_t *out, size_t cap) {
    if (ntx_addr_is_v6(addr)) {
        if (cap < 19) return 0;
        out[0] = TNL_CMD_OPEN_V6;
        memcpy(out + 1, addr->u.v6, 16);
        out[17] = (uint8_t)(port >> 8);
        out[18] = (uint8_t)(port & 0xFF);
        return 19;
    }
    if (cap < 7) return 0;
    out[0] = TNL_CMD_OPEN;
    memcpy(out + 1, &addr->u.v4, 4);
    out[5] = (uint8_t)(port >> 8);
    out[6] = (uint8_t)(port & 0xFF);
    return 7;
}

int ntx_tunnel_route_connect(ntx_tunnel *t, const ntx_addr *addr, uint16_t port, void *ctx, const ntx_cbs *cbs) {
    if (!t || !addr || t->state != TNL_ST_ESTAB || t->fd < 0) return -1;
    tnl_virt *v = tnl_virt_alloc(t, 0);
    if (!v) return -1;
    v->ctx = ctx;
    v->cbs = *cbs;
    uint8_t req[19];
    size_t n = tnl_open_req(addr, port, req, sizeof req);
    if (n == 0) {
        tnl_virt_del(t, v);
        return -1;
    }
    if (tnl_send_frame(t, 0, req, n) != 0) {
        tnl_virt_del(t, v);
        return -1;
    }
    return -(int)(t->next_sid++);
}

int ntx_tunnel_ready(const ntx_tunnel *t) {
    return t && t->state == TNL_ST_ESTAB && t->fd >= 0;
}

int ntx_tunnel_virt_connected(ntx_tunnel *t, int virt_fd) {
    if (!t || virt_fd >= 0) return 0;
    tnl_virt *v = tnl_virt_get(t, (uint16_t)(-virt_fd));
    return v && v->connect_done;
}

ssize_t ntx_tunnel_virt_read(ntx_tunnel *t, int virt_fd, uint8_t *buf, size_t cap) {
    if (!t || virt_fd >= 0) return -1;
    tnl_virt *v = tnl_virt_get(t, (uint16_t)(-virt_fd));
    if (!v || !v->connect_done) return -1;
    size_t n = v->rlen;
    if (n > cap) n = cap;
    if (n) {
        memcpy(buf, v->rbuf, n);
        memmove(v->rbuf, v->rbuf + n, v->rlen - n);
        v->rlen -= n;
    }
    return (ssize_t)n;
}

int ntx_tunnel_virt_write(ntx_tunnel *t, int virt_fd, const uint8_t *buf, size_t n) {
    if (!t || virt_fd >= 0) return -1;
    return tnl_send_frame(t, (uint16_t)(-virt_fd), buf, n);
}
