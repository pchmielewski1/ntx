#include "ntx_proxy.h"
#include "ntx_sock.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif

#define PROXY_ST_GW_PENDING (-2)

static int proxy_send_all(int fd, const uint8_t *d, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = send(fd, d + off, n - off, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return -1;
            return -2;
        }
        off += (size_t)r;
    }
    return 0;
}

static int proxy_recv_more(ntx_proxy *p) {
    size_t space = sizeof p->buf - p->blen;
    if (space == 0) return -1;
    ssize_t r = recv(p->fd, p->buf + p->blen, space, 0);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    if (r == 0) return -1;
    p->blen += (size_t)r;
    return 1;
}

static int proxy_parse_ar(const ntx_proxy *p) {
    if (p->blen < 4) return 0;
    if (p->buf[0] != 0x05) return -1;
    if (p->buf[1] != 0x00) return -1;
    size_t bnd;
    switch (p->buf[3]) {
    case 0x01:
        bnd = 4;
        break;
    case 0x03:
        if (p->blen < 5) return 0;
        bnd = 1 + (size_t)p->buf[4];
        break;
    case 0x04:
        bnd = 16;
        break;
    default:
        return -1;
    }
    if (p->blen < 4 + bnd + 2) return 0;
    return 1;
}

void ntx_proxy_init(ntx_proxy *p, int fd, const ntx_addr *addr, uint16_t port, void *app_ctx,
                    void (*app_r)(int fd, void *ctx),
                    void (*app_w)(int fd, void *ctx),
                    void (*app_cl)(void *ctx)) {
    memset(p, 0, sizeof *p);
    p->fd = fd;
    p->addr = *addr;
    p->port = port;
    p->app_ctx = app_ctx;
    p->app_r = app_r;
    p->app_w = app_w;
    p->app_cl = app_cl;
    p->st = PROXY_ST_GW_PENDING;
}

int ntx_proxy_step(ntx_proxy *p, int readable) {
    if (p->st == -1) return -1;
    if (p->st == PROXY_ST_GW_PENDING) {
        uint8_t gw[3] = {0x05, 0x01, 0x00};
        int rc = proxy_send_all(p->fd, gw, 3);
        if (rc == -1) return 0;
        if (rc != 0) {
            p->st = -1;
            return -1;
        }
        p->st = 0;
    }
    if (p->st == 0) {
        if (!readable) return 0;
        int rc = proxy_recv_more(p);
        if (rc < 0) {
            p->st = -1;
            return -1;
        }
        if (rc == 0) return 0;
        if (p->blen < 2) return 0;
        if (p->buf[0] != 0x05 || p->buf[1] != 0x00) {
            p->st = -1;
            return -1;
        }
        p->blen = 0;
        p->st = 1;
    }
    if (p->st == 1) {
        uint8_t aq[22];
        size_t an;
        aq[0] = 0x05;
        aq[1] = 0x01;
        aq[2] = 0x00;
        if (ntx_addr_is_v6(&p->addr)) {
            aq[3] = 0x04;
            memcpy(aq + 4, p->addr.u.v6, 16);
            aq[20] = (uint8_t)(p->port >> 8);
            aq[21] = (uint8_t)(p->port & 0xFF);
            an = 22;
        } else {
            aq[3] = 0x01;
            memcpy(aq + 4, &p->addr.u.v4, 4);
            aq[8] = (uint8_t)(p->port >> 8);
            aq[9] = (uint8_t)(p->port & 0xFF);
            an = 10;
        }
        int rc = proxy_send_all(p->fd, aq, an);
        if (rc == -1) return 0;
        if (rc != 0) {
            p->st = -1;
            return -1;
        }
        p->st = 2;
        if (!readable) return 0;
    }
    if (p->st == 2) {
        if (!readable) return 0;
        int rc = proxy_recv_more(p);
        if (rc < 0) {
            p->st = -1;
            return -1;
        }
        if (rc == 0) return 0;
        int ok = proxy_parse_ar(p);
        if (ok < 0) {
            p->st = -1;
            return -1;
        }
        if (ok == 0) return 0;
        p->st = 3;
        return 1;
    }
    if (p->st == 3) return 1;
    return 0;
}

int ntx_proxy_done(const ntx_proxy *p) {
    return p->st == 3 ? 1 : 0;
}

uint16_t ntx_proxy_local_port(int fd) {
    return ntx_sock_local_port(fd);
}

int ntx_proxy_parse_spec(const char *spec, ntx_config *cfg, char *hostbuf, size_t hcap) {
    const char *p = spec;
    if (strncmp(p, "socks5:", 7) == 0) p += 7;
    size_t i = 0;
    while (*p && *p != ':' && i + 1 < hcap) hostbuf[i++] = *p++;
    hostbuf[i] = 0;
    if (*p != ':') return -1;
    p++;
    /* the port must be the whole remainder: "http:127.0.0.1:8080" used to parse as
       host "http", port 127 (trailing text ignored) and silently configure nonsense */
    char *pend = 0;
    long pr = strtol(p, &pend, 10);
    if (pend == p || *pend || pr <= 0 || pr > 65535) return -1;
    cfg->proxy = 1;
    cfg->socks5 = 1;
    cfg->proxy_host = hostbuf;
    cfg->proxy_port = (uint16_t)pr;
    return 0;
}
