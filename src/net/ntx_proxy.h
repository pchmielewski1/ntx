#ifndef NTX_PROXY_H
#define NTX_PROXY_H

#include <stddef.h>
#include <stdint.h>

#include "../core/ntx_config.h"
#include "ntx_addr.h"

typedef struct {
    int st;
    uint8_t buf[512];
    size_t blen;
    ntx_addr addr;
    uint16_t port;
    int fd;
    void *app_ctx;
    void (*app_r)(int fd, void *ctx);
    void (*app_w)(int fd, void *ctx);
    void (*app_cl)(void *ctx);
} ntx_proxy;

void ntx_proxy_init(ntx_proxy *p, int fd, const ntx_addr *addr, uint16_t port, void *app_ctx,
                    void (*app_r)(int fd, void *ctx),
                    void (*app_w)(int fd, void *ctx),
                    void (*app_cl)(void *ctx));
int ntx_proxy_step(ntx_proxy *p, int readable);
int ntx_proxy_done(const ntx_proxy *p);
uint16_t ntx_proxy_local_port(int fd);

/* ntx_proxy_parse_spec is implemented in ntx_proxy.c
 * (SOCKS glue: route_connect_proxy/proxy_fail_close/proxy_io_cb stays in ntx_netx.c —
 *  it references private types of ntx_netx.c: ntx_connect_ctx, n->fds, n->cfg) */
int ntx_proxy_parse_spec(const char *spec, ntx_config *cfg, char *hostbuf, size_t hcap);

#endif
