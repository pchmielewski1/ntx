#ifndef NTX_NETX_H
#define NTX_NETX_H

#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>
#include "ntx_addr.h"
#include "../core/ntx_config.h"

typedef struct ntx_netx ntx_netx;
typedef struct ntx_tunnel ntx_tunnel;

typedef void (*ntx_cb_rw)(int fd, void *ctx);
typedef void (*ntx_cb_close)(void *ctx);
typedef void (*ntx_cb_timer)(void *arg);
typedef void (*ntx_cb_accept)(ntx_netx *n, int peer_fd, void *ctx);

typedef struct {
    ntx_cb_rw r;
    ntx_cb_rw w;
    ntx_cb_close cl;
} ntx_cbs;

ntx_netx *ntx_netx_init(const ntx_config *cfg);
void ntx_netx_free(ntx_netx *n);
void ntx_netx_run(ntx_netx *n);
void ntx_netx_run_once(ntx_netx *n, int timeout_ms);
void ntx_netx_quit(ntx_netx *n);
void ntx_netx_add(ntx_netx *n, int fd, uint32_t ev, void *ctx, const ntx_cbs *cbs);
void ntx_netx_del(ntx_netx *n, int fd);
void ntx_netx_mod(ntx_netx *n, int fd, uint32_t ev);
void ntx_netx_timer(ntx_netx *n, uint32_t ms, ntx_cb_timer cb, void *arg);
/* Remove every pending (cb, arg) timer still sitting in the heap: an owner
 * that frees the callback's context must cancel first, or a later run_once
 * fires into freed memory. */
void ntx_netx_timer_cancel(ntx_netx *n, ntx_cb_timer cb, void *arg);
/* Connect to a peer: port in host order, addr in network order (v4 or v6).
 * Both families reach every egress path: raw, SOCKS (ATYP 0x04) and tunnel
 * (OPEN_V6 cmd=3); a family the chosen transport cannot serve falls through to
 * the next. (The legacy UDP-transport dial was removed in Task 11.) */
int ntx_netx_route_connect(ntx_netx *n, const ntx_addr *addr, uint16_t port, void *ctx, const ntx_cbs *cbs);
int ntx_netx_route_connect_tcp(ntx_netx *n, const ntx_addr *addr, uint16_t port, void *ctx, const ntx_cbs *cbs);
void ntx_netx_set_accept(ntx_netx *n, ntx_cb_accept cb, void *ctx);
uint16_t ntx_netx_port(const ntx_netx *n);
/* IPv6 listen port (host order); 0 = no v6 listen socket. */
uint16_t ntx_netx_port6(const ntx_netx *n);
/* Shared per-family UDP owner: the netx-owned datagram socket
 * bound to the listen port that DHT rides, demultiplexed by first
 * byte. Returns the fd, or -1 when the bind collided (fail-soft: DHT runs on
 * its own socket). */
int ntx_netx_udp4_fd(const ntx_netx *n);
/* IPv6 sibling of the shared owner: the netx-owned AF_INET6
 * datagram socket bound to the same listen port with IPV6_V6ONLY=1. -1 when
 * IPv6 is unavailable in the environment or the bind collided. v4-mapped peers
 * never appear here — V6ONLY keeps ::/0 v6-only and every v4 peer arrives on
 * the v4 socket, normalised by ntx_addr_from_sockaddr. */
int ntx_netx_udp6_fd(const ntx_netx *n);
/* Shared-socket classifier counters (any arg NULL to skip). demux_drop counts
 * datagrams whose first byte is not a DHT bencode start — the demux_unknown
 * class. */
void ntx_netx_demux_stats(const ntx_netx *n, uint64_t *dht, uint64_t *drop);
ssize_t ntx_netx_read(ntx_netx *n, int fd, uint8_t *buf, size_t cap);
ssize_t ntx_netx_write(ntx_netx *netx, int fd, const uint8_t *buf, size_t len);
int ntx_netx_peer_connected(ntx_netx *n, int fd);

/* Shared-socket datagram classification (BEP5): pure first-byte
 * table — 'd'/'l'/'i' → bencode DHT; everything else (incl. empty) →
 * NTX_UDP_DROP. No I/O. (The legacy UDP-transport header class went with the
 * transport in Task 11.) */
typedef enum { NTX_UDP_DHT = 1, NTX_UDP_DROP = 0 } ntx_udp_kind;
ntx_udp_kind ntx_udp_classify(const uint8_t *pkt, size_t n);

#endif
