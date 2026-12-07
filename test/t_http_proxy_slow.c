#define NTX_WITH_SHA384 1 /* SHA-384 sections: Task 8 macro contract */
/* ntx_http_get_range https:// branch (mock handshake + read
   hook; SOCKS5 proxy — http_connect is already proxy-aware; webseed
   range 206; unified handshake 1.3-first + ALPN http/1.1 only) */
#define NTX_HTTP_TEST_HOOKS
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <time.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ui/ntx_diag.c"
#include "../src/crypto/ntx_sha1.c"
#include "../src/crypto/ntx_sha256.c"
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/crypto/ntx_aes.c"
#include "../src/crypto/ntx_rng.c"
#include "../src/crypto/ntx_bignum.c"
#include "../src/net/ntx_tls_rec.c"
#include "support/pqc_link.inc"
#include "../src/net/ntx_tls13.c"
#include "../src/net/ntx_addr.c"
#include "../src/net/ntx_sock.c"
#include "../src/net/ntx_proxy.c"
#include "../src/proto/ntx_http_url.c"
#include "../src/proto/ntx_https.c"
#include "../src/proto/ntx_https_pin.c"
#include "../src/proto/ntx_bencode.c"
#include "../src/proto/ntx_tracker.c"
#include "../src/proto/ntx_http.c"

#include "../src/proto/ntx_share_trackers.c"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif

/* A real SOCKS5 proxy takes milliseconds to answer.  http_connect used to spin 64 non-blocking steps in
 * microseconds and then give up (and left the socket non-blocking for the HTTP read), so HTTP(S) trackers and
 * DoH never worked through --proxy.  This proxy waits before every reply, then tunnels a canned response. */

static int fail(const char *m) {
    printf("FAIL %s\n", m);
    return 1;
}

static int recv_all(int fd, uint8_t *b, size_t n) {
    size_t got = 0;
    while (got < n) {
        struct pollfd pf = {fd, POLLIN, 0};
        if (poll(&pf, 1, 3000) <= 0) return -1;
        ssize_t r = recv(fd, b + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static void nap(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static volatile int g_ok_connect;

/* https-only posture (Task 11): the plaintext http:// leg is gone, so the
 * slow-proxy check runs the https branch with a mock handshake + read hook.
 * What stays under test is http_connect's SOCKS5 negotiation against a proxy
 * that answers slowly (g_ok_connect + the nap()s in slow_socks). */
static int mock_sv[2] = {-1, -1};

static int mock_hs_tunnel(const char *host, uint16_t port, ntx_tls *out) {
    (void)host;
    (void)port;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, mock_sv) != 0) return NTX_TLS_FAIL;
    out->fd = mock_sv[0];
    out->ready = 1;
    {
        uint8_t secret[48];
        memset(secret, 0x42, sizeof secret);
        ntx_tls13_cnsa_dir_init(&out->w, secret);
        ntx_tls13_cnsa_dir_init(&out->r, secret);
    }
    memcpy(out->alpn, "http/1.1", 8);
    return 0;
}

static const char fx_resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nd8:2e";
static size_t fx_off;

static ssize_t mock_read_fx(ntx_tls *t, void *buf, size_t n) {
    size_t k;
    (void)t;
    if (fx_off >= sizeof fx_resp - 1) return 0;
    k = sizeof fx_resp - 1 - fx_off;
    if (k > n) k = n;
    memcpy(buf, fx_resp + fx_off, k);
    fx_off += k;
    return (ssize_t)k;
}

static void *slow_socks(void *arg) {
    int lfd = *(int *)arg;
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) return NULL;
    uint8_t b[64];
    nap(150);
    if (recv_all(fd, b, 3) != 0) goto out;
    nap(150);
    {
        uint8_t am[2] = {5, 0};
        if (send(fd, am, 2, MSG_NOSIGNAL) != 2) goto out;
    }
    if (recv_all(fd, b, 10) != 0) goto out;
    g_ok_connect = (b[3] == 1);
    nap(150);
    {
        uint8_t ar[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        if (send(fd, ar, 10, MSG_NOSIGNAL) != 10) goto out;
    }
    {
        char rq[1024];
        struct pollfd pf = {fd, POLLIN, 0};
        if (poll(&pf, 1, 3000) <= 0) goto out;
        (void)!recv(fd, rq, sizeof rq, 0);
        nap(100);
        static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nd8:2e";
        (void)!send(fd, resp, sizeof resp - 1, MSG_NOSIGNAL);
    }
out:
    close(fd);
    return NULL;
}

int main(void) {
    int lfd = ntx_sock_tcp4();
    uint16_t pport = ntx_sock_bind0(lfd);
    if (lfd < 0 || pport == 0 || ntx_sock_listen(lfd, 4) != 0) return fail("listen");
    fcntl(lfd, F_SETFL, fcntl(lfd, F_GETFL) & ~O_NONBLOCK); /* the mock proxy thread blocks in accept() */
    pthread_t th;
    pthread_create(&th, NULL, slow_socks, &lfd);
    ntx_http_set_proxy("127.0.0.1", pport);
    uint8_t out[64];
    size_t n = 0;
    fx_off = 0;
    ntx_https_test_set_handshake(mock_hs_tunnel);
    ntx_https_test_set_read(mock_read_fx);
    int rc = ntx_http_get("https://127.0.0.1:6969/announce", out, sizeof out, &n);
    ntx_https_test_reset_hooks();
    if (mock_sv[0] >= 0) close(mock_sv[0]);
    if (mock_sv[1] >= 0) close(mock_sv[1]);
    mock_sv[0] = mock_sv[1] = -1;
    ntx_http_clear_proxy();
    pthread_join(th, NULL);
    close(lfd);
    if (!g_ok_connect) return fail("proxy never saw CONNECT");
    if (rc != 0 || n != 5 || memcmp(out, "d8:2e", 5) != 0) return fail("slow_proxy_http_get");
    printf("PASS slow_proxy_http_get\n");
    printf("ALL PASS\n");
    return 0;
}
