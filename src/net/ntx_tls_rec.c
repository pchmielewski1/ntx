#include "ntx_tls_rec.h"

/* Shared socket I/O, fetch budget, and SPKI pin helpers for the CNSA TLS 1.3
   client (ntx_tls13.c) — split out of ntx_tls.c, which Task 11 deleted
   together with the TLS 1.2 record layer and PRF. */

#include "../crypto/ntx_sha512.h"
#include "../core/ntx_time.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int ntx_tls_pin_stderr;

int io_read(int fd, void *buf, size_t n) {
    uint8_t *p = buf;
    size_t g = 0;
    while (g < n) {
        /* R38: a server that drips one byte per timeout would never trip the socket
         * timeout on its own, so the budget is re-checked (and re-armed) per read. */
        if (!ntx_tls_budget_arm(fd)) return -1;
        ssize_t r = read(fd, p + g, n - g);
        if (r == 0) return -1;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        g += (size_t)r;
    }
    return 0;
}

int io_write(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t s = 0;
    while (s < n) {
        if (!ntx_tls_budget_arm(fd)) return -1;
        ssize_t w = write(fd, p + s, n - s);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        s += (size_t)w;
    }
    return 0;
}

void to_hex(char *dst, size_t dstsz, const uint8_t *b, size_t n) {
    static const char *H = "0123456789abcdef";
    size_t o = 0;
    for (size_t i = 0; i < n && o + 2 < dstsz; i++) {
        dst[o++] = H[b[i] >> 4];
        dst[o++] = H[b[i] & 15];
    }
    if (o < dstsz) dst[o] = '\0';
}

void peer_ip_str(int fd, char *out, size_t outsz) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    out[0] = 0;
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return;
    if (ss.ss_family == AF_INET) {
        inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, out, (socklen_t)outsz);
    }
}

/* R38: wall-clock budget for one synchronous fetch. The TLS record layer is where a
 * tracker that accepts the connection and then answers nothing actually blocks, so the
 * budget lives here: the caller sets an absolute deadline and every read/write re-arms
 * the socket timeout to fit what is left, so no single fetch can run past it. 0 = no
 * bound (DoH, the golden TLS replay tests, everything that never sets one). */
static uint64_t g_io_deadline_ms;
static uint64_t g_pre_reply_ms; /* V01: tighter leg for resolve/connect/handshake, 0 = none */

/* The leg that is actually in force: the tighter of the two, 0 = unbounded. */
static uint64_t budget_deadline(void) {
    if (!g_io_deadline_ms) return 0;
    if (!g_pre_reply_ms || g_pre_reply_ms > g_io_deadline_ms) return g_io_deadline_ms;
    return g_pre_reply_ms;
}

void ntx_tls_set_io_deadline_ms(uint64_t abs_ms) {
    g_io_deadline_ms = abs_ms;
    g_pre_reply_ms = 0; /* a stale leg must not shorten the next fetch */
}

void ntx_tls_set_pre_reply_deadline_ms(uint64_t abs_ms) {
    if (!g_io_deadline_ms) return; /* nothing armed: the fetch has no budget to leg */
    g_pre_reply_ms = abs_ms;
}

void ntx_tls_enter_reply_phase(void) { g_pre_reply_ms = 0; }

long ntx_tls_budget_left_ms(void) {
    uint64_t d = budget_deadline();
    if (!d) return LONG_MAX; /* unbounded */
    int64_t left = (int64_t)d - (int64_t)ntx_mono_ms();
    return left > 0 ? (long)left : 0;
}

int ntx_tls_budget_arm(int fd) {
    uint64_t d = budget_deadline();
    if (!d) return 1;
    int64_t left = (int64_t)d - (int64_t)ntx_mono_ms();
    if (left <= 0) return 0;
    struct timeval tv = { .tv_sec = (time_t)(left / 1000), .tv_usec = (suseconds_t)(left % 1000 * 1000) };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return 1;
}

void sock_timeouts(int fd, int sec) {
    if (sec <= 0) sec = 15;
    long ms = (long)sec * 1000;
    /* R38: never arm a timeout that outlives the fetch's own budget, or the last
     * read of a dead tracker would still hold the loop for its full 15 s. */
    if (g_io_deadline_ms) {
        long left = ntx_tls_budget_left_ms();
        if (left < 1) left = 1;
        if (left < ms) ms = left;
    }
    struct timeval tv = { .tv_sec = (time_t)(ms / 1000), .tv_usec = (suseconds_t)(ms % 1000 * 1000) };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* ---- minimal DER: locate the SubjectPublicKeyInfo of a leaf certificate ---- */

static int der_tl(const uint8_t *p, size_t n, size_t *hdr, size_t *len) {
    if (n < 2) return -1;
    if (!(p[1] & 0x80)) {
        *hdr = 2;
        *len = p[1];
        return (*hdr + *len <= n) ? 0 : -1;
    }
    size_t nl = (size_t)(p[1] & 0x7f);
    if (nl < 1 || nl > 3 || 2 + nl > n) return -1;
    size_t L = 0;
    for (size_t i = 0; i < nl; i++) L = (L << 8) | p[2 + i];
    *hdr = 2 + nl;
    *len = L;
    return (*hdr + *len <= n) ? 0 : -1;
}

static int der_tag(const uint8_t *p, size_t n, uint8_t tag, size_t *hdr, size_t *len) {
    if (n < 1 || p[0] != tag) return -1;
    return der_tl(p, n, hdr, len);
}

static int der_skip(const uint8_t **pp, size_t *n) {
    size_t hdr, len;
    if (*n < 1) return -1;
    if (der_tl(*pp, *n, &hdr, &len) != 0) return -1;
    *pp += hdr + len;
    *n -= hdr + len;
    return 0;
}

static int find_spki(const uint8_t *cert, size_t cert_len, const uint8_t **spki, size_t *spki_len) {
    size_t hdr, len;
    const uint8_t *p = cert;
    size_t n = cert_len;
    if (der_tag(p, n, 0x30, &hdr, &len) != 0) return -1;
    p += hdr;
    n = len;
    if (der_tag(p, n, 0x30, &hdr, &len) != 0) return -1;
    const uint8_t *tbs = p + hdr;
    size_t tn = len;
    if (tn >= 1 && tbs[0] == 0xa0) {
        if (der_skip(&tbs, &tn) != 0) return -1;
    }
    for (int i = 0; i < 5; i++) {
        if (der_skip(&tbs, &tn) != 0) return -1;
    }
    if (der_tag(tbs, tn, 0x30, &hdr, &len) != 0) return -1;
    *spki = tbs;
    *spki_len = hdr + len;
    return 0;
}

int ntx_tls_spki_sha384(const uint8_t *cert_der, size_t cert_len, uint8_t out[48]) {
    const uint8_t *spki;
    size_t spki_len;
    if (!cert_der || !out || find_spki(cert_der, cert_len, &spki, &spki_len) != 0) return -1;
    ntx_sha384_oneshot(spki, spki_len, out);
    return 0;
}

int ntx_tls_spki_from_cert(const uint8_t *cert_der, size_t cert_len,
                           const uint8_t **spki, size_t *spki_len) {
    return find_spki(cert_der, cert_len, spki, spki_len);
}
