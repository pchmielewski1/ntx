/* No global state: url parser is pure, ntx_be_free releases the tree each iteration. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../src/ui/ntx_diag.c"
#include "../../src/crypto/ntx_sha1.c"
#include "../../src/crypto/ntx_sha256.c"
#include "../../src/crypto/ntx_hmac.c"
#include "../../src/crypto/ntx_hkdf.c"
#include "../../src/crypto/ntx_aes.c"
#include "../../src/crypto/ntx_rng.c"
#include "../../src/crypto/ntx_bignum.c"
#include "../../src/net/ntx_tls_rec.c"
#include "../../src/net/ntx_tls13.c"
#include "../../src/net/ntx_addr.c"
#include "../../src/net/ntx_sock.c"
#include "../../src/net/ntx_proxy.c"
#include "../../src/proto/ntx_http_url.c"
#include "../../src/proto/ntx_https.c"
#include "../../src/proto/ntx_https_pin.c"
#include "../../src/proto/ntx_bencode.c"
#include "../../src/proto/ntx_tracker.c"
#include "../../src/proto/ntx_http.c"

/* Link-only stubs: the CNSA TLS 1.3 functions compile out without
 * NTX_WITH_SHA384 (Task 11 gate) and the parse paths under fuzz never reach a
 * handshake. Fail-closed returns, so any accidental reach into the transport
 * is a visible error. The SHA-384 oneshot is the real one (ntx_sha512.c is
 * dependency-free) so ntx_tls_spki_sha384's pin compare path stays real. */
#include <sys/types.h>
void ntx_tls_init(ntx_tls *t) { (void)t; }
int ntx_tls_handshake_ex(ntx_tls *t, int fd, const char *sni,
                         const uint8_t pins[][48], int npins, int io_timeout_sec,
                         const char *const alpn_list[], int nalpn) {
    (void)t; (void)fd; (void)sni; (void)pins; (void)npins; (void)io_timeout_sec;
    (void)alpn_list; (void)nalpn;
    return -1;
}
ssize_t ntx_tls_write(ntx_tls *t, const void *buf, size_t n) {
    (void)t; (void)buf; (void)n;
    return -1;
}
ssize_t ntx_tls_read(ntx_tls *t, void *buf, size_t n) {
    (void)t; (void)buf; (void)n;
    return -1;
}
void ntx_tls_close(ntx_tls *t) { (void)t; }
#define K sha512_K
#include "../../src/crypto/ntx_sha512.c"
#undef K

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len) {
    uint8_t buf[4352];
    size_t n = len < sizeof buf - 1 ? len : sizeof buf - 1;
    ntx_http_url_parts parts;
    uint32_t ip, interval, seeders, leechers;
    uint8_t ips4[256];
    uint16_t ports4[64];
    uint8_t ips6[32][16];
    uint16_t ports6[32];
    char err[128];
    ntx_be be;
    size_t consumed = 0;

    memcpy(buf, data, n);
    buf[n] = 0;
    ntx_http_url_parse((const char *)buf, &parts);
    http_parse_ipv4((const char *)buf, n, &ip);
    if (ntx_be_parse(data, len, &be, &consumed, 32, (size_t)(1 << 20)) == 0) {
        http_parse_dict(&be, &interval, &seeders, &leechers, ips4, ports4, 64, err, sizeof err);
        http_parse_dict_ex(&be, &interval, &seeders, &leechers, ips4, ports4, 64,
                           ips6, ports6, 32, err, sizeof err);
        ntx_be_free(&be);
    }
    return 0;
}
