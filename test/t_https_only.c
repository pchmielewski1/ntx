/* Task 11: https-only posture.
 *
 *   1. http:// tracker / webseed / fetch URLs are rejected outright —
 *      ntx_http_get_range() refuses the plaintext scheme with NTX_HTTP_E_SCHEME
 *      before touching DNS or a socket, and ntx_tracker_url_allowed() accepts
 *      only https:// (and udp://, which is not HTTP at all).
 *   2. A magnet whose trackers are ALL http:// is an error at add time
 *      (ntx_session_add_magnet returns -1): no silent zero-tracker slot.
 *   3. DoH stays fail-closed: with the DoH implementation failing (the weak
 *      stub in ntx_sock.c is the failing DoH here — ntx_doh.c is NOT linked),
 *      ntx_sock_resolve() returns a resolve error. There is no plaintext DNS
 *      fallback: resolve of a hostname never succeeds without DoH.
 */
#define _GNU_SOURCE
#define NTX_WITH_SHA384 1 /* SHA-384 sections: Task 8 macro contract */
#include "../src/core/ntx_session.c"
#include "../src/core/ntx_session_trk.c"
#include "../src/core/ntx_session_peer.c"
#include "../src/core/ntx_pex_tx.c"
#include "../src/core/ntx_session_data.c"
#include "../src/core/ntx_torrent.c"
#include "../src/core/ntx_torrent_meta.c"
#include "../src/core/ntx_torrent_v2.c"
#include "../src/core/ntx_torrent_v2_layers.c"
#include "../src/core/ntx_merkle.c"
#include "../src/core/ntx_hash_msg.c"
#include "../src/core/ntx_peer.c"
#include "../src/core/ntx_store.c"
#include "../src/net/ntx_netx.c"
#include "../src/net/ntx_sock.c"
#include "../src/net/ntx_addr.c"
#include "../src/net/ntx_proxy.c"
#include "../src/net/ntx_tunnel.c"
#include "../src/crypto/ntx_aes.c"
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_sha256.c"
#include "../src/proto/ntx_bencode.c"
#include "../src/crypto/ntx_sha1.c"
#include "../src/crypto/ntx_rng.c"
#include "../src/proto/ntx_nsec.c"
#include "../src/crypto/ntx_sha3.c"
#include "../src/crypto/ntx_mlkem.c"
#undef Q
#undef K
#undef MU1
#undef INV128_MONT
#define ZT ntx_mldsa_ZT
#include "../src/crypto/ntx_mldsa.c"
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
#include "../src/crypto/ntx_bignum.c"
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
#include "../src/crypto/ntx_p384.c"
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
#include "../src/crypto/ntx_sha512.c"
#undef K
#include "../src/proto/ntx_ext.c"
#include "../src/proto/ntx_pex.c"
#include "../src/proto/ntx_http.c"
#include "../src/proto/ntx_http_url.c"
#include "../src/proto/ntx_https.c"
#include "../src/proto/ntx_https_pin.c"
#include "../src/net/ntx_tls_rec.c"
#include "../src/net/ntx_tls13.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/proto/ntx_tracker.c"
#include "../src/proto/ntx_magnet.c"
#include "../src/proto/ntx_dht_rt.c"
#include "../src/proto/ntx_dht_lookup.c"
#include "../src/proto/ntx_dht_tid.c"
#include "../src/proto/ntx_dht_token.c"
#include "../src/proto/ntx_dht_msg.c"
#include "../src/proto/ntx_dht.c"
#include "../src/ui/ntx_diag.c"

/* split-out module sources, included directly */
#include "../src/core/ntx_session_stats.c"
#include "../src/core/ntx_pieceblk.c"
#include "../src/core/ntx_session_webseed.c"
#include "../src/core/ntx_session_pex.c"
#include "../src/core/ntx_session_meta.c"
#include "../src/core/ntx_session_vlog.c"
#include "../src/core/ntx_session_pe.c"
#include "../src/core/ntx_session_bt_hs.c"
#include "../src/proto/ntx_btmsg.c"
#include "../src/proto/ntx_utmeta.c"

#include "../src/core/ntx_share.c"
#include "../src/core/ntx_share_meta.c"
#include "../src/core/ntx_share_out.c"
#include "../src/core/ntx_session_priv.c"
#include "../src/core/ntx_session_portmap.c"
#include "../src/proto/ntx_share_trackers.c"
#include "../src/proto/ntx_pcp.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *IH = "0123456789abcdef0123456789abcdef01234567";

static int fail(const char *name) {
    fprintf(stderr, "FAIL %s\n", name);
    exit(1);
}

/* No announce may reach the network from this test: stub the HTTP getter.
 * It must never even be called with an http:// URL. */
static int stub_http_calls;
static char stub_http_last[512];
static int stub_http_get(const char *url, uint8_t *out, size_t cap, size_t *out_n) {
    (void)out; (void)cap; (void)out_n;
    stub_http_calls++;
    snprintf(stub_http_last, sizeof stub_http_last, "%s", url ? url : "");
    return -1;
}

static ntx_session *mk(ntx_netx **n) {
    static ntx_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.store_dir = "downloads";
    cfg.port_lo = 6881;
    cfg.port_hi = 6891;
    cfg.max_peers = 50;
    cfg.dht = 0;
    *n = ntx_netx_init(&cfg);
    if (!*n) fail("netx_init");
    ntx_session *s = ntx_session_init(*n, &cfg);
    if (!s) fail("session_init");
    return s;
}

/* ---- 1. plaintext HTTP is refused at the fetch choke point ---- */
static void test_http_scheme_refused(void) {
    uint8_t buf[64];
    size_t n = 0;
    if (ntx_http_get_range("http://tracker.invalid/announce", 0, 0, buf, sizeof buf, &n) !=
        NTX_HTTP_E_SCHEME)
        fail("http_get_range_plain_refused");
    if (ntx_http_get("http://tracker.invalid/announce", buf, sizeof buf, &n) != NTX_HTTP_E_SCHEME)
        fail("http_get_plain_refused");
    if (ntx_http_get_range("http://webseed.invalid/f", 0, 16, buf, sizeof buf, &n) !=
        NTX_HTTP_E_SCHEME)
        fail("webseed_plain_refused");
    /* Unsupported schemes keep the plain -1 transport error, not the scheme code. */
    if (ntx_http_get("ftp://x/y", buf, sizeof buf, &n) == 0) fail("ftp_accepted");
    printf("PASS http scheme refused at ntx_http_get_range\n");
}

/* ---- 2. tracker URL policy: https-only for HTTP, udp:// unaffected ---- */
static void test_tracker_url_allowed(void) {
    if (!ntx_tracker_url_allowed("https://tracker.example.com/announce"))
        fail("https_allowed");
    if (!ntx_tracker_url_allowed("udp://tracker.example.com:6969/announce"))
        fail("udp_allowed");
    if (ntx_tracker_url_allowed("http://tracker.example.com/announce"))
        fail("http_rejected");
    if (ntx_tracker_url_allowed("HTTP://tracker.example.com/announce"))
        fail("http_upper_rejected");
    if (ntx_tracker_url_allowed("ftp://x/y")) fail("ftp_rejected");
    if (ntx_tracker_url_allowed("")) fail("empty_rejected");
    if (ntx_tracker_url_allowed(NULL)) fail("null_rejected");
    printf("PASS tracker URL policy (https/udp only)\n");
}

/* ---- 3. magnet with only http:// trackers -> error ---- */
static void test_magnet_all_http_trackers(void) {
    ntx_netx *n;
    ntx_session *s = mk(&n);
    strk_http_get = stub_http_get;

    char mag[1024];
    snprintf(mag, sizeof mag, "magnet:?xt=urn:btih:%s&dn=x"
             "&tr=http%%3A%%2F%%2Ft1.invalid%%2Fannounce"
             "&tr=http%%3A%%2F%%2Ft2.invalid%%2Fannounce", IH);
    if (ntx_session_add_magnet(s, mag) != -1) fail("all_http_magnet_error");
    if (s->n_tts != 0) fail("all_http_magnet_no_slot");

    /* Mixed: the https tracker survives, the http one is dropped. */
    snprintf(mag, sizeof mag, "magnet:?xt=urn:btih:%s&dn=y"
             "&tr=http%%3A%%2F%%2Ft1.invalid%%2Fannounce"
             "&tr=https%%3A%%2F%%2Ft2.invalid%%2Fannounce", IH);
    if (ntx_session_add_magnet(s, mag) != 0) fail("mixed_magnet_ok");
    int slot = s->n_tts - 1;
    if (s->trk_n[slot] != 1) fail("mixed_magnet_one_tracker");
    if (strncmp(s->trk_urls[slot][0], "https://", 8) != 0) fail("mixed_keeps_https");
    if (stub_http_calls > 0 && strncmp(stub_http_last, "http://", 7) == 0)
        fail("plain_announce_dispatched");

    /* A tracker-less magnet still works (DHT is the discovery path). */
    snprintf(mag, sizeof mag, "magnet:?xt=urn:btih:%s&dn=z", IH);
    if (ntx_session_add_magnet(s, mag) != 0) fail("trackerless_magnet_ok");

    /* http:// webseed is dropped (not an error), https:// webseed kept. */
    snprintf(mag, sizeof mag, "magnet:?xt=urn:btih:%s&dn=w&ws=http%%3A%%2F%%2Fw.invalid%%2Ff", IH);
    if (ntx_session_add_magnet(s, mag) != 0) fail("http_ws_magnet_ok");
    if (s->tts[s->n_tts - 1].has_webseed) fail("http_ws_dropped");
    snprintf(mag, sizeof mag, "magnet:?xt=urn:btih:%s&dn=w&ws=https%%3A%%2F%%2Fw.invalid%%2Ff", IH);
    if (ntx_session_add_magnet(s, mag) != 0) fail("https_ws_magnet_ok");
    if (!s->tts[s->n_tts - 1].has_webseed) fail("https_ws_kept");

    ntx_session_free(s);
    ntx_netx_free(n);
    printf("PASS magnet https-only tracker/webseed policy\n");
}

/* ---- 4. DoH fail-closed: no plaintext DNS fallback ----
 * ntx_doh.c is deliberately NOT linked: the weak stubs in ntx_sock.c stand in
 * for a DoH resolver that fails every query. A hostname must then never
 * resolve — no getaddrinfo path exists to fall back to. */
static void test_doh_fail_closed(void) {
    ntx_addr a;
    if (ntx_sock_resolve("tracker.example.com", &a) == 0) fail("doh_fail_resolved");
    uint32_t ip = 0;
    if (ntx_sock_resolve4("tracker.example.com", &ip) == 0) fail("doh_fail_resolved4");
    if (ntx_sock_tcp_connect_host("tracker.example.com", 443) >= 0) fail("doh_fail_connected");
    /* Literals still resolve (they need no DNS at all). */
    if (ntx_sock_resolve4("127.0.0.1", &ip) != 0) fail("literal_still_works");
    printf("PASS DoH fail-closed (resolve error, no plaintext DNS)\n");
}

int main(void) {
    test_http_scheme_refused();
    test_tracker_url_allowed();
    test_magnet_all_http_trackers();
    test_doh_fail_closed();
    printf("t_https_only: ALL PASS\n");
    return 0;
}
