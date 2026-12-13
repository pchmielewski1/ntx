#include <stddef.h>
#include <string.h>

#include "ntx_share_trackers.h"

/* Built-in HTTPS share tracker table (design §6.2). Hosts/pins come from the
 * Task 0 survey in docs/network.md; `make pins-update` rewrites the generated
 * block below and keeps the previous pin while a new one is rolled out.
 * --share is gated off below NTX_SHARE_MIN_TRACKERS usable hosts. */

#define STRK_MAX 16

/* Raw form of one row: pins as hex so pins-update can rewrite them textually. */
typedef struct {
    const char *url, *host;
    const char *pins[NTX_HTTPS_PIN_MAX];
} strk_raw;

#ifdef NTX_SHARE_TRACKERS_INC
#include NTX_SHARE_TRACKERS_INC
#else
/* BEGIN GENERATED (make pins-update) — survey 2026-11-08, docs/network.md
static const strk_raw strk_raw_tab[] = {
    {"https://tracker.pmman.tech:443/announce", "tracker.pmman.tech",
     {"10bf5a2078524dcd38140974fd97f3237dad01ea303cbbd5e32f0ba00cefc1b90114034d79dddecff09f739fcdb1ff15", 0, 0, 0}},
    {"https://tracker.7471.top:443/announce", "tracker.7471.top",
     {"15c230f3bf96e6b7fa8230a6c582577b8f7096b7ceda9778e1527fd681c26d77015dc020e768cce4f8ba895728430ab3", 0, 0, 0}},
    {"https://tracker.zhuqiy.com:443/announce", "tracker.zhuqiy.com",
     {"75eae122b247262a9d5cbf81a53a25e024874a1ab6702a1f85d560b587099436851ecf133373621f2001e4fe43042efb", 0, 0, 0}},
    {"https://1337.abcvg.info:443/announce", "1337.abcvg.info",
     {"a06769fe962b979a0d7bd86299773a9d4172f8467f960ff737958da545231263c63e7d271abe908c457129ee99c114b9", 0, 0, 0}},
    {"https://tracker.yume-hatsuyuki.moe:443/announce", "tracker.yume-hatsuyuki.moe",
     {"a77379cf75c1520dc10d9bd9f467b9b78d470d215d06d8f0dcc6441192a5ac1c60385a0be5a02487780debbc0cb67763", 0, 0, 0}},
};
/* END GENERATED */
#endif

static ntx_share_tracker strk_builtin[STRK_MAX];
static int strk_builtin_n = -1; /* -1 = hex not decoded yet */
static const ntx_share_tracker *strk_test; /* test override, see test_set */
static int strk_test_n, strk_test_on;

/* hex → bin, shape mirrors hex_nibble/hex_to_bin in ntx_https_pin.c: the length
 * is validated once, before the 48 bytes are decoded. strk_ prefix is required —
 * the unity tests include both files into one translation unit.
 * SHA-384 (96 hex chars) is the CNSA pin digest (Task 12): a 64-hex SHA-256
 * row — e.g. a pre-migration generated block — is REJECTED, fail closed. */
static int strk_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int strk_hex48(uint8_t out[48], const char *hex) {
    size_t i;
    if (!hex || strlen(hex) != 2 * 48) return -1; /* exactly 96 hex chars */
    for (i = 0; i < 48; i++) {
        int hi = strk_hex_nibble(hex[2 * i]), lo = strk_hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void strk_builtin_init(void) {
    size_t i, n = sizeof strk_raw_tab / sizeof strk_raw_tab[0];
    if (n > STRK_MAX) n = STRK_MAX;
    for (i = 0; i < n; i++) {
        int k;
        strk_builtin[i].url = strk_raw_tab[i].url;
        strk_builtin[i].host = strk_raw_tab[i].host;
        strk_builtin[i].npins = 0;
        for (k = 0; k < NTX_HTTPS_PIN_MAX; k++) {
            if (!strk_raw_tab[i].pins[k]) break;
            if (strk_hex48(strk_builtin[i].pins[k], strk_raw_tab[i].pins[k]) != 0) break;
            strk_builtin[i].npins++;
        }
        if (strk_builtin[i].npins == 0) break; /* fail closed: never list an unpinned host */
    }
    strk_builtin_n = (int)i;
}

static const ntx_share_tracker *strk_view(int *n) {
    if (strk_test_on) {
        *n = strk_test_n;
        return strk_test;
    }
    if (strk_builtin_n < 0) strk_builtin_init();
    *n = strk_builtin_n;
    return strk_builtin;
}

int ntx_share_tracker_count(void) {
    int n;
    (void)strk_view(&n);
    return n;
}

const ntx_share_tracker *ntx_share_tracker_get(int i) {
    int n;
    const ntx_share_tracker *v = strk_view(&n);
    return (i >= 0 && i < n) ? &v[i] : NULL;
}

int ntx_share_available(void) {
    return ntx_share_tracker_count() >= NTX_SHARE_MIN_TRACKERS;
}

void ntx_share_trackers_test_set(const ntx_share_tracker *v, int n) {
    if (n < 0) { /* restore the built-in list */
        strk_test_on = 0;
        return;
    }
    strk_test = v;
    strk_test_n = (n > STRK_MAX) ? STRK_MAX : n;
    strk_test_on = 1;
}
