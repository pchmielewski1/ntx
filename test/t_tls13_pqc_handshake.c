/* Task 9: full CNSA 2.0 TLS 1.3 handshake against an in-process test server
 * (test/support/pqc_tls_server.c) over a socketpair — no listen/bind/network.
 *
 * The client side is driven through the REAL ntx client code path
 * (src/net/ntx_tls13.c: cnsa_client_hello, cnsa_parse_server_hello,
 * cnsa_server_key_exchange, the shared SHA-384 key schedule, the AES-256-GCM
 * record layer, cnsa_certverify, cnsa_finished_verify). The server module
 * consumes the SAME helpers (one key-schedule implementation).
 *
 * Coverage (task brief):
 *   Step 1  positive handshake + app-data AES-256-GCM roundtrip both
 *           directions + seq continuity, for BOTH server group policies
 *           (0x0202 ss 32 B, 0x11ED ss 80 B);
 *   Step 2  negative modes: MODE_TLS12, MODE_BAD_FINISHED, MODE_BAD_CV,
 *           MODE_WRONG_GROUP (0x11EB -> alert 47), MODE_MLEK_BAD (ct for
 *           wrong ek -> implicit rejection: client Finished fails exactly as
 *           a tampered Finished would, server dies cleanly, no crash);
 *   Step 3  server CNSA profile §5 CH enforcement: suite must be exactly
 *           [0x1302], groups subset {0x0202,0x11ED}, sigalgs include 0x0906,
 *           supported_versions only 0x0304, no early_data -> otherwise
 *           alert illegal_parameter(47) then close.
 *
 * Identity fixtures under test/fixtures/pqc/tls/ are committed and REQUIRED
 * (missing fixture = hard failure, no soft-skip); see the provenance header
 * in test/fixtures/pqc/tls/README.md.
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NTX_WITH_SHA384 1 /* compile the SHA-384 sections of ntx_hmac.c / ntx_hkdf.c and the CNSA section of ntx_tls13.c (ntx_sha512.c included below) */

/* The in-tree units use colliding file-scope names (Q, K, N, ZT, P, ...);
 * isolate each include with #undef / #define renames (same block as
 * test/t_tls13_cnsa.c). */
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
#undef ZETA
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
#define K sha256_K
#include "../src/crypto/ntx_sha256.c"
#undef K
#include "../src/crypto/ntx_sha1.c"
#include "../src/crypto/ntx_aes.c"
#include "../src/crypto/ntx_hmac.c"
#include "../src/crypto/ntx_hkdf.c"
#include "../src/net/ntx_tls13.c"

/* ---- link support: the ntx_tls.c DER helper + legacy verify stubs --------- */
static int t_der_tl(const uint8_t *p, size_t n, size_t *hdr, size_t *len) {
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
static int t_der_tag(const uint8_t *p, size_t n, uint8_t tag, size_t *hdr, size_t *len) {
    if (n < 1 || p[0] != tag) return -1;
    return t_der_tl(p, n, hdr, len);
}
static int t_der_skip(const uint8_t **pp, size_t *n) {
    size_t hdr, len;
    if (*n < 1) return -1;
    if (t_der_tl(*pp, *n, &hdr, &len) != 0) return -1;
    *pp += hdr + len;
    *n -= hdr + len;
    return 0;
}
int ntx_tls_spki_from_cert(const uint8_t *cert, size_t cert_len, const uint8_t **spki,
                           size_t *spki_len) {
    size_t hdr, len;
    const uint8_t *p = cert;
    size_t n = cert_len;
    if (t_der_tag(p, n, 0x30, &hdr, &len) != 0) return -1;
    p += hdr;
    n = len;
    if (t_der_tag(p, n, 0x30, &hdr, &len) != 0) return -1;
    const uint8_t *tbs = p + hdr;
    size_t tn = len;
    if (tn >= 1 && tbs[0] == 0xa0) {
        if (t_der_skip(&tbs, &tn) != 0) return -1;
    }
    for (int i = 0; i < 5; i++) {
        if (t_der_skip(&tbs, &tn) != 0) return -1;
    }
    if (t_der_tag(tbs, tn, 0x30, &hdr, &len) != 0) return -1;
    *spki = tbs;
    *spki_len = hdr + len;
    return 0;
}
#include "../src/crypto/ntx_p256.h"
#include "../src/crypto/ntx_rsa_pkcs1.h"
int ntx_tls_rsa_pub_from_spki(const uint8_t *s, size_t l, const uint8_t **n, size_t *nl,
                              const uint8_t **e, size_t *el) {
    (void)s; (void)l; (void)n; (void)nl; (void)e; (void)el; return -1;
}
int ntx_p256_pubkey_from_spki(const uint8_t *spki, size_t spki_len, uint8_t qx[32],
                              uint8_t qy[32]) {
    (void)spki; (void)spki_len; (void)qx; (void)qy; return -1;
}
int ntx_p256_sig_from_der(const uint8_t *der, size_t der_len, uint8_t r[32], uint8_t s[32]) {
    (void)der; (void)der_len; (void)r; (void)s; return -1;
}
int ntx_p256_ecdsa_verify_sha256(const uint8_t qx[32], const uint8_t qy[32],
                                 const uint8_t r[32], const uint8_t s[32],
                                 const uint8_t hash[32]) {
    (void)qx; (void)qy; (void)r; (void)s; (void)hash; return 0;
}
int ntx_rsa_pss_verify_sha256(const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len,
                              const uint8_t *sig, size_t sig_len, const uint8_t mhash[32]) {
    (void)n; (void)n_len; (void)e; (void)e_len; (void)sig; (void)sig_len; (void)mhash; return 0;
}

/* ---- the in-process CNSA test server (test-only; never under src/) -------- */
#include "support/pqc_tls_server.c"

/* ---- helpers -------------------------------------------------------------- */
static int g_fail;
#define CHECK(cond, name)                                  \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("FAIL %s (line %d)\n", name, __LINE__); \
            g_fail = 1;                                    \
        }                                                  \
    } while (0)

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t unhex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    assert(n <= cap);
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)((hexval(hex[2 * i]) << 4) | hexval(hex[2 * i + 1]));
    return n;
}

/* ---- fixtures (committed; missing file = hard failure, no soft-skip) ------ */
#define FIXDIR "test/fixtures/pqc/tls"

static int load_file(const char *name, uint8_t *buf, size_t cap, size_t *out) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", FIXDIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap, f);
    int err = ferror(f);
    fclose(f);
    if (err) return -1;
    *out = n;
    return 0;
}

/* same shape ntx_tls.c's find_spki walks / t_tls13_cnsa.c's build_cert */
static const uint8_t ALGID_MLDSA87[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                                          0x03, 0x04, 0x03, 0x13};
static size_t build_cert(uint8_t *out, size_t cap, const uint8_t *pk, size_t pk_len) {
    static uint8_t spki[3000], spki_seq[3010], tbs[3200], tbs_seq[3220];
    size_t so = 0;
    memcpy(spki + so, ALGID_MLDSA87, sizeof ALGID_MLDSA87);
    so += sizeof ALGID_MLDSA87;
    size_t bs = 1 + pk_len;
    spki[so++] = 0x03;
    spki[so++] = 0x82;
    spki[so++] = (uint8_t)(bs >> 8);
    spki[so++] = (uint8_t)bs;
    spki[so++] = 0x00;
    memcpy(spki + so, pk, pk_len);
    so += pk_len;
    spki_seq[0] = 0x30; spki_seq[1] = 0x82;
    spki_seq[2] = (uint8_t)(so >> 8); spki_seq[3] = (uint8_t)so;
    memcpy(spki_seq + 4, spki, so);
    size_t spki_seq_len = 4 + so;
    size_t to = 0;
    tbs[to++] = 0x02; tbs[to++] = 0x01; tbs[to++] = 0x01;
    memcpy(tbs + to, ALGID_MLDSA87, sizeof ALGID_MLDSA87); to += sizeof ALGID_MLDSA87;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    memcpy(tbs + to, spki_seq, spki_seq_len); to += spki_seq_len;
    tbs_seq[0] = 0x30; tbs_seq[1] = 0x82;
    tbs_seq[2] = (uint8_t)(to >> 8); tbs_seq[3] = (uint8_t)to;
    memcpy(tbs_seq + 4, tbs, to);
    size_t tbs_len = 4 + to;
    size_t inner = tbs_len + sizeof ALGID_MLDSA87 + 3;
    if (4 + inner > cap) return 0;
    out[0] = 0x30; out[1] = 0x82;
    out[2] = (uint8_t)(inner >> 8); out[3] = (uint8_t)inner;
    size_t o = 4;
    memcpy(out + o, tbs_seq, tbs_len); o += tbs_len;
    memcpy(out + o, ALGID_MLDSA87, sizeof ALGID_MLDSA87); o += sizeof ALGID_MLDSA87;
    out[o++] = 0x03; out[o++] = 0x01; out[o++] = 0x00;
    return o;
}

static uint8_t g_seed[32];        /* ML-DSA-87 keygen seed (fixture) */
static uint8_t g_pin[48];         /* SHA-384(SPKI DER) pin (fixture) */
static uint8_t g_pk[NTX_MLDSA87_PK];
static uint8_t g_sk[NTX_MLDSA87_SK];
static uint8_t g_cert[3400];
static size_t g_cert_len;

static void load_identity(void) {
    size_t n = 0;
    CHECK(load_file("mldsa87_seed.bin", g_seed, sizeof g_seed, &n) == 0 && n == 32,
          "fixture mldsa87_seed.bin (32 B)");
    uint8_t pk_bin[NTX_MLDSA87_PK];
    CHECK(load_file("mldsa87_pk.bin", pk_bin, sizeof pk_bin, &n) == 0 &&
              n == NTX_MLDSA87_PK,
          "fixture mldsa87_pk.bin (2592 B)");
    uint8_t spki_fix[3000];
    size_t spki_fix_len = 0;
    CHECK(load_file("spki.der", spki_fix, sizeof spki_fix, &spki_fix_len) == 0 &&
              spki_fix_len > 0,
          "fixture spki.der");
    uint8_t pin_hex[256];
    size_t pin_hex_len = 0;
    CHECK(load_file("spki_sha384.hex", pin_hex, sizeof pin_hex, &pin_hex_len) == 0 &&
              pin_hex_len >= 96,
          "fixture spki_sha384.hex (96 hex)");
    unhex((const char *)pin_hex, g_pin, 48);

    mldsa87_keypair(g_pk, g_sk, g_seed);
    CHECK(memcmp(g_pk, pk_bin, NTX_MLDSA87_PK) == 0, "seed reproduces pk fixture");
    g_cert_len = build_cert(g_cert, sizeof g_cert, g_pk, NTX_MLDSA87_PK);
    CHECK(g_cert_len > 0, "cert built");
    const uint8_t *spki;
    size_t spki_len;
    CHECK(ntx_tls_spki_from_cert(g_cert, g_cert_len, &spki, &spki_len) == 0, "spki extract");
    CHECK(spki_len == spki_fix_len && memcmp(spki, spki_fix, spki_len) == 0,
          "cert SPKI == fixture spki.der");
    uint8_t dig[48];
    ntx_sha384_oneshot(spki, spki_len, dig);
    CHECK(ntx_ct_eq(dig, g_pin, 48), "SHA-384(SPKI) == fixture pin");
    uint8_t pin2[48];
    CHECK(ntx_tls13_cnsa_spki_sha384(g_cert, g_cert_len, pin2) == 0 &&
              ntx_ct_eq(pin2, g_pin, 48),
          "cnsa_spki_sha384 == fixture pin");
}

/* ---- transport helpers (socketpair only; no sockets/network) -------------- */
static int read_full(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (k == 0) return -1; /* EOF */
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
/* one TLS record: buf = 5-byte header || body */
static int read_record(int fd, uint8_t *buf, size_t cap, size_t *len) {
    if (cap < 5 + 17) return -1;
    if (read_full(fd, buf, 5)) return -1;
    size_t blen = ntx_wire_rd16(buf + 3);
    if (blen < 1 || blen > cap - 5) return -1;
    if (read_full(fd, buf + 5, blen)) return -1;
    *len = 5 + blen;
    return 0;
}
static int write_record(int fd, uint8_t type, uint16_t ver, const uint8_t *body, size_t n) {
    uint8_t hdr[5];
    hdr[0] = type;
    hdr[1] = (uint8_t)(ver >> 8);
    hdr[2] = (uint8_t)ver;
    ntx_wire_wr16(hdr + 3, (uint16_t)n);
    if (write_all(fd, hdr, 5)) return -1;
    return write_all(fd, body, n);
}
/* read a plaintext alert record from fd; return description or -1 */
static int read_alert(int fd) {
    uint8_t buf[64];
    size_t len;
    if (read_record(fd, buf, sizeof buf, &len)) return -1;
    if (buf[0] != 21 || len != 7) return -1;
    if (buf[5] != 2) return -1; /* fatal */
    return buf[6];
}

/* ---- the client, driven through the real ntx client code path -------------
 *
 * The handshake is driven in two phases (send CH, then finish) so a single
 * thread can interleave with pqc_tls_srv_accept()/expect_finished() on the
 * other socketpair end: every message here (CH 3.4 KB, server flight ~9 KB,
 * Finished 78 B, app data tiny) is far below the AF_UNIX socket buffer, so
 * writes never block and reads only wait for the peer's next phase. */
typedef struct {
    ntx_tls13_cnsa_dir r; /* reads server app traffic (s_ap) */
    ntx_tls13_cnsa_dir w; /* writes client app traffic (c_ap) */
    ntx_sha512_ctx tx;    /* transcript through ClientHello */
    uint8_t sid[32];
    uint8_t dk[NTX_MLKEM1024_DK];
    uint8_t priv[48];
    uint16_t group;
    size_t ss_len;
} cli_state;

typedef enum {
    CLI_OK = 0,
    CLI_ABORT_V12,     /* ServerHello without supported_versions (TLS <= 1.2) */
    CLI_ABORT_GENERIC, /* parse abort / HRR / unsupported */
    CLI_SENT_ALERT47,  /* illegal_parameter path */
    CLI_ABORT_PIN,     /* SPKI pin mismatch */
    CLI_ABORT_BAD_CV,  /* CertificateVerify failed */
    CLI_ABORT_FINISHED,/* server Finished verify_data failed */
    CLI_ABORT_RECORD,  /* AEAD open failure: clean protocol death (the client
                        * cannot tell a wrong-key stream from a corrupted one —
                        * the FIPS 203 implicit-rejection symptom) */
    CLI_ERROR
} cli_result;

static int cli_send_ch(int fd, cli_state *st) {
    static uint8_t ch[4096];
    memset(st, 0, sizeof *st);
    uint8_t cr[32], dm[64], d64[64];
    for (int i = 0; i < 32; i++) { cr[i] = (uint8_t)i; st->sid[i] = (uint8_t)(0x80 + i); }
    for (int i = 0; i < 64; i++) { dm[i] = (uint8_t)(i * 7 + 1); d64[i] = (uint8_t)(i * 11 + 3); }
    uint8_t ek[NTX_MLKEM1024_EK], pub97[97];
    mlkem1024_keypair(ek, st->dk, dm);
    if (p384_keypair(st->priv, pub97, d64) != 0) return -1;

    size_t n = ntx_tls13_cnsa_client_hello(ch, sizeof ch, NULL, cr, st->sid, ek, pub97, NULL, 0);
    if (!n) return -1;
    if (write_record(fd, 22, 0x0301, ch, n)) return -1;
    ntx_sha512_init(&st->tx);
    ntx_sha512_update(&st->tx, ch, n);
    ntx_wipe(ek, sizeof ek);
    return 0;
}

static cli_result cli_finish(int fd, cli_state *st, const uint8_t pin[48]) {
    static uint8_t in[18000], msg[18000], leaf[3000];
    ntx_sha512_ctx tx = st->tx;

    /* ServerHello (plaintext handshake record) */
    size_t inl;
    if (read_record(fd, in, sizeof in, &inl)) return CLI_ERROR;
    if (in[0] != 22) return CLI_ERROR;
    struct ntx_tls13_cnsa_sh sh;
    int rc = ntx_tls13_cnsa_parse_server_hello(in + 5, inl - 5, st->sid, &sh);
    if (rc == NTX_TLS13_CNSA_SH_V12) return CLI_ABORT_V12;
    if (rc == NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER) {
        uint8_t alert[2] = {2, NTX_TLS13_ALERT_ILLEGAL_PARAMETER};
        if (write_record(fd, 21, 0x0303, alert, 2)) return CLI_ERROR;
        return CLI_SENT_ALERT47;
    }
    if (rc != NTX_TLS13_CNSA_SH_OK) return CLI_ABORT_GENERIC;
    ntx_sha512_update(&tx, in + 5, inl - 5);

    uint8_t ss[NTX_TLS13_CNSA_SS_HYBRID];
    size_t ss_len = 0;
    if (ntx_tls13_cnsa_server_key_exchange(sh.group, sh.key_share, sh.key_share_len, st->dk,
                                           st->priv, ss, &ss_len))
        return CLI_ERROR;
    st->group = sh.group;
    st->ss_len = ss_len;

    uint8_t h[48];
    ntx_sha512_ctx txc = tx;
    ntx_sha512_final(&txc, h);
    uint8_t hs_secret[48], c_hs[48], s_hs[48];
    if (ntx_tls13_hs_secrets384(ss, ss_len, h, hs_secret, c_hs, s_hs) != 0) return CLI_ERROR;
    ntx_wipe(ss, sizeof ss);

    ntx_tls13_cnsa_dir sr, cw;
    if (ntx_tls13_cnsa_dir_init(&sr, s_hs) != 0) return CLI_ERROR;
    if (ntx_tls13_cnsa_dir_init(&cw, c_hs) != 0) return CLI_ERROR;

    size_t leaf_len = 0;
    const uint8_t *leaf_p;
    for (int i = 0; i < 4; i++) { /* EE, Certificate, CertificateVerify, Finished */
        if (read_record(fd, in, sizeof in, &inl)) return CLI_ERROR;
        size_t pl;
        uint8_t it;
        if (ntx_tls13_cnsa_open(&sr, in, in + 5, inl - 5, msg, sizeof msg, &pl, &it) != 0)
            return CLI_ABORT_RECORD;
        if (it != 22) return CLI_ERROR;
        if (i == 0) {
            char alpn[16];
            if (msg[0] != NTX_HS13_ENCRYPTED_EXTENSIONS) return CLI_ERROR;
            if (ntx_tls13_parse_ee(msg, pl, alpn) != 0) return CLI_ERROR;
            if (alpn[0] != '\0') return CLI_ERROR; /* server offered none */
        } else if (i == 1) {
            if (ntx_tls13_parse_cert(msg, pl, &leaf_p, &leaf_len) != 0) return CLI_ERROR;
            if (leaf_len > sizeof leaf) return CLI_ERROR;
            memcpy(leaf, leaf_p, leaf_len);
            uint8_t got[48];
            if (ntx_tls13_cnsa_spki_sha384(leaf, leaf_len, got) != 0) return CLI_ABORT_PIN;
            if (!ntx_ct_eq(got, pin, 48)) return CLI_ABORT_PIN;
        } else if (i == 2) {
            ntx_sha512_ctx t2 = tx;
            uint8_t hc[48];
            ntx_sha512_final(&t2, hc);
            if (msg[0] != NTX_HS13_CERTIFICATE_VERIFY) return CLI_ERROR;
            if (ntx_tls13_cnsa_certverify(msg, pl, leaf, leaf_len, hc) != 0)
                return CLI_ABORT_BAD_CV;
        } else {
            ntx_sha512_ctx t2 = tx;
            uint8_t hf[48];
            ntx_sha512_final(&t2, hf);
            if (ntx_tls13_cnsa_finished_verify(msg, pl, s_hs, hf) != 0)
                return CLI_ABORT_FINISHED;
        }
        ntx_sha512_update(&tx, msg, pl);
    }

    /* client Finished over Hash(CH..server Finished) */
    uint8_t h3[48];
    txc = tx;
    ntx_sha512_final(&txc, h3);
    uint8_t cfin[4 + 48];
    cfin[0] = NTX_HS13_FINISHED;
    ntx_wire_wr24(cfin + 1, 48);
    if (ntx_tls13_finished_data384(c_hs, h3, cfin + 4) != 0) return CLI_ERROR;
    uint8_t rec[128];
    size_t rl;
    if (ntx_tls13_cnsa_seal(&cw, 22, cfin, sizeof cfin, rec, sizeof rec, &rl) != 0)
        return CLI_ERROR;
    if (write_all(fd, rec, rl)) return CLI_ERROR;
    ntx_sha512_update(&tx, cfin, sizeof cfin);

    uint8_t h4[48];
    txc = tx;
    ntx_sha512_final(&txc, h4);
    uint8_t c_ap[48], s_ap[48];
    if (ntx_tls13_app_secrets384(hs_secret, h4, c_ap, s_ap) != 0) return CLI_ERROR;
    if (ntx_tls13_cnsa_dir_init(&st->w, c_ap) != 0) return CLI_ERROR;
    if (ntx_tls13_cnsa_dir_init(&st->r, s_ap) != 0) return CLI_ERROR;
    ntx_wipe(hs_secret, 48);
    ntx_wipe(c_hs, 48);
    ntx_wipe(s_hs, 48);
    ntx_wipe(c_ap, 48);
    ntx_wipe(s_ap, 48);
    ntx_tls13_cnsa_dir_wipe(&sr);
    ntx_tls13_cnsa_dir_wipe(&cw);
    return CLI_OK;
}

/* ---- positive: full handshake + app-data roundtrip, both group policies --- */
static void run_positive(uint16_t group, size_t want_ss, const char *tag) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair");
    int cfd = fds[0], sfd = fds[1];

    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = group;
    cfg.mode = PQC_TLS_MODE_NORMAL;
    cfg.pk = g_pk;
    cfg.sk = g_sk;
    cfg.cert_der = g_cert;
    cfg.cert_len = g_cert_len;

    static pqc_tls_srv srv;
    static cli_state st;
    CHECK(cli_send_ch(cfd, &st) == 0, "client CH sent");
    CHECK(pqc_tls_srv_accept(&srv, sfd, &cfg) == PQC_TLS_SRV_OK, tag);

    cli_result cr_ = cli_finish(cfd, &st, g_pin);
    char nm[64];
    snprintf(nm, sizeof nm, "client handshake ok (res=%d)", (int)cr_);
    CHECK(cr_ == CLI_OK, nm);
    if (cr_ != CLI_OK) {
        pqc_tls_srv_close(&srv);
        close(cfd);
        close(sfd);
        return;
    }
    CHECK(srv.group == group, "server picked policy group");
    CHECK(st.group == group, "client sees same group");
    CHECK(st.ss_len == want_ss, "shared secret length");

    CHECK(pqc_tls_srv_expect_finished(&srv) == PQC_TLS_SRV_OK, "server verified client Finished");

    /* app-data roundtrip both directions, seq continuity */
    for (int i = 1; i <= 3; i++) {
        uint8_t smsg[40], rmsg[64];
        size_t mlen = (size_t)snprintf((char *)smsg, sizeof smsg, "%s-dir-s-%d", tag, i);
        size_t rl = 0;
        uint8_t it;
        CHECK(pqc_tls_srv_send(&srv, smsg, mlen) == 0, "srv app send");
        uint8_t rec[512];
        size_t inl;
        CHECK(read_record(cfd, rec, sizeof rec, &inl) == 0, "client recv record");
        CHECK(ntx_tls13_cnsa_open(&st.r, rec, rec + 5, inl - 5, rmsg, sizeof rmsg, &rl, &it) ==
                      0 &&
                  it == 23 && rl == mlen && memcmp(rmsg, smsg, mlen) == 0,
              "client app decrypt match");
        size_t clen = (size_t)snprintf((char *)smsg, sizeof smsg, "%s-dir-c-%d", tag, i);
        CHECK(ntx_tls13_cnsa_seal(&st.w, 23, smsg, clen, rec, sizeof rec, &rl) == 0,
              "client app seal");
        CHECK(write_all(cfd, rec, rl) == 0, "client app write");
        uint8_t got[64];
        size_t gl;
        CHECK(pqc_tls_srv_recv(&srv, got, sizeof got, &gl) == 0 && gl == clen &&
                  memcmp(got, smsg, gl) == 0,
              "server app decrypt match");
    }
    CHECK(srv.w.seq == 3 && srv.r.seq == 3 && st.w.seq == 3 && st.r.seq == 3,
          "record seq continuity both directions");

    pqc_tls_srv_close(&srv);
    ntx_tls13_cnsa_dir_wipe(&st.r);
    ntx_tls13_cnsa_dir_wipe(&st.w);
    close(cfd);
    close(sfd);
}

static void test_positive(void) {
    run_positive(NTX_TLS13_GROUP_MLKEM1024, NTX_TLS13_CNSA_SS_MLKEM1024, "g0202");
    run_positive(NTX_TLS13_GROUP_SECP384R1_MLKEM1024, NTX_TLS13_CNSA_SS_HYBRID, "g11ed");
    printf("PASS positive handshake (0x0202 + 0x11ED, app roundtrip)\n");
}

/* ---- negative modes -------------------------------------------------------- */
static void run_negative(int mode, cli_result want, const char *tag) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair neg");
    int cfd = fds[0], sfd = fds[1];

    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = NTX_TLS13_GROUP_MLKEM1024;
    cfg.mode = mode;
    cfg.pk = g_pk;
    cfg.sk = g_sk;
    cfg.cert_der = g_cert;
    cfg.cert_len = g_cert_len;
    if (mode == PQC_TLS_MODE_WRONG_GROUP) cfg.forced_group = 0x11EB;

    static pqc_tls_srv srv;
    static cli_state st;
    CHECK(cli_send_ch(cfd, &st) == 0, "neg CH sent");
    CHECK(pqc_tls_srv_accept(&srv, sfd, &cfg) == PQC_TLS_SRV_OK, tag);
    cli_result got = cli_finish(cfd, &st, g_pin);
    char nm[80];
    snprintf(nm, sizeof nm, "%s (res=%d)", tag, (int)got);
    CHECK(got == want, nm);
    if (got != want) {
        pqc_tls_srv_close(&srv);
        close(cfd);
        close(sfd);
        return;
    }

    if (mode == PQC_TLS_MODE_WRONG_GROUP) {
        CHECK(read_alert(sfd) == NTX_TLS13_ALERT_ILLEGAL_PARAMETER, "client sent alert 47");
    }
    if (mode == PQC_TLS_MODE_MLEK_BAD) {
        /* FIPS 203 implicit rejection: the client decaps its dk over a ct made
         * for a foreign ek and lands on the rejection ss. Every server record
         * then fails AEAD open — a clean protocol death (CLI_ABORT_RECORD)
         * indistinguishable from any other stream corruption; nothing leaks
         * "wrong key" vs "tampered". The server must die cleanly too: no
         * crash, never OK. */
        close(cfd);
        int fin = pqc_tls_srv_expect_finished(&srv);
        CHECK(fin != PQC_TLS_SRV_OK, "server rejected wrong-key Finished cleanly");
        cfd = -1;
    }
    pqc_tls_srv_close(&srv);
    ntx_tls13_cnsa_dir_wipe(&st.r);
    ntx_tls13_cnsa_dir_wipe(&st.w);
    if (cfd >= 0) close(cfd);
    close(sfd);
}

static void test_negative_modes(void) {
    run_negative(PQC_TLS_MODE_TLS12, CLI_ABORT_V12, "MODE_TLS12 -> client abort");
    run_negative(PQC_TLS_MODE_BAD_FINISHED, CLI_ABORT_FINISHED, "MODE_BAD_FINISHED");
    run_negative(PQC_TLS_MODE_BAD_CV, CLI_ABORT_BAD_CV, "MODE_BAD_CV");
    run_negative(PQC_TLS_MODE_WRONG_GROUP, CLI_SENT_ALERT47, "MODE_WRONG_GROUP 0x11EB");
    run_negative(PQC_TLS_MODE_MLEK_BAD, CLI_ABORT_RECORD, "MODE_MLEK_BAD implicit rejection");
    printf("PASS negative modes (TLS12, BAD_FINISHED, BAD_CV, WRONG_GROUP, MLEK_BAD)\n");
}

/* wrong server identity (different seed) -> client pin abort before CV math */
static void test_pin_mismatch(void) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair pin");
    int cfd = fds[0], sfd = fds[1];
    uint8_t seed2[32], pk2[NTX_MLDSA87_PK], sk2[NTX_MLDSA87_SK];
    for (int i = 0; i < 32; i++) seed2[i] = (uint8_t)(0x11 + i);
    mldsa87_keypair(pk2, sk2, seed2);
    static uint8_t cert2[3400];
    size_t clen2 = build_cert(cert2, sizeof cert2, pk2, NTX_MLDSA87_PK);
    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = NTX_TLS13_GROUP_MLKEM1024;
    cfg.mode = PQC_TLS_MODE_NORMAL;
    cfg.pk = pk2;
    cfg.sk = sk2;
    cfg.cert_der = cert2;
    cfg.cert_len = clen2;
    static pqc_tls_srv srv;
    static cli_state st;
    CHECK(cli_send_ch(cfd, &st) == 0, "pin CH sent");
    CHECK(pqc_tls_srv_accept(&srv, sfd, &cfg) == PQC_TLS_SRV_OK, "srv accept wrong id");
    CHECK(cli_finish(cfd, &st, g_pin) == CLI_ABORT_PIN, "wrong key -> pin abort");
    pqc_tls_srv_close(&srv);
    close(cfd);
    close(sfd);
    printf("PASS SPKI pin enforcement\n");
}

/* ---- server CH enforcement (CNSA profile §5) ------------------------------- */
static uint8_t *ch_find_ext(uint8_t *ch, size_t chlen, uint16_t id, size_t *dlen) {
    size_t o = 4 + 2 + 32 + 1 + 32 + 2 + 2 + 1 + 1; /* fixed prefix, no sni/alpn */
    if (o + 2 > chlen) return NULL;
    size_t el = ntx_wire_rd16(ch + o);
    o += 2;
    size_t end = o + el;
    if (end > chlen) return NULL;
    while (o + 4 <= end) {
        uint16_t eid = ntx_wire_rd16(ch + o);
        size_t dl = ntx_wire_rd16(ch + o + 2);
        if (o + 4 + dl > end) return NULL;
        if (eid == id) {
            *dlen = dl;
            return ch + o + 4;
        }
        o += 4 + dl;
    }
    return NULL;
}

/* walk a key_share ext data (2-byte list len + entries), return the
 * key_exchange bytes of the entry for `group` (and its length), or NULL */
static uint8_t *ks_find_entry(uint8_t *d, size_t dl, uint16_t group, size_t *xlen) {
    if (dl < 2 || ntx_wire_rd16(d) != dl - 2) return NULL;
    size_t q = 2;
    while (q + 4 <= dl) {
        uint16_t g = ntx_wire_rd16(d + q);
        size_t sl = ntx_wire_rd16(d + q + 2);
        if (q + 4 + sl > dl) return NULL;
        if (g == group) {
            *xlen = sl;
            return d + q + 4;
        }
        q += 4 + sl;
    }
    return NULL;
}

static void run_bad_ch(const char *name, int case_id, uint16_t srv_group) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair prof");
    int cfd = fds[0], sfd = fds[1];

    static uint8_t ch[4096];
    uint8_t cr[32], sid[32], dm[64], d64[64];
    for (int i = 0; i < 32; i++) { cr[i] = (uint8_t)i; sid[i] = (uint8_t)(0x80 + i); }
    for (int i = 0; i < 64; i++) { dm[i] = (uint8_t)(i * 7 + 1); d64[i] = (uint8_t)(i * 11 + 3); }
    uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
    mlkem1024_keypair(ek, dk, dm);
    uint8_t priv[48], pub97[97];
    CHECK(p384_keypair(priv, pub97, d64) == 0, "p384 prof");
    size_t n = ntx_tls13_cnsa_client_hello(ch, sizeof ch, NULL, cr, sid, ek, pub97, NULL, 0);
    CHECK(n > 0, "prof CH built");

    size_t dl;
    uint8_t *d;
    int tamper_ok = 1;
    switch (case_id) {
    case 0: /* suite 0x1301 instead of 0x1302 */
        ntx_wire_wr16(ch + 4 + 2 + 32 + 1 + 32 + 2, 0x1301);
        break;
    case 1: /* x25519 in supported_groups */
        d = ch_find_ext(ch, n, 0x000A, &dl);
        tamper_ok = d && dl == 6;
        if (tamper_ok) ntx_wire_wr16(d + 2 + 2, 0x001D);
        break;
    case 2: /* sigalgs without 0x0906 */
        d = ch_find_ext(ch, n, 0x000D, &dl);
        tamper_ok = d && dl == 4;
        if (tamper_ok) ntx_wire_wr16(d + 2, 0x0403);
        break;
    case 3: { /* early_data extension present (CNSA §12) */
        size_t o = 4 + 2 + 32 + 1 + 32 + 2 + 2 + 1 + 1;
        size_t el = ntx_wire_rd16(ch + o);
        memmove(ch + o + 2 + el + 4, ch + o + 2 + el, n - (o + 2 + el));
        ntx_wire_wr16(ch + o + 2 + el, 0x002A);
        ntx_wire_wr16(ch + o + 2 + el + 2, 0);
        ntx_wire_wr16(ch + o, (uint16_t)(el + 4));
        ntx_wire_wr24(ch + 1, (uint32_t)(n - 4 + 4));
        n += 4;
        break;
    }
    case 4: /* supported_versions 0x0303 (TLS 1.2 offer) */
        d = ch_find_ext(ch, n, 0x002B, &dl);
        tamper_ok = d && dl == 3;
        if (tamper_ok) ntx_wire_wr16(d + 1, 0x0303);
        break;
    case 5: /* key_share 0x0202 entry length 1567 */
        d = ch_find_ext(ch, n, 0x0033, &dl);
        tamper_ok = d && dl >= 6;
        if (tamper_ok) ntx_wire_wr16(d + 2 + 2, NTX_MLKEM1024_EK - 1);
        break;
    case 6: { /* 0x11ED share: ECDHE point tag != 0x04 (RFC 9846 §4.2.8.2 -> 47) */
        size_t xl = 0;
        d = ch_find_ext(ch, n, 0x0033, &dl);
        uint8_t *x = d ? ks_find_entry(d, dl, NTX_TLS13_GROUP_SECP384R1_MLKEM1024, &xl) : NULL;
        tamper_ok = x && xl == 97u + NTX_MLKEM1024_EK;
        if (tamper_ok) x[0] = 0x05; /* not the uncompressed-point tag */
        break;
    }
    case 7: { /* 0x11ED share: ECDHE X = 0xFF..FF >= p (out of range -> 47) */
        size_t xl = 0;
        d = ch_find_ext(ch, n, 0x0033, &dl);
        uint8_t *x = d ? ks_find_entry(d, dl, NTX_TLS13_GROUP_SECP384R1_MLKEM1024, &xl) : NULL;
        tamper_ok = x && xl == 97u + NTX_MLKEM1024_EK;
        if (tamper_ok) memset(x + 1, 0xFF, 48); /* tag stays 0x04, X >= p */
        break;
    }
    default:
        tamper_ok = 0;
    }
    CHECK(tamper_ok, name);

    CHECK(write_record(cfd, 22, 0x0301, ch, n) == 0, "prof CH written");

    pqc_tls_srv_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.group = srv_group;
    cfg.mode = PQC_TLS_MODE_NORMAL;
    cfg.pk = g_pk;
    cfg.sk = g_sk;
    cfg.cert_der = g_cert;
    cfg.cert_len = g_cert_len;
    static pqc_tls_srv srv;
    CHECK(pqc_tls_srv_accept(&srv, sfd, &cfg) == PQC_TLS_SRV_ALERT47, name);
    CHECK(read_alert(cfd) == NTX_TLS13_ALERT_ILLEGAL_PARAMETER, name);
    pqc_tls_srv_close(&srv);
    close(cfd);
    close(sfd);
}

static void test_server_profile(void) {
    run_bad_ch("CH suite 0x1301 -> alert 47", 0, NTX_TLS13_GROUP_MLKEM1024);
    run_bad_ch("CH group x25519 -> alert 47", 1, NTX_TLS13_GROUP_MLKEM1024);
    run_bad_ch("CH sigalgs no 0x0906 -> alert 47", 2, NTX_TLS13_GROUP_MLKEM1024);
    run_bad_ch("CH early_data -> alert 47", 3, NTX_TLS13_GROUP_MLKEM1024);
    run_bad_ch("CH supported_versions 0x0303 -> alert 47", 4, NTX_TLS13_GROUP_MLKEM1024);
    run_bad_ch("CH key_share len 1567 -> alert 47", 5, NTX_TLS13_GROUP_MLKEM1024);
    /* RFC 10024 §4.2 / RFC 9846 §4.2.8.2: invalid ECDHE share on the hybrid
     * path -> illegal_parameter(47) (server selects 0x11ED so p384_ecdh runs) */
    run_bad_ch("CH 0x11ED ecdhe tag != 0x04 -> alert 47", 6,
               NTX_TLS13_GROUP_SECP384R1_MLKEM1024);
    run_bad_ch("CH 0x11ED ecdhe X >= p -> alert 47", 7,
               NTX_TLS13_GROUP_SECP384R1_MLKEM1024);
    printf("PASS server CNSA profile §5 CH enforcement (alert 47)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    load_identity();
    test_positive();
    test_negative_modes();
    test_pin_mismatch();
    test_server_profile();
    if (g_fail) {
        printf("t_tls13_pqc_handshake: FAILURES\n");
        return 1;
    }
    printf("t_tls13_pqc_handshake: ALL PASS\n");
    return 0;
}
