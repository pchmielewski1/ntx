/* CNSA 2.0 TLS 1.3 client profile — hostile-input suite (Task 8): ServerHello
 * rejection table (RFC 8446 §4.1.3/4.4.1, RFC 10024 §4.2, CNSA profile §7/§12),
 * CertificateVerify negatives (RFC 9846 §4.4.3, RFC 9881), key-exchange and
 * record-layer edges. Every vector here must be REJECTED. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define NTX_WITH_SHA384 1 /* compile the SHA-384 sections of ntx_hmac.c / ntx_hkdf.c and the CNSA section of ntx_tls13.c (ntx_sha512.c included below) */

/* The in-tree units use colliding file-scope names (Q, K, N, ZT, P, ...);
 * isolate each include with #undef / #define renames. */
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

/* ---- helpers -------------------------------------------------------------- */
static int g_fail;
#define CHECK(cond, name)                                  \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("FAIL %s (line %d)\n", name, __LINE__); \
            g_fail = 1;                                    \
        }                                                  \
    } while (0)


/* Build a self-signed-shaped cert DER carrying the given SPKI AlgorithmIdentifier
 * and public key (same shape ntx_tls.c's find_spki walks). */
static const uint8_t ALGID_MLDSA87[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                                          0x03, 0x04, 0x03, 0x13};
static size_t build_cert(uint8_t *out, size_t cap, const uint8_t *algid, size_t algid_len,
                         const uint8_t *pk, size_t pk_len) {
    static uint8_t spki[3000], spki_seq[3010], tbs[3200], tbs_seq[3220];
    size_t so = 0;
    memcpy(spki + so, algid, algid_len);
    so += algid_len;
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
    memcpy(tbs + to, algid, algid_len); to += algid_len;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    tbs[to++] = 0x30; tbs[to++] = 0x00;
    memcpy(tbs + to, spki_seq, spki_seq_len); to += spki_seq_len;
    tbs_seq[0] = 0x30; tbs_seq[1] = 0x82;
    tbs_seq[2] = (uint8_t)(to >> 8); tbs_seq[3] = (uint8_t)to;
    memcpy(tbs_seq + 4, tbs, to);
    size_t tbs_len = 4 + to;
    size_t inner = tbs_len + algid_len + 3;
    if (4 + inner > cap) return 0;
    out[0] = 0x30; out[1] = 0x82;
    out[2] = (uint8_t)(inner >> 8); out[3] = (uint8_t)inner;
    size_t o = 4;
    memcpy(out + o, tbs_seq, tbs_len); o += tbs_len;
    memcpy(out + o, algid, algid_len); o += algid_len;
    out[o++] = 0x03; out[o++] = 0x01; out[o++] = 0x00;
    return o;
}

static const uint8_t ALGID_RSA[15] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                      0x01, 0x01, 0x01, 0x05, 0x00};
static const uint8_t HRR_R[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

/* ---- ServerHello builder --------------------------------------------------- */
typedef struct {
    uint16_t cipher;       /* advertised cipher suite */
    uint16_t group;        /* key_share group */
    size_t share_len;      /* advertised key_share length */
    int drop_sv;           /* omit supported_versions -> looks like TLS 1.2 */
    int sv_bad;            /* supported_versions = 0x0303 */
    int hrr;               /* server_random = HelloRetryRequest sentinel */
    int extra_ext;         /* append a pre_shared_key extension */
    int dup_ext;           /* duplicate supported_versions */
    uint8_t comp;          /* compression method */
    int sid_ok;            /* echo the 32-byte legacy_session_id */
} sh_opts;

static size_t build_sh(uint8_t *out, const uint8_t sid[32], const sh_opts *o) {
    static uint8_t body[66000];
    size_t n = 0;
    ntx_wire_wr16(body + n, 0x0303); n += 2;
    if (o->hrr) { memcpy(body + n, HRR_R, 32); }
    else { for (int i = 0; i < 32; i++) body[n + i] = (uint8_t)(0x40 + i); }
    n += 32;
    body[n++] = o->sid_ok ? 32 : 0;
    if (o->sid_ok) { memcpy(body + n, sid, 32); n += 32; }
    ntx_wire_wr16(body + n, o->cipher); n += 2;
    body[n++] = o->comp;
    size_t elen_at = n; n += 2;
    size_t e0 = n;
    if (!o->drop_sv) {
        ntx_wire_wr16(body + n, 0x002B); n += 2; ntx_wire_wr16(body + n, 2); n += 2;
        ntx_wire_wr16(body + n, o->sv_bad ? 0x0303 : 0x0304); n += 2;
        if (o->dup_ext) {
            ntx_wire_wr16(body + n, 0x002B); n += 2; ntx_wire_wr16(body + n, 2); n += 2;
            ntx_wire_wr16(body + n, 0x0304); n += 2;
        }
    }
    if (o->extra_ext) { ntx_wire_wr16(body + n, 0x0029); n += 2; ntx_wire_wr16(body + n, 0); n += 2; }
    ntx_wire_wr16(body + n, 0x0033); n += 2;
    ntx_wire_wr16(body + n, 4 + o->share_len); n += 2;
    ntx_wire_wr16(body + n, o->group); n += 2;
    ntx_wire_wr16(body + n, (uint16_t)o->share_len); n += 2;
    for (size_t i = 0; i < o->share_len; i++) body[n + i] = (uint8_t)(i & 0xff);
    n += o->share_len;
    ntx_wire_wr16(body + elen_at, (uint16_t)(n - e0));
    out[0] = 2;
    ntx_wire_wr24(out + 1, (uint32_t)n);
    memcpy(out + 4, body, n);
    return 4 + n;
}

static sh_opts sh_default(void) {
    sh_opts o;
    memset(&o, 0, sizeof o);
    o.cipher = NTX_TLS13_SUITE_AES_256_GCM_SHA384;
    o.group = NTX_TLS13_GROUP_MLKEM1024;
    o.share_len = NTX_MLKEM1024_CT;
    o.comp = 0;
    o.sid_ok = 1;
    return o;
}

static void test_server_hello_negatives(void) {
    uint8_t sid[32];
    for (int i = 0; i < 32; i++) sid[i] = (uint8_t)(0x80 + i);
    static uint8_t sh[66000];
    struct ntx_tls13_cnsa_sh out;
    sh_opts o;

    /* baseline: valid */
    o = sh_default();
    size_t n = build_sh(sh, sid, &o);
    memset(&out, 0xEE, sizeof out);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_OK &&
              out.group == NTX_TLS13_GROUP_MLKEM1024 && out.key_share_len == 1568,
          "SH valid");

    o = sh_default();
    o.group = NTX_TLS13_GROUP_SECP384R1_MLKEM1024;
    o.share_len = NTX_TLS13_CNSA_SHARE_HYBRID;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_OK &&
              out.group == NTX_TLS13_GROUP_SECP384R1_MLKEM1024 && out.key_share_len == 1665,
          "SH valid hybrid");

    /* legacy suite 0x1301 -> abort (CNSA profile: only 0x1302) */
    o = sh_default(); o.cipher = 0x1301;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH 0x1301 abort");
    o = sh_default(); o.cipher = 0x1303;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH 0x1303 abort");

    /* unsupported groups -> illegal_parameter (47) */
    uint16_t bad_groups[] = {0x0017, 0x001d, 0x0018, 0x11EB, 0x11EC, 0x0020};
    for (size_t i = 0; i < sizeof bad_groups / sizeof bad_groups[0]; i++) {
        o = sh_default(); o.group = bad_groups[i];
        n = build_sh(sh, sid, &o);
        char nm[64]; snprintf(nm, sizeof nm, "SH group %04x -> 47", bad_groups[i]);
        CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) ==
                  NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER,
              nm);
    }

    /* share length mismatch -> illegal_parameter, and NO overflow copy */
    o = sh_default(); o.share_len = 1665; /* wrong for 0x0202 */
    n = build_sh(sh, sid, &o);
    memset(&out, 0xA5, sizeof out);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) ==
              NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER,
          "SH 0x0202 len 1665 -> 47");
    o = sh_default(); o.group = NTX_TLS13_GROUP_SECP384R1_MLKEM1024; o.share_len = 1568;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) ==
              NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER,
          "SH 0x11ED len 1568 -> 47");
    o = sh_default(); o.share_len = 65521; /* ext block = 65535, ks data = 65525: all u16 fields fit, length is absurd */
    n = build_sh(sh, sid, &o);
    memset(&out, 0xA5, sizeof out);
    out.key_share_len = 0xA5A5A5A5u;
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) ==
              NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER,
          "SH oversized advertised share -> 47");
    CHECK(out.key_share_len == 0xA5A5A5A5u, "SH oversized: no copy into out");

    /* TLS 1.2 detection: no supported_versions, or body ends after comp */
    o = sh_default(); o.drop_sv = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_V12,
          "SH no supported_versions -> V12");
    uint8_t sh12[4 + 38];
    sh12[0] = 2; ntx_wire_wr24(sh12 + 1, 38);
    ntx_wire_wr16(sh12 + 4, 0x0303);
    memset(sh12 + 6, 0x11, 32);
    sh12[38] = 0;
    ntx_wire_wr16(sh12 + 39, NTX_TLS13_SUITE_AES_256_GCM_SHA384);
    sh12[41] = 0;
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh12, sizeof sh12, sid, &out) == NTX_TLS13_CNSA_SH_V12,
          "SH bare 1.2 shape -> V12");
    o = sh_default(); o.sv_bad = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH supported_versions 0x0303 -> abort");

    /* HelloRetryRequest sentinel (we offer both groups -> abort) */
    o = sh_default(); o.hrr = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_HRR,
          "SH HRR -> abort");

    /* extension policy: only supported_versions + key_share; no dupes */
    o = sh_default(); o.extra_ext = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH extra ext -> abort");
    o = sh_default(); o.dup_ext = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH duplicate ext -> abort");

    /* session id echo + compression */
    o = sh_default(); o.sid_ok = 0;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH missing sid echo -> abort");
    o = sh_default(); o.comp = 1;
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH non-null compression -> abort");

    /* framing */
    o = sh_default();
    n = build_sh(sh, sid, &o);
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n - 1, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH truncated -> abort");
    sh[0] = 4;
    CHECK(ntx_tls13_cnsa_parse_server_hello(sh, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH wrong type -> abort");
    CHECK(ntx_tls13_cnsa_parse_server_hello(NULL, n, sid, &out) == NTX_TLS13_CNSA_SH_ABORT,
          "SH null -> abort");
    printf("PASS server_hello negatives\n");
}

/* ---- CertificateVerify negatives ------------------------------------------- */
static void build_cv(uint8_t *cv, uint16_t sigalg, const uint8_t *sig, size_t sig_len) {
    cv[0] = NTX_HS13_CERTIFICATE_VERIFY;
    ntx_wire_wr24(cv + 1, (uint32_t)(4 + sig_len));
    ntx_wire_wr16(cv + 4, sigalg);
    ntx_wire_wr16(cv + 6, (uint16_t)sig_len);
    memcpy(cv + 8, sig, sig_len);
}

static void test_certverify_negatives(void) {
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0xC0 + i);
    uint8_t pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK];
    mldsa87_keypair(pk, sk, seed);
    static uint8_t cert[3400], cert_bad[3400];
    size_t clen = build_cert(cert, sizeof cert, ALGID_MLDSA87, sizeof ALGID_MLDSA87, pk,
                             NTX_MLDSA87_PK);
    size_t clen_bad = build_cert(cert_bad, sizeof cert_bad, ALGID_RSA, sizeof ALGID_RSA, pk,
                                 NTX_MLDSA87_PK);
    uint8_t H[48];
    ntx_sha384_oneshot("transcript", 10, H);
    uint8_t sm[64 + 33 + 1 + 48];
    memset(sm, 0x20, 64);
    memcpy(sm + 64, "TLS 1.3, server CertificateVerify", 33);
    sm[97] = 0;
    memcpy(sm + 98, H, 48);
    uint8_t sig[NTX_MLDSA87_SIG];
    mldsa87_sign(sk, sig, sm, sizeof sm, NULL);
    static uint8_t cv[8 + NTX_MLDSA87_SIG];

    build_cv(cv, NTX_TLS13_SIGALG_MLDSA87, sig, NTX_MLDSA87_SIG);
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == 0, "cv valid baseline");

    /* wrong signature scheme (rsa_pss_sha256) -> reject before any math */
    build_cv(cv, 0x0403, sig, NTX_MLDSA87_SIG);
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -1, "cv sigalg 0x0403");
    build_cv(cv, 0x0904, sig, NTX_MLDSA87_SIG); /* mldsa-65 */
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -1, "cv sigalg 0x0904");

    /* SPKI algorithm not id-ml-dsa-87 (RSA OID) -> reject */
    build_cv(cv, NTX_TLS13_SIGALG_MLDSA87, sig, NTX_MLDSA87_SIG);
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert_bad, clen_bad, H) == -1,
          "cv RSA OID cert");

    /* tampered signature -> -2 (parses, ML-DSA rejects) */
    cv[8 + NTX_MLDSA87_SIG - 1] ^= 0x01; /* tamper the copy carried in the message */
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -2, "cv tampered sig");
    cv[8 + NTX_MLDSA87_SIG - 1] ^= 0x01;
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == 0, "cv restored sig");

    /* tampered transcript hash -> -2 */
    uint8_t H2[48];
    memcpy(H2, H, 48);
    H2[0] ^= 1;
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H2) == -2, "cv wrong hash");

    /* wrong public key in cert (fresh keypair) -> -2 */
    uint8_t pk2[NTX_MLDSA87_PK], sk2[NTX_MLDSA87_SK], cert2[3400];
    uint8_t seed2[32];
    for (int i = 0; i < 32; i++) seed2[i] = (uint8_t)i;
    mldsa87_keypair(pk2, sk2, seed2);
    size_t clen2 = build_cert(cert2, sizeof cert2, ALGID_MLDSA87, sizeof ALGID_MLDSA87, pk2,
                              NTX_MLDSA87_PK);
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert2, clen2, H) == -2, "cv wrong pubkey");

    /* framing negatives */
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv - 1, cert, clen, H) == -1, "cv short msg");
    CHECK(ntx_tls13_cnsa_certverify(cv, 8, cert, clen, H) == -1, "cv no sig");
    cv[0] = NTX_HS13_CERTIFICATE;
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -1, "cv wrong type");
    cv[0] = NTX_HS13_CERTIFICATE_VERIFY;
    ntx_wire_wr16(cv + 6, NTX_MLDSA87_SIG - 1); /* sig length != remaining */
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -1, "cv sig len skew");
    build_cv(cv, NTX_TLS13_SIGALG_MLDSA87, sig, NTX_MLDSA87_SIG);
    ntx_wire_wr24(cv + 1, (uint32_t)(4 + NTX_MLDSA87_SIG) + 1); /* body len lies */
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == -1, "cv body len lies");
    CHECK(ntx_tls13_cnsa_certverify(NULL, sizeof cv, cert, clen, H) == -1, "cv null");

    /* spki_sha384 parse failures */
    uint8_t pin[48];
    CHECK(ntx_tls13_cnsa_spki_sha384(cert, 10, pin) == -1, "spki truncated cert");
    CHECK(ntx_tls13_cnsa_spki_sha384(NULL, clen, pin) == -1, "spki null");
    printf("PASS certverify negatives\n");
}

/* ---- key exchange negatives ------------------------------------------------ */
static void test_kex_negatives(void) {
    uint8_t dm[64], d64[64];
    for (int i = 0; i < 64; i++) { dm[i] = (uint8_t)(i * 7 + 1); d64[i] = (uint8_t)(i * 11 + 3); }
    uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
    mlkem1024_keypair(ek, dk, dm);
    uint8_t priv[48], pub97[97];
    CHECK(p384_keypair(priv, pub97, d64) == 0, "kex client keys");
    uint8_t ss[80];
    size_t ssl = 999;
    uint8_t ct[NTX_MLKEM1024_CT];
    memset(ct, 0x77, sizeof ct);
    uint8_t share[NTX_TLS13_CNSA_SHARE_HYBRID];
    memcpy(share, pub97, 97);
    memcpy(share + 97, ct, sizeof ct);

    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_MLKEM1024, ct, 1567, dk, priv, ss,
                                             &ssl) == -1,
          "kex 0x0202 short ct");
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_MLKEM1024, ct, sizeof ct + 1, dk,
                                             priv, ss, &ssl) == -1,
          "kex 0x0202 long ct");
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_SECP384R1_MLKEM1024, share,
                                             sizeof share - 1, dk, priv, ss, &ssl) == -1,
          "kex 0x11ED short share");
    CHECK(ntx_tls13_cnsa_server_key_exchange(0x001d, ct, sizeof ct, dk, priv, ss, &ssl) == -1,
          "kex unknown group");
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_MLKEM1024, NULL, sizeof ct, dk, priv,
                                             ss, &ssl) == -1,
          "kex null share");
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_MLKEM1024, ct, sizeof ct, NULL, priv,
                                             ss, &ssl) == -1,
          "kex null dk");

    /* invalid P-384 peer point (0x04 || 0 || 0, and off-curve) -> -1 */
    uint8_t bad[NTX_TLS13_CNSA_SHARE_HYBRID];
    memset(bad, 0, sizeof bad);
    bad[0] = 0x04;
    memcpy(bad + 97, ct, sizeof ct);
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_SECP384R1_MLKEM1024, bad, sizeof bad,
                                             dk, priv, ss, &ssl) == -1,
          "kex 0x11ED identity point");
    uint8_t off[NTX_TLS13_CNSA_SHARE_HYBRID];
    memcpy(off, share, sizeof off);
    off[96] ^= 0x01; /* corrupt Y -> off curve */
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_SECP384R1_MLKEM1024, off, sizeof off,
                                             dk, priv, ss, &ssl) == -1,
          "kex 0x11ED off-curve point");
    printf("PASS kex negatives\n");
}

/* ---- record layer negatives ------------------------------------------------ */
static void test_record_negatives(void) {
    uint8_t secret[48];
    ntx_sha384_oneshot("dir", 3, secret);
    ntx_tls13_cnsa_dir d;
    uint8_t content[13];
    for (int i = 0; i < 13; i++) content[i] = (uint8_t)i;
    static uint8_t rec[64];
    size_t rl, pl;
    uint8_t pt[64], ityp;

    CHECK(ntx_tls13_cnsa_dir_init(NULL, secret) == -1, "dir init null");
    CHECK(ntx_tls13_cnsa_dir_init(&d, NULL) == -1, "dir init null secret");
    CHECK(ntx_tls13_cnsa_seal(&d, 22, content, 13, rec, sizeof rec, &rl) == -1, "seal inactive");
    CHECK(ntx_tls13_cnsa_open(&d, rec, rec + 5, 30, pt, sizeof pt, &pl, &ityp) == -1,
          "open inactive");
    CHECK(ntx_tls13_cnsa_dir_init(&d, secret) == 0, "dir init ok");
    CHECK(ntx_tls13_cnsa_seal(&d, 22, content, 13, rec, sizeof rec, &rl) == 0, "seal ok");
    d.active = 0;
    CHECK(ntx_tls13_cnsa_open(&d, rec, rec + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == -1,
          "open after deactivate");
    d.active = 1;

    /* header/body length must agree */
    CHECK(ntx_tls13_cnsa_open(&d, rec, rec + 5, rl - 6, pt, sizeof pt, &pl, &ityp) == -1,
          "open body_len != hdr");
    uint8_t hdr2[5];
    memcpy(hdr2, rec, 5);
    hdr2[3] = 0x01; /* claim 256 */
    CHECK(ntx_tls13_cnsa_open(&d, hdr2, rec + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == -1,
          "open hdr lies about length");
    /* body too short for a tag */
    CHECK(ntx_tls13_cnsa_open(&d, rec, rec + 5, 16, pt, sizeof pt, &pl, &ityp) == -1,
          "open body < 17");
    /* plaintext cap too small */
    CHECK(ntx_tls13_cnsa_open(&d, rec, rec + 5, rl - 5, pt, 5, &pl, &ityp) == -1,
          "open small cap");
    /* all-zero plaintext (no content type) -> reject */
    ntx_tls13_cnsa_dir w;
    CHECK(ntx_tls13_cnsa_dir_init(&w, secret) == 0, "dir init w");
    static uint8_t zrec[64];
    uint8_t zeros[13];
    memset(zeros, 0, sizeof zeros);
    CHECK(ntx_tls13_cnsa_seal(&w, 0, zeros, 0, zrec, sizeof zrec, &rl) == 0, "seal empty");
    /* body = 16-byte tag only, plaintext = "" + 0x00 -> stripped to nothing */
    CHECK(ntx_tls13_cnsa_open(&d, zrec, zrec + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == -1,
          "open all-zero content");
    ntx_tls13_cnsa_dir_wipe(&w);
    ntx_tls13_cnsa_dir_wipe(&d);
    printf("PASS record negatives\n");
}

int main(void) {
    test_server_hello_negatives();
    test_certverify_negatives();
    test_kex_negatives();
    test_record_negatives();
    if (g_fail) {
        printf("t_tls13_cnsa_neg: FAILURES\n");
        return 1;
    }
    printf("t_tls13_cnsa_neg: ALL PASS\n");
    return 0;
}
