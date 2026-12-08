#include "ntx_tls13.h"

#include "../crypto/ntx_ct.h"
#include "../crypto/ntx_hkdf.h"
#include "../crypto/ntx_hmac.h"
#include "../crypto/ntx_mldsa.h"
#include "../crypto/ntx_p384.h"
#include "../crypto/ntx_rng.h"
#include "../crypto/ntx_sha512.h"
#include "../proto/ntx_wire.h"
#include "../ui/ntx_diag.h"

#include <stdlib.h>
#include <string.h>

/* ---- handshake messages (suite-independent parsers, RFC 8446) ----------- */

/* Extension block lookup (u16 id, u16 len, data). Rejects truncated blocks. */
static const uint8_t *ext_find(const uint8_t *exts, size_t ext_len, uint16_t id, size_t *dlen) {
    size_t o = 0;
    while (o + 4 <= ext_len) {
        uint16_t eid = ntx_wire_rd16(exts + o);
        uint16_t el = ntx_wire_rd16(exts + o + 2);
        if (o + 4 + (size_t)el > ext_len) return NULL;
        if (eid == id) {
            *dlen = el;
            return exts + o + 4;
        }
        o += 4 + (size_t)el;
    }
    return NULL;
}

/* 1 if the extension block is well formed (exactly covers ext_len, no duplicates). */
static int ext_block_ok(const uint8_t *exts, size_t ext_len) {
    size_t o = 0;
    uint16_t seen[16];
    int ns = 0;
    while (o < ext_len) {
        if (o + 4 > ext_len) return 0;
        uint16_t eid = ntx_wire_rd16(exts + o);
        uint16_t el = ntx_wire_rd16(exts + o + 2);
        if (o + 4 + (size_t)el > ext_len) return 0;
        for (int i = 0; i < ns; i++)
            if (seen[i] == eid) return 0;
        if (ns < 16) seen[ns++] = eid;
        o += 4 + (size_t)el;
    }
    return 1;
}

int ntx_tls13_parse_ee(const uint8_t *msg, size_t len, char alpn_out[16]) {
    if (!msg || !alpn_out || len < 6 || msg[0] != NTX_HS13_ENCRYPTED_EXTENSIONS) return -1;
    size_t blen = ntx_wire_rd24(msg + 1);
    if (4 + blen != len) return -1;
    size_t elen = ntx_wire_rd16(msg + 4);
    if (2 + elen != blen) return -1;
    const uint8_t *exts = msg + 6;
    if (!ext_block_ok(exts, elen)) return -1;
    alpn_out[0] = 0;
    size_t dl = 0;
    const uint8_t *a = ext_find(exts, elen, 0x0010, &dl);
    if (!a) return 0;
    if (dl < 4) return -1;
    size_t ll = ntx_wire_rd16(a);
    if (ll + 2 != dl) return -1;
    size_t nl = a[2];
    if (nl == 0 || nl + 1 != ll || nl >= 16) return -1; /* exactly one protocol name */
    memcpy(alpn_out, a + 3, nl);
    alpn_out[nl] = 0;
    return 0;
}

int ntx_tls13_parse_cert(const uint8_t *msg, size_t len, const uint8_t **leaf, size_t *leaf_len) {
    if (!msg || !leaf || !leaf_len || len < 8 || msg[0] != NTX_HS13_CERTIFICATE) return -1;
    size_t blen = ntx_wire_rd24(msg + 1);
    if (4 + blen != len) return -1;
    if (msg[4] != 0) return -1; /* certificate_request_context must be empty for server auth */
    size_t list = ntx_wire_rd24(msg + 5);
    if (1 + 3 + list != blen || list < 5) return -1;
    const uint8_t *p = msg + 8;
    size_t left = list;
    const uint8_t *first = NULL;
    size_t first_len = 0;
    while (left) {
        if (left < 3) return -1;
        size_t cl = ntx_wire_rd24(p);
        p += 3;
        left -= 3;
        if (cl == 0 || cl + 2 > left) return -1;
        const uint8_t *der = p;
        p += cl;
        left -= cl;
        size_t xl = ntx_wire_rd16(p);
        p += 2;
        left -= 2;
        if (xl > left) return -1;
        p += xl;
        left -= xl;
        if (!first) {
            first = der;
            first_len = cl;
        }
    }
    if (!first) return -1;
    *leaf = first;
    *leaf_len = first_len;
    return 0;
}

int ntx_tls13_parse_key_update(const uint8_t *msg, size_t len, int *request_update) {
    if (!msg || !request_update || len != 5 || msg[0] != NTX_HS13_KEY_UPDATE) return -1;
    if (ntx_wire_rd24(msg + 1) != 1 || msg[4] > 1) return -1;
    *request_update = msg[4];
    return 0;
}

/* ==== CNSA 2.0 TLS 1.3 profile (draft-becker-cnsa2-tls-profile-06, RFC 10024)
 *
 * Gated behind NTX_WITH_SHA384 together with the SHA-384 sections of
 * ntx_hmac.c / ntx_hkdf.c: this code needs the HMAC/HKDF-SHA-384 primitives
 * from ntx_sha512.c, which the unity test TUs and fuzz targets including this
 * file do not link. Consumers that also include ntx_sha512.c (the CNSA TLS
 * tests and the live driver below) define the macro before including this
 * file; ntx_tls13.h declares the API either way. The shipped binary always
 * defines it (Makefile PQC_CFLAGS): the CNSA client is unconditional
 * production code. */
#ifdef NTX_WITH_SHA384

/* RFC 8446 section 4.1.3: ServerHello.random of a HelloRetryRequest. */
static const uint8_t HRR_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* id-ml-dsa-87 = 2.16.840.1.101.3.4.3.19 (RFC 9881), DER-encoded as a complete
 * AlgorithmIdentifier with absent parameters: SEQUENCE(11) { OID(9) }. */
static const uint8_t MLDSA87_ALGID[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
                                          0x01, 0x65, 0x03, 0x04, 0x03, 0x13};

/* Minimal DER helpers (local copies; the ones in ntx_tls_rec.c are static). */
static int cnsa_der_tl(const uint8_t *p, size_t n, size_t *hdr, size_t *len) {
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

/* SPKI -> ML-DSA-87 public key (pointer into spki). Enforces the exact
 * id-ml-dsa-87 AlgorithmIdentifier and a 2592-byte BIT STRING. This gate runs
 * BEFORE any signature math (Review Focus 4). 0 = ok, -1 = reject. */
static int mldsa87_spki_pk(const uint8_t *spki, size_t spki_len, const uint8_t **pk) {
    size_t hdr, len;
    if (cnsa_der_tl(spki, spki_len, &hdr, &len) != 0 || spki[0] != 0x30) return -1;
    const uint8_t *p = spki + hdr;
    size_t rem = len;
    if (rem < sizeof MLDSA87_ALGID || memcmp(p, MLDSA87_ALGID, sizeof MLDSA87_ALGID) != 0)
        return -1;
    p += sizeof MLDSA87_ALGID;
    rem -= sizeof MLDSA87_ALGID;
    if (rem < 1 || p[0] != 0x03) return -1; /* BIT STRING */
    if (cnsa_der_tl(p, rem, &hdr, &len) != 0) return -1;
    if (len < 1 || p[hdr] != 0x00) return -1; /* unused bits must be zero */
    if (len - 1 != NTX_MLDSA87_PK) return -1;
    *pk = p + hdr + 1;
    /* nothing may follow the BIT STRING */
    return (hdr + len == rem) ? 0 : -1;
}

int ntx_tls13_cnsa_spki_sha384(const uint8_t *cert_der, size_t cert_len, uint8_t out[48]) {
    const uint8_t *spki;
    size_t spki_len;
    if (!cert_der || !out) return -1;
    if (ntx_tls_spki_from_cert(cert_der, cert_len, &spki, &spki_len) != 0) return -1;
    ntx_sha384_oneshot(spki, spki_len, out);
    return 0;
}

/* ---- key schedule (SHA-384, RFC 9846 section 7.1) ------------------------ */

int ntx_tls13_expand_label384(const uint8_t secret[48], const char *label, const uint8_t *ctx,
                              size_t ctx_len, uint8_t *out, size_t out_len) {
    if (!secret || !label || !out || out_len == 0 || out_len > 1024) return -1;
    size_t ll = strlen(label);
    if (ll == 0 || ll > 32 || ctx_len > 64 || (ctx_len && !ctx)) return -1;

    uint8_t info[2 + 1 + 6 + 32 + 1 + 64];
    size_t n = 0;
    ntx_wire_wr16(info + n, (uint16_t)out_len);
    n += 2;
    info[n++] = (uint8_t)(6 + ll);
    memcpy(info + n, "tls13 ", 6);
    n += 6;
    memcpy(info + n, label, ll);
    n += ll;
    info[n++] = (uint8_t)ctx_len;
    if (ctx_len) {
        memcpy(info + n, ctx, ctx_len);
        n += ctx_len;
    }
    return ntx_hkdf_expand_sha384(secret, info, n, out_len, out);
}

int ntx_tls13_derive_secret384(const uint8_t secret[48], const char *label,
                               const uint8_t transcript_hash[48], uint8_t out[48]) {
    if (!transcript_hash) return -1;
    return ntx_tls13_expand_label384(secret, label, transcript_hash, 48, out, 48);
}

int ntx_tls13_traffic_keys384(const uint8_t secret[48], uint8_t key[32], uint8_t iv[12]) {
    if (ntx_tls13_expand_label384(secret, "key", NULL, 0, key, 32) != 0) return -1;
    if (ntx_tls13_expand_label384(secret, "iv", NULL, 0, iv, 12) != 0) return -1;
    return 0;
}

static void empty_hash384(uint8_t out[48]) { ntx_sha384_oneshot("", 0, out); }

int ntx_tls13_hs_secrets384(const uint8_t *ss, size_t ss_len, const uint8_t h_ch_sh[48],
                            uint8_t hs_secret[48], uint8_t c_hs[48], uint8_t s_hs[48]) {
    if (!ss || !h_ch_sh || !hs_secret || !c_hs || !s_hs) return -1;
    if (ss_len != NTX_TLS13_CNSA_SS_MLKEM1024 && ss_len != NTX_TLS13_CNSA_SS_HYBRID) return -1;
    static const uint8_t zeros[48] = {0};
    uint8_t early[48], eh[48], derived[48];
    int rc = -1;
    /* early_secret = HKDF-Extract(salt=0, IKM=0^48): we never use a PSK. */
    ntx_hkdf_extract_sha384(NULL, 0, zeros, 48, early);
    empty_hash384(eh);
    if (ntx_tls13_derive_secret384(early, "derived", eh, derived) != 0) goto out;
    ntx_hkdf_extract_sha384(derived, 48, ss, ss_len, hs_secret);
    if (ntx_tls13_derive_secret384(hs_secret, "c hs traffic", h_ch_sh, c_hs) != 0) goto out;
    if (ntx_tls13_derive_secret384(hs_secret, "s hs traffic", h_ch_sh, s_hs) != 0) goto out;
    rc = 0;
out:
    memset(early, 0, sizeof early);
    memset(derived, 0, sizeof derived);
    return rc;
}

int ntx_tls13_app_secrets384(const uint8_t hs_secret[48], const uint8_t h_ch_sfin[48],
                             uint8_t c_ap[48], uint8_t s_ap[48]) {
    if (!hs_secret || !h_ch_sfin || !c_ap || !s_ap) return -1;
    static const uint8_t zeros[48] = {0};
    uint8_t eh[48], derived[48], master[48];
    int rc = -1;
    empty_hash384(eh);
    if (ntx_tls13_derive_secret384(hs_secret, "derived", eh, derived) != 0) goto out;
    ntx_hkdf_extract_sha384(derived, 48, zeros, 48, master);
    if (ntx_tls13_derive_secret384(master, "c ap traffic", h_ch_sfin, c_ap) != 0) goto out;
    if (ntx_tls13_derive_secret384(master, "s ap traffic", h_ch_sfin, s_ap) != 0) goto out;
    rc = 0;
out:
    memset(derived, 0, sizeof derived);
    memset(master, 0, sizeof master);
    return rc;
}

int ntx_tls13_finished_data384(const uint8_t base_secret[48], const uint8_t transcript_hash[48],
                               uint8_t out[48]) {
    if (!base_secret || !transcript_hash || !out) return -1;
    uint8_t fk[48];
    if (ntx_tls13_expand_label384(base_secret, "finished", NULL, 0, fk, 48) != 0) return -1;
    ntx_hmac_sha384(fk, 48, transcript_hash, 48, out);
    memset(fk, 0, sizeof fk);
    return 0;
}

/* ---- record protection (AES-256-GCM) ------------------------------------- */

int ntx_tls13_cnsa_dir_init(ntx_tls13_cnsa_dir *d, const uint8_t secret[48]) {
    if (!d || !secret) return -1;
    uint8_t key[32];
    if (ntx_tls13_traffic_keys384(secret, key, d->iv) != 0) return -1;
    ntx_aes256_gcm_init(&d->gcm, key);
    memset(key, 0, sizeof key);
    memcpy(d->secret, secret, 48);
    d->seq = 0;
    d->active = 1;
    return 0;
}

int ntx_tls13_cnsa_dir_update(ntx_tls13_cnsa_dir *d) {
    if (!d || !d->active) return -1;
    uint8_t next[48];
    if (ntx_tls13_expand_label384(d->secret, "traffic upd", NULL, 0, next, 48) != 0) return -1;
    int rc = ntx_tls13_cnsa_dir_init(d, next);
    memset(next, 0, sizeof next);
    return rc;
}

void ntx_tls13_cnsa_dir_wipe(ntx_tls13_cnsa_dir *d) {
    if (d) memset(d, 0, sizeof *d);
}

static void cnsa_make_nonce(const ntx_tls13_cnsa_dir *d, uint8_t nonce[12]) {
    memcpy(nonce, d->iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(d->seq >> (56 - 8 * i));
}

int ntx_tls13_cnsa_seal(ntx_tls13_cnsa_dir *d, uint8_t inner_type, const uint8_t *content, size_t n,
                        uint8_t *rec_out, size_t cap, size_t *rec_len) {
    if (!d || !d->active || !rec_out || !rec_len || (n && !content)) return -1;
    if (n > NTX_TLS13_MAX_PLAINTEXT || cap < n + 22) return -1;
    if (d->seq == UINT64_MAX) return -1; /* never reuse a (key, nonce) pair */

    size_t clen = n + 1 + 16;
    rec_out[0] = 23; /* opaque_type = application_data */
    rec_out[1] = 3;
    rec_out[2] = 3;
    ntx_wire_wr16(rec_out + 3, (uint16_t)clen);

    uint8_t *ct = rec_out + 5;
    if (n) memcpy(ct, content, n);
    ct[n] = inner_type;

    uint8_t nonce[12];
    cnsa_make_nonce(d, nonce);
    if (ntx_aes256_gcm_seal(&d->gcm, nonce, rec_out, 5, ct, n + 1, ct, ct + n + 1) != 0) return -1;
    d->seq++;
    *rec_len = 5 + clen;
    return 0;
}

int ntx_tls13_cnsa_open(ntx_tls13_cnsa_dir *d, const uint8_t hdr[5], const uint8_t *body,
                        size_t body_len, uint8_t *out, size_t cap, size_t *out_len,
                        uint8_t *inner_type) {
    if (!d || !d->active || !hdr || !body || !out || !out_len || !inner_type) return -1;
    if (hdr[0] != 23 || hdr[1] != 3 || hdr[2] != 3) return -1;
    if (body_len < 17 || body_len > NTX_TLS13_MAX_CIPHERTEXT) return -1;
    if (ntx_wire_rd16(hdr + 3) != body_len) return -1;
    size_t pn = body_len - 16;
    if (cap < pn) return -1;
    if (d->seq == UINT64_MAX) return -1;

    uint8_t nonce[12];
    cnsa_make_nonce(d, nonce);
    if (ntx_aes256_gcm_open(&d->gcm, nonce, hdr, 5, body, pn, out, body + pn) != 0) return -1;
    d->seq++;

    size_t i = pn;
    while (i > 0 && out[i - 1] == 0) i--;
    if (i == 0) return -1; /* no content type -> unexpected_message */
    *inner_type = out[i - 1];
    *out_len = i - 1;
    if (*out_len > NTX_TLS13_MAX_PLAINTEXT) return -1;
    return 0;
}

/* ---- handshake messages --------------------------------------------------- */

size_t ntx_tls13_cnsa_client_hello(uint8_t *out, size_t cap, const char *sni,
                                   const uint8_t cr[32], const uint8_t sid[32],
                                   const uint8_t mlkem_ek[NTX_MLKEM1024_EK],
                                   const uint8_t p384_pub[97],
                                   const char *const alpn[], int nalpn) {
    if (!out || !cr || !sid || !mlkem_ek || !p384_pub) return 0;
    size_t sn = (sni && sni[0]) ? strlen(sni) : 0;
    if (sn > 255) return 0;
    size_t plen = 0;
    for (int i = 0; i < nalpn; i++) {
        if (!alpn || !alpn[i]) return 0;
        size_t L = strlen(alpn[i]);
        if (L == 0 || L > 255) return 0;
        plen += 1 + L;
    }
    if (plen > 65000) return 0;

    /* 4 hdr + 2 ver + 32 random + 33 sid + 4 suites + 2 comp + 2 ext len
       + groups 10 + sigalgs 8 + supported_versions 7 + key_share 3247 */
    size_t need = 79 + 10 + 8 + 7 + 3247;
    if (sn) need += 9 + sn;
    if (nalpn > 0) need += 6 + plen;
    if (cap < need) return 0;

    size_t o = 0;
    out[o++] = NTX_HS13_CLIENT_HELLO;
    o += 3; /* u24 length, patched below */
    ntx_wire_wr16(out + o, 0x0303); /* legacy_version */
    o += 2;
    memcpy(out + o, cr, 32);
    o += 32;
    out[o++] = 32; /* legacy_session_id (echoed by the server) */
    memcpy(out + o, sid, 32);
    o += 32;
    ntx_wire_wr16(out + o, 2); /* cipher_suites: exactly one suite */
    o += 2;
    ntx_wire_wr16(out + o, NTX_TLS13_SUITE_AES_256_GCM_SHA384);
    o += 2;
    out[o++] = 1; /* legacy_compression_methods = { null } */
    out[o++] = 0;

    size_t ext_at = o;
    o += 2;
    size_t ext_start = o;

    if (sn) { /* server_name */
        ntx_wire_wr16(out + o, 0x0000);
        ntx_wire_wr16(out + o + 2, (uint16_t)(5 + sn));
        ntx_wire_wr16(out + o + 4, (uint16_t)(3 + sn));
        out[o + 6] = 0; /* host_name */
        ntx_wire_wr16(out + o + 7, (uint16_t)sn);
        memcpy(out + o + 9, sni, sn);
        o += 9 + sn;
    }
    /* supported_groups: MLKEM1024 first, SecP384r1MLKEM1024 second
       (CNSA profile §7.2.1 + RFC 10024 §7.3) — no classical-only group. */
    ntx_wire_wr16(out + o, 0x000A);
    ntx_wire_wr16(out + o + 2, 6);
    ntx_wire_wr16(out + o + 4, 4);
    ntx_wire_wr16(out + o + 6, NTX_TLS13_GROUP_MLKEM1024);
    ntx_wire_wr16(out + o + 8, NTX_TLS13_GROUP_SECP384R1_MLKEM1024);
    o += 10;
    /* signature_algorithms: ML-DSA-87 only (CNSA profile §8.1) */
    ntx_wire_wr16(out + o, 0x000D);
    ntx_wire_wr16(out + o + 2, 4);
    ntx_wire_wr16(out + o + 4, 2);
    ntx_wire_wr16(out + o + 6, NTX_TLS13_SIGALG_MLDSA87);
    o += 8;
    /* supported_versions: TLS 1.3 only (CNSA profile §5/§6: no TLS < 1.3) */
    ntx_wire_wr16(out + o, 0x002B);
    ntx_wire_wr16(out + o + 2, 3);
    out[o + 4] = 2;
    ntx_wire_wr16(out + o + 5, 0x0304);
    o += 7;
    /* key_share: ClientKeyShare = u16 key_shares_length || entries.
       ek (1568) for 0x0202, 0x04||X||Y || ek (1665) for 0x11ED.
       NO early_data extension anywhere (CNSA profile §12). */
    ntx_wire_wr16(out + o, 0x0033);
    ntx_wire_wr16(out + o + 2, 2 + (4 + NTX_MLKEM1024_EK) + (4 + 97 + NTX_MLKEM1024_EK));
    ntx_wire_wr16(out + o + 4, (4 + NTX_MLKEM1024_EK) + (4 + 97 + NTX_MLKEM1024_EK));
    ntx_wire_wr16(out + o + 6, NTX_TLS13_GROUP_MLKEM1024);
    ntx_wire_wr16(out + o + 8, NTX_MLKEM1024_EK);
    memcpy(out + o + 10, mlkem_ek, NTX_MLKEM1024_EK);
    ntx_wire_wr16(out + o + 10 + NTX_MLKEM1024_EK, NTX_TLS13_GROUP_SECP384R1_MLKEM1024);
    ntx_wire_wr16(out + o + 12 + NTX_MLKEM1024_EK, 97 + NTX_MLKEM1024_EK);
    memcpy(out + o + 14 + NTX_MLKEM1024_EK, p384_pub, 97);
    memcpy(out + o + 14 + NTX_MLKEM1024_EK + 97, mlkem_ek, NTX_MLKEM1024_EK);
    o += 14 + NTX_MLKEM1024_EK + 97 + NTX_MLKEM1024_EK;
    if (nalpn > 0) { /* ALPN */
        ntx_wire_wr16(out + o, 0x0010);
        ntx_wire_wr16(out + o + 2, (uint16_t)(2 + plen));
        ntx_wire_wr16(out + o + 4, (uint16_t)plen);
        o += 6;
        for (int i = 0; i < nalpn; i++) {
            size_t L = strlen(alpn[i]);
            out[o++] = (uint8_t)L;
            memcpy(out + o, alpn[i], L);
            o += L;
        }
    }

    ntx_wire_wr16(out + ext_at, (uint16_t)(o - ext_start));
    ntx_wire_wr24(out + 1, (uint32_t)(o - 4));
    return o;
}

int ntx_tls13_cnsa_parse_server_hello(const uint8_t *msg, size_t len, const uint8_t sid[32],
                                      struct ntx_tls13_cnsa_sh *out) {
    if (!msg || !sid || !out || len < 4 || msg[0] != NTX_HS13_SERVER_HELLO)
        return NTX_TLS13_CNSA_SH_ABORT;
    size_t blen = ntx_wire_rd24(msg + 1);
    if (4 + blen != len || blen < 38) return NTX_TLS13_CNSA_SH_ABORT;
    const uint8_t *b = msg + 4;
    if (ntx_wire_rd16(b) != 0x0303) return NTX_TLS13_CNSA_SH_ABORT;
    memcpy(out->server_random, b + 2, 32);
    size_t o = 34;
    size_t sidl = b[o++];
    if (o + sidl + 3 > blen) return NTX_TLS13_CNSA_SH_ABORT;
    const uint8_t *sid_echo = b + o;
    o += sidl;
    uint16_t cipher = ntx_wire_rd16(b + o);
    o += 2;
    uint8_t comp = b[o++];
    if (o == blen) return NTX_TLS13_CNSA_SH_V12; /* TLS 1.2 ServerHello: never accepted */
    if (o + 2 > blen) return NTX_TLS13_CNSA_SH_ABORT;
    size_t elen = ntx_wire_rd16(b + o);
    o += 2;
    if (o + elen != blen) return NTX_TLS13_CNSA_SH_ABORT;
    const uint8_t *exts = b + o;
    if (!ext_block_ok(exts, elen)) return NTX_TLS13_CNSA_SH_ABORT;

    size_t dl = 0;
    const uint8_t *sv = ext_find(exts, elen, 0x002B, &dl);
    if (!sv) return NTX_TLS13_CNSA_SH_V12;
    if (dl != 2 || ntx_wire_rd16(sv) != 0x0304) return NTX_TLS13_CNSA_SH_ABORT;

    /* from here on this must be a valid TLS 1.3 ServerHello */
    if (ct_eq(out->server_random, HRR_RANDOM, 32)) return NTX_TLS13_CNSA_SH_HRR;
    if (sidl != 32 || !ct_eq(sid_echo, sid, 32)) return NTX_TLS13_CNSA_SH_ABORT;
    if (cipher != NTX_TLS13_SUITE_AES_256_GCM_SHA384 || comp != 0)
        return NTX_TLS13_CNSA_SH_ABORT; /* any other suite: abort */

    /* only supported_versions and key_share are legal in a ServerHello we accept */
    size_t p = 0;
    while (p < elen) {
        uint16_t eid = ntx_wire_rd16(exts + p);
        if (eid != 0x002B && eid != 0x0033) return NTX_TLS13_CNSA_SH_ABORT;
        p += 4 + (size_t)ntx_wire_rd16(exts + p + 2);
    }
    const uint8_t *ks = ext_find(exts, elen, 0x0033, &dl);
    if (!ks || dl < 4) return NTX_TLS13_CNSA_SH_ABORT;
    uint16_t group = ntx_wire_rd16(ks);
    size_t sl = ntx_wire_rd16(ks + 2);
    size_t expected;
    if (group == NTX_TLS13_GROUP_MLKEM1024)
        expected = NTX_MLKEM1024_CT; /* ct 1568 (CNSA profile §7.2.2) */
    else if (group == NTX_TLS13_GROUP_SECP384R1_MLKEM1024)
        expected = NTX_TLS13_CNSA_SHARE_HYBRID; /* 97 || 1568 (RFC 10024 §4.2) */
    else
        return NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER; /* classical / unknown group */
    if (sl != expected) return NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER; /* alert 47, RFC 10024 §4.2 */
    if (dl != 4 + expected) return NTX_TLS13_CNSA_SH_ABORT;         /* exactly one share */
    memcpy(out->key_share, ks + 4, expected); /* bounds: sl == expected <= 1665 */
    out->group = group;
    out->key_share_len = expected;
    return NTX_TLS13_CNSA_SH_OK;
}

int ntx_tls13_cnsa_server_key_exchange(uint16_t group, const uint8_t *server_share,
                                       size_t share_len, const uint8_t mlkem_dk[NTX_MLKEM1024_DK],
                                       const uint8_t p384_priv[48],
                                       uint8_t ss[NTX_TLS13_CNSA_SS_HYBRID], size_t *ss_len) {
    if (!server_share || !mlkem_dk || !p384_priv || !ss || !ss_len) return -1;
    if (group == NTX_TLS13_GROUP_MLKEM1024) {
        if (share_len != NTX_MLKEM1024_CT) return -1;
        mlkem1024_decap(mlkem_dk, server_share, ss); /* implicit rejection: never fails */
        *ss_len = NTX_TLS13_CNSA_SS_MLKEM1024;
        return 0;
    }
    if (group == NTX_TLS13_GROUP_SECP384R1_MLKEM1024) {
        if (share_len != NTX_TLS13_CNSA_SHARE_HYBRID) return -1;
        /* RFC 9846 §4.2.8.2 validation + non-zero X inside p384_ecdh */
        if (p384_ecdh(p384_priv, server_share, ss) != 0) {
            ntx_wipe(ss, 48);
            return -1;
        }
        mlkem1024_decap(mlkem_dk, server_share + 97, ss + 48);
        *ss_len = NTX_TLS13_CNSA_SS_HYBRID;
        return 0;
    }
    return -1;
}

int ntx_tls13_cnsa_certverify(const uint8_t *msg, size_t len, const uint8_t *leaf_der,
                              size_t leaf_len, const uint8_t H[48]) {
    if (!msg || !leaf_der || !H || len < 8 || msg[0] != NTX_HS13_CERTIFICATE_VERIFY) return -1;
    size_t blen = ntx_wire_rd24(msg + 1);
    if (4 + blen != len || blen < 4) return -1;
    uint16_t sigalg = ntx_wire_rd16(msg + 4);
    if (sigalg != NTX_TLS13_SIGALG_MLDSA87) return -1; /* any other scheme: abort */
    size_t siglen = ntx_wire_rd16(msg + 6);
    if (4 + siglen != blen) return -1;
    if (siglen != NTX_MLDSA87_SIG) return -1;
    const uint8_t *sig = msg + 8;

    const uint8_t *spki;
    size_t spki_len;
    if (ntx_tls_spki_from_cert(leaf_der, leaf_len, &spki, &spki_len) != 0) return -1;
    const uint8_t *pk;
    if (mldsa87_spki_pk(spki, spki_len, &pk) != 0) return -1; /* OID gate BEFORE verify math */

    /* RFC 9846 §4.4.3 / CNSA profile: 64 x 0x20 || label || 0x00 || SHA-384 hash */
    uint8_t sm[64 + 33 + 1 + 48];
    memset(sm, 0x20, 64);
    memcpy(sm + 64, "TLS 1.3, server CertificateVerify", 33);
    sm[97] = 0;
    memcpy(sm + 98, H, 48);
    return mldsa87_verify(pk, sm, sizeof sm, sig) ? 0 : -2;
}

int ntx_tls13_cnsa_finished_verify(const uint8_t *msg, size_t len,
                                   const uint8_t server_hs_secret[48],
                                   const uint8_t transcript_hash[48]) {
    if (!msg || len != 4 + 48 || msg[0] != NTX_HS13_FINISHED) return -1;
    if (ntx_wire_rd24(msg + 1) != 48) return -1;
    uint8_t expect[48];
    if (ntx_tls13_finished_data384(server_hs_secret, transcript_hash, expect) != 0) return -1;
    int ok = ct_eq(expect, msg + 4, 48);
    memset(expect, 0, sizeof expect);
    return ok ? 0 : -1;
}

/* ==== the live client driver ===============================================
 *
 * CNSA-only TLS 1.3 over a connected fd. There is no fallback of any kind:
 * a server that does not speak the profile is a handshake failure (CNSA
 * profile §5–6: TLS < 1.3 MUST NOT be negotiated). The transcript hash is
 * SHA-384 (RFC 9846 §7.1); records are AES-256-GCM (suite 0x1302). Trust is
 * the SPKI pin (SHA-384(SPKI) pin pool / TOFU — the key fingerprint, not a
 * handshake primitive); the handshake itself authenticates with ML-DSA-87.
 */

#define REC_CCS 20
#define REC_ALERT 21
#define REC_HS 22
#define REC_APP 23
#define MAX_HS_ACC 65536
#define MAX_PT 16384

static void pin_fail_alert(const char *ip, const char *sni, const uint8_t got[48],
                           const uint8_t pins[][48], int npins) {
    if (!ntx_tls_pin_stderr) return;
    char ghex[97];
    char exp[512];
    to_hex(ghex, sizeof ghex, got, 48);
    size_t eo = 0;
    exp[0] = 0;
    for (int i = 0; i < npins; i++) {
        char h[97];
        to_hex(h, sizeof h, pins[i], 48);
        size_t hl = strlen(h);
        if (eo + hl + 2 >= sizeof exp) break;
        if (i) exp[eo++] = '|';
        memcpy(exp + eo, h, hl);
        eo += hl;
        exp[eo] = 0;
    }
    ntx_diag("ntx: TLS MITM/pin fail ip=%s sni=%s got=%s expected=%s\n",
             (ip && ip[0]) ? ip : "?", (sni && sni[0]) ? sni : "?", ghex,
             exp[0] ? exp : "(none)");
}

static int pins_match(const uint8_t got[48], const uint8_t pins[][48], int npins) {
    if (npins < 1 || !pins) return 0;
    for (int i = 0; i < npins; i++)
        if (memcmp(got, pins[i], 48) == 0) return 1;
    return 0;
}

void ntx_tls_init(ntx_tls *t) {
    if (t) memset(t, 0, sizeof *t), t->fd = -1;
}

void ntx_tls_close(ntx_tls *t) {
    if (!t) return;
    ntx_tls13_cnsa_dir_wipe(&t->w);
    ntx_tls13_cnsa_dir_wipe(&t->r);
    memset(t->leaf_pin, 0, sizeof t->leaf_pin);
    t->leaf_pin_valid = 0;
    t->ready = 0;
    t->app_len = t->app_off = 0;
}

ssize_t ntx_tls_write(ntx_tls *t, const void *buf, size_t n) {
    if (!t || !t->ready || !buf) return -1;
    if (n == 0) return 0;
    if (n > MAX_PT) n = MAX_PT;
    uint8_t rec[NTX_TLS13_MAX_PLAINTEXT + 22];
    size_t rl;
    if (ntx_tls13_cnsa_seal(&t->w, REC_APP, buf, n, rec, sizeof rec, &rl) != 0) return -1;
    if (io_write(t->fd, rec, rl) != 0) return -1;
    return (ssize_t)n;
}

/* Read one raw record (header + fragment). Does no decryption. */
static int rd_record(int fd, uint8_t hdr[5], uint8_t *body, size_t cap, size_t *blen) {
    if (io_read(fd, hdr, 5) != 0) return -1;
    size_t L = ntx_wire_rd16(hdr + 3);
    if (L > cap) return -1;
    if (L && io_read(fd, body, L) != 0) return -1;
    *blen = L;
    return 0;
}

static int wr_record(int fd, uint8_t type, const uint8_t *body, size_t n) {
    uint8_t hdr[5];
    hdr[0] = type;
    hdr[1] = 3;
    hdr[2] = 3;
    ntx_wire_wr16(hdr + 3, (uint16_t)n);
    if (io_write(fd, hdr, 5) != 0) return -1;
    if (n && io_write(fd, body, n) != 0) return -1;
    return 0;
}

/* Read one application-data record from the connection into t->app_buf,
 * transparently handling post-handshake messages (RFC 8446 section 4.6):
 * NewSessionTicket is ignored (no resumption), KeyUpdate rekeys the read side
 * (and ours if the peer asks), alerts end the stream. Returns the number of
 * bytes, 0 on close_notify, -1 on error. */
static ssize_t read13(ntx_tls *t) {
    for (;;) {
        uint8_t hdr[5], body[NTX_TLS13_MAX_CIPHERTEXT], pt[NTX_TLS13_MAX_CIPHERTEXT];
        if (io_read(t->fd, hdr, 5) != 0) return -1;
        size_t bl = ntx_wire_rd16(hdr + 3);
        if (bl > sizeof body) return -1;
        if (bl && io_read(t->fd, body, bl) != 0) return -1;
        if (hdr[0] == REC_CCS) continue; /* legacy compatibility record: ignore */
        if (hdr[0] != REC_APP) return -1; /* plaintext alerts etc. are not valid here */
        size_t pl;
        uint8_t ityp;
        if (ntx_tls13_cnsa_open(&t->r, hdr, body, bl, pt, sizeof pt, &pl, &ityp) != 0) return -1;
        if (ityp == REC_APP) {
            if (pl == 0) continue;
            memcpy(t->app_buf, pt, pl);
            return (ssize_t)pl;
        }
        if (ityp == REC_ALERT) {
            if (pl != 2) return -1;
            if (pt[1] == 0) return 0;              /* close_notify */
            if (pt[0] == 1 && pt[1] == 90) continue; /* user_canceled (warning) */
            return -1;
        }
        if (ityp != REC_HS || pl == 0) return -1;
        size_t off = 0;
        while (off < pl) {
            if (pl - off < 4) return -1;
            size_t ml = 4 + (size_t)ntx_wire_rd24(pt + off + 1);
            if (ml > pl - off) return -1;
            const uint8_t *m = pt + off;
            if (m[0] == NTX_HS13_NEW_SESSION_TICKET) {
                /* ignored: no resumption */
            } else if (m[0] == NTX_HS13_KEY_UPDATE) {
                int req;
                if (ntx_tls13_parse_key_update(m, ml, &req) != 0) return -1;
                if (ntx_tls13_cnsa_dir_update(&t->r) != 0) return -1;
                if (req) {
                    static const uint8_t ku[5] = { NTX_HS13_KEY_UPDATE, 0, 0, 1, 0 };
                    uint8_t rec[5 + sizeof ku + 1 + 16];
                    size_t rl;
                    if (ntx_tls13_cnsa_seal(&t->w, REC_HS, ku, sizeof ku, rec, sizeof rec, &rl) != 0 ||
                        io_write(t->fd, rec, rl) != 0)
                        return -1;
                    if (ntx_tls13_cnsa_dir_update(&t->w) != 0) return -1;
                }
            } else {
                return -1; /* e.g. late CertificateRequest: not negotiated */
            }
            off += ml;
        }
    }
}

ssize_t ntx_tls_read(ntx_tls *t, void *buf, size_t n) {
    if (!t || !t->ready || !buf) return -1;
    if (t->app_off < t->app_len) {
        size_t have = t->app_len - t->app_off;
        size_t take = have < n ? have : n;
        memcpy(buf, t->app_buf + t->app_off, take);
        t->app_off += take;
        if (t->app_off >= t->app_len) t->app_off = t->app_len = 0;
        return (ssize_t)take;
    }
    ssize_t r = read13(t);
    if (r <= 0) return r;
    size_t L = (size_t)r;
    t->app_len = L;
    t->app_off = 0;
    size_t take = L < n ? L : n;
    memcpy(buf, t->app_buf, take);
    t->app_off = take;
    if (t->app_off >= t->app_len) t->app_off = t->app_len = 0;
    return (ssize_t)take;
}

struct hs_buf {
    uint8_t ch[4096];
    uint8_t body[NTX_TLS13_MAX_CIPHERTEXT];
    uint8_t pt[NTX_TLS13_MAX_CIPHERTEXT];
    uint8_t acc[MAX_HS_ACC];
    uint8_t leaf[16384];
};

int ntx_tls_handshake_ex(ntx_tls *t, int fd, const char *sni, const uint8_t pins[][48], int npins,
                         int io_timeout_sec, const char *const alpn_list[], int nalpn) {
    if (!t || fd < 0) return NTX_TLS_FAIL;
    ntx_tls_close(t);
    memset(t, 0, sizeof *t);
    t->fd = fd;
    if (sni) {
        size_t n = strlen(sni);
        if (n >= sizeof t->sni) n = sizeof t->sni - 1;
        memcpy(t->sni, sni, n);
    }
    peer_ip_str(fd, t->peer_ip, sizeof t->peer_ip);
    sock_timeouts(fd, io_timeout_sec);

    struct hs_buf *w = malloc(sizeof *w);
    if (!w) return NTX_TLS_FAIL;

    uint8_t cr[32], sid[32], dm[64], d64[64];
    uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
    uint8_t priv[48], pub97[97];
    uint8_t ss[NTX_TLS13_CNSA_SS_HYBRID];
    uint8_t hs_secret[48], c_hs[48], s_hs[48], c_ap[48], s_ap[48];
    uint8_t H[48], h_sfin[48];
    char alpn_neg[16] = {0};
    int rc = NTX_TLS_FAIL;

    ntx_rand_bytes(cr, 32);
    ntx_rand_bytes(sid, 32);
    ntx_rand_bytes(dm, sizeof dm);
    ntx_rand_bytes(d64, sizeof d64);
    mlkem1024_keypair(ek, dk, dm);
    if (p384_keypair(priv, pub97, d64) != 0) goto done;

    size_t ch_len =
        ntx_tls13_cnsa_client_hello(w->ch, sizeof w->ch, t->sni, cr, sid, ek, pub97, alpn_list, nalpn);
    if (!ch_len) goto done;
    if (wr_record(fd, REC_HS, w->ch, ch_len) != 0) goto done;
    ntx_sha512_ctx tr;
    ntx_sha512_init(&tr);
    ntx_sha512_update(&tr, w->ch, ch_len);
    ntx_wipe(ek, sizeof ek);
    ntx_wipe(dm, sizeof dm);
    ntx_wipe(d64, sizeof d64);
    ntx_wipe(pub97, sizeof pub97);

    /* ---- ServerHello (plaintext handshake record; CCS records are skipped) ---- */
    uint8_t hdr[5];
    size_t blen;
    for (;;) {
        if (rd_record(fd, hdr, w->body, sizeof w->body, &blen) != 0) goto done;
        if (hdr[0] != REC_CCS) break;
    }
    if (hdr[0] != REC_HS || blen < 4) goto done;
    size_t sh_len = 4 + (size_t)ntx_wire_rd24(w->body + 1);
    if (sh_len != blen) goto done; /* the ServerHello must be exactly one record */
    struct ntx_tls13_cnsa_sh sh;
    int shrc = ntx_tls13_cnsa_parse_server_hello(w->body, sh_len, sid, &sh);
    if (shrc == NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER) {
        uint8_t alert[2] = {2, NTX_TLS13_ALERT_ILLEGAL_PARAMETER};
        wr_record(fd, REC_ALERT, alert, sizeof alert); /* best effort, then die (RFC 10024 §4.2) */
        goto done;
    }
    /* V12 / HRR / ABORT: the CNSA client never falls back — clean death. */
    if (shrc != NTX_TLS13_CNSA_SH_OK) goto done;
    ntx_sha512_update(&tr, w->body, sh_len);

    size_t ss_len = 0;
    if (ntx_tls13_cnsa_server_key_exchange(sh.group, sh.key_share, sh.key_share_len, dk, priv, ss,
                                           &ss_len) != 0) {
        uint8_t alert[2] = {2, NTX_TLS13_ALERT_ILLEGAL_PARAMETER};
        wr_record(fd, REC_ALERT, alert, sizeof alert); /* invalid peer share (RFC 10024 §4.2) */
        goto done;
    }
    ntx_wipe(dk, sizeof dk);
    ntx_wipe(priv, sizeof priv);

    {
        ntx_sha512_ctx tmp = tr;
        ntx_sha512_final(&tmp, H);
    }
    if (ntx_tls13_hs_secrets384(ss, ss_len, H, hs_secret, c_hs, s_hs) != 0) goto done;
    ntx_wipe(ss, sizeof ss);
    if (ntx_tls13_cnsa_dir_init(&t->r, s_hs) != 0 || ntx_tls13_cnsa_dir_init(&t->w, c_hs) != 0)
        goto done;

    /* ---- encrypted server flight: EE, Certificate, CertificateVerify, Finished ---- */
    enum { ST_EE, ST_CERT, ST_CV, ST_FIN, ST_DONE } state = ST_EE;
    size_t acc_n = 0, leaf_len = 0;
    int ccs_seen = 0;
    while (state != ST_DONE) {
        if (rd_record(fd, hdr, w->body, sizeof w->body, &blen) != 0) goto done;
        if (hdr[0] == REC_CCS) {
            if (blen != 1 || w->body[0] != 1 || ++ccs_seen > 8) goto done;
            continue;
        }
        if (hdr[0] != REC_APP) goto done;
        size_t pl;
        uint8_t ityp;
        if (ntx_tls13_cnsa_open(&t->r, hdr, w->body, blen, w->pt, sizeof w->pt, &pl, &ityp) != 0)
            goto done;
        if (ityp != REC_HS || pl == 0 || acc_n + pl > sizeof w->acc) goto done;
        memcpy(w->acc + acc_n, w->pt, pl);
        acc_n += pl;

        size_t off = 0;
        while (state != ST_DONE && acc_n - off >= 4) {
            size_t ml = 4 + (size_t)ntx_wire_rd24(w->acc + off + 1);
            if (ml > sizeof w->acc) goto done;
            if (acc_n - off < ml) break;
            const uint8_t *m = w->acc + off;
            if (state == ST_EE && m[0] == NTX_HS13_ENCRYPTED_EXTENSIONS) {
                if (ntx_tls13_parse_ee(m, ml, alpn_neg) != 0) goto done;
                state = ST_CERT;
            } else if (state == ST_CERT && m[0] == NTX_HS13_CERTIFICATE) {
                const uint8_t *der;
                size_t dl;
                if (ntx_tls13_parse_cert(m, ml, &der, &dl) != 0 || dl > sizeof w->leaf) goto done;
                uint8_t lp[48];
                if (ntx_tls_spki_sha384(der, dl, lp) != 0) goto done;
                /* npins == 0 is the TOFU mode (ntx_https_handshake_fd): no pin to
                   enforce, the caller records t->leaf_pin after a successful handshake. */
                if (npins >= 1 && !pins_match(lp, pins, npins)) {
                    pin_fail_alert(t->peer_ip, t->sni, lp, pins, npins);
                    rc = NTX_TLS_PIN_FAIL;
                    goto done;
                }
                memcpy(t->leaf_pin, lp, 48);
                t->leaf_pin_valid = 1;
                memcpy(w->leaf, der, dl);
                leaf_len = dl;
                state = ST_CV;
            } else if (state == ST_CV && m[0] == NTX_HS13_CERTIFICATE_VERIFY) {
                ntx_sha512_ctx tmp = tr;
                ntx_sha512_final(&tmp, H);
                if (ntx_tls13_cnsa_certverify(m, ml, w->leaf, leaf_len, H) != 0) goto done;
                state = ST_FIN;
            } else if (state == ST_FIN && m[0] == NTX_HS13_FINISHED) {
                ntx_sha512_ctx tmp = tr;
                ntx_sha512_final(&tmp, H);
                if (ntx_tls13_cnsa_finished_verify(m, ml, s_hs, H) != 0) goto done;
                ntx_sha512_update(&tr, m, ml);
                tmp = tr;
                ntx_sha512_final(&tmp, h_sfin);
                state = ST_DONE;
                off += ml;
                break;
            } else {
                goto done; /* unexpected / unsupported (e.g. CertificateRequest) */
            }
            ntx_sha512_update(&tr, m, ml);
            off += ml;
        }
        if (state == ST_DONE) {
            if (acc_n != off) goto done; /* nothing may follow Finished under handshake keys */
        } else {
            memmove(w->acc, w->acc + off, acc_n - off);
            acc_n -= off;
        }
    }
    if (!t->leaf_pin_valid) goto done;

    /* ---- client Finished, then application keys ---- */
    {
        uint8_t fin[4 + 48], rec[4 + 48 + 22];
        size_t rl;
        fin[0] = NTX_HS13_FINISHED;
        ntx_wire_wr24(fin + 1, 48);
        if (ntx_tls13_finished_data384(c_hs, h_sfin, fin + 4) != 0) goto done;
        if (ntx_tls13_cnsa_seal(&t->w, REC_HS, fin, sizeof fin, rec, sizeof rec, &rl) != 0) goto done;
        if (io_write(fd, rec, rl) != 0) goto done;
        /* RFC 8446 §7.1: the application traffic keys are derived over
         * Hash(ClientHello .. client Finished) — the client's own Finished
         * belongs in the base transcript (the server side does the same). */
        ntx_sha512_update(&tr, fin, sizeof fin);
        {
            ntx_sha512_ctx tmp2 = tr;
            ntx_sha512_final(&tmp2, h_sfin);
        }
    }
    if (ntx_tls13_app_secrets384(hs_secret, h_sfin, c_ap, s_ap) != 0) goto done;
    if (ntx_tls13_cnsa_dir_init(&t->w, c_ap) != 0 || ntx_tls13_cnsa_dir_init(&t->r, s_ap) != 0)
        goto done;

    if (alpn_neg[0]) memcpy(t->alpn, alpn_neg, strlen(alpn_neg) + 1);
    else if (nalpn == 1 && alpn_list && alpn_list[0] && strcmp(alpn_list[0], "http/1.1") == 0)
        memcpy(t->alpn, "http/1.1", 9); /* server without ALPN: http/1.1 convention */
    t->ready = 1;
    rc = NTX_TLS_OK;

done:
    ntx_wipe(cr, sizeof cr);
    ntx_wipe(sid, sizeof sid);
    ntx_wipe(dm, sizeof dm);
    ntx_wipe(d64, sizeof d64);
    ntx_wipe(ek, sizeof ek);
    ntx_wipe(dk, sizeof dk);
    ntx_wipe(priv, sizeof priv);
    ntx_wipe(pub97, sizeof pub97);
    ntx_wipe(ss, sizeof ss);
    ntx_wipe(hs_secret, sizeof hs_secret);
    ntx_wipe(c_hs, sizeof c_hs);
    ntx_wipe(s_hs, sizeof s_hs);
    ntx_wipe(c_ap, sizeof c_ap);
    ntx_wipe(s_ap, sizeof s_ap);
    ntx_wipe(H, sizeof H);
    ntx_wipe(h_sfin, sizeof h_sfin);
    if (w) ntx_wipe(w, sizeof *w);
    free(w);
    if (rc != NTX_TLS_OK) {
        ntx_tls_close(t);
        t->fd = fd; /* the caller still owns the fd */
    }
    return rc;
}

#endif /* NTX_WITH_SHA384 */
