/*
 * In-process CNSA 2.0 TLS 1.3 test server (Task 9). Test-only: lives under
 * test/support/ and is #included by test/t_tls13_pqc_handshake.c (unity style,
 * like the other t_*.c). It never links into the shipped binary; the gate
 * `find src -name '*pqc_tls*'` must stay empty.
 *
 * ONE implementation rule (controller ruling): every handshake primitive —
 * key schedule, record layer, CertificateVerify signing — comes from the same
 * shared code the real client uses (src/net/ntx_tls13.c and the tree under
 * src/crypto). No key-schedule copy lives here.
 */
#ifndef NTX_WITH_SHA384
#error "pqc_tls_server.c must be included by a TU that defines NTX_WITH_SHA384 before ntx_hmac.c / ntx_hkdf.c / ntx_tls13.c (Task 8 macro contract)"
#endif

#include "pqc_tls_server.h"

#include "../../src/crypto/ntx_ct.h"
#include "../../src/crypto/ntx_mldsa.h"
#include "../../src/crypto/ntx_mlkem.h"
#include "../../src/crypto/ntx_p384.h"
#include "../../src/proto/ntx_wire.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

#define PQC_SRV_MAX_REC (5 + NTX_TLS13_MAX_CIPHERTEXT)

/* Deterministic test "randomness": fixed per run, distinct per call. The
 * handshake must be reproducible for the handshake tests, and no entropy
 * source is needed for a test peer. */
static uint64_t g_srv_ctr;
static void srv_random(uint8_t *p, size_t n) {
    uint64_t x = g_srv_ctr * 6364136223846793005ULL + 1442695040888963407ULL;
    for (size_t i = 0; i < n; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL + i * 2654435761u;
        p[i] = (uint8_t)(x >> 33);
    }
    g_srv_ctr++;
}

static int srv_read_full(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (k == 0) return -1;
        p += (size_t)k;
        n -= (size_t)k;
    }
    return 0;
}
static int srv_write_all(int fd, const uint8_t *p, size_t n) {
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
static int srv_read_record(int fd, uint8_t *buf, size_t cap, size_t *len) {
    if (cap < 5 + 17) return -1;
    if (srv_read_full(fd, buf, 5)) return -1;
    size_t blen = ntx_wire_rd16(buf + 3);
    if (blen < 1 || blen > cap - 5) return -1;
    if (srv_read_full(fd, buf + 5, blen)) return -1;
    *len = 5 + blen;
    return 0;
}
static void srv_send_alert(pqc_tls_srv *s, uint8_t desc) {
    uint8_t rec[7] = {21, 3, 3, 0, 2, 2, desc};
    (void)srv_write_all(s->fd, rec, sizeof rec);
}

/* ClientHello parse + CNSA profile §5 enforcement. 0 = accept, -1 = alert 47.
 * On success fills sid, offered-group flags and client_ek for the chosen group. */
static int srv_parse_ch(pqc_tls_srv *s, const uint8_t *m, size_t len) {
    if (len < 4 || m[0] != NTX_HS13_CLIENT_HELLO) return -1;
    size_t blen = ntx_wire_rd24(m + 1);
    if (4 + blen != len || blen < 44) return -1;
    const uint8_t *b = m + 4;
    if (ntx_wire_rd16(b) != 0x0303) return -1; /* legacy_version */
    size_t o = 2 + 32;                         /* skip legacy_version + random */
    if (b[o++] != 32) return -1;               /* legacy_session_id: client sends 32 */
    if (o + 32 + 5 > blen) return -1;
    memcpy(s->sid, b + o, 32);
    o += 32;
    if (ntx_wire_rd16(b + o) != 2) return -1; /* exactly one suite */
    o += 2;
    if (ntx_wire_rd16(b + o) != NTX_TLS13_SUITE_AES_256_GCM_SHA384) return -1;
    o += 2;
    if (b[o] != 1 || b[o + 1] != 0) return -1; /* null compression only */
    o += 2;
    if (o + 2 > blen) return -1;
    size_t el = ntx_wire_rd16(b + o);
    o += 2;
    if (o + el != blen) return -1;
    const uint8_t *exts = b + o;

    int seen[8], nseen = 0;
    int got_groups = 0, got_sig = 0, got_sv = 0, got_ks = 0;
    int off_plain = 0, off_hyb = 0;
    const uint8_t *ks = NULL;
    size_t ks_dl = 0;
    size_t p = 0;
    while (p < el) {
        if (p + 4 > el) return -1;
        uint16_t id = ntx_wire_rd16(exts + p);
        size_t dl = ntx_wire_rd16(exts + p + 2);
        if (p + 4 + dl > el) return -1;
        for (int i = 0; i < nseen; i++)
            if (seen[i] == id) return -1; /* duplicate extension */
        if (nseen < 8) seen[nseen++] = id;
        const uint8_t *d = exts + p + 4;
        switch (id) {
        case 0x000A: { /* supported_groups ⊆ {0x0202, 0x11ED} */
            if (dl < 4 || (dl & 1) || ntx_wire_rd16(d) != dl - 2) return -1;
            size_t cnt = (dl - 2) / 2;
            if (cnt > 4) return -1;
            for (size_t i = 0; i < cnt; i++) {
                uint16_t g = ntx_wire_rd16(d + 2 + 2 * i);
                if (g != NTX_TLS13_GROUP_MLKEM1024 && g != NTX_TLS13_GROUP_SECP384R1_MLKEM1024)
                    return -1;
                if (g == NTX_TLS13_GROUP_MLKEM1024) off_plain = 1;
                else off_hyb = 1;
            }
            got_groups = 1;
            break;
        }
        case 0x000D: { /* signature_algorithms must include ML-DSA-87 */
            if (dl < 4 || (dl & 1) || ntx_wire_rd16(d) != dl - 2) return -1;
            int found = 0;
            for (size_t i = 0; i + 2 <= dl - 2; i += 2)
                if (ntx_wire_rd16(d + 2 + i) == NTX_TLS13_SIGALG_MLDSA87) found = 1;
            if (!found) return -1;
            got_sig = 1;
            break;
        }
        case 0x002B: /* supported_versions: TLS 1.3 only (no TLS < 1.3, §5/§6) */
            if (dl != 3 || d[0] != 2 || ntx_wire_rd16(d + 1) != 0x0304) return -1;
            got_sv = 1;
            break;
        case 0x0033: /* key_share: entries with exact CNSA share lengths */
            if (dl < 2 || ntx_wire_rd16(d) != dl - 2) return -1;
            got_ks = 1;
            ks = d;
            ks_dl = dl;
            break;
        case 0x002A: return -1; /* early_data MUST NOT be offered (§12) */
        case 0x0000:            /* server_name: tolerated */
        case 0x0010:            /* alpn: tolerated */
            break;
        default: return -1;     /* anything else is outside the profile */
        }
        p += 4 + dl;
    }
    if (!(got_groups && got_sig && got_sv && got_ks)) return -1;

    /* group policy: the server picks cfg.group iff the client offered it */
    s->have_plain = off_plain;
    s->have_hyb = off_hyb;
    if (s->cfg.group == NTX_TLS13_GROUP_MLKEM1024) {
        if (!off_plain) return -1;
        s->group = NTX_TLS13_GROUP_MLKEM1024;
    } else if (s->cfg.group == NTX_TLS13_GROUP_SECP384R1_MLKEM1024) {
        if (!off_hyb) return -1;
        s->group = NTX_TLS13_GROUP_SECP384R1_MLKEM1024;
    } else {
        return -1;
    }

    /* walk key_share, keep the entry for the chosen group */
    size_t q = 2;
    int found_share = 0;
    while (q + 4 <= ks_dl) {
        uint16_t g = ntx_wire_rd16(ks + q);
        size_t sl = ntx_wire_rd16(ks + q + 2);
        if (q + 4 + sl > ks_dl) return -1;
        if (g == s->group) {
            size_t want = (g == NTX_TLS13_GROUP_MLKEM1024) ? NTX_MLKEM1024_EK
                                                            : 97u + NTX_MLKEM1024_EK;
            if (sl != want) return -1;
            memcpy(s->client_ek, ks + q + 4, want);
            found_share = 1;
        } else if (g != NTX_TLS13_GROUP_MLKEM1024 && g != NTX_TLS13_GROUP_SECP384R1_MLKEM1024) {
            return -1;
        }
        q += 4 + sl;
    }
    if (!found_share || q != ks_dl) return -1;
    return 0;
}

static int srv_send_hs(pqc_tls_srv *s, const uint8_t *msg, size_t len) {
    static uint8_t rec[PQC_SRV_MAX_REC];
    size_t rl;
    if (ntx_tls13_cnsa_seal(&s->w, 22, msg, len, rec, sizeof rec, &rl) != 0) return -1;
    if (srv_write_all(s->fd, rec, rl) != 0) return -1;
    ntx_sha512_update(&s->tx, msg, len);
    return 0;
}

int pqc_tls_srv_accept(pqc_tls_srv *s, int fd, const pqc_tls_srv_cfg *cfg) {
    static uint8_t buf[4200];
    memset(s, 0, sizeof *s);
    s->fd = fd;
    s->cfg = *cfg;
    if (!cfg->pk || !cfg->sk || !cfg->cert_der || !cfg->cert_len) return PQC_TLS_SRV_IO;

    size_t len;
    if (srv_read_record(fd, buf, sizeof buf, &len) != 0) return PQC_TLS_SRV_IO;
    if (buf[0] != 22) { /* first message must be a plaintext handshake record */
        srv_send_alert(s, NTX_TLS13_ALERT_ILLEGAL_PARAMETER);
        return PQC_TLS_SRV_ALERT47;
    }
    if (srv_parse_ch(s, buf + 5, len - 5) != 0) {
        srv_send_alert(s, NTX_TLS13_ALERT_ILLEGAL_PARAMETER);
        return PQC_TLS_SRV_ALERT47;
    }

    /* FIPS 203 §7.2 modulus check on the client ek (RFC 10024 §4.2: fail -> 47) */
    const uint8_t *cli_ek = (s->group == NTX_TLS13_GROUP_MLKEM1024) ? s->client_ek
                                                                     : s->client_ek + 97;
    if (mlkem1024_check_ek(cli_ek) != 1) {
        srv_send_alert(s, NTX_TLS13_ALERT_ILLEGAL_PARAMETER);
        return PQC_TLS_SRV_ALERT47;
    }

    ntx_sha512_init(&s->tx);
    ntx_sha512_update(&s->tx, buf + 5, len - 5);

    /* server share + shared secret (RFC 10024 §4.1-§4.3) */
    uint8_t share[NTX_TLS13_CNSA_MAX_SHARE];
    size_t share_len;
    uint8_t m[32];
    srv_random(m, sizeof m);
    if (s->group == NTX_TLS13_GROUP_MLKEM1024) {
        if (cfg->mode == PQC_TLS_MODE_MLEK_BAD) {
            /* ct for the WRONG ek: the client decaps its dk over it and lands on
             * the FIPS 203 implicit-rejection ss — indistinguishable failure. */
            uint8_t xek[NTX_MLKEM1024_EK], xdk[NTX_MLKEM1024_DK], xd[64];
            srv_random(xd, sizeof xd);
            (void)xdk;
            mlkem1024_keypair(xek, xdk, xd);
            mlkem1024_encap(xek, share, s->ss, m);
        } else {
            mlkem1024_encap(cli_ek, share, s->ss, m);
        }
        share_len = NTX_MLKEM1024_CT;
        s->ss_len = NTX_TLS13_CNSA_SS_MLKEM1024;
    } else {
        uint8_t s_priv[48];
        uint8_t d64[64];
        int tries = 0;
        do {
            srv_random(d64, sizeof d64);
        } while (p384_keypair(s_priv, share, d64) != 0 && ++tries < 10);
        if (tries >= 10) return PQC_TLS_SRV_IO;
        if (p384_ecdh(s_priv, s->client_ek, s->ss) != 0) {
            /* RFC 9846 §4.2.8.2 / RFC 10024 §4.2: invalid ECDHE share ->
             * illegal_parameter(47), same treatment as the ek check above */
            ntx_wipe(s_priv, sizeof s_priv);
            srv_send_alert(s, NTX_TLS13_ALERT_ILLEGAL_PARAMETER);
            return PQC_TLS_SRV_ALERT47;
        }
        ntx_wipe(s_priv, sizeof s_priv);
        if (cfg->mode == PQC_TLS_MODE_MLEK_BAD) {
            uint8_t xek[NTX_MLKEM1024_EK], xdk[NTX_MLKEM1024_DK], xd[64];
            srv_random(xd, sizeof xd);
            (void)xdk;
            mlkem1024_keypair(xek, xdk, xd);
            mlkem1024_encap(xek, share + 97, s->ss + 48, m);
        } else {
            mlkem1024_encap(cli_ek, share + 97, s->ss + 48, m);
        }
        share_len = NTX_TLS13_CNSA_SHARE_HYBRID;
        s->ss_len = NTX_TLS13_CNSA_SS_HYBRID;
    }

    /* ServerHello (plaintext record). MODE_TLS12: no extensions at all — the
     * client classifies it as a TLS <= 1.2 ServerHello and aborts. */
    static uint8_t sh[4 + 74 + 4 + 7 + 4 + 4 + NTX_TLS13_CNSA_MAX_SHARE];
    sh[0] = NTX_HS13_SERVER_HELLO;
    size_t o = 4;
    ntx_wire_wr16(sh + o, 0x0303);
    o += 2;
    srv_random(sh + o, 32);
    o += 32;
    sh[o++] = 32;
    memcpy(sh + o, s->sid, 32);
    o += 32;
    ntx_wire_wr16(sh + o, NTX_TLS13_SUITE_AES_256_GCM_SHA384);
    o += 2;
    sh[o++] = 0; /* null compression */
    if (cfg->mode != PQC_TLS_MODE_TLS12) {
        size_t ext_at = o;
        o += 2;
        size_t ext0 = o;
        /* supported_versions: the single selected version 0x0304 (RFC 8446
         * 4.1.3: ServerHello carries one Version, not a list) */
        ntx_wire_wr16(sh + o, 0x002B);
        ntx_wire_wr16(sh + o + 2, 2);
        ntx_wire_wr16(sh + o + 4, 0x0304);
        o += 6;
        /* key_share (RFC 8446 4.1.3): a single KeyShareEntry — group || length
         * || key_exchange, NO list prefix (unlike the ClientHello);
         * MODE_WRONG_GROUP mislabels the group */
        uint16_t adv_group = (cfg->mode == PQC_TLS_MODE_WRONG_GROUP) ? cfg->forced_group
                                                                      : s->group;
        ntx_wire_wr16(sh + o, 0x0033);
        ntx_wire_wr16(sh + o + 2, (uint16_t)(4 + share_len));
        ntx_wire_wr16(sh + o + 4, adv_group);
        ntx_wire_wr16(sh + o + 6, (uint16_t)share_len);
        memcpy(sh + o + 8, share, share_len);
        o += 8 + share_len;
        ntx_wire_wr16(sh + ext_at, (uint16_t)(o - ext0));
    }
    ntx_wire_wr24(sh + 1, (uint32_t)(o - 4));
    uint8_t hdr[5] = {22, 3, 1, 0, 0};
    ntx_wire_wr16(hdr + 3, (uint16_t)o);
    if (srv_write_all(fd, hdr, 5) != 0) return PQC_TLS_SRV_IO;
    if (srv_write_all(fd, sh, o) != 0) return PQC_TLS_SRV_IO;
    ntx_sha512_update(&s->tx, sh, o);

    /* key schedule (shared with the client: ntx_tls13.c) */
    uint8_t h[48];
    ntx_sha512_ctx txc = s->tx;
    ntx_sha512_final(&txc, h);
    if (ntx_tls13_hs_secrets384(s->ss, s->ss_len, h, s->hs_secret, s->c_hs, s->s_hs) != 0)
        return PQC_TLS_SRV_IO;
    if (ntx_tls13_cnsa_dir_init(&s->w, s->s_hs) != 0) return PQC_TLS_SRV_IO;
    if (ntx_tls13_cnsa_dir_init(&s->r, s->c_hs) != 0) return PQC_TLS_SRV_IO;

    /* EncryptedExtensions: empty extensions (no ALPN offered back) */
    static uint8_t msg[8 + NTX_MLDSA87_SIG + 64];
    static uint8_t cert_msg[16 + 3400];
    msg[0] = NTX_HS13_ENCRYPTED_EXTENSIONS;
    ntx_wire_wr24(msg + 1, 2);
    ntx_wire_wr16(msg + 4, 0);
    if (srv_send_hs(s, msg, 6) != 0) return PQC_TLS_SRV_IO;

    /* Certificate: empty request context, one entry, no per-cert extensions */
    size_t cl = cfg->cert_len;
    cert_msg[0] = NTX_HS13_CERTIFICATE;
    size_t body = 1 + 3 + 3 + cl + 2;
    ntx_wire_wr24(cert_msg + 1, (uint32_t)body);
    cert_msg[4] = 0; /* certificate_request_context */
    ntx_wire_wr24(cert_msg + 5, (uint32_t)(3 + cl + 2));
    ntx_wire_wr24(cert_msg + 8, (uint32_t)cl);
    memcpy(cert_msg + 11, cfg->cert_der, cl);
    ntx_wire_wr16(cert_msg + 11 + cl, 0);
    if (srv_send_hs(s, cert_msg, 4 + body) != 0) return PQC_TLS_SRV_IO;

    /* CertificateVerify: ML-DSA-87 over 64*0x20 || label || 0x00 || H(CH..Cert) */
    uint8_t hc[48];
    txc = s->tx;
    ntx_sha512_final(&txc, hc);
    uint8_t sm[64 + 33 + 1 + 48];
    memset(sm, 0x20, 64);
    memcpy(sm + 64, "TLS 1.3, server CertificateVerify", 33);
    sm[97] = 0;
    memcpy(sm + 98, hc, 48);
    msg[0] = NTX_HS13_CERTIFICATE_VERIFY;
    ntx_wire_wr24(msg + 1, 4 + NTX_MLDSA87_SIG);
    ntx_wire_wr16(msg + 4, NTX_TLS13_SIGALG_MLDSA87);
    ntx_wire_wr16(msg + 6, NTX_MLDSA87_SIG);
    mldsa87_sign(cfg->sk, msg + 8, sm, sizeof sm, NULL);
    if (cfg->mode == PQC_TLS_MODE_BAD_CV) msg[8] ^= 0x01;
    if (srv_send_hs(s, msg, 8 + NTX_MLDSA87_SIG) != 0) return PQC_TLS_SRV_IO;

    /* Finished: HMAC-SHA384(finished_key(s_hs), H(CH..CV)) */
    uint8_t hf[48];
    txc = s->tx;
    ntx_sha512_final(&txc, hf);
    msg[0] = NTX_HS13_FINISHED;
    ntx_wire_wr24(msg + 1, 48);
    if (ntx_tls13_finished_data384(s->s_hs, hf, msg + 4) != 0) return PQC_TLS_SRV_IO;
    if (cfg->mode == PQC_TLS_MODE_BAD_FINISHED) msg[4] ^= 0x01;
    if (srv_send_hs(s, msg, 4 + 48) != 0) return PQC_TLS_SRV_IO;

    s->state = 1;
    return PQC_TLS_SRV_OK;
}

int pqc_tls_srv_expect_finished(pqc_tls_srv *s) {
    static uint8_t rec[PQC_SRV_MAX_REC], msg[64];
    if (!s || s->state != 1) return PQC_TLS_SRV_BAD_STATE;

    size_t len;
    if (srv_read_record(s->fd, rec, sizeof rec, &len) != 0) return PQC_TLS_SRV_IO;
    size_t pl;
    uint8_t it;
    if (ntx_tls13_cnsa_open(&s->r, rec, rec + 5, len - 5, msg, sizeof msg, &pl, &it) != 0)
        return PQC_TLS_SRV_FINISHED_FAIL;
    if (it != 22 || pl != 4 + 48 || msg[0] != NTX_HS13_FINISHED ||
        ntx_wire_rd24(msg + 1) != 48)
        return PQC_TLS_SRV_FINISHED_FAIL;

    uint8_t h[48], want[48];
    ntx_sha512_ctx txc = s->tx;
    ntx_sha512_final(&txc, h);
    if (ntx_tls13_finished_data384(s->c_hs, h, want) != 0) return PQC_TLS_SRV_FINISHED_FAIL;
    int ok = ntx_ct_eq(want, msg + 4, 48);
    ntx_wipe(want, sizeof want);
    if (!ok) return PQC_TLS_SRV_FINISHED_FAIL;

    ntx_sha512_update(&s->tx, msg, pl);
    uint8_t h2[48], c_ap[48], s_ap[48];
    txc = s->tx;
    ntx_sha512_final(&txc, h2);
    if (ntx_tls13_app_secrets384(s->hs_secret, h2, c_ap, s_ap) != 0) return PQC_TLS_SRV_IO;
    if (ntx_tls13_cnsa_dir_init(&s->w, s_ap) != 0) return PQC_TLS_SRV_IO;
    if (ntx_tls13_cnsa_dir_init(&s->r, c_ap) != 0) return PQC_TLS_SRV_IO;
    ntx_wipe(c_ap, 48);
    ntx_wipe(s_ap, 48);
    ntx_wipe(s->hs_secret, 48);
    ntx_wipe(s->c_hs, 48);
    ntx_wipe(s->s_hs, 48);
    ntx_wipe(s->ss, sizeof s->ss);
    s->state = 2;
    return PQC_TLS_SRV_OK;
}

int pqc_tls_srv_send(pqc_tls_srv *s, const uint8_t *data, size_t n) {
    static uint8_t rec[PQC_SRV_MAX_REC];
    if (!s || s->state != 2) return PQC_TLS_SRV_BAD_STATE;
    size_t rl;
    if (ntx_tls13_cnsa_seal(&s->w, 23, data, n, rec, sizeof rec, &rl) != 0)
        return PQC_TLS_SRV_IO;
    return srv_write_all(s->fd, rec, rl) == 0 ? PQC_TLS_SRV_OK : PQC_TLS_SRV_IO;
}

int pqc_tls_srv_recv(pqc_tls_srv *s, uint8_t *out, size_t cap, size_t *out_len) {
    static uint8_t rec[PQC_SRV_MAX_REC];
    if (!s || s->state != 2 || !out || !out_len) return PQC_TLS_SRV_BAD_STATE;
    size_t len;
    if (srv_read_record(s->fd, rec, sizeof rec, &len) != 0) return PQC_TLS_SRV_IO;
    size_t pl;
    uint8_t it;
    if (ntx_tls13_cnsa_open(&s->r, rec, rec + 5, len - 5, out, cap, &pl, &it) != 0)
        return PQC_TLS_SRV_FINISHED_FAIL;
    if (it != 23) return PQC_TLS_SRV_FINISHED_FAIL;
    *out_len = pl;
    return PQC_TLS_SRV_OK;
}

void pqc_tls_srv_close(pqc_tls_srv *s) {
    if (!s) return;
    ntx_tls13_cnsa_dir_wipe(&s->w);
    ntx_tls13_cnsa_dir_wipe(&s->r);
    ntx_wipe(s->ss, sizeof s->ss);
    ntx_wipe(s->hs_secret, 48);
    ntx_wipe(s->c_hs, 48);
    ntx_wipe(s->s_hs, 48);
    ntx_wipe(s, sizeof *s);
}
