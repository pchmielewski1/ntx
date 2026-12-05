#include "ntx_nsec.h"

#include "../crypto/ntx_ct.h"
#include "../crypto/ntx_hkdf.h"
#include "../crypto/ntx_hmac.h"
#include "../crypto/ntx_mldsa.h"
#include "../crypto/ntx_mlkem.h"
#include "../crypto/ntx_p384.h"
#include "../crypto/ntx_rng.h"
#include "../net/ntx_netx.h"

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * NSEC — PQC-only peer channel. See ntx_nsec.h for the normative wire format.
 * No fallback exists: any stream that is not a valid Msg A is rejected with a
 * distinct reason (advisory PP-26-4956 action 6 live detection) and closed.
 *
 * The SHA-384 HKDF/HMAC primitives behind the KDF are compiled per-TU behind
 * NTX_WITH_SHA384 (Task 8 macro contract); the NSEC feature itself is
 * unconditional — the production build supplies the flag for src/.
 */

#define NSEC_OFF_A_EK 12
#define NSEC_OFF_A_PUB (NSEC_OFF_A_EK + 1568)
#define NSEC_OFF_A_PK (NSEC_OFF_A_PUB + 97)
#define NSEC_OFF_A_IH (NSEC_OFF_A_PK + 2592)
#define NSEC_OFF_A_NONCE (NSEC_OFF_A_IH + 20)
#define NSEC_OFF_B_PUB 1568
#define NSEC_OFF_B_PK (1568 + 97)
#define NSEC_OFF_B_NONCE (1568 + 97 + 2592)
#define NSEC_OFF_B_SIG (NSEC_OFF_B_NONCE + 32)
#define NSEC_OFF_B_CONF (NSEC_OFF_B_SIG + 4627)
#define NSEC_OFF_C_CONF 4627

static const char NSEC_LABEL_PREFIX[] = "ntx nsec "; /* trailing space is normative */
static const char NSEC_SIG_CTX[] = "NTXSEC peer";    /* 11 B, followed by 0x00 */

static uint64_t nsec_rejects;

static ssize_t nsec_io_send(ntx_nsec *n, const void *data, size_t k) {
    if (n->netx)
        return ntx_netx_write(n->netx, n->fd, (const uint8_t *)data, k);
    return send(n->fd, data, k, 0);
}

static ssize_t nsec_io_recv(ntx_nsec *n, void *buf, size_t k) {
    if (n->netx)
        return ntx_netx_read(n->netx, n->fd, (uint8_t *)buf, k);
    return recv(n->fd, buf, k, 0);
}

static void nsec_wipe_all(ntx_nsec *n) {
    ntx_wipe(n->kem_dk, sizeof n->kem_dk);
    ntx_wipe(n->ec_priv, sizeof n->ec_priv);
    ntx_wipe(n->sig_sk, sizeof n->sig_sk);
    ntx_wipe(n->dk_i, sizeof n->dk_i);
    ntx_wipe(n->dk_r, sizeof n->dk_r);
    ntx_wipe(n->fk_i, sizeof n->fk_i);
    ntx_wipe(n->fk_r, sizeof n->fk_r);
    ntx_wipe(n->confirm_i, sizeof n->confirm_i);
    ntx_wipe(n->confirm_r, sizeof n->confirm_r);
    ntx_wipe(&n->send_gcm, sizeof n->send_gcm);
    ntx_wipe(&n->recv_gcm, sizeof n->recv_gcm);
    ntx_wipe(n->send_iv, sizeof n->send_iv);
    ntx_wipe(n->recv_iv, sizeof n->recv_iv);
    ntx_wipe(&n->ts_ctx, sizeof n->ts_ctx);
    ntx_wipe(n->ts, sizeof n->ts);
}

static void nsec_reject(ntx_nsec *n, const char *why) {
    nsec_rejects++;
    n->failed = 1;
    snprintf(n->reject, sizeof n->reject, "%s", why);
    nsec_wipe_all(n);
}

static void nsec_wipe_secrets(ntx_nsec *n) {
    /* ESTAB: long-term-for-the-connection secrets are spent; the record keys
     * (send/recv gcm + iv + seq) and the KDF secrets stay until free. */
    ntx_wipe(n->kem_dk, sizeof n->kem_dk);
    ntx_wipe(n->ec_priv, sizeof n->ec_priv);
    ntx_wipe(n->sig_sk, sizeof n->sig_sk);
    ntx_wipe(&n->ts_ctx, sizeof n->ts_ctx);
    ntx_wipe(n->ts, sizeof n->ts);
    ntx_wipe(n->confirm_i, sizeof n->confirm_i);
    ntx_wipe(n->confirm_r, sizeof n->confirm_r);
}

static void nsec_rand_or(uint8_t *dst, size_t k, const uint8_t *fixed) {
    if (fixed)
        memcpy(dst, fixed, k);
    else
        ntx_rand_bytes(dst, k);
}

/* HKDF-Expand-Label with the ntx-local prefix (RFC 9846 §7.1 HkdfLabel shape). */
static int nsec_expand_label(const uint8_t secret[48], const char *label, size_t L,
                             uint8_t *out) {
    uint8_t info[64];
    size_t llen = strlen(label);
    if (9 + llen > 255 || 13 + llen > sizeof info || L == 0) return -1;
    info[0] = (uint8_t)(L >> 8);
    info[1] = (uint8_t)(L & 0xff);
    info[2] = (uint8_t)(9 + llen);
    memcpy(info + 3, NSEC_LABEL_PREFIX, 9);
    memcpy(info + 3 + 9, label, llen);
    info[3 + 9 + llen] = 0;
    return ntx_hkdf_expand_sha384(secret, info, 13 + llen, L, out);
}

/* Derive the full key schedule from ss and ts; install per-role record keys. */
static void nsec_derive(ntx_nsec *n, const uint8_t ss[80]) {
    uint8_t zero48[48], eae[48], wk_i[44], wk_r[44], mac[48];
    memset(zero48, 0, sizeof zero48);
    ntx_hkdf_extract_sha384(zero48, 48, ss, 80, eae);
    nsec_expand_label(eae, "dt i", 48, n->dk_i);
    nsec_expand_label(eae, "dt r", 48, n->dk_r);
    ntx_wipe(eae, sizeof eae);
    nsec_expand_label(n->dk_i, "finished", 48, n->fk_i);
    nsec_expand_label(n->dk_r, "finished", 48, n->fk_r);
    nsec_expand_label(n->dk_i, "write key", 44, wk_i);
    nsec_expand_label(n->dk_r, "write key", 44, wk_r);
    ntx_hmac_sha384(n->fk_i, 48, n->ts, 48, mac);
    memcpy(n->confirm_i, mac, 32);
    ntx_hmac_sha384(n->fk_r, 48, n->ts, 48, mac);
    memcpy(n->confirm_r, mac, 32);
    ntx_wipe(mac, sizeof mac);

    const uint8_t *sw = n->role == NTX_NSEC_INITIATOR ? wk_i : wk_r;
    const uint8_t *rw = n->role == NTX_NSEC_INITIATOR ? wk_r : wk_i;
    ntx_aes256_gcm_init(&n->send_gcm, sw);
    memcpy(n->send_iv, sw + 32, 12);
    ntx_aes256_gcm_init(&n->recv_gcm, rw);
    memcpy(n->recv_iv, rw + 32, 12);
    n->send_seq = 0;
    n->recv_seq = 0;
    ntx_wipe(wk_i, sizeof wk_i);
    ntx_wipe(wk_r, sizeof wk_r);
}

/* ts = SHA384(A || B-head) from the running context (which must already hold
 * A || B-head); the running context is left unfinalized for the sig_i chain. */
static void nsec_finalize_ts(ntx_nsec *n) {
    ntx_sha512_ctx c = n->ts_ctx;
    ntx_sha512_final(&c, n->ts);
    ntx_wipe(&c, sizeof c);
}

/* SHA384(T_AB || sig_r || confirm_r) — the sig_i message hash. */
static void nsec_hash_full_b(const ntx_nsec *n, const uint8_t *sig_r, const uint8_t *confirm_r,
                             uint8_t out[48]) {
    ntx_sha512_ctx c = n->ts_ctx;
    ntx_sha512_update(&c, sig_r, 4627);
    ntx_sha512_update(&c, confirm_r, 32);
    ntx_sha512_final(&c, out);
    ntx_wipe(&c, sizeof c);
}

static void nsec_sig_msg(uint8_t m[60], const uint8_t h[48]) {
    memcpy(m, NSEC_SIG_CTX, 11);
    m[11] = 0x00;
    memcpy(m + 12, h, 48);
}

static int nsec_send_out(ntx_nsec *n) {
    while (n->sent < n->outn) {
        ssize_t w = nsec_io_send(n, n->out + n->sent, n->outn - n->sent);
        if (w > 0) {
            n->sent += (size_t)w;
            continue;
        }
        if (w < 0) return -1;
        return 0; /* would block */
    }
    return 1;
}

/* Fill in->in up to in->need. 1 complete, 0 would block, -1 EOF. */
static int nsec_recv_need(ntx_nsec *n) {
    while (n->inn < n->need) {
        ssize_t r = nsec_io_recv(n, n->in + n->inn, sizeof n->in - n->inn);
        if (r > 0) {
            n->inn += (size_t)r;
            continue;
        }
        if (r == 0) return -1;
        return 0;
    }
    return 1;
}

static void nsec_consume(ntx_nsec *n, size_t k) {
    if (k >= n->inn) {
        n->inn = 0;
        return;
    }
    memmove(n->in, n->in + k, n->inn - k);
    n->inn -= k;
}

static int nsec_ih_match(const ntx_nsec *n, const uint8_t ih[20]) {
    if (ntx_ct_eq(n->infohash, ih, 20)) return 1;
    for (int i = 0; i < n->infohash_cand_n; i++)
        if (ntx_ct_eq(n->infohash_cand[i], ih, 20)) return 1;
    return 0;
}

/* ---- initiator ---- */

static int nsec_initiator_build_a(ntx_nsec *n) {
    uint8_t d64[64];
    memset(n->out, 0, NTX_NSEC_A_LEN);
    memcpy(n->out, NTX_NSEC_MAGIC, NTX_NSEC_MAGIC_LEN);
    n->out[6] = (uint8_t)(NTX_NSEC_VER >> 8);
    n->out[7] = (uint8_t)(NTX_NSEC_VER & 0xff);
    n->out[8] = (uint8_t)(NTX_NSEC_GROUP >> 8);
    n->out[9] = (uint8_t)(NTX_NSEC_GROUP & 0xff);
    n->out[10] = (uint8_t)(NTX_NSEC_SUITE >> 8);
    n->out[11] = (uint8_t)(NTX_NSEC_SUITE & 0xff);

    nsec_rand_or(d64, sizeof d64, n->t_kem_d);
    mlkem1024_keypair(n->out + NSEC_OFF_A_EK, n->kem_dk, d64);
    ntx_wipe(d64, sizeof d64);

    nsec_rand_or(d64, sizeof d64, n->t_ec_d64);
    if (p384_keypair(n->ec_priv, n->out + NSEC_OFF_A_PUB, d64) != 0) return -1;
    ntx_wipe(d64, sizeof d64);

    uint8_t seed[32];
    nsec_rand_or(seed, sizeof seed, n->t_sig_seed);
    mldsa87_keypair(n->out + NSEC_OFF_A_PK, n->sig_sk, seed);
    ntx_wipe(seed, sizeof seed);

    memcpy(n->out + NSEC_OFF_A_IH, n->infohash, 20);
    nsec_rand_or(n->out + NSEC_OFF_A_NONCE, 32, n->t_nonce);

    n->outn = NTX_NSEC_A_LEN;
    n->sent = 0;
    ntx_sha384_init(&n->ts_ctx);
    ntx_sha512_update(&n->ts_ctx, n->out, NTX_NSEC_A_LEN);
    n->ts_fed_a = 1;
    n->state = NTX_NSEC_ST_SEND_A;
    return 0;
}

/* Msg A is built on the first step, not in init: the session sets the
 * infohash after init (same call order as the old ntx_pe). */
static int nsec_initiator_start(ntx_nsec *n) {
    if (n->outn == 0 && nsec_initiator_build_a(n) != 0) {
        nsec_reject(n, "rng");
        return NTX_NSEC_FAIL;
    }
    return NTX_NSEC_OK;
}

static int nsec_initiator_await_b(ntx_nsec *n) {
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *B = n->in;
    if (!p384_valid_pub(B + NSEC_OFF_B_PUB)) {
        nsec_reject(n, "pub_r");
        return NTX_NSEC_FAIL;
    }
    uint8_t ss[80], x48[48];
    mlkem1024_decap(n->kem_dk, B + 0, ss + 48); /* implicit rejection: never errors */
    if (p384_ecdh(n->ec_priv, B + NSEC_OFF_B_PUB, x48) != 0) {
        nsec_reject(n, "ecdh");
        return NTX_NSEC_FAIL;
    }
    memcpy(ss, x48, 48);
    ntx_wipe(x48, sizeof x48);

    ntx_sha512_update(&n->ts_ctx, B, NTX_NSEC_B_HEAD);
    n->ts_fed_b = 1;
    nsec_finalize_ts(n);
    nsec_derive(n, ss);
    ntx_wipe(ss, sizeof ss);

    /* confirm first: a tampered ct changes every derived key exactly like a
     * ciphertext for the wrong key, so both close as "confirm_r". */
    if (!ntx_ct_eq(n->confirm_r, B + NSEC_OFF_B_CONF, 32)) {
        nsec_reject(n, "confirm_r");
        return NTX_NSEC_FAIL;
    }
    uint8_t m[60];
    nsec_sig_msg(m, n->ts);
    if (mldsa87_verify(B + NSEC_OFF_B_PK, m, 60, B + NSEC_OFF_B_SIG) != 1) {
        nsec_reject(n, "sig_r");
        return NTX_NSEC_FAIL;
    }

    uint8_t h[48];
    nsec_hash_full_b(n, B + NSEC_OFF_B_SIG, B + NSEC_OFF_B_CONF, h);
    nsec_sig_msg(m, h);
    ntx_wipe(h, sizeof h);
    mldsa87_sign(n->sig_sk, n->out, m, 60, NULL);
    memcpy(n->out + NSEC_OFF_C_CONF, n->confirm_i, 32);
    n->outn = NTX_NSEC_C_LEN;
    n->sent = 0;
    nsec_consume(n, NTX_NSEC_B_LEN);
    n->state = NTX_NSEC_ST_SEND_C;
    return NTX_NSEC_OK;
}

/* ---- responder ---- */

static int nsec_responder_await_a(ntx_nsec *n) {
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *A = n->in;
    if (memcmp(A, NTX_NSEC_MAGIC, NTX_NSEC_MAGIC_LEN) != 0) {
        nsec_reject(n, "magic");
        return NTX_NSEC_FAIL;
    }
    if (A[6] != (uint8_t)(NTX_NSEC_VER >> 8) || A[7] != (uint8_t)(NTX_NSEC_VER & 0xff)) {
        nsec_reject(n, "version");
        return NTX_NSEC_FAIL;
    }
    if (A[8] != (uint8_t)(NTX_NSEC_GROUP >> 8) || A[9] != (uint8_t)(NTX_NSEC_GROUP & 0xff)) {
        nsec_reject(n, "group");
        return NTX_NSEC_FAIL;
    }
    if (A[10] != (uint8_t)(NTX_NSEC_SUITE >> 8) || A[11] != (uint8_t)(NTX_NSEC_SUITE & 0xff)) {
        nsec_reject(n, "suite");
        return NTX_NSEC_FAIL;
    }
    if (mlkem1024_check_ek(A + NSEC_OFF_A_EK) != 1) {
        nsec_reject(n, "ek");
        return NTX_NSEC_FAIL;
    }
    if (!p384_valid_pub(A + NSEC_OFF_A_PUB)) {
        nsec_reject(n, "pub_i");
        return NTX_NSEC_FAIL;
    }
    memcpy(n->peer_pk, A + NSEC_OFF_A_PK, 2592);
    n->ih_matched = nsec_ih_match(n, A + NSEC_OFF_A_IH);

    ntx_sha384_init(&n->ts_ctx);
    ntx_sha512_update(&n->ts_ctx, A, NTX_NSEC_A_LEN);
    n->ts_fed_a = 1;

    uint8_t ss[80], x48[48], d64[64], seed[32], m32[32];
    nsec_rand_or(d64, sizeof d64, n->t_ec_d64);
    if (p384_keypair(n->ec_priv, n->out + NSEC_OFF_B_PUB, d64) != 0) {
        nsec_reject(n, "rng");
        return NTX_NSEC_FAIL;
    }
    ntx_wipe(d64, sizeof d64);

    if (p384_ecdh(n->ec_priv, A + NSEC_OFF_A_PUB, x48) != 0) {
        nsec_reject(n, "ecdh");
        return NTX_NSEC_FAIL;
    }
    memcpy(ss, x48, 48);
    ntx_wipe(x48, sizeof x48);

    nsec_rand_or(m32, sizeof m32, n->t_kem_m);
    mlkem1024_encap(A + NSEC_OFF_A_EK, n->out, ss + 48, m32);
    ntx_wipe(m32, sizeof m32);

    nsec_rand_or(seed, sizeof seed, n->t_sig_seed);
    mldsa87_keypair(n->out + NSEC_OFF_B_PK, n->sig_sk, seed);
    ntx_wipe(seed, sizeof seed);

    nsec_rand_or(n->out + NSEC_OFF_B_NONCE, 32, n->t_nonce);

    ntx_sha512_update(&n->ts_ctx, n->out, NTX_NSEC_B_HEAD);
    n->ts_fed_b = 1;
    nsec_finalize_ts(n);
    nsec_derive(n, ss);
    ntx_wipe(ss, sizeof ss);

    uint8_t msg[60];
    nsec_sig_msg(msg, n->ts);
    mldsa87_sign(n->sig_sk, n->out + NSEC_OFF_B_SIG, msg, 60, NULL);
    memcpy(n->out + NSEC_OFF_B_CONF, n->confirm_r, 32);
    n->outn = NTX_NSEC_B_LEN;
    n->sent = 0;
    nsec_consume(n, NTX_NSEC_A_LEN);
    n->state = NTX_NSEC_ST_SEND_B;
    return NTX_NSEC_OK;
}

static int nsec_responder_await_c(ntx_nsec *n) {
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *C = n->in;
    /* confirm first (see initiator side): wrong-key and tampered-ct closes on
     * the initiator look exactly like a bad confirm here. */
    if (!ntx_ct_eq(n->confirm_i, C + NSEC_OFF_C_CONF, 32)) {
        nsec_reject(n, "confirm_i");
        return NTX_NSEC_FAIL;
    }
    uint8_t h[48], m[60];
    nsec_hash_full_b(n, n->out + NSEC_OFF_B_SIG, n->out + NSEC_OFF_B_CONF, h);
    nsec_sig_msg(m, h);
    ntx_wipe(h, sizeof h);
    if (mldsa87_verify(n->peer_pk, m, 60, C) != 1) {
        nsec_reject(n, "sig_i");
        return NTX_NSEC_FAIL;
    }
    if (!n->ih_matched) {
        nsec_reject(n, "infohash"); /* close AFTER the confirms */
        return NTX_NSEC_FAIL;
    }
    nsec_consume(n, NTX_NSEC_C_LEN);
    nsec_wipe_secrets(n);
    n->state = NTX_NSEC_ST_ESTAB;
    return NTX_NSEC_DONE;
}

/* ---- public API ---- */

int ntx_nsec_init(ntx_nsec *n, int role, int fd) {
    memset(n, 0, sizeof *n);
    n->role = role;
    n->fd = fd;
    if (role == NTX_NSEC_INITIATOR) {
        n->state = NTX_NSEC_ST_SEND_A;
        return 0;
    }
    n->state = NTX_NSEC_ST_AWAIT_A;
    n->need = NTX_NSEC_A_LEN;
    return 0;
}

void ntx_nsec_set_netx(ntx_nsec *n, struct ntx_netx *netx) { n->netx = netx; }

void ntx_nsec_set_infohash(ntx_nsec *n, const uint8_t hash[20]) {
    memcpy(n->infohash, hash, 20);
    n->infohash_cand_n = 0;
}

void ntx_nsec_add_infohash_candidate(ntx_nsec *n, const uint8_t hash[20]) {
    if (n->infohash_cand_n >= NTX_NSEC_INFOHASH_CAND) return;
    memcpy(n->infohash_cand[n->infohash_cand_n++], hash, 20);
}

int ntx_nsec_step(ntx_nsec *n) {
    if (n->failed) return NTX_NSEC_FAIL;
    switch (n->state) {
    case NTX_NSEC_ST_SEND_A:
    case NTX_NSEC_ST_SEND_B:
    case NTX_NSEC_ST_SEND_C: {
        if (n->state == NTX_NSEC_ST_SEND_A) {
            int s = nsec_initiator_start(n);
            if (s != NTX_NSEC_OK) return s;
        }
        int r = nsec_send_out(n);
        if (r < 0) {
            nsec_reject(n, "eof");
            return NTX_NSEC_FAIL;
        }
        if (r == 0) return NTX_NSEC_OK;
        if (n->state == NTX_NSEC_ST_SEND_A) {
            n->state = NTX_NSEC_ST_AWAIT_B;
            n->need = NTX_NSEC_B_LEN;
        } else if (n->state == NTX_NSEC_ST_SEND_B) {
            n->state = NTX_NSEC_ST_AWAIT_C;
            n->need = NTX_NSEC_C_LEN;
        } else {
            nsec_wipe_secrets(n);
            n->state = NTX_NSEC_ST_ESTAB;
            return NTX_NSEC_DONE;
        }
        return NTX_NSEC_OK;
    }
    case NTX_NSEC_ST_AWAIT_B:
        return nsec_initiator_await_b(n);
    case NTX_NSEC_ST_AWAIT_A:
        return nsec_responder_await_a(n);
    case NTX_NSEC_ST_AWAIT_C:
        return nsec_responder_await_c(n);
    case NTX_NSEC_ST_ESTAB:
        return NTX_NSEC_DONE;
    default:
        nsec_reject(n, "state");
        return NTX_NSEC_FAIL;
    }
}

int ntx_nsec_done(const ntx_nsec *n) { return n->state == NTX_NSEC_ST_ESTAB && !n->failed; }

int ntx_nsec_failed(const ntx_nsec *n) { return n->failed; }

const char *ntx_nsec_reject_reason(const ntx_nsec *n) {
    return n->failed ? n->reject : NULL;
}

uint64_t ntx_nsec_reject_count(void) { return nsec_rejects; }

int ntx_nsec_ih_matched(const ntx_nsec *n) { return n->ih_matched; }

static void nsec_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t seq) {
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(seq >> (8 * (7 - i)));
}

int ntx_nsec_seal(ntx_nsec *n, const uint8_t *pt, size_t n_pt, uint8_t *out, size_t cap) {
    if (n->state != NTX_NSEC_ST_ESTAB || n->failed) return -1;
    if (!pt || !out || n_pt < 1 || n_pt > NTX_NSEC_MAX_PLAIN) return -1;
    if (cap < 2 + n_pt + 16) return -1;
    out[0] = (uint8_t)(n_pt >> 8);
    out[1] = (uint8_t)(n_pt & 0xff);
    uint8_t nonce[12], aad[10];
    nsec_nonce(nonce, n->send_iv, n->send_seq);
    aad[0] = out[0];
    aad[1] = out[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(n->send_seq >> (8 * (7 - i)));
    if (ntx_aes256_gcm_seal(&n->send_gcm, nonce, aad, sizeof aad, pt, n_pt, out + 2,
                            out + 2 + n_pt) != 0) {
        ntx_wipe(nonce, sizeof nonce);
        return -1;
    }
    ntx_wipe(nonce, sizeof nonce);
    n->send_seq++;
    return (int)(2 + n_pt + 16);
}

int ntx_nsec_open(ntx_nsec *n, const uint8_t *rec, size_t reclen, uint8_t *pt, size_t cap,
                  size_t *pt_len) {
    if (pt_len) *pt_len = 0;
    if (n->state != NTX_NSEC_ST_ESTAB || n->failed) return -1;
    if (!rec || !pt || reclen < 2 + 1 + 16) {
        nsec_reject(n, "record_len");
        return -1;
    }
    size_t len = ((size_t)rec[0] << 8) | rec[1];
    if (len < 1 || len > NTX_NSEC_MAX_PLAIN || reclen != 2 + len + 16) {
        nsec_reject(n, "record_len");
        return -1;
    }
    if (cap < len) return -1; /* caller buffer too small: not a wire fault */
    uint8_t nonce[12], aad[10];
    nsec_nonce(nonce, n->recv_iv, n->recv_seq);
    aad[0] = rec[0];
    aad[1] = rec[1];
    for (int i = 0; i < 8; i++) aad[2 + i] = (uint8_t)(n->recv_seq >> (8 * (7 - i)));
    /* gcm open does the constant-time tag compare and zeroizes pt on failure;
     * replay, seq jump, corruption and wrong key are one indistinguishable
     * fatal class by design. */
    if (ntx_aes256_gcm_open(&n->recv_gcm, nonce, aad, sizeof aad, rec + 2, len, pt,
                            rec + 2 + len) != 0) {
        ntx_wipe(nonce, sizeof nonce);
        nsec_reject(n, "record_auth");
        return -1;
    }
    ntx_wipe(nonce, sizeof nonce);
    n->recv_seq++;
    if (pt_len) *pt_len = len;
    return 0;
}

size_t ntx_nsec_drain(ntx_nsec *n, uint8_t *buf, size_t cap) {
    if (!buf || !cap || !n->inn) return 0;
    size_t k = n->inn < cap ? n->inn : cap;
    memcpy(buf, n->in, k);
    nsec_consume(n, k);
    return k;
}

void ntx_nsec_test_seeds(ntx_nsec *n, const uint8_t kem_d[64], const uint8_t kem_m[32],
                         const uint8_t ec_d64[64], const uint8_t sig_seed[32],
                         const uint8_t nonce[32]) {
    n->t_kem_d = kem_d;
    n->t_kem_m = kem_m;
    n->t_ec_d64 = ec_d64;
    n->t_sig_seed = sig_seed;
    n->t_nonce = nonce;
}

void ntx_nsec_test_keys(const ntx_nsec *n, uint8_t dk_i[48], uint8_t dk_r[48], uint8_t fk_i[48],
                        uint8_t fk_r[48]) {
    memcpy(dk_i, n->dk_i, 48);
    memcpy(dk_r, n->dk_r, 48);
    memcpy(fk_i, n->fk_i, 48);
    memcpy(fk_r, n->fk_r, 48);
}
