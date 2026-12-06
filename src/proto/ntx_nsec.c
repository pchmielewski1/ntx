#include "ntx_nsec.h"

#include "../crypto/ntx_aes.h"
#include "../crypto/ntx_ct.h"
#include "../crypto/ntx_hkdf.h"
#include "../crypto/ntx_hmac.h"
#include "../crypto/ntx_mldsa.h"
#include "../crypto/ntx_mlkem.h"
#include "../crypto/ntx_p384.h"
#include "../crypto/ntx_rng.h"
#include "../crypto/ntx_sha512.h"
#include "../net/ntx_netx.h"

#include <stdio.h>
#include <stdlib.h>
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
 *
 * Memory contract (controller ruling): the per-peer steady state (ntx_nsec)
 * holds only the established-channel keys (44 B per direction), seq counters,
 * SM state and reject reason. All handshake key material and message buffers
 * live in `hs`, one heap block allocated by ntx_nsec_init and wiped + freed
 * on ESTAB and on every close/abort path.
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

#define NSEC_OUT_CAP NTX_NSEC_B_LEN
#define NSEC_IN_CAP (NTX_NSEC_B_LEN + NTX_NSEC_IN_SLACK)

struct ntx_nsec_hs {
    uint8_t infohash[20];
    uint8_t infohash_cand[NTX_NSEC_INFOHASH_CAND][20];
    int infohash_cand_n;

    /* deterministic test hooks (all NULL = CSPRNG) */
    const uint8_t *t_kem_d;  /* 64 B ML-KEM keypair seed d */
    const uint8_t *t_kem_m;  /* 32 B ML-KEM encap seed m */
    const uint8_t *t_ec_d64; /* 64 B P-384 keypair seed */
    const uint8_t *t_sig_seed; /* 32 B ML-DSA keypair seed */
    const uint8_t *t_nonce;  /* 32 B connection nonce */
    uint8_t *t_keys_out;     /* capture dk_i||dk_r||fk_i||fk_r at derive */

    uint8_t *out; /* NSEC_OUT_CAP */
    size_t outn, sent;
    uint8_t *in; /* NSEC_IN_CAP */
    size_t inn, need;

    /* handshake key material — wiped + freed at ESTAB and on every close */
    uint8_t kem_dk[3168]; /* initiator only (responder never decaps) */
    uint8_t ec_priv[48];
    uint8_t sig_sk[4896];
    uint8_t peer_pk[2592]; /* peer ML-DSA-87 pk, kept until the SM ends */

    /* transcript: running SHA384 over A || B-head, then forked for sig_i msg */
    ntx_sha512_ctx ts_ctx;
    uint8_t ts[48];

    /* key schedule (record keys are copied to the steady state at derive) */
    uint8_t dk_i[48], dk_r[48], fk_i[48], fk_r[48];
    uint8_t confirm_i[32], confirm_r[32];
};

static const char NSEC_LABEL_PREFIX[] = "ntx nsec "; /* trailing space is normative */
static const char NSEC_SIG_CTX[] = "NTXSEC peer";    /* 11 B, followed by 0x00 */

static uint64_t nsec_rejects;

static ssize_t nsec_io_send(ntx_nsec *n, const void *data, size_t k) {
    if (n->netx)
        return ntx_netx_write(n->netx, n->fd, (const uint8_t *)data, k);
    return send(n->fd, data, k, MSG_NOSIGNAL);
}

static ssize_t nsec_io_recv(ntx_nsec *n, void *buf, size_t k) {
    if (n->netx)
        return ntx_netx_read(n->netx, n->fd, (uint8_t *)buf, k);
    return recv(n->fd, buf, k, 0);
}

static void nsec_wipe_scratch(ntx_nsec_hs *hs) {
    if (!hs) return;
    ntx_wipe(hs->kem_dk, sizeof hs->kem_dk);
    ntx_wipe(hs->ec_priv, sizeof hs->ec_priv);
    ntx_wipe(hs->sig_sk, sizeof hs->sig_sk);
    ntx_wipe(hs->peer_pk, sizeof hs->peer_pk);
    ntx_wipe(&hs->ts_ctx, sizeof hs->ts_ctx);
    ntx_wipe(hs->ts, sizeof hs->ts);
    ntx_wipe(hs->dk_i, sizeof hs->dk_i);
    ntx_wipe(hs->dk_r, sizeof hs->dk_r);
    ntx_wipe(hs->fk_i, sizeof hs->fk_i);
    ntx_wipe(hs->fk_r, sizeof hs->fk_r);
    ntx_wipe(hs->confirm_i, sizeof hs->confirm_i);
    ntx_wipe(hs->confirm_r, sizeof hs->confirm_r);
    ntx_wipe(hs->in, NSEC_IN_CAP);
    ntx_wipe(hs->out, NSEC_OUT_CAP);
}

static void nsec_free_scratch(ntx_nsec *n) {
    if (!n->hs) return;
    nsec_wipe_scratch(n->hs);
    free(n->hs);
    n->hs = NULL;
}

static void nsec_free_left(ntx_nsec *n) {
    if (n->left) {
        ntx_wipe(n->left, n->leftn);
        free(n->left);
        n->left = NULL;
    }
    n->leftn = n->left_off = 0;
}

static void nsec_wipe_channel(ntx_nsec *n) {
    ntx_wipe(n->send_key, sizeof n->send_key);
    ntx_wipe(n->send_iv, sizeof n->send_iv);
    ntx_wipe(n->recv_key, sizeof n->recv_key);
    ntx_wipe(n->recv_iv, sizeof n->recv_iv);
    n->send_seq = n->recv_seq = 0;
}

static void nsec_reject(ntx_nsec *n, const char *why) {
    nsec_rejects++;
    n->failed = 1;
    snprintf(n->reject, sizeof n->reject, "%s", why);
    nsec_free_scratch(n);
    nsec_free_left(n);
    nsec_wipe_channel(n);
}

static void nsec_estab(ntx_nsec *n) {
    /* Stash any bytes already pipelined past the handshake (ciphertext, not
     * key material) for the session to drain, then wipe + free the scratch. */
    if (n->hs && n->hs->inn > 0) {
        uint8_t *l = malloc(n->hs->inn);
        if (l) {
            memcpy(l, n->hs->in, n->hs->inn);
            n->left = l;
            n->leftn = n->hs->inn;
            n->left_off = 0;
        }
        /* If the stash allocation fails the peer is simply dropped later by
         * the session's record framing; never keep the scratch alive for it. */
    }
    nsec_free_scratch(n);
    n->state = NTX_NSEC_ST_ESTAB;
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

/* Derive the full key schedule from ss and ts; install the established-channel
 * keys into the steady state (the scratch copy is spent at ESTAB). */
static void nsec_derive(ntx_nsec *n, const uint8_t ss[80]) {
    ntx_nsec_hs *hs = n->hs;
    uint8_t zero48[48], eae[48], wk_i[44], wk_r[44], mac[48];
    memset(zero48, 0, sizeof zero48);
    ntx_hkdf_extract_sha384(zero48, 48, ss, 80, eae);
    nsec_expand_label(eae, "dt i", 48, hs->dk_i);
    nsec_expand_label(eae, "dt r", 48, hs->dk_r);
    ntx_wipe(eae, sizeof eae);
    nsec_expand_label(hs->dk_i, "finished", 48, hs->fk_i);
    nsec_expand_label(hs->dk_r, "finished", 48, hs->fk_r);
    nsec_expand_label(hs->dk_i, "write key", 44, wk_i);
    nsec_expand_label(hs->dk_r, "write key", 44, wk_r);
    ntx_hmac_sha384(hs->fk_i, 48, hs->ts, 48, mac);
    memcpy(hs->confirm_i, mac, 32);
    ntx_hmac_sha384(hs->fk_r, 48, hs->ts, 48, mac);
    memcpy(hs->confirm_r, mac, 32);
    ntx_wipe(mac, sizeof mac);
    if (hs->t_keys_out) {
        memcpy(hs->t_keys_out, hs->dk_i, 48);
        memcpy(hs->t_keys_out + 48, hs->dk_r, 48);
        memcpy(hs->t_keys_out + 96, hs->fk_i, 48);
        memcpy(hs->t_keys_out + 144, hs->fk_r, 48);
    }

    const uint8_t *sw = n->role == NTX_NSEC_INITIATOR ? wk_i : wk_r;
    const uint8_t *rw = n->role == NTX_NSEC_INITIATOR ? wk_r : wk_i;
    memcpy(n->send_key, sw, 32);
    memcpy(n->send_iv, sw + 32, 12);
    memcpy(n->recv_key, rw, 32);
    memcpy(n->recv_iv, rw + 32, 12);
    n->send_seq = 0;
    n->recv_seq = 0;
    ntx_wipe(wk_i, sizeof wk_i);
    ntx_wipe(wk_r, sizeof wk_r);
}

/* ts = SHA384(A || B-head) from the running context (which must already hold
 * A || B-head); the running context is left unfinalized for the sig_i chain. */
static void nsec_finalize_ts(ntx_nsec *n) {
    ntx_sha512_ctx c = n->hs->ts_ctx;
    ntx_sha512_final(&c, n->hs->ts);
    ntx_wipe(&c, sizeof c);
}

/* SHA384(T_AB || sig_r || confirm_r) — the sig_i message hash. */
static void nsec_hash_full_b(const ntx_nsec *n, const uint8_t *sig_r, const uint8_t *confirm_r,
                             uint8_t out[48]) {
    ntx_sha512_ctx c = n->hs->ts_ctx;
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
    ntx_nsec_hs *hs = n->hs;
    while (hs->sent < hs->outn) {
        ssize_t w = nsec_io_send(n, hs->out + hs->sent, hs->outn - hs->sent);
        if (w > 0) {
            hs->sent += (size_t)w;
            continue;
        }
        if (w < 0) return -1;
        return 0; /* would block */
    }
    return 1;
}

/* Fill hs->in up to hs->need. 1 complete, 0 would block, -1 EOF. */
static int nsec_recv_need(ntx_nsec *n) {
    ntx_nsec_hs *hs = n->hs;
    while (hs->inn < hs->need) {
        ssize_t r = nsec_io_recv(n, hs->in + hs->inn, NSEC_IN_CAP - hs->inn);
        if (r > 0) {
            hs->inn += (size_t)r;
            continue;
        }
        if (r == 0) return -1;
        return 0;
    }
    return 1;
}

static void nsec_consume(ntx_nsec *n, size_t k) {
    ntx_nsec_hs *hs = n->hs;
    if (k >= hs->inn) {
        hs->inn = 0;
        return;
    }
    memmove(hs->in, hs->in + k, hs->inn - k);
    hs->inn -= k;
}

static int nsec_ih_match(const ntx_nsec *n, const uint8_t ih[20]) {
    const ntx_nsec_hs *hs = n->hs;
    if (ntx_ct_eq(hs->infohash, ih, 20)) return 1;
    for (int i = 0; i < hs->infohash_cand_n; i++)
        if (ntx_ct_eq(hs->infohash_cand[i], ih, 20)) return 1;
    return 0;
}

/* ---- initiator ---- */

static int nsec_initiator_build_a(ntx_nsec *n) {
    ntx_nsec_hs *hs = n->hs;
    uint8_t d64[64];
    memset(hs->out, 0, NTX_NSEC_A_LEN);
    memcpy(hs->out, NTX_NSEC_MAGIC, NTX_NSEC_MAGIC_LEN);
    hs->out[6] = (uint8_t)(NTX_NSEC_VER >> 8);
    hs->out[7] = (uint8_t)(NTX_NSEC_VER & 0xff);
    hs->out[8] = (uint8_t)(NTX_NSEC_GROUP >> 8);
    hs->out[9] = (uint8_t)(NTX_NSEC_GROUP & 0xff);
    hs->out[10] = (uint8_t)(NTX_NSEC_SUITE >> 8);
    hs->out[11] = (uint8_t)(NTX_NSEC_SUITE & 0xff);

    nsec_rand_or(d64, sizeof d64, hs->t_kem_d);
    mlkem1024_keypair(hs->out + NSEC_OFF_A_EK, hs->kem_dk, d64);
    ntx_wipe(d64, sizeof d64);

    nsec_rand_or(d64, sizeof d64, hs->t_ec_d64);
    if (p384_keypair(hs->ec_priv, hs->out + NSEC_OFF_A_PUB, d64) != 0) return -1;
    ntx_wipe(d64, sizeof d64);

    uint8_t seed[32];
    nsec_rand_or(seed, sizeof seed, hs->t_sig_seed);
    mldsa87_keypair(hs->out + NSEC_OFF_A_PK, hs->sig_sk, seed);
    ntx_wipe(seed, sizeof seed);

    memcpy(hs->out + NSEC_OFF_A_IH, hs->infohash, 20);
    nsec_rand_or(hs->out + NSEC_OFF_A_NONCE, 32, hs->t_nonce);

    hs->outn = NTX_NSEC_A_LEN;
    hs->sent = 0;
    ntx_sha384_init(&hs->ts_ctx);
    ntx_sha512_update(&hs->ts_ctx, hs->out, NTX_NSEC_A_LEN);
    n->state = NTX_NSEC_ST_SEND_A;
    return 0;
}

/* Msg A is built on the first step, not in init: the session sets the
 * infohash after init (same call order as the old ntx_pe). */
static int nsec_initiator_start(ntx_nsec *n) {
    if (n->hs->outn == 0 && nsec_initiator_build_a(n) != 0) {
        nsec_reject(n, "rng");
        return NTX_NSEC_FAIL;
    }
    return NTX_NSEC_OK;
}

static int nsec_initiator_await_b(ntx_nsec *n) {
    ntx_nsec_hs *hs = n->hs;
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *B = hs->in;
    if (!p384_valid_pub(B + NSEC_OFF_B_PUB)) {
        nsec_reject(n, "pub_r");
        return NTX_NSEC_FAIL;
    }
    uint8_t ss[80], x48[48];
    mlkem1024_decap(hs->kem_dk, B + 0, ss + 48); /* implicit rejection: never errors */
    if (p384_ecdh(hs->ec_priv, B + NSEC_OFF_B_PUB, x48) != 0) {
        nsec_reject(n, "ecdh");
        return NTX_NSEC_FAIL;
    }
    memcpy(ss, x48, 48);
    ntx_wipe(x48, sizeof x48);

    ntx_sha512_update(&hs->ts_ctx, B, NTX_NSEC_B_HEAD);
    nsec_finalize_ts(n);
    nsec_derive(n, ss);
    ntx_wipe(ss, sizeof ss);

    /* confirm first: a tampered ct changes every derived key exactly like a
     * ciphertext for the wrong key, so both close as "confirm_r". */
    if (!ntx_ct_eq(hs->confirm_r, B + NSEC_OFF_B_CONF, 32)) {
        nsec_reject(n, "confirm_r");
        return NTX_NSEC_FAIL;
    }
    uint8_t m[60];
    nsec_sig_msg(m, hs->ts);
    if (mldsa87_verify(B + NSEC_OFF_B_PK, m, 60, B + NSEC_OFF_B_SIG) != 1) {
        nsec_reject(n, "sig_r");
        return NTX_NSEC_FAIL;
    }

    uint8_t h[48];
    nsec_hash_full_b(n, B + NSEC_OFF_B_SIG, B + NSEC_OFF_B_CONF, h);
    nsec_sig_msg(m, h);
    ntx_wipe(h, sizeof h);
    mldsa87_sign(hs->sig_sk, hs->out, m, 60, NULL);
    memcpy(hs->out + NSEC_OFF_C_CONF, hs->confirm_i, 32);
    hs->outn = NTX_NSEC_C_LEN;
    hs->sent = 0;
    nsec_consume(n, NTX_NSEC_B_LEN);
    n->state = NTX_NSEC_ST_SEND_C;
    return NTX_NSEC_OK;
}

/* ---- responder ---- */

static int nsec_responder_await_a(ntx_nsec *n) {
    ntx_nsec_hs *hs = n->hs;
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *A = hs->in;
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
    memcpy(hs->peer_pk, A + NSEC_OFF_A_PK, 2592);
    n->ih_matched = nsec_ih_match(n, A + NSEC_OFF_A_IH);

    ntx_sha384_init(&hs->ts_ctx);
    ntx_sha512_update(&hs->ts_ctx, A, NTX_NSEC_A_LEN);

    uint8_t ss[80], x48[48], d64[64], seed[32], m32[32];
    nsec_rand_or(d64, sizeof d64, hs->t_ec_d64);
    if (p384_keypair(hs->ec_priv, hs->out + NSEC_OFF_B_PUB, d64) != 0) {
        nsec_reject(n, "rng");
        return NTX_NSEC_FAIL;
    }
    ntx_wipe(d64, sizeof d64);

    if (p384_ecdh(hs->ec_priv, A + NSEC_OFF_A_PUB, x48) != 0) {
        nsec_reject(n, "ecdh");
        return NTX_NSEC_FAIL;
    }
    memcpy(ss, x48, 48);
    ntx_wipe(x48, sizeof x48);

    nsec_rand_or(m32, sizeof m32, hs->t_kem_m);
    mlkem1024_encap(A + NSEC_OFF_A_EK, hs->out, ss + 48, m32);
    ntx_wipe(m32, sizeof m32);

    nsec_rand_or(seed, sizeof seed, hs->t_sig_seed);
    mldsa87_keypair(hs->out + NSEC_OFF_B_PK, hs->sig_sk, seed);
    ntx_wipe(seed, sizeof seed);

    nsec_rand_or(hs->out + NSEC_OFF_B_NONCE, 32, hs->t_nonce);

    ntx_sha512_update(&hs->ts_ctx, hs->out, NTX_NSEC_B_HEAD);
    nsec_finalize_ts(n);
    nsec_derive(n, ss);
    ntx_wipe(ss, sizeof ss);

    uint8_t msg[60];
    nsec_sig_msg(msg, hs->ts);
    mldsa87_sign(hs->sig_sk, hs->out + NSEC_OFF_B_SIG, msg, 60, NULL);
    memcpy(hs->out + NSEC_OFF_B_CONF, hs->confirm_r, 32);
    hs->outn = NTX_NSEC_B_LEN;
    hs->sent = 0;
    nsec_consume(n, NTX_NSEC_A_LEN);
    n->state = NTX_NSEC_ST_SEND_B;
    return NTX_NSEC_OK;
}

static int nsec_responder_await_c(ntx_nsec *n) {
    ntx_nsec_hs *hs = n->hs;
    int r = nsec_recv_need(n);
    if (r < 0) {
        nsec_reject(n, "eof");
        return NTX_NSEC_FAIL;
    }
    if (r == 0) return NTX_NSEC_OK;

    const uint8_t *C = hs->in;
    /* confirm first (see initiator side): wrong-key and tampered-ct closes on
     * the initiator look exactly like a bad confirm here. */
    if (!ntx_ct_eq(hs->confirm_i, C + NSEC_OFF_C_CONF, 32)) {
        nsec_reject(n, "confirm_i");
        return NTX_NSEC_FAIL;
    }
    uint8_t h[48], m[60];
    nsec_hash_full_b(n, hs->out + NSEC_OFF_B_SIG, hs->out + NSEC_OFF_B_CONF, h);
    nsec_sig_msg(m, h);
    ntx_wipe(h, sizeof h);
    if (mldsa87_verify(hs->peer_pk, m, 60, C) != 1) {
        nsec_reject(n, "sig_i");
        return NTX_NSEC_FAIL;
    }
    if (!n->ih_matched) {
        nsec_reject(n, "infohash"); /* close AFTER the confirms */
        return NTX_NSEC_FAIL;
    }
    nsec_consume(n, NTX_NSEC_C_LEN);
    nsec_estab(n);
    return NTX_NSEC_DONE;
}

/* ---- public API ---- */

int ntx_nsec_init(ntx_nsec *n, int role, int fd) {
    memset(n, 0, sizeof *n);
    ntx_nsec_hs *hs = calloc(1, sizeof *hs + NSEC_OUT_CAP + NSEC_IN_CAP);
    if (!hs) return -1;
    hs->out = (uint8_t *)(hs + 1);
    hs->in = hs->out + NSEC_OUT_CAP;
    n->hs = hs;
    n->role = role;
    n->fd = fd;
    n->started = 1;
    if (role == NTX_NSEC_INITIATOR) {
        n->state = NTX_NSEC_ST_SEND_A;
        return 0;
    }
    n->state = NTX_NSEC_ST_AWAIT_A;
    hs->need = NTX_NSEC_A_LEN;
    return 0;
}

void ntx_nsec_free(ntx_nsec *n) {
    nsec_free_scratch(n);
    nsec_free_left(n);
    nsec_wipe_channel(n);
    /* reject/failed stay readable for the session's drop log */
}

void ntx_nsec_set_netx(ntx_nsec *n, struct ntx_netx *netx) { n->netx = netx; }

void ntx_nsec_set_infohash(ntx_nsec *n, const uint8_t hash[20]) {
    if (!n->hs) return;
    memcpy(n->hs->infohash, hash, 20);
    n->hs->infohash_cand_n = 0;
}

void ntx_nsec_add_infohash_candidate(ntx_nsec *n, const uint8_t hash[20]) {
    if (!n->hs || n->hs->infohash_cand_n >= NTX_NSEC_INFOHASH_CAND) return;
    memcpy(n->hs->infohash_cand[n->hs->infohash_cand_n++], hash, 20);
}

int ntx_nsec_step(ntx_nsec *n) {
    if (n->failed) return NTX_NSEC_FAIL;
    if (n->state == NTX_NSEC_ST_ESTAB) return NTX_NSEC_DONE;
    if (!n->hs) {
        nsec_reject(n, "state");
        return NTX_NSEC_FAIL;
    }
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
            n->hs->need = NTX_NSEC_B_LEN;
        } else if (n->state == NTX_NSEC_ST_SEND_B) {
            n->state = NTX_NSEC_ST_AWAIT_C;
            n->hs->need = NTX_NSEC_C_LEN;
        } else {
            nsec_estab(n);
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

int ntx_nsec_out_pending(const ntx_nsec *n) {
    return n->hs && n->hs->sent < n->hs->outn;
}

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
    /* The steady state stores only key+iv (ruling); the round-key schedule is
     * rebuilt per record and wiped — key expansion is ~1% of a max-size seal. */
    ntx_aes256_gcm gcm;
    ntx_aes256_gcm_init(&gcm, n->send_key);
    int rc = ntx_aes256_gcm_seal(&gcm, nonce, aad, sizeof aad, pt, n_pt, out + 2, out + 2 + n_pt);
    ntx_wipe(&gcm, sizeof gcm);
    ntx_wipe(nonce, sizeof nonce);
    if (rc != 0) return -1;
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
    ntx_aes256_gcm gcm;
    ntx_aes256_gcm_init(&gcm, n->recv_key);
    /* gcm open does the constant-time tag compare and zeroizes pt on failure;
     * replay, seq jump, corruption and wrong key are one indistinguishable
     * fatal class by design. */
    int rc = ntx_aes256_gcm_open(&gcm, nonce, aad, sizeof aad, rec + 2, len, pt, rec + 2 + len);
    ntx_wipe(&gcm, sizeof gcm);
    ntx_wipe(nonce, sizeof nonce);
    if (rc != 0) {
        nsec_reject(n, "record_auth");
        return -1;
    }
    n->recv_seq++;
    if (pt_len) *pt_len = len;
    return 0;
}

size_t ntx_nsec_drain(ntx_nsec *n, uint8_t *buf, size_t cap) {
    if (!buf || !cap || !n->left) return 0;
    size_t avail = n->leftn - n->left_off;
    if (!avail) return 0;
    size_t k = avail < cap ? avail : cap;
    memcpy(buf, n->left + n->left_off, k);
    n->left_off += k;
    if (n->left_off == n->leftn) nsec_free_left(n);
    return k;
}

void ntx_nsec_test_seeds(ntx_nsec *n, const uint8_t kem_d[64], const uint8_t kem_m[32],
                         const uint8_t ec_d64[64], const uint8_t sig_seed[32],
                         const uint8_t nonce[32]) {
    if (!n->hs) return;
    n->hs->t_kem_d = kem_d;
    n->hs->t_kem_m = kem_m;
    n->hs->t_ec_d64 = ec_d64;
    n->hs->t_sig_seed = sig_seed;
    n->hs->t_nonce = nonce;
}

void ntx_nsec_test_capture_keys(ntx_nsec *n, uint8_t buf[192]) {
    if (n->hs) n->hs->t_keys_out = buf;
}

void ntx_nsec_test_establish(ntx_nsec *n, const uint8_t keys[88]) {
    nsec_free_scratch(n);
    nsec_free_left(n);
    memcpy(n->send_key, keys, 32);
    memcpy(n->send_iv, keys + 32, 12);
    memcpy(n->recv_key, keys + 44, 32);
    memcpy(n->recv_iv, keys + 76, 12);
    n->send_seq = 0;
    n->recv_seq = 0;
    n->started = 1;
    n->failed = 0;
    n->state = NTX_NSEC_ST_ESTAB;
}

#ifdef NTX_NSEC_SIZE_PROBE /* build-time size audit only (Task 10 memory ruling) */
#include <stdio.h>
int main(void) {
    printf("sizeof(ntx_nsec)=%zu x128=%zu\n", sizeof(ntx_nsec), sizeof(ntx_nsec) * 128);
    printf("scratch=%zu +out+in=%zu (peak per active handshake)\n", sizeof(ntx_nsec_hs),
           sizeof(ntx_nsec_hs) + NSEC_OUT_CAP + NSEC_IN_CAP);
    return 0;
}
#endif
