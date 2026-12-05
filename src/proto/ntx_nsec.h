#ifndef NTX_NSEC_H
#define NTX_NSEC_H

/*
 * NSEC — ntx PQC-only peer channel (CNSA 2.0, NSA PP-26-4956 Actions 5-6).
 * Replaces MSE/PE. There is NO fallback: any byte stream that is not a valid
 * NSEC Msg A is closed, never served in plaintext.
 *
 * Wire format (normative for ntx):
 *   Msg A (initiator->responder):
 *     magic "NTXSEC"(6) | ver u16be 0x0002 | group u16be 0x11ED | suite u16be 0x1302
 *     | ek[1568] | pub97_i[97] | pk_i[2592] | ih[20] | nonce_i[32]
 *   Msg B (responder->initiator):
 *     ct[1568] | pub97_r[97] | pk_r[2592] | nonce_r[32] | sig_r[4627] | confirm_r[32]
 *   Msg C (initiator->responder):
 *     sig_i[4627] | confirm_i[32]
 *
 *   T_AB      = A || B-without-(sig_r||confirm_r)
 *   ss[80]    = ECDHE_X(48) || ML-KEM-1024 ss(32)            (RFC 10024 §4.3)
 *   ts        = SHA384(T_AB)
 *   eae       = HKDF-Extract-SHA384(salt=0^48, ikm=ss)
 *   dk_*      = Expand-Label(eae, "dt i"/"dt r", "", 48)
 *   fk_*      = Expand-Label(dk_*, "finished", "", 48)
 *   confirm_* = HMAC-SHA384(fk_*, ts)[0..32)
 *   write key = Expand-Label(dk_*, "write key", "", 44) = key32 || iv12
 *   Expand-Label uses the RFC 9846 §7.1 HkdfLabel shape with the ntx-local
 *   prefix "ntx nsec " (label = prefix + label, UTF-8).
 *   sig_r = ML-DSA-87(sk_r, "NTXSEC peer" || 0x00 || ts)
 *   sig_i = ML-DSA-87(sk_i, "NTXSEC peer" || 0x00 || SHA384(T_AB || sig_r || confirm_r))
 *
 * Records (both directions after ESTAB): len u16be (1..16384) | ct | tag[16];
 * nonce = iv12 XOR seq (seq as 8-byte BE into the last 8 bytes of the 12);
 * AAD = len || seq_be64; seq starts at 0 and must advance strictly by 1.
 *
 * Both peers are unauthenticated-by-PKI by design; each side binds an
 * ephemeral ML-DSA-87 key per connection and the initiator's ih must match a
 * responder infohash candidate or the responder closes after the confirms.
 */

#include <stddef.h>
#include <stdint.h>
#include "../crypto/ntx_aes.h"
#include "../crypto/ntx_sha512.h"

struct ntx_netx;

#define NTX_NSEC_MAGIC "NTXSEC"
#define NTX_NSEC_MAGIC_LEN 6
#define NTX_NSEC_VER 0x0002u
#define NTX_NSEC_GROUP 0x11EDu
#define NTX_NSEC_SUITE 0x1302u

/* Header: magic(6) ver(2) group(2) suite(2) + ek + pub97_i + pk_i + ih + nonce_i */
#define NTX_NSEC_A_LEN (6 + 2 + 2 + 2 + 1568 + 97 + 2592 + 20 + 32)
/* B head (the part inside the transcript): ct + pub97_r + pk_r + nonce_r */
#define NTX_NSEC_B_HEAD (1568 + 97 + 2592 + 32)
#define NTX_NSEC_B_LEN (NTX_NSEC_B_HEAD + 4627 + 32)
#define NTX_NSEC_C_LEN (4627 + 32)

#define NTX_NSEC_MAX_PLAIN 16384u
#define NTX_NSEC_MAX_RECORD (2u + 16384u + 16u)
#define NTX_NSEC_IN_SLACK 4096u /* post-message bytes stashed for the session */
#define NTX_NSEC_INFOHASH_CAND 16

enum { NTX_NSEC_INITIATOR = 0, NTX_NSEC_RESPONDER = 1 };

enum { NTX_NSEC_OK = 0, NTX_NSEC_DONE = 1, NTX_NSEC_FAIL = -1 };

/* SM states: the brief names the responder leg AWAIT_A / SEND_B / AWAIT_C /
 * ESTAB; the initiator leg (SEND_A / AWAIT_B / SEND_C) complements it. */
enum {
    NTX_NSEC_ST_SEND_A = 0,
    NTX_NSEC_ST_AWAIT_B = 1,
    NTX_NSEC_ST_SEND_C = 2,
    NTX_NSEC_ST_AWAIT_A = 3,
    NTX_NSEC_ST_SEND_B = 4,
    NTX_NSEC_ST_AWAIT_C = 5,
    NTX_NSEC_ST_ESTAB = 6
};

typedef struct ntx_nsec {
    int role;
    int state;
    int fd;
    struct ntx_netx *netx;
    int done;
    int failed;

    /* initiator: the infohash to announce. responder: matchable hashes. */
    uint8_t infohash[20];
    uint8_t infohash_cand[NTX_NSEC_INFOHASH_CAND][20];
    int infohash_cand_n;
    int ih_matched; /* responder: peer ih matched a candidate */

    /* deterministic test hooks (all NULL = CSPRNG) */
    const uint8_t *t_kem_d;    /* 64 B ML-KEM keypair seed d */
    const uint8_t *t_kem_m;    /* 32 B ML-KEM encap seed m */
    const uint8_t *t_ec_d64;   /* 64 B P-384 keypair seed */
    const uint8_t *t_sig_seed; /* 32 B ML-DSA keypair seed */
    const uint8_t *t_nonce;    /* 32 B connection nonce */

    uint8_t out[NTX_NSEC_B_LEN];
    size_t outn;
    size_t sent;
    uint8_t in[NTX_NSEC_B_LEN + NTX_NSEC_IN_SLACK];
    size_t inn;
    size_t need;

    /* own long-lived-for-this-connection secrets */
    uint8_t kem_dk[3168];  /* initiator only (responder never decaps) */
    uint8_t ec_priv[48];
    uint8_t sig_sk[4896];
    uint8_t peer_pk[2592]; /* peer ML-DSA-87 pk, kept after the transcript buffer is consumed */

    /* transcript: running SHA384 over A || B-head, then forked for sig_i msg */
    ntx_sha512_ctx ts_ctx; /* fed A||B-head; copied before final for the sig_i chain */
    int ts_fed_a;
    int ts_fed_b;
    uint8_t ts[48];

    /* key schedule */
    uint8_t dk_i[48], dk_r[48], fk_i[48], fk_r[48];
    uint8_t confirm_i[32], confirm_r[32];

    /* record layer */
    ntx_aes256_gcm send_gcm, recv_gcm;
    uint8_t send_iv[12], recv_iv[12];
    uint64_t send_seq, recv_seq;

    char reject[24]; /* diagnostic reason; session logs "nsec reject <r> from <addr>" */
} ntx_nsec;

int ntx_nsec_init(ntx_nsec *n, int role, int fd);
void ntx_nsec_set_netx(ntx_nsec *n, struct ntx_netx *netx);
void ntx_nsec_set_infohash(ntx_nsec *n, const uint8_t hash[20]);
void ntx_nsec_add_infohash_candidate(ntx_nsec *n, const uint8_t hash[20]);

/* Drive the handshake SM. NTX_NSEC_DONE = ESTAB, NTX_NSEC_FAIL = closed with
 * ntx_nsec_reject_reason() set, NTX_NSEC_OK = call again when the fd is ready. */
int ntx_nsec_step(ntx_nsec *n);
int ntx_nsec_done(const ntx_nsec *n);    /* handshake complete (ESTAB) */
int ntx_nsec_failed(const ntx_nsec *n);  /* rejected */
const char *ntx_nsec_reject_reason(const ntx_nsec *n);
uint64_t ntx_nsec_reject_count(void);    /* live-detection counter (advisory action 6) */
int ntx_nsec_ih_matched(const ntx_nsec *n); /* responder: 0 => session must drop after ESTAB */

/* Record layer (ESTAB only). seal: 1..NTX_NSEC_MAX_PLAIN bytes -> len|ct|tag,
 * returns total record length or -1 (bad args, not established, or cap too
 * small). open: consumes one complete record (its own u16 length must match
 * reclen); 0 on success with *ptlen set, -1 on any failure — tag failure, bad
 * length, or seq jump all fail closed and set a diagnostic reason; a tampered
 * ct is indistinguishable from a wrong key (same reason, same close). */
int ntx_nsec_seal(ntx_nsec *n, const uint8_t *pt, size_t n_pt, uint8_t *out, size_t cap);
int ntx_nsec_open(ntx_nsec *n, const uint8_t *rec, size_t reclen, uint8_t *pt, size_t cap,
                  size_t *pt_len);

/* Bytes read past the handshake messages (pipelined records); the session
 * drains them into its peer buffer. */
size_t ntx_nsec_drain(ntx_nsec *n, uint8_t *buf, size_t cap);

/* Test hooks: pin all randomness of a role (NULL member = CSPRNG). */
void ntx_nsec_test_seeds(ntx_nsec *n, const uint8_t kem_d[64], const uint8_t kem_m[32],
                         const uint8_t ec_d64[64], const uint8_t sig_seed[32],
                         const uint8_t nonce[32]);
/* Copy the derived key schedule out for KAT assertions (ESTAB only). */
void ntx_nsec_test_keys(const ntx_nsec *n, uint8_t dk_i[48], uint8_t dk_r[48],
                        uint8_t fk_i[48], uint8_t fk_r[48]);

#endif
