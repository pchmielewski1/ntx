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
 *
 * Memory contract (controller ruling, Task 10; sizes corrected in fix round
 * 1): the 128-slot session peer array carries only the steady state below —
 * sizeof(ntx_nsec) = 192 B/slot (24 KiB for all 128): per-direction AEAD
 * key+iv (44 B each), seq counters, SM state, reject reason. Every handshake
 * key material and message buffer (ek, dk, ct, pk, sk, sig, ss, transcript,
 * in/out buffers) lives in ONE scratch block allocated by ntx_nsec_init:
 * sizeof(ntx_nsec_hs) + NSEC_OUT_CAP + NSEC_IN_CAP = 11656 + 8948 + 13044 =
 * 33648 B per ACTIVE handshake (NTX_NSEC_SIZE_PROBE build pins it), wiped +
 * freed on ESTAB and on every close/abort path. Peak bound: at most one
 * scratch per peer slot in PH_NSEC, i.e. <= 128 x 33648 B ~ 4.1 MiB transient.
 */

#include <stddef.h>
#include <stdint.h>

struct ntx_netx;
struct ntx_nsec_hs; /* handshake scratch: opaque, heap, freed at ESTAB/close */
typedef struct ntx_nsec_hs ntx_nsec_hs;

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
    int started;               /* 0 = slot never initialised (memset state) */
    struct ntx_netx *netx;
    int failed;
    char reject[24];           /* diagnostic reason; session logs "nsec reject <r> from <addr>" */
    int ih_matched;            /* responder: peer ih matched a candidate */

    /* established-channel steady state: per-direction AEAD key+iv + seq only */
    uint8_t send_key[32], send_iv[12];
    uint8_t recv_key[32], recv_iv[12];
    uint64_t send_seq, recv_seq;

    uint8_t *left;             /* bytes read past Msg C, stashed at ESTAB (not key material) */
    size_t leftn, left_off;

    struct ntx_nsec_hs *hs;    /* handshake scratch; NULL once ESTAB or freed */
} ntx_nsec;

/* Allocates the handshake scratch; -1 on allocation failure (fail closed). */
int ntx_nsec_init(ntx_nsec *n, int role, int fd);
/* Wipes + frees the scratch and any stashed bytes (idempotent; keeps the
 * reject reason readable afterwards for logging). */
void ntx_nsec_free(ntx_nsec *n);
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
int ntx_nsec_out_pending(const ntx_nsec *n); /* handshake output not fully written (EPOLLOUT) */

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
/* Capture the derived key schedule (dk_i||dk_r||fk_i||fk_r, 192 B) at derive
 * time into a caller buffer — the scratch holding them is freed at ESTAB. */
void ntx_nsec_test_capture_keys(ntx_nsec *n, uint8_t buf[192]);
/* Force ESTAB with caller-supplied per-direction key+iv (key32||iv12 each,
 * 88 B total, seq reset to 0) — session-level tests that jump straight to an
 * established channel without running the SM. */
void ntx_nsec_test_establish(ntx_nsec *n, const uint8_t keys[88]);

#endif
