#ifndef NTX_TLS_REC_H
#define NTX_TLS_REC_H

/* Shared plumbing for the CNSA TLS 1.3 client (ntx_tls13.c): the synchronous
 * socket I/O helpers, the per-fetch wall-clock budget, and the SPKI pin
 * digest used by the pin pool / TOFU layer. The record layer itself lives in
 * ntx_tls13.c (TLS 1.3 framing); the TLS 1.2 record layer and PRF that used
 * to live here were deleted in Task 11 (PQC-only posture). */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum { NTX_TLS_OK = 0, NTX_TLS_FAIL = -1, NTX_TLS_PIN_FAIL = -2 };

/* When non-zero, pin miss prints full MITM line to stderr. Default 0 (CLI one-line). */
extern int ntx_tls_pin_stderr;

/* Leaf cert DER → SHA-384(SPKI). 0=ok, -1=parse fail. For offline pin tests.
 * This is the out-of-band key-fingerprint (pin / TOFU) digest, not a TLS
 * handshake primitive: the handshake authenticates with ML-DSA-87 only.
 * SHA-384 per CNSA 2.0 (Task 12; retires the SHA-256 pin digest). */
int ntx_tls_spki_sha384(const uint8_t *cert_der, size_t cert_len, uint8_t out[48]);

/* Leaf cert DER → SubjectPublicKeyInfo (pointer into the cert). 0=ok, -1. */
int ntx_tls_spki_from_cert(const uint8_t *cert_der, size_t cert_len,
                           const uint8_t **spki, size_t *spki_len);

int io_read(int fd, void *buf, size_t n);
int io_write(int fd, const void *buf, size_t n);
void to_hex(char *dst, size_t dstsz, const uint8_t *b, size_t n);
void peer_ip_str(int fd, char *out, size_t outsz);
void sock_timeouts(int fd, int sec);

/* R38: absolute CLOCK_MONOTONIC deadline (ms) for one synchronous fetch; 0 = unbounded.
 * ntx_tls_budget_arm returns 0 once the deadline has passed, so the record layer can
 * bail out instead of sitting in a socket timeout for a tracker that never answers.
 *
 * V01: a fetch has two very different waits, and one number cannot bound both. The
 * pre-reply phases (resolve, connect, the TLS handshake, and writing the request) are
 * the ones a tracker that accepts the connection and answers nothing blocks in, and a
 * live tracker spends only a few hundred ms on them (docs/network.md, measured). The
 * reply wait is the server's own think time, which a healthy tracker legitimately
 * spends about a second on. So the pre-reply deadline is the tight one and
 * ntx_tls_enter_reply_phase drops it as soon as the request is on the wire, leaving
 * the whole fetch under the hard cap. Setting the io deadline clears the pre-reply
 * one, so a stale leg can never shorten a later fetch; setting a pre-reply leg without
 * an armed fetch is a no-op. */
void ntx_tls_set_io_deadline_ms(uint64_t abs_ms);
void ntx_tls_set_pre_reply_deadline_ms(uint64_t abs_ms);
void ntx_tls_enter_reply_phase(void);
long ntx_tls_budget_left_ms(void);
int ntx_tls_budget_arm(int fd);

#endif
