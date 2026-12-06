#include "ntx_session_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include "ntx_time.h"
#include "../ui/ntx_diag.h"

/* NSEC (PQC peer channel) session glue (sp_nsec_*, sp_setup_phave, ...) —
 * split out of ntx_session_peer.c. There is no plaintext path: a peer that
 * does not complete NSEC is closed, never served (advisory PP-26-4956). */

/* Fixed keys for sp_nsec_test_establish — session-level tests that jump
 * straight to an established channel (the wire never sees these). */
static const uint8_t NSEC_TEST_KEYS[88] = {
    0x4e, 0x53, 0x45, 0x43, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x73, 0x65, 0x6e, 0x64, 0x2d, 0x6b,
    0x65, 0x79, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
    0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
    0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
    0x3e, 0x3f};

void sp_nsec_test_establish(struct ntx_session *s, int pi) {
    ntx_nsec_test_establish(&s->nsec[pi], NSEC_TEST_KEYS);
}

/* Test hooks: a socketpair-driven test that asserts on the data plane must
 * read/write the wire side, which is now NSEC records. These build a mirrored
 * one-shot endpoint (roles swapped, seqs continued) and run the SAME seal/open
 * code the production path uses — no plaintext path is added anywhere. */
static void sp_nsec_cli_side(const ntx_nsec *srv, ntx_nsec *c) {
    uint8_t keys[88];
    memcpy(keys, srv->recv_key, 32);
    memcpy(keys + 32, srv->recv_iv, 12);
    memcpy(keys + 44, srv->send_key, 32);
    memcpy(keys + 76, srv->send_iv, 12);
    memset(c, 0, sizeof *c);
    ntx_nsec_test_establish(c, keys);
    c->send_seq = srv->recv_seq;
    c->recv_seq = srv->send_seq;
}

ssize_t sp_nsec_test_unseal(const ntx_nsec *srv, const uint8_t *raw, size_t rawn,
                            uint8_t *pt, size_t cap) {
    size_t nrec = 0, off = 0;
    while (off < rawn) {
        if (off + 2 > rawn) break;
        size_t len = ((size_t)raw[off] << 8) | raw[off + 1];
        size_t total = 2 + len + 16;
        if (len < 1 || len > NTX_NSEC_MAX_PLAIN) return -1;
        if (off + total > rawn) break; /* trailing partial record: not yet flushed */
        nrec++;
        off += total;
    }
    if (nrec == 0) return 0;
    /* The drain may lag the sender, so the slice's start seq is unknown: try
     * each candidate in [0, send_seq] and keep the one where every record
     * authenticates (GCM pins seq in the AAD, so only the true run passes). */
    for (uint64_t start = 0; start <= srv->send_seq; start++) {
        ntx_nsec c;
        sp_nsec_cli_side(srv, &c);
        c.recv_seq = start;
        size_t o = 0;
        off = 0;
        int ok = 1;
        while (off < rawn) {
            if (off + 2 > rawn) break;
            size_t len = ((size_t)raw[off] << 8) | raw[off + 1];
            size_t total = 2 + len + 16;
            if (off + total > rawn) break;
            size_t pl = 0;
            if (ntx_nsec_open(&c, raw + off, total, pt + o, cap - o, &pl) != 0) {
                ok = 0;
                break;
            }
            o += pl;
            off += total;
        }
        if (ok) return (ssize_t)o;
    }
    return -1;
}

ssize_t sp_nsec_test_seal(const ntx_nsec *srv, const uint8_t *pt, size_t n,
                          uint8_t *out, size_t cap) {
    if (n == 0 || n > NTX_NSEC_MAX_PLAIN) return -1;
    ntx_nsec c;
    sp_nsec_cli_side(srv, &c);
    int r = ntx_nsec_seal(&c, pt, n, out, cap);
    return r > 0 ? (ssize_t)r : -1;
}

void sp_nsec_set_infohash(struct ntx_session *s, int pi) {
    ntx_nsec *ns = &s->nsec[pi];
    int ti = s->peer_tts[pi];
    /* R6: a bound slot that is not matchable (a share that stopped serving after the peer
     * was promoted) must not become our announced hash — fall through to the live candidates. */
    if (ti >= 0 && ti < s->n_tts && sp_slot_matchable(s, ti)) {
        ntx_nsec_set_infohash(ns, s->tts[ti].info_hash);
        return;
    }
    ntx_nsec_set_infohash(ns, (const uint8_t[20]){0});
    int nactive = 0;
    for (int i = 0; i < s->n_tts; i++) {
        /* R6: never offer a hashing/failed share or a zero hash as a match
         * candidate — the zero hash is public knowledge, so offering it lets
         * any peer pass NSEC and land on a slot whose bytes are not verified. */
        if (!sp_slot_matchable(s, i)) continue;
        if (nactive == 0)
            ntx_nsec_set_infohash(ns, s->tts[i].info_hash);
        else
            ntx_nsec_add_infohash_candidate(ns, s->tts[i].info_hash);
        nactive++;
    }
}

void sp_note_peer_fast(struct ntx_session *s, int pi, const uint8_t hs[68]) {
    if (hs[27] & 0x04) s->peer_fast[pi] = 1;
}

int sp_setup_phave(struct ntx_session *s, int pi, int ti) {
    ntx_torrent *t = &s->tts[ti];
    if ((int)t->np > s->peers[pi].phave_n) {
        free(s->peers[pi].phave);
        s->peers[pi].phave = calloc(t->np, 1);
        s->peers[pi].phave_n = (int)t->np;
        s->peers[pi].phave_none = 1;
    }
    return 0;
}

void sp_nsec_drive(struct ntx_session *s, int pi) {
    for (int k = 0; k < 64 && s->peer_phase[pi] == PH_NSEC && !ntx_nsec_done(&s->nsec[pi]); k++) {
        int st = s->nsec[pi].state;
        ntx_session_peer_step(s, pi);
        if (s->peers[pi].fd == -1) return;
        if (s->nsec[pi].state != st) {
            s->peers[pi].hs_t0 = ntx_mono_ms();
            if (sp_verbose(s)) {
                char x[64];
                snprintf(x, sizeof x, "%s->%s", sp_nsec_st_name(st),
                         sp_nsec_st_name(s->nsec[pi].state));
                sp_vlog_peer(s, pi, "nsec_st", x);
            }
        }
        if (ntx_nsec_done(&s->nsec[pi])) break;
        if (s->nsec[pi].state == st) break;
    }
}

void sp_nsec_finish(struct ntx_session *s, int pi) {
    if (s->peer_phase[pi] != PH_NSEC || !ntx_nsec_done(&s->nsec[pi])) return;
    if (s->peer_outbound[pi]) s->nsec_out_ok++;
    {
        char x[64];
        snprintf(x, sizeof x, "role=%d out=%d", s->nsec[pi].role, s->peer_outbound[pi] ? 1 : 0);
        sp_vlog_peer(s, pi, "nsec_ok", x);
    }
    /* The 68-byte BitTorrent handshake now flows as record payload: both
     * roles land in PH_BTHS and sp_bths_try promotes on the peer's hash. */
    s->peer_phase[pi] = PH_BTHS;
    s->peers[pi].st = NTX_PEER_ST_HS;
    s->peers[pi].hs_t0 = ntx_mono_ms();
    /* The ESTAB stash holds raw wire bytes read past the final handshake
     * message (TCP coalescing: Msg C and the initiator's sealed BT handshake
     * can land in one recv). They are ENCRYPTED records — route them through
     * the same record-staging path as live traffic (peer_rec + sp_nsec_pump
     * -> ntx_nsec_open) so only PLAINTEXT ever reaches peer_buf; a direct
     * drain would hand ciphertext to sp_bths_try, whose magic scan drops the
     * peer with bths_bad_magic. The stash is bounded by NTX_NSEC_IN_CAP
     * (13044 B) < NTX_NSEC_MAX_RECORD, so the staging buffer always holds it
     * whole; a record cut short by the stash boundary is topped up from the
     * fd by the pump on this or a later call. */
    s->peer_buflen[pi] = 0;
    if (s->peer_rec[pi]) {
        s->peer_rec_n[pi] =
            ntx_nsec_drain(&s->nsec[pi], s->peer_rec[pi], NTX_NSEC_MAX_RECORD);
        while (s->peer_rec_n[pi] > 0) {
            size_t sn0 = s->peer_rec_n[pi], bl0 = s->peer_buflen[pi];
            if (sp_nsec_pump(s, pi)) return; /* dropped: record_len / record_auth */
            if (s->peer_rec_n[pi] == sn0 && s->peer_buflen[pi] == bl0)
                break; /* EAGAIN with nothing new: continue on the next rw */
        }
    }
    {
        char x[64];
        snprintf(x, sizeof x, "bl=%zu b0=%u", s->peer_buflen[pi],
                 s->peer_buflen[pi] ? s->peer_buf[pi][0] : 0);
        sp_vlog_peer(s, pi, "nsec_to_bths", x);
    }
    sp_peer_arm_io(s, pi);
    /* §7.1: the initiator names its slot in its own handshake; the responder
     * stays silent until sp_bths_try has matched the peer's hash. */
    if (s->peer_outbound[pi]) ntx_session_peer_send_handshake(s, pi);
}

/* Read raw bytes into the per-slot record staging buffer and decrypt whole
 * len|ct|tag frames into peer_buf. Any framing or auth failure closes the
 * peer with the module's distinct reason (never plaintext service).
 * Returns 1 when the peer was dropped.
 * One read syscall per call (the old data-path contract): production fds are
 * O_NONBLOCK under level-triggered epoll, which re-signals until drained;
 * blocking test socketpairs then never stall mid-record. */
int sp_nsec_pump(struct ntx_session *s, int pi) {
    int fd = s->peers[pi].fd;
    uint8_t *st = s->peer_rec[pi];
    size_t *sn = &s->peer_rec_n[pi];
    if (!st) return 0;
    ssize_t r;
    if (*sn < 2) {
        r = ntx_netx_read(s->netx, fd, st + *sn, 2 - *sn);
        if (r > 0) {
            s->peers[pi].rx_t0 = ntx_mono_ms();
            *sn += (size_t)r;
        } else if (r == 0) {
            sp_drop(s, pi, "eof");
            return 1;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        } else {
            if (s->cfg && s->cfg->verbose)
                ntx_diag("ntx: peer read_err pi=%d errno=%d bl=%zu\n", pi, errno,
                         s->peer_buflen[pi]);
            sp_drop(s, pi, "read_err");
            return 1;
        }
        if (*sn < 2) return 0;
    }
    size_t len = ((size_t)st[0] << 8) | st[1];
    if (len < 1 || len > NTX_NSEC_MAX_PLAIN) {
        if (sp_verbose(s)) {
            char ip[48];
            sp_addr_str(&s->peers[pi].addr, ip, sizeof ip);
            ntx_diag("ntx: nsec reject record_len from %s\n", ip);
        }
        sp_drop(s, pi, "record_len");
        return 1;
    }
    size_t total = 2 + len + 16;
    if (*sn < total) {
        r = ntx_netx_read(s->netx, fd, st + *sn, total - *sn);
        if (r > 0) {
            s->peers[pi].rx_t0 = ntx_mono_ms();
            *sn += (size_t)r;
        } else if (r == 0) {
            sp_drop(s, pi, "eof");
            return 1;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        } else {
            sp_drop(s, pi, "read_err");
            return 1;
        }
        if (*sn < total) return 0;
    }
    if (s->peer_buflen[pi] + len > (size_t)NTX_PEER_BUF) {
        if (s->cfg && s->cfg->verbose)
            ntx_diag("ntx: peer buf full pi=%d bl=%zu rec=%zu -> drop\n", pi,
                     s->peer_buflen[pi], len);
        sp_drop(s, pi, "buf_full");
        return 1;
    }
    size_t pl = 0;
    if (ntx_nsec_open(&s->nsec[pi], st, total, s->peer_buf[pi] + s->peer_buflen[pi],
                      (size_t)NTX_PEER_BUF - s->peer_buflen[pi], &pl) != 0) {
        if (sp_verbose(s)) {
            char ip[48];
            sp_addr_str(&s->peers[pi].addr, ip, sizeof ip);
            const char *why = ntx_nsec_reject_reason(&s->nsec[pi]);
            ntx_diag("ntx: nsec reject %s from %s\n", why ? why : "record_auth", ip);
        }
        sp_drop(s, pi, "record_auth");
        return 1;
    }
    s->peer_buflen[pi] += pl;
    /* Shift, don't reset: a coalesced read can stage several whole records
     * (and the ESTAB stash is routed here too); the next call must see the
     * ones still queued behind the record just consumed. */
    memmove(st, st + total, *sn - total);
    *sn -= total;
    return 0;
}
