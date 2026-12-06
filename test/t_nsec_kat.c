/* Task 10 Step 1: NSEC KAT — fixed seeds -> byte-exact Msg A/B/C + first
 * record ciphertext for a 13-byte BT payload; both roles derive the same key
 * schedule. Pins were derived as follows (see task-10-report.md):
 *   - primitives (ML-KEM/ML-DSA/P-384/AES-GCM/SHA-384/HMAC/HKDF) are the
 *     KAT-green Lane A implementations;
 *   - A/B/C structural fields are re-derived in-test straight from the seeds
 *     via the primitive APIs (independent of the NSEC wiring);
 *   - confirm_* are recomputed in-test from raw HKDF/HMAC-SHA384 over the
 *     ss/ts the test derives itself from the primitives;
 *   - the transcript/record SHA-384 pins are regression locks captured from
 *     the first green run, cross-checked against CPython hashlib/hmac.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NTX_WITH_SHA384 1 /* SHA-384 sections of ntx_hmac.c / ntx_hkdf.c (Task 8 macro contract) */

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
#include "../src/crypto/ntx_rng.c"
#include "../src/proto/ntx_nsec.c"

/* link support: netx I/O stubs (tests pass netx = NULL and use raw sockets) */
#include "../src/net/ntx_netx.h"
ssize_t ntx_netx_read(ntx_netx *n, int fd, uint8_t *buf, size_t cap) {
    (void)n;
    return recv(fd, buf, cap, 0);
}
ssize_t ntx_netx_write(ntx_netx *n, int fd, const uint8_t *buf, size_t len) {
    (void)n;
    return send(fd, buf, len, 0);
}

static int fail(const char *what, int line) {
    fprintf(stderr, "FAIL %s (line %d)\n", what, line);
    return 1;
}
#define CHECK(cond, what)                                                                            \
    do {                                                                                             \
        if (!(cond)) return fail(what, __LINE__);                                                    \
    } while (0)

static void hex(const uint8_t *d, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = H[d[i] >> 4];
        out[2 * i + 1] = H[d[i] & 15];
    }
    out[2 * n] = 0;
}

/* ---- fixed seeds ---- */
#define NSEED8 8
static uint8_t SEED8[NSEED8][32];
static uint8_t SEED64[3][64];
static const uint8_t IH[20] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
                               0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c};

/* initiator: kem_d=SEED64[0] ec=SEED64[1] sig=SEED8[0] nonce=SEED8[1]
 * responder: kem_m=SEED8[2] ec=SEED64[2] sig=SEED8[3] nonce=SEED8[4]        */
enum {
    S_KEM_D_I = 0, /* index into SEED64 */
    S_EC_I = 1,
    S_EC_R = 2,
    S_SIG_I = 0, /* index into SEED8 */
    S_NONCE_I = 1,
    S_KEM_M_R = 2,
    S_SIG_R = 3,
    S_NONCE_R = 4
};

static void mk_seeds(void) {
    for (int g = 0; g < NSEED8; g++)
        for (int i = 0; i < 32; i++) SEED8[g][i] = (uint8_t)(0x10 * (g + 1) + i);
    for (int g = 0; g < 3; g++)
        for (int i = 0; i < 64; i++) SEED64[g][i] = (uint8_t)(0xA0 * (g + 1) + i);
}

/* wire offsets (normative) */
#define A_OFF_EK 12
#define A_OFF_PUB (12 + 1568)
#define A_OFF_PK (A_OFF_PUB + 97)
#define A_OFF_IH (A_OFF_PK + 2592)
#define A_OFF_NONCE (A_OFF_IH + 20)
#define B_OFF_CT 0
#define B_OFF_PUB 1568
#define B_OFF_PK (1568 + 97)
#define B_OFF_NONCE (1568 + 97 + 2592)
#define B_OFF_SIG (1568 + 97 + 2592 + 32)
#define B_OFF_CONF (B_OFF_SIG + 4627)
#define C_OFF_CONF 4627

/* byte-exact regression pins (derivation: file header + task-10-report.md) */
#define KAT_SHA_A "0e7750dd1617c04d8f3e518e16ca33178289886b349eb1f921a5f3b03c380325edb317cfe27036bbbe24af20b3ee9839"
#define KAT_SHA_B "d3a603de03cf5a386fd644d577cec6b5b50f496e655f8ee2b10602ca073c22dc2e5bf411b68bc230c93e00a2c39a076e"
#define KAT_SHA_C "06b3f501dd807d755ef5696e50a1fb45bdf3bc46b5711202af867de40264b3069d2eb94033afc1d7bac97010e1e0c090"
#define KAT_REC1 "000d87a248204120279dedb3cb4f99a4f19b59098d4648b1f70663a686a002"

typedef struct {
    int i_end, r_end;   /* test-side fds */
    int i_sock, r_sock; /* peer-side fds */
    uint8_t cap_i[2 * NTX_NSEC_A_LEN + NTX_NSEC_C_LEN + 4096];
    size_t ci;
    uint8_t cap_r[2 * NTX_NSEC_B_LEN + 4096];
    size_t cr;
} relay;

static void set_nb(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int relay_init(relay *rl) {
    int a[2], b[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, a) != 0) return -1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, b) != 0) return -1;
    rl->i_sock = a[0];
    rl->i_end = a[1];
    rl->r_sock = b[0];
    rl->r_end = b[1];
    rl->ci = rl->cr = 0;
    set_nb(rl->i_end);
    set_nb(rl->r_end);
    set_nb(rl->i_sock);
    set_nb(rl->r_sock);
    return 0;
}

static void relay_close(relay *rl) {
    close(rl->i_end);
    close(rl->r_end);
    close(rl->i_sock);
    close(rl->r_sock);
}

static void relay_drain_to(int from, int to, uint8_t *cap, size_t *cn, size_t cap_sz) {
    uint8_t tmp[8192];
    ssize_t k;
    while ((k = recv(from, tmp, sizeof tmp, MSG_DONTWAIT)) > 0) {
        if (*cn + (size_t)k > cap_sz) return; /* capture overflow: test will fail a length CHECK */
        memcpy(cap + *cn, tmp, (size_t)k);
        *cn += (size_t)k;
        ssize_t off = 0;
        while (off < k) {
            ssize_t w = send(to, tmp + off, (size_t)(k - off), 0);
            if (w <= 0) return;
            off += w;
        }
    }
}

/* Pump both sides to a terminal state, capturing every byte each side emits. */
static int relay_run(relay *rl, ntx_nsec *ini, ntx_nsec *res) {
    for (int iter = 0; iter < 20000; iter++) {
        relay_drain_to(rl->i_end, rl->r_end, rl->cap_i, &rl->ci, sizeof rl->cap_i);
        relay_drain_to(rl->r_end, rl->i_end, rl->cap_r, &rl->cr, sizeof rl->cap_r);
        int a = ntx_nsec_step(ini);
        int b = ntx_nsec_step(res);
        int ta = (a == NTX_NSEC_DONE || a == NTX_NSEC_FAIL);
        int tb = (b == NTX_NSEC_DONE || b == NTX_NSEC_FAIL);
        if (ta && tb) return (a == NTX_NSEC_DONE && b == NTX_NSEC_DONE) ? 0 : -1;
        if (a == NTX_NSEC_FAIL || b == NTX_NSEC_FAIL) return -1;
    }
    return -1;
}

/* Independent key-schedule derivation straight from the primitives. */
static int ref_schedule(const uint8_t *A, const uint8_t *B, const uint8_t *dk_i_init,
                        const uint8_t *ec_priv_r, uint8_t dk_i[48], uint8_t dk_r[48],
                        uint8_t fk_i[48], uint8_t fk_r[48], uint8_t confirm_i[32],
                        uint8_t confirm_r[32], uint8_t ts[48]) {
    uint8_t ss[80], x48[48], mss[32], eae[48], zero48[48], mac[48], info[64];
    memset(zero48, 0, sizeof zero48);
    mlkem1024_decap(dk_i_init, B + B_OFF_CT, mss);
    CHECK(p384_ecdh(ec_priv_r, A + A_OFF_PUB, x48) == 0, "ref-ecdh-r");
    memcpy(ss, x48, 48);
    memcpy(ss + 48, mss, 32);
    ntx_hkdf_extract_sha384(zero48, 48, ss, 80, eae);
#define EL(secret, lab, L, out)                                                                      \
    do {                                                                                             \
        size_t llen_ = strlen(lab);                                                                  \
        info[0] = (uint8_t)((L) >> 8);                                                               \
        info[1] = (uint8_t)((L) & 0xff);                                                             \
        info[2] = (uint8_t)(9 + llen_);                                                              \
        memcpy(info + 3, "ntx nsec ", 9);                                                            \
        memcpy(info + 12, lab, llen_);                                                               \
        info[12 + llen_] = 0;                                                                        \
        CHECK(ntx_hkdf_expand_sha384(secret, info, 13 + llen_, (L), out) == 0, "ref-expand");       \
    } while (0)
    EL(eae, "dt i", 48, dk_i);
    EL(eae, "dt r", 48, dk_r);
    EL(dk_i, "finished", 48, fk_i);
    EL(dk_r, "finished", 48, fk_r);
#undef EL
    ntx_sha512_ctx c;
    ntx_sha384_init(&c);
    ntx_sha512_update(&c, A, NTX_NSEC_A_LEN);
    ntx_sha512_update(&c, B, NTX_NSEC_B_HEAD);
    ntx_sha512_final(&c, ts);
    ntx_hmac_sha384(fk_i, 48, ts, 48, mac);
    memcpy(confirm_i, mac, 32);
    ntx_hmac_sha384(fk_r, 48, ts, 48, mac);
    memcpy(confirm_r, mac, 32);
    return 0;
}

int main(void) {
    mk_seeds();
    uint8_t A[NTX_NSEC_A_LEN], B[NTX_NSEC_B_LEN], C[NTX_NSEC_C_LEN];

    /* ---- honest handshake with pinned seeds ---- */
    ntx_nsec ini, res;
    relay rl;
    CHECK(relay_init(&rl) == 0, "relay-init");
    CHECK(ntx_nsec_init(&ini, NTX_NSEC_INITIATOR, rl.i_sock) == 0, "init-i");
    CHECK(ntx_nsec_init(&res, NTX_NSEC_RESPONDER, rl.r_sock) == 0, "init-r");
    ntx_nsec_set_infohash(&ini, IH);
    ntx_nsec_set_infohash(&res, IH);
    ntx_nsec_test_seeds(&ini, SEED64[S_KEM_D_I], NULL, SEED64[S_EC_I], SEED8[S_SIG_I],
                        SEED8[S_NONCE_I]);
    ntx_nsec_test_seeds(&res, NULL, SEED8[S_KEM_M_R], SEED64[S_EC_R], SEED8[S_SIG_R],
                        SEED8[S_NONCE_R]);
    /* the scratch holding dk_i/dk_r/fk_i/fk_r is wiped + freed at ESTAB
     * (memory ruling): capture the schedule at derive time instead */
    uint8_t ini_keys[192], res_keys[192];
    ntx_nsec_test_capture_keys(&ini, ini_keys);
    ntx_nsec_test_capture_keys(&res, res_keys);

    CHECK(relay_run(&rl, &ini, &res) == 0, "handshake");
    CHECK(ntx_nsec_done(&ini) && ntx_nsec_done(&res), "both-estab");
    CHECK(ntx_nsec_ih_matched(&res) == 1, "ih-matched");
    CHECK(rl.ci == NTX_NSEC_A_LEN + NTX_NSEC_C_LEN, "cap-i-len");
    CHECK(rl.cr == NTX_NSEC_B_LEN, "cap-r-len");
    memcpy(A, rl.cap_i, NTX_NSEC_A_LEN);
    memcpy(C, rl.cap_i + NTX_NSEC_A_LEN, NTX_NSEC_C_LEN);
    memcpy(B, rl.cap_r, NTX_NSEC_B_LEN);

    /* ---- structural checks re-derived from the seeds (independent wiring) ---- */
    CHECK(memcmp(A, "NTXSEC", 6) == 0, "magic");
    CHECK(A[6] == 0x00 && A[7] == 0x02, "ver");
    CHECK(A[8] == 0x11 && A[9] == 0xED, "group");
    CHECK(A[10] == 0x13 && A[11] == 0x02, "suite");
    CHECK(memcmp(A + A_OFF_IH, IH, 20) == 0, "ih-field");
    CHECK(memcmp(A + A_OFF_NONCE, SEED8[S_NONCE_I], 32) == 0, "nonce-i");
    CHECK(memcmp(B + B_OFF_NONCE, SEED8[S_NONCE_R], 32) == 0, "nonce-r");
    {
        uint8_t ek[1568], dk[3168], pub[97], priv[48];
        uint8_t pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK];
        mlkem1024_keypair(ek, dk, SEED64[S_KEM_D_I]);
        CHECK(memcmp(A + A_OFF_EK, ek, 1568) == 0, "ek-field");
        CHECK(p384_keypair(priv, pub, SEED64[S_EC_I]) == 0, "ref-ec-i");
        CHECK(memcmp(A + A_OFF_PUB, pub, 97) == 0, "pub-i-field");
        CHECK(p384_keypair(priv, pub, SEED64[S_EC_R]) == 0, "ref-ec-r");
        CHECK(memcmp(B + B_OFF_PUB, pub, 97) == 0, "pub-r-field");
        mldsa87_keypair(pk, sk, SEED8[S_SIG_I]);
        CHECK(memcmp(A + A_OFF_PK, pk, NTX_MLDSA87_PK) == 0, "pk-i-field");
        mldsa87_keypair(pk, sk, SEED8[S_SIG_R]);
        CHECK(memcmp(B + B_OFF_PK, pk, NTX_MLDSA87_PK) == 0, "pk-r-field");
        /* sig_r verifies under pk_r over "NTXSEC peer"||0||ts */
        uint8_t ts[48], m[60], h[48];
        ntx_sha512_ctx c;
        ntx_sha384_init(&c);
        ntx_sha512_update(&c, A, NTX_NSEC_A_LEN);
        ntx_sha512_update(&c, B, NTX_NSEC_B_HEAD);
        ntx_sha512_final(&c, ts);
        memcpy(m, "NTXSEC peer", 11);
        m[11] = 0;
        memcpy(m + 12, ts, 48);
        CHECK(mldsa87_verify(B + B_OFF_PK, m, 60, B + B_OFF_SIG) == 1, "sig-r-ref");
        /* sig_i verifies under pk_i over "NTXSEC peer"||0||SHA384(T_AB||sig_r||confirm_r) */
        ntx_sha384_init(&c);
        ntx_sha512_update(&c, A, NTX_NSEC_A_LEN);
        ntx_sha512_update(&c, B, NTX_NSEC_B_LEN); /* full B: head + sig_r + confirm_r */
        ntx_sha512_final(&c, h);
        memcpy(m + 12, h, 48);
        CHECK(mldsa87_verify(A + A_OFF_PK, m, 60, C) == 1, "sig-i-ref");
    }

    /* ---- key schedule cross-check from raw primitives ---- */
    {
        uint8_t dk_i[48], dk_r[48], fk_i[48], fk_r[48], ci[32], cr[32], ts[48];
        uint8_t priv_r[48], pub_r[97], ek[1568], dk[3168];
        mlkem1024_keypair(ek, dk, SEED64[S_KEM_D_I]);
        CHECK(p384_keypair(priv_r, pub_r, SEED64[S_EC_R]) == 0, "ref-ec-r2");
        CHECK(ref_schedule(A, B, dk, priv_r, dk_i, dk_r, fk_i, fk_r, ci, cr, ts) == 0,
              "ref-schedule");
        CHECK(memcmp(ci, C + C_OFF_CONF, 32) == 0, "confirm-i-ref");
        CHECK(memcmp(cr, B + B_OFF_CONF, 32) == 0, "confirm-r-ref");
        uint8_t m_dk_i[48], m_dk_r[48], m_fk_i[48], m_fk_r[48];
        memcpy(m_dk_i, ini_keys, 48);
        memcpy(m_dk_r, ini_keys + 48, 48);
        memcpy(m_fk_i, ini_keys + 96, 48);
        memcpy(m_fk_r, ini_keys + 144, 48);
        CHECK(memcmp(m_dk_i, dk_i, 48) == 0, "dk-i-module");
        CHECK(memcmp(m_dk_r, dk_r, 48) == 0, "dk-r-module");
        CHECK(memcmp(m_fk_i, fk_i, 48) == 0, "fk-i-module");
        CHECK(memcmp(m_fk_r, fk_r, 48) == 0, "fk-r-module");
        uint8_t r_dk_i[48], r_dk_r[48], r_fk_i[48], r_fk_r[48];
        memcpy(r_dk_i, res_keys, 48);
        memcpy(r_dk_r, res_keys + 48, 48);
        memcpy(r_fk_i, res_keys + 96, 48);
        memcpy(r_fk_r, res_keys + 144, 48);
        CHECK(memcmp(r_dk_i, m_dk_i, 48) == 0 && memcmp(r_dk_r, m_dk_r, 48) == 0 &&
                  memcmp(r_fk_i, m_fk_i, 48) == 0 && memcmp(r_fk_r, m_fk_r, 48) == 0,
              "both-roles-same-keys");
    }

    /* ---- byte-exact regression pins ---- */
    {
        uint8_t h[48];
        char hx[97];
        ntx_sha384_oneshot(A, NTX_NSEC_A_LEN, h);
        hex(h, 48, hx);
        if (strcmp(hx, KAT_SHA_A) != 0) {
            fprintf(stderr, "sha384(A) = %s\n", hx);
            return fail("pin-A", __LINE__);
        }
        ntx_sha384_oneshot(B, NTX_NSEC_B_LEN, h);
        hex(h, 48, hx);
        if (strcmp(hx, KAT_SHA_B) != 0) {
            fprintf(stderr, "sha384(B) = %s\n", hx);
            return fail("pin-B", __LINE__);
        }
        ntx_sha384_oneshot(C, NTX_NSEC_C_LEN, h);
        hex(h, 48, hx);
        if (strcmp(hx, KAT_SHA_C) != 0) {
            fprintf(stderr, "sha384(C) = %s\n", hx);
            return fail("pin-C", __LINE__);
        }
    }

    /* ---- first record: 13-byte BT payload (len=13,id=6 request), both ways ---- */
    {
        uint8_t req[13] = {0x00, 0x0d, 0x06, 0x00, 0x00, 0x00, 0x07,
                           0x00, 0x00, 0x20, 0x00, 0x00, 0x10};
        uint8_t rec[NTX_NSEC_MAX_RECORD];
        int r = ntx_nsec_seal(&ini, req, sizeof req, rec, sizeof rec);
        CHECK(r == 2 + 13 + 16, "seal-len");
        char hx[2 * (2 + 13 + 16) + 1];
        hex(rec, (size_t)r, hx);
        if (strcmp(hx, KAT_REC1) != 0) {
            fprintf(stderr, "record1 = %s\n", hx);
            return fail("pin-record1", __LINE__);
        }
        uint8_t pt[64];
        size_t pl = 0;
        CHECK(ntx_nsec_open(&res, rec, (size_t)r, pt, sizeof pt, &pl) == 0, "open-i2r");
        CHECK(pl == 13 && memcmp(pt, req, 13) == 0, "roundtrip-i2r");
        uint8_t piece[13] = {0x00, 0x0d, 0x07, 0x00, 0x00, 0x00, 0x01,
                             0x00, 0x00, 0x04, 0x00, 0x00, 0x01};
        r = ntx_nsec_seal(&res, piece, sizeof piece, rec, sizeof rec);
        CHECK(r == 2 + 13 + 16, "seal-len-r");
        CHECK(ntx_nsec_open(&ini, rec, (size_t)r, pt, sizeof pt, &pl) == 0, "open-r2i");
        CHECK(pl == 13 && memcmp(pt, piece, 13) == 0, "roundtrip-r2i");
    }

    ntx_nsec_free(&ini);
    ntx_nsec_free(&res);
    relay_close(&rl);
    printf("t_nsec_kat: PASS\n");
    return 0;
}
