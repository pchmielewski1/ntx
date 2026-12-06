/* CNSA 2.0 TLS 1.3 client profile (Task 8): golden ClientHello, SHA-384 key
 * schedule (RFC 9846 §7.1), AES-256-GCM record layer, ML-DSA-87 certificate
 * path (RFC 9846 §4.4.3 + RFC 9881).
 *
 * The golden ClientHello fixture below was generated once from deterministic
 * seeds (client_random 00..1f, legacy_session_id 80..9f, ML-KEM d = 7i+1,
 * P-384 d64 = 11i+3, ML-DSA seed c0..df) and hand-verified line by line
 * against:
 *   - draft-becker-cnsa2-tls-profile-06 §7: cipher_suites == [0x1302]
 *     (TLS_AES_256_GCM_SHA384, first and only), supported_groups ==
 *     [0x0202 (MLKEM1024), 0x11ED (SecP384r1MLKEM1024)] in that order,
 *     signature_algorithms == [0x0906], supported_versions == [0x0304],
 *     no early_data (§12);
 *   - RFC 10024 §4: key_share entries 1568 B (ek) and 1665 B
 *     (0x04||X||Y || ek) respectively.
 * Key-schedule / HKDF vectors were computed with an independent implementation
 * (CPython hashlib/hmac); the AES-256-GCM record-layer vectors were generated
 * with pycryptodome and cross-checked byte-for-byte against the repo's own
 * NIST-verified ntx_aes256_gcm — see task-8-report.md "Deviations".
 */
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

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t unhex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    assert(n <= cap);
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)((hexval(hex[2 * i]) << 4) | hexval(hex[2 * i + 1]));
    return n;
}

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

/* ---- golden ClientHello ---------------------------------------------------- */
static const char CH_HEX[] =
    "01000d360303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "20808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0002130201"
    "000ceb00000010000e00000b6578616d706c652e636f6d000a00060004020211ed000d000400"
    "020906002b000302030400330cab0ca90202062022915c47365e165b3d9f20a4f2ba9418688c"
    "4352bfd914589da661b7c394eddc7ccda248de817c416594d2fa9ee071aff6610456462e4c74"
    "bb69c7aaa97181f907af70547679eba11e6b4b31290e2092a8d1aaaac29c2885e8797b677312"
    "a0418db6812a8099eaca3619fc1813653cc13548afb144f0e11bfc38838027ad1418351b7635"
    "4d990f5199b57d875a7eb93268ca2a1905014683160d6c90776649d4a3154eb48ca8fa709693"
    "bfc72182827b8659a07b5acab976b00c87744b735504c4c66f1cb45cc0259391f19e58ac9591"
    "660ab8498d7cf399dc6a678c841d2615019b117f4096b21c1947cfa95b9a21be3f024dbe4a17"
    "687baed3eba0ac6cb2dff645b9ca0686db8d5c571b8858c500cd924a72529ea16e29041f1ec4"
    "0ca5b594644400a200174510ac836657ef563e68f8561bbcbd747ab79eb3079592a8724c976b"
    "db8c0991c572ea865ae2ae7e67c3a2751da434478cd89c21f71d2344bf869a477cc2b9ae0449"
    "7f2395535a12e2193261d2701b1b1706287e6f62a5ff8cc84589c7db17c469f022e51073437a"
    "691a0226f2434fcde81d2646a222d99ba2685398d166d24a0d51bb7ea867ceb4d751d3d680ea"
    "267ffd0b5b8bfb6ce5f75a44684c97d03377dc34e327291d9683f4e43171e35a7788a0d7ccba"
    "966b1db7c702757cb7a0a3a6176c3465d9b677d501ade59960da0d407987ffd6608ea625498a"
    "2771f335a3bb0f7fe8acb21788937538b751beb059b253f0333066a9385aaaf006511d360f65"
    "3b50bc5cc7cb15017a8368bec7114f9a4deda13b722a2914393497f3ced23543a2eb3fe4979c"
    "d4b8c6710983c5432385d95594142833580e92291a9079213ab58fd0c93e1ca90ae4d18519c6"
    "b9d75a46c2f65e80c74d232087283806fdb06a957182b7444e3a0c743295804eb3046c4483ea"
    "6b6d61ea9c8e6a47a90cc2a9c35b463510a1fa8b2f08403e37a4e5f41eadf96fcac76b7b70cc"
    "25cbc508934eeac958d7d0221fd24f77dc2f891653018b902a067daee526b7343b3a679d73a7"
    "6f94a698a1c5c888421c0b4baa32b4717aea053ae969ec7204db92c62c03a8241636b7433489"
    "d709450a3e2b3992859b6780995a1cc96815126d0230a9d86327c797cfc8d59441c35784acaf"
    "4ebb5ef0516ae8f0ab4b50719dfc2d73204bd1912980c7970042b7a5a95cb1795b3da6153651"
    "3fab2cb7d34cb7356983e8b785ae62b24bd16b82762e51147816f504ded29d96021b6d903546"
    "99aa0b67c1daa6a830d6a027b6573da19d0a5a1a94f3a67c71641e94b7a3159a36f84d9c27c2"
    "d3bb23ec55648dc7b318f6cbaa934e7e89b981c2525d702632dc666e255184c8a77e774e0411"
    "2c52ec81e3cc04ea6382c09a74b4196c256c08148052895a7c8e80b8ef22ce71e293d0d9184d"
    "55b52803681ef671e1a19dfd5a948a44013cc3b45691b98ef62b6b72975b802288b79a3a3642"
    "4a01b7bce38f69f933feb4c72c32216d32ada5eb82fda90c0538604b22c5f3b127320c329831"
    "99416049d92a8f78d637af1b26eac774b74506a9e7ac96d4962b840737765606a8b52de75edf"
    "6b9fca7ca627669237b492b9a4159a6a2db750449c0325bc422afd3c41630a1bac0cc7b6c94f"
    "3686b06a6b9e0b4ca8db083d21a118896402aab3ab0d1266734538d7fa14a124b74798cdeec8"
    "01746b144c60c9f4501bba9049f55a9bf8c5247b915ff0aa4fc7d9cea122c72638ce20a86add"
    "da74873273b3645a080ba31fe6513cc17e41e62a5e3613c4354921476c409caf10545b9361c9"
    "b593c93c8b00ddeb5b38038575e4cc64944557b11e4929942bc711edeba60d016233c2620ad0"
    "62b4f5492cc53e9f893f79e221b5220187c4a1b9ca257cc80f40521a473a63c1e50ced297707"
    "01896ab4996602b2c9e6b0387474fa7b945accc62a305a0fd883f72c3a6b57a2be15a93af72a"
    "f0d892b8d732ae49a241ac91f5ea3cfc41b7940725d004ba7271536f285865376a16403a3b53"
    "848e58ccae926e25e3949d513772c708525a772582c6afb950638c719cf8c348197dfcfc8b69"
    "229458f53d0412a94d8b03aac473beb8400d415080a2a1896c44904c99de925cece78faf8b37"
    "a63598c3752bc35a53048ac0e6bbc938b08cfd7057932507174a43e6d449864996ada5672923"
    "1c897213db75e97063991a966d98c3357be0dd6d6cd45c89ce19f4f6272711ed068104bf14cc"
    "a2def5e2bbe2f2a07586850942e8fa9f3ae9cfdbd257c9435b37df8652c0ecbc494d3a9a4825"
    "52dc29795a1632bca88566e1cf6acf9e820cbb0774b26ab966a99a8090b7eafdd47c50d37e57"
    "5cc48743fddf4b2ed4bd3c4610abf4c68222915c47365e165b3d9f20a4f2ba9418688c4352bf"
    "d914589da661b7c394eddc7ccda248de817c416594d2fa9ee071aff6610456462e4c74bb69c7"
    "aaa97181f907af70547679eba11e6b4b31290e2092a8d1aaaac29c2885e8797b677312a0418d"
    "b6812a8099eaca3619fc1813653cc13548afb144f0e11bfc38838027ad1418351b76354d990f"
    "5199b57d875a7eb93268ca2a1905014683160d6c90776649d4a3154eb48ca8fa709693bfc721"
    "82827b8659a07b5acab976b00c87744b735504c4c66f1cb45cc0259391f19e58ac9591660ab8"
    "498d7cf399dc6a678c841d2615019b117f4096b21c1947cfa95b9a21be3f024dbe4a17687bae"
    "d3eba0ac6cb2dff645b9ca0686db8d5c571b8858c500cd924a72529ea16e29041f1ec40ca5b5"
    "94644400a200174510ac836657ef563e68f8561bbcbd747ab79eb3079592a8724c976bdb8c09"
    "91c572ea865ae2ae7e67c3a2751da434478cd89c21f71d2344bf869a477cc2b9ae04497f2395"
    "535a12e2193261d2701b1b1706287e6f62a5ff8cc84589c7db17c469f022e51073437a691a02"
    "26f2434fcde81d2646a222d99ba2685398d166d24a0d51bb7ea867ceb4d751d3d680ea267ffd"
    "0b5b8bfb6ce5f75a44684c97d03377dc34e327291d9683f4e43171e35a7788a0d7ccba966b1d"
    "b7c702757cb7a0a3a6176c3465d9b677d501ade59960da0d407987ffd6608ea625498a2771f3"
    "35a3bb0f7fe8acb21788937538b751beb059b253f0333066a9385aaaf006511d360f653b50bc"
    "5cc7cb15017a8368bec7114f9a4deda13b722a2914393497f3ced23543a2eb3fe4979cd4b8c6"
    "710983c5432385d95594142833580e92291a9079213ab58fd0c93e1ca90ae4d18519c6b9d75a"
    "46c2f65e80c74d232087283806fdb06a957182b7444e3a0c743295804eb3046c4483ea6b6d61"
    "ea9c8e6a47a90cc2a9c35b463510a1fa8b2f08403e37a4e5f41eadf96fcac76b7b70cc25cbc5"
    "08934eeac958d7d0221fd24f77dc2f891653018b902a067daee526b7343b3a679d73a76f94a6"
    "98a1c5c888421c0b4baa32b4717aea053ae969ec7204db92c62c03a8241636b7433489d70945"
    "0a3e2b3992859b6780995a1cc96815126d0230a9d86327c797cfc8d59441c35784acaf4ebb5e"
    "f0516ae8f0ab4b50719dfc2d73204bd1912980c7970042b7a5a95cb1795b3da61536513fab2c"
    "b7d34cb7356983e8b785ae62b24bd16b82762e51147816f504ded29d96021b6d90354699aa0b"
    "67c1daa6a830d6a027b6573da19d0a5a1a94f3a67c71641e94b7a3159a36f84d9c27c2d3bb23"
    "ec55648dc7b318f6cbaa934e7e89b981c2525d702632dc666e255184c8a77e774e04112c52ec"
    "81e3cc04ea6382c09a74b4196c256c08148052895a7c8e80b8ef22ce71e293d0d9184d55b528"
    "03681ef671e1a19dfd5a948a44013cc3b45691b98ef62b6b72975b802288b79a3a36424a01b7"
    "bce38f69f933feb4c72c32216d32ada5eb82fda90c0538604b22c5f3b127320c329831994160"
    "49d92a8f78d637af1b26eac774b74506a9e7ac96d4962b840737765606a8b52de75edf6b9fca"
    "7ca627669237b492b9a4159a6a2db750449c0325bc422afd3c41630a1bac0cc7b6c94f3686b0"
    "6a6b9e0b4ca8db083d21a118896402aab3ab0d1266734538d7fa14a124b74798cdeec801746b"
    "144c60c9f4501bba9049f55a9bf8c5247b915ff0aa4fc7d9cea122c72638ce20a86addda7487"
    "3273b3645a080ba31fe6513cc17e41e62a5e3613c4354921476c409caf10545b9361c9b593c9"
    "3c8b00ddeb5b38038575e4cc64944557b11e4929942bc711edeba60d016233c2620ad062b4f5"
    "492cc53e9f893f79e221b5220187c4a1b9ca257cc80f40521a473a63c1e50ced29770701896a"
    "b4996602b2c9e6b0387474fa7b945accc62a305a0fd883f72c3a6b57a2be15a93af72af0d892"
    "b8d732ae49a241ac91f5ea3cfc41b7940725d004ba7271536f285865376a16403a3b53848e58"
    "ccae926e25e3949d513772c708525a772582c6afb950638c719cf8c348197dfcfc8b69229458"
    "f53d0412a94d8b03aac473beb8400d415080a2a1896c44904c99de925cece78faf8b37a63598"
    "c3752bc35a53048ac0e6bbc938b08cfd7057932507174a43e6d449864996ada56729231c8972"
    "13db75e97063991a966d98c3357be0dd6d6cd45c89ce19f4f627270010000b00090868747470"
    "2f312e31";

static void test_golden_client_hello(void) {
    uint8_t cr[32], sid[32], dm[64], d64[64];
    for (int i = 0; i < 32; i++) { cr[i] = (uint8_t)i; sid[i] = (uint8_t)(0x80 + i); }
    for (int i = 0; i < 64; i++) { dm[i] = (uint8_t)(i * 7 + 1); d64[i] = (uint8_t)(i * 11 + 3); }
    uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
    mlkem1024_keypair(ek, dk, dm);
    uint8_t priv[48], pub97[97];
    CHECK(p384_keypair(priv, pub97, d64) == 0, "p384_keypair");

    static uint8_t ch[4096];
    const char *alpn[] = {"http/1.1"};
    size_t n = ntx_tls13_cnsa_client_hello(ch, sizeof ch, "example.com", cr, sid, ek, pub97, alpn, 1);
    uint8_t want[4096];
    size_t wn = unhex(CH_HEX, want, sizeof want);
    CHECK(n == wn && memcmp(ch, want, wn) == 0, "golden CH bytes");

    /* structural checks against the normative table (independent of the blob) */
    CHECK(ch[0] == 1 && 4 + (size_t)ntx_wire_rd24(ch + 1) == n, "CH framing");
    size_t o = 4 + 2 + 32;
    CHECK(ch[o] == 32 && memcmp(ch + o + 1, sid, 32) == 0, "legacy_session_id");
    o += 33;
    CHECK(ntx_wire_rd16(ch + o) == 2, "cipher_suites list len 2");
    CHECK(ntx_wire_rd16(ch + o + 2) == NTX_TLS13_SUITE_AES_256_GCM_SHA384, "suite 0x1302 only");
    o += 4;
    CHECK(ch[o] == 1 && ch[o + 1] == 0, "compression null only");
    o += 2;
    size_t el = ntx_wire_rd16(ch + o);
    o += 2;
    int seen[8], nseen = 0;
    size_t end = o + el;
    int ok = 1;
    while (o < end) {
        uint16_t id = ntx_wire_rd16(ch + o);
        size_t dl = ntx_wire_rd16(ch + o + 2);
        if (o + 4 + dl > end) { ok = 0; break; }
        for (int i = 0; i < nseen; i++)
            if (seen[i] == id) { ok = 0; break; }
        seen[nseen++] = id;
        if (id == 0x000A) { /* supported_groups */
            CHECK(dl == 6 && ntx_wire_rd16(ch + o + 4) == 4, "groups len");
            CHECK(ntx_wire_rd16(ch + o + 6) == NTX_TLS13_GROUP_MLKEM1024, "group 0x0202 first");
            CHECK(ntx_wire_rd16(ch + o + 8) == NTX_TLS13_GROUP_SECP384R1_MLKEM1024,
                  "group 0x11ED second");
        } else if (id == 0x000D) { /* signature_algorithms */
            CHECK(dl == 4 && ntx_wire_rd16(ch + o + 4) == 2, "sigalgs len");
            CHECK(ntx_wire_rd16(ch + o + 6) == NTX_TLS13_SIGALG_MLDSA87, "sigalg 0x0906 only");
        } else if (id == 0x002B) { /* supported_versions */
            CHECK(dl == 3 && ch[o + 4] == 2 && ntx_wire_rd16(ch + o + 5) == 0x0304,
                  "supported_versions 0x0304 only");
        } else if (id == 0x0033) { /* key_share */
            size_t tl = ntx_wire_rd16(ch + o + 4);
            CHECK(tl == (4 + NTX_MLKEM1024_EK) + (4 + 97 + NTX_MLKEM1024_EK), "key_share total");
            CHECK(ntx_wire_rd16(ch + o + 6) == NTX_TLS13_GROUP_MLKEM1024, "share1 group");
            CHECK(ntx_wire_rd16(ch + o + 8) == NTX_MLKEM1024_EK, "share1 len 1568");
            CHECK(memcmp(ch + o + 10, ek, NTX_MLKEM1024_EK) == 0, "share1 == ek");
            size_t p = o + 10 + NTX_MLKEM1024_EK;
            CHECK(ntx_wire_rd16(ch + p) == NTX_TLS13_GROUP_SECP384R1_MLKEM1024, "share2 group");
            CHECK(ntx_wire_rd16(ch + p + 2) == 97 + NTX_MLKEM1024_EK, "share2 len 1665");
            CHECK(memcmp(ch + p + 4, pub97, 97) == 0, "share2 P-384 pub");
            CHECK(memcmp(ch + p + 4 + 97, ek, NTX_MLKEM1024_EK) == 0, "share2 ek tail");
        }
        if (id == 0x002A) { ok = 0; break; } /* early_data must never appear */
        o += 4 + dl;
    }
    CHECK(ok && o == end, "CH ext block exact, no early_data, no dupes");
    printf("PASS golden client_hello\n");
}

/* ---- key schedule (RFC 9846 §7.1, SHA-384) -------------------------------- */
static const uint8_t V_SS80[80] = {
    0x8b, 0x53, 0xbe, 0x7a, 0x3c, 0x78, 0x41, 0xb8, 0x69, 0xf0, 0x95, 0xfa,
    0x96, 0xf1, 0x22, 0x97, 0x0f, 0x96, 0x2a, 0xf8, 0x0f, 0x55, 0x07, 0x81,
    0xc9, 0x62, 0xad, 0xdc, 0x0b, 0x83, 0x9d, 0x43, 0x5c, 0x2d, 0x52, 0x0f,
    0xf0, 0x3a, 0xea, 0x47, 0x03, 0x18, 0x34, 0xf2, 0xaf, 0xf5, 0x29, 0x17,
    0xdd, 0x9c, 0x57, 0xa7, 0x7b, 0x99, 0xc6, 0xb9, 0x91, 0xf4, 0x86, 0xdc,
    0xee, 0x6c, 0xe2, 0x7f, 0xf4, 0xe8, 0xf1, 0x51, 0x8a, 0xdd, 0xe7, 0x29,
    0x86, 0x6b, 0x53, 0xaf, 0x36, 0x95, 0x22, 0xa3,
};
static const uint8_t V_SS32[32] = {
    0x18, 0x78, 0xe3, 0x92, 0x25, 0x1d, 0x0a, 0xa4, 0x8e, 0xdf, 0xa9, 0x05,
    0xe8, 0x0c, 0x50, 0x95, 0xab, 0x15, 0xbe, 0x35, 0x04, 0x42, 0x64, 0xf5,
    0xa5, 0xb7, 0x40, 0x06, 0xeb, 0x11, 0x6a, 0x25,
};
static const uint8_t V_H_CH_SH[48] = {
    0x96, 0x51, 0x93, 0x63, 0x17, 0xd8, 0x5b, 0xc3, 0x43, 0x78, 0x14, 0xa9,
    0x74, 0x1d, 0xa0, 0xbf, 0x63, 0xd4, 0xde, 0x20, 0x73, 0x8d, 0x12, 0xa1,
    0x0a, 0xe9, 0xa3, 0x8e, 0x26, 0xc9, 0x62, 0x33, 0xfe, 0x13, 0x11, 0xae,
    0x85, 0x79, 0xe5, 0x44, 0xc3, 0x6f, 0x2b, 0x7c, 0xfc, 0x60, 0xff, 0x68,
};
static const uint8_t V_H_SFIN[48] = {
    0x06, 0xb5, 0x75, 0xd9, 0xcd, 0x98, 0x56, 0xa5, 0xb2, 0x35, 0xb9, 0xae,
    0x57, 0x5c, 0xfb, 0x82, 0xf5, 0x5a, 0x67, 0xa2, 0x0e, 0xa3, 0x4c, 0x40,
    0x3b, 0x4f, 0x10, 0xa8, 0x98, 0x2c, 0xc1, 0xc3, 0x61, 0x2c, 0x6b, 0xd8,
    0x53, 0xc0, 0x21, 0xc8, 0x34, 0xd4, 0x0b, 0x3e, 0x87, 0x76, 0xb4, 0x51,
};

#define HS_SECRET80 "05b050620b5338607fae5e4a23aabe0665d088c1ceb10ee5adcfc426364e66ceaedb973f708acdfb4f9179fc6b3a3e7f"
#define C_HS80 "577c582e52ee6c830cba4802b4920245e9e6c26746370e9ab9f0088fe78242a24436f161fa4e2236afba2b64f18636e8"
#define S_HS80 "4ce461cad024053831a907b5a33383be323a19a0d05c58a6e66e91ac6ab09bf36792e7f1c0f09ba1cd014e844a3361be"
#define C_AP80 "a97f2ed100e9de68ab2204e00289722e65e24d5f1af88c74cb77cfc7818da7ebfca0b4847f755624b44e0e4ae4550897"
#define S_AP80 "266bdaad7e32e694f2ba54adb9cf281767d236d997a53fec74e8e2c77289244cbc8d122be37a7be6b671dbd5b13dd9bd"
#define FIN_S_HS "f415aeb70f24afa6c7089a69eafa7908255f79e4135fc5f149c98937819ec47af3044407775dfc9474891af9b41d04b5"
#define FIN_C_HS "4691135199653c52b6889db81f3d8dba029d27fe02a4b1851379e74d85175ff69c9268a6e26ca1b347ea5a5dac9ea651"
#define C_HS_KEY "05cca00f7c6ac3648269cd14c6414174469dd655508340e60610d7b616a5a3bb"
#define C_HS_IV "f20ee86b5e273c468f311796"
#define S_AP_KEY "b6a72df55c2738e9e6de9e3ae363ae8b669a1c61fadd7010d08e4366e30abb77"
#define S_AP_IV "df52868382f2461d36bafc0c"
#define S_AP_NEXT "45104a69088d27c2f680f2d76597d75edb9e5bd938078bfacbfbdbb8625423415d53d5ab0e21457a3b0e45a426fda240"
#define HS_SECRET32 "40d609cdd9f38302b2f4f18cd6fa6d5b7524c7592d0696b8b9e72d1a743cf460832969be135f4d78a65a0eade711c58d"
#define C_HS32 "91450d113125c0aebaf8abea49743171e966be154435935f5090634dea6dbc5b17d622764153411ac2a18305730d45d4"
#define S_HS32 "53479a640d38467d93255036aefa2b4df4928bb83f110bba106c4fb9eb969b6df8baa2d5175c1f044e0207ab2d2b78e9"
#define C_AP32 "3c7cae0179e408d97e1d8a49d81e85287d74e2b8713cb26e9fbf84e90caca33ea244b0fa2fb5c08157ce6135e153ac35"
#define S_AP32 "2aa4d6790a691407697bc79c8feeaee591d962802f8873a1b2cf57d2a5a9d80c41c20c5a210421c509482edb264a384a"
#define EXP_LABEL_EXPORTER96 "0cbd4bbac0c6922caab1da922e75e8ecfa1596f32c1e12c244a490098726824622e7f1a8e89869b921714707d9a1fd74d834f6fe6a11847dc39b368e3276100bb7df890ffc874126f1baaed592d4d1a4fbbe1a87f8b91b74fdfa83fa6a93e447"
#define REC_C_HS_SEQ0 "170303001e24986686630fb23600ff04013b83bfcd089224284900ff866155bf495e6a"
#define REC_C_HS_SEQ1 "170303001e32608f81e1666191ce6d26b0d26233da3cec3f902062c623630feac46fd3"

static int hexeq(const char *hex, const uint8_t *got, size_t n) {
    uint8_t want[1024];
    if (strlen(hex) / 2 != n) return 0;
    unhex(hex, want, sizeof want);
    return memcmp(want, got, n) == 0;
}

static void check_schedule(const uint8_t *ss, size_t ss_len, const char *hs_hex,
                           const char *c_hs_hex, const char *s_hs_hex, const char *c_ap_hex,
                           const char *s_ap_hex, const char *tag) {
    uint8_t hs[48], c_hs[48], s_hs[48], c_ap[48], s_ap[48];
    char nm[64];
    snprintf(nm, sizeof nm, "hs_secrets %s", tag);
    CHECK(ntx_tls13_hs_secrets384(ss, ss_len, V_H_CH_SH, hs, c_hs, s_hs) == 0, nm);
    snprintf(nm, sizeof nm, "hs_secret %s", tag);
    CHECK(hexeq(hs_hex, hs, 48), nm);
    snprintf(nm, sizeof nm, "c_hs %s", tag);
    CHECK(hexeq(c_hs_hex, c_hs, 48), nm);
    snprintf(nm, sizeof nm, "s_hs %s", tag);
    CHECK(hexeq(s_hs_hex, s_hs, 48), nm);
    snprintf(nm, sizeof nm, "app_secrets %s", tag);
    CHECK(ntx_tls13_app_secrets384(hs, V_H_SFIN, c_ap, s_ap) == 0, nm);
    snprintf(nm, sizeof nm, "c_ap %s", tag);
    CHECK(hexeq(c_ap_hex, c_ap, 48), nm);
    snprintf(nm, sizeof nm, "s_ap %s", tag);
    CHECK(hexeq(s_ap_hex, s_ap, 48), nm);
}

static void test_key_schedule(void) {
    check_schedule(V_SS80, 80, HS_SECRET80, C_HS80, S_HS80, C_AP80, S_AP80, "hybrid-80");
    check_schedule(V_SS32, 32, HS_SECRET32, C_HS32, S_HS32, C_AP32, S_AP32, "mlkem-32");

    uint8_t hs[48], c_hs[48], s_hs[48], out[48];
    CHECK(ntx_tls13_hs_secrets384(V_SS80, 80, V_H_CH_SH, hs, c_hs, s_hs) == 0, "hs again");

    /* Finished.verify_data both directions */
    CHECK(ntx_tls13_finished_data384(s_hs, V_H_SFIN, out) == 0 && hexeq(FIN_S_HS, out, 48),
          "finished s_hs");
    CHECK(ntx_tls13_finished_data384(c_hs, V_H_CH_SH, out) == 0 && hexeq(FIN_C_HS, out, 48),
          "finished c_hs");

    /* traffic keys (AES-256: 32 B key) */
    uint8_t key[32], iv[12];
    CHECK(ntx_tls13_traffic_keys384(c_hs, key, iv) == 0 && hexeq(C_HS_KEY, key, 32) &&
              hexeq(C_HS_IV, iv, 12),
          "c_hs traffic key/iv");
    uint8_t c_ap[48], s_ap[48];
    CHECK(ntx_tls13_app_secrets384(hs, V_H_SFIN, c_ap, s_ap) == 0, "app again");
    CHECK(ntx_tls13_traffic_keys384(s_ap, key, iv) == 0 && hexeq(S_AP_KEY, key, 32) &&
              hexeq(S_AP_IV, iv, 12),
          "s_ap traffic key/iv");

    /* KeyUpdate secret */
    CHECK(ntx_tls13_expand_label384(s_ap, "traffic upd", NULL, 0, out, 48) == 0 &&
              hexeq(S_AP_NEXT, out, 48),
          "traffic upd");

    /* HKDF-Expand-Label multi-block (L=96) */
    uint8_t ctx[48];
    ntx_sha384_oneshot("ctx", 3, ctx);
    uint8_t okm[96];
    CHECK(ntx_tls13_expand_label384(V_H_CH_SH, "exporter", ctx, 48, okm, 96) == 0 &&
              hexeq(EXP_LABEL_EXPORTER96, okm, 96),
          "expand_label exporter 96");

    /* edges */
    CHECK(ntx_tls13_expand_label384(V_H_CH_SH, "key", NULL, 0, okm, 0) == -1, "expand out_len 0");
    CHECK(ntx_tls13_expand_label384(NULL, "key", NULL, 0, okm, 32) == -1, "expand null secret");
    CHECK(ntx_tls13_expand_label384(V_H_CH_SH, "", NULL, 0, okm, 32) == -1, "expand empty label");
    CHECK(ntx_tls13_expand_label384(V_H_CH_SH, "key", ctx, 65, okm, 32) == -1, "expand big ctx");
    CHECK(ntx_tls13_hs_secrets384(V_SS80, 31, V_H_CH_SH, hs, c_hs, s_hs) == -1, "ss 31");
    CHECK(ntx_tls13_hs_secrets384(V_SS80, 33, V_H_CH_SH, hs, c_hs, s_hs) == -1, "ss 33");
    CHECK(ntx_tls13_hs_secrets384(V_SS80, 79, V_H_CH_SH, hs, c_hs, s_hs) == -1, "ss 79");
    CHECK(ntx_tls13_hs_secrets384(V_SS80, 81, V_H_CH_SH, hs, c_hs, s_hs) == -1, "ss 81");
    printf("PASS key schedule\n");
}

/* ---- record layer (AES-256-GCM) ------------------------------------------- */
static void test_record(void) {
    uint8_t c_hs[48];
    unhex(C_HS80, c_hs, 48);
    ntx_tls13_cnsa_dir d;
    CHECK(ntx_tls13_cnsa_dir_init(&d, c_hs) == 0, "dir_init");

    uint8_t content[13];
    for (int i = 0; i < 13; i++) content[i] = (uint8_t)i;
    static uint8_t rec[64];
    size_t rl;
    CHECK(ntx_tls13_cnsa_seal(&d, 22, content, 13, rec, sizeof rec, &rl) == 0, "seal seq0");
    uint8_t want[64];
    CHECK(rl == unhex(REC_C_HS_SEQ0, want, sizeof want) && memcmp(rec, want, rl) == 0,
          "record seq0 KAT");
    CHECK(ntx_tls13_cnsa_seal(&d, 22, content, 13, rec, sizeof rec, &rl) == 0, "seal seq1");
    CHECK(rl == unhex(REC_C_HS_SEQ1, want, sizeof want) && memcmp(rec, want, rl) == 0,
          "record seq1 KAT");
    ntx_tls13_cnsa_dir_wipe(&d);

    /* roundtrip seal -> open with a peer dir under the same secret */
    ntx_tls13_cnsa_dir w, r;
    CHECK(ntx_tls13_cnsa_dir_init(&w, c_hs) == 0 && ntx_tls13_cnsa_dir_init(&r, c_hs) == 0,
          "dir pair");
    uint8_t msg[100], pt[128], ityp, rec2[256];
    size_t pl;
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 3 + 1);
    CHECK(ntx_tls13_cnsa_seal(&w, 23, msg, sizeof msg, rec2, sizeof rec2, &rl) == 0, "seal rt");
    CHECK(ntx_tls13_cnsa_open(&r, rec2, rec2 + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == 0 &&
              pl == sizeof msg && ityp == 23 && memcmp(pt, msg, pl) == 0,
          "open rt");
    CHECK(r.seq == 1, "seq advanced");

    /* tamper the tag: open fails, seq unchanged (replay the seq-0 record) */
    r.seq = 0;
    uint64_t seq_before = r.seq;
    rec2[rl - 1] ^= 0x01;
    CHECK(ntx_tls13_cnsa_open(&r, rec2, rec2 + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == -1,
          "tampered tag rejected");
    CHECK(r.seq == seq_before, "seq not advanced on failure");
    rec2[rl - 1] ^= 0x01;
    CHECK(ntx_tls13_cnsa_open(&r, rec2, rec2 + 5, rl - 5, pt, sizeof pt, &pl, &ityp) == 0 &&
              r.seq == 1,
          "untampered opens");

    /* bad header / caps */
    uint8_t bad[5] = {22, 3, 3, 0, 17};
    CHECK(ntx_tls13_cnsa_open(&r, bad, rec + 5, 17, pt, sizeof pt, &pl, &ityp) == -1,
          "wrong record type");
    CHECK(ntx_tls13_cnsa_seal(&w, 22, content, 13, rec, 10, &rl) == -1, "seal small cap");
    w.seq = UINT64_MAX;
    CHECK(ntx_tls13_cnsa_seal(&w, 22, content, 13, rec, sizeof rec, &rl) == -1, "seal seq wrap");
    ntx_tls13_cnsa_dir_wipe(&w);
    ntx_tls13_cnsa_dir_wipe(&r);
    CHECK(ntx_tls13_cnsa_dir_update(&r) == -1, "update after wipe");

    /* KeyUpdate via the dir API matches the expand-label vector */
    uint8_t s_ap[48];
    unhex(S_AP80, s_ap, 48);
    ntx_tls13_cnsa_dir k;
    CHECK(ntx_tls13_cnsa_dir_init(&k, s_ap) == 0, "dir init s_ap");
    k.seq = 99;
    CHECK(ntx_tls13_cnsa_dir_update(&k) == 0 && k.seq == 0 && hexeq(S_AP_NEXT, k.secret, 48),
          "dir KeyUpdate secret + seq reset");
    ntx_tls13_cnsa_dir_wipe(&k);
    printf("PASS record layer\n");
}

/* ---- certificate path: ML-DSA-87 + SHA-384 -------------------------------- */
static const char CERT_HEX[] = "30820a6030820a4c020101300b060960864801650304031330003000300030820a32300b0609"
    "60864801650304031303820a2100b9983fc2e74985257c7b999d120109984d03855044ab706c"
    "6106c5b4e8a04dcda95cb358fef4fd4dfcfdcd35159ada3a503ab8254e669d6aaba6978b2a3c"
    "9f654dea3ca21480474127ab6d4b3d14d35f8ffd436be57ec62898a5d2a498534e7580b9b08e"
    "bfae73a3ab588e5ae73a378817dc03fecdec7fc2401a4eca0dccf244d8a3a5bd2aff80e39284"
    "993b8df364212122756128d0bea977728d46b08000afdc2b2a240abd1f855521ce8cce671d02"
    "205d8606566ef9638e33daaec2ef9ec31de9e57ee1f75034c170dc2494fe744eb8f9f6f449c5"
    "6bdacb294b7e9fbca6ed4b0ff5abd7a486a52ed4c9e14bf818e95bfabdaad2504dcc39881225"
    "cccae9c66dda28e3e8a20949bf1ac0bb2f752c1235060ba51d70f26332ae336c547576158540"
    "71cbb2eb30433d5949886cc77924b2023ce9f0a6cf548d88929faa6316a514ca8a1eaf8ff775"
    "e06d755186c188364470f654b3793ba270a0cb85d64cb399ad8d8b8418ce9b3f071752456e06"
    "3547477ba0b03dc6cb7fe10ca4ea4609f6f58e696b032894c47b4fe6155439a3e5b2b8414c90"
    "d2ac24824bdfd7f43cb155592a9132f9f4e343731dd134dfad321e1f2a2166ee2e334265c28d"
    "55be630e9d3e96f95c05bc93d169912883a39f7e1ef103929467887f04bd0e61ef251ef6cf24"
    "91d5fdcead06f648e0d8599bc29686e63a4226ada3df38a8597f3d134967b1fdfb25ee36a7e6"
    "9155d8f40c467ade9c3527f1a5deaf0ff2dc5a7442293d982ea43e46aae677443ea655adecfd"
    "b93a19b0f9265c69fc12b59051efe27ce52882c4113293b87fcae128f9b5f0aa984b08aa5924"
    "b7d542c600b4bc34e76390a619cb248e80556e8ab883a8e70b843cf7720e0b2e40b5992fe520"
    "8977d20af163fce28738a4a47b7345087911585e95835d5da0d18b09411ef04b2cbc19f25f75"
    "0a18f4ff53c2ec1f26855e3fbdf90bbee45b73426911b0bc9d83a3679d1ffb24e909a3bb2b1c"
    "5f40832cdaf9802d65cb10c863e441bdf9f9aecd663ac09da763062be91004cd5196d0517f0a"
    "a7d2eda95849172c5cff435b228d3249e8925ab6af4132c39730f9357cb189452ab2b2a9c49c"
    "826e8e28cfa36b853547682f8eab8225cee70c0222ccee7b536c85f9f5dd722a6616189c1c12"
    "0e4032bcf3ce28dad1ae14ac5f3ecea02d252382f1ae90b659f6b6b829f6f7b3ab6c8a0d8be8"
    "ce735128797bcdef76b11015fc9b49fd03818757768f329e41f3d4d1d2708e0119e390493a6d"
    "ebb326d644b991a2c24567b9f8d774ce741ebbd1928a862ada0e012df458da5c7292f2b9611d"
    "9920d151206a46031183d9fb64571fbfc20a0b42a1b3da0a8683630ba6d7ce4f04c38d064cd7"
    "651be82a41c2653bef6e16d435e12be4f882fdf5237319422d89587c839f387e50638dfa7228"
    "15e73846dc69b269d0d285eb0cd76b71abc18b7055e356a307399601be9b6a18db25b8fdb7e7"
    "3f2fca61bb5ec3aeea197f40cc9ca62da67e9f88b42dfb9bbb92cf1b3e2aa3d3df7921687920"
    "e9797581d42960d9d7f3b993612af8b709a586d1a251d35527f29d4705f47e4b34b1e63868f3"
    "ba651985db4aa80e07b336bd7a253903c0611edbda0f1297c80149e145d90249ea2ef0c6c4b3"
    "1e0bf911f7659b7592f6e4987e0179d46b52bdccdae709f288b52f7942f5ce8ee55c0c4829e1"
    "9d3b5d2e4d583a4e8aa9d2beacffba2b6c4c2af382d1fe0d055547387df22b0b0e5655ebc353"
    "587d505ce872ede62c4de17ba2487346066ec28033261a1680c6777ecb7fc29b0878d550d287"
    "7ef825ecdf0761d362ae417923fba11ea24f6f3943d3c82131034cb5918ea6b362120e03c2af"
    "982088e55a34173788a743e9134cb9391dbbcd6a11d842077c6760748cbae5a1b7e1d9b31f2d"
    "3fecbc3df4e39bb4f883a1cc79d42020785f06a3e94d7e634269e1adeb4f1bd12551aa428a5c"
    "1ceb8329fec05af257582f5a17e7bfd0ced2b2e127ffd3a4b2cc47a2ed20b53d82e0dd7bc117"
    "56db215197a9bc0527fb8c3d3aa396d8a9ec0c376a61ca9f563336f2ce9a649ae26e603f163b"
    "fc5d6724d33672aec07f50abf1b949d6dd138daf53f55618fd92d8f517c37eda311704db1b30"
    "8de1b75a076d437647dd416e66547a3acaa5f3d5b5638500620827af5cab63993e175e4ba456"
    "472e1f55a0e7722747d9efeb66b2744da1cbb7a00882da5262fa9f743e775c33f54ed2925283"
    "e1ba82b24c0ace48c72096d7d44c2d51028b59e50e2780d843fd96f953218d34c5e0cc553685"
    "e447c73919052c7070cee29eb9d73fb01de713da99a66fdee4191cd3d5e40823568ce5e129dc"
    "84ce975ab8dcce9774ed586209a7b5c4dac28473d31fd5267cd8cd1e72eae04fa9229f7701f4"
    "75d870fb54fe8877edfa192cb98532b77f7dbc238fd0ac4241e700c1e13338264d763c797851"
    "7153f92aba80eb193c32075fd14d2e9e308878449c64fe1b0dbd6ecdcb913ebd40cf49cf03a8"
    "2a53254d81cc2d3904f791437b024998039768e3c9d95ce4c4e7443e548efa835503c6a92c81"
    "778cf98615acecd7472dfb72809f99694ca1dafaa08407025c8ffc01d99112f218ebb10ce69d"
    "516c27344cac203b4e9baa944d137cbf3677dbfdf21c4cd73c6393fead6ab62875b16d05a55d"
    "a00dbf729d658c57417870ddfd833e362c221585dc9b4fd0d2cf3e56027aa28e472c042c756c"
    "e7c7001ddcd33a2cf30655275738451ca1108f8d06a9037638d30fe9f8dbd7b6b4f03c02dda2"
    "0b779067f1c59483c21c1bb0557bf54fa8a17fb9488f8ad98ce650a958ac4cb40a947160b836"
    "5b28a2743a234c4f4c0504cdb639fac82b9cf3119c6ec0a64621acc8241f720b61771997619c"
    "9f03c2e365753c5be0c53f45eee9849387c25b2cc0534cdd545b0c303150345d1f59967dd631"
    "5003fa325960e1a26fe7e7733da572a5831bf0173fe972e09e646b657d8c916af18255cdfb6f"
    "e5552bd9963d648383e9a4d4eeb8086fec43723fab0f7744acda05998874fdaefe1c3e878626"
    "0c269730fa064b9cbdeebb2fd7183fc2f99c7d5ea08742bb403ff1bd19898c698613e437631f"
    "0e27b9370ee92e7a40411e7072c288b95167eb406ca9d2e7a2d061f48043a4c11260395b9d31"
    "c04ffa4c78b716f58298f942cb91fd7a7081db3d4d02051c7c5acc437e8efc9e5ea8a6dc17d9"
    "3fdd1fd15ac622d6333c9e8d5149227c080f789a10c2f86be2b24ab12f933eea15b20ff98ab8"
    "1863da0e2ab551b75f9857caa14c68eb0dd1117077b82e6239e55c60d9fde68fb8882befa56e"
    "443aaaa6195c9380fe2eb9c5520e6c55db90d52e630d0ee1b20e99818d39035dd569c33dfc21"
    "8d3206a5539a7eb029c9e8b3f46dfd5d8c4d864c581463f6e73ffff924ead60d5ea3dc655871"
    "54c943a75679cba632b02c2ad5730e09684c8f9626ebf87d376e4f9e88d19a9016bd69b66522"
    "d7195cb495b8ac4909de5213a8d06c20b1a8c1e60c23bcca63e4d03740fd386fda783e0ba364"
    "821d98044c59c1f42db13d70757297afdb4ca91b7d7e621063838e1160973b0c03666eaaa512"
    "d8d3357cd015fea5416486dde87509d1059f9029084c3a6897be82a5dc11f96f826a61964929"
    "b79a070babb95ad92844bfc83be9d3a2a9c22c2ace6d300b0609608648016503040313030100";
static const char CV_H48_HEX[] = "a66db74fe41d19a27f62ae2834c3264840ce3436112f821fc752ae639956de5d54ff637e34b7"
    "988672ffc603e864354c";
static const char CV_SIG_HEX[] = "fbe274ebcf84b3c671efada5f9cea64a9ff656359f6295a042c6c70750f64368e29f0ac9ce02"
    "c0ef52515a9d3938c8a8f5385c696eefec8bb3a2da9e52f21910e6a7f3aa4daa08c9d3a2c44d"
    "ad5b5c0e2a0c95468ce8f69a55499fb15359e4b75871e6ed9d5f8cfa904829a530469bc9ae28"
    "381d5b0f27cfc16e8dd78cbfa3ae36d85be282af45d7ecfa5d86ac38609872e043934cf2b016"
    "8d6895f0167b603d1dfb9fd75aadfd00a238d35999db881d5fe7f50752b9e08e10b1ef6c5943"
    "47ea6e38c4e4e9a7518e7dc5f091943190105382277cf5ca996b01b2d951468a79e263f80bca"
    "df212170cf9518250fded41bbdae56a104b0c1e4120a23b360d58f383decdb8bb394d49b4ca4"
    "8850ae12ba48bd11362be6daf66f9471bca6b8d0df9616bbac194301842f82c1cbf85cf56100"
    "c3f3d98e9211f2bc402dd32c008b1328240b99a4f0676a915733481f07e702af8f81e9f9caa5"
    "6f5219aa9dbbfdca59e09137f1a9193646d1ec8d9d2fed178f452cd99b26559330e870a4871f"
    "882938737f7be1efec45736d8590eec0ba87d23977a5541c79d8042ee25c1d6f97dcc404756e"
    "28b053b59b9540222a15f81c89446dba8c45c33bb5eb8f2b30f66d61ebb1171ee2b9b5ba3f02"
    "155f3a273310d2c076bf0db576daf3afb0035de067b50d499307ad056ef7cc863b16b1850b22"
    "7051809105c8bb0fecff8c6929cb9a715983445d9a7777ae18c4630fb1ff9ac08c270aefb628"
    "d414b33d8c15093784f74de4caed4eb3fdc2480beaea8d482d2a757245c177701ba6effb0361"
    "b0435b1adc345a3fefad029437865651fdb0c9939ca1d9b05a22094c43f13281be7a819f89e1"
    "e5942a4fbc325c0f8380f681e4c97de5c1ec859a8e4ca61c2c596c4ba14aefcf1fa3f94e6c41"
    "2290c7270aa8b0b2114f77a05e50c422520902deab815121a3bf03a772d6131b63c97936e763"
    "5ecc5831b863dad9bc193f0d1347ac62f1c314d3d02729d5fa80708ad019ef5d5956e0c57f6c"
    "8f2d2543fa6f44cd0d3a2268f0053adbbba6a9a4061f03e34c140da21d40a29590a549d3b052"
    "5b51daccecc3eae8d868a990afcd1dff4df283b9d59b3910d5005a84c3d0b4766d495b0f5c9b"
    "09fb6503da8293edb3112d59564ea31ec4871838d2e749150c445a098b44e03fec245b9628ea"
    "f5c19f99cc51f5142b182aed3f05ebdccd6ce18e965c39be55fd1fa1a67072ea360e79408f1c"
    "50c3eb29b5509575293c2b4ee9aa8946902bcf68e9d2eadfab0487499cf5bec6a1525a10440a"
    "6bb5c244e553137bd46d9515a57d03900c64cba3f15d35157c539dbb3898668d9317b42bdba9"
    "e5759fba1623c07578ec9f75fdfd0c95cc3e15376a04db3638c80c9ee590641b526f2ae5e9d8"
    "1b5075f8cd88de52556e75d055cdb89c54d52a98fdbcebdef26d4cb6c7b1eb531ffa91f31755"
    "59360ae5e7faa3eb0360b3ad462705385c62caf93ffe11e9b2b59c4592c21e395e93900f8b1b"
    "5c69008386903bd048bacaa4ebcb4373d63f59a566381ca5fd6a5da97e7c5c86229a9a25fee4"
    "4bdacccaa4c382025b4b3758f0c6419e7fd2da3a3d20d7f1f11b36edbb911811d3e3a360461a"
    "be20795159c6d905788455a40447ced7f2b3c0db2bfde600522dc3262bb9d900a11a4916b4d0"
    "4d1a4b291b48b5473a136e9dc8190f40230c2ecf581c33369ce22c075287e5ab352d558745a1"
    "12eacfd86bd3c4a50c57ffe5a5e708d696b06e1c9348d576171648d03e1f5073e37702537122"
    "ba6a7b3ef94a89fc37a4e1277c209ddee312ab271068105b14b0ef7e929cf0d48a47f870d331"
    "249906b1eb70d828a1d828f8e59bdcc7b39e48103c6e28a3a9ef74eb489996499141502d49df"
    "ca4f03a38828e628a33820f2b3a7f9c716a4670d5f0a4bb8391c454b66eb3ed421aad3374a31"
    "85c3b101aa1f676d3a4c46cf0d4c071b21a658c3778b96ad2d806bbf2d4491c78a41d6f3d4e4"
    "f0c1813b7e72feb462ec38fe4cfcc1a68e3e184e95cdf920d64727729942dceee6f362ecd102"
    "7506dc32494f58dd9f03d58ef51b6586344924e71bc77fb15eabbc9c3636c5b0476e14601026"
    "97be89047d951a478700fd9088b827ff5d6a4b2f849b3f6d3e4508ca5f30a431f73094f15692"
    "794441474e0f667849a80351ff7266cc142ab317241fa704559e0e75ff0ed197bdc86258eaa2"
    "1d4c1698eebaa0a96834b4bede7ddd48bcea720a8a8596354c00cee344bf4673c287e27ac952"
    "5f358356dfe98d4339faa3edf46b5a3c6d8fa16edda8e5cd617abd1f369edc75cb18cf13e7df"
    "9b88b99af1ed19cc21d83810ffdcf774f193ee045186bcfad6396ba78fff6ef4e934bba46efe"
    "3892ea0894f432f680834295934f7c8d84021ae2f76e80976556cf1828b9d418686b9676fb5b"
    "b2960c8d3b4bc51734408cd939d3b9da8730b900e2c9fa5db1c9d5e8876017ba5bcbf473f343"
    "87be27371223a1dfdc9a4a7df3e050e9873676706153d10237dcca9c4ea08cc04ffe1870bb72"
    "be498e643f7a0d59a0f702eeb600b72d9ede6d6aefaae3e4377111905b284e0e39d1718473d8"
    "c6024e19c4510732b4dc9bbe110d4631c7492e5d1843cfc6f86059f4c5c92dc4cfb604fa68ec"
    "d7f5690bb57f420cb57f6a7271bd54cf6999501ee8b076564e2e1f552a2de467d072712261bd"
    "fde7211ae929ace8e0264486752e0a2102f6abd5ac4f689b643283f65e873cf73b11d5db5e18"
    "d1c124eec0c341f312a1a30875d33cf490bd4d4e40ffe2e60d500a3248eac3bf28a1ebf21cda"
    "c957c11932bf42db96fefcc7a6d0e78cdf0f731d8d4ad60b2691020a08a4c2e66b2d38a3db0e"
    "680bbcb7c35245a9870363e49f7956b61705fda355c78fd038872d0e88cf3b8172ef50387057"
    "31cf8d8e91246d9965ff2d82e1f470ddead33fc64ead0d1fa23e66c9515f659d5cb369543fe5"
    "d1b3a4cbb9bce1bfc2601f9260ecd77e611f599abe797b511b964fa024a0afd766930b22e5ff"
    "4ee5880b3563ef16a208eb5ffc35ece2656aca5aad3842d0c26e90f7e58e4bcedca06e80b9ba"
    "c71f2e00dd0faeca69e35cd55bfff0f9cbebe646273585bfac5ed7a55c6fff6faaa602a5f0b8"
    "fd3c0a76f2bb53ae05741cc34bafdc8a959e067ed7dfd95310749d0faa7bb9d8ede8397f383e"
    "2e74e67ecbecd114bd8bfbb974e1be1d598f2c44e178b3cf1ce1b6c0dce22e7860180607f912"
    "9526ab00a9dd12c9c89db8fc76925493650ba589a6c5045837c5fa8a1368fde2035ba63cea5b"
    "f7d9269374d6eecdaf75380bfc2133e66bde55897f7ad5728fb9fa961f4f5acabbf6592069d5"
    "bcbf2b5025265a366442adb5a84a43377ea6a55fb1d087207c3306bfbe2a6fb31f6e4024cc9f"
    "e55c6cc3f47477ef35952f8f74749c86e09d7b0f8cff999b2424efc56bbd69530c044fdf7a89"
    "2865b9c1b6091241963bbfc7b979aa2f0aadcebebd5c7bfe1a872ae0e94b20c1a5e31d29daa3"
    "e2d894baaab3fe00d231f11674ecb7cd2690f3cfd89952a9fd30021b7104c22b43f7231d6241"
    "c915e165d66241f97a49defd120a93b1216b5234c93a478510372f7507b821afd01a5bc6aa3a"
    "b1359d8d256c0589a200d503b0f02289ea078fc364e3cae286f32af7460d0be66b7258801a7d"
    "e97865e2e381f1d37c3c60f42dd3902ca328f44e9bac76df7cf0257b6285af3b5ce56f776728"
    "9ee540d511bab08d30465792736d48ec3a65fe45dab28042364eca0cf56836648371c3bdfe89"
    "510e9a8bc2a8b52da649dd4de3e57ddaf5f196ff95ff87e6fd9f6a249a863420b5dcaf544b34"
    "e8297bdd6bffc06de03d0073f62383583d105b00331487a03178083b26dd5d5d2ddc11cfaad7"
    "3d7760c8c5429d408f0e4bcb1ed358602217660ee9a645e3414802a00250af87712936935745"
    "724cb90de4f5ca147908be1ae55a6a2a0227b010400c518bbd080d23081ece37bf19fc0e3de2"
    "778a2b8d73f6fa829ee5936e09ae7febaee2d12d6f6ad0dca5d879d3e777818a2174cd769f9a"
    "4ab3c1e048c6faf06f40369bc5e6b44129ade7f1115b132d005f17e0d7720db251afd35663dd"
    "3588cebd039362b26075dafee0d97b6700853d4403219192c1dcab71cd4831a130adff0d2d09"
    "24b19e1e05959929e09ff233471f2257bef324426ca20fbf3a71b53b0586db7c35d1f5de3bc9"
    "c7e655e4637fad4e44559b6143e817421ec643ad1ac2a527c125401da7be8df8c438e6952cb8"
    "92ed738db8d12f3a436aa4e682a176f34982e47c2b04ee88ce5441e142c124806516bc3bb7f4"
    "67c80929bc0de8709adfdb1ad5453b0163aeeed24c8e320012973e2702d50d4a80aa6eccd009"
    "d55504087fae8cc1791499555ae1af973eab57aac216ef41f326c094ae15ca594c8f933449f9"
    "032fd80521f29ebe763cc6d9776c90c900f42f6cb9d5acb7cfbb7fba8d34cf8f0867683302e0"
    "259d561475b77cdbced6febd06695385829da2a7d8000e8cb6e3f2c8c425f6b4356c2403fb46"
    "4cb869c9a472704d134c2fc35c06244acfc1bdcb91d51c7819534c8a29b8a60753b467c62e38"
    "637eb39ea9a792117b1b947d4d85a23d0523bff4c6a5d9ef49d7bc0ecdcfd54b56cf5f456a57"
    "791a6aa981808bb7002e55bee39276e7e15e22e351cc899a6435a9a768d393038c1d77d42864"
    "0c390d5210acd4c2e1db9d12701aa1bb9d3326780c40e22c9c87004af65e240ea732090ed3a9"
    "099e60c88fb66f665d3ca3a5d8aa591b2934e88b5d2bff7e3bcb3020b1311d4ad14d5ddda36f"
    "da248706baa7b08986aeb7b96c490f4eebc7c2dd762d97fbb0770dd732d55db86882c466d07a"
    "6af48ea3e150c2167208d6cc395d717f5eed8e14d640160da654a01c661d3c83f38f5d851bcf"
    "dcebe333bce25eab241c34c63390dcaa5b122a8afd964c7adccc0fcdf202e01db48ce3cae756"
    "80537224baab6b47ceb87b9b3958c6e4754e7c0a2c814bb5ea8937e5006cecf1002f56297ab0"
    "59b18f01f0217eaaf907b8f6331d85725ecf9b78406a06ba0578b6f14fc1fb592cac92421d67"
    "f8b026d29f4820cd76ca781cb47f1715292195bd53e6e22a9fcee3a31dd3c7e58d5268f9fc9a"
    "449b8d4f146d1b0a24c98b1f5b0ef7da90c22b3300ec0f67acc0747587aba0910f04b5eb2f91"
    "c7ebceb10f4723acfa9eebfe31ba31f11297b701395b93486d3b3c7aee1588f15a90f79afa1a"
    "a56707c008ad8fb7189600678a52a957fdec585d43feba782e7827664388c6ee6ab729f36422"
    "53df087bc057b62e016ec6f20fb4e55b4a81ce8443e866c38d691021d9aa9e110658c51d61ac"
    "1e84d0961ed1d5586ed6cee1232c334feb2d306de397f3b2e5e01768d019a0ed4c7c2512c95c"
    "464c692855cb5db62f4f5dedb92a6e392d665b90b25388a01f39ab463f7b813ad36531176043"
    "66debdbb3f614493390824f17cd6bd10c92be074262ce753964a0ee39e9831a8bcfce6821b21"
    "8be3b60d829ec76d994249623bec1d848d4fe205842dbd5b7cd9ffb4af2a89ee3f73a8836ea7"
    "a93655deb390e0b37fa822022e350d1f012669f36c561568b919305f856f1813888bcfee21ee"
    "06641c3329efb8cb267027c15be41560cfaa552bffc7f0b0a9cf6b593f8ed508abec6c4f99a9"
    "70ad2ea19f4b0016f551768e90026ccf5f1d9f4f38f1b83cfe384298b3451aee19f733f2f096"
    "3842e251fb471a0432ac44d158753512f4997aa9186e48bc39ca91cdf0489e7e094fcf34f6a6"
    "de46b3925bfbf6f53770690e8d91cdb43c38f5e0643c16fc2a505ea9a9332c77ab7020a16a86"
    "0adba2521e43d87b4dc64274704864cee4e90f7fd647d22ef1cd0eeb10c127defcf0105e2c81"
    "f2f256d15c87ac8230512e8082b6575d16ce9ffb36302bbfa035a6f999e69ef9e1a808fb030d"
    "de98f4c8e5787883506788a174ed18fcca56df38cef9ed39f59097ab07e67fe972cf58145d4d"
    "5bc7b6a2406f813dfff87ae7ef9d20fec6e301094c6c13f295e9a497bc349c479510f7d8919d"
    "a29239e6ba2ef3b7881127428fb483d2a10b6344c6dbc097c94198b7a186a9f815045b1d355f"
    "2cff757946a73d48b6ca90e33680645e1e5f7af31b37b26f160420dac04577b31ee9800dc2f4"
    "ad5f42a137ab1234ae668cdac92272a884a95023183705562d6a547a87c92714debf932dd8f3"
    "f8dd0eafbd5ade0fb648676d055da947d42d17c43897f0a2f6aa3f544de881a349e3e3c11f6a"
    "b47ea22aae57972bd7ea37af8e69f8e6292341fb514bf7e51fd03f1acd069e6c0874bfcd94b3"
    "77107ab9ffbaa8f9e82c2b978bf713fe89d220e993f18e45519e630ebc6cb51a0dbb86fbabca"
    "9569bfd3f2fb1fbb18dec8bc072e61a3ea4d82261e54c196b42e6eb4a0c43a339dc46ae03665"
    "647196b6e943fa5809b6367164069de89f492c3cd31c042647666c7d1820769799a4a9cdd5da"
    "e3123156818fa9bdc8d0ef284f647078c6dfe80c5b75d00967f00433378297b2b6c0dee4e50e"
    "0f5cace9fa0000000000000000000000000000000006111b23272a353b";

static size_t make_cert(uint8_t *cert, size_t cap, const uint8_t pk[NTX_MLDSA87_PK]) {
    return build_cert(cert, cap, ALGID_MLDSA87, sizeof ALGID_MLDSA87, pk, NTX_MLDSA87_PK);
}

static void test_certverify(void) {
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(0xC0 + i);
    uint8_t pk[NTX_MLDSA87_PK], sk[NTX_MLDSA87_SK];
    mldsa87_keypair(pk, sk, seed);

    static uint8_t cert[3400];
    size_t clen = make_cert(cert, sizeof cert, pk);
    uint8_t want[3400];
    CHECK(clen == unhex(CERT_HEX, want, sizeof want) && memcmp(cert, want, clen) == 0,
          "cert DER fixture");

    uint8_t H[48];
    unhex(CV_H48_HEX, H, 48);
    uint8_t sm[64 + 33 + 1 + 48];
    memset(sm, 0x20, 64);
    memcpy(sm + 64, "TLS 1.3, server CertificateVerify", 33);
    sm[97] = 0;
    memcpy(sm + 98, H, 48);
    uint8_t sig[NTX_MLDSA87_SIG];
    mldsa87_sign(sk, sig, sm, sizeof sm, NULL);
    uint8_t sig_want[NTX_MLDSA87_SIG];
    unhex(CV_SIG_HEX, sig_want, sizeof sig_want);
    CHECK(memcmp(sig, sig_want, NTX_MLDSA87_SIG) == 0, "deterministic ML-DSA sig fixture");

    static uint8_t cv[8 + NTX_MLDSA87_SIG];
    cv[0] = NTX_HS13_CERTIFICATE_VERIFY;
    ntx_wire_wr24(cv + 1, 4 + NTX_MLDSA87_SIG);
    ntx_wire_wr16(cv + 4, NTX_TLS13_SIGALG_MLDSA87);
    ntx_wire_wr16(cv + 6, NTX_MLDSA87_SIG);
    memcpy(cv + 8, sig, NTX_MLDSA87_SIG);
    CHECK(ntx_tls13_cnsa_certverify(cv, sizeof cv, cert, clen, H) == 0, "certverify valid");

    /* SHA-384 SPKI pin: digest of the SPKI DER the verifier extracts */
    uint8_t pin[48], pin2[48], spki_digest[48];
    const uint8_t *spki;
    size_t spki_len;
    CHECK(ntx_tls_spki_from_cert(cert, clen, &spki, &spki_len) == 0, "spki extract");
    CHECK(ntx_tls13_cnsa_spki_sha384(cert, clen, pin) == 0, "spki pin");
    ntx_sha384_oneshot(spki, spki_len, spki_digest);
    CHECK(memcmp(pin, spki_digest, 48) == 0, "pin == SHA-384(SPKI)");
    uint8_t sha256_pin[32];
    ntx_sha256(spki, spki_len, sha256_pin);
    CHECK(memcmp(pin, sha256_pin, 32) != 0, "pin is not SHA-256-truncated");
    (void)pin2;
    printf("PASS certverify + spki pin\n");
}

/* ---- server key exchange composition -------------------------------------- */
static void test_server_key_exchange(void) {
    uint8_t dm[64], d64[64];
    for (int i = 0; i < 64; i++) { dm[i] = (uint8_t)(i * 7 + 1); d64[i] = (uint8_t)(i * 11 + 3); }
    uint8_t ek[NTX_MLKEM1024_EK], dk[NTX_MLKEM1024_DK];
    mlkem1024_keypair(ek, dk, dm);
    uint8_t priv[48], pub97[97];
    CHECK(p384_keypair(priv, pub97, d64) == 0, "keypair p384");

    /* 0x0202: server ct -> ss = ML-KEM ss (32 B) */
    uint8_t m[32];
    for (int i = 0; i < 32; i++) m[i] = (uint8_t)(i ^ 0x5A);
    uint8_t ct[NTX_MLKEM1024_CT], ss_ref[NTX_MLKEM1024_SS];
    mlkem1024_encap(ek, ct, ss_ref, m);
    uint8_t ss[80];
    size_t ssl = 0;
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_MLKEM1024, ct, sizeof ct, dk, priv,
                                             ss, &ssl) == 0 &&
              ssl == 32 && memcmp(ss, ss_ref, 32) == 0,
          "ske 0x0202 == encap ss");

    /* 0x11ED: 97||ct -> ss = ecdhe x (48) || ss (32) = 80 B */
    uint8_t s_priv[48], s_pub[97];
    uint8_t s_d64[64];
    for (int i = 0; i < 64; i++) s_d64[i] = (uint8_t)(i * 5 + 9);
    CHECK(p384_keypair(s_priv, s_pub, s_d64) == 0, "server p384 keypair");
    uint8_t x_ref[48];
    CHECK(p384_ecdh(priv, s_pub, x_ref) == 0, "reference ecdh");
    uint8_t share[1665];
    memcpy(share, s_pub, 97);
    memcpy(share + 97, ct, NTX_MLKEM1024_CT);
    CHECK(ntx_tls13_cnsa_server_key_exchange(NTX_TLS13_GROUP_SECP384R1_MLKEM1024, share,
                                             sizeof share, dk, priv, ss, &ssl) == 0 &&
              ssl == 80 && memcmp(ss, x_ref, 48) == 0 && memcmp(ss + 48, ss_ref, 32) == 0,
          "ske 0x11ED == x||ss");
    printf("PASS server key exchange\n");
}

/* ---- server Finished ------------------------------------------------------- */
static void test_finished(void) {
    uint8_t s_hs[48];
    unhex(S_HS80, s_hs, 48);
    uint8_t fin[4 + 48];
    fin[0] = NTX_HS13_FINISHED;
    ntx_wire_wr24(fin + 1, 48);
    CHECK(ntx_tls13_finished_data384(s_hs, V_H_SFIN, fin + 4) == 0, "finished data");
    CHECK(ntx_tls13_cnsa_finished_verify(fin, sizeof fin, s_hs, V_H_SFIN) == 0, "finished ok");
    fin[4] ^= 1;
    CHECK(ntx_tls13_cnsa_finished_verify(fin, sizeof fin, s_hs, V_H_SFIN) == -1, "finished tamper");
    fin[4] ^= 1;
    fin[0] = 21;
    CHECK(ntx_tls13_cnsa_finished_verify(fin, sizeof fin, s_hs, V_H_SFIN) == -1, "finished type");
    printf("PASS finished\n");
}

int main(void) {
    test_golden_client_hello();
    test_key_schedule();
    test_record();
    test_certverify();
    test_server_key_exchange();
    test_finished();
    if (g_fail) {
        printf("t_tls13_cnsa: FAILURES\n");
        return 1;
    }
    printf("t_tls13_cnsa: ALL PASS\n");
    return 0;
}
