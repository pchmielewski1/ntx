#ifndef NTX_TLS13_H
#define NTX_TLS13_H

/*
 * TLS 1.3 client building blocks (RFC 8446), restricted to what ntx needs:
 *   - cipher suite TLS_AES_128_GCM_SHA256 (0x1301)
 *   - key exchange x25519 (no HelloRetryRequest, no PSK / 0-RTT)
 *   - server auth: ecdsa_secp256r1_sha256 (0x0403) or rsa_pss_rsae_sha256 (0x0804);
 *     trust comes from the SPKI pin / TOFU in ntx_tls.c, not from a CA chain
 *
 * Everything here is pure (memory in, memory out) so that it can be checked
 * against an independent reference (test/scripts/tls13_ref.py). The handshake
 * driver and socket I/O live in ntx_tls.c.
 */

#include "../crypto/ntx_aes.h"

#include <stddef.h>
#include <stdint.h>

/* Handshake message types (RFC 8446 section 4). */
enum {
    NTX_HS13_CLIENT_HELLO = 1,
    NTX_HS13_SERVER_HELLO = 2,
    NTX_HS13_NEW_SESSION_TICKET = 4,
    NTX_HS13_ENCRYPTED_EXTENSIONS = 8,
    NTX_HS13_CERTIFICATE = 11,
    NTX_HS13_CERTIFICATE_REQUEST = 13,
    NTX_HS13_CERTIFICATE_VERIFY = 15,
    NTX_HS13_FINISHED = 20,
    NTX_HS13_KEY_UPDATE = 24
};

#define NTX_TLS13_MAX_PLAINTEXT 16384u
/* ciphertext = content + inner type byte + up to 255 padding + 16 tag (section 5.2) */
#define NTX_TLS13_MAX_CIPHERTEXT (16384u + 256u)

/* ---- key schedule (RFC 8446 section 7.1) -------------------------------- */

/* HKDF-Expand-Label(secret, label, context, out_len); label WITHOUT the "tls13 "
 * prefix. 0 = ok, -1 = bad argument. */
int ntx_tls13_expand_label(const uint8_t secret[32], const char *label,
                           const uint8_t *ctx, size_t ctx_len,
                           uint8_t *out, size_t out_len);

/* Derive-Secret(secret, label, Transcript-Hash) = Expand-Label(secret, label, hash, 32). */
int ntx_tls13_derive_secret(const uint8_t secret[32], const char *label,
                            const uint8_t transcript_hash[32], uint8_t out[32]);

/* write_key (16) and write_iv (12) of a traffic secret (section 7.3). */
int ntx_tls13_traffic_keys(const uint8_t secret[32], uint8_t key[16], uint8_t iv[12]);

/* ecdhe + Hash(ClientHello..ServerHello) -> handshake_secret and the two
 * handshake traffic secrets ("c hs traffic" / "s hs traffic"). */
int ntx_tls13_hs_secrets(const uint8_t ecdhe[32], const uint8_t h_ch_sh[32],
                         uint8_t hs_secret[32], uint8_t c_hs[32], uint8_t s_hs[32]);

/* handshake_secret + Hash(ClientHello..server Finished) -> application traffic
 * secrets ("c ap traffic" / "s ap traffic"). */
int ntx_tls13_app_secrets(const uint8_t hs_secret[32], const uint8_t h_ch_sfin[32],
                          uint8_t c_ap[32], uint8_t s_ap[32]);

/* Finished.verify_data = HMAC(finished_key, transcript_hash), finished_key =
 * Expand-Label(base_secret, "finished", "", 32) (section 4.4.4). */
int ntx_tls13_finished_data(const uint8_t base_secret[32], const uint8_t transcript_hash[32],
                            uint8_t out[32]);

/* ---- record protection (RFC 8446 section 5) ----------------------------- */

typedef struct {
    ntx_aes128_gcm gcm;
    uint8_t iv[12];
    uint8_t secret[32]; /* kept for KeyUpdate */
    uint64_t seq;
    int active;
} ntx_tls13_dir;

/* Derive key/iv from a traffic secret and reset the sequence number to 0. */
int ntx_tls13_dir_init(ntx_tls13_dir *d, const uint8_t secret[32]);
/* KeyUpdate: secret' = Expand-Label(secret, "traffic upd", "", 32); seq = 0. */
int ntx_tls13_dir_update(ntx_tls13_dir *d);
void ntx_tls13_dir_wipe(ntx_tls13_dir *d);

/* Build one protected record: header(5) || AEAD(content || inner_type). Needs
 * cap >= n + 22. Refuses to seal under a sequence number that would wrap. */
int ntx_tls13_seal(ntx_tls13_dir *d, uint8_t inner_type, const uint8_t *content, size_t n,
                   uint8_t *rec_out, size_t cap, size_t *rec_len);

/* Open one record given its 5-byte header and body. On success writes the
 * content (padding stripped) to out and its type to *inner_type. cap must be
 * >= body_len. 0 = ok, -1 = bad record / authentication failure. The sequence
 * number only advances on success. */
int ntx_tls13_open(ntx_tls13_dir *d, const uint8_t hdr[5], const uint8_t *body, size_t body_len,
                   uint8_t *out, size_t cap, size_t *out_len, uint8_t *inner_type);

/* ---- handshake messages -------------------------------------------------- */

/* ClientHello handshake message (type 1 + u24 length + body) offering only
 * TLS_AES_128_GCM_SHA256 / x25519 / {ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256}.
 * sid is the 32-byte legacy_session_id (middlebox compatibility, echoed by the
 * server). Returns the message length, or 0 if cap is too small / bad input. */
size_t ntx_tls13_client_hello(uint8_t *out, size_t cap, const char *sni,
                              const uint8_t cr[32], const uint8_t sid[32],
                              const uint8_t x25519_pub[32],
                              const char *const alpn[], int nalpn);

struct ntx_tls13_sh {
    uint8_t server_random[32];
    uint8_t key_share_pub[32];
};

#define NTX_TLS13_SH_OK 0
#define NTX_TLS13_SH_BAD (-1)  /* malformed or unsupported parameters */
#define NTX_TLS13_SH_V12 1     /* no supported_versions: server speaks TLS 1.2 or older */
#define NTX_TLS13_SH_HRR 2     /* HelloRetryRequest (we only offer x25519 - fall back) */

/* ServerHello (type 2) validation per RFC 8446 section 4.1.3: version, echoed
 * session id, cipher 0x1301, null compression, supported_versions = 0x0304,
 * key_share x25519; any other extension is rejected. */
int ntx_tls13_parse_server_hello(const uint8_t *msg, size_t len, const uint8_t sid[32],
                                 struct ntx_tls13_sh *out);

/* EncryptedExtensions (type 8): negotiated ALPN (empty string if none). */
int ntx_tls13_parse_ee(const uint8_t *msg, size_t len, char alpn_out[16]);

/* Certificate (type 11): requires an empty certificate_request_context and a
 * well-formed list; returns the leaf (first) certificate DER inside msg. */
int ntx_tls13_parse_cert(const uint8_t *msg, size_t len, const uint8_t **leaf, size_t *leaf_len);

/* CertificateVerify (type 15). transcript_hash = Hash(ClientHello..Certificate).
 * Signed content: 64 x 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || hash.
 * 0 = ok, -1 = parse / unsupported scheme, -2 = bad signature. */
int ntx_tls13_certverify(const uint8_t *msg, size_t len, const uint8_t *leaf_der,
                         size_t leaf_len, const uint8_t transcript_hash[32]);

/* Server Finished (type 20, 4 + 32 bytes), transcript_hash = Hash(CH..CertificateVerify).
 * 0 = ok, -1 = parse or wrong verify_data. */
int ntx_tls13_finished_verify(const uint8_t *msg, size_t len, const uint8_t server_hs_secret[32],
                              const uint8_t transcript_hash[32]);

/* KeyUpdate (type 24): *request_update = 0/1. 0 = ok, -1 = malformed. */
int ntx_tls13_parse_key_update(const uint8_t *msg, size_t len, int *request_update);

/* ---- CNSA 2.0 TLS 1.3 profile (Task 8) -----------------------------------
 *
 * draft-becker-cnsa2-tls-profile-06 §4–8,§12 + RFC 10024 §4: the only cipher
 * suite is TLS_AES_256_GCM_SHA384 (0x1302); the client offers key establishment
 * group MLKEM1024 (0x0202) first and hybrid SecP384r1MLKEM1024 (0x11ED) second;
 * the only signature algorithm is ML-DSA-87 (0x0906); transcript, KDF and HMAC
 * hash is SHA-384 (RFC 9846 §7.1); early_data MUST NOT be offered or accepted;
 * TLS < 1.3 MUST NOT be negotiated. Everything else on the wire -> abort.
 * Pure (memory in, memory out); the driver / socket I/O stays in ntx_tls.c.
 * The implementations in ntx_tls13.c compile only when NTX_WITH_SHA384 is
 * defined, together with the gated SHA-384 sections of ntx_hmac.c /
 * ntx_hkdf.c; unity consumers must also include ntx_sha512.c and define the
 * macro before including those files.
 */

#include "../crypto/ntx_mlkem.h"

#define NTX_TLS13_SUITE_AES_256_GCM_SHA384 0x1302u
#define NTX_TLS13_GROUP_MLKEM1024 0x0202u          /* CNSA profile §7.2.1 */
#define NTX_TLS13_GROUP_SECP384R1_MLKEM1024 0x11EDu /* RFC 10024 §7.3 */
#define NTX_TLS13_SIGALG_MLDSA87 0x0906u            /* CNSA profile §8.1 */
#define NTX_TLS13_ALERT_ILLEGAL_PARAMETER 47        /* RFC 8446 §6 / RFC 10024 §4.2 */
#define NTX_TLS13_ALERT_INTERNAL_ERROR 80           /* RFC 8446 §6 */

#define NTX_TLS13_CNSA_SHARE_MLKEM1024 NTX_MLKEM1024_CT /* 1568 (0x0202 server share) */
#define NTX_TLS13_CNSA_SHARE_HYBRID (97u + NTX_MLKEM1024_CT) /* 1665 (0x11ED, RFC 10024 §4.2) */
#define NTX_TLS13_CNSA_MAX_SHARE NTX_TLS13_CNSA_SHARE_HYBRID
#define NTX_TLS13_CNSA_SS_MLKEM1024 NTX_MLKEM1024_SS /* 32 */
#define NTX_TLS13_CNSA_SS_HYBRID (48u + NTX_MLKEM1024_SS) /* 80 = ECDHE x48 || ML-KEM ss32 */

/* ClientHello offering exactly {0x1302} / groups [0x0202, 0x11ED] in that
 * order / sigalgs {0x0906} / supported_versions {0x0304} and NO early_data.
 * The key_share carries ek (1568 B) for 0x0202 and 0x04||X||Y (97 B) || ek
 * (1568 B) for 0x11ED. sid is the 32-byte legacy_session_id. Returns the
 * message length, or 0 if cap is too small / bad input. */
size_t ntx_tls13_cnsa_client_hello(uint8_t *out, size_t cap, const char *sni,
                                   const uint8_t cr[32], const uint8_t sid[32],
                                   const uint8_t mlkem_ek[NTX_MLKEM1024_EK],
                                   const uint8_t p384_pub[97],
                                   const char *const alpn[], int nalpn);

struct ntx_tls13_cnsa_sh {
    uint8_t server_random[32];
    uint16_t group;      /* NTX_TLS13_GROUP_* */
    size_t key_share_len; /* 1568 or 1665, validated against the group */
    uint8_t key_share[NTX_TLS13_CNSA_MAX_SHARE];
};

#define NTX_TLS13_CNSA_SH_OK 0
#define NTX_TLS13_CNSA_SH_ABORT (-1) /* malformed / unsupported suite / other ext: abort */
#define NTX_TLS13_CNSA_SH_V12 1      /* no supported_versions: TLS 1.2 or older -> abort */
#define NTX_TLS13_CNSA_SH_HRR 2      /* HelloRetryRequest: we offer both groups -> abort */
#define NTX_TLS13_CNSA_SH_ILLEGAL_PARAMETER 3 /* bad group / share length -> alert 47 */

/* ServerHello (type 2) validation for the CNSA profile: cipher MUST be 0x1302,
 * group MUST be 0x0202 or 0x11ED, share length MUST be exactly 1568 / 1665
 * (RFC 10024 §4.2: length mismatch -> illegal_parameter 47). Never copies more
 * than NTX_TLS13_CNSA_MAX_SHARE bytes regardless of the advertised length. */
int ntx_tls13_cnsa_parse_server_hello(const uint8_t *msg, size_t len, const uint8_t sid[32],
                                      struct ntx_tls13_cnsa_sh *out);

/* Compose the handshake shared secret from the client's private keys and the
 * validated server share: 0x0202 -> ss = ML-KEM ss (32 B); 0x11ED -> ss =
 * ECDHE x (48 B) || ML-KEM ss (32 B) = 80 B (RFC 10024 §4.3). An invalid
 * P-384 peer share (RFC 9846 §4.2.8.2 + non-zero x) returns -1 -> caller maps
 * it to illegal_parameter. 0 = ok, -1 = reject. */
int ntx_tls13_cnsa_server_key_exchange(uint16_t group, const uint8_t *server_share,
                                       size_t share_len, const uint8_t mlkem_dk[NTX_MLKEM1024_DK],
                                       const uint8_t p384_priv[48], uint8_t ss[NTX_TLS13_CNSA_SS_HYBRID],
                                       size_t *ss_len);

/* ---- key schedule, SHA-384 (RFC 9846 §7.1 with HashLen 48) --------------- */

int ntx_tls13_expand_label384(const uint8_t secret[48], const char *label, const uint8_t *ctx,
                              size_t ctx_len, uint8_t *out, size_t out_len);
int ntx_tls13_derive_secret384(const uint8_t secret[48], const char *label,
                               const uint8_t transcript_hash[48], uint8_t out[48]);
/* write_key (32, AES-256) and write_iv (12). */
int ntx_tls13_traffic_keys384(const uint8_t secret[48], uint8_t key[32], uint8_t iv[12]);

/* ss (32 B for 0x0202, 80 B for 0x11ED) + Hash(CH..SH) -> handshake_secret and
 * the two handshake traffic secrets. -1 on bad arguments. */
int ntx_tls13_hs_secrets384(const uint8_t *ss, size_t ss_len, const uint8_t h_ch_sh[48],
                            uint8_t hs_secret[48], uint8_t c_hs[48], uint8_t s_hs[48]);
int ntx_tls13_app_secrets384(const uint8_t hs_secret[48], const uint8_t h_ch_sfin[48],
                             uint8_t c_ap[48], uint8_t s_ap[48]);
/* Finished.verify_data = HMAC-SHA384(finished_key, transcript_hash), 48 B. */
int ntx_tls13_finished_data384(const uint8_t base_secret[48], const uint8_t transcript_hash[48],
                               uint8_t out[48]);

/* ---- record protection, AES-256-GCM (suite 0x1302) ----------------------- */

typedef struct {
    ntx_aes256_gcm gcm;
    uint8_t iv[12];
    uint8_t secret[48]; /* kept for KeyUpdate */
    uint64_t seq;
    int active;
} ntx_tls13_cnsa_dir;

int ntx_tls13_cnsa_dir_init(ntx_tls13_cnsa_dir *d, const uint8_t secret[48]);
int ntx_tls13_cnsa_dir_update(ntx_tls13_cnsa_dir *d);
void ntx_tls13_cnsa_dir_wipe(ntx_tls13_cnsa_dir *d);
int ntx_tls13_cnsa_seal(ntx_tls13_cnsa_dir *d, uint8_t inner_type, const uint8_t *content,
                        size_t n, uint8_t *rec_out, size_t cap, size_t *rec_len);
int ntx_tls13_cnsa_open(ntx_tls13_cnsa_dir *d, const uint8_t hdr[5], const uint8_t *body,
                        size_t body_len, uint8_t *out, size_t cap, size_t *out_len,
                        uint8_t *inner_type);

/* ---- certificate path: ML-DSA-87 + SHA-384 (RFC 9846 §4.4.3, RFC 9881) --- */

/* Leaf cert DER -> SHA-384(SPKI) pin (CNSA digest; SHA-256 pin stays for the
 * legacy path until Task 11). 0 = ok, -1 = parse fail. */
int ntx_tls13_cnsa_spki_sha384(const uint8_t *cert_der, size_t cert_len, uint8_t out[48]);

/* CertificateVerify (type 15) for the CNSA profile. transcript_hash =
 * SHA-384(ClientHello..Certificate). Signed content per RFC 9846 §4.4.3 /
 * CNSA profile: 64 x 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 ||
 * hash, verified as the ML-DSA-87 message. The SPKI algorithm MUST be
 * id-ml-dsa-87 (2.16.840.1.101.3.4.3.19, RFC 9881); anything else (and any
 * signature scheme other than 0x0906) aborts BEFORE any signature math.
 * 0 = ok, -1 = parse / unsupported scheme / bad OID, -2 = bad signature. */
int ntx_tls13_cnsa_certverify(const uint8_t *msg, size_t len, const uint8_t *leaf_der,
                              size_t leaf_len, const uint8_t transcript_hash[48]);

/* Server Finished (type 20, 4 + 48 bytes). 0 = ok, -1 = parse or wrong data. */
int ntx_tls13_cnsa_finished_verify(const uint8_t *msg, size_t len,
                                   const uint8_t server_hs_secret[48],
                                   const uint8_t transcript_hash[48]);

#endif
