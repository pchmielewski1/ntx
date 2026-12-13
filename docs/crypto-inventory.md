# ntx cryptographic inventory (advisory action 1)

Derived by grep of `src/` on 2026-12-03 (branch `feat/pqc-cnsa2`), **re-checked for completeness at
Task 13 (2026-12-09, HEAD `a5e9ccf`)**: every row below now carries a verdict and one of
REPLACED / DELETED / RESIDUAL-with-mitigation, the deleted-file ledger was verified absent from the
tree, and four orphan rows (this file's §1/§6/§10/§11, which still described the pre-Task-10/11
state) were corrected. Every row cites the file
that uses the algorithm. Authority: [`nsa-pqc-advisory-pp-26-4956.md`](nsa-pqc-advisory-pp-26-4956.md)
(NSA CSA advisory PP-26-4956, Dec 2026) and the normative values in
[`superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md`](superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md).
Target state: CNSA 2.0 PQC only — ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), SHA-384
(FIPS 180-4), AES-256-GCM (SP 800-38D), P-384 (SP 800-56A) — **no classical fallback**.

Legend — **Verdict**: ✅ CNSA 2.0 approved · ❌ not approved · ⚪ out of advisory scope · 🟡 carve-out.
**Action**: REPLACED (new PQC implementation, Task #) · DELETED (file removal, Task #) ·
RESIDUAL (cannot be remediated now; mitigation stated).

## 1. TLS 1.3 client — `src/net/ntx_tls13.c` (record layer `src/net/ntx_tls_rec.c`; driven by `src/proto/ntx_https.c` / `ntx_h2.c` / `ntx_doh.c` / `src/core/ntx_session_trk.c`. The former driver `src/net/ntx_tls.c` is DELETED — Task 11; see §2)

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| X25519 (`0x001d`) | key establishment | `ntx_tls13.c:287,306` (CH supported_groups + key_share), `src/crypto/ntx_x25519.c` | ❌ (EdDSA/X25519 not CNSA-approved) | REPLACED: groups `[0x0202 MLKEM1024, 0x11ED SecP384r1MLKEM1024]` in that order — Task 8 |
| `TLS_AES_128_GCM_SHA256` (`0x1301`) | AEAD suite / transcript hash | `ntx_tls13.c:269` (only suite offered), `ntx_tls.c:72` | ❌ (AES-128, SHA-256) | REPLACED: only `0x1302 TLS_AES_256_GCM_SHA384`, MUST be first — Task 8 |
| ECDSA secp256r1 (`0x0403`), RSA-PSS-RSAE-SHA-256 (`0x0804`) | signature (CertificateVerify) | `ntx_tls13.c:293` (sigalgs), `:461,467` (verify via `ntx_p256.c`, `ntx_rsa_pkcs1.c`) | ❌ (P-256 ECDSA, RSA) | REPLACED: only `ML-DSA-87` `0x0906` (FIPS 204 sizes: pk 2592 B, sk 4896 B, sig 4627 B) — Task 8 |
| HKDF/HMAC-SHA-256 key schedule | KDF | `ntx_tls13.c:28–133`, `src/crypto/ntx_hkdf.c`, `ntx_hmac.c` | ❌ (SHA-256) | REPLACED: HKDF/HMAC-SHA-384 — Task 8 |
| AES-128-GCM record layer | AEAD | `ntx_tls13_dir_seal/open` (`ntx_tls13.c:148,174`) over `src/crypto/ntx_aes.c` | ❌ (128-bit key) | REPLACED: AES-256-GCM (`ntx_aes256_gcm_*`, Task 6) wired in Task 8 |
| SHA-256 SPKI pin digest | certificate pinning | `ntx_tls.c:136` `ntx_tls_spki_sha256` | ❌ (SHA-256) | REPLACED: SHA-384 over SPKI DER — Task 8 (pins tooling Task 12) |

## 2. TLS 1.2 fallback — `src/net/ntx_tls.c` *(whole file deleted — Task 11; rows kept as the deletion ledger)*

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| `ECDHE_ECDSA_AES_128_GCM_SHA256` (`0xC02B`), `ECDHE_RSA_AES_128_GCM_SHA256` (`0xC02F`) | AEAD suites | `ntx_tls.c:53–54` | ❌ | DELETED — Task 11 (whole file; TLS < 1.3 MUST NOT be negotiated, CNSA profile §5) |
| X25519 + secp256r1 | key establishment | `ntx_tls.c:410` (Quad9 requires P-256 listed) | ❌ | DELETED — Task 11 |
| ECDSA-P-256, RSA PKCS#1 v1.5 SHA-256 | signature | `ntx_tls.c:621–637`, `ntx_rsa_pkcs1.c`, `ntx_p256.c` | ❌ | DELETED — Task 11 |
| TLS 1.2 PRF (SHA-256), 48-byte master | KDF | `ntx_tls.c:676` | ❌ | DELETED — Task 11 |
| AES-128-GCM | AEAD | `ntx_tls.c:688–689` | ❌ | DELETED — Task 11 |

## 3. DoH (DNS-over-HTTPS) — `src/proto/ntx_doh.c` + `src/proto/ntx_doh_pins.h`

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| TLS 1.2 `0xC02B/0xC02F` + TLS 1.3 `0x1301` retry (via `ntx_tls`) | all TLS roles | `ntx_doh.c:20,469` | ❌ | REPLACED: CNSA 1.3-only profile — Task 8; 1.2 path DELETED — Task 11 |
| SHA-256 SPKI pins, built-in pool: Quad9 (9.9.9.9 / 149.112.112.112), OpenDNS (208.67.222.222 / 208.67.220.220), Control D (76.76.2.0), LibreDNS (116.202.176.26), UncensoredDNS (91.239.100.100 / 89.233.43.71), OpenBLD (45.144.49.133), DNSPod/doh.pub (120.53.53.53 / 1.12.12.12) | trust anchor (no PKI chain) | `ntx_doh_pins.h:7,48,63,103,108–142` | ❌ (SHA-256 digest; providers issue RSA/ECDSA certs, not ML-DSA) | **RESIDUAL — UNPINNABLE (Task 12 controller arbitration):** all 11 pool entries (Q9/OD/CD/LD/UC/OB/DP) carry SHA-256 RSA/ECDSA digests; `doh_pins_widen()` (`src/proto/ntx_doh.c:466`) zero-pads them to the 48-byte SHA-384 compare width, so **no entry can ever match** — DoH stays fail-closed (it also cannot complete certverify: ML-DSA-87 leaves only), never plaintext DNS, never a silent SHA-256 path. No pin or trust anchor rotated or invented; rotation awaits providers serving ML-DSA-87 certs (`make pins-update` recorded, not chased). Live probe 2026-12-08: 11/11 entries fail at `tls_hs` (72–793 ms each, 2.15 s total, rc=-1, mitm=0) |

## 4. HTTPS trackers, webseed, generic HTTPS — `src/proto/ntx_https.c`, `ntx_https_pin.c`, `ntx_http.c`, `src/core/ntx_session_trk.c`, `ntx_session_webseed.c`

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| TLS 1.2/1.3 via `ntx_tls` | all TLS roles | `ntx_https.c:55,61` | ❌ | REPLACED — Task 8 / DELETED 1.2 — Task 11 |
| SHA-256 SPKI pins + TOFU store (32-byte pins) | trust anchor | `ntx_https_pin.c:53–66,100–134,200` | ❌ | REPLACED digest → SHA-384 (Task 12 `scripts/pins/pins.py`); TOFU kept, pins **RESIDUAL** until providers serve ML-DSA certs |
| `http://` announce + webseed (no crypto at all) | transport | `ntx_http.c:261`, `ntx_session_trk.c:137`, `ntx_session_webseed.c:24–25` | ❌ (plaintext) | DELETED: https-only enforced — Task 11 (`t_https_only.c`) |

## 5. Share trackers (`--share`, BEP 27) — `src/proto/ntx_share_trackers.c`

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| TLS via `ntx_https` | all TLS roles | generated table + `ntx_https` | ❌ | REPLACED — Task 8 |
| SHA-384 SPKI pins: tracker.pmman.tech, tracker.7471.top, tracker.zhuqiy.com, 1337.abcvg.info, tracker.yume-hatsuyuki.moe | trust anchor | `ntx_share_trackers.c` GENERATED block (`make pins-update`, re-pin 2026-12-09; `make pins-check` 5/5 OK) | ❌ (providers still serve classical leaves, not ML-DSA) | **RESIDUAL** on leaf algorithm; digest width is SHA-384. `--share` gated on ≥`NTX_SHARE_MIN_TRACKERS` qualified hosts. Handshake failure = tracker dropped, never http |

## 6. Peer channel — NSEC (landed Task 10; MSE/PE + RC4 + classic DH deleted)

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| 768-bit finite-field DH, g=2 (MSE prime) | key establishment | `src/crypto/ntx_dh.c:8` (prime), `:75–95`; `ntx_pe.c:204,362` | ❌ (deprecated DH group) | DELETED — Task 10; REPLACED by NSEC with **fixed group `0x11ED` (SecP384r1MLKEM1024) and fixed suite `0x1302`**: ECDHE P-384 ‖ ML-KEM-1024, ss = X(48) ‖ MLKEM-ss(32) per RFC 10024 §4.3 |
| RC4 (BEP 9 obfuscation) | stream cipher | `src/crypto/ntx_rc4.c`, `ntx_pe.c:135–167`, `ntx_pe.h:38` | ❌ | DELETED — Task 10; REPLACED by AES-256-GCM record layer (NSEC) |
| SHA-1 `S_KEY`/`SKEYPRO`/sync-hash | **KDF / handshake auth** (protection path — NOT the data-hash carve-out) | `src/proto/ntx_pe_vc.c:28–113` | ❌ | REPLACED: HKDF-SHA384 + HMAC-SHA384 confirm tags (NSEC, Task 10) |
| Plaintext peer fallback (`--compat-peers`) | no crypto | `src/core/ntx_config.h:16`, `ntx_session_pe.c:69–94`, `ntx_pe.c:51` | ❌ | DELETED — Task 10 (flag becomes an error) |
| NSEC (new): fixed group `0x11ED` + fixed suite `0x1302`; ML-KEM-1024 + P-384, ML-DSA-87 ephemeral (pk 2592 B, sk 4896 B, sig 4627 B), HKDF-SHA384, AES-256-GCM | KE / signature / KDF / AEAD | `src/proto/ntx_nsec.c` (Task 10) | ✅ | REPLACED (target state). **RESIDUAL note**: BitTorrent has no PKI — peers are unauthenticated-by-PKI; per-connection binding is via ephemeral ML-DSA-87 keys (same trust level as MSE, now quantum-safe). Listed in the mitigation table (audit doc, action 6) |

## 7. uTP — `src/net/ntx_utp.c`, `ntx_utp_hdr.c`, `ntx_utp_cc.c`, `ntx_utp_sm.c` *(all deleted — Task 11; ledger)*

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| none (16-bit conn ID from `ntx_rand_u32`) | transport | `ntx_utp.c:402,637` | ❌ (no crypto at all — plaintext UDP transport) | DELETED — Task 11 (incl. `USE_UTP` in `ntx_ext.c`, `test/fuzz/fuzz_utp.c`) |

## 8. Tunnel proxy (`--tunnel`) — `src/net/ntx_tunnel.c`

Controller ruling (Task 7 review): the tunnel is **hardened, not deleted** — **Task 11b**
replaced its entire crypto stack (NTX1 → NTX2); the file stays (opt-in feature,
`cfg->tunnel_host`, `ntx_netx.c:415`). Wire: `NTX2|ek|nonce_c` → `ct|nonce_s`;
`prk = HKDF-Extract-SHA384(nonce_c‖nonce_s, ss)`; `okm = HKDF-Expand-SHA384(prk,
"ntx tunnel v2", 88)`; frames `len|ct|tag[16]` AES-256-GCM, per-direction seq,
nonce = iv XOR seq_be64, AAD = len‖seq_be64. **NTX1 and every SHA-1 / AES-128-CTR
path are refused fail-closed — zero backward compatibility.** The tunnel remains
**unauthenticated as peer identity** (server not identified — same trust as NTX1) but
has forward secrecy from the ephemeral per-connection ML-KEM-1024 keypair.
Tests: `test/t_tunnel.c` (pinned key-schedule/frame vectors, NTX1 fail-closed,
tag bitflip, replay, seq jump, coalesced-handshake guard).

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| AES-128-CTR | confidentiality (unauthenticated) | was `ntx_tunnel.c` NTX1 stack | ❌ (AES-128, CTR without AEAD) | DELETED (usage) — Task 11b; replaced by AES-256-GCM AEAD record layer (Task 6 `ntx_aes256_gcm_*`) |
| HMAC-SHA1 frame MAC | integrity | was `ntx_tunnel.c` NTX1 stack | ❌ | DELETED (usage) — Task 11b; subsumed by AES-256-GCM tag |
| SHA-1 over exchanged 16-byte nonces | KDF, unauthenticated "NTX1" handshake | was `ntx_tunnel.c` NTX1 stack | ❌ (no key exchange / no authentication) | DELETED (usage) — Task 11b; KDF → HKDF-SHA384, handshake gained ML-KEM-1024 ephemeral forward secrecy |
| ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM | KE / KDF / AEAD | `ntx_tunnel.c` (NTX2) | ✅ | LANDED — Task 11b |

## 9. DHT (BEP 5) — `src/proto/ntx_dht*.c`

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| SHA-1 over IP‖port‖secret (announce tokens) | anti-spoof MAC | `ntx_dht_token.c:11–34` | ⚪ (DHT is outside the advisory's protocol set: TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity) | **RESIDUAL** with mitigation: token is a rate-limit hint, not a protection mechanism for confidential data; no plaintext *data channel* survives (peers only enter via NSEC). UDP, unauthenticated by BEP 5 design |
| 160-bit node IDs, XOR distance | routing | `ntx_dht.c:73,128`, `ntx_dht_xor.h` | ⚪ | RESIDUAL (protocol format, not a protection path) |

## 10. PEX (BEP 11) — `src/proto/ntx_pex.c`, `src/core/ntx_pex_tx.c`

No algorithms of its own (pure bencode parse, `ntx_pex.h:10–19`). ⚪ Transport protection is
inherited from the peer channel: **NSEC** (landed Task 10 — MSE/RC4 deleted, so no PEX byte
travels unsealed).

## 11. Piece hashing, infohash, resume, BEP 52 — disk & data path

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| SHA-1 piece hashes | data-hash (integrity of torrent data) | `src/core/ntx_store.c:233`, `ntx_torrent.c:98,103` | 🟡 carve-out | KEPT — see carve-out rationale below |
| SHA-1 infohash (v1) | data-hash (torrent identity from torrent file) | `ntx_torrent.c:174,657`, `ntx_session.c:286` | 🟡 carve-out | KEPT |
| SHA-256 leaves/merkle root (v2 / BEP 52) | data-hash | `ntx_torrent.c:653`, `ntx_merkle.c:33–211`, `ntx_session_peer.c:461–479`, `ntx_share_meta.c:94–157`, `test/t_bep52_*.c` | 🟡 carve-out | KEPT |
| AES-128-GCM | AEAD | was `src/crypto/ntx_aes.c` | ❌ | DELETED — Task 12 dead-primitive audit (`f6aba82`): zero consumers under `src/` proved by grep, primitive and its KAT cases removed together. Task 13 re-check: `rg aes128 src/` → zero hits |

### SHA-1 / SHA-256 data-hash carve-out (rationale)

SHA-1 and SHA-256 survive **only** as BitTorrent *data* hashes: piece hashes, BEP 52 merkle
leaves, and infohash bytes. These values are dictated by third-party `.torrent` files and the
BT protocol wire format — they are content identifiers / integrity checks over torrent data,
not a protection mechanism ntx chooses for confidentiality, authentication, or freshness.
Changing them would break compatibility with every torrent in existence without raising
security (an attacker who can forge a piece SHA-1 already controls the torrent source).
Hard invariant (plan Review Focus): **SHA-1/SHA-256 must not appear in any handshake, KDF,
signature, or AEAD path.** Enforced by the Task 11 grep gate and Task 13 inventory re-check.
After Task 10 (MSE SHA-1 gone) and Task 11b (tunnel SHA-1 KDF/MAC gone), the **only** surviving
SHA-1 consumers are the torrent *data-hash* files, listed exactly as the Task 13 `rg -l 'sha1' src/`
sweep returned them: `src/core/ntx_store.c`, `src/core/ntx_torrent.{c,h}`,
`src/core/ntx_torrent_meta.c`, `src/core/ntx_share.c`, `src/core/ntx_share_meta.{c,h}`,
`src/core/ntx_share_out.{c,h}`, `src/core/ntx_session.c`, `src/core/ntx_session_bt_hs.c`,
`src/core/ntx_session_meta.c` (data path), over the primitive itself `src/crypto/ntx_sha1.{c,h}`,
plus `src/proto/ntx_dht_token.c` (⚪ above, outside advisory scope). SHA-256 likewise survives only
in `ntx_merkle.c` / the BEP 52 paths and the SHA-256 pin-compat-free data paths. Every call site
was read at Task 13: each is an infohash (`ntx_session.c:301`, `ntx_torrent.c:174,657`,
`ntx_torrent_meta.c:48`, `ntx_share.c:543,775`), a piece hash (`ntx_store.c:233`,
`ntx_torrent.c:98,103`, `ntx_share_meta.c:74–156`, `ntx_share_out.c:140`) or the DHT token
(`ntx_dht_token.c:30`) — none in a handshake, KDF, signature or AEAD path.
The Task 11 grep gate must match this list exactly; any other SHA-1 hit (including a lingering
`ntx_tunnel.c` SHA-1) is a gate failure.

## 12. Release signing

| Algorithm | Role | Where | Verdict | Action |
|---|---|---|---|---|
| ML-DSA-87 (FIPS 204, deterministic `rnd=NULL`; pk 2592 / sk 4896 / sig 4627) | code signing | `tools/ntx_sign.c`, Makefile `ntx-sign`/`sign`/`verify-sig`, `test/sign_roundtrip.sh` (via `make test-cli`) | ✅ | REPLACED/NEW — Task 12 (before it, **nothing**: no `sign` target, no `tools/ntx_sign.c`, unsigned distribution). Task 13: `make test-cli` → `sign_genkey` / `sign_verify_roundtrip` / `sign_tamper_detection` PASS |

## 13. Entropy — `src/crypto/ntx_rng.c`

`/dev/urandom` (`ntx_rng.c:47`) — OS entropy source, not a cryptographic algorithm. ✅ Kept.

## Deleted-with-the-plan legacy primitives (file ledger)

| File | Provides | Action |
|---|---|---|
| `src/crypto/ntx_rc4.c/.h` | RC4 (MSE/BEP9) | DELETED — Task 10 |
| `src/crypto/ntx_dh.c/.h` | 768-bit FFDH | DELETED — Task 10 |
| `src/proto/ntx_pe.c/.h`, `ntx_pe_vc.c` | MSE/PE handshake | DELETED — Task 10 |
| `src/net/ntx_tls.c/.h` (1.2 path) | TLS 1.2 | DELETED — Task 11 (shared record helpers move to `ntx_tls_rec.c`) |
| `src/crypto/ntx_rsa_pkcs1.c/.h` | RSA PKCS#1/PSS verify | DELETED — Task 11 |
| `src/crypto/ntx_p256.c/.h` | P-256 ECDSA verify | DELETED — Task 11 |
| `src/crypto/ntx_x25519.c`, `ntx_x25519_fe.c` + headers | X25519 | DELETED — Task 11 (after grep proves zero non-TLS consumers) |
| `src/net/ntx_utp*.c` | uTP transport | DELETED — Task 11 |
| `src/net/ntx_tunnel.c` (crypto stack only; file kept) | HMAC-SHA1 MAC, SHA-1 KDF, AES-128-CTR | DELETED (usage) — Task 11b rewrite to ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM (NTX2) LANDED |

## New CNSA 2.0 primitives (Track A, Tasks 1–6)

`src/crypto/ntx_sha512.c` (SHA-384/512), `ntx_sha3.c` (SHA3/SHAKE), `ntx_mlkem.c`
(ML-KEM-1024), `ntx_mldsa.c` (ML-DSA-87), `ntx_p384.c` (P-384 ECDH), `ntx_aes.c`
(+AES-256-GCM) — all KAT-tested (`test/t_sha512_kat.c`, `t_sha3_kat.c`, `t_mlkem_kat.c`,
`t_mldsa_kat.c`, `t_p384_kat.c`, `t_aes256_gcm_kat.c`).
