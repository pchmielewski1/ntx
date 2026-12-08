# PQC audit — NSA CSA advisory PP-26-4956

Track closure document for the ntx PQC/CNSA-2.0 transition
(plan: [`superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md`](superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md)
— Status ledger + Tasks 3–6 / 8–13 / **11b** refined 2026-12-03 without reopening DONE Tasks 1–2–7;
advisory text: [`nsa-pqc-advisory-pp-26-4956.md`](nsa-pqc-advisory-pp-26-4956.md)).

One section per advisory **Immediate Action 1–6**. Evidence lines are filled as the
implementing tasks land; **Task 12** (docs close-out) and **Task 13** (final gate, main agent)
close this document. Status vocabulary: `DONE (Task n)` · `PENDING (Task n)`.

Scope note: ntx is a single internet-facing client binary with in-tree crypto and no servers,
no PKI operation, and no firmware. Advisory actions are mapped to that reality; where ntx is
a pure *client* of third-party infrastructure (DoH pool, trackers), the provider side is
recorded as RESIDUAL with a mitigation, per advisory action 6.

---

## Action 1 — Inventory where cryptography is currently used

> "Prioritize completing identification [of] algorithms used [that] need replaced or hardened."

| Claim | Evidence | Status |
|---|---|---|
| Complete component × algorithm × role inventory, every row grep-derived from `src/` | [`crypto-inventory.md`](crypto-inventory.md) | DONE (Task 7) |
| Algorithms not approved in CNSA 2.0 flagged (X25519, P-256 ECDSA, RSA, 768-bit FFDH, RC4, SHA-1/SHA-256 in protection paths, AES-128) | inventory §1–§13 verdict column | DONE (Task 7) |
| Long-protection / internet-facing flags: all TLS + peer paths are internet-facing; SHA-1/SHA-256 data-hash carve-out documented with rationale and enforcement hook | inventory §11 carve-out | DONE (Task 7) |
| Inventory kept current through deletion/replacement (no orphan rows) | Task 13 "Inventory completeness re-check" | PENDING (Task 13) |

## Action 2 — Move TLS services to TLS 1.3 with approved crypto profiles

> Includes PQC settings, RFC 10024 hybrid key exchange, removal of weak curves/DH groups,
> and documenting the change. ntx is a TLS *client*; the profile is draft-becker-cnsa2-tls-profile-06.

| Claim | Evidence | Status |
|---|---|---|
| Only `TLS_AES_256_GCM_SHA384` (`0x1302`), first and only suite | `test/t_tls13_cnsa.c` golden CH bytes | DONE (Task 8) |
| Key establishment: client offers `MLKEM1024` `0x0202` first, `SecP384r1MLKEM1024` `0x11ED` second (RFC 10024 §7.3); anything else on the wire → abort | `t_tls13_cnsa.c` (group order, share lengths 1568/1665), `t_tls13_cnsa_neg.c` (`0x001d`/`0x11EB`/`0x11EC` → `illegal_parameter`) | DONE (Task 8) |
| Signature algorithms: only `ML-DSA-87` `0x0906`; non-ML-DSA SPKI / bad OID aborts before signature math | `t_tls13_cnsa_neg.c` (`0x0403` reject, OID gate) | DONE (Task 8) |
| TLS < 1.3 never negotiated; `early_data` never offered/accepted | `t_tls13_cnsa.c` (no early_data, supported_versions `[0x0304]`), `t_tls13_pqc_handshake.c` (`MODE_TLS12` SH-without-supported_versions -> client abort; server CH enforcement rejects `early_data`/`0x0303` offers with alert 47) | DONE (Task 9) |
| Weak classical options removed from the tree (TLS 1.2 file, RSA, P-256, X25519, RC4, uTP deleted, not disabled) | Task 11 grep gate over `src/` (`rc4|tls12|0x1301|x25519|p256|rsa|utp` → only documented carve-outs), commit size delta | PENDING (Task 11) |
| Full handshake validated against an in-process CNSA server | `test/t_tls13_pqc_handshake.c` (socketpair loopback vs `test/support/pqc_tls_server.c`: full handshake both groups 0x0202/0x11ED, AES-256-GCM app roundtrip both directions + seq continuity, negative modes TLS12/BAD_FINISHED/BAD_CV/WRONG_GROUP(0x11EB->alert 47)/MLEK_BAD (FIPS 203 implicit rejection, clean death), server profile §5 alert 47; ML-DSA-87 identity fixtures `test/fixtures/pqc/tls/`) | DONE (Task 9) |
| Servers that cannot do TLS 1.3 recorded in mitigation plan | DoH pool + tracker pins rows, inventory §3/§4/§5 | DONE (Task 7) — provider side tracked under Action 6 |

## Action 3 — Stand up PQC certificate authorities and roots trust

> ntx operates no CA; as a client it consumes third-party certs via SPKI pins (no PKI chain).
> The provider side (CAs serving ML-DSA roots) is outside ntx's control → tracked as RESIDUAL.

| Claim | Evidence | Status |
|---|---|---|
| Client validates ML-DSA-87 leaves: SPKI alg OID must be `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19, RFC 9881); cert + CertificateVerify via `mldsa87_verify` | `t_tls13_cnsa_neg.c` OID gate, `t_tls13_pqc_handshake.c` (fixture ML-DSA cert validated end-to-end vs the in-process CNSA server) | DONE (Task 9) |
| Trust anchors = SHA-384 SPKI pins (replaces SHA-256 digest) | `ntx_tls13_cnsa_spki_sha384` + `t_tls13_cnsa.c` pin == SHA-384(SPKI); `scripts/pins/pins.py` SHA-384 migration, `make pins-check` | PENDING (Task 12) |
| Provider roots not yet PQC: DoH pool (OpenDNS, LibreDNS, UncensoredDNS, DNSPod) and share-tracker pins serve RSA/ECDSA certs → pins are RESIDUAL and cannot be updated until providers serve ML-DSA certs; DoH **fails closed** (never plaintext DNS) | inventory §3/§5 RESIDUAL rows; `test/t_https_only.c` (no fallback path exists) | DONE (Task 7, design) / PENDING (Task 11, enforcement test) |

## Action 4 — Replace or reconfigure certificates, PKI, and code signing

> ntx-relevant slice: **code signing** of the distributed binary + removing old trust anchors.

| Claim | Evidence | Status |
|---|---|---|
| Release binaries signed with ML-DSA-87 (FIPS 204, deterministic) | `tools/ntx_sign.c`, Makefile `ntx-sign`/`sign`/`verify-sig` targets | PENDING (Task 12) |
| Sign/verify roundtrip + tamper detection tested | `ntx-sign genkey → sign → verify` exit 0; tampered binary → nonzero (folded into `make test-cli`) | PENDING (Task 12) |
| Old trust anchors removed from configuration (SHA-256 pin digests retired; TOFU store versioned) | `scripts/pins/pins.py` update, `src/proto/ntx_https_pin.c` store format | PENDING (Task 12) |
| Owner tracking of the signing process | `docs/releasing.md` updated with key custody + `sign`/`verify-sig` procedure | PENDING (Task 12) |
| Credentials that cannot be updated in mitigation plan (third-party tracker/DoH certs) | inventory §3/§5 RESIDUAL rows | DONE (Task 7) |

## Action 5 — Update and upgrade software and firmware to enable PQC

> ntx *is* the software; the upgrade is the transition itself. Advisory rule applied:
> "configure product exclusively to use approved cryptography profile — do not leave
> non-PQC defaults in place."

| Claim | Evidence | Status |
|---|---|---|
| PQC primitives implemented in-tree with standard KATs (FIPS 180-4, FIPS 202, ACVP FIPS 203/204, SP 800-56A/RFC 9846, SP 800-38D) | `test/t_sha512_kat.c`, `t_sha3_kat.c`, `t_mlkem_kat.c`, `t_mldsa_kat.c`, `t_p384_kat.c`, `t_aes256_gcm_kat.c`; ACVP/static fixtures with pinned provenance under `test/fixtures/pqc/` | DONE (Tasks 1–6, Track A — commits `fcab585`, `4b9bff5`, `c2bccaa`, `408a762`, `e1101aa`, `f0167e7`) |
| No non-PQC defaults remain: legacy flags error out (`--compat-peers`), http:// trackers rejected, USE_UTP gone | `test/cli_errors.sh` update, `test/t_https_only.c`, Task 11 grep gate | PENDING (Task 11) |
| Whole suite green after upgrade (test-before-production analog) | `make test`, `make test-net`, `make test-cli`, `make size` (< 1 MiB gate) recorded at Task 13 | PENDING (Task 13) |
| Legacy crypto removed from every path, including the opt-in `--tunnel` NTX1 tunnel (controller ruling, Task 7 review): AES-128-CTR/HMAC-SHA1/SHA-1-KDF deleted, stack hardened to ML-KEM-1024 ephemeral FS + HKDF-SHA384 + AES-256-GCM | `src/net/ntx_tunnel.c` NTX2 rewrite + `test/t_tunnel.c` (62 checks: pinned HKDF-SHA384 key-schedule/frame vectors, NTX1 fail-closed, tag bitflip, replay, seq jump, coalesced-handshake guard) | DONE (Task 11b) |
| Products that cannot be upgraded recorded + escalated | no ntx-side product remains after Task 11b; third-party provider cert side (DoH pool, trackers) recorded RESIDUAL under Actions 3/6 | inventory §3/§5 | DONE (Task 7) |
| Share-tracker HTTPS e2e (`make test-share`) cannot pass a CNSA-only client: `test/interop/share/tracker_https.py` serves an EC-P-256 cert via python ssl, which the ML-DSA-87-only client (suite 0x1302) can never accept — the target fails by design, not a regression | Expected-FAIL marker in `test/interop/share/share_e2e.sh` + Makefile `test-share` comment (Task 11 fix round 1); path forward: C-based CNSA share tracker (the `test/support/pqc_http_trk.h` pattern as a standalone helper — test-only, never under `src/`) | PENDING (follow-up) |

## Action 6 — Triage non-upgradable systems and add live detection for residual weak crypto

> Mitigation plans + live detection for what cannot yet be remediated.

Residual inventory (from [`crypto-inventory.md`](crypto-inventory.md)) with mitigation:

| Residual | Algorithm / exposure | Mitigation | Evidence | Status |
|---|---|---|---|---|
| NSEC peer channel — no PKI (BitTorrent has none) | peers unauthenticated-by-PKI; ephemeral ML-DSA-87 binds each connection cryptographically | Same trust level as old MSE, now quantum-safe; no classical handshake survives; legacy MSE bytes are closed, never served in plaintext | `test/t_nsec_kat.c` (fixed-seed byte-exact A/B/C + record pins, key schedule cross-checked against CPython hashlib/hmac), `test/t_nsec_neg.c` (garbage magic / ver / group / suite / truncated A / bad sig / bad confirm / ct-bitflip==wrong-key close / record replay+jump+bitflip / length violations → close). Session interconnect landed (Task 10 continuation): `PH_NSEC` phase drives `ntx_nsec_step` from `ntx_session_peer.c` connect/accept/rw paths; every peer byte enters via `sp_nsec_pump` (fixed len/ct/tag framing, length check before copy, `ntx_nsec_open`) and leaves via `ntx_nsec_seal` in `ntx_session_peer_send_raw` — no plaintext or legacy peer path survives; non-NSEC first bytes close cleanly. MSE/PE + RC4 + classic DH deleted (`ntx_pe.{c,h}`, `ntx_pe_vc.c`, `ntx_dh.*`, `ntx_rc4.*`, their tests + fixtures); `--compat-peers` is a hard error (diagnostic + exit 2); end-to-end proof: `test/net_loopback.sh` (NSEC-only seed↔leech download through a local UDP tracker, byte-exact `cmp`, `nsec` activity asserted in the leech log) + its negative case (plaintext `19+BitTorrent protocol` handshake refused, `nsec reject` in the seed log); coalesced post-handshake bytes (Msg C + sealed BT handshake in one recv) routed through the record layer, `t_nsec_neg.c` session case. Memory (re-measured Task 10 fix round 1, `NTX_NSEC_SIZE_PROBE` pins): steady state 192 B/slot (24 KiB over 128 slots); handshake scratch is ONE heap block per active handshake = `sizeof(ntx_nsec_hs)` 11656 + OUT_CAP 8948 + IN_CAP 13044 = **33648 B**, wiped + freed at ESTAB and every abort; peak bound: at most one scratch per peer slot in `PH_NSEC` → ≤ 128 × 33648 B ≈ 4.1 MiB transient. | DONE (Task 10) |
| Live detection of residual weak crypto on the peer port | legacy MSE/PE or garbage attempts | Every close on magic/ver/group/suite/length/auth mismatch increments `ntx_nsec_reject_count()` and sets a distinct reason for `nsec reject <reason> from <addr>` (session logs one diag line per event); detection results drive remediation | `t_nsec_neg.c` asserts a distinct reason string per negative case (15 classes: magic/version/group/suite/eof/ek/pub_i/pub_r/sig_r/confirm_r/sig_i/confirm_i/infohash/record_len/record_auth) and that the counter advances; tampered ct closes identically to a wrong key. Wire-in landed (Task 10): `ntx_session_peer_step` and `sp_nsec_pump` log `ntx: nsec reject <reason> from <addr>` (verbose) on every handshake and record-layer close; `test/net_loopback.sh` asserts the line appears in the seed log for a legacy plaintext handshake | DONE (Task 10) |
| DHT (BEP 5) — unauthenticated UDP, SHA-1 announce tokens | outside advisory protocol set; token is an anti-spoof hint, not a data protection; no plaintext data channel survives (peers only enter via NSEC) | Documented exposure; token never guards payload confidentiality | inventory §9 | DONE (Task 7, accepted) |
| PEX (BEP 11) | inherits peer-channel protection | PEX travels inside the NSEC record layer (all peer bytes are sealed/opened per-connection; Task 10 landed) | inventory §10; `t_pex_flood.c` / `t_pex_outbound.c` green over the NSEC session paths | DONE (Task 10, inherited) |
| DoH pin pool + share-tracker pins | providers serve RSA/ECDSA certs; pins cannot move to ML-DSA until they do | Fail-closed: unpinned/failed TLS = hard resolve error, never plaintext DNS/http; digest upgraded to SHA-384; pool rotated via `make pins-update` | `t_https_only.c`, `make pins-check` | DONE (Task 7, design) / PENDING (Tasks 11, 12) |
| `--tunnel` proxy tunnel (was NTX1) | was AES-128-CTR (unauthenticated) + HMAC-SHA1 + SHA-1 KDF, unauthenticated handshake | **Hardened (Task 11b, controller ruling: hardened, not deleted).** NTX2 = ML-KEM-1024 ephemeral forward secrecy + HKDF-SHA384 + AES-256-GCM; NTX1 magic and every legacy path refused fail-closed (zero backward compatibility). **Residual: the tunnel stays unauthenticated as peer identity** — the server is not identified (same trust as NTX1); it gains forward secrecy from the per-connection ephemeral ML-KEM keypair, and every frame is AEAD-authenticated against its sequence number | inventory §8; `test/t_tunnel.c` (pinned vectors + fail-closed matrix incl. coalesced-bytes guard); Task 11 grep gate shows zero SHA-1 in `ntx_tunnel.c` | DONE (Task 11b) |
| Fuzz coverage of the new attack surface | NSEC record_open + A/B parse, and the load-bearing DER/SPKI walk (`find_spki` / `ntx_tls_spki_from_cert` + the `id-ml-dsa-87` gate) whose old `fuzz_x509.c` died with the TLS 1.2 stack in Task 11 | `test/fuzz/fuzz_nsec.c` (responder AWAIT_A, initiator AWAIT_B, ESTAB `ntx_nsec_open`/`seal` — all randomness pinned via `ntx_nsec_test_seeds`/`test_establish`, corpus seeded from the Task 10 NTXSEC headers + ML-DSA pk fixture) and `test/fuzz/fuzz_x509.c` (SPKI walk + `mldsa87_spki_pk` gate + `mldsa87_verify`, corpus seeded with `spki.der`, a valid ML-DSA-87 leaf, `test_leaf.der`, `google_rsa_leaf.der`), both registered in `test/fuzz/run_fuzz.sh`. Capped smoke run 2026-12-08 (clang 21, `-fsanitize=fuzzer,address,undefined`, 60 s/target): nsec **no crash**, 2 exec/s / 64 runs (per-iteration ML-DSA/ML-KEM keygen dominates); x509 **no crash**, 171 769 exec/s / 10 134 402 runs; the four pre-existing targets re-ran clean in the same pass (bencode 44 091 exec/s / 2 601 402, tracker 46 615 / 2 750 335, dht 36 392 / 2 147 152, http 47 262 / 2 788 460). `fuzz_tracker`/`fuzz_http` also repaired for the Task 11 macro gate via fail-closed link-only `ntx_tls_*` stubs | fuzz run output (`test/.scratch/fuzz_*.log`) | DONE (Task 12) |

---

## Closure checklist (Task 12 / Task 13)

- [ ] All PENDING rows above resolved to DONE or accepted-residual with controller ruling (Task 12)
- [x] Task 11b tunnel hardening landed: ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; zero SHA-1 outside torrent data-hash files + `ntx_dht_token.c` (Task 11 grep gate re-run at Task 11b: zero `ntx_tunnel.c` hits in both sweeps)
- [ ] `make test`, `make test-net`, `make test-cli`, `make size`, `make pins-check`, fuzz — outputs recorded here (Task 13)
- [ ] Every inventory row maps to REPLACED / DELETED / RESIDUAL-with-mitigation (Task 13)
- [ ] `gitnexus detect_changes --scope all` clean; `gitnexus check` clean (Task 13)
