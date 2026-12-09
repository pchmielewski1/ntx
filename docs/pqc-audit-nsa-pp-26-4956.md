# PQC audit — NSA CSA advisory PP-26-4956

Track closure document for the ntx PQC/CNSA-2.0 transition
(plan: [`superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md`](superpowers/plans/2026-12-03-ntx-pqc-cnsa2.md)
— Status ledger + Tasks 3–6 / 8–13 / **11b** refined 2026-12-03 without reopening DONE Tasks 1–2–7;
advisory text: [`nsa-pqc-advisory-pp-26-4956.md`](nsa-pqc-advisory-pp-26-4956.md)).

One section per advisory **Immediate Action 1–6**. Evidence lines are filled as the
implementing tasks land; **Task 12** (docs close-out) and **Task 13** (final gate, main agent)
close this document. Status vocabulary: `DONE (Task n)` · `PENDING (Task n)`.

Closed by Task 13 on 2026-12-09 at HEAD `a5e9ccf`: zero `PENDING` rows remain, all gates ran with
their outputs and exit codes recorded below, and the two deliberate residuals are the red
`make pins-check` (maintainer re-pin) and the `UNPINNABLE` DoH pool. One checkbox stays open —
the GitNexus graph gate, `BLOCKED-ON-OPERATOR` (stale index, no `analyze` over MCP).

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
| Inventory kept current through deletion/replacement (no orphan rows) | Task 13 "Inventory completeness re-check" at `a5e9ccf`: every file in the inventory *Deleted-with-the-plan legacy primitives* ledger confirmed absent from the tree (`ntx_rc4.*`, `ntx_dh.*`, `ntx_pe.{c,h}`, `ntx_pe_vc.c`, `ntx_tls.{c,h}`, `ntx_rsa_pkcs1.*`, `ntx_p256.*`, `ntx_x25519*`, `ntx_utp*`, `ntx_holepunch.*` → zero present), zero `aes128` symbols left under `src/`, every surviving CNSA file present; four orphan rows corrected in [`crypto-inventory.md`](crypto-inventory.md) (§1 header cited the deleted `ntx_tls.c` as the driver, §6/§10 still said "today → after Task 10", §11 still said "pending Task 12 deletion audit"), carve-out file list made exact | DONE (Task 13) |

## Action 2 — Move TLS services to TLS 1.3 with approved crypto profiles

> Includes PQC settings, RFC 10024 hybrid key exchange, removal of weak curves/DH groups,
> and documenting the change. ntx is a TLS *client*; the profile is draft-becker-cnsa2-tls-profile-06.

| Claim | Evidence | Status |
|---|---|---|
| Only `TLS_AES_256_GCM_SHA384` (`0x1302`), first and only suite | `test/t_tls13_cnsa.c` golden CH bytes | DONE (Task 8) |
| Key establishment: client offers `MLKEM1024` `0x0202` first, `SecP384r1MLKEM1024` `0x11ED` second (RFC 10024 §7.3); anything else on the wire → abort | `t_tls13_cnsa.c` (group order, share lengths 1568/1665), `t_tls13_cnsa_neg.c` (`0x001d`/`0x11EB`/`0x11EC` → `illegal_parameter`) | DONE (Task 8) |
| Signature algorithms: only `ML-DSA-87` `0x0906`; non-ML-DSA SPKI / bad OID aborts before signature math | `t_tls13_cnsa_neg.c` (`0x0403` reject, OID gate) | DONE (Task 8) |
| TLS < 1.3 never negotiated; `early_data` never offered/accepted | `t_tls13_cnsa.c` (no early_data, supported_versions `[0x0304]`), `t_tls13_pqc_handshake.c` (`MODE_TLS12` SH-without-supported_versions -> client abort; server CH enforcement rejects `early_data`/`0x0303` offers with alert 47) | DONE (Task 9) |
| Weak classical options removed from the tree (TLS 1.2 file, RSA, P-256, X25519, RC4, uTP deleted, not disabled) | Task 11 grep gate over `src/` (`rc4|tls12|0x1301|x25519|p256|rsa|utp` → only documented carve-outs), commit size delta. Verbatim 33-line output is recorded in the Task 11 commit body (`509a57b`); Task 13 re-ran the identical command at `a5e9ccf` — 34 lines (one added by Task 12's UNPINNABLE comment, `src/proto/ntx_doh.c:459`), every hit is prose/comment (`"output"`, `"vice versa"`, the DoH pin labels naming the providers' RSA/ECDSA leaves), zero code. Size delta `511088 → 452128 B` (`4a5dddc → 815bc2d`). `rg -l 'sha1' src/` returns only the §11 data-hash carve-out files + `ntx_dht_token.c`: every call site is an infohash, a piece hash, share metadata, or the DHT token — none in a handshake, KDF, signature or AEAD path | DONE (Task 11; re-run and carve-out audit at Task 13) |
| Full handshake validated against an in-process CNSA server | `test/t_tls13_pqc_handshake.c` (socketpair loopback vs `test/support/pqc_tls_server.c`: full handshake both groups 0x0202/0x11ED, AES-256-GCM app roundtrip both directions + seq continuity, negative modes TLS12/BAD_FINISHED/BAD_CV/WRONG_GROUP(0x11EB->alert 47)/MLEK_BAD (FIPS 203 implicit rejection, clean death), server profile §5 alert 47; ML-DSA-87 identity fixtures `test/fixtures/pqc/tls/`) | DONE (Task 9) |
| Servers that cannot do TLS 1.3 recorded in mitigation plan | DoH pool + tracker pins rows, inventory §3/§4/§5 | DONE (Task 7) — provider side tracked under Action 6 |

## Action 3 — Stand up PQC certificate authorities and roots trust

> ntx operates no CA; as a client it consumes third-party certs via SPKI pins (no PKI chain).
> The provider side (CAs serving ML-DSA roots) is outside ntx's control → tracked as RESIDUAL.

| Claim | Evidence | Status |
|---|---|---|
| Client validates ML-DSA-87 leaves: SPKI alg OID must be `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19, RFC 9881); cert + CertificateVerify via `mldsa87_verify` | `t_tls13_cnsa_neg.c` OID gate, `t_tls13_pqc_handshake.c` (fixture ML-DSA cert validated end-to-end vs the in-process CNSA server) | DONE (Task 9) |
| Trust anchors = SHA-384 SPKI pins (replaces SHA-256 digest) | `ntx_tls13_cnsa_spki_sha384` + `t_tls13_cnsa.c` pin == SHA-384(SPKI); `scripts/pins/pins.py` SHA-384 migration, `make pins-check` (red, and **not** only the zhuqiy rotation: `pins.txt` still carries the 2026-09-02 SHA-256-era rows, so with the digest now SHA-384 every host reads NEW-KEY and `QUALIFIED 0 < NTX_SHARE_MIN_TRACKERS 2`. Re-pinning means `make pins-update` — a live re-fetch of third-party SPKI DERs, a trust-anchor decision reserved to the maintainer, so the rows are left as recorded and the check stays red. See the `pins.txt` header. Not a silent SHA-256 path: `pin_file_load` (`src/proto/ntx_https_pin.c:244`) accepts only 96 hex and rejects the legacy rows outright) | DONE (Task 12) — pins-check red pending maintainer re-pin |
| Provider roots not yet PQC: DoH pool (OpenDNS, LibreDNS, UncensoredDNS, DNSPod) and share-tracker pins serve RSA/ECDSA certs → pins are RESIDUAL and cannot be updated until providers serve ML-DSA certs; DoH **fails closed** (never plaintext DNS) | inventory §3/§5 RESIDUAL rows; `test/t_https_only.c` (no fallback path exists) | DONE (Task 7, design; Task 11, enforcement — `t_https_only.c` PASS in the Task 13 suite sweep) |

## Action 4 — Replace or reconfigure certificates, PKI, and code signing

> ntx-relevant slice: **code signing** of the distributed binary + removing old trust anchors.

| Claim | Evidence | Status |
|---|---|---|
| Release binaries signed with ML-DSA-87 (FIPS 204, deterministic) | `tools/ntx_sign.c`, Makefile `ntx-sign`/`sign`/`verify-sig` targets | DONE (Task 12) |
| Sign/verify roundtrip + tamper detection tested | `ntx-sign genkey → sign → verify` exit 0; tampered binary → nonzero (folded into `make test-cli`: `test/sign_roundtrip.sh` — sign_genkey / sign_verify_roundtrip / sign_tamper_detection) | DONE (Task 12) |
| Old trust anchors removed from configuration (SHA-256 pin digests retired; TOFU store versioned) | `scripts/pins/pins.py` update, `src/proto/ntx_https_pin.c` store format (TOFU record 164 → 180 B with the SHA-384 migration; an old store reads as no complete records — fresh window, never a pin bypass) | DONE (Task 12) |
| Owner tracking of the signing process | `docs/releasing.md` updated with key custody + `sign`/`verify-sig` procedure | DONE (Task 12) |
| Credentials that cannot be updated in mitigation plan (third-party tracker/DoH certs) | inventory §3/§5 RESIDUAL rows | DONE (Task 7) |

## Action 5 — Update and upgrade software and firmware to enable PQC

> ntx *is* the software; the upgrade is the transition itself. Advisory rule applied:
> "configure product exclusively to use approved cryptography profile — do not leave
> non-PQC defaults in place."

| Claim | Evidence | Status |
|---|---|---|
| PQC primitives implemented in-tree with standard KATs (FIPS 180-4, FIPS 202, ACVP FIPS 203/204, SP 800-56A/RFC 9846, SP 800-38D) | `test/t_sha512_kat.c`, `t_sha3_kat.c`, `t_mlkem_kat.c`, `t_mldsa_kat.c`, `t_p384_kat.c`, `t_aes256_gcm_kat.c`; ACVP/static fixtures with pinned provenance under `test/fixtures/pqc/` | DONE (Tasks 1–6, Track A — commits `fcab585`, `4b9bff5`, `c2bccaa`, `408a762`, `e1101aa`, `f0167e7`) |
| No non-PQC defaults remain: legacy flags error out (`--compat-peers`), http:// trackers rejected, USE_UTP gone | `test/cli_errors.sh` update, `test/t_https_only.c`, Task 11 grep gate. Task 13 evidence: `make test-cli` → `test-cli: ALL PASS` (exit 0, incl. the `--compat-peers` hard-error and http://-rejection cases) and `t_https_only.c` PASS in the 113-file sweep; the re-run grep gate shows zero `utp`/`tls12`/`rsa`/`p256`/`x25519`/`rc4` code hits in `src/` (15 files, all comments) | DONE (Task 11; re-verified at Task 13) |
| Whole suite green after upgrade (test-before-production analog) | `make test`, `make test-net`, `make test-cli`, `make size` (< 1 MiB gate) — recorded verbatim with exit codes in ["Task 13 final gate record"](#task-13-final-gate-record-2026-12-09) below: sweep `ran=113 FAILS: none` (exemptions `t_portmap`, `t_share_session` only), `test-cli` ALL PASS, `net_loopback OK`, size 452000 B | DONE (Task 13) |
| Legacy crypto removed from every path, including the opt-in `--tunnel` NTX1 tunnel (controller ruling, Task 7 review): AES-128-CTR/HMAC-SHA1/SHA-1-KDF deleted, stack hardened to ML-KEM-1024 ephemeral FS + HKDF-SHA384 + AES-256-GCM | `src/net/ntx_tunnel.c` NTX2 rewrite + `test/t_tunnel.c` (64 checks: pinned HKDF-SHA384 key-schedule/frame vectors, NTX1 fail-closed, tag bitflip, replay, seq jump, coalesced-handshake guard) | DONE (Task 11b) |
| Products that cannot be upgraded recorded + escalated | no ntx-side product remains after Task 11b; third-party provider cert side (DoH pool, trackers) recorded RESIDUAL under Actions 3/6 | inventory §3/§5 | DONE (Task 7) |
| Share-tracker HTTPS e2e (`make test-share`) cannot pass a CNSA-only client: `test/interop/share/tracker_https.py` serves an EC-P-256 cert via python ssl, which the ML-DSA-87-only client (suite 0x1302) can never accept — the target fails by design, not a regression | Expected-FAIL marker in `test/interop/share/share_e2e.sh` + Makefile `test-share` comment (Task 11 fix round 1); DELIVERED (Task 12 slice 5): `test/interop/share/share_trk_cnsa.c` — standalone C tracker on `test/support/pqc_tls_server.c` (ML-DSA-87 fixture identity, SHA-384(spki.der) pin in the rendered trackers.inc); `make test-share` PASS; `find src -name '*pqc_tls*'` gate asserted in the recipe | DONE (Task 12) |

## Action 6 — Triage non-upgradable systems and add live detection for residual weak crypto

> Mitigation plans + live detection for what cannot yet be remediated.

Residual inventory (from [`crypto-inventory.md`](crypto-inventory.md)) with mitigation:

| Residual | Algorithm / exposure | Mitigation | Evidence | Status |
|---|---|---|---|---|
| NSEC peer channel — no PKI (BitTorrent has none) | peers unauthenticated-by-PKI; ephemeral ML-DSA-87 binds each connection cryptographically | Same trust level as old MSE, now quantum-safe; no classical handshake survives; legacy MSE bytes are closed, never served in plaintext | `test/t_nsec_kat.c` (fixed-seed byte-exact A/B/C + record pins, key schedule cross-checked against CPython hashlib/hmac), `test/t_nsec_neg.c` (garbage magic / ver / group / suite / truncated A / bad sig / bad confirm / ct-bitflip==wrong-key close / record replay+jump+bitflip / length violations → close). Session interconnect landed (Task 10 continuation): `PH_NSEC` phase drives `ntx_nsec_step` from `ntx_session_peer.c` connect/accept/rw paths; every peer byte enters via `sp_nsec_pump` (fixed len/ct/tag framing, length check before copy, `ntx_nsec_open`) and leaves via `ntx_nsec_seal` in `ntx_session_peer_send_raw` — no plaintext or legacy peer path survives; non-NSEC first bytes close cleanly. MSE/PE + RC4 + classic DH deleted (`ntx_pe.{c,h}`, `ntx_pe_vc.c`, `ntx_dh.*`, `ntx_rc4.*`, their tests + fixtures); `--compat-peers` is a hard error (diagnostic + exit 2); end-to-end proof: `test/net_loopback.sh` (NSEC-only seed↔leech download through a local UDP tracker, byte-exact `cmp`, `nsec` activity asserted in the leech log) + its negative case (plaintext `19+BitTorrent protocol` handshake refused, `nsec reject` in the seed log); coalesced post-handshake bytes (Msg C + sealed BT handshake in one recv) routed through the record layer, `t_nsec_neg.c` session case. Memory (re-measured Task 10 fix round 1, `NTX_NSEC_SIZE_PROBE` pins): steady state 192 B/slot (24 KiB over 128 slots); handshake scratch is ONE heap block per active handshake = `sizeof(ntx_nsec_hs)` 11656 + OUT_CAP 8948 + IN_CAP 13044 = **33648 B**, wiped + freed at ESTAB and every abort; peak bound: at most one scratch per peer slot in `PH_NSEC` → ≤ 128 × 33648 B ≈ 4.1 MiB transient. | DONE (Task 10) |
| Live detection of residual weak crypto on the peer port | legacy MSE/PE or garbage attempts | Every close on magic/ver/group/suite/length/auth mismatch increments `ntx_nsec_reject_count()` and sets a distinct reason for `nsec reject <reason> from <addr>` (session logs one diag line per event); detection results drive remediation | `t_nsec_neg.c` asserts a distinct reason string per negative case (15 classes: magic/version/group/suite/eof/ek/pub_i/pub_r/sig_r/confirm_r/sig_i/confirm_i/infohash/record_len/record_auth) and that the counter advances; tampered ct closes identically to a wrong key. Wire-in landed (Task 10): `ntx_session_peer_step` and `sp_nsec_pump` log `ntx: nsec reject <reason> from <addr>` (verbose) on every handshake and record-layer close; `test/net_loopback.sh` asserts the line appears in the seed log for a legacy plaintext handshake | DONE (Task 10) |
| DHT (BEP 5) — unauthenticated UDP, SHA-1 announce tokens | outside advisory protocol set; token is an anti-spoof hint, not a data protection; no plaintext data channel survives (peers only enter via NSEC) | Documented exposure; token never guards payload confidentiality | inventory §9 | DONE (Task 7, accepted) |
| PEX (BEP 11) | inherits peer-channel protection | PEX travels inside the NSEC record layer (all peer bytes are sealed/opened per-connection; Task 10 landed) | inventory §10; `t_pex_flood.c` / `t_pex_outbound.c` green over the NSEC session paths | DONE (Task 10, inherited) |
| DoH pin pool + share-tracker pins | providers serve RSA/ECDSA certs; pins cannot move to ML-DSA until they do. **UNPINNABLE (Task 12 arbitration):** the recorded SHA-256 RSA/ECDSA digests in `src/proto/ntx_doh_pins.h` are zero-widened to the 48-byte SHA-384 compare width by `doh_pins_widen()` (`src/proto/ntx_doh.c:466`), so NO pool entry (Q9 Quad9, OD OpenDNS, CD Control D, LD LibreDNS, UC UncensoredDNS, OB OpenBLD, DP DNSPod/doh.pub — all 11 entries) can ever match; the client additionally accepts ML-DSA-87 certverify only. DoH is fail-closed by construction — never plaintext DNS, never a silent SHA-256 path; no pin or trust anchor was rotated or invented. Live probe 2026-12-08 (real `ntx_doh_lookup_a("example.com")` against the pool, verbose): all 11 entries failed at `tls_hs`, per-entry 72–793 ms, total 2.15 s, rc=-1, `ok=0 fail=1 mitm=0`, pool-exhausted — network reachable, handshake refused by policy, exactly the designed fail-closed state | Fail-closed: unpinned/failed TLS = hard resolve error, never plaintext DNS/http; digest upgraded to SHA-384; pool rotation via `make pins-update` is blocked on providers serving ML-DSA certs (recorded, not chased) | `t_https_only.c`, `make pins-check`, live probe log 2026-12-08 | DONE (Task 7, design; Task 11, enforcement) / DONE (Task 12, UNPINNABLE recorded) |
| `--tunnel` proxy tunnel (was NTX1) | was AES-128-CTR (unauthenticated) + HMAC-SHA1 + SHA-1 KDF, unauthenticated handshake | **Hardened (Task 11b, controller ruling: hardened, not deleted).** NTX2 = ML-KEM-1024 ephemeral forward secrecy + HKDF-SHA384 + AES-256-GCM; NTX1 magic and every legacy path refused fail-closed (zero backward compatibility). **Residual: the tunnel stays unauthenticated as peer identity** — the server is not identified (same trust as NTX1); it gains forward secrecy from the per-connection ephemeral ML-KEM keypair, and every frame is AEAD-authenticated against its sequence number | inventory §8; `test/t_tunnel.c` (pinned vectors + fail-closed matrix incl. coalesced-bytes guard); Task 11 grep gate shows zero SHA-1 in `ntx_tunnel.c` | DONE (Task 11b) |
| Fuzz coverage of the new attack surface | NSEC record_open + A/B parse, and the load-bearing DER/SPKI walk (`find_spki` / `ntx_tls_spki_from_cert` + the `id-ml-dsa-87` gate) whose old `fuzz_x509.c` died with the TLS 1.2 stack in Task 11 | `test/fuzz/fuzz_nsec.c` (responder AWAIT_A, initiator AWAIT_B, ESTAB `ntx_nsec_open`/`seal` — all randomness pinned via `ntx_nsec_test_seeds`/`test_establish`, corpus seeded from the Task 10 NTXSEC headers + ML-DSA pk fixture) and `test/fuzz/fuzz_x509.c` (SPKI walk + `mldsa87_spki_pk` gate + `mldsa87_verify`, corpus seeded with `spki.der`, a valid ML-DSA-87 leaf, `test_leaf.der`, `google_rsa_leaf.der`), both registered in `test/fuzz/run_fuzz.sh`. Capped smoke run 2026-12-08, corpus-load FIXED (Task 12 fix round: the old `-corpus=` flag is not a clang-21 libFuzzer flag — every earlier run silently started from an empty corpus; the corpus dir is now the positional argument and each run is gated on its seed-load line). clang 21, `-fsanitize=fuzzer,address,undefined`, per target (loaded / exec/s / final cov / ft / corp / crashes): bencode 3 seeds / 14 939 exec/s / cov 347 ft 1969 corp 145/13335b / 0 crash; tracker 4 / 10 887 / 650 / 2790 / 274/24Kb / 0; dht 3 / 10 509 / 608 / 2496 / 166/8917b / 0; http 2 / 9 108 / 512 / 2105 / 212/6815b / 0; nsec-fast 4 / **1 260 exec/s (gate ≥ 1000)** / 598 / 632 / 10/374b / 0; nsec-slow (180 s, full ML-DSA/P-384/ML-KEM legs) 4 / ~2 exec/s / 965 / 966 / 4/63b / 0 (313 runs); x509 7 / 3 185 / 219 / 457 / 48/85Kb / 0. (Task 13 re-read the seven logs in place — mtimes 2026-12-08 19:56–20:09, each carrying its `seed corpus:` load line, zero sanitizer/crash lines, ending in libFuzzer's own `run interrupted` from the cap; the `tracker` and `x509` cov/ft/corp above are corrected from those logs, whose final lines are `#642387 REDUCE cov: 650 ft: 2790 corp: 274/24Kb exec/s: 10887` and `#181570 REDUCE cov: 219 ft: 457 corp: 48/85Kb exec/s: 3185` — Task 12 had transcribed them mid-run and understated both. The other five match their logs.) The nsec harness is split fast/slow from one source (`-DNTX_FUZZ_NSEC_FAST`): fast stubs the heavy primitives (real AES-GCM record layer + Msg A/B/C framing + `mlkem1024_check_ek` stay live) for the length/bounds surface; slow keeps every real primitive. `fuzz_tracker`/`fuzz_http` also repaired for the Task 11 macro gate via fail-closed link-only `ntx_tls_*` stubs | fuzz run output (`test/.scratch/fuzz_*.log`) | DONE (Task 12) |

---

## Task 13 final gate record (2026-12-09)

Executed at HEAD `a5e9ccf`, branch `feat/pqc-cnsa2`, tree clean apart from untracked scratch
(`.test.tmp-*`, `.test.err`, `*.bak.*`, the untracked advisory text). Long logs:
`.superpowers/sdd/2026-12-03-ntx-pqc-cnsa2/{gates-t13,sweep-t13,grep-gate-t13}.log`.

| Gate | Result | Exit |
|---|---|---|
| `make ntx` | clean (no warnings; `-Wall -Wextra -Werror`) | 0 |
| `make size` | `text 393014 data 5236 bss 371224` → **452000 B** < 1048576 (1 MiB gate) | 0 |
| `make test` (`TEST_BIN=.test.tmp-T13`) | `ran=113` / `FAILS: none` / `exempted: t_portmap t_share_session` | 0 |
| `make test-cli` | `test-cli: ALL PASS` + `pins_*` (8) + `sign_genkey` / `sign_verify_roundtrip` / `sign_tamper_detection` | 0 |
| `make test-net` | `net_loopback OK (port=6881, nsec e2e + legacy reject)` | 0 |
| `make pins-check` | **RED — recorded residual**, see below | 2 |
| fuzz | 7 targets, 0 crashes — cited from the Task 12 logs (Action 6 row) | — |

Suite invocation: the Makefile `test` recipe aborts on the first failure (`|| exit 1`) and wraps
nothing, so Task 13 ran the identical per-file loop with (a) a `timeout -s KILL 150` around each
binary so a hang is named rather than silent, and (b) failure collection instead of abort. The two
exemptions are the only ones and are both environmental, ruled earlier and unchanged:
`t_portmap` blocks on PCP/NAT-PMP in this sandbox (Task 0 preflight ruling), `t_share_session`'s
tick gate is sshfs-read bound, ~20 ms/tick wall-clock cap over a 64 MiB file (Task 10
self-correction ruling, refuted as a regression by the reviewer's four-build A/B).
115 files exist under `test/t_*.c`; 115 − 2 = 113 ran.

`make pins-check` — **expected red, left red deliberately** (SHA-384 migration; `pins.txt` still
carries its 2026-09-02 SHA-256-era 64-hex rows):

```
tracker.pmman.tech        NEW-KEY 10bf5a2078524dcd38140974fd97f3237dad01ea…ff15
tracker.7471.top          NEW-KEY 15c230f3bf96e6b7fa8230a6c582577b8f7096b7…0ab3
tracker.zhuqiy.com        NEW-KEY 75eae122b247262a9d5cbf81a53a25e024874a1a…2efb
1337.abcvg.info           NEW-KEY a06769fe962b979a0d7bd86299773a9d4172f846…14b9
tracker.yume-hatsuyuki.moe NEW-KEY a77379cf75c1520dc10d9bd9f467b9b78d470d21…7763
pins: QUALIFIED 0 minimum 2 (NTX_SHARE_MIN_TRACKERS)
make: *** [Makefile:35: pins-check] Error 1        exit=2
```

Re-pinning is `make pins-update` — a live re-fetch of each third-party SPKI DER over an
unauthenticated channel, i.e. trust-on-first-use of a trust anchor, reserved to the maintainer.
Task 13 ran it **not**, invented no digest, and rotated nothing. This is fail-closed, not a silent
SHA-256 path: `pin_file_load` (`src/proto/ntx_https_pin.c:244`) accepts only 96 hex and rejects
these rows outright. Same class of residual as the DoH pool (Action 6, UNPINNABLE).

### GitNexus graph gate

* `check` → `status: clean`, `enumeration: complete`, `cycleCount: 0`, `componentCount: 0`.
* `detect_changes scope=all` → `changed_count: 0, risk_level: none` — correct for a clean tree
  (only untracked scratch), so it carries no signal for this branch.
* `detect_changes scope=compare base_ref=main` → `changed_count: 2117`, `changed_files: 730`,
  `affected_count: 142`, `risk_level: critical`, **`truncated: true`** (the `changed_symbols`
  listing is capped; `changed_count` is the observed total). Critical is the expected reading for
  a 730-file crypto replacement, not a finding against any single symbol.
* **BLOCKED-ON-OPERATOR — the graph verdict is a lower bound, not a clean pass.** `list_repos`
  reports this workspace indexed at `2026-12-07T04:46:30Z`, `lastCommit 4a5dddcbca9a…` = Task 10
  (`4a5dddc`). Tasks 11, 11b and 12 — the deletion tasks — are not in the index, and the compare
  output still names symbols Task 12 deleted (`Struct:src/crypto/ntx_aes.h:ntx_aes128_ctr`,
  `ntx_aes128_gcm`). So `check` and the walk are being answered against a graph that predates the
  deletions. Tool gap, exactly as ruled at Task 10: **the `gitnexus_*` MCP surface in this session
  exposes no `analyze` tool** (only `list_repos, query, context, impact, trace, cypher, check,
  explain, pdg_query, detect_changes, api_impact, route_map, shape_check, tool_map, rename,
  group_*`), and re-indexing from the host is forbidden because the index lives on the sshfs mount
  (`dgx-spark:/home/user/nanotorrent`) — no local `gitnexus analyze`, no `node .gitnexus/run.cjs`,
  no SSH. Operator action: run `gitnexus analyze` for this repo out-of-band, then re-run
  `detect_changes --scope compare --base-ref main` and `check`; until then treat the graph gate as
  unverified. The text-side equivalents that the graph would have confirmed were run by hand this
  session (file-absence ledger, `aes128` symbol sweep, grep gate — Action 1 / Action 2 rows above).

---

## Closure checklist (Task 12 / Task 13)

- [x] All PENDING rows above resolved to DONE or accepted-residual with controller ruling (Task 12; last four rows flipped at Task 13 with the evidence re-run in-session — zero `PENDING` remains in this document)
- [x] Task 11b tunnel hardening landed: ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM; zero SHA-1 outside torrent data-hash files + `ntx_dht_token.c` (Task 11 grep gate re-run at Task 11b: zero `ntx_tunnel.c` hits in both sweeps)
- [x] `make test`, `make test-net`, `make test-cli`, `make size`, `make pins-check`, fuzz — outputs recorded here (Task 13, with exit codes, in [Task 13 final gate record](#task-13-final-gate-record-2026-12-09)). `pins-check` is red **by ruling, not by oversight** — see the residual paragraph there; it stays red until the maintainer re-pins
- [x] Every inventory row maps to REPLACED / DELETED / RESIDUAL-with-mitigation (Task 13 — re-check at `a5e9ccf`; every §1–§13 row carries a verdict and an action, the deleted-file ledger verified absent on disk, four orphan rows corrected in `crypto-inventory.md`)
- [ ] `gitnexus detect_changes --scope all` clean; `gitnexus check` clean (Task 13) — **BLOCKED-ON-OPERATOR**: `check` is clean and `detect_changes` ran, but against an index pinned at Task 10 (`4a5dddc`, 2026-12-07) that still names primitives Task 11/12 deleted, and the compare-vs-`main` run returned `truncated: true`; no `analyze` tool is exposed over MCP and host-side re-index on the sshfs mount is forbidden. See the GitNexus gate section for the operator action
