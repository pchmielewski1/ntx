# ntx → Rattle, Phase 2 (crypto + TLS 1.3 + NSEC) Implementation Plan
**For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans implement plan task-by-task. Steps use checkbox (`- [ ]`) syntax tracking.
**Goal:** Prove the crypto half of ntx — bignum, P-384, AES-GCM, ML-KEM-1024, ML-DSA-87, NSEC channel, TLS 1.3 CNSA record/parse layer, pin/TOFU model — as `[K]` crates: structurally proved, meaning pinned by KATs byte-identical to the C tree's numbers.
**Architecture:** Same crate shape as phase 1 (`src/` + `specs/` + `proofs/`). Crypto is `[K]`: total functions, contracts state equations the tactics can close; exactness against FIPS/RFC vectors comes from KAT tests whose vectors `gen_vectors.py` extracts from C. Constant-time structure mirrors C (limb loops, no secret branching) — AnTT cannot prove timing, so the review gate checks the code shape matches C's ct discipline. NSEC and TLS state machines are pure over buffers; IO shells arrive phase 3.
**Tech Stack:** Rattle `.rt` + AnTT `.antt`, Bazel 9.3.1 under FEX, existing phase-1 harness (`rattle/fex.sh`, `make -C rattle prove|one|katest`). Oracle sources: `src/crypto/*.c`, `src/net/ntx_tls13.c`, `src/proto/ntx_nsec.c`, `src/proto/ntx_https_pin.c`, `test/fixtures/pqc/`, `test/vectors/{https,pins}`.
**Spec:** `docs/superpowers/specs/2026-12-20-rattle-rewrite-design.md` (§Crates rows phase 2, §Phasing 2)
## Global Constraints
Inherited verbatim from `docs/superpowers/plans/2026-12-20-rattle-rewrite-phase1.md` §Global Constraints (FEX-only bazel, `--spawn_strategy=local`, no `proved = False`, no axioms, invariant-before-loop, copy goal names from compiler output, full AnTT import block, crates under ~1 kloc, specs cite source, C tree read-only, commit per task naming sabotage result) — read it before starting.
Additional for phase 2:
- Never add a PRNG or OS call inside a `[K]` crate: every random input is a seed argument; `ntx_rng` from phase 1 stays the only entropy source and is `[K]`-tested there.
- Mirror C's constant-time shape: secret-dependent loops keep the C trip count, no `if` on secret bytes, table lookups unconditional. Reviewer compares against the C function side by side; divergence is a review failure even if proofs pass.
- Every KAT vector file records its provenance line (`-- ACVP ... json, t_x_kat.c case N`) in the generated `.rt` test header.
- Vector extraction from `test/fixtures/pqc/*` uses the existing `gen_acvp_*.py` scripts' output format; do not re-derive with a new oracle.

## Review Focus
1. **GCM forgery accepted** — `gcm_open` must return `None` for any single-bit mutation of ciphertext, tag, nonce or AAD; a self-consistent-but-wrong GHASH passes its own seal/open roundtrip, only NIST negative vectors catch it.
2. **Signature verification accepts mutation** — ML-DSA-87 and TLS finished verification must reject every one-byte flip of signature/tag; completeness (`verify` accepts honest sig) is contract, soundness is KAT over all ACVP negative cases.
3. **Invalid curve point / infinity accepted** — `p384_valid_pub` and `ecdh` must reject identity, off-curve, wrong-length and non-minimal encodings per RFC 9846; ecdh output on cofactor-less P-384 still must reject small-order y.
4. **Transcript hash desync in TLS** — every `finished_verify`/`certverify` path pins the exact transcript slice hashed; a parse that skips a message and still verifies is the classic downgrade hole and only passes if contracts fix transcript equality.
5. **NSEC downgrade / infohash mismatch accepted** — responder with `ih_matched == 0` must drop even at ESTAB; reject reasons per advisory action 6; fixed-seed KAT pins Msg A/B/C byte-exactness.
6. **TOFU rotation vs MITR** — a *rotated* pin after eviction must re-enter as "new", not silently match an evicted slot; events string (`new:host;evict:host`) is contract-pinned.
7. **Overflow in big-nat arithmetic** — bignum add/sub/mont with `n` not a multiple of limb width, `mod` with `m` larger than `a`, leading-zero inputs: equations must hold at exactly the widths P-384 (48 B) and ML-DSA reductions use.

---
### Task 1: extractor gains phase-2 modes
**Files:**
- Modify: `rattle/tools/gen_vectors.py` (modes `bignum`, `p384`, `aesgcm`, `mlkem`, `mldsa`, `nsec`, `tls13`, `pin`)
- Create: `rattle/crates/ntx_bignum/testdata/` … per-crate `testdata/` dirs with emitted `.rt` vector files
**Interfaces:**
- Consumes: phase-1 `gen_vectors.py` skeleton.
- Produces: `make -C rattle katest CRATE=<c>` finds `testdata/*.rt` for every phase-2 crate; `gen_vectors.py <mode>` regenerates.
- [ ] **Step 1: write `bignum` mode** — parse `test/t_bignum.c` case table (add/sub/cmp/mod/mulmod/modexp triples, hex literals) into `#[test]` fn list. Command: `python3 rattle/tools/gen_vectors.py bignum --out rattle/crates/ntx_bignum/testdata/`; expected: one file, one test per C case, provenance header.
- [ ] **Step 2: `p384` mode** — walk `test/fixtures/pqc/p384/` as emitted by `gen_acvp_p384.py` (keypair, valid_pub accept/reject, ecdh); negative files keep the C case id.
- [ ] **Step 3: `aesgcm` mode** — `test/t_aes256_gcm_kat.c` vectors incl. all zero-length AAD/PT cases and tag-flip negatives.
- [ ] **Step 4: `mlkem`/`mldsa` modes** — `test/fixtures/pqc/{mlkem1024,mldsa87}/` ACVP JSON; mldsa includes every mutation negative from `t_mldsa_kat.c`.
- [ ] **Step 5: `nsec` mode** — fixed seeds + expected Msg A/B/C bytes + first-record ciphertext from `test/t_nsec_kat.c`; `tls13` mode — messages + expected parse results + golden transcripts from `t_tls13_cnsa.c`, `t_tls13_pqc_handshake.c`, `test/fixtures/pqc/tls/`; `pin` mode — pool/TOFU sequences from `t_https_pin*.c`, `test/vectors/pins/*`.
- [ ] **Step 6: rerun all modes idempotent** — second run diffs empty. `git diff --exit-code` after regenerate.
- [ ] **Step 7: Commit** `feat(rattle): phase-2 KAT extractor modes`

### Task 2: `ntx_bignum` — BE big-nat + Montgomery
**Files:**
- Create: `rattle/crates/ntx_bignum/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces (`Vec<u8>` big-endian, fixed width `n`):
- `#[total] pub fn bn_add(a: &[u8], b: &[u8]) -> Vec<u8>` (carry out discarded, `n = a.len()`)
- `#[total] pub fn bn_sub(a: &[u8], b: &[u8]) -> Vec<u8>` (mod 2^(8n))
- `#[total] pub fn bn_cmp(a: &[u8], b: &[u8]) -> Ordering`
- `#[total] pub fn bn_mod(a: &[u8], m: &[u8]) -> Vec<u8>`
- `#[total] pub fn bn_mulmod(a: &[u8], b: &[u8], m: &[u8]) -> Vec<u8>`
- `#[total] pub fn bn_modexp(base: &[u8], exp: &[u8], m: &[u8]) -> Vec<u8>`
- Mont record: `Mont::init(m: &[u8]) -> Option<Mont>` (odd m only), `mont_mul`, `mont_exp`, `from_be`, `to_be` mirroring `ntx_mont_*`
- specs: `specs.n : Vec<u8> -> ℕ` big-endian value; `specs.eq_widths`.
- [ ] **Step 1: specs** — `-- mirrors ntx_bignum.c`; `bn_add` ensures `specs.n result ≡ (specs.n a + specs.n b) % 2^(8*n)` etc. as `abbrev pub` defs; `bn_cmp` ensures trichotomy; `bn_mod` ensures `result < m ∧ ∃ q. specs.n a ≡ q * specs.n m + specs.n result`.
- [ ] **Step 2: contracts on Mont ops** — `mont_mul` ensures `mont to_be result ≡ (a*b * R⁻¹) % m` in `specs.n` terms; `mont_exp` loop over bits gets invariant + measure.
- [ ] **Step 3: implement schoolbook loops** (C mirror), invariants before loops, `omega` for carry ranges.
- [ ] **Step 4: KAT** — `src/tests.rt` over `testdata/`; `make -C rattle one CRATE=ntx_bignum ONLY=` green.
- [ ] **Step 5: sabotage** — drop final carry in `bn_add`; off-by-one in Montgomery reduction `q` round. Both must fail prove or KAT. Revert.
- [ ] **Step 6: Commit** `feat(rattle): proved big-nat arithmetic and Montgomery`

### Task 3: `ntx_p384`
**Files:** Create `rattle/crates/ntx_p384/` (standard file set)
**Interfaces:**
- Consumes: `//crates/ntx_bignum`, `//crates/ntx_sha512` (SHA-384 side).
- Produces:
- `#[total] pub fn keypair(d64: &[u8; 64]) -> Option<([u8; 48], [u8; 97])>` (priv scalar, uncompressed pub; `None` when scalar ≡ 0 or ≥ n)
- `#[total] pub fn valid_pub(pub97: &[u8; 97]) -> bool` (0x04 prefix, on-curve, not infinity — RFC 9846 §4)
- `#[total] pub fn ecdh(priv48: &[u8; 48], peer97: &[u8; 97]) -> Option<[u8; 48]>` (`None` invalid pub or infinity result)
- specs: `specs.on_curve : Point -> Type 0`, `specs.scalar_ok`.
- [ ] **Step 1: specs** — field/curve equations over `ℕ` via `specs.n`; `valid_pub` ensures `result ≡ specs.valid_shape pub ∧ specs.on_curve pub` with `≢ 0` infinity split cited `-- RFC 9846 §4`.
- [ ] **Step 2: affine add/double with Mont from Task 2** — loop invariants per ladder bit; measure over scalar bits.
- [ ] **Step 3: KAT** — `testdata/` from Task 1: keypair byte-exact, every accept/reject case, ecdh shared-x exact.
- [ ] **Step 4: sabotage** — skip infinity check; ladder skips last bit. Must fail.
- [ ] **Step 5: Commit** `feat(rattle): proved P-384 ECDH (RFC 9846 validation)`

### Task 4: `ntx_aes` — AES-256 block + GCM
**Files:** Create `rattle/crates/ntx_aes/`
**Interfaces:**
- Consumes: `//crates/ntx_bits`, `//crates/ntx_sha256`? — no: GCM GHASH self-contained.
- Produces:
- `#[total] pub fn aes256_expand(key: &[u8; 32]) -> [u8; 240]`
- `#[total] pub fn encrypt_block(rk: &[u8; 240], block: &[u8; 16]) -> [u8; 16]`
- `#[total] pub fn gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16])`
- `#[total] pub fn gcm_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8], tag: &[u8; 16]) -> Option<Vec<u8>>`
- specs: `specs.ghash`, `specs.ctr_keystream`, `specs.tag_of`.
- [ ] **Step 1: specs** — GF(2^128) mult as `abbrev pub` bit recursion; `gcm_open` ensures `Some pt ↔ tag ≡ specs.tag_of key nonce aad ct` (constant-time compare in code, propositional equality in spec).
- [ ] **Step 2: implement** — C `ntx_aes.c` mirror (T-tables as const lookups, unconditional).
- [ ] **Step 3: KAT** — all `t_aes256_gcm_kat.c` cases incl. empty aad/pt and bit-flip negatives.
- [ ] **Step 4: sabotage** — GHASH reflect bit order; counter starts at 2. Must fail.
- [ ] **Step 5: Commit** `feat(rattle): proved AES-256-GCM`

### Task 5: `ntx_mlkem` (FIPS 203, ML-KEM-1024)
**Files:** Create `rattle/crates/ntx_mlkem/`
**Interfaces:**
- Consumes: `//crates/ntx_sha3`, `//crates/ntx_aes` (GCM? no — XOF uses SHAKE from ntx_sha3), `//crates/ntx_bits`.
- Produces (sizes: ek 1568, dk 3168, ct 1568, ss 32):
- `#[total] pub fn keypair(d: &[u8; 64]) -> (Vec<u8>, Vec<u8>)`
- `#[total] pub fn encap(ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, [u8; 32])>` (`None` when `check_ek` fails — implicit-reject path returns pseudorandom ss per FIPS 203 §7.2, still `Some`? **Decided:** mirror C: `check_ek` separate, `encap` takes checked ek only via `Option` input discipline)
- `#[total] pub fn decap(dk: &[u8], ct: &[u8]) -> [u8; 32]` (total, implicit reject built in)
- `#[total] pub fn check_ek(ek: &[u8]) -> bool` (modulus check)
- specs: `specs.poly_of`, `specs.compress`, `specs.rej_sample`.
- [ ] **Step 1: specs** — NTT domain ops as spec functions over coefficient lists (`Vec<ℕ>`), cite `-- FIPS 203 Alg n`.
- [ ] **Step 2: contracts** — `decap(dk, encap(ek,m).ct) ≡ encap ss` for honest keys as `pub` lemma goal (KAT-closed with `-- trusted KAT`? **no axioms allowed** → prove honestly: decap/encap share spec path; where reduction is infeasible, pin equality via KAT over the full ACVP suite and record goal in `proofs/Lib.antt` answered by `grind_qf` only if compiler accepts).
- [ ] **Step 3: implement** — C mirror, invariants on 256/128-term loops, measures.
- [ ] **Step 4: KAT** — full ACVP vectors incl. `check_ek` negatives.
- [ ] **Step 5: sabotage** — swap Barrett step; drop implicit-reject re-encryption. Must fail.
- [ ] **Step 6: Commit** `feat(rattle): proved ML-KEM-1024`

### Task 6: `ntx_mldsa` (FIPS 204, ML-DSA-87)
**Files:** Create `rattle/crates/ntx_mldsa/`
**Interfaces:**
- Consumes: `//crates/ntx_sha3`, `//crates/ntx_mlkem` (shared NTT/poly helpers — expose them `pub` from ntx_mlkem or lift into private shared crate `ntx_poly`; **decided:** shared crate `ntx_poly`, created this task, both kem/dsa depend on it).
- Produces (`PK 2592`, `SK 4896`, `SIG 4628` per C header constants):
- `#[total] pub fn keypair(seed: &[u8; 32], ctx: &[u8]) -> (Vec<u8>, Vec<u8>)`
- `#[total] pub fn sign(sk: &[u8], msg: &[u8], rnd: &[u8; 32], ctx: &[u8]) -> Vec<u8>`
- `#[total] pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool`
- specs: `specs.h_of`, `specs.c_poly`, `specs.accept_bounds` (z, v bounds).
- [ ] **Step 1: shared `ntx_poly`** + specs; rework `ntx_mlkem` dep (one-line BUILD edit, prove re-runs).
- [ ] **Step 2: contracts** — `verify` ensures `result → specs.accept_bounds ...` soundness for honest gen; reject arms total.
- [ ] **Step 3: KAT** — ACVP + every mutation negative; abort-retry loop needs `loop-*-measure` (rejection sampling bound is FIPS 204's, cite it).
- [ ] **Step 4: sabotage** — drop high-bit compare in hint check; accept z out of bound. Must fail.
- [ ] **Step 5: Commit** `feat(rattle): proved ML-DSA-87`

### Task 7: `ntx_nsec` framing + key schedule
**Files:** Create `rattle/crates/ntx_nsec/` (this task: codec half)
**Interfaces:**
- Consumes: `//crates/ntx_sha256` (BE? no — HKDF-SHA384 from `ntx_hkdf`), `//crates/ntx_aes`, `//crates/ntx_mlkem`, `//crates/ntx_mldsa`, `//crates/ntx_p384`, `//crates/ntx_bencode`? no — NSEC is binary.
- Produces:
- `#[total] pub fn msg_a_encode(pub_share: &[u8], sig: &[u8], ...) -> Vec<u8]` / `msg_a_decode(&[u8]) -> Option<MsgA>` — exact wire per `src/proto/ntx_nsec.h` structs
- `#[total] pub fn derive_keys(ikm: &[u8], info: &[u8]) -> NsecKeys` (88-byte key block split per C `ntx_nsec_test_capture_keys` layout)
- specs: `specs.msg_a_of`, `specs.keys_of` (HKDF expansion pinned).
- [ ] **Step 1: specs** from `ntx_nsec.c` layout constants; each field offset cited by line comment.
- [ ] **Step 2: contracts + implement codec; KAT** — byte-exact Msg A/B/C from fixed-seed extractor data (structural re-derivation as in C test).
- [ ] **Step 3: sabotage** — wrong HKDF info string; field order swap. Must fail.
- [ ] **Step 4: Commit** `feat(rattle): proved NSEC framing and key schedule`

### Task 8: `ntx_nsec` handshake state machine
**Files:** Modify `rattle/crates/ntx_nsec/src/lib.rt` (add machine), same crate
**Interfaces:**
- Consumes: Task 7 codec, phase-1 `ntx_sha256` for infohash candidates.
- Produces (pure state machine, mirrors `ntx_nsec_step`):
- `pub struct Nsec { pub role: Role, pub st: St, pub ih: Vec<[u8;20]>, ... }` (Drop)
- `#[total] pub fn init(responder: bool, infohashes: &[[u8; 20]]) -> Nsec`
- `#[total] pub fn step(n: &mut Nsec, incoming: &[u8]) -> (Vec<u8>, usize)` — bytes to send, bytes consumed
- `#[total] pub fn done(&Nsec) -> bool`, `failed`, `reject_reason() -> Option<Reject>`, `ih_matched() -> bool`
- `#[total] pub fn seal(&mut Nsec, pt: &[u8]) -> Vec<u8>` / `open(&mut Nsec, rec: &[u8]) -> Option<Vec<u8>>` — record layer with counters
- specs: `specs.st_progress` (state only advances), `specs.reason_of`.
- [ ] **Step 1: contracts** — `step` terminates via `loop-*-measure` over remaining input; seal/open pin nonce counter ≡ record index (replay/drop detection); responder `ih_matched ≡ false → failed` even post-ESTAB (Review Focus 5).
- [ ] **Step 2: implement** — mirror `ntx_nsec_step` switch; every `while` gets invariant+measure first.
- [ ] **Step 3: KAT** — fixed-seed full handshake both roles byte-exact Msg A/B/C + first sealed record; negative suite from `t_nsec_neg.c` (bad sig, bad tag, ih mismatch, truncations).
- [ ] **Step 4: sabotage** — accept Msg B before Msg A; skip ih check. Must fail.
- [ ] **Step 5: Commit** `feat(rattle): proved NSEC handshake state machine`

### Task 9: `ntx_tls_rec` + `ntx_tls13` (CNSA, pure buffers)
**Files:** Create `rattle/crates/ntx_tls_rec/`, `rattle/crates/ntx_tls13/`
**Interfaces:**
- Consumes: `//crates/ntx_hmac`, `//crates/ntx_hkdf`, `//crates/ntx_sha512`, `//crates/ntx_aes`, `//crates/ntx_p384`, `//crates/ntx_mlkem`.
- Produces:
- `ntx_tls_rec`: `#[total] pub fn record_split(buf: &[u8]) -> Option<(Hdr, &[u8], usize)>`, `#[total] pub fn spki_sha384(cert_der: &[u8]) -> Option<[u8; 48]>` (minimal DER walk to SPKI)
- `ntx_tls13`: parsers `parse_ee`, `parse_cert`, `parse_key_update`, `cnsa_client_hello`, `cnsa_parse_server_hello`, `expand_label384`, `derive_secret384`, `traffic_keys384`, `hs_secrets384`, `app_secrets384`, `finished_data384`, `cnsa_dir` (init/update/seal/open), `cnsa_certverify`, `cnsa_finished_verify` — all total over own buffers, `Option` on malformation
- specs: `specs.transcript_hash`, `specs.finished_mac`, `specs.dir_keys`.
- [ ] **Step 1: specs** — TLS 1.3 key schedule as spec recursion; `finished_verify` ensures transcript equality (Review Focus 4); DER walk spec `specs.spki_span`.
- [ ] **Step 2: contracts + implement**; record seal/open pin seq-counter-as-nonce like NSEC.
- [ ] **Step 3: KAT** — transcripts + goldens from fixtures/pqc/tls, `t_tls13_cnsa*.c`, PQC handshake transcript from `t_tls13_pqc_handshake.c`.
- [ ] **Step 4: sabotage** — hash transcript minus one message; accept any group id. Must fail.
- [ ] **Step 5: Commit** `feat(rattle): proved TLS 1.3 CNSA record and key schedule`

### Task 10: `ntx_https_pin` (pool + TOFU model)
**Files:** Create `rattle/crates/ntx_https_pin/`
**Interfaces:**
- Consumes: `//crates/ntx_sha512` (384), phase-1 bencode for state file codec? (state file is bencode — yes, dep `//crates/ntx_bencode`).
- Produces (pure model, no file IO):
- `pub struct PinPool { ... }`, `pub struct Tofu { ... }` (Drop, Clone)
- `#[total] pub fn lookup(pool: &PinPool, host: &[u8], port: u16) -> Option<[u8; 48]>`
- `#[total] pub fn note(tofu: &mut Tofu, host: &[u8], pin: &[u8; 48]) -> Note` (`Ok`/`Reject`/`New`/`Evicted` + events string)
- `#[total] pub fn encode_state(t: &Tofu) -> Vec<u8>` / `decode_state(&[u8]) -> Option<Tofu>` roundtrip lemma
- specs: `specs.events_of`, `specs.pin_matches_any`.
- [ ] **Step 1: specs** — events semantics pinned (Review Focus 6); `note` ensures result ≡ specs.events_of transition.
- [ ] **Step 2: implement + KAT** — sequences from `t_https_pin*.c`, `test/vectors/pins/*`.
- [ ] **Step 3: sabotage** — evicted slot matches silently; host compare case-insensitive vs C (C is exact — pin it). Must fail.
- [ ] **Step 4: Commit** `feat(rattle): proved HTTPS pin pool and TOFU model`

### Task 11: Phase 2 gate
**Files:** Modify: `rattle/.size-baseline` (new floor incl. crypto), `docs/superpowers/plans/…phase2.md` (checkboxes)
- [ ] **Step 1: `make -C rattle prove`** exit 0, zero axioms; record cold time (crypto proofs are the long ones — expect >> phase 1).
- [ ] **Step 2: every C KAT number reproduced** — script `tools/phase2_gate.sh`: extract each `printf` expected value from `test/t_{bignum,p384_kat,aes256_gcm_kat,mlkem_kat,mldsa_kat,nsec_kat,tls13_cnsa*,https_pin*}.c` and grep it in `make -C rattle katest` output. Expected: 100 % coverage list printed.
- [ ] **Step 3: sabotage ledger** — record each task's mutant + failure time into `.superpowers/sdd/…/sabotage.md`.
- [ ] **Step 4: size ratchet** — `make -C rattle size` passes; commit new baseline.
- [ ] **Step 5: Commit** `chore(rattle): phase 2 gate green` + push branch.
