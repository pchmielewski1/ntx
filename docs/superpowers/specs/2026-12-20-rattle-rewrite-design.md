# ntx in Rattle — design

Date: 2026-12-20. Branch: `feat/rattle-rewrite` (from `feat/pqc-cnsa2` @ `1d5495a`).
`main` is not touched. Build host: this arm64 box, x86-64 guest through FEX.

## Intent

`ntx` is ~28.9 kloc of C11 whose entire crypto and TLS stack is written in-tree. Its own
SECURITY.md says none of it has been independently audited and that the fuzz harnesses were
never run during the audit. The bug classes that matter here — reading past a buffer on
attacker-controlled bytes, overflow in a length computation, an unchecked shift, a slice
range that leaves a struct half-filled — are exactly the classes Rattle turns into
compile-time refusals: the compiler makes every `+`, `[i]`, `as`, `<<`, `/` and `a[i..j]` a
proof obligation, and `bazel build` fails unless every obligation is discharged.

So the deliverable is a Rattle crate tree that builds a working x86_64 `ntx`, where a green
build is a machine-checked claim rather than a test pass.

The C test suite exists because the code is untrusted. Under Rattle the compiler is the test,
so the 116 `test/t_*.c` drivers (~52 kloc) are not ported. What survives is the *data* they
encode: known-answer vectors and golden fixtures, which become Rattle `#[test]` literals.
Contracts prove safety and structure; only published vectors can prove that a digest is
SHA-384 rather than a faithful implementation of something else.

## What the current tree actually is (verified, not from README)

`README.md` is stale on the feature set — it still advertises MSE/PE with DH+RC4, TLS 1.2
fallback, uTP, X25519, RSA-PSS and P-256. None of those exist. Verified against `src/`:

| Feature | State on this branch |
|---|---|
| Peer channel | **NSEC** (`NTXSEC`), PQC-only, CNSA 2.0: ML-KEM-1024 + P-384 ECDH, HKDF-SHA384, AES-256-GCM, ML-DSA-87 peer identity. **No** MSE/PE, **no** RC4, **no** plaintext fallback — any stream that is not a valid NSEC Msg A is closed (`src/proto/ntx_nsec.h`) |
| TLS | TLS 1.3 client only; a TLS 1.2 ServerHello is rejected (`NTX_TLS13_CNSA_SH_V12`). SPKI pins are SHA-384 |
| uTP | **gone** — 0 word-boundary hits in `src/`; the utp fuzz corpus was deleted in `311c64e` |
| Blake2 | **gone** — BEP 52 leaves are SHA-256 of a 16 KiB block, past-EOF leaves are 32 zero bytes (`src/core/ntx_merkle.h`) |
| SHA-1 | kept, two users: v1 info hashes and DHT tokens (`ntx_dht_token.c`) |
| AES | AES-256-GCM only; AES-128 GCM/CTR deleted in `f6aba82` |
| Port mapping | PCP (`src/core/ntx_session_portmap.c`, 2170 lines) |

So the crypto surface to port is: SHA-1, SHA-256, SHA-384/512, SHA-3/SHA-384, HMAC-SHA256/512,
HKDF-SHA384, AES-256-GCM, big-endian bignum (≤4096 bits), P-384 ECDH with RFC 9846 §4.2.8.2
peer validation and RFC 10024 all-zero-output rejection, ML-KEM-1024, ML-DSA-87, RNG. There is
no SHA-3-based BEP-52, no RSA, no P-256, no X25519, no ChaCha, no Blake2.

`docs/protocol.md`, not `README.md`, is the behavioural truth (it says so itself: "code is the
source truth"). Every contract in this rewrite is written against `docs/protocol.md` +
`docs/network.md` + the BEP text.

## Goals

1. A Rattle crate tree under `rattle/` that builds a working x86_64-linux `ntx`: magnet and
   `.torrent` input, v1/v2/hybrid verify, disk resume, seed to ratio, `--share`, HTTPS + UDP
   trackers, DHT (BEP 5/32), PeX (BEP 11), `ut_metadata` (BEP 9), NSEC peer channel, TLS 1.3
   client, DoH, HTTP/2, PCP, SOCKS5, CLI and the JSON IPC.
2. Every crate builds proved (`proved = True`) and the verdict prints no axioms. `#[total]`
   on all pure logic; `#[unconfined]` confined to the IO shell.
3. Contract strength per parser: `ensures` fixes the decoded value *and* bytes consumed, and
   the `None`/error arm says no parse exists. Plus a sabotage check per parser (break the body,
   build must refuse) recorded in the commit message.
4. KAT coverage for every algorithm that has vectors today, plus TLS 1.3 transcript goldens
   and bencode/DHT goldens.
5. Behavioural parity with the C binary on one real torrent, same CLI flags, same on-disk
   formats — checked by a script, since the C tree stays available as the reference.
6. Two commands on this machine: prove everything, prove one function.

## Non-goals

- Porting the C test harness (`util.h`, `tscale.h`, `test/support/`, `test/interop/`,
  `test/scripts/`, the mock/pipe drivers).
- Non-x86 targets in this branch. No arm64/riscv64/mipsel Rattle build, no `.rpm`.
- Proving the Rattle compiler, or anything reached through FFI (none: no FFI — see Syscalls).
- Performance work beyond not being quadratic. `o3 = True`, no `asm fn`.
- Deleting `src/`. Out of scope here, see Phasing.
- Any change to the C tree's behaviour. `src/` is frozen and read-only on this branch.

## Anti-goals (failure even if it builds)

- A green build bought by weakening a contract, tightening a `requires`, or `proved = False`
  / `unproved` / stray axioms. The rattle skill forbids it outright; `make prove` greps the
  verdict for axioms and fails on any.
- A spec that restates the implementation. If a spec was read off the C rather than the BEP,
  it proves the C's bugs instead of catching them. Each parser gets a `-- BEP n §x` citation
  above its spec.
- Shipping the Rattle binary by hand-copying it, or a `packaging/` path that does not go
  through `build-deb.sh`.
- Quietly dropping a protocol behaviour because its contract got hard. A contract that cannot
  be stated is a finding to report, not a licence to delete the feature.

## Constraints

**Toolchain.** FEX only, x86-64 under arm64. Checkout `/home/user/Projects/rattle` @ `3237c1496`,
bootstrapped (`build/rattle`, sha `f33002fb…`). All Rattle work goes through a wrapper that
sets `PATH=/home/user/Projects/rattle/.fex-tools` (+ its `rust/cargo`, `rust/rustup`),
`USE_BAZEL_VERSION=9.3.1`, and runs under `FEXBash`. Always `--spawn_strategy=local`: Bazel's
sandbox hides `/tmp/1000.FEXServer.Socket` and FEX then cannot start (this is what
`fex-build.sh` does for `cat`). Never install bazel/rust/rattle on the host, never touch .108.

**Proof cost.** `//tests/programs/cat` took 853 s cold on this box (20 cores, ~24 GiB
available). So: iterate with `bazel run //pkg:name.dev -- --only PREFIX`, treat `bazel build`
as the gate, and keep crates near 1 kloc because a build reproves the whole edited crate and a
declaration's step limit cannot be raised (`references/large.md` step 7). Expect twenty proof
runs per goal.

**Fixed by the language.**
- `#![targets("x86_64-linux")]` in every crate root, else every goal also has to hold for a
  32-bit `usize`.
- No `include_bytes!`, no `build.rs`, no proc macros, no package manager, no `static mut`,
  no `union`, no `repr(C)` on enums, no `mmap`/`io_uring`, no way to start a process. Panics
  abort with `SIGILL`; no unwinding. Values are linear unless `Drop` or `Copy`.
- `std::net` is `#[unconfined]` and its contracts speak of stream append/`AtMost`, not
  packets. Nothing is provable about what the kernel delivered — contracts belong on our
  buffers and state machines.
- No crypto in `std`. All of it is ours.

**Syscalls — no fork, no FFI, no `asm fn`.** Verified in `/home/user/Projects/rattle/rattle`:
`library/std/src/os/linux.rt` binds 289 calls including `socket`, `connect`, `bind`,
`accept4`, `sendto`, `recvfrom`, `epoll_create1`, `epoll_ctl_add/_mod/_del`, `epoll_wait`,
`poll`, `ppoll`, `eventfd2`, `timerfd_create`, `getrandom`, `clock_gettime`, `nanosleep`,
`pread64`, `pwrite64`, `openat`, `ftruncate`, `renameat`, `unlinkat`, and 28 `setsockopt_*`
specialisations. Everything the C uses is covered:
`setsockopt_reuseaddr`, `setsockopt_ipv6_v6only`, `setsockopt_rcvtimeo`,
`setsockopt_sndtimeo` (the only four `setsockopt` sites in `src/`), plus
`ioctl_fionbio` for non-blocking (which is how `std` itself implements
`set_nonblocking`). The C calls `recvmsg`/`sendmsg` nowhere, so their absence binds nothing.
Two routes are therefore closed on purpose: an `asm fn` cannot do this —
`logic/assembly/README.md` says the reference may touch only its arguments and the verdict
refuses one that reaches a system call, and there is no `syscall` mnemonic; and FFI would take
the callee's contract as an axiom and void the verdict on the executable. If a genuinely
missing call appears later, the route is `library/std/generate-linux.sh` +
`logic/linux/signatures`, which regenerates `os/linux.rt` from a table — but that is a fork of
the pinned checkout and re-verifies the toolchain, so it needs a separate decision, not a
silent detour.

**Size.** `make size` fails the C build at 1 048 576 B and that gate stays exactly as it is.
The Rattle binary gets a measured ratchet created in phase 0 (`rattle/.size-baseline`),
lowered only, never raised. No guessed number; if the first real link is over 1 MiB I bring
the number and the options rather than moving the goal.

## Decided

### Layout — a second Bazel module in this repo

`rattle/` never shares a file with `src/`. Modeled on
`/home/user/Projects/rattle/rattle/tests/outside`.

```
rattle/
  MODULE.bazel        bazel_dep(name="rattle") + local_path_override(path = "…/Projects/rattle/rattle")
  .bazelrc            try-import of shared options; --spawn_strategy=local lives here
  .bazelversion       9.3.1
  fex.sh              FEXBash + PATH + cd wrapper, one place
  Makefile            prove / one / dev / run / size / katest / compat / sabotage
  crates/<name>/
    BUILD.bazel       load("@rattle//bazel:rules.bzl", "rattle_library")
    src/lib.rt        #![targets("x86_64-linux")]
    src/tests.rt      #[test] KATs → NAME.tests.dev
    specs/Lib.antt    abbrev pub specs only
    proofs/Lib.antt   ruleset default_tactic + answers
    proofs/Invariants.antt   mod invariants: loop invariants + measures
    proofs/<Name>.antt       long lemmas, `pub mod Name` from proofs/Lib.antt
  testdata/<alg>.rt   vectors as Rattle literals (no include_bytes!)
  tools/gen_vectors.py      C sources + test/vectors → testdata/*.rt
  tools/compat_fixtures.py  C binary → golden resume/TOFU/pins/stats/IPC files
```

The macro globs `src/**`, `specs/**/*.antt`, `proofs/**/*.antt`, so a crate gains files by
dropping them in. AnTT sees a crate as `Rattle.<crate>.crate.*`.

### Crates, in dependency order

`[P]` pure + fully proved. `[K]` proved structurally, meaning pinned by KATs. `[U]`
`#[unconfined]` shell.

| Phase | Crate | From | Kind |
|---|---|---|---|
| 0 | spike (throwaway) | — | prove + run through FEX |
| 1 | `ntx_bits` | byte readers, be/le, masks, `get_or`/`set` | P |
| 1 | `ntx_sha1`, `ntx_sha256`, `ntx_sha512`, `ntx_sha3` | `src/crypto/ntx_sha*` | K |
| 1 | `ntx_hmac`, `ntx_hkdf`, `ntx_rng` | same | K |
| 1 | `ntx_bencode` | `src/proto/ntx_bencode.c` | P |
| 1 | `ntx_magnet` | `src/proto/ntx_magnet.c` | P |
| 1 | `ntx_torrent_meta` | `ntx_torrent_meta.c`, `ntx_torrent_validate` | P |
| 1 | `ntx_merkle` | `ntx_merkle.c`, `ntx_torrent_v2_layers.c` (SHA-256, 16 KiB, zero past-EOF) | P |
| 1 | `ntx_hash_msg` | `ntx_hash_msg.c` (BEP 52 hash req/hashes/reject) | P |
| 1 | `ntx_btmsg` | `ntx_btmsg.c` | P |
| 1 | `ntx_dht_wire` | `ntx_dht_xor/_tid/_token/_msg` | P |
| 1 | `ntx_dht_rt` | routing table, closest-k | P |
| 1 | `ntx_http_url`, `ntx_http`, `ntx_h2` | `ntx_http_url.c`, `ntx_http.c`, `ntx_h2.c` framing | P |
| 1 | `ntx_ext`, `ntx_utmeta`, `ntx_pex` | same | P |
| 1 | `ntx_piece` | `ntx_pieceblk.c`, bitfield, request maths | P |
| 2 | `ntx_bignum` | `ntx_bignum.c` (BE, ≤4096 bits) | K |
| 2 | `ntx_p384` | `ntx_p384.c` incl. RFC 9846 validation | K |
| 2 | `ntx_aes` | AES-256 + GCM | K |
| 2 | `ntx_mlkem`, `ntx_mldsa` | same | K |
| 2 | `ntx_nsec` | `ntx_nsec.c` — handshake maths + record layer | K + P framing |
| 2 | `ntx_tls_rec`, `ntx_tls13` | `ntx_tls_rec.c`, `ntx_tls13.c` | P over own buffers |
| 2 | `ntx_https_pin` | `ntx_https_pin.c` SHA-384 SPKI + TOFU state | P |
| 3 | `ntx_sys` | thin `std::os::linux` layer + epoll set | U |
| 3 | `ntx_store` | `ntx_store.c` layout, resume | U, contracts on model |
| 3 | `ntx_sock`, `ntx_netx` | sockets, non-blocking, epoll pump | U |
| 3 | `ntx_doh`, `ntx_https`, `ntx_tracker` | DoH pool, HTTPS trackers, UDP trackers | U over P codecs |
| 3 | `ntx_pcp`, `ntx_proxy`, `ntx_tunnel` | portmap, SOCKS5, tunnel | U over P codecs |
| 3 | `ntx_dht` | the socket half | U |
| 3 | `ntx_session` | transition function `(state, event) → (state, [action])` | P |
| 3 | `ntx_share` | `--share` meta + announce | P core, U announce |
| 3 | `ntx_cli`, `ntx_ipc`, `ntx_stats`, `ntx_diag` | arg parse P, print U |
| 3 | `ntx_bin` | `src/main.rt`, `#[unconfined]`, no contract | U |

`ntx_session` is the only place the C is a socket-driven state machine rather than data. It is
split exactly there: the proved transition function in `ntx_session`, and the pump that turns
actions into syscalls in `ntx_bin`. That is `large.md` step 4 — the scheduler stays out of the
proof. Same trick for `ntx_session_portmap.c` (2170 lines): PCP codec proved, timer/pump shell.

### Specs in AnTT, and their strength

`specs/Lib.antt` holds `abbrev pub` definitions only, recursive included, so tactics see
through them. Loop invariants go into `proofs/Invariants.antt` **before** the loop is written;
every loop gets one and every `while` in total code gets a `loop-*-measure`. Parsers loop over
indices, so specs are phrased with `get_or` / `take i`, with `elements`, `lengths`, `at_front`,
`at_take`, `take_next` in the ruleset.

The strength bar, using bencode as the reference shape:

```rattle
-- BEP 3 §Encoding: bencode
#[total]
pub fn decode(bytes: &[u8]) -> Option<(Value, usize)>
    ensures {
        result ≡ Some (v, n) → specs.decodes bytes.now v n × n ≤ length bytes.now
        result ≡ None → ¬ ( ∃ (v : Value) (n : ℕ). specs.decodes bytes.now v n )
    }
```

The `¬ ∃` half is the reason to be here: a refusal is a real refusal, not a bail-out. It only
means anything because `specs.decodes` is written from BEP 3, independently of the decoder.

Per `large.md` step 2, before any proof: build `proved = False` + `o3 = True` +
`whole_program = True`, run it, time it, and test the KATs. Prove once the design holds.

### Tests that stay

Only `#[test]` in `src/tests.rt`, built as `NAME.tests.dev`, and only for what a contract
cannot express: that a digest equals a published digest, that an AES-256-GCM tag matches NIST,
that ML-KEM-1024 round-trips a KAT, that a TLS 1.3 transcript hash matches a golden, that a
bencode golden decodes to a fixed `Value`.

- Sources of truth: `test/vectors/**` (bencode, bep52, bignum, doh, hkdf, https, ipc, mac,
  pcp, pins, sha1, share, tls13, tls_spki, utp) **plus** the inline arrays in the C drivers.
  `test/vectors/tls13/` is empty — the TLS 1.3 transcript vectors live inside `t_tls13_cnsa.c`
  and `t_tls13_pqc_handshake.c`, so they are extracted by `tools/gen_vectors.py` *before* any
  driver is dropped. Same for the nsec KAT/negative arrays (`t_nsec_kat.c`, `t_nsec_neg.c`),
  whose names suggest vectors but whose data is inline.
- No `include_bytes!`, so each algorithm gets a generated `testdata/<alg>.rt` with
  `pub const KATS: &[Kat]` literals. Generation is a checked-in script and checked-in output;
  the build stays hermetic.
- Dropped outright: the 116 `test/t_*.c`, `util.h`, `tscale.h`, `test/support/pqc_tls_server.c`,
  `test/interop/`, `test/scripts/`, `test/fuzz/` C harnesses.
- Kept, in adapted form, because they encode behaviour rather than maths: `cli_errors.sh`,
  `pins_tool.sh`, `sign_roundtrip.sh`, `share_e2e.sh`, `net_loopback.sh`, the IPC interop —
  re-pointed at the Rattle binary in phase 4.

### On-disk and wire compatibility is a contract, not an assumption

The Rattle binary must read what the C binary left behind, byte for byte: resume/store files,
`https_tofu.bin`, the pinned-tracker digests (`pins.txt`), the `--stats-json` NDJSON records,
and the IPC JSON grammar (`hello`/`add`/`pause`/`ping`/`caps`/`build`/`magnet`/`ih`/…). Those
formats are pinned by fixtures generated from the C binary by `tools/compat_fixtures.py` and
asserted as literals in the Rattle tests. Where a format is not yet documented in
`docs/storage.md` or `docs/json-api.md`, the fixture is the documentation and the doc gets the
gap written into it.

### Build entry points

`rattle/Makefile`, every target a wrapper over `fex.sh`:

- `make prove` — `bazel build //crates/...`; exit 0 is the verdict; the target fails if the
  output names any axiom.
- `make one CRATE=… ONLY=fn_` — `bazel run //crates/…:….dev -- --only fn_`.
- `make dev ARGS=…` — unproved `o3` link, for the run-before-proving phase.
- `make run ARGS=…` — runs the proved binary.
- `make katest` — builds every `NAME.tests.dev`.
- `make size` — links `o3`, prints size, compares to `rattle/.size-baseline`.
- `make compat` — regenerates fixtures from the C binary and runs the parity tests.
- `make sabotage CRATE=…` — applies each planted mutation in `crates/<c>/sabotage/` in turn
  and fails if any still builds.

`packaging/build-deb.sh` gains an `amd64` path that consumes the Rattle link. No hand-copied
binary counts as delivered, per the standing rule.

### Phasing

0. **Spike (throwaway).** One crate, `#![targets("x86_64-linux")]`, one proved pure function
   plus one `#[unconfined]` print, through `fex.sh`, measured cold and warm. Answers: does the
   FEX+Bazel path work for a foreign module, and what does an unproved `o3` link weigh. Deleted
   or absorbed afterwards.
1. **Pure codecs and hashes.** Everything marked P in phase 1 of the table. Exit: each crate
   proved, KATs green, negative sabotage recorded.
2. **Crypto and TLS 1.3.** The `[K]` crates. Exit: every KAT in `test/vectors` and every
   extracted inline vector green; NSEC and TLS transcripts match goldens; the C
   `t_*_kat.c` numbers reproduced from Rattle.
3. **IO shell and session.** `ntx_sys`, store, sockets, trackers, DHT, PCP, proxy, session
   transition, share, CLI, IPC. Exit: proves green, and a real torrent downloaded and seeded on
   this machine with the same flags as the C binary, against the same trackers.
4. **Parity and ship.** Re-point the behaviour scripts, `make compat` green, `build-deb.sh`
   `amd64` target installs and runs.

`src/` and `test/` survive this branch. The C tree is the multi-arch release path and the
differential oracle; deleting it needs arch parity (arm64/riscv64/mipsel), which is a non-goal
here. Differential testing is an activity, not a permanent surface: `tools/gen_vectors.py`
grows a `difftest` mode that runs both parsers over one corpus and diffs.

## Calls I made (veto any)

1. **`src/` is not deleted here.** Builder-check's sharpest point: the release pipeline
   publishes arm64/riscv64 `.deb`, riscv64 `.rpm` and mipsel, and this branch is x86_64-only,
   so a deletion commit would strand every other arch. Rattle becomes the x86_64 build; the C
   tree stays as reference and release path until parity.
2. **`ntx-sign` and `ntx-sharetest` stay C for now.** `ntx-sign` (ML-DSA-87 release signing,
   `tools/ntx_sign.c`) and the share-test gate are gated on the C crypto, which this branch
   leaves in place. A Rattle `ntx-sign` is a phase-4 extra if you want it, not a blocker.
3. **Plain version only, unless measured.** `large.md` step 3 says keep a plain proved version
   beside the fast one. I apply that only where a fast version exists, so we pay the second
   proof only where the first is demonstrably slow.
4. **Sabotage is per-crate at development time, recorded in the commit message** — not a CI
   job. `make sabotage CRATE=…` exists to make it repeatable; wiring it into CI after `src/`
   is gone is a separate decision.
5. **I do the BEP cross-check myself**, citing `BEP n §x` above each spec, with the sabotage
   check as the evidence that the contract is not vacuous. No second reviewer is assumed.
6. **Acceptance bar:** a real torrent, downloaded and seeded over HTTPS trackers + DHT + peers
   on this box, verified against the C binary doing the same run, plus the behaviour scripts.
   A build that proves but cannot download is not a port.
