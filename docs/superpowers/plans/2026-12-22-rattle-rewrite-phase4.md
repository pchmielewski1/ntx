# ntx → Rattle, Phase 4 (parity + ship) Implementation Plan
**For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans implement plan task-by-task. Steps use checkbox (`- [ ]`) syntax tracking.
**Goal:** Make the Rattle binary a drop-in for the C binary on x86_64: behaviour scripts re-pointed and green, differential corpus harness (`gen_vectors.py difftest`) green, and the official delivery path restored — an amd64 `.deb` via `packaging/build-deb.sh`, installed with `dpkg -i`, never a hand-copied `/usr/bin/ntx`.
**Architecture:** No new crates. This phase is harness work: a `difftest` mode that runs both parsers over one corpus and diffs; re-pointing `test/interop/`, `test/cli_errors.sh`, IPC and share e2e scripts to accept `NTX_BIN` pointing at the Rattle static-pie binary; packaging + user rule honored (deb, not scp). C tree stays the multi-arch release path and the oracle — deleting it needs arm64/riscv64/mipsel parity, a non-goal here (spec §Phasing).
**Tech Stack:** bash harnesses, `packaging/build-deb.sh`, Docker interop (existing `test/interop/Dockerfile`), Rattle static-pie binary from `bazel-bin/crates/ntx_bin/ntx_bin`, dpkg/apt on this arm64 box running x86_64 via FEX for smoke.
**Spec:** `docs/superpowers/specs/2026-12-20-rattle-rewrite-design.md` (§Phasing 4, §Calls I made 1)
## Global Constraints
(Inherited phases 1–3.) Additional:
- Delivery = `packaging/build-deb.sh VERSION amd64 <binary> dist` + `sudo dpkg -i` (user rule). Ad-hoc `scp`/copy of a binary is debugging only, never project completion.
- C binary path untouched: scripts gain `NTX_BIN` override defaulting to C `./ntx`; CI for C (`make test`) must stay green unmodified.
- Rattle binary is static-pie x86_64: deb `Depends:` stays `libc6` harmless or drops it (decided in Task 3); no runtime FEX dependency in the package description beyond arch label `amd64`.
- difftest corpus = everything `test/fixtures` + `test/vectors` + interop captures; zero diffs or the diff is explained and pinned as an intentional recorded divergence (never silently).

## Review Focus
1. **Behavioural drift accepted silently** — a script green because it stops asserting the C string/exit code it used to compare; every re-pointed script keeps its original expected values, only the binary path parameterizes.
2. **difftest corpus blind spots** — corpus inherited from KATs only; wire paths exercised solely by live interop (magnet `xt=urn:btih` case-mix, scrape with malformed peers dict) must be added to difftest inputs.
3. **deb installs a stale binary** — package build must consume `bazel-bin` output freshly built in the same run (gate: `make -C rattle run`-style prove first, hash recorded in release notes).
4. **dpkg install without removal of C package** — file conflict `usr/bin/ntx` between C deb and Rattle deb; release notes state replace order (`apt remove ntx || true` first) and `dpkg -i` smoke proves it.
5. **FEX-at-boot failure on target box** — installed package's smoke (`ntx --version`, `--help`, print-exit codes) runs under FEX on this box; document the FEX prerequisite in package description.

---
### Task 1: `difftest` mode in `gen_vectors.py`
**Files:** Modify: `rattle/tools/gen_vectors.py`; Create: `tools/difftest/` (corpus manifest `corpus.txt`, runner `run.sh`)
**Interfaces:**
- Consumes: phase-1/2/3 extractors, both binaries' test entry points.
- Produces: `python3 rattle/tools/gen_vectors.py difftest --corpus tools/difftest/corpus.txt --out rattle/crates/<c>/testdata/difftest/` emitting `#[test]` fns whose expected bytes come from the **C binary run**, not hardcoded — runner invokes C helper mode (`ntx --difftest-parse <file>` shim compiled from `test/` harness, never `src/` edit) and stores outputs as golden `.rt` vectors.
- [ ] **Step 1: corpus manifest** — enumerate fixtures+vectors+interop captures with parser tag per file (bencode, magnet, torrent, btmsg, dht, http, h2, dns, pcp).
- [ ] **Step 2: C shim** — `test/difftest_main.c` (test/ dir, allowed) links existing C parsers, prints parse-result canonical dump per tag; build rule in `test/` Makefile area. No `src/` changes.
- [ ] **Step 3: difftest mode** — per corpus entry: run C shim → golden; emit Rattle test asserting parser result ≡ golden; run under `make -C rattle katest`.
- [ ] **Step 4: zero-diff gate** — `tools/difftest/run.sh` exits nonzero listing any corpus entry that diverges; run it, fix or record each divergence with cause in `tools/difftest/DIVERGENCES.md`.
- [ ] **Step 5: sabotage** — flip one golden byte manually; `run.sh` must name the file. Revert.
- [ ] **Step 6: Commit** `feat(rattle): differential corpus harness C-vs-Rattle`

### Task 2: re-point behaviour scripts to `NTX_BIN`
**Files:** Modify: `test/cli_errors.sh`, `test/interop/interop.sh`, `test/interop/ipc/interop_ipc.sh`, `test/interop/share/share_e2e.sh`, `test/interop/Dockerfile` (arg), `test/pins_tool.sh`
**Interfaces:**
- Consumes: phase-3 binary at `rattle/bazel-bin/crates/ntx_bin/ntx_bin`.
- Produces: each script honors `NTX_BIN` (default `./ntx`), keeps original asserts (Review Focus 1); `make test-interop NTX_BIN=…` path documented in script header.
- [ ] **Step 1: parameterize** scripts (one commit, diff is path-var only — reviewer checks asserts untouched).
- [ ] **Step 2: C regression** — `make test test-ipc test-share test-interop` unmodified default still green.
- [ ] **Step 3: Rattle pass** — same scripts with `NTX_BIN=` Rattle binary green; any assert fixed belongs to phase-3 bug (fix in owning crate, note in ledger), never by weakening the assert.
- [ ] **Step 4: Commit** `test(rattle): behaviour scripts honor NTX_BIN, Rattle green`

### Task 3: amd64 deb delivery
**Files:** Modify: `packaging/build-deb.sh` (accept static binary: skip glibc probe when `file` says static; `Depends:` optional via `NTX_DEB_DEPENDS`), Create: `rattle/release.sh`
**Interfaces:**
- Consumes: `bazel-bin/crates/ntx_bin/ntx_bin` (static-pie, verified phase-1 spike), `packaging/build-deb.sh`.
- Produces: `rattle/release.sh VERSION` = prove → build bin → `strip` → `build-deb.sh VERSION amd64 <bin> dist` → prints sha256 + size.
- [ ] **Step 1: packaging tweak** — static branch skips `getconf GNU_LIBC_VERSION` probe; `NTX_DEB_DEPENDS` defaults `libc6` else verbatim.
- [ ] **Step 2: release script** — fails if any prove step nonzero (reuses `make -C rattle prove`).
- [ ] **Step 3: install + smoke** — `apt remove -y ntx || true; sudo dpkg -i dist/ntx_*_amd64.deb; ntx --version && ntx --help && ntx --bogus; echo $?` — strings and codes match C table; FEX prerequisite noted in package description.
- [ ] **Step 4: uninstall clean** — `apt remove ntx` leaves no dangling `/usr/bin/ntx`.
- [ ] **Step 5: Commit** `feat(packaging): amd64 deb from Rattle static binary`

### Task 4: Release gate + docs
- [ ] **Step 1:** full matrix once: `make -C rattle prove` (0 axioms) · `tools/difftest/run.sh` · all re-pointed scripts both `NTX_BIN` values · `rattle/release.sh` · dpkg smoke.
- [ ] **Step 2:** update `README.md` x86_64 section: Rattle build (`make -C rattle prove|run`), deb path, FEX prerequisite; C path unchanged (spec: C tree survives branch).
- [ ] **Step 3:** record phase-4 gate table in `.superpowers/sdd/2026-12-20-rattle-rewrite-phase1/phase4-gate.md` (name kept for whole program; phases 2–4 ledgers live beside it).
- [ ] **Step 4: Commit** `docs+chore(rattle): phase 4 ship gate green, README x86 section` — tag candidate; **no PR** (partner opens PRs).
