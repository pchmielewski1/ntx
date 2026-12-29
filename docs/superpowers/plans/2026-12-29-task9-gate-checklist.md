<!--
Recovered from the session scratch file /tmp/opencode/ntx/CHECKLIST-task9.md on 2026-12-29, because that
path is transient and this file is the only copy of the remaining gate steps. The `docs/superpowers/`
directory is gitignored (.gitignore:61); the plan files that are tracked here were added with `git add -f`,
and this one and its chronicle are too -- losing them would mean re-deriving the gate from memory.
Companion: docs/superpowers/plans/2026-12-28-task9-close-24-errors.md (the chronicle, 22 devices).
-->

# Task 9 outstanding items (controller checklist)

Live state (2026-12-29, after `tm-dev-EX.log`): **one open row**, `found 1 error`, and it is one lemma deep.
Row: `validate-returns-clause-shape`, `rattle/crates/ntx_torrent_meta/proofs/Lib.antt`, 6945 lines,
bracket-balanced, no probe declaration in it (`grep -c "let probe\|pub .*probe"` → 0; the `bogus-field` hits
are comments). `gate_stats` on that log: `poison: none`, 0 parse aborts, 0 unresolved names, 0 unattributed,
1 block = 1 open obligation.

The row's ask, verbatim (`/tmp/opencode/ntx/b69/validate-returns-clause-shape.txt`, `tm-dev-EX.log`, byte-
identical to `b68`): `all_files (meta_files m) ≡ true`, at `m.files` = `x20 ∷ x21` — with `m.files` and
`known.in-Some-files_of.field-0` now the **same class**, which is what sixty citation builds never achieved
and binding the head's `m`/`eq` achieved on the first build. The two private helper lemmas A is writing
(`/tmp/opencode/ntx/prop/A-validate-all-files.md`) are: transfer along `files_meta_eqb`
(`all_files xs ≡ true → all_files (file_metas_of fs) ≡ true`, per-element facts `file_eqb-path`/`-length`/`-root`
at `Lib.antt:778`/`:782`/`:786`), and the soundness of `specs.files_of`'s own table under `acceptable`.

- [ ] **`validate-returns-clause-shape`** — A's fence, then ONE build (`tm-dev-E<nn>.log`), extract to `bNN/`,
      read `gate_stats` before believing the block count. If the helper is cited and the refusal says
      `was not used so far`, it is inert and the build bought nothing.
- [x] probes deleted (`webseeds-after-match-fields-probe`, `probe-some`, `probe-known`, `probe-branch`) — every
      field list they bought is recorded in `b45/`, `b46/`, `b63/` and the rows' notes.
- [x] cite-debt audit: the one MISMATCH fixed (`src/lib.rt:279` → `:277`, where `if cs.len() != 2 {` sits), four
      dead `same`/`outer` notes put in the past tense, `rows_eq`'s spec coordinate restored **with** its quotation
      (`specs/Lib.antt:970-971, "row_eqb (p , l , _) (p₁ , l₁ , _) = paths_eqb p p₁ && eqb l l₁"`). Two further
      MISMATCHes appeared when the `src/lib.rt` edits shifted the file by +13 and were re-targeted by hand
      (`src/lib.rt:1549` → `:1559` for the `ensures none`, `:1556` → `:1566` for the `let Some(name)`);
      `retarget_cites.py` correctly refused to guess them (the quote occurs twice) and left them to a human.
- [ ] re-run `python3 tools/gate_stats.py <log>` on the FINAL log — must show `poison: none`, 0 parse aborts,
      0 unresolved names, and **0 unattributed blocks**.
- [ ] `python3 tools/cite_check.py --quiet --ratchet tools/cite-baseline.json crates/ntx_torrent_meta` — 0 bad and
      unverified ≤ the recorded ceiling (`--quiet` alone exits 0 over the ceiling; `ratchet()` only runs under
      `--ratchet`).
- [x] `python3 tools/needs_check.py` (no arguments) — 440 names, 0 missing, 0 parse aborts.
- [x] `python3 tools/gen_vectors.py torrent --check` — 96 rows, 0 failures.
- [ ] both targets, ONE build: `bash /tmp/opencode/ntx/gate.sh <tag>` builds `.dev` + `.tests` with `--keep_going`
      **before** the target and prints `found N errors`; nothing goes after `--`.
- [ ] `make -C rattle test CRATE=ntx_torrent_meta` on the proved target (gate.sh step 4 does it under the lock).
- [ ] three sabotage mutants, `/tmp/opencode/ntx/sabotage-tm.sh` (`n_hashes` accepts `pieces` of length 21,
      `hybrid_half` accepts length 21, `piece_length == 0` check disabled). Run ONLY at `found 0 errors` — with
      open rows the proving target fails anyway and the test is vacuous — and ONLY while no subagent is reading
      `src/lib.rt` (it rewrites that file between mutants; say so on the channel first). Each must FAIL with the
      checker's own goal text, then restore `src/lib.rt` byte-for-byte (the script shas it).
- [ ] commit `feat(rattle): proved torrent metadata validation (BEP 3/27/47/52)` — heredoc message, explicit
      paths (`proofs/Lib.antt`, `proofs/Invariants.antt`, the two plan files), **never `git add -A`** while
      `crates/ntx_dht_wire/`, `testdata/dht.rt` and `tools/gen_vectors.py` are the DHT writer's.
- [ ] tick Task 9 in `docs/superpowers/plans/2026-12-20-rattle-rewrite-phase1.md` (table row + Step 1–7 boxes).

## Code changes made during the closing (all behaviour-preserving, all must be in the commit)

`src/lib.rt` — a call in **argument position gets no call record**, so its `ensures` cannot be named from any
record; the plan's Task 9 lesson “a call whose value *is* a match arm gets no call record — bind it" applies one
argument further along. Three sites bound, each with a comment carrying the measured field list that proved it:

- `leaf_file`'s loop: `path.push(copy_bytes(c))` → `let copied = copy_bytes(c); path.push(copied);`
- `webseeds`, both pushes: same shape (`Some(Value::Bytes(bs)) =>` arm and the list `while` arm).
- `validate`'s return: `Some(TorrentMeta { … })` → `let meta = TorrentMeta { … }; Some(meta)`, because a **record
  literal in argument position gets no record either** (`b61`: the ask's `m` was a free struct while the frame
  named none of the fields; after the binding `b63` prints `at-cast-meta` and `in-Some-files_of` among the
  twenty-four nameable fields).

Measured: the record appears as **`copy_bytes-copied`** (callee + local name) on the record of the **branch the
call sits in**, not on the enclosing frame, with
`ensures.value ≡ copy_bytes-ensures-as-written {𝓁} record {} <frame>.this-call <frame>.as_slice-c.result result`.
Before the binding no level had the field at all.

One **contract** edit, same file, and the rule that justifies it: `validate`'s accepting clause is now
`ensures shape` rather than `ensures some`. The clause text is unchanged — `(m : types.TorrentMeta) →
result ≡ Some m → specs.matches info.now whole.now m × specs.valid_meta m` — and the family is the one
`ntx_hash_msg` uses when a clause states facts about the record that came back rather than computing the value
(`crates/ntx_hash_msg/src/lib.rt` carries both families side by side on `req_parse_at`). It did not by itself
move the ask (`b66` byte-identical to `b61`), so it is kept as correctness-of-form, not as progress. No
requires weakened, no ensures weakened, the `ensures none` clause untouched.

**Because the crate's code changed, Task 9's gate must re-run `make -C rattle test CRATE=ntx_torrent_meta` and
`tools/gen_vectors.py torrent --check` after the last build, not before it** — and `git diff` on `src/lib.rt`
must show only these four bindings, the family word, and their comments.

## The contract fix (this is a SPEC change, it must be in the commit and named in the message)

`crates/ntx_torrent_meta/specs/Lib.antt` — `all_files` and `components_ok` were conjunctive folds over a
`false` base (`all_files [] = false` with a step ending `&& all_files rest`; `components_ok [] = false` with a
step ending `&& components_ok rest`), which makes both **constantly false**: a one-component path reduced to
`clean c && false`, a finite file list bottomed at `false`. Consequence measured on `tm-dev-EY.log` by two
private `refl` rows over ground terms (`blocks 1 · proof declarations that failed: 1`, i.e. both checked):
`all_files` of the one-file clean table that `mv0-both-table` certifies for the torrent `mv0-both-acceptable`
certifies as `acceptable` was `false`. So `valid_meta`'s third conjunct had no inhabitant for any record and
`validate`'s accepting clause was false for every torrent the validator answers `Some` for.

Fix, following this file's own precedent for `v1_path_ok` (`specs/Lib.antt:336` names the bug, `:330`/`:341`
are the split): `all_components_ok` is the fold with `[] = true`; `components_ok` keeps `[] = false` as the
path's emptiness refusal and folds into `all_components_ok`; `all_files [] = true`. **Not a weakening** — the
old version was unsatisfiable, and every obligation its `false` bases stood in for is still stated, where the
code states it: `valid_meta`'s own `not (nilp m.files) ≡ true` conjunct for the file list, `components_ok`'s
nil clause and the `nilp c` in its step for a path and its components. Snapshot before:
`/tmp/opencode/ntx/specs.preAllFiles`; pins and their log: `/tmp/opencode/ntx/pins/`.

**Measured after the change, not assumed:** `tools/gen_vectors.py torrent --check` = `96 rows, 0 failure(s)`.
It would have said that either way, because neither name is read anywhere in `src/` — that is the reason the
bug survived every gate, and the reason the `refl` pins, not the vectors, are the evidence.

Commit paths gain `rattle/crates/ntx_torrent_meta/specs/Lib.antt`.

## Tool fix in this commit too

`tools/gate_stats.py` — `citations()` read one physical line at a time, so its `grind\s*\(([^)]*)\)` match
stopped at the newline and **every name after a wrapped citation list's first line was invisible to the poison
check** (the lists wrap to stay inside 100 columns). `mk-dev-CA.log` therefore read `poison: none` beside rows
that had closed on a false helper. Fixed by `logical_lines`, which joins a statement across its bracket depth
before scanning and keeps comments inert; pinned by a new assert in `tools/gate_stats.py --self-check` (now
also covering the two attribution rules it already checked). **Every `poison: none` quoted in the rows' notes
predates this fix and is therefore an upper bound on what the fixed reader will say** — the new reader can only
find *more* citations, so it can only turn more `none`s into `POISON`. The final log's `gate_stats` output is
the one that counts, and any note quoting an old clean verdict is a claim about the old reader.

## Standing numbers

`gen_vectors torrent --check` 96 rows / 0 failures (re-measured after the spec change) · `needs_check.py` 440 / 0 / 0 · `cite_check` 0 bad,
386 cites, 301 unverified vs a ceiling lowered to **301** (`tools/cite-baseline.json`, 8 closed by the coordinate fixes) ·
`gate_stats` on `tm-dev-EX.log`: `poison: none`, 0 parse aborts, 0 unresolved, 0 unattributed, 1 block = 1
open obligation.

Do NOT commit: `crates/ntx_merkle/**`, `crates/ntx_hash_msg/**` (C's, in flight), `crates/ntx_dht_wire/`,
`testdata/dht.rt`, `tools/gen_vectors.py` (DHT writer's).

## What comes next (measured, not assumed)

`ntx_hash_msg` is **already clean**: `hm-dev-E.log` ends `Build completed successfully` with no `found N errors`
line at all, `gate_stats` on it reads `blocks 0 · open obligations 0 of 0 · proof declarations that failed: 0 ·
poison: none`, and the crate prints `ntx_hash_msg passes its trial.` Its 41 proof declarations are all closed.
Its `proofs/Lib.antt` is modified-but-uncommitted, so it still needs the same two-target confirmation
(`:ntx_hash_msg.dev` **and** `:ntx_hash_msg.tests`) and its own commit.

`ntx_merkle` is the remainder of Task 10: 9 open rows plus the `ceil_div-mul-exact` helper, all in C's hands
(`mk-dev-CG.log`), and the four arithmetic ones now stand on one shared wall whose head symbol is the native
`bit_and`. Task 11 (`ntx_btmsg`) still has its two refusals; Task 12's DHT files (`crates/ntx_dht_wire/`,
`testdata/dht.rt`, `tools/gen_vectors.py`) belong to another writer and are never staged by me.

## Task 10 tail — the controller's, not C's (write `sabotage-mk.sh` once C's rows close, so anchors are stable)

Vector subcommands are named `merkle` and `hashmsg`, **not** `bep52` as the plan's Step 6 wording says
(`gen_vectors.py --help` lists `{bencode,dht,hashmsg,hkdf,hmac,magnet,merkle,sha1,sha256,sha3,sha512,torrent}`);
run both with `--check`. Merkle's targets are `//crates/ntx_merkle:ntx_merkle` and `:ntx_merkle_test` — there is
no `.dev`/`.tests` pair the way torrent_meta has them, so the gate's both-targets line has to name these two.

Step 7's two mutants, from the plan's revised list (the zero-fill, not an odd-node duplication rule — BEP 52
says "The remaining leaf hashes beyond the end of the file required to construct upper layers of the merkle
tree are set to zero", and `src/core/ntx_merkle.h:6-9` "zero-filled up to a power of two before folding"):

1. **hash the padding leaf instead of using the zeros.** The padding value reaches the tree through
   `crates/ntx_merkle/src/lib.rt:139, "ensures { result ≡ get_or xs.now i specs.zeros32 }"` and its `zeros()`
   arm at `:144`; mutate the fallback from `specs.zeros32` to the SHA-256 of 32 zero bytes. This is the
   plausible error, which is why the plan names it.
2. **hash 32 zero bytes as a short last leaf instead of hashing the data.** Mutate `leaf` so a short final
   block hashes the zero block rather than the data.

Both must produce `found ≥ 1 errors` — the contract catches them, or the contract is wrong and that is a
finding, not a pass. Restore byte-for-byte by sha256 before finishing, and no agent may be reading
`src/lib.rt` while the mutants are in place.

## Task 11 (`ntx_btmsg`) — do not trust the standing number

The crate's last verdict log, `/tmp/opencode/ntx/btmsg-VERDICT-1.log` (`blocks 2`, both
"`X` has goals that its tactic doesn't prove", poison none), was built **12-28 15:39**, while
`crates/ntx_btmsg/proofs/Lib.antt` was last written **12-28 18:47** — three hours and twenty-two minutes of
edits after the measurement. So "btmsg has 2 refusals" is a claim about a tree that no longer exists: the first
act of Task 11 is a fresh `bz.sh` build of both targets, and its block count is the number, not that one. The
log also prints no `Lib.antt:LINE:COL` coordinates, so it cannot even be attributed per declaration — same
class as device 19b (a row whose dependency failed prints a placeholder, not a verdict).

`btmsg-TEST-3-SABOTAGE.log` is a *deliberate* failure ("1 out of 1 test: 1 fails locally") and gate_stats reads
it as 0 blocks, which is correct: a code-side mutant dies in the test binary, not the proof checker. Task 11
therefore needs its own sabotage script, written only after its two rows close, and its mutant list must come
from the plan's corrected reading — the plan's "fast-extension 6/13/14" was overturned by the controller and is
NOT a spec to test against.

## Commit message

Drafted at `/tmp/opencode/ntx/commit-msg-task9.txt`, coordinates verified against `specs/Lib.antt`
(`:1168`/`:1169` the fold's base, `:330` `all_path_one [] = true`, `:341` `v1_path_ok [] = false`, `:943` and
`:1047` the two `cond (nilp fs) false` non-emptiness guards) and against the five pins' actual tactics
(`refl` for two, `grind (list-view-back)` for three — the draft said "five `refl` pins" and was wrong, so
check any factual claim in it against the file before `git commit -F`). Its first sentence asserts
"checks clean on both targets", which is **not true yet**: do not use this file until the gate prints
`found 0 errors` on both targets, or the message becomes a false claim in history.

## Resume point (2026-12-29 19:15, after the stop-and-push)

Pushed to `feat/rattle-rewrite`: `b7fcf1e` (spec correction), `9d49a00` (`gate_stats`), `ab12d37`
(merkle 11 → 7 rows), `d082bda` (plan rules + this checklist + the chronicle, which was gitignored and
untracked -- `.gitignore:61`).

Task 9 is **not** done: `//crates/ntx_torrent_meta:ntx_torrent_meta.dev` reported `found 10 errors`
(`tm-dev-FE.log`), of which `gate_stats` counts **2 open obligations** (`all_files-of-acceptable-table`,
`validate-returns-clause-shape`) and 8 text defects. Three agents are dispatched under the `antt` +
`rattle` skills (the plan now requires both at every task):

| who | role | scope | build? |
|---|---|---|---|
| A `ses_d3cfc11d9ffeguH6keLfxB6u2J` | **writer** | `proofs/Lib.antt` lines 5010-5600, the seven text defects | the only builder |
| B `ses_d3cfafe05ffeeZ6fEk7ph4WqoJ` | analyst | instrument `all_files-of-acceptable-table` -> `/tmp/opencode/ntx/prop/B-instrument.md` | no |
| C `ses_d3cf9bd5cffed1xtsE7NjNWgkv` | analyst | closer `validate-returns-clause-shape` -> `/tmp/opencode/ntx/prop/C-closer.md`, audits `applyCloser.py` | no |

Single-writer invariant: only A writes `proofs/Lib.antt`; B and C deliver patches, **I** splice them,
in order (A's region first, then the instrument, then the closer), one build per change. `applyCloser.py`
is staged, guarded, and read-only-verified; it must not be applied before the instrument is green.

Standing numbers to re-measure, never to trust: torrent_meta 10 blocks / 2 rows, merkle 7 rows
(`mk-dev-DT.log`, all open obligations, `poison: none`), hash_msg 0 blocks (log postdates the file),
btmsg unknown (its last verdict log predates three hours of edits -- build it before quoting a number).

The exit condition is unchanged: `found 0 errors` on both targets, then `make test CRATE=ntx_torrent_meta`,
`gen_vectors.py torrent --check`, `gate.sh`, `gate_stats` clean on the FINAL log, three sabotage mutants,
then commit and tick Task 9.
