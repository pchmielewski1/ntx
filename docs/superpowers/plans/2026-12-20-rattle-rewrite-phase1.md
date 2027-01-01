# ntx → Rattle, Phase 0–1 (toolchain + pure codecs) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a second Bazel module at `rattle/` that compiles and proves the pure half of `ntx` (byte maths, hashes, every wire codec) on this arm64 box through FEX, with the existing C vectors as the oracle.

**Architecture:** One Rattle crate per protocol area, each with `src/` (code + contracts), `specs/` (AnTT spec definitions), `proofs/` (invariants + answers). Nothing here touches a socket or a file: every crate is total, pure, fully proved, so a green `bazel build` is the whole correctness claim. The C tree stays untouched and is used only as a vector source.

**Tech Stack:** Rattle (`.rt`) + AnTT (`.antt`), Bazel 9.3.1 under FEX-Emu x86-64, Python 3 for the vector extractor. Rattle checkout `/home/user/Projects/rattle`, already bootstrapped.

**Spec:** `docs/superpowers/specs/2026-12-20-rattle-rewrite-design.md`

## Progress (resumed 2026-12-22)

Branch `feat/rattle-rewrite`. Sibling plans: phase 2 `docs/superpowers/plans/2026-12-22-rattle-rewrite-phase2.md`, phase 3 `…-phase3.md`, phase 4 `…-phase4.md` (written, not started).

| Task | Status | Commits |
|---|---|---|
| 1 FEX harness + spike | done, review not required by the earlier Task-1-only turn | `34358a1` |
| 2 `gen_vectors.py` + `testdata/sha1.rt` | done, review clean after fix round 1 | `b831d87`, `42a9e59` |
| 3 `ntx_bits` | done, review clean after fix round 1 | `6bd92bc`, `eeeeabf` |
| 4 `ntx_sha1`, `ntx_sha256` | done, review clean (Approved) | `5b8def2` |
| 5 `ntx_sha512`, `ntx_sha3` | done, review clean after fix round 1 | `af65ccc`, `b83a77a` |
| 6 `ntx_hmac`, `ntx_hkdf`, `ntx_rng` | done, review clean after fix round 1 | `c03fe9b`, `5992a30` |
| 7 `ntx_bencode` | done, review clean (0 Critical/Important, 2 Minor + 4 Nit) | `c622607` |
| 8 `ntx_magnet` | done, review clean after fix round 1 (0 Critical/Important) | `705d701`, `5af9b22` |
| 9 `ntx_torrent_meta` | done — proved, tests executed, sabotage caught | `9f7d6a4` |
| 10 `ntx_merkle` + `ntx_hash_msg` | proved — both crates CLEAN on both targets; tests, vectors, cites, sabotage green | `c652a6d` |
| 11 `ntx_btmsg` | done — BEP 3 framing, the ten builders, the handshake gate | `5cf57bb`, `a3d246a` |
| 12 `ntx_dht_wire` + `ntx_dht_rt` | **open / WIP** — wire crate + DHT vectors committed; Task 12 is not closed. Last CLEAN `dht-wire-build4.log` failed `ntx_dht_wire.tests` (`found 3 errors`, all `loop-k-preserved`). After that stop, test helpers were rewritten to running offsets and the rewrite was **not** re-measured. `ntx_dht_rt` does not exist. Tests not executed. Sabotage not run. | pending this wrap-up commit |
| 13–16 | not started | — |

Task 12 wrap-up 2027-01-01 (operator: stop, document, commit, push; further work is theirs). Spec follows C / `docs/protocol.md` DHT (XOR+memcmp, 16-bucket nibble `(id[0]^self[0])>>4`), not the plan brief's NodeId `Ord` / highest-set-bit table. Wire crate: `rattle/crates/ntx_dht_wire/` (`lib.rt` 1561 lines, `tests.rt` 593, `proofs/Lib.antt` 5448). Vectors: `rattle/testdata/dht.rt` (1677 lines) via `gen_vectors.py dht`; earlier `--check dht` reported `64 rows, 0 failure(s)`. `.dev109` printed `ntx_dht_wire passes its trial` — that is not a verdict. Last measured CLEAN: `/tmp/opencode/ntx/dht-wire-build4.log` rc≠0, tests target `found 3 errors` at `tests-nodes_of_cmp` / `tests-nodes_match` / `tests-peers_match` (`loop-k-preserved`). Library CLEAN after those test-target failures was not independently confirmed. Build2 earlier showed bencode both targets and testdata progressing after the `sec: 4294967399u32` overflow was fixed (`v6-all-ff` now uses last `uint32_t` second). Bencode `decode` some-ensures uniqueness is in the same uncommitted set; last rebuild that included it was `dht-wire-build2.log`. GitNexus MCP: `Repository "nanotorrent" not found`. Resume: re-run `bash /tmp/opencode/ntx/bz.sh /tmp/opencode/ntx/dht-wire-build5.log build --keep_going --jobs=6 //crates/ntx_dht_wire:ntx_dht_wire //crates/ntx_dht_wire:ntx_dht_wire.tests`, then tests, sabotage, then `ntx_dht_rt`. Do not treat `.dev` as CLEAN.

Task 3 closed 2026-12-22 (fix round 1/5): the four truncation asserts now pin the boundary — `be16(&[0xff], 0)` is `None`, the `be_at` cases are `None` at `at + n = len + 1` for every width and `Some` at `at + n = len` (`(4,4)`, `(5,3)`, `(6,2)`, `(7,1)`), so a reader too strict and a reader too lax both die. The asserts are now executed: `rattle/crates/ntx_bits/BUILD.bazel` has `rattle_test(name = "ntx_bits_test", crate = ":ntx_bits")` and `make -C rattle test CRATE=ntx_bits` runs them (9 passed; a flipped expectation fails the target, so the runner is real).
Task 4 closed 2026-12-23: `digest`'s `ensures` is the spec-side Merkle–Damgård equation (`≡ specs.final_bits data.now` over spec-only `md`/`compress`), so a wrong round function cannot build — it refused a real one while writing. All 26 KAT digests were recomputed independently with `hashlib` and the published 0/3/56-byte and million-`a` values are exact; the length set covers 0, 1, 55, 56, 63, 64, 119, 120, 127, 128, 10⁶. The vectors are a `rattle_library` at `rattle/testdata` because `.rt` has no inclusion mechanism.
Task 5 closed 2026-12-23 (fix round 1): Keccak's π is anchored at theorem level — `pi_from-formula` is FIPS 202 Algorithm 3 verbatim and `permutations-zero-lane0` pins the published constant `0xf1258f7940e1dde7`, so the code-and-spec-wrong-together class that shipped the double-rotation bug can no longer re-prove clean. All 101 KAT digests re-derived against `hashlib` and the compiled C; the 128-bit SHA-512 length field is pinned in spec. Two of the original review's cite prescriptions were themselves wrong and the fix overruled them: FIPS 202 has no `ROTL` symbol (cite §3.2.2 Algorithm 2's rotation instead), and FIPS 180-4 §6.5 has no subsections ("§6.5, exception 2").
Task 6 closed 2026-12-23 (fix round 1): HMAC's `ensures` is RFC 2104 §2's equation over the hash specs' own one-shots and HKDF's `expand` is §2.3 whole, so wrong pads, a missing long-key hash or a dropped `T(i-1)` cannot build — all three mutants died at the theorem check, including the 255->256 ceiling a test-only gate would have missed. All 291 KAT values re-derived against stdlib hmac plus an independent RFC 5869 chain; the 64-byte-width vectors are labelled derived (compiled `ntx_sha512_oneshot` + CPython + OpenSSL, three independent codebases) and the C-tree only offers sha384. The wrong-prk refusal rows are real, contract-sourced and labelled as such.
Task 7 closed 2026-12-24 (review clean, no fix round): the flagship's `None`-half is what makes hostile-input acceptance a theorem, and it needed a correction to this plan. **Standing amendment for Tasks 9-16:** a top-level parser's literal `None -> ¬ ∃ (v n : _). specs.decodes bytes v n` is unsatisfiable whenever `decodes` is a prefix relation — a trailing-byte refusal decodes a prefix, so the clause would be false of any correct parser. State the top-level `None` half through a whole-input predicate (`specs.complete` here, over the parse the buffer actually permits) and keep the literal form where it is true: on the internal whole-buffer scan (`ntx_bencode/src/lib.rt:220-227`). Two further plan-wording departures, both reviewed and accepted: the recursive call is bounded by fuel rather than an `abbrev pub decode-size` measure, and `encode-decodes` is restricted to `encodable`/`windowed` values because `i9223372036854775808e` encodes and is refused (`src/proto/ntx_bencode.c:61`, `:79`). `Value` needs `#[derive(Drop)] #[total]` plus `Value-impl-Drop-drop-size = specs.count_nodes` to be droppable in total code at all (`rattle/docs/REFERENCE.md:421`) — carry that to every crate that grows a recursive type.
Task 8 closed 2026-12-25 (review clean after fix round 1): the round caught a defect class this plan did not anticipate. **Standing gate for Tasks 9-16:** every parser's `None` half must be **conclusion-style and falsifiable** — `result ≡ None -> ¬ valid …`, never `¬ valid … -> result ≡ None`, which its own `some` clause already entails. Task 8 shipped the entailed direction and `make prove` passed an always-`None` parser (exit 0, no axiom); only `make test` caught it. So every parser task's sabotage list must include an **always-return-`None` mutant that the PROVER kills**, with quoted goal text on a `local` action, not merely a failing test. Two further repairs from the same round: five invented or misattributed cites (RFC 3986 §2.1 and §2.4, RFC 4648 padding, §3.2/§3.3, one C line number) plus three the review missed, and `btmh` is BEP 9, not BEP 52 — only `1220`, `ws=` and `as=` come from no standard. A crate-wide `ensures none` audit found magnet's was the only vacuous site of seven. Two plan errors, corrected here rather than in the task text: `test/run_magnet.sh` contains no URIs (it is a live-network smoke helper taking the URL as an argument), so magnet's vectors come from `test/t_magnet.c`'s inline cases plus the BEP 52 manifests and an authored hostile set; and the three pinned-API divergences from the C were adjudicated in the task — the plan's `trackers: Vec<Vec<Vec<u8>>>` tiers carry the C's single flat list as one tier, the C's `32`-tracker and `512`-byte caps are buffer limits and not format rules (divergent rows labelled contract-sourced), and the C's `trunc20(ih_v2)` fallback for a `btmh`-only URI is a proved named thing with its own KAT row because handshakes need that exact value.
- Deferred minors (do not block Task 4): `be16`/`be32` contracts use `% 2^width` rather than bare `be_of`; `fold_bits` has no `-- mirrors` cite; unused import of `count_byte-returns-then-stop-len-clause-misses-goal`; bare `make -C rattle test` (default `CRATE=spike`) has no `rattle_test` target yet — name `CRATE=` explicitly, or give `spike` a test target before the Task 16 gate.

Measured on this box (Task 1): cold `make prove` 1137 s under FEX; warm invariant recheck ~7 s; sabotage caught in ~12 s. Dev spike binary 86560 bytes (`.size-baseline`).

## Global Constraints

- **Read the `antt` skill's tables before writing AnTT text, and read the FIRST SENTENCE of a refusal before adding anything to a `grind` list** (added 2026-12-29, Task 9, after 24 open errors had been attacked by citation-list growth for a day): load both skills by name -- `rattle` for the crate/Bazel/contract side, **`antt`** for the proof checker itself (`skill` tool; base dir `/home/user/.agents/skills/antt`). The checker is not Lean or Agda and the skill says so in its own words: *"Lean and Agda habits give wrong text often, so read the tables below before writing."* The tables that decide whether a goal closes are **`Definitions are shut`** (a shut call is an unknown to `grind`/`omega` too -- the `unfolding` line goes under the signature at the signature's column; outside its module only `unfoldable pub`/`abbrev pub` may be opened, otherwise take its lemmas), **`Which tactic`**, **`Habits to drop`**, **`Common errors`**, **`Two kinds of ℕ`** (native vs `std.Nat`; mixing them is a `TypeMismatch`, and `length`/`take`/`drop` come from `native.List` with the `lengths`/`elements` sets), and **`At a limit`** -- where the Rattle note matters: `bazel run //PACKAGE:NAME.dev` stands for `antt check --allow-holes`, and *"the step limit can't be raised"*, so a `stopped at its own limit` refusal is answered by giving the call LESS (`only (…)`, lemmas with arguments, a step stated as its own lemma), never by a flag. Then the loop rule, quoted: *"Read the first sentence of a refusal: it mostly says what to write, such as a `use` line, an `unfolding` line or a missing clause."* Every one of this plan's walls that was solved by intuition was solved later by that sentence -- `cond`/`eqb`/`length` "cannot be unfolded here: take it out of this `unfolding` and use a lemma about it" was refused by four builds before anyone read it, and the shape it asked for (`Bool-decide`, a stated equation) was in the text. **Order of work at an open goal: (1) first sentence of the refusal, (2) is the definition even open (`unfolding`), (3) is the fact an equation or an implication with an unstated antecedent, (4) only then touch the citation list.**
- **A cited contract proposition is an atom to `grind`, never a rewrite rule; only a stated equation rewrites** (added 2026-12-29, Tasks 9 and 10, measured in `ntx_merkle`): citing `known.pow2.ensures.value` with `pow2` and `log2` on the `unfolding` line still left `2 ^ known.log2-e.result` a free atom, because citation makes a hypothesis *available*, it does not decompose it, and `unfolding` an abbreviation does not make an opaque native interpret the hypothesis's contents (`log2`, `bit_and`, `/`, `^` are opaque even on closed numerals). So the quantity a goal names gets **one stated equation** in the shape the goal prints, proved from the records -- and whether a named proposition *is* that equation is testable at the kernel by assigning it directly as the proof term (`= known.pow2.ensures.value`): if it typechecks the equation is usable, if not the checker prints both types and the proposition's real content stops being guesswork. Thirteen records cited at a goal that wants one equation is thirteen atoms and no rewrite.

- Every crate root starts with `#![targets("x86_64-linux")]`.
- Every Rattle/Bazel invocation goes through `rattle/fex.sh`. Never call `bazel` directly on the host, never with a sandbox: `--spawn_strategy=local` is required or FEX cannot reach `/tmp/1000.FEXServer.Socket`.
- Never install bazel, rust, node or rattle on the host. Never `npx`/`pnpm dlx`. Never SSH to .108 for this.
- Never `proved = False`, `unproved`, `unproved_tests` or `axioms = [...]` in any crate in this phase. `make prove` fails if the verdict names an axiom.
- Every crate that has `#[test]` functions also declares `rattle_test(name = "<crate>_test", crate = ":<crate>")` in its `BUILD.bazel`, and `make -C rattle test CRATE=<crate>` must pass. `katest` only proves `NAME.tests`; it never runs an `assert!`, so a crate is not done until its test target has been executed and one flipped expectation has been shown to fail it.
- Never weaken an `ensures` or strengthen a `requires` to close a goal. If a goal will not close, report its name and why.
- A sabotage is only evidence when the compiler's own failing text is shown. Rattle caches a theorem by content hash, so a mutant can come back `exit 0` off cache: force the rebuild (clean that crate's outputs, or mutate to a value never built before) and paste the error text naming the goal. An exit code alone is not a sabotage result.
- Proofs relate code to spec; only the vectors catch code and spec being wrong together. Every crate's KAT run must cover the boundary its own spec is most likely to get wrong, and a KAT failure is investigated against the C tree and `hashlib` before any contract is touched.
- **Theorem cache (toolchain-generated records, `*.theorem.cache/*.oantt`): a grep hit is evidence, a null never is** (added 2026-12-26, corrected twice the same day, Task 9): these files are **binary**, so every grep needs `-a` (without it GNU grep prints "binary file matches" and suppresses all matches -- a null that means nothing). Even with `-a`, field labels are interned separately from record names, so `grep -ahoE "<decl>-known-[0-9]+\.<field>"` **hits for some fields and misses others that genuinely exist**: `hybrid_ok-known-21.after-match-dict_get` and `tables_agree-known-4.files_eq` hit, while `align_ok-aligned` -- a field the checker had just named, on a goal that had just closed -- gave zero hits across the whole cache. A dotted `known` grep may suggest, never conclude. To **establish** that a call has (or lacks) a record use the textual item inventory: `strings -n 4 *.oantt | grep -oE "passes pub item <caller>-[a-zA-Z0-9_.-]*"` -- a call bound in a statement appears as `<caller>-<callee>-<binding>` with its `-requires`/`-requires-goal` items (`hybrid_ok-align_ok-aligned-requires-goal`), and a field name is finally confirmed by the checker's own "`X` has no field `Y`; its fields are ..." error. Two controller conclusions needed re-examining under this: "field attribution is not serialised" (false -- from a no-`-a` null) and "the tail `align_ok` call has no record" (true, but the grep offered as its proof could not have hit; the sound evidence is the absence of any `hybrid_ok-align_ok*` item). The cache is bazel output from the last successful theorem run: re-derive after editing `src/lib.rt`, and treat a cache older than the tree as trustworthy for names, indicative only for `known-N` indices.
- **A call whose value *is* a match arm gets no call record -- bind it** (added 2026-12-26, Task 9, measured): in `hybrid_ok`, `Some(Value::List(xs)) => align_ok(xs.as_slice(), ps)` left the callee's answer a free atom to the prover -- no record, so no `ensures` to read, and the model set it to `false` against a spec side of `true`. Writing `let aligned = align_ok(xs.as_slice(), ps); aligned` **inside the arm** gave it one (the checker names the field `align_ok-aligned`, and `strings -n 4 *.oantt | grep -oE "passes pub item hybrid_ok-"` shows `hybrid_ok-align_ok-aligned-requires-goal`). The other shape, `let aligned = match ... { ... => align_ok(...) }`, binds the **match**, not the call, and did not work. Binding is behaviour-preserving -- same value, same order, `ensures`/`requires` byte-identical -- and is the sanctioned fix when a goal's only obstacle is that the prover cannot see a callee's contract; a goal that needs it is a missing handle, not a false contract. Reverting the binding must redden the goal, and that is the check that it was the obstacle.
- **Falsifying a hypothesis means deleting the thing, not unciting it** (added 2026-12-26, Task 9): a `let` that no `grind` list cites is **still in the local context**, so removing its citation changes nothing and yields a false "inert" verdict -- three of these were reported before the round was redone by deleting the bindings themselves, which is how `av2` was found load-bearing (4 -> 5 without it) and the callee contract found genuinely unnecessary. Same for a source edit: revert the edit, do not remove its citation.
- **A falling `error:` count is not progress until the file is known to have elaborated** (added 2026-12-26, Task 9): three builds reported `found 1 error` because of **parse errors inside the first `elim` arm**, after which the later arms were never elaborated at all -- so the missing goals were unseen, not proved. Before believing any count drop, grep the log for parse/`expected`/syntax text and attribute every remaining `-->` line to a declaration **by name**; a count that drops without the names changing is the count you should distrust. Same reason a `has goals that its tactic` count is read on `src/lib.rt` and `src/tests.rt` separately from `proofs/`.
- **Deleting an open declaration tells you what is resting on it -- and that is not the same as poisoning** (added 2026-12-26, Task 9): removing `entries_ok-cong`'s declaration, or its `default_tactic` member, or swapping its proof for `ap` while keeping statement/`unfolding`/ruleset byte-identical, each surfaced **24** `has goals that its tactic` obligations in `src/lib.rt`/`tests.rt` against a control of 4/4/0. Two readings fit and they need different fixes: the lemma really is load-bearing (it *is* a `default_tactic` member, and the ruleset never announces which rule fired), or the declaration silently failed to elaborate and the 24 are simply what its absence costs. **Distinguish them before calling it poison**: capture the full log, check whether the declaration's own error block exists, and check whether the 24 are tactic obligations. A green count that depends on a lemma whose proof is one of the open goals is a count resting on an unproved fact -- say so rather than counting it as closed.
- **Report the `error:` *kinds*, not only the count** (added 2026-12-26, Task 9, found by the controller in a state the implementer had reported as three grind refusals): `grep "^error:" | sort | uniq -c`. Only a small vocabulary is a *proof* failure -- "`X` has goals that its tactic doesn't prove", "`grind` found no proof", "list a lemma about the terms that it did not look into". **Anything else means the file did not elaborate and no count from it may be believed**: in the accepted state, two of the three "hard" goals in `proofs/Lib.antt` were `a dimension (0, 1 or an interval variable) is expected here` caused by **two missing commas in a `grind (...)` citation list** (`br is_dict-Int x` parsed as an application of `br`), so the arms' entire citation list was misapplied and their real difficulty was unknown. Verdicts like "needs a new idea" must never be issued from a build containing an unexplained error kind; and a lemma dismissed as "proved but not load-bearing" on such a build was never actually tried.
- **Read `found N errors`, not the block total, when a build compiles the crate twice** (added 2026-12-26, Task 9): `rattle_library` builds `proofs/` once with `--tests` and once without (`bazel/proofs.bzl:247,:252`), so one log can print `found 38 errors` and `found 39 errors` and hold 77 blocks. Quote the per-pass numbers and name the target, or a number from the other pass becomes the crate's.
- **`unfolding` accepts only names that are in scope, and an empty one drops the file** (added 2026-12-26, Task 9, measured): code-side definitions (`dict_get`, `as_slice`, `is_padding`) and the function under proof's own name answer `is not in scope`, so an `unfolding` line is not a way to name a concept -- take the names from what the checker lists. And `unfolding` with nothing after it is a parse error that aborts the file: one build reported 3 blocks where 26 existed, i.e. 23 obligations silently unexamined. A build whose count fell below the number of declarations you can enumerate is not progress (`cc734bb`).
- **A green `overflow_sub` obligation *is* the proof that a machine subtraction cannot underflow -- so a guard added for an obligation that did not need it is unforced code** (added 2026-12-26, Task 9): when fuel guards are added to make three such obligations provable, revert each guard alone; if the obligation stays green the guard was decoration, and neutering the obligation's own declaration with bare `grind` (no arguments -- `X known = grind`, 51 in-repo exemplars, e.g. `ntx_bits/proofs/Lib.antt:50`) shows whether the proof or an ambient rule closed it. Keep a guard only when removing it reddens the obligation, or when it changes a value the spec dictates.
- **One unresolvable `crate.needs` import makes every declaration in the file look proved** (added "
2026-12-26, Task 9): the unresolved-name error lands at the import line, which is outside every "
declaration's source range, so no obligation is attributed and a build reported 23 blocks where 26 "
existed, all of them "proved". Before attributing any proof attempt to anything, count unresolved-name "
errors and require zero -- `grep -c "is not in scope\|has no \|cannot be named from here"`; a build "
that fails to resolve an import has proved nothing."
- **An obligation the ruleset closes with no citations is *ambient*, not proved -- declare it and label it** "
(added 2026-12-26, Task 9): when a declaration's proof also succeeds as bare `grind`, nothing in its own "
contract record was needed, so it must not be counted as a proof; but **deleting the declaration is worse**, "
because then nothing checks the obligation at all and a future code change goes unexamined (that silence is "
the whole reason `rattle/tools/needs_check.py` exists). Keep it declared, report it as `ambient`, and keep it "
out of the proved tally. Bare `grind` is the floor of neuters: below it there is no probe that can attribute "
further, so say "ambient" rather than inventing one.
- **Falsify one change at a time -- a batch reversion tests the batch, not the change** (added 2026-12-26, "
Task 9): three fuel guards were reverted together and the crate stayed green, which was read as "the guard "
is decoration"; reverting one alone, with the other two in place, turned two obligations red and proved it "
load-bearing. Related terms are one model, so a per-change verdict requires a per-change reversion, and "
"decoration" is only established by the survival of *its own* reversion.
- **For a walk that compares a prefix, the congruence you want is the *snoc* form, not the append form** (added 2026-12-26, Task 9, after the checker refuted mine): `paths_eqb xs ys → paths_eqb (xs ++ xs') (ys ++ ys') → …` is **false** -- counterexample `xs = ys = []`, `xs' = [] ∷ []`, `ys' = []`, since appending lists of different lengths breaks the pairwise shape. What closes a `-loop-i-preserved` goal is the snoc congruence (`paths_eqb-snoc`, `files_eqb2-snoc`: equality is preserved by appending one element to both sides) together with the invariant's own `≡ true` hypothesis named as an instance, and the false arms go structural. A `length` equation is no substitute for that instance: `files_eq` needed `files_eqb2 (take i a) (take i b) ≡ true` in hand, not `length (take i a) ≡ length (take i b)`.
- **Compiling without proving is a supported diagnostic, not a forbidden marker -- and it is never the gate** (added 2026-12-26, Task 9): `bazel/proofs.bzl` compiles a crate with `--unproved`, `rules.bzl:16` says plainly that *building an unproved one proves nothing, and nor does building a library with `--output_groups=code`*, and `.dev` (`bazel/dev.bzl`) is a trial that does not link the proofs. Using any of those to **execute a KAT table while obligations are open** is legitimate and worth doing, because a table that never ran our code hid a constantly-false `v1_path_ok` for sessions; but it is a diagnostic only: the run must be reported as table-executed-under-a-diagnostic-build-with-N-modules-unproved, `make test CRATE=` remains the gate and must not be called passed, and **no `proved = False`, `unproved` or `unproved_tests` may ever appear in a commit** -- the moment the diagnostic is committed it becomes the thing the plan forbids.
- **An "intentional extra strictness" that no input can satisfy is a defect, not a divergence -- ask whether the two sides can ever agree** (added 2026-12-26, Task 9, controller's own overturning): `tables_agree` was banked as a *deliberate* divergence because it compares `spec_root` where `src/core/ntx_torrent.c:417` compares path and length only. But `v1_entry` (`specs/Lib.antt:385`) always yields root `None` and a v2 tree leaf always yields `Some`, so `spec_eqb`'s third component makes the comparison **unsatisfiable** and every hybrid torrent is refused. Strictness is only a choice while some torrent can pass it; before accepting a "we are stricter than the C" explanation, exhibit one input that satisfies the extra check, and if none exists, the check is wrong. Same discipline as a FALSE bucket call, one level earlier.
- **A falsification whose block count collapses is a broken file, not a result -- and no script may write a whole file from a copy read earlier** (added 2026-12-26, Task 9): a build reported **3 blocks where 34 existed** because its first error was a parse error ("this line starts at column 1 ... the `(` opened at 2674:9 is still open") -- when a file stops parsing, everything after it is unexamined, so "fewer errors" means *unseen*, never *proved*. Every falsification build therefore reports blocks, **parse aborts** and **unresolved-name counts** beside the deletion, and a count that falls by more than the number of things removed is a broken file: repair, rebuild, then claim. Separately, in the same round a scripted whole-file write restored from a stale snapshot **ate a completed edit** (three lemmas left declared but cited nowhere, `grep -c FALSIFIED` back to 0), so: edit in place on the current bytes, re-grep for the marker the script was supposed to add and quote that grep, and `git commit` a wip after every verified batch -- an uncommitted round is a round that can be silently deleted.
- **Measure both targets in ONE `--keep_going` build, or the "crate" number you report is the tests number** (added 2026-12-26, Task 9): without `--keep_going` Bazel stops at the first failing action, so the library's proof report never prints and the only report in the log belongs to `NAME.tests`. Every earlier "lib" log in this phase was in fact the tests report. The command is `./rattle/fex.sh build --keep_going //crates/X:X` and the report must quote **both** `found N errors` lines, target named (Task 9's real pair: lib 32, tests 34 -- controller-measured).
- **The three-attempt limit is on blind retries, not on progress -- and the count is reported** (added 2026-12-26, Task 9): stop at three attempts when the checker repeats itself. An attempt where the checker names a **new concrete instruction** (a citation, a field list, a type mismatch) and the term **checks** is information, not a retry, and may continue past three provided each attempt is logged with the checker's text -- and say how many attempts the row took. What is forbidden is grinding the same refusal a fourth time and calling it diligence.
- **Dump the model before touching a tactic, and compare block multisets rather than counts** (added 2026-12-26, Task 9): every real defect in this phase (`v1_path_ok` constantly false, the `meta version` false accept, the unsatisfiable `tables_agree` root comparison) came from reading the model the refusal prints, and a batch that went straight to `let`s and instance citations closed **zero** rows in seven builds. So per open goal: print the model, bucket FALSE / NOT-SHOWN / MISSING-FACT / PHANTOM, then act. And measure progress as a **multiset of (kind, unopened-term set) per block**, location ignored: counts can stay 66/66 while a block's terms change, which is how a citation that actually did something is mistaken for a no-op -- and the reverse is how a false "block set identical" claim survives a commit message. Term lists must come from a log dump, never from memory.
- **A green count resting on an open lemma is the worst result a proving round can produce -- run `rattle/tools/gate_stats.py` on the log (added 2026-12-27, Task 9):** citing a declaration whose own tactic failed makes the blocks that depended on it disappear, so the count improves, `unresolved names` stays 0, and nothing tells you the proof is hollow. Task 9 measured this: deleting two refuted lemmas changed 22 blocks. The tool reports blocks, kinds, **parse aborts**, **unresolved-name errors**, the declarations that failed, and **POISON** (a proof cites a failing declaration), exiting 1 on any of the three; the gate step is `python3 rattle/tools/gate_stats.py LOG --crate rattle` with `poison: none`. It resolves each failing declaration from the source at its `-->` location, so it is only valid on a log from the current bytes -- the same rule as any name-based check here.
- **`test_deps` reaches a crate's tests, not its proofs -- and the KAT table's generated module is not its file name (added 2026-12-27, Task 9):** `rules.bzl:417-420` adds `test_deps` to `deps` only for the tests variant, and the theorem action reads `ProofInfo` from `deps` (`proofs.bzl:78-84`), so a proofs file cannot import what only tests name. `Rattle.testdata.torrent` does not exist: the built `testdata` crate exposes `Rattle.testdata.types`, `.contracts`, `.specs` (verified by `strings` on `bazel-bin/testdata/testdata.typing.cache/*.oantt`), and `EachItem` exists nowhere in the toolchain. **Never add a data crate to `deps` to fix that** -- `tests/runner/README.md:47-49` is "Tests don't ship", and the table would then ship in the library's dep graph. Report it to the controller instead.

- **A goal that goes quiet in `.dev` is not closed, and a deletion test cannot tell the difference (added 2026-12-27, Task 9):** a `rw` that failed to *elaborate* made its row disappear from `bazel run …name.dev -- --only PREFIX`, and the row's deletion falsification then "passed" -- deleted: goal gone; restored: still gone. Only the verdict build exposed it (`gate_stats.py` reported `UNRECOGNIZED KIND`, exit 1). `.dev` gives no verdict at all, so: iterate in `.dev`, but **record a closure only from a `--keep_going` verdict build of both targets, and run the deletion test in that same build class**. A tactic that does not typecheck silences its goal exactly as effectively as a proof that does not exist.
- **When `grind` refuses with `the goal is not yet determined — it mentions ?1`, that is not a free variable, it is an `abbrev` that computes away (added 2026-12-27, Task 9, `~/.agents/skills/rattle/references/errors.md:30`):** `length`, `take`, `drop`, `get_or` and *your own* `abbrev`s are evaluated, so a `_` in that position is never solved -- write the argument. On this crate the key that "was free in the model" is `k_piece_layers`, `abbrev pub` at `specs/Lib.antt:177-178`, nameable anywhere; the earlier verdict "the key is not in the state record, its fields end at `target`" conflated record fields with top-level spec abbreviations. Before freezing a row as needing an unnameable witness, check whether the term is a `pub abbrev` in `specs/`.
- **For a row whose name never prints, falsify by neutralising the tactic at the checker's own `file:line:col`, never by deleting the declaration (added 2026-12-27, Task 9):** a closed obligation inside a declaration that still carries frozen goals prints nothing -- `grep -c <goal-name>` is `0` in the green log *and* `0` in the sabotage log, because the checker prints the caret line of the failing tactic, not the declaration's name, and not at all when the tactic wraps to a second line. Deleting such a declaration is not just unavailable, it is **unsafe**: it orphans the declaration's `crate.needs` import, and an unresolvable `crate.needs` import is the mechanism that makes every declaration look proved. So the instrument is tactic-neutralisation -- set that row's tactic to `grind (known)`, rebuild in the verdict class, and require the expected `+N` per target with the returned blocks identified by the printed `file:line:col`. Verified on `9a732d6`: three sabotaged tactics at `Lib.antt:2681:3`, `:3325:3`, `:3334:3` each appear exactly twice (once per target) in the red log and zero times in the green one, `23 -> 26` per target, restore `--diff` `IDENTICAL: True`.
- **State a route lemma in the shape the goal's term has, not the shape that is easiest to prove (added 2026-12-27, Task 9):** a lemma over `pre ++ [ f ] ++ post` **cannot fire** where the argument is an opaque *variable* list -- `unfolding` is a no-op on a variable, there is no cons head to unify against, and `_` in that position is undeterminable. Measured on `addr_end-returns-then-first-ps`: `addr_end-over-of-guard` (append form, true as stated, proved green standalone) was refused as inert -- ``error: `addr_end-over-of-guard` was not used so far: list it with the arguments that you mean … to apply it backward from the goal, try `search` with it`` -- because the goal's term is `file_metas_of known.args.fs.now` and `known.args.fs.now` is the callee's own parameter. The usable form is the one that matches the loop record: **take/drop accumulator shape** (`drop i fs ≡ fm ∷ rest → … addr_end (file_metas_of fs) ps`), the same shape that closed `addr_end-loop-i-preserved`. Two corollaries: prove the lemma standalone first and *then* check it fires (a green inert lemma is a measurement, not a closure), and a declaration may only call a lemma declared **above** it -- declaring `addr_end-over-of-take` above its premise `addr_end-over-of-guard` produced `error: … is not in scope`, the file did not elaborate, and the run printed `found 22 errors` with `failed decls 6`, which reads as progress and is not (`gate_stats`' `UNRECOGNIZED KIND` was the only thing that caught it).
- **Before declaring a checker capability missing, grep the toolchain corpus for the idiom (added 2026-12-27, Task 9):** a row was escalated as a toolchain limitation -- "a proved lemma with premises cannot be applied where the arguments are the row's own index and element, the checker rejects invented names" -- and it was wrong. The corpus applies lemmas **inside the grind list, positionally, with `_` holes**: `grind (finished it.args.radix _ _ it.args.digits.now grind it.loop-index.invariant)` (`library/core/proofs/Values/Radix/Answers.antt:209`), and on a loop row specifically, `grind (by_lanes, at_map g.T-CastLane.cast it.to_array-from.result it.loop-i.i _ it.element-from.is)` (`library/core/proofs/Numbers/Simd/Floats.antt:47`). Loop invariants are **applied**, with a range guard and conjunct projections: `let earlier = it.loop-i.invariant or j within right in` (`library/core/proofs/Numbers/Elementary/NarrowLanes.antt:425`), `it.loop-i.invariant.1`, `let (so_far, counted) = it.loop-i.invariant in` (`library/std/tests/text/shown/proofs/Lib.antt:36`), and a tactic is passed as an argument to discharge a premise -- `it.loop-i.invariant or i within right (inl grind_qf)`. Copy a corpus shape before concluding the checker cannot do something; the refusal "was not used so far: list it with the arguments that you mean" is an instruction, not a dead end.
- **An error kind outside the obligation set means the block count is not a work measure (added 2026-12-27, Task 9):** an ill-typed invariant conjunct took the crate from `found 30 errors` / 60 blocks to `found 25` / 50 -- **ten rows silenced**, and a reader counting errors would have called it progress. `gate_stats.py` now fails the build on it (`UNRECOGNIZED KIND`), because the checker refuses open obligations in a closed set of shapes and anything else is the file not elaborating or a tactic being inert. Never report a falling block count as progress: `gate_stats.py --diff OLD NEW` decides.

- **A citation whose coordinate no machine checks is a claim, not a check (added 2026-12-27, Task 9):** `make -C rattle cites` (`rattle/tools/cite_check.py`) verifies the cites whose comment quotes the target immediately after the coordinate -- zero line of slack for a one-line cite, one for a range -- and reports how many quote nothing rather than counting them clean. It exists because a batch deleted thirty lines from `src/lib.rt`, remapped the coordinates by hand, and shipped a cite to `:1510` when the clause had moved to `:1520`, labelled "verified". **Going forward, a new citation into the C or into this crate's code must carry an adjacent quotation**, so that `cites` can check it: `src/core/ntx_torrent.c:417, "if (strcmp(paths[i], files[j].path) != 0 || lens[i] != files[j].len)"` is a check, `src/core/ntx_torrent.c:417` alone is a hope. Never treat `0 bad` as "the cites are right" -- read the `quote nothing` count beside it.
- **A claim the C never makes is not a theorem to be chased (added 2026-12-27, Task 9):** before buying more proof attempts on a stubborn obligation, ask what the C says at that point. A read-only audit of `ntx_torrent_meta`'s 27 open rows (sixteen builds had closed zero) found a private comparison helper no crate called whose contract claimed more than the C's comparison does (`file_eq`/`files_eq`, deleted on `ntx_torrent.c:417` plus `:290-292`), and a doc comment claiming the C checks file alignment when `grep -rn "% *ps\b|off %" src/core/` returns nothing. Deleting an over-claim the port invented is not weakening a contract the C makes; those two categories must never be conflated, and the C citation is mandatory either way.
- **A KAT table's data-range claims belong in the test code, because a proofs module can never *name* a test-only crate's constant while grind computes it fine through a call (added 2026-12-27, Task 9):** `assert!(TORRENT_KATS.len() == 95)` proved with no `ForTests` help, yet `from Rattle.testdata.torrent use TORRENT_KATS` fails -- `Rattle.testdata.torrent` does not exist and no import reaches a `test_deps` crate. So a `for kat in TABLE` loop that never down-casts and never accumulates into a checked integer generates **no** `ForTests` obligations: every green crate (`ntx_sha256`, `ntx_bencode`, `ntx_magnet`, `ntx_hmac`) has no `proofs/ForTests.antt` at all. Two corollaries: compare a wide table field against a narrow code field by **up**-casting the code side (`kat.piece_length == m.piece_length as usize`), never by down-casting the table (`m.piece_length == kat.piece_length as u32`), which both raises a range obligation and truncates so a table value of `2^32 + 8` would compare equal to `8`; and bound an accumulator with a loop invariant that reaches grind through the call, or count with a `Vec` and assert on `len`. Never fix this with `BUILD.bazel`, `unproved_tests`, or a `given` carrying an unproved hypothesis.
- **A guard outside the `if len > 0` branch it protects is a defect, not an obligation (added 2026-12-27, Task 9):** `addr_end` refused on `first > U64_MAX / ps` for *every* file while writing `end` only when `len > 0`, so a trailing empty file turned a representable `end` into `None` against its own `ensures`; the C computes `addr_end` only under `if (len > 0)` (`src/core/ntx_torrent_v2.c:92`), which is both the proof that the guard belongs inside and the citation that licenses the one-line fix. Counterexample to run, not to trust: `ps = 2`, `fs = [len = U64_MAX, len = 0]` gives code `None` and spec `Some U64_MAX`. When grind's model looks impossible, check whether a loop accumulator is **free** in it (there: `loop-i.first = 1` with `ps = 1`, where the guard is unreachable) before believing or dismissing it.

- **A green count resting on an open lemma is not a proof, and closing the lemma re-measures the crate** (added 2026-12-29, Task 10): twelve rows in `ntx_merkle` cited two rows that were failing, and all twelve reported clean verdicts, because a citation into a failing declaration contributes no rewrite — the citing tactic had never been exercised against something usable. Proving the two dropped eight rows into `grind`'s split and instance limits in one build. Same root cause as a `pub` helper or an added import name: both are **whole-file** changes (a proved `pub` lemma enters `grind`'s fact set for every obligation; `mul_assoc`/`mul_left_comm` in `ntx_merkle`'s import list regressed exactly the `pow2 × LEAF` rows), so measure a closure or an import as a crate-wide event and expect a regression spike, not a monotone descent.
- **`--check` green is not KAT agreement** (added 2026-12-25, Task 9): `tools/gen_vectors.py <family> --check` re-derives a table's expectations from the compiled C and the Python reference — it never runs our Rattle code. The leg that compares the code to the table is `make test CRATE=`, and while a crate's goals are open that target does not build, so the crate has *no* behavioural evidence at all. Task 9's reversed-path-prefix bug (each child's component appended instead of prepended, so `dir/sub/a.dat` came out reversed) sat invisible to `--check` for exactly this reason; `v2-nested-ok`, `v2-dir-dot`, `v2-dir-dotdot` and `v2-file-key-slash` pin sanitized path components, and only a run can see them. A commit may not describe a crate as KAT-verified while `make test` has not executed.
- **A `testdata/*.rt` table is evidence only while it matches the tool that emits it** (added 2026-12-25 after the ledger audit; reframes the Task-5 rule that "the extractor and its tables are frozen"): `tools/gen_vectors.py` is shared, and it was edited as recently as the last task (`5af9b22`), while the oldest table was generated two days earlier by different code. So whenever that file changes, regenerate **every** family and show each table byte-identical, or explain the diff line by line. A table's age is not agreement; `--check` re-deriving expectations is not regeneration either.
- Write the loop invariant in `proofs/Invariants.antt` before writing the loop.
- Copy goal names, fact names and field names out of the compiler output. Never guess them.
- AnTT files import nothing by themselves: paste the full import block from `~/.agents/skills/rattle/SKILL.md` (the block after "An AnTT file imports nothing") at the top of every `.antt` file. Unused imports are harmless.
- Keep any single crate under ~1 kloc of `src/`; split at that line. A build reproves the whole edited crate.
- Specs cite their source: `-- BEP n §x` above each spec definition.
- The C tree `src/` is read-only. Never edit a `.c` or `.h`.
- Commit per task; the message states the sabotage result for that crate.
- **Subagent idle rule (learned the expensive way, twice):** a dispatched agent's message that has no `STATUS` line and speaks in the future tense ("now I will write X") is an **idle session waiting for a reply**, not progress. The controller answers it in the same turn with a proceed instruction; leaving it costs hours of wall clock. Every dispatch therefore ends by demanding `STATUS / state / concerns` and forbidding check-ins between steps.
- **Cite rule:** every standard or C citation is checked against the fetched text or the source file before it is written, **including a citation the controller or a reviewer supplies**. This phase has already overturned five prescriptions this way, three of them the plan's own (the magnet `btmh` "BEP 52" cite, `merkle_root`'s "odd node duplicates its right child", Task 11's "fast-extension 6/13/14") and one a controller's (rejecting `.`/`..` file-tree components, where BEP 52 requires sanitizing them).
- **Needs-check is a standing gate** (added 2026-12-25, Task 9): run `python3 rattle/tools/needs_check.py` and require zero missing inhabitants before a task's commit. The checker does **not** demand an inhabitant per name imported from `Rattle.<crate>.crate.needs`, so an obligation listed there and declared nowhere is silently never checked — two of them made `dir_ok-returns` look closed, and the tool still reports six in four crates closed before the rule existed. A goal count of zero is not a green proof gate until the needs-check is green too.
- **A `tests-*-given` record belongs in `proofs/Invariants/ForTests.antt`, never in `proofs/Invariants.antt`** (added 2026-12-25, Task 9; the controller's first version of this rule claimed no such place existed and was wrong twice): `rattle_library` compiles `proofs/` twice, once with `--tests` and once without (`bazel/proofs.bzl:247, :252`), and a `tests-<name>-given` record exists only in the first, so a plain `:crate` build that names one fails — which breaks `make prove` for the whole module. The toolchain's answer is the `ForTests` convention: `tests/runner/README.md:23-25` prescribes `Invariants/ForTests.antt` (and `specs/ForTests.antt`, `Impls/ForTests.antt`), and `:49` states that an ordinary build reads no `ForTests.antt` at all. Looping tests therefore either need no invariant at all (iterate the rows, count with a total spec-side function), or keep their invariant in `proofs/Invariants/ForTests.antt`. Never delete a test's assertions to dodge it.
- **Fuel belongs to the spec, and the code pays it** (added 2026-12-25, Task 9): when a fuel-indexed spec and a fuel-consuming `#[total]` function disagree about what a level costs, change the **code** to charge what the spec charges — making the spec cheaper needs a cross-call with no decrease, which a `mutual` block forbids. Justify it by naming the real bound (for the file tree: the C bounds nothing, `src/core/ntx_torrent_v2.c:107` has no depth parameter, and the parser caps nesting at `src/proto/ntx_bencode.c:152`), and back the “no input reaches the bound” claim with a test, not prose.

## Review Focus

Inputs most likely to break a codec that still proves — each line gets a test in the task owning the code, and each is a case where a plausible-but-wrong contract would still build:

1. **Truncated input at the exact byte boundary** — a `4:abc` length claiming more bytes than remain must be `None`, never a partial value, and `Some` must never consume past the buffer.
2. **Overflow in a length computation** — a `usize` length from the wire times a stride, or `offset + len`, near `usize::MAX`, must not wrap into a successful parse.
3. **A refusal that is not a refusal** — the `None` arm carries `¬ ∃ parse`; a decoder returning `None` while a valid parse exists passes a weak contract and fails review.
4. **Unbounded recursion / nesting** — deeply nested bencode dicts and BEP 52 layers must terminate within the C tree's `max_depth`/`max_size` limits rather than abort.
5. **Hash and MAC against published vectors on non-aligned lengths** — 0, 1, 55/56/63/64/119/120/127/128-byte messages and the million-`a` case; padding and length-field edges are where a self-consistent-but-wrong SHA passes its own tests.
6. **Byte order and signedness in integer fields** — BEP 52 `pieces`, tracker `interval`, DHT negative ints, and bencode's rejection of `-0`, leading zeros, `00`.
7. **Unsorted / duplicate dictionary keys** — BEP 3 ordering is validation, not parsing; the two must not be conflated.

---

### Task 1: FEX harness and module scaffold

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/fex.sh`, `rattle/MODULE.bazel`, `rattle/.bazelrc`, `rattle/.bazelversion`, `rattle/Makefile`
- Create: `rattle/crates/spike/BUILD.bazel`, `src/lib.rt`, `specs/Lib.antt`, `proofs/Lib.antt`
- Create: `rattle/crates/spike_bin/BUILD.bazel`, `src/main.rt`
- Create: `rattle/.size-baseline` (written and committed by this task)
- Modify: `.gitignore` (add `rattle/bazel-*`, `rattle/.fex-*`)

**Interfaces:**
- Consumes: nothing.
- Produces: `rattle/fex.sh <bazel args…>` used by every later task; `make -C rattle prove|one|dev|run|size|katest|sabotage`; target naming `//crates/<name>:<name>`, `//crates/<name>:<name>.dev`, `//crates/<name>:<name>.tests`.

- [x] **Step 1: copy module files** from `/home/user/Projects/rattle/rattle/tests/outside/{MODULE.bazel,.bazelrc,.bazelversion}`, then set `local_path_override(path = "/home/user/Projects/rattle/rattle")`.
- [x] **Step 2: write `rattle/fex.sh`** mirroring `prelude()`/`guest()` in `/home/user/Projects/rattle/fex-build.sh`: export `PATH` with `/home/user/Projects/rattle/.fex-tools` and `$CARGO_HOME/bin`, set `CARGO_HOME`/`RUSTUP_HOME` under `.fex-tools`, `USE_BAZEL_VERSION=9.3.1`, `cd` to `rattle/`, run the args under `FEXBash -c` through a temp bash file (dash has no `pipefail`). Add `--spawn_strategy=local` to every bazel call.
- [x] **Step 3: write `rattle/Makefile`** — `prove`, `one CRATE=x ONLY=pfx`, `dev ARGS=…`, `run ARGS=…`, `size`, `katest`, `sabotage CRATE=x`. `prove` = `bazel build //crates/...` and fails if output matches `grep -i axiom`.
- [x] **Step 4: spike crate.** `#[total] pub fn checksum(bytes: &[u8]) -> u32` whose `ensures` names a recursive `specs.fold` in `specs/Lib.antt`, an invariant for its loop, `proofs/Lib.antt` with `pub ruleset default_tactic` plus the answer. `#[unconfined] fn main` printing it.
- [x] **Step 5: `make -C rattle prove`** — verify exit 0 and no axiom line. Record cold time.
- [x] **Step 6: `make -C rattle one CRATE=spike ONLY=checksum`**, edit the invariant, measure warm recheck. Record warm time in the commit message.
- [x] **Step 7: sabotage.** Make `specs.fold` drop the last byte; `make prove` must FAIL. Revert.
- [x] **Step 8: measure the link.** `make -C rattle dev`, `make -C rattle run`, write bytes into `rattle/.size-baseline`. This answers spec open call 1 — put the number in the commit message.
- [x] **Step 9: Commit** `chore(rattle): FEX+Bazel module scaffold with proved spike crate`

The spike is throwaway; it stays only while it costs nothing to keep proved. `ntx_bin` in a later phase replaces it.

---

### Task 2: Vector extractor `tools/gen_vectors.py`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

Every hash task consumes this, so it lands first. Reads the C drivers and `test/vectors/**`, writes Rattle literal files.

**Files:**
- Create: `rattle/tools/gen_vectors.py`
- Create: `rattle/testdata/sha1.rt` (first output, proves the tool)

**Interfaces:**
- Consumes (read-only, phase 1 families only): `test/vectors/sha1/*.bin`, `test/t_sha1.c`, `t_sha256.c`, `t_sha512_kat.c`, `t_sha3_kat.c`, `t_hmac_sha256.c`, `t_mac_kat.c`, `t_hkdf384.c`, `t_bep52_hash.c`, `t_bep52_tree.c`, `t_bep52_layers.c`, `t_magnet.c`, `t_torrent.c`, `t_torrent_validate.c`, `t_meta.c`, and every file in `test/vectors/bencode/`.
  The phase-2 families (`t_aes256_gcm_kat.c`, `t_p384_kat.c`, `t_mlkem_kat.c`, `t_mldsa_kat.c`, `t_nsec_kat.c`, `t_nsec_neg.c`, `t_tls13_cnsa.c`, `t_tls13_pqc_handshake.c`) are extracted by that phase's own tasks — do not extract them here, and note that `test/vectors/tls13/` is empty so their vectors are inline arrays in those drivers.
- Produces: `rattle/testdata/<alg>.rt`, each plain Rattle:
  ```rust
  #[derive(Copy, Drop, Clone)]
  pub struct Kat { pub msg: &'static [u8], pub want: &'static [u8] }
  pub const KATS: &[Kat] = &[ .. ];
  ```
  KDF families add `pub const HKDF_KATS: &[HkdfKat]` with `salt`/`ikm`/`info`/`okm`.

- [x] **Step 1: write the extractor**, one subcommand per family, so `gen_vectors.py sha1` writes `testdata/sha1.rt`. Byte strings emit as `&[0x61u8, 0x62u8, ..]` literals (no `include_bytes!`), 16 bytes per line. Ruled 2026-12-23: a run of 64 or more identical bytes may emit as `&[0x61u8; 1000000]` — the prover refuses a million-element spelled-out literal — and `--check` must re-expand that form.
- [x] **Step 2: `python3 rattle/tools/gen_vectors.py sha1`** — verify `testdata/sha1.rt` pairs the four `test/vectors/sha1/*.bin` messages with the digests in `t_sha1.c`. (Directory holds six fixtures; all six are in `t_sha1.c` and all six were extracted, in driver order.)
- [x] **Step 3: add `--check`** re-deriving each digest by `cc`-compiling `src/crypto/ntx_sha1.c` into a throwaway driver, so bad extraction cannot pass review silently. Verify `--check` fails after hand-editing one digest byte.
- [x] **Step 4: Commit** `feat(rattle): C-to-Rattle KAT vector extractor`

---

### Task 3: `ntx_bits` — byte readers and bit helpers

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

Base every codec uses; proves the overflow/index obligations once instead of in twenty crates.

**Files:**
- Create: `rattle/crates/ntx_bits/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`

**Interfaces:**
- Consumes: `@rattle//library/std`.
- Produces (`Rattle.ntx_bits.crate.*`), used by every later crate:
  - `pub fn be16(b: &[u8], at: usize) -> Option<u16>`, `be32 -> Option<u32>`, `be64 -> Option<u64>`
  - `pub fn be_at(b: &[u8], at: usize, n: usize) -> Option<u64>` (1..=8 bytes, big-endian)
  - `pub fn read_at(b: &[u8], at: usize, n: usize) -> Option<Vec<u8>>`
  - `pub fn uadd(a: usize, b: usize) -> Option<usize>` — the checked-add overflow gate
  - `pub fn count_byte(b: &[u8], from: usize, needle: u8) -> Option<usize>`
  - specs: `specs.be_of : List ℕ → ℕ`, `specs.fold_bits`

- [x] **Step 1: `specs/Lib.antt`** — `be_of [] = 0`, `be_of (x ∷ xs) = x * 2 ^ (8 * length xs) + be_of xs`.
- [x] **Step 2: contracts** — each `be*`: `result ≡ Some v → at + n ≤ length b.now × v ≡ specs.be_of (take n (drop at b.now))` and `result ≡ None → at + n > length b.now`.
- [x] **Step 3: invariants** in `proofs/Invariants.antt` for the `count_byte` and `be_of` loops, with `loop-*-measure` for each `while`.
- [x] **Step 4: `make -C rattle one CRATE=ntx_bits`**, close goals until `.dev` is silent. Arithmetic goals want `with_powers`; list goals want `elements`, `lengths`, `at_take`, `take_next`, `append_assoc`.
- [x] **Step 5: `src/tests.rt`** — `be32` at offsets 0/1/end, a truncation case per width, `uadd` at `usize::MAX`. Review Focus 2 lives here. Fixed in round 1: the four asserts now match the buffer (`tests.rt:37` `None`, `be_at` `None` at `at + n = len + 1` and `Some` at `at + n = len`), and `make -C rattle test CRATE=ntx_bits` executes them (`katest` only proves `NAME.tests`).
- [x] **Step 6: `make -C rattle prove && make -C rattle katest`** both exit 0. (`katest` now takes `CRATE=`, default `spike`.)
- [x] **Step 7: sabotage** — swap `be_of`'s `*` for `+`, or drop the bounds test in `be_at`; `make prove` must fail. Revert. (Done with `be_of` `*` → `+`.)
- [x] **Step 8: Commit** `feat(rattle): proved byte readers (ntx_bits)` (`6bd92bc`). Review closed after Step 5 landed in `eeeeabf`.

---

### Task 4: `ntx_sha1`, `ntx_sha256`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_sha1/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_sha256/` (same file set)
- Modify: `rattle/tools/gen_vectors.py` (add `sha256`)
- Create: `rattle/testdata/sha1.rt`, `rattle/testdata/sha256.rt`

**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces: `pub fn digest(data: &[u8]) -> [u8; 20]` (`ntx_sha1`), `-> [u8; 32]` (`ntx_sha256`), both `#[total]`; plus `pub fn compress(state: &[u32; 5|8], block: &[u8]) -> [u32; 5|8]` with `requires 64 \u2264 length block`, for `ntx_merkle` and `ntx_tls13`. Ruled 2026-12-23: pure return instead of the `&mut` in-place form this line first promised, matching the phase's total/pure architecture; the Task 10 and phase-2 briefs must carry the shipped signature.
  `ensures` is the round-function equation, not an equality to the implementation: `digest data ≡ specs.final_bits (specs.pad (u32len data))`, where `specs` give Merkle–Damgård over `specs.compress` from the FIPS text.

- [x] **Step 1: add `sha256`** to `gen_vectors.py` from `test/t_sha256.c` inline arrays, reusing the `test/vectors/sha1/*.bin` message set. Force the 55/56/63/64/119/120/127/128-byte and million-`a` cases into the output (Review Focus 5).
- [x] **Step 2: `specs/Lib.antt`** — `rotr`, `ch`, `maj`, `Σ0`, `Σ1`, `σ0`, `σ1` as `abbrev pub`, then `rounds`, `pad`, `final_bits`, `compress` from FIPS 180-4 §3.1/§3.2. Bit ops on `u32` read `bit_and a b`, `x * 2 ^ k % 2 ^ 32`, `x / 2 ^ k`, `2 ^ 32 - 1 - x`.
- [x] **Step 3: code + contracts**, then invariants for the round loop and the padding loop (each `while` needs a measure; `for i in 0..len` gives `now.i`/`now.i-end`).
- [x] **Step 4: `make -C rattle one CRATE=ntx_sha256 -- --only compress`**, close goals. `with_powers` for `2 ^ k`; `bit_laws`/`digit_laws` from `native.Bits`.
- [x] **Step 5: `src/tests.rt`** runs `testdata/sha256.rt::KATS` and `testdata/sha1.rt::KATS`; `make -C rattle prove && make -C rattle katest` exit 0.
- [x] **Step 6: sabotage** — flip one round constant and one `pad` length field; both must fail the build. If a mutant still builds, the contract is too weak: strengthen it, and say so in the commit.
- [x] **Step 7: Commit** `feat(rattle): proved SHA-1 and SHA-256`

---

### Task 5: `ntx_sha512` (SHA-384), `ntx_sha3`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_sha512/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}` — `digest_512: &[u8] -> [u8; 64]`, `digest_384: &[u8] -> [u8; 48]`
- Create: `rattle/crates/ntx_sha3/` (same) — `sha3_256(&[u8]) -> [u8; 32]`, `sha3_384(&[u8]) -> [u8; 48]`, `shake256(&[u8], usize) -> Vec<u8>`
- Modify: `rattle/tools/gen_vectors.py` (add `sha512`, `sha3`)
- Create: `rattle/testdata/sha512.rt`, `rattle/testdata/sha3.rt`

**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces: as above; `ntx_sha512::digest_384` is what `ntx_https_pin`, `ntx_nsec`, `ntx_tls13` hash with.

- [x] **Step 1: add `sha512` and `sha3` subcommands** from `test/t_sha512_kat.c`, `test/t_sha3_kat.c`.
- [x] **Step 2: SHA-512** — Task 4's shape on `u64`. Keep `digest_384` as `take 48 (digest_512_with_iv IV_384 data)` so the IV is the only difference and one spec covers both.
- [x] **Step 3: SHA-3** — state `[u64; 25]` (flat), not `[[u64; 5]; 5]`, so the tactic does not walk two indices. `theta`, `rho`, `pi`, `chi`, `ιota` as separate `#[total]` functions with per-step `ensures` (small functions named after their clauses, `large.md` step 6).
- [x] **Step 4: invariants** for the 24-round and absorb loops, `loop-*-measure` on both.
- [x] **Step 5: KATs** incl. rate boundaries 135/136 (SHA3-256) and 104/105 (SHA3-384) — the `0x06`/`0x80` domain-byte edge is Review Focus 5 here.
- [x] **Step 6: `make prove`, `make katest`, then sabotage** — drop the domain-separation byte; must fail.
- [x] **Step 7: Commit** `feat(rattle): proved SHA-512/384 and SHA-3/SHAKE`

---

### Task 6: `ntx_hmac`, `ntx_hkdf`, `ntx_rng`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_hmac/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_hkdf/`, `rattle/crates/ntx_rng/` (same)
- Modify: `rattle/tools/gen_vectors.py` (add `hmac`, `hkdf`)
- Create: `rattle/testdata/hmac.rt`, `rattle/testdata/hkdf.rt`

**Interfaces:**
- Consumes: `//crates/ntx_sha256`, `//crates/ntx_sha512`, `//crates/ntx_bits`.
- Produces:
  - `ntx_hmac::sha256(key: &[u8], msg: &[u8]) -> [u8; 32]`, `sha512(...) -> [u8; 64]`
  - `ntx_hkdf::extract(salt: &[u8], ikm: &[u8]) -> [u8; 32|64]`, `expand(prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>>` — `None` when `len > 255 · HashLen`
  - `ntx_rng::fill(&mut [u8]) -> Option<()>` — two-line `#[unconfined]` over `std::os::linux::getrandom`, kept a stub-thin wrapper so the crate stays provable.

- [x] **Step 1: add `hmac`, `hkdf`** to `gen_vectors.py` from `test/t_hmac_sha256.c`, `t_mac_kat.c`, `t_hkdf384.c`.
- [x] **Step 2: `ntx_hmac`** — `ensures { result ≡ specs.hmac hash block_len key msg }`, `hmac` defined in AnTT from RFC 2104 over `specs.compress`, covering key shorter and longer than the block.
- [x] **Step 3: `ntx_hkdf`** — `expand`'s `ensures` fixes `T(1) ++ T(2) ++ …` truncated to `len`; returns `None` past 255 blocks (Review Focus 2).
- [x] **Step 4: invariants + goals.** The `T(i)` chain is the only loop; give it a measure.
- [x] **Step 5: KATs green, `make prove` green, sabotage** — swap `opad`/`ipad`, drop the `T(i-1)` prefix; both must fail.
- [x] **Step 6: Commit** `feat(rattle): proved HMAC, HKDF and RNG wrapper`

---

### Task 7: `ntx_bencode`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

The flagship proof. Every torrent and DHT message flows through it, and the C's 457 lines already needed `test/t_torrent_hostile.c`.

**Files:**
- Create: `rattle/crates/ntx_bencode/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Modify: `rattle/tools/gen_vectors.py` (add `bencode`)
- Create: `rattle/testdata/bencode.rt`

**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces:
  - `#[derive(Drop)] pub enum Value { Int(i64), Bytes(Vec<u8>), List(Vec<Value>), Dict(Vec<(Vec<u8>, Value)>) }`
  - `#[total] pub fn decode(bytes: &[u8], max_depth: usize, max_nodes: usize) -> Option<(Value, usize)>`
  - `#[total] pub fn encode(v: &Value) -> Vec<u8>`
  - `#[total] pub fn dict_get<'a>(v: &'a Value, key: &[u8]) -> Option<&'a Value>`
  - `#[total] pub fn dict_sorted(v: &Value) -> bool` — BEP 3 ordering is validation, kept separate (Review Focus 7)
  - specs: `specs.decodes : List ℕ → Value → ℕ → Type 0`, `specs.encodes`, `specs.sorted_keys`.

- [x] **Step 1: add `bencode`** to `gen_vectors.py`. Every file in `test/vectors/bencode/` becomes one entry `{ input, expect: Ok(Value) | Err }`, keeping the names `badkey`, `bad_len`, `neg_len`, `negint`, `depth`, `empty_dict`, `nested`, `spam`, `trailing`, `unclosed`, `unsorted`, `torrent`, `list`.
- [x] **Step 2: `specs/Lib.antt`** — `decodes` for all four forms, `encodes`, `sorted_keys`, each with `-- BEP 3 §…`. This is the only place the wire format is defined; do not read the C to write it.
- [x] **Step 3: `decode`'s contract, both halves** — `Some (v, n) → specs.decodes b.now v n × n ≤ length b.now` and `None → ¬ (∃ (v : Value) (n : ℕ). specs.decodes b.now v n)`.
- [x] **Step 4: implement `decode`/`encode`** — recursive descent with an explicit `depth`/`nodes` budget matching the C's `ntx_be_parse(buf, n, out, consumed, max_depth, max_size)`. Every recursive call needs `abbrev pub decode-size` in `Invariants.antt`.
- [x] **Step 5: invariants** for the dict/list accumulation loops and the integer digit-scan loop.
- [x] **Step 6: `make -C rattle one CRATE=ntx_bencode`**, iterate. Round-trip needs an induction lemma, `pub`, in `proofs/Lib.antt`: `encode-decodes : (v : Value) → specs.decodes (encodes v) v (length (encodes v))`, by structural cases.
- [x] **Step 7: tests** — the vector table; `decode ∘ encode ≡ id` on a literal value list; reject `-0`, `007`, `i` with no terminator, a short `4:abc`, trailing bytes at `max_nodes = 1`, depth past `max_depth`. Review Focus 1, 2, 3, 4, 6, 7 land here.
- [x] **Step 8: sabotage** — three mutants, each must fail: accept `-0`; return `Some` on a truncated string; drop the `n ≤ length` bound. Record any mutant that forced a contract strengthening.
- [x] **Step 9: Commit** `feat(rattle): proved bencode codec (BEP 3)`

---

### Task 8: `ntx_magnet`

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_magnet/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/testdata/magnet.rt` (from `test/t_magnet.c` inline cases and `test/run_magnet.sh` URIs)

**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces:
  - `#[derive(Drop, Clone)] pub struct Magnet { pub info_hash_v1: Option<[u8; 20]>, pub info_hash_v2: Option<[u8; 32]>, pub display: Option<Vec<u8>>, pub trackers: Vec<Vec<Vec<u8>>>, pub webseeds: Vec<Vec<u8>> }`
  - `#[total] pub fn parse(uri: &[u8]) -> Option<Magnet>`
  - `#[total] pub fn hex40(s: &[u8]) -> Option<[u8; 20]>`, `base32_32(s: &[u8]) -> Option<[u8; 20]>`, `btmh_1220(s: &[u8]) -> Option<[u8; 32]>`
  - `#[total] pub fn percent_decode(s: &[u8]) -> Option<Vec<u8>>`
  - specs: `specs.is_hex40`, `specs.decodes_to` tying each field to its query substring.

- [x] **Step 1: specs** — `xt=urn:btih:` accepts exactly 40 hex or 32 base32 (RFC 4648, case-insensitive); `xt=urn:btmh:` accepts exactly `1220` + 64 hex (BEP 52 multihash, `docs/protocol.md` §magnet). Repeated `tr=` groups; `ws=`/`as=` webseeds.
- [x] **Step 2: contracts** — `parse uri ≡ Some m →` each field equals the decoded value of its parameter **and** no parameter is unaccounted for; `≡ None →` no valid magnet exists per spec.
- [x] **Step 3: implement + invariants** for the `&`-splitting loop (index loop: spec via `take`/`get_or`).
- [x] **Step 4: close goals**, then tests — both `xt` forms, wrong length, non-hex, bad escape `%zz`, `+` as space vs literal, empty `dn=`, duplicate `xt`, an `xt` that is neither form.
- [x] **Step 5: sabotage** — accept 39 hex; treat `%zz` as literal. Both must fail.
- [x] **Step 6: Commit** `feat(rattle): proved magnet URI parser`

---

### Task 9: `ntx_torrent_meta` — v1/v2/hybrid info-dict validation

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_torrent_meta/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/testdata/torrent.rt` (from `test/vectors/bencode/torrent.encoded`, `test/t_torrent.c`, `t_torrent_validate.c`, `t_meta.c`)

**Interfaces:**
- Consumes: `//crates/ntx_bencode`, `//crates/ntx_bits`.
- Produces:
  - `#[derive(Drop)] pub struct FileMeta { pub path: Vec<Vec<u8>>, pub length: u64, pub pieces_root: Option<[u8; 32]> }`
  - `#[derive(Drop)] pub struct TorrentMeta { pub name: Vec<u8>, pub piece_length: u32, pub v1_pieces: Option<Vec<u8>>, pub v2_file_tree_root: Option<[u8; 32]>, pub files: Vec<FileMeta>, pub private: bool, pub announce: Option<Vec<u8>>, pub webseeds: Vec<Vec<u8>> }`
  - `#[total] pub fn validate(info: &Value, whole: &Value) -> Option<TorrentMeta>`
  - `#[total] pub fn total_length(m: &TorrentMeta) -> Option<u64>` (checked — Review Focus 2)
  - `#[total] pub fn num_pieces(m: &TorrentMeta) -> Option<u64>`
  - spec: `specs.valid_meta : TorrentMeta → Type 0` — `piece_length > 0`, v1 `pieces.len() % 20 ≡ 0`, v2 roots present per file, path components non-empty and free of `/` and `..`, BEP 47 padding recognised.

- [x] **Step 1: write `specs.valid_meta`** from `docs/protocol.md` §BEP 52 + §v1, BEP 3, BEP 27 (`private`), BEP 47 (padding recognised, not served). **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [x] **Step 2: contract** — `Some m → specs.valid_meta m` and fields equal the info dict's values; `None → ¬ ∃ m. specs.valid_meta m × fields-match info`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [x] **Step 3: `total_length`/`num_pieces` are `Option`** with `ensures` giving the exact product/quotient and `None` when `Σ length` would overflow or `piece_length ≡ 0`.
- [x] **Step 4: implement + invariants + goals.** `num_pieces` needs a ceiling-division lemma, `pub`, in `proofs/Lib.antt`, added to `default_tactic`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [x] **Step 5: tests** — v1-only, v2-only, hybrid, `piece_length = 0`, `pieces` not a multiple of 20, empty name, path component `""`/`".."`/containing `/`, negative length, huge length × count overflow, padding file, `private` present/absent, unsorted dict keys (validation rejects, parsing does not).
- [x] **Step 6: sabotage** — accept `pieces` of length 21; allow `piece_length = 0`. Both must fail.
- [x] **Step 7: Commit** `feat(rattle): proved torrent metadata validation (BEP 3/27/47/52)`

      DONE as `9f7d6a4`. Re-measured 2027-01-01: both targets CLEAN (`/tmp/opencode/ntx/task9-recheck.log`, 2 local actions); `ntx_torrent_meta_test` executed PASSED (`/tmp/opencode/ntx/task9-tests-live.log`).

---

### Task 10: `ntx_merkle` + `ntx_hash_msg` (BEP 52)

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_merkle/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_hash_msg/` (same file set)

**Interfaces:**
- Consumes: `//crates/ntx_sha256`, `//crates/ntx_bits`, `//crates/ntx_torrent_meta`.
- Produces:
  - `ntx_merkle::leaf(block: &[u8]) -> [u8; 32]` — SHA-256 of ≤16 KiB; past-EOF leaf is 32 zero bytes (`src/core/ntx_merkle.h`)
  - `parent(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32]`
  - `merkle_root(leaves: &[[u8; 32]]) -> [u8; 32]` — branching factor 2, and the tree is **zero-filled up to a power of two** before folding (CORRECTED by the controller 2026-12-25 against fetched BEP 52, which says of `pieces root`: "The remaining leaf hashes beyond the end of the file required to construct upper layers of the merkle tree are set to zero." It does NOT duplicate an odd node; the C agrees, `src/core/ntx_merkle.h:6-9` "zero-filled up to a power of two before folding". Step 7's mutant list must therefore test the zero-fill, not a duplication rule.)
  - `verify(root: &[u8; 32], index: usize, leaves: &[[u8; 32]], proof: &[[u8; 32]]) -> bool`
  - `ntx_hash_msg::{HashesReq, HashesResp}` + `decode_req`/`decode_resp`/`encode_*`
  - spec: `specs.tree_of : List (List ℕ) → List ℕ → Type 0`, `specs.path_ok`.

- [x] **Step 1: write `specs.tree_of`** recursively over the leaf list from BEP 52 §File hashes (16 KiB block, zero-pad past EOF, odd duplication), each rule `-- BEP 52 §…` cited. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `crates/ntx_merkle/specs/Lib.antt:133-136` is the two-rule datatype (`single` / `fold`); padding is the 32 zero bytes, not an odd-node duplicate — Interfaces correction of 2026-12-25, C at `src/core/ntx_merkle.h:7-9`.
- [x] **Step 2: contracts.** `merkle_root` ensures equality to `specs.tree_of`. `verify` ensures `result ≡ true → root ≡ merkle_root` of the reconstructed leaf set — soundness in the contract, completeness in a test. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `merkle_root` has `ensures tree { specs.tree_of (specs.pad_pow2 leaves.now) result }` (`src/lib.rt:475`); `verify` has `ensures sound { result ≡ true → specs.tree_of (specs.pad_pow2 leaves.now) root.now }` (`:814`). Completeness stays in `accepts_the_honest_path`. Contracts, specs and invariants were not weakened to close the remaining rows.
- [x] **Step 3: implement** with `for` loops over `leaves` (specs recurse on the list, so these are the cheap ones); label any index loop and give it an entry in `Invariants.antt`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. The crate is implemented (`leaf`/`parent`/`merkle_root`/`verify` and the piece-layer path). Every `while` has a labelled invariant with `loop-*-measure` in `proofs/Invariants.antt`.
- [x] **Step 4: invariants** incl. `loop-*-measure` on the halving loop; prove `length halves ≡ (length leaves + 1) / 2` once as a `pub` lemma and add it to `default_tactic`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `length-halves` (`proofs/Lib.antt:300`, `length (halves ls) ≡ length ls / 2`) is in `default_tactic` (`:632`). The last three merkle rows closed without contract change: R1 `file_piece_layer-loop-k-preserved`, D `verify_piece_layer-returns-clause-exact` (via `hash_eq-comm`, because the code compares root-then-stored and the spec stores-then-root), R4 `verify-loop-j-preserved`. Both-target verdict `/tmp/opencode/ntx/task10-verdict-final.log`: `gate_stats` CLEAN, 7 local actions, poison none; `rows.py --self-check` blamed 0.
- [x] **Step 5: `ntx_hash_msg`** — ids 21/22/23 per `src/core/ntx_hash_msg.h`, Task 7's decode-contract shape, `ensures` fixing `(offset, index, count)` and the hashes list. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. Ids 21/22/23 at `src/lib.rt:38-42`. Both-target verdict `/tmp/opencode/ntx/task10-hash-verdict4.log`: `gate_stats` CLEAN, 2 local actions after dropping cached theorems; `rows.py --self-check` blamed 0. Tree matches commit `5812c41`.
- [x] **Step 6: tests** — 0/1/2/3/5/16/17 leaves, last leaf short and empty, out-of-range index ⇒ `false`, one flipped hash byte ⇒ `false`, req/resp truncations. Vectors via `gen_vectors.py bep52` from `test/t_bep52_tree.c`, `t_bep52_hash.c`, `t_bep52_layers.c`.  
      DONE. Vector families are `merkle` and `hashmsg` (checklist correction of the plan's `bep52` name): `--check` 31 rows / 0 failures and 6 rows / 0 failures. `bz.sh test` executed both `_test` targets: `ntx_merkle_test` 357 passed, `ntx_hash_msg_test` 18 passed (`/tmp/opencode/ntx/task10-tests.log`). `needs_check`: 442 names, 0 missing. `cite_check --ratchet`: merkle 408/0/0, hash_msg 189/0/0.
- [x] **Step 7: sabotage** — do the two things a self-consistent-but-wrong tree would do: (i) at the odd/padding position use the wrong leaf value, since BEP 52's padding leaves are the 32 zero bytes themselves and hashing them (sha256 of 32 zero bytes) is the plausible error, and (ii) hash 32 zero bytes as a short last leaf instead of hashing the data. Both must fail. (Revised 2026-12-25: the original wording, "don't duplicate the odd node", tests a rule BEP 52 does not state — see the Interfaces note above.)  
      DONE, recorded in `rattle/tools/sabotage/ntx_merkle.sh`. Against CLEAN baseline `task10-verdict2.log`: M1 padding-leaf-hash **CAUGHT** (`found 6 errors`; `pad_pow2-idem` at `proofs/Lib.antt:410`, first sentence "prove a part of the goal as a lemma of its own…" / `grind` stopped at 4000000 steps; `pad_pow2-nil` at `:428` FALSIFIED with `Path ℕ 102 0`). M2 leaf-ignores-data **CAUGHT** (`found 2 errors`; `leaf_of-head` at `:651` and `leaf_of-drop` at `:660`, `grind` stopped at 4000000 steps). `src/lib.rt` and `specs/Lib.antt` restored byte-for-byte (sha256 `153d039f…` / `b934ca1c…`). There is no `ntx_hash_msg` sabotage script; Step 7 names the two merkle mutants.
- [x] **Step 8: Commit** `feat(rattle): proved BEP 52 merkle tree and hash-exchange codec`  
      Live merkle change is `proofs/Lib.antt`. `ntx_hash_msg` remains at `5812c41`. Sabotage: M1 `found 6 errors`, M2 `found 2 errors`; honest crate CLEAN.

---

### Task 11: `ntx_btmsg` — BEP 3 peer wire messages

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_btmsg/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`

**Interfaces:**
- Consumes: `//crates/ntx_bits`, `//crates/ntx_bencode`.
- Produces:
  - `#[derive(Drop, Clone)] pub enum Msg { Choke, Unchoke, Interested, NotInterested, Have(u32), Bitfield(Vec<u8>), Request{index: u32, begin: u32, length: u32}, Piece{index: u32, begin: u32, data: Vec<u8>}, Cancel{..}, Handshake{reserved: [u8; 8], info_hash: [u8; 20], peer_id: [u8; 20]}, HaveAll, HaveNone, Reject{..}, AllowedFast{..}, Suggest{..}, Extended{ext: u8, payload: Vec<u8>}, KeepAlive }`
  - `#[total] pub fn decode_handshake(&[u8]) -> Option<(Msg, usize)>` — the `Msg::Handshake` variant; 68 bytes, `19 "BitTorrent protocol"`
  - `#[total] pub fn decode_msg(&[u8]) -> Option<(Msg, usize)>` — `length == 0 → KeepAlive`
  - `#[total] pub fn encode(m: &Msg) -> Vec<u8>`
  - `#[total] pub fn bitfield_set(bf: &mut Vec<u8>, i: u32, on: bool) -> bool`, `bitfield_get(bf: &[u8], i: u32) -> bool`
  - specs: `specs.well_formed : Msg → Type 0` (`Piece` length matches `data`, `Request.length ≤ 16 KiB`, `Extended.ext > 0`), `specs.parse_of`.

- [x] **Step 1: specs** from the `docs/protocol.md` message table, each id cited, including the fast-extension opcodes — CORRECTED by the controller 2026-12-25 against fetched BEP 6, which the original "fast-extension 6/13/14" garbled: Have All `<op=0x0E>`=14, Have None `<op=0x0F>`=15, Suggest Piece `<op=0x0D>`=13, Reject Request `<op=0x10>`=16, Allowed Fast `<op=0x11>`=17 (id 6 is BEP 3 `request`), plus `EXT` = 20 from BEP 10 — with `suggest`/`allowed-fast` ignored per the doc. Note `src/core/ntx_session_internal.h:30-35` defines only 0-8, 14, 15, 20, so the pinned `Reject`/`AllowedFast`/`Suggest` variants have no C implementation and their rows are contract-sourced, never triple-agreeing. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `crates/ntx_btmsg/specs/Lib.antt:155-186` reproduces `docs/protocol.md:79` ("0-8 | choke, unchoke, interested, …") with every id cited to the C enum at `src/core/ntx_session_internal.h:31-34` and BEP 52's 21/22/23 at `src/core/ntx_session_peer.c:21`; the fast-extension opcodes are recorded as **skipped, not handled** ("case 13: /* MSG_SUGGEST BEP6 — ignore */" :1068, "case 17" :1069), the corrected reading.
- [x] **Step 2: contracts** — `decode_msg` is `None` iff no well-formed message starts at 0 and fits; `Some (m, n) → specs.parse_of bytes m n × n ≤ length bytes`. Round-trip lemma in `proofs/Lib.antt`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `handled`/`is_handled` (`specs/Lib.antt:172-186`) carry every gate as `>=` per the C ("if (plen >= 4) {" :874, ">= 12" :1001/:1014/:1065, ">= 8" :1007, BITFIELD has no gate :880-888) and `parse`/`payload_of` (`:209`, `:248`) tie the frame to `specs`. Crate verdict CLEAN (`gate_stats`: "CLEAN, the checker ran and reported nothing"), 166 cites at 0 bad / 0 unverified.
- [x] **Step 3: bitfield indexing proved once here** — `bitfield_get` reads `get_or bf (i / 8) 0` shifted `7 - i % 8`; `bitfield_set`'s `ensures` says the list is `set`-updated at `i`, identical elsewhere, and returns `false` unchanged when `i ≥ length bf * 8`. Later crates reuse this.  
      DONE, and proved **once**: `bitfield_get-returns-clause-one` / `-zero` and both `bitfield_set` clauses close, and the LSB-first mutant is refused by exactly those two rows, so the indexing is pinned here and nowhere else.
- [x] **Step 4: invariants + goals**, then tests — keep-alive, `length = 2^32-1`, `piece` whose declared length disagrees with `data`, `request.length > 16 KiB`, `extended` with `ext = 0`, bitfield get/set at 0/7/8/255/256 and past the end, handshake with wrong pstr. From `test/t_wire_msgs.c`, `t_wire_full.c`, `t_session_msgs.c`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).  
      DONE. `bazel test` on the crate: `PASSED in 9.4s`, `Executed 1 out of 1 test: 1 test passes` (15 local actions, not a cached pass) — `/tmp/opencode/ntx/bt-test-1.log`. `rows.py` on the CLEAN log: "rows blamed: 0".
- [x] **Step 5: sabotage** — index the bitfield LSB-first; accept a `piece` with `begin` past the torrent. Both must fail.  
      DONE, three mutants, all **CAUGHT** against the CLEAN baseline, recorded in `rattle/tools/sabotage/ntx_btmsg.sh`. LSB-first: `bitfield_get-returns-clause-one`/`-zero` refuse. floor-instead-of-ceil: "`bitfield_len_ok` has goals that its tactic doesn't prove". Third: the eight-payload-byte gate (`if need < 8 {` → `if need < 1 {`) → "`frame` has goals that its tactic doesn't prove" plus a broken `needs` name. **Plan correction, the fourth of this plan:** "accept a `piece` with `begin` past the torrent" is **not expressible in this codec** — it has no torrent size to compare against (`Piece i o d` reads `o` at `specs:209` and never bounds it; the C bounds it at the *use site*, `ntx_peer_request_match(&s->peers[pi], pidx, poff, …)`, `ntx_session_peer.c:1009`). So Step 5 records the gate that makes `o` readable at all, and the begin-past-torrent mutant belongs to the crate that owns `ntx_peer_request_match` — write it there, do not waive it here.
- [x] **Step 6: Commit** `feat(rattle): proved BEP 3 peer wire codec`  
      DONE as `e5a3041` ("feat(rattle): ntx_btmsg's contracts are proved, its mutants fail, and `make sabotage` stops being a stub that passes"), pushed to `feat/rattle-rewrite`; the message says what the crate is rather than reusing the plan's title.

---

### Task 12: `ntx_dht_wire` + `ntx_dht_rt` (BEP 5/32)

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_dht_wire/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_dht_rt/` (same file set)

**Interfaces:**
- Consumes: `//crates/ntx_bencode`, `//crates/ntx_bits`, `//crates/ntx_sha1`.
- Produces:
  - `pub struct NodeId(pub [u8; 20])` with `#[derive(Copy, Clone, PartialEq, Ord)]`, `xor(a, b)`, `distance(a, b)` over `ℕ`
  - `#[derive(Copy, Clone, Drop, PartialEq)] pub struct Addr { pub ip: [u8; 16], pub port: u16, pub v6: bool }` (the `v4` form uses the first four bytes)
  - `#[total] pub fn token(secret: &[u8], addr: &Addr) -> [u8; 8]` (SHA-1 based, per `src/proto/ntx_dht_token.c`)
  - `#[total] pub fn tid_next(prev: u16) -> u16` (per `ntx_dht_tid.c`)
  - `#[total] pub fn decode_query(&[u8]) -> Option<Query>` / `decode_response` / `encode_*` for `ping`/`find_node`/`get_peers`/`announce_peer`, with compact4 (`20n`) and compact6 (`18n`)
  - `pub struct RoutingTable` with `#[total] insert`, `closest(target: NodeId, k: usize) -> Vec<Node>`, `bucket_of(self_id: NodeId, n: NodeId) -> usize`; invariant: bucket size ≤ K, no self entry
  - specs: `specs.compact_peers`, `specs.token_of`, `specs.is_closest`.

- [ ] **Step 1: specs** — `docs/protocol.md` §DHT, BEP 5, BEP 32 (`nodes` 26-byte, `nodes6` 38-byte records). `specs.compact_peers bs` recurses 6 (or 18) bytes at a time; `length ≢ 0 mod stride → None` is exactly what the contract must force. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 2: prove `NodeId`'s `Ord` lawful** — `specs/Impls.antt` + `proofs/Impls.antt` trait laws. Do not skip: an unlawful `Ord` silently corrupts `closest`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 3: `token`** — mirror `ntx_dht_token.c` (what is hashed, how many bytes kept); spec = SHA-1 of secret++address, truncated. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 4: `closest`** — `ensures`: result is a subset of the table, sorted by `distance`, `length ≤ k`, and every excluded node is at least as distant as every included one. Needs a `pub` lemma about inserting into a sorted list, in `proofs/Lib.antt`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 5: `bucket_of`** = index of the highest differing bit, `ensures { result ≡ 160 - 1 - specs.highest_set_bit (xor a b) }`, with the `xor ≡ 0` case pinned. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 6: invariants, goals**, then tests from `test/t_dht_xor.c`, `t_dht_token.c`, `t_dht_tid.c`, `t_dht_msg.c`, `t_dht_rt.c`, `t_dht_state.c`: `nodes` length ≡ 5 mod 6, odd `nodes6` length, k > table size, target equalling a node, `tid_next` wrap at `u16::MAX`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 7: sabotage** — compare distances by first byte only; accept `nodes` of length 23. Both must fail.
- [ ] **Step 8: Commit** `feat(rattle): proved DHT wire format and routing table (BEP 5/32)`

---

### Task 13: `ntx_http_url`, `ntx_http`, `ntx_h2` framing

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_http_url/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_http/` (same) — request/response head + chunked transfer
- Create: `rattle/crates/ntx_h2/` (same) — frame codec + the HPACK subset the DoH path needs

**Interfaces:**
- Consumes: `//crates/ntx_bits`.
- Produces:
  - `ntx_http_url::#[derive(Drop)] pub struct Url { pub scheme: Scheme, pub host: Vec<u8>, pub port: u16, pub path: Vec<u8>, pub query: Option<Vec<u8>> }`, `#[total] pub fn parse(&[u8]) -> Option<Url>`
  - `ntx_http::{Request, Response}`, `encode_request`, `decode_head`, `decode_chunked`, `content_length` — all `#[total]`
  - `ntx_h2::decode_frame(&[u8]) -> Option<(Frame, usize)>`, `encode_frame`, `decode_headers(&[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>>`
  - specs: `specs.is_valid_url`, `specs.head_of`, `specs.chunks_of`, `specs.frame_of`.

- [ ] **Step 1: specs** — RFC 9110 request/status-line grammar, chunked framing per RFC 9112 §7.1.1 (`size CRLF data CRLF`, `0 CRLF` terminator; pick and cite one policy for extensions), RFC 9113 §6 frame layout (`length 3, type 1, flags 1, R + stream id 4`). **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 2: `decode_chunked` is the security-relevant contract** — `Some (body, n) → body ≡ specs.chunks_of input × n ≤ length input`; `None →` no complete chunked body exists. A chunk size running past the buffer is `None`, never a truncated `Some` (Review Focus 1 + 2). **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 3: `decode_frame` bounds** — `ensures` fixes `length`, `kind`, `flags`, `stream_id`, requires `3 + length ≤ length input`, and `stream_id` is masked to `0x7f_ff_ff_ff` with the high bit a protocol error rather than a wrapped id.
- [ ] **Step 4: URL parse** — `http`/`https` only, ports 80/443 default, no userinfo, no fragment, host ≤ 253, percent-decoded path. Separately `specs.is_pinned_https_url` for the DoH pool, so an `http` downgrade is a Review Focus 3 case that cannot slip through. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 5: implement, invariants, goals** — the chunk-size loop needs a measure plus an `omega` split on `size ≡ 0`. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 6: tests** from `test/t_http_url.c`, `t_http_chunked.c`, `t_https_http.c`, `t_http_proxy_slow.c`, `test/vectors/doh/`, `test/vectors/https/`: `0x`-prefixed chunk sizes, chunk header with no CRLF, `Transfer-Encoding` with `Content-Length` (reject), 204 with a declared length, frame `length = 2^24-1`, HPACK dynamic index past the table, `:status` after other fields, uppercase header name.
- [ ] **Step 7: sabotage** — ignore the chunk terminator; accept a frame whose declared length exceeds the buffer. Both must fail.
- [ ] **Step 8: Commit** `feat(rattle): proved URL, HTTP/1.1 and HTTP/2 framing`

---

### Task 14: `ntx_ext`, `ntx_utmeta`, `ntx_pex` (BEP 10/9/11)

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_ext/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`
- Create: `rattle/crates/ntx_utmeta/`, `rattle/crates/ntx_pex/` (same)

**Interfaces:**
- Consumes: `//crates/ntx_bencode`, `//crates/ntx_btmsg`, `//crates/ntx_bits`, `//crates/ntx_dht_wire` (for `Addr`).
- Produces:
  - `ntx_ext::pub struct HandshakeDict { pub m: Vec<(Vec<u8>, u8)>, pub your_ids: Vec<(Vec<u8>, u8)>, pub v: Option<Vec<u8>>, pub req: Option<u32>, pub keepalive: Option<u32> }` + `decode`/`encode`
  - `ntx_utmeta::pub enum Utmeta { Request{piece: u32}, Data{piece: u32, total_size: u32, begin: u32, data: Vec<u8>}, Reject{piece: u32} }`, `decode`, `#[total] pub fn accepts(m: &Utmeta, metadata_size: u32, piece_length: u32) -> bool`
  - `ntx_pex::#[derive(Drop)] pub struct Pex { pub added: Vec<(Addr, u16)>, pub added6: Vec<(Addr, u16)>, pub dropped: Vec<(Addr, u16)>, pub dropped6: Vec<(Addr, u16)>, pub added_f: Vec<u8>, pub dropped_f: Vec<u8> }`, `decode`, `encode` (`Addr` comes from `//crates/ntx_dht_wire`)
  - specs: `specs.data_in_range(m, total, piece_len)`, `specs.pex_consistent` (stride ratios per BEP 11).

- [ ] **Step 1: specs** — BEP 10 (`m` dict, `p` payload), BEP 9 (`msg_type` 0/1/2, `piece`, `total_size`, `begin`), BEP 11 (`added`/`added6`/`dropped`/`dropped6`/`added_f`/`dropped_f`). `docs/protocol.md` says received `dropped` entries are **ignored** — encode that as a cited spec decision and still parse the field, for parity. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 2: `accepts` is the DoS gate** — contract: `accepts m total piece_len ≡ true → begin + data.len() ≤ total` (proved via `uadd`) and `piece_length ≡ 0 → false`. A `Data` claiming `begin` past `total_size`, or `data` longer than `piece_length`, must be refused. This is the exact bug class the rewrite exists to kill. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 3: PeX ratio contracts** — `decode` is `None` unless every list length is a multiple of its stride and each flags list is no longer than its address list. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 4: implement, invariants, goals.** **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 5: tests** from `test/t_ext.c`, `t_ext_tx_id.c`, `t_pex.c`, `t_pex_flood.c`, `t_pex_outbound.c`, `t_pex_tx.c`, `t_meta.c`, plus: `total_size = 0`, `begin = u32::MAX`, `data.len() > piece_length`, `added` with 5 bytes, `added_f` longer than `added`, negative `m` value, unknown `msg_type`.
- [ ] **Step 6: sabotage** — drop the `begin + len ≤ total` check; allow `added_f` longer than `added`. Both must fail.
- [ ] **Step 7: Commit** `feat(rattle): proved BEP 9/10/11 extensions`

---

### Task 15: `ntx_piece` — piece/block bookkeeping

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/crates/ntx_piece/{BUILD.bazel,src/lib.rt,src/tests.rt,specs/Lib.antt,proofs/Lib.antt,proofs/Invariants.antt}`

**Interfaces:**
- Consumes: `//crates/ntx_btmsg`, `//crates/ntx_torrent_meta`, `//crates/ntx_bits`.
- Produces (all `#[total]`, pure state, no IO):
  - `#[derive(Drop)] pub struct Bitfield { bytes: Vec<u8>, num_pieces: u32 }` with invariant `length bytes * 8 ≥ num_pieces` and unused high bits clear; `Model` = `List Bool`
  - `pub struct Request { index: u32, begin: u32, length: u32 }`, `blocks_of(piece: u32, piece_length: u32, block: u32) -> Vec<Request>`
  - `pub struct PieceState` with `mark_done(&mut self, r: &Request) -> bool`, `is_complete(&self) -> bool`, `pending(&self, cap: usize) -> Vec<Request>`
  - `piece_range(index: u32, piece_length: u32, total: u64) -> Option<(u64, usize)>`
  - spec: `specs.coverage : List Request → usize → Type 0` (the union of `[begin, begin+length)` is exactly `[0, size)`, no two overlap), `specs.no_overlap`.

- [ ] **Step 1: write `specs.coverage`** — this spec, not the code, defines "piece complete". **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 2: contracts.** `blocks_of` ensures `specs.coverage (blocks_of …) size` and every `length ≤ block`. `piece_range` ensures the last piece is short and `start + len ≡ total` — the off-by-one a weak contract happily allows (Review Focus 1 + 2). **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 3: `mark_done`** ensures either unchanged-and-`false` or gained-exactly-that-block-and-`true`, never both.
- [ ] **Step 4: invariants + goals.** `blocks_of`'s block-offset loop needs `loop-b-…-measure`. Put shared ceiling-division lemmas in `rattle/crates/ntx_bits/lemmas/Arith.antt` with `pub mod Arith` in `ntx_bits/proofs/Lib.antt`, imported as `from Rattle.ntx_bits.crate.lemmas.Arith use …`, and reuse them from Task 9. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 5: tests** from `test/t_session_bitfield.c`, `t_session_piece_guard.c`, `t_session_endgame.c`, `t_session_endgame_dup.c`: last piece short by 1, `piece_length` exact multiple and non-multiple of 16 KiB, `num_pieces` not a multiple of 8, duplicate `mark_done`, a request past the piece end, `cap = 0`, `total = 0`.
- [ ] **Step 6: sabotage** — let the last piece claim a full `piece_length`; allow overlapping requests yet report complete. Both must fail.
- [ ] **Step 7: Commit** `feat(rattle): proved piece and block bookkeeping`

---

### Task 16: Phase 1 gate

> **Read before writing any AnTT text in this task:** load the **`antt`** skill *and* the `rattle` skill, and
> read `antt`'s tables first -- `Definitions are shut`, `Which tactic`, `Habits to drop`, `Common errors`,
> `Two kinds of ℕ`, `At a limit` -- because Lean/Agda habits give wrong text here. At **every open goal** read
> the **first sentence of the refusal** before adding one more item to a `grind` list; it usually names the fix
> (a `use` line, an `unfolding` line, a missing clause, a smaller call). Full rule: Global Constraints.

**Files:**
- Create: `rattle/README.md` (how to prove, how to add a crate, the axiom rule, the sabotage rule)
- Create: `rattle/PROGRESS.md` (per crate: contract settled, goals open, lemmas, mutants tried, proof seconds)

**Interfaces:**
- Consumes: every crate above.
- Produces: the state file phases 2–4 are planned from.

- [ ] **Step 1:** `make -C rattle prove` exit 0, `make -C rattle katest` exit 0, `make -C rattle size` writes a baseline. Confirm no proof escape hatches: `grep -rn "proved *= *False\|unproved_tests\|axioms" rattle/crates` must print nothing. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 2:** `make -C rattle sabotage` over every crate with its recorded mutants. Any mutant that still builds is a finding — strengthen before continuing.
- [ ] **Step 3:** write `PROGRESS.md` — per crate: `src/` lines, cold/warm proof seconds, goals answered, lemmas added, BEP citations. This is the input to the phase-2 plan. **First sentence of the refusal before any `grind` item; `antt` tables before any new proof text** (Global Constraints).
- [ ] **Step 4:** differential test. Add `gen_vectors.py difftest`; run both decoders over `test/vectors/bencode/**` plus a corpus seeded from `test/fuzz/`; report disagreements, naming which side was wrong and why before anything is changed.
- [ ] **Step 5: Commit** `docs(rattle): phase 1 gate — proved pure codec suite`

---

## After this plan

Phases 2 (crypto + TLS 1.3), 3 (IO shell + session), 4 (parity + `build-deb.sh` amd64) get their own plans, written from `rattle/PROGRESS.md`. Phase 2 cannot be planned well before phase 1's real proof costs are measured — which is why phase 1 measures them.
