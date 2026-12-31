# Merkle zero-exit — all-levers-measured + escalation memo (2026-12-31)

Crate: `rattle/crates/ntx_merkle`. Ledger 35 closes; 4 open obligations remain
(`file_piece_layer-loop-k-preserved` R1 · `file_piece_layer-returns-clause-some` R2 ·
`verify_piece_layer-returns-clause-exact` D · `verify-loop-j-preserved` R4). Live bytes
`0c208296b6f998ab75a368b77715e830` (= RM5, committed).

## Per-row lever ledger (every class tried, with commits)
| row | classes measured | outcome |
|---|---|---|
| R1 loop-k-preserved | omega-twins RK `24a7b97`; full-application RJ2 `cd202f4` (budget wall, snoc crossed 12.8M) | PARKED early (economy cap `67aeeaa`) |
| R2 returns-clause-some | full-application RL `10708cd` dead; declaration-out RM family `0774fe2`→`0c20829` (killed the 12.8M steps ceiling — `71186c9`; closed `layer_fits` conjunct — `8c62a46`; final instance dictation followed — this memo) | **PERMANENT PARK** at one refused let |
| D clause-exact | splits-wall XA3 (declaration-out dead there), fixture-shelved | FIXTURE |
| R4 loop-j-preserved | omega RJ4 `a89979c` honest zero | PARKED |

## The singular blocking ask (R2)
`slots_eq : known.slots.result ≡ 2 ^ cond (…) / 2 ^ layer_L known.args.piece_len` refuses with
"list a lemma about the terms that it did not look into, or the instance that you need, `grind (h a)`";
named-instance list stable across two builds: `known.ranges-loop-k.out-facts.1`,
`known.new-out.range-facts.1`, `known.ranges-loop-i.lev-facts.1` — "if the goal needs one, list it with
its arguments". Model atoms (`layer_L = 33` beside `2^layer_L = 2`) are grind-I-STOPPED: the equation is
measured UNPROVED-FROM-LISTED-FACTS, not false (`ad88035`).

## Why no seventh build is ruled today
Typed instances of the three ranges-facts have NO bytes behind them on disk: the `known` record is
GENERATED per-row by the compiler (sandboxed), and bare listing was insufficient (sibling GREEN closed the
same class bare — weak hypothesis, not license). This is the `6df086d` class: the ask cannot be spelled
from readable bytes.

## Override class EXECUTED AND CLOSED (2026-12-31, RM6 round) — memo FINAL
The recon returned the generator's shapes (`6c7f9f0`); the print decider ran on the bazel-cache `.oantt`
files (E2's `--standalone` form fails — module resolution needs a project file; the cache print works
outside bazel, rc 0), and the `{l}` question was ANSWERED: no binder at the `-facts.1` projection
(green precedent `crates/ntx_torrent_meta/proofs/Lib.antt:2629`). The seventh build was RULED on the
condition "launch ONLY if the instances type" — the ground work proved BOTH DESIGN-STOP keys and spent
zero builds:
1. **Untypable from row bytes** — block census over RM5's own lines: `get_elem?` 0×, `HasAt` 0×,
   `vec-Vec` 0×, `2^8` 0×; no element of `loop-k.out` or `loop-i.lev` is ever named; the only available
   `take`↔element lemma has an element fact as its own conclusion (a new `native.List` lemma = the
   `6df086d` tax, not a row instance).
2. **Unreachable** — instance conclusions are byte-bound (`item < 2^8`) / length-bound
   (`2 * length items < address_space target`) claims; the goal is one ℕ-equation with no `<`, no
   element, no shared reducing head; even a manufactured index-0 instance has no subgoal to fire at.
The vacuous `new-out.range-facts.1` (carrier `[]`, `get_elem? [] i ≡ none` List.antt:35) was excluded
with the quoted reason. The no-instance line is a REPORT (`matter.rs:806`, "It is no advice: such a
hypothesis is often idle") and the census proved the named hypotheses idle for this goal — RM5's re-print
of the same three names was the idleness datum, not an unfollowed demand. **All levers measured,
including typed instances. No build for this ask, ever, unless new bytes appear.**

## Banked assets (usable cross-row by controller ruling)
`file_piece_layer-of-fold` (+6 lets, RM2) · `layer_fits-of-guards` (own binders, shut-`next_pow2`) +
`np_from_ceil`/`guards_of_if`/`fits_holds` with `layer_fits` closed (RM4) · `path_ok_first-step` ·
`he`-class `path_at-root_of-hash` (`f36e6ba`). R1/R4/D reopen rulings wait for the torrent_meta verdict.

## Zero-exit conditions (Task 10)
`found 0 errors` requires: R2 typed instances (above) OR operator ruling accepting documented parks;
R1/R4 closes via cross-row asset reuse (one probe each, controller-ruled after torrent_meta lands);
D fixture closure; then `bazel test` falsifiers `src/tests.rt:712,722,737,782,802`, `make test`,
sabotage `ntx_merkle.sh`.
