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

## What would unblock it (override class, ratchet-compatible)
Binder types / statement shapes of the three ranges-facts, obtained as READABLE BYTES from the toolchain
source (`/home/user/Projects/rattle` — precedent: `take_of_length-le` found at
`antt/lib/native/src/List.antt:117`, `7ce6bb7`). A read-only recon is dispatched; if it returns the
generator's output shape, the controller rules the typed-instance build explicitly. Builds remain
controller-ruled one at a time; no worker self-selects.

## Banked assets (usable cross-row by controller ruling)
`file_piece_layer-of-fold` (+6 lets, RM2) · `layer_fits-of-guards` (own binders, shut-`next_pow2`) +
`np_from_ceil`/`guards_of_if`/`fits_holds` with `layer_fits` closed (RM4) · `path_ok_first-step` ·
`he`-class `path_at-root_of-hash` (`f36e6ba`). R1/R4/D reopen rulings wait for the torrent_meta verdict.

## Zero-exit conditions (Task 10)
`found 0 errors` requires: R2 typed instances (above) OR operator ruling accepting documented parks;
R1/R4 closes via cross-row asset reuse (one probe each, controller-ruled after torrent_meta lands);
D fixture closure; then `bazel test` falsifiers `src/tests.rt:712,722,737,782,802`, `make test`,
sabotage `ntx_merkle.sh`.
