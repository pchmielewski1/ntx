# Prompt for the local agent: close Task 9's 24 open errors

You are the local agent on the machine that can build Rattle. Apply this recipe. Do not treat it as a status note.

Branch: `feat/rattle-rewrite`.
Crate: `rattle/crates/ntx_torrent_meta`.
Tree this recipe was written against: `43bbf32` (2026-12-28 10:14 CET). If HEAD has moved, remeasure first and follow the fresh log. Declaration names stay the authority; line numbers in older notes have already drifted.

Task 9 is `ntx_torrent_meta`. Its closing commit in `docs/superpowers/plans/2026-12-20-rattle-rewrite-phase1.md` is `feat(rattle): proved torrent metadata validation (BEP 3/27/47/52)`. The crate is not closed while any proof obligation is open. The exit notes in `proofs/Lib.antt` record why a row is still open. They do not close the row. A KAT run under a temporary `proved = False` flip is behaviour evidence only. The last such measurement, commit `8200b07`, left the library verdict at `found 24 errors`.

## Done means

One both-targets verdict, and nothing weaker:

```sh
./rattle/fex.sh build --keep_going //crates/ntx_torrent_meta:ntx_torrent_meta
python3 rattle/tools/gate_stats.py LOG --crate rattle/crates/ntx_torrent_meta
```

Required on that log, both targets:

- `found 0 errors`
- `gate_stats` exit 0, `poison: none`, parse aborts 0, unresolved-name errors 0
- no `proved = False`, `unproved`, `unproved_tests`, or `axioms` left in any `BUILD.bazel`
- `python3 rattle/tools/needs_check.py` reports 0 missing
- `make -C rattle test CRATE=ntx_torrent_meta` actually runs and passes, on the proved target
- `python3 rattle/tools/gen_vectors.py torrent --check` still reports the table green
- `make -C rattle cites` does not grow `crates/ntx_torrent_meta` past the ratchet ceiling in `rattle/tools/cite-baseline.json`

Then commit `feat(rattle): proved torrent metadata validation (BEP 3/27/47/52)` and put the sabotage result in the message. The plan's two mutants: accept a `pieces` value of length 21; allow `piece_length = 0`. Both must fail the verdict, and the commit must quote the checker's text naming the goal. An exit code alone is not a sabotage result. Force a rebuild so a cached theorem cannot answer `exit 0`.

Also close the two ambient obligations if the fresh verdict still prints them: `walk_child_into-overflow_sub-result` and `addr_end-overflow_mul-base`. They sit outside the audit's 23 and are still proof obligations. The gate is the verdict's own error list, not the number 24.

## Hard rules

- Every Bazel call goes through `rattle/fex.sh`, with `--spawn_strategy=local`.
- Do not weaken an `ensures`, strengthen a `requires`, or edit `src/` or `test/` in the C tree.
- Do not commit `proved = False`. A diagnostic flip is allowed only to run a KAT while obligations are open, and it must be reverted in the same command, with the `BUILD.bazel` hash checked afterwards.
- Do not delete an open declaration to make a count fall. Do not replace its tactic with a weaker statement.
- A falling error count is progress only after `gate_stats` attributes every remaining block by name, with parse aborts 0 and unresolved names 0. Quote both `found N errors` lines.
- Copy goal names, field names, and refusal text out of the checker log. Do not retype them from memory.
- One change, then one verdict. A batch of citations does not tell you which citation did the work.
- Stop a row after three blind retries of the same refusal. A refusal that names a new term, a new field, or a new instruction is information and may continue, with the checker text kept.
- If a model is a real counterexample — the code answers one value and the spec, once opened, answers another — stop. Report the model, the C line, and the spec clause. Do not "repair" it by narrowing the contract.
- Prove a new lemma in isolation first (`antt check`, or a verdict in which that lemma's own declaration is the only new thing). A lemma that proves and is never used is not a closure. After citing it, the row's block multiset must change, or the row must disappear.
- A declaration may call only lemmas declared above it. A forward reference stops the file elaborating and silences every later row.
- State a route lemma in the shape the goal's term has. An append lemma does not fire where the argument is an opaque variable. The shape that has worked in this crate is the snoc / take-drop form, applied at the loop's own index.
- Bind a call whose value is a `match` arm, inside the arm: `let aligned = align_ok(...); aligned`. A call left as the arm's value gets no record, and the prover never reads its `ensures`.
- `grind only (...)` drops every hypothesis the goal does not bind. Use it only as a probe. A row whose premise lives on a call record will fail under `only` even when the full `known` still has that premise.

## Step 0 — fresh inventory, before any edit

1. `git fetch` and confirm you are on the commit you intend to edit.
2. Run the both-targets `--keep_going` build above. Save the log.
3. Run `gate_stats` on that log. Write down every failing declaration name, the caret, the error kind, and the `It did not look into` terms.
4. Compare that list with the 24 names in the next section. Work from the fresh list. If a name below is already gone, do not reopen it. If a new name appears, it belongs to this job.
5. Read the current tactic of each still-open row before changing it. Several rows already contain the failed attempt and the next step. Do not spend a build rediscovering a refusal the file already quotes.

The 24, as last measured, were 23 failed proof declarations plus one code-side summary:

1. `path_is_padding-returns-then-len-ne2`
2. `has_layer_root-returns-else-deref`
3. `layers_ok-returns-else-deref`
4. `v1_entry-returns`
5. `layers_ok-returns-then-not-layer_row_ok`
6. `paths_eq-returns-then-not-eq`
7. `align_ok-returns-then-off-ne0`
8. `hybrid_ok-returns-else-addr_end`
9. `webseeds-returns`
10. `v1_body-returns-else-sum_lengths`
11. `v1_body-returns`
12. `v2_body-returns-else-tree_files`
13. `align_ok-returns-then-entry_length-off`
14. `validate-returns-clause-some`
15. `tree_root-returns-then-len-ne1`
16. `addr_end-returns-then-first-ps`
17. `leaf_file-loop-i-preserved`
18. `leaf_file-returns`
19. `walk_into-returns`
20. `has_layer_root-returns`
21. `v1_body-returns-then-n_hashes-ceil_div`
22. `v2_body-returns-then-is_empty`
23. the code-side summary for `src/lib.rt` `layers_ok` (`returns-in-None`, `returns-then-not-has_layer_root`, `loop-j-preserved`, `returns`)
24. `validate-returns-else-files_of-clause-none`

A comment above `align_ok-returns-then-entry_length-off` says `CLOSED`. The later exit note and the 24-error verdict say it is open. Believe the fresh verdict.

## What is actually stuck

These rows fail because the prover does not open a term. They are not 24 separate bugs in `validate`.

- Dictionary lookup stays stuck. Spec keys are numeral lists (`k_name` is the bytes of `name`, which the refusal prints as `110 ∷ []`; `k_piece_layers` prints as `115 ∷ []`). Code keys are generated constants (`K_NAME-value`, `K_PIECE_LAYERS-value`). `get v k` is `lookup (entries_of v) k`. On a matched dictionary the record holds `Dict field-0`, and `grind` leaves `get` unexpanded, so `get_bytes` answers freely.
- A callee contract sits on a generated record (`v1_entry-ensures-as-written`, `files_of`'s call record, the loop invariant's `path` field). If that field is not cited, the prover does not see the promise.
- `2 ^ usize_bits` and `2 ^ this_target.target.are_powers.*` do not compute. Bounds that need the `u64` width stall on those atoms.
- `walk` / `rows_go` / `tree_ok` hit `grind`'s depth limit. Raising `steps` only changes the refusal text.
- `paths_eq` compares byte slices with derived `PartialEq`. That `.eq` does not unfold to `paths_eqb`.

`get-lookup` already proves `get v k ≡ lookup (entries_of v) k` by `refl`. `dict-view-back` already proves `Value-Dict-pair-list-view (Value-Dict-pair-list-back xs) ≡ xs`. `get_rows-Dict-back` answers only a list given as `dict_of xs`. `entries_of (Dict xs) = entries_view xs`, and `entries_view xs = Value-Dict-pair-list-view xs`. The missing piece is a lemma that turns `get` of a matched `Dict` into `lookup` of that dictionary's own row list, so the later `elim` in `get_bytes` has a scrutinee it can split.

## Order of work

Do the families in this order. A later family depends on an earlier one. After each family, remeasure both targets before starting the next.

1. Dictionary lookup.
2. The `piece layers` byte arms and the `layers_ok` summary.
3. Rows whose only remaining gap is a call-record field or a path term.
4. `u64` bounds that stall on `usize_bits`.
5. The three fuel rows, plus `walk_into-returns`, via one exit-index lemma.
6. `paths_eq`.
7. Ambient overflow rows, if the verdict still prints them.
8. Full crate verdict, proved KAT run, sabotage, closing commit.

## Family 1 — dictionary lookup

This family is the blocker named on `validate-returns-clause-some`:

> with `kn` in, the code's `get_bytes info (K_NAME-value {𝓁}).now` and `known.dict_bytes-name.result` sit in the same class and the spec side still separates: the model keeps `get info (K_NAME-value {𝓁}).now` = `Some x''` unexpanded, so `get_bytes`'s `elim` answers for free.

The key equation is already written on that row:

```text
let kn : (K_NAME-value {𝓁}).now ≡ k_name = refl
```

Do not add that equation again and call it a new attempt. `110 ∷ []` is `k_name`. The wall is the unexpanded `get`.

Write these lemmas above the first row that will cite them. Prove each one before citing it.

```text
pub get-Dict-view : (rows : Value-Dict-pair-list) (k : List ℕ) →
    get (Dict rows) k ≡ lookup (entries_view rows) k
```

This should be `refl` after `unfolding get entries_of entries_view`. If it is not `refl`, stop and quote the checker. Do not replace it with a weaker statement.

```text
pub get-Dict-back : (rows : List (List ℕ × Value)) (k : List ℕ) →
    get (Dict (Value-Dict-pair-list-back rows)) k ≡ lookup rows k
```

Prove it from `get-Dict-view` and `dict-view-back`. This is the form the code records actually hold: a matched dictionary is `Dict (Value-Dict-pair-list-back known.in-Dict.field-0)`.

```text
pub get-key-eq : (v : Value) (k1 k2 : List ℕ) → k1 ≡ k2 → get v k1 ≡ get v k2
```

`refl` congruence. Cite the instance, do not leave `grind` to invent it. The code side uses `K_*-value` and the spec side uses `k_*`.

Then, on each row whose refusal names an unopened `get`, do this and nothing else on the first attempt:

1. From the arm's own record, write the equation the match already established. For a dictionary arm that is `known.args.info.now ≡ Dict (Value-Dict-pair-list-back known.in-Dict.field-0)`, or the same shape for `whole` / `fe`. Prove that equation with `grind` from the record fields the checker already named (`in-Dict`, `dict_get-….ensures.value`). If the equation is false, the build must say so.
2. Rewrite `get` with `get-Dict-back` (or `get-Dict-view`, whichever matches the record's spelling).
3. Cite the key equation for that key.
4. Only then run `grind` on the row, with those new `let`s in the list.

Apply this family to:

- `validate-returns-clause-some` — `name`, and the other `matches` fields the fresh refusal still names. The model on the old log had `opt_bytes_eqb (name_of info) m.name = false`. After the lookup opens, that model must become impossible. If the opened spec and the returned name still differ, that is a real bug in `validate` or in `name_of`. Stop and report it.
- `v1_body-returns` and `v1_body-returns-else-sum_lengths` — refusals name `get info k_length`, `get info k_files`, `get info k_name` / `K_NAME-value`.
- `v1_body-returns-then-n_hashes-ceil_div` — after the lookup opens, finish it in family 4 if `usize_bits` is still the refusal.
- `webseeds-returns` — `get whole k_url_list`. The C never reads `url-list`; the contract still has to prove.
- `v1_entry-returns` — after lookup, the remaining gap named by the old note is `path_components` versus `path_bytes`. `path_components`'s own `ensures` is `result ≡ specs.path_bytes xs.now`. Cite `known.path_components.ensures.value` only after `get` of `path` is open. If the refusal then names `2 ^ usize_bits`, finish that atom in family 4.
- `hybrid_ok-returns-else-addr_end` — `get info k_length`, `get info k_files`, then `file_metas_of`.
- `path_is_padding-returns-then-len-ne2` — see the dedicated step below. The other arms of this row already have a tactic. The open arm is the `VList` arm.

### `path_is_padding`, VList arm

The file already says what was tried and what was not. `grind` will not split `length (path_bytes (get_list fe k_path))`. Citing `path_bytes-length` at `known.args.fe` did not help. `rw` cannot rewrite the generated goal. The untried step, written in the arm, is to state the length fact over the path the goal itself uses:

`known.before.before.before.before.before.before.before.args.fe`

`grind` keeps that record and `known.args.fe` in different classes. After family 1 opens `get` of `path`:

1. Prove, from the arm record, that the outer `fe` and `known.args.fe` are the same value. If they are not, quote the refusal.
2. State `path_bytes-length` at the outer path, not at `known.args.fe`.
3. Use the arm witness `cs.len() ≢ 2` and `Vec::len`'s contract, which the other arms already name.

Do not add another citation of `path_bytes-length (get_list known.args.fe.now k_path)`. That citation is already in the tactic and the row is still open.

## Family 2 — `piece layers`

`k_piece_layers` is `115 ∷ []`. The local equation `(K_PIECE_LAYERS-value).now ≡ k_piece_layers` is already in `has_layer_root-returns-else-deref` and `layers_ok-returns-else-deref`.

On rows 2 and 3 the `Int` arm already closes. Job 44 measured that the binder rename to `kd` closed that arm, and that the `wf` equation was not what closed it. Do not redo the rename. The printed block moved to the `Bytes bs` arm. That arm is the work:

- `has_layer_root-returns-else-deref`, `Bytes bs` arm, caret previously `Lib.antt:1827`. Terms named: `115 ∷ []`, `byte_rows (get_rows (the (get known.args.whole.now k_piece_layers)))`.
- `layers_ok-returns-else-deref`, `Bytes bs` arm. Terms named: `115 ∷ []`, `layer_pairs known.args.whole.now`, `file_metas_of known.args.fs.now`.

The arm premise says the looked-up value is `Bytes bs`. A `Bytes` value is not a dictionary, so `member_of` / `layers_ok_whole` must be false. The lemmas `member_of-rows` and `layer_pairs-rows` require

`get whole k_piece_layers ≡ Some (Dict (Value-Dict-pair-list-back rows))`.

That hypothesis is the wrong constructor for this arm. Do not cite those two lemmas on the `Bytes` arm. Write the `Bytes` counterpart, over plain variables, and prove it before citing it:

```text
pub member_of-bytes : (whole : Value) (bs : List ℕ) (r : List ℕ) →
    get whole k_piece_layers ≡ Some (Bytes bs) → member_of whole r ≡ false
```

and the same shape for `layer_pairs` / `layers_present` if the `layers_ok` byte arm asks for them. The proof is: family 1 opens `get`; `entries_of` of a non-dictionary... no: here the metainfo `whole` may still be a dictionary, and the value stored under `piece layers` is the `Bytes`. So the lemma is about the looked-up value, not about `whole` itself. Unfold `member_of` and `layers_present` from the spec and case-split the looked-up value. A `Bytes` is not a `Dict`, and both specs answer false on that case. Check the spec clauses before writing the lemma; quote the clause you used.

`has_layer_root-returns` already cites `member_of-rows` and a proved `h` of the dictionary shape. Its old refusal still named `get whole k_piece_layers`, `115 ∷ []`, and `byte_rows (get_rows (the (get whole k_piece_layers)))`. After family 1, remeasure this row before changing its tactic. If the block is unchanged, the cited `h` is not entering the class of the goal's `get`. Rewrite the goal's `get` with `get-Dict-back` at the same `rows` that `h` uses, then cite `h` again.

`layers_ok-returns-then-not-layer_row_ok` and the code-side `layers_ok` summary name the same three terms: `get whole k_piece_layers`, `115 ∷ []`, `layer_pairs whole`. A deletion test already recorded that this row's extra citations were inert and were taken out; the remaining obstacle was the `layer_row_ok` / `entries_ok` fact. After `layer_pairs` is pinned to the dictionary rows by family 1 plus `layer_pairs-rows`, remeasure. If the row still refuses, the next fact is the one the loop witness already has: the row at the refusing index fails `layer_row_ok`. State that fact over the rows list and the index, in snoc form, and cite the instance. Do not put the deleted citation list back unchanged.

The old note says no accepted torrent reaches the non-dictionary `piece layers` arm, because `layers_present` fails. That is a claim about the caller. The open row is the callee's own contract. Close the callee.

## Family 3 — call records and path terms

Do these only after the fresh refusal no longer names an unopened `get` as the first obstacle.

- `validate-returns-else-files_of-clause-none`. The lemma `files-of-none-then-acceptable-false` is already proved and already cited. The row's own experiment showed `grind only` fails because the premise `files_of … ≡ None` is a field of the call record, and `only` drops it. Keep the full `known`. Cite `known.files_of-files.ensures.value` (copy the actual field name from the fresh log or from the checker error `its fields are …`). Then apply the proved lemma to `known.args.info.now`, `known.args.whole.now`, and the name `validate` passed. The `nm` equation is already in the tactic. If the fresh refusal is still the depth limit, split the row: one lemma for "this arm implies `files_of` is `None`", one application of the already proved implication. Do not raise `steps` again; that probe is already recorded as changing only the refusal text.
- `leaf_file-loop-i-preserved`. The two-arm `elim` on `known.is_empty-2.result` is already written, and `drop_empty-app1` was already inert because the invariant is stated at the loop counter while the goal is stated at `before.i.result`. The missing equation is that index shift: `before.i.result` and the predecessor of the current index, or `drop` of the prefix at those two indices, are the same list. State that equation from the record fields the caret names, prove it, and only then cite `drop_empty` / `reverse`. The path term in the goal is a `Vec` view; a lemma stated over `List ℕ` will be refused with the type error the file already quotes. Match the type the goal prints.
- `leaf_file-returns` and `walk_into-returns`. The false `root_of` contract was fixed in `66c6945`. `walk_into-returns` is not waiting on another `file_metas_of` append lemma: that lemma proved and closed nothing, and the model still had `some (walk …) = false`. The walk's success is the premise. Family 5 has to produce it. Remeasure these two after the exit-index lemma exists, before editing their tactics.
- `leaf_file-returns` path term: `drop_empty (reverse (drop i prefix))`. Same index discipline as the loop row. Do not cite a path lemma at `known.args.prefix` if the goal prints the `before.…args.prefix` path.

## Family 4 — `u64` bounds, without computing `usize_bits`

Do not retry these, the file already records them as inert:

- citing `known.target.are_powers.2` — the atom comes back under the new name `2 ^ known.target.are_powers.0`;
- `omega (known, known.wide_words.address_space)` on a goal whose path ends in `Bool` — `omega` cannot read that goal.

The way through is a lemma over plain `ℕ`, using the guard the code already tests, with no `usize_bits` in the statement. Prove the lemma with `omega` on the numeric statement, where `omega` can read it. Then cite the instance on the row.

Rows and the guard each one already has in the code:

- `align_ok-returns-then-off-ne0`: `if off != 0 && off % ps != 0 { return false; }`. The spec is `align_go`. The old model was `align_go … = true` at `ps = 2`, `off = 1`. After the guard witness is in the context, that model must die. `align_go-app` is already proved; use the snoc step at the loop index, the same way `drop_padding-returns` uses `take-all`.
- `align_ok-returns-then-entry_length-off`: `if entry_length(&files[i]) > U64_MAX - off { return false; }`. The old model had `entry_length.result` near `2^64` and `align_go = true`. The lemma is: if the length is greater than `U64_MAX - off`, `align_go` is false. The current tactic already cites `entry_length`, `len`, `target-width`, and `wide_words.address_space`, and the row is still listed open. Remeasure first. If it still fails, the missing fact is the spec step, not another target field.
- `v1_body-returns-then-n_hashes-ceil_div`: the code compares `n_hashes(info) != ceil_div(total, ps)` on `u64`. The lemma relates `pieces` length, division by 20, and `ceil_div`, over `ℕ`, under the bounds the earlier arms already established (`ps > 0`, total fits in `u64`).
- `addr_end-returns-then-first-ps`: the file already names the route lemma and says a rewrite does not reach the contract record. The lemma to finish is the lower bound, over plain variables: with `0 < ps` and a non-empty file, `np_files pre ps * ps + spec_length f ≤ addr_end (pre ++ [f] ++ post) ps`, then the take/drop form at the loop index. `addr_end-over-of-guard` and `addr_end-over-of-take` already exist. The note says citing `addr_end-over-of-take` was inert because the row has no witness for `i`, `fm`, and `rest`. Bind those witnesses with `let` from the loop record (`loop-i.i`, the element, `drop`), and cite the take lemma at those bound witnesses. Do not list the record fields as the lemma's arguments in a `search`; that probe pinned the arguments and refused.
- `hybrid_ok-returns-else-addr_end`: once `addr_end`'s `None` arm is proved, this row is the caller. Cite `known.addr_end-….ensures.value` — copy the binding name from the log — and the family 1 lookup of `length` / `files`.

`v1_entry-returns` joins this family only if, after family 1, its refusal is the `usize_bits` atom rather than the path field.

## Family 5 — fuel, one exit-index lemma

These rows are the ones the audit said it could not settle on paper:

- `v2_body-returns-else-tree_files`
- `tree_root-returns-then-len-ne1`
- `v2_body-returns-then-is_empty`
- and, by the note on the row itself, `walk_into-returns`

Do not spend another build on bare `grind (known)`, on `steps 12800000`, or on `grind only` over these rows. Those probes are recorded. `steps` moved the refusal from the depth limit to "prove a part of the goal as a lemma of its own".

`walk`, `rows_go`, and `walk_child` are in `specs/Lib.antt`. Fuel drops by one per dictionary level, and every row of one directory is walked at the same child fuel. `walk zero` is `None`. `tree_files_of fuel info` is `walk fuel (get info k_file_tree) []` only when `tree_ok fuel info` holds.

Write the lemma over plain variables, by induction on fuel, above the rows that cite it:

```text
pub walk-exit : (fuel : ℕ) (v : Value) (prefix : List (List ℕ)) (fs : List SpecFile) →
    walk fuel (Some v) prefix ≡ Some fs →
    …
```

The conclusion is the fact the open rows ask for, not a restatement of `walk`. From the rows' own refusals, the needed facts are:

- if `tree_files` returned `Some fs`, then `tree_files_of FUEL info ≡ Some (file_metas_of fs)`;
- if that list is empty, `v2_body` answers false, matching `if fs.is_empty() { return false; }`;
- if `tree_root` sees a length other than 1, it answers `None`;
- when `walk_into`'s loop exits, `walk fuel (Some v) prefix` is `Some` of the files the loop appended.

`walk_into-returns` failed with `some (walk …) = false` in the model, at `fuel = 1`, empty rows, loop index 0. The exit lemma has to prove the walk succeeded under the row's premise. A congruence about `file_metas_of` cannot do that; that attempt is already falsified and removed.

Also record, in the lemma's comment, the fuel correspondence the audit named: `dir_ok (suc fuel)` asks `every_child_ok`, which asks `tree_child_ok (suc fuel)`, which asks `dir_ok` again; `walk (suc fuel)` asks `rows_go fuel`, which asks `walk_child fuel`. Both drop two per dictionary level. If the induction does not follow that drop, the lemma will not match the spec.

`FUEL = U64_MAX`, and the code passes `usize::MAX`. The C parses with depth 32, so a deeper tree never reaches these walks in C. That caller obligation is disclosed and is not a licence to leave these four rows open. Prove the rows at the fuel the spec and the code actually use.

After the lemma proves, cite the instance at each row's own `fuel`, `info` or `v`, and `prefix`. Remeasure. A row that still refuses gets its new refusal quoted; do not add the old citation list back.

## Family 6 — `paths_eq`

`paths_eq-returns-then-not-eq` asks for `paths_eqb a b ≡ false` on the arm where the code returned false. The code returns false when lengths differ, or when `a[i].as_slice() != b[i].as_slice()`. `paths_eqb-of-true` is already cited and the row is still open. The file records five inert refusals. Do not cite `paths_eqb-of-true` again as the next attempt.

The derived `PartialEq` on the byte slices does not unfold. Two ways out, in this order:

1. A lemma, over plain variables, that slice inequality of two `Vec<u8>` contents is `list_eq eqb` of those contents being false. Prove it from the actual `PartialEq` implementation the checker names. If the checker says that impl has no unfoldable equation, this lemma will not elaborate; quote that refusal and go to step 2.
2. Change only the comparison in `paths_eq` so the loop compares bytes with a function whose contract is already `paths_eqb` / byte-list equality. Keep the same accept and reject answers. This is a code change, so the row's contract stays `result ≡ specs.paths_eqb a.now b.now`, and the crate verdict has to be rerun. Do not change the contract to match a weaker comparison.

The C compare this function serves is `src/core/ntx_torrent.c:417`, path and length. Do not add a root comparison.

## Family 7 — ambient overflow

If the fresh verdict prints them:

- `walk_child_into-overflow_sub-result`: the code tests the subtraction before doing it. The obligation is that the guard was taken. Use the arm witness `known.if-….is` and `omega` on the numeric bound, not on the `Bool` contract.
- `addr_end-overflow_mul-base`: the multiply sits inside `if len > 0`, and the code refuses when `ps != 0 && first > U64_MAX / ps`. The lemma is `first * ps ≤ U64_MAX` under that guard, over `ℕ`. The comment that the accept answer does not wait on this proof is not a closure.

## What "the code already refuses" does not excuse

Keep these distinctions in the commit message.

- `validate-returns-clause-some` is about the returned name, not only about accept/reject. The 768-byte hybrid name is a separate, labelled divergence: C truncates the name to 767 bytes in `src/core/ntx_torrent.c:404`, and this crate does not. Do not "fix" that divergence inside a proof row. If the fresh model shows a name mismatch on a short name, that is a bug.
- `align_ok` enforces BEP 47 alignment. The C function `tt_hybrid_layout_ok` does not. `hybrid_ok` calls `align_ok`. An unproved `align_ok` row leaves open whether this crate refuses a hybrid torrent the C accepts. Closing the proof does not by itself decide that divergence; the KAT labels do. Do not delete the alignment check to make the proof easier, and do not claim the row is harmless because C ignores alignment.
- `webseeds` and `tree_root` have no C reader. Their contracts still have to prove. A later crate may read those fields.

## Per-row stop rule

For each row, the report you leave in the commit is:

- declaration name
- fresh refusal, verbatim, with caret and log hash
- the one fact added
- the new block multiset from `gate_stats --diff`
- closed, or still open with the new refusal

If three informed attempts leave the same terms unopened, stop that row, leave the tactic as it stands, and go to the next family. Do not freeze the row with a new exit note and move on to Task 10. Task 9 stays open until the verdict is clean.

## Out of scope

- Task 10 (`ntx_merkle`, `ntx_hash_msg`) and every later task.
- Editing the C tree.
- Updating the stale progress table in the phase-1 plan, except to mark Task 9 done after the closing commit.
- Declaring the 24 errors non-blocking.
