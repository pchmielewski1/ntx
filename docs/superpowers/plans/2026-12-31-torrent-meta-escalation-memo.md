# torrent_meta escalation memo — the last open row is FALSE, checker-certified (2026-12-31)

Crate `ntx_torrent_meta`: one open row remains, `validate-returns-clause-shape`
(proofs/Lib.antt, grind at 7999:3 at live bytes). Campaign cost for this row: ~14 builds,
three lever families, one shelved family (4 self-inflicted classes), M1 + families A–E + t1
banked PROVED. The row now has a **checker-certified falsifier** — no build, tactic, lemma or
move-out can close it. Zero is unreachable for this crate without a CLAIM change, which is the
operator's call, not a worker's and not the controller's.

## The falsifier [PQ] — ground rows, `refl`-checked by the checker (build L37zd, verdict `found 1`
= the row only, poison none, self-check ok: 40 log lines 2 blocks 0 ownerless; all `npn-` names
absent from the log = post-elaboration silence)

`proofs/Lib.antt:9625-9729` (pin `tm-Lib.L37zd-built` = live = committed `9d7f9ccc…`):

| row | statement | proof |
|---|---|---|
| `npn-acceptable` | `acceptable npn-info npn-whole ≡ true` | `refl` |
| `npn-matches` | `matches npn-info npn-whole npn-meta` | 8 × `refl` fields |
| `npn-if-v2-false` | `if_v2 npn-meta ≡ false` | `refl` (`v2_piece_len 16385` → `bit_and 16385 16384 ≠ 0`) |
| `npn-valid-minus-if-v2` | the other four `valid_meta` conjuncts (incl. `if_v1 ≡ true`) | `refl` |
| `npn-not-valid` | `valid_meta npn-meta → ⊥` | `cc (npn-if-v2-false, vm.4)` |

`npn-info` is an ordinary BEP 3 torrent (name, `piece length` = 16385, 20-byte `pieces`, one
`files` entry) that additionally carries a stray valid BEP 52 `file tree` (one file, 32-byte
root); `meta version` is absent → `meta_version_of ≡ Some zero` (mirrors the C getter default,
`src/core/ntx_torrent_meta.c:21-33`). The C accepts this torrent — `tt_validate_v1` never reads
the tree (`ntx_torrent.c:672`, `:707-711`). The Rattle struct builds `v2_file_tree_root:
tree_root(info)` **unconditionally** (`src/lib.rt:1583`), so the field is `Some` and the
structural `if_v2` guard (specs:1257-1262) fires its third disjunct; `v2_piece_len 16385` is
false, so conjunct 5 of `valid_meta` fails while `validate` must answer `Some`.

The one non-`refl` link, labelled honestly: "`validate npn-info npn-whole ≡ Some npn-meta`" is
not a term of the proof language (`validate` is code-side; `crate.code` has no module, `crate.src
.validate` is a `Syntax.Function`). It follows from `npn-acceptable` + the function's own green
`ensures none { result ≡ None → acceptable ≡ false }` (`src/lib.rt:1559`) + `npn-matches` —
contract facts already proved in this crate, so the conclusion `[INFERRED]` rests on proved
mirrors, not on hope.

## Why no lever can close the row

The row's obligation quantifies over everything `validate` returns; the ask `if_v2 m ≡ true` is
false at a struct the contract forces. All four M2 sub-facts are dead in this arm
(`TM-option4-price.md` `5aaaaf7e`): `v2_piece_len` false at 16385; `files_have_roots`/
`root_is_single` inherit the falsifier; `hybrid_count` guarded away; the mv≡2 proved lemma
(7036-7049) is the wrong arm; the walk family is shelved and the depth wall is a no-option limit
— and none of it matters, because the goal is false, not hard.

## Options for the operator (claim changes; each keeps honesty, none is a silent weakening)

- **A (implementation faithfulness)** gate `v2_file_tree_root` at `src/lib.rt:1583` on
  `meta_version == 2`, matching where the C actually populates v2 roots (`ntx_torrent_v2.c:445`
  sits inside the tree-requiring v2 open path). The contract then holds as written.
  CAVEAT before choosing: hybrid torrents (BEP 47: `meta version` absent + `pieces` + `file
  tree`) — check every consumer of `v2_file_tree_root` on the hybrid path keeps working.
- **B (spec refinement)** narrow the `if_v2` guard's third disjunct (specs:1259,
  `not (opt_none m.v2_file_tree_root)`) to what the BEP 52 sentence actually claims (the comment
  at specs:1253-1255 already cites the governing text). This changes the *definition* of
  "structurally v2" — it must cite the protocol sentence it implements.
- **C (claim split)** the `ensures shape` of `validate` splits `valid_meta` per dispatched arm —
  weakest, changes what the client promises about returned metadata.

Controller recommendation: **A first** (the C's struct never holds a v2 root for a BEP 3
torrent; the unconditional field is the mirror bug), B if the hybrid check fails A. The choice
is the operator's; no worker and no controller ruling will pick it.

## Standing while undecided

Live bytes = committed `9d7f9ccc…`: baseline green assets + the frozen falsifier block
(`npn-*` cite nothing outside the block and nothing cites them); the row stays open and REFUSES
— that refusal is now the campaign's honest certificate, not a to-do. Task 9's zero-gate battery
cannot run until the operator rules; everything else (families A–E, M1, t1, vectors, sabotage)
is banked per the chronicle.
