#!/usr/bin/env bash
# Task 9 Step 6, recorded as the crate's mutants so `make sabotage CRATE=ntx_torrent_meta` can fail on a lie.
#
# Three mutants, from the plan's wording: "accept `pieces` of length 21; allow `piece_length = 0`. Both must
# fail." All three are CODE-only, which is what makes them a test of the contract rather than of the
# identification: the crate's own `n_hashes` and `hybrid_half` refuse a 21-byte `pieces` string, and
# `piece_length == 0` is refused because a zero piece length makes every length bound divide by zero -- the C
# drops such a torrent at src/core/ntx_torrent_meta.c, and a metadata parser that accepts it is a parser that
# will later compute `num_pieces = total_size / 0`.
#
# The `pieces` width test is written TWICE in src/lib.rt -- in `n_hashes` (twelve spaces of indent) and in
# `hybrid_half` (four, followed by `return false;`) -- so it gets two mutants: weakening one copy must still be
# caught by the other copy's contract, which is the only reason a single mutation there is not absorbed.
#
# NOT YET RUN. The crate is at `verdict: found 1 error` (one row of `rows_go-all_files`'s empty-key arm), and
# against a baseline with a row standing every mutant reads as caught. Run it after that row closes, with BASE
# pointing at the CLEAN log, or let the script build its own baseline.
#
# Rewrites src/lib.rt. Run it when no other agent is building: `bz.sh` serialises the build, not the file.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1          # the rattle/ workspace
F=crates/ntx_torrent_meta/src/lib.rt
T=//crates/ntx_torrent_meta:ntx_torrent_meta
D=${SABDIR:-/tmp/opencode/ntx}
BZ=${BZ:-$D/bz.sh}                            # the one-build-at-a-time wrapper; see its header
mkdir -p "$D" "$(dirname "${BASE#*=}")"
[ -f "$BZ" ] || { echo "no build wrapper at $BZ (SABDIR=/ BZ= to point elsewhere)"; exit 1; }
BASE=${BASE:-$D/tm-sab-baseline.log}
if [ ! -s "$BASE" ] || ! python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN"; then
  echo "no usable baseline at $BASE -- building the crate's real state first. Comparing a mutant against"
  echo "nothing, or against a crate with rows still standing, makes every mutant look caught."
  bash "$BZ" "$BASE" build --keep_going "$T" || true
fi
python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN" || { echo "baseline $BASE is not a verdict; refuse to run"; exit 1; }
python3 tools/gate_stats.py "$BASE" | sed -n '1,3p'
cp -f "$F" "$D/lib.rt.bak-tm"
sha_before=$(sha256sum "$F" | cut -d' ' -f1)
trap 'cp -f "$D/lib.rt.bak-tm" "$F"; sha_after=$(sha256sum "$F" | cut -d' ' -f1)
      [ "$sha_before" = "$sha_after" ] && echo "restored $F byte-for-byte" || echo "RESTORE FAILED $sha_before != $sha_after"' EXIT

run() { # run <tag>
  bash "$BZ" "$D/tm-sab-$1.log" build --keep_going "$T"
  echo "--- $1"
  local gs; gs=$(python3 tools/gate_stats.py "$D/tm-sab-$1.log" 2>&1); echo "$gs" | head -14
  local n; n=$(echo "$gs" | sed -n 's/.*verdict: found \([0-9]*\) error.*/\1/p' | head -1)
  [ -z "$n" ] && echo "$gs" | grep -q "CLEAN, the checker ran and reported nothing" && n=0
  local new; new=$(python3 - "$BASE" "$D/tm-sab-$1.log" <<'PY'
import re, sys, pathlib
def sig(p):
    t = pathlib.Path(p).read_text(errors="replace")
    out = set()
    for blk in t.split("\nerror: ")[1:]:
        l = blk.split("\n")
        m = next((re.search(r"(\S+\.antt|\.rt):(\d+):(\d+)", x) for x in l[1:6]
                  if re.search(r"(\S+\.antt|\.rt):(\d+):(\d+)", x)), None)
        out.add((l[0].strip()[:70], m.group(1).split("/")[-1] if m else "?"))
    return out
print(len(sig(sys.argv[2]) - sig(sys.argv[1])))
PY
)
  if [ -z "${n:-}" ]; then
    echo "RESULT $1: INCONCLUSIVE -- the arbiter says NOT A VERDICT. A mutant that does not compile is this script's bug, not the checker's; read the log before believing anything."
  elif [ "${new:-0}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT -- ${n} error(s), ${new} block kind(s) the baseline does not have:"
    python3 tools/rows.py "$D/tm-sab-$1.log" crates/ntx_torrent_meta 2>/dev/null | grep -E "^###|first sentence" | head -6
  elif [ "${n}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT-WEAKLY -- ${n} error(s) but no new block kind: the mutant only deepened a refusal the baseline already had. Read it before calling it caught."
  else
    echo "RESULT $1: SURVIVED -- the contract accepts what the comment says it refuses. Name the row that should have refused."
    return 1
  fi
}

mutate() { # mutate <from> <to>  -- one unique occurrence or it dies, so a mutant is never a silent no-op
  python3 - "$F" "$1" "$2" <<'PY'
import sys, pathlib
p, a, b = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
t = p.read_text(encoding="utf-8")
n = t.count(a)
if n != 1:
    sys.exit(f"anchor {a[:60]!r} occurs {n} times in {p}, want exactly 1 -- fix the script, do not run it")
p.write_text(t.replace(a, b, 1), encoding="utf-8")
print("mutated:", a[:62], "->", b[:62])
PY
}

# M1a/M1b: 21 is not a multiple of HASH, so a 21-byte `pieces` string is a partial hash and the C drops the
#          torrent for it. Both copies of the width test get the exemption, one at a time.
mutate '            if bs.is_empty() || bs.len() % HASH != 0 {' \
       '            if bs.is_empty() || (bs.len() % HASH != 0 && bs.len() != 21) {'
run M1a-n-hashes; rc1=$?
cp -f "$D/lib.rt.bak-tm" "$F"
mutate '    if bs.is_empty() || bs.len() % HASH != 0 {
        return false;' \
       '    if bs.is_empty() || (bs.len() % HASH != 0 && bs.len() != 21) {
        return false;'
run M1b-hybrid-half; rc2=$?
cp -f "$D/lib.rt.bak-tm" "$F"

# M2: `piece_length = 0` accepted, which is a divide-by-zero waiting in every `total_size / piece_length`
#     bound in the crate and a torrent the C refuses outright.
mutate 'if m.piece_length == 0 {' 'if false && m.piece_length == 0 {'
run M2-piece-length-zero; rc3=$?
exit $(( rc1 | rc2 | rc3 ))
