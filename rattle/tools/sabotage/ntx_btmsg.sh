#!/usr/bin/env bash
# Task 11 Step 7, recorded as the crate's mutant so `make sabotage CRATE=ntx_btmsg` can fail on a lie.
#
# Three mutants. M1 and M2 are code-only, which is deliberate: `bitfield_get`'s `ensures one`/`ensures zero`
# tie the answer to `specs.bf_at_p`, and `bitfield_len_ok`'s single `ensures` ties it to
# `specs.bitfield_len_ok p np = eqb p ((np + 7) / 8)` (specs/Lib.antt:268-269), so the ONLY thing that can
# refuse them is the contract. Their authority is the C: src/core/ntx_session_peer.c:904,
# "if (i / 8 < plen && (payload[i / 8] >> (7 - i % 8)) & 1)" and :899,
# "if (plen != ((size_t)tt->np + 7) / 8)" ("bad_bitfield_len"). M3 is the plan's own mutant -- accept a
# `piece` frame the C skips -- and is the one that also breaks a `needs` name, which is how this crate pins
# the eight-payload-byte gate.
#
# MEASURED 2026-12-30: all three CAUGHT. M1 -> `bitfield_get-returns-clause-one` and `-zero` refuse
# ("list a lemma about the terms that it did not look into, or the instance that you need"). M2 ->
# "`bitfield_len_ok` has goals that its tactic doesn't prove". M3 -> "`frame` has goals that its tactic
# doesn't prove" plus module `Rattle.ntx_btmsg.crate.needs` has no
# `frame-returns-then-need-lt8-clause-bad-goal`, i.e. the obligation for that gate is named and inhabited,
# so removing the gate removes the name it needs.
#
# Baseline discipline: "caught" means a block kind the baseline does not have, NOT "the build went red".
# Against a broken baseline every mutant looks caught, which is the same no-op as a checker that catches
# nothing; so the baseline must itself be a verdict, and is built if it is not.
#
# Rewrites src/lib.rt. Run it when no other agent is building: `bz.sh` serialises the build, it does not
# serialise the file.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1          # the rattle/ workspace
F=crates/ntx_btmsg/src/lib.rt
D=${SABDIR:-/tmp/opencode/ntx}
BZ=${BZ:-$D/bz.sh}                            # the one-build-at-a-time wrapper; see its header
mkdir -p "$D" "$(dirname "${BASE#*=}")"   # BASE may name a directory that does not exist yet
[ -x "$BZ" ] || [ -f "$BZ" ] || { echo "no build wrapper at $BZ (SABDIR=/ BZ= to point elsewhere)"; exit 1; }
BASE=${BASE:-$D/bt-sab-baseline.log}
if [ ! -s "$BASE" ] || ! python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN"; then
  echo "no usable baseline at $BASE -- building the crate's real state first"
  bash "$BZ" "$BASE" build --keep_going //crates/ntx_btmsg:ntx_btmsg || true
fi
python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN" || { echo "baseline $BASE is not a verdict; refuse to run"; exit 1; }
python3 tools/gate_stats.py "$BASE" | sed -n '1,3p'
cp "$F" "$D/lib.rt.bak-bt"
trap 'cp "$D/lib.rt.bak-bt" "$F"; echo "restored $F"' EXIT

run() { # run <tag>
  bash "$BZ" "$D/bt-sab-$1.log" build --keep_going //crates/ntx_btmsg:ntx_btmsg
  echo "--- $1"
  local gs; gs=$(python3 tools/gate_stats.py "$D/bt-sab-$1.log" 2>&1); echo "$gs" | head -12
  # Three states, read from the arbiter rather than the log's shape. A CLEAN mutant log is SILENT -- the
  # checker prints `found N errors` only when it has errors -- so silence against a clean baseline is the
  # SURVIVED case, which is the finding. Only NOT A VERDICT is inconclusive.
  local n; n=$(echo "$gs" | sed -n 's/.*verdict: found \([0-9]*\) error.*/\1/p' | head -1)
  [ -z "$n" ] && echo "$gs" | grep -q "CLEAN, the checker ran and reported nothing" && n=0
  local new; new=$(python3 - "$BASE" "$D/bt-sab-$1.log" <<'PY'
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
    echo "RESULT $1: INCONCLUSIVE -- the arbiter says NOT A VERDICT: nothing executed, the run died before the checker, or it was a .dev trial. Read the log before believing anything."
  elif [ "${new:-0}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT -- ${n} error(s), ${new} block kind(s) the baseline does not have:"
    python3 tools/rows.py "$D/bt-sab-$1.log" crates/ntx_btmsg 2>/dev/null | grep -E "^###|first sentence" | head -6
  elif [ "${n}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT-WEAKLY -- ${n} error(s) but no new block kind: the mutant only deepened a refusal the baseline already had. Read it before calling it caught."
  else
    echo "RESULT $1: SURVIVED -- the contract does not say what the comment claims. Name the row that should have refused."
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
print("mutated:", a[:66], "->", b[:66])
PY
}

# M1: LSB-first. The C reads bit (7 - i%8) of byte i/8; the doc comment says "MSB first"; only the contract
#     can refuse the opposite, so a survivor means the pins are about bytes and not bits.
mutate '        Some(k) => ((k[0] >> (7 - (i % 8) as usize)) % 2) == 1,' \
       '        Some(k) => ((k[0] >> (i % 8) as usize) % 2) == 1,'
run M1-bitorder; rc1=$?
cp "$D/lib.rt.bak-bt" "$F"

# M2: floor instead of ceil, so np=1..7 asks for 0 bytes and a one-bit bitmap passes the length check the C
#     drops with "bad_bitfield_len".
mutate '    let want = ((np as u64) + 7) / 8;' \
       '    let want = (np as u64) / 8;'
run M2-ceil; rc2=$?
cp "$D/lib.rt.bak-bt" "$F"

# M3: the plan's mutant -- accept a `piece` whose declared payload is shorter than the eight bytes the C reads
#     before it touches pidx/poff (src/core/ntx_session_peer.c:1008-1010). specs/Lib.antt's `handled` says
#     `(eqb t 7 && leb 8 p)`; the code's gate is the line below. `begin` is then read from bytes the sender
#     never declared, which is the codec accepting a piece whose length disagrees with its data.
mutate '        if need < 8 {' \
       '        if need < 1 {'
run M3-piece-short-payload; rc3=$?
exit $(( rc1 | rc2 | rc3 ))
