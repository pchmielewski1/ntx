#!/usr/bin/env bash
# Task 10 Step 7, recorded as the crate's mutants so `make sabotage CRATE=ntx_merkle` can fail on a lie.
#
# Each mutant moves spec AND code together. That pairing is the point: a code-only mutation is refused by the
# `ensures { result ≡ specs.foo … }` identification every function here carries, which proves the checker
# enforces the identification rather than the contract. Moving both removes the identification's content, so
# the only thing left able to refuse is a pin or a vector -- which is what Step 7 asks about. If the build
# stays green, the spec/pin for that rule is the bug, and the run's SURVIVED line is the finding.
#
# Anchors are real text read from the files, and `mutate` dies on a missing or non-unique one, so a mutant is
# never a silent no-op. Two rules this script had to learn the hard way: its first anchors were invented from
# memory and did not exist in the file, and it first called a SILENT mutant log inconclusive when silence plus
# executed actions plus a completed build is precisely the SURVIVED case.
#
# Rewrites src/lib.rt and specs/Lib.antt. Run it when no other agent is building: `bz.sh` serialises the
# build, it does not serialise the files.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1          # the rattle/ workspace
F=crates/ntx_merkle/src/lib.rt
S=crates/ntx_merkle/specs/Lib.antt
D=${SABDIR:-/tmp/opencode/ntx}
BZ=${BZ:-$D/bz.sh}                            # the one-build-at-a-time wrapper; see its header
mkdir -p "$D" "$(dirname "${BASE#*=}")"   # BASE may name a directory that does not exist yet
[ -f "$BZ" ] || { echo "no build wrapper at $BZ (SABDIR=/ BZ= to point elsewhere)"; exit 1; }
BASE=${BASE:-$D/mk-sab-baseline.log}
if [ ! -s "$BASE" ] || ! python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN"; then
  echo "no usable baseline at $BASE -- building the crate's real state first. Comparing a mutant against"
  echo "nothing, or against a crate with rows still standing, makes every mutant look caught."
  bash "$BZ" "$BASE" build --keep_going //crates/ntx_merkle:ntx_merkle || true
fi
python3 tools/gate_stats.py "$BASE" 2>/dev/null | grep -qE "verdict:|CLEAN" || { echo "baseline $BASE is not a verdict; refuse to run"; exit 1; }
python3 tools/gate_stats.py "$BASE" | sed -n '1,3p'
cp "$F" "$D/lib.rt.bak-mk"; cp "$S" "$D/Lib.antt.bak-mk"
trap 'cp "$D/lib.rt.bak-mk" "$F"; cp "$D/Lib.antt.bak-mk" "$S"; echo "restored $F $S"' EXIT

run() { # run <tag>
  bash "$BZ" "$D/mk-sab-$1.log" build --keep_going //crates/ntx_merkle:ntx_merkle
  echo "--- $1"
  local gs; gs=$(python3 tools/gate_stats.py "$D/mk-sab-$1.log" 2>&1); echo "$gs" | head -14
  local n; n=$(echo "$gs" | sed -n 's/.*verdict: found \([0-9]*\) error.*/\1/p' | head -1)
  [ -z "$n" ] && echo "$gs" | grep -q "CLEAN, the checker ran and reported nothing" && n=0
  local new; new=$(python3 - "$BASE" "$D/mk-sab-$1.log" <<'PY'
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
    echo "RESULT $1: INCONCLUSIVE -- the arbiter says NOT A VERDICT. A mutant that does not compile is this script's bug, not the checker's, so read the log before believing anything."
  elif [ "${new:-0}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT -- ${n} error(s), ${new} block kind(s) the baseline does not have:"
    python3 tools/rows.py "$D/mk-sab-$1.log" crates/ntx_merkle 2>/dev/null | grep -E "^###|first sentence" | head -6
  elif [ "${n}" -gt 0 ]; then
    echo "RESULT $1: CAUGHT-WEAKLY -- ${n} error(s) but no new block kind: the mutant only deepened a refusal the baseline already had. Read it before calling it caught."
  else
    echo "RESULT $1: SURVIVED -- spec and code agree on the lie and nothing refused it. Name the pin or the vector that should have."
    return 1
  fi
}

mutate() { # mutate <file> <from> <to>  -- one unique occurrence or it dies
  python3 - "$1" "$2" "$3" <<'PY'
import sys, pathlib
p, a, b = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
t = p.read_text(encoding="utf-8")
n = t.count(a)
if n != 1:
    sys.exit(f"anchor {a[:60]!r} occurs {n} times in {p}, want exactly 1 -- fix the script, do not run it")
p.write_text(t.replace(a, b, 1), encoding="utf-8")
print("mutated", p.name, ":", a[:62], "->", b[:62])
PY
}

# M1: a padding slot is the HASH of 32 zero bytes rather than the 32 zero bytes. The spec says the rule at
#     specs/Lib.antt's `pad_to` (`pad_to n ls = ls ++ replicate (n - length ls) zeros32`) and its comment says
#     "the 32 zero bytes themselves and never their hash -- Step 7's first mutant is that swap"; the code is
#     `pad_to`'s `out.push(zeros());`; the C fills with memset (src/core/ntx_merkle.c:51,
#     "for (size_t i = n_leaf; i < p; i++) memset(lev + i * 32, 0, 32);"). Every leaf count that is not a power
#     of two walks through this, so a survivor is a root the C never produced.
mutate "$S" 'pad_to n ls = ls ++ replicate (n - length ls) zeros32' \
            'pad_to n ls = ls ++ replicate (n - length ls) (hash_of zeros32)'
mutate "$F" '        out.push(zeros());' \
            '        let dg = ntx_sha256::digest(&zeros());
        out.push(copy_bytes(to_arr(&dg).as_slice()));'
run M1-padding-leaf-hash
cp "$D/lib.rt.bak-mk" "$F"; cp "$D/Lib.antt.bak-mk" "$S"

# M2: a leaf over data hashes 32 zero bytes instead of the bytes that are there, so every root of a file with
#     a partial last leaf is wrong while the fold stays self-consistent. Spec: `leaf_of`'s data branch,
#     `cond (ltb zero size) (hash_of (take size (drop (i * LEAF) buf))) zeros32`. Code: `leaf_at`'s
#     `to_arr(&ntx_sha256::digest(&range(data, off, end)))`. The C: ntx_leaves,
#     "ntx_sha256(data + off, len, lev + i * 32)" (src/core/ntx_merkle.c:45-50).
mutate "$S" '    cond (ltb zero size) (hash_of (take size (drop (i * LEAF) buf))) zeros32' \
            '    cond (ltb zero size) (hash_of zeros32) zeros32'
mutate "$F" '    to_arr(&ntx_sha256::digest(&range(data, off, end)))' \
            '    to_arr(&ntx_sha256::digest(&zeros()))'
run M2-leaf-ignores-data
exit $?
