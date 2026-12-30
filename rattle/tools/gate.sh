#!/bin/bash
# Task 9 closing gate for ntx_torrent_meta, in the order the plan states it. Each step prints a verdict
# line and the exit status; nothing here is a claim of success until every line says ok.
# usage: SABDIR=/tmp/opencode/ntx CRATE=ntx_torrent_meta tools/gate.sh [log-tag]
# The mutants are deliberately not run here; they need the lock this gate holds. See 5b.
#
# It holds BAZEL.LOCK for its whole run — the gate is a sequence of builds against one Bazel server, and
# a second agent's build landing in the middle kills this one's client socket under FEX. BAZEL_JOBS caps
# the action pool so a 20-core box stays usable while it runs.
set -u
cd "$R" || exit 2
T=${1:-G}
CRATE=${CRATE:-ntx_torrent_meta}
O=${SABDIR:-/tmp/opencode/ntx}
R=$(cd "$(dirname "$0")/.." && pwd)   # the rattle/ workspace
mkdir -p "$O"
fail=0
say() { printf '%-26s %s\n' "$1" "$2"; [ "$2" = ok ] || fail=1; }

lock=$O/BAZEL.LOCK
# The ONE lock implementation, SOURCED so it holds on this shell's fd 9 for the gate's whole run. No release()
# and no trap any more: `flock` is released by the kernel when this shell exits, by any route, so a killed
# gate cannot leave the lock held. Refusal is `exit 3` -- no lock, no Bazel. (This used to carry its OWN copy
# of the lock and omit the "no live build client" test that bz.sh's header says "cost a build"; two copies had
# drifted, which is why there is now exactly one file. tools/test-lock.sh is what notices a drift.)
. /home/user/nanotorrent/rattle/tools/acquire-lock.sh "$lock" "gate $T" "${LOCKWAIT:-7200}"
export BAZEL_JOBS=6

# 0. syntax before budget. C's scanner (crates/ntx_merkle lost a build to a `let` whose ` in` tail was
#    stripped) walks each binder to the next column-0 declaration, skipping comments so a quoted
#    `let slots` cannot false-positive, and is self-tested: it must report 1 on a copy carrying the exact
#    defect it was written for and 0 on the live tree. A refused scan costs no log.
for f in crates/$CRATE/proofs/*.antt crates/$CRATE/specs/*.antt; do
  python3 "$R/tools/let_check.py" "$f" >/dev/null 2>&1 || { say "let scanner" "UNTERMINATED let in $f"; echo "---- gate $T: FAIL (syntax, nothing built)"; exit 1; }
done
say "let scanner" ok

# 1. both targets, one verdict, --keep_going: the checker's own count is the only work measure.
#    `--keep_going` is a BAZEL flag: after `--` it reaches the checker, which rejects it and the log
#    ends with "Build completed successfully" and no `found N errors` line at all.
# `9>&-` on every Bazel child: the lock is an inherited fd, and the daemon the client starts outlives
# this gate -- a leaked fd is a deadlock owned by a process that never releases it (see acquire-lock.sh).
./fex.sh build --jobs=6 --keep_going //crates/$CRATE:$CRATE 9>&- \
    //crates/$CRATE:$CRATE.tests //crates/$CRATE:${CRATE}_test > "$O/$CRATE-final-$T.log" 2>&1
rc=$?
n=$(grep -oE 'found [0-9]+ errors?' "$O/$CRATE-final-$T.log" | tail -1)
loc=$(grep -oE '[0-9]+ local' "$O/$CRATE-final-$T.log" | tail -1 | awk '{print $1}')
say "both-targets verdict" "${n:-no found-errors line} (rc=$rc, local actions=${loc:-0})"

# 2. the log's own shape: poison, parse aborts, unresolved names, obligation kinds.
python3 tools/gate_stats.py "$O/$CRATE-final-$T.log" > "$O/gate-$T.txt" 2>&1
gsrc=$?
if [ $gsrc -eq 0 ]; then
  say "arbiter says" "CLEAN: $(grep -o 'CLEAN, .*' "$O/gate-$T.txt" | head -1)"
else
  say "arbiter says" "$(grep -oE '(NOT CLEAN|NOT A VERDICT)[^`]*' "$O/gate-$T.txt" | head -1)"
  fail=1
fi
[ "$rc" = 0 ] || { say "bazel rc" "non-zero ($rc)"; fail=1; }
say "gate_stats" "$(grep -E 'poison' "$O/gate-$T.txt" | head -1 | tr -s ' ')"
# Grepping for the WORD "abort" is a self-inflicted failure: every gate_stats report contains the label
# `parse aborts 0`, so a clean log read as dirty and the gate could never pass. Read the numbers.
pa=$(grep -oE 'parse aborts [0-9]+' "$O/gate-$T.txt" | tail -1 | awk '{print $3}')
ur=$(grep -oE 'unresolved-name errors [0-9]+' "$O/gate-$T.txt" | tail -1 | awk '{print $3}')
fd=$(grep -oE 'proof declarations that failed: [0-9]+' "$O/gate-$T.txt" | tail -1 | awk '{print $4}')
ua=$(grep -oE 'unattributed: [0-9]+' "$O/gate-$T.txt" | tail -1 | awk '{print $2}')
say "silence classes zero" "parse=$pa unresolved=$ur (want 0 0)"
[ "$pa" = 0 ] && [ "$ur" = 0 ] || fail=1
# The only work measure in the log. `blocks N` is a lie whenever a helper fails or the file stops
# elaborating, so the attributed failure count is what has to be zero.
say "failed declarations" "$fd (unattributed $ua, want 0 0)"
[ "$fd" = 0 ] && [ "$ua" = 0 ] || fail=1

# 3. every name imported from `...crate.needs` must have an inhabitant (a missing one is an unchecked contract).
python3 tools/needs_check.py > "$O/needs-$T.txt" 2>&1
say "needs_check" "$(grep -E "$CRATE" "$O/needs-$T.txt" | tail -1 | tr -s ' ')"

# 4. the runtime tests, on the proved target.
make -C . test CRATE=$CRATE 9>&- > "$O/test-$T.log" 2>&1
say "make test" "$([ $? -eq 0 ] && echo ok || echo FAILED)"

# 5. the vector table: 96 torrent rows, each compared against the C reference.
python3 tools/gen_vectors.py torrent --check > "$O/vectors-$T.log" 2>&1
say "gen_vectors torrent" "$(tail -1 "$O/vectors-$T.log" | tr -s ' ')"

# 5b. the mutants are NOT run here: tools/sabotage/<crate>.sh takes bz.sh's lock, which this gate holds
#     for its whole run, so it would wait on itself. Run `make sabotage CRATE=$CRATE` after this gate
#     passes, when the lock is free.

# 6. citations: quote-less cites may not grow past the recorded ceiling.
python3 tools/cite_check.py --quiet --ratchet tools/cite-baseline.json crates/$CRATE > "$O/cites-$T.log" 2>&1
say "cites (crates)" "$(grep -E '^== ' "$O/cites-$T.log" | tr '\n' ' ')"

# 7. no cheating survived the run.
grep -qnE 'proved = False|axioms' crates/$CRATE/BUILD.bazel && say "BUILD.bazel" "proved/axioms present" || say "BUILD.bazel" ok
say "no sorry/axiom" "$(grep -cE '^\s*(sorry|axiom)\b' crates/$CRATE/proofs/*.antt | tr '\n' ' ')"

echo "---- gate $T: $([ $fail -eq 0 ] && echo PASS || echo 'FAIL (see the lines above)')"
exit $fail
