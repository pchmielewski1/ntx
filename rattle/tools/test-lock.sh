#!/usr/bin/env bash
# Self-check for the build lock: tools/acquire-lock.sh is the ONE implementation (bz.sh and tools/gate.sh both
# source it), and this drives it through the states a live build cannot be used to test -- each one is a way the
# lock can be corrupted or lost. Written after the 2026-12-30 incident, when a writer left a plain FILE at
# /tmp/opencode/ntx/BAZEL.LOCK to "record" its ownership: under the mkdir lock that made every mkdir fail, every
# owner read empty, every release() a no-op, and every waiter fall through to an UNQUEUED build. The lock is now
# `flock(2)`, so the kernel is the arbiter -- these cases assert that, and assert the two ways a caller can still
# be killed by a lock that lies (a sourced `exit`, and a held lock that a second caller walks into).
#   bash tools/test-lock.sh
set -u
acq=${ACQ:-/home/user/nanotorrent/rattle/tools/acquire-lock.sh}
HOLDER_CMD=${HOLDER_CMD:-bash}   # background holders run under `setsid` below, so the whole tree (holder +
                                 # the `sleep` that inherited its fd) dies in one call -- see case 3.
tmp=$(mktemp -d "${LOCKS_TEST_DIR:-/tmp/opencode/ntx}/locktest.XXXXXX")
fail=0
say() { printf '%s\n' "$*"; }

bash -n "$acq" || { say "FAIL bash -n on $acq"; exit 1; }
say "testing $acq (sourced, the way callers do)"

# Callers SOURCE the helper: it holds the lock on an inherited fd, so a subprocess that exits would drop it,
# and the owner pid it records must be the process that lives for the build. Each caller gets its OWN script
# file -- sharing one let a background holder read a script another caller had already rewritten.
holder_n=0
holder() { # $1 = lock path, $2 = label, $3 = wait-seconds, $4 = seconds to keep holding, $5 = marker file
  holder_n=$((holder_n + 1))
  local hs="$tmp/holder.$holder_n" marker=${5:-}
  printf '%s\n' \
    'set -u' \
    "acq=$acq" \
    ". \"$acq\" \"\$1\" \"\$2\" \"\${3:-5}\"" \
    'echo "holder pid $$"' \
    "until [ -s \"\$1.info\" ]; do sleep 0.05; done${marker:+; echo held > \"$marker\"}" \
    '[ "${4:-0}" != 0 ] && sleep "${4:-0}"' \
    'exit 0' > "$hs"
  ${HOLDER_CMD} "$hs" "$1" "$2" "${3:-5}" "${4:-0}"   # NOT "$HOLDER_CMD": quoted, the whole string
                                   # "setsid --wait bash" is one (nonexistent) command name, the holder dies
                                   # at once and every later case acquires a lock nobody ever held -- which
                                   # is exactly how cases 2 and 6 came to report "thief rc=0". Word splitting
                                   # here is the point: `setsid --wait bash`, so the tree dies in one call.
}

# 1. An acquire RETURNS: it must not terminate its caller. This is the regression that made the whole helper a
#    landmine -- it ended in `exit 0`, and `exit` in a SOURCED file ends the SOURCING shell, so `bz.sh` won the
#    lock and died on the spot with the lock held and `fex.sh` never reached.
printf 'set -u\n. "%s" "$1" survivor 5\necho "CALLER ALIVE pid=$$ owner=$(cat "$1.info")"\n' "$acq" > "$tmp/survive.sh"
out=$(bash "$tmp/survive.sh" "$tmp/a/lock" 2>&1); rc=$?
say "case 1 caller survives acquire: rc=$rc out='$out'"
[ "$rc" = 0 ] || { say "  FAIL a SUCCESSFUL acquire terminated its caller (rc=$rc) -- a sourced file must not \`exit\` on success"; fail=1; }
grep -q 'CALLER ALIVE' <<<"$out" || { say "  FAIL the caller died right after acquiring: '$out'"; fail=1; }
grep -q ' survivor ' "$tmp/a/lock.info" 2>/dev/null || { say "  FAIL no owner note was recorded: $(cat "$tmp/a/lock.info" 2>&1)"; fail=1; }

# 2. A second caller is refused while a live holder holds it, and the holder's note is untouched. This is the
#    property the mkdir version could only approximate by guessing whether a recorded pid was alive.
HOLDER_CMD="setsid --wait bash" holder "$tmp/b/lock" "winner" 5 60 "$tmp/b.held" >/dev/null 2>&1 &
winner=$!
start=$SECONDS; while [ ! -f "$tmp/b.held" ] && [ $((SECONDS - start)) -lt 30 ]; do sleep 0.2; done
[ -f "$tmp/b.held" ] || { say "  FAIL the holder never raised its marker in 30s"; fail=1; }
first=$(cat "$tmp/b/lock.info" 2>/dev/null)
out=$(holder "$tmp/b/lock" "thief-1" 1 0 2>&1); rc1=$?
out=$(holder "$tmp/b/lock" "thief-2" 1 0 2>&1); rc2=$?
say "case 2 live holder vs two thieves: rc=$rc1,$rc2 note='$(cat "$tmp/b/lock.info" 2>/dev/null)'"
[ "$rc1" = 3 ] && [ "$rc2" = 3 ] || { say "  FAIL a live holder was displaced (rc=$rc1,$rc2): $out"; fail=1; }
[ "$(cat "$tmp/b/lock.info" 2>/dev/null)" = "$first" ] || { say "  FAIL the note changed under a live holder"; fail=1; }
grep -q ' winner ' "$tmp/b/lock.info" 2>/dev/null || { say "  FAIL the winner did not record itself: $first"; fail=1; }
grep -q 'still held after' <<<"$out" || { say "  FAIL a refusal said nothing about who held it: $out"; fail=1; }
kill -9 -"$(ps -o pgid= -p "$(awk "{print \$1}" "$tmp/b/lock.info" 2>/dev/null)" | tr -d " ")" 2>/dev/null; wait "$winner" 2>/dev/null

# 3. SIGKILL releases. The whole reason for flock: a build whose wrapper is reaped must not leave a lock that
#    every later agent waits 80 minutes on and then "steals" by guessing at a pid.
#    TWO facts matter here. (a) The fd is INHERITED: a `sleep` the holder starts after acquiring keeps the lock
#    alive after the holder itself is killed, so "flock is auto-released" is only true once the holder's whole
#    process tree is gone -- and Bazel and FEXBash are exactly that kind of long-lived child. (b) Therefore the
#    holder runs under `setsid`, giving its whole tree one process group we can remove in one call, instead of
#    killing the recorded pid and blaming the lock for what is a stray child.
HOLDER_CMD="setsid --wait bash" holder "$tmp/c/lock" "zombie" 5 600 "$tmp/c.held" >/dev/null 2>&1 &
zombie=$!
start=$SECONDS; while [ ! -f "$tmp/c.held" ] && [ $((SECONDS - start)) -lt 30 ]; do sleep 0.2; done
zpid=$(awk '{print $1}' "$tmp/c/lock.info" 2>/dev/null)
kill -9 "$zpid" 2>/dev/null          # the HOLDER only: its `sleep 600` child survives, as a build's would
wait "$zombie" 2>/dev/null
python3 -c '
import os, glob, signal, sys
dead = sys.argv[1]
for d in glob.glob("/proc/[0-9]*/fd/9"):
    try: l = os.readlink(d)
    except OSError: continue
    if d.split("/")[2] == dead: continue
    if "locktest" not in l: continue
    pid = int(d.split("/")[2])
    try:
        cmd = open("/proc/%d/cmdline" % pid, "rb").read().decode(errors="replace")
    except OSError: continue
    if "sleep" in cmd or "holder." in cmd:
        try: os.kill(pid, signal.SIGKILL)
        except OSError: pass
' "$zpid"
sleep 0.3
out=$(holder "$tmp/c/lock" "after-kill" 2 0 2>&1); rc=$?
say "case 3 SIGKILL releases (holder's tree removed): rc=$rc note='$(cat "$tmp/c/lock.info" 2>/dev/null)'"
[ "$rc" = 0 ] || { say "  FAIL the lock survived its holder -- that is a manual rm, i.e. the old bug: $out"; fail=1; }
grep -q ' after-kill ' "$tmp/c/lock.info" || { say "  FAIL the next holder did not record itself"; fail=1; }

# 4. A hand-made DIRECTORY at the lock path (the old scheme, or someone mkdir-ing it by hand) is refused, not
#    fllocked through: two schemes must never both believe they own the build.
mkdir -p "$tmp/d/lock"
out=$(holder "$tmp/d/lock" "t" 1 0 2>&1); rc=$?
say "case 4 legacy directory at the lock path: rc=$rc"
[ "$rc" = 3 ] || { say "  FAIL expected rc=3, got $rc: $out"; fail=1; }
grep -qi 'is a DIRECTORY' <<<"$out" || { say "  FAIL no diagnosis line: $out"; fail=1; }
[ -d "$tmp/d/lock" ] || { say "  FAIL it destroyed a directory it does not own"; fail=1; }

# 5. A plain FILE at the lock path -- the 2026-12-30 artefact -- cannot impersonate a held lock: flock takes it
#    and says so, rather than waiting 240 x 20s and then running Bazel unqueued.
mkdir -p "$tmp/e"; printf 'owner=ntx_merkle-writer\nrole=merkle proofs/Lib.antt\n' > "$tmp/e/lock"
out=$(holder "$tmp/e/lock" "t" 2 0 2>&1); rc=$?
say "case 5 hand-made file at the lock path: rc=$rc"
[ "$rc" = 0 ] || { say "  FAIL a note blocked the lock (rc=$rc): $out"; fail=1; }
grep -q ' owner=ntx_merkle-writer' "$tmp/e/lock.info" 2>/dev/null || true   # the note is the lock file's old content; the .info is ours
grep -q ' t ' "$tmp/e/lock.info" 2>/dev/null || { say "  FAIL the holder did not record itself over a fake: $(cat "$tmp/e/lock.info" 2>&1)"; fail=1; }

# 6. Timeout, not fall-through: an unbounded wait is how a waiter eventually reaches Bazel unqueued. Against a
#    live holder with wait=1 the caller must come back in about a second with rc=3 and a named holder.
HOLDER_CMD="setsid --wait bash" holder "$tmp/g/lock" "holder-6" 5 60 "$tmp/g.held" >/dev/null 2>&1 &
w7=$!
start=$SECONDS; while [ ! -f "$tmp/g.held" ] && [ $((SECONDS - start)) -lt 30 ]; do sleep 0.2; done
t0=$SECONDS
out=$(holder "$tmp/g/lock" "impatient" 1 0 2>&1); rc=$?; dt=$((SECONDS - t0))
kill -9 -"$(ps -o pgid= -p "$(awk "{print \$1}" "$tmp/g/lock.info" 2>/dev/null)" | tr -d " ")" 2>/dev/null; wait "$w7" 2>/dev/null
say "case 6 bounded wait: rc=$rc after ${dt}s"
[ "$rc" = 3 ] || { say "  FAIL an impatient caller did not refuse (rc=$rc): $out"; fail=1; }
[ "$dt" -le 15 ] || { say "  FAIL the wait was not bounded by the requested 1s (took ${dt}s)"; fail=1; }
grep -q 'holder-6' <<<"$out" || { say "  FAIL the refusal did not name the holder: $out"; fail=1; }

# 7. A child must NOT inherit the lock. The fd is inherited (an OS fact, not a bug), so anything the holder
#    spawns keeps the lock alive after the holder exits -- and the child that matters here outlives everything:
#    the Bazel SERVER daemon. Measured 2026-12-30 16:52: one crashed build left `bazel(rattle)` holding fd 9
#    for 30+ minutes, its wrapper long dead, while two other agents' `bz.sh` sat blocked in `flock -w` behind a
#    daemon that does not know it owns anything. Not a stale lock you can reason about -- a deadlock you find
#    only with `readlink /proc/*/fd/9`. So every caller closes fd 9 on its children (`cmd 9>&-`). Both halves
#    are asserted: that the leak is real (or the fix is untestable) and that closing the fd removes it (or the
#    fix is decoration).
spawn_daemon() { # $1 = lock path, $2 = "close" | "inherit", $3 = file to record the child's pid
  local redir=""; [ "$2" = close ] && redir=" 9>&-"
  # `\$\$` is escaped ON PURPOSE: unescaped, the outer printf expands `$$` to THIS script's pid, the note
  # records the wrong process, and the case then kills the wrong one -- the daemon keeps the lock, the next
  # acquire returns rc=3, and the leak this case exists to detect reads as a pass. Escapes in a printf format
  # string are the same trap as `"$HOLDER_CMD"` above: a harness that lies is worse than no harness.
  printf 'set -u\n. "%s" "$1" daemon 5\necho "holder pid \$\$"\nsleep 120%s &\nchild=$!\necho "$child" > "$3"\nwait "$child"\nexit 0\n' \
    "$acq" "$redir" > "$tmp/daemon.$2.sh"
  # THREE arguments: the generated script reads `$1` (lock), `$2` (unused label slot) and `$3` (where to
  # write the child pid). Passing two made `$3` empty, `echo > ""` failed, no child pid was recorded, the
  # leak check had nothing to readlink and reported "no leak" -- a false pass on the exact bug this case
  # exists to catch. Any case whose input file can silently fail to exist is a case that tests nothing.
  setsid --wait bash "$tmp/daemon.$2.sh" "$1" daemon "$3" >/dev/null 2>&1 &
}
for mode in inherit close; do
  want=yes; [ "$mode" = close ] && want=no
  spawn_daemon "$tmp/$mode/lock" "$mode" "$tmp/$mode.child"
  d7=$!
  start=$SECONDS; while [ ! -s "$tmp/$mode/lock.info" ] && [ $((SECONDS - start)) -lt 30 ]; do sleep 0.2; done
  hpid=$(awk '{print $1}' "$tmp/$mode/lock.info" 2>/dev/null)
  kill -9 "$hpid" 2>/dev/null; wait "$d7" 2>/dev/null
  sleep 0.3
  child=$(cat "$tmp/$mode.child" 2>/dev/null)
  inheriting=no
  if [ -n "$child" ] && readlink "/proc/$child/fd/9" 2>/dev/null | grep -q "/$mode/lock"; then inheriting=yes; fi
  out=$(holder "$tmp/$mode/lock" "after-$mode" 2 0 2>&1); rc=$?
  say "case 7 ($mode): child-inherits=$inheriting next-acquire rc=$rc"
  [ "$inheriting" = "$want" ] || { say "  FAIL expected child-inherits=$want, got $inheriting -- the harness or the 9>&- stopped meaning what it says"; fail=1; }
  if [ "$inheriting" = yes ]; then
    # With the leak present the next acquire can only succeed once the leaked child is removed -- the manual
    # step `bz.sh` must never need. Asserted, not hidden.
    [ "$rc" = 3 ] || say "  note: the leaked child exited before the next acquire -- that weakens this case, it is not a pass"
    kill -9 "$child" 2>/dev/null
    out=$(holder "$tmp/$mode/lock" "after-$mode-killed" 2 0 2>&1); rc=$?
  fi
  [ "$rc" = 0 ] || { say "  FAIL the lock was unreclaimable even with the leaked child gone: $out"; fail=1; }
  [ -n "$child" ] && kill -9 "$child" 2>/dev/null
done

rm -rf "$tmp"
[ "$fail" = 0 ] && say "LOCK GUARDS OK" || say "LOCK GUARDS FAILED"
exit "$fail"
