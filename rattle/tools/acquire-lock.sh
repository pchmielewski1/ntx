#!/usr/bin/env bash
# acquire-lock.sh -- the ONE implementation of the Bazel build lock.
#
# Why it exists: the host has ONE Bazel server and every agent here shares it. Two concurrent clients do not
# queue -- the loser dies with "Server terminated abruptly" (error code 14) -- so a build must hold a lock for
# its whole duration. And why it is a SEPARATE file: two copies of a lock had already drifted (bz.sh's steal
# tested "no live build client", gate.sh's did not, and bz.sh's own header records that the false steal without
# that test "cost a build"), and on 2026-12-30 a writer created a plain FILE at /tmp/opencode/ntx/BAZEL.LOCK to
# "record its ownership". Under a mkdir lock that is fatal and silent: `mkdir` can never win, the owner string
# reads empty so no steal can fire, `release()` greps an `owner` file that cannot exist, and after the wait
# loop expires a waiter reaches Bazel UNQUEUED -- the exact death this wrapper exists to prevent.
#
#   . /home/user/nanotorrent/rattle/tools/acquire-lock.sh <lock-path> [label] [wait-seconds]
#
# **SOURCE it, do not run it as a subprocess**: it holds the lock on an inherited file descriptor, so a
# subprocess that exits would drop the lock the moment it returned, and the owner pid it records must be the
# process that lives for the build. Exit status 3 (from `exit 3`, deliberate -- a refused acquisition MUST
# terminate the caller, that is the point: `bz.sh` may not reach `fex.sh` without the lock). There is
# deliberately **no `exit 0`** on the success path: `exit` in a sourced file ends the SOURCING shell, which
# once made every successful acquire kill its own caller with the lock held and the build never started
# (tools/test-lock.sh case 1 is that regression).
#
# The lock itself is `flock(2)` on <lock-path>, so the KERNEL is the arbiter: no pid accounting, no "is that
# owner still alive?" guess, and no hand-made file can impersonate a held lock. <lock-path>.info is a
# convenience note (who holds it, doing what, since when); it is never the lock and nothing is judged by
# reading it. `flock -w` bounds the wait: a timeout refuses loudly instead of falling through.
#
# ONE caveat, and it is the reason case 3 in tools/test-lock.sh looks the way it does: **the fd is inherited**.
# Anything this shell starts after acquiring -- `fex.sh`, FEXBash, the Bazel client -- holds the same fd, so
# killing the wrapper is not enough to release the lock while a child still runs. That is correct behaviour
# (the build IS still running) but it means a wedged build is cleared by killing its whole tree, not the
# wrapper, and `pgrep -f 'FEXBash|fex\.sh '` is how you find the children.
set -u
acq_lock=${1:?usage: . acquire-lock.sh <lock-path> [label] [wait-seconds]}
acq_label=${2:-build}
acq_wait=${3:-7200}
# The old scheme's lock was a DIRECTORY at this path. Refuse it rather than silently coexist with it: a stale
# directory means somebody is still running the old helper, and flocking a file inside it would let both
# schemes believe they own the build.
if [ -d "$acq_lock" ]; then
  echo "FATAL: $acq_lock is a DIRECTORY -- that is the old mkdir-based lock, still held by something running"
  echo "an old copy of this helper. Do not delete it while its owner lives; find the holder (its /owner file"
  echo "names the pid), wait for it, then remove it once and let flock own the path."
  exit 3
fi
mkdir -p "$(dirname "$acq_lock")" || { echo "FATAL: cannot create the directory for $acq_lock"; exit 3; }

busy() { pgrep -f 'FEXBash|FEXClient|fex\.sh (build|run|test)' >/dev/null 2>&1; }

exec 9>"$acq_lock" || { echo "FATAL: cannot open $acq_lock for locking"; exit 3; }
if ! flock -w "$acq_wait" 9; then
  echo "FATAL: $acq_lock still held after ${acq_wait}s -- holder: $(cat "$acq_lock.info" 2>/dev/null || echo '<unknown>')"
  echo "Refusing to run Bazel unqueued. Find the live holder; the kernel releases the lock when it exits."
  exit 3
fi
# Held from this line on. Release is automatic (the fd closes when the sourcing shell exits, by any route
# including a signal), so there is no trap to forget and no `owner` file to clean up.
#
# **Close fd 9 on every child you spawn: `cmd 9>&-`.** The fd is inherited, and the child that survives your
# wrapper is not the client but the daemon it starts -- so a leaked fd is not a nuisance, it is a PERMANENT
# deadlock: the owner dies, the `.info` note reads like a stale claim, and the lock stays held by a server
# process that has no idea it holds anything and will not exit for hours. Measured 2026-12-30 16:52: a crashed
# build left `bazel(rattle)` holding fd 9 for 30+ minutes while two other agents' `bz.sh` sat blocked in
# `flock -w`. Diagnosed with:
#   python3 -c 'import glob,os; [print(p.split("/")[2], os.readlink(p)) for p in glob.glob("/proc/[0-9]*/fd/*") if "BAZEL.LOCK" in (os.readlink(p) if os.path.exists(p) else "")]'
echo "$$ $acq_label $(date -Is)" > "$acq_lock.info" 2>/dev/null
if busy; then
  echo "note: $acq_label holds the flock but a build client is also running: $(pgrep -f 'FEXBash|fex\.sh ' | tr '\n' ' ')"
  echo "      That client is not covered by this lock (it predates it or bypasses bz.sh). Watch for"
  echo "      'Server terminated abruptly'; if the log says it, the verdict is void, not the build."
fi
