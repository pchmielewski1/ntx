#!/usr/bin/env bash
# Run a Bazel command for this module inside the FEX x86-64 guest.
# Mirrors /home/user/Projects/rattle/fex-build.sh (prelude + guest).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tools="/home/user/Projects/rattle/.fex-tools"
log="$root/.fex-guest"
mkdir -p "$log"

if [ "$#" -lt 1 ]; then
  echo "usage: fex.sh <bazel args…>" >&2
  exit 2
fi

# Inject --spawn_strategy=local on every bazel invocation. ~/.bazelrc already
# sets it; repeating it here keeps the module correct if that file is missing.
args=("$@")
if [ "${args[0]}" = "build" ] || [ "${args[0]}" = "run" ] || [ "${args[0]}" = "test" ]; then
  args=("${args[0]}" --spawn_strategy=local "${args[@]:1}")
fi

prelude() {
  cat <<EOF
export PATH=$tools:\$PATH
export CARGO_HOME=$tools/rust/cargo
export RUSTUP_HOME=$tools/rust/rustup
export PATH=\$CARGO_HOME/bin:\$PATH
export USE_BAZEL_VERSION=9.3.1
export GODEBUG=asyncpreemptoff=1
export GOTRACEBACK=none
cd $root
EOF
}

guest_file="$log/guest-$$.sh"
{
  prelude
  printf 'exec bazel'
  for a in "${args[@]}"; do
    printf ' %q' "$a"
  done
  printf '\n'
} > "$guest_file"

FEXBash -c "bash '$guest_file'"
rc=$?
rm -f "$guest_file"
exit "$rc"
