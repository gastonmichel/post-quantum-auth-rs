#!/usr/bin/env bash
# Runs each cargo-fuzz target of this directory for a fixed time (QA-2). The weekly fuzz job uses it.
#
# Usage, from the root of the repository: nix develop path:. -c fuzz/run-all.sh <seconds> <scratch directory>
#
# The list of targets comes from "cargo fuzz list". Thus a new target runs with no change to this script.
# The committed corpus of a target is in crates/<group>/<crate>/fuzz-corpus/<target>. The new inputs go to
# the scratch directory. Thus the committed corpus does not grow.
# A crash does not stop the script. The script runs all targets, and then it fails if a target failed.
# libFuzzer writes each crash input to fuzz/artifacts/<target>/.
set -u

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <seconds> <scratch directory>" >&2
  exit 2
fi
seconds="$1"
scratch="$2"

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/fuzz" || exit 1

# cargo-fuzz uses compiler flags that are not stable. The pinned stable compiler accepts them with this
# variable. The workspace has no nightly toolchain (QA-2).
export RUSTC_BOOTSTRAP=1

targets="$(cargo fuzz list)" || exit 1
if [ -z "$targets" ]; then
  echo "cargo fuzz list gave no target." >&2
  exit 1
fi

failed=""
for target in $targets; do
  new_inputs="$scratch/$target"
  mkdir -p "$new_inputs"
  corpus=()
  for directory in "$root"/crates/*/*/fuzz-corpus/"$target"; do
    if [ -d "$directory" ]; then
      corpus+=("$directory")
    fi
  done
  if [ "${#corpus[@]}" -eq 0 ]; then
    echo "warning: the target $target has no committed corpus." >&2
  fi
  echo "=== $target: $seconds seconds"
  if cargo fuzz run "$target" "$new_inputs" "${corpus[@]}" -- -max_total_time="$seconds"; then
    echo "=== $target: no crash"
  else
    echo "=== $target: FAILED"
    failed="$failed $target"
  fi
done

if [ -n "$failed" ]; then
  echo "These targets failed:$failed" >&2
  exit 1
fi
echo "All targets ran with no crash."
