#!/usr/bin/env bash
# Runs a command in a development shell of the flake (QA-16), from the current directory.
#
# Usage: scripts/dev.sh [-s <shell>] <command> [<argument>...]
# Example: scripts/dev.sh -s msrv cargo build --workspace --locked
#
# Do not run `nix develop path:.` in a worktree. It copies the full worktree, with target/,
# into the Nix store. Nix cannot read the SHA-256 Git objects of this repository, thus
# `nix develop` with no path does not operate. This script gives Nix only the files that the
# flake reads.
set -euo pipefail

shell=default
if [ "${1:-}" = -s ]; then
  shell=${2:?the option -s must have the name of a shell}
  shift 2
fi
if [ "$#" -eq 0 ]; then
  echo "usage: scripts/dev.sh [-s <shell>] <command> [<argument>...]" >&2
  exit 2
fi

root=$(CDPATH='' cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# The folder is in target/, thus Git ignores it.
flake=$root/target/nix-flake
mkdir -p "$flake/tests/conformance"
for file in flake.nix flake.lock Cargo.toml tests/conformance/suite.nix tests/conformance/pkce.patch; do
  # A move is atomic. Thus a run at the same time never reads a part of a file.
  cmp -s "$root/$file" "$flake/$file" || { cp "$root/$file" "$flake/$file.$$" && mv -f "$flake/$file.$$" "$flake/$file"; }
done
# The command replaces this process. Thus it gets each signal, and its exit code stays.
exec nix develop "path:$flake#$shell" -c "$@"
