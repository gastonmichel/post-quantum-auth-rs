#!/usr/bin/env bash
# Runs a command in a network namespace that has only a loopback interface (QA-16).
# Thus the command, and each process that it starts, cannot send a byte to a different machine.
#
# Usage: scripts/no-network.sh <command> [<argument>...]
# Example: scripts/dev.sh scripts/no-network.sh cargo xtask test-workers
#
# The command operates only on Linux, and the kernel must permit user namespaces.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: scripts/no-network.sh <command> [<argument>...]" >&2
  exit 2
fi

# The first process is root only in its own user namespace. Thus it can start the loopback
# interface. The script stops if an interface other than the loopback exists.
exec unshare --user --map-root-user --net -- bash -euc '
  ip link set lo up
  others=$(ip -o link show | grep -vc "^[0-9]*: lo:" || true)
  if [ "$others" -ne 0 ]; then
    echo "no-network.sh: the namespace has a different interface" >&2
    exit 1
  fi
  exec "$@"
' no-network "$@"
