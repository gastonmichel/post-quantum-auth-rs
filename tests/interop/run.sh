#!/usr/bin/env bash
# The JOSE interoperation tests (QA-1, TOK-4). Tokens go in the two directions:
# pqauth-jose and jose (npm) on Node, and pqauth-jose and the standard library of Go.
#
# Run it from the root of the repository, in the development shell of the flake:
#
#   nix develop path:. -c npm ci --prefix tests/interop/node
#   nix develop path:. -c tests/interop/run.sh
#
# Only "npm ci" uses the network. It installs the exact versions of the lockfile, and
# .npmrc disables install scripts. This script uses no network.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Go must not download a different toolchain or a module.
export GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPROXY=off

cargo build --quiet --locked -p pqauth-jose --example interop
rust() { cargo run --quiet --locked -p pqauth-jose --example interop -- "$@"; }
node_side() { node --disable-warning=ExperimentalWarning "$root/tests/interop/node/interop.mjs" "$@"; }
go_side() { (cd "$root/tests/interop/go" && go run . "$@"); }

step() {
  local name="$1"
  shift
  if "$@"; then
    echo "test $name ... ok"
  else
    echo "test $name ... FAILED"
    exit 1
  fi
}

step qa_1_rust_signs_a_token rust sign "$work"
step qa_1_node_jose_verifies_the_token_of_rust node_side verify "$work/rust.jwks.json" "$work/rust.jwt"
step qa_1_go_verifies_the_token_of_rust go_side verify "$work/rust.jwks.json" "$work/rust.jwt"
step qa_1_node_jose_signs_a_token node_side sign "$work"
step qa_1_rust_verifies_the_token_of_node_jose rust verify "$work/node.jwks.json" "$work/node.jwt"
step qa_1_go_signs_a_token go_side sign "$work"
step qa_1_rust_verifies_the_token_of_go rust verify "$work/go.jwks.json" "$work/go.jwt"
