#!/usr/bin/env bash
# nostr-bbs-core is published as MIT OR Apache-2.0, so no crate it links by
# default may be under the AGPL (ADR-2030, decision 8). deny.toml cannot say
# this: it has one list of licences for the whole workspace, which holds AGPL
# crates of its own.
#
# The optional `did` feature does pull an AGPL crate and says so in Cargo.toml.
# It is the control here: the check must find that crate, or it finds nothing.
set -euo pipefail
cd "$(dirname "$0")/../.."

agpl() {
  local tree
  tree=$(cargo tree --locked -p nostr-bbs-core --target all \
    -e normal,build --prefix none --format '{p} [{l}]' "$@")
  # An empty or partial answer must not pass for a clean one.
  grep -q '^nostr-bbs-core ' <<<"$tree" || {
    echo "cargo tree did not list nostr-bbs-core" >&2
    exit 2
  }
  # A crate with no licence field cannot be cleared either.
  grep -E '\[.*AGPL.*\]|\[\]' <<<"$tree" | sort -u || true
}

control=$(agpl --features did)
grep -q '^solid-pod-rs ' <<<"$control" || {
  echo "the control failed: solid-pod-rs was not found with the did feature on" >&2
  exit 2
}

found=$(agpl)
if [[ -n $found ]]; then
  echo "nostr-bbs-core links a crate that is under the AGPL or names no licence:" >&2
  echo "$found" >&2
  exit 1
fi
echo "nostr-bbs-core: no AGPL crate in its default dependencies"
