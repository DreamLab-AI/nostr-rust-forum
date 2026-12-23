#!/usr/bin/env bash
# The pod worker's own build must resolve serde_json WITHOUT `preserve_order`.
#
# The legacy WebID card HTML, DID document and WebFinger answer are serialised in
# serde_json's key order, and members' existing documents must stay byte-identical
# (tests/fixtures/legacy-webid-golden.json). The golden test picks its expected bytes
# by detecting the order at run time, so it cannot notice the worker's production build
# switching order; this check can.
set -euo pipefail
cd "$(dirname "$0")/.."
bad=0
for target in "" "--target wasm32-unknown-unknown"; do
  # shellcheck disable=SC2086
  out=$(cargo tree -p nostr-bbs-pod-worker $target -e features -i serde_json)
  if grep -q 'preserve_order' <<<"$out"; then
    echo "::error::serde_json resolves with preserve_order in the pod worker's build ($target): legacy card and DID document bytes would change."
    grep -B2 'preserve_order' <<<"$out"
    bad=1
  fi
done
exit $bad
