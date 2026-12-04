#!/usr/bin/env bash
# scripts/gen-emoji-catalogue.sh — regenerate the forum client's emoji catalogue.
#
# Downloads the pinned emojibase-data release from the npm registry, checks it
# against the registry's published sha512 integrity, extracts it to a temporary
# directory and runs the nostr-bbs-emoji-gen binary over it. The output is
# committed (crates/nostr-bbs-forum-client/assets/emoji/), so builds need no
# network; rerun this only to move the pin or the Emoji version cap, and update
# assets/emoji/NOTICE.md in the same change.
#
# Usage: scripts/gen-emoji-catalogue.sh
#   EMOJIBASE_VERSION / EMOJIBASE_INTEGRITY / EMOJI_MAX_VERSION override the pins.

set -euo pipefail

EMOJIBASE_VERSION="${EMOJIBASE_VERSION:-18.0.0}"
EMOJIBASE_INTEGRITY="${EMOJIBASE_INTEGRITY:-sha512-TPPRRYv2zPd0jKI+pTpMquwWNZXYAsC3IVsCMeg2X8y8fEzKwOks4/5bz0YavF5r6d71aGPpb6oDnUEwSLLMoA==}"
EMOJI_MAX_VERSION="${EMOJI_MAX_VERSION:-15.0}"

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/crates/nostr-bbs-forum-client/assets/emoji"
OUT="$OUT_DIR/emoji-${EMOJI_MAX_VERSION}.json"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

URL="https://registry.npmjs.org/emojibase-data/-/emojibase-data-${EMOJIBASE_VERSION}.tgz"
echo "fetching $URL"
curl -fsSL -o "$WORK/pkg.tgz" "$URL"

actual="sha512-$(openssl dgst -sha512 -binary "$WORK/pkg.tgz" | base64 -w0)"
if [[ "$actual" != "$EMOJIBASE_INTEGRITY" ]]; then
  echo "integrity mismatch for emojibase-data ${EMOJIBASE_VERSION}:" >&2
  echo "  expected $EMOJIBASE_INTEGRITY" >&2
  echo "  actual   $actual" >&2
  exit 1
fi

mkdir -p "$WORK/x"
tar -xzf "$WORK/pkg.tgz" -C "$WORK/x"

mkdir -p "$OUT_DIR"
cargo run --quiet --release --manifest-path "$REPO_ROOT/Cargo.toml" -p nostr-bbs-emoji-gen -- \
  "$WORK/x/package" "emojibase-data ${EMOJIBASE_VERSION}" "$EMOJI_MAX_VERSION" "$OUT"

echo "raw $(wc -c <"$OUT") bytes, gzip -9 $(gzip -9c "$OUT" | wc -c) bytes"
