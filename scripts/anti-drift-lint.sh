#!/usr/bin/env bash
# scripts/anti-drift-lint.sh — ADR-077 P3 anti-drift lint (forum substrate)
#
# Forum-substrate scope (post ADR-125 did:nostr Multikey convergence):
#   1. Reject the SUPERSEDED Schnorr verification-key suite identifiers in
#      emitted source. The canonical verification-method type per ADR-125
#      (superseding ADR-074 D2) is `Multikey`. The 2019 suite term
#      (SchnorrSecp256k1VerificationKey2019) — and every fabricated variant
#      (…2022 / …2025 / …2026, NostrSchnorrKey2024) — is drift when emitted.
#      NOTE: ADR-074 D1 (x-only hex = canonical identity, I4) STAYS; only the
#      2019 DID-doc shape (D2) is superseded.
#   1b. Reject malformed publicKeyMultibase forms:
#         - the missing-parity `fe701` + 64 hex (67-char) form  → must carry
#           the `02` even-y parity byte (`fe70102` + 64 hex, 71 chars), C1/C2;
#         - uppercase hex under an `f` base16-lower indicator    → C2/C3;
#         - the legacy `z`+base58btc form                        → superseded.
#   2. Reject construction of arbitrary `did:nostr:...` DID DOCUMENTS outside
#      crates/nostr-bbs-core/ and crates/nostr-bbs-pod-worker/src/did.rs
#      (the canonical DID-Doc rendering sites). did:nostr URI references
#      (auth, ACL agent fields) are fine — the I1 string is unchanged.
#   3. Reject re-introduction of branded operator strings (DreamLab) in kit
#      source — operators must inject branding via forum-config/ overlay,
#      not hardcode it back into the substrate.
#   4. Reject re-introduction of the removed native pod tier (ADR-2045): the
#      `NATIVE_POD_*` bindings and the auth-worker provision route that
#      forwarded a shared admin key to an external pod server.
#
# Exit code 0 = clean, 1 = drift detected.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

EXIT=0

# --- Rule 1: superseded Schnorr verification suite identifiers -------------
# Match string-literal occurrences only (preceded + followed by quote).
# Post ADR-125 the canonical VM type is `Multikey`; ALL SchnorrSecp256k1…
# suite identifiers (2019 included) plus NostrSchnorrKey2024 are superseded
# when EMITTED. Exclude:
#   - negative test assertions (assert_ne! proving the canonical type is NOT a
#     superseded suite)
#   - test fixture JSON files (which carry superseded identifiers as negative
#     vectors)
#   - test source files under tests/ directories
STALE_SUITES=$(
  grep -RIn \
    --include='*.rs' --include='*.js' --include='*.ts' --include='*.json' \
    -E '["'"'"'](NostrSchnorrKey2024|SchnorrSecp256k1VerificationKey20(19|2[245]|26))["'"'"']' \
    crates 2>/dev/null \
    | grep -v '/target/' \
    | grep -v 'node_modules' \
    | grep -v '/scripts/anti-drift-lint.sh' \
    | grep -v 'assert_ne!' \
    | grep -v 'contains_key' \
    | grep -v '/tests/' \
    | grep -v '/fixtures/' \
    | grep -v '\.jsonld' \
    || true
)

if [ -n "$STALE_SUITES" ]; then
  echo "::error::ADR-125 (supersedes ADR-074 D2): superseded Schnorr verification suite identifier emitted in source."
  echo "Canonical verification-method type: Multikey"
  echo "$STALE_SUITES"
  EXIT=1
fi

# --- Rule 1b: malformed publicKeyMultibase forms ---------------------------
# Canonical did:nostr Multikey multibase (ADR-125 §2.1, C1/C2/C3):
#   "fe70102" + 64 lowercase hex  (71 chars total)
#     f      = base16-lower multibase indicator
#     e701   = unsigned-varint(0xe7) = secp256k1-pub multicodec
#     02     = SEC1 compressed even-y parity byte (load-bearing payload)
#     <hex>  = 32-byte x-only key, == the did:nostr:<hex> body
# Reject, in emitted (non-test, non-fixture) source:
#   - the missing-parity 67-char form: fe701 immediately followed by 64 hex;
#   - uppercase hex under an 'f' indicator;
#   - the legacy z+base58btc form for a schnorr/nostr key.
MULTIBASE_DRIFT=$(
  grep -RIn \
    --include='*.rs' --include='*.js' --include='*.ts' --include='*.json' \
    -E 'fe701[0-9a-f]{64}([^0-9a-f]|$)|fe70102[0-9A-F]*[A-F][0-9A-Fa-f]*|fe701[0-9A-F]{2,}[A-F]' \
    crates 2>/dev/null \
    | grep -v '/target/' \
    | grep -v 'node_modules' \
    | grep -v '/scripts/anti-drift-lint.sh' \
    | grep -v '/tests/' \
    | grep -v '/fixtures/' \
    || true
)

# Legacy z+base58 multibase emitted next to a verificationMethod/schnorr site.
LEGACY_Z_MULTIBASE=$(
  grep -RIn \
    --include='*.rs' --include='*.js' --include='*.ts' \
    -E "(publicKeyMultibase|format_multibase).*['\"]z" \
    crates 2>/dev/null \
    | grep -v '/target/' \
    | grep -v 'node_modules' \
    | grep -v '/scripts/anti-drift-lint.sh' \
    | grep -v '/tests/' \
    | grep -v '/fixtures/' \
    || true
)

if [ -n "$MULTIBASE_DRIFT" ] || [ -n "$LEGACY_Z_MULTIBASE" ]; then
  echo "::error::ADR-125 C1/C2/C3: malformed publicKeyMultibase. Canonical form is fe70102 + 64 lowercase hex (71 chars)."
  echo "  - missing 0x02 parity byte (fe701 + 64 hex = 67 chars) is WRONG;"
  echo "  - uppercase hex under an 'f' indicator is WRONG;"
  echo "  - z+base58btc is superseded."
  [ -n "$MULTIBASE_DRIFT" ] && echo "$MULTIBASE_DRIFT"
  [ -n "$LEGACY_Z_MULTIBASE" ] && echo "$LEGACY_Z_MULTIBASE"
  EXIT=1
fi

# --- Rule 2: ad-hoc DID-Doc emission outside canonical sites ---------------
# Forum has many legitimate did:nostr:<pk> URI references (auth, ACL agent
# fields, etc.) so we don't reject did:nostr URI construction wholesale.
# Instead we look for the strong drift signal: any source file outside the
# canonical DID Document renderer that constructs a JSON object containing
# both `verificationMethod` AND a verification-method TYPE (the canonical
# `Multikey`, or any superseded SchnorrSecp256k1… suite) — that is the shape
# of a hand-rolled DID Document and ALL such sites must use the canonical
# renderer at crates/pod-worker/src/did.rs (or nostr-core).
HANDROLL_DIDDOC=$(
  grep -RInl --include='*.rs' --include='*.js' \
    -E 'verificationMethod' \
    crates 2>/dev/null \
    | xargs -I{} grep -lE "SchnorrSecp256k1VerificationKey|[\"']Multikey[\"']" {} 2>/dev/null \
    | grep -v 'crates/nostr-bbs-pod-worker/src/did.rs' \
    | grep -v 'crates/nostr-bbs-core/' \
    | grep -v '/tests?/' \
    || true
)

if [ -n "$HANDROLL_DIDDOC" ]; then
  echo "::error::ADR-074 D1 + ADR-077 P3: hand-rolled DID Document emitter detected."
  echo "Use the canonical renderer at crates/nostr-bbs-pod-worker/src/did.rs."
  echo "$HANDROLL_DIDDOC"
  EXIT=1
fi

# --- Rule 3: branded operator strings re-introduced into substrate --------
# Operators must inject branding via forum-config/, not hardcode it back into
# the substrate crates. The kit-repo URL in NIP-11 is allowlisted, and so are
# the kit's reference chain id `sidestr:dreamlab` and the mirror repository of
# `sidestr:dream` (see the awk filter below).
BRANDED_RES=$(
  while IFS= read -r source; do
    # Rust unit-test modules are fixtures, not emitted substrate. Stop at the
    # conventional trailing cfg(test) module, while continuing to scan all
    # production code above it. Other asset types are scanned in full.
    awk '
      /#\[cfg\(test\)\]/ { if (FILENAME ~ /\.rs$/) exit }
      {
        # `sidestr:dreamlab` (+ `-txbt4`) is the kit'"'"'s reference chain: a kit
        # identifier, its embedded chain JSON and its repo, not operator
        # branding. Strip those tokens before testing, so a real brand string
        # on the same line is still caught.
        line = $0
        gsub(/DreamLab-AI\/sidestr-dreamlab(-txbt4)?/, "", line)
        gsub(/sidestr[:-]dreamlab(-txbt4)?/, "", line)
        # The third pinned chain, `sidestr:dream` (ADR-2054): its id holds no
        # brand string, so only its mirror repository needs stripping, and
        # only as that exact name (not `sidestr-dreamland`, say).
        while (match(line, /DreamLab-AI\/sidestr-dream([^A-Za-z0-9_-]|$)/)) {
          line = substr(line, 1, RSTART - 1) substr(line, RSTART + 25)
        }
      }
      line ~ /DreamLab|dreamlab|minimoonoir/ {
        if ($0 !~ /^[[:space:]]*\/\// &&
            $0 !~ /github\.com\/DreamLab-AI\/nostr-rust-forum/ &&
            $0 !~ /w3id\.org\/dreamlab\/mesh/) {
          printf "%s:%d:%s\n", FILENAME, FNR, $0
        }
      }
    ' "$source"
  done < <(find crates -type f \( -name '*.rs' -o -name '*.toml' -o -name '*.html' -o -name '*.css' -o -name '*.js' \) -print)
)

if [ -n "$BRANDED_RES" ]; then
  echo "::error::ADR-085 + PRD-012 X1: branded operator strings detected in kit substrate."
  echo "Move branding into the forum-config/ overlay, not the kit crates."
  echo "$BRANDED_RES"
  EXIT=1
fi

# --- Rule 4: removed native pod tier re-introduced -------------------------
# ADR-2045 removed the native pod tier: no Worker holds a pod-server credential
# and no Worker forwards provisioning to one. Private member storage is a
# Stratum node the browser reaches directly with member-signed requests.
NATIVE_POD_RES=$(
  grep -RIn -E 'NATIVE_POD|native-pod/provision|native_pod_provision|NativePod' crates 2>/dev/null \
    | grep -v '/target/' \
    | grep -v 'node_modules' \
    || true
)

if [ -n "$NATIVE_POD_RES" ]; then
  echo "::error::ADR-2045: the removed native pod tier is referenced in kit source."
  echo "Private member storage is the [stratum] section; no Worker may hold a pod-server key."
  echo "$NATIVE_POD_RES"
  EXIT=1
fi

# --- Rule 5: the search worker only reads the relay's database -------------
# It is bound there for one question, whether an admin is in good standing, and D1 has
# no read-only binding. So: the binding is named once and goes to `admin_refusal` and
# nowhere else, no source of the worker holds a statement that writes, and neither does
# the shared module that asks the question.
SEARCH_SRC=crates/nostr-bbs-search-worker/src
STANDING=crates/nostr-bbs-rate-limit/src/admin_standing.rs
WRITES='(INSERT|REPLACE)[[:space:]]+(OR[[:space:]]+[A-Z]+[[:space:]]+)?INTO|UPDATE[[:space:]]+[A-Za-z_]+[[:space:]]+SET|DELETE[[:space:]]+FROM|(CREATE|DROP|ALTER)[[:space:]]+(TABLE|INDEX|UNIQUE|TRIGGER|VIEW)'
# Code without comments. The worker's tests are held to it too; the shared module's,
# at its end, fill a database of their own.
code() { awk '!/^[[:space:]]*\/\// { printf "%s:%d:%s\n", FILENAME, FNR, $0 }' "$@"; }
SEARCH_CODE="$(code $(find "$SEARCH_SRC" -name '*.rs' | sort))"
STANDING_CODE="$(code "$STANDING" | sed '/:#\[cfg(test)\]$/,$d')"
SEARCH_RES="$(
  { printf '%s\n' "$SEARCH_CODE"; printf '%s\n' "$STANDING_CODE"; } | grep -iE "$WRITES" || true
  printf '%s\n' "$SEARCH_CODE" | grep 'RELAY_DB' | grep -vE \
    'const RELAY_DB: &str = "RELAY_DB";|\[REPLAY_DB, RELAY_DB\]|admin_refusal\(&token\.pubkey, None, env, RELAY_DB\)' || true
)"
if [ -n "$SEARCH_RES" ] || ! grep -q 'env, RELAY_DB)' <<<"$SEARCH_CODE" \
  || ! grep -q 'SELECT' <<<"$STANDING_CODE"; then
  echo "::error::The search worker may only read the relay's database, through admin_refusal."
  echo "$SEARCH_RES"
  EXIT=1
fi

# --- Rule 6: members' search does not ask the search worker ----------------
# Text search asks the relay, and an encrypted zone is searched on the device
# (ADR-2047). The worker's routes are the admins': a client that called them would
# stop finding things whenever they are closed.
CLIENT_RES=$(
  grep -rnE 'search_api|SEARCH_(API|URL|BASE_URL)' crates/nostr-bbs-forum-client/src \
    crates/nostr-bbs-bbs-client/src crates/nostr-bbs-client-core/src \
    | grep -v '^crates/nostr-bbs-bbs-client/src/config.rs:' || true
)
if [ -n "$CLIENT_RES" ]; then
  echo "::error::ADR-2047: a client uses the search worker's address."
  echo "$CLIENT_RES"
  EXIT=1
fi

if [ $EXIT -eq 0 ]; then
  echo "anti-drift lint (forum): clean."
fi
exit $EXIT
