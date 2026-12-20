// crates/nostr-bbs-core/tests/upstream_vectors/mod.rs
//! L1 reference-vector tests for the forum-side `nostr-core` kit.
//!
//! Per ADR-082 D5, the forum substrate consumes fixtures synced from
//! VisionClaw's `tests/fixtures/` by `scripts/sync-fixtures.sh`, which copies
//! them into the repository's `tests/fixtures/` (linked from this crate's
//! `tests/fixtures`) and records their hashes in `CHECKSUM.txt`.
//!
//! The loader reads `VISIONCLAW_FIXTURE_ROOT` if set, otherwise this crate's
//! `tests/fixtures/`. A fixture that cannot be read or parsed is a test
//! failure, never a skip.

use std::fs;
use std::path::PathBuf;

pub fn fixture_root() -> PathBuf {
    if let Ok(env_root) = std::env::var("VISIONCLAW_FIXTURE_ROOT") {
        return PathBuf::from(env_root);
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests");
    p.push("fixtures");
    p
}

/// Load and parse a fixture, panicking with the path when it is absent or not
/// JSON.
pub fn load_fixture(name: &str) -> serde_json::Value {
    let mut path = fixture_root();
    path.push(name);
    let bytes = fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "fixture {name} unreadable at {}: {e}; run scripts/sync-fixtures.sh",
            path.display()
        )
    });
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("fixture {name} at {} is not JSON: {e}", path.display()))
}

pub fn assert_meta_block(fixture: &serde_json::Value, expected_spec_substring: &str) {
    let meta = fixture.get("_meta").expect("fixture must have _meta block");
    let spec = meta
        .get("spec")
        .and_then(|v| v.as_str())
        .expect("_meta.spec required");
    assert!(
        spec.contains(expected_spec_substring),
        "_meta.spec '{}' did not contain '{}'",
        spec,
        expected_spec_substring
    );
}
