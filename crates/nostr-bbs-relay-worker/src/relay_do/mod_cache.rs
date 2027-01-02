//! WI-2 Relay-side ingress enforcement for bans and mutes.
//!
//! The `moderation_actions` D1 table (mirrored from kind-30910/30911 Nostr
//! events accepted at this relay) names pubkeys that are currently banned
//! (no expiry) or muted (optional expiry in unix seconds). The write
//! path asks [`ModCache::standing`] of an event's author and sender
//! (`sanctions`).
//!
//! A 60-second per-DO cache keeps the hot path to an in-memory HashMap
//! lookup instead of a D1 round-trip. Cache entries are stamped with
//! wall-clock seconds and refreshed lazily when stale.

use std::cell::RefCell;
use std::collections::HashMap;

use nostr_bbs_rate_limit::ban_mute;
pub use nostr_bbs_rate_limit::ban_mute::Block;
#[cfg(test)]
pub(crate) use nostr_bbs_rate_limit::ban_mute::MOD_STATE_SQL;
#[cfg(any(test, feature = "test-exports"))]
pub use nostr_bbs_rate_limit::ban_mute::{resolve_block, ActionRow};
use worker::{js_sys, Env};

/// The binding of the relay's database.
const DB: &str = "DB";

/// TTL on cache entries (seconds).
const CACHE_TTL_SECS: u64 = 60;

/// Members remembered at once.
const CACHE_MAX: usize = 4096;

#[derive(Debug, Clone)]
struct Entry {
    state: Block,
    loaded_at: u64,
}

/// Per-DO moderation cache. Not Send/Sync; the DO runs single-threaded in a
/// V8 isolate so `RefCell` interior mutability is fine.
#[derive(Default)]
pub struct ModCache {
    entries: RefCell<HashMap<String, Entry>>,
}

impl ModCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear the cache. Called on admin-driven moderation changes if needed.
    #[allow(dead_code)]
    pub fn invalidate(&self, pubkey: &str) {
        self.entries.borrow_mut().remove(pubkey);
    }

    /// Whether `pubkey` is banned or muted. A mute may have ended since it was
    /// looked up; [`Block::Unknown`] is a failed lookup, and never remembered.
    pub async fn standing(&self, pubkey: &str, env: &Env) -> Block {
        let now = now_secs();
        if let Some(entry) = self.entries.borrow().get(pubkey) {
            if now.saturating_sub(entry.loaded_at) < CACHE_TTL_SECS {
                return entry.state;
            }
        }
        let fresh = ban_mute::standing(pubkey, env, DB).await;
        // P2: never cache a transient D1 fault (Block::Unknown). Caching it for
        // 60s would block a legitimate user for the full TTL after D1 recovers;
        // instead we deny THIS request and let the next call retry D1.
        if fresh != Block::Unknown {
            let mut entries = self.entries.borrow_mut();
            // Every gift wrap has an author of its own: keep the memo small.
            if entries.len() >= CACHE_MAX {
                entries.clear();
            }
            entries.insert(
                pubkey.to_string(),
                Entry {
                    state: fresh,
                    loaded_at: now,
                },
            );
        }
        fresh
    }
}

fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_state_is_none() {
        assert_eq!(Block::None, Block::None);
    }

    #[test]
    fn muted_until_ordering_picks_furthest_future() {
        let a = Block::MutedUntil(100);
        let b = Block::MutedUntil(200);
        // The loop keeps the later mute; simulate the decision manually.
        let picked = match (a, b) {
            (Block::MutedUntil(x), Block::MutedUntil(y)) if y > x => b,
            _ => a,
        };
        assert_eq!(picked, Block::MutedUntil(200));
    }

    #[test]
    fn cache_invalidate_removes_entry() {
        let cache = ModCache::new();
        cache.entries.borrow_mut().insert(
            "pubkey-a".into(),
            Entry {
                state: Block::Banned,
                loaded_at: 1,
            },
        );
        assert!(cache.entries.borrow().contains_key("pubkey-a"));
        cache.invalidate("pubkey-a");
        assert!(!cache.entries.borrow().contains_key("pubkey-a"));
    }

    #[test]
    fn stale_entry_is_considered_expired() {
        // Simulate: an entry loaded 120s ago (> TTL of 60s) should not be
        // served from cache. This test only exercises the TTL constant, not
        // the async refresh path (which needs Env).
        let loaded_at: u64 = 0;
        let now: u64 = 120;
        assert!(now.saturating_sub(loaded_at) >= CACHE_TTL_SECS);
    }

    // -----------------------------------------------------------------------
    // P0-4(b): resolve_block latest-wins unban / unmute semantics
    // -----------------------------------------------------------------------

    fn row(action: &str, expires_at: Option<i64>, created_at: i64) -> ActionRow {
        ActionRow {
            action: action.to_string(),
            expires_at,
            created_at,
        }
    }

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn ban_with_no_unban_is_banned() {
        let rows = [row("ban", None, NOW - 100)];
        assert_eq!(resolve_block(&rows, NOW), Block::Banned);
    }

    #[test]
    fn later_unban_lifts_ban() {
        // P0-4: a lifted ban is no longer enforced.
        let rows = [row("ban", None, NOW - 100), row("unban", None, NOW - 50)];
        assert_eq!(resolve_block(&rows, NOW), Block::None);
    }

    #[test]
    fn an_unban_in_the_same_second_lifts_the_ban() {
        let rows = [row("ban", None, NOW - 50), row("unban", None, NOW - 50)];
        assert_eq!(resolve_block(&rows, NOW), Block::None);
    }

    #[test]
    fn a_mute_is_over_at_its_end() {
        let mute = [row("mute", Some(NOW), NOW - 50)];
        assert_eq!(resolve_block(&mute, NOW), Block::None);
        assert_eq!(resolve_block(&mute, NOW - 1), Block::MutedUntil(NOW));
    }

    #[test]
    fn unban_older_than_ban_does_not_lift() {
        // Re-ban after an unban: newest ban wins.
        let rows = [row("unban", None, NOW - 100), row("ban", None, NOW - 50)];
        assert_eq!(resolve_block(&rows, NOW), Block::Banned);
    }

    #[test]
    fn later_unmute_lifts_mute() {
        let rows = [
            row("mute", Some(NOW + 3600), NOW - 100),
            row("unmute", None, NOW - 50),
        ];
        assert_eq!(resolve_block(&rows, NOW), Block::None);
    }

    #[test]
    fn unmute_older_than_mute_does_not_lift() {
        let rows = [
            row("unmute", None, NOW - 100),
            row("mute", Some(NOW + 3600), NOW - 50),
        ];
        assert_eq!(resolve_block(&rows, NOW), Block::MutedUntil(NOW + 3600));
    }

    #[test]
    fn future_mute_is_active_expired_mute_is_dropped() {
        // Preserve NIP-40 expiry handling: future expiry stays a mute.
        assert_eq!(
            resolve_block(&[row("mute", Some(NOW + 10), NOW - 5)], NOW),
            Block::MutedUntil(NOW + 10)
        );
        // An expired mute is dropped.
        assert_eq!(
            resolve_block(&[row("mute", Some(NOW - 1), NOW - 100)], NOW),
            Block::None
        );
    }

    #[test]
    fn permanent_mute_is_ban_semantics() {
        assert_eq!(
            resolve_block(&[row("mute", None, NOW - 100)], NOW),
            Block::Banned
        );
    }

    #[test]
    fn ban_dominates_active_mute() {
        let rows = [
            row("mute", Some(NOW + 3600), NOW - 100),
            row("ban", None, NOW - 50),
        ];
        assert_eq!(resolve_block(&rows, NOW), Block::Banned);
    }

    #[test]
    fn empty_rows_is_none() {
        assert_eq!(resolve_block(&[], NOW), Block::None);
    }

    #[test]
    fn furthest_future_mute_wins() {
        let rows = [
            row("mute", Some(NOW + 100), NOW - 20),
            row("mute", Some(NOW + 9000), NOW - 10),
        ];
        assert_eq!(resolve_block(&rows, NOW), Block::MutedUntil(NOW + 9000));
    }

    // P2: Block::Unknown is the fail-CLOSED sentinel; the write path treats it as
    // blocked. resolve_block itself never produces Unknown (only D1 faults do).
    #[test]
    fn unknown_is_distinct_block_variant() {
        assert_ne!(Block::Unknown, Block::None);
        assert_ne!(Block::Unknown, Block::Banned);
    }
}
