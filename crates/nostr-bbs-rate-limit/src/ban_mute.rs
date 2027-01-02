//! Whether a member is banned or muted, read from the relay's database. The relay
//! and every other worker that holds a member to it use this one rule.
//!
//! Suspension and silence are on the member's own row and are read by
//! [`admin_standing`](crate::admin_standing). Admins are exempt from a ban or a
//! mute; whoever asks here decides that.

use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::Env;

/// The strongest ban or mute in force for a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    /// Neither banned nor muted.
    None,
    /// Banned, or muted without an end.
    Banned,
    /// Muted until this time, Unix seconds.
    MutedUntil(i64),
    /// It could not be looked up: the database is not bound, or the query failed.
    /// Whoever asks refuses, and says that it can be tried again: "no ban" must never
    /// be inferred from an error.
    Unknown,
}

/// One moderation action, as [`MOD_STATE_SQL`] reads it.
#[derive(Debug, Clone, Deserialize)]
pub struct ActionRow {
    /// `ban`, `mute`, `unban` or `unmute`.
    pub action: String,
    /// Unix seconds at which a mute ends; none without an end.
    pub expires_at: Option<i64>,
    /// Unix seconds.
    pub created_at: i64,
}

/// The newest moderation actions on one member. Binds `?1`: the key, in lower case.
pub const MOD_STATE_SQL: &str = "SELECT action, expires_at, created_at FROM moderation_actions \
     WHERE target_pubkey = ?1 AND action IN ('ban', 'mute', 'unban', 'unmute') \
     ORDER BY created_at DESC LIMIT 40";

/// Whether `pubkey` is banned or muted now. `relay_db`: the binding of the relay's
/// database.
pub async fn standing(pubkey: &str, env: &Env, relay_db: &str) -> Block {
    let Ok(db) = env.d1(relay_db) else {
        return Block::Unknown;
    };
    let statement = db.prepare(MOD_STATE_SQL).bind(&[JsValue::from_str(pubkey)]);
    let Ok(statement) = statement else {
        return Block::Unknown;
    };
    let Ok(rows) = statement.all().await.and_then(|found| found.results()) else {
        return Block::Unknown;
    };
    resolve_block(&rows, (js_sys::Date::now() / 1000.0) as i64)
}

/// The ban or mute that `rows`, the actions on one member in any order, leave in
/// force at `now`, Unix seconds.
///
/// - A ban holds until an unban that is not earlier: one in the same second lifts it. It
///   goes before a mute.
/// - A mute holds until its end, or until an unmute that is not earlier.
/// - A mute without an end counts as a ban.
///
/// ```
/// use nostr_bbs_rate_limit::ban_mute::{resolve_block, ActionRow, Block};
/// let row = |action: &str, created_at| ActionRow {
///     action: action.into(),
///     expires_at: None,
///     created_at,
/// };
/// assert_eq!(resolve_block(&[row("ban", 1)], 9), Block::Banned);
/// assert_eq!(resolve_block(&[row("ban", 1), row("unban", 1)], 9), Block::None);
/// assert_eq!(resolve_block(&[row("ban", 2), row("unban", 1)], 9), Block::Banned);
/// ```
pub fn resolve_block(rows: &[ActionRow], now: i64) -> Block {
    // Newest ban / unban / mute / unmute timestamps for this target.
    let mut last_ban: Option<i64> = None;
    let mut last_unban: Option<i64> = None;
    // Strongest still-in-force mute: track the furthest-future expiry among
    // mutes, plus whether any permanent (NULL-expiry) mute exists, and the
    // newest mute created_at so a later unmute can cancel.
    let mut last_mute: Option<i64> = None;
    let mut last_unmute: Option<i64> = None;
    let mut mute_perm = false;
    let mut mute_best_until: Option<i64> = None;

    for r in rows {
        match r.action.as_str() {
            "ban" => last_ban = Some(last_ban.map_or(r.created_at, |c| c.max(r.created_at))),
            "unban" => last_unban = Some(last_unban.map_or(r.created_at, |c| c.max(r.created_at))),
            "mute" => {
                last_mute = Some(last_mute.map_or(r.created_at, |c| c.max(r.created_at)));
                match r.expires_at {
                    None => mute_perm = true,
                    Some(t) if t > now => {
                        mute_best_until = Some(match mute_best_until {
                            Some(prev) if prev >= t => prev,
                            _ => t,
                        });
                    }
                    Some(_) => {} // expired mute — ignored
                }
            }
            "unmute" => {
                last_unmute = Some(last_unmute.map_or(r.created_at, |c| c.max(r.created_at)))
            }
            _ => {}
        }
    }

    // Ban in force unless an unban that is not earlier lifts it.
    let ban_active = match (last_ban, last_unban) {
        (Some(b), Some(u)) => b > u,
        (Some(_), None) => true,
        _ => false,
    };
    if ban_active {
        return Block::Banned;
    }

    // Mute in force unless an unmute that is not earlier lifts it.
    let mute_cancelled = matches!((last_mute, last_unmute), (Some(m), Some(u)) if u >= m);
    if mute_cancelled {
        return Block::None;
    }

    if mute_perm {
        return Block::Banned; // permanent mute == ban semantics
    }
    match mute_best_until {
        Some(t) => Block::MutedUntil(t),
        None => Block::None,
    }
}
