//! Trust level computation and promotion logic.
//!
//! 4-level trust system:
//! - TL0 (Newcomer): Default on whitelist entry. Can read public, post in lobby.
//! - TL1 (Member): 3+ days active, 10+ posts read, 1+ post created. Full posting.
//! - TL2 (Regular): 14+ days, 50+ reads, 10+ posts, 0 mod actions. Create channels, pin own.
//! - TL3 (Trusted): Admin-granted only. Moderate, move topics, close threads.
//!
//! Hysteresis: TL2 demotion at 90% of threshold + 6-month inactivity.
//! TL3 never auto-demoted.

use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::Env;

use crate::auth;
use crate::zone_config::{ChannelPin, ZoneConfig};

// ---------------------------------------------------------------------------
// Trust level enum
// ---------------------------------------------------------------------------

/// Trust levels for community members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum TrustLevel {
    /// TL0: Newcomer. Default on whitelist entry.
    Newcomer = 0,
    /// TL1: Member. Full posting in accessible zones.
    Member = 1,
    /// TL2: Regular. Create channels, pin own posts.
    Regular = 2,
    /// TL3: Trusted. Admin-granted only. Moderate, move topics.
    Trusted = 3,
}

impl TrustLevel {
    pub fn from_i32(v: i32) -> Self {
        match v {
            0 => Self::Newcomer,
            1 => Self::Member,
            2 => Self::Regular,
            3 => Self::Trusted,
            _ if v < 0 => Self::Newcomer,
            _ => Self::Trusted,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as u8 as i32
    }
}

// ---------------------------------------------------------------------------
// Configurable thresholds
// ---------------------------------------------------------------------------

/// Thresholds for automatic trust level promotion.
///
/// Defaults match PRD v7.0 values. Can be overridden via the `settings` table.
#[allow(dead_code)]
pub struct TrustThresholds {
    pub tl1_days_active: i32,
    pub tl1_posts_read: i32,
    pub tl1_posts_created: i32,
    pub tl2_days_active: i32,
    pub tl2_posts_read: i32,
    pub tl2_posts_created: i32,
    /// Demotion threshold as a percentage (0-100) of the promotion threshold.
    pub demotion_hysteresis_pct: i32,
    /// Inactivity period in seconds before demotion is considered (6 months default).
    pub inactivity_demotion_secs: i64,
}

impl Default for TrustThresholds {
    fn default() -> Self {
        Self {
            tl1_days_active: 3,
            tl1_posts_read: 10,
            tl1_posts_created: 1,
            tl2_days_active: 14,
            tl2_posts_read: 50,
            tl2_posts_created: 10,
            demotion_hysteresis_pct: 90,
            inactivity_demotion_secs: 6 * 30 * 24 * 60 * 60, // ~6 months
        }
    }
}

/// D1 row type for reading a setting value.
#[derive(Deserialize)]
struct SettingRow {
    value: String,
}

impl TrustThresholds {
    /// Load thresholds from the D1 `settings` table, falling back to defaults
    /// for any missing keys.
    pub async fn load(env: &Env) -> Self {
        let mut thresholds = Self::default();

        let db = match env.d1("DB") {
            Ok(db) => db,
            Err(_) => return thresholds,
        };

        // Helper: read an integer setting.
        async fn read_int(db: &worker::D1Database, key: &str) -> Option<i32> {
            let stmt = db.prepare("SELECT value FROM settings WHERE key = ?1");
            let bound = stmt.bind(&[JsValue::from_str(key)]).ok()?;
            let row = bound.first::<SettingRow>(None).await.ok()??;
            row.value.parse().ok()
        }

        if let Some(v) = read_int(&db, "tl1_days_active").await {
            thresholds.tl1_days_active = v;
        }
        if let Some(v) = read_int(&db, "tl1_posts_read").await {
            thresholds.tl1_posts_read = v;
        }
        if let Some(v) = read_int(&db, "tl1_posts_created").await {
            thresholds.tl1_posts_created = v;
        }
        if let Some(v) = read_int(&db, "tl2_days_active").await {
            thresholds.tl2_days_active = v;
        }
        if let Some(v) = read_int(&db, "tl2_posts_read").await {
            thresholds.tl2_posts_read = v;
        }
        if let Some(v) = read_int(&db, "tl2_posts_created").await {
            thresholds.tl2_posts_created = v;
        }
        if let Some(v) = read_int(&db, "demotion_hysteresis").await {
            thresholds.demotion_hysteresis_pct = v;
        }

        thresholds
    }
}

// ---------------------------------------------------------------------------
// D1 row type for whitelist trust data
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct WhitelistTrustRow {
    pub pubkey: String,
    pub trust_level: i32,
    pub days_active: i32,
    pub posts_read: i32,
    pub posts_created: i32,
    pub mod_actions_against: i32,
    pub last_active_at: Option<f64>,
    pub trust_level_updated_at: Option<f64>,
    pub is_admin: Option<i32>,
}

// ---------------------------------------------------------------------------
// Pure computation: determine trust level from activity metrics
// ---------------------------------------------------------------------------

/// Compute the trust level a user qualifies for based on their activity.
///
/// This is a pure function with no side effects. TL3 is never computed
/// automatically -- it requires explicit admin grant.
pub fn compute_trust_level(
    days_active: i32,
    posts_read: i32,
    posts_created: i32,
    mod_actions_against: i32,
    thresholds: &TrustThresholds,
) -> TrustLevel {
    // TL2: 14+ days, 50+ reads, 10+ posts, 0 mod actions
    if days_active >= thresholds.tl2_days_active
        && posts_read >= thresholds.tl2_posts_read
        && posts_created >= thresholds.tl2_posts_created
        && mod_actions_against == 0
    {
        return TrustLevel::Regular;
    }

    // TL1: 3+ days, 10+ reads, 1+ post
    if days_active >= thresholds.tl1_days_active
        && posts_read >= thresholds.tl1_posts_read
        && posts_created >= thresholds.tl1_posts_created
    {
        return TrustLevel::Member;
    }

    TrustLevel::Newcomer
}

// ---------------------------------------------------------------------------
// Promotion check
// ---------------------------------------------------------------------------

/// Check whether a user should be promoted and update their trust level in D1.
///
/// Returns the new trust level, or `None` if it is not known: the row could not
/// be read, or changed before a promotion was written (the next check decides
/// from the new row). Does not demote -- see `check_demotion`.
/// TL3 users are never modified by this function.
pub async fn check_promotion(pubkey: &str, env: &Env) -> Option<TrustLevel> {
    let db = env.d1("DB").ok()?;
    let thresholds = TrustThresholds::load(env).await;

    let stmt = db.prepare(
        "SELECT pubkey, trust_level, days_active, posts_read, posts_created, \
         mod_actions_against, last_active_at, trust_level_updated_at, is_admin \
         FROM whitelist WHERE pubkey = ?1",
    );
    let row = stmt
        .bind(&[JsValue::from_str(pubkey)])
        .ok()?
        .first::<WhitelistTrustRow>(None)
        .await
        .ok()??;

    let current = TrustLevel::from_i32(row.trust_level);

    // Never auto-modify TL3 (admin-granted)
    if current == TrustLevel::Trusted {
        return Some(TrustLevel::Trusted);
    }

    let computed = compute_trust_level(
        row.days_active,
        row.posts_read,
        row.posts_created,
        row.mod_actions_against,
        &thresholds,
    );

    // Only promote, never demote through this path
    if computed > current {
        if let Err(e) = commit_promotion_d1(&db, &row, current, computed).await {
            worker::console_error!("[trust] promotion of {pubkey} not applied: {e}");
            return None;
        }
        return Some(computed);
    }

    Some(current)
}

/// Promote a member, unless the row changed since it was read.
///
/// Binds: `?1` new level, `?2` now, `?3` pubkey, then the values read: `?4`
/// level, `?5` `trust_level_updated_at`, `?6` moderation actions.
const PROMOTION_UPDATE_SQL: &str = "UPDATE whitelist \
     SET trust_level = ?1, trust_level_updated_at = ?2 \
     WHERE pubkey = ?3 AND trust_level = ?4 \
     AND trust_level_updated_at IS ?5 AND mod_actions_against = ?6";

/// Log a trust change, only if the statement before it in the batch changed the
/// row. Shared with the demotion sweep.
pub(crate) const TRUST_AUDIT_SQL: &str = "INSERT INTO admin_log \
     (actor_pubkey, action, target_pubkey, previous_value, new_value, reason, created_at) \
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE changes() = 1";

/// Write a promotion and its audit row in one batch, which D1 runs as one
/// transaction: both or neither.
async fn commit_promotion_d1(
    db: &worker::D1Database,
    row: &WhitelistTrustRow,
    from: TrustLevel,
    to: TrustLevel,
) -> Result<(), String> {
    let now = auth::js_now_secs() as f64;
    let update = db
        .prepare(PROMOTION_UPDATE_SQL)
        .bind(&[
            JsValue::from_f64(f64::from(to.as_i32())),
            JsValue::from_f64(now),
            JsValue::from_str(&row.pubkey),
            JsValue::from_f64(f64::from(from.as_i32())),
            row.trust_level_updated_at
                .map_or(JsValue::NULL, JsValue::from_f64),
            JsValue::from_f64(f64::from(row.mod_actions_against)),
        ])
        .map_err(|e| e.to_string())?;
    let audit = db
        .prepare(TRUST_AUDIT_SQL)
        .bind(&[
            JsValue::from_str("system"),
            JsValue::from_str("trust_level_change"),
            JsValue::from_str(&row.pubkey),
            JsValue::from_str(&from.as_i32().to_string()),
            JsValue::from_str(&to.as_i32().to_string()),
            JsValue::from_str("auto-promotion"),
            JsValue::from_f64(now),
        ])
        .map_err(|e| e.to_string())?;
    let results = db
        .batch(vec![update, audit])
        .await
        .map_err(|e| e.to_string())?;
    if let Some(failed) = results.iter().find(|r| !r.success()) {
        return Err(failed.error().unwrap_or_else(|| "write failed".into()));
    }
    match results.first().and_then(|r| r.meta().ok().flatten()) {
        Some(meta) if meta.changes == Some(1) => Ok(()),
        _ => Err("the row changed since it was read".into()),
    }
}

// ---------------------------------------------------------------------------
// Demotion check with hysteresis
// ---------------------------------------------------------------------------

/// Why the demotion policy left a row's trust level alone.
///
/// Every hold is an explicit, named policy outcome rather than a silent
/// "nothing happened", so a sweep can report *why* a candidate survived
/// (ADR-2006 acceptance: explicit committed/error outcomes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    /// TL3 is an administrative grant and is never auto-demoted (ADR-2006).
    AdminGrantedLevel,
    /// The row carries `is_admin = 1`; admin/exempt rows are untouchable by
    /// the sweep regardless of level or inactivity.
    ExemptAdminRow,
    /// TL0 is the hard floor — there is nothing below Newcomer.
    AtFloor,
    /// The row was active inside the inactivity window, so the demotion
    /// precondition (~6 months idle) is not met.
    WithinActivityWindow,
    /// Activity still clears the hysteresis band for the level held.
    ClearsHysteresis,
}

/// The outcome of evaluating one whitelist row against the demotion policy.
///
/// Exactly one transition per evaluation: a row is either held, or moved to a
/// single lower level. ADR-2006 permits TL2 to land directly on TL0 when the
/// row no longer satisfies the TL1 criteria, so "one step" means one committed
/// transition per sweep, not one rung of the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemotionDecision {
    /// Leave the level alone, for the stated reason.
    Hold(HoldReason),
    /// Lower the level. `to < from` always holds.
    Demote { from: TrustLevel, to: TrustLevel },
}

/// Decide whether a whitelist row should be demoted, applying the ADR-2006
/// policy: inactivity gate, hysteresis band, TL0 floor, TL3 and admin/exempt
/// rows untouchable.
///
/// Pure: no I/O, no clock read (`now` is supplied). This is the single
/// authority for the decision — both the per-pubkey [`check_demotion`] path and
/// the paged sweep in [`crate::trust_sweep`] route through it, so the two can
/// never drift apart.
///
/// Guard order is deliberate and matches the ADR's ladder: administrative
/// levels and exempt rows are excluded before any activity arithmetic runs, so
/// an exempt row is never even measured against the hysteresis band.
pub fn decide_demotion(
    row: &WhitelistTrustRow,
    thresholds: &TrustThresholds,
    now: i64,
) -> DemotionDecision {
    let current = TrustLevel::from_i32(row.trust_level);

    // TL3 is admin-granted: only an admin action can revoke it (ADR-2006).
    if current == TrustLevel::Trusted {
        return DemotionDecision::Hold(HoldReason::AdminGrantedLevel);
    }
    // TL0 is the hard floor.
    if current == TrustLevel::Newcomer {
        return DemotionDecision::Hold(HoldReason::AtFloor);
    }
    // Admin/exempt rows are never auto-demoted, at any level. An admin can sit
    // at TL2 without losing standing while away.
    if row.is_admin.unwrap_or(0) == 1 {
        return DemotionDecision::Hold(HoldReason::ExemptAdminRow);
    }

    // Inactivity gate: only rows idle for the full window are candidates.
    let last_active = row.last_active_at.unwrap_or(0.0) as i64;
    if now.saturating_sub(last_active) < thresholds.inactivity_demotion_secs {
        return DemotionDecision::Hold(HoldReason::WithinActivityWindow);
    }

    let hysteresis = thresholds.demotion_hysteresis_pct as f64 / 100.0;

    let new_level = match current {
        TrustLevel::Regular => {
            // Below 90% of any TL2 threshold (or carrying a mod action) breaks
            // the band.
            let breaks_band = (row.days_active as f64)
                < (thresholds.tl2_days_active as f64 * hysteresis)
                || (row.posts_read as f64) < (thresholds.tl2_posts_read as f64 * hysteresis)
                || (row.posts_created as f64) < (thresholds.tl2_posts_created as f64 * hysteresis)
                || row.mod_actions_against > 0;

            if !breaks_band {
                return DemotionDecision::Hold(HoldReason::ClearsHysteresis);
            }
            // Land on TL1 if the row still earns it, otherwise straight to TL0.
            let earned = compute_trust_level(
                row.days_active,
                row.posts_read,
                row.posts_created,
                row.mod_actions_against,
                thresholds,
            );
            if earned >= TrustLevel::Member {
                TrustLevel::Member
            } else {
                TrustLevel::Newcomer
            }
        }
        TrustLevel::Member => {
            let breaks_band = (row.days_active as f64)
                < (thresholds.tl1_days_active as f64 * hysteresis)
                || (row.posts_read as f64) < (thresholds.tl1_posts_read as f64 * hysteresis)
                || (row.posts_created as f64) < (thresholds.tl1_posts_created as f64 * hysteresis);

            if !breaks_band {
                return DemotionDecision::Hold(HoldReason::ClearsHysteresis);
            }
            TrustLevel::Newcomer
        }
        // Unreachable in practice: TL0 and TL3 returned above. Held rather
        // than panicked so a future ladder rung can never crash the sweep.
        _ => return DemotionDecision::Hold(HoldReason::AtFloor),
    };

    debug_assert!(new_level < current, "demotion must lower the level");
    DemotionDecision::Demote {
        from: current,
        to: new_level,
    }
}

// ---------------------------------------------------------------------------
// No per-pubkey demotion entry point, by decision
// ---------------------------------------------------------------------------
//
// ADR-2006 decides that demotion is time-driven and runs *only* on the
// scheduled trigger: its precondition is ~6 months of inactivity, so evaluating
// it from a request handler would fire it against active users — the exact
// inverse of its gate — and add a write to admission latency.
//
// The previous `check_demotion(pubkey, env)` helper was the one seam through
// which that could happen. It had no caller other than the sweep, so it is
// gone: the policy now lives in the pure `decide_demotion` above, and the only
// code that commits a demotion is `trust_sweep`, on the cron path. The
// invariant is structural rather than conventional — there is no longer a
// function to misuse.

// ---------------------------------------------------------------------------
// Activity tracking helpers
// ---------------------------------------------------------------------------

/// Increment the `posts_created` counter for a pubkey.
pub async fn increment_posts_created(pubkey: &str, env: &Env) {
    if let Ok(db) = env.d1("DB") {
        if let Ok(bound) = db
            .prepare("UPDATE whitelist SET posts_created = posts_created + 1 WHERE pubkey = ?1")
            .bind(&[JsValue::from_str(pubkey)])
        {
            let _ = bound.run().await;
        }
    }
}

/// Increment the `posts_read` counter for a pubkey by `count`.
///
/// Batched per REQ so a subscription that delivers N matching events to a
/// whitelisted reader costs one D1 write, not N. A non-positive `count` is a
/// no-op; the `WHERE pubkey` predicate scopes the write to the whitelist row,
/// so a non-member pubkey leaves no rows touched.
pub async fn increment_posts_read_by(pubkey: &str, count: i32, env: &Env) {
    if count <= 0 {
        return;
    }
    if let Ok(db) = env.d1("DB") {
        if let Ok(bound) = db
            .prepare("UPDATE whitelist SET posts_read = posts_read + ?1 WHERE pubkey = ?2")
            .bind(&[JsValue::from_f64(count as f64), JsValue::from_str(pubkey)])
        {
            let _ = bound.run().await;
        }
    }
}

/// Update the `last_active_at` timestamp and increment `days_active` if the
/// last activity was on a different UTC day.
pub async fn update_last_active(pubkey: &str, env: &Env) {
    let now = auth::js_now_secs();
    let db = match env.d1("DB") {
        Ok(db) => db,
        Err(_) => return,
    };

    // Read current last_active_at to determine if we need to increment days_active
    let current_last_active: Option<f64> = {
        #[derive(Deserialize)]
        struct Row {
            last_active_at: Option<f64>,
        }
        let stmt = db.prepare("SELECT last_active_at FROM whitelist WHERE pubkey = ?1");
        match stmt.bind(&[JsValue::from_str(pubkey)]) {
            Ok(s) => match s.first::<Row>(None).await {
                Ok(Some(row)) => row.last_active_at,
                _ => None,
            },
            Err(_) => None,
        }
    };

    // Check if last activity was on a different UTC day
    let should_increment_days = match current_last_active {
        Some(last_ts) => {
            let last_day = (last_ts as u64) / 86400;
            let today = now / 86400;
            today > last_day
        }
        None => true, // First activity ever
    };

    if should_increment_days {
        if let Ok(bound) = db
            .prepare(
                "UPDATE whitelist SET last_active_at = ?1, days_active = days_active + 1 WHERE pubkey = ?2",
            )
            .bind(&[
                JsValue::from_f64(now as f64),
                JsValue::from_str(pubkey),
            ])
        {
            let _ = bound.run().await;
        }
    } else if let Ok(bound) = db
        .prepare("UPDATE whitelist SET last_active_at = ?1 WHERE pubkey = ?2")
        .bind(&[JsValue::from_f64(now as f64), JsValue::from_str(pubkey)])
    {
        let _ = bound.run().await;
    }
}

// ---------------------------------------------------------------------------
// Trust level query helper (used by nip_handlers)
// ---------------------------------------------------------------------------

/// Read the trust level for a pubkey from D1. Returns TL0 if not found.
pub async fn get_trust_level(pubkey: &str, env: &Env) -> TrustLevel {
    let db = match env.d1("DB") {
        Ok(db) => db,
        Err(_) => return TrustLevel::Newcomer,
    };

    #[derive(Deserialize)]
    struct Row {
        trust_level: i32,
    }

    let stmt = db.prepare("SELECT trust_level FROM whitelist WHERE pubkey = ?1");
    match stmt.bind(&[JsValue::from_str(pubkey)]) {
        Ok(s) => match s.first::<Row>(None).await {
            Ok(Some(row)) => TrustLevel::from_i32(row.trust_level),
            _ => TrustLevel::Newcomer,
        },
        Err(_) => TrustLevel::Newcomer,
    }
}

// ---------------------------------------------------------------------------
// Suspension check helper
// ---------------------------------------------------------------------------

/// The sanctions on a member's row.
pub(crate) const SUSPENSION_SQL: &str =
    "SELECT suspended_until, silenced FROM whitelist WHERE pubkey = ?1";

/// The row [`SUSPENSION_SQL`] reads.
#[derive(Deserialize)]
pub(crate) struct SuspensionRow {
    pub suspended_until: Option<f64>,
    pub silenced: i32,
}

impl SuspensionRow {
    /// `(suspended, silenced)` at `now`.
    pub(crate) fn standing(&self, now: u64) -> (bool, bool) {
        let suspended = self.suspended_until.is_some_and(|until| until as u64 > now);
        (suspended, self.silenced != 0)
    }
}

/// A lookup that a sanction hangs on could not be made. Callers refuse, and say
/// that it can be tried again: "no row" must never be inferred from an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LookupFailed;

/// Check if a pubkey is currently suspended or silenced.
///
/// Returns `(suspended, silenced)`:
/// - `suspended`: the relay should reject all events from this pubkey.
/// - `silenced`: the relay should reject write events but allow reads.
///
/// A key without a row is neither. The write path holds both to an event's author
/// and its sender (`relay_do::sanctions`).
pub(crate) async fn check_suspension(
    pubkey: &str,
    env: &Env,
) -> Result<(bool, bool), LookupFailed> {
    let db = env.d1("DB").map_err(|_| LookupFailed)?;
    let stmt = db.prepare(SUSPENSION_SQL);
    let stmt = stmt.bind(&[JsValue::from_str(pubkey)]);
    let row = stmt.map_err(|_| LookupFailed)?;
    let row = row.first::<SuspensionRow>(None).await;
    let row = row.map_err(|_| LookupFailed)?;
    Ok(row.map_or((false, false), |row| row.standing(auth::js_now_secs())))
}

// ---------------------------------------------------------------------------
// Device keys (ADR-099)
// ---------------------------------------------------------------------------

const DEVICE_OWNER_SQL: &str =
    "SELECT owner_pubkey FROM device_keys WHERE device_pubkey = ?1 AND revoked = 0 LIMIT 1";
/// One row when there is a table of device keys. The auth worker makes it when the
/// first key is registered.
const DEVICE_TABLE_SQL: &str =
    "SELECT name AS owner_pubkey FROM sqlite_master WHERE type = 'table' AND name = 'device_keys'";

#[derive(Deserialize)]
struct OwnerRow {
    owner_pubkey: String,
}

/// The owner of a registered device key that is not revoked. Where there is no
/// table of device keys yet, no key is one.
pub(crate) async fn device_owner(pubkey: &str, env: &Env) -> Result<Option<String>, LookupFailed> {
    let db = env.d1("DB").map_err(|_| LookupFailed)?;
    let found = match db
        .prepare(DEVICE_OWNER_SQL)
        .bind(&[JsValue::from_str(pubkey)])
    {
        Ok(stmt) => stmt.first::<OwnerRow>(None).await,
        Err(e) => Err(e),
    };
    match found {
        Ok(row) => Ok(row.map(|row| row.owner_pubkey)),
        Err(_) => {
            let table = db.prepare(DEVICE_TABLE_SQL).first::<OwnerRow>(None).await;
            no_owner_without_a_table(table.map(|row| row.is_some()).map_err(|_| LookupFailed))
        }
    }
}

/// What a failed lookup of an owner says, given whether there `is_table` at all.
fn no_owner_without_a_table(
    is_table: Result<bool, LookupFailed>,
) -> Result<Option<String>, LookupFailed> {
    match is_table {
        Ok(false) => Ok(None),
        Ok(true) | Err(LookupFailed) => Err(LookupFailed),
    }
}

/// [`device_owner`], where this deployment honours device keys.
pub(crate) async fn device_owner_if_enabled(
    pubkey: &str,
    env: &Env,
) -> Result<Option<String>, LookupFailed> {
    use crate::relay_do::nip_handlers::device_keys_enabled_var;
    use nostr_bbs_core::feature_gate::DEVICE_KEYS_ENABLED_VAR;
    let raw = nostr_bbs_core::switches::worker_var(env.as_ref(), DEVICE_KEYS_ENABLED_VAR);
    if !device_keys_enabled_var(raw.as_deref()) {
        return Ok(None);
    }
    device_owner(pubkey, env).await
}

// ---------------------------------------------------------------------------
// Channel zone lookup
// ---------------------------------------------------------------------------

/// A `channel_zones` lookup that could not be answered (D1 unavailable, a
/// bind or query failure). Callers fail CLOSED on it: reads are withheld and
/// writes refused, because "no row" means unscoped (public) and must never
/// be inferred from an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneLookupError;

/// Resolve a channel's zone: the zone-config pin first (ADR-2037), then
/// `lookup` (the `channel_zones` row).
///
/// `lookup` is never called for a pinned channel, so a pinned channel
/// resolves even while D1 is failing. A channel pinned by two zones is
/// [`ZoneLookupError`]: its zone is unknown and callers fail closed. With no
/// pins configured this is exactly `lookup().await`.
pub async fn resolve_channel_zone<F, Fut>(
    zones: &ZoneConfig,
    channel_id: &str,
    lookup: F,
) -> Result<Option<String>, ZoneLookupError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>, ZoneLookupError>>,
{
    match zones.pinned_zone(channel_id) {
        ChannelPin::Pinned(zone) => Ok(Some(zone.to_string())),
        ChannelPin::Conflict => Err(ZoneLookupError),
        ChannelPin::Unpinned => lookup().await,
    }
}

/// The zone a channel belongs to: its zone-config pin if it has one
/// (ADR-2037), else its row in the `channel_zones` table.
///
/// `Ok(None)`: not pinned, and the query ran and the channel has no row
/// (unscoped).
/// `Err(ZoneLookupError)`: the answer is unknown. Previously every error was
/// folded into `None`, so a D1 failure on a cold cache read a zone channel
/// as public (security review F3). A pinned channel never reaches D1.
pub async fn get_channel_zone(
    channel_id: &str,
    env: &Env,
) -> Result<Option<String>, ZoneLookupError> {
    let zones = ZoneConfig::load(env);
    resolve_channel_zone(&zones, channel_id, || channel_zone_row(channel_id, env)).await
}

/// The `channel_zones` row for `channel_id`, ignoring pins. Only
/// [`get_channel_zone`] calls it, after the pin check.
async fn channel_zone_row(channel_id: &str, env: &Env) -> Result<Option<String>, ZoneLookupError> {
    let db = env.d1("DB").map_err(|_| ZoneLookupError)?;

    #[derive(Deserialize)]
    struct Row {
        zone: String,
    }

    let stmt = db
        .prepare("SELECT zone FROM channel_zones WHERE channel_id = ?1")
        .bind(&[JsValue::from_str(channel_id)])
        .map_err(|_| ZoneLookupError)?;
    stmt.first::<Row>(None)
        .await
        .map(|row| row.map(|r| r.zone))
        .map_err(|_| ZoneLookupError)
}

/// Fetch a pubkey's cohort list and admin flag from the whitelist.
///
/// Returns `(cohorts, is_admin)`. A missing row or DB error yields
/// `(vec![], false)` — i.e. a non-member with no admin privilege.
async fn whitelist_cohorts(pubkey: &str, env: &Env) -> (Vec<String>, bool) {
    let db = match env.d1("DB") {
        Ok(db) => db,
        Err(_) => return (Vec::new(), false),
    };

    #[derive(Deserialize)]
    struct Row {
        cohorts: String,
        is_admin: Option<i32>,
    }

    let stmt = db.prepare("SELECT cohorts, is_admin FROM whitelist WHERE pubkey = ?1");
    match stmt.bind(&[JsValue::from_str(pubkey)]) {
        Ok(s) => match s.first::<Row>(None).await {
            Ok(Some(row)) => {
                let cohorts: Vec<String> = serde_json::from_str(&row.cohorts).unwrap_or_default();
                (cohorts, row.is_admin.unwrap_or(0) == 1)
            }
            _ => (Vec::new(), false),
        },
        Err(_) => (Vec::new(), false),
    }
}

/// Resolve a pubkey's cohort tags and admin flag from the whitelist.
///
/// Public accessor over the internal whitelist lookup, used by the calendar
/// tier projector (Phase C) which needs the viewer's cohorts to decide
/// full / free-busy / omit. A missing row or DB error yields `(vec![], false)`.
pub async fn get_viewer_cohorts(pubkey: &str, env: &Env) -> (Vec<String>, bool) {
    whitelist_cohorts(pubkey, env).await
}

// The READ counterpart (`has_zone_access`) was removed in ADR-2018: read
// paths decide from the viewer context's cached cohorts via
// `relay_do::nip_handlers::zone_read_permitted`, with no per-event D1 read.

/// Check whether a pubkey may WRITE to a given zone.
///
/// Uses the zone's effective write cohorts (`write_cohorts ?? required_cohorts`)
/// so a zone can have read != write (e.g. `public`: unauth read, friends-only
/// write). Admins always pass. Writes are never anonymous: an empty effective
/// write-cohort set denies all non-admins. Unknown zones deny.
pub async fn has_zone_write_access(pubkey: &str, zone: &str, env: &Env) -> bool {
    let zones = ZoneConfig::load(env);
    let (cohorts, is_admin) = whitelist_cohorts(pubkey, env).await;
    if is_admin {
        return true;
    }
    zones.cohorts_can_write(zone, &cohorts)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A lookup that fails is no "no owner", but for a relay on which no device
    /// key was ever registered.
    #[test]
    fn a_failed_owner_lookup_is_not_no_owner() {
        assert_eq!(no_owner_without_a_table(Ok(false)), Ok(None));
        assert_eq!(no_owner_without_a_table(Ok(true)), Err(LookupFailed));
        assert_eq!(
            no_owner_without_a_table(Err(LookupFailed)),
            Err(LookupFailed)
        );
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let tables = || {
            let mut found = db.prepare(DEVICE_TABLE_SQL).unwrap();
            let found = found.query_map([], |_| Ok(())).unwrap();
            found.count()
        };
        assert_eq!(tables(), 0);
        assert!(db.prepare(DEVICE_OWNER_SQL).is_err());
        db.execute_batch(
            "CREATE TABLE device_keys (device_pubkey TEXT, owner_pubkey TEXT, revoked INTEGER)",
        )
        .unwrap();
        assert_eq!(tables(), 1);
        db.prepare(DEVICE_OWNER_SQL).unwrap();
    }

    #[test]
    fn trust_level_from_i32_roundtrip() {
        assert_eq!(TrustLevel::from_i32(0), TrustLevel::Newcomer);
        assert_eq!(TrustLevel::from_i32(1), TrustLevel::Member);
        assert_eq!(TrustLevel::from_i32(2), TrustLevel::Regular);
        assert_eq!(TrustLevel::from_i32(3), TrustLevel::Trusted);
    }

    #[test]
    fn trust_level_from_i32_clamps() {
        assert_eq!(TrustLevel::from_i32(-1), TrustLevel::Newcomer);
        assert_eq!(TrustLevel::from_i32(99), TrustLevel::Trusted);
    }

    #[test]
    fn trust_level_ordering() {
        assert!(TrustLevel::Newcomer < TrustLevel::Member);
        assert!(TrustLevel::Member < TrustLevel::Regular);
        assert!(TrustLevel::Regular < TrustLevel::Trusted);
    }

    #[test]
    fn compute_tl0_when_no_activity() {
        let t = TrustThresholds::default();
        assert_eq!(compute_trust_level(0, 0, 0, 0, &t), TrustLevel::Newcomer);
    }

    #[test]
    fn compute_tl1_at_threshold() {
        let t = TrustThresholds::default();
        assert_eq!(compute_trust_level(3, 10, 1, 0, &t), TrustLevel::Member);
    }

    #[test]
    fn compute_tl1_below_threshold() {
        let t = TrustThresholds::default();
        // Missing 1 day
        assert_eq!(compute_trust_level(2, 10, 1, 0, &t), TrustLevel::Newcomer);
        // Missing reads
        assert_eq!(compute_trust_level(3, 9, 1, 0, &t), TrustLevel::Newcomer);
        // Missing posts
        assert_eq!(compute_trust_level(3, 10, 0, 0, &t), TrustLevel::Newcomer);
    }

    #[test]
    fn compute_tl2_at_threshold() {
        let t = TrustThresholds::default();
        assert_eq!(compute_trust_level(14, 50, 10, 0, &t), TrustLevel::Regular);
    }

    #[test]
    fn compute_tl2_blocked_by_mod_actions() {
        let t = TrustThresholds::default();
        // All thresholds met but has mod actions
        assert_eq!(compute_trust_level(14, 50, 10, 1, &t), TrustLevel::Member);
    }

    #[test]
    fn compute_tl2_below_threshold_falls_to_tl1() {
        let t = TrustThresholds::default();
        // Meets TL1 but not TL2
        assert_eq!(compute_trust_level(13, 50, 10, 0, &t), TrustLevel::Member);
    }

    #[test]
    fn compute_never_returns_tl3() {
        let t = TrustThresholds::default();
        // Even with extreme values, compute never returns TL3
        assert_eq!(
            compute_trust_level(10000, 10000, 10000, 0, &t),
            TrustLevel::Regular
        );
    }

    #[test]
    fn default_thresholds_match_prd() {
        let t = TrustThresholds::default();
        assert_eq!(t.tl1_days_active, 3);
        assert_eq!(t.tl1_posts_read, 10);
        assert_eq!(t.tl1_posts_created, 1);
        assert_eq!(t.tl2_days_active, 14);
        assert_eq!(t.tl2_posts_read, 50);
        assert_eq!(t.tl2_posts_created, 10);
        assert_eq!(t.demotion_hysteresis_pct, 90);
    }

    #[test]
    fn posts_read_gates_tl1_promotion() {
        // O1: with days + a post satisfied, the read counter is the ONLY thing
        // standing between TL0 and TL1. This is the model layer `check_promotion`
        // delegates to, so it proves the wired `increment_posts_read` makes the
        // TL0→TL1 transition reachable via relay reads.
        let t = TrustThresholds::default();
        let days = t.tl1_days_active;
        let posts = t.tl1_posts_created;

        // Simulate REQ-driven reads accumulating toward the threshold.
        let mut posts_read = 0;
        for _ in 0..(t.tl1_posts_read - 1) {
            posts_read += 1;
            assert_eq!(
                compute_trust_level(days, posts_read, posts, 0, &t),
                TrustLevel::Newcomer,
                "below {} reads must stay TL0",
                t.tl1_posts_read
            );
        }

        // The read that crosses the threshold promotes TL0 → TL1.
        posts_read += 1;
        assert_eq!(posts_read, t.tl1_posts_read);
        assert_eq!(
            compute_trust_level(days, posts_read, posts, 0, &t),
            TrustLevel::Member,
            "crossing {} reads must promote to TL1",
            t.tl1_posts_read
        );
    }

    #[test]
    fn posts_read_alone_insufficient_for_tl1() {
        // Reads with no posts created or no days active must NOT promote, so the
        // batched read increment cannot fabricate a TL1 on its own.
        let t = TrustThresholds::default();
        // Reads + days but zero posts created.
        assert_eq!(
            compute_trust_level(t.tl1_days_active, t.tl1_posts_read, 0, 0, &t),
            TrustLevel::Newcomer
        );
        // Reads + post but too few days active.
        assert_eq!(
            compute_trust_level(
                t.tl1_days_active - 1,
                t.tl1_posts_read,
                t.tl1_posts_created,
                0,
                &t
            ),
            TrustLevel::Newcomer
        );
    }

    #[test]
    fn as_i32_roundtrip() {
        for v in 0..=3 {
            let tl = TrustLevel::from_i32(v);
            assert_eq!(tl.as_i32(), v);
        }
    }

    // -- ADR-2037: the zone-config pin decides before D1 -------------------

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    const PINNED: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const LOOSE: &str = "4444444444444444444444444444444444444444444444444444444444444444";

    fn zones_with_pin() -> ZoneConfig {
        ZoneConfig::from_json(&format!(
            r#"[{{"id":"open","required_cohorts":["members"]}},
                {{"id":"staff","required_cohorts":["staff"],"visibility":"hidden","channels":["{PINNED}"]}}]"#
        ))
    }

    /// Resolve with a stubbed D1 answer, reporting whether D1 was asked.
    fn resolve(
        zones: &ZoneConfig,
        id: &str,
        d1: Result<Option<String>, ZoneLookupError>,
    ) -> (Result<Option<String>, ZoneLookupError>, bool) {
        let asked = std::cell::Cell::new(false);
        let out = block_on(resolve_channel_zone(zones, id, || {
            asked.set(true);
            std::future::ready(d1)
        }));
        (out, asked.get())
    }

    #[test]
    fn the_pin_beats_the_channel_zones_row_and_d1_is_not_asked() {
        let zones = zones_with_pin();
        for d1 in [Ok(Some("open".to_string())), Ok(None), Err(ZoneLookupError)] {
            let (out, asked) = resolve(&zones, PINNED, d1);
            assert_eq!(out, Ok(Some("staff".to_string())));
            assert!(!asked, "a pinned channel never reaches D1");
        }
    }

    #[test]
    fn a_pinned_channel_resolves_while_d1_is_failing() {
        let (out, _) = resolve(&zones_with_pin(), PINNED, Err(ZoneLookupError));
        assert_eq!(out, Ok(Some("staff".to_string())));
    }

    #[test]
    fn an_unpinned_channel_gets_exactly_the_d1_answer() {
        let zones = zones_with_pin();
        for d1 in [Ok(Some("open".to_string())), Ok(None), Err(ZoneLookupError)] {
            let (out, asked) = resolve(&zones, LOOSE, d1.clone());
            assert_eq!(out, d1);
            assert!(asked);
        }
    }

    #[test]
    fn with_no_pins_configured_resolution_is_the_d1_answer() {
        // Behaviour neutrality: a config without `channels` (and an empty or
        // malformed config) passes every D1 answer through unchanged.
        for zones in [
            ZoneConfig::from_json(r#"[{"id":"open","required_cohorts":["members"]}]"#),
            ZoneConfig::default(),
            ZoneConfig::from_json("not json"),
        ] {
            for d1 in [Ok(Some("open".to_string())), Ok(None), Err(ZoneLookupError)] {
                let (out, asked) = resolve(&zones, PINNED, d1.clone());
                assert_eq!(out, d1);
                assert!(asked);
            }
        }
    }

    #[test]
    fn a_channel_pinned_by_two_zones_is_an_unanswered_lookup() {
        let zones = ZoneConfig::from_json(&format!(
            r#"[{{"id":"a","required_cohorts":["a"],"channels":["{PINNED}"]}},
                {{"id":"b","required_cohorts":["b"],"channels":["{PINNED}"]}}]"#
        ));
        let (out, asked) = resolve(&zones, PINNED, Ok(None));
        assert_eq!(out, Err(ZoneLookupError));
        assert!(!asked);
    }

    /// The promotion's two statements against the production schema, after
    /// `concurrent` has run between the read and the write. Returns the level
    /// left and the audit rows as `previous -> new`.
    fn promote_after(concurrent: &str) -> (i32, Vec<String>) {
        let pk = "a".repeat(64);
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL, [])
            .unwrap();
        for sql in crate::ENSURE_CREATE_STMTS {
            c.execute(sql, []).unwrap();
        }
        c.execute(
            "INSERT INTO whitelist (pubkey, added_at) VALUES (?1, 1)",
            [&pk],
        )
        .unwrap();
        c.execute_batch(concurrent).unwrap();
        c.execute(
            PROMOTION_UPDATE_SQL,
            rusqlite::params![1, 100, pk, 0, None::<i64>, 0],
        )
        .unwrap();
        c.execute(
            TRUST_AUDIT_SQL,
            rusqlite::params![
                "system",
                "trust_level_change",
                pk,
                "0",
                "1",
                "auto-promotion",
                100
            ],
        )
        .unwrap();
        let level = c
            .query_row("SELECT trust_level FROM whitelist", [], |r| r.get(0))
            .unwrap();
        let audit = c
            .prepare("SELECT previous_value || ' -> ' || new_value FROM admin_log")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        (level, audit)
    }

    #[test]
    fn a_promotion_never_overwrites_a_concurrent_admin_change() {
        // Control: nothing changed in between.
        assert_eq!(promote_after(""), (1, vec!["0 -> 1".to_string()]));
        // An admin granted TL3.
        assert_eq!(
            promote_after("UPDATE whitelist SET trust_level = 3, trust_level_updated_at = 50"),
            (3, vec![])
        );
        // The same by a write that did not date it.
        assert_eq!(
            promote_after("UPDATE whitelist SET trust_level = 3"),
            (3, vec![])
        );
        // An admin confirmed the level it already had.
        assert_eq!(
            promote_after("UPDATE whitelist SET trust_level_updated_at = 50"),
            (0, vec![])
        );
        // A moderation action, which the promotion rules count.
        assert_eq!(
            promote_after("UPDATE whitelist SET mod_actions_against = 1"),
            (0, vec![])
        );
        // The member was removed.
        let c = "CREATE TABLE gone AS SELECT * FROM whitelist; UPDATE whitelist SET pubkey = 'x'";
        assert_eq!(promote_after(c), (0, vec![]));
    }
}
