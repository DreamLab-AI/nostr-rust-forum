//! Rotation debt, the epoch registry and the event-path gates (ADR-2040).
//!
//! A removal from an encrypted zone leaves the departed member holding every
//! key they were granted. This module records that a rotation is *owed*, hands
//! out epoch numbers to the admin browser that discharges it, and gives the
//! event path two cheap verdicts (freeze, superseded epoch).
//!
//! Everything is behind the `ZONE_ROTATION_ENABLED` worker var, exactly
//! `"true"` ([`enabled`]). With it off no code here runs on any request,
//! event or cron tick, except the idempotent `CREATE TABLE IF NOT EXISTS`
//! pass in `ensure_schema`.
//!
//! # Layout
//!
//! - Pure rules: [`lost_zones`], [`claim_is_live`], [`gate_verdict`],
//!   [`zone_fingerprint`].
//! - SQL as constants, grouped into flows that build [`Stmt`] lists. The D1
//!   code and the native tests execute the *same* lists (the tests inside a
//!   transaction, as D1 does for a batch), so what is tested is what runs.
//! - D1 calls: [`record_departure`], [`owe_all_encrypted`], [`settle_demotions`],
//!   [`cron_pass`], [`load_memo`].
//!
//! # Failure isolation
//!
//! Debt writers run **after** the mutation they follow has succeeded, as their
//! own batch. A failure is logged and never fails or undoes the removal.
//! The event-path gates fail open: a memo that cannot be loaded admits the
//! event.
//!
//! # The debt row is never deleted
//!
//! `zone_rotation_debt.seq` only grows. A debt is open while `owed_since` is
//! not NULL; clearing sets it to NULL. A claim holding `debt_seq = 3` can then
//! never be confused with a later debt that restarted at 1.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;
use worker::{console_warn, D1Database, D1PreparedStatement, D1Result, Env};

use nostr_bbs_core::d1_helpers::{js_f64, js_str};
use nostr_bbs_core::zone_rotation_sql::{
    zone_rotation_enabled_var, DEMOTION_QUEUE_CREATE_SQL, ZONE_ROTATION_ENABLED_VAR,
};

use crate::auth;
use crate::zone_config::{RotateOnRemoval, Zone, ZoneConfig};

/// Refusal while a `freeze` zone's grace period has run out (decision 10).
pub(crate) const REASON_ROTATION_PENDING: &str = "blocked: zone key rotation pending";
/// Refusal of a `zk` naming an epoch older than the newest completed one
/// (decision 11).
pub(crate) const REASON_EPOCH_SUPERSEDED: &str = "blocked: zone key epoch superseded";

/// A claim is live while its last heartbeat is younger than this (seconds).
pub(crate) const CLAIM_LIVE_SECS: u64 = 90;

/// Time after an epoch completes before the relay refuses older epochs
/// (seconds): the time members' clients need to receive the new key. Raising
/// it widens the window in which honest, slow clients can still post to the
/// old key; lowering it risks refusing a client that has not yet synced.
pub(crate) const EPOCH_SUPERSEDE_GRACE_SECS: u64 = 600;

/// Largest `floor_epoch` a claim accepts. Epochs are `u32` in `zk` tags; the
/// cap stops one bad request burning the number space.
pub(crate) const MAX_FLOOR_EPOCH: u32 = 1_000_000;

/// Most removed pubkeys one `GET` lists per zone (a bound on the response).
/// Queries fetch one more than this so truncation can be reported
/// (`removed_truncated`).
pub(crate) const MAX_REMOVED_LISTED: usize = 5_000;

/// How long (seconds) a failed memo load is remembered, so a D1 error does not
/// repeat the read on every encrypted-zone write (ADR-2018). The gates still
/// fail open meanwhile.
pub(crate) const MEMO_FAILOPEN_TTL_SECS: u64 = 30;

/// Reason recorded when a whitelist row is deleted.
pub(crate) const REASON_ROW_DELETED: &str = "removed";
/// Reason recorded when a cohort revoke leaves no qualifying cohort.
pub(crate) const REASON_COHORT_REVOKED: &str = "cohort_revoked";
/// Reason recorded when the admin flag is cleared.
pub(crate) const REASON_ADMIN_REVOKED: &str = "admin_revoked";
/// Reason recorded for a whitelist reset.
pub(crate) const REASON_RESET: &str = "reset";
/// Reason recorded when the zone's key-governing configuration changed.
pub(crate) const REASON_CONFIG: &str = "config";

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// Open and closed rotation debt per zone. Held identical to
/// `migrations/0018_zone_rotation.sql` by a test.
pub(crate) const DEBT_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS zone_rotation_debt (\
    zone       TEXT PRIMARY KEY, \
    seq        INTEGER NOT NULL, \
    owed_since INTEGER, \
    reason     TEXT NOT NULL DEFAULT '', \
    updated_at INTEGER NOT NULL\
)";

/// Pubkeys removed from a zone while a rotation is owed (admin-only data).
pub(crate) const REMOVED_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS zone_removed_pubkeys (\
    zone       TEXT NOT NULL, \
    pubkey     TEXT NOT NULL, \
    removed_at INTEGER NOT NULL, \
    reason     TEXT NOT NULL, \
    seq        INTEGER NOT NULL, \
    PRIMARY KEY (zone, pubkey)\
)";

/// Every epoch number ever handed out for a zone; numbers are never reissued.
pub(crate) const REGISTRY_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS zone_epoch_registry (\
    zone          TEXT NOT NULL, \
    epoch         INTEGER NOT NULL, \
    pubkey        TEXT NOT NULL, \
    registered_by TEXT NOT NULL, \
    registered_at INTEGER NOT NULL, \
    state         TEXT NOT NULL DEFAULT 'claimed', \
    completed_at  INTEGER, \
    PRIMARY KEY (zone, epoch)\
)";

/// The one live (or dead, not yet taken over) rotation claim per zone.
pub(crate) const CLAIMS_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS zone_rotation_claims (\
    zone         TEXT PRIMARY KEY, \
    epoch        INTEGER NOT NULL, \
    claimed_by   TEXT NOT NULL, \
    claimed_at   INTEGER NOT NULL, \
    heartbeat_at INTEGER NOT NULL, \
    debt_seq     INTEGER NOT NULL DEFAULT 0\
)";

/// Per-zone fingerprint of the configuration that governs who holds keys.
pub(crate) const FINGERPRINTS_CREATE_SQL: &str =
    "CREATE TABLE IF NOT EXISTS zone_rotation_fingerprints (\
    zone        TEXT PRIMARY KEY, \
    fingerprint TEXT NOT NULL, \
    updated_at  INTEGER NOT NULL\
)";

/// Every table this feature owns, in creation order. The demotion queue's DDL
/// lives in `nostr-bbs-core` because the auth worker writes it too.
pub(crate) fn schema_statements() -> [&'static str; 6] {
    [
        DEBT_CREATE_SQL,
        REMOVED_CREATE_SQL,
        REGISTRY_CREATE_SQL,
        CLAIMS_CREATE_SQL,
        FINGERPRINTS_CREATE_SQL,
        DEMOTION_QUEUE_CREATE_SQL,
    ]
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/// One bound value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bind {
    /// Text.
    Text(String),
    /// Integer (sent to D1 as a JS number).
    Int(i64),
}

impl Bind {
    fn text(s: &str) -> Self {
        Bind::Text(s.to_string())
    }
    fn int(n: u64) -> Self {
        Bind::Int(i64::try_from(n).unwrap_or(i64::MAX))
    }
}

/// A statement and its binds. Binds are exactly as many as the highest `?N`
/// the SQL uses, so the same value runs on D1 and on SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stmt {
    /// SQL text.
    pub sql: &'static str,
    /// Binds in `?1..?n` order.
    pub binds: Vec<Bind>,
}

fn stmt(sql: &'static str, binds: &[Bind]) -> Stmt {
    Stmt {
        sql,
        binds: binds.to_vec(),
    }
}

/// Record that a rotation is owed, without naming a pubkey (reset, config).
/// Binds: `?1` zone, `?2` now, `?3` reason. Bumps `seq`; `owed_since` keeps the
/// start of an already open debt.
pub(crate) const OWE_SQL: &str =
    "INSERT INTO zone_rotation_debt (zone, seq, owed_since, reason, updated_at) \
    VALUES (?1, 1, ?2, ?3, ?2) \
    ON CONFLICT(zone) DO UPDATE SET \
      seq = seq + 1, \
      owed_since = COALESCE(owed_since, excluded.owed_since), \
      reason = excluded.reason, \
      updated_at = excluded.updated_at";

// The guarded statements below evaluate the read rule against the committed
// whitelist row, in SQL: the pubkey (`?4`) still reads a zone whose required
// cohorts are the JSON array in `?5` when its admin flag is set or it holds one
// of them. Evaluated after the mutation, so two admins editing one member at
// once cannot both conclude that "another cohort still qualifies".

/// Open or extend the zone's debt unless the pubkey still reads the zone.
/// Binds: `?1` zone, `?2` now, `?3` reason, `?4` pubkey, `?5` required
/// cohorts JSON.
pub(crate) const GUARDED_OWE_SQL: &str =
    "INSERT INTO zone_rotation_debt (zone, seq, owed_since, reason, updated_at) \
    SELECT ?1, 1, ?2, ?3, ?2 WHERE NOT EXISTS (\
      SELECT 1 FROM whitelist w WHERE w.pubkey = ?4 AND (\
        COALESCE(w.is_admin, 0) = 1 OR (json_valid(w.cohorts) AND EXISTS (\
          SELECT 1 FROM json_each(w.cohorts) c \
           WHERE c.value IN (SELECT value FROM json_each(?5)))))) \
    ON CONFLICT(zone) DO UPDATE SET \
      seq = seq + 1, \
      owed_since = COALESCE(owed_since, excluded.owed_since), \
      reason = excluded.reason, \
      updated_at = excluded.updated_at";

/// Add the pubkey to the zone's removed list at the debt's new `seq`, unless it
/// still reads the zone. Same binds as [`GUARDED_OWE_SQL`]; runs after it.
pub(crate) const GUARDED_REMOVED_SQL: &str =
    "INSERT INTO zone_removed_pubkeys (zone, pubkey, removed_at, reason, seq) \
    SELECT ?1, ?4, ?2, ?3, (SELECT seq FROM zone_rotation_debt WHERE zone = ?1) \
    WHERE NOT EXISTS (\
      SELECT 1 FROM whitelist w WHERE w.pubkey = ?4 AND (\
        COALESCE(w.is_admin, 0) = 1 OR (json_valid(w.cohorts) AND EXISTS (\
          SELECT 1 FROM json_each(w.cohorts) c \
           WHERE c.value IN (SELECT value FROM json_each(?5)))))) \
    ON CONFLICT(zone, pubkey) DO UPDATE SET \
      removed_at = excluded.removed_at, reason = excluded.reason, seq = excluded.seq";

/// [`GUARDED_OWE_SQL`] for a queued demotion: runs only while a queue row for
/// the pubkey at or before `?6` still exists, so of several processors racing on
/// one queue row only the first (whose batch also deletes the row, last) owes.
/// Binds: `?1`..`?5` as [`GUARDED_OWE_SQL`], `?6` the queue `demoted_at` bound.
pub(crate) const QUEUED_GUARDED_OWE_SQL: &str =
    "INSERT INTO zone_rotation_debt (zone, seq, owed_since, reason, updated_at) \
    SELECT ?1, 1, ?2, ?3, ?2 WHERE EXISTS (\
      SELECT 1 FROM zone_rotation_demotions q WHERE q.pubkey = ?4 AND q.demoted_at <= ?6) \
    AND NOT EXISTS (\
      SELECT 1 FROM whitelist w WHERE w.pubkey = ?4 AND (\
        COALESCE(w.is_admin, 0) = 1 OR (json_valid(w.cohorts) AND EXISTS (\
          SELECT 1 FROM json_each(w.cohorts) c \
           WHERE c.value IN (SELECT value FROM json_each(?5)))))) \
    ON CONFLICT(zone) DO UPDATE SET \
      seq = seq + 1, \
      owed_since = COALESCE(owed_since, excluded.owed_since), \
      reason = excluded.reason, \
      updated_at = excluded.updated_at";

/// [`GUARDED_REMOVED_SQL`] for a queued demotion; same queue guard and binds as
/// [`QUEUED_GUARDED_OWE_SQL`]; runs after it.
pub(crate) const QUEUED_GUARDED_REMOVED_SQL: &str =
    "INSERT INTO zone_removed_pubkeys (zone, pubkey, removed_at, reason, seq) \
    SELECT ?1, ?4, ?2, ?3, (SELECT seq FROM zone_rotation_debt WHERE zone = ?1) \
    WHERE EXISTS (\
      SELECT 1 FROM zone_rotation_demotions q WHERE q.pubkey = ?4 AND q.demoted_at <= ?6) \
    AND NOT EXISTS (\
      SELECT 1 FROM whitelist w WHERE w.pubkey = ?4 AND (\
        COALESCE(w.is_admin, 0) = 1 OR (json_valid(w.cohorts) AND EXISTS (\
          SELECT 1 FROM json_each(w.cohorts) c \
           WHERE c.value IN (SELECT value FROM json_each(?5)))))) \
    ON CONFLICT(zone, pubkey) DO UPDATE SET \
      removed_at = excluded.removed_at, reason = excluded.reason, seq = excluded.seq";

/// Abandon the epochs of every claim a pubkey holds. Binds: `?1` pubkey.
pub(crate) const ABANDON_CLAIMS_BY_SQL: &str =
    "UPDATE zone_epoch_registry SET state = 'abandoned' \
    WHERE state = 'claimed' AND EXISTS (\
      SELECT 1 FROM zone_rotation_claims c \
       WHERE c.zone = zone_epoch_registry.zone AND c.epoch = zone_epoch_registry.epoch \
         AND c.claimed_by = ?1)";

/// Delete the claims a pubkey holds. Runs after [`ABANDON_CLAIMS_BY_SQL`].
/// Binds: `?1` pubkey.
pub(crate) const DELETE_CLAIMS_BY_SQL: &str =
    "DELETE FROM zone_rotation_claims WHERE claimed_by = ?1";

/// Abandon every claimed epoch (reset). No binds.
pub(crate) const ABANDON_ALL_CLAIMS_SQL: &str =
    "UPDATE zone_epoch_registry SET state = 'abandoned' WHERE state = 'claimed'";

/// Delete every claim (reset). No binds.
pub(crate) const DELETE_ALL_CLAIMS_SQL: &str = "DELETE FROM zone_rotation_claims";

/// Forget removed rows for a pubkey in the zones named by the JSON array in
/// `?2`, because it was granted access to them again. Binds: `?1` pubkey,
/// `?2` zones JSON.
pub(crate) const DROP_REMOVED_SQL: &str = "DELETE FROM zone_removed_pubkeys \
    WHERE pubkey = ?1 AND zone IN (SELECT value FROM json_each(?2))";

/// The part of a claim every flow shares: the epoch and the pubkey it
/// registered, joined.
pub(crate) const CLAIM_READBACK_SQL: &str = "SELECT c.epoch AS epoch, c.claimed_by AS claimed_by, \
    c.claimed_at AS claimed_at, c.heartbeat_at AS heartbeat_at, c.debt_seq AS debt_seq, \
    r.pubkey AS epoch_pubkey \
    FROM zone_rotation_claims c \
    JOIN zone_epoch_registry r ON r.zone = c.zone AND r.epoch = c.epoch \
    WHERE c.zone = ?1";

// Claim flow. Binds, shared across the five statements (each uses a prefix):
// ?1 zone, ?2 caller, ?3 epoch pubkey, ?4 dead-before, ?5 now, ?6 floor.

// A claim is displaceable only when dead (heartbeat at or before ?4), and a
// caller's own claim for the same epoch pubkey is never displaced (that is a
// resume). A caller's own *live* claim for a different pubkey therefore stays:
// the later statements no-op and the read-back reports a conflict, so one admin
// in two tabs cannot abandon an epoch already partly granted.
const CLAIM_ABANDON_SQL: &str = "UPDATE zone_epoch_registry SET state = 'abandoned' \
    WHERE zone = ?1 AND state = 'claimed' AND epoch IN (\
      SELECT c.epoch FROM zone_rotation_claims c WHERE c.zone = ?1 AND c.heartbeat_at <= ?4 \
        AND NOT (c.claimed_by = ?2 AND EXISTS (\
           SELECT 1 FROM zone_epoch_registry r \
            WHERE r.zone = c.zone AND r.epoch = c.epoch AND r.pubkey = ?3)))";

const CLAIM_DELETE_DISPLACED_SQL: &str = "DELETE FROM zone_rotation_claims \
    WHERE zone = ?1 AND heartbeat_at <= ?4 \
      AND NOT (claimed_by = ?2 AND EXISTS (\
         SELECT 1 FROM zone_epoch_registry r \
          WHERE r.zone = zone_rotation_claims.zone AND r.epoch = zone_rotation_claims.epoch \
            AND r.pubkey = ?3))";

const CLAIM_INSERT_SQL: &str = "INSERT INTO zone_rotation_claims \
      (zone, epoch, claimed_by, claimed_at, heartbeat_at, debt_seq) \
    SELECT ?1, \
      MAX(COALESCE((SELECT MAX(epoch) FROM zone_epoch_registry WHERE zone = ?1), 0), ?6) + 1, \
      ?2, ?5, ?5, COALESCE((SELECT seq FROM zone_rotation_debt WHERE zone = ?1), 0) \
    WHERE true \
    ON CONFLICT(zone) DO NOTHING";

const CLAIM_REGISTER_SQL: &str = "INSERT INTO zone_epoch_registry \
      (zone, epoch, pubkey, registered_by, registered_at, state) \
    SELECT c.zone, c.epoch, ?3, ?2, ?5, 'claimed' FROM zone_rotation_claims c \
     WHERE c.zone = ?1 AND c.claimed_by = ?2 \
       AND NOT EXISTS (SELECT 1 FROM zone_epoch_registry r \
                        WHERE r.zone = c.zone AND r.epoch = c.epoch) \
    ON CONFLICT(zone, epoch) DO NOTHING";

const CLAIM_RESUME_SQL: &str = "UPDATE zone_rotation_claims SET heartbeat_at = ?5 \
    WHERE zone = ?1 AND claimed_by = ?2 AND EXISTS (\
      SELECT 1 FROM zone_epoch_registry r \
       WHERE r.zone = zone_rotation_claims.zone AND r.epoch = zone_rotation_claims.epoch \
         AND r.pubkey = ?3)";

/// The claim batch. One D1 batch is one transaction (the same property
/// `trust_sweep::commit_demotion_d1` relies on). The epoch number is computed
/// inside the INSERT, from the registry as the batch sees it, and the table's
/// `PRIMARY KEY (zone)` means two racing claimers cannot both insert: the
/// loser's `ON CONFLICT DO NOTHING` leaves the winner's row, and the read-back
/// ([`CLAIM_READBACK_SQL`]) tells each caller which of them holds it.
///
/// 1. abandon the epoch of a claim this call displaces: any *dead* claim
///    (heartbeat 90 s old or more) except the caller's own for the same epoch
///    pubkey, which is a resume. A caller's own *live* claim for a different
///    epoch pubkey is not displaced; the read-back reports it as a conflict;
/// 2. delete that claim;
/// 3. insert the new claim at `max(registry max, floor) + 1`;
/// 4. register that epoch (pubkey, claimer) in the registry;
/// 5. resume: refresh the heartbeat of the caller's own claim for the same
///    epoch pubkey.
pub(crate) fn claim_stmts(
    zone: &str,
    caller: &str,
    epoch_pubkey: &str,
    now: u64,
    floor_epoch: u32,
) -> Vec<Stmt> {
    let dead_before = now.saturating_sub(CLAIM_LIVE_SECS);
    let all = [
        Bind::text(zone),
        Bind::text(caller),
        Bind::text(epoch_pubkey),
        Bind::int(dead_before),
        Bind::int(now),
        Bind::int(u64::from(floor_epoch)),
    ];
    vec![
        stmt(CLAIM_ABANDON_SQL, &all[..4]),
        stmt(CLAIM_DELETE_DISPLACED_SQL, &all[..4]),
        stmt(CLAIM_INSERT_SQL, &all[..]),
        stmt(CLAIM_REGISTER_SQL, &all[..5]),
        stmt(CLAIM_RESUME_SQL, &all[..5]),
    ]
}

// Complete flow. Binds: ?1 zone, ?2 epoch, ?3 caller, ?4 now.

const COMPLETE_EPOCH_SQL: &str =
    "UPDATE zone_epoch_registry SET state = 'complete', completed_at = ?4 \
    WHERE zone = ?1 AND epoch = ?2 AND state = 'claimed' AND EXISTS (\
      SELECT 1 FROM zone_rotation_claims c \
       WHERE c.zone = ?1 AND c.epoch = ?2 AND c.claimed_by = ?3)";

const COMPLETE_REMOVED_SQL: &str = "DELETE FROM zone_removed_pubkeys WHERE zone = ?1 AND seq <= (\
      SELECT debt_seq FROM zone_rotation_claims \
       WHERE zone = ?1 AND epoch = ?2 AND claimed_by = ?3)";

const COMPLETE_DEBT_SQL: &str = "UPDATE zone_rotation_debt SET owed_since = NULL, updated_at = ?4 \
    WHERE zone = ?1 AND owed_since IS NOT NULL AND seq = (\
      SELECT debt_seq FROM zone_rotation_claims \
       WHERE zone = ?1 AND epoch = ?2 AND claimed_by = ?3)";

const COMPLETE_CLAIM_SQL: &str =
    "DELETE FROM zone_rotation_claims WHERE zone = ?1 AND epoch = ?2 AND claimed_by = ?3";

/// The completion batch: mark the epoch complete, delete the removed rows the
/// rotation covered (`seq <= claim.debt_seq`), clear the debt only if no later
/// removal arrived (`seq = claim.debt_seq`), and delete the claim last because
/// the other statements read it. A removal that lands mid-rotation has a larger
/// `seq`, so its row stays and the debt stays open.
pub(crate) fn complete_stmts(zone: &str, epoch: u32, caller: &str, now: u64) -> Vec<Stmt> {
    let all = [
        Bind::text(zone),
        Bind::int(u64::from(epoch)),
        Bind::text(caller),
        Bind::int(now),
    ];
    vec![
        stmt(COMPLETE_EPOCH_SQL, &all),
        stmt(COMPLETE_REMOVED_SQL, &all[..3]),
        stmt(COMPLETE_DEBT_SQL, &all),
        stmt(COMPLETE_CLAIM_SQL, &all[..3]),
    ]
}

// Dismiss flow. Binds: ?1 zone, ?2 seq, ?3 now.

const DISMISS_DEBT_SQL: &str = "UPDATE zone_rotation_debt SET owed_since = NULL, updated_at = ?3 \
    WHERE zone = ?1 AND seq = ?2 AND owed_since IS NOT NULL";

const DISMISS_REMOVED_SQL: &str = "DELETE FROM zone_removed_pubkeys WHERE zone = ?1 AND seq <= ?2 \
    AND EXISTS (SELECT 1 FROM zone_rotation_debt WHERE zone = ?1 AND seq = ?2 AND owed_since IS NULL)";

/// Dismiss a debt: clear it and its removed rows only if `seq` is still the
/// debt's current sequence.
pub(crate) fn dismiss_stmts(zone: &str, seq: u64, now: u64) -> Vec<Stmt> {
    let all = [Bind::text(zone), Bind::int(seq), Bind::int(now)];
    vec![
        stmt(DISMISS_DEBT_SQL, &all),
        stmt(DISMISS_REMOVED_SQL, &all[..2]),
    ]
}

/// Refresh a claim's heartbeat. Binds: `?1` zone, `?2` epoch, `?3` caller,
/// `?4` now. One row changed means the caller holds the claim.
pub(crate) const HEARTBEAT_SQL: &str = "UPDATE zone_rotation_claims SET heartbeat_at = ?4 \
    WHERE zone = ?1 AND epoch = ?2 AND claimed_by = ?3";

/// Store or replace a zone's fingerprint. Binds: `?1` zone, `?2` fingerprint,
/// `?3` now.
pub(crate) const UPSERT_FINGERPRINT_SQL: &str = "INSERT INTO zone_rotation_fingerprints (zone, fingerprint, updated_at) \
    VALUES (?1, ?2, ?3) \
    ON CONFLICT(zone) DO UPDATE SET fingerprint = excluded.fingerprint, updated_at = excluded.updated_at";

/// Every stored fingerprint. No binds.
pub(crate) const SELECT_FINGERPRINTS_SQL: &str =
    "SELECT zone, fingerprint FROM zone_rotation_fingerprints";

/// Queued admin demotions, newest per pubkey. No binds.
pub(crate) const SELECT_DEMOTIONS_SQL: &str = "SELECT pubkey, MAX(demoted_at) AS demoted_at \
    FROM zone_rotation_demotions GROUP BY pubkey ORDER BY MAX(demoted_at), pubkey LIMIT 50";

/// Drop queued demotions up to a time. Binds: `?1` pubkey, `?2` demoted_at.
pub(crate) const DELETE_DEMOTIONS_SQL: &str =
    "DELETE FROM zone_rotation_demotions WHERE pubkey = ?1 AND demoted_at <= ?2";

/// A pubkey's whitelist row. Binds: `?1` pubkey.
pub(crate) const SELECT_WHITELIST_ROW_SQL: &str =
    "SELECT cohorts, is_admin FROM whitelist WHERE pubkey = ?1";

/// Open debts. No binds.
pub(crate) const SELECT_OPEN_DEBTS_SQL: &str = "SELECT zone, seq, owed_since, reason \
    FROM zone_rotation_debt WHERE owed_since IS NOT NULL ORDER BY zone";

/// Removed rows, oldest first, at most `?1` per zone (bounded in SQL, not after
/// fetching everything). Callers bind `MAX_REMOVED_LISTED + 1` so that
/// truncation is detectable ([`cap_listed`]). Binds: `?1` per-zone row limit.
pub(crate) const SELECT_REMOVED_SQL: &str = "SELECT zone, pubkey, removed_at, reason FROM (\
      SELECT zone, pubkey, removed_at, reason, \
        ROW_NUMBER() OVER (PARTITION BY zone ORDER BY removed_at, pubkey) AS rn \
      FROM zone_removed_pubkeys) \
    WHERE rn <= ?1 ORDER BY zone, removed_at, pubkey";

/// One zone's removed pubkeys, oldest first, at most `?2`. Binds: `?1` zone,
/// `?2` row limit (`MAX_REMOVED_LISTED + 1`).
pub(crate) const SELECT_ZONE_REMOVED_SQL: &str = "SELECT pubkey FROM zone_removed_pubkeys \
    WHERE zone = ?1 ORDER BY removed_at, pubkey LIMIT ?2";

/// Every claim row. No binds.
pub(crate) const SELECT_CLAIMS_SQL: &str =
    "SELECT zone, epoch, claimed_by, claimed_at, heartbeat_at \
    FROM zone_rotation_claims ORDER BY zone";

/// Newest completed epoch per zone. No binds.
pub(crate) const SELECT_LATEST_COMPLETE_SQL: &str = "SELECT zone, MAX(epoch) AS epoch \
    FROM zone_epoch_registry WHERE state = 'complete' GROUP BY zone";

/// One zone's current debt row. Binds: `?1` zone.
pub(crate) const SELECT_DEBT_SQL: &str =
    "SELECT seq, owed_since FROM zone_rotation_debt WHERE zone = ?1";

/// The per-zone event-path memo, in one round trip. Binds: `?1` zone.
pub(crate) const SELECT_MEMO_SQL: &str = "SELECT \
    (SELECT MAX(epoch) FROM zone_epoch_registry WHERE zone = ?1 AND state = 'complete') AS epoch, \
    (SELECT completed_at FROM zone_epoch_registry \
      WHERE zone = ?1 AND state = 'complete' ORDER BY epoch DESC LIMIT 1) AS completed_at, \
    (SELECT owed_since FROM zone_rotation_debt WHERE zone = ?1) AS owed_since";

/// A registry row for one (zone, epoch). Binds: `?1` zone, `?2` epoch.
pub(crate) const SELECT_REGISTRY_SQL: &str = "SELECT pubkey, registered_by, state \
    FROM zone_epoch_registry WHERE zone = ?1 AND epoch = ?2";

// ---------------------------------------------------------------------------
// Epochs that predate the registry
// ---------------------------------------------------------------------------
//
// Keys minted before ADR-2040 have no registry row, so with ZONE_GROUPS_ENABLED
// on, `zone_groups` would take the first key a member names for such an epoch
// and refuse every epoch above 1. An admin records them once, naming each key.

/// State of a row an admin recorded for an epoch that predates the registry.
///
/// Its own state, so the rows bind a key to an epoch and lift the zone's
/// highest number, and do nothing else: the superseded-epoch gate, the claim
/// flow and the listing read only `claimed` and `complete`.
pub(crate) const STATE_RECORDED: &str = "recorded";

/// Most epochs one request may record.
pub(crate) const MAX_RECORDED_PER_REQUEST: usize = 200;

/// Every registry row of every zone (one per rotation, so few).
pub(crate) const SELECT_REGISTRY_ALL_SQL: &str =
    "SELECT zone, epoch, pubkey, state FROM zone_epoch_registry ORDER BY zone, epoch";

/// Record one existing epoch. Binds: `?1` zone, `?2` epoch, `?3` pubkey, `?4`
/// admin, `?5` now. Holds the rules of [`plan_record`] again, against the
/// registry as the batch sees it, so a rotation claimed after the plan was made
/// is never contradicted: the row is then not written.
const RECORD_EPOCH_SQL: &str = "INSERT INTO zone_epoch_registry \
      (zone, epoch, pubkey, registered_by, registered_at, state) \
    SELECT ?1, ?2, ?3, ?4, ?5, 'recorded' \
    WHERE NOT EXISTS (SELECT 1 FROM zone_epoch_registry r \
        WHERE r.zone = ?1 AND r.epoch < ?2 AND r.state <> 'recorded') \
      AND NOT EXISTS (SELECT 1 FROM zone_epoch_registry r \
        WHERE lower(r.pubkey) = ?3 AND NOT (r.zone = ?1 AND r.epoch = ?2)) \
    ON CONFLICT(zone, epoch) DO NOTHING";

/// One existing epoch and the public key of its zone key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ExistingEpoch {
    /// Epoch number, from 1.
    pub epoch: u32,
    /// Public key of the epoch's zone key.
    pub pubkey: String,
}

/// A row of [`SELECT_REGISTRY_ALL_SQL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegisteredEpoch {
    /// Zone id.
    pub zone: String,
    /// Epoch number.
    pub epoch: u32,
    /// Public key of the epoch's zone key.
    pub pubkey: String,
    /// Registry state.
    pub state: String,
}

/// What recording a list of epochs would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RecordPlan {
    /// Entries with no registry row yet, in lower case, to be written.
    pub new: Vec<ExistingEpoch>,
    /// Epochs already registered with the same key.
    pub already: Vec<u32>,
    /// Epochs up to the zone's highest that would still have no row. A member
    /// can be the first to name a key for them; list them if they were used.
    pub unregistered: Vec<u32>,
}

impl RecordPlan {
    /// What to write now: nothing unless the admin asked to `apply`.
    pub fn to_write(&self, apply: bool) -> &[ExistingEpoch] {
        if apply {
            &self.new
        } else {
            &[]
        }
    }
}

/// Plan recording `entries` for `zone` against the whole `registry`. `Err`
/// lists every reason to refuse; one refusal refuses the request, so a list is
/// recorded whole or not at all.
pub(crate) fn plan_record(
    zone: &str,
    entries: &[ExistingEpoch],
    registry: &[RegisteredEpoch],
) -> Result<RecordPlan, Vec<String>> {
    let mut problems = Vec::new();
    let mut plan = RecordPlan::default();
    if entries.is_empty() || entries.len() > MAX_RECORDED_PER_REQUEST {
        return Err(vec![format!(
            "epochs must list 1 to {MAX_RECORDED_PER_REQUEST} entries"
        )]);
    }
    // Numbers the registry handed out itself. Every one is above the epochs
    // that existed before it, or it would have been issued twice.
    let handed_out = registry
        .iter()
        .filter(|r| r.zone == zone && r.state != STATE_RECORDED)
        .map(|r| r.epoch)
        .min();
    let mut seen: Vec<(u32, String)> = Vec::new();
    for e in entries {
        let n = e.epoch;
        let Some(key) = nostr_bbs_core::nip98::normalise_pubkey(&e.pubkey) else {
            problems.push(format!("epoch {n}: pubkey must be 64 hex characters"));
            continue;
        };
        if n == 0 || n > MAX_FLOOR_EPOCH {
            problems.push(format!("epoch {n}: out of range"));
            continue;
        }
        if seen.iter().any(|(m, k)| *m == n || *k == key) {
            problems.push(format!("epoch {n}: epoch or pubkey listed twice"));
            continue;
        }
        seen.push((n, key.clone()));
        if let Some(r) = registry.iter().find(|r| r.zone == zone && r.epoch == n) {
            if r.pubkey.eq_ignore_ascii_case(&key) {
                plan.already.push(n);
            } else {
                problems.push(format!("epoch {n}: already registered with another key"));
            }
            continue;
        }
        if let Some(r) = registry
            .iter()
            .find(|r| r.pubkey.eq_ignore_ascii_case(&key))
        {
            problems.push(format!(
                "epoch {n}: this key is registered for {} epoch {}",
                r.zone, r.epoch
            ));
        } else if handed_out.is_some_and(|first| n > first) {
            problems.push(format!(
                "epoch {n}: above an epoch the registry handed out itself"
            ));
        } else {
            plan.new.push(ExistingEpoch {
                epoch: n,
                pubkey: key,
            });
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let known: std::collections::BTreeSet<u32> = registry
        .iter()
        .filter(|r| r.zone == zone)
        .map(|r| r.epoch)
        .chain(plan.new.iter().map(|e| e.epoch))
        .collect();
    plan.unregistered = (1..known.last().copied().unwrap_or(0))
        .filter(|n| !known.contains(n))
        .take(MAX_RECORDED_PER_REQUEST)
        .collect();
    Ok(plan)
}

/// The batch that records `new` (from [`plan_record`]).
pub(crate) fn record_stmts(zone: &str, admin: &str, new: &[ExistingEpoch], now: u64) -> Vec<Stmt> {
    new.iter()
        .map(|e| {
            stmt(
                RECORD_EPOCH_SQL,
                &[
                    Bind::text(zone),
                    Bind::int(u64::from(e.epoch)),
                    Bind::text(&e.pubkey),
                    Bind::text(admin),
                    Bind::int(now),
                ],
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Pure rules
// ---------------------------------------------------------------------------

/// Whether the feature is on (`ZONE_ROTATION_ENABLED` exactly `"true"`).
pub(crate) fn enabled(env: &Env) -> bool {
    zone_rotation_enabled_var(
        env.var(ZONE_ROTATION_ENABLED_VAR)
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
    )
}

/// What a pubkey can read through the whitelist: cohorts and the admin flag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReadScope {
    /// Cohorts held.
    pub cohorts: Vec<String>,
    /// The `whitelist.is_admin` flag.
    pub is_admin: bool,
}

/// Encrypted zones the pubkey could read under `before` and cannot under
/// `after`. Uses [`ZoneConfig::can_read`], the rule the read path serves by,
/// and only zones the relay treats as encrypted (`ZoneConfig::is_encrypted`,
/// which includes the `ENCRYPTION_ENABLED` master gate).
pub(crate) fn lost_zones(zones: &ZoneConfig, before: &ReadScope, after: &ReadScope) -> Vec<String> {
    zones
        .zone_ids()
        .filter(|z| {
            zones.is_encrypted(z)
                && zones.can_read(z, &before.cohorts, before.is_admin)
                && !zones.can_read(z, &after.cohorts, after.is_admin)
        })
        .map(str::to_string)
        .collect()
}

/// Encrypted zones a pubkey with `scope` can read.
pub(crate) fn readable_encrypted_zones(zones: &ZoneConfig, scope: &ReadScope) -> Vec<String> {
    zones
        .zone_ids()
        .filter(|z| zones.is_encrypted(z) && zones.can_read(z, &scope.cohorts, scope.is_admin))
        .map(str::to_string)
        .collect()
}

/// Ids of every zone the relay treats as encrypted.
pub(crate) fn encrypted_zone_ids(zones: &ZoneConfig) -> Vec<String> {
    zones
        .zone_ids()
        .filter(|z| zones.is_encrypted(z))
        .map(str::to_string)
        .collect()
}

/// Whether a claim last heard from at `heartbeat_at` is still live at `now`.
pub(crate) fn claim_is_live(heartbeat_at: u64, now: u64) -> bool {
    now.saturating_sub(heartbeat_at) < CLAIM_LIVE_SECS
}

/// The statements that record a departure, in order. For each encrypted zone
/// the pubkey read before and cannot after: the guarded debt and removed-list
/// writes (the guard re-checks the committed whitelist row). If the admin flag
/// went from set to cleared, also abandon and delete the claims the pubkey
/// holds (decision 9).
pub(crate) fn departure_stmts(
    zones: &ZoneConfig,
    pubkey: &str,
    before: &ReadScope,
    after: &ReadScope,
    reason: &str,
    now: u64,
) -> Vec<Stmt> {
    departure_stmts_inner(zones, pubkey, before, after, reason, now, None)
}

/// [`departure_stmts`] for a queued admin demotion: the debt and removed-list
/// writes use the queue-guarded statements, which no-op once the queue row (any
/// row for the pubkey with `demoted_at <= queued_upto`) has been consumed.
pub(crate) fn queued_departure_stmts(
    zones: &ZoneConfig,
    pubkey: &str,
    before: &ReadScope,
    after: &ReadScope,
    now: u64,
    queued_upto: u64,
) -> Vec<Stmt> {
    departure_stmts_inner(
        zones,
        pubkey,
        before,
        after,
        REASON_ADMIN_REVOKED,
        now,
        Some(queued_upto),
    )
}

fn departure_stmts_inner(
    zones: &ZoneConfig,
    pubkey: &str,
    before: &ReadScope,
    after: &ReadScope,
    reason: &str,
    now: u64,
    queued_upto: Option<u64>,
) -> Vec<Stmt> {
    let mut out = Vec::new();
    for zone in lost_zones(zones, before, after) {
        let required = zones
            .get(&zone)
            .map(|z| z.required_cohorts.clone())
            .unwrap_or_default();
        let required_json = serde_json::to_string(&required).unwrap_or_else(|_| "[]".into());
        let mut binds = vec![
            Bind::text(&zone),
            Bind::int(now),
            Bind::text(reason),
            Bind::text(pubkey),
            Bind::Text(required_json),
        ];
        let (owe, rem) = match queued_upto {
            Some(upto) => {
                binds.push(Bind::int(upto));
                (QUEUED_GUARDED_OWE_SQL, QUEUED_GUARDED_REMOVED_SQL)
            }
            None => (GUARDED_OWE_SQL, GUARDED_REMOVED_SQL),
        };
        out.push(stmt(owe, &binds));
        out.push(stmt(rem, &binds));
    }
    if before.is_admin && !after.is_admin {
        out.push(stmt(ABANDON_CLAIMS_BY_SQL, &[Bind::text(pubkey)]));
        out.push(stmt(DELETE_CLAIMS_BY_SQL, &[Bind::text(pubkey)]));
    }
    out
}

/// The statement that forgets a re-granted pubkey's removed rows, if the grant
/// reaches any encrypted zone. `granted` is what the grant itself confers (the
/// cohorts added, or the admin flag); the pubkey's other cohorts only widen it.
pub(crate) fn grant_drop_stmt(
    zones: &ZoneConfig,
    pubkey: &str,
    granted: &ReadScope,
) -> Option<Stmt> {
    let readable = readable_encrypted_zones(zones, granted);
    if readable.is_empty() {
        return None;
    }
    let json = serde_json::to_string(&readable).ok()?;
    Some(stmt(
        DROP_REMOVED_SQL,
        &[Bind::text(pubkey), Bind::Text(json)],
    ))
}

/// The statements for a whitelist reset: every encrypted zone owes (no removed
/// list), and every claim is cleared.
pub(crate) fn reset_stmts(zones: &ZoneConfig, now: u64) -> Vec<Stmt> {
    let ids = encrypted_zone_ids(zones);
    if ids.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Stmt> = ids
        .iter()
        .map(|z| {
            stmt(
                OWE_SQL,
                &[Bind::text(z), Bind::int(now), Bind::text(REASON_RESET)],
            )
        })
        .collect();
    out.push(stmt(ABANDON_ALL_CLAIMS_SQL, &[]));
    out.push(stmt(DELETE_ALL_CLAIMS_SQL, &[]));
    out
}

/// What the event path needs to know about one zone, from one memoised read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RotationMemo {
    /// Newest registered epoch in state `complete`.
    pub latest_complete_epoch: Option<u32>,
    /// When that epoch completed.
    pub completed_at: Option<u64>,
    /// When the open debt started, or `None` when no debt is open.
    pub owed_since: Option<u64>,
}

/// Decision 10: a `freeze` zone with an open debt refuses writes once the grace
/// period has run out.
pub(crate) fn freeze_verdict(
    mode: RotateOnRemoval,
    grace_secs: u64,
    memo: &RotationMemo,
    now: u64,
) -> Result<(), &'static str> {
    match (mode, memo.owed_since) {
        (RotateOnRemoval::Freeze, Some(since)) if now >= since.saturating_add(grace_secs) => {
            Err(REASON_ROTATION_PENDING)
        }
        _ => Ok(()),
    }
}

/// Epoch numbers the `zk` tags of `tags` claim for `zone`; malformed ones
/// claim nothing.
pub(crate) fn zk_epochs(zone: &str, tags: &[Vec<String>]) -> Vec<u32> {
    tags.iter()
        .filter(|t| t.len() >= 3 && t[0] == "zk" && t[1] == zone)
        .filter_map(|t| t[2].parse::<u32>().ok())
        .collect()
}

/// Decision 11: once the newest registered epoch has been complete for
/// [`EPOCH_SUPERSEDE_GRACE_SECS`], a `zk` naming an earlier epoch is refused.
/// A zone with no completed registered epoch is unaffected.
pub(crate) fn stale_epoch_verdict(
    zone: &str,
    tags: &[Vec<String>],
    memo: &RotationMemo,
    now: u64,
) -> Result<(), &'static str> {
    let (Some(newest), Some(done)) = (memo.latest_complete_epoch, memo.completed_at) else {
        return Ok(());
    };
    if now < done.saturating_add(EPOCH_SUPERSEDE_GRACE_SECS) {
        return Ok(());
    }
    if zk_epochs(zone, tags).iter().any(|e| *e < newest) {
        Err(REASON_EPOCH_SUPERSEDED)
    } else {
        Ok(())
    }
}

/// Which gates apply to a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GateScope {
    /// Freeze and superseded epoch (kind 42; kanban carrying a `zk`).
    Full,
    /// Superseded epoch only (comments carrying a `zk`).
    StaleOnly,
}

/// The single entry the event path calls. With the feature off, or with no
/// memo (it could not be loaded: fail open), every write is allowed.
pub(crate) fn gate_verdict(
    feature_on: bool,
    scope: GateScope,
    zone_cfg: &Zone,
    memo: Option<&RotationMemo>,
    tags: &[Vec<String>],
    now: u64,
) -> Result<(), &'static str> {
    if !feature_on {
        return Ok(());
    }
    let Some(memo) = memo else {
        return Ok(());
    };
    if scope == GateScope::Full {
        freeze_verdict(
            zone_cfg.rotate_on_removal,
            zone_cfg.rotate_freeze_grace_secs,
            memo,
            now,
        )?;
    }
    stale_epoch_verdict(&zone_cfg.id, tags, memo, now)
}

/// Fingerprint over what governs who reads and holds keys in a zone:
/// `required_cohorts` (order and duplicates ignored), `encrypted`, `agent_keys`.
pub(crate) fn zone_fingerprint(zone: &Zone) -> String {
    let mut cohorts = zone.required_cohorts.clone();
    cohorts.sort();
    cohorts.dedup();
    let canonical = serde_json::json!({
        "v": 1,
        "encrypted": zone.encrypted,
        "agent_keys": zone.agent_keys,
        "required_cohorts": cohorts,
    })
    .to_string();
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// What the cron pass does with one zone's fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FingerprintAction {
    /// Never seen: store it, owe nothing.
    FirstSight,
    /// Same as stored: nothing to do.
    Unchanged,
    /// Differs from stored: owe a rotation and store the new one.
    Changed,
}

/// Compare a stored fingerprint with the current one.
pub(crate) fn fingerprint_action(stored: Option<&str>, current: &str) -> FingerprintAction {
    match stored {
        None => FingerprintAction::FirstSight,
        Some(s) if s == current => FingerprintAction::Unchanged,
        Some(_) => FingerprintAction::Changed,
    }
}

/// The statements for one zone's fingerprint outcome.
pub(crate) fn fingerprint_stmts(
    zone: &str,
    current: &str,
    action: FingerprintAction,
    now: u64,
) -> Vec<Stmt> {
    let upsert = stmt(
        UPSERT_FINGERPRINT_SQL,
        &[Bind::text(zone), Bind::text(current), Bind::int(now)],
    );
    match action {
        FingerprintAction::Unchanged => Vec::new(),
        FingerprintAction::FirstSight => vec![upsert],
        FingerprintAction::Changed => vec![
            stmt(
                OWE_SQL,
                &[Bind::text(zone), Bind::int(now), Bind::text(REASON_CONFIG)],
            ),
            upsert,
        ],
    }
}

/// A claim as read back after the claim batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimRow {
    /// Epoch number.
    pub epoch: u32,
    /// Admin who holds the claim.
    pub claimed_by: String,
    /// Unix seconds the claim was made.
    pub claimed_at: u64,
    /// Unix seconds of the last heartbeat.
    pub heartbeat_at: u64,
    /// Debt sequence observed when the claim was made.
    pub debt_seq: u64,
    /// The epoch public key registered for this epoch.
    pub epoch_pubkey: String,
}

/// Outcome of a claim attempt, judged from the read-back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClaimVerdict {
    /// The caller holds the claim for the epoch pubkey it asked for.
    Granted(ClaimRow),
    /// Someone else holds it, or the caller holds it for another key.
    Conflict(ClaimRow),
    /// No claim exists (the batch did not take effect).
    Missing,
}

/// Judge a claim read-back for `caller` asking for `epoch_pubkey`.
pub(crate) fn claim_verdict(
    row: Option<ClaimRow>,
    caller: &str,
    epoch_pubkey: &str,
) -> ClaimVerdict {
    match row {
        None => ClaimVerdict::Missing,
        Some(r) if r.claimed_by == caller && r.epoch_pubkey.eq_ignore_ascii_case(epoch_pubkey) => {
            ClaimVerdict::Granted(r)
        }
        Some(r) => ClaimVerdict::Conflict(r),
    }
}

/// Whether `s` is 64 hex digits.
pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Cut `items` to at most `limit`; the flag is true when anything was cut.
/// Callers fetch `limit + 1` rows so that an exact `limit` is not a false alarm.
pub(crate) fn cap_listed<T>(mut items: Vec<T>, limit: usize) -> (Vec<T>, bool) {
    let truncated = items.len() > limit;
    items.truncate(limit);
    (items, truncated)
}

/// Whether a completion batch applied: its first statement
/// ([`COMPLETE_EPOCH_SQL`]) changed exactly the one registry row. Zero means the
/// claim was displaced or the epoch already left `claimed` since it was read.
pub(crate) fn complete_applied(changes: &[usize]) -> bool {
    changes.first() == Some(&1)
}

/// What `complete` answers, given whether this batch applied and whether the
/// epoch was already completed by this admin (the idempotent retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompleteOutcome {
    /// This call completed the epoch.
    Applied,
    /// An earlier call by the same admin completed it: answer 200, no audit.
    AlreadyCompleted,
    /// The claim is not held: answer 409.
    NotHeld,
}

/// Decide the `complete` answer. `applied` is `None` when no batch was run
/// because the claim was already not held at read time.
pub(crate) fn complete_outcome(applied: Option<bool>, already_completed: bool) -> CompleteOutcome {
    match (applied, already_completed) {
        (Some(true), _) => CompleteOutcome::Applied,
        (_, true) => CompleteOutcome::AlreadyCompleted,
        _ => CompleteOutcome::NotHeld,
    }
}

/// Whether a D1 error says a rotation table does not exist.
pub(crate) fn is_missing_table(err: &str) -> bool {
    err.to_ascii_lowercase().contains("no such table")
}

/// Whether a failed rotation statement should trigger one table-creation pass:
/// the error names a missing table and this isolate has not tried yet.
pub(crate) fn should_heal(err: &str, already_tried: bool) -> bool {
    !already_tried && is_missing_table(err)
}

// ---------------------------------------------------------------------------
// D1 execution
// ---------------------------------------------------------------------------

thread_local! {
    /// Set once this isolate has re-run table creation after a missing-table
    /// error. A Worker isolate is single-threaded, so a `Cell` suffices.
    static TABLES_HEAL_TRIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn prepare(db: &D1Database, s: &Stmt) -> worker::Result<D1PreparedStatement> {
    let binds: Vec<JsValue> = s
        .binds
        .iter()
        .map(|b| match b {
            Bind::Text(t) => js_str(t),
            Bind::Int(n) => js_f64(*n as f64),
        })
        .collect();
    db.prepare(s.sql).bind(&binds)
}

/// Run `stmts` as one D1 batch (one transaction). Empty is a no-op.
pub(crate) async fn run_batch(db: &D1Database, stmts: &[Stmt]) -> worker::Result<Vec<D1Result>> {
    if stmts.is_empty() {
        return Ok(Vec::new());
    }
    let prepared = stmts
        .iter()
        .map(|s| prepare(db, s))
        .collect::<worker::Result<Vec<_>>>()?;
    db.batch(prepared).await
}

/// Rows changed by one statement of a batch.
pub(crate) fn changes_of(r: &D1Result) -> usize {
    r.meta().ok().flatten().and_then(|m| m.changes).unwrap_or(0)
}

/// Create the feature's tables. Idempotent; run by `ensure_schema` whatever
/// the flag says. A failure is logged and returned, never fatal.
pub(crate) async fn ensure_tables(db: &D1Database) -> Vec<String> {
    let mut failures = Vec::new();
    for sql in schema_statements() {
        if let Err(e) = db.prepare(sql).run().await {
            failures.push(format!("{e}"));
        }
    }
    failures
}

/// Lazily repair a missing rotation table: when `err` names a missing table, the
/// flag is on and this isolate has not tried before, re-run [`ensure_tables`]
/// and return `true` so the caller retries its statement once. Adds no D1 call
/// unless a rotation statement has already failed, and none when the flag is
/// off. (`ensure_schema` does not clear its latch when table creation fails, and
/// a deploy whose fingerprint is recorded never re-runs it, so without this a
/// failed create would last until the next deploy.)
pub(crate) async fn heal_tables(env: &Env, db: &D1Database, err: &str) -> bool {
    if !enabled(env) || !should_heal(err, TABLES_HEAL_TRIED.with(|c| c.get())) {
        return false;
    }
    TABLES_HEAL_TRIED.with(|c| c.set(true));
    for failure in ensure_tables(db).await {
        console_warn!("zone rotation: table repair failed: {failure}");
    }
    true
}

/// [`run_batch`], retried once after [`heal_tables`] repaired a missing table.
/// A failed D1 batch is rolled back whole, so the retry cannot double-apply.
pub(crate) async fn run_batch_healing(
    env: &Env,
    db: &D1Database,
    stmts: &[Stmt],
) -> worker::Result<Vec<D1Result>> {
    match run_batch(db, stmts).await {
        Err(e) if heal_tables(env, db, &e.to_string()).await => run_batch(db, stmts).await,
        other => other,
    }
}

#[derive(Deserialize)]
struct WhitelistScopeRow {
    cohorts: String,
    is_admin: Option<i32>,
}

/// The pubkey's current read scope from the whitelist; `None` when no row.
/// `Err` on a D1 failure.
pub(crate) async fn read_scope(db: &D1Database, pubkey: &str) -> Result<Option<ReadScope>, String> {
    let stmt = db
        .prepare(SELECT_WHITELIST_ROW_SQL)
        .bind(&[js_str(pubkey)])
        .map_err(|e| e.to_string())?;
    let row = stmt
        .first::<WhitelistScopeRow>(None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| ReadScope {
        cohorts: serde_json::from_str(&r.cohorts).unwrap_or_default(),
        is_admin: r.is_admin.unwrap_or(0) == 1,
    }))
}

/// Record a departure after the mutation that caused it succeeded. Failure is
/// logged and swallowed: the removal stands.
pub(crate) async fn record_departure(
    env: &Env,
    pubkey: &str,
    before: &ReadScope,
    after: &ReadScope,
    reason: &str,
) {
    let zones = ZoneConfig::load(env);
    let stmts = departure_stmts(&zones, pubkey, before, after, reason, auth::js_now_secs());
    if stmts.is_empty() {
        return;
    }
    let result = match env.d1("DB") {
        Ok(db) => run_batch_healing(env, &db, &stmts).await.map(|_| ()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        console_warn!("zone rotation: debt write for {pubkey} failed ({reason}): {e}");
    }
}

/// Forget a re-granted pubkey's removed rows. Logged and swallowed on failure.
pub(crate) async fn forget_removed(env: &Env, pubkey: &str, granted: &ReadScope) {
    let zones = ZoneConfig::load(env);
    let Some(s) = grant_drop_stmt(&zones, pubkey, granted) else {
        return;
    };
    let result = match env.d1("DB") {
        Ok(db) => run_batch(&db, &[s]).await.map(|_| ()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        console_warn!("zone rotation: dropping removed rows for {pubkey} failed: {e}");
    }
}

/// Owe a rotation in every encrypted zone after a reset. Logged and swallowed.
pub(crate) async fn owe_all_encrypted(env: &Env) {
    let zones = ZoneConfig::load(env);
    let stmts = reset_stmts(&zones, auth::js_now_secs());
    if stmts.is_empty() {
        return;
    }
    let result = match env.d1("DB") {
        Ok(db) => run_batch_healing(env, &db, &stmts).await.map(|_| ()),
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        console_warn!("zone rotation: reset debt write failed: {e}");
    }
}

#[derive(Deserialize)]
struct DemotionRow {
    pubkey: String,
    demoted_at: f64,
}

/// Turn queued admin demotions (written by the auth worker) into debt, using
/// this worker's zone config. Returns how many pubkeys were settled. Errors are
/// logged.
pub(crate) async fn settle_demotions(env: &Env) -> usize {
    let Ok(db) = env.d1("DB") else { return 0 };
    let rows: Vec<DemotionRow> = match db.prepare(SELECT_DEMOTIONS_SQL).all().await {
        Ok(r) => r.results().unwrap_or_default(),
        // The queue table is absent until the first demotion or schema pass;
        // if the flag is on and creation failed earlier, repair it once.
        Err(e) => {
            if heal_tables(env, &db, &e.to_string()).await {
                console_warn!("zone rotation: queue table repaired; settling on the next pass");
            }
            return 0;
        }
    };
    let zones = ZoneConfig::load(env);
    let now = auth::js_now_secs();
    let mut settled = 0;
    for row in rows {
        let upto = row.demoted_at as u64;
        let current = match read_scope(&db, &row.pubkey).await {
            Ok(c) => c,
            Err(e) => {
                console_warn!("zone rotation: reading {} failed: {e}", row.pubkey);
                continue;
            }
        };
        let after = current.unwrap_or_default();
        let mut stmts = if after.is_admin {
            // Promoted again since: nothing was lost.
            Vec::new()
        } else {
            let before = ReadScope {
                cohorts: after.cohorts.clone(),
                is_admin: true,
            };
            queued_departure_stmts(&zones, &row.pubkey, &before, &after, now, upto)
        };
        stmts.push(stmt(
            DELETE_DEMOTIONS_SQL,
            &[Bind::text(&row.pubkey), Bind::int(upto)],
        ));
        // One batch: the queue-guarded debt writes, then the queue delete. Two
        // processors (cron, list, claim) racing on one row cannot both owe.
        match run_batch(&db, &stmts).await {
            Ok(_) => settled += 1,
            Err(e) => console_warn!("zone rotation: settling {} failed: {e}", row.pubkey),
        }
    }
    settled
}

#[derive(Deserialize)]
struct FingerprintRow {
    zone: String,
    fingerprint: String,
}

/// The cron pass: settle queued demotions, then compare each encrypted zone's
/// configuration fingerprint. With the flag off it does nothing at all.
pub(crate) async fn cron_pass(env: &Env) {
    if !enabled(env) {
        return;
    }
    settle_demotions(env).await;
    let Ok(db) = env.d1("DB") else { return };
    let zones = ZoneConfig::load(env);
    let ids = encrypted_zone_ids(&zones);
    if ids.is_empty() {
        return;
    }
    let stored: Vec<FingerprintRow> = match db.prepare(SELECT_FINGERPRINTS_SQL).all().await {
        Ok(r) => r.results().unwrap_or_default(),
        Err(e) => {
            console_warn!("zone rotation: reading fingerprints failed: {e}");
            return;
        }
    };
    let now = auth::js_now_secs();
    let mut stmts = Vec::new();
    for id in ids {
        let Some(zone) = zones.get(&id) else { continue };
        let current = zone_fingerprint(zone);
        let prev = stored
            .iter()
            .find(|r| r.zone == id)
            .map(|r| r.fingerprint.as_str());
        let action = fingerprint_action(prev, &current);
        stmts.extend(fingerprint_stmts(&id, &current, action, now));
    }
    if let Err(e) = run_batch(&db, &stmts).await {
        console_warn!("zone rotation: fingerprint pass failed: {e}");
    }
}

#[derive(Deserialize)]
struct MemoRow {
    epoch: Option<f64>,
    completed_at: Option<f64>,
    owed_since: Option<f64>,
}

/// Load one zone's [`RotationMemo`] from D1 (one statement). `None` when it
/// could not be read; the caller fails open.
pub(crate) async fn load_memo(env: &Env, zone: &str) -> Option<RotationMemo> {
    let db = env.d1("DB").ok()?;
    let stmt = db
        .prepare(SELECT_MEMO_SQL)
        .bind(&[js_str(zone)])
        .map_err(|e| console_warn!("zone rotation: memo bind failed: {e}"))
        .ok()?;
    match stmt.first::<MemoRow>(None).await {
        Ok(row) => {
            let row = row?;
            Some(RotationMemo {
                latest_complete_epoch: row.epoch.map(|e| e as u32),
                completed_at: row.completed_at.map(|t| t as u64),
                owed_since: row.owed_since.map(|t| t as u64),
            })
        }
        Err(e) => {
            console_warn!("zone rotation: memo load failed for {zone}: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params, Connection, OptionalExtension};

    const ALICE: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const BOB: &str = "bb00000000000000000000000000000000000000000000000000000000000002";
    const ADMIN1: &str = "ad00000000000000000000000000000000000000000000000000000000000011";
    const ADMIN2: &str = "ad00000000000000000000000000000000000000000000000000000000000022";
    const K1: &str = "11111111111111111111111111111111111111111111111111111111111111aa";
    const K2: &str = "22222222222222222222222222222222222222222222222222222222222222bb";
    const K3: &str = "33333333333333333333333333333333333333333333333333333333333333cc";

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(
            r#"[
              {"id":"pub","required_cohorts":[],"visibility":"public"},
              {"id":"fam","required_cohorts":["family","kin"],"encrypted":true,"visibility":"locked"},
              {"id":"staff","required_cohorts":[],"encrypted":true,"visibility":"hidden"},
              {"id":"biz","required_cohorts":["business"],"encrypted":false}
            ]"#,
        )
        .with_encryption(true)
    }

    fn scope(cohorts: &[&str], is_admin: bool) -> ReadScope {
        ReadScope {
            cohorts: cohorts.iter().map(|s| s.to_string()).collect(),
            is_admin,
        }
    }

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL, [])
            .unwrap();
        for s in schema_statements() {
            c.execute(s, []).unwrap();
        }
        c
    }

    /// Run a statement list as D1 runs a batch: in order, one transaction,
    /// rolled back whole on the first error. Returns rows changed per statement.
    fn run(c: &Connection, stmts: &[Stmt]) -> Result<Vec<usize>, rusqlite::Error> {
        c.execute_batch("BEGIN")?;
        let mut changes = Vec::new();
        for s in stmts {
            let params: Vec<rusqlite::types::Value> = s
                .binds
                .iter()
                .map(|b| match b {
                    Bind::Text(t) => rusqlite::types::Value::Text(t.clone()),
                    Bind::Int(n) => rusqlite::types::Value::Integer(*n),
                })
                .collect();
            match c.execute(s.sql, rusqlite::params_from_iter(params)) {
                Ok(n) => changes.push(n),
                Err(e) => {
                    c.execute_batch("ROLLBACK")?;
                    return Err(e);
                }
            }
        }
        c.execute_batch("COMMIT")?;
        Ok(changes)
    }

    fn add_member(c: &Connection, pk: &str, cohorts: &[&str], admin: bool) {
        c.execute(
            "INSERT OR REPLACE INTO whitelist (pubkey, cohorts, added_at, is_admin) VALUES (?1, ?2, 1, ?3)",
            params![pk, serde_json::to_string(cohorts).unwrap(), admin as i64],
        )
        .unwrap();
    }

    fn debt(c: &Connection, zone: &str) -> Option<(i64, Option<i64>, String)> {
        c.query_row(
            "SELECT seq, owed_since, reason FROM zone_rotation_debt WHERE zone = ?1",
            [zone],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }

    fn removed(c: &Connection, zone: &str) -> Vec<(String, i64)> {
        let mut st = c
            .prepare("SELECT pubkey, seq FROM zone_removed_pubkeys WHERE zone = ?1 ORDER BY pubkey")
            .unwrap();
        st.query_map([zone], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn readback(c: &Connection, zone: &str) -> Option<ClaimRow> {
        c.query_row(CLAIM_READBACK_SQL, [zone], |r| {
            Ok(ClaimRow {
                epoch: r.get::<_, i64>(0)? as u32,
                claimed_by: r.get(1)?,
                claimed_at: r.get::<_, i64>(2)? as u64,
                heartbeat_at: r.get::<_, i64>(3)? as u64,
                debt_seq: r.get::<_, i64>(4)? as u64,
                epoch_pubkey: r.get(5)?,
            })
        })
        .ok()
    }

    /// Run the claim batch and judge it, as the handler does.
    fn claim(
        c: &Connection,
        zone: &str,
        who: &str,
        pk: &str,
        now: u64,
        floor: u32,
    ) -> ClaimVerdict {
        run(c, &claim_stmts(zone, who, pk, now, floor)).unwrap();
        claim_verdict(readback(c, zone), who, pk)
    }

    fn epoch_of(v: &ClaimVerdict) -> u32 {
        match v {
            ClaimVerdict::Granted(r) => r.epoch,
            other => panic!("expected a granted claim, got {other:?}"),
        }
    }

    fn state_of(c: &Connection, zone: &str, epoch: u32) -> String {
        c.query_row(
            "SELECT state FROM zone_epoch_registry WHERE zone = ?1 AND epoch = ?2",
            params![zone, epoch],
            |r| r.get(0),
        )
        .unwrap()
    }

    // --- lost zones ---------------------------------------------------

    #[test]
    fn row_delete_loses_every_encrypted_zone_read() {
        let lost = lost_zones(&zones(), &scope(&["family"], false), &scope(&[], false));
        assert_eq!(lost, ["fam"]);
    }

    #[test]
    fn partial_cohort_revoke_that_still_qualifies_loses_nothing() {
        let lost = lost_zones(
            &zones(),
            &scope(&["family", "kin"], false),
            &scope(&["kin"], false),
        );
        assert!(lost.is_empty());
        let lost = lost_zones(
            &zones(),
            &scope(&["family", "kin"], false),
            &scope(&[], false),
        );
        assert_eq!(lost, ["fam"]);
    }

    #[test]
    fn admin_only_reader_demoted_loses_the_admin_only_zone() {
        // `staff` has no required cohorts: only the admin flag reads it. `fam`
        // is also readable by this admin's cohort, so it is kept.
        let lost = lost_zones(
            &zones(),
            &scope(&["family"], true),
            &scope(&["family"], false),
        );
        assert_eq!(lost, ["staff"]);
        // A cohort-less admin loses both.
        let lost = lost_zones(&zones(), &scope(&[], true), &scope(&[], false));
        assert_eq!(lost, ["fam", "staff"]);
    }

    #[test]
    fn non_encrypted_and_public_zones_never_owe() {
        let lost = lost_zones(&zones(), &scope(&["business"], false), &scope(&[], false));
        assert!(lost.is_empty());
    }

    #[test]
    fn with_the_master_gate_off_nothing_owes() {
        let off = zones().with_encryption(false);
        let lost = lost_zones(&off, &scope(&["family"], false), &scope(&[], false));
        assert!(lost.is_empty());
    }

    // --- departure writer (guarded SQL) ---------------------------------

    #[test]
    fn departure_records_debt_and_removed_row() {
        let c = db();
        let z = zones();
        // Row already deleted: ALICE is absent.
        let stmts = departure_stmts(
            &z,
            ALICE,
            &scope(&["family"], false),
            &scope(&[], false),
            REASON_ROW_DELETED,
            100,
        );
        run(&c, &stmts).unwrap();
        assert_eq!(debt(&c, "fam"), Some((1, Some(100), "removed".into())));
        assert_eq!(removed(&c, "fam"), [(ALICE.to_string(), 1)]);
        assert_eq!(debt(&c, "staff"), None, "unrelated zone untouched");
    }

    #[test]
    fn a_second_removal_bumps_seq_and_keeps_owed_since() {
        let c = db();
        let z = zones();
        for (pk, t) in [(ALICE, 100), (BOB, 200)] {
            run(
                &c,
                &departure_stmts(
                    &z,
                    pk,
                    &scope(&["family"], false),
                    &scope(&[], false),
                    REASON_ROW_DELETED,
                    t,
                ),
            )
            .unwrap();
        }
        assert_eq!(debt(&c, "fam"), Some((2, Some(100), "removed".into())));
        assert_eq!(
            removed(&c, "fam"),
            [(ALICE.to_string(), 1), (BOB.to_string(), 2)]
        );
    }

    #[test]
    fn the_sql_guard_skips_a_pubkey_that_still_reads_the_zone() {
        // Two admins revoke different cohorts at once; each computed "another
        // cohort still qualifies" from a stale read. The guard looks at the
        // committed row, so the last revoke is the one that owes. Here the row
        // still holds `kin` after the first revoke: no debt.
        let c = db();
        add_member(&c, ALICE, &["kin"], false);
        let stmts = departure_stmts(
            &zones(),
            ALICE,
            &scope(&["family", "kin"], false),
            &scope(&[], false), // the (stale) naive after-state says nothing qualifies
            REASON_COHORT_REVOKED,
            100,
        );
        run(&c, &stmts).unwrap();
        assert_eq!(debt(&c, "fam"), None);
        // Now the row loses its last cohort and the same list owes.
        add_member(&c, ALICE, &[], false);
        run(&c, &stmts).unwrap();
        assert_eq!(debt(&c, "fam").map(|d| d.0), Some(1));
    }

    #[test]
    fn admin_demotion_cancels_the_claims_the_pubkey_holds() {
        let c = db();
        let z = zones();
        add_member(&c, ADMIN1, &[], false);
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        run(
            &c,
            &departure_stmts(
                &z,
                ADMIN1,
                &scope(&[], true),
                &scope(&[], false),
                REASON_ADMIN_REVOKED,
                1010,
            ),
        )
        .unwrap();
        assert!(readback(&c, "fam").is_none(), "claim deleted");
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
        // The staff/fam debts were written because the cohort-less admin lost both.
        assert!(debt(&c, "staff").is_some() && debt(&c, "fam").is_some());
    }

    #[test]
    fn reset_owes_every_encrypted_zone_and_clears_claims() {
        let c = db();
        let z = zones();
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        run(&c, &reset_stmts(&z, 2000)).unwrap();
        assert_eq!(debt(&c, "fam"), Some((1, Some(2000), "reset".into())));
        assert_eq!(debt(&c, "staff"), Some((1, Some(2000), "reset".into())));
        assert_eq!(debt(&c, "biz"), None);
        assert!(removed(&c, "fam").is_empty(), "reset keeps no removed list");
        assert!(readback(&c, "fam").is_none());
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
    }

    #[test]
    fn re_granting_drops_the_removed_row_only_for_zones_the_grant_reaches() {
        let c = db();
        let z = zones();
        for zone in ["fam", "staff"] {
            c.execute(
                "INSERT INTO zone_removed_pubkeys VALUES (?1, ?2, 1, 'removed', 1)",
                params![zone, ALICE],
            )
            .unwrap();
        }
        let s = grant_drop_stmt(&z, ALICE, &scope(&["family"], false)).unwrap();
        run(&c, &[s]).unwrap();
        assert!(removed(&c, "fam").is_empty());
        assert_eq!(
            removed(&c, "staff").len(),
            1,
            "a family grant does not reach staff"
        );
        assert!(grant_drop_stmt(&z, ALICE, &scope(&["business"], false)).is_none());
        let s = grant_drop_stmt(&z, ALICE, &scope(&[], true)).unwrap();
        run(&c, &[s]).unwrap();
        assert!(removed(&c, "staff").is_empty());
    }

    // --- epoch assignment and claims --------------------------------------

    #[test]
    fn first_claim_is_floor_plus_one_and_registers_the_epoch() {
        let c = db();
        let v = claim(&c, "fam", ADMIN1, K1, 1000, 0);
        assert_eq!(epoch_of(&v), 1);
        let v = claim(&c, "staff", ADMIN1, K1, 1000, 4);
        assert_eq!(epoch_of(&v), 5, "floor 4 means the device holds epoch 4");
        let (pk, by, state): (String, String, String) = c
            .query_row(
                "SELECT pubkey, registered_by, state FROM zone_epoch_registry WHERE zone='staff' AND epoch=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (pk.as_str(), by.as_str(), state.as_str()),
            (K1, ADMIN1, "claimed")
        );
    }

    #[test]
    fn the_higher_of_registry_and_floor_wins() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 7)), 8);
        // Re-claim with a different key after the first claim died abandons 8;
        // registry max 8 beats floor 2.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K2, 1090, 2)), 9);
    }

    #[test]
    fn abandoned_numbers_are_never_reused() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K2, 1090, 0)), 2);
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K3, 1180, 0)), 3);
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
        assert_eq!(state_of(&c, "fam", 2), "abandoned");
        assert_eq!(state_of(&c, "fam", 3), "claimed");
    }

    #[test]
    fn same_admin_same_key_resumes_the_same_epoch_even_if_stale() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        // Resume while live, then long after the heartbeat has died.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1030, 99)), 1);
        let v = claim(&c, "fam", ADMIN1, K1, 9000, 0);
        let ClaimVerdict::Granted(row) = v else {
            panic!("resume must be granted")
        };
        assert_eq!(row.epoch, 1);
        assert_eq!(row.heartbeat_at, 9000, "resume refreshes the heartbeat");
        assert_eq!(row.claimed_at, 1000);
    }

    #[test]
    fn a_live_claim_by_another_admin_is_a_conflict() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        // 89 s after the last heartbeat is still live.
        match claim(&c, "fam", ADMIN2, K2, 1089, 0) {
            ClaimVerdict::Conflict(r) => {
                assert_eq!((r.claimed_by.as_str(), r.epoch), (ADMIN1, 1));
            }
            other => panic!("expected a conflict, got {other:?}"),
        }
        assert_eq!(
            state_of(&c, "fam", 1),
            "claimed",
            "the live claim is untouched"
        );
    }

    #[test]
    fn a_dead_claim_is_taken_over_and_its_epoch_abandoned() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        // 90 s with no heartbeat is dead.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN2, K2, 1090, 0)), 2);
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
        let row = readback(&c, "fam").unwrap();
        assert_eq!((row.claimed_by.as_str(), row.epoch), (ADMIN2, 2));
    }

    #[test]
    fn the_loser_of_a_race_gets_the_winners_claim_and_nothing_else() {
        // Two claimers decided on the same empty state. D1 runs their batches
        // one after the other; the second hits the first's live row.
        let c = db();
        let first = claim_stmts("fam", ADMIN1, K1, 1000, 0);
        let second = claim_stmts("fam", ADMIN2, K2, 1000, 0);
        run(&c, &first).unwrap();
        run(&c, &second).unwrap();
        match claim_verdict(readback(&c, "fam"), ADMIN2, K2) {
            ClaimVerdict::Conflict(r) => assert_eq!(r.claimed_by, ADMIN1),
            other => panic!("loser must see a conflict, got {other:?}"),
        }
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM zone_epoch_registry", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "the loser registered no epoch");
    }

    #[test]
    fn the_claim_records_the_debt_seq_and_allows_no_debt() {
        let c = db();
        // No debt: seq 0.
        let ClaimVerdict::Granted(r) = claim(&c, "fam", ADMIN1, K1, 1000, 0) else {
            panic!()
        };
        assert_eq!(r.debt_seq, 0);
        // With a debt at seq 2.
        run(&c, &reset_stmts(&zones(), 1100)).unwrap();
        run(&c, &reset_stmts(&zones(), 1200)).unwrap();
        let ClaimVerdict::Granted(r) = claim(&c, "staff", ADMIN2, K2, 1300, 0) else {
            panic!()
        };
        assert_eq!(r.debt_seq, 2);
    }

    // --- completion --------------------------------------------------------

    fn open_debt_with_two_removals(c: &Connection) {
        let z = zones();
        for (pk, t) in [(ALICE, 100), (BOB, 110)] {
            run(
                c,
                &departure_stmts(
                    &z,
                    pk,
                    &scope(&["family"], false),
                    &scope(&[], false),
                    REASON_ROW_DELETED,
                    t,
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn completion_with_a_matching_seq_clears_the_debt_and_removed_rows() {
        let c = db();
        open_debt_with_two_removals(&c);
        let ClaimVerdict::Granted(r) = claim(&c, "fam", ADMIN1, K1, 1000, 0) else {
            panic!()
        };
        assert_eq!(r.debt_seq, 2);
        run(&c, &complete_stmts("fam", r.epoch, ADMIN1, 1100)).unwrap();
        assert_eq!(
            debt(&c, "fam").map(|d| d.1),
            Some(None),
            "debt closed, row kept"
        );
        assert_eq!(debt(&c, "fam").map(|d| d.0), Some(2), "seq never goes back");
        assert!(removed(&c, "fam").is_empty());
        assert!(readback(&c, "fam").is_none(), "claim deleted");
        let (st, at): (String, Option<i64>) = c
            .query_row(
                "SELECT state, completed_at FROM zone_epoch_registry WHERE zone='fam' AND epoch=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((st.as_str(), at), ("complete", Some(1100)));
    }

    #[test]
    fn a_removal_arriving_mid_rotation_leaves_the_debt_open_and_the_later_pubkey_listed() {
        let c = db();
        open_debt_with_two_removals(&c);
        let ClaimVerdict::Granted(r) = claim(&c, "fam", ADMIN1, K1, 1000, 0) else {
            panic!()
        };
        // CAROL is removed after the claim.
        let carol = "cc00000000000000000000000000000000000000000000000000000000000003";
        run(
            &c,
            &departure_stmts(
                &zones(),
                carol,
                &scope(&["kin"], false),
                &scope(&[], false),
                REASON_ROW_DELETED,
                1050,
            ),
        )
        .unwrap();
        run(&c, &complete_stmts("fam", r.epoch, ADMIN1, 1100)).unwrap();
        let d = debt(&c, "fam").unwrap();
        assert_eq!((d.0, d.1.is_some()), (3, true), "still open at seq 3");
        assert_eq!(removed(&c, "fam"), [(carol.to_string(), 3)]);
        assert_eq!(state_of(&c, "fam", 1), "complete");
    }

    #[test]
    fn completion_without_holding_the_claim_changes_nothing() {
        let c = db();
        open_debt_with_two_removals(&c);
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        run(&c, &complete_stmts("fam", 1, ADMIN2, 1100)).unwrap();
        assert_eq!(state_of(&c, "fam", 1), "claimed");
        assert_eq!(removed(&c, "fam").len(), 2);
        assert!(debt(&c, "fam").unwrap().1.is_some());
        assert!(readback(&c, "fam").is_some());
    }

    #[test]
    fn a_completed_epoch_is_never_reissued() {
        let c = db();
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        run(&c, &complete_stmts("fam", 1, ADMIN1, 1100)).unwrap();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K2, 1200, 0)), 2);
    }

    // --- dismiss -----------------------------------------------------------

    #[test]
    fn dismiss_clears_only_when_the_seq_matches() {
        let c = db();
        open_debt_with_two_removals(&c);
        // Stale seq 1: nothing changes.
        run(&c, &dismiss_stmts("fam", 1, 500)).unwrap();
        assert!(debt(&c, "fam").unwrap().1.is_some());
        assert_eq!(removed(&c, "fam").len(), 2);
        // Current seq 2: debt closed, removed rows gone, seq kept.
        run(&c, &dismiss_stmts("fam", 2, 500)).unwrap();
        assert_eq!(debt(&c, "fam").map(|d| (d.0, d.1)), Some((2, None)));
        assert!(removed(&c, "fam").is_empty());
    }

    #[test]
    fn a_removal_after_dismissal_restarts_from_the_kept_seq() {
        let c = db();
        open_debt_with_two_removals(&c);
        run(&c, &dismiss_stmts("fam", 2, 500)).unwrap();
        run(
            &c,
            &departure_stmts(
                &zones(),
                ALICE,
                &scope(&["family"], false),
                &scope(&[], false),
                REASON_ROW_DELETED,
                600,
            ),
        )
        .unwrap();
        let d = debt(&c, "fam").unwrap();
        assert_eq!((d.0, d.1), (3, Some(600)), "new owed_since, seq continues");
    }

    #[test]
    fn heartbeat_changes_one_row_only_for_the_holder() {
        let c = db();
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        let hb = |who: &str, epoch: i64, at: i64| {
            c.execute(HEARTBEAT_SQL, params!["fam", epoch, who, at])
                .unwrap()
        };
        assert_eq!(hb(ADMIN2, 1, 1030), 0);
        assert_eq!(hb(ADMIN1, 2, 1030), 0);
        assert_eq!(hb(ADMIN1, 1, 1030), 1);
        assert_eq!(readback(&c, "fam").unwrap().heartbeat_at, 1030);
    }

    #[test]
    fn claim_liveness_boundary_is_ninety_seconds() {
        assert!(claim_is_live(1000, 1089));
        assert!(!claim_is_live(1000, 1090));
        assert!(claim_is_live(1000, 900), "a clock step back is not death");
    }

    // --- verdicts ----------------------------------------------------------

    fn zk(zone: &str, epoch: u32) -> Vec<Vec<String>> {
        vec![vec![
            "zk".into(),
            zone.into(),
            epoch.to_string(),
            K1.to_string(),
        ]]
    }

    fn cfg_zone(mode: RotateOnRemoval, grace: u64) -> Zone {
        let mut z = zones().get("fam").unwrap().clone();
        z.rotate_on_removal = mode;
        z.rotate_freeze_grace_secs = grace;
        z
    }

    #[test]
    fn freeze_applies_exactly_at_owed_since_plus_grace() {
        let memo = RotationMemo {
            owed_since: Some(1000),
            ..Default::default()
        };
        let f = |now| freeze_verdict(RotateOnRemoval::Freeze, 600, &memo, now);
        assert_eq!(f(1599), Ok(()));
        assert_eq!(f(1600), Err(REASON_ROTATION_PENDING));
        assert_eq!(f(9999), Err(REASON_ROTATION_PENDING));
        // owed mode and no debt never freeze.
        assert_eq!(
            freeze_verdict(RotateOnRemoval::Owed, 0, &memo, 9999),
            Ok(())
        );
        assert_eq!(
            freeze_verdict(RotateOnRemoval::Freeze, 0, &RotationMemo::default(), 9999),
            Ok(())
        );
    }

    #[test]
    fn stale_epochs_are_refused_only_after_the_grace_and_only_below_the_newest() {
        let memo = RotationMemo {
            latest_complete_epoch: Some(3),
            completed_at: Some(1000),
            owed_since: None,
        };
        let v = |epoch, now| stale_epoch_verdict("fam", &zk("fam", epoch), &memo, now);
        assert_eq!(v(2, 1599), Ok(()), "inside the 600 s grace");
        assert_eq!(v(2, 1600), Err(REASON_EPOCH_SUPERSEDED));
        assert_eq!(v(3, 5000), Ok(()), "the newest epoch is fine");
        assert_eq!(
            v(4, 5000),
            Ok(()),
            "a newer one is not the relay's business"
        );
        // A zk for another zone claims nothing about this one.
        assert_eq!(
            stale_epoch_verdict("fam", &zk("other", 1), &memo, 5000),
            Ok(())
        );
        // No registered epoch: unaffected.
        assert_eq!(
            stale_epoch_verdict("fam", &zk("fam", 1), &RotationMemo::default(), 5000),
            Ok(())
        );
    }

    #[test]
    fn a_stale_zk_hidden_among_several_is_still_refused() {
        let memo = RotationMemo {
            latest_complete_epoch: Some(5),
            completed_at: Some(0),
            owed_since: None,
        };
        let mut tags = zk("fam", 5);
        tags.extend(zk("fam", 1));
        assert_eq!(
            stale_epoch_verdict("fam", &tags, &memo, 10_000),
            Err(REASON_EPOCH_SUPERSEDED)
        );
    }

    #[test]
    fn gates_allow_everything_when_the_feature_is_off_or_the_memo_is_missing() {
        let z = cfg_zone(RotateOnRemoval::Freeze, 0);
        let memo = RotationMemo {
            latest_complete_epoch: Some(9),
            completed_at: Some(0),
            owed_since: Some(0),
        };
        let tags = zk("fam", 1);
        // Both gates would refuse with the feature on...
        assert_eq!(
            gate_verdict(true, GateScope::Full, &z, Some(&memo), &tags, 10_000),
            Err(REASON_ROTATION_PENDING)
        );
        assert_eq!(
            gate_verdict(true, GateScope::StaleOnly, &z, Some(&memo), &tags, 10_000),
            Err(REASON_EPOCH_SUPERSEDED)
        );
        // ...and neither does with it off, whatever the memo says.
        for scope in [GateScope::Full, GateScope::StaleOnly] {
            assert_eq!(
                gate_verdict(false, scope, &z, Some(&memo), &tags, 10_000),
                Ok(())
            );
            // Fail open: no memo (D1 could not be read) admits the event.
            assert_eq!(gate_verdict(true, scope, &z, None, &tags, 10_000), Ok(()));
        }
    }

    // --- fingerprints --------------------------------------------------------

    #[test]
    fn fingerprint_ignores_cohort_order_and_duplicates_but_not_content() {
        let mut a = zones().get("fam").unwrap().clone();
        let base = zone_fingerprint(&a);
        a.required_cohorts = vec!["kin".into(), "family".into(), "kin".into()];
        assert_eq!(zone_fingerprint(&a), base);
        a.required_cohorts = vec!["family".into()];
        assert_ne!(zone_fingerprint(&a), base);
        let mut b = zones().get("fam").unwrap().clone();
        b.agent_keys = true;
        assert_ne!(zone_fingerprint(&b), base);
        // Unrelated fields do not move it.
        let mut c = zones().get("fam").unwrap().clone();
        c.rotate_on_removal = RotateOnRemoval::Freeze;
        assert_eq!(zone_fingerprint(&c), base);
    }

    #[test]
    fn first_sight_stores_without_owing_and_a_change_owes() {
        let c = db();
        let fp = "f1";
        assert_eq!(fingerprint_action(None, fp), FingerprintAction::FirstSight);
        run(
            &c,
            &fingerprint_stmts("fam", fp, FingerprintAction::FirstSight, 100),
        )
        .unwrap();
        assert_eq!(debt(&c, "fam"), None, "first sight owes nothing");
        assert_eq!(
            fingerprint_action(Some(fp), fp),
            FingerprintAction::Unchanged
        );
        assert!(fingerprint_stmts("fam", fp, FingerprintAction::Unchanged, 200).is_empty());
        assert_eq!(
            fingerprint_action(Some(fp), "f2"),
            FingerprintAction::Changed
        );
        run(
            &c,
            &fingerprint_stmts("fam", "f2", FingerprintAction::Changed, 300),
        )
        .unwrap();
        assert_eq!(debt(&c, "fam"), Some((1, Some(300), "config".into())));
        let stored: String = c
            .query_row(
                "SELECT fingerprint FROM zone_rotation_fingerprints WHERE zone='fam'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, "f2");
    }

    // --- config mirror and schema --------------------------------------------

    #[test]
    fn zone_config_parses_with_and_without_the_new_fields() {
        // The currently deployed shape: neither field present.
        let old =
            ZoneConfig::from_json(r#"[{"id":"a","required_cohorts":["x"],"encrypted":true}]"#);
        let z = old.get("a").unwrap();
        assert_eq!(z.rotate_on_removal, RotateOnRemoval::Owed);
        assert_eq!(z.rotate_freeze_grace_secs, 86_400);
        assert!(!z.agent_keys);
        // The new shape.
        let new = ZoneConfig::from_json(
            r#"[{"id":"a","encrypted":true,"agent_keys":true,
                 "rotate_on_removal":"freeze","rotate_freeze_grace_secs":60}]"#,
        );
        let z = new.get("a").unwrap();
        assert_eq!(z.rotate_on_removal, RotateOnRemoval::Freeze);
        assert_eq!(z.rotate_freeze_grace_secs, 60);
        assert!(z.agent_keys);
    }

    #[test]
    fn a_malformed_rotation_setting_does_not_darken_the_config() {
        let cfg = ZoneConfig::from_json(
            r#"[{"id":"a","rotate_on_removal":"frozen","rotate_freeze_grace_secs":"soon"},
                {"id":"b","required_cohorts":["x"]}]"#,
        );
        assert!(cfg.get("a").is_some() && cfg.get("b").is_some());
        let a = cfg.get("a").unwrap();
        assert_eq!(a.rotate_on_removal, RotateOnRemoval::Owed);
        assert_eq!(a.rotate_freeze_grace_secs, 86_400);
        let neg = ZoneConfig::from_json(r#"[{"id":"a","rotate_freeze_grace_secs":-5}]"#);
        assert_eq!(neg.get("a").unwrap().rotate_freeze_grace_secs, 86_400);
    }

    #[test]
    fn migration_matches_the_create_constants() {
        let sql = include_str!("../migrations/0018_zone_rotation.sql");
        let squash = |s: &str| s.split_whitespace().collect::<Vec<_>>().join("");
        let migration = squash(sql);
        for stmt in schema_statements() {
            assert!(
                migration.contains(&squash(stmt)),
                "migration 0018 is missing: {stmt}"
            );
        }
    }

    #[test]
    fn schema_creation_is_idempotent_and_touches_nothing_else() {
        let c = Connection::open_in_memory().unwrap();
        for _ in 0..2 {
            for s in schema_statements() {
                assert!(s.starts_with("CREATE TABLE IF NOT EXISTS"), "{s}");
                c.execute(s, []).unwrap();
            }
        }
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 6);
    }

    #[test]
    fn memo_query_reports_the_newest_complete_epoch_and_the_open_debt() {
        let c = db();
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        run(&c, &complete_stmts("fam", 1, ADMIN1, 1100)).unwrap();
        claim(&c, "fam", ADMIN1, K2, 1200, 0);
        run(&c, &complete_stmts("fam", 2, ADMIN1, 1300)).unwrap();
        claim(&c, "fam", ADMIN1, K3, 1400, 0); // epoch 3, still claimed
        run(&c, &reset_stmts(&zones(), 1500)).unwrap();
        let got: (Option<i64>, Option<i64>, Option<i64>) = c
            .query_row(SELECT_MEMO_SQL, ["fam"], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(got, (Some(2), Some(1300), Some(1500)));
        let empty: (Option<i64>, Option<i64>, Option<i64>) = c
            .query_row(SELECT_MEMO_SQL, ["nowhere"], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(empty, (None, None, None));
    }

    // --- review fixes: own live claim, complete, queue, bounds ---------------

    #[test]
    fn a_live_claim_of_my_own_for_another_key_is_a_conflict_not_displaced() {
        let c = db();
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1000, 0)), 1);
        // Same admin, second tab, new key, 30 s later: refused.
        match claim(&c, "fam", ADMIN1, K2, 1030, 0) {
            ClaimVerdict::Conflict(r) => {
                assert_eq!((r.claimed_by.as_str(), r.epoch), (ADMIN1, 1));
                assert_eq!(r.epoch_pubkey, K1);
            }
            other => panic!("expected a conflict, got {other:?}"),
        }
        assert_eq!(state_of(&c, "fam", 1), "claimed", "the epoch survives");
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM zone_epoch_registry", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "no second epoch was registered");
        // The original key still resumes.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K1, 1040, 0)), 1);
        // Once the claim is dead (90 s since the last heartbeat, 1040) it may
        // be displaced by the same admin with another key.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN1, K2, 1130, 0)), 2);
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
    }

    #[test]
    fn the_claim_displacement_statements_share_one_predicate() {
        for sql in [CLAIM_ABANDON_SQL, CLAIM_DELETE_DISPLACED_SQL] {
            assert!(sql.contains("heartbeat_at <= ?4"), "{sql}");
            assert!(
                sql.contains("NOT (") && sql.contains("= ?2 AND EXISTS"),
                "{sql}"
            );
        }
    }

    #[test]
    fn complete_reports_zero_changes_when_the_claim_was_displaced() {
        let c = db();
        claim(&c, "fam", ADMIN1, K1, 1000, 0);
        // The claim dies and ADMIN2 takes it over between ADMIN1's read and batch.
        assert_eq!(epoch_of(&claim(&c, "fam", ADMIN2, K2, 1090, 0)), 2);
        let changes = run(&c, &complete_stmts("fam", 1, ADMIN1, 1100)).unwrap();
        assert!(!complete_applied(&changes), "{changes:?}");
        assert_eq!(state_of(&c, "fam", 1), "abandoned");
        assert_eq!(state_of(&c, "fam", 2), "claimed");
        // The holder's completion does apply.
        let changes = run(&c, &complete_stmts("fam", 2, ADMIN2, 1100)).unwrap();
        assert!(complete_applied(&changes), "{changes:?}");
    }

    #[test]
    fn complete_outcome_table() {
        use CompleteOutcome::*;
        assert_eq!(complete_outcome(Some(true), false), Applied);
        assert_eq!(complete_outcome(Some(true), true), Applied);
        // Displaced between read and batch, not completed by this admin.
        assert_eq!(complete_outcome(Some(false), false), NotHeld);
        // Double submit: the other request completed it first.
        assert_eq!(complete_outcome(Some(false), true), AlreadyCompleted);
        // No batch: claim not held at read time.
        assert_eq!(complete_outcome(None, false), NotHeld);
        assert_eq!(complete_outcome(None, true), AlreadyCompleted);
        assert!(!complete_applied(&[]));
        assert!(!complete_applied(&[0, 1, 1, 1]));
        assert!(complete_applied(&[1, 0, 0, 1]));
    }

    fn enqueue(c: &Connection, pk: &str, at: i64) {
        c.execute(
            nostr_bbs_core::zone_rotation_sql::DEMOTION_ENQUEUE_SQL,
            params![pk, at],
        )
        .unwrap();
    }

    fn queued_settle(c: &Connection, upto: u64, now: u64) -> Vec<usize> {
        let mut stmts = queued_departure_stmts(
            &zones(),
            ADMIN1,
            &scope(&[], true),
            &scope(&[], false),
            now,
            upto,
        );
        stmts.push(stmt(
            DELETE_DEMOTIONS_SQL,
            &[Bind::text(ADMIN1), Bind::int(upto)],
        ));
        run(c, &stmts).unwrap()
    }

    #[test]
    fn a_queued_demotion_owes_exactly_once_however_many_processors_run() {
        let c = db();
        add_member(&c, ADMIN1, &[], false);
        enqueue(&c, ADMIN1, 500);
        // cron, handle_list and handle_claim all read the same row, then run.
        queued_settle(&c, 500, 600);
        queued_settle(&c, 500, 601);
        queued_settle(&c, 500, 602);
        assert_eq!(
            debt(&c, "fam"),
            Some((1, Some(600), "admin_revoked".into()))
        );
        assert_eq!(debt(&c, "staff").map(|d| d.0), Some(1));
        assert_eq!(removed(&c, "fam"), [(ADMIN1.to_string(), 1)]);
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM zone_rotation_demotions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_demotion_queued_after_the_read_survives_and_owes_again() {
        let c = db();
        add_member(&c, ADMIN1, &[], false);
        enqueue(&c, ADMIN1, 500);
        queued_settle(&c, 500, 600);
        // Re-promoted and demoted again: a newer row, processed with its own bound.
        enqueue(&c, ADMIN1, 700);
        queued_settle(&c, 500, 710); // a stale processor with the old bound: no-op
        assert_eq!(debt(&c, "fam").map(|d| d.0), Some(1));
        let left: i64 = c
            .query_row("SELECT COUNT(*) FROM zone_rotation_demotions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(left, 1, "the newer row is untouched");
        queued_settle(&c, 700, 720);
        assert_eq!(debt(&c, "fam").map(|d| d.0), Some(2));
    }

    #[test]
    fn queued_statements_carry_six_binds_and_the_plain_ones_five() {
        let qs = queued_departure_stmts(
            &zones(),
            ADMIN1,
            &scope(&[], true),
            &scope(&[], false),
            1,
            2,
        );
        let owes: Vec<_> = qs
            .iter()
            .filter(|s| s.sql == QUEUED_GUARDED_OWE_SQL || s.sql == QUEUED_GUARDED_REMOVED_SQL)
            .collect();
        assert_eq!(owes.len(), 4, "fam and staff, owe and removed");
        assert!(owes.iter().all(|s| s.binds.len() == 6));
        let ps = departure_stmts(
            &zones(),
            ADMIN1,
            &scope(&[], true),
            &scope(&[], false),
            REASON_ADMIN_REVOKED,
            1,
        );
        assert!(ps
            .iter()
            .filter(|s| s.sql == GUARDED_OWE_SQL || s.sql == GUARDED_REMOVED_SQL)
            .all(|s| s.binds.len() == 5));
    }

    #[test]
    fn demotion_selection_has_a_deterministic_order() {
        let c = db();
        enqueue(&c, BOB, 300);
        enqueue(&c, ALICE, 300);
        enqueue(&c, ADMIN1, 100);
        enqueue(&c, ADMIN1, 250);
        assert!(SELECT_DEMOTIONS_SQL.contains("ORDER BY MAX(demoted_at), pubkey"));
        let mut st = c.prepare(SELECT_DEMOTIONS_SQL).unwrap();
        let got: Vec<(String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            got,
            [
                (ADMIN1.to_string(), 250),
                (ALICE.to_string(), 300),
                (BOB.to_string(), 300)
            ]
        );
    }

    #[test]
    fn removed_listing_is_bounded_per_zone_in_sql() {
        let c = db();
        for i in 0..7 {
            c.execute(
                "INSERT INTO zone_removed_pubkeys VALUES ('fam', ?1, ?2, 'removed', 1)",
                params![format!("pk{i}"), i],
            )
            .unwrap();
        }
        c.execute(
            "INSERT INTO zone_removed_pubkeys VALUES ('staff', 'solo', 1, 'removed', 1)",
            [],
        )
        .unwrap();
        let fetch = |limit: i64| -> Vec<(String, String)> {
            let mut st = c.prepare(SELECT_REMOVED_SQL).unwrap();
            st.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let got = fetch(4);
        assert_eq!(got.iter().filter(|(z, _)| z == "fam").count(), 4);
        assert_eq!(got.iter().filter(|(z, _)| z == "staff").count(), 1);
        assert_eq!(got[0], ("fam".into(), "pk0".into()), "oldest first");
        // The per-zone variant used by claim.
        let mut st = c.prepare(SELECT_ZONE_REMOVED_SQL).unwrap();
        let n = st
            .query_map(params!["fam", 4], |r| r.get::<_, String>(0))
            .unwrap()
            .count();
        assert_eq!(n, 4);
    }

    #[test]
    fn cap_listed_flags_only_real_truncation() {
        let (v, t) = cap_listed(vec![1, 2, 3], 3);
        assert_eq!((v.len(), t), (3, false), "exactly the cap is not truncated");
        let (v, t) = cap_listed(vec![1, 2, 3, 4], 3);
        assert_eq!((v, t), (vec![1, 2, 3], true));
        let (v, t) = cap_listed(Vec::<u8>::new(), 3);
        assert_eq!((v.len(), t), (0, false));
        const { assert!(MAX_REMOVED_LISTED < 10_000) };
    }

    #[test]
    fn table_repair_triggers_only_once_and_only_on_a_missing_table() {
        let missing = "D1_ERROR: no such table: zone_rotation_debt: SQLITE_ERROR";
        assert!(is_missing_table(missing));
        assert!(is_missing_table("No Such Table: x"));
        assert!(!is_missing_table("D1_ERROR: database is locked"));
        assert!(should_heal(missing, false));
        assert!(!should_heal(missing, true), "once per isolate");
        assert!(!should_heal("UNIQUE constraint failed", false));
    }

    #[test]
    fn the_memo_failopen_window_is_short() {
        assert!((15..=60).contains(&MEMO_FAILOPEN_TTL_SECS));
    }

    // -- Epochs that predate the registry ----------------------------------

    fn registry(c: &Connection) -> Vec<RegisteredEpoch> {
        let mut st = c.prepare(SELECT_REGISTRY_ALL_SQL).unwrap();
        st.query_map([], |r| {
            Ok(RegisteredEpoch {
                zone: r.get(0)?,
                epoch: r.get(1)?,
                pubkey: r.get(2)?,
                state: r.get(3)?,
            })
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn existing(list: &[(u32, &str)]) -> Vec<ExistingEpoch> {
        list.iter()
            .map(|(epoch, pubkey)| ExistingEpoch {
                epoch: *epoch,
                pubkey: pubkey.to_string(),
            })
            .collect()
    }

    /// Plan and write, as the handler does. Rows written.
    fn record(c: &Connection, zone: &str, list: &[(u32, &str)]) -> Result<usize, Vec<String>> {
        let plan = plan_record(zone, &existing(list), &registry(c))?;
        Ok(run(c, &record_stmts(zone, ADMIN1, &plan.new, 500))
            .unwrap()
            .into_iter()
            .sum())
    }

    fn gate(c: &Connection, zone: &str, epoch: u32, key: &str) -> Result<bool, &'static str> {
        use crate::zone_groups::{
            registry_verdict, EpochAuthority, RegistryView, ZkClaim, SELECT_REGISTRY_VIEW_SQL,
        };
        let view = c
            .query_row(SELECT_REGISTRY_VIEW_SQL, params![zone, epoch], |r| {
                Ok(RegistryView {
                    registered: r.get(0)?,
                    current: r.get(1)?,
                })
            })
            .unwrap();
        let claim = ZkClaim {
            epoch,
            pubkey: key.to_string(),
            hint: None,
        };
        registry_verdict(&view, &claim).map(|a| a == EpochAuthority::Registry)
    }

    /// A zone at epoch 3 when the registry arrives. Unrecorded, its members
    /// cannot post at all and its old epochs are anyone's to name; recorded,
    /// each epoch takes its own key only.
    #[test]
    fn recording_existing_epochs_binds_each_to_its_key() {
        let c = db();
        assert!(gate(&c, "fam", 3, K3).is_err(), "the zone's current epoch");
        assert_eq!(gate(&c, "fam", 1, K3), Ok(false), "first writer");

        let upper = K3.to_ascii_uppercase();
        assert_eq!(record(&c, "fam", &[(1, K1), (2, K2), (3, &upper)]), Ok(3));
        for (epoch, key) in [(1, K1), (2, K2), (3, K3)] {
            assert_eq!(gate(&c, "fam", epoch, key), Ok(true));
            assert!(gate(&c, "fam", epoch, ALICE).is_err(), "epoch {epoch}");
        }
        // Again: nothing to write, nothing refused.
        assert_eq!(record(&c, "fam", &[(1, K1), (2, K2), (3, K3)]), Ok(0));
        assert_eq!(
            plan_record("fam", &existing(&[(1, K1)]), &registry(&c))
                .unwrap()
                .already,
            [1]
        );
    }

    #[test]
    fn a_recorded_epoch_supersedes_nothing_and_the_next_rotation_follows_it() {
        let c = db();
        record(&c, "fam", &[(1, K1), (2, K2)]).unwrap();
        let latest: Option<i64> = c
            .query_row(SELECT_MEMO_SQL, ["fam"], |r| r.get(0))
            .optional()
            .unwrap()
            .flatten();
        assert_eq!(latest, None, "no completed epoch: older ones stay open");
        // The claim's floor is not needed: the registry knows epoch 2 exists.
        run(&c, &claim_stmts("fam", ADMIN1, K3, 1_000, 0)).unwrap();
        let rows = registry(&c);
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[2].epoch, rows[2].state.as_str()), (3, "claimed"));
    }

    #[test]
    fn a_refused_entry_refuses_the_whole_list_and_overwrites_nothing() {
        let c = db();
        record(&c, "fam", &[(1, K1)]).unwrap();
        for (list, why) in [
            (
                vec![(1, K2)],
                "epoch 1: already registered with another key",
            ),
            (
                vec![(2, K1)],
                "epoch 2: this key is registered for fam epoch 1",
            ),
            (vec![(0, K2)], "epoch 0: out of range"),
            (
                vec![(MAX_FLOOR_EPOCH + 1, K2)],
                "epoch 1000001: out of range",
            ),
            (vec![(2, "zz")], "epoch 2: pubkey must be 64 hex characters"),
            (
                vec![(2, K2), (2, K3)],
                "epoch 2: epoch or pubkey listed twice",
            ),
            (
                vec![(2, K2), (3, K2)],
                "epoch 3: epoch or pubkey listed twice",
            ),
            (vec![], "epochs must list 1 to 200 entries"),
        ] {
            let mut with_good = list.clone();
            if !with_good.is_empty() {
                with_good.push((9, BOB));
            }
            assert_eq!(
                record(&c, "fam", &with_good),
                Err(vec![why.to_string()]),
                "{list:?}"
            );
        }
        assert_eq!(registry(&c).len(), 1);
        // A key belongs to one zone.
        assert!(record(&c, "staff", &[(1, K1)]).is_err());
    }

    #[test]
    fn nothing_is_recorded_above_an_epoch_the_registry_handed_out() {
        let c = db();
        run(&c, &claim_stmts("fam", ADMIN1, K3, 1_000, 2)).unwrap(); // epoch 3
        assert_eq!(
            record(&c, "fam", &[(4, K1)]),
            Err(vec![
                "epoch 4: above an epoch the registry handed out itself".into()
            ])
        );
        assert_eq!(record(&c, "fam", &[(1, K1), (2, K2)]), Ok(2));

        // A key another zone took after the plan was made is not taken twice.
        let c = db();
        let plan = plan_record("fam", &existing(&[(1, K1), (2, K2)]), &registry(&c)).unwrap();
        assert_eq!(record(&c, "staff", &[(5, K1)]), Ok(1));
        let written = run(&c, &record_stmts("fam", ADMIN1, &plan.new, 1_001)).unwrap();
        assert_eq!(written, [0, 1]);

        // The statement holds the same rules when the plan is already stale.
        let c = db();
        let plan = plan_record("fam", &existing(&[(1, K1), (4, K2)]), &registry(&c)).unwrap();
        assert_eq!(plan.unregistered, [2, 3]);
        run(&c, &claim_stmts("fam", ADMIN2, K3, 1_000, 0)).unwrap(); // epoch 1
        let written = run(&c, &record_stmts("fam", ADMIN1, &plan.new, 1_001)).unwrap();
        assert_eq!(written, [0, 0]);
        assert_eq!(registry(&c)[0].pubkey, K3);
    }
}
