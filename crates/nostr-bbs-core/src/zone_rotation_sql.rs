//! Shared pieces of the ADR-2040 rotation-debt feature that both workers use.
//!
//! The relay worker owns the debt, claim and epoch tables. The auth worker
//! clears `whitelist.is_admin` on the same D1 database but has no reliable
//! zone configuration (its `ZONE_CONFIG` is optional and it never sees
//! `ENCRYPTION_ENABLED`), so it cannot decide which zones the demoted admin
//! could read. Instead it appends a row to a small queue and the relay, which
//! has the configuration, turns the queue into debt.
//!
//! The whole feature is behind the `ZONE_ROTATION_ENABLED` worker var, read
//! with [`zone_rotation_enabled_var`]: exactly `"true"` enables, anything else
//! (absent, empty, `"TRUE"`, `"1"`) is off.
//!
//! ```
//! use nostr_bbs_core::zone_rotation_sql::zone_rotation_enabled_var;
//!
//! assert!(zone_rotation_enabled_var(Some("true")));
//! assert!(!zone_rotation_enabled_var(Some("TRUE")));
//! assert!(!zone_rotation_enabled_var(None));
//! ```

/// Name of the worker var that switches the feature on.
pub const ZONE_ROTATION_ENABLED_VAR: &str = "ZONE_ROTATION_ENABLED";

/// Whether the feature is on. Exact match on `"true"`, like
/// `ZONE_GROUPS_ENABLED`.
pub fn zone_rotation_enabled_var(raw: Option<&str>) -> bool {
    raw == Some("true")
}

/// Queue of admin demotions the relay has yet to turn into rotation debt.
/// Mirrored by the relay's `migrations/0018_zone_rotation.sql`; created
/// idempotently so a writer never depends on the relay having bootstrapped it.
pub const DEMOTION_QUEUE_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS zone_rotation_demotions (\
    pubkey     TEXT NOT NULL, \
    demoted_at INTEGER NOT NULL, \
    PRIMARY KEY (pubkey, demoted_at)\
)";

/// Queue one demotion. Binds: `?1` pubkey, `?2` unix seconds. Idempotent.
pub const DEMOTION_ENQUEUE_SQL: &str = "INSERT INTO zone_rotation_demotions (pubkey, demoted_at) \
    VALUES (?1, ?2) ON CONFLICT (pubkey, demoted_at) DO NOTHING";

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn flag_parser_accepts_only_the_exact_string() {
        assert!(zone_rotation_enabled_var(Some("true")));
        for off in [
            None,
            Some(""),
            Some("false"),
            Some("TRUE"),
            Some("1"),
            Some(" true"),
        ] {
            assert!(!zone_rotation_enabled_var(off), "{off:?}");
        }
    }

    #[test]
    fn queue_statements_run_and_are_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(DEMOTION_QUEUE_CREATE_SQL, []).unwrap();
        conn.execute(DEMOTION_QUEUE_CREATE_SQL, []).unwrap();
        for _ in 0..2 {
            conn.execute(DEMOTION_ENQUEUE_SQL, rusqlite::params!["aa", 5])
                .unwrap();
        }
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM zone_rotation_demotions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 1);
    }
}
