//! The pod's recorded WebID layout: the D1 side.
//!
//! The pure rules (parser, SQL text, URL derivations) live in
//! [`nostr_bbs_core::pod_layout`] so the auth worker shares them. This module
//! is the pod worker's `D1Database` glue.
//!
//! A failed or malformed read is an `Err`, never [`Layout::Legacy`]: reading an
//! outage as "no marker" would print the wrong WebID for a JSON-LD pod.

use nostr_bbs_core::d1_helpers::{js_i64, js_str};
use nostr_bbs_core::pod_layout::{
    parse_stored_layout, Layout, StoredLayout, ENSURE_QUOTA_ROW_SQL,
    RECORD_PROFILE_LAYOUT_JSONLD_SQL, SELECT_PROFILE_LAYOUT_SQL,
};
use worker::*;

/// Interpret the row D1 returned for [`SELECT_PROFILE_LAYOUT_SQL`].
///
/// No row is `None`; a row whose `profile_layout` is JSON `null` is
/// `Some(None)` (as is a row without the key, which can only mean a SQL NULL was
/// left out); a string is `Some(Some(..))`. Any other type is an error.
pub(crate) fn stored_layout_from_row(
    row: Option<&serde_json::Value>,
) -> std::result::Result<StoredLayout, String> {
    let Some(row) = row else { return Ok(None) };
    match row.get("profile_layout") {
        // A present row always carries the selected column; if the serialiser
        // leaves a SQL NULL out instead of writing `null`, absence is NULL.
        None | Some(serde_json::Value::Null) => Ok(Some(None)),
        Some(serde_json::Value::String(s)) => Ok(Some(Some(s.clone()))),
        other => Err(format!("unexpected profile_layout column value: {other:?}")),
    }
}

/// Read the pod's row from D1.
pub(crate) async fn read_stored_layout(db: &D1Database, pubkey: &str) -> Result<StoredLayout> {
    let row = db
        .prepare(SELECT_PROFILE_LAYOUT_SQL)
        .bind(&[js_str(pubkey)])
        .map_err(|e| Error::RustError(format!("d1 bind profile_layout: {e:?}")))?
        .first::<serde_json::Value>(None)
        .await
        .map_err(|e| Error::RustError(format!("d1 read profile_layout: {e:?}")))?;
    stored_layout_from_row(row.as_ref()).map_err(Error::RustError)
}

/// The pod's recorded layout. An unknown stored value and a failed read are
/// both `Err`.
pub(crate) async fn read_layout(db: &D1Database, pubkey: &str) -> Result<Layout> {
    parse_stored_layout(read_stored_layout(db, pubkey).await?)
        .map_err(|e| Error::RustError(e.to_string()))
}

/// Propose a layout for a key that has no row: `jsonld` for a new pod, `NULL`
/// (Legacy) for a key that already holds objects. The statement is
/// `INSERT … ON CONFLICT DO NOTHING`, so it never changes an existing row, and
/// the caller reads the row back and follows whatever it says.
pub(crate) async fn propose_layout(
    db: &D1Database,
    pubkey: &str,
    layout: Layout,
    default_quota: u64,
) -> Result<()> {
    let sql = match layout {
        Layout::JsonLd => RECORD_PROFILE_LAYOUT_JSONLD_SQL,
        Layout::Legacy => ENSURE_QUOTA_ROW_SQL,
    };
    let now = (js_sys::Date::now() / 1000.0) as i64;
    db.prepare(sql)
        .bind(&[js_str(pubkey), js_i64(default_quota as i64), js_i64(now)])
        .map_err(|e| Error::RustError(format!("d1 bind record layout: {e:?}")))?
        .run()
        .await
        .map_err(|e| Error::RustError(format!("d1 run record layout: {e:?}")))?;
    Ok(())
}

/// Make sure the key has a `quota_usage` row before anything is written to or
/// deleted from its pod, so a Legacy pod can never be emptied into the state
/// "no row, nothing stored" that provisioning reads as a new pod. Never changes
/// an existing row. Fails (and the write or delete with it) rather than leaving
/// the WebID free to move.
pub(crate) async fn ensure_row(db: &D1Database, pubkey: &str, default_quota: u64) -> Result<()> {
    let now = (js_sys::Date::now() / 1000.0) as i64;
    db.prepare(ENSURE_QUOTA_ROW_SQL)
        .bind(&[js_str(pubkey), js_i64(default_quota as i64), js_i64(now)])
        .map_err(|e| Error::RustError(format!("d1 bind ensure row: {e:?}")))?
        .run()
        .await
        .map_err(|e| Error::RustError(format!("d1 run ensure row: {e:?}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn row_shapes() {
        assert_eq!(stored_layout_from_row(None), Ok(None));
        assert_eq!(
            stored_layout_from_row(Some(&json!({"profile_layout": null}))),
            Ok(Some(None))
        );
        assert_eq!(
            stored_layout_from_row(Some(&json!({"profile_layout": "jsonld"}))),
            Ok(Some(Some("jsonld".into())))
        );
        assert_eq!(stored_layout_from_row(Some(&json!({}))), Ok(Some(None)));
        assert!(stored_layout_from_row(Some(&json!({"profile_layout": 1}))).is_err());
    }

    // ---- the SQL, run against SQLite (the engine D1 is built on) --------

    use crate::pay_ledger::SCHEMA;
    use nostr_bbs_core::pod_layout::{UnknownLayout, DDL_QUOTA_USAGE_PROFILE_LAYOUT};
    use rusqlite::{params, Connection};

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        for ddl in SCHEMA {
            let _ = c.execute_batch(ddl);
        }
        c
    }

    fn stored(c: &Connection, pk: &str) -> StoredLayout {
        let row: Option<Option<String>> = c
            .query_row(SELECT_PROFILE_LAYOUT_SQL, params![pk], |r| r.get(0))
            .ok();
        row
    }

    #[test]
    fn the_column_is_added_to_a_database_that_already_holds_pods_and_they_stay_legacy() {
        // A database as it is in production today: quota_usage without the
        // column, with rows for live members.
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE quota_usage (pubkey TEXT PRIMARY KEY, \
             limit_bytes INTEGER NOT NULL DEFAULT 52428800, \
             used_bytes INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL, \
             limit_explicit INTEGER NOT NULL DEFAULT 0);\
             INSERT INTO quota_usage (pubkey, used_bytes, updated_at) VALUES ('live1', 10, 1), ('live2', 0, 1);",
        )
        .unwrap();
        c.execute_batch(DDL_QUOTA_USAGE_PROFILE_LAYOUT).unwrap();
        for pk in ["live1", "live2"] {
            assert_eq!(stored(&c, pk), Some(None), "{pk} is NULL = Legacy");
            assert_eq!(
                parse_stored_layout(stored(&c, pk)),
                Ok(Layout::Legacy),
                "{pk}"
            );
        }
        // A second run of the bootstrap fails harmlessly (duplicate column).
        assert!(c.execute_batch(DDL_QUOTA_USAGE_PROFILE_LAYOUT).is_err());
        assert_eq!(stored(&c, "live1"), Some(None));
    }

    #[test]
    fn the_full_schema_bootstrap_is_idempotent_and_adds_the_column() {
        let c = db();
        for ddl in SCHEMA {
            let _ = c.execute_batch(ddl);
        }
        assert_eq!(stored(&c, "nobody"), None, "no row, no layout");
    }

    #[test]
    fn recording_inserts_a_jsonld_row_and_never_touches_an_existing_one() {
        let c = db();
        let now = 1_700_000_000_i64;

        // New key: row created, layout jsonld, nothing used.
        c.execute(
            RECORD_PROFILE_LAYOUT_JSONLD_SQL,
            params!["new", 52_428_800_i64, now],
        )
        .unwrap();
        assert_eq!(stored(&c, "new"), Some(Some("jsonld".into())));

        // A Legacy member's row (NULL layout, bytes used) is left exactly as it is.
        c.execute(
            "INSERT INTO quota_usage (pubkey, limit_bytes, used_bytes, updated_at) \
             VALUES ('legacy', 100, 40, 5)",
            [],
        )
        .unwrap();
        c.execute(
            RECORD_PROFILE_LAYOUT_JSONLD_SQL,
            params!["legacy", 7_i64, now],
        )
        .unwrap();
        assert_eq!(stored(&c, "legacy"), Some(None), "still NULL = Legacy");
        let (limit, used): (i64, i64) = c
            .query_row(
                "SELECT limit_bytes, used_bytes FROM quota_usage WHERE pubkey = 'legacy'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((limit, used), (100, 40));

        // A recorded layout is never changed by a second record.
        c.execute(RECORD_PROFILE_LAYOUT_JSONLD_SQL, params!["new", 1_i64, now])
            .unwrap();
        assert_eq!(stored(&c, "new"), Some(Some("jsonld".into())));
    }

    #[test]
    fn the_quota_paths_never_change_the_recorded_layout() {
        let c = db();
        c.execute(
            RECORD_PROFILE_LAYOUT_JSONLD_SQL,
            params!["m", 52_428_800_i64, 1_i64],
        )
        .unwrap();
        // The reservation statement and the quota upserts name their columns.
        c.execute(
            "INSERT INTO quota_usage (pubkey, limit_bytes, used_bytes, updated_at) \
             VALUES ('m', 1, 0, 2) ON CONFLICT(pubkey) DO UPDATE SET used_bytes = used_bytes + 5, updated_at = 2",
            [],
        )
        .unwrap();
        c.execute(
            crate::quota::RESERVE_SQL,
            params!["m", 5_i64, 3_i64, 52_428_800_i64],
        )
        .unwrap();
        assert_eq!(stored(&c, "m"), Some(Some("jsonld".into())));
    }

    #[test]
    fn an_unknown_stored_value_is_an_error_not_legacy() {
        let c = db();
        c.execute(
            "INSERT INTO quota_usage (pubkey, updated_at, profile_layout) VALUES ('x', 1, 'JSONLD')",
            [],
        )
        .unwrap();
        assert_eq!(
            parse_stored_layout(stored(&c, "x")),
            Err(UnknownLayout("JSONLD".into()))
        );
    }

    #[test]
    fn ensuring_the_row_keeps_a_legacy_pod_legacy_and_never_changes_a_row() {
        let c = db();
        // A Legacy pod that never took a write: no row.
        assert_eq!(stored(&c, "legacy"), None);
        c.execute(ENSURE_QUOTA_ROW_SQL, params!["legacy", 7_i64, 1_i64])
            .unwrap();
        // Now it is "known": a NULL row, which provisioning reads as Legacy
        // even though its R2 prefix is empty after the teardown.
        assert_eq!(stored(&c, "legacy"), Some(None));
        assert_eq!(
            crate::provision::layout_of_row(stored(&c, "legacy")),
            Ok(Layout::Legacy)
        );

        // A JSON-LD pod's recorded layout and bytes are untouched.
        c.execute(
            RECORD_PROFILE_LAYOUT_JSONLD_SQL,
            params!["new", 52_428_800_i64, 1_i64],
        )
        .unwrap();
        c.execute(
            "UPDATE quota_usage SET used_bytes = 9 WHERE pubkey = 'new'",
            [],
        )
        .unwrap();
        c.execute(ENSURE_QUOTA_ROW_SQL, params!["new", 1_i64, 2_i64])
            .unwrap();
        assert_eq!(stored(&c, "new"), Some(Some("jsonld".into())));
        let used: i64 = c
            .query_row(
                "SELECT used_bytes FROM quota_usage WHERE pubkey='new'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(used, 9);
    }
}
