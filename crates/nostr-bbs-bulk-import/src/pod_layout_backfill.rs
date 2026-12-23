//! One-off, additive backfill of the pod profile-layout record.
//!
//! A pod's WebID is `…/profile/card#me` (the original layout) or
//! `…/profile/card.jsonld#me` (the JSON-LD layout). The layout is recorded in
//! the auth database's `quota_usage.profile_layout`; a row whose value is `NULL`
//! means the original layout, and the pod worker treats a key with **no row and
//! no stored objects** as a brand-new member, who gets the JSON-LD card.
//!
//! A pod that exists in R2 but has no `quota_usage` row (it never took a write,
//! or it was created on another stack) must therefore be given a `NULL` row
//! **before** the worker that understands layouts is deployed. This module turns
//! an R2 object listing into that SQL. The tool reads a text file and writes a
//! text file: it never makes a network call and never runs the SQL.
//!
//! The statements are `INSERT … ON CONFLICT (pubkey) DO NOTHING`, so applying
//! them changes no existing row, and applying them twice changes nothing.

use std::collections::BTreeSet;

/// What was found in a listing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// Pod keys (64 lower-case hex characters), sorted and de-duplicated.
    pub keys: BTreeSet<String>,
    /// Pod prefixes whose key is hex but not lower-case. A pod has one spelling,
    /// so these are reported and skipped, never rewritten.
    pub not_lower_case: BTreeSet<String>,
}

/// Collect the pod key of each listed object: the `pods/<64 hex>` that STARTS the
/// object key. The first `pods/` on a line that begins a path component is the
/// object key's start (after any listing columns such as sizes and dates, or an
/// `s3://bucket/` or URL prefix); a later `pods/` is part of the member's own
/// path (`pods/<A>/public/pods/<B>/note` is a document of A, not a pod of B) and
/// is never read.
pub fn pod_keys_from_listing(listing: &str) -> Found {
    let mut found = Found::default();
    for line in listing.lines() {
        let bytes = line.as_bytes();
        let Some(at) = line.match_indices("pods/").map(|(i, _)| i).find(|&i| {
            // `pods/` must start a path component: `mypods/<hex>` is not a pod.
            i == 0 || matches!(bytes[i - 1], b'/' | b' ' | b'\t' | b'"' | b'\'')
        }) else {
            continue;
        };
        let start = at + "pods/".len();
        let Some(pk) = line.get(start..start + 64) else {
            continue;
        };
        if !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        // Exactly 64 characters: a `/` or the end of the line follows.
        if !matches!(bytes.get(start + 64), None | Some(b'/')) {
            continue;
        }
        if pk.bytes().any(|b| b.is_ascii_uppercase()) {
            found.not_lower_case.insert(pk.to_string());
        } else {
            found.keys.insert(pk.to_string());
        }
    }
    found
}

/// The SQL for the auth database (`REPLAY_DB`): one `NULL`-layout row per key.
///
/// `limit_bytes` is the deployment's default pod quota (`POD_QUOTA_MB`), bound
/// into every row exactly as the pod worker binds it when it creates a row
/// itself, so the backfill neither raises nor lowers any member's cap.
pub fn backfill_sql(keys: &BTreeSet<String>, now: u64, limit_bytes: u64) -> String {
    let mut sql = String::from(
        "-- Auth database (REPLAY_DB). Run ONCE, BEFORE the worker that reads profile_layout is deployed.\n\
         -- Records every existing pod as a known key with a NULL layout (the original `profile/card`).\n\
         -- ON CONFLICT DO NOTHING: no existing row is changed, and a second run changes nothing.\n\
         -- Requires the quota_usage table (created by the pod worker's boot schema, or auth migration 0006's table).\n",
    );
    for pk in keys {
        debug_assert!(pk.len() == 64 && pk.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        sql.push_str(&format!(
            "INSERT INTO quota_usage (pubkey, limit_bytes, updated_at) VALUES ('{pk}', {limit_bytes}, {now}) ON CONFLICT (pubkey) DO NOTHING;\n"
        ));
    }
    sql
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

    #[test]
    fn collects_one_key_per_pod_from_assorted_listing_shapes() {
        let listing = format!(
            "pods/{A}/\n\
             pods/{A}/profile/card\n\
             2026-01-01 10:00:00   123 pods/{B}/media/a.png\n\
             s3://bucket/pods/{B}/private/x\n\
             https://r2.example/pods/{A}/.acl\n\
             pods/{A}\n"
        );
        let f = pod_keys_from_listing(&listing);
        assert_eq!(f.keys, BTreeSet::from([A.to_string(), B.to_string()]));
        assert!(f.not_lower_case.is_empty());
    }

    #[test]
    fn a_nested_pods_path_is_a_document_of_the_outer_pod_only() {
        let f = pod_keys_from_listing(&format!(
            "pods/{A}/public/pods/{B}/note\n12 2026-01-01 pods/{A}/x/pods/{B}/\ns3://bkt/pods/{A}/pods/{B}/y\n"
        ));
        assert_eq!(f.keys, BTreeSet::from([A.to_string()]));
    }

    #[test]
    fn ignores_what_is_not_a_pod_prefix() {
        let f = pod_keys_from_listing(&format!(
            "mypods/{A}/x\npods/{}/x\npods/{A}extra/x\nother/pods\npods/\n",
            &A[..63]
        ));
        assert!(f.keys.is_empty(), "{f:?}");
    }

    #[test]
    fn upper_case_keys_are_reported_and_skipped_never_rewritten() {
        let up = A.to_ascii_uppercase();
        let f = pod_keys_from_listing(&format!("pods/{up}/profile/card\npods/{B}/\n"));
        assert_eq!(f.keys, BTreeSet::from([B.to_string()]));
        assert_eq!(f.not_lower_case, BTreeSet::from([up]));
    }

    #[test]
    fn the_sql_is_additive_idempotent_and_runs_against_sqlite() {
        let keys = BTreeSet::from([A.to_string(), B.to_string()]);
        let sql = backfill_sql(&keys, 1_700_000_000, 10_485_760);
        assert_eq!(sql.matches("ON CONFLICT (pubkey) DO NOTHING").count(), 2);
        assert!(!sql.contains("UPDATE") && !sql.contains("DELETE") && !sql.contains("DROP"));

        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE quota_usage (pubkey TEXT PRIMARY KEY, \
             limit_bytes INTEGER NOT NULL DEFAULT 52428800, used_bytes INTEGER NOT NULL DEFAULT 0, \
             updated_at INTEGER NOT NULL, limit_explicit INTEGER NOT NULL DEFAULT 0, profile_layout TEXT);",
        )
        .unwrap();
        // A pod that already has a row (with data) and a JSON-LD pod.
        c.execute(
            "INSERT INTO quota_usage (pubkey, used_bytes, updated_at) VALUES (?1, 77, 5)",
            [A],
        )
        .unwrap();
        c.execute(
            "INSERT INTO quota_usage (pubkey, updated_at, profile_layout) VALUES ('cc', 5, 'jsonld')",
            [],
        )
        .unwrap();
        c.execute_batch(&sql).unwrap();
        c.execute_batch(&sql).unwrap(); // idempotent
        let get = |pk: &str| -> (i64, i64, Option<String>) {
            c.query_row(
                "SELECT used_bytes, updated_at, profile_layout FROM quota_usage WHERE pubkey=?1",
                [pk],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        assert_eq!(get(A), (77, 5, None), "an existing row is untouched");
        assert_eq!(get(B), (0, 1_700_000_000, None), "a new NULL row");
        let limit: i64 = c
            .query_row(
                "SELECT limit_bytes FROM quota_usage WHERE pubkey=?1",
                [B],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(limit, 10_485_760, "the deployment's default quota is bound");
        assert_eq!(get("cc").2.as_deref(), Some("jsonld"));
        let n: i64 = c
            .query_row("SELECT count(*) FROM quota_usage", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 3);
    }
}
