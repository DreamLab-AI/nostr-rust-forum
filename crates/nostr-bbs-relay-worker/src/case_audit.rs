//! Read-only audit of governance cases opened by a key that is not an active
//! registered agent.
//!
//! A case outside the kanban namespace is a governance case, and since the
//! kanban namespace rule (`cde42ae6`) only an active `agent_registry` key may
//! open one. A case whose `created_by` is not such a key was opened before
//! that rule (a member's kanban-shaped request that took a governance id,
//! KF-39), or by an agent that has since been deactivated. Either way, a
//! decision on it binds to that author's request, and an agent that later
//! asks for the same id is refused (`blocked: case_held_by_another_request`).
//!
//! `GET /api/admin/governance/unregistered-cases` (NIP-98, admin only) lists
//! them. It changes nothing: what to do with each case is the operator's
//! decision (runbook `docs/runbooks/governance-case-ownership.md`).
//!
//! The same route reports the per-agent case-id namespace (ADR-2024 option 2,
//! `relay_do::case_namespace`) under `namespace`:
//!
//! - `mode`: the `GOVERNANCE_CASE_NAMESPACE` phase the relay runs.
//! - `outsideCreatorPrefix`: cases outside the kanban namespace opened by an
//!   active registered agent whose id is not inside that agent's prefix, or
//!   whose agent has no prefix (`reason`: `outside` or `unassigned`). These are
//!   the cases the `warn` phase admitted with a warning (and any opened before
//!   the prefix was assigned); under `enforce` no new one appears.
//! - `squatted`: cases whose id falls inside an agent's assigned prefix but
//!   whose creator is a different key. A case opened before enforcement keeps
//!   its creator; this list is how an operator finds them.
//! - `counts`: the size of each list, uncapped. The warnings are counted from
//!   the stored rows rather than a counter, so the count survives isolates.

use nostr_bbs_core::d1_helpers::{js_f64, js_str};
use serde_json::json;
use worker::{Env, Request, Response, Result};

use crate::auth;
use crate::cors::json_response;

/// Cases outside the kanban namespace whose creator is not an active
/// registered agent. `registry` is `absent` (no `agent_registry` row) or
/// `inactive`. Binds `?1` the kanban namespace prefix, `?2` the row limit.
///
/// The namespace test is a byte prefix comparison, as
/// `nostr_bbs_core::kanban_namespace_refusal` makes it; `LIKE` would be
/// case-insensitive and would read `_` as a wildcard.
pub(crate) const UNREGISTERED_CASES_SQL: &str = "SELECT c.id, c.category, c.state, \
     c.created_by, c.nostr_event_id, c.created_at, c.title, \
     CASE WHEN a.pubkey IS NULL THEN 'absent' ELSE 'inactive' END AS registry \
     FROM broker_cases c LEFT JOIN agent_registry a ON a.pubkey = c.created_by \
     WHERE substr(c.id, 1, length(?1)) <> ?1 \
       AND (a.pubkey IS NULL OR a.active <> 1) \
     ORDER BY c.created_at, c.id \
     LIMIT ?2";

/// Cases outside the kanban namespace, opened by an active registered agent,
/// whose id is not inside that agent's case-id prefix (`reason` `outside`) or
/// whose agent has no prefix (`unassigned`). Binds `?1` the kanban namespace
/// prefix, `?2` the row limit. Byte-prefix comparisons throughout, as the
/// relay's rule makes them.
pub(crate) const OUTSIDE_CREATOR_PREFIX_SQL: &str = "SELECT c.id, c.state, c.created_by, \
     c.nostr_event_id, c.created_at, a.case_prefix, \
     CASE WHEN a.case_prefix IS NULL OR a.case_prefix = '' THEN 'unassigned' ELSE 'outside' END AS reason \
     FROM broker_cases c JOIN agent_registry a ON a.pubkey = c.created_by AND a.active = 1 \
     WHERE substr(c.id, 1, length(?1)) <> ?1 \
       AND (a.case_prefix IS NULL OR a.case_prefix = '' \
            OR substr(c.id, 1, length(a.case_prefix)) <> a.case_prefix) \
     ORDER BY c.created_at, c.id \
     LIMIT ?2";

/// Cases whose id falls inside an agent's assigned prefix but whose creator
/// is a different key (the prefix's agent need not be active: the prefix is
/// still its). Binds `?1` the row limit.
pub(crate) const SQUATTED_CASES_SQL: &str = "SELECT c.id, c.state, c.created_by, \
     c.nostr_event_id, c.created_at, o.pubkey AS prefix_owner, o.case_prefix \
     FROM broker_cases c JOIN agent_registry o \
       ON o.case_prefix IS NOT NULL AND o.case_prefix <> '' \
      AND substr(c.id, 1, length(o.case_prefix)) = o.case_prefix \
     WHERE lower(c.created_by) <> lower(o.pubkey) \
     ORDER BY c.created_at, c.id \
     LIMIT ?1";

/// The uncapped size of each namespace list. Binds `?1` the kanban prefix.
pub(crate) const NAMESPACE_COUNTS_SQL: &str = "SELECT \
     (SELECT count(*) FROM broker_cases c JOIN agent_registry a \
        ON a.pubkey = c.created_by AND a.active = 1 \
      WHERE substr(c.id, 1, length(?1)) <> ?1 \
        AND (a.case_prefix IS NULL OR a.case_prefix = '')) AS unassigned, \
     (SELECT count(*) FROM broker_cases c JOIN agent_registry a \
        ON a.pubkey = c.created_by AND a.active = 1 \
      WHERE substr(c.id, 1, length(?1)) <> ?1 \
        AND a.case_prefix IS NOT NULL AND a.case_prefix <> '' \
        AND substr(c.id, 1, length(a.case_prefix)) <> a.case_prefix) AS outside, \
     (SELECT count(*) FROM broker_cases c JOIN agent_registry o \
        ON o.case_prefix IS NOT NULL AND o.case_prefix <> '' \
       AND substr(c.id, 1, length(o.case_prefix)) = o.case_prefix \
      WHERE lower(c.created_by) <> lower(o.pubkey)) AS squatted";

/// Default and maximum number of rows one request returns.
pub(crate) const DEFAULT_LIMIT: u32 = 200;
pub(crate) const MAX_LIMIT: u32 = 1000;

/// The row limit a `limit` query parameter asks for, bounded.
pub(crate) fn row_limit(raw: Option<&str>) -> u32 {
    raw.and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, MAX_LIMIT)
}

#[derive(serde::Deserialize)]
struct Row {
    id: String,
    category: String,
    state: String,
    created_by: String,
    nostr_event_id: Option<String>,
    created_at: f64,
    title: String,
    registry: String,
}

#[derive(serde::Deserialize)]
struct OutsideRow {
    id: String,
    state: String,
    created_by: String,
    nostr_event_id: Option<String>,
    created_at: f64,
    case_prefix: Option<String>,
    reason: String,
}

#[derive(serde::Deserialize)]
struct SquattedRow {
    id: String,
    state: String,
    created_by: String,
    nostr_event_id: Option<String>,
    created_at: f64,
    prefix_owner: String,
    case_prefix: String,
}

#[derive(serde::Deserialize)]
struct CountsRow {
    unassigned: f64,
    outside: f64,
    squatted: f64,
}

/// `GET /api/admin/governance/unregistered-cases?limit=200`
pub async fn handle_list(req: &Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let auth_header = req.headers().get("Authorization").ok().flatten();
    if let Err((body, status)) =
        auth::require_nip98_admin(auth_header.as_deref(), url.as_str(), "GET", None, env).await
    {
        return json_response(env, &body, status);
    }
    let limit = row_limit(
        url.query_pairs()
            .find(|(k, _)| k == "limit")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
    );
    let db = env.d1("DB")?;
    let result = db
        .prepare(UNREGISTERED_CASES_SQL)
        .bind(&[
            js_str(nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX),
            js_f64(f64::from(limit)),
        ])?
        .all()
        .await?;
    let rows: Vec<Row> = result.results()?;
    let cases: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "category": r.category,
                "state": r.state,
                "createdBy": r.created_by,
                "requestEventId": r.nostr_event_id,
                "createdAt": r.created_at as u64,
                "title": r.title,
                "registry": r.registry,
            })
        })
        .collect();
    let truncated = cases.len() as u32 >= limit;

    let mode = crate::relay_do::case_namespace_mode_var(
        env.var(crate::relay_do::GOVERNANCE_CASE_NAMESPACE_VAR)
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
    );
    // Review r13 (R13-9): these read `agent_registry.case_prefix`. On a
    // database whose schema pass has not added it, the namespace audit says
    // so and the `cases` list above is still served.
    let namespace = match namespace_audit(&db, limit).await {
        Ok((outside, squatted, counts)) => json!({
            "mode": mode.as_str(),
            "outsideCreatorPrefix": outside.iter().map(|r| json!({
                "id": r.id,
                "state": r.state,
                "createdBy": r.created_by,
                "requestEventId": r.nostr_event_id,
                "createdAt": r.created_at as u64,
                "creatorPrefix": r.case_prefix,
                "reason": r.reason,
            })).collect::<Vec<_>>(),
            "squatted": squatted.iter().map(|r| json!({
                "id": r.id,
                "state": r.state,
                "createdBy": r.created_by,
                "requestEventId": r.nostr_event_id,
                "createdAt": r.created_at as u64,
                "prefixOwner": r.prefix_owner,
                "prefix": r.case_prefix,
            })).collect::<Vec<_>>(),
            "counts": counts.map(|c| json!({
                "unassigned": c.unassigned as u64,
                "outside": c.outside as u64,
                "squatted": c.squatted as u64,
            })),
            "truncated": outside.len() as u32 >= limit || squatted.len() as u32 >= limit,
        }),
        Err(e) => json!({
            "mode": mode.as_str(),
            "error": format!("namespace audit unavailable (is agent_registry.case_prefix missing?): {e}"),
        }),
    };
    json_response(
        env,
        &json!({
            "cases": cases,
            "limit": limit,
            "truncated": truncated,
            "namespace": namespace,
        }),
        200,
    )
}

/// The three namespace reads of [`handle_list`].
async fn namespace_audit(
    db: &worker::D1Database,
    limit: u32,
) -> Result<(Vec<OutsideRow>, Vec<SquattedRow>, Option<CountsRow>)> {
    let kanban = js_str(nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX);
    let outside: Vec<OutsideRow> = db
        .prepare(OUTSIDE_CREATOR_PREFIX_SQL)
        .bind(&[kanban.clone(), js_f64(f64::from(limit))])?
        .all()
        .await?
        .results()?;
    let squatted: Vec<SquattedRow> = db
        .prepare(SQUATTED_CASES_SQL)
        .bind(&[js_f64(f64::from(limit))])?
        .all()
        .await?
        .results()?;
    let counts = db
        .prepare(NAMESPACE_COUNTS_SQL)
        .bind(&[kanban])?
        .first::<CountsRow>(None)
        .await?;
    Ok((outside, squatted, counts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_do::receipts::test_support::{governance_db, seed_case};
    use rusqlite::Connection;

    const AGENT: &str = "agent-active";
    const RETIRED: &str = "agent-retired";
    const MEMBER: &str = "member";

    fn db() -> Connection {
        let conn = governance_db();
        let registry = crate::ENSURE_CREATE_STMTS
            .iter()
            .find(|s| s.starts_with("CREATE TABLE IF NOT EXISTS agent_registry"))
            .expect("the schema pass creates agent_registry");
        conn.execute(registry, []).unwrap();
        for (pk, active) in [(AGENT, 1), (RETIRED, 0)] {
            conn.execute(
                "INSERT INTO agent_registry (pubkey, name, registered_by, registered_at, active) \
                 VALUES (?1, ?1, 'admin', 1, ?2)",
                rusqlite::params![pk, active],
            )
            .unwrap();
        }
        conn
    }

    fn listed(conn: &Connection, limit: u32) -> Vec<(String, String)> {
        let mut st = conn.prepare(UNREGISTERED_CASES_SQL).unwrap();
        st.query_map(
            rusqlite::params![nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX, limit],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(7)?)),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    #[test]
    fn lists_governance_cases_not_opened_by_an_active_registered_agent() {
        let conn = db();
        seed_case(&conn, "vc-elev-golden", "open", MEMBER, None);
        seed_case(&conn, "vc-elev-retired", "open", RETIRED, None);
        seed_case(&conn, "vc-elev-agent", "open", AGENT, None);
        seed_case(&conn, "kanban-approval:abc", "open", MEMBER, None);
        assert_eq!(
            listed(&conn, DEFAULT_LIMIT),
            vec![
                ("vc-elev-golden".to_string(), "absent".to_string()),
                ("vc-elev-retired".to_string(), "inactive".to_string()),
            ]
        );
    }

    #[test]
    fn the_namespace_test_is_an_exact_prefix_not_a_like_pattern() {
        let conn = db();
        // Differently cased: outside the namespace (the relay's rule is
        // byte-exact), so listed; LIKE would have hidden it.
        seed_case(&conn, "Kanban-Approval:abc", "open", MEMBER, None);
        // `_` where the prefix has `-`: LIKE would read it as a wildcard.
        seed_case(&conn, "kanban_approval:abc", "open", MEMBER, None);
        let ids: Vec<String> = listed(&conn, DEFAULT_LIMIT)
            .into_iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(ids, ["Kanban-Approval:abc", "kanban_approval:abc"]);
    }

    #[test]
    fn decided_cases_are_listed_too_and_the_limit_is_bounded() {
        let conn = db();
        seed_case(&conn, "a", "approved", MEMBER, None);
        seed_case(&conn, "b", "open", MEMBER, None);
        assert_eq!(listed(&conn, 1).len(), 1);
        assert_eq!(listed(&conn, DEFAULT_LIMIT).len(), 2);
        assert_eq!(row_limit(None), DEFAULT_LIMIT);
        assert_eq!(row_limit(Some("0")), 1);
        assert_eq!(row_limit(Some("99999")), MAX_LIMIT);
        assert_eq!(row_limit(Some("x")), DEFAULT_LIMIT);
    }

    #[test]
    fn the_queries_only_read() {
        for sql in [
            UNREGISTERED_CASES_SQL,
            OUTSIDE_CREATOR_PREFIX_SQL,
            SQUATTED_CASES_SQL,
            NAMESPACE_COUNTS_SQL,
        ] {
            let sql = sql.trim_start().to_ascii_uppercase();
            assert!(sql.starts_with("SELECT"));
            for verb in ["INSERT", "UPDATE", "DELETE", "DROP", "ALTER"] {
                assert!(!sql.contains(verb), "{verb}");
            }
        }
    }

    /// The registry with the prefix column, VisionClaw (`vc-`), a second
    /// agent (`jj-`) and an agent with no prefix.
    fn namespace_db() -> Connection {
        let conn = db();
        conn.execute(crate::relay_do::AGENT_PANEL_ADDRESS_ALTER_SQL, [])
            .unwrap();
        conn.execute(crate::relay_do::AGENT_CASE_PREFIX_ALTER_SQL, [])
            .unwrap();
        for (pk, prefix) in [
            ("visionclaw", Some("vc-")),
            ("jj", Some("jj-")),
            (AGENT, None),
        ] {
            conn.execute(
                "INSERT OR REPLACE INTO agent_registry \
                 (pubkey, name, registered_by, registered_at, active, case_prefix) \
                 VALUES (?1, ?1, 'admin', 1, 1, ?2)",
                rusqlite::params![pk, prefix],
            )
            .unwrap();
        }
        conn
    }

    fn outside(conn: &Connection) -> Vec<(String, String)> {
        let mut st = conn.prepare(OUTSIDE_CREATOR_PREFIX_SQL).unwrap();
        st.query_map(
            rusqlite::params![nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX, DEFAULT_LIMIT],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(6)?)),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn squatted(conn: &Connection) -> Vec<(String, String, String)> {
        let mut st = conn.prepare(SQUATTED_CASES_SQL).unwrap();
        st.query_map(rusqlite::params![DEFAULT_LIMIT], |r| {
            Ok((r.get(0)?, r.get(2)?, r.get(5)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    fn counts(conn: &Connection) -> (i64, i64, i64) {
        conn.query_row(
            NAMESPACE_COUNTS_SQL,
            [nostr_bbs_core::KANBAN_APPROVAL_D_PREFIX],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    #[test]
    fn lists_cases_outside_their_creators_prefix_and_counts_them() {
        let conn = namespace_db();
        seed_case(&conn, "vc-elev-own", "open", "visionclaw", None);
        seed_case(&conn, "vc-elev-taken", "open", "jj", None);
        seed_case(&conn, "jj-own", "open", "jj", None);
        seed_case(&conn, "urn:x", "open", AGENT, None);
        seed_case(&conn, "kanban-approval:abc", "open", MEMBER, None);
        seed_case(&conn, "vc-elev-by-member", "open", MEMBER, None);
        assert_eq!(
            outside(&conn),
            vec![
                ("urn:x".to_string(), "unassigned".to_string()),
                ("vc-elev-taken".to_string(), "outside".to_string()),
            ]
        );
        assert_eq!(counts(&conn), (1, 1, 2));
    }

    /// A case whose id falls inside an agent's prefix but whose creator is a
    /// different key: an agent's or a member's, active or not, and whatever
    /// its state. The prefix holder's own cases are not listed.
    #[test]
    fn lists_cases_inside_an_agents_prefix_opened_by_another_key() {
        let conn = namespace_db();
        seed_case(&conn, "vc-elev-own", "open", "visionclaw", None);
        seed_case(&conn, "vc-elev-taken", "approved", "jj", None);
        seed_case(&conn, "vc-decelev-by-member", "open", MEMBER, None);
        seed_case(&conn, "vc-elev-retired", "open", RETIRED, None);
        seed_case(&conn, "VC-elev-cased", "open", "jj", None);
        let rows = squatted(&conn);
        let ids: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(
            ids,
            ["vc-decelev-by-member", "vc-elev-retired", "vc-elev-taken"]
        );
        assert!(rows.iter().all(|r| r.2 == "visionclaw"));
        // A case is not hidden from the unregistered list by the prefix one.
        assert_eq!(
            listed(&conn, DEFAULT_LIMIT)
                .into_iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            ["vc-decelev-by-member", "vc-elev-retired"]
        );
    }
}
