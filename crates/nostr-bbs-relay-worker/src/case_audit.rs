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
//! decision (runbook `docs/runbooks/governance-case-squats.md`).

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
    json_response(
        env,
        &json!({ "cases": cases, "limit": limit, "truncated": truncated }),
        200,
    )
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
    fn the_query_only_reads() {
        let sql = UNREGISTERED_CASES_SQL.trim_start().to_ascii_uppercase();
        assert!(sql.starts_with("SELECT"));
        for verb in ["INSERT", "UPDATE", "DELETE", "DROP", "ALTER"] {
            assert!(!sql.contains(verb), "{verb}");
        }
    }
}
