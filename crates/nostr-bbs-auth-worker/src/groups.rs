//! Private admin organisation only. No public aliases or access changes.
use crate::admin::{canonical_url, require_admin};
use crate::http::{error_json, json_response};
use nostr_bbs_core::d1_helpers::js_str;
use serde::Deserialize;
use serde_json::json;
use worker::{Env, Response, Result};

pub const CREATE: &str = "CREATE TABLE IF NOT EXISTS admin_user_groups (
    member TEXT PRIMARY KEY, leader TEXT NOT NULL CHECK (member<>leader))";
const LINK: &str = "INSERT OR IGNORE INTO admin_user_groups(member,leader)
    SELECT ?1,?2 WHERE ?1<>?2 AND NOT EXISTS (
        SELECT 1 FROM admin_user_groups WHERE member=?2 OR leader=?1)";
const UNLINK: &str = "DELETE FROM admin_user_groups WHERE member=?1 AND leader=?2";

#[derive(Deserialize)]
struct Change {
    member: String,
    leader: String,
    remove: bool,
}

pub async fn list(env: &Env) -> Result<Vec<serde_json::Value>> {
    env.d1("DB")?
        .prepare("SELECT member,leader FROM admin_user_groups")
        .all()
        .await?
        .results()
}

pub async fn change(
    body: &[u8],
    header: Option<&str>,
    env: &Env,
    origin: &str,
) -> Result<Response> {
    let url = canonical_url(origin, "/api/admin/user-groups");
    if let Err((body, status)) = require_admin(header, &url, "POST", Some(body), env).await {
        return json_response(env, &body, status);
    }
    let Ok(Change {
        member,
        leader,
        remove,
    }) = serde_json::from_slice(body)
    else {
        return error_json(env, "Invalid group", 400);
    };
    let keys = [js_str(&member), js_str(&leader)];
    if member == leader
        || [&member, &leader].iter().any(|key| {
            key.len() != 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    {
        return error_json(env, "Choose two different member keys", 400);
    }
    if !remove {
        let count = env
            .d1("RELAY_DB")?
            .prepare("SELECT count(*) AS n FROM whitelist WHERE pubkey IN (?1,?2)")
            .bind(&keys)?
            .first::<i32>(Some("n"))
            .await?;
        if count != Some(2) {
            return error_json(env, "Both keys must be on the whitelist", 409);
        }
    }
    let result = env
        .d1("DB")?
        .prepare(if remove { UNLINK } else { LINK })
        .bind(&keys)?
        .run()
        .await?;
    if result.meta()?.and_then(|m| m.changes) != Some(1) {
        return error_json(
            env,
            "Group changed or already linked. Refresh the member list.",
            409,
        );
    }
    json_response(env, &json!({"ok":true}), 200)
}

#[test]
fn groups_allow_siblings_but_never_chains_or_silent_reassignment() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(CREATE).unwrap();
    for (member, leader, expected) in [
        ("a", "b", 1),
        ("c", "b", 1),
        ("a", "d", 0),
        ("b", "a", 0),
        ("b", "d", 0),
        ("d", "a", 0),
        ("d", "d", 0),
    ] {
        assert_eq!(db.execute(LINK, [member, leader]).unwrap(), expected);
    }
    assert_eq!(db.execute(UNLINK, ["a", "d"]).unwrap(), 0);
    assert_eq!(db.execute(UNLINK, ["a", "b"]).unwrap(), 1);
    assert_eq!(db.execute(LINK, ["a", "d"]).unwrap(), 1);
}
