//! Private admin organisation only. No public aliases or access changes.
use crate::admin::{canonical_url, require_active_admin};
use crate::http::{error_json, json_response};
use nostr_bbs_core::d1_helpers::js_str;
use serde::Deserialize;
use serde_json::json;
use worker::{Env, Response, Result};

pub const CREATE: &str = "CREATE TABLE IF NOT EXISTS admin_user_groups (
    member TEXT PRIMARY KEY, leader TEXT NOT NULL CHECK (member<>leader))";
// A single statement links the entire selection or none of it. Recheck
// membership of every group here in case another admin changed it meanwhile.
const LINK: &str = "INSERT INTO admin_user_groups(member,leader)
    SELECT value,?2 FROM json_each(?1)
    WHERE ?2 NOT IN (SELECT value FROM json_each(?1))
      AND NOT EXISTS (SELECT 1 FROM admin_user_groups
          WHERE member=?2 OR member IN (SELECT value FROM json_each(?1))
          OR leader IN (SELECT value FROM json_each(?1)))";
const UNLINK: &str = "DELETE FROM admin_user_groups WHERE member=?1 AND leader=?2";
const ACTIVE: &str = "SELECT count(*) AS n FROM whitelist
    WHERE (expires_at IS NULL OR expires_at > unixepoch())
    AND (pubkey=?2 OR pubkey IN (SELECT value FROM json_each(?1)))";

#[derive(Deserialize)]
struct Change {
    // Older clients and single-key removal use member.
    member: Option<String>,
    members: Option<Vec<String>>,
    leader: String,
    remove: bool,
}

impl Change {
    fn validated(self) -> Option<(Vec<String>, String, bool)> {
        use nostr_bbs_core::nip98::is_canonical_pubkey;
        let members = match (self.member, self.members) {
            (Some(key), None) => vec![key],
            (None, Some(keys)) => keys,
            _ => return None,
        };
        let mut seen = std::collections::HashSet::new();
        if members.is_empty()
            || (self.remove && members.len() != 1)
            || !is_canonical_pubkey(&self.leader)
            || members
                .iter()
                .any(|key| key == &self.leader || !is_canonical_pubkey(key) || !seen.insert(key))
        {
            return None;
        }
        Some((members, self.leader, self.remove))
    }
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
    if let Err((body, status)) = require_active_admin(header, &url, "POST", Some(body), env).await {
        return json_response(env, &body, status);
    }
    let Some((members, leader, remove)) = serde_json::from_slice::<Change>(body)
        .ok()
        .and_then(Change::validated)
    else {
        return error_json(
            env,
            "Choose distinct member keys and one primary account",
            400,
        );
    };
    let input = if remove {
        members[0].clone()
    } else {
        json!(members).to_string()
    };
    let keys = [js_str(&input), js_str(&leader)];
    if !remove {
        let count = env
            .d1("RELAY_DB")?
            .prepare(ACTIVE)
            .bind(&keys)?
            .first::<i32>(Some("n"))
            .await?;
        if count != Some(members.len() as i32 + 1) {
            return error_json(env, "All keys must be on the active whitelist", 409);
        }
    }
    let result = env
        .d1("DB")?
        .prepare(if remove { UNLINK } else { LINK })
        .bind(&keys)?
        .run()
        .await?;
    if result.meta()?.and_then(|m| m.changes) != Some(members.len() as _) {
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
        assert_eq!(
            db.execute(LINK, [json!([member]).to_string().as_str(), leader])
                .unwrap(),
            expected
        );
    }
    assert_eq!(db.execute(UNLINK, ["a", "d"]).unwrap(), 0);
    assert_eq!(db.execute(UNLINK, ["a", "b"]).unwrap(), 1);
    assert_eq!(db.execute(LINK, [r#"["a"]"#, "d"]).unwrap(), 1);
}

#[test]
fn group_selection_is_atomic_and_requires_active_accounts() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(CREATE).unwrap();
    db.execute_batch(
        "CREATE TABLE whitelist(pubkey TEXT PRIMARY KEY, expires_at INTEGER);
        INSERT INTO whitelist VALUES ('a',NULL), ('b',NULL), ('c',1);",
    )
    .unwrap();
    let count: i32 = db
        .query_row(ACTIVE, [r#"["a","c"]"#, "b"], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(db.execute(LINK, [r#"["a","b"]"#, "c"]).unwrap(), 2);
    for members in [r#"["d","a"]"#, r#"["d","c"]"#] {
        assert_eq!(db.execute(LINK, [members, "e"]).unwrap(), 0);
    }
    assert_eq!(db.execute(LINK, [r#"["d"]"#, "c"]).unwrap(), 1);
}

#[test]
fn validate_old_and_new_group_requests() {
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let valid = |v| {
        serde_json::from_value::<Change>(v)
            .unwrap()
            .validated()
            .is_some()
    };
    assert!(valid(json!({"member":a,"leader":b,"remove":false})));
    assert!(valid(json!({"members":[a],"leader":b,"remove":false})));
    for keys in [json!([]), json!([a, a]), json!([a, b]), json!(["invalid"])] {
        assert!(!valid(json!({"members":keys,"leader":b,"remove":false})));
    }
}
