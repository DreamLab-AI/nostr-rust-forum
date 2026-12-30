//! Reversible section-local topic groups. The relay owns the index, never
//! modifies a signed post and never needs a zone key.
use super::{section_stats as stats, writes_closed, NostrRelayDO};
use crate::{auth, trust::admin_refusal, zone_config::ZoneConfig};
use nostr_bbs_core::admin_standing::LOOKUP_FAILED_REASON;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const INVALID: &str = "invalid: choose 2 to 8 different, unmerged topics from this section";
const BUSY: &str = "error: could not save or load topic groups. Refresh and try again";
const STALE: &str = "conflict: topic groups changed. Refresh and try again";
const ADMIN_REQUIRED: &str = "restricted: administrator required";
const LIMIT: usize = 32;
const MAX_BYTES: usize = 48 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Groups {
    revision: u64,
    groups: Vec<Group>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Group {
    // Primary first. Each vector contains the selected ID and its sealed aliases.
    pub roots: Vec<Vec<String>>,
    title: String,
    epoch: Option<u32>,
    author: String,
    since: u64,
}
impl Groups {
    pub fn primary(&self, id: &str) -> Option<&Group> {
        self.groups
            .iter()
            .find(|g| g.roots[0].iter().any(|k| k == id))
    }
    fn add(&mut self, g: Group) -> Result<(), &'static str> {
        let mut ids = std::collections::HashSet::new();
        if !(2..=8).contains(&g.roots.len())
            || g.roots.iter().any(Vec::is_empty)
            || g.roots.iter().flatten().any(|id| {
                !ids.insert(id)
                    || self
                        .groups
                        .iter()
                        .any(|old| old.roots.iter().flatten().any(|k| k == id))
            })
        {
            return Err(INVALID);
        }
        if self.groups.len() >= LIMIT {
            return Err("restricted: section merge limit reached");
        }
        self.groups.push(g);
        Ok(())
    }
    fn undo(&mut self, primary: &str) -> Result<(), &'static str> {
        let i = self
            .groups
            .iter()
            .position(|g| g.roots[0].iter().any(|id| id == primary))
            .ok_or(STALE)?;
        self.groups.remove(i);
        Ok(())
    }
}

fn key(channel: &str) -> String {
    format!("topic-groups:v1:{channel}")
}
impl NostrRelayDO {
    pub(super) async fn groups_for(&self, channel: &str) -> Result<Groups, &'static str> {
        let raw = self
            .state
            .storage()
            .get::<String>(&key(channel))
            .await
            .map_err(|_| BUSY)?;
        raw.map(|s| serde_json::from_str(&s).map_err(|_| BUSY))
            .unwrap_or(Ok(Groups::default()))
    }

    async fn change_groups(
        &self,
        channel: &str,
        body: &Value,
        author: &str,
        encrypted: bool,
    ) -> Result<Groups, &'static str> {
        let closed = self
            .env
            .var(writes_closed::WRITES_CLOSED_VAR)
            .ok()
            .map(|v| v.to_string());
        if writes_closed::writes_closed_reason(closed.as_deref()).is_some() {
            return Err("restricted: relay is read only");
        }
        match auth::is_admin(author, &self.env).await {
            Ok(true) => {}
            Ok(false) => return Err(ADMIN_REQUIRED),
            Err(_) => return Err(LOOKUP_FAILED_REASON),
        }
        // A title and a merge are read by all, as a post is.
        if let Some(refusal) = admin_refusal(author, None, &self.env).await {
            return Err(refusal);
        }
        let mut state = self.groups_for(channel).await?;
        if body["revision"].as_u64() != Some(state.revision) {
            return Err(STALE);
        }
        match body["op"].as_str() {
            Some("undo") => state.undo(body["primary"].as_str().ok_or(INVALID)?)?,
            Some("merge") => {
                let requested = body["roots"]
                    .as_array()
                    .filter(|v| (2..=8).contains(&v.len()))
                    .ok_or(INVALID)?;
                let title = body["title"].as_str().unwrap_or("").trim().to_owned();
                let epoch = body["epoch"].as_u64().and_then(|n| u32::try_from(n).ok());
                if !title.is_empty()
                    && (title.len() > 2048
                        || encrypted != epoch.is_some()
                        || (!encrypted && title.chars().count() > 150)
                        || title.chars().any(char::is_control))
                {
                    return Err("invalid: check title length and zone encryption");
                }
                let mut roots = Vec::new();
                for id in requested {
                    let id = id.as_str().ok_or(INVALID)?;
                    if id.len() != 64
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    {
                        return Err(INVALID);
                    }
                    let mut aliases = self.merge_root(channel, id).await?;
                    aliases.sort_by_key(|alias| alias != id);
                    roots.push(aliases);
                }
                state.add(Group {
                    roots,
                    title,
                    epoch,
                    author: author.into(),
                    since: auth::js_now_secs(),
                })?;
            }
            _ => return Err(INVALID),
        }
        state.revision += 1;
        let raw = serde_json::to_string(&state).map_err(|_| BUSY)?;
        if raw.len() > MAX_BYTES {
            return Err("restricted: section merge index full");
        }
        self.state
            .storage()
            .put(&key(channel), raw)
            .await
            .map_err(|_| BUSY)?;
        Ok(state)
    }
    pub(super) async fn handle_groups(
        &self,
        session_id: u64,
        ip: &str,
        ws: &worker::WebSocket,
        id: &str,
        body: &Value,
    ) {
        if !self.check_rate_limit(ip) {
            return Self::send_closed(ws, id, stats::REFUSE_RATE);
        }
        let Some(channel) = stats::requested_channel(body) else {
            return Self::send_closed(ws, id, stats::REFUSE_INVALID);
        };
        let pk = self
            .sessions
            .borrow()
            .get(&session_id)
            .and_then(|s| s.authed_pubkey.clone());
        let zones = ZoneConfig::load(&self.env);
        let ctx = self.resolve_viewer_context(pk.clone()).await;
        let lookup = self.cached_channel_zone(&channel, &zones).await;
        if let stats::Admission::Refuse(reason) = stats::admission(&lookup, &zones, &ctx) {
            return Self::send_closed(ws, id, reason);
        }
        let result = if body["op"] == "list" {
            self.groups_for(&channel).await
        } else {
            let Some(author) = pk else {
                return Self::send_closed(ws, id, ADMIN_REQUIRED);
            };
            // The remembered flag also says no when it could not be looked up.
            if !ctx.is_admin {
                match auth::is_admin(&author, &self.env).await {
                    Ok(true) => {}
                    Ok(false) => return Self::send_closed(ws, id, ADMIN_REQUIRED),
                    Err(_) => return Self::send_closed(ws, id, LOOKUP_FAILED_REASON),
                }
            }
            // One writer at a time across awaits in this relay object. A stale
            // revision can never overwrite another moderator's work.
            if self.group_write.replace(true) {
                return Self::send_closed(ws, id, BUSY);
            }
            let encrypted = lookup
                .ok()
                .flatten()
                .is_some_and(|z| zones.is_encrypted(&z));
            let changed = self.change_groups(&channel, body, &author, encrypted).await;
            self.group_write.set(false);
            changed
        };
        match result {
            Ok(state) => Self::send(
                ws,
                &json!(["TOPIC-GROUPS",id,{"channel":channel,"revision":state.revision,"groups":state.groups}]),
            ),
            Err(reason) => Self::send_closed(ws, id, reason),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups_are_disjoint_even_across_aliases_and_undo_is_exact() {
        let make = |a: &str, b: &str| Group {
            roots: vec![vec![a.into(), format!("{a}-sealed")], vec![b.into()]],
            title: String::new(),
            author: String::new(),
            epoch: None,
            since: 0,
        };
        let mut state = Groups::default();
        assert!(state.add(make("a", "a")).is_err());
        state.add(make("a", "b")).unwrap();
        assert!(state.add(make("c", "a-sealed")).is_err());
        assert!(state.add(make("b", "c")).is_err());
        state.add(make("d", "e")).unwrap();
        assert!(state.undo("b").is_err());
        state.undo("a").unwrap();
        assert!(state.primary("d").is_some());
        assert!(state.primary("a").is_none());
    }
}
