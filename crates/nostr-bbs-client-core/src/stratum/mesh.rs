//! Cross-federation Stratum mesh node registry and admin delegation logic
//! (Stratum D28 / ADR-2046).
//!
//! Pure Rust — runs identically on native (`cargo test`) and `wasm32`.

use nostr_bbs_config::schema::{Stratum, StratumMeshNode};
use nostr_bbs_config::stratum::{
    check_delegated_pubkey, StratumNode, DELEGATED_PUBKEYS_ENV_KEY, MESH_NODES_ENV_KEY,
    NODE_ENV_KEY, ORIGIN_ENV_KEY, STRATUM_MESH_COHORT,
};
use serde::{Deserialize, Serialize};

/// Whitelist cohort used when an admin explicitly revokes cross-federation
/// Stratum access for a pubkey that is listed in `default_delegated_pubkeys`.
pub const STRATUM_MESH_REVOKED_COHORT: &str = "stratum-mesh:revoked";

/// Admin settings key in `/api/settings` controlling the master switch for the
/// cross-federation Stratum interface. Defaults to enabled (`true`) when absent.
pub const STRATUM_FEDERATION_SETTING_KEY: &str = "stratum_federation_enabled";

/// A validated Stratum node in the member's cross-federation mesh switcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNode {
    /// Human-readable label shown in the node picker and Voice HUD.
    pub alias: String,
    /// Canonical `https://` origin of the node's gate.
    pub origin: String,
    /// Node identity (`did:nostr:<64 lowercase hex>`).
    pub node: String,
    /// Preferred BBS phosphor theme accent (`amber`, `green`, `purple`, `sky`).
    pub theme: String,
    /// Default tmux session name on attach.
    pub session: String,
}

impl MeshNode {
    /// Validates one entry. Use [`mesh_nodes_from_env`] to resolve a list.
    pub fn from_config(entry: &StratumMeshNode) -> Option<Self> {
        entry.validate().ok()?;
        Some(Self::from_validated(entry))
    }

    fn from_validated(entry: &StratumMeshNode) -> Self {
        Self {
            alias: entry.alias.trim().to_owned(),
            origin: entry.origin.clone(),
            node: entry.node.clone(),
            theme: entry.theme.as_deref().unwrap_or("amber").to_owned(),
            session: entry.session.as_deref().unwrap_or("main").to_owned(),
        }
    }

    /// Returns the validated [`StratumNode`] pair for signing requests.
    pub fn stratum_node(&self) -> Option<StratumNode> {
        StratumNode::new(&self.origin, &self.node).ok()
    }

    /// Returns the `wss://.../api/v1/sessions/stream` WebSocket URL for this node.
    pub fn session_stream_ws_url(&self) -> Option<String> {
        let host = self.origin.strip_prefix("https://")?;
        Some(format!("wss://{host}/api/v1/sessions/stream"))
    }

    /// Returns the `https://.../api/v1/sessions/attach` URL for this node.
    pub fn session_attach_url(&self) -> String {
        format!("{}/api/v1/sessions/attach", self.origin)
    }

    /// Returns the unsigned `https://.../api/v1/admission/notice` reachability probe URL.
    pub fn notice_probe_url(&self) -> String {
        format!("{}/api/v1/admission/notice", self.origin)
    }
}

// Serde also decodes structs from positional arrays. Require named fields
// for session grants and retain duplicate-field detection during decoding.
struct SessionRecord(StratumMeshNode);

impl<'de> Deserialize<'de> for SessionRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = SessionRecord;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a session target object")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                StratumMeshNode::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(SessionRecord)
            }
        }
        deserializer.deserialize_map(RecordVisitor)
    }
}

/// Only explicit session targets are selectable. Never salvage part of
/// an invalid list or infer a session from the private storage pair.
pub fn mesh_nodes_from_env(lookup: impl Fn(&str) -> Option<String>) -> Vec<MeshNode> {
    let Some(raw) = lookup(MESH_NODES_ENV_KEY) else {
        return Vec::new();
    };
    let Ok(records) = serde_json::from_str::<Vec<SessionRecord>>(&raw) else {
        return Vec::new();
    };
    let config = Stratum {
        origin: lookup(ORIGIN_ENV_KEY).unwrap_or_default(),
        node: lookup(NODE_ENV_KEY).unwrap_or_default(),
        mesh_nodes: records.into_iter().map(|record| record.0).collect(),
        ..Default::default()
    };
    config
        .session_targets()
        .unwrap_or_default()
        .into_iter()
        .map(MeshNode::from_validated)
        .collect()
}

/// Resolves the list of federated Stratum mesh nodes from `window.__ENV__`.
pub fn configured_mesh_nodes() -> Vec<MeshNode> {
    mesh_nodes_from_env(crate::utils::relay_url::window_env)
}

/// Parses `STRATUM_DELEGATED_PUBKEYS` from a lookup function into validated
/// lowercase 64-hex pubkeys.
pub fn default_delegated_pubkeys_from_env(lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(raw) = lookup(DELEGATED_PUBKEYS_ENV_KEY) else {
        return out;
    };
    if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
        for pk in list {
            let lower = pk.trim().to_ascii_lowercase();
            if check_delegated_pubkey(&lower).is_ok() && !out.contains(&lower) {
                out.push(lower);
            }
        }
    }
    out
}

/// Reads default-delegated pubkeys from `window.__ENV__`.
pub fn configured_default_delegated_pubkeys() -> Vec<String> {
    default_delegated_pubkeys_from_env(crate::utils::relay_url::window_env)
}

/// Returns `true` when `pubkey` is listed in `default_delegated`.
pub fn is_default_delegated(pubkey: &str, default_delegated: &[String]) -> bool {
    let lower = pubkey.trim().to_ascii_lowercase();
    default_delegated
        .iter()
        .any(|pk| pk.eq_ignore_ascii_case(&lower))
}

/// Decides whether `pubkey` is delegated access to the cross-federation
/// Stratum interface.
///
/// Precedence:
/// 1. If `master_enabled` is `false` (global admin setting off), returns `false`.
/// 2. If `cohorts` contains [`STRATUM_MESH_REVOKED_COHORT`], returns `false`
///    (allows admins to explicitly revoke even a default-delegated pubkey).
/// 3. If `cohorts` contains [`STRATUM_MESH_COHORT`], returns `true`.
/// 4. If `pubkey` is in `default_delegated`, returns `true`.
/// 5. Otherwise `false`.
pub fn is_stratum_mesh_delegated(
    pubkey: &str,
    cohorts: &[String],
    default_delegated: &[String],
    master_enabled: bool,
) -> bool {
    if !master_enabled || pubkey.trim().is_empty() {
        return false;
    }
    if cohorts.iter().any(|c| c == STRATUM_MESH_REVOKED_COHORT) {
        return false;
    }
    if cohorts.iter().any(|c| c == STRATUM_MESH_COHORT) {
        return true;
    }
    is_default_delegated(pubkey, default_delegated)
}

/// Computes the `(add, remove)` cohort delta for `POST /api/whitelist/update-cohorts`
/// when an admin toggles the cross-federation Stratum checkbox for `pubkey`.
pub fn delegation_cohort_delta(
    pubkey: &str,
    current_cohorts: &[String],
    default_delegated: &[String],
    enable: bool,
) -> (Vec<String>, Vec<String>) {
    let mut add = Vec::new();
    let mut remove = Vec::new();
    let has_grant = current_cohorts.iter().any(|c| c == STRATUM_MESH_COHORT);
    let has_revoke = current_cohorts
        .iter()
        .any(|c| c == STRATUM_MESH_REVOKED_COHORT);
    let is_default = is_default_delegated(pubkey, default_delegated);

    if enable {
        if has_revoke {
            remove.push(STRATUM_MESH_REVOKED_COHORT.to_owned());
        }
        if !has_grant {
            add.push(STRATUM_MESH_COHORT.to_owned());
        }
    } else {
        if has_grant {
            remove.push(STRATUM_MESH_COHORT.to_owned());
        }
        if is_default && !has_revoke {
            add.push(STRATUM_MESH_REVOKED_COHORT.to_owned());
        }
    }
    (add, remove)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_PK: &str = "bfcf20d472f0fb143b23cb5be3fa0a040d42176b71f73ca272f6912b1d62a452";
    const MEMBER_PK: &str = "42db1320c1ce598e9728310cdeacf3a223657fc9deec8a1b794a586f90bfa27d";
    const NODE_A: &str =
        "did:nostr:b4e18cd89168d9e36f9f598cd67d7424959f2ac2dbd668fcf3098828e0056174";
    const NODE_B: &str =
        "did:nostr:b335574f11111111111111111111111111111111111111111111111111111111";

    #[test]
    fn owner_is_enabled_by_default_and_can_be_revoked_or_restored() {
        let defaults = vec![OWNER_PK.to_owned()];
        assert!(is_stratum_mesh_delegated(OWNER_PK, &[], &defaults, true));
        assert!(!is_stratum_mesh_delegated(MEMBER_PK, &[], &defaults, true));
        assert!(!is_stratum_mesh_delegated(OWNER_PK, &[], &defaults, false));

        // Admin unchecks owner -> adds revoked marker.
        let (add, remove) = delegation_cohort_delta(OWNER_PK, &[], &defaults, false);
        assert_eq!(add, vec![STRATUM_MESH_REVOKED_COHORT]);
        assert!(remove.is_empty());
        assert!(!is_stratum_mesh_delegated(OWNER_PK, &add, &defaults, true));

        // Admin re-checks owner -> removes revoked marker and grants cohort.
        let (add2, remove2) = delegation_cohort_delta(OWNER_PK, &add, &defaults, true);
        assert_eq!(add2, vec![STRATUM_MESH_COHORT]);
        assert_eq!(remove2, vec![STRATUM_MESH_REVOKED_COHORT]);
        assert!(is_stratum_mesh_delegated(OWNER_PK, &add2, &defaults, true));
    }

    #[test]
    fn delegated_member_toggles_cleanly() {
        let defaults = vec![OWNER_PK.to_owned()];
        let (add, remove) = delegation_cohort_delta(MEMBER_PK, &[], &defaults, true);
        assert_eq!(add, vec![STRATUM_MESH_COHORT]);
        assert!(remove.is_empty());
        assert!(is_stratum_mesh_delegated(MEMBER_PK, &add, &defaults, true));

        let (add2, remove2) = delegation_cohort_delta(MEMBER_PK, &add, &defaults, false);
        assert!(add2.is_empty());
        assert_eq!(remove2, vec![STRATUM_MESH_COHORT]);
        assert!(!is_stratum_mesh_delegated(MEMBER_PK, &[], &defaults, true));
    }

    const STORAGE: &str = "https://stratum.dreamlab-ai.com";

    fn with_storage(raw: Option<&str>) -> impl Fn(&str) -> Option<String> + '_ {
        move |key| match key {
            ORIGIN_ENV_KEY => Some(STORAGE.into()),
            NODE_ENV_KEY => Some(NODE_A.into()),
            MESH_NODES_ENV_KEY => raw.map(str::to_owned),
            _ => None,
        }
    }

    #[test]
    fn missing_or_malformed_sessions_leave_private_storage_alone() {
        assert!(mesh_nodes_from_env(|_| None).is_empty());
        let positional =
            serde_json::json!([["West", STORAGE, NODE_A, "amber", "main"]]).to_string();
        let duplicate = format!(
            r#"[{{"alias":"West","origin":"{STORAGE}","node":"{NODE_A}","node":"{NODE_A}"}}]"#
        );
        for raw in [
            Some(positional.as_str()),
            Some(duplicate.as_str()),
            None,
            Some(""),
            Some("[]"),
            Some("null"),
            Some("{"),
            Some("[{}]"),
        ] {
            let lookup = with_storage(raw);
            assert!(mesh_nodes_from_env(&lookup).is_empty());
            assert_eq!(
                crate::stratum::node_from_env(lookup),
                StratumNode::new(STORAGE, NODE_A).ok()
            );
        }
    }

    #[test]
    fn sessions_work_alone_or_with_unrelated_storage() {
        let entry =
            serde_json::json!({"alias":"West","origin":"https://west.example:8443","node":NODE_B});
        let raw = serde_json::json!([entry, entry]).to_string();
        let nodes = mesh_nodes_from_env(|k| (k == MESH_NODES_ENV_KEY).then(|| raw.clone()));
        assert_eq!(nodes, mesh_nodes_from_env(with_storage(Some(&raw))));
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].origin, "https://west.example:8443");
        assert_eq!(nodes[0].session, "main");
        assert_eq!(nodes[0].theme, "amber");
    }

    #[test]
    fn invalid_or_conflicting_entries_disable_the_whole_list_in_either_order() {
        let good =
            serde_json::json!({"alias":"West","origin":"https://west.example","node":NODE_B});
        for (field, value) in [
            ("alias", " "),
            ("origin", "https://west.example/"),
            ("node", "bad"),
            ("theme", "bad"),
            ("session", "bad name"),
            ("extra", "unsupported"),
        ] {
            let mut bad =
                serde_json::json!({"alias":"East","origin":"https://east.example","node":NODE_A});
            bad[field] = value.into();
            let raw = serde_json::json!([good, bad]).to_string();
            assert!(
                mesh_nodes_from_env(with_storage(Some(&raw))).is_empty(),
                "{field}"
            );
        }
        for other in [
            serde_json::json!({"alias":"East","origin":"https://west.example","node":NODE_A}),
            serde_json::json!({"alias":"West","origin":"https://west.example","node":NODE_B,"session":"ops"}),
            serde_json::json!({"alias":" WEST ","origin":"https://east.example","node":NODE_A}),
            serde_json::json!({"alias":"East","origin":STORAGE,"node":NODE_B}),
        ] {
            for list in [
                serde_json::json!([good, other]),
                serde_json::json!([other, good]),
            ] {
                assert!(mesh_nodes_from_env(with_storage(Some(&list.to_string()))).is_empty());
            }
        }
    }

    #[test]
    fn dreamlab_explicit_session_survives_forum_env_projection() {
        let base = include_str!("../../../../forum.example.toml");
        let config = nostr_bbs_config::load_from_str(&format!(
            r#"{base}
[stratum]
origin = "{STORAGE}"
node = "{NODE_A}"
[[stratum.mesh_nodes]]
alias = "dreamlab-primary"
origin = "{STORAGE}"
node = "{NODE_A}"
theme = "amber"
session = "main"
"#
        ))
        .unwrap();
        let env = nostr_bbs_config::client_env::entries(&config).unwrap();
        let lookup = |key: &str| env.get(key).cloned();
        let nodes = mesh_nodes_from_env(lookup);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].alias, "dreamlab-primary");
        assert_eq!(
            nodes[0].stratum_node(),
            crate::stratum::node_from_env(lookup)
        );
        assert_eq!(
            nodes[0].session_attach_url(),
            format!("{STORAGE}/api/v1/sessions/attach")
        );
    }

    #[test]
    fn mesh_nodes_parse_and_dedupe_with_primary() {
        let mesh_json = format!(
            r#"[{{"alias":"DreamLab Forum","origin":"https://stratum.dreamlab-ai.com","node":"{NODE_A}","theme":"amber"}},{{"alias":"VPS Slim","origin":"https://stratum.junkiejarvis.com","node":"{NODE_B}","theme":"green","session":"ops"}}]"#
        );
        let lookup = |k: &str| match k {
            "STRATUM_ORIGIN" => Some("https://stratum.dreamlab-ai.com".to_owned()),
            "STRATUM_NODE" => Some(NODE_A.to_owned()),
            "STRATUM_MESH_NODES" => Some(mesh_json.clone()),
            "STRATUM_DELEGATED_PUBKEYS" => Some(format!(r#"["{OWNER_PK}"]"#)),
            _ => None,
        };
        let nodes = mesh_nodes_from_env(lookup);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].alias, "DreamLab Forum");
        assert_eq!(nodes[1].alias, "VPS Slim");
        assert_eq!(nodes[1].theme, "green");
        assert_eq!(nodes[1].session, "ops");
        assert_eq!(
            nodes[1].session_stream_ws_url().as_deref(),
            Some("wss://stratum.junkiejarvis.com/api/v1/sessions/stream")
        );
        assert_eq!(
            default_delegated_pubkeys_from_env(lookup),
            vec![OWNER_PK.to_owned()]
        );
    }
}
