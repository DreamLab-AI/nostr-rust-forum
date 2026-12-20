//! The runtime entries `forum.toml` projects into the forum client's
//! `window.__ENV__`.
//!
//! The deploy pipeline runs the `forum-env` command on the validated
//! `forum.toml` and injects its output into the served `index.html`, after
//! the operator's own `window.__ENV__` script, so the values the client reads
//! are the values `forum.toml` was validated with and nobody types them
//! twice. Storage, explicit session targets and default delegation are
//! projected separately. With no `[stratum]` the projection is empty.
//!
//! # Examples
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let toml = std::fs::read_to_string(
//!     std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../forum.example.toml"),
//! )?;
//! let cfg = nostr_bbs_config::load_from_str(&toml)?;
//! // The example leaves [stratum] commented out, so nothing is projected.
//! assert_eq!(nostr_bbs_config::client_env::to_json(&cfg)?, "{}");
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;

use crate::schema::ForumConfig;
use crate::stratum::StratumError;

/// The projected entries, by `window.__ENV__` key.
///
/// # Errors
///
/// A [`StratumError`] if `[stratum]` breaks its rules; a configuration
/// loaded through [`load_from_str`](crate::load_from_str) or
/// [`load_from_path`](crate::load_from_path) has already passed them.
pub fn entries(cfg: &ForumConfig) -> Result<BTreeMap<&'static str, String>, StratumError> {
    let mut out = BTreeMap::new();
    if let Some(stratum) = cfg.stratum.as_ref() {
        stratum.validate()?;
        if let Some(node) = stratum.node()? {
            for (key, value) in node.env_vars() {
                out.insert(key, value.to_owned());
            }
        }
        if !stratum.mesh_nodes.is_empty() {
            let json = serde_json::to_string(&stratum.mesh_nodes).unwrap_or_else(|_| "[]".into());
            out.insert(crate::stratum::MESH_NODES_ENV_KEY, json);
        }
        if !stratum.default_delegated_pubkeys.is_empty() {
            let json = serde_json::to_string(&stratum.default_delegated_pubkeys)
                .unwrap_or_else(|_| "[]".into());
            out.insert(crate::stratum::DELEGATED_PUBKEYS_ENV_KEY, json);
        }
    }
    Ok(out)
}

/// The projected entries as one JSON object, keys sorted.
///
/// # Errors
///
/// As [`entries`].
pub fn to_json(cfg: &ForumConfig) -> Result<String, StratumError> {
    let map: serde_json::Map<String, serde_json::Value> = entries(cfg)?
        .into_iter()
        .map(|(k, v)| (k.to_owned(), serde_json::Value::String(v)))
        .collect();
    Ok(serde_json::Value::Object(map).to_string())
}

/// The projected entries as an HTML `<script>` that merges them into
/// `window.__ENV__`. Place it after the operator's own `window.__ENV__`
/// script, which it extends rather than replaces. `<`, `>` and `&` are
/// written as JSON escapes, so the script cannot end early whatever the
/// values hold.
///
/// # Errors
///
/// As [`entries`].
pub fn to_script(cfg: &ForumConfig) -> Result<String, StratumError> {
    let json = to_json(cfg)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    Ok(format!(
        "<script>window.__ENV__=Object.assign(window.__ENV__||{{}},{json});</script>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "did:nostr:79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn cfg(extra: &str) -> ForumConfig {
        let base = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../forum.example.toml"),
        )
        .expect("example config");
        crate::load_from_str(&format!("{base}\n{extra}")).expect("valid config")
    }

    #[test]
    fn conflicting_pins_prevent_projection_even_for_manually_built_configs() {
        let mut config = cfg(&format!(
            r#"
[[stratum.mesh_nodes]]
alias = "west"
origin = "https://west.example"
node = "{NODE}"
"#
        ));
        let env = entries(&config).unwrap();
        assert_eq!(env.len(), 1);
        assert!(env.contains_key(crate::stratum::MESH_NODES_ENV_KEY));
        let section = config.stratum.as_mut().unwrap();
        section.origin = "https://west.example".into();
        section.node = format!("did:nostr:{}", "ab".repeat(32));
        assert_eq!(entries(&config), Err(StratumError::MeshConflict));
    }

    #[test]
    fn nothing_is_projected_without_stratum() {
        assert!(entries(&cfg("")).expect("ok").is_empty());
        assert_eq!(to_json(&cfg("[stratum]\n")).expect("ok"), "{}");
    }

    #[test]
    fn the_stratum_pair_is_projected_exactly_as_validated() {
        let c = cfg(&format!(
            "[stratum]\norigin = \"https://stratum.example\"\nnode = \"{NODE}\"\n"
        ));
        assert_eq!(
            to_json(&c).expect("ok"),
            format!(r#"{{"STRATUM_NODE":"{NODE}","STRATUM_ORIGIN":"https://stratum.example"}}"#)
        );
        assert_eq!(
            to_script(&c).expect("ok"),
            format!(
                r#"<script>window.__ENV__=Object.assign(window.__ENV__||{{}},{{"STRATUM_NODE":"{NODE}","STRATUM_ORIGIN":"https://stratum.example"}});</script>"#
            )
        );
    }

    #[test]
    fn a_hand_built_invalid_section_is_refused_not_projected() {
        let mut c = cfg("");
        c.stratum = Some(crate::schema::Stratum {
            origin: "https://stratum.example/</script>".into(),
            node: NODE.into(),
            mesh_nodes: Vec::new(),
            default_delegated_pubkeys: Vec::new(),
        });
        assert!(to_script(&c).is_err());
    }
}
