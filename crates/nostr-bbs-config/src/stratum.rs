//! The Stratum node a forum points its members at for private storage.
//!
//! A [`StratumNode`] is the validated pair of a node's canonical origin and its
//! `did:nostr` identity. It is built from the `[stratum]` section of
//! `forum.toml` ([`crate::schema::Stratum`]); the `forum-env` command
//! ([`crate::client_env`]) prints it for the deploy pipeline to inject into
//! the forum client's `window.__ENV__` under [`ORIGIN_ENV_KEY`] and
//! [`NODE_ENV_KEY`]. The client rebuilds it from those two strings with the
//! same rules, so a value the config refuses is also refused at runtime.
//!
//! The origin rules are byte-exact because the node compares a signed
//! request's `u` tag byte for byte with `<canonical origin><request target>`:
//! any difference between the configured origin and the node's own is a
//! refusal on every request. They follow the node's own canonical-origin rules,
//! restricted to `https`.
//!
//! # Examples
//!
//! ```
//! use nostr_bbs_config::stratum::{StratumError, StratumNode};
//!
//! # fn main() -> Result<(), StratumError> {
//! let node = StratumNode::new(
//!     "https://stratum.example",
//!     &format!("did:nostr:{}", "ab".repeat(32)),
//! )?;
//! assert_eq!(node.origin(), "https://stratum.example");
//! assert_eq!(node.node_hex(), "ab".repeat(32));
//!
//! // A trailing slash is a different origin, so it is refused, not trimmed.
//! assert_eq!(
//!     StratumNode::new("https://stratum.example/", node.node()),
//!     Err(StratumError::OriginTrailingParts),
//! );
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::net::Ipv4Addr;

/// The `window.__ENV__` key the forum client reads the node's origin from.
pub const ORIGIN_ENV_KEY: &str = "STRATUM_ORIGIN";

/// The `window.__ENV__` key the forum client reads the node's DID from.
pub const NODE_ENV_KEY: &str = "STRATUM_NODE";

/// The `window.__ENV__` key holding the JSON array of federated Stratum mesh
/// nodes configured under `[[stratum.mesh_nodes]]`.
pub const MESH_NODES_ENV_KEY: &str = "STRATUM_MESH_NODES";

/// The `window.__ENV__` key holding the JSON array of 64-char lowercase hex
/// pubkeys enabled by default for the cross-federation Stratum interface.
pub const DELEGATED_PUBKEYS_ENV_KEY: &str = "STRATUM_DELEGATED_PUBKEYS";

/// Whitelist cohort toggled by admins to delegate cross-federation Stratum
/// interface access to a member.
pub const STRATUM_MESH_COHORT: &str = "stratum-mesh";

/// The scheme prefix every origin carries. Only `https` is accepted: the
/// forum is served over HTTPS and a browser blocks mixed-content requests.
const HTTPS_PREFIX: &str = "https://";

/// The prefix of a node identity.
const DID_PREFIX: &str = "did:nostr:";

/// Length of the x-only public key in a node identity, in hex digits.
const KEY_HEX_LEN: usize = 64;

/// Longest DNS name accepted, in characters.
const MAX_HOST_LEN: usize = 253;

/// Longest DNS label accepted, in characters.
const MAX_LABEL_LEN: usize = 63;

/// The default `https` port, which a canonical origin never names.
const HTTPS_DEFAULT_PORT: u16 = 443;

/// A Stratum node: its canonical `https` origin and its `did:nostr` identity.
///
/// Both strings are held exactly as given; construction validates and never
/// normalises, because a normalised origin would no longer be the bytes the
/// node compares signed requests with.
///
/// The origin is `https://`, then a host, then an optional port, and nothing
/// else:
///
/// - the host is a DNS name of lowercase letters, digits and hyphens (labels
///   of 1 to 63 characters, neither starting nor ending with a hyphen, at most
///   253 characters, no trailing dot), or a dotted IPv4 address written
///   without leading zeros; IPv6 literals are refused;
/// - a port, if present, is 1 to 65535 without leading zeros and is not 443;
/// - there is no user information, path (not even `/`), query or fragment.
///
/// The node is `did:nostr:` followed by exactly 64 lowercase hexadecimal
/// digits. Whether those digits name a valid curve point is left to the node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StratumNode {
    origin: String,
    node: String,
}

impl StratumNode {
    /// Validates an origin and a node identity.
    ///
    /// # Errors
    ///
    /// Returns the [`StratumError`] naming the first rule `origin` or `node`
    /// breaks; the origin is checked first.
    pub fn new(origin: &str, node: &str) -> Result<Self, StratumError> {
        check_origin(origin)?;
        check_node(node)?;
        Ok(Self {
            origin: origin.to_owned(),
            node: node.to_owned(),
        })
    }

    /// Builds a node from optional values, where both absent means no node.
    ///
    /// This is the "both or neither" rule shared by `forum.toml` and the
    /// client's runtime config: an empty string counts as absent, exactly one
    /// value present is an error, and two present values are validated with
    /// [`new`](Self::new).
    ///
    /// # Errors
    ///
    /// Returns [`StratumError::MissingNode`] or [`StratumError::MissingOrigin`]
    /// when only one value is present, or the error from [`new`](Self::new).
    pub fn from_parts(
        origin: Option<&str>,
        node: Option<&str>,
    ) -> Result<Option<Self>, StratumError> {
        let origin = origin.filter(|s| !s.is_empty());
        let node = node.filter(|s| !s.is_empty());
        match (origin, node) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(StratumError::MissingNode),
            (None, Some(_)) => Err(StratumError::MissingOrigin),
            (Some(origin), Some(node)) => Self::new(origin, node).map(Some),
        }
    }

    /// The canonical origin, e.g. `https://stratum.example`.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The node identity, `did:nostr:<64 lowercase hex>`.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The 64 lowercase hex digits of the node's public key.
    pub fn node_hex(&self) -> &str {
        &self.node[DID_PREFIX.len()..]
    }

    /// The `window.__ENV__` entries `forum-env` prints for the forum
    /// client: `[(ORIGIN_ENV_KEY, origin), (NODE_ENV_KEY, node)]`.
    pub fn env_vars(&self) -> [(&'static str, &str); 2] {
        [(ORIGIN_ENV_KEY, self.origin()), (NODE_ENV_KEY, self.node())]
    }
}

/// Why a Stratum origin or node identity was refused.
///
/// No variant carries the refused text, so a message built from one is safe
/// to log whatever the input was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StratumError {
    /// An origin was given without a node identity.
    MissingNode,
    /// A node identity was given without an origin.
    MissingOrigin,
    /// The origin is not ASCII, or does not start with a lowercase `https://`.
    OriginScheme,
    /// The origin carries user information (`user@`).
    OriginUserInfo,
    /// Something follows the authority: a path, a query or a fragment.
    OriginTrailingParts,
    /// The host is empty, malformed, not lowercase or an IPv6 literal.
    OriginHost,
    /// The port is malformed, out of range, zero-padded or the default 443.
    OriginPort,
    /// The node is not `did:nostr:` followed by 64 lowercase hex digits.
    Node,
    /// A `stratum.mesh_nodes` entry has an empty or oversized alias.
    MeshAlias,
    /// Conflicting session aliases, origins or node identities.
    MeshConflict,
    /// A `stratum.mesh_nodes` entry names an unknown BBS theme.
    MeshTheme,
    /// A `stratum.mesh_nodes` entry names an invalid tmux session name.
    MeshSession,
    /// A `stratum.default_delegated_pubkeys` entry is not 64 lowercase hex digits.
    DelegatedPubkey,
}

impl fmt::Display for StratumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingNode => "stratum.node is required when stratum.origin is set",
            Self::MissingOrigin => "stratum.origin is required when stratum.node is set",
            Self::OriginScheme => "stratum.origin must start with https:// in lowercase",
            Self::OriginUserInfo => "stratum.origin must not carry user information",
            Self::OriginTrailingParts => {
                "stratum.origin must not have a path, query or fragment, not even a trailing slash"
            }
            Self::OriginHost => {
                "stratum.origin host must be a lowercase DNS name or a dotted IPv4 address"
            }
            Self::OriginPort => {
                "stratum.origin port must be 1 to 65535, without leading zeros, and not 443"
            }
            Self::Node => "stratum.node must be did:nostr: followed by 64 lowercase hex digits",
            Self::MeshAlias => "stratum.mesh_nodes alias must be 1 to 48 printable characters",
            Self::MeshConflict => "stratum.mesh_nodes requires unique aliases and origins, with the storage DID when sharing its origin",
            Self::MeshTheme => "stratum.mesh_nodes theme must be amber, green, purple or sky",
            Self::MeshSession => {
                "stratum.mesh_nodes session must be 1 to 32 lowercase ASCII letters, digits, '-' or '_'"
            }
            Self::DelegatedPubkey => {
                "stratum.default_delegated_pubkeys entries must be 64 lowercase hex digits"
            }
        })
    }
}

/// Validates a 64-char lowercase hex pubkey for `default_delegated_pubkeys`.
pub fn check_delegated_pubkey(pk: &str) -> Result<(), StratumError> {
    if pk.len() == KEY_HEX_LEN
        && pk
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(StratumError::DelegatedPubkey)
    }
}

/// Validates an optional BBS theme name (`amber`, `green`, `purple`, `sky`).
pub fn check_mesh_theme(theme: &str) -> Result<(), StratumError> {
    if matches!(theme, "amber" | "green" | "purple" | "sky") {
        Ok(())
    } else {
        Err(StratumError::MeshTheme)
    }
}

/// Validates a human-readable mesh node alias (1..=48 non-control chars).
pub fn check_mesh_alias(alias: &str) -> Result<(), StratumError> {
    let trimmed = alias.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 48 || trimmed.chars().any(|c| c.is_control())
    {
        Err(StratumError::MeshAlias)
    } else {
        Ok(())
    }
}

/// Validates an optional tmux session name (matches `stratum-node-core`).
pub fn check_mesh_session(session: &str) -> Result<(), StratumError> {
    let bytes = session.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(StratumError::MeshSession);
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(StratumError::MeshSession);
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        Ok(())
    } else {
        Err(StratumError::MeshSession)
    }
}

impl std::error::Error for StratumError {}

fn check_origin(origin: &str) -> Result<(), StratumError> {
    let authority = origin
        .strip_prefix(HTTPS_PREFIX)
        .filter(|_| origin.is_ascii())
        .ok_or(StratumError::OriginScheme)?;
    if authority.contains('@') {
        return Err(StratumError::OriginUserInfo);
    }
    if authority.contains(['/', '?', '#', '\\']) {
        return Err(StratumError::OriginTrailingParts);
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    check_host(host)?;
    match port {
        Some(port) => check_port(port),
        None => Ok(()),
    }
}

fn check_host(host: &str) -> Result<(), StratumError> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(StratumError::OriginHost);
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !host.split('.').all(label_ok) {
        return Err(StratumError::OriginHost);
    }
    // A host whose last label is numeric is read as an IPv4 address by URL
    // parsers, so it must be one, written the way `Ipv4Addr` writes it.
    let last_is_numeric = host
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()));
    if last_is_numeric
        && !host
            .parse::<Ipv4Addr>()
            .is_ok_and(|addr| addr.to_string() == host)
    {
        return Err(StratumError::OriginHost);
    }
    Ok(())
}

fn check_port(port: &str) -> Result<(), StratumError> {
    if port.is_empty() || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StratumError::OriginPort);
    }
    match port.parse::<u16>() {
        Ok(value) if value != HTTPS_DEFAULT_PORT => Ok(()),
        _ => Err(StratumError::OriginPort),
    }
}

fn check_node(node: &str) -> Result<(), StratumError> {
    let hex = node.strip_prefix(DID_PREFIX).ok_or(StratumError::Node)?;
    if hex.len() == KEY_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(StratumError::Node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> String {
        format!("did:nostr:{}", "ab".repeat(32))
    }

    #[test]
    fn canonical_origins_are_accepted_verbatim() {
        for good in [
            "https://stratum.example",
            "https://stratum.example:8443",
            "https://a.b-c.stratum.example",
            "https://localhost",
            "https://127.0.0.1",
            "https://10.0.0.1:65535",
            "https://xn--bcher-kva.example",
        ] {
            let parsed = StratumNode::new(good, &node()).unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(parsed.origin(), good);
        }
    }

    #[test]
    fn non_canonical_origins_are_refused_with_the_rule_they_break() {
        use StratumError::*;
        for (bad, why) in [
            ("http://stratum.example", OriginScheme),
            ("HTTPS://stratum.example", OriginScheme),
            ("stratum.example", OriginScheme),
            ("wss://stratum.example", OriginScheme),
            ("https://stratüm.example", OriginScheme),
            ("https://stratum.example/", OriginTrailingParts),
            ("https://stratum.example/pods", OriginTrailingParts),
            ("https://stratum.example?x=1", OriginTrailingParts),
            ("https://stratum.example#top", OriginTrailingParts),
            ("https://stratum.example\\", OriginTrailingParts),
            ("https://user@stratum.example", OriginUserInfo),
            ("https://", OriginHost),
            ("https://Stratum.example", OriginHost),
            ("https://stratum.example.", OriginHost),
            ("https://stratum..example", OriginHost),
            ("https://-stratum.example", OriginHost),
            ("https://stratum-.example", OriginHost),
            ("https://strat_um.example", OriginHost),
            ("https://stratum example", OriginHost),
            ("https://[::1]", OriginHost),
            ("https://010.0.0.1", OriginHost),
            ("https://1.2.3", OriginHost),
            ("https://256.0.0.1", OriginHost),
            ("https://stratum.123", OriginHost),
            (&format!("https://{}.example", "a".repeat(64)), OriginHost),
            ("https://stratum.example:443", OriginPort),
            ("https://stratum.example:", OriginPort),
            ("https://stratum.example:0", OriginPort),
            ("https://stratum.example:08443", OriginPort),
            ("https://stratum.example:65536", OriginPort),
            ("https://stratum.example:+443", OriginPort),
        ] {
            assert_eq!(StratumNode::new(bad, &node()), Err(why), "{bad:?}");
        }
    }

    #[test]
    fn node_must_be_did_nostr_with_64_lowercase_hex() {
        let origin = "https://stratum.example";
        assert!(StratumNode::new(origin, &node()).is_ok());
        for bad in [
            String::new(),
            "ab".repeat(32),
            format!("did:nostr:{}", "AB".repeat(32)),
            format!("did:nostr:{}", "ab".repeat(31)),
            format!("did:nostr:{}a", "ab".repeat(32)),
            format!("did:nostr:{}g", "ab".repeat(31) + "a"),
            format!("DID:nostr:{}", "ab".repeat(32)),
            format!("did:key:{}", "ab".repeat(32)),
            format!("did:nostr:npub1{}", "q".repeat(58)),
            format!(" did:nostr:{}", "ab".repeat(32)),
        ] {
            assert_eq!(
                StratumNode::new(origin, &bad),
                Err(StratumError::Node),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn both_or_neither() {
        let node = node();
        let origin = "https://stratum.example";
        assert_eq!(StratumNode::from_parts(None, None), Ok(None));
        assert_eq!(StratumNode::from_parts(Some(""), Some("")), Ok(None));
        assert_eq!(
            StratumNode::from_parts(Some(origin), None),
            Err(StratumError::MissingNode)
        );
        assert_eq!(
            StratumNode::from_parts(Some(origin), Some("")),
            Err(StratumError::MissingNode)
        );
        assert_eq!(
            StratumNode::from_parts(None, Some(&node)),
            Err(StratumError::MissingOrigin)
        );
        let both = StratumNode::from_parts(Some(origin), Some(&node))
            .expect("valid pair")
            .expect("both present");
        assert_eq!(
            both.env_vars(),
            [("STRATUM_ORIGIN", origin), ("STRATUM_NODE", node.as_str())]
        );
    }

    #[test]
    fn error_messages_do_not_echo_the_input() {
        let secretish = "https://user:hunter2@stratum.example";
        let err = StratumNode::new(secretish, &node()).unwrap_err();
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }
}
