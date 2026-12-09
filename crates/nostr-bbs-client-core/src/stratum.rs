//! Request primitives for a Stratum node's gate (ADR-2045).
//!
//! The forum client talks to the node directly, signing every request with the
//! member's own key in the browser. The gate refuses a request unless:
//!
//! - its `u` tag equals `<canonical origin><request target>` byte for byte;
//! - `payload` is present exactly when the request has a body;
//! - its event id has not been seen before.
//!
//! This module keeps all three true by construction:
//!
//! - [`node_from_env`] rebuilds the configured [`StratumNode`] from
//!   `window.__ENV__` with the same rules `forum.toml` is validated with, so a
//!   malformed value turns the feature off instead of failing every request.
//! - [`pod_url`] builds a [`StratumUrl`] from characters that need no
//!   percent-encoding, so the browser sends the exact string that was signed.
//! - [`StratumRequest`] carries a body only on `PUT` and `POST`, so a bodiless
//!   `POST` (which some browsers send with `Content-Length: 0`, and which the
//!   gate then requires a `payload` for) cannot be expressed.
//! - Every token is signed through
//!   [`sign_nip98_token`](crate::auth::nip98::sign_nip98_token), which adds a
//!   nonce, so two identical requests in one second are not replays. Never
//!   use `nostr_bbs_core::nip98::create_token_at` for Stratum: it has no
//!   nonce.

use nostr_bbs_config::stratum::{StratumNode, NODE_ENV_KEY, ORIGIN_ENV_KEY};
use nostr_bbs_core::signer::Signer;

use crate::auth::nip98::{sign_nip98_token, Nip98ClientError};

/// The path prefix of every pod on a Stratum node.
const PODS_PREFIX: &str = "/pods/";

/// Length of a pod owner's x-only public key, in hex digits.
const OWNER_HEX_LEN: usize = 64;

/// Rebuilds the configured node from runtime config entries.
///
/// `lookup` returns the value of a `window.__ENV__` key, or `None` when it is
/// unset or empty. Both `STRATUM_ORIGIN` and `STRATUM_NODE` absent means no
/// node. One without the other, or a value that breaks the
/// [`StratumNode`] rules, also yields `None`, with a console warning in the
/// browser: the feature is off rather than broken.
pub fn node_from_env(lookup: impl Fn(&str) -> Option<String>) -> Option<StratumNode> {
    let origin = lookup(ORIGIN_ENV_KEY);
    let node = lookup(NODE_ENV_KEY);
    match StratumNode::from_parts(origin.as_deref(), node.as_deref()) {
        Ok(node) => node,
        Err(why) => {
            warn(&format!("[stratum] private storage is off: {why}"));
            None
        }
    }
}

/// The node configured in this page's `window.__ENV__`, if any. See
/// [`node_from_env`].
pub fn configured_node() -> Option<StratumNode> {
    node_from_env(crate::utils::relay_url::window_env)
}

fn warn(message: &str) {
    #[cfg(target_arch = "wasm32")]
    web_sys::console::warn_1(&message.into());
    #[cfg(not(target_arch = "wasm32"))]
    let _ = message;
}

/// An absolute URL on a Stratum node, in the exact form to sign and send.
///
/// Only this module's constructors make one, and they use only characters a
/// URL parser leaves alone, so the string is what the browser puts on the
/// wire.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StratumUrl(String);

impl StratumUrl {
    /// The URL as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StratumUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why [`pod_url`] refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum PodUrlError {
    /// The owner is not 64 lowercase hexadecimal digits.
    #[error("the pod owner must be 64 lowercase hex digits")]
    Owner,
    /// The path has an empty segment: a leading slash, or `//`.
    #[error("the pod path must not start with '/' or contain '//'")]
    EmptySegment,
    /// The path has a `.` or `..` segment.
    #[error("the pod path must not contain '.' or '..' segments")]
    DotSegment,
    /// The path has a character outside `A-Z a-z 0-9 - . _ ~ /`.
    #[error("pod names may use only letters, digits, '-', '.', '_' and '~'")]
    Character,
}

/// The URL of `path` inside the pod of `owner_hex` on `node`:
/// `<origin>/pods/<owner_hex>/<path>`.
///
/// `owner_hex` is the member's x-only public key as 64 lowercase hex digits;
/// uppercase is refused rather than folded, because the gate refuses it. `path`
/// is relative to the pod root: empty for the root itself, a trailing `/` for a
/// container. Each segment uses only `A-Z a-z 0-9 - . _ ~`, the gate's pod
/// grammar, which no URL parser re-encodes.
///
/// # Errors
///
/// Returns the [`PodUrlError`] naming the first rule the input breaks.
pub fn pod_url(node: &StratumNode, owner_hex: &str, path: &str) -> Result<StratumUrl, PodUrlError> {
    let owner_ok = owner_hex.len() == OWNER_HEX_LEN
        && owner_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !owner_ok {
        return Err(PodUrlError::Owner);
    }
    check_pod_path(path)?;
    Ok(StratumUrl(format!(
        "{}{PODS_PREFIX}{owner_hex}/{path}",
        node.origin()
    )))
}

fn check_pod_path(path: &str) -> Result<(), PodUrlError> {
    if path.is_empty() {
        return Ok(());
    }
    let segments = path.strip_suffix('/').unwrap_or(path);
    for segment in segments.split('/') {
        if segment.is_empty() {
            return Err(PodUrlError::EmptySegment);
        }
        if segment == "." || segment == ".." {
            return Err(PodUrlError::DotSegment);
        }
        let grammar = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if !segment.bytes().all(grammar) {
            return Err(PodUrlError::Character);
        }
    }
    Ok(())
}

/// What a pod write requires of the resource's current state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WritePrecondition {
    /// Create only: `If-None-Match: *`. Fails if the resource exists.
    CreateOnly,
    /// Replace only the version with this entity tag: `If-Match: <etag>`.
    Replace(String),
}

/// One request to a Stratum node: the method, and the body exactly when the
/// method has one.
///
/// `PUT` and `POST` always carry bytes and `GET`, `HEAD` and `DELETE` never
/// do, so the signed `payload` tag is present exactly when a body is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StratumRequest {
    /// Read a resource or container listing, asking for `accept`.
    Get {
        /// The `Accept` header value.
        accept: String,
    },
    /// Read a resource's headers.
    Head,
    /// Delete a resource. Never a container or an `.acl`.
    Delete,
    /// Write a resource.
    Put {
        /// The exact bytes to store.
        body: Vec<u8>,
        /// The `Content-Type` header value.
        content_type: String,
        /// Create-only or replace-this-version.
        precondition: WritePrecondition,
    },
    /// Post a JSON document (the admission routes).
    PostJson {
        /// The exact JSON bytes to send.
        body: Vec<u8>,
    },
}

impl StratumRequest {
    /// The HTTP method token, as signed and as sent.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Get { .. } => "GET",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
            Self::Put { .. } => "PUT",
            Self::PostJson { .. } => "POST",
        }
    }

    /// The body, present exactly for `PUT` and `POST`.
    pub fn body(&self) -> Option<&[u8]> {
        match self {
            Self::Get { .. } | Self::Head | Self::Delete => None,
            Self::Put { body, .. } | Self::PostJson { body } => Some(body),
        }
    }

    /// The request headers other than `Authorization`, in a fixed order.
    pub fn headers(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Get { accept } => vec![("Accept", accept)],
            Self::Head | Self::Delete => Vec::new(),
            Self::Put {
                content_type,
                precondition,
                ..
            } => {
                let condition = match precondition {
                    WritePrecondition::CreateOnly => ("If-None-Match", "*"),
                    WritePrecondition::Replace(etag) => ("If-Match", etag.as_str()),
                };
                vec![("Content-Type", content_type), condition]
            }
            Self::PostJson { .. } => vec![("Content-Type", "application/json")],
        }
    }
}

/// The `Authorization` header value for `request` to `url`:
/// `Nostr <base64 signed event>`.
///
/// Signs `url` exactly, the request's method, and a `payload` of its body
/// when it has one, with the caller's `created_at` and `nonce`. In the
/// browser use [`signed_fetch`], which supplies both and sends the request at
/// once.
///
/// # Errors
///
/// The [`Nip98ClientError`] from signing.
pub async fn authorization(
    signer: &dyn Signer,
    url: &StratumUrl,
    request: &StratumRequest,
    created_at: u64,
    nonce: &str,
) -> Result<String, Nip98ClientError> {
    let token = sign_nip98_token(
        signer,
        url.as_str(),
        request.method(),
        request.body(),
        created_at,
        nonce,
    )
    .await?;
    Ok(format!("Nostr {token}"))
}

/// Why [`signed_fetch`] could not obtain a response.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StratumFetchError {
    /// The browser would send a different URL from the one signed.
    #[error("the browser would rewrite this URL, so its signature could not verify")]
    UrlRewritten,
    /// Signing failed or was refused.
    #[error(transparent)]
    Sign(#[from] Nip98ClientError),
    /// The request could not be built or sent: no browser, or a network,
    /// CORS or DNS failure. The node may be unreachable.
    #[error("request failed: {0}")]
    Network(String),
}

/// Signs `request` to `url` with `signer` and sends it at once.
///
/// The signature is made immediately before `fetch`, with the current time
/// and a fresh nonce, because the gate accepts a signed request for only
/// ±60 seconds. Before signing, the URL is passed through the browser's own
/// parser and refused if the result differs, so the signed string is the
/// string sent. The request carries no credentials (no cookies). Any HTTP
/// status, including the gate's refusals, is returned as a response for the
/// caller to interpret.
///
/// # Errors
///
/// [`StratumFetchError::UrlRewritten`] if the browser would alter the URL,
/// [`StratumFetchError::Sign`] if signing fails, and
/// [`StratumFetchError::Network`] if no response arrives.
pub async fn signed_fetch(
    signer: &dyn Signer,
    url: &StratumUrl,
    request: &StratumRequest,
) -> Result<web_sys::Response, StratumFetchError> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let net = |e: wasm_bindgen::JsValue| StratumFetchError::Network(format!("{e:?}"));

    let parsed = web_sys::Url::new(url.as_str()).map_err(net)?;
    if parsed.href() != url.as_str() {
        return Err(StratumFetchError::UrlRewritten);
    }

    let created_at = (js_sys::Date::now() / 1000.0) as u64;
    let nonce = crate::auth::nip98::next_nonce();
    let auth = authorization(signer, url, request, created_at, &nonce).await?;

    let headers = web_sys::Headers::new().map_err(net)?;
    headers.set("Authorization", &auth).map_err(net)?;
    for (name, value) in request.headers() {
        headers.set(name, value).map_err(net)?;
    }

    let init = web_sys::RequestInit::new();
    init.set_method(request.method());
    init.set_headers(&headers);
    init.set_mode(web_sys::RequestMode::Cors);
    init.set_credentials(web_sys::RequestCredentials::Omit);
    if let Some(body) = request.body() {
        let bytes = js_sys::Uint8Array::from(body);
        init.set_body(&bytes.into());
    }

    let window =
        web_sys::window().ok_or_else(|| StratumFetchError::Network("no browser window".into()))?;
    let req = web_sys::Request::new_with_str_and_init(url.as_str(), &init).map_err(net)?;
    let resp = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(net)?;
    resp.dyn_into::<web_sys::Response>()
        .map_err(|_| StratumFetchError::Network("fetch did not return a Response".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn node() -> StratumNode {
        StratumNode::new("https://stratum.example", &format!("did:nostr:{OWNER}"))
            .expect("valid node")
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn runtime_config_follows_the_forum_toml_rules() {
        let did = format!("did:nostr:{OWNER}");
        let origin = "https://stratum.example";
        assert_eq!(node_from_env(env(&[])), None);
        assert_eq!(
            node_from_env(env(&[("STRATUM_ORIGIN", origin), ("STRATUM_NODE", &did)])),
            Some(node())
        );
        for bad in [
            vec![("STRATUM_ORIGIN", origin)],
            vec![("STRATUM_NODE", did.as_str())],
            vec![
                ("STRATUM_ORIGIN", "https://stratum.example/"),
                ("STRATUM_NODE", &did),
            ],
            vec![
                ("STRATUM_ORIGIN", "http://stratum.example"),
                ("STRATUM_NODE", &did),
            ],
            vec![("STRATUM_ORIGIN", origin), ("STRATUM_NODE", OWNER)],
        ] {
            assert_eq!(node_from_env(env(&bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn pod_urls_are_built_under_the_canonical_origin() {
        let n = node();
        let root = pod_url(&n, OWNER, "").expect("root");
        assert_eq!(
            root.as_str(),
            format!("https://stratum.example/pods/{OWNER}/")
        );
        let file = pod_url(&n, OWNER, "notes/2026-12_v1.0~draft.txt").expect("file");
        assert_eq!(
            file.as_str(),
            format!("https://stratum.example/pods/{OWNER}/notes/2026-12_v1.0~draft.txt")
        );
        let container = pod_url(&n, OWNER, "notes/").expect("container");
        assert!(container.as_str().ends_with("/notes/"));
    }

    #[test]
    fn pod_urls_refuse_what_the_gate_or_a_url_parser_would_change() {
        let n = node();
        assert_eq!(
            pod_url(&n, &OWNER.to_uppercase(), ""),
            Err(PodUrlError::Owner)
        );
        assert_eq!(pod_url(&n, &OWNER[..63], ""), Err(PodUrlError::Owner));
        assert_eq!(
            pod_url(&n, &format!("{OWNER}0"), ""),
            Err(PodUrlError::Owner)
        );
        for (path, why) in [
            ("/notes", PodUrlError::EmptySegment),
            ("notes//a", PodUrlError::EmptySegment),
            ("notes//", PodUrlError::EmptySegment),
            ("./a", PodUrlError::DotSegment),
            ("a/../b", PodUrlError::DotSegment),
            ("..", PodUrlError::DotSegment),
            ("my file.txt", PodUrlError::Character),
            ("a%2Fb", PodUrlError::Character),
            ("a?b", PodUrlError::Character),
            ("a#b", PodUrlError::Character),
            ("caf\u{e9}.txt", PodUrlError::Character),
            ("a\\b", PodUrlError::Character),
            ("a:b", PodUrlError::Character),
        ] {
            assert_eq!(pod_url(&n, OWNER, path), Err(why), "{path:?}");
        }
    }

    #[test]
    fn a_body_travels_exactly_with_put_and_post() {
        let get = StratumRequest::Get {
            accept: "text/turtle".into(),
        };
        assert_eq!((get.method(), get.body()), ("GET", None));
        assert_eq!(get.headers(), vec![("Accept", "text/turtle")]);
        assert_eq!(StratumRequest::Head.body(), None);
        assert_eq!(StratumRequest::Delete.body(), None);

        let put = StratumRequest::Put {
            body: Vec::new(),
            content_type: "text/plain".into(),
            precondition: WritePrecondition::CreateOnly,
        };
        assert_eq!((put.method(), put.body()), ("PUT", Some(&[][..])));
        assert_eq!(
            put.headers(),
            vec![("Content-Type", "text/plain"), ("If-None-Match", "*")]
        );
        let replace = StratumRequest::Put {
            body: b"x".to_vec(),
            content_type: "text/plain".into(),
            precondition: WritePrecondition::Replace("\"v1\"".into()),
        };
        assert_eq!(replace.headers()[1], ("If-Match", "\"v1\""));

        let post = StratumRequest::PostJson {
            body: b"{}".to_vec(),
        };
        assert_eq!((post.method(), post.body()), ("POST", Some(&b"{}"[..])));
        assert_eq!(post.headers(), vec![("Content-Type", "application/json")]);
    }
}
