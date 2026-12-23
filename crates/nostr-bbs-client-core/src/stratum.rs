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
//! - [`StratumUrl::for_path`] builds a URL from a `PodPath`, whose grammar
//!   admits only characters that need no percent-encoding, so the browser
//!   sends the exact string that was signed.
//! - [`StratumRequest`] carries a body only on `PUT` and `POST`, so a bodiless
//!   `POST` (which some browsers send with `Content-Length: 0`, and which the
//!   gate then requires a `payload` for) cannot be expressed.
//! - Every token is signed through
//!   [`crate::auth::nip98::sign_nip98_token`], which adds a
//!   nonce, so two identical requests in one second are not replays. Never
//!   use `nostr_bbs_core::nip98::create_token_at` for Stratum: it has no
//!   nonce.

pub use nostr_bbs_config::stratum::StratumNode;
use nostr_bbs_config::stratum::{NODE_ENV_KEY, ORIGIN_ENV_KEY};
pub use stratum_node_core::{InvitationId, OperationId, PodPath};
pub mod admission;
pub mod files;
pub mod join;
pub mod membership;
pub mod mesh;
pub mod reply;
pub mod session;
#[cfg(any(test, target_arch = "wasm32"))]
pub mod speech;
pub mod steward;
pub mod terminal;
pub mod transport;
pub mod ui;
pub mod voice;
pub mod windows;

use nostr_bbs_core::signer::Signer;

use crate::auth::nip98::{sign_nip98_token, Nip98ClientError};
pub use reply::{Failure, Reply};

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
    /// The URL of `path` on `node`. A [`PodPath`] admits only characters no
    /// URL parser re-encodes, so the result is sent exactly as signed.
    pub fn for_path(node: &StratumNode, path: &PodPath) -> Self {
        Self(format!("{}{}", node.origin(), path.as_str()))
    }

    /// Internal constructor for fixed validated API paths (e.g. `/api/v1/sessions/attach`).
    pub(crate) fn from_trusted_raw(url: String) -> Self {
        Self(url)
    }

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
    /// Post a JSON document (the admission routes and the steward route).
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

/// The response fields the transport reads. Each is CORS-safelisted or in
/// the gate's `Access-Control-Expose-Headers`, so a page on another origin
/// can read it (pinned by a test).
pub const READ_RESPONSE_HEADERS: [&str; 4] = [CONTENT_TYPE, CONTENT_LENGTH, ETAG, RETRY_AFTER];

const CONTENT_TYPE: &str = "Content-Type";
const CONTENT_LENGTH: &str = "Content-Length";
const ETAG: &str = "ETag";
const RETRY_AFTER: &str = "Retry-After";

/// The largest answer body read for a [`Budget::Quick`] request: 1 MiB.
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// The largest body read for a [`Budget::Preview`]: 20 MiB.
pub const MAX_PREVIEW_BYTES: usize = 20 * 1024 * 1024;

/// The largest body read for a [`Budget::Transfer`]: 256 MiB.
pub const MAX_TRANSFER_BYTES: usize = 256 * 1024 * 1024;

/// How long a request may take, body included, and how much of its answer
/// is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Budget {
    /// Membership checks, listings, admission calls and the small profile
    /// writes: 12 seconds, 1 MiB.
    Quick,
    /// A file read for preview: 60 seconds, 20 MiB.
    Preview,
    /// An upload or a download: 10 minutes, 256 MiB. The gate enforces its
    /// own body deadline on uploads.
    Transfer,
}

impl Budget {
    /// The deadline, in milliseconds.
    pub fn timeout_ms(self) -> u32 {
        match self {
            Self::Quick => 12_000,
            Self::Preview => 60_000,
            Self::Transfer => 600_000,
        }
    }

    /// The most answer bytes read.
    pub fn max_body(self) -> usize {
        match self {
            Self::Quick => MAX_ANSWER_BYTES,
            Self::Preview => MAX_PREVIEW_BYTES,
            Self::Transfer => MAX_TRANSFER_BYTES,
        }
    }
}

/// Signs `request` to `url` with `signer` and sends it at once, from the
/// browser, to the node.
///
/// The signature is made immediately before `fetch`, with the current time
/// and a fresh nonce, because the gate accepts a signed request for only
/// ±60 seconds. Before signing, the URL goes through the browser's own parser
/// and is refused if the result differs, so the signed string is the string
/// sent. The request carries no cookies, and the whole exchange, body
/// included, is abandoned after the [`Budget`]'s deadline. A redirect is
/// never followed, and an answer that is not from the signed URL is refused
/// ([`Failure::Redirected`]). The body is read as a stream and the request
/// aborted at the first chunk that would pass the budget's limit (or before
/// reading, when `Content-Length` already does), so memory never holds more
/// than the limit; either way [`Reply::truncated`] is set.
///
/// Every HTTP status, the gate's refusals included, is an `Ok` [`Reply`].
/// When no answer can be read, a second, unsigned `no-cors` request to the
/// node's notice route tells [`Failure::OriginNotAllowed`] (the node answers,
/// but not with CORS fields for this site: not allowed, or its gate holds no
/// member directory yet) from [`Failure::Unreachable`].
///
/// # Errors
///
/// The [`Failure`] saying why no answer was obtained.
pub async fn signed_fetch(
    node: &StratumNode,
    signer: &dyn Signer,
    url: &StratumUrl,
    request: &StratumRequest,
    budget: Budget,
) -> Result<reply::Reply, reply::Failure> {
    browser::signed_fetch(node, signer, url, request, budget).await
}

/// Fetches the node's admission notice, unsigned.
///
/// # Errors
///
/// The [`Failure`] saying why no answer was obtained.
pub async fn fetch_notice(node: &StratumNode) -> Result<reply::Reply, reply::Failure> {
    browser::fetch_notice(node).await
}

/// Takes any `#stratum-join=` entry out of the address bar, replacing the
/// current history entry so the invitation is not left in history, and keeps
/// a valid invitation in this tab's `sessionStorage`.
///
/// Call it once at page start, before any routing or sign-in redirect, so an
/// invitation link followed while signed out survives the sign-in.
pub fn capture_invitation_from_address() {
    browser::capture_invitation();
}

/// The invitation captured by [`capture_invitation_from_address`], removed
/// from storage as it is returned.
pub fn take_pending_invitation() -> Option<InvitationId> {
    browser::take_pending_invitation()
}

/// Resolves after `ms` milliseconds (browser only; native returns at once).
pub async fn sleep_ms(ms: u32) {
    browser::sleep_ms(ms).await;
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::reply::{Failure, Reply};
    use super::*;
    use wasm_bindgen::{closure::Closure, JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    /// How long the reachability check may take: 6 seconds.
    const PROBE_TIMEOUT_MS: u32 = 6_000;

    /// Clears the abort timer when dropped.
    struct Deadline {
        window: web_sys::Window,
        handle: i32,
        _closure: Closure<dyn FnMut()>,
    }

    impl Drop for Deadline {
        fn drop(&mut self) {
            self.window.clear_timeout_with_handle(self.handle);
        }
    }

    fn deadline(
        window: &web_sys::Window,
        controller: &web_sys::AbortController,
        ms: u32,
    ) -> Option<Deadline> {
        let controller = controller.clone();
        let closure = Closure::<dyn FnMut()>::new(move || controller.abort());
        let handle = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                closure.as_ref().unchecked_ref(),
                i32::try_from(ms).unwrap_or(i32::MAX),
            )
            .ok()?;
        Some(Deadline {
            window: window.clone(),
            handle,
            _closure: closure,
        })
    }

    fn is_abort(error: &JsValue) -> bool {
        error
            .dyn_ref::<js_sys::Error>()
            .is_some_and(|e| e.name() == "AbortError")
    }

    /// The `sessionStorage` key holding an invitation taken from the address
    /// bar until a signed-in member's card picks it up.
    const PENDING_INVITATION_KEY: &str = "stratum-join-pending";

    fn session_storage() -> Option<web_sys::Storage> {
        web_sys::window()?.session_storage().ok().flatten()
    }

    pub(super) fn capture_invitation() {
        let Some(window) = web_sys::window() else {
            return;
        };
        let location = window.location();
        let Ok(hash) = location.hash() else {
            return;
        };
        let (kept, rest) = super::admission::split_join_fragment(&hash);
        let Some(rest) = rest else {
            return;
        };
        if let (Some(invitation), Some(storage)) = (kept, session_storage()) {
            let _ = storage.set_item(PENDING_INVITATION_KEY, &invitation.to_string());
        }
        let path = location.pathname().unwrap_or_default();
        let search = location.search().unwrap_or_default();
        let url = if rest.is_empty() {
            format!("{path}{search}")
        } else {
            format!("{path}{search}#{rest}")
        };
        if let Ok(history) = window.history() {
            let _ = history.replace_state_with_url(&JsValue::NULL, "", Some(&url));
        }
    }

    pub(super) fn take_pending_invitation() -> Option<InvitationId> {
        let storage = session_storage()?;
        let value = storage.get_item(PENDING_INVITATION_KEY).ok().flatten()?;
        let _ = storage.remove_item(PENDING_INVITATION_KEY);
        super::admission::parse_invitation(&value).ok()
    }

    pub(super) async fn sleep_ms(ms: u32) {
        let promise = js_sys::Promise::new(&mut |resolve, _| {
            if let Some(window) = web_sys::window() {
                let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(
                    &resolve,
                    i32::try_from(ms).unwrap_or(i32::MAX),
                );
            }
        });
        let _ = JsFuture::from(promise).await;
    }

    /// Why an exchange produced no readable answer.
    enum Outcome {
        /// The deadline passed.
        TimedOut,
        /// Nothing readable came back: network, DNS, TLS or CORS.
        NoAnswer,
        /// A redirect, or an answer from another URL.
        Redirected,
    }

    /// Reads at most `max_body` bytes of the body as a stream, aborting the
    /// request at the first chunk that would cross the limit, so memory
    /// never holds more than the limit whatever the length header said.
    async fn read_reply(
        resp: web_sys::Response,
        controller: &web_sys::AbortController,
        max_body: usize,
    ) -> Result<Reply, JsValue> {
        let headers = resp.headers();
        let get = |name: &str| headers.get(name).ok().flatten();
        let content_type = get(CONTENT_TYPE);
        let etag = get(ETAG);
        let retry_after = get(RETRY_AFTER);
        let mut reply = Reply {
            status: resp.status(),
            body: Vec::new(),
            content_type,
            etag,
            retry_after,
            truncated: false,
        };
        let Some(stream) = resp.body() else {
            return Ok(reply);
        };
        if transport::declared_too_large(get(CONTENT_LENGTH).as_deref(), max_body) {
            reply.truncated = true;
            let _ = stream.cancel();
            controller.abort();
            return Ok(reply);
        }
        let reader: web_sys::ReadableStreamDefaultReader = stream.get_reader().unchecked_into();
        let mut cap = transport::BodyCap::new(max_body);
        loop {
            let step = JsFuture::from(reader.read()).await?;
            let done = js_sys::Reflect::get(&step, &JsValue::from_str("done"))?
                .as_bool()
                .unwrap_or(true);
            if done {
                break;
            }
            let chunk =
                js_sys::Uint8Array::new(&js_sys::Reflect::get(&step, &JsValue::from_str("value"))?);
            let len = usize::try_from(chunk.length()).unwrap_or(usize::MAX);
            match cap.take(len) {
                transport::Take::All => {
                    let start = reply.body.len();
                    reply.body.resize(start + len, 0);
                    chunk.copy_to(&mut reply.body[start..]);
                }
                transport::Take::Stop(keep) => {
                    let start = reply.body.len();
                    reply.body.resize(start + keep, 0);
                    chunk
                        .subarray(0, u32::try_from(keep).unwrap_or(u32::MAX))
                        .copy_to(&mut reply.body[start..]);
                    reply.truncated = true;
                    let _ = reader.cancel();
                    controller.abort();
                    break;
                }
            }
        }
        Ok(reply)
    }

    // Dropping a request (for example on a voice target change) must also
    // stop the browser fetch. Do not abort a normally completed response.
    struct Pending(Option<web_sys::AbortController>);
    impl Drop for Pending {
        fn drop(&mut self) {
            if let Some(c) = self.0.take() {
                c.abort();
            }
        }
    }

    /// Sends `init` to `url` under a deadline, never following a redirect,
    /// and reads the answer.
    async fn exchange(
        window: &web_sys::Window,
        url: &str,
        init: &web_sys::RequestInit,
        timeout_ms: u32,
        max_body: usize,
    ) -> Result<Reply, Outcome> {
        let controller = web_sys::AbortController::new().map_err(|_| Outcome::NoAnswer)?;
        init.set_signal(Some(&controller.signal()));
        init.set_redirect(web_sys::RequestRedirect::Manual);
        let mut pending = Pending(Some(controller.clone()));
        let _deadline = deadline(window, &controller, timeout_ms);
        let request =
            web_sys::Request::new_with_str_and_init(url, init).map_err(|_| Outcome::NoAnswer)?;
        let resp = match JsFuture::from(window.fetch_with_request(&request)).await {
            Ok(resp) => resp,
            Err(e) if is_abort(&e) => return Err(Outcome::TimedOut),
            Err(_) => return Err(Outcome::NoAnswer),
        };
        let resp: web_sys::Response = resp.dyn_into().map_err(|_| Outcome::NoAnswer)?;
        let opaque_redirect = resp.type_() == web_sys::ResponseType::Opaqueredirect;
        if transport::check_final_url(url, &resp.url(), resp.redirected(), opaque_redirect).is_err()
        {
            controller.abort();
            return Err(Outcome::Redirected);
        }
        match read_reply(resp, &controller, max_body).await {
            Ok(reply) => {
                pending.0 = None;
                Ok(reply)
            }
            Err(e) if is_abort(&e) => Err(Outcome::TimedOut),
            Err(_) => Err(Outcome::NoAnswer),
        }
    }

    /// Whether the node answers at all, asked without CORS: a `no-cors`
    /// request yields an opaque answer from any server that answers, and
    /// fails only when nothing does.
    async fn node_answers(window: &web_sys::Window, node: &StratumNode) -> bool {
        let init = web_sys::RequestInit::new();
        init.set_method("GET");
        init.set_mode(web_sys::RequestMode::NoCors);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        // A redirect is an answer too; it is not followed.
        init.set_redirect(web_sys::RequestRedirect::Manual);
        let url = super::admission::AdmissionRoute::Notice.url(node);
        let controller = match web_sys::AbortController::new() {
            Ok(c) => c,
            Err(_) => return false,
        };
        init.set_signal(Some(&controller.signal()));
        let _deadline = deadline(window, &controller, PROBE_TIMEOUT_MS);
        let Ok(request) = web_sys::Request::new_with_str_and_init(url.as_str(), &init) else {
            return false;
        };
        JsFuture::from(window.fetch_with_request(&request))
            .await
            .is_ok()
    }

    async fn classify(window: &web_sys::Window, node: &StratumNode, outcome: Outcome) -> Failure {
        match outcome {
            Outcome::TimedOut => Failure::TimedOut,
            Outcome::Redirected => Failure::Redirected,
            Outcome::NoAnswer if node_answers(window, node).await => Failure::OriginNotAllowed,
            Outcome::NoAnswer => Failure::Unreachable,
        }
    }

    pub(super) async fn signed_fetch(
        node: &StratumNode,
        signer: &dyn Signer,
        url: &StratumUrl,
        request: &StratumRequest,
        budget: Budget,
    ) -> Result<Reply, Failure> {
        let window = web_sys::window().ok_or(Failure::Unreachable)?;
        let parsed = web_sys::Url::new(url.as_str()).map_err(|_| Failure::UrlRewritten)?;
        if parsed.href() != url.as_str() {
            return Err(Failure::UrlRewritten);
        }

        let created_at = (js_sys::Date::now() / 1000.0) as u64;
        let nonce = crate::auth::nip98::next_nonce();
        let auth = authorization(signer, url, request, created_at, &nonce)
            .await
            .map_err(|e| Failure::Signer(e.to_string()))?;

        let headers = web_sys::Headers::new().map_err(|_| Failure::Unreachable)?;
        headers
            .set("Authorization", &auth)
            .map_err(|_| Failure::Unreachable)?;
        for (name, value) in request.headers() {
            headers.set(name, value).map_err(|_| Failure::Unreachable)?;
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
        match exchange(
            &window,
            url.as_str(),
            &init,
            budget.timeout_ms(),
            budget.max_body(),
        )
        .await
        {
            Ok(reply) => Ok(reply),
            Err(outcome) => Err(classify(&window, node, outcome).await),
        }
    }

    pub(super) async fn fetch_notice(node: &StratumNode) -> Result<Reply, Failure> {
        let window = web_sys::window().ok_or(Failure::Unreachable)?;
        let init = web_sys::RequestInit::new();
        init.set_method("GET");
        init.set_mode(web_sys::RequestMode::Cors);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        let url = super::admission::AdmissionRoute::Notice.url(node);
        match exchange(
            &window,
            url.as_str(),
            &init,
            Budget::Quick.timeout_ms(),
            Budget::Quick.max_body(),
        )
        .await
        {
            Ok(reply) => Ok(reply),
            Err(outcome) => Err(classify(&window, node, outcome).await),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod browser {
    //! Off the browser there is no `fetch`: every request reports
    //! [`Failure::Unreachable`](super::reply::Failure::Unreachable). Native
    //! code drives the pure logic directly instead.
    use super::reply::{Failure, Reply};
    use super::*;

    pub(super) async fn sleep_ms(_ms: u32) {}

    pub(super) fn capture_invitation() {}

    pub(super) fn take_pending_invitation() -> Option<InvitationId> {
        None
    }

    pub(super) async fn signed_fetch(
        _node: &StratumNode,
        _signer: &dyn Signer,
        _url: &StratumUrl,
        _request: &StratumRequest,
        _budget: Budget,
    ) -> Result<Reply, Failure> {
        Err(Failure::Unreachable)
    }

    pub(super) async fn fetch_notice(_node: &StratumNode) -> Result<Reply, Failure> {
        Err(Failure::Unreachable)
    }
}

#[cfg(test)]
mod tests {
    use stratum_node_core::DidNostr;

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
    fn urls_are_the_canonical_origin_followed_by_the_pod_path() {
        let owner = DidNostr::from_hex(OWNER).expect("valid");
        let root = PodPath::pod_root(&owner);
        assert_eq!(
            StratumUrl::for_path(&node(), &root).as_str(),
            format!("https://stratum.example/pods/{OWNER}/")
        );
        let file =
            PodPath::parse(&format!("/pods/{OWNER}/notes/2026-12_v1.0~draft.txt")).expect("valid");
        assert_eq!(
            StratumUrl::for_path(&node(), &file).as_str(),
            format!("https://stratum.example/pods/{OWNER}/notes/2026-12_v1.0~draft.txt")
        );
    }

    /// The gate's preflight `Access-Control-Allow-Headers` on pod routes
    /// (Stratum 0.1.0-alpha.14 forum tier, D2): a request header outside
    /// it fails the preflight to a pod path.
    const GATE_ALLOWED_REQUEST_HEADERS: [&str; 6] = [
        "Accept",
        "Authorization",
        "Content-Type",
        "If-Match",
        "If-None-Match",
        "Range",
    ];

    /// The gate's preflight `Access-Control-Allow-Headers` on the
    /// admission routes and the steward route (Stratum review FT-1, L4,
    /// FT76): narrower than a pod's, so `If-Match`, `If-None-Match` or
    /// `Range` there fails the preflight.
    const GATE_CONTROLLER_REQUEST_HEADERS: [&str; 3] = ["Accept", "Authorization", "Content-Type"];

    /// What a cross-origin page can read: the CORS-safelisted response
    /// headers plus the gate's `Access-Control-Expose-Headers`.
    const READABLE_RESPONSE_HEADERS: [&str; 22] = [
        "Cache-Control",
        "Content-Language",
        "Content-Length",
        "Content-Type",
        "Expires",
        "Last-Modified",
        "Pragma",
        "ETag",
        "Location",
        "Link",
        "WAC-Allow",
        "Allow",
        "Accept-Patch",
        "Accept-Post",
        "Accept-Put",
        "Content-Range",
        "Accept-Ranges",
        "Retry-After",
        "WWW-Authenticate",
        "MS-Author-Via",
        "Updates-Via",
        "Vary",
    ];

    #[test]
    fn every_request_header_sent_is_one_the_gate_allows() {
        let requests = [
            StratumRequest::Get {
                accept: "*/*".into(),
            },
            StratumRequest::Head,
            StratumRequest::Delete,
            StratumRequest::Put {
                body: Vec::new(),
                content_type: "text/plain".into(),
                precondition: WritePrecondition::CreateOnly,
            },
            StratumRequest::Put {
                body: Vec::new(),
                content_type: "text/plain".into(),
                precondition: WritePrecondition::Replace("\"v\"".into()),
            },
            StratumRequest::PostJson { body: Vec::new() },
        ];
        for request in requests {
            let mut names: Vec<&str> = request.headers().iter().map(|(n, _)| *n).collect();
            names.push("Authorization");
            for name in names {
                assert!(
                    GATE_ALLOWED_REQUEST_HEADERS.contains(&name),
                    "{name} would fail the preflight"
                );
            }
        }
    }

    #[test]
    fn requests_to_admission_and_steward_routes_send_only_their_headers() {
        // Every request shape the forum sends to a controller route: the
        // operation read (`GET`, JSON), and redeem, confirm, the steward
        // probe and the steward issue (`POST`, JSON). The notice read is
        // unsigned and sends no header at all.
        let requests = [
            StratumRequest::Get {
                accept: "application/json".into(),
            },
            StratumRequest::PostJson {
                body: steward::probe_body(),
            },
        ];
        for request in requests {
            let mut names: Vec<&str> = request.headers().iter().map(|(n, _)| *n).collect();
            names.push("Authorization");
            for name in names {
                assert!(
                    GATE_CONTROLLER_REQUEST_HEADERS.contains(&name),
                    "{name} would fail the preflight to a controller route"
                );
            }
        }
    }

    #[test]
    fn every_response_header_read_is_readable_cross_origin() {
        // The fields `read_reply` reads, and nothing else (`Date` is not).
        for name in READ_RESPONSE_HEADERS {
            assert!(
                READABLE_RESPONSE_HEADERS.contains(&name),
                "{name} is not readable by a page on another origin"
            );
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
