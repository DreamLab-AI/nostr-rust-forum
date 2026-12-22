//! nostr-bbs Pod Worker (Rust)
//!
//! Per-user Solid pod storage backed by R2 + KV, with NIP-98 authentication,
//! WAC (Web Access Control) enforcement, LDP container support, ACL CRUD,
//! pod provisioning, WebID profile management, remoteStorage compatibility,
//! Solid Notifications (webhooks), HTTP 402 payments (Web Ledgers spec),
//! and `did:nostr` DID document resolution.
//!
//! Payments: `/pay/` routes provide balance queries, multi-chain TXO deposits,
//! and metered resource access via `did:nostr:<pubkey>` identities. Users and
//! agents are indistinguishable at the protocol level.
//!
//! Port of `workers/pod-api/index.ts`.

mod acl;
mod auth;
mod conditional;
mod container;
mod content_negotiation;
mod contexts;
mod deposit_address;
mod did;
mod expiry;
mod git;
#[cfg(test)]
mod golden_tests;
mod layout;
mod media_types;
mod notifications;
mod patch;
mod pay_ledger;
mod payments;
mod provision;
mod quota;
mod remote_storage;
mod ticket;
mod webid;
mod zone_media;

// JSS Phase 1 staging (ADR-086/087): inert re-export shim for the upstream
// `export-jsonld` feature. Compiles to an empty surface today; activation is
// gated on the `solid-pod-rs-phase1` feature. See `docs/consumer-surface-map.md`.
//
// The `provision-keys` and `nip05-endpoint` shims were removed at closeout
// (2026-07-03): CF-native equivalents already serve those paths (`provision.rs`
// and the `/.well-known/nostr.json` handler below), so the parked shims only
// advertised upstream parity the wasm32 CF Workers target cannot link (ADR-087).
mod export;

use acl::{
    coerce_required_mode_for_acl, evaluate_access, find_effective_acl, wac_allow_header, AccessMode,
};
use base64::Engine as _;
use worker::*;

/// Maximum request body size: 50 MB.
const MAX_BODY_SIZE: u64 = 50 * 1024 * 1024;

/// Defense-in-depth path-traversal guard for pod resource paths (P2).
///
/// The `r2_key` is built as `pods/{owner}{resource_path}`. ACL scoping plus
/// WHATWG URL normalization already contain most traversal, but this helper
/// adds an explicit decode-then-validate rejection so a crafted path can never
/// escape the `pods/{owner}/` prefix. Rejects, before any R2 key is built:
///   - literal `..` parent-directory segments;
///   - percent-encoded dots (`%2e`/`%2E`) that decode to `.` (re-encoded
///     traversal such as `%2e%2e%2f`);
///   - percent-encoded slashes (`%2f`/`%2F`) that decode to `/` (smuggled path
///     separators the prefix check would otherwise miss);
///   - backslashes (`\`), which some clients/proxies treat as separators;
///   - NUL bytes (`%00` or raw `\0`), a classic truncation vector.
///
/// Returns `true` when the path is safe to use in an `r2_key`.
fn is_safe_resource_path(resource_path: &str) -> bool {
    // Raw forbidden bytes.
    if resource_path.contains('\\') || resource_path.contains('\0') {
        return false;
    }
    if resource_path.contains("..") {
        return false;
    }

    // Inspect percent-encodings WITHOUT a full decode (we cannot fully decode
    // here without pulling in a decoder, and a single-pass lowercase scan is
    // sufficient to catch the encoded dot/slash/NUL forms).
    let lower = resource_path.to_ascii_lowercase();
    if lower.contains("%2e") // encoded '.'
        || lower.contains("%2f") // encoded '/'
        || lower.contains("%5c") // encoded '\'
        || lower.contains("%00")
    // encoded NUL
    {
        return false;
    }

    true
}

/// Regex-equivalent pattern for pod routes: `/pods/{64 hex chars}{optional path}`.
/// We parse manually instead of pulling in `regex` to keep the WASM binary small.
fn parse_pod_route(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/pods/")?;
    if rest.len() < 64 {
        return None;
    }
    let (pubkey, remainder) = rest.split_at(64);
    // Validate hex characters
    if !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Remainder must be empty or start with '/'
    if !remainder.is_empty() && !remainder.starts_with('/') {
        return None;
    }
    let resource_path = if remainder.is_empty() { "/" } else { remainder };
    // Defense-in-depth: reject traversal/encoded-separator paths before any
    // caller can build an `r2_key` from this value (P2).
    if !is_safe_resource_path(resource_path) {
        return None;
    }
    Some((pubkey, resource_path))
}

/// Check whether a resource path targets an `.acl` sidecar document.
fn is_acl_path(path: &str) -> bool {
    path.ends_with(".acl")
}

/// What a write may do when an object already exists at its target key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingObject {
    /// Create only: an existing object makes the write fail (409).
    Refuse,
    /// The write may replace an existing object.
    Replace,
}

/// Decide whether a POST may replace an existing object.
///
/// POST is authorised by `acl:Append`, which WAC defines as adding data
/// without modifying what is there. A container POST therefore always
/// creates a new child and never replaces one. A POST to a non-container
/// path keeps its historical overwrite behaviour only for an agent that also
/// holds `acl:Write` on the target; an Append-only agent may create it but
/// not replace it.
fn post_write_policy(target_is_container: bool, agent_has_write: bool) -> ExistingObject {
    if !target_is_container && agent_has_write {
        ExistingObject::Replace
    } else {
        ExistingObject::Refuse
    }
}

/// Whether an agent WITHOUT `acl:Write` may create `path` through a POST to
/// a non-container path.
///
/// Append-only creation is held to the same naming rule as a container
/// `Slug` ([`container::accepted_slug`]): the created name (final segment)
/// must not be a dot-file, any case variant of an ACL/meta sidecar, or
/// contain bytes outside `[A-Za-z0-9._-]`. Agents with `acl:Write` keep the
/// unrestricted behaviour; sidecar paths themselves are already routed to the
/// `.acl` handler or elevated to `acl:Control`.
fn append_only_name_allowed(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    container::accepted_slug(Some(name)).is_some()
}

/// Why a POST to a non-container path is refused before any write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostRefusal {
    /// Append-only agent naming a dot-file or sidecar (403).
    ForbiddenName,
    /// Append-only agent targeting an object that already exists (409).
    Exists,
}

impl PostRefusal {
    /// HTTP status for the refusal.
    fn status(self) -> u16 {
        match self {
            PostRefusal::ForbiddenName => 403,
            PostRefusal::Exists => 409,
        }
    }

    /// Client-facing message for the refusal.
    fn message(self) -> &'static str {
        match self {
            PostRefusal::ForbiddenName => {
                "acl:Append cannot create a dot-file or sidecar-named resource"
            }
            PostRefusal::Exists => "Resource already exists; acl:Write is required to replace it",
        }
    }
}

/// Decide a POST to a non-container path before quota is reserved.
///
/// `exists` is the result of an R2 `head()` on the target and is only
/// consulted for an Append-only agent. It is a first line of defence: the
/// create-only conditional put ([`create_only_condition`]) still guards the
/// window between this check and the write.
fn non_container_post_gate(
    agent_has_write: bool,
    path: &str,
    exists: bool,
) -> std::result::Result<ExistingObject, PostRefusal> {
    if !agent_has_write && !append_only_name_allowed(path) {
        return Err(PostRefusal::ForbiddenName);
    }
    let policy = post_write_policy(false, agent_has_write);
    if policy == ExistingObject::Refuse && exists {
        return Err(PostRefusal::Exists);
    }
    Ok(policy)
}

/// Return a quota reservation that will not be used (refused or failed write).
async fn refund_reservation(db: &D1Database, account: &str, bytes: u64, limit: u64) {
    if bytes > 0 {
        quota::update_usage_d1(db, account, -(bytes as i64), limit)
            .await
            .ok();
    }
}

/// R2 condition that makes a put succeed only when no object exists at the
/// key. workerd maps an `etagDoesNotMatch` of `"*"` to a wildcard etag, so
/// R2 evaluates the existence check atomically with the write (no
/// check-then-put race); a failed condition yields `Ok(None)` from
/// `PutOptionsBuilder::execute`. `tests/r2_create_only.mjs` demonstrates this
/// under workerd/miniflare (second create-only put refused; a literal
/// non-matching etag still writes, so `"*"` is not compared literally). The
/// non-container POST additionally runs a `head()` pre-check.
fn create_only_condition() -> Conditional {
    Conditional {
        etag_does_not_match: Some("*".into()),
        ..Default::default()
    }
}

/// Access mode a container POST must hold on the CHILD it is about to
/// create, or `None` when the child path may never be created through a
/// container POST at all.
///
/// The container's `acl:Append` authorises adding ordinary members only.
/// Any child that the shared sidecar policy elevates (an `.acl` / `.meta`
/// sidecar, which needs `acl:Control` of the protected resource) is refused
/// outright, independently of `Slug` filtering.
fn container_post_child_mode(child_path: &str) -> Option<AccessMode> {
    if is_acl_path(child_path) {
        return None;
    }
    match coerce_required_mode_for_acl(child_path, "POST") {
        AccessMode::Append => Some(AccessMode::Append),
        _ => None,
    }
}

/// Check whether a resource path targets the pod provisioning endpoint.
fn is_provision_path(path: &str) -> bool {
    path == "/.provision"
}

/// Check whether a resource path targets the pod deprovision endpoint.
fn is_deprovision_path(path: &str) -> bool {
    path == "/.deprovision"
}

/// Forum Worker pod names are Nostr x-only pubkeys.
///
/// Native solid-pod-rs can create named pods through `POST /.pods`; this
/// Worker maps that surface onto the existing `/pods/{pubkey}/` storage model
/// so the authenticated creator and ACL owner remain the same identity.
fn is_valid_worker_pod_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The class of a NIP-98 verification failure for the 401 body: the error's
/// own summary up to its first colon, so "URL mismatch" or "payload hash
/// mismatch", never the token or request URLs the full text would carry.
fn nip98_failure_class(e: &impl std::fmt::Display) -> String {
    let text = e.to_string();
    text.split(':').next().unwrap_or("").trim().to_string()
}

/// Map a `worker::Method` enum to its string name.
fn method_str(m: &Method) -> &'static str {
    match m {
        Method::Get => "GET",
        Method::Head => "HEAD",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Options => "OPTIONS",
        Method::Patch => "PATCH",
        Method::Connect => "CONNECT",
        Method::Trace => "TRACE",
        _ => "GET",
    }
}

/// Build CORS headers from the `EXPECTED_ORIGIN` env var.
///
/// Uses the canonical [`nostr_bbs_core::POD_CORS_HEADERS`] constant for the
/// extended method/header set required by the Solid/LDP protocol.
fn cors_headers(env: &Env) -> Headers {
    let origin = env
        .var("EXPECTED_ORIGIN")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "*".to_string());
    let wildcard = origin == "*";

    let headers = Headers::new();
    headers.set("Access-Control-Allow-Origin", &origin).ok();
    for (name, value) in nostr_bbs_core::POD_CORS_HEADERS {
        // Per the Fetch/CORS spec, `Access-Control-Allow-Credentials: true` is
        // invalid alongside a wildcard `Allow-Origin` (browsers reject the
        // combination). When no concrete `EXPECTED_ORIGIN` is configured we fall
        // back to `*`, so we must NOT also advertise credentialed access — emit a
        // spec-valid header set instead of a self-contradicting one.
        if wildcard && *name == "Access-Control-Allow-Credentials" {
            continue;
        }
        headers.set(name, value).ok();
    }
    // Defense-in-depth against MIME-sniffing of stored pod content into an
    // executable type (stored-XSS). Applied to every response that uses this
    // shared builder.
    headers.set("X-Content-Type-Options", "nosniff").ok();
    headers
}

/// Neutralize active content for resources served as HTML.
///
/// Pod resources are *data*, not applications. A party who can store HTML in a
/// world-readable container (e.g. `public/`, or a poisoned `/profile/card`)
/// could otherwise execute script on the pod's web origin — a stored-XSS that,
/// on a shared app/pod origin, can read another user's persisted key material.
/// `Content-Security-Policy: sandbox` (without `allow-scripts`) runs the
/// document with scripting disabled; `default-src 'none'` blocks subresource
/// loads. JSON-LD (`application/ld+json`) WebID data is unaffected — browsers
/// and RDF consumers parse it rather than execute it.
fn add_html_safety_headers(headers: &Headers, content_type: &str) {
    if is_active_document_type(content_type) {
        headers
            .set("Content-Security-Policy", "default-src 'none'; sandbox")
            .ok();
    }
}

/// Whether a stored `Content-Type` is one a browser executes script from
/// when the resource is opened directly: HTML, XHTML, SVG, and XML (which can
/// carry an XSLT or an embedded SVG/XHTML island). The media type is compared
/// case-insensitively and without parameters, since the uploader chose the
/// spelling: `Text/HTML` is parsed as HTML all the same. An SVG shown through
/// `<img>` is unaffected by the sandbox; only direct navigation is.
fn is_active_document_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media.as_str(),
        "text/html" | "application/xhtml+xml" | "image/svg+xml" | "text/xml" | "application/xml"
    ) || media.ends_with("+xml")
}

/// Recover an image `Content-Type` from a resource path extension when the
/// stored type is the generic `application/octet-stream`.
///
/// The old upload client PUT every blob as `application/octet-stream`, so images
/// stored before the client fix carry that type. Combined with `nosniff` (set on
/// every response above) browsers refuse to render them in `<img>`, and the
/// image→ASCII transform below is gated on an `image/*` type, so the BBS shows
/// "image unavailable". Deriving the real type from the extension lets those
/// already-stored avatars and photos render without a re-upload. Only overrides
/// the generic/empty stored type — a real stored type is always respected.
fn refine_image_content_type(path: &str, stored: String) -> String {
    if !stored.is_empty() && stored != "application/octet-stream" {
        return stored;
    }
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg".to_string(),
        "png" => "image/png".to_string(),
        "webp" => "image/webp".to_string(),
        "gif" => "image/gif".to_string(),
        "avif" => "image/avif".to_string(),
        "svg" => "image/svg+xml".to_string(),
        "bmp" => "image/bmp".to_string(),
        _ => stored,
    }
}

/// True when an `Accept` request header opts in to server-side ASCII rendering
/// by listing the `text/x-ascii-art` media type (case-insensitive match).
fn accept_wants_ascii(accept_header: Option<&str>) -> bool {
    accept_header
        .map(|h| h.to_ascii_lowercase().contains("text/x-ascii-art"))
        .unwrap_or(false)
}

/// Whether a pod resource GET opts in to server-side image→ASCII rendering.
///
/// Two equivalent opt-ins are honoured: a `?format=ascii` query param (the
/// `format_param` value, case-insensitive) OR an `Accept` header that lists
/// `text/x-ascii-art`. This decides *intent only*; the caller still gates the
/// transform on an `image/*` content type AND on access control having already
/// passed — ASCII rendering never exposes bytes the caller could not GET.
fn ascii_requested(format_param: Option<&str>, accept_header: Option<&str>) -> bool {
    format_param
        .map(|f| f.eq_ignore_ascii_case("ascii"))
        .unwrap_or(false)
        || accept_wants_ascii(accept_header)
}

/// Append LDP Link headers and ACL link to a response.
///
/// For non-`.acl` resources, includes `Link: <{path}.acl>; rel="acl"`.
fn add_ldp_headers(headers: &Headers, is_container: bool, resource_path: &str) {
    let mut link_parts = Vec::new();

    if is_container {
        link_parts.push("<http://www.w3.org/ns/ldp#BasicContainer>; rel=\"type\"".to_string());
        link_parts.push("<http://www.w3.org/ns/ldp#Resource>; rel=\"type\"".to_string());
    } else {
        link_parts.push("<http://www.w3.org/ns/ldp#Resource>; rel=\"type\"".to_string());
    }

    // Add rel="acl" link for non-.acl resources
    if !is_acl_path(resource_path) {
        let acl_link = format!("<{resource_path}.acl>; rel=\"acl\"");
        link_parts.push(acl_link);
    }

    headers.set("Link", &link_parts.join(", ")).ok();
    headers.set("Accept-Ranges", "bytes").ok();
    headers
        .set("Updates-Via", &format!("{resource_path}.notifications"))
        .ok();
}

/// Add WAC-Allow header to a response.
fn add_wac_allow(
    headers: &Headers,
    acl_doc: Option<&acl::AclDocument>,
    agent_uri: Option<&str>,
    resource_path: &str,
) {
    let value = wac_allow_header(acl_doc, agent_uri, resource_path);
    headers.set("WAC-Allow", &value).ok();
}

/// Add Cache-Control header to a response based on resource path.
///
/// Media paths under `/media/` are treated as content-addressed and immutable
/// (1-year cache, immutable directive). All other resources use a short
/// `max-age=300` with `must-revalidate` since they are mutable Solid pod
/// resources (profile cards, ACLs, type indexes, etc.).
fn add_cache_control(headers: &Headers, resource_path: &str) {
    let value = if zone_media::classify(resource_path).is_some() {
        zone_media::ZONE_CACHE_CONTROL
    } else if resource_path.starts_with("/media/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=300, must-revalidate"
    };
    headers.set("Cache-Control", value).ok();
}

/// Extract the origin (`scheme://host[:port]`) from a parsed URL.
///
/// Used to construct NIP-98 verification URLs from the actual request origin
/// rather than the `EXPECTED_ORIGIN` env var. Workers may be accessed via
/// their `.workers.dev` subdomain or a custom domain — the NIP-98 `u` tag
/// must match whichever origin the client actually used.
fn request_origin(url: &worker::Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("localhost");
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

/// Public pod base URL used in WebID, Location, and podUri values.
///
/// This is intentionally separate from `EXPECTED_ORIGIN`, which is the browser
/// CORS origin for the forum frontend. A typical deployment serves the frontend
/// at `example.com` and the pod worker at `pods.example.com`, so using one
/// variable for both produces broken WebID URLs.
fn public_pod_base_url(env: &Env, fallback_origin: &str) -> String {
    env.var("POD_BASE_URL")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| fallback_origin.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// Create a JSON error response with CORS headers.
/// Answer a failed quota reservation: a real overflow is 413; a busy/locked
/// or otherwise failing D1 is 503 with Retry-After (transient under load; a
/// client must not report it as a quota error).
fn reserve_error(env: &Env, message: &str) -> Result<Response> {
    match quota::classify_reserve_error(message) {
        quota::ReserveFailure::OverQuota => json_error(env, message, 413),
        failure => {
            let reason = if failure == quota::ReserveFailure::Busy {
                "storage busy, retry shortly"
            } else {
                "storage temporarily unavailable, retry shortly"
            };
            let mut resp =
                json_error_with_reason(env, reason, 503, Some("quota_store_unavailable"))?;
            resp.headers_mut().set("Retry-After", "2").ok();
            Ok(resp)
        }
    }
}

fn json_error(env: &Env, message: &str, status: u16) -> Result<Response> {
    json_error_with_reason(env, message, status, None)
}

/// [`json_error`] with an optional `reason` field naming the specific
/// failure, for errors a client could not otherwise tell apart.
fn json_error_with_reason(
    env: &Env,
    message: &str,
    status: u16,
    reason: Option<&str>,
) -> Result<Response> {
    let mut body = serde_json::json!({ "error": message });
    if let Some(reason) = reason {
        body["reason"] = serde_json::Value::String(reason.to_string());
    }
    let json_str = serde_json::to_string(&body).map_err(|e| Error::RustError(e.to_string()))?;
    let cors = cors_headers(env);
    let resp = Response::ok(json_str)?
        .with_status(status)
        .with_headers(cors);
    resp.headers().set("Content-Type", "application/json").ok();
    if status == 401 {
        resp.headers()
            .set(
                "WWW-Authenticate",
                "DPoP realm=\"Solid\", Bearer realm=\"Solid\"",
            )
            .ok();
    }
    Ok(resp)
}

/// Sprint v10: lightweight token-bucket rate limit for `/.well-known/nostr.json`.
///
/// Counts requests per IP per 60-second bucket. Returns `true` if the request
/// is allowed, `false` if the bucket is full. KV failures fail-open (we'd
/// rather serve a few extra hits than silently 429 every legitimate client
/// when KV is degraded).
const NIP05_RL_LIMIT: u32 = 60;
const NIP05_RL_WINDOW_SECS: u64 = 60;

async fn rl_nostr_json(kv: &worker::kv::KvStore, ip: &str) -> bool {
    let bucket = (js_sys::Date::now() as u64) / (NIP05_RL_WINDOW_SECS * 1000);
    let key = format!("rl:nostr_json:{ip}:{bucket}");

    let current: u32 = match kv.get(&key).text().await {
        Ok(Some(val)) => val.parse().unwrap_or(0),
        _ => 0,
    };
    if current >= NIP05_RL_LIMIT {
        return false;
    }

    let next = (current + 1).to_string();
    if let Ok(builder) = kv.put(&key, &next) {
        let _ = builder.expiration_ttl(NIP05_RL_WINDOW_SECS).execute().await;
    }
    true
}

/// Build a did:nostr DID document (Tier 3) for the given x-only pubkey hex.
///
/// Delegates to `crate::did::render_did_document_tier3`, which calls through
/// to the canonical `solid_pod_rs::did_nostr_types` module (upstream since
/// v0.4.0-alpha.8).
///
/// `layout` is the pod's RECORDED layout ([`layout::read_layout`]), never a
/// guess from which files exist: a Legacy pod's WebID is `…/profile/card#me`
/// for ever, a JSON-LD pod's is `…/profile/card.jsonld#me`.
fn build_did_nostr_document(
    pubkey_hex: &str,
    pod_base: &str,
    pod_layout: nostr_bbs_core::pod_layout::Layout,
) -> serde_json::Value {
    match did::NostrPubkey::from_hex(pubkey_hex) {
        Ok(pk) => {
            let pod_url = format!("{pod_base}/pods/{pubkey_hex}/");
            let webid_url = nostr_bbs_core::pod_layout::webid_for(pod_base, pubkey_hex, pod_layout);
            did::render_did_document_tier3(
                &pk,
                Some(&webid_url),
                &pod_url,
                None, // relay URL: not included at Tier 3 without lookup
                None, // governance URL: set at instance config level
                None, // display name: not known at DID resolution time
            )
        }
        Err(_) => serde_json::json!({ "error": "invalid pubkey" }),
    }
}

/// The one spelling a pod's key is stored under: lower-case hex.
fn canonical_pod_key(key: &str) -> String {
    key.to_ascii_lowercase()
}

/// The 503 answer when a pod's recorded layout cannot be read or is not a
/// value this build knows. Never answered as Legacy: that would print the
/// wrong WebID for a JSON-LD pod during an outage.
fn layout_unavailable(env: &Env, err: &Error) -> Result<Response> {
    console_error!("[pod] profile layout unavailable: {err}");
    json_error_with_reason(
        env,
        "pod profile layout unavailable, retry shortly",
        503,
        Some("layout_unavailable"),
    )
}

/// A JSON-LD pod's WebID card is `profile/card.jsonld`; `profile/card` is the
/// original layout's WebID document, and a second card in the other layout
/// would be a second live WebID document for one pod. Refuse (409) to create
/// or change it on a pod whose RECORDED layout is JSON-LD. A Legacy pod, and
/// every other path, is untouched; a layout that cannot be read is a 503, never
/// a guess. `Some` is the response to answer with.
async fn refuse_legacy_card_on_jsonld_pod(
    env: &Env,
    db: &D1Database,
    owner_pubkey: &str,
    path: &str,
) -> Result<Option<Response>> {
    if path != "/profile/card" {
        return Ok(None);
    }
    match layout::read_layout(db, owner_pubkey).await {
        Ok(nostr_bbs_core::pod_layout::Layout::Legacy) => Ok(None),
        Ok(nostr_bbs_core::pod_layout::Layout::JsonLd) => json_error(
            env,
            "This pod's WebID card is profile/card.jsonld; profile/card cannot be created or changed",
            409,
        )
        .map(Some),
        Err(e) => layout_unavailable(env, &e).map(Some),
    }
}

/// True for any method that can change a pod's contents.
fn changes_pod(method: &Method) -> bool {
    !matches!(method, Method::Get | Method::Head | Method::Options)
}

/// Make sure the key has a `quota_usage` row before an authorised write or
/// delete touches its pod. A Legacy pod that never took a write has no row; if
/// its owner then deleted everything, "no row, nothing stored" is exactly what
/// provisioning reads as a brand-new pod, and the key would come back with a
/// JSON-LD card and a different WebID. The row is settled by the rule
/// provisioning uses ([`provision::settle_layout`]): objects stored means `NULL`
/// (Legacy) while the pod still has them, nothing stored means `jsonld`, so a
/// new member's first write does not fix them as Legacy. Never changes an
/// existing row. `Some` is the 503 to answer with:
/// the write does not happen if the row cannot be ensured.
async fn ensure_row_before_change(
    env: &Env,
    bucket: &Bucket,
    db: &D1Database,
    owner_pubkey: &str,
) -> Result<Option<Response>> {
    match provision::settle_layout_cf(bucket, db, owner_pubkey, quota::default_quota(env)).await {
        Ok(_) => Ok(None),
        Err(e) => layout_unavailable(env, &e).map(Some),
    }
}

/// Create a JSON success response with CORS headers.
fn json_ok(env: &Env, body: &serde_json::Value, status: u16) -> Result<Response> {
    let json_str = serde_json::to_string(body).map_err(|e| Error::RustError(e.to_string()))?;
    let cors = cors_headers(env);
    let resp = Response::ok(json_str)?
        .with_status(status)
        .with_headers(cors);
    resp.headers().set("Content-Type", "application/json").ok();
    Ok(resp)
}

/// How often (per isolate) the schema bootstrap and replay prune run.
const SCHEMA_RECHECK_MS: f64 = 60_000.0;

thread_local! {
    /// When this isolate last ran the schema bootstrap (ms since epoch).
    static SCHEMA_CHECKED_AT: std::cell::Cell<f64> =
        const { std::cell::Cell::new(f64::NEG_INFINITY) };
}

/// Whether the schema bootstrap is due: never run yet in this isolate, or
/// last run at least [`SCHEMA_RECHECK_MS`] ago (or the clock went backwards).
fn schema_check_due(last_ms: f64, now_ms: f64) -> bool {
    !(now_ms >= last_ms && now_ms - last_ms < SCHEMA_RECHECK_MS)
}

// Invoked via wasm-bindgen as the worker's wasm entry point; on native builds
// nothing calls it directly, so it would otherwise be flagged dead-code there.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    // The request-arrival clock, read before any D1 call or body read: the
    // NIP-98 tolerance, the video-name time check and ticket expiry use it.
    let arrival_secs = (js_sys::Date::now() / 1000.0) as u64;

    // Zone media paths get their serving rules applied to EVERY response,
    // preflights and errors included, so no early return can miss them.
    let url = req.url().ok();
    let zone_route = url.as_ref().and_then(|u| zone_route_parts(u.path()));
    let Some(object_name) = zone_route else {
        return fetch_inner(req, env, arrival_secs, false).await;
    };
    let allowed = zone_media::allowed_origins(
        env.var("ALLOWED_ORIGINS")
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
        env.var("EXPECTED_ORIGIN")
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
    );
    let origin = req.headers().get("Origin").ok().flatten();
    let acao = zone_media::select_origin(&allowed, origin.as_deref());

    // A request carrying `exp`/`sig` is judged on the ticket alone, here,
    // before the handler: the finaliser must know whether to open CORP.
    let judgement = match url.as_ref() {
        Some(u) => {
            let query = ticket::classify_query(u.query());
            let key = match query {
                ticket::TicketQuery::Presented { .. } => load_ticket_key(&env),
                _ => None,
            };
            judge_ticket(
                u.path(),
                query,
                method_str(&req.method()),
                key.as_ref(),
                arrival_secs,
            )
        }
        None => TicketJudgement::NotPresented,
    };

    let err_env = env.clone();
    let (resp, ticketed) = match judgement {
        TicketJudgement::Refused {
            status,
            message,
            reason,
        } => (
            json_error_with_reason(&env, message, status, Some(reason))?,
            false,
        ),
        TicketJudgement::NotPresented | TicketJudgement::Valid => {
            let ticketed = judgement == TicketJudgement::Valid;
            // An internal error on a zone path still leaves through the
            // finaliser (no-store, origin-scoped CORS), as a plain 500.
            let resp = match fetch_inner(req, env, arrival_secs, ticketed).await {
                Ok(resp) => resp,
                Err(_) => json_error(&err_env, "Internal error", 500)?,
            };
            (resp, ticketed)
        }
    };
    Ok(finalise_zone_response(
        resp,
        acao.as_deref(),
        ticketed,
        object_name.as_deref(),
    ))
}

// Invoked via wasm-bindgen glue generated by `#[event(scheduled)]`; native
// builds have no caller.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    expiry::sweep(&env).await;
}

/// For a request path on a zone media route, `Some(object name)` (the name is
/// `None` for containers); `None` when the path is not a zone route at all.
fn zone_route_parts(path: &str) -> Option<Option<String>> {
    let (_, rp) = parse_pod_route(path)?;
    match zone_media::classify(rp)? {
        zone_media::ZoneMediaPath::Object { name, .. }
        | zone_media::ZoneMediaPath::Search { name, .. } => Some(Some(name.to_string())),
        _ => Some(None),
    }
}

/// The ticket key from the `MEDIA_TICKET_KEY` secret; `None` when it is
/// absent or not 64 hex characters (never logged).
fn load_ticket_key(env: &Env) -> Option<ticket::TicketKey> {
    let secret = env.secret(ticket::TICKET_KEY_SECRET).ok()?;
    let hex_key = zeroize::Zeroizing::new(secret.to_string());
    ticket::TicketKey::from_hex(&hex_key)
}

/// What [`judge_ticket`] decided for a zone request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TicketJudgement {
    /// No `exp`/`sig`: the ordinary NIP-98 rules apply.
    NotPresented,
    /// A good ticket: serve the object without NIP-98 or membership checks,
    /// with `Cross-Origin-Resource-Policy: cross-origin`.
    Valid,
    /// Refuse with this status, message and reason.
    Refused {
        status: u16,
        message: &'static str,
        reason: &'static str,
    },
}

/// Judge a zone request's ticket: method first (GET/HEAD, else 405), then
/// the path (a zone video object, else 403), the query shape, the key (503
/// when unset), and finally the tag and expiry.
fn judge_ticket(
    path: &str,
    query: ticket::TicketQuery<'_>,
    method: &str,
    key: Option<&ticket::TicketKey>,
    now: u64,
) -> TicketJudgement {
    use ticket::{TicketQuery, Verdict};
    let refused = |status, message, reason| TicketJudgement::Refused {
        status,
        message,
        reason,
    };
    let invalid = refused(403, "Media link is not valid", "ticket_invalid");
    let (exp, sig) = match query {
        TicketQuery::Absent | TicketQuery::Mint => return TicketJudgement::NotPresented,
        TicketQuery::Presented { exp, sig } => (exp, sig),
        TicketQuery::Malformed => ("", ""),
    };
    if !matches!(method, "GET" | "HEAD") {
        return refused(
            405,
            "Media links allow GET and HEAD only",
            "method_not_allowed",
        );
    }
    let is_video_object = parse_pod_route(path).is_some_and(|(_, rp)| {
        matches!(
            zone_media::classify(rp),
            Some(zone_media::ZoneMediaPath::Object { name, .. }) if media_types::is_video_name(name)
        )
    });
    if !is_video_object || matches!(query, TicketQuery::Malformed) {
        return invalid;
    }
    let Some(key) = key else {
        return refused(503, "Media links are not configured", "ticket_key_missing");
    };
    match ticket::verify(key, path, exp, sig, now) {
        Verdict::Valid => TicketJudgement::Valid,
        Verdict::Expired => refused(403, "Media link has expired", "ticket_expired"),
        Verdict::Invalid => invalid,
    }
}

/// One header change made by the zone finaliser.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderOp {
    /// Set `name` to `value`.
    Set(&'static str, String),
    /// Remove `name`.
    Delete(&'static str),
}

/// The zone serving rules as a list of header changes (pure, so the final
/// headers are testable natively): never cached by anyone but the requesting
/// browser's memory, varied on the credentials and origin, CORS reflected only
/// to an allowed origin (no wildcard), no sniffing, no active content, no
/// cross-site no-cors embedding except through a valid ticket, and anything
/// but an allow-listed raster or video type (or the worker's own JSON)
/// downloaded rather than rendered.
fn zone_header_plan(
    content_type: Option<&str>,
    acao: Option<&str>,
    ticketed: bool,
    object_name: Option<&str>,
) -> Vec<HeaderOp> {
    let mut ops = vec![
        HeaderOp::Set("Cache-Control", zone_media::ZONE_CACHE_CONTROL.into()),
        HeaderOp::Set("Vary", zone_media::ZONE_VARY.into()),
        HeaderOp::Set("X-Content-Type-Options", "nosniff".into()),
        HeaderOp::Set(
            "Content-Security-Policy",
            "default-src 'none'; sandbox".into(),
        ),
        HeaderOp::Set(
            "Cross-Origin-Resource-Policy",
            if ticketed {
                "cross-origin"
            } else {
                "same-site"
            }
            .into(),
        ),
    ];
    match acao {
        Some(origin) => ops.push(HeaderOp::Set("Access-Control-Allow-Origin", origin.into())),
        None => {
            ops.push(HeaderOp::Delete("Access-Control-Allow-Origin"));
            ops.push(HeaderOp::Delete("Access-Control-Allow-Credentials"));
        }
    }
    if let Some(ct) = content_type {
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let inline = zone_media::ALLOWED_IMAGE_TYPES.contains(&media.as_str())
            || media_types::is_served_video_type(&media)
            || media == "application/json"
            || media == "application/ld+json";
        if !inline {
            // Object names are `[A-Za-z0-9._-]`: no quoting needed.
            let value = match object_name {
                Some(name) => format!("attachment; filename=\"{name}\""),
                None => "attachment".to_string(),
            };
            ops.push(HeaderOp::Set("Content-Disposition", value));
        }
    }
    ops
}

/// Apply [`zone_header_plan`] to a response.
fn finalise_zone_response(
    resp: Response,
    acao: Option<&str>,
    ticketed: bool,
    object_name: Option<&str>,
) -> Response {
    let h = resp.headers();
    let content_type = h.get("Content-Type").ok().flatten();
    for op in zone_header_plan(content_type.as_deref(), acao, ticketed, object_name) {
        match op {
            HeaderOp::Set(name, value) => {
                h.set(name, &value).ok();
            }
            HeaderOp::Delete(name) => {
                h.delete(name).ok();
            }
        }
    }
    resp
}

/// The request handler proper; [`fetch`] wraps it with the zone serving rules.
async fn fetch_inner(
    mut req: Request,
    env: Env,
    arrival_secs: u64,
    ticketed: bool,
) -> Result<Response> {
    // CORS preflight: answered before any D1 work. A preflight never touches
    // storage, and every authenticated pod GET (zone media) is preceded by one.
    if req.method() == Method::Options {
        return Ok(Response::empty()?
            .with_status(204)
            .with_headers(cors_headers(&env)));
    }

    // Idempotent schema bootstrap (replay, payment/quota and media-expiry
    // tables) plus the replay-table prune: run at most once per
    // `SCHEMA_RECHECK_MS` per isolate rather than on every request.
    // The timestamp is set only once all have run, so a request that
    // arrives during a cold isolate's first bootstrap runs it too rather than
    // racing ahead of the tables (all are idempotent).
    let now_ms = js_sys::Date::now();
    if SCHEMA_CHECKED_AT.with(|t| schema_check_due(t.get(), now_ms)) {
        nostr_bbs_rate_limit::ensure_replay_schema(&env, "REPLAY_DB").await;
        payments::ensure_payment_schema(&env, "REPLAY_DB").await;
        if let Ok(db) = env.d1("REPLAY_DB") {
            expiry::ensure_media_schema(&db).await;
        }
        SCHEMA_CHECKED_AT.with(|t| t.set(now_ms));
    }

    let url = req.url()?;
    let path = url.path();

    // Health check
    if path == "/health" {
        return json_ok(
            &env,
            &serde_json::json!({
                "status": "ok",
                "service": "pod-api",
                "runtime": "workers-rs",
                // ADR-103 §2.5: derive from Cargo.toml, never a hardcoded literal.
                "version": env!("CARGO_PKG_VERSION"),
                "features": [
                    "ldp-containers",
                    "conditional-requests",
                    "quota",
                    "webid",
                    "acl-crud",
                    "pod-provisioning",
                    "wac-allow",
                    "jsonld-native",
                    "content-negotiation",
                    "remote-storage",
                    "solid-notifications",
                    "webfinger",
                    "nip-05",
                    "payments"
                ]
            }),
            200,
        );
    }

    // -------------------------------------------------------------------
    // .well-known discovery endpoints (federation-ready, Stream 12)
    // -------------------------------------------------------------------

    // WebFinger: remoteStorage + Solid + ActivityPub discovery
    if path == "/.well-known/webfinger" {
        let resource = url
            .query_pairs()
            .find(|(k, _)| k == "resource")
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        if let Some(pk) = remote_storage::parse_webfinger_resource(&resource) {
            // One spelling per identity: an upper-case lookup answers with the
            // lower-case DID, WebID and links, never a second spelling.
            let pk = canonical_pod_key(&pk);
            let host = url.host_str().unwrap_or("example.test");
            let pod_base = format!("https://{host}");
            let pod_layout = match env.d1("REPLAY_DB") {
                Ok(db) => match layout::read_layout(&db, &pk).await {
                    Ok(l) => l,
                    Err(e) => return layout_unavailable(&env, &e),
                },
                Err(e) => return layout_unavailable(&env, &Error::RustError(e.to_string())),
            };
            let body = remote_storage::webfinger_response(&pk, host, &pod_base, pod_layout);
            let json_str =
                serde_json::to_string(&body).map_err(|e| Error::RustError(e.to_string()))?;
            let cors = cors_headers(&env);
            let resp = Response::ok(json_str)?.with_headers(cors);
            resp.headers()
                .set("Content-Type", "application/jrd+json")
                .ok();
            return Ok(resp);
        }
        return json_error(&env, "Invalid resource parameter", 400);
    }

    // Solid discovery metadata
    if path == "/.well-known/solid" {
        let host = url.host_str().unwrap_or("example.test");
        let body = remote_storage::solid_discovery(&format!("https://{host}"));
        let json_str = serde_json::to_string(&body).map_err(|e| Error::RustError(e.to_string()))?;
        let cors = cors_headers(&env);
        let resp = Response::ok(json_str)?.with_headers(cors);
        resp.headers().set("Content-Type", "application/json").ok();
        return Ok(resp);
    }

    // NIP-05 verification
    if path == "/.well-known/nostr.json" {
        // Sprint v10: rate-limit at 60 req/min per IP via POD_META KV. The
        // endpoint is otherwise unauthenticated and trivially scrape-able,
        // so without a budget here a single client could enumerate the
        // entire username table.
        let kv = env.kv("POD_META")?;
        let ip = req
            .headers()
            .get("CF-Connecting-IP")
            .ok()
            .flatten()
            .unwrap_or_else(|| "unknown".to_string());
        if !rl_nostr_json(&kv, &ip).await {
            let cors = cors_headers(&env);
            let resp = Response::ok(r#"{"error":"Too many requests"}"#)?
                .with_status(429)
                .with_headers(cors);
            resp.headers().set("Content-Type", "application/json").ok();
            resp.headers().set("Retry-After", "60").ok();
            return Ok(resp);
        }

        let name = url
            .query_pairs()
            .find(|(k, _)| k == "name")
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        if name.is_empty() {
            return json_error(&env, "Missing name parameter", 400);
        }
        // Look up pubkey from KV: nip05:{name} -> pubkey
        let key = format!("nip05:{name}");
        let pubkey = kv.get(&key).text().await.ok().flatten();
        if let Some(pk) = pubkey {
            let body = remote_storage::nostr_json(&pk, &name);
            let json_str =
                serde_json::to_string(&body).map_err(|e| Error::RustError(e.to_string()))?;
            let cors = cors_headers(&env);
            let resp = Response::ok(json_str)?.with_headers(cors);
            resp.headers().set("Content-Type", "application/json").ok();
            resp.headers().set("Access-Control-Allow-Origin", "*").ok();
            // This public endpoint forces a wildcard origin; a wildcard origin
            // with `Allow-Credentials: true` is an invalid (browser-rejected)
            // combination and NIP-05 lookups are unauthenticated, so strip the
            // inherited credentials header to emit a spec-valid header set.
            resp.headers()
                .delete("Access-Control-Allow-Credentials")
                .ok();
            return Ok(resp);
        }
        return json_error(&env, "Name not found", 404);
    }

    // DID document: GET /.well-known/did/nostr/{pubkey}.json
    // Returns a did:nostr DID document for any 64-char hex pubkey known to this pod.
    // Tier1 (public, no auth) — anyone can resolve. Tier3 (extended) not yet gated.
    if let Some(rest) = path.strip_prefix("/.well-known/did/nostr/") {
        if let Some(pk) = rest.strip_suffix(".json") {
            // Validate: must be exactly 64 lowercase hex chars
            if pk.len() == 64 && pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                // One spelling per identity: an upper-case lookup is answered
                // with the lower-case DID and WebID, never a second spelling.
                let pk = canonical_pod_key(pk);
                let pk = pk.as_str();
                let host = url.host_str().unwrap_or("example.test");
                let pod_base = format!("https://{host}");
                let pod_layout = match env.d1("REPLAY_DB") {
                    Ok(db) => match layout::read_layout(&db, pk).await {
                        Ok(l) => l,
                        Err(e) => return layout_unavailable(&env, &e),
                    },
                    Err(e) => return layout_unavailable(&env, &Error::RustError(e.to_string())),
                };
                let did_doc = build_did_nostr_document(pk, &pod_base, pod_layout);
                let json_str =
                    serde_json::to_string(&did_doc).map_err(|e| Error::RustError(e.to_string()))?;
                let cors = cors_headers(&env);
                let resp = Response::ok(json_str)?.with_headers(cors);
                resp.headers()
                    .set("Content-Type", "application/did+json")
                    .ok();
                return Ok(resp);
            }
            return json_error(&env, "Invalid pubkey in DID path", 400);
        }
    }

    // Web Ledgers discovery
    if path == "/.well-known/webledgers/webledgers.json" {
        let host = url.host_str().unwrap_or("example.test");
        let body = payments::webledgers_discovery(&format!("https://{host}"));
        return json_ok(&env, &body, 200);
    }

    // JSS-compatible pod creation surface: POST /.pods {"name":"<pubkey>"}.
    //
    // Unlike the native server's anonymous development path, the Worker keeps
    // Admin: set or clear one pod's storage limit (e.g. for a migration's
    // media backfill). POST {"pubkey": "<hex>", "limit_mb": <n> | null}; null
    // returns the pod to the configured default (POD_QUOTA_MB). NIP-98 with
    // body binding and replay protection; static ADMIN_PUBKEYS or the relay
    // whitelist admin bit. The inbox quota is not affected.
    if path == "/.quota" {
        if req.method() != Method::Post {
            return json_error(&env, "Method not allowed; use POST", 405);
        }
        let body = req.bytes().await.unwrap_or_default();
        let auth_header = req.headers().get("Authorization").ok().flatten();
        let request_url = url.to_string();
        let Some(admin) = (match auth_header.as_deref() {
            Some(header) => auth::verify_nip98_replay(
                header,
                &request_url,
                "POST",
                Some(&body),
                arrival_secs,
                &env,
            )
            .await
            .ok()
            .map(|token| token.pubkey),
            None => None,
        }) else {
            return json_error(&env, "NIP-98 authentication required", 401);
        };
        let static_admin = zone_media::is_static_admin(
            env.var("ADMIN_PUBKEYS")
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
            &admin,
        );
        if !static_admin && !is_admin_user(&env, &admin).await {
            return json_error(&env, "Admin required", 403);
        }
        let parsed: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return json_error(&env, "Invalid JSON body", 400),
        };
        let pubkey = parsed
            .get("pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !is_valid_worker_pod_name(&pubkey) {
            return json_error(&env, "pubkey must be a 64-character hex key", 400);
        }
        let limit = match parsed.get("limit_mb") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => match v
                .as_u64()
                .and_then(|mb| mb.checked_mul(1024 * 1024))
                .filter(|b| *b <= quota::MAX_QUOTA)
            {
                Some(b) => Some(b),
                None => {
                    return json_error(
                        &env,
                        "limit_mb must be a whole number of MiB up to 1 TiB, or null",
                        400,
                    )
                }
            },
        };
        let quota_db = env
            .d1("REPLAY_DB")
            .map_err(|e| Error::RustError(format!("REPLAY_DB D1 binding missing: {e}")))?;
        let info =
            quota::set_quota_d1(&quota_db, &pubkey, limit, quota::default_quota(&env)).await?;
        console_log!("[pod] admin {admin} set quota for {pubkey}: {:?}", limit);
        return json_ok(
            &env,
            &serde_json::json!({ "pubkey": pubkey, "limit_bytes": info.limit, "used_bytes": info.used, "explicit": limit.is_some() }),
            200,
        );
    }

    // creation authenticated and bound to the signing pubkey because its ACLs
    // and DID identities are keyed by did:nostr:<pubkey>.
    if path == "/.pods" {
        if req.method() != Method::Post {
            return json_error(&env, "Method not allowed; use POST", 405);
        }

        let body = req.bytes().await.unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| Error::RustError(format!("Invalid JSON body: {e}")))?;
        let typed_name = parsed
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !is_valid_worker_pod_name(typed_name) {
            return json_error(&env, "Pod name must be a 64-character Nostr pubkey", 400);
        }
        // One spelling per pod (see the `/pods/{pubkey}` route): the name is
        // folded to lower case before it is compared, checked or stored.
        let name_owned = canonical_pod_key(typed_name);
        let name = name_owned.as_str();

        let auth_header = req.headers().get("Authorization").ok().flatten();
        let request_url = url.to_string();
        let requester_pubkey = match auth_header.as_deref() {
            Some(header) => auth::verify_nip98_replay(
                header,
                &request_url,
                "POST",
                Some(&body),
                arrival_secs,
                &env,
            )
            .await
            .ok()
            .map(|token| token.pubkey),
            None => None,
        };
        if requester_pubkey.as_deref() != Some(name) {
            return json_error(&env, "Authentication required for this pod name", 401);
        }

        let kv = env.kv("POD_META")?;
        let bucket = env.bucket("PODS")?;
        let layout_db = env
            .d1("REPLAY_DB")
            .map_err(|e| Error::RustError(format!("REPLAY_DB D1 binding missing: {e}")))?;
        if provision::pod_exists(&bucket, name).await {
            return json_error(&env, "Pod already provisioned", 409);
        }

        let pod_base = public_pod_base_url(&env, &request_origin(&url));
        let pod_layout = provision::provision_pod(
            &bucket,
            &layout_db,
            &kv,
            name,
            &pod_base,
            None,
            quota::default_quota(&env),
        )
        .await?;

        let pod_uri = format!("{pod_base}/pods/{name}/");
        let web_id = provision::webid_of(&pod_base, name, pod_layout);
        let resp = json_ok(
            &env,
            &serde_json::json!({
                "name": name,
                "webId": web_id,
                "podUri": pod_uri,
            }),
            201,
        )?;
        resp.headers().set("Location", &pod_uri).ok();
        return Ok(resp);
    }

    // -------------------------------------------------------------------
    // /pay/ routes (HTTP 402 payment system — Web Ledgers spec)
    // -------------------------------------------------------------------
    if path.starts_with("/pay/") {
        let pay_config = load_pay_config(&env);
        if pay_config.enabled {
            let method = req.method();
            let pay_auth_header = req.headers().get("Authorization").ok().flatten();

            let pay_body: Option<Vec<u8>> = if method == Method::Post {
                req.bytes().await.ok()
            } else {
                None
            };

            let pay_nip98_origin = request_origin(&url);
            let request_url = url.to_string();
            // The verified signer and the signed request's event id: the id
            // is the receipt for any credit this request causes (ADR-2012 D6).
            let requester: Option<(String, String)> = if let Some(ref header) = pay_auth_header {
                let method_name = method_str(&method);
                let body_ref = pay_body.as_deref();
                auth::verify_nip98_replay(
                    header,
                    &request_url,
                    method_name,
                    body_ref,
                    arrival_secs,
                    &env,
                )
                .await
                .ok()
                .map(|t| (t.pubkey, t.event_id))
            } else {
                None
            };
            let caller = requester
                .as_ref()
                .map(|(pubkey, request_id)| pay_ledger::Caller { pubkey, request_id });

            let pay_cors_origin = env
                .var("EXPECTED_ORIGIN")
                .map(|v| v.to_string())
                .unwrap_or_else(|_| pay_nip98_origin.clone());
            let pay_db = env
                .d1("REPLAY_DB")
                .map_err(|e| Error::RustError(format!("REPLAY_DB D1 binding missing: {e}")))?;
            if let Some(result) = payments::handle_pay_route(
                path,
                &method,
                caller,
                pay_body.as_deref(),
                &pay_db,
                &env,
                &pay_config,
            )
            .await
            {
                let resp = result?;
                resp.headers()
                    .set("Access-Control-Allow-Origin", &pay_cors_origin)
                    .ok();
                return Ok(resp);
            }
        }
        return json_error(&env, "Not found", 404);
    }

    // Route: /pods/{pubkey}/...
    let (owner_pubkey, resource_path) = match parse_pod_route(path) {
        Some(parsed) => parsed,
        None => return json_error(&env, "Not found", 404),
    };

    // --- Git HTTP protocol guard (ADR-089, JSS parity) -------------------
    // Block direct .git/ access unconditionally (security).
    if git::is_dot_git_path(resource_path) {
        return git::git_dir_forbidden();
    }
    // Git smart-HTTP protocol: 501 on CF Workers (no subprocess support).
    // On native/agentbox deployments, wire solid-pod-rs-git::GitHttpService
    // here instead. The forum-client pod_browser already handles 501 +
    // the X-Git-Unavailable header by displaying "not enabled on this deployment".
    if git::is_git_request(resource_path) {
        return git::git_not_implemented();
    }

    // A pod has ONE spelling, lower-case hex: an upper-case path would name a
    // second R2 namespace and a second quota row for the same identity, and a
    // `did:nostr:` agent no ACL, DID document or WebID elsewhere uses. Every
    // later use of the key (authorisation, R2 keys, layout reads, provisioning,
    // answers) sees this spelling. The NIP-98 verifier already refuses a token
    // whose own pubkey is not lower-case, so the two compare equal only for the
    // owner.
    let owner_pubkey = canonical_pod_key(owner_pubkey);

    // We need owned copies before we borrow `req` mutably for the body
    let resource_path = resource_path.to_string();
    let method = req.method();
    let req_headers = req.headers().clone();
    let auth_header = req_headers.get("Authorization").ok().flatten();
    let slug_header = req_headers.get("Slug").ok().flatten();
    let accept_header = req_headers.get("Accept").ok().flatten();
    let content_type = req_headers
        .get("Content-Type")
        .ok()
        .flatten()
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let content_length: u64 = req_headers
        .get("Content-Length")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // Read body early so we can use it for both NIP-98 payload verification and R2 upload
    // A zone object write is refused from its headers when it declares a
    // length above the largest cap for its name, or is a video or EPUB with no
    // length at all, so an oversized body is never buffered.
    if matches!(method, Method::Put | Method::Post) {
        if let Some(zone_media::ZoneMediaPath::Object { name, .. }) =
            zone_media::classify(&resource_path)
        {
            let declared = req_headers
                .get("Content-Length")
                .ok()
                .flatten()
                .and_then(|s| s.trim().parse::<u64>().ok());
            if let Err(refusal) =
                media_types::precheck_declared_length(name, declared, MAX_BODY_SIZE)
            {
                return json_error_with_reason(
                    &env,
                    refusal.message(),
                    refusal.status(),
                    Some(refusal.reason()),
                );
            }
        }
    }
    let body_bytes: Option<Vec<u8>> = match method {
        Method::Put | Method::Post | Method::Patch => req.bytes().await.ok(),
        _ => None,
    };

    // Authenticate via NIP-98
    let nip98_origin = request_origin(&url);
    let expected_origin = env
        .var("EXPECTED_ORIGIN")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| nip98_origin.clone());
    let request_url = url.to_string();

    // Why a presented token failed, for the 401 body: a token that fails
    // verification is treated as anonymous below, and without this every
    // NIP-98 defect (URL mismatch, payload hash, clock) reads as the same
    // "Authentication required" and cannot be told apart from the client.
    let mut nip98_reason: Option<String> = None;
    let requester_pubkey: Option<String> = if let Some(ref header) = auth_header {
        let method_name = method_str(&method);
        let body_ref = body_bytes.as_deref();
        match auth::verify_nip98_replay(
            header,
            &request_url,
            method_name,
            body_ref,
            arrival_secs,
            &env,
        )
        .await
        {
            Ok(token) => {
                // If the event carries a `["webid", uri]` tag, verify the URI
                // is controlled by the signing pubkey. Reject tokens where the
                // webid tag references a different identity.
                if let Some(webid_uri) = extract_webid_tag_from_header(header) {
                    if !did::verify_webid_tag(&webid_uri, &token.pubkey) {
                        return json_error(&env, "NIP-98 webid tag identity mismatch", 401);
                    }
                }
                Some(token.pubkey)
            }
            Err(e) => {
                nip98_reason = Some(nip98_failure_class(&e));
                None
            }
        }
    } else {
        None
    };

    let kv = env.kv("POD_META")?;
    let bucket = env.bucket("PODS")?;
    let quota_db = env
        .d1("REPLAY_DB")
        .map_err(|e| Error::RustError(format!("REPLAY_DB D1 binding missing: {e}")))?;

    // Build the WAC agent URI from the (NIP-98-verified) requester pubkey. Fail
    // CLOSED on a malformed pubkey: rather than constructing an unvalidated
    // `did:nostr:{pk}` identity that could be matched by an ACL grant, drop the
    // agent identity entirely so deny-by-default WAC treats it as anonymous.
    let agent_uri = requester_pubkey.as_ref().and_then(|pk| {
        did::NostrPubkey::from_hex(pk)
            .map(|p| nostr_bbs_core::did_nostr_uri(&p))
            .ok()
    });

    // -----------------------------------------------------------------------
    // Provisioning endpoint: POST /pods/{pubkey}/.provision
    // -----------------------------------------------------------------------
    if is_provision_path(&resource_path) {
        if method != Method::Post {
            return json_error(&env, "Method not allowed; use POST", 405);
        }

        // Require authentication
        let req_pk = match requester_pubkey.as_ref() {
            Some(pk) => pk.clone(),
            None => return json_error(&env, "Authentication required", 401),
        };

        // Only the pod owner or an admin can provision
        let is_owner = req_pk == owner_pubkey;
        let is_admin = is_admin_user(&env, &req_pk).await;
        if !is_owner && !is_admin {
            return json_error(&env, "Only the pod owner or admin can provision", 403);
        }

        // Check if pod already exists
        if provision::pod_exists(&bucket, &owner_pubkey).await {
            return json_error(&env, "Pod already provisioned", 409);
        }

        // Extract optional display_name from body
        let display_name: Option<String> = body_bytes
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| {
                v.get("display_name")
                    .and_then(|n| n.as_str())
                    .map(String::from)
            });

        let pod_base = public_pod_base_url(&env, &nip98_origin);
        let pod_layout = provision::provision_pod(
            &bucket,
            &quota_db,
            &kv,
            &owner_pubkey,
            &pod_base,
            display_name.as_deref(),
            quota::default_quota(&env),
        )
        .await?;

        let pod_url = format!("{pod_base}/pods/{owner_pubkey}/");
        let webid_url = provision::webid_of(&pod_base, &owner_pubkey, pod_layout);
        return json_ok(
            &env,
            &serde_json::json!({
                "status": "provisioned",
                "podUrl": pod_url,
                "webId": webid_url,
                "didNostr": did::NostrPubkey::from_hex(&owner_pubkey)
                    .map(|pk| nostr_bbs_core::did_nostr_uri(&pk))
                    .unwrap_or_else(|_| format!("did:nostr:{owner_pubkey}")),
                "containers": ["profile/", "public/", "private/", "inbox/", "settings/", "media/", "media/public/"]
            }),
            201,
        );
    }

    // -----------------------------------------------------------------------
    // Deprovision endpoint: POST /pods/{pubkey}/.deprovision
    //
    // Full pod teardown: prefix-deletes every R2 object under `pods/{pubkey}`
    // and releases the owner's quota. Owner OR admin only. Handled BEFORE the
    // standard WAC gate so an admin who is not the resource owner is not blocked
    // by owner-only ACLs (the counterpart to `.provision`). Closes the
    // orphaned-pod gap: the relay `user/delete` purges relay/D1 state but cannot
    // reach pod R2, so a deleted user's pod used to linger forever.
    //
    // Federation boundary: this reaps ONLY this server's own R2. A user whose
    // pod is federated on another home (e.g. a future agentbox native pod
    // server) has no objects here, so the call is a safe no-op — the forum never
    // deletes pods it does not host. Notifying a remote home to reap its own pod
    // is a separate, governed decision made when federation connects, not here.
    // -----------------------------------------------------------------------
    if is_deprovision_path(&resource_path) {
        if method != Method::Post {
            return json_error(&env, "Method not allowed; use POST", 405);
        }
        let req_pk = match requester_pubkey.as_ref() {
            Some(pk) => pk.clone(),
            None => return json_error(&env, "Authentication required", 401),
        };
        let is_owner = req_pk == owner_pubkey;
        if !is_owner && !is_admin_user(&env, &req_pk).await {
            return json_error(&env, "Only the pod owner or an admin can deprovision", 403);
        }

        // Keep the pod's identity record. A Legacy pod that never took a write
        // has no `quota_usage` row; without one, the emptied prefix below would
        // make this key look brand new and a later provision would give it a
        // JSON-LD card, and so a different WebID. The row (layout `NULL`) keeps it
        // Legacy; a JSON-LD pod already has its row. Nothing is deleted if this
        // fails.
        if let Err(e) = provision::settle_layout_cf(
            &bucket,
            &quota_db,
            &owner_pubkey,
            quota::default_quota(&env),
        )
        .await
        {
            return layout_unavailable(&env, &e);
        }

        // Prefix-delete every object under `pods/{owner_pubkey}`. Pubkeys are a
        // fixed 64-hex length always followed by `/`, so this prefix can match
        // only THIS pod's keys — never a different owner's.
        // Drop the pod's expiry rows first: the objects and their bytes are
        // accounted for below, so a surviving row would make a later sweep
        // refund them a second time. Failing here changes nothing, so a retry
        // repeats the whole teardown; the object deletes and the quota
        // decrement that follow are the existing best-effort steps.
        if expiry::forget_pod(&quota_db, &owner_pubkey).await.is_err() {
            return json_error_with_reason(
                &env,
                "storage temporarily unavailable, retry shortly",
                503,
                Some("quota_store_unavailable"),
            );
        }

        let prefix = format!("pods/{owner_pubkey}");
        let mut objects_deleted: u64 = 0;
        let mut bytes_freed: i64 = 0;
        let mut cursor: Option<String> = None;
        loop {
            let builder = bucket.list().prefix(&prefix);
            let builder = match cursor.take() {
                Some(c) => builder.cursor(c),
                None => builder,
            };
            let page = builder.execute().await?;
            for obj in page.objects() {
                let key = obj.key();
                bytes_freed += obj.size() as i64;
                bucket.delete(&key).await?;
                objects_deleted += 1;
            }
            if page.truncated() {
                cursor = page.cursor();
                if cursor.is_none() {
                    break;
                }
            } else {
                break;
            }
        }

        // Release the freed bytes from the owner's quota (best-effort — a stale
        // quota row must not fail the teardown).
        if bytes_freed > 0 {
            let _ = quota::update_usage_d1(
                &quota_db,
                &owner_pubkey,
                -bytes_freed,
                quota::default_quota(&env),
            )
            .await;
        }

        return json_ok(
            &env,
            &serde_json::json!({
                "status": "deprovisioned",
                "pubkey": owner_pubkey,
                "objectsDeleted": objects_deleted,
                "bytesFreed": bytes_freed,
            }),
            200,
        );
    }

    // -----------------------------------------------------------------------
    // Zone media gate: `/media/zones/<zone>/<name>` (see `zone_media`).
    //
    // Authoritative for the whole prefix and evaluated before any R2 read:
    // the WAC walk below is skipped for these paths, and a refused requester
    // gets the same answer whether or not the object exists.
    // -----------------------------------------------------------------------
    let zone_path = zone_media::classify(&resource_path);
    let mut zone_upload: Option<media_types::Upload> = None;
    if let Some(ref zp) = zone_path {
        // `owner_pubkey` was folded to lower case at the route, so a zone
        // object has one spelling.
        let gate = ZoneGateInput {
            method: &method,
            owner_pubkey: &owner_pubkey,
            requester: requester_pubkey.as_deref(),
            nip98_reason: nip98_reason.as_deref(),
            content_type: &content_type,
            content_length: req
                .headers()
                .get("Content-Length")
                .ok()
                .flatten()
                .and_then(|v| v.trim().parse::<u64>().ok()),
            body: body_bytes.as_deref(),
            arrival_secs,
            ticketed,
        };
        match zone_media_gate(&env, zp, &gate).await? {
            Ok(upload) => zone_upload = upload,
            Err(resp) => return Ok(resp),
        }
    }

    // -----------------------------------------------------------------------
    // ACL CRUD: paths ending with .acl
    // -----------------------------------------------------------------------
    if is_acl_path(&resource_path) {
        // An owner's own change to an ACL sidecar ensures the row first too.
        // (Authorisation of a non-owner is decided inside the handler, so only
        // the owner, who always passes, is recorded here.)
        if changes_pod(&method) && requester_pubkey.as_deref() == Some(owner_pubkey.as_str()) {
            if let Some(resp) =
                ensure_row_before_change(&env, &bucket, &quota_db, &owner_pubkey).await?
            {
                return Ok(resp);
            }
        }
        return handle_acl_request(
            &env,
            &bucket,
            &kv,
            &owner_pubkey,
            &resource_path,
            &method,
            &req_headers,
            body_bytes,
            content_length,
            requester_pubkey.as_deref(),
            agent_uri.as_deref(),
        )
        .await;
    }

    // -----------------------------------------------------------------------
    // Standard resource ACL check
    // -----------------------------------------------------------------------
    // For `.acl` sidecars we coerce write-class methods up to acl:Control so
    // a principal with mere acl:Write cannot escalate by overwriting the
    // sidecar (audit C3). Non-acl resources retain the standard mapping.
    // The ACL that decides is the protected resource's (`access_target`).
    let (access_path, required_mode) = acl::access_target(&resource_path, method_str(&method));
    let (acl_doc, has_access) = if zone_path.is_some() {
        // Already decided by the zone gate above; no ACL document applies.
        (None, true)
    } else {
        let acl_doc = find_effective_acl(&bucket, &kv, &owner_pubkey, &access_path).await;
        let has_access = evaluate_access(
            acl_doc.as_ref(),
            agent_uri.as_deref(),
            &access_path,
            required_mode,
        );
        (acl_doc, has_access)
    };

    if !has_access {
        return if requester_pubkey.is_some() {
            json_error(&env, "Forbidden", 403)
        } else {
            json_error_with_reason(
                &env,
                "Authentication required",
                401,
                nip98_reason.as_deref(),
            )
        };
    }

    // Pictures from a zone's board never go to the world-readable container.
    if matches!(method, Method::Put | Method::Post | Method::Patch) {
        let purpose = url
            .query_pairs()
            .find(|(k, _)| k == nostr_bbs_core::attachment::PUBLIC_MEDIA_PARAM)
            .map(|(_, v)| v.into_owned());
        let zone_config = env.var("ZONE_CONFIG").ok().map(|v| v.to_string());
        if !zone_media::public_write_allowed(
            &resource_path,
            zone_config.as_deref(),
            purpose.as_deref(),
        ) {
            return json_error_with_reason(
                &env,
                "This would make the file public. Reload the forum and try again; other clients \
                 must say what a public file is for (?for=profile, dm or zone:<public zone>)",
                400,
                Some("public_purpose_required"),
            );
        }
    }

    // Authorised to change the pod: record that its key is known to this
    // server before anything is written or deleted (see
    // `ensure_row_before_change`).
    if changes_pod(&method) {
        if let Some(resp) =
            ensure_row_before_change(&env, &bucket, &quota_db, &owner_pubkey).await?
        {
            return Ok(resp);
        }
    }

    // Detect container vs resource
    let is_container_path = container::is_container(&resource_path);

    // R2 operations
    let r2_key = format!("pods/{owner_pubkey}{resource_path}");

    match method {
        Method::Get | Method::Head => {
            // Container listing
            if is_container_path {
                let listing =
                    container::list_container(&bucket, &owner_pubkey, &resource_path).await?;
                let json_str =
                    serde_json::to_string(&listing).map_err(|e| Error::RustError(e.to_string()))?;
                let cors = cors_headers(&env);
                let resp = Response::ok(json_str)?.with_headers(cors);
                resp.headers()
                    .set("Content-Type", "application/ld+json")
                    .ok();
                add_ldp_headers(resp.headers(), true, &resource_path);
                add_wac_allow(
                    resp.headers(),
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                );
                add_cache_control(resp.headers(), &resource_path);
                return Ok(resp);
            }

            // JSON-LD WebID card (`profile/card.jsonld`): only a pod whose
            // RECORDED layout is JSON-LD treats it as the card. Stored bytes
            // are served as `application/ld+json`; an absent card is 404 and
            // is never generated. On a Legacy pod the same name is an ordinary
            // document and falls through to the generic read below.
            if resource_path == "/profile/card.jsonld" {
                let pod_layout = match layout::read_layout(&quota_db, &owner_pubkey).await {
                    Ok(l) => l,
                    Err(e) => return layout_unavailable(&env, &e),
                };
                if pod_layout == nostr_bbs_core::pod_layout::Layout::JsonLd {
                    let Some(obj) = bucket.get(&r2_key).execute().await? else {
                        return json_error(&env, "Not found", 404);
                    };
                    let body = obj
                        .body()
                        .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
                    let bytes = body.bytes().await?;
                    let cors = cors_headers(&env);
                    let resp = Response::from_bytes(bytes)?.with_headers(cors);
                    resp.headers()
                        .set(
                            "Content-Type",
                            nostr_bbs_core::pod_layout::Layout::JsonLd.card_content_type(),
                        )
                        .ok();
                    add_ldp_headers(resp.headers(), false, &resource_path);
                    add_wac_allow(
                        resp.headers(),
                        acl_doc.as_ref(),
                        agent_uri.as_deref(),
                        &access_path,
                    );
                    add_cache_control(resp.headers(), &resource_path);
                    return Ok(resp);
                }
            }

            // WebID profile document (special path): serve from R2 if stored,
            // otherwise generate dynamically. Generation is for Legacy pods
            // only: on a JSON-LD pod `/profile/card` is an ordinary path and an
            // absent object is 404.
            if resource_path == "/profile/card" {
                let html = match bucket.get(&r2_key).execute().await? {
                    Some(obj) => {
                        let body = obj
                            .body()
                            .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
                        let bytes = body.bytes().await?;
                        String::from_utf8(bytes).unwrap_or_else(|_| {
                            webid::generate_webid_html(&owner_pubkey, None, &expected_origin)
                        })
                    }
                    None => {
                        match layout::read_layout(&quota_db, &owner_pubkey).await {
                            Ok(nostr_bbs_core::pod_layout::Layout::Legacy) => {}
                            Ok(nostr_bbs_core::pod_layout::Layout::JsonLd) => {
                                return json_error(&env, "Not found", 404)
                            }
                            Err(e) => return layout_unavailable(&env, &e),
                        }
                        webid::generate_webid_html(&owner_pubkey, None, &expected_origin)
                    }
                };
                let cors = cors_headers(&env);
                let resp = Response::ok(html)?.with_headers(cors);
                resp.headers().set("Content-Type", "text/html").ok();
                // WebID cards are world-readable; sandbox them so a poisoned
                // card cannot run script on the pod origin (validate_webid_html
                // checks for a JSON-LD block but does not sanitize surrounding
                // markup).
                add_html_safety_headers(resp.headers(), "text/html");
                add_ldp_headers(resp.headers(), false, &resource_path);
                add_wac_allow(
                    resp.headers(),
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                );
                add_cache_control(resp.headers(), &resource_path);
                return Ok(resp);
            }

            // Video ticket mint: `GET …/<video>?ticket`, NIP-98 signed over
            // that exact URL; membership was decided by the zone gate.
            if method == Method::Get
                && !ticketed
                && ticket::classify_query(url.query()) == ticket::TicketQuery::Mint
            {
                if let Some(zone_media::ZoneMediaPath::Object { name, .. }) = &zone_path {
                    return mint_ticket(&env, &bucket, &url, &r2_key, name, arrival_secs).await;
                }
            }

            // Regular resource GET/HEAD: metadata first; the body is streamed
            // from R2 (one range or the whole object) and never buffered,
            // except for the opt-in image→ASCII transform below.
            let meta = match bucket.head(r2_key.as_str()).await? {
                Some(obj) => obj,
                None => return json_error(&env, "Not found", 404),
            };

            let stored_content_type = meta
                .http_metadata()
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_string());
            // Recover a real image type for legacy octet-stream uploads so they
            // render in `<img>` (nosniff) and reach the image→ASCII transform.
            let stored_content_type = match &zone_path {
                // Zone objects: allow-listed rasters and matching video/EPUB
                // only, never SVG; anything else is octet-stream (the
                // finaliser adds the attachment header).
                Some(zone_media::ZoneMediaPath::Object { name, .. })
                | Some(zone_media::ZoneMediaPath::Search { name, .. }) => {
                    zone_media::served_content_type(&stored_content_type, name).0
                }
                _ => refine_image_content_type(&resource_path, stored_content_type),
            };
            let obj_content_type = match content_negotiation::negotiate(
                accept_header.as_deref(),
                &stored_content_type,
            ) {
                content_negotiation::Negotiated::ContentType(ct) => ct,
                content_negotiation::Negotiated::NotAcceptable => {
                    // e.g. `Accept: text/turtle` against a JSON-LD-stored RDF
                    // resource: this crate has no Turtle serializer, so
                    // silently substituting JSON-LD would violate content
                    // negotiation and break Turtle-only Solid/LDP clients.
                    let resp = json_error(&env, "Not Acceptable", 406)?;
                    resp.headers().set("Vary", "Accept").ok();
                    return Ok(resp);
                }
            };
            let etag = meta.etag();
            let size = meta.size();
            let cors = cors_headers(&env);

            // Conditional request check
            if let Some(status) = conditional::check_preconditions(&req_headers, &etag) {
                let resp = Response::empty()?.with_status(status).with_headers(cors);
                resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                add_ldp_headers(resp.headers(), false, &resource_path);
                add_wac_allow(
                    resp.headers(),
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                );
                return Ok(resp);
            }

            if method == Method::Head {
                let resp = Response::empty()?.with_headers(cors);
                resp.headers().set("Content-Type", &obj_content_type).ok();
                resp.headers().set("Content-Length", &size.to_string()).ok();
                resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                resp.headers().set("Vary", "Accept").ok();
                add_ldp_headers(resp.headers(), false, &resource_path);
                add_wac_allow(
                    resp.headers(),
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                );
                add_cache_control(resp.headers(), &resource_path);
                return Ok(resp);
            }

            // ── Server-side image→ASCII rendering ───────────────────────────
            // Presentation transform applied STRICTLY AFTER the WAC/WebID gate
            // above (control only reaches here once `has_access` held), so we
            // never render bytes the caller could not already GET. A caller opts
            // in via `?format=ascii` or `Accept: text/x-ascii-art`, and only
            // `image/*` resources are transformed. `cols`/`ramp`/`invert` query
            // params tune the output. Any decode failure falls through to serve
            // the original bytes unchanged; absent the opt-in, behaviour below
            // is identical to before. The only path that buffers an object.
            if obj_content_type.starts_with("image/") {
                let mut format_param: Option<String> = None;
                let mut opts = nostr_bbs_ascii::RenderOptions::default();
                for (k, v) in url.query_pairs() {
                    match k.as_ref() {
                        "format" => format_param = Some(v.into_owned()),
                        "cols" => {
                            if let Some(c) = v.parse::<u32>().ok().filter(|c| *c > 0) {
                                opts.cols = c;
                            }
                        }
                        "ramp" => {
                            let trimmed = v.trim();
                            if !trimmed.is_empty() {
                                opts.ramp = nostr_bbs_ascii::GlyphRamp::parse(trimmed);
                            }
                        }
                        "invert" => {
                            opts.invert = matches!(v.as_ref(), "1" | "true" | "yes" | "on");
                        }
                        _ => {}
                    }
                }

                // Never on zone media: a member viewing a post would otherwise
                // render server-side ASCII of an image on the poster's terms.
                if zone_path.is_none()
                    && ascii_requested(format_param.as_deref(), accept_header.as_deref())
                {
                    let bytes = match bucket.get(&r2_key).execute().await? {
                        Some(obj) => match obj.body() {
                            Some(body) => body.bytes().await?,
                            None => Vec::new(),
                        },
                        None => return json_error(&env, "Not found", 404),
                    };
                    if let Ok(art) = nostr_bbs_ascii::render_bytes(&bytes, &opts) {
                        // We are now emitting HTML built from pod bytes, so apply
                        // the same active-content neutralization the worker uses
                        // for any served HTML (`add_html_safety_headers`); the
                        // shared `cors` builder already sets `nosniff`.
                        let resp = Response::ok(art.to_html())?.with_headers(cors);
                        resp.headers()
                            .set("Content-Type", "text/html; charset=utf-8")
                            .ok();
                        resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                        resp.headers().set("Vary", "Accept").ok();
                        add_html_safety_headers(resp.headers(), "text/html; charset=utf-8");
                        add_ldp_headers(resp.headers(), false, &resource_path);
                        add_wac_allow(
                            resp.headers(),
                            acl_doc.as_ref(),
                            agent_uri.as_deref(),
                            &access_path,
                        );
                        add_cache_control(resp.headers(), &resource_path);
                        return Ok(resp);
                    }
                    // Decode failed → fall through and stream the original.
                }
            }

            // Range: one `bytes=` range, honoured only while `If-Range` (if
            // any) still names this version.
            let range_header = req_headers.get("Range").ok().flatten();
            let if_range = req_headers.get("If-Range").ok().flatten();
            let outcome = match range_header.as_deref() {
                Some(v) if conditional::if_range_allows(if_range.as_deref(), &etag) => {
                    conditional::parse_range_value(v, size)
                }
                _ => conditional::RangeOutcome::Ignore,
            };

            if outcome == conditional::RangeOutcome::Unsatisfiable {
                let resp = Response::empty()?.with_status(416).with_headers(cors);
                resp.headers()
                    .set("Content-Range", &format!("bytes */{size}"))
                    .ok();
                resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                add_ldp_headers(resp.headers(), false, &resource_path);
                add_cache_control(resp.headers(), &resource_path);
                return Ok(resp);
            }

            // The get is pinned to the version the head saw, so a range is
            // never cut from a different object written in between.
            let pinned = Conditional {
                etag_matches: Some(etag.clone()),
                ..Default::default()
            };
            let get = bucket.get(&r2_key).only_if(pinned);
            let (get, status, length) = match outcome {
                conditional::RangeOutcome::Satisfiable(start, end) => (
                    get.range(Range::OffsetWithLength {
                        offset: start,
                        length: end - start + 1,
                    }),
                    206,
                    end - start + 1,
                ),
                _ => (get, 200, size),
            };
            let object = match get.execute().await? {
                Some(obj) => obj,
                None => return json_error(&env, "Not found", 404),
            };
            let Some(body) = object.body() else {
                // Replaced between the head and the get: let the client retry.
                let resp = json_error(&env, "Resource changed, retry", 503)?;
                resp.headers().set("Retry-After", "1").ok();
                return Ok(resp);
            };
            // Hand R2's stream to the runtime: no copy through the isolate.
            let resp = Response::from_body(body.response_body()?)?
                .with_status(status)
                .with_headers(cors);
            resp.headers().set("Content-Type", &obj_content_type).ok();
            resp.headers()
                .set("Content-Length", &length.to_string())
                .ok();
            resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
            resp.headers().set("Vary", "Accept").ok();
            if let conditional::RangeOutcome::Satisfiable(start, end) = outcome {
                resp.headers()
                    .set("Content-Range", &format!("bytes {start}-{end}/{size}"))
                    .ok();
            }
            add_html_safety_headers(resp.headers(), &obj_content_type);
            add_ldp_headers(resp.headers(), false, &resource_path);
            add_wac_allow(
                resp.headers(),
                acl_doc.as_ref(),
                agent_uri.as_deref(),
                &access_path,
            );
            add_cache_control(resp.headers(), &resource_path);
            Ok(resp)
        }

        Method::Put => {
            // PUT replaces a resource (not valid on containers)
            if is_container_path {
                return json_error(&env, "Cannot PUT to a container; use POST", 405);
            }

            if content_length > MAX_BODY_SIZE {
                return json_error(
                    &env,
                    &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                    413,
                );
            }

            let data = body_bytes.unwrap_or_default();
            let data_len = data.len() as u64;
            if data_len > MAX_BODY_SIZE {
                return json_error(
                    &env,
                    &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                    413,
                );
            }
            if matches!(zone_path, Some(zone_media::ZoneMediaPath::Search { .. }))
                && data_len > zone_media::MAX_SEARCH_OBJECT_BYTES
            {
                return json_error(&env, "Search object exceeds 32 MB", 413);
            }
            if zone_path.is_none() && media_types::is_zone_only(&content_type, &resource_path) {
                return zone_only_error(&env);
            }
            if let Some(upload @ (media_types::Upload::Video { .. } | media_types::Upload::Epub)) =
                zone_upload
            {
                return put_zone_attachment(
                    &env,
                    &bucket,
                    &kv,
                    &quota_db,
                    &owner_pubkey,
                    &resource_path,
                    &r2_key,
                    upload,
                    &content_type,
                    data,
                )
                .await;
            }

            // Conditional check: If-Match for safe overwrites
            if let Ok(Some(existing)) = bucket.get(&r2_key).execute().await {
                let etag = existing.etag();
                if let Some(status) = conditional::check_preconditions(&req_headers, &etag) {
                    return json_error(
                        &env,
                        if status == 412 {
                            "Precondition failed"
                        } else {
                            "Not modified"
                        },
                        status,
                    );
                }
            }

            if let Some(resp) =
                refuse_legacy_card_on_jsonld_pod(&env, &quota_db, &owner_pubkey, &resource_path)
                    .await?
            {
                return Ok(resp);
            }

            // WebID profile: validate HTML with JSON-LD before storing (and
            // before reserving quota, so a 422 leaves no reservation behind).
            if resource_path == "/profile/card" {
                if let Err(msg) = validate_webid_html(&data) {
                    return json_error(&env, &msg, 422);
                }
            }

            // JSON-LD WebID card of a JSON-LD pod: must be a JSON object of
            // bounded size (422 otherwise). On a Legacy pod this name is an
            // ordinary document and is not validated.
            if resource_path == "/profile/card.jsonld" {
                match layout::read_layout(&quota_db, &owner_pubkey).await {
                    Ok(nostr_bbs_core::pod_layout::Layout::JsonLd) => {
                        if let Err(msg) = webid::validate_webid_jsonld(&data) {
                            return json_error(&env, &msg, 422);
                        }
                    }
                    Ok(nostr_bbs_core::pod_layout::Layout::Legacy) => {}
                    Err(e) => return layout_unavailable(&env, &e),
                }
            }

            // Atomic quota check + reserve (D1)
            if let Err(e) = quota::check_and_reserve_d1(
                &quota_db,
                &owner_pubkey,
                data_len,
                quota::default_quota(&env),
            )
            .await
            {
                return reserve_error(&env, &e.to_string());
            }

            if let Err(e) = bucket
                .put(&r2_key, data)
                .http_metadata(HttpMetadata {
                    content_type: Some(content_type),
                    ..Default::default()
                })
                .execute()
                .await
            {
                refund_reservation(
                    &quota_db,
                    &owner_pubkey,
                    data_len,
                    quota::default_quota(&env),
                )
                .await;
                return Err(e);
            }

            // Fire notification webhooks (non-blocking)
            notifications::notify_change(&kv, &owner_pubkey, &resource_path, "Update").await;

            let resp_body = serde_json::json!({ "status": "ok" });
            let resp = json_ok(&env, &resp_body, 201)?;
            add_ldp_headers(resp.headers(), false, &resource_path);
            add_wac_allow(
                resp.headers(),
                acl_doc.as_ref(),
                agent_uri.as_deref(),
                &access_path,
            );
            Ok(resp)
        }

        Method::Post => {
            // POST to a container creates a child resource
            if !is_container_path {
                // POST to a non-container: treat as regular write (backwards compat)
                if content_length > MAX_BODY_SIZE {
                    return json_error(
                        &env,
                        &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                        413,
                    );
                }

                let data = body_bytes.unwrap_or_default();
                let data_len = data.len() as u64;
                if data_len > MAX_BODY_SIZE {
                    return json_error(
                        &env,
                        &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                        413,
                    );
                }
                // Zone paths never reach here (the zone gate refuses POST).
                if media_types::is_zone_only(&content_type, &resource_path) {
                    return zone_only_error(&env);
                }

                // Append (the mode POST maps to) may create but never modify:
                // replacing an existing object needs acl:Write on it as well.
                // Every refusal is decided here, BEFORE quota is reserved.
                let agent_has_write = evaluate_access(
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                    AccessMode::Write,
                );
                // Existence pre-check for Append-only agents. This is defence
                // in depth: the create-only conditional put below is the
                // atomic guard, and this check alone would leave a
                // check-then-put race.
                let exists = !agent_has_write && bucket.head(r2_key.as_str()).await?.is_some();
                let policy = match non_container_post_gate(agent_has_write, &resource_path, exists)
                {
                    Ok(policy) => policy,
                    Err(refusal) => {
                        return json_error(&env, refusal.message(), refusal.status());
                    }
                };

                if let Some(resp) =
                    refuse_legacy_card_on_jsonld_pod(&env, &quota_db, &owner_pubkey, &resource_path)
                        .await?
                {
                    return Ok(resp);
                }

                let (quota_account, quota_limit) = quota::reservation_account(
                    &owner_pubkey,
                    requester_pubkey.as_deref(),
                    &resource_path,
                    quota::default_quota(&env),
                );
                if let Err(e) = quota::check_and_reserve_with_limit_d1(
                    &quota_db,
                    &quota_account,
                    data_len,
                    quota_limit,
                )
                .await
                {
                    return reserve_error(&env, &e.to_string());
                }

                let put = bucket.put(&r2_key, data).http_metadata(HttpMetadata {
                    content_type: Some(content_type),
                    ..Default::default()
                });
                let put = match policy {
                    ExistingObject::Replace => put,
                    ExistingObject::Refuse => put.only_if(create_only_condition()),
                };
                match put.execute().await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        // Lost the race to another creator: refuse, never replace.
                        refund_reservation(&quota_db, &quota_account, data_len, quota_limit).await;
                        let refusal = PostRefusal::Exists;
                        return json_error(&env, refusal.message(), refusal.status());
                    }
                    Err(e) => {
                        refund_reservation(&quota_db, &quota_account, data_len, quota_limit).await;
                        return Err(e);
                    }
                }

                // Fire notification webhooks (non-blocking)
                notifications::notify_change(&kv, &owner_pubkey, &resource_path, "Update").await;

                let resp_body = serde_json::json!({ "status": "ok" });
                let resp = json_ok(&env, &resp_body, 201)?;
                add_ldp_headers(resp.headers(), false, &resource_path);
                add_wac_allow(
                    resp.headers(),
                    acl_doc.as_ref(),
                    agent_uri.as_deref(),
                    &access_path,
                );
                return Ok(resp);
            }

            // Container POST: create child resource
            if content_length > MAX_BODY_SIZE {
                return json_error(
                    &env,
                    &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                    413,
                );
            }

            let data = body_bytes.unwrap_or_default();
            let data_len = data.len() as u64;
            if data_len > MAX_BODY_SIZE {
                return json_error(
                    &env,
                    &format!("Body exceeds {} byte limit", MAX_BODY_SIZE),
                    413,
                );
            }

            // Resolve and authorise the child BEFORE reserving quota, so a
            // refused request never leaks a reservation.
            //
            // The `Slug` is a hint: `resolve_slug` drops dot-files, sidecar
            // names and anything outside `[A-Za-z0-9._-]` in favour of a random
            // name. If the slug names an existing member, a random name is used
            // instead; the create-only put below is what actually guarantees
            // that a container POST never replaces an object.
            let mut child_path = container::resolve_slug(&resource_path, slug_header.as_deref());
            if container::accepted_slug(slug_header.as_deref()).is_some()
                && bucket
                    .head(format!("pods/{owner_pubkey}{child_path}"))
                    .await?
                    .is_some()
            {
                child_path = container::generated_child_path(&resource_path);
            }
            // Defense-in-depth (P2): the child path is derived from the
            // attacker-controlled `Slug` header, so re-validate before building
            // the r2_key — `parse_pod_route`'s guard only covers the URL path.
            if !is_safe_resource_path(&child_path) {
                return json_error(&env, "Invalid resource path", 400);
            }
            // The declared type every time, and the name too: `resolve_slug`
            // may have replaced the requested name with a random one.
            if media_types::is_zone_only(&content_type, &child_path)
                || slug_header
                    .as_deref()
                    .is_some_and(|slug| media_types::is_zone_only("", slug))
            {
                return zone_only_error(&env);
            }
            // The container's Append authorises the POST; the CHILD must also
            // be an ordinary member (never an ACL/meta sidecar) that the agent
            // may append under its own effective ACL — a flat `{child}.acl`
            // sidecar can be narrower than the container's default.
            let Some(child_mode) = container_post_child_mode(&child_path) else {
                return json_error(&env, "Invalid resource path", 400);
            };
            let child_acl = find_effective_acl(&bucket, &kv, &owner_pubkey, &child_path).await;
            if !evaluate_access(
                child_acl.as_ref(),
                agent_uri.as_deref(),
                &child_path,
                child_mode,
            ) {
                return if requester_pubkey.is_some() {
                    json_error(&env, "Forbidden", 403)
                } else {
                    json_error_with_reason(
                        &env,
                        "Authentication required",
                        401,
                        nip98_reason.as_deref(),
                    )
                };
            }
            if let Some(resp) =
                refuse_legacy_card_on_jsonld_pod(&env, &quota_db, &owner_pubkey, &child_path)
                    .await?
            {
                return Ok(resp);
            }
            let child_r2_key = format!("pods/{owner_pubkey}{child_path}");

            let (quota_account, quota_limit) = quota::reservation_account(
                &owner_pubkey,
                requester_pubkey.as_deref(),
                &resource_path,
                quota::default_quota(&env),
            );
            if let Err(e) = quota::check_and_reserve_with_limit_d1(
                &quota_db,
                &quota_account,
                data_len,
                quota_limit,
            )
            .await
            {
                return reserve_error(&env, &e.to_string());
            }

            let put = bucket.put(&child_r2_key, data).http_metadata(HttpMetadata {
                content_type: Some(content_type),
                ..Default::default()
            });
            // A container POST never replaces, whatever else the agent holds.
            let put = match post_write_policy(true, false) {
                ExistingObject::Replace => put,
                ExistingObject::Refuse => put.only_if(create_only_condition()),
            };
            match put.execute().await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    // Lost a race for this name (or a UUID collision): refuse
                    // rather than replace, and give the reservation back.
                    refund_reservation(&quota_db, &quota_account, data_len, quota_limit).await;
                    return json_error(&env, "Child resource already exists; retry", 409);
                }
                Err(e) => {
                    refund_reservation(&quota_db, &quota_account, data_len, quota_limit).await;
                    return Err(e);
                }
            }

            // Fire notification webhooks (non-blocking)
            notifications::notify_change(&kv, &owner_pubkey, &child_path, "Create").await;

            let location = format!("/pods/{owner_pubkey}{child_path}");
            let resp_body = serde_json::json!({
                "status": "created",
                "path": child_path,
                "location": location,
            });
            let resp = json_ok(&env, &resp_body, 201)?;
            resp.headers().set("Location", &location).ok();
            add_ldp_headers(resp.headers(), false, &resource_path);
            add_wac_allow(
                resp.headers(),
                acl_doc.as_ref(),
                agent_uri.as_deref(),
                &access_path,
            );
            Ok(resp)
        }

        Method::Patch => {
            // PATCH applies JSON Patch (RFC 6902) to a resource
            if is_container_path {
                return json_error(&env, "Cannot PATCH a container", 405);
            }

            let patch_data = body_bytes.unwrap_or_default();

            // Parse patch operations
            let operations: Vec<patch::PatchOperation> = serde_json::from_slice(&patch_data)
                .map_err(|e| Error::RustError(format!("Invalid JSON Patch: {e}")))?;

            // Read current document
            let current_bytes = match bucket.get(&r2_key).execute().await? {
                Some(obj) => {
                    let body = obj
                        .body()
                        .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
                    body.bytes().await?
                }
                None => return json_error(&env, "Not found", 404),
            };

            let mut document: serde_json::Value = serde_json::from_slice(&current_bytes)
                .map_err(|e| Error::RustError(format!("Resource is not JSON: {e}")))?;

            // Apply patches
            patch::apply_patches(&mut document, &operations)
                .map_err(|e| Error::RustError(format!("Patch failed: {e}")))?;

            let updated =
                serde_json::to_vec(&document).map_err(|e| Error::RustError(e.to_string()))?;
            let updated_len = updated.len() as u64;

            if let Some(resp) =
                refuse_legacy_card_on_jsonld_pod(&env, &quota_db, &owner_pubkey, &resource_path)
                    .await?
            {
                return Ok(resp);
            }

            // WebID profile: validate after patching, before reserving quota.
            if resource_path == "/profile/card" {
                if let Err(msg) = validate_webid_html(&updated) {
                    return json_error(&env, &msg, 422);
                }
            }

            // JSON-LD WebID card of a JSON-LD pod: validate after patching.
            if resource_path == "/profile/card.jsonld" {
                match layout::read_layout(&quota_db, &owner_pubkey).await {
                    Ok(nostr_bbs_core::pod_layout::Layout::JsonLd) => {
                        if let Err(msg) = webid::validate_webid_jsonld(&updated) {
                            return json_error(&env, &msg, 422);
                        }
                    }
                    Ok(nostr_bbs_core::pod_layout::Layout::Legacy) => {}
                    Err(e) => return layout_unavailable(&env, &e),
                }
            }

            // Atomic quota check for size increase
            let size_delta = updated_len as i64 - current_bytes.len() as i64;
            let (quota_account, quota_limit) = quota::reservation_account(
                &owner_pubkey,
                requester_pubkey.as_deref(),
                &resource_path,
                quota::default_quota(&env),
            );
            if size_delta > 0 {
                if let Err(e) = quota::check_and_reserve_with_limit_d1(
                    &quota_db,
                    &quota_account,
                    size_delta as u64,
                    quota_limit,
                )
                .await
                {
                    return reserve_error(&env, &e.to_string());
                }
            }

            if let Err(e) = bucket
                .put(&r2_key, updated)
                .http_metadata(HttpMetadata {
                    content_type: Some("application/ld+json".into()),
                    ..Default::default()
                })
                .execute()
                .await
            {
                if size_delta > 0 {
                    refund_reservation(&quota_db, &quota_account, size_delta as u64, quota_limit)
                        .await;
                }
                return Err(e);
            }

            // Release quota for shrinkage
            if size_delta < 0 {
                quota::update_usage_d1(&quota_db, &quota_account, size_delta, quota_limit)
                    .await
                    .ok();
            }

            // Fire notification webhooks (non-blocking)
            notifications::notify_change(&kv, &owner_pubkey, &resource_path, "Update").await;

            let resp_body = serde_json::json!({ "status": "ok" });
            let resp = json_ok(&env, &resp_body, 200)?;
            add_ldp_headers(resp.headers(), false, &resource_path);
            add_wac_allow(
                resp.headers(),
                acl_doc.as_ref(),
                agent_uri.as_deref(),
                &access_path,
            );
            Ok(resp)
        }

        Method::Delete => {
            // A zone video or EPUB: delete the object, then the refund batch
            // (bytes from the row, returned once whoever runs it).
            if let Some(zone_media::ZoneMediaPath::Object { name, .. }) = &zone_path {
                if let Some(kind) = nostr_bbs_core::attachment::kind_for_name(name) {
                    let mut row = expiry::row_for_key(&quota_db, &r2_key).await;
                    if matches!(row, Ok(None)) && !kind.is_video() {
                        // An EPUB from before EPUBs had rows.
                        row = claim_unrecorded(&bucket, &quota_db, &owner_pubkey, &r2_key).await;
                        if matches!(row, Ok(None)) {
                            return json_error(&env, "Not found", 404);
                        }
                    }
                    let row = match row {
                        Ok(row) => row,
                        Err(_) => {
                            // Without the row we cannot tell which refund
                            // applies; refunding by size could double-count
                            // against a later sweep.
                            return storage_busy(&env);
                        }
                    };
                    if let Some(row) = row {
                        bucket.delete(&r2_key).await?;
                        // On failure the row stays; the object is already
                        // gone. A video's sweep refunds at expiry, an EPUB's
                        // bytes come back with the next DELETE.
                        expiry::refund_and_forget(&quota_db, &row.owner, row.bytes, &r2_key)
                            .await
                            .ok();
                        // Second delete, after the row is gone. An upload racing
                        // this DELETE has either (a) not yet re-read its row, so
                        // it sees it gone and removes its own object, or (b)
                        // already re-read it as present, in which case its write
                        // landed before that read and so before this delete,
                        // which removes it. Failure is logged only: a retry would
                        // find no row and refund by size.
                        if bucket.delete(&r2_key).await.is_err() {
                            console_error!(
                                "{{\"media_delete\":{{\"error\":\"second delete failed\"}}}}"
                            );
                        }
                        notifications::notify_change(&kv, &owner_pubkey, &resource_path, "Delete")
                            .await;
                        let resp_body = serde_json::json!({ "status": "deleted" });
                        let resp = json_ok(&env, &resp_body, 200)?;
                        add_ldp_headers(resp.headers(), false, &resource_path);
                        return Ok(resp);
                    }
                }
            }

            // Estimate size of deleted resource for quota tracking
            let deleted_size: u64 = match bucket.head(r2_key.as_str()).await? {
                Some(obj) => obj.size(),
                None => return json_error(&env, "Not found", 404),
            };

            bucket.delete(&r2_key).await?;

            // Release quota (negative delta, D1 atomic)
            let (quota_account, quota_limit) = quota::reservation_account(
                &owner_pubkey,
                requester_pubkey.as_deref(),
                &resource_path,
                quota::default_quota(&env),
            );
            quota::update_usage_d1(
                &quota_db,
                &quota_account,
                -(deleted_size as i64),
                quota_limit,
            )
            .await
            .ok();

            // Fire notification webhooks (non-blocking)
            notifications::notify_change(&kv, &owner_pubkey, &resource_path, "Delete").await;

            let resp_body = serde_json::json!({ "status": "deleted" });
            let resp = json_ok(&env, &resp_body, 200)?;
            add_ldp_headers(resp.headers(), false, &resource_path);
            add_wac_allow(
                resp.headers(),
                acl_doc.as_ref(),
                agent_uri.as_deref(),
                &access_path,
            );
            Ok(resp)
        }

        _ => json_error(&env, "Method not allowed", 405),
    }
}

// ---------------------------------------------------------------------------
// Zone video and EPUB attachments
// ---------------------------------------------------------------------------

/// 415 `zone_only`: video and EPUB live only in zone containers.
fn zone_only_error(env: &Env) -> Result<Response> {
    json_error_with_reason(
        env,
        "Video and EPUB files can only be stored in zone media containers",
        415,
        Some("zone_only"),
    )
}

/// 503 `quota_store_unavailable`, to be tried again shortly.
fn storage_busy(env: &Env) -> Result<Response> {
    let mut resp = json_error_with_reason(
        env,
        "storage temporarily unavailable, retry shortly",
        503,
        Some("quota_store_unavailable"),
    )?;
    resp.headers_mut().set("Retry-After", "2").ok();
    Ok(resp)
}

/// 412 `exists`: video and EPUB objects are create-only.
fn exists_error(env: &Env) -> Result<Response> {
    json_error_with_reason(env, "Object already exists", 412, Some("exists"))
}

/// Give a stored object that has no `media_expiry` row one, so that however
/// many DELETEs run together they share a single refund. `None`: there is no
/// such object. A claim that is never followed up is due at once, and the
/// sweep finishes the delete.
async fn claim_unrecorded(
    bucket: &Bucket,
    db: &D1Database,
    owner: &str,
    r2_key: &str,
) -> Result<Option<expiry::ExpiryRow>> {
    let Some(object) = bucket.head(r2_key).await? else {
        return Ok(None);
    };
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let claimed = expiry::record_upload(db, r2_key, owner, object.size(), now).await?;
    // Another DELETE may have finished between the head and the claim. It
    // removes the object before its row, so the object is then gone, and
    // refunded.
    if claimed == expiry::RecordOutcome::Recorded && bucket.head(r2_key).await?.is_none() {
        expiry::forget(db, r2_key).await?;
        return Ok(None);
    }
    expiry::row_for_key(db, r2_key).await
}

/// Store an accepted video or EPUB (see `media_types::check_zone_upload`).
///
/// Reserve quota, write the `media_expiry` row, then the create-only R2 put,
/// so an object never exists without its row; any later failure runs the
/// refund batch. An EPUB's row is due within the hour until the put is
/// confirmed, so one that never completes is swept. After the put the row is
/// looked at again; if a racing DELETE took it, the object is removed again
/// (409 `upload_cancelled`). A put error refunds only when a head shows the
/// object absent.
#[allow(clippy::too_many_arguments)]
async fn put_zone_attachment(
    env: &Env,
    bucket: &Bucket,
    kv: &kv::KvStore,
    quota_db: &D1Database,
    owner_pubkey: &str,
    resource_path: &str,
    r2_key: &str,
    upload: media_types::Upload,
    content_type: &str,
    data: Vec<u8>,
) -> Result<Response> {
    let data_len = data.len() as u64;
    let limit = quota::default_quota(env);
    if let Err(e) = quota::check_and_reserve_d1(quota_db, owner_pubkey, data_len, limit).await {
        return reserve_error(env, &e.to_string());
    }

    let (video, expires_at) = match upload {
        media_types::Upload::Video { expires_at } => (true, expires_at),
        _ => (
            false,
            (js_sys::Date::now() / 1000.0) as u64 + expiry::PENDING_SECS,
        ),
    };
    match expiry::record_upload(quota_db, r2_key, owner_pubkey, data_len, expires_at).await {
        Ok(expiry::RecordOutcome::Recorded) => {}
        Ok(expiry::RecordOutcome::Exists) => {
            refund_reservation(quota_db, owner_pubkey, data_len, limit).await;
            return exists_error(env);
        }
        Err(_) => {
            refund_reservation(quota_db, owner_pubkey, data_len, limit).await;
            return storage_busy(env);
        }
    }
    // The canonical type (parameters dropped): what the gate matched.
    let stored_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let put = bucket
        .put(r2_key, data)
        .http_metadata(HttpMetadata {
            content_type: Some(stored_type),
            ..Default::default()
        })
        .only_if(create_only_condition());
    let outcome = put.execute().await;
    let put_result = match &outcome {
        Ok(Some(_)) => expiry::PutResult::Written,
        Ok(None) => expiry::PutResult::Refused,
        Err(_) => expiry::PutResult::Errored,
    };
    let absent = if put_result == expiry::PutResult::Errored {
        matches!(bucket.head(r2_key).await, Ok(None))
    } else {
        false
    };
    match expiry::settle_after_put(put_result, absent) {
        expiry::Settle::Keep => {}
        expiry::Settle::RefundAndForget => {
            expiry::refund_and_forget(quota_db, owner_pubkey, data_len, r2_key)
                .await
                .ok();
        }
    }
    match outcome {
        Ok(Some(_)) => {}
        Ok(None) => return exists_error(env),
        Err(e) => return Err(e),
    }

    // A DELETE (or sweep) that ran while the put was in flight removed the
    // row and refunded the bytes, then found no object to delete. The object
    // we just wrote would be unbilled and never swept: remove it. The refund
    // already happened, so there is none here. If D1 cannot say, a video's row
    // is taken to be there (the usual case) and the sweep stays the backstop;
    // an EPUB may still be pending, so it is removed and not reported stored.
    let state = if video {
        expiry::row_state(quota_db, r2_key).await
    } else {
        expiry::confirm_upload(quota_db, r2_key).await
    };
    if !video && state == expiry::RowState::Unknown {
        if bucket.delete(r2_key).await.is_ok() {
            expiry::refund_and_forget(quota_db, owner_pubkey, data_len, r2_key)
                .await
                .ok();
        }
        return storage_busy(env);
    }
    if state == expiry::RowState::Gone {
        if bucket.delete(r2_key).await.is_err() {
            console_error!("{{\"media_upload\":{{\"error\":\"orphan delete failed\"}}}}");
        }
        return json_error_with_reason(
            env,
            "The upload was cancelled by a delete while it was in flight",
            409,
            Some("upload_cancelled"),
        );
    }

    notifications::notify_change(kv, owner_pubkey, resource_path, "Update").await;
    let resp = json_ok(env, &serde_json::json!({ "status": "ok" }), 201)?;
    add_ldp_headers(resp.headers(), false, resource_path);
    Ok(resp)
}

/// Answer `GET …/<video>?ticket` (membership already decided): 400 for a
/// non-video name, 410 once the video's 14 days are up, 404 when the object
/// is gone, 503 without a ticket key, else the ticketed URL.
async fn mint_ticket(
    env: &Env,
    bucket: &Bucket,
    url: &worker::Url,
    r2_key: &str,
    name: &str,
    now: u64,
) -> Result<Response> {
    if !media_types::is_video_name(name) {
        return json_error_with_reason(
            env,
            "Media links are issued for videos only",
            400,
            Some("not_video"),
        );
    }
    let Some(expires_at) = media_types::video_expiry_for_name(name) else {
        return json_error_with_reason(
            env,
            "Object name is not a valid attachment name",
            400,
            Some("bad_object_name"),
        );
    };
    if now >= expires_at {
        return json_error_with_reason(env, "Video has expired", 410, Some("expired"));
    }
    if bucket.head(r2_key).await?.is_none() {
        return json_error(env, "Not found", 404);
    }
    let Some(key) = load_ticket_key(env) else {
        return json_error_with_reason(
            env,
            "Media links are not configured",
            503,
            Some("ticket_key_missing"),
        );
    };
    let exp = ticket::mint_exp(now, expires_at);
    let path = url.path();
    let sig = ticket::sign(&key, path, exp);
    let link = format!("{}{path}?exp={exp}&sig={sig}", request_origin(url));
    json_ok(env, &serde_json::json!({ "url": link, "exp": exp }), 200)
}

// ---------------------------------------------------------------------------
// ACL request handler
// ---------------------------------------------------------------------------

/// Handle GET/PUT/DELETE on `.acl` sidecar resources.
///
/// ACL documents are stored in R2 alongside the resources they protect.
/// Writing an ACL requires `acl:Control` on the parent resource.
#[allow(clippy::too_many_arguments)]
async fn handle_acl_request(
    env: &Env,
    bucket: &Bucket,
    kv: &kv::KvStore,
    owner_pubkey: &str,
    acl_path: &str,
    method: &Method,
    req_headers: &Headers,
    body_bytes: Option<Vec<u8>>,
    content_length: u64,
    requester_pubkey: Option<&str>,
    agent_uri: Option<&str>,
) -> Result<Response> {
    let r2_key = format!("pods/{owner_pubkey}{acl_path}");

    // Derive the protected resource this `.acl`/`.meta` sidecar governs AND
    // the AccessMode the WAC check must run against, via the SHARED
    // sidecar-elevation decision `acl::effective_acl_target`
    // (`solid_pod_rs::wac::effective_acl_target`) — the single source of truth
    // co-owned with solid-pod-rs' native server. For any sidecar path this
    // returns `(protected_resource, AccessMode::Control)`: reading OR writing
    // an `.acl`/`.meta` discloses/rewrites the full authorization graph of the
    // protected resource, which WAC §4.3.5 gates on `acl:Control` of that
    // resource — never `acl:Read` of the sidecar. Deriving it here (rather
    // than re-stripping `.acl` locally) keeps the forum on the shared policy
    // and covers `.meta` sidecars identically.
    let (protected_resource, acl_required_mode) =
        acl::effective_acl_target(acl_path, AccessMode::Read);
    let parent_path: &str = &protected_resource;

    // Resolve effective ACL for the protected resource to determine access.
    let parent_acl = find_effective_acl(bucket, kv, owner_pubkey, parent_path).await;

    match *method {
        Method::Get | Method::Head => {
            // P2-1 FIX: reading an `.acl`/`.meta` sidecar requires
            // `acl:Control` on the PROTECTED resource — never mere `acl:Read`.
            // The previous `evaluate_access(Read) || evaluate_access(Control)`
            // shortcut let ANY Read-holder (including anonymous on a
            // public-readable container) fetch the sidecar and read off the
            // entire authorization graph — who-can-do-what — an information-
            // disclosure leak. `acl_required_mode` is the shared decision
            // (`AccessMode::Control` for every sidecar path), so the read gate
            // now matches the write gate: a single `Control` check.
            let can_read = evaluate_access(
                parent_acl.as_ref(),
                agent_uri,
                parent_path,
                acl_required_mode,
            );

            if !can_read {
                return if requester_pubkey.is_some() {
                    json_error(env, "Forbidden", 403)
                } else {
                    json_error(env, "Authentication required", 401)
                };
            }

            let object = match bucket.get(&r2_key).execute().await? {
                Some(obj) => obj,
                None => return json_error(env, "No ACL document found", 404),
            };

            let etag = object.etag();
            let cors = cors_headers(env);

            if let Some(status) = conditional::check_preconditions(req_headers, &etag) {
                let resp = Response::empty()?.with_status(status).with_headers(cors);
                resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                return Ok(resp);
            }

            if *method == Method::Head {
                let resp = Response::empty()?.with_headers(cors);
                resp.headers()
                    .set("Content-Type", "application/ld+json")
                    .ok();
                resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
                add_cache_control(resp.headers(), acl_path);
                return Ok(resp);
            }

            let body = object
                .body()
                .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
            let bytes = body.bytes().await?;
            let resp = Response::from_bytes(bytes)?.with_headers(cors);
            resp.headers()
                .set("Content-Type", "application/ld+json")
                .ok();
            resp.headers().set("ETag", &format!("\"{etag}\"")).ok();
            add_wac_allow(resp.headers(), parent_acl.as_ref(), agent_uri, parent_path);
            add_cache_control(resp.headers(), acl_path);
            Ok(resp)
        }

        Method::Put => {
            // Writing an ACL requires acl:Control on the parent resource
            let has_control = evaluate_access(
                parent_acl.as_ref(),
                agent_uri,
                parent_path,
                AccessMode::Control,
            );

            if !has_control {
                return if requester_pubkey.is_some() {
                    json_error(env, "acl:Control required to modify ACL", 403)
                } else {
                    json_error(env, "Authentication required", 401)
                };
            }

            if content_length > acl::MAX_ACL_DOC_BYTES as u64 {
                return json_error(
                    env,
                    &format!("ACL exceeds {} byte limit", acl::MAX_ACL_DOC_BYTES),
                    413,
                );
            }

            let mut data = body_bytes.unwrap_or_default();
            if data.len() > acl::MAX_ACL_DOC_BYTES {
                return json_error(
                    env,
                    &format!("ACL exceeds {} byte limit", acl::MAX_ACL_DOC_BYTES),
                    413,
                );
            }

            // ── Delegation shortcut (ADR-096) ──────────────────────────
            //
            // An `acl:Control` holder (verified above) may grant another
            // `did:nostr` agent Read/Write on this container WITHOUT
            // hand-authoring JSON-LD by PUTting a structured grant:
            //
            //   { "@delegation": { "agent": "did:nostr:<hex>",
            //                      "modes": ["acl:Read", "acl:Write"] } }
            //
            // to the container sidecar `<container>/.acl`. The worker
            // serialises the canonical ACL via `build_delegation_acl`,
            // which ALWAYS re-emits the owner's full `acl:Control` so the
            // owner can never be locked out, and never confers Control on
            // the grantee. `acl:Append` is accepted as a synonym for the
            // append mode. Any other body falls through to raw JSON-LD.
            if let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&data) {
                if let Some(grant) = envelope.get("@delegation") {
                    let agent_did = grant.get("agent").and_then(|v| v.as_str());
                    let Some(agent_did) = agent_did else {
                        return json_error(
                            env,
                            "Invalid delegation: @delegation.agent (did:nostr) required",
                            422,
                        );
                    };
                    if !agent_did.starts_with("did:nostr:") {
                        return json_error(
                            env,
                            "Invalid delegation: agent must be a did:nostr identifier",
                            422,
                        );
                    }
                    let mut modes: Vec<AccessMode> = Vec::new();
                    if let Some(arr) = grant.get("modes").and_then(|v| v.as_array()) {
                        for m in arr {
                            match m.as_str() {
                                Some("acl:Read") => modes.push(AccessMode::Read),
                                Some("acl:Write") => modes.push(AccessMode::Write),
                                Some("acl:Append") => modes.push(AccessMode::Append),
                                // acl:Control is intentionally ignored here:
                                // build_delegation_acl never delegates Control.
                                Some("acl:Control") => {}
                                _ => {
                                    return json_error(
                                        env,
                                        "Invalid delegation: modes must be acl:Read/Write/Append",
                                        422,
                                    );
                                }
                            }
                        }
                    }
                    let owner_did = did::NostrPubkey::from_hex(owner_pubkey)
                        .map(|pk| nostr_bbs_core::did_nostr_uri(&pk))
                        .unwrap_or_else(|_| format!("did:nostr:{owner_pubkey}"));
                    // The container the ACL governs is the parent of the
                    // `.acl` sidecar, normalised to a container path.
                    let container = if parent_path.ends_with('/') {
                        parent_path.to_string()
                    } else {
                        format!("{parent_path}/")
                    };
                    let doc = acl::build_delegation_acl(&owner_did, agent_did, &container, &modes);
                    data = serde_json::to_vec(&doc).map_err(|e| Error::RustError(e.to_string()))?;
                }
            }

            // Parse through the same capped path used by authorization reads,
            // then preserve the invariant that the owner can never be locked
            // out by an accepted raw ACL replacement.
            let Some(document) = acl::parse_acl_with_cap(&data) else {
                return json_error(
                    env,
                    "Invalid ACL document: must be valid JSON-LD with @graph",
                    422,
                );
            };
            let owner_did = did::NostrPubkey::from_hex(owner_pubkey)
                .map(|pk| nostr_bbs_core::did_nostr_uri(&pk))
                .unwrap_or_else(|_| format!("did:nostr:{owner_pubkey}"));
            if !acl::preserves_owner_control(&document, &owner_did, parent_path) {
                return json_error(env, "ACL must preserve owner acl:Control", 422);
            }

            bucket
                .put(&r2_key, data)
                .http_metadata(HttpMetadata {
                    content_type: Some("application/ld+json".into()),
                    ..Default::default()
                })
                .execute()
                .await?;

            let resp_body = serde_json::json!({ "status": "ok" });
            json_ok(env, &resp_body, 201)
        }

        Method::Delete => {
            // Deleting an ACL requires acl:Control on the parent resource
            let has_control = evaluate_access(
                parent_acl.as_ref(),
                agent_uri,
                parent_path,
                AccessMode::Control,
            );

            if !has_control {
                return if requester_pubkey.is_some() {
                    json_error(env, "acl:Control required to delete ACL", 403)
                } else {
                    json_error(env, "Authentication required", 401)
                };
            }

            // Check it exists
            if bucket.get(&r2_key).execute().await?.is_none() {
                return json_error(env, "ACL document not found", 404);
            }

            bucket.delete(&r2_key).await?;

            let resp_body = serde_json::json!({ "status": "deleted" });
            json_ok(env, &resp_body, 200)
        }

        _ => json_error(env, "Method not allowed on ACL resource", 405),
    }
}

// ---------------------------------------------------------------------------
// WebID validation
// ---------------------------------------------------------------------------

/// Validate that a byte slice is a valid WebID profile document.
///
/// Checks that the content is valid UTF-8 and contains embedded JSON-LD
/// (a `<script type="application/ld+json">` block).
fn validate_webid_html(data: &[u8]) -> Result<(), String> {
    let text =
        std::str::from_utf8(data).map_err(|_| "WebID profile must be valid UTF-8".to_string())?;

    if !text.contains("application/ld+json") {
        return Err(
            "WebID profile must contain a <script type=\"application/ld+json\"> block".to_string(),
        );
    }

    // Extract the JSON-LD content and verify it parses
    if let Some(start) = text.find("application/ld+json") {
        // Find the closing > of the script tag
        if let Some(tag_end) = text[start..].find('>') {
            let json_start = start + tag_end + 1;
            if let Some(script_end) = text[json_start..].find("</script>") {
                let json_str = text[json_start..json_start + script_end].trim();
                serde_json::from_str::<serde_json::Value>(json_str)
                    .map_err(|e| format!("Invalid JSON-LD in WebID profile: {e}"))?;
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// NIP-98 webid tag extractor
// ---------------------------------------------------------------------------

/// Extract the value of the `["webid", uri]` tag from a raw NIP-98
/// `Authorization: Nostr <base64>` header, if present.
///
/// The NIP-98 spec allows extension tags. When a client sends a `webid`
/// tag, we verify that the URI refers to the same identity as the signing
/// pubkey (via `did::verify_webid_tag`).
///
/// Returns `None` if the header is malformed, the event has no webid tag,
/// or base64 decoding fails — non-fatal; auth proceeds without webid check.
fn extract_webid_tag_from_header(auth_header: &str) -> Option<String> {
    let b64 = auth_header.strip_prefix("Nostr ")?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let event: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let tags = event.get("tags")?.as_array()?;
    for tag in tags {
        let arr = tag.as_array()?;
        if arr.first()?.as_str() == Some("webid") {
            if let Some(uri) = arr.get(1).and_then(|v| v.as_str()) {
                return Some(uri.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Payment config loader
// ---------------------------------------------------------------------------

fn load_pay_config(env: &Env) -> payments::PayConfig {
    let enabled = env
        .var("PAY_ENABLED")
        .map(|v| {
            let s = v.to_string();
            s == "true" || s == "1"
        })
        .unwrap_or(false);
    let cost_sats = env
        .var("PAY_COST_SATS")
        .ok()
        .and_then(|v| v.to_string().parse().ok())
        .unwrap_or(1);

    let token = env.var("PAY_TOKEN_TICKER").ok().map(|ticker_var| {
        let ticker = ticker_var.to_string();
        let rate = env
            .var("PAY_TOKEN_RATE")
            .ok()
            .and_then(|v| v.to_string().parse().ok())
            .unwrap_or(10);
        let supply = env
            .var("PAY_TOKEN_SUPPLY")
            .ok()
            .and_then(|v| v.to_string().parse().ok())
            .unwrap_or(1_000_000);
        let issuer = env
            .var("PAY_TOKEN_ISSUER")
            .ok()
            .map(|v| v.to_string())
            .unwrap_or_default();
        payments::TokenConfig {
            ticker,
            rate,
            supply,
            issuer,
            // Only the pod's own issuer: the pod-worker credits no MRC20
            // deposits (ADR-2012 D6), so no foreign trail is accepted.
            accepted_issuers: Vec::new(),
        }
    });

    payments::PayConfig {
        enabled,
        cost_sats,
        token,
        chains: vec![
            payments::ChainConfig::bitcoin_mainnet(),
            payments::ChainConfig::bitcoin_testnet4(),
            payments::ChainConfig::bitcoin_signet(),
        ],
    }
}

// ---------------------------------------------------------------------------
// Zone media gate
// ---------------------------------------------------------------------------

/// The request facts [`zone_media_gate`] needs.
struct ZoneGateInput<'a> {
    method: &'a Method,
    owner_pubkey: &'a str,
    requester: Option<&'a str>,
    nip98_reason: Option<&'a str>,
    content_type: &'a str,
    content_length: Option<u64>,
    body: Option<&'a [u8]>,
    arrival_secs: u64,
    /// A valid media ticket was presented ([`judge_ticket`]).
    ticketed: bool,
}

/// Decide a request on a zone media path. `Ok(Ok(upload))` lets the request
/// through to the ordinary resource handling (with the WAC walk skipped);
/// `upload` is the accepted class of a zone object PUT. `Ok(Err)` is the
/// refusal to return.
async fn zone_media_gate(
    env: &Env,
    path: &zone_media::ZoneMediaPath<'_>,
    input: &ZoneGateInput<'_>,
) -> Result<std::result::Result<Option<media_types::Upload>, Response>> {
    use zone_media::{Access, AccessRequest, Decision};

    // A valid ticket (GET/HEAD on a zone video object, checked in `fetch`)
    // stands in for NIP-98 and membership.
    if input.ticketed {
        return Ok(Ok(None));
    }
    let ZoneGateInput {
        method,
        owner_pubkey,
        requester,
        nip98_reason,
        content_type,
        content_length,
        body,
        arrival_secs,
        ticketed: _,
    } = *input;
    let method_name = method_str(method);
    let access = zone_media::access_for_method(method_name);
    let zones = zone_media::parse_zone_config(
        env.var("ZONE_CONFIG")
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
    );
    let static_admin = requester.is_some_and(|pk| {
        zone_media::is_static_admin(
            env.var("ADMIN_PUBKEYS")
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
            pk,
        )
    });
    let now = (js_sys::Date::now() / 1000.0) as i64;
    let archivist = requester.is_some_and(|pk| {
        zone_media::is_static_admin(
            env.var("SEARCH_ARCHIVISTS")
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
            pk,
        )
    });

    let mut req = AccessRequest {
        access,
        owner: owner_pubkey,
        requester,
        static_admin,
        archivist,
        requester_row: None,
        device_owner_row: None,
        zones: zones.as_deref(),
        now,
    };

    // Rows only when the decision can depend on them; a failed authority read
    // refuses (503) rather than guessing.
    let requester_row;
    let device_owner_row;
    if zone_media::needs_whitelist(path, &req) {
        let Ok(db) = env.d1("RELAY_DB") else {
            return json_error(env, "Membership authority unavailable", 503).map(Err);
        };
        let pk = requester.unwrap_or_default();
        requester_row = match load_whitelist_row(&db, pk).await {
            Ok(r) => r,
            Err(_) => return json_error(env, "Membership authority unavailable", 503).map(Err),
        };
        let device_keys_enabled = env
            .var("DEVICE_KEYS_ENABLED")
            .map(|v| v.to_string().trim() == "true")
            .unwrap_or(false);
        device_owner_row = if device_keys_enabled {
            match device_owner_of(&db, pk).await {
                Some(owner) => match load_whitelist_row(&db, &owner).await {
                    Ok(r) => Some(r),
                    Err(_) => {
                        return json_error(env, "Membership authority unavailable", 503).map(Err)
                    }
                },
                None => None,
            }
        } else {
            None
        };
        req.requester_row = requester_row.as_ref();
        req.device_owner_row = device_owner_row.as_ref().map(|r| r.as_ref());
    }

    match zone_media::decide(path, &req) {
        Decision::Allow => {}
        Decision::Unauthenticated => {
            return json_error_with_reason(env, "Authentication required", 401, nip98_reason)
                .map(Err)
        }
        Decision::Forbidden => return json_error(env, "Forbidden", 403).map(Err),
        Decision::NotFound => return json_error(env, "Not found", 404).map(Err),
    }

    if access == Access::Write {
        // Objects in a zone container are written whole (PUT) or removed
        // (DELETE, its own access class); POST/PATCH have no meaning here.
        if *method != Method::Put {
            return json_error(env, "Method not allowed; use PUT or DELETE", 405).map(Err);
        }
        if let zone_media::ZoneMediaPath::Search { zone, name } = path {
            if !zone_media::is_allowed_search_upload_type(content_type, name) {
                return json_error(
                    env,
                    "Search objects: application/octet-stream (.age) or application/json (m.json)",
                    415,
                )
                .map(Err);
            }
            if content_length.is_some_and(|n| n > zone_media::MAX_SEARCH_OBJECT_BYTES) {
                return json_error(env, "Search object exceeds 32 MB", 413).map(Err);
            }
            let known = zones
                .as_deref()
                .is_some_and(|zs| zs.iter().any(|z| z.id == *zone));
            if !known {
                return json_error(env, "Unknown zone", 400).map(Err);
            }
            return Ok(Ok(None));
        }
        let (zone, name) = match path {
            zone_media::ZoneMediaPath::Object { zone, name } => (*zone, *name),
            _ => ("", ""),
        };
        let gate = env.var("ENCRYPTION_ENABLED").ok().map(|v| v.to_string());
        let enabled = env
            .var("ZONE_MEDIA_VIDEO_EPUB")
            .map(|v| !v.to_string().trim().eq_ignore_ascii_case("off"))
            .unwrap_or(true);
        let upload = match media_types::check_zone_upload(&media_types::UploadCheck {
            name,
            content_type,
            declared_len: content_length,
            body: body.unwrap_or_default(),
            arrival_secs,
            enabled,
            encrypted_zone: zone_media::requires_encryption(
                zones.as_deref(),
                gate.as_deref(),
                zone,
            ),
        }) {
            Ok(upload) => upload,
            Err(refusal) => {
                return json_error_with_reason(
                    env,
                    refusal.message(),
                    refusal.status(),
                    Some(refusal.reason()),
                )
                .map(Err)
            }
        };
        if upload == media_types::Upload::Image && !zone_media::is_allowed_upload_type(content_type)
        {
            return json_error(
                env,
                "Zone media accepts image/jpeg, image/png, image/webp, image/gif or image/avif",
                415,
            )
            .map(Err);
        }
        let zone_known = match path {
            zone_media::ZoneMediaPath::Object { zone, .. } => zones
                .as_deref()
                .is_some_and(|zs| zs.iter().any(|z| z.id == *zone)),
            _ => false,
        };
        if !zone_known {
            return json_error(env, "Unknown zone", 400).map(Err);
        }
        return Ok(Ok(Some(upload)));
    }
    Ok(Ok(None))
}

/// The relay `whitelist` row for `pubkey` (via `RELAY_DB`), or `None` when
/// there is none. A D1 error is an `Err`, which the gate turns into a 503.
async fn load_whitelist_row(
    db: &D1Database,
    pubkey: &str,
) -> std::result::Result<Option<zone_media::WhitelistRow>, String> {
    #[derive(serde::Deserialize)]
    struct Row {
        cohorts: Option<String>,
        is_admin: Option<f64>,
        suspended_until: Option<f64>,
        expires_at: Option<f64>,
    }
    let stmt = db
        .prepare(
            "SELECT cohorts, is_admin, suspended_until, expires_at FROM whitelist WHERE pubkey = ?1",
        )
        .bind(&[wasm_bindgen::JsValue::from_str(pubkey)])
        .map_err(|e| e.to_string())?;
    let row = stmt.first::<Row>(None).await.map_err(|e| e.to_string())?;
    Ok(row.map(|r| zone_media::WhitelistRow {
        cohorts: r
            .cohorts
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default(),
        is_admin: r.is_admin.is_some_and(|v| v as i64 == 1),
        suspended_until: r.suspended_until.map(|v| v as i64),
        expires_at: r.expires_at.map(|v| v as i64),
    }))
}

/// The owner of a registered, unrevoked device key (relay `device_keys`), as
/// the relay's `device_owner`. A missing table or query error reads as "not a
/// device", which then needs the key's own whitelist row (fail-safe).
async fn device_owner_of(db: &D1Database, pubkey: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct OwnerRow {
        owner_pubkey: String,
    }
    let stmt = db
        .prepare(
            "SELECT owner_pubkey FROM device_keys WHERE device_pubkey = ?1 AND revoked = 0 LIMIT 1",
        )
        .bind(&[wasm_bindgen::JsValue::from_str(pubkey)])
        .ok()?;
    stmt.first::<OwnerRow>(None)
        .await
        .ok()
        .flatten()
        .map(|r| r.owner_pubkey)
        .filter(|o| o.len() == 64 && o.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ---------------------------------------------------------------------------
// Admin check helper
// ---------------------------------------------------------------------------

/// Check if a pubkey is an admin user via the shared D1 database.
///
/// Queries the relay's `whitelist.is_admin` authority through `RELAY_DB`.
/// Legacy auth-side member grants and replay state cannot authorise a pod op.
///
/// Uses shared SQL constants and row types from [`nostr_bbs_core::admin_shared`]
/// to prevent structural drift between workers (P2-01).
async fn is_admin_user(env: &Env, pubkey: &str) -> bool {
    use nostr_bbs_core::admin_shared::IsAdminRow;

    // Canonical source first: the relay's DB (dreamlab-relay, bound as RELAY_DB)
    // carries the whitelist `is_admin` bit set by the dynamic-admin / set-admin
    // flow. A missing binding or failed authority read denies the operation.
    if let Ok(relay_db) = env.d1("RELAY_DB") {
        if let Ok(stmt) = relay_db
            .prepare(nostr_bbs_core::WHITELIST_IS_ADMIN_SQL)
            .bind(&[wasm_bindgen::JsValue::from_str(pubkey)])
        {
            if let Ok(Some(row)) = stmt.first::<IsAdminRow>(None).await {
                if row.is_admin == 1 {
                    return true;
                }
            }
        }
    }

    false
}

// ---------------------------------------------------------------------------
// Unit tests (route parsing only -- full integration requires wasm-bindgen)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // ── Media tickets and the zone finaliser ────────────────────────────

    use super::{judge_ticket, zone_header_plan, HeaderOp, TicketJudgement};
    use crate::ticket::{self, TicketKey, TicketQuery};

    const TK_OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TK_NOW: u64 = 1_800_000_000;

    fn tk_key() -> TicketKey {
        TicketKey::from_hex(&"42".repeat(32)).unwrap()
    }

    fn video_path() -> String {
        format!("/pods/{TK_OWNER}/media/zones/zone2/1800000000000-0a1b-clip.mp4")
    }

    fn judge(path: &str, query: &str, method: &str, key: Option<&TicketKey>) -> TicketJudgement {
        judge_ticket(
            path,
            ticket::classify_query(Some(query)),
            method,
            key,
            TK_NOW,
        )
    }

    fn reason(j: TicketJudgement) -> (u16, &'static str) {
        match j {
            TicketJudgement::Refused { status, reason, .. } => (status, reason),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_minted_ticket_is_valid_for_get_and_head() {
        let exp = TK_NOW + 900;
        let sig = ticket::sign(&tk_key(), &video_path(), exp);
        let q = format!("exp={exp}&sig={sig}");
        assert_eq!(
            judge(&video_path(), &q, "GET", Some(&tk_key())),
            TicketJudgement::Valid
        );
        assert_eq!(
            judge(&video_path(), &q, "HEAD", Some(&tk_key())),
            TicketJudgement::Valid
        );
    }

    #[test]
    fn a_valid_ticket_on_another_method_is_405() {
        let exp = TK_NOW + 900;
        let sig = ticket::sign(&tk_key(), &video_path(), exp);
        let q = format!("exp={exp}&sig={sig}");
        for m in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            assert_eq!(
                reason(judge(&video_path(), &q, m, Some(&tk_key()))),
                (405, "method_not_allowed"),
                "{m}"
            );
        }
    }

    #[test]
    fn ticket_refusals() {
        let exp = TK_NOW + 900;
        let sig = ticket::sign(&tk_key(), &video_path(), exp);
        let good = format!("exp={exp}&sig={sig}");
        // Extra or reordered parameters.
        for q in [format!("{good}&x=1"), format!("sig={sig}&exp={exp}")] {
            assert_eq!(
                reason(judge(&video_path(), &q, "GET", Some(&tk_key()))),
                (403, "ticket_invalid"),
                "{q}"
            );
        }
        // The same ticket on another object, an image, or outside zones.
        let other = video_path().replace("clip", "clap");
        assert_eq!(
            reason(judge(&other, &good, "GET", Some(&tk_key()))),
            (403, "ticket_invalid")
        );
        let image = video_path().replace(".mp4", ".png");
        assert_eq!(
            reason(judge(&image, &good, "GET", Some(&tk_key()))),
            (403, "ticket_invalid")
        );
        let public = format!("/pods/{TK_OWNER}/media/public/1800000000000-0a1b-clip.mp4");
        assert_eq!(
            reason(judge(&public, &good, "GET", Some(&tk_key()))),
            (403, "ticket_invalid")
        );
        // Expired.
        let old = TK_NOW;
        let old_sig = ticket::sign(&tk_key(), &video_path(), old);
        assert_eq!(
            reason(judge(
                &video_path(),
                &format!("exp={old}&sig={old_sig}"),
                "GET",
                Some(&tk_key())
            )),
            (403, "ticket_expired")
        );
        // No key configured: fail closed.
        assert_eq!(
            reason(judge(&video_path(), &good, "GET", None)),
            (503, "ticket_key_missing")
        );
    }

    #[test]
    fn requests_without_ticket_parameters_are_not_judged() {
        for q in ["", "ticket", "format=ascii"] {
            assert_eq!(
                judge_ticket(
                    &video_path(),
                    ticket::classify_query(if q.is_empty() { None } else { Some(q) }),
                    "PUT",
                    None,
                    TK_NOW
                ),
                TicketJudgement::NotPresented
            );
        }
        assert_eq!(
            judge_ticket(&video_path(), TicketQuery::Absent, "GET", None, TK_NOW),
            TicketJudgement::NotPresented
        );
    }

    fn header<'a>(ops: &'a [HeaderOp], name: &str) -> Option<&'a str> {
        ops.iter().rev().find_map(|op| match op {
            HeaderOp::Set(n, v) if *n == name => Some(v.as_str()),
            _ => None,
        })
    }

    #[test]
    fn final_headers_of_a_ticketed_video_response() {
        let ops = zone_header_plan(
            Some("video/mp4"),
            None,
            true,
            Some("1800000000000-0a1b-clip.mp4"),
        );
        assert_eq!(
            header(&ops, "Cross-Origin-Resource-Policy"),
            Some("cross-origin")
        );
        assert_eq!(header(&ops, "Cache-Control"), Some("private, no-store"));
        assert_eq!(header(&ops, "X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(
            header(&ops, "Content-Security-Policy"),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(
            header(&ops, "Content-Disposition"),
            None,
            "video plays inline"
        );
        assert!(ops.contains(&HeaderOp::Delete("Access-Control-Allow-Origin")));
    }

    #[test]
    fn a_nip98_read_keeps_same_site() {
        let ops = zone_header_plan(
            Some("video/mp4"),
            Some("https://app.example"),
            false,
            Some("x.mp4"),
        );
        assert_eq!(
            header(&ops, "Cross-Origin-Resource-Policy"),
            Some("same-site")
        );
        assert_eq!(
            header(&ops, "Access-Control-Allow-Origin"),
            Some("https://app.example")
        );
        let ops = zone_header_plan(Some("image/png"), None, false, Some("x.png"));
        assert_eq!(
            header(&ops, "Cross-Origin-Resource-Policy"),
            Some("same-site")
        );
    }

    #[test]
    fn epub_headers_match_the_contract() {
        let name = "1700000000000-0a1b-book.epub";
        let ops = zone_header_plan(
            Some("application/epub+zip"),
            Some("https://app.example"),
            false,
            Some(name),
        );
        assert_eq!(
            header(&ops, "Content-Disposition"),
            Some("attachment; filename=\"1700000000000-0a1b-book.epub\"")
        );
        assert_eq!(header(&ops, "X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(
            header(&ops, "Content-Security-Policy"),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(
            header(&ops, "Cross-Origin-Resource-Policy"),
            Some("same-site")
        );
        assert_eq!(header(&ops, "Cache-Control"), Some("private, no-store"));
        assert_eq!(header(&ops, "Vary"), Some("Origin, Authorization, Accept"));
        assert_eq!(
            header(&ops, "Access-Control-Allow-Origin"),
            Some("https://app.example")
        );
    }

    #[test]
    fn finaliser_attachment_rule() {
        let attach = |ct: &str| {
            header(
                &zone_header_plan(Some(ct), None, false, None),
                "Content-Disposition",
            )
            .map(str::to_string)
        };
        assert_eq!(
            attach("application/octet-stream").as_deref(),
            Some("attachment")
        );
        assert_eq!(attach("text/html").as_deref(), Some("attachment"));
        assert_eq!(attach("image/svg+xml").as_deref(), Some("attachment"));
        for inline in [
            "image/png",
            "image/avif",
            "video/webm",
            "video/quicktime",
            "application/json; charset=utf-8",
            "application/ld+json",
        ] {
            assert_eq!(attach(inline), None, "{inline}");
        }
        // A bodiless response has no type and gets no disposition.
        assert_eq!(
            header(
                &zone_header_plan(None, None, false, None),
                "Content-Disposition"
            ),
            None
        );
    }

    #[test]
    fn active_document_types_are_sandboxed_whatever_their_spelling() {
        for t in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "TEXT/HTML",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/xml",
            "application/xml",
            "application/rss+xml",
        ] {
            assert!(super::is_active_document_type(t), "{t}");
        }
        for t in [
            "image/png",
            "image/jpeg",
            "text/plain",
            "application/ld+json",
            "application/octet-stream",
            "",
        ] {
            assert!(!super::is_active_document_type(t), "{t}");
        }
    }

    #[test]
    fn nip98_failure_class_keeps_the_summary_and_drops_the_urls() {
        assert_eq!(
            super::nip98_failure_class(
                &"URL mismatch: token=https://a/x y, expected=https://a/x%20y"
            ),
            "URL mismatch"
        );
        assert_eq!(
            super::nip98_failure_class(&"payload hash mismatch"),
            "payload hash mismatch"
        );
    }

    use super::*;

    #[test]
    fn schema_bootstrap_runs_once_per_window() {
        assert!(schema_check_due(f64::NEG_INFINITY, 1_000.0));
        assert!(!schema_check_due(1_000.0, 1_000.0));
        assert!(!schema_check_due(1_000.0, 60_999.0));
        assert!(schema_check_due(1_000.0, 61_000.0));
        // A clock that steps backwards re-arms the check.
        assert!(schema_check_due(61_000.0, 1_000.0));
    }

    #[test]
    fn refine_image_content_type_recovers_from_octet_stream() {
        // Legacy uploads stored as octet-stream recover their real image type
        // from the path extension so they render and reach the ASCII transform.
        for (path, want) in [
            ("/media/public/moomaa1.jpg", "image/jpeg"),
            ("/media/public/x.jpeg", "image/jpeg"),
            ("/media/public/x.PNG", "image/png"),
            ("/media/public/x.webp", "image/webp"),
            ("/media/public/x.gif", "image/gif"),
            ("/media/public/x.svg", "image/svg+xml"),
        ] {
            assert_eq!(
                refine_image_content_type(path, "application/octet-stream".to_string()),
                want,
                "path {path}"
            );
        }
    }

    #[test]
    fn refine_image_content_type_respects_real_stored_type() {
        // A real stored content-type is never overridden by the extension.
        assert_eq!(
            refine_image_content_type("/media/public/x.jpg", "image/png".to_string()),
            "image/png"
        );
        // Non-image extensions keep the generic type.
        assert_eq!(
            refine_image_content_type(
                "/media/public/notes.txt",
                "application/octet-stream".to_string()
            ),
            "application/octet-stream"
        );
    }

    #[test]
    fn an_upper_case_pod_route_names_the_lower_case_pod() {
        let typed = "ABCDEF0123456789".repeat(4);
        let path = format!("/pods/{typed}/profile/card.jsonld");
        let (pk, rp) = parse_pod_route(&path).unwrap();
        assert_eq!(canonical_pod_key(pk), "abcdef0123456789".repeat(4));
        assert_eq!(rp, "/profile/card.jsonld");
    }

    #[test]
    fn an_admin_typed_upper_case_key_is_provisioned_in_lower_case() {
        let typed = "ABCDEF0123456789".repeat(4);
        let canon = canonical_pod_key(&typed);
        assert_eq!(canon, "abcdef0123456789".repeat(4));
        assert_eq!(canonical_pod_key(&canon), canon);
        // Every derived name uses the one spelling.
        assert_eq!(
            provision::webid_of(
                "https://forum.example",
                &canon,
                solid_pod_rs::webid::Layout::JsonLd
            ),
            format!("https://forum.example/pods/{canon}/profile/card.jsonld#me")
        );
    }

    #[test]
    fn parse_pod_route_valid() {
        let pubkey = "a".repeat(64);
        let path = format!("/pods/{pubkey}/profile/card");
        let (pk, rp) = parse_pod_route(&path).unwrap();
        assert_eq!(pk, pubkey);
        assert_eq!(rp, "/profile/card");
    }

    #[test]
    fn parse_pod_route_root() {
        let pubkey = "b".repeat(64);
        let path = format!("/pods/{pubkey}");
        let (pk, rp) = parse_pod_route(&path).unwrap();
        assert_eq!(pk, pubkey);
        assert_eq!(rp, "/");
    }

    #[test]
    fn parse_pod_route_with_trailing_slash() {
        let pubkey = "c".repeat(64);
        let path = format!("/pods/{pubkey}/");
        let (pk, rp) = parse_pod_route(&path).unwrap();
        assert_eq!(pk, pubkey);
        assert_eq!(rp, "/");
    }

    #[test]
    fn parse_pod_route_invalid_hex() {
        let path = format!("/pods/{}/file", "x".repeat(64));
        assert!(parse_pod_route(&path).is_none());
    }

    #[test]
    fn parse_pod_route_short_pubkey() {
        assert!(parse_pod_route("/pods/abc/file").is_none());
    }

    #[test]
    fn parse_pod_route_wrong_prefix() {
        assert!(parse_pod_route("/api/something").is_none());
    }

    #[test]
    fn parse_pod_route_no_slash_after_pubkey() {
        let pubkey = "d".repeat(64);
        let path = format!("/pods/{pubkey}extra");
        assert!(parse_pod_route(&path).is_none());
    }

    #[test]
    fn parse_pod_route_container_path() {
        let pubkey = "e".repeat(64);
        let path = format!("/pods/{pubkey}/media/");
        let (pk, rp) = parse_pod_route(&path).unwrap();
        assert_eq!(pk, pubkey);
        assert_eq!(rp, "/media/");
    }

    // ── P2: resource-path traversal guard ──────────────────────────────

    #[test]
    fn is_safe_resource_path_allows_normal_nested() {
        assert!(is_safe_resource_path("/"));
        assert!(is_safe_resource_path("/media/"));
        assert!(is_safe_resource_path("/profile/card"));
        assert!(is_safe_resource_path("/public/sub/dir/file.json"));
        assert!(is_safe_resource_path("/notes/2026-06-07.md"));
    }

    #[test]
    fn is_safe_resource_path_rejects_dotdot() {
        assert!(!is_safe_resource_path("/../etc/passwd"));
        assert!(!is_safe_resource_path("/media/../../secret"));
        assert!(!is_safe_resource_path("/a/../b"));
    }

    #[test]
    fn is_safe_resource_path_rejects_encoded_dot() {
        // %2e / %2E decode to '.'  → re-encoded traversal.
        assert!(!is_safe_resource_path("/%2e%2e%2f"));
        assert!(!is_safe_resource_path("/media/%2E%2E/secret"));
        assert!(!is_safe_resource_path("/%2efoo"));
    }

    #[test]
    fn is_safe_resource_path_rejects_encoded_slash() {
        // %2f / %2F decode to '/'  → smuggled separator.
        assert!(!is_safe_resource_path("/media%2f..%2fsecret"));
        assert!(!is_safe_resource_path("/a%2Fb"));
    }

    #[test]
    fn is_safe_resource_path_rejects_backslash_and_nul() {
        assert!(!is_safe_resource_path("/media\\..\\secret"));
        assert!(!is_safe_resource_path("/a%5cb")); // encoded backslash
        assert!(!is_safe_resource_path("/a\0b")); // raw NUL
        assert!(!is_safe_resource_path("/a%00b")); // encoded NUL
    }

    #[test]
    fn parse_pod_route_rejects_traversal() {
        let pubkey = "f".repeat(64);
        // URL-path traversal and encoded forms are rejected at route parse.
        assert!(parse_pod_route(&format!("/pods/{pubkey}/../etc")).is_none());
        assert!(parse_pod_route(&format!("/pods/{pubkey}/%2e%2e%2fsecret")).is_none());
        assert!(parse_pod_route(&format!("/pods/{pubkey}/a%2fb")).is_none());
        assert!(parse_pod_route(&format!("/pods/{pubkey}/a\\b")).is_none());
        // A normal nested path still parses.
        let normal_path = format!("/pods/{pubkey}/public/file");
        let (pk, rp) = parse_pod_route(&normal_path).unwrap();
        assert_eq!(pk, pubkey);
        assert_eq!(rp, "/public/file");
    }

    #[test]
    fn container_post_never_replaces() {
        assert_eq!(post_write_policy(true, false), ExistingObject::Refuse);
        assert_eq!(post_write_policy(true, true), ExistingObject::Refuse);
    }

    #[test]
    fn non_container_post_replaces_only_with_write() {
        assert_eq!(post_write_policy(false, false), ExistingObject::Refuse);
        assert_eq!(post_write_policy(false, true), ExistingObject::Replace);
    }

    #[test]
    fn create_only_condition_is_wildcard_if_none_match() {
        let c = create_only_condition();
        assert_eq!(c.etag_does_not_match.as_deref(), Some("*"));
        assert!(c.etag_matches.is_none());
        assert!(c.uploaded_before.is_none() && c.uploaded_after.is_none());
    }

    #[test]
    fn append_only_post_names_follow_slug_rules() {
        for bad in [
            "/inbox/X.ACL",
            "/inbox/x.meta.json",
            "/inbox/.hidden",
            "/inbox/x.Meta",
            "/inbox/a b",
        ] {
            assert!(!append_only_name_allowed(bad), "{bad}");
        }
        assert!(append_only_name_allowed("/inbox/note.jsonld"));
        assert!(append_only_name_allowed("/inbox/sub/msg-1"));
    }

    /// Every refusal of a non-container POST is decided by this pure gate,
    /// which the handler runs BEFORE reserving quota, so no refusal can leave
    /// a reservation behind.
    #[test]
    fn non_container_post_gate_refuses_before_any_write() {
        // Append-only: dot-file / sidecar-named targets are refused (403).
        assert_eq!(
            non_container_post_gate(false, "/inbox/.x", false),
            Err(PostRefusal::ForbiddenName)
        );
        assert_eq!(
            non_container_post_gate(false, "/inbox/X.ACL", false),
            Err(PostRefusal::ForbiddenName)
        );
        // Append-only: an existing target is refused (409), never replaced.
        assert_eq!(
            non_container_post_gate(false, "/inbox/msg", true),
            Err(PostRefusal::Exists)
        );
        // Append-only creation of a fresh ordinary name is create-only.
        assert_eq!(
            non_container_post_gate(false, "/inbox/msg", false),
            Ok(ExistingObject::Refuse)
        );
        // Write holders keep replace semantics and the unrestricted names.
        assert_eq!(
            non_container_post_gate(true, "/inbox/msg", true),
            Ok(ExistingObject::Replace)
        );
        assert_eq!(
            non_container_post_gate(true, "/inbox/.x", false),
            Ok(ExistingObject::Replace)
        );
    }

    #[test]
    fn post_refusal_statuses() {
        assert_eq!(PostRefusal::ForbiddenName.status(), 403);
        assert_eq!(PostRefusal::Exists.status(), 409);
    }

    #[test]
    fn container_post_cannot_create_sidecars() {
        for child in [
            "/inbox/.acl",
            "/inbox/note.acl",
            "/inbox/.meta",
            "/inbox/note.meta",
            "/.acl",
        ] {
            assert_eq!(container_post_child_mode(child), None, "{child}");
        }
        assert_eq!(
            container_post_child_mode("/inbox/note.jsonld"),
            Some(AccessMode::Append)
        );
    }

    #[test]
    fn is_acl_path_detects_acl_suffix() {
        assert!(is_acl_path("/public/.acl"));
        assert!(is_acl_path("/.acl"));
        assert!(is_acl_path("/profile/card.acl"));
        assert!(!is_acl_path("/public/"));
        assert!(!is_acl_path("/profile/card"));
        assert!(!is_acl_path("/acl/resource"));
    }

    #[test]
    fn is_provision_path_detects_endpoint() {
        assert!(is_provision_path("/.provision"));
        assert!(!is_provision_path("/provision"));
        assert!(!is_provision_path("/.provision/extra"));
        assert!(!is_provision_path("/public/.provision"));
    }

    #[test]
    fn is_deprovision_path_detects_endpoint() {
        assert!(is_deprovision_path("/.deprovision"));
        assert!(!is_deprovision_path("/deprovision"));
        assert!(!is_deprovision_path("/.deprovision/extra"));
        assert!(!is_deprovision_path("/public/.deprovision"));
    }

    #[test]
    fn worker_pod_names_are_nostr_pubkeys() {
        assert!(is_valid_worker_pod_name(&"a".repeat(64)));
        assert!(is_valid_worker_pod_name(&"ABCDEF0123456789".repeat(4)));
        assert!(!is_valid_worker_pod_name("alice"));
        assert!(!is_valid_worker_pod_name(&"g".repeat(64)));
        assert!(!is_valid_worker_pod_name(&"a".repeat(63)));
    }

    #[test]
    fn pod_uri_uses_trimmed_public_base() {
        let base = "https://pods.example.com/".trim_end_matches('/');
        let pubkey = "a".repeat(64);
        let pod_uri = format!("{base}/pods/{pubkey}/");
        assert_eq!(pod_uri, format!("https://pods.example.com/pods/{pubkey}/"));
        assert_eq!(
            format!("{pod_uri}profile/card#me"),
            format!("https://pods.example.com/pods/{pubkey}/profile/card#me")
        );
    }

    #[test]
    fn validate_webid_html_accepts_valid() {
        let html = r##"<!DOCTYPE html>
<html>
<head>
  <script type="application/ld+json">
  {"@context": {"foaf": "http://xmlns.com/foaf/0.1/"}, "@id": "#me", "@type": "foaf:Person"}
  </script>
</head>
<body></body>
</html>"##;
        assert!(validate_webid_html(html.as_bytes()).is_ok());
    }

    #[test]
    fn validate_webid_html_rejects_no_jsonld() {
        let html = "<!DOCTYPE html><html><body>No JSON-LD here</body></html>";
        assert!(validate_webid_html(html.as_bytes()).is_err());
    }

    #[test]
    fn validate_webid_html_rejects_invalid_utf8() {
        let bad_bytes: &[u8] = &[0xff, 0xfe, 0xfd];
        assert!(validate_webid_html(bad_bytes).is_err());
    }

    #[test]
    fn validate_webid_html_rejects_invalid_jsonld() {
        let html = r##"<!DOCTYPE html>
<html>
<head>
  <script type="application/ld+json">
  {not valid json}
  </script>
</head>
<body></body>
</html>"##;
        assert!(validate_webid_html(html.as_bytes()).is_err());
    }

    // ── server-side image→ASCII opt-in detection ────────────────────────
    // The opt-in is a presentation directive only; the resource GET handler
    // still gates the actual transform on an `image/*` content type and on the
    // WAC/WebID access check having already passed.

    #[test]
    fn accept_wants_ascii_detects_media_type() {
        assert!(accept_wants_ascii(Some("text/x-ascii-art")));
        // Among a normal browser-style Accept list, with a quality value.
        assert!(accept_wants_ascii(Some(
            "text/html,application/xhtml+xml,text/x-ascii-art;q=0.9,*/*;q=0.1"
        )));
        // Case-insensitive.
        assert!(accept_wants_ascii(Some("TEXT/X-ASCII-ART")));
    }

    #[test]
    fn accept_wants_ascii_absent_or_unrelated() {
        assert!(!accept_wants_ascii(None));
        assert!(!accept_wants_ascii(Some("image/png")));
        assert!(!accept_wants_ascii(Some("text/html, */*")));
    }

    #[test]
    fn ascii_requested_via_query_format() {
        assert!(ascii_requested(Some("ascii"), None));
        assert!(ascii_requested(Some("ASCII"), None)); // case-insensitive
        assert!(!ascii_requested(Some("json"), None));
        assert!(!ascii_requested(None, None));
    }

    #[test]
    fn ascii_requested_via_accept_header() {
        assert!(ascii_requested(None, Some("text/x-ascii-art")));
        assert!(ascii_requested(
            None,
            Some("text/html, text/x-ascii-art;q=0.8")
        ));
        // Neither signal present → not requested; a raw image GET is unchanged.
        assert!(!ascii_requested(None, Some("image/png, */*")));
        assert!(!ascii_requested(Some("raw"), Some("*/*")));
    }
}
