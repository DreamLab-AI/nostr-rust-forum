//! Zone-restricted pod media: upload targets, detection, authenticated fetch
//! and a small in-memory blob cache.
//!
//! Images posted in a forum zone live at
//! `{pod}/pods/<owner>/media/zones/<zone-id>/<name>`. The pod worker serves them
//! only to a requester whose live relay membership can read that zone's
//! messages, so every read needs a NIP-98 `Authorization` header, which an
//! `<img src>` cannot send. [`fetch_restricted_blob`] makes the authenticated
//! request; the component renders the bytes through an object URL it creates
//! and revokes itself.
//!
//! Only URLs on this deployment's own pod origin are ever signed for
//! ([`is_restricted_media_url`]). A `/media/zones/` path on any other host is
//! treated as an ordinary image link, so a planted URL cannot turn every viewer
//! into a signer of requests to a third party.

use std::cell::RefCell;
use std::collections::VecDeque;

use crate::utils::pod_client::POD_API;

/// Where an upload from the composer goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaTarget {
    /// `media/public/`: deployments without zone config.
    Public,
    /// `media/public/` too: a direct message, which is in no zone. Told apart
    /// because the worker of a deployment with zones wants to know.
    DirectMessage,
    /// `media/zones/<zone-id>/`: a channel in a configured zone.
    Zone(String),
    /// Zones are configured but this channel's section names none: attaching an
    /// image is refused rather than silently made public.
    Unzoned,
}

impl MediaTarget {
    /// The container path inside the pod (no leading or trailing slash), or
    /// `None` when uploads must be refused.
    pub fn container_path(&self) -> Option<String> {
        match self {
            MediaTarget::Public | MediaTarget::DirectMessage => Some("media/public".to_string()),
            MediaTarget::Zone(z) if is_valid_zone_segment(z) => Some(format!("media/zones/{z}")),
            MediaTarget::Zone(_) | MediaTarget::Unzoned => None,
        }
    }
}

/// Zone ids as the pod worker accepts them in a path:
/// `[a-z0-9][a-z0-9_-]{0,63}`.
pub fn is_valid_zone_segment(zone: &str) -> bool {
    let b = zone.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Upload target for a channel `section` given the configured zone ids
/// (`None` = the deployment declares no zones).
pub fn media_target_for(section: Option<&str>, zone_ids: Option<&[String]>) -> MediaTarget {
    let Some(ids) = zone_ids else {
        return MediaTarget::Public;
    };
    let Some(section) = section.map(str::to_lowercase).filter(|s| !s.is_empty()) else {
        return MediaTarget::Unzoned;
    };
    crate::stores::zones::zone_id_naming(&section, ids.iter().map(String::as_str))
        .map(|id| MediaTarget::Zone(id.to_string()))
        .unwrap_or(MediaTarget::Unzoned)
}

/// Whether `url` is a zone-restricted object on THIS deployment's pod (origin
/// `pod_base`), so it must be fetched with NIP-98. Any other URL, including a
/// `/media/zones/` path on a foreign host, is not.
pub fn is_restricted_media_url_for(url: &str, pod_base: &str) -> bool {
    let base = pod_base.trim_end_matches('/');
    if base.is_empty() {
        return false;
    }
    let Some(rest) = url.strip_prefix(base) else {
        return false;
    };
    // The base must end exactly at a path boundary: `https://pod.x/pods/…`,
    // never `https://pod.x.evil/…` or `https://pod.x@evil/…`.
    let Some(path) = rest.strip_prefix("/pods/") else {
        return false;
    };
    // Exactly the URL that is signed is fetched: no query, fragment, userinfo,
    // escapes or backslashes that the browser might rewrite on the wire.
    if path.contains(['?', '#', '@', '%', '\\']) {
        return false;
    }
    // Dot segments are normalised away by the browser before sending, so the
    // signed `u` would never match what the pod receives.
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    let Some((owner, tail)) = path.split_once('/') else {
        return false;
    };
    owner.len() == 64
        && owner.bytes().all(|b| b.is_ascii_hexdigit())
        && tail.starts_with("media/zones/")
}

/// [`is_restricted_media_url_for`] against the build's pod API origin.
pub fn is_restricted_media_url(url: &str) -> bool {
    is_restricted_media_url_for(url, POD_API)
}

/// Most bytes a sealed search manifest (`m.json`) may hold.
pub const SEALED_MANIFEST_MAX_BYTES: u64 = 256 * 1024;

/// Most bytes one sealed search shard (`*.age`) may hold: the pod's own upload
/// limit (`nostr-bbs-pod-worker` `zone_media::MAX_SEARCH_OBJECT_BYTES`).
pub const SEALED_SHARD_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// If `url` is a sealed search object on THIS deployment's pod
/// (`{pod_base}/pods/<owner>/media/zones/<zone>/search/<name>`, `name` being
/// `m.json` or a `*.age` shard), the most bytes it may hold; otherwise `None`.
/// Applies every rule of [`is_restricted_media_url_for`] first.
pub fn sealed_search_object_cap(url: &str, pod_base: &str) -> Option<u64> {
    if !is_restricted_media_url_for(url, pod_base) {
        return None;
    }
    let path = url.strip_prefix(pod_base.trim_end_matches('/'))?;
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // ["pods", owner, "media", "zones", zone, "search", name]
    let [_, _, _, _, zone, "search", name] = segs.as_slice() else {
        return None;
    };
    if !is_valid_zone_segment(zone) {
        return None;
    }
    if *name == "m.json" {
        return Some(SEALED_MANIFEST_MAX_BYTES);
    }
    let stem = name.strip_suffix(".age")?;
    let stem_ok = !stem.is_empty()
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    stem_ok.then_some(SEALED_SHARD_MAX_BYTES)
}

/// A small LRU keyed by URL and scoped to one signed-in identity, bounded by
/// entry count and total weight (bytes). Generic so it is testable natively.
#[derive(Debug)]
pub struct WeightedLru<V> {
    owner: Option<String>,
    entries: VecDeque<(String, V, u64)>,
    total: u64,
    max_entries: usize,
    max_weight: u64,
}

impl<V: Clone> WeightedLru<V> {
    /// An empty cache with the given bounds.
    pub fn new(max_entries: usize, max_weight: u64) -> Self {
        Self {
            owner: None,
            entries: VecDeque::new(),
            total: 0,
            max_entries,
            max_weight,
        }
    }

    /// Drop everything when the identity changes, so one user's fetched bytes
    /// are never shown to the next.
    fn scope(&mut self, owner: &str) {
        if self.owner.as_deref() != Some(owner) {
            self.clear();
            self.owner = Some(owner.to_string());
        }
    }

    /// Look up `url` for `owner`, marking it most recently used.
    pub fn get(&mut self, owner: &str, url: &str) -> Option<V> {
        self.scope(owner);
        let pos = self.entries.iter().position(|(u, _, _)| u == url)?;
        let entry = self.entries.remove(pos)?;
        let value = entry.1.clone();
        self.entries.push_back(entry);
        Some(value)
    }

    /// Insert `url` for `owner`, evicting least recently used entries until the
    /// bounds hold. An entry heavier than the whole budget is not cached.
    pub fn put(&mut self, owner: &str, url: &str, value: V, weight: u64) {
        self.scope(owner);
        if let Some(pos) = self.entries.iter().position(|(u, _, _)| u == url) {
            if let Some((_, _, w)) = self.entries.remove(pos) {
                self.total -= w;
            }
        }
        if weight > self.max_weight || self.max_entries == 0 {
            return;
        }
        self.entries.push_back((url.to_string(), value, weight));
        self.total += weight;
        while self.entries.len() > self.max_entries || self.total > self.max_weight {
            match self.entries.pop_front() {
                Some((_, _, w)) => self.total -= w,
                None => break,
            }
        }
    }

    /// Empty the cache.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.total = 0;
    }

    /// Number of cached entries.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Cache bounds: 24 images or 24 MB, whichever comes first.
const CACHE_ENTRIES: usize = 24;
const CACHE_BYTES: u64 = 24 * 1024 * 1024;

thread_local! {
    /// Fetched zone images (Blobs, never object URLs: each mounted component
    /// makes and revokes its own object URL, so eviction can never invalidate
    /// an image on screen).
    static BLOBS: RefCell<WeightedLru<web_sys::Blob>> =
        RefCell::new(WeightedLru::new(CACHE_ENTRIES, CACHE_BYTES));
}

/// Drop every cached image (sign-out).
pub fn clear_media_cache() {
    BLOBS.with(|c| c.borrow_mut().clear());
}

/// Raster types a zone image may be rendered as. Anything else (SVG, HTML,
/// octet-stream) is refused: a `blob:` URL takes on the forum's origin and
/// does not carry the pod's sandbox headers.
pub const RENDERABLE_IMAGE_TYPES: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "image/avif",
];

/// The renderable raster media type of a `Content-Type` value, if it is one.
pub fn renderable_image_type(content_type: Option<&str>) -> Option<&'static str> {
    let media = content_type?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    RENDERABLE_IMAGE_TYPES.iter().copied().find(|t| *t == media)
}

/// Cached blob for `url` under the signed-in `owner`.
pub fn cached_blob(owner: &str, url: &str) -> Option<web_sys::Blob> {
    BLOBS.with(|c| c.borrow_mut().get(owner, url))
}

/// Remember a fetched blob.
pub fn cache_blob(owner: &str, url: &str, blob: &web_sys::Blob) {
    let weight = blob.size() as u64;
    BLOBS.with(|c| c.borrow_mut().put(owner, url, blob.clone(), weight));
}

/// Why a restricted fetch produced no image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestrictedFetchError {
    /// 401/403: the viewer may not read this zone (or is signed out).
    Locked,
    /// Anything else (network, CORS, 404, 5xx, signer refusal).
    Failed(String),
}

/// Map an HTTP status to the fetch outcome class.
pub fn classify_status(status: u16) -> Result<(), RestrictedFetchError> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(RestrictedFetchError::Locked),
        s => Err(RestrictedFetchError::Failed(format!("HTTP {s}"))),
    }
}

/// The served media type sealed search objects (`m.json`, `*.age`) carry: the
/// pod always serves them as opaque bytes and as an attachment
/// (`nostr-bbs-pod-worker` `zone_media::served_content_type`).
pub const SEALED_OBJECT_TYPE: &str = "application/octet-stream";

/// Whether a served `Content-Type` is the sealed-object type (parameters and
/// case ignored). Anything else, images included, is refused.
pub fn is_sealed_object_type(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|c| c.split(';').next())
        .map(|m| m.trim().eq_ignore_ascii_case(SEALED_OBJECT_TYPE))
        .unwrap_or(false)
}

/// Why a sealed search object could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedFetchError {
    /// The signer did not answer within [`SIGN_LIMIT_MS`].
    SignerSilent,
    /// The signer refused or failed; why.
    Unsigned(String),
    /// 401: the signed request was not accepted. One is valid for a minute
    /// from when it was made, so one approved later than that lands here.
    Expired,
    /// 403: this account may not read the zone.
    Refused,
    /// 404: there is no such object.
    Missing,
    /// Anything else (network, CORS, 5xx, not a sealed object).
    Failed(String),
}

/// Map an HTTP status to the outcome of reading a sealed search object.
pub fn classify_sealed_status(status: u16) -> Result<(), SealedFetchError> {
    match status {
        200..=299 => Ok(()),
        401 => Err(SealedFetchError::Expired),
        403 => Err(SealedFetchError::Refused),
        404 => Err(SealedFetchError::Missing),
        s => Err(SealedFetchError::Failed(format!("HTTP {s}"))),
    }
}

/// How long a signature for a sealed object is waited for: the pod accepts a
/// signed request for this long after it was made, so a later one is no use.
pub const SIGN_LIMIT_MS: i32 = nostr_bbs_core::NIP98_TIMESTAMP_TOLERANCE as i32 * 1_000;

/// How long the pod may take to start answering for a sealed object.
const ANSWER_LIMIT_MS: i32 = 30_000;

/// The signature for reading a sealed object, if it comes in time.
async fn signed_in_time<E: std::fmt::Display>(
    token: impl std::future::Future<Output = Result<String, E>>,
) -> Result<String, SealedFetchError> {
    match crate::utils::host::within(SIGN_LIMIT_MS, token).await {
        Some(token) => token.map_err(|e| SealedFetchError::Unsigned(e.to_string())),
        None => Err(SealedFetchError::SignerSilent),
    }
}

/// A request to a zone-restricted pod URL with a fresh NIP-98 token bound to
/// this exact URL and `method`. CORS mode, no credentials (the token is the
/// only credential), no HTTP cache (the pod answers `no-store` anyway),
/// redirects refused. The status is NOT classified: the caller decides.
async fn signed_request(
    method: &str,
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Response, RestrictedFetchError> {
    let token = crate::auth::nip98::create_nip98_token_with_signer(signer, url, method, None)
        .await
        .map_err(|e| RestrictedFetchError::Failed(format!("NIP-98: {e}")))?;
    send_with_token(method, url, &token)
        .await
        .map_err(RestrictedFetchError::Failed)
}

/// Send `method` to `url` with a NIP-98 `token` for it, whatever the status. CORS mode, no
/// credentials (the token is the only credential), no HTTP cache (the pod
/// answers `no-store` anyway), redirects refused.
async fn send_with_token(
    method: &str,
    url: &str,
    token: &str,
) -> Result<web_sys::Response, String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let fail = |e: wasm_bindgen::JsValue| format!("{e:?}");

    let window = web_sys::window().ok_or("no window")?;
    let init = web_sys::RequestInit::new();
    init.set_method(method);
    init.set_mode(web_sys::RequestMode::Cors);
    init.set_credentials(web_sys::RequestCredentials::Omit);
    init.set_cache(web_sys::RequestCache::NoStore);
    init.set_redirect(web_sys::RequestRedirect::Error);
    let headers = web_sys::Headers::new().map_err(fail)?;
    headers
        .set("Authorization", &format!("Nostr {token}"))
        .map_err(fail)?;
    init.set_headers(&headers);
    let req = web_sys::Request::new_with_str_and_init(url, &init).map_err(fail)?;

    JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(fail)?
        .dyn_into()
        .map_err(fail)
}

/// GET a zone-restricted pod URL (see [`signed_request`]); 2xx only.
async fn fetch_restricted_response(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Response, RestrictedFetchError> {
    let resp = signed_request("GET", url, signer).await?;
    classify_status(resp.status())?;
    Ok(resp)
}

async fn response_blob(resp: &web_sys::Response) -> Result<web_sys::Blob, String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;
    let fail = |e: wasm_bindgen::JsValue| format!("{e:?}");
    JsFuture::from(resp.blob().map_err(fail)?)
        .await
        .map_err(fail)?
        .dyn_into()
        .map_err(fail)
}

/// GET a zone-restricted image (see `fetch_restricted_response`). Only an
/// allow-listed raster type is accepted; the blob is re-typed to exactly it.
pub async fn fetch_restricted_blob(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Blob, RestrictedFetchError> {
    let resp = fetch_restricted_response(url, signer).await?;
    let served = resp.headers().get("content-type").ok().flatten();
    let Some(mime) = renderable_image_type(served.as_deref()) else {
        return Err(RestrictedFetchError::Failed(
            "not a renderable image".into(),
        ));
    };
    let blob = response_blob(&resp)
        .await
        .map_err(RestrictedFetchError::Failed)?;
    // Re-type the bytes as exactly the allow-listed raster type (no copy).
    blob.slice_with_f64_and_f64_and_content_type(0.0, blob.size(), mime)
        .map_err(|e| RestrictedFetchError::Failed(format!("{e:?}")))
}

/// GET a zone-restricted sealed search object (`m.json` or a `*.age` shard; see
/// `send_with_token`). Only [`SEALED_OBJECT_TYPE`] is accepted; the caller
/// verifies the bytes against the signed manifest. Neither the signer nor the
/// pod is waited for without limit.
pub async fn fetch_restricted_object(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Blob, SealedFetchError> {
    let pod = crate::utils::relay_url::pod_api_base();
    let Some(cap) = sealed_search_object_cap(url, &pod) else {
        return Err(SealedFetchError::Failed(
            "not a sealed search object URL".into(),
        ));
    };
    let token = signed_in_time(crate::auth::nip98::create_nip98_token_with_signer(
        signer, url, "GET", None,
    ))
    .await?;
    let resp = crate::utils::host::within(ANSWER_LIMIT_MS, send_with_token("GET", url, &token))
        .await
        .unwrap_or_else(|| Err("the pod did not answer in time".into()))
        .map_err(SealedFetchError::Failed)?;
    classify_sealed_status(resp.status())?;
    let served = resp.headers().get("content-type").ok().flatten();
    if !is_sealed_object_type(served.as_deref()) {
        return Err(SealedFetchError::Failed(format!(
            "not a sealed search object ({})",
            served.as_deref().unwrap_or("no content-type")
        )));
    }
    // Refuse an oversize object before reading it when the length is declared,
    // and in any case once read.
    let declared = resp
        .headers()
        .get("content-length")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > cap) {
        return Err(SealedFetchError::Failed(format!(
            "sealed search object over {cap} bytes"
        )));
    }
    let blob = response_blob(&resp)
        .await
        .map_err(SealedFetchError::Failed)?;
    if blob.size() as u64 > cap {
        return Err(SealedFetchError::Failed(format!(
            "sealed search object over {cap} bytes"
        )));
    }
    Ok(blob)
}

// ---------------------------------------------------------------------------
// Zone video and EPUB attachments
// ---------------------------------------------------------------------------

/// How long before its `exp` a ticket counts as spent, so a request that
/// starts just inside the window is not refused mid-flight.
const TICKET_SAFETY_MS: u64 = 5_000;

/// A minted playback link for a zone video (`GET …?ticket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoTicket {
    /// The link to put in `<video src>`: the object URL plus `?exp=&sig=`.
    pub url: String,
    /// When it stops working, milliseconds since the epoch (`exp` seconds,
    /// clamped by the worker to the video's own expiry).
    pub expires_at_ms: u64,
}

impl VideoTicket {
    /// Whether the link has (nearly) run out at `now_ms`.
    pub fn is_spent(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(TICKET_SAFETY_MS) >= self.expires_at_ms
    }
}

/// Why a ticket was not minted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TicketError {
    /// 401/403: the viewer may not read this zone.
    Locked,
    /// 410 `expired`: the video's 14 days are up.
    Expired,
    /// 404: the object is gone (removed by a moderator or the sweep).
    Gone,
    /// 503 `ticket_key_missing`: the pod has no ticket key configured.
    Unavailable,
    /// Anything else, with a short detail for the console.
    Failed(String),
}

/// The ticket mint URL for an object URL: the object URL plus exactly
/// `?ticket`. `None` unless `url` is a restricted URL on `pod_base` (which
/// has no query of its own).
pub fn ticket_mint_url(url: &str, pod_base: &str) -> Option<String> {
    is_restricted_media_url_for(url, pod_base).then(|| format!("{url}?ticket"))
}

/// Read a mint response. `status` and `body` are what the worker sent for
/// `ticket_mint_url(object_url)`.
///
/// The returned link must be the same object with `?exp=<digits>&sig=…`: a
/// response that points anywhere else is refused, so a hostile or confused
/// server cannot redirect playback to a third party.
pub fn parse_ticket_response(
    object_url: &str,
    status: u16,
    body: &str,
) -> Result<VideoTicket, TicketError> {
    let json: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    let reason = json.get("reason").and_then(|r| r.as_str());
    match status {
        200 => {}
        401 | 403 => return Err(TicketError::Locked),
        404 => return Err(TicketError::Gone),
        410 => return Err(TicketError::Expired),
        503 if reason == Some("ticket_key_missing") => return Err(TicketError::Unavailable),
        s => return Err(TicketError::Failed(format!("HTTP {s}"))),
    }
    let bad = || TicketError::Failed("unexpected ticket response".into());
    let link = json.get("url").and_then(|u| u.as_str()).ok_or_else(bad)?;
    let exp = json.get("exp").and_then(|e| e.as_u64()).ok_or_else(bad)?;
    let tail = link
        .strip_prefix(&format!("{object_url}?exp="))
        .ok_or_else(bad)?;
    let (exp_text, sig) = tail.split_once("&sig=").ok_or_else(bad)?;
    let sig_ok = !sig.is_empty()
        && sig
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if exp_text != exp.to_string() || !sig_ok {
        return Err(bad());
    }
    Ok(VideoTicket {
        url: link.to_string(),
        expires_at_ms: exp.saturating_mul(1000),
    })
}

/// Ask the pod for a playback link to a zone video: a NIP-98 signed
/// `GET <object>?ticket`. Membership is checked by the pod at this moment.
pub async fn mint_video_ticket(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<VideoTicket, TicketError> {
    use wasm_bindgen_futures::JsFuture;
    let pod = POD_API;
    let mint = ticket_mint_url(url, pod)
        .ok_or_else(|| TicketError::Failed("not a zone object URL".into()))?;
    let resp = signed_request("GET", &mint, signer)
        .await
        .map_err(|e| match e {
            RestrictedFetchError::Locked => TicketError::Locked,
            RestrictedFetchError::Failed(m) => TicketError::Failed(m),
        })?;
    let status = resp.status();
    let body = match resp.text() {
        Ok(p) => JsFuture::from(p)
            .await
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    parse_ticket_response(url, status, &body)
}

/// Whether a served `Content-Type` is exactly the canonical type of the
/// attachment `kind` (parameters and case ignored).
pub fn is_canonical_attachment_type(
    content_type: Option<&str>,
    kind: crate::utils::attachment::AttachmentKind,
) -> bool {
    content_type
        .and_then(|c| c.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case(kind.canonical_type()))
}

/// The attachment kind of a zone object URL on `pod_base`, from its name.
fn zone_attachment_kind(
    url: &str,
    pod_base: &str,
) -> Option<crate::utils::attachment::AttachmentKind> {
    crate::utils::attachment::kind_for_filename(crate::utils::attachment::zone_object_name(
        url, pod_base,
    )?)
}

/// Download a zone video or EPUB through the signed fetch (the pod URL itself
/// is never navigated to). Only the canonical type for the object's extension
/// is accepted, and the bytes are re-typed as exactly that; the declared and
/// actual size are held to the kind's cap.
///
/// Kept out of the image cache: a 40 MiB video must not evict pictures.
pub async fn fetch_restricted_attachment(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Blob, RestrictedFetchError> {
    let pod = POD_API;
    let Some(kind) = zone_attachment_kind(url, pod) else {
        return Err(RestrictedFetchError::Failed(
            "not a video or EPUB URL".into(),
        ));
    };
    let resp = fetch_restricted_response(url, signer).await?;
    let served = resp.headers().get("content-type").ok().flatten();
    if !is_canonical_attachment_type(served.as_deref(), kind) {
        return Err(RestrictedFetchError::Failed(format!(
            "unexpected type ({})",
            served.as_deref().unwrap_or("none")
        )));
    }
    let cap = kind.max_bytes();
    let declared = resp
        .headers()
        .get("content-length")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > cap) {
        return Err(RestrictedFetchError::Failed(
            "attachment over its cap".into(),
        ));
    }
    let blob = response_blob(&resp)
        .await
        .map_err(RestrictedFetchError::Failed)?;
    if blob.size() as u64 > cap {
        return Err(RestrictedFetchError::Failed(
            "attachment over its cap".into(),
        ));
    }
    blob.slice_with_f64_and_f64_and_content_type(0.0, blob.size(), kind.canonical_type())
        .map_err(|e| RestrictedFetchError::Failed(format!("{e:?}")))
}

/// Download and open an encrypted attachment (ADR-2052). The stored object is
/// fetched like any other zone object; what comes back is the decrypted file,
/// typed by what it is. Nothing of it is returned unless all of it is right.
pub async fn fetch_sealed_attachment(
    link: &crate::utils::sealed_attachment::SealedLink,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<web_sys::Blob, RestrictedFetchError> {
    let resp = fetch_restricted_response(&link.object_url, signer).await?;
    let header = |name: &str| resp.headers().get(name).ok().flatten();
    let over = || RestrictedFetchError::Failed("attachment over its cap".into());
    let cap = sealed_answer_cap(
        link,
        header("content-type").as_deref(),
        size_from_header(header("content-length").as_deref()),
    )
    .map_err(|e| RestrictedFetchError::Failed(e.into()))?;
    let stored = response_blob(&resp)
        .await
        .map_err(RestrictedFetchError::Failed)?;
    if stored.size() as u64 > cap {
        return Err(over());
    }
    crate::utils::sealed_attachment::open_blob(stored, link)
        .await
        .map_err(RestrictedFetchError::Failed)
}

/// The most the stored object of `link` may weigh, once the pod's answer has
/// the type and size of one (`declared`: its `Content-Length`, if known).
fn sealed_answer_cap(
    link: &crate::utils::sealed_attachment::SealedLink,
    served: Option<&str>,
    declared: Option<u64>,
) -> Result<u64, &'static str> {
    if !is_sealed_object_type(served) {
        return Err("not an encrypted attachment");
    }
    let cap = link.max_stored_bytes();
    if declared.is_some_and(|n| n > cap) {
        return Err("attachment over its cap");
    }
    Ok(cap)
}

/// The size in bytes of a zone object, from a NIP-98 signed `HEAD`
/// (`Content-Length`, a CORS-safelisted header).
pub async fn head_restricted_size(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<u64, RestrictedFetchError> {
    let resp = signed_request("HEAD", url, signer).await?;
    classify_status(resp.status())?;
    size_from_header(
        resp.headers()
            .get("content-length")
            .ok()
            .flatten()
            .as_deref(),
    )
    .ok_or_else(|| RestrictedFetchError::Failed("no content-length".into()))
}

/// A stored object's size from a `HEAD` answer's `Content-Length`. No stored
/// attachment is empty, so `0` means an intermediary rewrote the header for
/// the empty `HEAD` body and the size is unknown.
fn size_from_header(value: Option<&str>) -> Option<u64> {
    value?.trim().parse::<u64>().ok().filter(|n| *n > 0)
}

/// What a `DELETE` that was not refused found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deleted {
    /// The object was there and is gone.
    Removed,
    /// There was no such object.
    Absent,
}

/// Delete a zone object with a NIP-98 signed `DELETE` (owner or admin; the pod
/// decides), telling an object removed from one that was not there.
async fn delete_object(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<Deleted, RestrictedFetchError> {
    let pod = POD_API;
    if !is_restricted_media_url_for(url, pod) {
        return Err(RestrictedFetchError::Failed("not a zone object URL".into()));
    }
    let resp = signed_request("DELETE", url, signer).await?;
    match resp.status() {
        404 => Ok(Deleted::Absent),
        s => classify_status(s).map(|()| Deleted::Removed),
    }
}

/// Delete a zone object with a NIP-98 signed `DELETE` (owner or admin; the pod
/// decides). A 404 counts as done: the object is already gone.
pub async fn delete_restricted_object(
    url: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
) -> Result<(), RestrictedFetchError> {
    delete_object(url, signer).await.map(|_| ())
}

/// Waits before each try at removing an upload nobody will link, in
/// milliseconds.
const DISCARD_WAITS_MS: [i32; 4] = [0, 3_000, 12_000, 45_000];

/// Remove an upload that was cut off or whose message will not be sent.
///
/// "Not there" is not the end of it: the file may still be on its way into
/// storage. Each such answer, and each failure, is tried again after a longer
/// wait, until the object was removed or the tries are used up. The worker
/// cleans up what it never finished storing; this covers the upload it
/// finishes after the page stopped listening.
pub async fn discard_upload(url: &str, signer: &dyn nostr_bbs_core::signer::Signer) {
    until_removed(
        || delete_object(url, signer),
        crate::utils::pod_client::sleep_ms,
    )
    .await;
}

/// The tries of [`discard_upload`]; whether one of them removed the object.
async fn until_removed<D, S>(delete: impl Fn() -> D, sleep: impl Fn(i32) -> S) -> bool
where
    D: std::future::Future<Output = Result<Deleted, RestrictedFetchError>>,
    S: std::future::Future<Output = ()>,
{
    for wait in DISCARD_WAITS_MS {
        if wait > 0 {
            sleep(wait).await;
        }
        if matches!(delete().await, Ok(Deleted::Removed)) {
            return true;
        }
    }
    false
}

/// Save `blob` to disk as `file_name` through a temporary object URL and a
/// hidden `<a download>`. The URL is revoked a minute later: Safari on iPhone
/// asks before it downloads, and reads the bytes only once the user agrees.
pub fn save_blob_as(blob: &web_sys::Blob, file_name: &str) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let url = web_sys::Url::create_object_url_with_blob(blob).map_err(|e| format!("{e:?}"))?;
    let document = web_sys::window()
        .and_then(|w| w.document())
        .ok_or("no document")?;
    let anchor: web_sys::HtmlAnchorElement = document
        .create_element("a")
        .map_err(|e| format!("{e:?}"))?
        .dyn_into()
        .map_err(|_| "not an anchor".to_string())?;
    anchor.set_href(&url);
    anchor.set_download(file_name);
    anchor.set_rel("noopener");
    let el: &web_sys::HtmlElement = anchor.as_ref();
    let _ = el.style().set_property("display", "none");
    if let Some(body) = document.body() {
        let _ = body.append_child(&anchor);
        el.click();
        let _ = body.remove_child(&anchor);
    } else {
        el.click();
    }
    let revoke = url.clone();
    let cb = wasm_bindgen::closure::Closure::once_into_js(move || {
        let _ = web_sys::Url::revoke_object_url(&revoke);
    });
    if let Some(w) = web_sys::window() {
        let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref(), 60_000);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POD: &str = "https://pods.example.com";
    const PK: &str = "75876d9075c15bda6d724511ab9edcaabd53ebfa69ace15f918527e89e077968";

    #[test]
    fn an_answer_that_cannot_be_the_sealed_object_is_refused_unread() {
        use crate::utils::sealed_attachment::{test_link, SealedLink};
        use nostr_bbs_core::attachment::{sealed_size_limit, PICTURE_MAX_BYTES};
        let link = |name: &str| SealedLink::parse(&test_link(name), "https://pods.example.com");
        let picture = link("a.jpg").unwrap();
        let cap = sealed_size_limit(PICTURE_MAX_BYTES);
        let answer = |served, size| sealed_answer_cap(&picture, served, size);
        assert_eq!(answer(Some(SEALED_OBJECT_TYPE), Some(cap)), Ok(cap));
        assert_eq!(answer(Some(SEALED_OBJECT_TYPE), None), Ok(cap));
        assert!(answer(Some(SEALED_OBJECT_TYPE), Some(cap + 1)).is_err());
        for served in [None, Some("text/html"), Some("image/jpeg")] {
            assert!(answer(served, Some(9)).is_err(), "{served:?}");
        }
        assert!(link("a.epub").unwrap().max_stored_bytes() > cap);
    }

    #[test]
    fn a_discarded_upload_is_looked_for_again_until_it_is_removed() {
        use std::cell::{Cell, RefCell};
        let run = |answers: Vec<Result<Deleted, RestrictedFetchError>>| {
            let left = RefCell::new(answers.into_iter());
            let tries = Cell::new(0);
            let waited = Cell::new(0);
            let removed = futures::executor::block_on(until_removed(
                || {
                    tries.set(tries.get() + 1);
                    let answer = left.borrow_mut().next().unwrap_or(Ok(Deleted::Absent));
                    async move { answer }
                },
                |ms| {
                    waited.set(waited.get() + ms);
                    async {}
                },
            ));
            (removed, tries.get(), waited.get())
        };
        // There at once: one request.
        assert_eq!(run(vec![Ok(Deleted::Removed)]), (true, 1, 0));
        // Still landing when first asked for, then a failure, then there.
        let down = || Err(RestrictedFetchError::Failed("offline".into()));
        assert_eq!(
            run(vec![Ok(Deleted::Absent), down(), Ok(Deleted::Removed)]),
            (true, 3, 15_000)
        );
        // Never stored: it stops.
        assert_eq!(run(vec![]), (false, 4, 60_000));
    }

    #[test]
    fn sealed_search_object_paths_and_caps() {
        let base = format!("{POD}/pods/{PK}/media/zones/zone2/search");
        assert_eq!(
            sealed_search_object_cap(&format!("{base}/m.json"), POD),
            Some(SEALED_MANIFEST_MAX_BYTES)
        );
        assert_eq!(
            sealed_search_object_cap(&format!("{base}/b-5-0-v2.age"), POD),
            Some(SEALED_SHARD_MAX_BYTES)
        );
        assert_eq!(
            sealed_search_object_cap(&format!("{base}/q-5-4-v2.age"), "https://pods.example.com/"),
            Some(SEALED_SHARD_MAX_BYTES)
        );
        // Not a search object: zone images, other names, other depths.
        for bad in [
            format!("{POD}/pods/{PK}/media/zones/zone2/1-a.webp"),
            format!("{base}/x.webp"),
            format!("{base}/m.json.age.webp"),
            format!("{base}/.age"),
            format!("{base}/"),
            format!("{base}/sub/b-1-0-v1.age"),
            format!("{POD}/pods/{PK}/media/zones/zone2/search"),
            format!("{POD}/pods/{PK}/media/public/search/m.json"),
            format!("{POD}/pods/{PK}/media/zones//search/m.json"),
            format!("{POD}/pods/{PK}/media/zones/zo%2Fne/search/m.json"),
            format!("{base}/m.json?x=1"),
            format!("{base}/../search/m.json"),
            format!("https://evil.example.com/pods/{PK}/media/zones/zone2/search/m.json"),
            format!("{POD}.evil/pods/{PK}/media/zones/zone2/search/m.json"),
            format!("{POD}/pods/nothex/media/zones/zone2/search/m.json"),
            format!("{POD}/pods/{PK}/media/zones/Zone2/search/m.json"),
        ] {
            assert_eq!(sealed_search_object_cap(&bad, POD), None, "{bad}");
        }
        assert_eq!(
            sealed_search_object_cap(&format!("{base}/m.json"), ""),
            None
        );
        const { assert!(SEALED_SHARD_MAX_BYTES >= 13 * 1024 * 1024) };
    }

    #[test]
    fn sealed_objects_accept_only_octet_stream() {
        assert!(is_sealed_object_type(Some("application/octet-stream")));
        assert!(is_sealed_object_type(Some(
            "Application/Octet-Stream; charset=binary"
        )));
        assert!(!is_sealed_object_type(Some("application/json")));
        assert!(!is_sealed_object_type(Some("image/webp")));
        assert!(!is_sealed_object_type(Some("")));
        assert!(!is_sealed_object_type(None));
    }

    #[test]
    fn restricted_only_on_our_pod_origin_and_zone_prefix() {
        let ok = format!("{POD}/pods/{PK}/media/zones/zone2/1-a.webp");
        assert!(is_restricted_media_url_for(&ok, POD));
        assert!(is_restricted_media_url_for(
            &ok,
            "https://pods.example.com/"
        ));
        for no in [
            format!("{POD}/pods/{PK}/media/public/a.webp"),
            format!("https://evil.example/pods/{PK}/media/zones/zone2/a.webp"),
            format!("https://pods.example.com.evil.example/pods/{PK}/media/zones/z/a.webp"),
            format!("https://pods.example.com@evil.example/pods/{PK}/media/zones/z/a.webp"),
            format!("{POD}/pods/short/media/zones/zone2/a.webp"),
            format!("{POD}/x/pods/{PK}/media/zones/zone2/a.webp"),
            format!("{POD}/pods/{PK}/media/public/x?media/zones/"),
            format!("{POD}/pods/{PK}/media/zones/zone2/a.webp?x=1"),
            format!("{POD}/pods/{PK}/media/zones/zone2/a.webp#f"),
            format!("{POD}/pods/{PK}/media/zones/zone2/a%2Fb.webp"),
            format!("{POD}/pods/{PK}/media/zones/../../x.webp"),
            format!("{POD}/pods/{PK}/media/zones/zone2/./a.webp"),
        ] {
            assert!(!is_restricted_media_url_for(&no, POD), "{no}");
        }
        assert!(!is_restricted_media_url_for(&ok, ""));
    }

    #[test]
    fn upload_target_follows_the_strict_section_zone() {
        let ids = vec!["zone1".to_string(), "zone2".to_string()];
        assert_eq!(
            media_target_for(Some("zone2-rants"), None),
            MediaTarget::Public
        );
        assert_eq!(
            media_target_for(Some("zone2-rants"), Some(&ids)),
            MediaTarget::Zone("zone2".into())
        );
        assert_eq!(
            media_target_for(Some("ZONE1"), Some(&ids)),
            MediaTarget::Zone("zone1".into())
        );
        assert_eq!(
            media_target_for(Some("minimoonoir-x"), Some(&ids)),
            MediaTarget::Unzoned
        );
        assert_eq!(
            media_target_for(Some("zone22"), Some(&ids)),
            MediaTarget::Unzoned
        );
        assert_eq!(media_target_for(None, Some(&ids)), MediaTarget::Unzoned);
        assert_eq!(media_target_for(Some(""), Some(&ids)), MediaTarget::Unzoned);
    }

    #[test]
    fn container_paths_refuse_unzoned_and_bad_ids() {
        assert_eq!(
            MediaTarget::Public.container_path().as_deref(),
            Some("media/public")
        );
        assert_eq!(
            MediaTarget::Zone("zone2".into())
                .container_path()
                .as_deref(),
            Some("media/zones/zone2")
        );
        assert_eq!(MediaTarget::Zone("Zone2".into()).container_path(), None);
        assert_eq!(MediaTarget::Zone("../x".into()).container_path(), None);
        assert_eq!(MediaTarget::Unzoned.container_path(), None);
    }

    #[test]
    fn lru_evicts_by_count_and_weight_and_scopes_to_identity() {
        let mut c: WeightedLru<u32> = WeightedLru::new(2, 100);
        c.put("me", "a", 1, 10);
        c.put("me", "b", 2, 10);
        assert_eq!(c.get("me", "a"), Some(1)); // a is now most recent
        c.put("me", "c", 3, 10); // evicts b
        assert_eq!(c.get("me", "b"), None);
        assert_eq!(c.len(), 2);

        c.put("me", "big", 4, 95); // weight forces out the rest
        assert_eq!(c.len(), 1);
        c.put("me", "huge", 5, 101); // over budget: not cached
        assert_eq!(c.get("me", "huge"), None);

        assert_eq!(c.get("you", "big"), None, "identity change clears");
        assert!(c.is_empty());
    }

    #[test]
    fn only_raster_types_render() {
        assert_eq!(
            renderable_image_type(Some("image/webp")),
            Some("image/webp")
        );
        assert_eq!(
            renderable_image_type(Some("IMAGE/PNG; x=y")),
            Some("image/png")
        );
        for no in ["image/svg+xml", "text/html", "application/octet-stream", ""] {
            assert_eq!(renderable_image_type(Some(no)), None, "{no}");
        }
        assert_eq!(renderable_image_type(None), None);
    }

    #[test]
    fn status_classes() {
        assert_eq!(classify_status(200), Ok(()));
        assert_eq!(classify_status(401), Err(RestrictedFetchError::Locked));
        assert_eq!(classify_status(403), Err(RestrictedFetchError::Locked));
        assert!(matches!(
            classify_status(404),
            Err(RestrictedFetchError::Failed(_))
        ));
        assert!(matches!(
            classify_status(503),
            Err(RestrictedFetchError::Failed(_))
        ));
    }

    #[test]
    fn a_request_the_pod_would_not_accept_is_not_a_missing_object() {
        assert_eq!(classify_sealed_status(200), Ok(()));
        assert_eq!(classify_sealed_status(401), Err(SealedFetchError::Expired));
        assert_eq!(classify_sealed_status(403), Err(SealedFetchError::Refused));
        assert_eq!(classify_sealed_status(404), Err(SealedFetchError::Missing));
        assert!(matches!(
            classify_sealed_status(503),
            Err(SealedFetchError::Failed(_))
        ));
    }

    #[test]
    fn a_signature_is_waited_for_only_while_it_would_be_accepted() {
        use crate::utils::host::{spawn_local, virtual_time as clock};
        let got = std::rc::Rc::new(RefCell::new(Vec::new()));
        for token in [None, Some(Err("User rejected")), Some(Ok("t".to_string()))] {
            let got = got.clone();
            spawn_local(async move {
                let token = async {
                    match token {
                        Some(token) => token,
                        None => std::future::pending().await,
                    }
                };
                let answer = signed_in_time(token).await;
                got.borrow_mut().push(answer);
            });
        }
        clock::advance(59_999);
        assert_eq!(
            *got.borrow(),
            [
                Err(SealedFetchError::Unsigned("User rejected".into())),
                Ok("t".into())
            ]
        );
        clock::advance(1);
        assert_eq!(got.borrow()[2], Err(SealedFetchError::SignerSilent));
    }

    #[test]
    fn mint_url_is_the_object_url_plus_exactly_ticket() {
        let obj = format!("{POD}/pods/{PK}/media/zones/zone2/1700000000000-00af-c.mp4");
        assert_eq!(ticket_mint_url(&obj, POD), Some(format!("{obj}?ticket")));
        // A URL that already has a query is not restricted, so never signed.
        assert_eq!(ticket_mint_url(&format!("{obj}?x=1"), POD), None);
        assert_eq!(
            ticket_mint_url("https://evil.example/pods/x/media/zones/z/a.mp4", POD),
            None
        );
    }

    #[test]
    fn ticket_responses_are_read_strictly() {
        let obj = format!("{POD}/pods/{PK}/media/zones/zone2/1700000000000-00af-c.mp4");
        let good = format!(r#"{{"url":"{obj}?exp=1700000900&sig=AbC-_123","exp":1700000900}}"#);
        let t = parse_ticket_response(&obj, 200, &good).unwrap();
        assert_eq!(t.url, format!("{obj}?exp=1700000900&sig=AbC-_123"));
        assert_eq!(t.expires_at_ms, 1_700_000_900_000);
        assert!(!t.is_spent(1_700_000_000_000));
        assert!(t.is_spent(1_700_000_900_000 - 4_999));
        assert!(t.is_spent(1_700_000_901_000));
        // Another origin, another object, a missing or odd sig, a mismatched exp.
        for body in [
            r#"{"url":"https://evil.example/x?exp=1&sig=a","exp":1}"#.to_string(),
            format!(r#"{{"url":"{obj}x?exp=1&sig=a","exp":1}}"#),
            format!(r#"{{"url":"{obj}?exp=1&sig=","exp":1}}"#),
            format!(r#"{{"url":"{obj}?exp=1&sig=a%20b","exp":1}}"#),
            format!(r#"{{"url":"{obj}?exp=1&sig=a&x=1","exp":1}}"#),
            format!(r#"{{"url":"{obj}?exp=2&sig=a","exp":1}}"#),
            format!(r#"{{"url":"{obj}?sig=a&exp=1","exp":1}}"#),
            "{}".to_string(),
            "not json".to_string(),
        ] {
            assert!(
                matches!(
                    parse_ticket_response(&obj, 200, &body),
                    Err(TicketError::Failed(_))
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn a_head_size_of_zero_is_unknown_not_zero_bytes() {
        assert_eq!(size_from_header(Some(" 1572864 ")), Some(1_572_864));
        for unknown in [None, Some("0"), Some(""), Some("-1"), Some("x")] {
            assert_eq!(size_from_header(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn ticket_refusals_are_told_apart() {
        let obj = "https://p/pods/x/media/zones/z/a.mp4";
        let r = |s, b: &str| parse_ticket_response(obj, s, b).unwrap_err();
        assert_eq!(r(401, ""), TicketError::Locked);
        assert_eq!(r(403, r#"{"error":"x"}"#), TicketError::Locked);
        assert_eq!(r(404, ""), TicketError::Gone);
        assert_eq!(r(410, r#"{"reason":"expired"}"#), TicketError::Expired);
        assert_eq!(
            r(503, r#"{"reason":"ticket_key_missing"}"#),
            TicketError::Unavailable
        );
        assert!(matches!(
            r(503, r#"{"reason":"quota_store_unavailable"}"#),
            TicketError::Failed(_)
        ));
        assert!(matches!(r(500, ""), TicketError::Failed(_)));
    }

    #[test]
    fn downloads_accept_only_the_canonical_type_of_the_extension() {
        use crate::utils::attachment::kind_for_filename;
        let mp4 = kind_for_filename("a.mp4").unwrap();
        let epub = kind_for_filename("a.epub").unwrap();
        assert!(is_canonical_attachment_type(
            Some("application/epub+zip"),
            epub
        ));
        assert!(is_canonical_attachment_type(Some("Video/MP4; x=y"), mp4));
        assert!(!is_canonical_attachment_type(
            Some("application/octet-stream"),
            epub
        ));
        assert!(!is_canonical_attachment_type(Some("video/webm"), mp4));
        assert!(!is_canonical_attachment_type(Some("text/html"), epub));
        assert!(!is_canonical_attachment_type(None, mp4));
        assert_eq!(
            zone_attachment_kind(
                &format!("{POD}/pods/{PK}/media/zones/z/1700000000000-00af-b.epub"),
                POD
            ),
            Some(epub)
        );
        assert_eq!(
            zone_attachment_kind(&format!("{POD}/pods/{PK}/media/zones/z/pic.webp"), POD),
            None
        );
    }
}
