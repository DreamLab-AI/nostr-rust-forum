//! Pod API upload client with NIP-98 authentication.
//!
//! Uploads compressed images and thumbnails to the user's Solid pod. Each
//! upload is authenticated with a NIP-98 `Authorization: Nostr <token>`
//! header and written with `PUT` — the Solid verb for creating/replacing a
//! resource at a known URL. Both backends accept it: the pod-api Cloudflare
//! Worker treats PUT as the primary resource write, and `solid-pod-rs`
//! accepts *only* PUT for direct file URLs (its POST is container-only, so
//! the previous POST-to-file upload 404'd against self-hosted pods).

use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::Blob;

use nostr_bbs_core::attachment::{PUBLIC_FOR_DM, PUBLIC_FOR_PROFILE, PUBLIC_MEDIA_PARAM};

use crate::utils::attachment::{too_large_message, AttachmentKind, AttachmentRefusal};
use crate::utils::restricted_media::MediaTarget;

/// Default pod API URL (overridden by VITE_POD_API_URL at compile time).
pub const POD_API: &str = match option_env!("VITE_POD_API_URL") {
    Some(u) => u,
    None => "https://pod.example.com",
};

/// Upload a profile picture to the user's public media folder on their Solid
/// pod, using a `Signer` for NIP-98 authentication. Returns the public URL on
/// success.
///
/// Self-healing: an unprovisioned pod's WAC gate denies the write with 403
/// (deny-by-default) and a missing container yields 404. In either case the pod
/// is provisioned once and the upload retried, so a user whose eager signup
/// provisioning never happened (or 404'd against a bare `/.provision`) can still
/// upload without a manual step.
pub async fn upload_to_pod_signer(
    blob: &Blob,
    filename: &str,
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    pod_api_url: Option<&str>,
) -> Result<String, String> {
    let target = UploadTarget::profile();
    upload_to_target_signer(blob, filename, pubkey, signer, pod_api_url, &target).await
}

/// Where an upload goes: a container of the member's pod and, for
/// `media/public/`, what the file is for. The two are only ever made together,
/// so a caller cannot send a public file without saying why it is public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadTarget {
    container: String,
    purpose: Option<&'static str>,
}

impl UploadTarget {
    /// A profile picture.
    pub fn profile() -> Self {
        Self {
            container: "media/public".into(),
            purpose: Some(PUBLIC_FOR_PROFILE),
        }
    }

    /// A composer's media target; `None` when uploads must be refused. A
    /// picture in a direct message is public on purpose. A zone's own
    /// container needs no reason, and a deployment without zones asks for none.
    pub fn of(target: &MediaTarget) -> Option<Self> {
        Some(Self {
            container: target.container_path()?,
            purpose: (*target == MediaTarget::DirectMessage).then_some(PUBLIC_FOR_DM),
        })
    }

    /// The container path inside the pod (no leading or trailing slash).
    pub fn container(&self) -> &str {
        &self.container
    }

    /// The URL the object `filename` will have.
    fn object_url(&self, base_url: &str, pubkey: &str, filename: &str) -> String {
        let name = encode_path_segment(filename);
        format!("{base_url}/pods/{pubkey}/{}/{name}", self.container)
    }

    /// The URL the upload of `filename` is sent to, which is also the one its
    /// NIP-98 token signs (see [`PUBLIC_MEDIA_PARAM`]).
    pub fn upload_url(&self, base_url: &str, pubkey: &str, filename: &str) -> String {
        let object = self.object_url(base_url, pubkey, filename);
        match self.purpose {
            Some(purpose) => format!("{object}?{PUBLIC_MEDIA_PARAM}={purpose}"),
            None => object,
        }
    }
}

/// [`upload_to_pod_signer`] to an explicit [`UploadTarget`].
pub async fn upload_to_target_signer(
    blob: &Blob,
    filename: &str,
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    pod_api_url: Option<&str>,
    target: &UploadTarget,
) -> Result<String, String> {
    let base_url = pod_api_url.unwrap_or(POD_API);
    // Zone containers need no provisioning: a 403 there is the membership
    // rule (not a missing pod), so it is reported, not retried.
    let self_heal = !target.container.starts_with("media/zones/");
    match put_blob_signer(blob, filename, pubkey, signer, base_url, target).await {
        Err(e) if self_heal && (e.starts_with("HTTP 403") || e.starts_with("HTTP 404")) => {
            provision_pod_signer(pubkey, signer, base_url).await?;
            put_blob_signer(blob, filename, pubkey, signer, base_url, target).await
        }
        other => other,
    }
}

/// Provision the caller's pod on the pod-worker (`POST /pods/{pubkey}/.provision`,
/// NIP-98 authed — a bare `/.provision` is 404). 201 = created, 409 = already
/// exists; both are success.
pub async fn provision_pod_signer(
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    base_url: &str,
) -> Result<(), String> {
    let url = format!("{}/pods/{}/.provision", base_url, pubkey);
    let token = crate::auth::nip98::create_nip98_token_with_signer(signer, &url, "POST", None)
        .await
        .map_err(|e| format!("NIP-98 error: {e}"))?;
    let window = web_sys::window().ok_or("No window")?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    let headers = web_sys::Headers::new().map_err(|e| format!("{e:?}"))?;
    headers
        .set("Authorization", &format!("Nostr {token}"))
        .map_err(|e| format!("{e:?}"))?;
    init.set_headers(&headers);
    let req = web_sys::Request::new_with_str_and_init(&url, &init).map_err(|e| format!("{e:?}"))?;
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|e| {
            web_sys::console::error_1(&e);
            "Could not reach the media server — check your connection.".to_string()
        })?;
    let resp: web_sys::Response = resp_val.unchecked_into();
    match resp.status() {
        201 | 409 => Ok(()),
        s => {
            let body = body_text(&resp).await;
            Err(standing_message(&body).map_or_else(
                || format!("pod provisioning failed: HTTP {s}"),
                str::to_string,
            ))
        }
    }
}

/// The text of an answer, empty when it cannot be read.
async fn body_text(resp: &web_sys::Response) -> String {
    let Ok(text) = resp.text() else {
        return String::new();
    };
    let text = JsFuture::from(text).await.ok();
    text.and_then(|text| text.as_string()).unwrap_or_default()
}

/// Why a picture was not stored. One that starts with `HTTP 403` or `HTTP 404` has
/// the pod made and the picture sent again ([`upload_to_target_signer`]).
fn put_error_message(status: u16, body: &str) -> String {
    match standing_message(body) {
        Some(message) => message.to_string(),
        None if body.is_empty() => format!("HTTP {status}"),
        None => format!("HTTP {status}: {body}"),
    }
}

/// The single PUT of a blob to the pod media path. `upload_to_pod_signer` wraps
/// this with the provision-and-retry recovery above.
#[allow(clippy::too_many_arguments)]
async fn put_blob_signer(
    blob: &Blob,
    filename: &str,
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    base_url: &str,
    target: &UploadTarget,
) -> Result<String, String> {
    // The object name is signed into the NIP-98 `u` tag AND sent as the request
    // URL, and the browser percent-encodes the latter on the wire (space →
    // %20, é → %C3%A9). A raw name with such characters therefore signed a `u`
    // the pod-worker could never match, and the upload failed as
    // "Authentication required". Encode the segment here so both carry the
    // same string.
    let url = target.object_url(base_url, pubkey, filename);
    let put_url = target.upload_url(base_url, pubkey, filename);

    // Read blob into bytes for NIP-98 payload hash. A raw JsValue debug dump
    // here (e.g. `NotFoundError`) is meaningless to a user, so surface a
    // friendly message and log the underlying detail to the console (#16).
    let array_buf_promise = blob.array_buffer();
    let array_buf = JsFuture::from(array_buf_promise).await.map_err(|e| {
        web_sys::console::error_1(&e);
        "Could not read the selected file — please choose it again.".to_string()
    })?;
    let bytes: Vec<u8> = js_sys::Uint8Array::new(&array_buf).to_vec();

    // Create NIP-98 auth token via signer
    let token =
        crate::auth::nip98::create_nip98_token_with_signer(signer, &put_url, "PUT", Some(&bytes))
            .await
            .map_err(|e| format!("NIP-98 error: {e}"))?;
    let auth_header = format!("Nostr {}", token);
    let content_type = media_content_type(blob, filename);

    // PUT to pod API
    let window = web_sys::window().ok_or("No window")?;
    let init = web_sys::RequestInit::new();
    init.set_method("PUT");

    let headers = web_sys::Headers::new().map_err(|e| format!("{e:?}"))?;
    headers
        .set("Authorization", &auth_header)
        .map_err(|e| format!("{e:?}"))?;
    headers
        .set("Content-Type", &content_type)
        .map_err(|e| format!("{e:?}"))?;
    init.set_headers(&headers);
    init.set_body(&js_sys::Uint8Array::from(bytes.as_slice()).into());

    let req =
        web_sys::Request::new_with_str_and_init(&put_url, &init).map_err(|e| format!("{e:?}"))?;
    // A network-layer failure (offline, DNS, CORS) rejects the fetch promise
    // with an opaque JsValue — give the user something actionable and keep the
    // detail in the console (#16).
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|e| {
            web_sys::console::error_1(&e);
            "Could not reach the media server — check your connection.".to_string()
        })?;
    let resp: web_sys::Response = resp_val.unchecked_into();

    if !resp.ok() {
        return Err(put_error_message(resp.status(), &body_text(&resp).await));
    }

    // Parse response for the final URL
    let text_promise = resp.text().map_err(|e| format!("{e:?}"))?;
    let text_val = JsFuture::from(text_promise)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let body = text_val.as_string().unwrap_or_default();

    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body) {
        if let Some(u) = parsed.get("url").and_then(|v| v.as_str()) {
            return Ok(u.to_string());
        }
    }
    if body.starts_with("http") {
        return Ok(body);
    }
    Ok(url)
}

/// Object name for a video or EPUB upload: [`pod_object_name_with_default`]
/// with the kind's default stem (`video` or `book`). The result matches the
/// worker's grammar (`{13-digit ms}-{4 hex}-{stem}.{ext}`) when `stamp` is
/// [`upload_stamp`] output.
pub fn attachment_object_name(filename: &str, stamp: &str, kind: AttachmentKind) -> String {
    pod_object_name_with_default(filename, stamp, kind.default_stem())
}

/// A fresh `{ms}-{4 hex}` stamp for an object name. Taken at the moment of
/// upload, never at attach time: a video's name is checked against the
/// server's clock, and a retry after an abort must not reuse a name the
/// aborted request may already have created.
pub fn upload_stamp() -> String {
    let (ms, nonce) = (js_sys::Date::now() as u64, random_nonce());
    format!("{ms}-{nonce:04x}")
}

/// The random part of an object name, from the platform's secure source. It
/// keeps names apart and is no secret: the pod checks who reads a zone file.
/// If the source fails it is 0; two files are then told apart by their time.
fn random_nonce() -> u16 {
    let mut bytes = [0; 2];
    if getrandom::getrandom(&mut bytes).is_err() {
        return 0;
    }
    u16::from_be_bytes(bytes)
}

/// The PUT URL for a video or EPUB `file_name` in the pod `container`
/// (`media/zones/<zone>`), stamped now. The name only holds `[A-Za-z0-9._-]`,
/// so the signed `u` tag and the wire URL cannot differ.
pub fn attachment_upload_url(
    file_name: &str,
    kind: AttachmentKind,
    pubkey: &str,
    container: &str,
    pod_api_url: Option<&str>,
) -> String {
    let name = attachment_object_name(file_name, &upload_stamp(), kind);
    format!(
        "{}/pods/{}/{}/{}",
        pod_api_url.unwrap_or(POD_API),
        pubkey,
        container,
        name
    )
}

/// Why an upload did not complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadError {
    /// The user cancelled it (see [`UploadHandle::abort`]); not a failure to
    /// report.
    Cancelled,
    /// A message fit to show the user.
    Failed(String),
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Upload cancelled"),
            Self::Failed(m) => f.write_str(m),
        }
    }
}

/// The user-facing message for a refused upload, from the worker's status and
/// JSON body (`{"error":…,"reason":…}`).
///
/// Branches on `reason` where the status alone is ambiguous: a 413 with
/// `too_large` is the type's size cap, a 413 without a reason is the owner's
/// storage quota.
pub fn upload_error_message(status: u16, body: &str, kind: AttachmentKind) -> String {
    if let Some(message) = standing_message(body) {
        return message.to_string();
    }
    let reason = refusal_reason(body);
    let what = if kind.is_video() { "video" } else { "EPUB" };
    match (status, reason.as_deref()) {
        (413, Some("too_large")) => too_large_message(kind),
        (413, _) => "Your storage is full.".to_string(),
        (415, Some("media_type_disabled")) => {
            "Video and EPUB uploads are switched off for now.".to_string()
        }
        (415, Some("zone_only")) => {
            "Videos and EPUB files can only be attached in zone channels.".to_string()
        }
        (415, Some("encryption_required")) => {
            "This zone is end-to-end encrypted, so the file was not sent unencrypted. Reload the \
             forum and try again."
                .to_string()
        }
        (415, Some("content_mismatch")) => AttachmentRefusal::ContentMismatch(kind).message(),
        (415, _) => format!("The server did not accept that file as a valid {what}."),
        (400, Some("bad_object_name")) => {
            "The upload was refused. Check that your device clock is correct and try again."
                .to_string()
        }
        (409, Some("upload_cancelled")) => "The upload was cancelled.".to_string(),
        (401, Some(r)) if r.to_ascii_lowercase().contains("expired") => {
            "The upload took too long, or your device clock is wrong. Check both and try again."
                .to_string()
        }
        // The hash that was signed is not that of the bytes that arrived.
        (401, Some(r)) if r.contains("payload") => {
            "The file changed while it was being uploaded. Choose it again.".to_string()
        }
        (401, _) => "Sign-in expired, or your device clock is wrong. Sign in again.".to_string(),
        (403, _) => "You are not allowed to attach files in this zone.".to_string(),
        (412, Some("exists")) => "That file was already uploaded. Send again.".to_string(),
        (503, _) => "Storage is busy. Try again in a moment.".to_string(),
        (s, _) => format!("Upload failed (HTTP {s})."),
    }
}

/// [`upload_error_message`] for an encrypted attachment (ADR-2052); `kind` is
/// what was encrypted, `None` for a picture. A pod worker from before encrypted
/// attachments answers 415 without a reason.
pub fn sealed_upload_error_message(
    status: u16,
    body: &str,
    kind: Option<AttachmentKind>,
) -> String {
    let reason = refusal_reason(body);
    match (status, reason.as_deref()) {
        (413, Some("too_large")) => kind.map_or_else(
            || AttachmentRefusal::PictureTooLarge.message(),
            too_large_message,
        ),
        (415, Some("media_type_disabled")) => {
            "Attachments in encrypted zones are switched off for now.".to_string()
        }
        (415, _) => "This server does not take encrypted attachments yet, so the file was not \
             sent."
            .to_string(),
        _ => upload_error_message(status, body, kind.unwrap_or(AttachmentKind::Epub)),
    }
}

/// What to tell a member whose account, or whose standing, is why the worker
/// refused a change to something public (ADR-2059). Making the pod again would
/// not help.
fn standing_message(body: &str) -> Option<&'static str> {
    match refusal_reason(body)?.as_str() {
        "account_sanctioned" => {
            Some("Your account is restricted, so you cannot change what is public in your storage.")
        }
        "pod_not_remade" => {
            Some("Your account is restricted. A new pod can be made when the restriction ends.")
        }
        "pod_restricted" => Some("What is public in this storage cannot be changed now."),
        "standing_unavailable" => Some("Storage is busy. Try again in a moment."),
        _ => None,
    }
}

/// The `reason` of a refusal's JSON body.
fn refusal_reason(body: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?;
    v.get("reason")?.as_str().map(str::to_owned)
}

/// Seconds to wait before the one retry of a 503: the `Retry-After` value when
/// the browser may read it, else the 2 s the worker sends. Capped at 10 s. A
/// cross-origin response hides `Retry-After` unless the worker exposes it,
/// which it does not, so the default is the usual case.
pub fn retry_delay_secs(retry_after: Option<&str>) -> u64 {
    retry_after
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map_or(2, |s| s.min(10))
}

/// Cancels a running [`upload_file_xhr`]. Cheap to clone.
#[derive(Clone)]
pub struct UploadHandle {
    state: std::rc::Rc<UploadState>,
}

struct UploadState {
    cancelled: std::cell::Cell<bool>,
    /// Every byte of the running attempt has left the browser, so the server
    /// may store the file even though no answer is read.
    all_sent: std::cell::Cell<bool>,
    xhr: std::cell::RefCell<Option<web_sys::XmlHttpRequest>>,
}

impl UploadHandle {
    /// Abort the upload: the running request is aborted and the future
    /// resolves to [`UploadError::Cancelled`]. Safe to call at any time,
    /// including twice or after completion.
    pub fn abort(&self) {
        self.state.cancelled.set(true);
        let xhr = self.state.xhr.borrow().clone();
        if let Some(xhr) = xhr {
            let _ = xhr.abort();
        }
    }
}

/// How much of a file is held in memory at once while it is hashed: 2 MiB.
const HASH_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// The `[start, end)` byte ranges a file of `size` bytes is read in.
fn chunk_ranges(size: u64, chunk: u64) -> impl Iterator<Item = (u64, u64)> {
    (0..size.div_ceil(chunk)).map(move |i| (i * chunk, ((i + 1) * chunk).min(size)))
}

/// Read `[start, end)` of a file into `buf` (resized to fit).
pub(crate) async fn read_range(
    file: &Blob,
    start: u64,
    end: u64,
    buf: &mut Vec<u8>,
) -> Result<(), String> {
    let failed = |e: wasm_bindgen::JsValue| {
        web_sys::console::error_1(&e);
        AttachmentRefusal::Unreadable.message()
    };
    let part = file
        .slice_with_f64_and_f64(start as f64, end as f64)
        .map_err(failed)?;
    let bytes =
        js_sys::Uint8Array::new(&JsFuture::from(part.array_buffer()).await.map_err(failed)?);
    buf.resize(bytes.length() as usize, 0);
    bytes.copy_to(buf);
    Ok(())
}

/// The first `len` bytes of a file (all of it when it is shorter).
///
/// # Errors
///
/// A message fit to show the user when the browser cannot read the file.
pub async fn read_file_head(file: &Blob, len: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    read_range(file, 0, (len as u64).min(file.size() as u64), &mut buf).await?;
    Ok(buf)
}

/// SHA-256 of a file as lower-case hex, read [`HASH_CHUNK_BYTES`] at a time so
/// a 40 MiB video is never in memory whole (`crypto.subtle.digest` needs all of
/// it in one buffer). `None` when `cancelled` turned true part-way.
async fn sha256_file_hex(
    file: &Blob,
    cancelled: &std::cell::Cell<bool>,
) -> Result<Option<String>, String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = Vec::new();
    for (start, end) in chunk_ranges(file.size() as u64, HASH_CHUNK_BYTES) {
        if cancelled.get() {
            return Ok(None);
        }
        read_range(file, start, end, &mut buf).await?;
        if buf.len() as u64 != end - start {
            return Err(AttachmentRefusal::Unreadable.message());
        }
        hasher.update(&buf);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

/// Event handlers kept alive while an XHR is in flight.
type EventClosures =
    std::rc::Rc<std::cell::RefCell<Vec<wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>>>>;

/// The upload-progress handler kept alive while an XHR is in flight.
type ProgressClosure = std::rc::Rc<
    std::cell::RefCell<Option<wasm_bindgen::closure::Closure<dyn FnMut(web_sys::ProgressEvent)>>>,
>;

/// How one XHR attempt ended.
enum AttemptEnd {
    Done {
        status: u16,
        body: String,
        retry_after: Option<String>,
    },
    Network,
    Aborted,
}

/// Resolve after `ms` milliseconds.
pub(crate) async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(w) = web_sys::window() {
            let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    let _ = JsFuture::from(promise).await;
}

/// One signed PUT of `file` by XHR (the only way to see upload progress).
async fn xhr_attempt(
    file: &Blob,
    url: &str,
    content_type: &str,
    auth_header: &str,
    state: &std::rc::Rc<UploadState>,
    on_progress: &std::rc::Rc<dyn Fn(f64, f64)>,
) -> Result<AttemptEnd, String> {
    use std::cell::RefCell;
    use std::rc::Rc;
    use wasm_bindgen::closure::Closure;

    let js = |e: wasm_bindgen::JsValue| format!("{e:?}");
    let xhr = web_sys::XmlHttpRequest::new().map_err(js)?;
    xhr.open("PUT", url).map_err(js)?;
    xhr.set_request_header("Authorization", auth_header)
        .map_err(js)?;
    xhr.set_request_header("Content-Type", content_type)
        .map_err(js)?;

    let end: Rc<RefCell<Option<AttemptEnd>>> = Rc::new(RefCell::new(None));
    let keep: EventClosures = Rc::new(RefCell::new(Vec::new()));
    let progress_keep: ProgressClosure = Rc::new(RefCell::new(None));

    let promise = js_sys::Promise::new(&mut |resolve, _| {
        let settle = |outcome: fn(&web_sys::XmlHttpRequest) -> AttemptEnd| {
            let end = end.clone();
            let xhr = xhr.clone();
            let resolve = resolve.clone();
            Closure::wrap(Box::new(move |_: web_sys::Event| {
                if end.borrow().is_none() {
                    *end.borrow_mut() = Some(outcome(&xhr));
                }
                let _ = resolve.call0(&wasm_bindgen::JsValue::NULL);
            }) as Box<dyn FnMut(web_sys::Event)>)
        };
        let on_load = settle(|x| AttemptEnd::Done {
            status: x.status().unwrap_or(0),
            body: x.response_text().ok().flatten().unwrap_or_default(),
            // Not read from the response: the worker does not expose
            // `Retry-After` cross-origin, and asking for a hidden header logs
            // a console error on every upload. The 2 s default applies.
            retry_after: None,
        });
        let on_error = settle(|_| AttemptEnd::Network);
        let on_abort = settle(|_| AttemptEnd::Aborted);
        xhr.set_onload(Some(on_load.as_ref().unchecked_ref()));
        xhr.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        xhr.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
        xhr.set_ontimeout(Some(on_error.as_ref().unchecked_ref()));
        keep.borrow_mut().extend([on_load, on_error, on_abort]);
        if let Ok(upload) = xhr.upload() {
            let on_progress = on_progress.clone();
            let state = state.clone();
            let cb = Closure::wrap(Box::new(move |ev: web_sys::ProgressEvent| {
                if ev.length_computable() {
                    state.all_sent.set(ev.loaded() >= ev.total());
                    on_progress(ev.loaded(), ev.total());
                }
            }) as Box<dyn FnMut(web_sys::ProgressEvent)>);
            upload.set_onprogress(Some(cb.as_ref().unchecked_ref()));
            *progress_keep.borrow_mut() = Some(cb);
        }
    });

    state.all_sent.set(false);
    *state.xhr.borrow_mut() = Some(xhr.clone());
    // `abort()` between the cancelled-check in the caller and here would find
    // no request to stop: check once more now that it is registered.
    if state.cancelled.get() {
        *state.xhr.borrow_mut() = None;
        return Ok(AttemptEnd::Aborted);
    }
    // The body is the File itself: the browser streams it from disk.
    let sent = xhr.send_with_opt_blob(Some(file));
    let result = match sent {
        Ok(()) => {
            let _ = JsFuture::from(promise).await;
            Ok(end.borrow_mut().take().unwrap_or(AttemptEnd::Network))
        }
        Err(e) => Err(js(e)),
    };

    // The request is settled: detach the handlers, then drop the closures.
    xhr.set_onload(None);
    xhr.set_onerror(None);
    xhr.set_onabort(None);
    xhr.set_ontimeout(None);
    if let Ok(upload) = xhr.upload() {
        upload.set_onprogress(None);
    }
    *state.xhr.borrow_mut() = None;
    keep.borrow_mut().clear();
    *progress_keep.borrow_mut() = None;
    result
}

/// PUT `file` to `url` by XHR, as `kind`'s media type, with a NIP-98 token and
/// progress reporting.
///
/// Returns a handle to cancel it and the future that performs the upload; the
/// future does nothing until polled. `on_progress(loaded, total)` is called
/// with byte counts while the body is sent.
///
/// The payload hash is computed 2 MiB at a time and the body is the `File`
/// itself, which the browser streams from disk, so a 40 MiB video is never in
/// memory whole. The token is signed after the hash and
/// immediately before the request; a retry (one, after a 503) signs a fresh
/// token, because the worker's replay guard refuses a repeated one.
///
/// On success the value is `url`: the worker answers `{"status":"ok"}`
/// without a location.
pub fn upload_file_xhr(
    file: &web_sys::File,
    url: &str,
    kind: AttachmentKind,
    signer: std::rc::Rc<dyn nostr_bbs_core::signer::Signer>,
    on_progress: impl Fn(f64, f64) + 'static,
) -> (
    UploadHandle,
    impl std::future::Future<Output = Result<String, UploadError>>,
) {
    let (state, handle) = new_upload();
    let file = file.clone();
    let url = url.to_string();
    let on_progress: std::rc::Rc<dyn Fn(f64, f64)> = std::rc::Rc::new(on_progress);
    let fut = async move {
        let Some(hash) = sha256_file_hex(&file, &state.cancelled)
            .await
            .map_err(UploadError::Failed)?
        else {
            return Err(UploadError::Cancelled);
        };
        let refused = |status, body: &str| upload_error_message(status, body, kind);
        let body = (&*file, kind.canonical_type(), hash.as_str());
        put_with_progress(&state, body, &url, signer, on_progress, refused).await?;
        Ok(url)
    };
    (handle, fut)
}

/// Encrypt `file` under a key of its own (ADR-2052) and PUT the result to a
/// fresh object in `container`, as [`upload_file_xhr`] does. `file_name` and
/// `kind` (`None`: a picture) go no further than the link this resolves to,
/// which holds the key and belongs only in an encrypted message.
pub fn upload_sealed_xhr(
    file: &Blob,
    file_name: &str,
    kind: Option<AttachmentKind>,
    (pubkey, container): (&str, &str),
    signer: std::rc::Rc<dyn nostr_bbs_core::signer::Signer>,
    on_progress: impl Fn(f64, f64) + 'static,
) -> (
    UploadHandle,
    impl std::future::Future<Output = Result<String, UploadError>>,
) {
    use nostr_bbs_core::attachment::{Retention, SealedName, SEALED_TYPE};
    let (state, handle) = new_upload();
    let (file, file_name) = (file.clone(), file_name.to_string());
    let folder = format!("{POD_API}/pods/{pubkey}/{container}");
    let on_progress: std::rc::Rc<dyn Fn(f64, f64)> = std::rc::Rc::new(on_progress);
    let fut = async move {
        let Some((stored, sealed)) =
            crate::utils::sealed_attachment::seal_blob(&file, &state.cancelled)
                .await
                .map_err(UploadError::Failed)?
        else {
            return Err(UploadError::Cancelled);
        };
        let object = SealedName {
            ms: js_sys::Date::now() as u64,
            retention: Retention::of(kind),
        };
        let url = format!("{folder}/{}", object.with_nonce(random_nonce()));
        let link = sealed.link(&url, &file_name, POD_API).ok_or_else(|| {
            UploadError::Failed("Encrypted attachments can only be sent in a zone.".into())
        })?;
        let refused = |status, body: &str| sealed_upload_error_message(status, body, kind);
        let body = (&stored, SEALED_TYPE, sealed.sha256.as_str());
        put_with_progress(&state, body, &url, signer, on_progress, refused).await?;
        Ok(link.to_url())
    };
    (handle, fut)
}

/// The state and the cancel handle of a new upload.
fn new_upload() -> (std::rc::Rc<UploadState>, UploadHandle) {
    let state = std::rc::Rc::new(UploadState {
        cancelled: std::cell::Cell::new(false),
        all_sent: std::cell::Cell::new(false),
        xhr: std::cell::RefCell::new(None),
    });
    let handle = UploadHandle {
        state: state.clone(),
    };
    (state, handle)
}

/// PUT a body, given as `(bytes, content type, SHA-256 hex)`, with a NIP-98
/// token signed immediately before each attempt. `refused` words a refusal
/// from its status and body.
async fn put_with_progress(
    state: &std::rc::Rc<UploadState>,
    (body, content_type, hash): (&Blob, &str, &str),
    url: &str,
    signer: std::rc::Rc<dyn nostr_bbs_core::signer::Signer>,
    on_progress: std::rc::Rc<dyn Fn(f64, f64)>,
    refused: impl Fn(u16, &str) -> String,
) -> Result<(), UploadError> {
    let failed = UploadError::Failed;
    let mut attempt = 0;
    loop {
        if state.cancelled.get() {
            return Err(UploadError::Cancelled);
        }
        let token = crate::auth::nip98::create_nip98_token_with_signer_hash(
            signer.as_ref(),
            url,
            "PUT",
            hash,
        )
        .await
        .map_err(|e| failed(format!("Could not sign the upload: {e}")))?;
        if state.cancelled.get() {
            return Err(UploadError::Cancelled);
        }
        let end = xhr_attempt(
            body,
            url,
            content_type,
            &format!("Nostr {token}"),
            state,
            &on_progress,
        )
        .await
        .map_err(|e| {
            web_sys::console::error_1(&e.clone().into());
            failed("Could not start the upload.".to_string())
        })?;
        // The answer was not read but the whole file was sent: the server
        // may have stored it, under a name no post will ever link, and it
        // would hold the owner's quota. Remove it if it is there.
        if state.all_sent.get() && matches!(end, AttemptEnd::Aborted | AttemptEnd::Network) {
            let (url, signer) = (url.to_string(), signer.clone());
            wasm_bindgen_futures::spawn_local(async move {
                crate::utils::restricted_media::discard_upload(&url, signer.as_ref()).await;
            });
        }
        match end {
            AttemptEnd::Aborted => return Err(UploadError::Cancelled),
            AttemptEnd::Network => {
                return Err(failed(
                    "Could not reach the media server. Check your connection.".into(),
                ))
            }
            AttemptEnd::Done { status, .. } if (200..300).contains(&status) => {
                return Ok(());
            }
            AttemptEnd::Done {
                status: 503,
                retry_after,
                ..
            } if attempt == 0 => {
                attempt += 1;
                sleep_ms((retry_delay_secs(retry_after.as_deref()) * 1000) as i32).await;
            }
            AttemptEnd::Done {
                status,
                body: answer,
                ..
            } => {
                return Err(failed(refused(status, &answer)));
            }
        }
    }
}

/// Upload both a compressed image and its thumbnail via `Signer`, returning (image_url, thumb_url).
///
/// Both go to the container `target` names: `media/public` for direct messages and
/// deployments without zones, `media/zones/<zone-id>` for a zone channel. An
/// [`MediaTarget::Unzoned`] target is refused before anything is uploaded.
///
/// The object is stored under [`pod_object_name`] of `filename`: stamped, so
/// two uploads with the same local name (every pasted image is "image.png")
/// never overwrite each other, and reduced to URL-safe characters.
pub async fn upload_image_with_thumbnail_signer(
    image_blob: &Blob,
    thumb_blob: &Blob,
    filename: &str,
    pubkey: &str,
    signer: &dyn nostr_bbs_core::signer::Signer,
    target: &MediaTarget,
) -> Result<(String, String), String> {
    let target = UploadTarget::of(target).ok_or_else(|| {
        "This section is not in a zone, so images cannot be attached here".to_string()
    })?;
    // Millisecond stamp plus a nonce: a multi-file pick or a double paste can
    // land in the same millisecond.
    let name = pod_object_name(filename, &upload_stamp());
    let thumb_name = thumb_filename(&name);
    let image_url =
        upload_to_target_signer(image_blob, &name, pubkey, signer, None, &target).await?;
    let thumb_url =
        upload_to_target_signer(thumb_blob, &thumb_name, pubkey, signer, None, &target).await?;
    Ok((image_url, thumb_url))
}

/// Percent-encode one URL path segment exactly as `encodeURIComponent` does.
/// That is a superset of what the URL parser itself would encode, so the
/// segment survives `Request::new` byte-for-byte and the NIP-98 `u` tag
/// signed from the same string matches what the worker receives.
fn encode_path_segment(segment: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Object name for a user-supplied filename: `{stamp}-{stem}.{ext}`, with
/// every character outside `[A-Za-z0-9._]` folded to a single `-`, the stem
/// trimmed and capped at 48 characters (`image` when nothing is left), and
/// the extension lower-cased and reduced to alphanumerics.
pub fn pod_object_name(filename: &str, stamp: &str) -> String {
    pod_object_name_with_default(filename, stamp, "image")
}

/// [`pod_object_name`] with a caller-chosen stem for a name that folds to
/// nothing (`video` and `book` for attachments, see
/// [`attachment_object_name`]).
pub fn pod_object_name_with_default(filename: &str, stamp: &str, default_stem: &str) -> String {
    let (stem, ext) = match filename.rsplit_once('.') {
        Some((s, e)) if !e.is_empty() => (s, Some(e)),
        _ => (filename, None),
    };
    let mut folded = String::with_capacity(stem.len());
    let mut last_dash = false;
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            folded.push(c);
            last_dash = false;
        } else if !last_dash {
            folded.push('-');
            last_dash = true;
        }
    }
    let stem: String = folded
        .trim_matches(|c| c == '-' || c == '.')
        .chars()
        .take(48)
        .collect();
    let stem = if stem.is_empty() {
        default_stem.to_string()
    } else {
        stem
    };
    let ext: String = ext
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    if ext.is_empty() {
        format!("{stamp}-{stem}")
    } else {
        format!("{stamp}-{stem}.{ext}")
    }
}

/// Resolve the media `Content-Type` to send on upload. Prefer the blob's own
/// MIME (the browser sets it from the picked file), falling back to the file
/// extension. A correct `image/*` type matters: the pod-worker stores and serves
/// exactly what we PUT, and it also emits `X-Content-Type-Options: nosniff` — so
/// an `application/octet-stream` image is refused by `<img>` and skipped by the
/// BBS ASCII-art transform (which only fires on `image/*`). Uploading the real
/// type is what makes posted images and avatars actually render.
fn media_content_type(blob: &Blob, filename: &str) -> String {
    let bt = blob.type_();
    if !bt.is_empty() && bt != "application/octet-stream" {
        return bt;
    }
    let ext = filename.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "avif" => "image/avif",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Generate a thumbnail filename from the original: "photo.jpg" -> "photo_thumb.jpg"
pub fn thumb_filename(filename: &str) -> String {
    if let Some(dot_pos) = filename.rfind('.') {
        format!("{}_thumb{}", &filename[..dot_pos], &filename[dot_pos..])
    } else {
        format!("{}_thumb", filename)
    }
}

#[cfg(test)]
mod object_name_tests {
    use super::{pod_object_name, random_nonce, thumb_filename};

    #[test]
    fn the_random_part_of_a_name_is_random() {
        let drawn: std::collections::HashSet<u16> = (0..16).map(|_| random_nonce()).collect();
        assert!(drawn.len() > 8, "{drawn:?}");
    }

    #[test]
    fn a_public_upload_says_what_it_is_for_in_the_signed_url() {
        use super::{MediaTarget, UploadTarget};
        let url = |t: UploadTarget| t.upload_url("https://p.example", "ab", "me 1.png");
        let public = "https://p.example/pods/ab/media/public/me%201.png";
        assert_eq!(
            url(UploadTarget::profile()),
            format!("{public}?for=profile")
        );
        let of = |t: MediaTarget| UploadTarget::of(&t).map(url);
        assert_eq!(
            of(MediaTarget::DirectMessage),
            Some(format!("{public}?for=dm"))
        );
        assert_eq!(of(MediaTarget::Public).as_deref(), Some(public));
        assert_eq!(
            of(MediaTarget::Zone("members".into())).as_deref(),
            Some("https://p.example/pods/ab/media/zones/members/me%201.png")
        );
        assert_eq!(of(MediaTarget::Unzoned), None);
    }

    #[test]
    fn an_object_name_is_encoded_as_encode_uri_component_does() {
        assert_eq!(
            super::encode_path_segment("Caf\u{e9} (1)'s/a?b#c%~*!.png"),
            "Caf%C3%A9%20(1)'s%2Fa%3Fb%23c%25~*!.png"
        );
    }

    #[test]
    fn folds_the_characters_that_broke_the_nip98_url_match() {
        assert_eq!(
            pod_object_name("Screenshot 2026-10-20 at 12.00.00.png", "1700"),
            "1700-Screenshot-2026-10-20-at-12.00.00.png"
        );
        assert_eq!(pod_object_name("photo (1).png", "1"), "1-photo-1.png");
        assert_eq!(pod_object_name("Café.PNG", "1"), "1-Caf.png");
        assert_eq!(pod_object_name("archive.tar.gz", "1"), "1-archive.tar.gz");
        assert_eq!(pod_object_name("😀.png", "1"), "1-image.png");
    }

    #[test]
    fn a_name_with_nothing_safe_left_still_uploads() {
        assert_eq!(pod_object_name("…", "7"), "7-image");
        assert_eq!(pod_object_name(".png", "7"), "7-image.png");
        assert_eq!(pod_object_name("", "7"), "7-image");
    }

    #[test]
    fn stamp_keeps_repeated_pastes_apart_and_thumb_derives_from_it() {
        let a = pod_object_name("image.png", "10");
        let b = pod_object_name("image.png", "11");
        assert_ne!(a, b);
        assert_eq!(thumb_filename(&a), "10-image_thumb.png");
    }

    #[test]
    fn attachments_default_to_video_and_book_stems() {
        use super::attachment_object_name;
        use crate::utils::attachment::{kind_for_filename, parse_name};
        let v = |n: &str| {
            attachment_object_name(n, "1700000000000-00af", kind_for_filename(n).unwrap())
        };
        assert_eq!(v(".mp4"), "1700000000000-00af-video.mp4");
        assert_eq!(v("😀.MOV"), "1700000000000-00af-video.mov");
        assert_eq!(v(".epub"), "1700000000000-00af-book.epub");
        assert_eq!(v("…….EPUB"), "1700000000000-00af-book.epub");
        // A real name keeps its stem, and the result is a name the worker accepts.
        assert_eq!(v("My Trip (1).m4v"), "1700000000000-00af-My-Trip-1.m4v");
        for n in [
            "a.mp4",
            "My Trip (1).m4v",
            "x.webm",
            "War and Peace.epub",
            ".mov",
        ] {
            assert!(parse_name(&v(n)).is_some(), "{n} -> {}", v(n));
        }
        // Images keep `image`.
        assert_eq!(pod_object_name(".png", "7"), "7-image.png");
    }

    #[test]
    fn upload_errors_read_as_the_design_says() {
        use super::{retry_delay_secs, upload_error_message};
        use crate::utils::attachment::kind_for_filename;
        let video = kind_for_filename("a.mp4").unwrap();
        let book = kind_for_filename("a.epub").unwrap();
        let too_large = r#"{"error":"x","reason":"too_large"}"#;
        assert_eq!(
            upload_error_message(413, too_large, video),
            "Videos can be up to 40 MB."
        );
        assert_eq!(
            upload_error_message(413, too_large, book),
            "EPUB files can be up to 20 MB."
        );
        // A quota 413 carries no reason.
        assert_eq!(
            upload_error_message(413, r#"{"error":"Quota exceeded"}"#, video),
            "Your storage is full."
        );
        assert_eq!(upload_error_message(413, "", book), "Your storage is full.");
        assert_eq!(
            upload_error_message(415, r#"{"reason":"media_type_disabled"}"#, video),
            "Video and EPUB uploads are switched off for now."
        );
        assert!(
            upload_error_message(415, r#"{"reason":"content_mismatch"}"#, book).contains("EPUB")
        );
        assert!(upload_error_message(415, "not json", video).contains("video"));
        assert!(
            upload_error_message(400, r#"{"reason":"bad_object_name"}"#, video).contains("clock")
        );
        assert_eq!(
            upload_error_message(500, "", video),
            "Upload failed (HTTP 500)."
        );
        assert_eq!(retry_delay_secs(None), 2);
        assert_eq!(retry_delay_secs(Some("3")), 3);
        assert_eq!(retry_delay_secs(Some("999")), 10);
        assert_eq!(retry_delay_secs(Some("0")), 2);
        assert_eq!(retry_delay_secs(Some("soon")), 2);
    }

    #[test]
    fn a_refused_file_says_what_was_wrong_with_it() {
        use super::upload_error_message;
        use crate::utils::attachment::kind_for_filename;
        let book = kind_for_filename("a.epub").unwrap();
        // The server's content check reads the same as the composer's own.
        assert!(
            upload_error_message(415, r#"{"reason":"content_mismatch"}"#, book)
                .contains("not a standard EPUB")
        );
        assert_eq!(
            upload_error_message(409, r#"{"reason":"upload_cancelled"}"#, book),
            "The upload was cancelled."
        );
        assert!(
            upload_error_message(401, r#"{"reason":"timestamp expired"}"#, book)
                .contains("too long")
        );
        assert!(upload_error_message(401, "", book).contains("Sign in again"));
        assert_eq!(
            upload_error_message(401, r#"{"reason":"payload hash mismatch"}"#, book),
            "The file changed while it was being uploaded. Choose it again."
        );
        assert!(
            upload_error_message(415, r#"{"reason":"encryption_required"}"#, book)
                .contains("end-to-end encrypted")
        );
    }

    /// No message starts with a status, which would have the pod made again.
    #[test]
    fn a_restricted_account_is_told_so() {
        use super::{
            put_error_message, sealed_upload_error_message, standing_message, upload_error_message,
        };
        use crate::utils::attachment::kind_for_filename;
        let video = kind_for_filename("a.mp4").unwrap();
        for (status, reason, text) in [
            (403, "account_sanctioned", "Your account is restricted"),
            (403, "pod_restricted", "cannot be changed now"),
            (403, "pod_not_remade", "when the restriction ends"),
            (503, "standing_unavailable", "Try again"),
        ] {
            let body = format!(r#"{{"error":"blocked","reason":"{reason}"}}"#);
            let said = standing_message(&body).unwrap();
            assert!(said.contains(text) && !said.starts_with("HTTP"), "{said}");
            assert_eq!(put_error_message(status, &body), said);
            assert_eq!(upload_error_message(status, &body, video), said);
            assert_eq!(sealed_upload_error_message(status, &body, None), said);
        }
        for other in ["", "Forbidden", r#"{"reason":"too_large"}"#] {
            assert_eq!(standing_message(other), None);
            assert!(put_error_message(403, other).starts_with("HTTP 403"));
        }
    }

    #[test]
    fn an_encrypted_upload_that_is_refused_says_why() {
        use super::sealed_upload_error_message as said;
        use crate::utils::attachment::kind_for_filename;
        let video = kind_for_filename("a.mp4");
        let too_large = r#"{"reason":"too_large"}"#;
        assert_eq!(said(413, too_large, video), "Videos can be up to 40 MB.");
        assert_eq!(said(413, too_large, None), "Pictures can be up to 5 MB.");
        assert_eq!(said(413, "", None), "Your storage is full.");
        // A worker from before ADR-2052 names no reason; nothing is ever sent
        // unencrypted instead.
        let old = r#"{"error":"Zone media accepts image/jpeg"}"#;
        assert!(said(415, old, None).contains("does not take encrypted attachments yet"));
        assert!(said(415, r#"{"reason":"media_type_disabled"}"#, video).contains("switched off"));
        assert!(said(403, "", None).contains("not allowed"));
    }

    #[test]
    fn a_file_is_hashed_in_chunks_that_cover_it_exactly() {
        use super::chunk_ranges;
        use sha2::{Digest, Sha256};
        let data: Vec<u8> = (0..10_007u32).map(|i| i as u8).collect();
        for (len, chunk) in [(0, 4), (1, 4), (4, 4), (5, 4), (10_007, 1000)] {
            let whole = &data[..len];
            let mut hasher = Sha256::new();
            let mut at = 0;
            for (start, end) in chunk_ranges(len as u64, chunk) {
                assert_eq!(start, at);
                assert!(end > start && end - start <= chunk);
                hasher.update(&whole[start as usize..end as usize]);
                at = end;
            }
            assert_eq!(at, len as u64);
            assert_eq!(hasher.finalize(), Sha256::digest(whole));
        }
    }

    #[test]
    fn long_stems_are_capped() {
        let long = format!("{}.jpg", "a".repeat(200));
        let name = pod_object_name(&long, "1");
        assert_eq!(name.len(), "1-".len() + 48 + ".jpg".len());
    }
}
