//! Client-side NIP-98 HTTP Auth token creation and authenticated fetch.
//!
//! Wraps `nostr_bbs_core::create_nip98_token` for WASM usage with `js_sys::Date`
//! timestamps (since `SystemTime::now()` is not available in wasm32).
//!
//! ## Two paths
//!
//! - The original `fetch_with_nip98_post` takes a 32-byte secret key and
//!   only supports the PRF/local-key signing path.
//! - The Sprint v11 `fetch_with_nip98_{post,get}_signer` take any
//!   [`nostr_bbs_core::signer::Signer`] (PRF, NIP-07, future hardware bunkers)
//!   and route signing through the trait. They build the unsigned NIP-98
//!   event in-process, hand it to `signer.sign_event()`, then base64-encode
//!   the returned signed event.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use js_sys::Date;
use sha2::{Digest, Sha256};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::window;

use nostr_bbs_core::signer::Signer;
use nostr_bbs_core::UnsignedEvent;

/// NIP-98 HTTP Auth event kind.
const HTTP_AUTH_KIND: u64 = 27235;

/// Create a NIP-98 authorization token (base64-encoded signed event).
///
/// Uses `js_sys::Date::now()` for the timestamp since `SystemTime::now()`
/// is not available in wasm32-unknown-unknown.
pub fn create_nip98_token(
    secret_key: &[u8; 32],
    url: &str,
    method: &str,
    body: Option<&[u8]>,
) -> Result<String, Nip98ClientError> {
    let now_secs = (Date::now() / 1000.0) as u64;
    nostr_bbs_core::nip98::create_token_at(secret_key, url, method, body, now_secs)
        .map_err(|e| Nip98ClientError::TokenCreation(e.to_string()))
}

/// Fetch a URL with a NIP-98 `Authorization: Nostr <token>` header.
///
/// This is a convenience wrapper for POST requests with JSON body.
/// Signs the request body for the payload hash tag.
pub async fn fetch_with_nip98_post(
    url: &str,
    json_body: &str,
    secret_key: &[u8; 32],
) -> Result<String, Nip98ClientError> {
    let body_bytes = json_body.as_bytes();
    let token = create_nip98_token(secret_key, url, "POST", Some(body_bytes))?;
    let auth_header = format!("Nostr {token}");

    let win = window().ok_or(Nip98ClientError::NoBrowser)?;

    let init = web_sys::RequestInit::new();
    init.set_method("POST");

    let headers = web_sys::Headers::new().map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    headers
        .set("Authorization", &auth_header)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    init.set_headers(&headers);
    init.set_body(&wasm_bindgen::JsValue::from_str(json_body));

    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp_val = JsFuture::from(win.fetch_with_request(&request))
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| Nip98ClientError::Fetch("Not a Response".into()))?;

    if !resp.ok() {
        let status = resp.status();
        if let Ok(text_promise) = resp.text() {
            if let Ok(text) = JsFuture::from(text_promise).await {
                if let Some(s) = text.as_string() {
                    return Err(Nip98ClientError::ServerError(format!("HTTP {status}: {s}")));
                }
            }
        }
        return Err(Nip98ClientError::ServerError(format!("HTTP {status}")));
    }

    let text_promise = resp
        .text()
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    let text = JsFuture::from(text_promise)
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    text.as_string()
        .ok_or_else(|| Nip98ClientError::Fetch("Response body not a string".into()))
}

#[derive(Debug, thiserror::Error)]
pub enum Nip98ClientError {
    #[error("No browser environment")]
    NoBrowser,

    #[error("Token creation failed: {0}")]
    TokenCreation(String),

    #[error("Fetch error: {0}")]
    Fetch(String),

    #[error("Server error: {0}")]
    ServerError(String),

    /// The configured Signer rejected or failed to sign the event.
    #[error("Signer error: {0}")]
    Signer(String),
}

// ---------------------------------------------------------------------------
// Sprint v11 — Signer-trait-based NIP-98
//
// These variants accept any `&dyn Signer` (PRF, NIP-07, hardware bunkers)
// instead of raw private-key bytes. The unsigned NIP-98 event is built here,
// signed by the trait object, then base64-encoded into the Authorization
// header.
//
// The Signer trait is `?Send` (single-threaded WASM) and async, so these
// fns are also async and must be awaited from a `spawn_local`-style task.
// ---------------------------------------------------------------------------

// Monotonic per-document counter so two NIP-98 tokens minted in the same second
// never share an event id. WASM is single-threaded, so a `Cell` is sufficient.
thread_local! {
    static NIP98_NONCE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Build the unsigned NIP-98 event for `url` and `method`: `u`, `method` and a
/// uniqueness `nonce` tag, plus a `payload` tag when `payload_hex` is given.
///
/// Pure (the clock and nonce are arguments), so the bytes and hash variants of
/// the token functions are testable to produce the same event.
pub(crate) fn build_unsigned_nip98(
    pubkey: &str,
    url: &str,
    method: &str,
    payload_hex: Option<&str>,
    now_secs: u64,
    nonce: &str,
) -> UnsignedEvent {
    let mut tags = vec![
        vec!["u".to_string(), url.to_string()],
        vec!["method".to_string(), method.to_string()],
    ];
    // Uniqueness nonce. Two authed reads fired in the same second (e.g. the admin
    // Overview card and the Pending tab both GET /api/admin/registrations on load)
    // otherwise produce byte-identical NIP-98 events — same created_at seconds,
    // same tags, empty content → identical event id → the worker's NIP-98 replay
    // guard 401s the duplicate, blanking the data until a manual refresh. A
    // per-call nonce makes each token's id unique; extra tags are ignored by
    // NIP-98 validators (they only read `u`, `method`, and `payload`).
    tags.push(vec!["nonce".to_string(), nonce.to_string()]);
    if let Some(hex) = payload_hex {
        tags.push(vec!["payload".to_string(), hex.to_string()]);
    }
    UnsignedEvent {
        pubkey: pubkey.to_string(),
        created_at: now_secs,
        kind: HTTP_AUTH_KIND,
        tags,
        content: String::new(),
    }
}

/// Lower-case hex SHA-256 of `bytes` (the NIP-98 `payload` tag value).
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Whether `s` is a SHA-256 digest as lower-case hex (64 characters).
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Build an unsigned NIP-98 event, sign it through the supplied [`Signer`],
/// and return the base64-encoded `Authorization: Nostr <token>` payload.
///
/// Mirrors `nostr_bbs_core::nip98::create_token_at` but routes the signing
/// step through the Signer trait so non-PRF backends (NIP-07, hardware) can
/// participate. The `payload` tag is the SHA-256 of `body` when one is given.
pub async fn create_nip98_token_with_signer(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    body: Option<&[u8]>,
) -> Result<String, Nip98ClientError> {
    let payload_hex = body.map(sha256_hex);
    create_nip98_token_with_signer_hash(signer, url, method, payload_hex.as_deref()).await
}

/// [`create_nip98_token_with_signer`] for a body that is already hashed: the
/// caller passes the lower-case hex SHA-256 of the body (or `None` for none).
///
/// A large upload is hashed by the browser (`crypto.subtle.digest`) so its
/// bytes never enter the wasm heap. A value that is not 64 lower-case hex
/// characters is refused rather than signed.
pub async fn create_nip98_token_with_signer_hash(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    payload_hex: Option<&str>,
) -> Result<String, Nip98ClientError> {
    if let Some(hex) = payload_hex {
        if !is_sha256_hex(hex) {
            return Err(Nip98ClientError::TokenCreation(
                "payload hash is not 64 lower-case hex characters".into(),
            ));
        }
    }
    let now_secs = (Date::now() / 1000.0) as u64;
    let nonce = NIP98_NONCE.with(|c| {
        let v = c.get().wrapping_add(1);
        c.set(v);
        v
    });
    let unsigned = build_unsigned_nip98(
        signer.public_key(),
        url,
        method,
        payload_hex,
        now_secs,
        &format!("{}-{}", Date::now() as u64, nonce),
    );

    let signed = signer
        .sign_event(unsigned)
        .await
        .map_err(|e| Nip98ClientError::Signer(e.to_string()))?;

    let json = serde_json::to_string(&signed)
        .map_err(|e| Nip98ClientError::TokenCreation(e.to_string()))?;
    Ok(BASE64.encode(json.as_bytes()))
}

/// POST a JSON body to `url` with NIP-98 auth via the supplied Signer.
///
/// Drop-in replacement for [`fetch_with_nip98_post`] that works for any
/// [`Signer`] backend, not just PRF-derived raw keys.
pub async fn fetch_with_nip98_post_signer(
    url: &str,
    json_body: &str,
    signer: &dyn Signer,
) -> Result<String, Nip98ClientError> {
    let body_bytes = json_body.as_bytes();
    let token = create_nip98_token_with_signer(signer, url, "POST", Some(body_bytes)).await?;
    let auth_header = format!("Nostr {token}");

    let win = window().ok_or(Nip98ClientError::NoBrowser)?;

    let init = web_sys::RequestInit::new();
    init.set_method("POST");

    let headers = web_sys::Headers::new().map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    headers
        .set("Authorization", &auth_header)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    init.set_headers(&headers);
    init.set_body(&wasm_bindgen::JsValue::from_str(json_body));

    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp_val = JsFuture::from(win.fetch_with_request(&request))
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| Nip98ClientError::Fetch("Not a Response".into()))?;

    if !resp.ok() {
        let status = resp.status();
        if let Ok(text_promise) = resp.text() {
            if let Ok(text) = JsFuture::from(text_promise).await {
                if let Some(s) = text.as_string() {
                    return Err(Nip98ClientError::ServerError(format!("HTTP {status}: {s}")));
                }
            }
        }
        return Err(Nip98ClientError::ServerError(format!("HTTP {status}")));
    }

    let text_promise = resp
        .text()
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    let text = JsFuture::from(text_promise)
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    text.as_string()
        .ok_or_else(|| Nip98ClientError::Fetch("Response body not a string".into()))
}

/// GET `url` with NIP-98 auth via the supplied Signer.
///
/// Works for any [`Signer`] backend (PRF, NIP-07, hardware bunkers).
pub async fn fetch_with_nip98_get_signer(
    url: &str,
    signer: &dyn Signer,
) -> Result<String, Nip98ClientError> {
    let token = create_nip98_token_with_signer(signer, url, "GET", None).await?;
    let auth_header = format!("Nostr {token}");

    let win = window().ok_or(Nip98ClientError::NoBrowser)?;

    let init = web_sys::RequestInit::new();
    init.set_method("GET");

    let headers = web_sys::Headers::new().map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    headers
        .set("Authorization", &auth_header)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    init.set_headers(&headers);

    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp_val = JsFuture::from(win.fetch_with_request(&request))
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| Nip98ClientError::Fetch("Not a Response".into()))?;

    if !resp.ok() {
        let status = resp.status();
        return Err(Nip98ClientError::ServerError(format!("HTTP {status}")));
    }

    let text_promise = resp
        .text()
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;
    let text = JsFuture::from(text_promise)
        .await
        .map_err(|e| Nip98ClientError::Fetch(format!("{e:?}")))?;

    text.as_string()
        .ok_or_else(|| Nip98ClientError::Fetch("Response body not a string".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK: &str = "75876d9075c15bda6d724511ab9edcaabd53ebfa69ace15f918527e89e077968";
    const URL: &str = "https://pod.example/pods/x/media/zones/z/1-0000-a.mp4";

    /// Two signed tokens never match byte for byte (`created_at`, the nonce and
    /// the Schnorr signature all vary), so "the same token" is the same
    /// unsigned event: the bytes variant hashes with [`sha256_hex`] and then
    /// takes the hash variant's path, so an event built from the digest of the
    /// bytes equals one built from the literal published digest.
    #[test]
    fn hash_variant_builds_the_event_the_bytes_variant_does() {
        // FIPS 180-2 test vector: SHA-256("abc").
        let published = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex(b"abc"), published);
        let via_bytes = build_unsigned_nip98(
            PK,
            URL,
            "PUT",
            Some(&sha256_hex(b"abc")),
            1_700_000_000,
            "n-1",
        );
        let via_hash = build_unsigned_nip98(PK, URL, "PUT", Some(published), 1_700_000_000, "n-1");
        assert_eq!(
            serde_json::to_string(&via_bytes).unwrap(),
            serde_json::to_string(&via_hash).unwrap()
        );
        assert!(via_hash
            .tags
            .iter()
            .any(|t| t == &vec!["payload".to_string(), published.to_string()]));
    }

    #[test]
    fn payload_tag_is_present_only_with_a_hash() {
        let with = build_unsigned_nip98(PK, URL, "PUT", Some(&"ab".repeat(32)), 1, "n");
        let without = build_unsigned_nip98(PK, URL, "GET", None, 1, "n");
        assert!(with.tags.iter().any(|t| t[0] == "payload"));
        assert!(!without.tags.iter().any(|t| t[0] == "payload"));
        assert_eq!(with.kind, 27235);
        assert_eq!(with.tags[0], vec!["u", URL]);
        assert_eq!(with.tags[1], vec!["method", "PUT"]);
        assert_eq!(with.content, "");
    }

    #[test]
    fn only_lower_case_sha256_hex_is_signed() {
        assert!(is_sha256_hex(&"0f".repeat(32)));
        assert!(!is_sha256_hex(&"0F".repeat(32)));
        assert!(!is_sha256_hex(&"0f".repeat(31)));
        assert!(!is_sha256_hex(&"zz".repeat(32)));
        assert!(!is_sha256_hex(""));
    }
}
