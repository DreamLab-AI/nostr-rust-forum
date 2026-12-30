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
/// is not available in wasm32-unknown-unknown. Each token has its own `nonce`
/// (see [`nip98_unsigned_event`]).
pub fn create_nip98_token(
    secret_key: &[u8; 32],
    url: &str,
    method: &str,
    body: Option<&[u8]>,
) -> Result<String, Nip98ClientError> {
    let now_secs = (Date::now() / 1000.0) as u64;
    let nonce = next_nonce();
    nostr_bbs_core::nip98::create_token_with_nonce(secret_key, url, method, body, now_secs, &nonce)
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

    /// Status from a signed GET, kept typed for read retry policies.
    #[error("HTTP {0}")]
    HttpStatus(u16),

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

/// Build an unsigned NIP-98 event, sign it through the supplied [`Signer`],
/// and return the base64-encoded `Authorization: Nostr <token>` payload.
///
/// Mirrors `nostr_bbs_core::nip98::create_token_at` but routes the signing
/// step through the Signer trait so non-PRF backends (NIP-07, hardware) can
/// participate, and adds a per-call `nonce` tag (see [`nip98_unsigned_event`]).
/// The timestamp comes from `js_sys::Date::now()`, so call this immediately
/// before sending the request.
pub async fn create_nip98_token_with_signer(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    body: Option<&[u8]>,
) -> Result<String, Nip98ClientError> {
    let now_secs = (Date::now() / 1000.0) as u64;
    sign_nip98_token(signer, url, method, body, now_secs, &next_nonce()).await
}

/// A nonce no other NIP-98 token from this document shares: the current time
/// in milliseconds and a per-document counter.
pub(crate) fn next_nonce() -> String {
    let nonce = NIP98_NONCE.with(|c| {
        let v = c.get().wrapping_add(1);
        c.set(v);
        v
    });
    format!("{}-{}", Date::now() as u64, nonce)
}

/// The unsigned NIP-98 event behind [`create_nip98_token_with_signer`].
///
/// Tags, in order: `u`, `method`, `nonce`, then `payload` (the lowercase hex
/// SHA-256 of `body`) exactly when `body` is `Some`, including an empty body.
/// The event has kind 27235 and empty content.
///
/// The nonce exists because two authed reads fired in the same second (e.g.
/// the admin Overview card and the Pending tab both GET
/// /api/admin/registrations on load) otherwise produce byte-identical events:
/// same `created_at` seconds, same tags, empty content, so an identical event
/// id, and a replay guard refuses the second. Verifiers read only `u`,
/// `method` and `payload` and ignore other tags.
pub fn nip98_unsigned_event(
    pubkey: &str,
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    created_at: u64,
    nonce: &str,
) -> UnsignedEvent {
    let payload_hex = body.map(|b| hex::encode(Sha256::digest(b)));
    unsigned_event_with_payload(
        pubkey,
        url,
        method,
        payload_hex.as_deref(),
        created_at,
        nonce,
    )
}

/// [`nip98_unsigned_event`] with the `payload` value already computed: the
/// one place the event is assembled, so a token for a body hashed by the
/// browser cannot differ in shape from one for a body hashed here.
fn unsigned_event_with_payload(
    pubkey: &str,
    url: &str,
    method: &str,
    payload_hex: Option<&str>,
    created_at: u64,
    nonce: &str,
) -> UnsignedEvent {
    let mut tags = vec![
        vec!["u".to_string(), url.to_string()],
        vec!["method".to_string(), method.to_string()],
        vec!["nonce".to_string(), nonce.to_string()],
    ];
    if let Some(hex) = payload_hex {
        tags.push(vec!["payload".to_string(), hex.to_string()]);
    }
    UnsignedEvent {
        pubkey: pubkey.to_string(),
        created_at,
        kind: HTTP_AUTH_KIND,
        tags,
        content: String::new(),
    }
}

/// Sign [`nip98_unsigned_event`] through `signer` and base64-encode the
/// signed event: the value that follows `Nostr ` in an `Authorization`
/// header.
///
/// Target-independent: `created_at` and `nonce` come from the caller, so this
/// runs in native tests as well as in the browser.
///
/// # Errors
///
/// [`Nip98ClientError::Signer`] when the signer refuses or fails, and
/// [`Nip98ClientError::TokenCreation`] if the signed event cannot be
/// serialised.
pub async fn sign_nip98_token(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    created_at: u64,
    nonce: &str,
) -> Result<String, Nip98ClientError> {
    let unsigned = nip98_unsigned_event(signer.public_key(), url, method, body, created_at, nonce);
    sign_and_encode(signer, unsigned).await
}

/// [`sign_nip98_token`] for a body that is already hashed: `payload_hex` is
/// the SHA-256 of the exact request body as 64 lower-case hex characters.
///
/// A large upload is hashed by the browser (`crypto.subtle.digest`) so its
/// bytes never enter wasm memory; the token is the one [`sign_nip98_token`]
/// would make for the same bytes.
///
/// # Errors
///
/// [`Nip98ClientError::TokenCreation`] when `payload_hex` is not a lower-case
/// SHA-256 digest (nothing is signed), otherwise as [`sign_nip98_token`].
pub async fn sign_nip98_token_for_hash(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    payload_hex: &str,
    created_at: u64,
    nonce: &str,
) -> Result<String, Nip98ClientError> {
    if !is_sha256_hex(payload_hex) {
        return Err(Nip98ClientError::TokenCreation(
            "payload hash is not 64 lower-case hex characters".into(),
        ));
    }
    let unsigned = unsigned_event_with_payload(
        signer.public_key(),
        url,
        method,
        Some(payload_hex),
        created_at,
        nonce,
    );
    sign_and_encode(signer, unsigned).await
}

/// [`create_nip98_token_with_signer`] for a body that is already hashed (see
/// [`sign_nip98_token_for_hash`]). The timestamp is taken here, so call this
/// immediately before sending the request.
pub async fn create_nip98_token_with_signer_hash(
    signer: &dyn Signer,
    url: &str,
    method: &str,
    payload_hex: &str,
) -> Result<String, Nip98ClientError> {
    let now_secs = (Date::now() / 1000.0) as u64;
    sign_nip98_token_for_hash(signer, url, method, payload_hex, now_secs, &next_nonce()).await
}

/// Whether `s` is a SHA-256 digest as lower-case hex (64 characters).
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Sign `unsigned` and base64-encode the signed event.
async fn sign_and_encode(
    signer: &dyn Signer,
    unsigned: UnsignedEvent,
) -> Result<String, Nip98ClientError> {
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
        return Err(Nip98ClientError::HttpStatus(status));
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
    use futures::executor::block_on;
    use nostr_bbs_core::keys::{Keypair, SecretKey};
    use nostr_bbs_core::signer::PrfSigner;

    const URL: &str = "https://pod.example/pods/x/media/zones/z/1700000000000-00af-a.epub";
    const AT: u64 = 1_700_000_000;

    fn signer() -> PrfSigner {
        let secret = SecretKey::from_bytes([7; 32]).unwrap();
        let public = secret.public_key();
        PrfSigner::new(Keypair { secret, public })
    }

    /// The upload path signs a digest it was given; the pod verifies the body
    /// it received. Checked with the verifier the workers run.
    #[test]
    fn a_token_for_a_digest_verifies_against_the_body_it_was_taken_from() {
        // FIPS 180-2 test vector: SHA-256("abc").
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let s = signer();
        let token = block_on(sign_nip98_token_for_hash(&s, URL, "PUT", digest, AT, "n")).unwrap();
        let header = format!("Nostr {token}");
        let verify = |url: &str, body: &[u8]| {
            nostr_bbs_core::nip98::verify_token_at(&header, url, "PUT", Some(body), AT)
        };
        let ok = verify(URL, b"abc").unwrap();
        assert_eq!(ok.pubkey, s.public_key());
        assert_eq!(ok.payload_hash.as_deref(), Some(digest));
        assert!(verify(URL, b"abd").is_err(), "another body");
        assert!(verify(&format!("{URL}x"), b"abc").is_err(), "another URL");
    }

    #[test]
    fn digest_and_body_tokens_sign_the_same_event() {
        let of_body = nip98_unsigned_event("pk", URL, "PUT", Some(b"abc"), AT, "n");
        let hex = hex::encode(Sha256::digest(b"abc"));
        let of_hash = unsigned_event_with_payload("pk", URL, "PUT", Some(&hex), AT, "n");
        assert_eq!(of_body.tags, of_hash.tags);
        assert_eq!(of_body.kind, of_hash.kind);
    }

    #[test]
    fn a_retry_with_a_new_nonce_is_a_new_event() {
        let (s, hex) = (signer(), "0f".repeat(32));
        let t = |n: &str| {
            let token = block_on(sign_nip98_token_for_hash(&s, URL, "PUT", &hex, AT, n)).unwrap();
            let json = BASE64.decode(token).unwrap();
            serde_json::from_slice::<serde_json::Value>(&json).unwrap()["id"].clone()
        };
        assert_ne!(t("1"), t("2"), "the replay guard refuses a repeated id");
    }

    #[test]
    fn only_a_lower_case_sha256_digest_is_signed() {
        for bad in [
            "0F".repeat(32),
            "0f".repeat(31),
            "zz".repeat(32),
            String::new(),
        ] {
            let r = block_on(sign_nip98_token_for_hash(
                &signer(),
                URL,
                "PUT",
                &bad,
                AT,
                "n",
            ));
            assert!(
                matches!(r, Err(Nip98ClientError::TokenCreation(_))),
                "{bad}"
            );
        }
    }
}
