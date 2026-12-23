//! NIP-46 messages: the JSON inside, and the kind-24133 event around it.
//!
//! The encryption is NIP-44 version 2, from `nostr-bbs-core` over the `nostr`
//! crate. The JSON types are read here rather than with `nostr`'s own enum
//! because that enum fails to parse a method it does not know, and a signer
//! must be able to name what it refuses.

use nostr_bbs_core::{nip44, verify_event_strict, NostrEvent, UnsignedEvent};
use serde::{Deserialize, Serialize};

use crate::keys::TransportKey;
use crate::policy::{is_hex32, KIND_REMOTE_SIGNING};
use crate::Error;

/// How far a message's own `created_at` may lie from this machine's clock.
pub const MESSAGE_WINDOW_SECS: u64 = 300;
/// Longest encrypted message read.
pub(crate) const MAX_MESSAGE_BYTES: usize = 128 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;

/// A client's request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Chosen by the client; the response repeats it.
    pub id: String,
    /// The method name, as sent.
    pub method: String,
    /// The parameters, all strings.
    #[serde(default)]
    pub params: Vec<String>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The parameters can hold a connection secret.
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &self.params.len())
            .finish()
    }
}

/// The signer's response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    /// The request's id.
    pub id: String,
    /// The result, if it succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// The error, if it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    /// A successful response.
    pub fn ok(id: &str, result: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            result: Some(result.into()),
            error: None,
        }
    }

    /// A refusal.
    pub fn error(id: &str, error: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            result: None,
            error: Some(error.into()),
        }
    }
}

/// Check the outside of a message addressed to `me`: kind, address, time, size
/// and signature. Decrypts nothing.
///
/// # Errors
///
/// A short reason. The sender learns nothing.
pub fn check_envelope(event: &NostrEvent, me: &str, now: u64) -> Result<(), &'static str> {
    if event.kind != KIND_REMOTE_SIGNING {
        return Err("not a signing message");
    }
    let mut to = event
        .tags
        .iter()
        .filter(|t| t.first().is_some_and(|n| n == "p"));
    if to.next().and_then(|t| t.get(1)).map(String::as_str) != Some(me) || to.next().is_some() {
        return Err("not addressed to this signer alone");
    }
    if now.abs_diff(event.created_at) > MESSAGE_WINDOW_SECS {
        return Err("stale");
    }
    if event.content.len() > MAX_MESSAGE_BYTES {
        return Err("too large");
    }
    if !is_hex32(&event.id) || !is_hex32(&event.pubkey) {
        return Err("ids are not canonical");
    }
    verify_event_strict(event).map_err(|_| "bad signature")
}

/// Decrypt a message whose envelope passed [`check_envelope`].
///
/// # Errors
///
/// If it does not decrypt under NIP-44 or is not a message of type `T`.
pub fn open<T: for<'de> Deserialize<'de>>(
    event: &NostrEvent,
    key: &TransportKey,
) -> Result<T, &'static str> {
    let mut sender = [0u8; 32];
    hex::decode_to_slice(&event.pubkey, &mut sender).map_err(|_| "bad sender")?;
    let text =
        nip44::decrypt(key.secret(), &sender, &event.content).map_err(|_| "does not decrypt")?;
    serde_json::from_str(&text).map_err(|_| "not a NIP-46 message")
}

/// Encrypt a message to `to` and sign the kind-24133 event that carries it.
///
/// # Errors
///
/// If the recipient key is unusable or encryption fails.
pub fn seal<T: Serialize>(
    message: &T,
    to: &str,
    key: &TransportKey,
    now: u64,
) -> Result<NostrEvent, Error> {
    let mut recipient = [0u8; 32];
    hex::decode_to_slice(to, &mut recipient)
        .map_err(|_| Error::Invalid("the recipient key is not hex".into()))?;
    let text =
        serde_json::to_string(message).map_err(|e| Error::Invalid(format!("message: {e}")))?;
    let content = nip44::encrypt(key.secret(), &recipient, &text)
        .map_err(|e| Error::Key(format!("encrypt: {e}")))?;
    key.sign(UnsignedEvent {
        pubkey: key.pubkey().to_owned(),
        created_at: now,
        kind: KIND_REMOTE_SIGNING,
        tags: vec![vec!["p".into(), to.to_owned()]],
        content,
    })
}

/// Whether a request id can be logged and echoed.
pub(crate) fn usable_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_REQUEST_ID_BYTES && !crate::show::hides_something(id)
}
