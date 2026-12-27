//! NIP-59 Gift Wrap: Triple-layered encrypted direct messages.
//!
//! Creates three layers of indirection to protect DM metadata:
//!
//! 1. **Rumor** (kind 14) — unsigned event with the actual message content
//! 2. **Seal** (kind 13) — NIP-44 encrypts the rumor, signed by the sender
//! 3. **Gift Wrap** (kind 1059) — NIP-44 encrypts the seal with a throwaway key
//!
//! The outer gift wrap reveals only the recipient (needed for relay routing) and
//! a throwaway pubkey. The sender's identity is hidden inside the encrypted seal.

use crate::event::{sign_event, verify_event_strict, NostrEvent, UnsignedEvent};
use crate::keys::generate_keypair;
use crate::nip04;
use crate::nip44;
use k256::schnorr::SigningKey;
use nostr::Kind;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

// ── Constants ────────────────────────────────────────────────────────────────

/// Maximum random offset for timestamp obfuscation: 48 hours in seconds.
const TIMESTAMP_JITTER_SECS: u32 = 172_800;

/// Nostr kind for Rumor (unsigned DM content).
const KIND_RUMOR: u64 = 14;

/// Nostr kind for Seal (encrypted rumor, signed by sender).
const KIND_SEAL: u64 = 13;

/// Nostr kind for Gift Wrap (encrypted seal, signed by throwaway key).
pub const KIND_GIFT_WRAP: u64 = 1059;

// ── Error type ───────────────────────────────────────────────────────────────

/// Errors that can occur during gift-wrap creation or unwrapping.
#[derive(Debug, Error)]
pub enum GiftWrapError {
    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// NIP-44 encryption failed.
    #[error("encryption error: {0}")]
    Encryption(String),

    /// NIP-44 decryption failed.
    #[error("decryption error: {0}")]
    Decryption(String),

    /// The event kind does not match what was expected.
    #[error("invalid event kind: expected {expected}, got {actual}")]
    InvalidKind {
        /// The kind that was expected.
        expected: u64,
        /// The kind that was found.
        actual: u64,
    },

    /// Failed to parse a hex-encoded public key.
    #[error("invalid public key: {0}")]
    InvalidPubkey(String),

    /// Key generation or signing failed.
    #[error("key error: {0}")]
    KeyError(String),

    /// The inner event structure is malformed.
    #[error("parse error: {0}")]
    ParseError(String),

    /// The decrypted seal's id/signature failed verification. NIP-59 requires
    /// the seal (kind 13) to be signed by the sender; an unverified seal lets
    /// an attacker forge the `sender_pubkey`.
    #[error("seal verification failed: {0}")]
    SealVerification(String),

    /// The outer gift wrap's own id/signature failed verification. The wrap
    /// is signed by a throwaway key, so this proves nothing about the sender,
    /// but an event that is not even self-consistent is not a NIP-59 wrap and
    /// is refused before any decryption runs.
    #[error("gift wrap verification failed: {0}")]
    WrapVerification(String),

    /// The rumor's author does not match the verified seal signer. NIP-59
    /// binds `rumor.pubkey == seal.pubkey`; a mismatch means the inner author
    /// is attacker-controlled independent of who signed the seal.
    #[error("author mismatch: rumor pubkey {rumor} != seal pubkey {seal}")]
    AuthorMismatch {
        /// The pubkey claimed inside the rumor.
        rumor: String,
        /// The verified pubkey that signed the seal.
        seal: String,
    },
}

// ── Output types ─────────────────────────────────────────────────────────────

/// The rumor kinds a NIP-17 profile accepts inside a gift wrap.
///
/// NIP-17 chat is more than kind 14: reactions (kind 7), deletions (kind 5) and
/// file messages (kind 15) travel in the same wrap. [`unwrap_gift`] and
/// [`unwrap_gift_with_signer`] accept exactly these four; a rumor of any other
/// kind is refused as [`GiftWrapError::InvalidKind`] (use
/// [`unwrap_gift_kind`] for an application kind such as poker's 20779).
///
/// # Invariant: unwrapping authenticates, it never authorises
///
/// A successful generic unwrap proves the wrap and seal verified and that the
/// rumor is one of these four kinds. It does not mean the caller should act on
/// the rumor: a kind-5 rumor is a *request* to delete, a kind-7 a reaction. Every
/// consumer checks [`UnwrappedGift::rumor_kind`] before interpreting content,
/// and a consumer that only ever expects one kind calls [`unwrap_gift_kind`]
/// with that kind so the check cannot be forgotten. The `actual` field of
/// `InvalidKind` is the rumor's kind number, which is derived from plaintext;
/// no error carries rumor content.
///
/// # Example
///
/// ```
/// use nostr_bbs_core::gift_wrap::RumorKind;
///
/// assert_eq!(RumorKind::from_kind(14), Some(RumorKind::Chat));
/// assert_eq!(RumorKind::from_kind(7), Some(RumorKind::Reaction));
/// assert_eq!(RumorKind::from_kind(5), Some(RumorKind::Deletion));
/// assert_eq!(RumorKind::from_kind(15), Some(RumorKind::File));
/// assert_eq!(RumorKind::from_kind(1), None);
/// assert_eq!(RumorKind::File.kind(), 15);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RumorKind {
    /// Kind 14, a private chat message.
    Chat,
    /// Kind 7, a reaction (NIP-25).
    Reaction,
    /// Kind 5, an event deletion request (NIP-09).
    Deletion,
    /// Kind 15, a file message (NIP-17).
    File,
}

/// NIP-17 kind 15 (file message); `nostr` 0.44 has no named constant for it.
const KIND_FILE_MESSAGE: u16 = 15;

impl RumorKind {
    /// Classify a raw rumor kind, or `None` if NIP-17 does not carry it.
    pub fn from_kind(kind: u64) -> Option<Self> {
        let kind = Kind::from(u16::try_from(kind).ok()?);
        if kind == Kind::PrivateDirectMessage {
            Some(Self::Chat)
        } else if kind == Kind::Reaction {
            Some(Self::Reaction)
        } else if kind == Kind::EventDeletion {
            Some(Self::Deletion)
        } else if kind == Kind::from(KIND_FILE_MESSAGE) {
            Some(Self::File)
        } else {
            None
        }
    }

    /// The Nostr kind number of this rumor type.
    pub fn kind(self) -> u64 {
        u64::from(
            match self {
                Self::Chat => Kind::PrivateDirectMessage,
                Self::Reaction => Kind::Reaction,
                Self::Deletion => Kind::EventDeletion,
                Self::File => Kind::from(KIND_FILE_MESSAGE),
            }
            .as_u16(),
        )
    }
}

/// The result of unwrapping a gift-wrapped event, exposing all three layers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnwrappedGift {
    /// The sender's real public key (from the seal's pubkey field).
    pub sender_pubkey: String,
    /// The inner rumor (kind 14) containing the actual message.
    pub rumor: UnsignedEvent,
    /// The intermediate seal (kind 13).
    pub seal: NostrEvent,
}

impl UnwrappedGift {
    /// The rumor's NIP-17 type, or `None` when it was unwrapped with an
    /// explicit application kind ([`unwrap_gift_kind`]) that NIP-17 does not
    /// define.
    ///
    /// # Example
    ///
    /// ```
    /// use nostr_bbs_core::gift_wrap::{gift_wrap_kind, unwrap_gift, RumorKind};
    /// use nostr_bbs_core::generate_keypair;
    ///
    /// let (a, b) = (generate_keypair().unwrap(), generate_keypair().unwrap());
    /// let wrap = gift_wrap_kind(a.secret.as_bytes(), &a.public.to_hex(), &b.public.to_hex(), 7, "+").unwrap();
    /// let got = unwrap_gift(&wrap, b.secret.as_bytes()).unwrap();
    /// assert_eq!(got.rumor_kind(), Some(RumorKind::Reaction));
    /// ```
    pub fn rumor_kind(&self) -> Option<RumorKind> {
        RumorKind::from_kind(self.rumor.kind)
    }
}

// ── Timestamp helpers ────────────────────────────────────────────────────────

/// Get the current Unix timestamp in seconds, platform-aware.
fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_secs()
    }
}

/// Generate a randomized timestamp within +/- TIMESTAMP_JITTER_SECS of now.
///
/// Uses `getrandom` to produce a random offset, then randomly adds or subtracts
/// it from the current time. This prevents timing correlation attacks.
fn randomized_timestamp() -> u64 {
    let now = now_secs();

    // Get 5 random bytes: 4 for offset magnitude, 1 for direction
    let mut rand_bytes = [0u8; 5];
    getrandom::getrandom(&mut rand_bytes).expect("getrandom for timestamp jitter");

    let offset_raw =
        u32::from_le_bytes([rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3]]);
    let offset = (offset_raw % TIMESTAMP_JITTER_SECS) as u64;

    // PAST ONLY — never the future.
    //
    // This used to pick a direction from `rand_bytes[4] & 1`, jittering
    // symmetrically about `now`. NIP-59 specifies backdating for a reason
    // beyond metadata hygiene: the wrap's `created_at` is the ONLY timestamp a
    // relay can see (the seal's is inside the ciphertext), and relays routinely
    // refuse events dated more than a few minutes ahead — strfry's
    // `max_created_at` being the common example. A coin-flip direction meant
    // roughly HALF of all outbound DMs were stamped up to two days in the
    // future and silently dropped at admission, with the sender seeing a
    // perfectly normal optimistic bubble.
    //
    // Clients also assume backdating when they widen a realtime `since` window
    // to catch live wraps (see the forum client's `GIFT_WRAP_LOOKBACK_SECS`);
    // a future-stamped wrap defeats that too.
    //
    // `rand_bytes` stays 5 bytes wide so the draw is unchanged in shape; the
    // fifth is simply no longer consulted.
    now.saturating_sub(offset)
}

// ── Hex helpers ──────────────────────────────────────────────────────────────

/// Decode a 64-char hex string into a 32-byte array.
fn hex_to_32(hex_str: &str) -> Result<[u8; 32], GiftWrapError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| GiftWrapError::InvalidPubkey(format!("hex decode: {e}")))?;
    if bytes.len() != 32 {
        return Err(GiftWrapError::InvalidPubkey(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

// ── Layer 1: Rumor ───────────────────────────────────────────────────────────

/// Error text for every parse failure on the unwrap path.
///
/// Fixed strings on purpose: serde's type errors quote the offending value
/// (`invalid type: string "..."`), so passing them through would copy
/// decrypted bytes into whatever log line the caller writes. The variant
/// says which layer failed; nothing says what was in it.
const SEAL_PARSE: &str = "seal JSON malformed";
const RUMOR_PARSE: &str = "rumor JSON malformed";
const WRAP_DECRYPT: &str = "gift wrap layer";
const SEAL_DECRYPT: &str = "seal layer";

/// Parse the decrypted seal content as the rumor.
///
/// Only the NIP-01 fields of an unsigned event are read. Anything else the
/// JSON carries is ignored: the `id` our own seals add (see
/// [`rumor_json_with_id`]) and, deliberately, a `sig` from a client that
/// signs its rumors against NIP-59. The relay admits wraps from clients this
/// workspace does not control, and a wrap already stored must keep opening,
/// so a signed rumor is tolerated rather than refused. The author binding
/// (`rumor.pubkey == seal.pubkey`) is what protects the recipient, and it is
/// enforced regardless.
fn parse_unsigned_rumor(rumor_json: &str) -> Result<UnsignedEvent, &'static str> {
    serde_json::from_str(rumor_json).map_err(|_| RUMOR_PARSE)
}

/// Create an unsigned Rumor event (kind 14) containing the DM content.
///
/// The rumor uses the sender's real pubkey and a real timestamp. It is never
/// published directly — it exists only inside an encrypted seal.
///
/// # Arguments
/// * `sender_pubkey` - 64-char hex sender pubkey
/// * `recipient_pubkey` - 64-char hex recipient pubkey (used in `p` tag)
/// * `content` - The plaintext message
pub fn create_rumor(sender_pubkey: &str, recipient_pubkey: &str, content: &str) -> UnsignedEvent {
    create_rumor_kind(sender_pubkey, recipient_pubkey, KIND_RUMOR, content)
}

/// Create an unsigned rumor of any kind: the same envelope as
/// [`create_rumor`] with the caller's kind in place of the DM kind. An
/// application protocol carried over gift wraps (the poker table's kind
/// 20779, for one) uses this so a DM inbox, which accepts only kind 14,
/// never shows its traffic.
pub fn create_rumor_kind(
    sender_pubkey: &str,
    recipient_pubkey: &str,
    kind: u64,
    content: &str,
) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: sender_pubkey.to_string(),
        created_at: now_secs(),
        kind,
        tags: vec![vec!["p".to_string(), recipient_pubkey.to_string()]],
        content: content.to_string(),
    }
}

/// The rumor as the JSON a seal carries: the unsigned event plus its NIP-01
/// `id` (hex sha256 of the canonical array form, [`crate::event::compute_event_id`]),
/// never a `sig`.
///
/// NIP-01 fixes the id through its array serialisation, so the id never
/// depended on the build. The plaintext did: it used to be built as a
/// `serde_json::Value` with `id` inserted, and where `id` landed depended on
/// whether `serde_json/preserve_order` was unified into the build. It is now
/// serialised through a fixed struct in rust-nostr's `UnsignedEvent` field
/// order (`id, pubkey, created_at, kind, tags, content`), so the bytes are
/// the same in every build and equal to what rust-nostr writes for the same
/// rumor (FORUM-RUMOR-KEY-ORDER).
pub fn rumor_json_with_id(rumor: &UnsignedEvent) -> Result<String, GiftWrapError> {
    #[derive(Serialize)]
    struct RumorWire<'a> {
        id: String,
        pubkey: &'a str,
        created_at: u64,
        kind: u64,
        tags: &'a [Vec<String>],
        content: &'a str,
    }
    let wire = RumorWire {
        id: hex::encode(crate::event::compute_event_id(rumor)),
        pubkey: &rumor.pubkey,
        created_at: rumor.created_at,
        kind: rumor.kind,
        tags: &rumor.tags,
        content: &rumor.content,
    };
    serde_json::to_string(&wire).map_err(|e| GiftWrapError::Serialization(e.to_string()))
}

// ── Layer 2: Seal ────────────────────────────────────────────────────────────

/// Seal a rumor by NIP-44-encrypting it and signing with the sender's key.
///
/// Produces a kind 13 event with:
/// - Randomized timestamp (now +/- 48h)
/// - Empty tags (no metadata leak)
/// - Content: NIP-44 encrypted JSON of the rumor
/// - Signed by the sender's real key
///
/// # Arguments
/// * `rumor` - The unsigned rumor event to seal
/// * `sender_sk` - 32-byte sender secret key
/// * `recipient_pk` - 32-byte recipient x-only public key
pub fn seal_rumor(
    rumor: &UnsignedEvent,
    sender_sk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> Result<NostrEvent, GiftWrapError> {
    // Serialize the rumor to JSON WITH its NIP-01 id. A NIP-59 rumor is an
    // unsigned event: it carries `id` (so a recipient can dedup on it and
    // cross-implementation readers such as nostr-tools, which key on
    // `rumor.id`, treat it as a real message) but no `sig`. Serialising the
    // bare template without `id` made every kit-originated DM look like a
    // duplicate to JunkieJarvis's dedup and it was dropped silently.
    let rumor_json = rumor_json_with_id(rumor)?;

    // NIP-44 encrypt: sender → recipient
    let encrypted = nip44::encrypt(sender_sk, recipient_pk, &rumor_json)
        .map_err(|e| GiftWrapError::Encryption(e.to_string()))?;

    // Build the signing key to derive the sender pubkey
    let signing_key = SigningKey::from_bytes((sender_sk).into())
        .map_err(|e| GiftWrapError::KeyError(format!("invalid sender secret key: {e}")))?;
    let sender_pubkey = hex::encode(signing_key.verifying_key().to_bytes());

    // Create the seal event with randomized timestamp and empty tags
    let unsigned_seal = UnsignedEvent {
        pubkey: sender_pubkey,
        created_at: randomized_timestamp(),
        kind: KIND_SEAL,
        tags: vec![],
        content: encrypted,
    };

    sign_event(unsigned_seal, &signing_key)
        .map_err(|e| GiftWrapError::KeyError(format!("seal signing failed: {e}")))
}

// ── Layer 3: Gift Wrap ───────────────────────────────────────────────────────

/// Wrap a seal in a gift wrap using a random throwaway keypair.
///
/// Produces a kind 1059 event with:
/// - Throwaway random pubkey (reveals nothing about the sender)
/// - Randomized timestamp (now +/- 48h)
/// - `["p", recipient_pubkey]` tag (needed for relay routing)
/// - Content: NIP-44 encrypted JSON of the seal
/// - Signed by the throwaway key
///
/// The throwaway secret key is zeroized after signing.
///
/// # Arguments
/// * `seal` - The signed seal event (kind 13)
/// * `recipient_pubkey` - 64-char hex recipient pubkey
pub fn wrap_seal(seal: &NostrEvent, recipient_pubkey: &str) -> Result<NostrEvent, GiftWrapError> {
    // Generate a throwaway keypair
    let throwaway = generate_keypair()
        .map_err(|e| GiftWrapError::KeyError(format!("throwaway keypair generation: {e}")))?;

    // `Zeroizing` scrubs on drop, including on the early `?` returns below.
    // The previous code copied the array into a local and zeroized THAT copy,
    // leaving the original binding (and the SigningKey built from it) holding
    // live key bytes until ordinary stack teardown — i.e. the intended
    // defence-in-depth scrub was a no-op.
    let throwaway_sk_bytes = Zeroizing::new(*throwaway.secret.as_bytes());
    let throwaway_pubkey = throwaway.public.to_hex();

    // Serialize the seal to JSON
    let seal_json =
        serde_json::to_string(seal).map_err(|e| GiftWrapError::Serialization(e.to_string()))?;

    // Decode recipient pubkey for NIP-44
    let recipient_pk_bytes = hex_to_32(recipient_pubkey)?;

    // NIP-44 encrypt: throwaway → recipient
    let encrypted = nip44::encrypt(&throwaway_sk_bytes, &recipient_pk_bytes, &seal_json)
        .map_err(|e| GiftWrapError::Encryption(e.to_string()))?;

    // Build the gift wrap event
    let unsigned_wrap = UnsignedEvent {
        pubkey: throwaway_pubkey,
        created_at: randomized_timestamp(),
        kind: KIND_GIFT_WRAP,
        tags: vec![vec!["p".to_string(), recipient_pubkey.to_string()]],
        content: encrypted,
    };

    let throwaway_signing_key = SigningKey::from_bytes((&*throwaway_sk_bytes).into())
        .map_err(|e| GiftWrapError::KeyError(format!("throwaway signing key: {e}")))?;

    let wrapped = sign_event(unsigned_wrap, &throwaway_signing_key)
        .map_err(|e| GiftWrapError::KeyError(format!("gift wrap signing failed: {e}")))?;

    // `throwaway_sk_bytes` is `Zeroizing`, so it scrubs itself on drop here and
    // on every early return above. The Keypair's SecretKey also auto-zeroizes
    // on drop via its Zeroize derive.

    Ok(wrapped)
}

// ── Convenience: full pipeline ───────────────────────────────────────────────

/// Create a fully gift-wrapped DM in one call: rumor -> seal -> wrap.
///
/// This is the primary entry point for sending encrypted DMs via NIP-59.
/// Returns the kind 1059 outer event ready for relay publication.
///
/// # Arguments
/// * `sender_sk` - 32-byte sender secret key
/// * `sender_pubkey` - 64-char hex sender pubkey
/// * `recipient_pubkey` - 64-char hex recipient pubkey
/// * `content` - The plaintext DM content
pub fn gift_wrap(
    sender_sk: &[u8; 32],
    sender_pubkey: &str,
    recipient_pubkey: &str,
    content: &str,
) -> Result<NostrEvent, GiftWrapError> {
    gift_wrap_kind(
        sender_sk,
        sender_pubkey,
        recipient_pubkey,
        KIND_RUMOR,
        content,
    )
}

/// [`gift_wrap`] with a rumor of any kind (see [`create_rumor_kind`]).
pub fn gift_wrap_kind(
    sender_sk: &[u8; 32],
    sender_pubkey: &str,
    recipient_pubkey: &str,
    kind: u64,
    content: &str,
) -> Result<NostrEvent, GiftWrapError> {
    let recipient_pk_bytes = hex_to_32(recipient_pubkey)?;

    let rumor = create_rumor_kind(sender_pubkey, recipient_pubkey, kind, content);
    let seal = seal_rumor(&rumor, sender_sk, &recipient_pk_bytes)?;
    wrap_seal(&seal, recipient_pubkey)
}

// ── Unwrapping ───────────────────────────────────────────────────────────────

/// Unwrap a gift-wrapped event, decrypting both layers to recover the rumor.
///
/// Performs:
/// 1. Validates the outer event is kind 1059
/// 2. NIP-44 decrypts content using `recipient_sk` + gift's throwaway pubkey → Seal
/// 3. Validates the seal is kind 13
/// 4. NIP-44 decrypts seal content using `recipient_sk` + seal's sender pubkey → Rumor
/// 5. Validates the rumor is a NIP-17 kind ([`RumorKind`]: 14, 7, 5 or 15)
///
/// # Arguments
/// * `gift` - The kind 1059 gift wrap event
/// * `recipient_sk` - 32-byte recipient secret key
pub fn unwrap_gift(
    gift: &NostrEvent,
    recipient_sk: &[u8; 32],
) -> Result<UnwrappedGift, GiftWrapError> {
    unwrap_gift_accepting(gift, recipient_sk, KIND_RUMOR, |k| {
        RumorKind::from_kind(k).is_some()
    })
}

/// [`unwrap_gift`] for a rumor of `expected_kind` (see [`create_rumor_kind`]);
/// a rumor of any other kind is refused as [`GiftWrapError::InvalidKind`].
pub fn unwrap_gift_kind(
    gift: &NostrEvent,
    recipient_sk: &[u8; 32],
    expected_kind: u64,
) -> Result<UnwrappedGift, GiftWrapError> {
    unwrap_gift_accepting(gift, recipient_sk, expected_kind, |k| k == expected_kind)
}

/// Shared unwrap: `accept` decides the rumor kind; `report_kind` is the kind
/// named in the (fixed-string) refusal.
fn unwrap_gift_accepting(
    gift: &NostrEvent,
    recipient_sk: &[u8; 32],
    report_kind: u64,
    accept: impl Fn(u64) -> bool,
) -> Result<UnwrappedGift, GiftWrapError> {
    // Validate outer kind
    if gift.kind != KIND_GIFT_WRAP {
        return Err(GiftWrapError::InvalidKind {
            expected: KIND_GIFT_WRAP,
            actual: gift.kind,
        });
    }

    // The wrap must be a self-consistent signed event before anything is
    // decrypted. Its key is a throwaway, so this is a shape check, not a
    // sender check; the seal verification below is the one that matters.
    verify_event_strict(gift).map_err(|e| GiftWrapError::WrapVerification(e.to_string()))?;

    // Decrypt layer 1: gift wrap → seal
    // The gift's pubkey is the throwaway key that encrypted the content
    let throwaway_pk_bytes = hex_to_32(&gift.pubkey)?;
    let seal_json = nip44::decrypt(recipient_sk, &throwaway_pk_bytes, &gift.content)
        .map_err(|_| GiftWrapError::Decryption(WRAP_DECRYPT.into()))?;

    let seal: NostrEvent = serde_json::from_str(&seal_json)
        .map_err(|_| GiftWrapError::ParseError(SEAL_PARSE.into()))?;

    // Validate seal kind
    if seal.kind != KIND_SEAL {
        return Err(GiftWrapError::InvalidKind {
            expected: KIND_SEAL,
            actual: seal.kind,
        });
    }

    // Verify the seal's id + Schnorr signature before trusting `seal.pubkey`
    // as the sender. NIP-59: the seal is signed by the sender's real key.
    // Without this, an attacker can forge the seal's pubkey to impersonate any
    // author.
    verify_event_strict(&seal).map_err(|e| GiftWrapError::SealVerification(e.to_string()))?;

    // Decrypt layer 2: seal → rumor
    // The seal's pubkey is the sender's real key
    let sender_pk_bytes = hex_to_32(&seal.pubkey)?;
    let rumor_json = nip44::decrypt(recipient_sk, &sender_pk_bytes, &seal.content)
        .map_err(|_| GiftWrapError::Decryption(SEAL_DECRYPT.into()))?;

    let rumor =
        parse_unsigned_rumor(&rumor_json).map_err(|m| GiftWrapError::ParseError(m.into()))?;

    // Validate rumor kind
    if !accept(rumor.kind) {
        return Err(GiftWrapError::InvalidKind {
            expected: report_kind,
            actual: rumor.kind,
        });
    }

    // Bind the rumor's author to the verified seal signer. NIP-59 requires
    // rumor.pubkey == seal.pubkey; otherwise the inner author is
    // attacker-controlled independent of who actually signed the seal.
    if rumor.pubkey != seal.pubkey {
        return Err(GiftWrapError::AuthorMismatch {
            rumor: rumor.pubkey.clone(),
            seal: seal.pubkey.clone(),
        });
    }

    Ok(UnwrappedGift {
        sender_pubkey: seal.pubkey.clone(),
        rumor,
        seal,
    })
}

// ── Signer-based gift wrap (works for local-key AND NIP-07) ────────────────────

use crate::signer::{Signer, SignerError};

/// Errors from the [`Signer`]-driven gift-wrap path.
///
/// Distinct from [`GiftWrapError`] because these operations are async and may
/// fail in the signing backend (e.g. a NIP-07 extension rejecting a prompt).
#[derive(Debug, Error)]
pub enum SignerGiftWrapError {
    /// The signing/encryption backend failed (local crypto or NIP-07 bridge).
    #[error("signer error: {0}")]
    Signer(#[from] SignerError),

    /// JSON (de)serialization of a layer failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A decrypted layer had an unexpected event kind.
    #[error("invalid event kind: expected {expected}, got {actual}")]
    InvalidKind {
        /// The expected kind.
        expected: u64,
        /// The kind actually found.
        actual: u64,
    },

    /// Throwaway-key generation or signing failed (gift-wrap outer layer).
    #[error("key error: {0}")]
    KeyError(String),

    /// The decrypted seal's id/signature failed verification (see
    /// [`GiftWrapError::SealVerification`]).
    #[error("seal verification failed: {0}")]
    SealVerification(String),

    /// The outer gift wrap's own id/signature failed verification (see
    /// [`GiftWrapError::WrapVerification`]).
    #[error("gift wrap verification failed: {0}")]
    WrapVerification(String),

    /// The rumor's author does not match the verified seal signer (see
    /// [`GiftWrapError::AuthorMismatch`]).
    #[error("author mismatch: rumor pubkey {rumor} != seal pubkey {seal}")]
    AuthorMismatch {
        /// The pubkey claimed inside the rumor.
        rumor: String,
        /// The verified pubkey that signed the seal.
        seal: String,
    },
}

/// Seal a rumor using a [`Signer`] for the sender's identity operations.
///
/// The NIP-44 encryption of the rumor and the kind-13 signature both go through
/// the signer, so this works for an in-memory local key (`PrfSigner`) **and** a
/// NIP-07 extension (`Nip07Signer`) — neither requires raw secret-key bytes.
async fn seal_rumor_with_signer(
    rumor: &UnsignedEvent,
    signer: &dyn Signer,
    recipient_pubkey: &str,
) -> Result<NostrEvent, SignerGiftWrapError> {
    // Same JSON as the native seal: the rumor with its NIP-01 id, no sig.
    let rumor_json =
        rumor_json_with_id(rumor).map_err(|e| SignerGiftWrapError::Serialization(e.to_string()))?;

    // NIP-44 encrypt the rumor to the recipient via the signer (sender → recipient).
    let encrypted = signer.nip44_encrypt(recipient_pubkey, &rumor_json).await?;

    let unsigned_seal = UnsignedEvent {
        pubkey: signer.public_key().to_string(),
        created_at: randomized_timestamp(),
        kind: KIND_SEAL,
        tags: vec![],
        content: encrypted,
    };

    // The seal must be signed by the sender's real key — the signer does this
    // whether the key is local (PrfSigner) or held by the extension (NIP-07).
    Ok(signer.sign_event(unsigned_seal).await?)
}

/// Create a fully gift-wrapped DM using a [`Signer`]: rumor → seal → wrap.
///
/// This is the signer-driven analogue of [`gift_wrap`]. The sender's seal
/// (NIP-44 encrypt + kind-13 signature) is produced through the signer, so the
/// caller does not need raw secret-key bytes. The outer wrap uses a throwaway
/// keypair (pure local crypto, no identity), exactly like [`wrap_seal`].
pub async fn gift_wrap_with_signer(
    signer: &dyn Signer,
    recipient_pubkey: &str,
    content: &str,
) -> Result<NostrEvent, SignerGiftWrapError> {
    gift_wrap_with_signer_kind(signer, recipient_pubkey, KIND_RUMOR, content).await
}

/// [`gift_wrap_with_signer`] with a rumor of any kind (see
/// [`create_rumor_kind`]).
pub async fn gift_wrap_with_signer_kind(
    signer: &dyn Signer,
    recipient_pubkey: &str,
    kind: u64,
    content: &str,
) -> Result<NostrEvent, SignerGiftWrapError> {
    let sender_pubkey = signer.public_key();
    let rumor = create_rumor_kind(sender_pubkey, recipient_pubkey, kind, content);
    let seal = seal_rumor_with_signer(&rumor, signer, recipient_pubkey).await?;
    wrap_seal(&seal, recipient_pubkey).map_err(|e| SignerGiftWrapError::KeyError(e.to_string()))
}

/// Create the **pair** of gift wraps NIP-17 requires for a direct message:
/// one addressed to the recipient, one addressed back to the sender.
///
/// # Why a second wrap exists
///
/// A gift wrap is NIP-44-encrypted *to a single recipient* and signed by a
/// throwaway key ([`wrap_seal`]). Those two properties are what make the
/// transport private — and together they mean the SENDER cannot read, or even
/// find, their own outbound message afterwards:
///
/// * it is encrypted to the recipient's key, so the sender cannot decrypt it;
/// * its author is a throwaway key, so `{"authors": [sender]}` never matches it;
/// * its only `p` tag is the recipient, so `{"#p": [sender]}` never matches it.
///
/// So with a single wrap, everything you send is write-only. The optimistic
/// bubble the UI paints at send time is the *only* copy that ever exists, and it
/// dies with the page. Reload a conversation and your own half of it is gone —
/// which is precisely the "DM history isn't viewable" report this addresses.
///
/// NIP-17 solves this by sealing the same rumor twice — once encrypted to the
/// recipient, once encrypted to yourself — and wrapping each seal separately.
/// Both wraps carry the *same* rumor, so both sides reconstruct an identical
/// message (same `created_at`, same content, same declared author); only the
/// encryption target and the throwaway wrapping key differ.
///
/// # Returns
///
/// `(to_recipient, to_self)`. Publish **both**. They are independent events with
/// distinct ids and distinct throwaway authors — by design, so an observer
/// cannot link them to each other or to the sender.
///
/// # Note on the rumor
///
/// The rumor is created once and shared by both seals. This matters: calling
/// [`gift_wrap_with_signer`] twice would mint two rumors with two different
/// `created_at` values, and the sender's copy would drift from the recipient's.
pub async fn gift_wrap_pair_with_signer(
    signer: &dyn Signer,
    recipient_pubkey: &str,
    content: &str,
) -> Result<(NostrEvent, NostrEvent), SignerGiftWrapError> {
    let sender_pubkey = signer.public_key().to_string();

    // ONE rumor, shared by both seals, so the two copies agree on timestamp
    // and content. (`create_rumor` stamps a real `now`; only the seal and wrap
    // layers randomise their timestamps.)
    let rumor = create_rumor(&sender_pubkey, recipient_pubkey, content);

    // Seal + wrap for the recipient.
    let seal_to_recipient = seal_rumor_with_signer(&rumor, signer, recipient_pubkey).await?;
    let wrap_to_recipient = wrap_seal(&seal_to_recipient, recipient_pubkey)
        .map_err(|e| SignerGiftWrapError::KeyError(e.to_string()))?;

    // Seal + wrap for ourselves. Encrypting to our own pubkey is a normal
    // NIP-44 operation (the ECDH shared secret of a key with itself is
    // well-defined), and works identically through a NIP-07 extension.
    let seal_to_self = seal_rumor_with_signer(&rumor, signer, &sender_pubkey).await?;
    let wrap_to_self = wrap_seal(&seal_to_self, &sender_pubkey)
        .map_err(|e| SignerGiftWrapError::KeyError(e.to_string()))?;

    Ok((wrap_to_recipient, wrap_to_self))
}

/// Gift-wrap a caller-built rumor for `recipient_pubkey`: seal (signed through
/// the [`Signer`]) then wrap (throwaway key).
///
/// The other `gift_wrap_*` functions mint a rumor carrying only a `p` tag.
/// A reaction, a deletion, a reply (`["e", id, "", "reply"]`) or a message with
/// `imeta` needs more tags, so the caller builds the rumor and this function
/// supplies the envelope, so no caller re-implements seal or wrap.
///
/// The rumor's `pubkey` must be the signer's own key; otherwise the receiver's
/// seal-versus-rumor author check refuses it, so a mismatch is rejected here.
///
/// # Example
///
/// Compiled here; the round trip is exercised by the unit tests, which have
/// an executor.
///
/// ```no_run
/// use nostr_bbs_core::gift_wrap::gift_wrap_rumor_with_signer;
/// use nostr_bbs_core::signer::Signer;
/// use nostr_bbs_core::UnsignedEvent;
///
/// async fn react(me: &dyn Signer, you: &str, target_rumor_id: &str) {
///     let rumor = UnsignedEvent {
///         pubkey: me.public_key().to_string(),
///         created_at: 1_700_000_000,
///         kind: 7,
///         tags: vec![
///             vec!["e".into(), target_rumor_id.into()],
///             vec!["p".into(), you.into()],
///         ],
///         content: "+".into(),
///     };
///     let _wrap = gift_wrap_rumor_with_signer(me, you, &rumor).await.unwrap();
/// }
/// ```
pub async fn gift_wrap_rumor_with_signer(
    signer: &dyn Signer,
    recipient_pubkey: &str,
    rumor: &UnsignedEvent,
) -> Result<NostrEvent, SignerGiftWrapError> {
    if rumor.pubkey != signer.public_key() {
        return Err(SignerGiftWrapError::KeyError(
            "rumor pubkey is not the signer's key".to_string(),
        ));
    }
    let seal = seal_rumor_with_signer(rumor, signer, recipient_pubkey).await?;
    wrap_seal(&seal, recipient_pubkey).map_err(|e| SignerGiftWrapError::KeyError(e.to_string()))
}

/// [`gift_wrap_rumor_with_signer`] twice over one rumor: `(to_recipient,
/// to_self)`, the NIP-17 pair (see [`gift_wrap_pair_with_signer`] for why the
/// sender's own copy exists). Both wraps carry the same rumor, so both sides
/// see the same `created_at`, tags and rumor id.
pub async fn gift_wrap_rumor_pair_with_signer(
    signer: &dyn Signer,
    recipient_pubkey: &str,
    rumor: &UnsignedEvent,
) -> Result<(NostrEvent, NostrEvent), SignerGiftWrapError> {
    let to_recipient = gift_wrap_rumor_with_signer(signer, recipient_pubkey, rumor).await?;
    let to_self = gift_wrap_rumor_with_signer(signer, signer.public_key(), rumor).await?;
    Ok((to_recipient, to_self))
}

/// Unwrap a gift-wrapped (kind 1059) event using a [`Signer`] for decryption.
///
/// Both NIP-44 layers (gift→seal and seal→rumor) are decrypted through the
/// signer, so a local-key session decrypts in-memory and a NIP-07 session
/// decrypts via `window.nostr.nip44.decrypt`. No raw secret-key bytes are
/// required: the in-memory (or extension-held) signing key has full authority.
pub async fn unwrap_gift_with_signer(
    gift: &NostrEvent,
    signer: &dyn Signer,
) -> Result<UnwrappedGift, SignerGiftWrapError> {
    unwrap_gift_with_signer_accepting(gift, signer, KIND_RUMOR, |k| {
        RumorKind::from_kind(k).is_some()
    })
    .await
}

/// [`unwrap_gift_with_signer`] for a rumor of `expected_kind` (see
/// [`create_rumor_kind`]); any other kind is refused.
pub async fn unwrap_gift_with_signer_kind(
    gift: &NostrEvent,
    signer: &dyn Signer,
    expected_kind: u64,
) -> Result<UnwrappedGift, SignerGiftWrapError> {
    unwrap_gift_with_signer_accepting(gift, signer, expected_kind, |k| k == expected_kind).await
}

/// Shared signer unwrap; see `unwrap_gift_accepting`.
async fn unwrap_gift_with_signer_accepting(
    gift: &NostrEvent,
    signer: &dyn Signer,
    report_kind: u64,
    accept: impl Fn(u64) -> bool,
) -> Result<UnwrappedGift, SignerGiftWrapError> {
    if gift.kind != KIND_GIFT_WRAP {
        return Err(SignerGiftWrapError::InvalidKind {
            expected: KIND_GIFT_WRAP,
            actual: gift.kind,
        });
    }

    // Shape check before any decryption; see `unwrap_gift_kind`.
    verify_event_strict(gift).map_err(|e| SignerGiftWrapError::WrapVerification(e.to_string()))?;

    // Layer 1: gift wrap → seal. The gift's pubkey is the throwaway key the
    // sender used to encrypt to us; we decrypt with our key against it.
    let seal_json = signer.nip44_decrypt(&gift.pubkey, &gift.content).await?;
    let seal: NostrEvent = serde_json::from_str(&seal_json)
        .map_err(|_| SignerGiftWrapError::Serialization(SEAL_PARSE.into()))?;

    if seal.kind != KIND_SEAL {
        return Err(SignerGiftWrapError::InvalidKind {
            expected: KIND_SEAL,
            actual: seal.kind,
        });
    }

    // Verify the seal's id + Schnorr signature before trusting `seal.pubkey`
    // as the sender (NIP-59: the seal is signed by the sender's real key).
    verify_event_strict(&seal).map_err(|e| SignerGiftWrapError::SealVerification(e.to_string()))?;

    // Layer 2: seal → rumor. The seal's pubkey is the sender's real key.
    let rumor_json = signer.nip44_decrypt(&seal.pubkey, &seal.content).await?;
    let rumor = parse_unsigned_rumor(&rumor_json)
        .map_err(|m| SignerGiftWrapError::Serialization(m.into()))?;

    if !accept(rumor.kind) {
        return Err(SignerGiftWrapError::InvalidKind {
            expected: report_kind,
            actual: rumor.kind,
        });
    }

    // Bind the rumor's author to the verified seal signer (NIP-59:
    // rumor.pubkey == seal.pubkey).
    if rumor.pubkey != seal.pubkey {
        return Err(SignerGiftWrapError::AuthorMismatch {
            rumor: rumor.pubkey.clone(),
            seal: seal.pubkey.clone(),
        });
    }

    Ok(UnwrappedGift {
        sender_pubkey: seal.pubkey.clone(),
        rumor,
        seal,
    })
}

// ── Kind-4 (NIP-04) direct message handling ───────────────────────────────────

/// Nostr kind for legacy encrypted DM (NIP-04).
pub const KIND_ENCRYPTED_DM: u64 = 4;

/// Decrypt a kind-4 (NIP-04) encrypted direct message.
///
/// Kind-4 events use NIP-04 (AES-256-CBC) — **not** NIP-44. This function
/// corrects the historical mistake of calling `nip44_decrypt` on kind-4 content.
///
/// # Arguments
/// * `event` - The kind-4 event to decrypt
/// * `recipient_sk` - 32-byte recipient secret key
pub fn process_kind4_event(
    event: &NostrEvent,
    recipient_sk: &[u8; 32],
) -> Result<String, GiftWrapError> {
    if event.kind != KIND_ENCRYPTED_DM {
        return Err(GiftWrapError::InvalidKind {
            expected: KIND_ENCRYPTED_DM,
            actual: event.kind,
        });
    }

    // The sender's pubkey is the event pubkey; use NIP-04 (AES-256-CBC), NOT NIP-44
    nip04::nip04_decrypt(recipient_sk, &event.pubkey, &event.content)
        .map_err(|_| GiftWrapError::Decryption("NIP-04 layer".into()))
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn sealed_rumor_json_carries_its_nip01_id_and_no_sig() {
        let r = super::create_rumor("a".repeat(64).as_str(), "b".repeat(64).as_str(), "hello");
        let j = super::rumor_json_with_id(&r).unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        let expect = hex::encode(crate::event::compute_event_id(&r));
        assert_eq!(v["id"].as_str().unwrap(), expect);
        assert!(v.get("sig").is_none());
        assert_eq!(v["kind"].as_u64().unwrap(), super::KIND_RUMOR);
        // Round-trips through the unsigned type (the extra `id` is ignored on read).
        let back: crate::event::UnsignedEvent = serde_json::from_str(&j).unwrap();
        assert_eq!(back.content, "hello");
    }

    /// FORUM-RUMOR-KEY-ORDER: the seal plaintext must not depend on whether
    /// `serde_json/preserve_order` is unified into the build. It is exactly
    /// the JSON rust-nostr writes for the same unsigned event with its id,
    /// keys in the struct order `id, pubkey, created_at, kind, tags, content`.
    /// This crate's tests build WITH `preserve_order` (dev-dependency), where
    /// the old Value-and-insert path put `id` last.
    #[test]
    fn rumor_json_is_build_independent_and_matches_rust_nostr() {
        use nostr::JsonUtil;
        let r = super::UnsignedEvent {
            pubkey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
            created_at: 1_790_078_400,
            kind: super::KIND_RUMOR,
            tags: vec![
                vec!["p".into(), "b".repeat(64)],
                vec!["subject".into(), "quotes \" and \\ and é".into()],
            ],
            content: "hello\nworld \u{1F600}".into(),
        };
        let ours = super::rumor_json_with_id(&r).unwrap();

        let upstream = nostr::UnsignedEvent {
            id: Some(nostr::EventId::from_slice(&crate::event::compute_event_id(&r)).unwrap()),
            pubkey: nostr::PublicKey::from_hex(&r.pubkey).unwrap(),
            created_at: nostr::Timestamp::from(r.created_at),
            kind: nostr::Kind::from(r.kind as u16),
            tags: nostr::Tags::parse(r.tags.clone()).unwrap(),
            content: r.content.clone(),
        };
        assert_eq!(ours, upstream.as_json());
        assert!(ours.starts_with("{\"id\":\""), "{ours}");
    }

    use super::*;
    use crate::keys::generate_keypair as gen_kp;

    /// Helper: create a sender/recipient keypair pair, returning (sk_bytes, pubkey_hex).
    fn test_keypair() -> ([u8; 32], String) {
        let kp = gen_kp().unwrap();
        let sk = *kp.secret.as_bytes();
        let pk = kp.public.to_hex();
        (sk, pk)
    }

    #[test]
    fn create_rumor_has_correct_structure() {
        let sender_pk = "aa".repeat(32);
        let recipient_pk = "bb".repeat(32);
        let rumor = create_rumor(&sender_pk, &recipient_pk, "hello");

        assert_eq!(rumor.kind, KIND_RUMOR);
        assert_eq!(rumor.pubkey, sender_pk);
        assert_eq!(rumor.content, "hello");
        assert_eq!(rumor.tags.len(), 1);
        assert_eq!(rumor.tags[0], vec!["p", &recipient_pk]);
        assert!(rumor.created_at > 0);
    }

    #[test]
    fn seal_rumor_produces_kind_13() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();

        let rumor = create_rumor(&sender_pk, &recipient_pk, "sealed message");
        let seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();

        assert_eq!(seal.kind, KIND_SEAL);
        assert_eq!(seal.pubkey, sender_pk);
        assert!(seal.tags.is_empty());
        assert!(!seal.content.is_empty());
        assert!(!seal.id.is_empty());
        assert!(!seal.sig.is_empty());
    }

    #[test]
    fn seal_has_randomized_timestamp() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();

        let rumor = create_rumor(&sender_pk, &recipient_pk, "timing test");
        let seal1 = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        let seal2 = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();

        // The two seals should have different randomized timestamps with high probability.
        // There is a negligible chance they could be equal, so we just check they are
        // within the jitter range of now.
        let now = now_secs();
        let jitter = TIMESTAMP_JITTER_SECS as u64;
        assert!(seal1.created_at >= now.saturating_sub(jitter));
        assert!(seal1.created_at <= now.saturating_add(jitter));
        assert!(seal2.created_at >= now.saturating_sub(jitter));
        assert!(seal2.created_at <= now.saturating_add(jitter));
    }

    #[test]
    fn wrap_seal_produces_kind_1059() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();

        let rumor = create_rumor(&sender_pk, &recipient_pk, "wrapped message");
        let seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();

        assert_eq!(wrapped.kind, KIND_GIFT_WRAP);
        // The pubkey should NOT be the sender's — it should be the throwaway key
        assert_ne!(wrapped.pubkey, sender_pk);
        // Should have a p tag pointing to the recipient
        assert_eq!(wrapped.tags.len(), 1);
        assert_eq!(wrapped.tags[0][0], "p");
        assert_eq!(wrapped.tags[0][1], recipient_pk);
        assert!(!wrapped.content.is_empty());
    }

    #[test]
    fn gift_wrap_roundtrip() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let content = "Hello from NIP-59 gift wrap!";
        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, content).unwrap();

        assert_eq!(wrapped.kind, KIND_GIFT_WRAP);

        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        assert_eq!(unwrapped.rumor.content, content);
        assert_eq!(unwrapped.rumor.kind, KIND_RUMOR);
        assert_eq!(unwrapped.seal.kind, KIND_SEAL);
    }

    #[test]
    fn gift_wrap_of_another_kind_round_trips_and_is_not_a_dm() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let wrapped = gift_wrap_kind(
            &sender_sk,
            &sender_pk,
            &recipient_pk,
            20779,
            "{\"t\":\"hello\"}",
        )
        .unwrap();
        assert_eq!(wrapped.kind, KIND_GIFT_WRAP);
        // the DM unwrap refuses it: a DM inbox never shows it
        assert!(matches!(
            unwrap_gift(&wrapped, &recipient_sk),
            Err(GiftWrapError::InvalidKind {
                expected: KIND_RUMOR,
                actual: 20779
            })
        ));
        let unwrapped = unwrap_gift_kind(&wrapped, &recipient_sk, 20779).unwrap();
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        assert_eq!(unwrapped.rumor.kind, 20779);
        assert_eq!(unwrapped.rumor.content, "{\"t\":\"hello\"}");
        assert_eq!(
            unwrapped.rumor.tags,
            vec![vec!["p".to_string(), recipient_pk.clone()]]
        );
        // and a DM is refused by the other-kind unwrap
        let dm = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "hi").unwrap();
        assert!(matches!(
            unwrap_gift_kind(&dm, &recipient_sk, 20779),
            Err(GiftWrapError::InvalidKind {
                expected: 20779,
                actual: KIND_RUMOR
            })
        ));
    }

    #[test]
    fn nip17_rumor_kinds_round_trip_through_unwrap_gift() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        for (kind, expect) in [
            (14, RumorKind::Chat),
            (7, RumorKind::Reaction),
            (5, RumorKind::Deletion),
            (15, RumorKind::File),
        ] {
            let wrapped =
                gift_wrap_kind(&sender_sk, &sender_pk, &recipient_pk, kind, "payload").unwrap();
            let got = unwrap_gift(&wrapped, &recipient_sk).unwrap();
            assert_eq!(got.rumor.kind, kind);
            assert_eq!(got.rumor_kind(), Some(expect));
            assert_eq!(expect.kind(), kind);
            assert_eq!(got.sender_pubkey, sender_pk);
        }
    }

    #[test]
    fn unknown_rumor_kind_is_still_refused_by_unwrap_gift() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        for kind in [1u64, 20779, 70_000] {
            let wrapped =
                gift_wrap_kind(&sender_sk, &sender_pk, &recipient_pk, kind, "secret-body").unwrap();
            let err = unwrap_gift(&wrapped, &recipient_sk).unwrap_err();
            assert!(matches!(
                err,
                GiftWrapError::InvalidKind {
                    expected: KIND_RUMOR,
                    actual
                } if actual == kind
            ));
            assert!(!err.to_string().contains("secret-body"));
        }
    }

    #[test]
    fn explicit_kind_unwrap_has_no_nip17_kind() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let w = gift_wrap_kind(&sender_sk, &sender_pk, &recipient_pk, 20779, "x").unwrap();
        let got = unwrap_gift_kind(&w, &recipient_sk, 20779).unwrap();
        assert_eq!(got.rumor_kind(), None);
        // explicit-kind unwrap stays exact: a reaction is refused for kind 14
        let r = gift_wrap_kind(&sender_sk, &sender_pk, &recipient_pk, 7, "+").unwrap();
        assert!(unwrap_gift_kind(&r, &recipient_sk, KIND_RUMOR).is_err());
    }

    #[test]
    fn gift_wrap_roundtrip_unicode() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let content = "Nostr DM with unicode: 日本語テスト 🎁";
        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, content).unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        assert_eq!(unwrapped.rumor.content, content);
    }

    #[test]
    fn gift_wrap_roundtrip_long_message() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let content = "A".repeat(10000);
        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, &content).unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        assert_eq!(unwrapped.rumor.content, content);
    }

    #[test]
    fn unwrap_with_wrong_key_fails() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();
        let (wrong_sk, _) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "secret").unwrap();
        let result = unwrap_gift(&wrapped, &wrong_sk);

        assert!(result.is_err());
        assert!(
            matches!(result, Err(GiftWrapError::Decryption(_))),
            "expected Decryption error, got: {:?}",
            result
        );
    }

    #[test]
    fn unwrap_rejects_bad_seal_signature() {
        // A gift wrap whose inner seal (kind 13) has a corrupted signature must
        // be rejected: an unverified seal lets an attacker forge the sender.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();

        let rumor = create_rumor(&sender_pk, &recipient_pk, "forged");
        let mut seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        // Corrupt the seal's signature so verify_event_strict fails.
        seal.sig = "00".repeat(64);
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();

        let result = unwrap_gift(&wrapped, &recipient_sk);
        assert!(
            matches!(result, Err(GiftWrapError::SealVerification(_))),
            "expected SealVerification, got: {:?}",
            result
        );
    }

    #[test]
    fn unwrap_rejects_rumor_pubkey_mismatch() {
        // The seal is validly signed by `sender_sk`, but the rumor inside
        // claims a DIFFERENT author (`victim_pk`). NIP-59 requires
        // rumor.pubkey == seal.pubkey, so this impersonation must be rejected.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let (_, victim_pk) = test_keypair();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();

        let rumor = create_rumor(&victim_pk, &recipient_pk, "impersonation");
        let seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        // The seal itself is signed by the real sender, not the victim.
        assert_eq!(seal.pubkey, sender_pk);

        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();
        let result = unwrap_gift(&wrapped, &recipient_sk);
        assert!(
            matches!(result, Err(GiftWrapError::AuthorMismatch { .. })),
            "expected AuthorMismatch, got: {:?}",
            result
        );
    }

    #[test]
    fn unwrap_rejects_wrong_outer_kind() {
        let fake_event = NostrEvent {
            id: "00".repeat(32),
            pubkey: "aa".repeat(32),
            created_at: 1700000000,
            kind: 1, // wrong kind
            tags: vec![],
            content: String::new(),
            sig: "00".repeat(64),
        };

        let (recipient_sk, _) = test_keypair();
        let result = unwrap_gift(&fake_event, &recipient_sk);

        assert!(matches!(
            result,
            Err(GiftWrapError::InvalidKind {
                expected: KIND_GIFT_WRAP,
                actual: 1
            })
        ));
    }

    #[test]
    fn gift_wrap_sender_pubkey_matches() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "identity test").unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        // The sender pubkey recovered from the seal must match the original sender
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        // The rumor's pubkey must also match the sender
        assert_eq!(unwrapped.rumor.pubkey, sender_pk);
    }

    #[test]
    fn gift_wrap_recipient_tag_present() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "tag test").unwrap();

        // The outer gift wrap must have a p tag for relay routing
        let p_tags: Vec<_> = wrapped.tags.iter().filter(|t| t[0] == "p").collect();
        assert_eq!(p_tags.len(), 1);
        assert_eq!(p_tags[0][1], recipient_pk);
    }

    #[test]
    fn seal_has_no_tags() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "no tags test").unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        // The seal must have empty tags (no metadata leak)
        assert!(unwrapped.seal.tags.is_empty());
    }

    #[test]
    fn rumor_has_p_tag() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "p tag test").unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        let p_tags: Vec<_> = unwrapped
            .rumor
            .tags
            .iter()
            .filter(|t| t[0] == "p")
            .collect();
        assert_eq!(p_tags.len(), 1);
        assert_eq!(p_tags[0][1], recipient_pk);
    }

    #[test]
    fn outer_pubkey_is_throwaway() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();

        let wrapped1 = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "throwaway 1").unwrap();
        let wrapped2 = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "throwaway 2").unwrap();

        // Each gift wrap should use a different throwaway key
        assert_ne!(wrapped1.pubkey, wrapped2.pubkey);
        // Neither should be the sender's key
        assert_ne!(wrapped1.pubkey, sender_pk);
        assert_ne!(wrapped2.pubkey, sender_pk);
    }

    #[test]
    fn gift_wrap_event_verifies() {
        let (sender_sk, sender_pk) = test_keypair();
        let (_, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "verify test").unwrap();

        // The outer event should be verifiable (signed by throwaway key)
        assert!(crate::event::verify_event(&wrapped));
    }

    #[test]
    fn seal_event_verifies() {
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "seal verify test").unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();

        // The seal should be verifiable (signed by sender's key)
        assert!(crate::event::verify_event(&unwrapped.seal));
    }

    // ── Signer-driven path ──────────────────────────────────────────────────

    use crate::signer::PrfSigner;

    /// Minimal synchronous executor for the I/O-free `PrfSigner` futures.
    /// `PrfSigner` resolves on the first poll (pure CPU), so a single poll of a
    /// no-op waker suffices for tests on native.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTAB)
        }
        static VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTAB)) };
        let mut cx = Context::from_waker(&waker);
        let mut pinned = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(v) = pinned.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    fn prf_signer() -> (PrfSigner, String) {
        let kp = gen_kp().unwrap();
        let pk = kp.public.to_hex();
        (PrfSigner::new(kp), pk)
    }

    #[test]
    fn caller_built_rumor_keeps_its_tags_through_the_wrap() {
        let (sender, sender_pk) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();
        let rumor = UnsignedEvent {
            pubkey: sender_pk.clone(),
            created_at: 1_700_000_000,
            kind: 7,
            tags: vec![
                vec!["e".into(), "ab".repeat(32), String::new(), "reply".into()],
                vec!["p".into(), recipient_pk.clone()],
            ],
            content: "+".into(),
        };
        let (to_recipient, to_self) = block_on(gift_wrap_rumor_pair_with_signer(
            &sender,
            &recipient_pk,
            &rumor,
        ))
        .unwrap();
        let got = block_on(unwrap_gift_with_signer(&to_recipient, &recipient)).unwrap();
        assert_eq!(got.rumor_kind(), Some(RumorKind::Reaction));
        assert_eq!(got.rumor.tags, rumor.tags);
        assert_eq!(got.sender_pubkey, sender_pk);
        let mine = block_on(unwrap_gift_with_signer(&to_self, &sender)).unwrap();
        assert_eq!(
            rumor_json_with_id(&mine.rumor).unwrap(),
            rumor_json_with_id(&got.rumor).unwrap()
        );
        assert_ne!(to_recipient.id, to_self.id);
    }

    #[test]
    fn caller_built_rumor_must_name_the_signer() {
        let (sender, _) = prf_signer();
        let (_, other_pk) = prf_signer();
        let rumor = create_rumor(&other_pk, &other_pk, "spoof");
        assert!(block_on(gift_wrap_rumor_with_signer(&sender, &other_pk, &rumor)).is_err());
    }

    #[test]
    fn signer_gift_wrap_roundtrip() {
        let (sender, sender_pk) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();

        let content = "Signer-driven DM 🎁";
        let wrapped = block_on(gift_wrap_with_signer(&sender, &recipient_pk, content)).unwrap();
        assert_eq!(wrapped.kind, KIND_GIFT_WRAP);
        // Outer pubkey is a throwaway, never the sender.
        assert_ne!(wrapped.pubkey, sender_pk);

        let unwrapped = block_on(unwrap_gift_with_signer(&wrapped, &recipient)).unwrap();
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        assert_eq!(unwrapped.rumor.content, content);
    }

    #[test]
    fn signer_unwrap_accepts_nip17_kinds_and_refuses_unknown() {
        let (sender, _) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();
        for (kind, expect) in [
            (14, RumorKind::Chat),
            (7, RumorKind::Reaction),
            (5, RumorKind::Deletion),
            (15, RumorKind::File),
        ] {
            let w = block_on(gift_wrap_with_signer_kind(
                &sender,
                &recipient_pk,
                kind,
                "p",
            ))
            .unwrap();
            let got = block_on(unwrap_gift_with_signer(&w, &recipient)).unwrap();
            assert_eq!(got.rumor_kind(), Some(expect));
        }
        let w = block_on(gift_wrap_with_signer_kind(
            &sender,
            &recipient_pk,
            1,
            "secret-body",
        ))
        .unwrap();
        let err = block_on(unwrap_gift_with_signer(&w, &recipient)).unwrap_err();
        assert!(matches!(
            err,
            SignerGiftWrapError::InvalidKind {
                expected: KIND_RUMOR,
                actual: 1
            }
        ));
        assert!(!err.to_string().contains("secret-body"));
    }

    #[test]
    fn wrap_timestamps_are_never_in_the_future() {
        // The wrap's created_at is the ONLY timestamp a relay can see, and
        // relays routinely refuse events dated ahead of now. A symmetric jitter
        // meant ~half of all outbound DMs were silently dropped at admission
        // while the sender saw a normal optimistic bubble.
        //
        // 200 draws: at p=0.5 per draw, a regression to symmetric jitter fails
        // this with probability 1 - 2^-200.
        let (sender, _) = prf_signer();
        let (_recipient, recipient_pk) = prf_signer();

        for _ in 0..200 {
            let now = now_secs();
            let wrapped =
                block_on(gift_wrap_with_signer(&sender, &recipient_pk, "backdate me")).unwrap();
            assert!(
                wrapped.created_at <= now + 1,
                "wrap created_at {} is ahead of now {} — relays will reject it",
                wrapped.created_at,
                now
            );
            assert!(
                wrapped.created_at + TIMESTAMP_JITTER_SECS as u64 >= now,
                "wrap backdated further than the declared jitter window"
            );
        }
    }

    // ── NIP-17 wrap PAIR (sender keeps a readable copy) ─────────────────────

    #[test]
    fn wrap_pair_lets_the_sender_read_their_own_sent_message() {
        // The regression this locks: with a single wrap, a sent DM is
        // write-only for its author, so reloading a conversation loses your
        // own half of it.
        let (sender, sender_pk) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();

        let content = "can I read this back? 🎁";
        let (to_recipient, to_self) =
            block_on(gift_wrap_pair_with_signer(&sender, &recipient_pk, content)).unwrap();

        // The recipient reads their copy.
        let theirs = block_on(unwrap_gift_with_signer(&to_recipient, &recipient)).unwrap();
        assert_eq!(theirs.rumor.content, content);
        assert_eq!(theirs.sender_pubkey, sender_pk);

        // ...and the SENDER reads their own copy. This is the whole point.
        let mine = block_on(unwrap_gift_with_signer(&to_self, &sender)).unwrap();
        assert_eq!(mine.rumor.content, content);
        assert_eq!(mine.sender_pubkey, sender_pk);
    }

    #[test]
    fn wrap_pair_copies_agree_on_the_rumor() {
        // Both copies must reconstruct an IDENTICAL message. If the two seals
        // were built from separately-minted rumors, the sender's transcript
        // would drift from the recipient's (different created_at → different
        // sort order → the two people see a different conversation).
        let (sender, _sender_pk) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();

        let (to_recipient, to_self) = block_on(gift_wrap_pair_with_signer(
            &sender,
            &recipient_pk,
            "same rumor",
        ))
        .unwrap();

        let theirs = block_on(unwrap_gift_with_signer(&to_recipient, &recipient)).unwrap();
        let mine = block_on(unwrap_gift_with_signer(&to_self, &sender)).unwrap();

        assert_eq!(theirs.rumor.content, mine.rumor.content);
        assert_eq!(theirs.rumor.created_at, mine.rumor.created_at);
        assert_eq!(theirs.rumor.pubkey, mine.rumor.pubkey);
        assert_eq!(theirs.rumor.tags, mine.rumor.tags);
    }

    #[test]
    fn wrap_pair_copies_are_unlinkable_on_the_wire() {
        // Each wrap must carry its own throwaway author and its own id, so an
        // observer cannot tell the two copies belong to the same message (nor
        // tie either to the sender). This is the privacy property that makes
        // publishing a self-copy safe in the first place.
        let (sender, sender_pk) = prf_signer();
        let (_recipient, recipient_pk) = prf_signer();

        let (to_recipient, to_self) = block_on(gift_wrap_pair_with_signer(
            &sender,
            &recipient_pk,
            "unlinkable",
        ))
        .unwrap();

        assert_eq!(to_recipient.kind, KIND_GIFT_WRAP);
        assert_eq!(to_self.kind, KIND_GIFT_WRAP);
        assert_ne!(to_recipient.id, to_self.id);
        assert_ne!(to_recipient.pubkey, to_self.pubkey);
        assert_ne!(to_recipient.pubkey, sender_pk);
        assert_ne!(to_self.pubkey, sender_pk);
    }

    #[test]
    fn wrap_pair_addresses_each_copy_to_exactly_one_party() {
        // The p-tag is what a relay indexes and what the client filters on.
        // The recipient copy must be addressed to them; the self copy to us.
        let (sender, sender_pk) = prf_signer();
        let (_recipient, recipient_pk) = prf_signer();

        let (to_recipient, to_self) =
            block_on(gift_wrap_pair_with_signer(&sender, &recipient_pk, "p tags")).unwrap();

        let p_tags = |e: &NostrEvent| -> Vec<String> {
            e.tags
                .iter()
                .filter(|t| t.first().map(|x| x == "p").unwrap_or(false))
                .filter_map(|t| t.get(1).cloned())
                .collect()
        };

        assert_eq!(p_tags(&to_recipient), vec![recipient_pk.clone()]);
        assert_eq!(p_tags(&to_self), vec![sender_pk.clone()]);
    }

    #[test]
    fn wrap_pair_self_copy_is_not_readable_by_the_recipient() {
        // The self copy is encrypted to the sender only. The recipient getting
        // hold of it (they cannot, via #p, but belt and braces) must not be
        // able to open it.
        let (sender, _sender_pk) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();

        let (_to_recipient, to_self) = block_on(gift_wrap_pair_with_signer(
            &sender,
            &recipient_pk,
            "private",
        ))
        .unwrap();

        assert!(block_on(unwrap_gift_with_signer(&to_self, &recipient)).is_err());
    }

    #[test]
    fn signer_unwrap_is_compatible_with_raw_wrap() {
        // A message wrapped via the raw (legacy) path must unwrap via the signer path.
        let (sender_sk, sender_pk) = test_keypair();
        let recipient = gen_kp().unwrap();
        let recipient_pk = recipient.public.to_hex();
        let recipient_signer = PrfSigner::new(recipient);

        let wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "cross-compat").unwrap();
        let unwrapped = block_on(unwrap_gift_with_signer(&wrapped, &recipient_signer)).unwrap();
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        assert_eq!(unwrapped.rumor.content, "cross-compat");
    }

    #[test]
    fn raw_unwrap_is_compatible_with_signer_wrap() {
        // A message wrapped via the signer path must unwrap via the raw path.
        let (sender, sender_pk) = prf_signer();
        let recipient = gen_kp().unwrap();
        let recipient_sk = *recipient.secret.as_bytes();
        let recipient_pk = recipient.public.to_hex();

        let wrapped = block_on(gift_wrap_with_signer(&sender, &recipient_pk, "reverse")).unwrap();
        let unwrapped = unwrap_gift(&wrapped, &recipient_sk).unwrap();
        assert_eq!(unwrapped.sender_pubkey, sender_pk);
        assert_eq!(unwrapped.rumor.content, "reverse");
    }

    #[test]
    fn signer_unwrap_rejects_wrong_kind() {
        let (recipient, _) = prf_signer();
        let fake = NostrEvent {
            id: "00".repeat(32),
            pubkey: "aa".repeat(32),
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![],
            content: String::new(),
            sig: "00".repeat(64),
        };
        let result = block_on(unwrap_gift_with_signer(&fake, &recipient));
        assert!(matches!(
            result,
            Err(SignerGiftWrapError::InvalidKind {
                expected: KIND_GIFT_WRAP,
                actual: 1
            })
        ));
    }

    #[test]
    fn signer_unwrap_rejects_bad_seal_signature() {
        // Same protection as the raw path: a corrupted seal signature is
        // rejected by the signer-driven unwrap.
        let (sender_sk, sender_pk) = test_keypair();
        let recipient = gen_kp().unwrap();
        let recipient_pk = recipient.public.to_hex();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();
        let recipient_signer = PrfSigner::new(recipient);

        let rumor = create_rumor(&sender_pk, &recipient_pk, "forged");
        let mut seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        seal.sig = "00".repeat(64);
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();

        let result = block_on(unwrap_gift_with_signer(&wrapped, &recipient_signer));
        assert!(
            matches!(result, Err(SignerGiftWrapError::SealVerification(_))),
            "expected SealVerification, got: {:?}",
            result
        );
    }

    #[test]
    fn signer_unwrap_rejects_rumor_pubkey_mismatch() {
        // Same protection as the raw path: a rumor authored by a different
        // pubkey than the verified seal signer is rejected.
        let (sender_sk, sender_pk) = test_keypair();
        let (_, victim_pk) = test_keypair();
        let recipient = gen_kp().unwrap();
        let recipient_pk = recipient.public.to_hex();
        let recipient_pk_bytes = hex_to_32(&recipient_pk).unwrap();
        let recipient_signer = PrfSigner::new(recipient);

        let rumor = create_rumor(&victim_pk, &recipient_pk, "impersonation");
        let seal = seal_rumor(&rumor, &sender_sk, &recipient_pk_bytes).unwrap();
        assert_eq!(seal.pubkey, sender_pk);
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();

        let result = block_on(unwrap_gift_with_signer(&wrapped, &recipient_signer));
        assert!(
            matches!(result, Err(SignerGiftWrapError::AuthorMismatch { .. })),
            "expected AuthorMismatch, got: {:?}",
            result
        );
    }

    // ── NIP-59 strictness (anagram review, 2026-10) ─────────────────────────

    /// Build a seal whose plaintext is `rumor_json` verbatim, signed by
    /// `sender_sk`, encrypted to `recipient_pk`. Lets a test smuggle in a
    /// rumor the public constructors would never produce.
    fn seal_raw_json(sender_sk: &[u8; 32], recipient_pk: &str, rumor_json: &str) -> NostrEvent {
        let recipient_pk_bytes = hex_to_32(recipient_pk).unwrap();
        let encrypted = nip44::encrypt(sender_sk, &recipient_pk_bytes, rumor_json).unwrap();
        let signing_key = SigningKey::from_bytes((sender_sk).into()).unwrap();
        let sender_pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        sign_event(
            UnsignedEvent {
                pubkey: sender_pubkey,
                created_at: randomized_timestamp(),
                kind: KIND_SEAL,
                tags: vec![],
                content: encrypted,
            },
            &signing_key,
        )
        .unwrap()
    }

    #[test]
    fn unwrap_rejects_tampered_outer_wrap() {
        // The relay verifies on ingest, but this crate is read by other
        // consumers too: a wrap whose own signature does not verify is not a
        // NIP-59 gift wrap and must never reach the decrypt step.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let mut wrapped = gift_wrap(&sender_sk, &sender_pk, &recipient_pk, "hi").unwrap();
        wrapped.sig = "00".repeat(64);
        let result = unwrap_gift(&wrapped, &recipient_sk);
        assert!(
            matches!(result, Err(GiftWrapError::WrapVerification(_))),
            "expected WrapVerification, got: {result:?}"
        );
    }

    #[test]
    fn unwrap_errors_never_echo_decrypted_content() {
        // serde's type errors quote the offending value ("invalid type: string
        // \"...\""), so a malformed rumor could leak its decrypted bytes into a
        // log line. Every error on the unwrap path must be a fixed string.
        let (sender_sk, _) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let canary = "CANARY-9f3c-decrypted-bytes";
        let rumor_json = format!(
            r#"{{"pubkey":"{p}","created_at":"{canary}","kind":14,"tags":[],"content":"x"}}"#,
            p = "a".repeat(64)
        );
        let seal = seal_raw_json(&sender_sk, &recipient_pk, &rumor_json);
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();
        let err = unwrap_gift(&wrapped, &recipient_sk).unwrap_err();
        let shown = format!("{err} / {err:?}");
        assert!(
            !shown.contains(canary),
            "error echoed decrypted content: {shown}"
        );
    }

    #[test]
    fn signer_unwrap_rejects_tampered_outer_wrap() {
        let (sender, _) = prf_signer();
        let (recipient, recipient_pk) = prf_signer();
        let mut wrapped = block_on(gift_wrap_with_signer(&sender, &recipient_pk, "hi")).unwrap();
        wrapped.sig = "00".repeat(64);
        let result = block_on(unwrap_gift_with_signer(&wrapped, &recipient));
        assert!(
            matches!(result, Err(SignerGiftWrapError::WrapVerification(_))),
            "expected WrapVerification, got: {result:?}"
        );
    }

    // ── Compatibility: every wrap shape already stored must still open ──────

    #[test]
    fn legacy_seal_without_rumor_id_still_opens() {
        // Before the seal carried the rumor's NIP-01 `id` it held a bare
        // `UnsignedEvent`. Those wraps are on the relay today.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let rumor = create_rumor(&sender_pk, &recipient_pk, "old shape");
        let bare = serde_json::to_string(&rumor).unwrap();
        assert!(!bare.contains("\"id\""));
        let seal = seal_raw_json(&sender_sk, &recipient_pk, &bare);
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();
        let got = unwrap_gift(&wrapped, &recipient_sk).unwrap();
        assert_eq!(got.rumor.content, "old shape");
        assert_eq!(got.sender_pubkey, sender_pk);
    }

    #[test]
    fn rumor_signed_by_a_foreign_client_still_opens() {
        // NIP-59 says the rumor MUST be unsigned, but the relay admits wraps
        // from clients outside this workspace. A `sig` is ignored, never a
        // reason to drop a message; the author binding still holds.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let rumor = create_rumor(&sender_pk, &recipient_pk, "signed anyway");
        let mut v: serde_json::Value = serde_json::to_value(&rumor).unwrap();
        v["id"] = serde_json::Value::String(hex::encode(crate::event::compute_event_id(&rumor)));
        v["sig"] = serde_json::Value::String("00".repeat(64));
        let seal = seal_raw_json(&sender_sk, &recipient_pk, &v.to_string());
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();
        let got = unwrap_gift(&wrapped, &recipient_sk).unwrap();
        assert_eq!(got.rumor.content, "signed anyway");
    }

    #[test]
    fn non_dm_rumor_kinds_still_open_through_both_paths() {
        // Zone-key grants (kind 21453) and poker wraps ride the same envelope
        // with `unwrap_gift_kind` / `unwrap_gift_with_signer_kind`.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        for kind in [21453u64, 30_000, 1] {
            let wrapped =
                gift_wrap_kind(&sender_sk, &sender_pk, &recipient_pk, kind, "{}").unwrap();
            let got = unwrap_gift_kind(&wrapped, &recipient_sk, kind).unwrap();
            assert_eq!(got.rumor.kind, kind);
            let (recipient_signer, recipient_signer_pk) = prf_signer();
            let wrapped =
                gift_wrap_kind(&sender_sk, &sender_pk, &recipient_signer_pk, kind, "{}").unwrap();
            let got = block_on(unwrap_gift_with_signer_kind(
                &wrapped,
                &recipient_signer,
                kind,
            ))
            .unwrap();
            assert_eq!(got.rumor.kind, kind);
        }
    }

    #[test]
    fn seal_with_tags_from_a_foreign_client_still_opens() {
        // NIP-59 says the seal's tags MUST be empty; a client outside this
        // workspace may not comply, and the relay admits its wraps. Tags are
        // ignored, never a reason to drop a message.
        let (sender_sk, sender_pk) = test_keypair();
        let (recipient_sk, recipient_pk) = test_keypair();
        let rumor = create_rumor(&sender_pk, &recipient_pk, "tagged seal");
        let encrypted = nip44::encrypt(
            &sender_sk,
            &hex_to_32(&recipient_pk).unwrap(),
            &serde_json::to_string(&rumor).unwrap(),
        )
        .unwrap();
        let signing_key = SigningKey::from_bytes((&sender_sk).into()).unwrap();
        let seal = sign_event(
            UnsignedEvent {
                pubkey: sender_pk.clone(),
                created_at: randomized_timestamp(),
                kind: KIND_SEAL,
                tags: vec![vec!["client".into(), "foreign".into()]],
                content: encrypted,
            },
            &signing_key,
        )
        .unwrap();
        let wrapped = wrap_seal(&seal, &recipient_pk).unwrap();
        let got = unwrap_gift(&wrapped, &recipient_sk).unwrap();
        assert_eq!(got.rumor.content, "tagged seal");
    }
}
