//! Sealed originals: zone-encrypted envelopes that carry a complete, signed
//! plaintext kind-42 event (ADR-2017).
//!
//! ADR-2016 encrypted *new* posts in encrypted zones but left the older
//! kind-42 history as plaintext. Re-posting that history signed by an admin
//! would forge authorship. A **sealed original** instead re-publishes each
//! message as a zone-encrypted envelope whose plaintext is the *full original
//! signed event*. Its id, author, timestamp and reply graph survive, and the
//! author's own BIP-340 signature still proves the text. Once an envelope is
//! verified, the plaintext row can be removed from the relay.
//!
//! This module is the single source of truth for the wire format. The relay,
//! the forum client, the migrator CLI and any other reader must build and
//! open envelopes through [`seal_original`] and [`open_sealed`] rather than
//! re-implementing the checks.
//!
//! # Wire format, version 1
//!
//! Outer event (what the relay stores):
//!
//! | Field        | Value |
//! |--------------|-------|
//! | `kind`       | `42` |
//! | `pubkey`     | migrator key. The relay requires it to be an admin. |
//! | `created_at` | `== inner.created_at`. The relay exempts admin sealed events from its timestamp-drift check. |
//! | `tags[0]`    | `["e", <channel_id>, "", "root"]`, the same channel as the inner event's root `e` tag |
//! | `tags[1]`    | `["zk", <zone>, "<epoch>", <zone_pk_hex>]`, the existing zone-key tag |
//! | `tags[2]`    | `["sealed", <inner.id>, "1"]`: marker, inner id and format version |
//! | `tags[3]`    | only when the inner event replies to a topic: `["e", <topic_root>, "", "reply"]`, copied from the inner event's `reply`-marked `e` tag (see [`reply_root_of`]); only when the inner event IS a topic root (a `root` channel tag and no `reply` tag): the marker `["t", "topic"]` (see [`TOPIC_MARKER`]) |
//! | `content`    | `nip44_v2_encrypt(migrator_sk, zone_pk, inner_json)` |
//! | `sig`        | the migrator's Schnorr signature |
//!
//! `inner_json` is the JSON of the original **signed** event with exactly the
//! seven NIP-01 fields `{"id","pubkey","created_at","kind","tags","content","sig"}`.
//! Extra or duplicate fields are rejected.
//!
//! # Opening
//!
//! Any zone-key holder computes
//! `text = nip44_decrypt(zone_sk, outer.pubkey, outer.content)` and parses it
//! into a [`NostrEvent`]. Then **all** of the following must hold:
//!
//! 1. `inner.kind == 42`;
//! 2. [`verify_event`] accepts `inner` (id recomputed and BIP-340 signature valid);
//! 3. `inner.id` equals the id in the outer `sealed` tag (lowercase hex);
//! 4. `inner` carries **no** `zk` tag. A sealed original wraps plaintext only,
//!    so envelopes never nest;
//! 5. `inner`'s channel equals the outer event's channel (see [`channel_of`]);
//! 6. `inner.created_at == outer.created_at`.
//!
//! If any check fails, readers must treat the envelope as undecryptable and
//! never partly trust it.
//!
//! # Rationale
//!
//! - **The outer author is the migrator.** A zone-key holder already decrypts
//!   live posts by ECDH of `zone_sk` with the outer author's pubkey, and that
//!   path works unchanged for envelopes.
//! - **The `sealed` tag is the discriminator.** A normal encrypted message
//!   whose text happens to be JSON is never mistaken for an envelope.
//! - **`created_at` is preserved.** This keeps relay pagination and ordering
//!   correct, as well as clients' unread logic. The relay's 7-day drift check
//!   (`relay_do/nip_handlers.rs` `validate_event`) therefore needs a narrow
//!   exemption for sealed kind-42 events, and admin authorship is enforced
//!   separately.
//! - **Only the channel and the topic are exposed.** A reply's topic root
//!   (its `reply`-marked `e` tag) is copied outside so the relay can page one
//!   topic; the relay and anyone with read access to its database therefore
//!   learn which envelopes share a topic, and each topic's volume and timing,
//!   not its name or content (the root is sealed too). `quote` targets, any
//!   other `e` tags and all `p` tags stay inside the ciphertext. A topic
//!   root carries no outer topic tag; it carries the outer marker
//!   `["t", "topic"]` instead, so one `{"#t":["topic"],"#e":[channel]}`
//!   query lists a section's topics. The relay could already derive the set
//!   of roots (and their dates to the second) from the replies' topic tags,
//!   so the marker adds essentially nothing. Additive: the version marker stays
//!   `1`, and envelopes sealed without the topic tag still open.
//!
//! # Trust boundary
//!
//! [`open_sealed`] does not verify the *outer* signature. The relay verifies
//! every event on ingress, and a forged outer pubkey fails NIP-44 MAC
//! verification anyway. Callers that accept events from untrusted sources
//! other than the relay should run [`verify_event`] on the outer event first.
//! Matching the outer `zk` tag to the right zone key is also the caller's
//! job, as for any encrypted post.
//!
//! # Example
//!
//! ```
//! use nostr_bbs_core::keys::SecretKey;
//! use nostr_bbs_sealed_original::{open_sealed, parse_sealed, seal_original};
//! use nostr_bbs_core::{sign_event, UnsignedEvent};
//!
//! // Fixed test keys: the original author, the migrator (an admin) and the zone key.
//! let author = SecretKey::from_bytes([0x11; 32]).unwrap();
//! let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
//! let zone = SecretKey::from_bytes([0x33; 32]).unwrap();
//! let channel = "c".repeat(64);
//!
//! let signing_key = k256::schnorr::SigningKey::from_bytes((author.as_bytes()).into()).unwrap();
//! let original = sign_event(
//!     UnsignedEvent {
//!         pubkey: author.public_key().to_hex(),
//!         created_at: 1_700_000_000,
//!         kind: 42,
//!         tags: vec![vec!["e".into(), channel.clone(), "".into(), "root".into()]],
//!         content: "hello from before encryption".into(),
//!     },
//!     &signing_key,
//! )
//! .unwrap();
//!
//! let envelope =
//!     seal_original(&original, "zone3", 1, &zone.public_key().to_hex(), &migrator).unwrap();
//! assert_eq!(envelope.created_at, original.created_at);
//! assert_eq!(parse_sealed(&envelope.tags).unwrap().inner_id, original.id);
//!
//! let opened = open_sealed(&envelope, zone.as_bytes()).unwrap();
//! assert_eq!(opened.id, original.id);
//! assert_eq!(opened.content, original.content);
//! ```

use k256::schnorr::SigningKey;
use nostr_bbs_core::event::{sign_event, verify_event, NostrEvent, UnsignedEvent};
use nostr_bbs_core::keys::SecretKey;
use nostr_bbs_core::nip44;
use serde::Deserialize;
use thiserror::Error;

/// Tag name marking a sealed-original envelope: `["sealed", <inner id>, <version>]`.
pub const SEALED_TAG: &str = "sealed";

/// The only envelope format version this module builds and opens.
pub const SEALED_VERSION: &str = "1";

/// Kind of both the envelope and the original it wraps (NIP-28 channel message).
const KIND_CHANNEL_MESSAGE: u64 = 42;

/// Zone-key tag name. It must match the forum client's `zone_crypto::ZK_TAG`
/// and the relay's `zone_config::is_zone_ciphertext`.
const ZK_TAG: &str = "zk";

/// Errors from sealing or opening a sealed-original envelope.
///
/// The `Display` text is short and free of secrets, so it can be written to
/// UI or CLI logs. Every variant means the same thing to a reader: render the
/// envelope as undecryptable.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealError {
    /// The event is not kind 42. On open this is **check 1** for the inner
    /// event; it also applies to the outer envelope and, on seal, to the
    /// original.
    #[error("sealed original: expected kind 42, got {0}")]
    WrongKind(u64),

    /// The inner or original event failed [`verify_event`]: its id does not
    /// match the canonical serialisation, or its signature is invalid
    /// (**check 2**).
    #[error("sealed original: inner event id or signature does not verify")]
    InvalidSignature,

    /// The decrypted event's id differs from the id in the outer `sealed`
    /// tag (**check 3**).
    #[error("sealed original: inner id does not match the sealed tag")]
    IdMismatch,

    /// The inner or original event already carries a `zk` tag. Sealed
    /// originals wrap plaintext only and never nest (**check 4**).
    #[error("sealed original: inner event is already zone-encrypted")]
    NestedZoneKey,

    /// The inner event's channel differs from the outer envelope's channel
    /// (**check 5**), or the envelope's thread placement disagrees with the
    /// inner event (**check 7**): an outer topic tag that is not the inner
    /// `reply` root, an outer topic tag on an inner event that replies to
    /// nothing, or any outer `p` tag or other `e` tag.
    #[error("sealed original: inner channel or topic does not match the envelope")]
    ChannelMismatch,

    /// The inner `created_at` differs from the outer `created_at` (**check 6**).
    #[error("sealed original: inner created_at does not match the envelope")]
    CreatedAtMismatch,

    /// The outer event has no well-formed `sealed` tag (see [`parse_sealed`]).
    #[error("sealed original: missing or malformed sealed tag")]
    NotSealed,

    /// The `sealed` tag names a format version this build does not understand.
    #[error("sealed original: unsupported format version {0}")]
    UnsupportedVersion(u32),

    /// The original (on seal) or the outer envelope (on open) has no channel
    /// `e` tag.
    #[error("sealed original: no channel e-tag")]
    MissingChannel,

    /// The zone name, epoch or zone public key given to [`seal_original`] is
    /// not well formed. The zone must be non-empty, the epoch at least 1 and
    /// the key 64 hex characters on the curve.
    #[error("sealed original: invalid zone key parameters: {0}")]
    InvalidZoneKey(&'static str),

    /// NIP-44 encryption of the inner JSON failed, for example because the
    /// original exceeds the 65 535-byte plaintext ceiling.
    #[error("sealed original: encryption failed: {0}")]
    Encrypt(String),

    /// NIP-44 decryption failed: wrong zone key, wrong outer author or
    /// tampered ciphertext.
    #[error("sealed original: decryption failed")]
    Decrypt,

    /// The decrypted plaintext is not exactly one NIP-01 event with the
    /// seven standard fields. Extra, missing or duplicate fields all land here.
    #[error("sealed original: inner payload is not a well-formed event")]
    MalformedInner,

    /// Signing the outer envelope failed.
    #[error("sealed original: signing failed: {0}")]
    Sign(String),
}

/// A parsed `["sealed", <inner id>, <version>]` tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRef {
    /// Id of the wrapped original event, as lowercase 64-character hex.
    pub inner_id: String,
    /// Envelope format version. Only `1` ([`SEALED_VERSION`]) can be opened.
    pub version: u32,
}

/// Parse the first well-formed `sealed` tag.
///
/// A tag is well formed when it has at least three elements, its second
/// element is 64 hex characters and its third is a decimal `u32`. The inner id
/// is lowercased. The version is **not** restricted to [`SEALED_VERSION`]
/// here; [`open_sealed`] rejects unknown versions. Use [`has_sealed_tag`] for
/// policy decisions that must also catch malformed markers.
///
/// ```
/// use nostr_bbs_sealed_original::parse_sealed;
/// let id = "ab".repeat(32);
/// let tags = vec![vec!["sealed".to_string(), id.clone(), "1".to_string()]];
/// let r = parse_sealed(&tags).unwrap();
/// assert_eq!((r.inner_id.as_str(), r.version), (id.as_str(), 1));
/// assert!(parse_sealed(&[vec!["sealed".to_string(), "nothex".to_string(), "1".to_string()]]).is_none());
/// ```
pub fn parse_sealed(tags: &[Vec<String>]) -> Option<SealedRef> {
    tags.iter().find_map(|t| {
        if t.len() < 3 || t[0] != SEALED_TAG || !is_hex64(&t[1]) {
            return None;
        }
        let version: u32 = t[2].parse().ok()?;
        Some(SealedRef {
            inner_id: t[1].to_ascii_lowercase(),
            version,
        })
    })
}

/// Whether any tag is named `sealed`, well formed or not.
///
/// Use this for gatekeeping, such as the relay's admin-only rule, so that a
/// malformed marker cannot slip past a check that keys on [`parse_sealed`].
///
/// ```
/// use nostr_bbs_sealed_original::has_sealed_tag;
/// assert!(has_sealed_tag(&[vec!["sealed".to_string()]]));
/// assert!(!has_sealed_tag(&[vec!["e".to_string(), "x".to_string()]]));
/// ```
pub fn has_sealed_tag(tags: &[Vec<String>]) -> bool {
    tags.iter()
        .any(|t| t.first().map(String::as_str) == Some(SEALED_TAG))
}

/// The channel a kind-42 event belongs to: the value of the first `e` tag
/// marked `root`, or else the first `e` tag.
///
/// This prefers the root marker, unlike [`nostr_bbs_core::thread::post_root_channel`],
/// so a reply whose `reply`-marked `e` tag comes before its `root` tag still
/// maps to the right channel.
///
/// ```
/// use nostr_bbs_sealed_original::channel_of;
/// use nostr_bbs_core::NostrEvent;
/// let ev = NostrEvent {
///     id: String::new(), pubkey: String::new(), created_at: 0, kind: 42, sig: String::new(),
///     content: String::new(),
///     tags: vec![
///         vec!["e".into(), "parent".into(), "".into(), "reply".into()],
///         vec!["e".into(), "chan".into(), "".into(), "root".into()],
///     ],
/// };
/// assert_eq!(channel_of(&ev), Some("chan"));
/// ```
pub fn channel_of(ev: &NostrEvent) -> Option<&str> {
    let is_e = |t: &&Vec<String>| t.first().map(String::as_str) == Some("e") && t.len() >= 2;
    ev.tags
        .iter()
        .filter(is_e)
        .find(|t| t.get(3).map(String::as_str) == Some("root"))
        .or_else(|| ev.tags.iter().find(is_e))
        .map(|t| t[1].as_str())
}

/// The value of the outer `t` tag that marks a sealed topic root
/// (`["t", "topic"]`), set by [`seal_original`] when the original is a topic
/// root: a channel `root` tag and no `reply` tag.
pub const TOPIC_MARKER: &str = "topic";

/// Whether `ev` is shaped as a topic root: a `root`-marked `e` tag and no
/// `reply`-marked one.
pub fn is_topic_root(ev: &NostrEvent) -> bool {
    reply_root_of(ev).is_none()
        && ev
            .tags
            .iter()
            .any(|t| t.len() >= 4 && t[0] == "e" && t[3] == "root")
}

/// The topic root a kind-42 replies to: the value of its first `e` tag whose
/// marker is exactly `reply` (`["e", <root>, <relay>, "reply"]`), chosen by
/// marker, never by position. A `quote` or unmarked `e` tag is never a topic.
pub fn reply_root_of(ev: &NostrEvent) -> Option<&str> {
    ev.tags
        .iter()
        .find(|t| t.len() >= 4 && t[0] == "e" && t[3] == "reply")
        .map(|t| t[1].as_str())
}

/// Seal a plaintext kind-42 `original` into a zone-encrypted envelope signed
/// by `migrator_sk`.
///
/// First the original is validated: it must be kind 42 (**check 1**), pass
/// [`verify_event`] (**check 2**), carry no `zk` tag (**check 4**) and have a
/// channel `e` tag. The envelope then satisfies checks 3, 5 and 6 by
/// construction. Its tags are, in order, `["e", channel, "", "root"]`,
/// `["zk", zone, epoch, zone_pk_hex]` and `["sealed", original.id, "1"]`.
/// Its `created_at` is the original's, and its content is the NIP-44 v2
/// encryption of the original's JSON from `migrator_sk` to the zone public
/// key.
///
/// `zone` must be non-empty, `epoch` at least 1 and `zone_pk_hex` a valid
/// 64-hex x-only public key. These are the same shape rules the relay applies
/// to `zk` tags. The zone public key is written lowercase.
///
/// The migrator pubkey must be a relay admin for the relay to accept the
/// envelope. That rule is enforced by the relay, not here.
pub fn seal_original(
    original: &NostrEvent,
    zone: &str,
    epoch: u32,
    zone_pk_hex: &str,
    migrator_sk: &SecretKey,
) -> Result<NostrEvent, SealError> {
    check_original(original)?;
    let zone_pk = check_zone_key(zone, epoch, zone_pk_hex)?;
    seal_checked(original, zone, epoch, &zone_pk, migrator_sk, |inner| {
        nip44::encrypt(migrator_sk.as_bytes(), &zone_pk, inner)
    })
}

/// Seals many originals into one zone key: [`seal_original`] with the zone
/// key validated and the NIP-44 conversation key (migrator x zone pubkey)
/// derived ONCE, for bulk sealing (e.g. an offline, multi-threaded pass).
///
/// Every envelope is exactly what [`seal_original`] would produce for the
/// same inputs (same checks on each original, same tags, same signer), apart
/// from the random NIP-44 nonce; [`open_sealed`] accepts both. The
/// conversation key is derived internally from the key it is used with, so
/// it cannot be paired with the wrong zone. `Send + Sync`: share one sealer
/// across threads.
///
/// # Example
///
/// ```
/// use nostr_bbs_core::keys::SecretKey;
/// use nostr_bbs_sealed_original::{open_sealed, OriginalSealer};
/// use nostr_bbs_core::{sign_event_deterministic, UnsignedEvent};
///
/// let author = k256::schnorr::SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
/// let original = sign_event_deterministic(
///     UnsignedEvent {
///         pubkey: hex::encode(author.verifying_key().to_bytes()),
///         created_at: 1_600_000_000,
///         kind: 42,
///         tags: vec![vec!["e".into(), "c".repeat(64), "".into(), "root".into()]],
///         content: "hello".into(),
///     },
///     &author,
/// )
/// .unwrap();
/// let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
/// let zone_sk = [0x33u8; 32];
/// let zone_pk = SecretKey::from_bytes(zone_sk).unwrap().public_key().to_hex();
/// let sealer = OriginalSealer::new("zone2", 1, &zone_pk, migrator).unwrap();
/// let outer = sealer.seal(&original).unwrap();
/// assert_eq!(open_sealed(&outer, &zone_sk).unwrap().id, original.id);
/// ```
pub struct OriginalSealer {
    zone: String,
    epoch: u32,
    zone_pk: [u8; 32],
    migrator_sk: SecretKey,
    conversation_key: [u8; 32],
}

impl OriginalSealer {
    /// Validate the zone key and derive the conversation key once.
    ///
    /// # Errors
    ///
    /// [`SealError::InvalidZoneKey`] for an empty zone, epoch 0, or a zone
    /// pubkey that is not 64 hex or not on the curve; [`SealError::Encrypt`]
    /// if the conversation key cannot be derived.
    pub fn new(
        zone: &str,
        epoch: u32,
        zone_pk_hex: &str,
        migrator_sk: SecretKey,
    ) -> Result<Self, SealError> {
        let zone_pk = check_zone_key(zone, epoch, zone_pk_hex)?;
        let conversation_key = nip44::conversation_key(migrator_sk.as_bytes(), &zone_pk)
            .map_err(|e| SealError::Encrypt(e.to_string()))?;
        Ok(Self {
            zone: zone.to_string(),
            epoch,
            zone_pk,
            migrator_sk,
            conversation_key,
        })
    }

    /// Seal one original (the same per-original checks as [`seal_original`]).
    ///
    /// # Errors
    ///
    /// As [`seal_original`] for the original.
    pub fn seal(&self, original: &NostrEvent) -> Result<NostrEvent, SealError> {
        check_original(original)?;
        seal_checked(
            original,
            &self.zone,
            self.epoch,
            &self.zone_pk,
            &self.migrator_sk,
            |inner| nip44::encrypt_with_conversation_key(&self.conversation_key, inner),
        )
    }
}

impl core::fmt::Debug for OriginalSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OriginalSealer")
            .field("zone", &self.zone)
            .field("epoch", &self.epoch)
            .field("zone_pk", &hex::encode(self.zone_pk))
            .finish_non_exhaustive()
    }
}

/// The per-original checks of [`seal_original`].
fn check_original(original: &NostrEvent) -> Result<(), SealError> {
    if original.kind != KIND_CHANNEL_MESSAGE {
        return Err(SealError::WrongKind(original.kind));
    }
    if !verify_event(original) {
        return Err(SealError::InvalidSignature);
    }
    if has_zk_tag(&original.tags) {
        return Err(SealError::NestedZoneKey);
    }
    channel_of(original).ok_or(SealError::MissingChannel)?;
    Ok(())
}

/// The zone-key checks of [`seal_original`]; the decoded zone pubkey.
fn check_zone_key(zone: &str, epoch: u32, zone_pk_hex: &str) -> Result<[u8; 32], SealError> {
    if zone.is_empty() {
        return Err(SealError::InvalidZoneKey("empty zone"));
    }
    if epoch < 1 {
        return Err(SealError::InvalidZoneKey("epoch must be >= 1"));
    }
    let zone_pk =
        decode_hex32(zone_pk_hex).ok_or(SealError::InvalidZoneKey("zone pubkey must be 64 hex"))?;
    nostr_bbs_core::keys::PublicKey::from_bytes(zone_pk)
        .map_err(|_| SealError::InvalidZoneKey("zone pubkey is not on the curve"))?;
    Ok(zone_pk)
}

/// Build the envelope for a checked original with `encrypt` for the content.
fn seal_checked(
    original: &NostrEvent,
    zone: &str,
    epoch: u32,
    zone_pk: &[u8; 32],
    migrator_sk: &SecretKey,
    encrypt: impl FnOnce(&str) -> Result<String, nip44::Nip44Error>,
) -> Result<NostrEvent, SealError> {
    let channel = channel_of(original).ok_or(SealError::MissingChannel)?;
    // `NostrEvent` serialises exactly the seven NIP-01 fields in declaration order.
    let inner_json = serde_json::to_string(original).map_err(|_| SealError::MalformedInner)?;
    let content = encrypt(&inner_json).map_err(|e| SealError::Encrypt(e.to_string()))?;

    // The only thread metadata exposed: the topic the original replies to, so
    // the relay can page one topic (`#e:[topic]`). Copied from the original,
    // never supplied by the caller; `quote` and `p` tags stay inside.
    let topic = reply_root_of(original);
    assemble_envelope(
        content,
        channel,
        topic,
        is_topic_root(original),
        original.created_at,
        &original.id,
        zone,
        epoch,
        zone_pk,
        migrator_sk,
    )
}

/// Open a sealed-original envelope with the zone secret key and return the
/// verified original event.
///
/// The outer event must be kind 42 with a well-formed version-1 `sealed` tag
/// and a channel `e` tag. Its content is NIP-44-decrypted with
/// `zone_sk × outer.pubkey` and parsed strictly: exactly the seven NIP-01
/// fields, with nothing extra or duplicated. Then **all seven checks** must
/// pass:
///
/// 1. `inner.kind == 42` ([`SealError::WrongKind`]);
/// 2. [`verify_event`] accepts `inner` ([`SealError::InvalidSignature`]);
/// 3. `inner.id` equals the `sealed` tag's id ([`SealError::IdMismatch`]);
/// 4. `inner` has no `zk` tag ([`SealError::NestedZoneKey`]);
/// 5. [`channel_of`] `inner` equals [`channel_of`] `outer` ([`SealError::ChannelMismatch`]);
/// 6. `inner.created_at == outer.created_at` ([`SealError::CreatedAtMismatch`]);
/// 7. thread placement and outer shape ([`SealError::ChannelMismatch`]): the
///    outer carries no `e` tag beyond the channel and an optional topic tag
///    and no `p` tag; an outer topic tag equals `inner`'s reply root; and a
///    topic-root marker appears only on a root-shaped `inner`. An envelope
///    sealed before the topic tag existed (no outer topic) still opens.
///
/// Any error means the envelope is undecryptable. Callers must not fall back
/// to showing partial data. The outer signature is not verified here; see the
/// module-level *Trust boundary* section.
pub fn open_sealed(outer: &NostrEvent, zone_sk: &[u8; 32]) -> Result<NostrEvent, SealError> {
    open_with(outer, |migrator_pk, content| {
        nip44::decrypt(zone_sk, migrator_pk, content).map_err(|_| SealError::Decrypt)
    })
}

/// [`open_sealed`] with the NIP-44 conversation key of the zone secret and
/// the envelope's author already derived ([`nip44::conversation_key`]`(zone_sk,
/// author_pk)`), so a reader opening many envelopes from one migrator pays
/// the ECDH once instead of per envelope.
///
/// `author_pk` is the x-only public key the conversation key was derived
/// for. The envelope is refused with [`SealError::Decrypt`] unless its outer
/// `pubkey` is exactly that key, before any decryption, so the key is bound
/// to its author by the API rather than left to each caller. (A key derived
/// for another author would also fail the NIP-44 MAC; the explicit check
/// keeps the binding even if a caller pairs the wrong cached key.)
///
/// The result is otherwise identical to [`open_sealed`]'s for the same
/// envelope and key, and **all seven checks** run the same way, including the
/// inner event's id and BIP-340 signature. As for [`open_sealed`], the outer
/// signature is not verified here.
///
/// # Errors
///
/// [`SealError::Decrypt`] when `outer.pubkey` is not `author_pk` or the key
/// does not open the envelope; otherwise the same errors as [`open_sealed`].
///
/// # Example
///
/// ```
/// use nostr_bbs_core::keys::SecretKey;
/// use nostr_bbs_core::nip44::conversation_key;
/// use nostr_bbs_sealed_original::{open_sealed, open_sealed_with_conversation_key, seal_original, SealError};
/// use nostr_bbs_core::{sign_event_deterministic, UnsignedEvent};
///
/// let author = k256::schnorr::SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
/// let original = sign_event_deterministic(
///     UnsignedEvent {
///         pubkey: hex::encode(author.verifying_key().to_bytes()),
///         created_at: 1_600_000_000,
///         kind: 42,
///         tags: vec![vec!["e".into(), "c".repeat(64), "".into(), "root".into()]],
///         content: "hello".into(),
///     },
///     &author,
/// )
/// .unwrap();
/// let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
/// let migrator_pk = *migrator.public_key().as_bytes();
/// let zone_sk = [0x33u8; 32];
/// let zone_pk = SecretKey::from_bytes(zone_sk).unwrap().public_key().to_hex();
/// let outer = seal_original(&original, "zone2", 1, &zone_pk, &migrator).unwrap();
///
/// let ck = conversation_key(&zone_sk, &migrator_pk).unwrap();
/// let opened = open_sealed_with_conversation_key(&outer, &migrator_pk, &ck).unwrap();
/// let plain = open_sealed(&outer, &zone_sk).unwrap();
/// assert_eq!(serde_json::to_string(&opened).unwrap(), serde_json::to_string(&plain).unwrap());
/// assert_eq!(opened.id, original.id);
///
/// // The key is bound to its author: naming anyone else is refused.
/// let other = *SecretKey::from_bytes([0x44; 32]).unwrap().public_key().as_bytes();
/// assert_eq!(open_sealed_with_conversation_key(&outer, &other, &ck).unwrap_err(), SealError::Decrypt);
/// ```
pub fn open_sealed_with_conversation_key(
    outer: &NostrEvent,
    author_pk: &[u8; 32],
    conversation_key: &[u8; 32],
) -> Result<NostrEvent, SealError> {
    open_with(outer, |migrator_pk, content| {
        if migrator_pk != author_pk {
            return Err(SealError::Decrypt);
        }
        nip44::decrypt_with_conversation_key(conversation_key, content)
            .map_err(|_| SealError::Decrypt)
    })
}

/// The shared body of [`open_sealed`] and [`open_sealed_with_conversation_key`]:
/// outer shape checks, `decrypt(migrator_pk, content)`, strict inner parse,
/// then the seven checks.
fn open_with(
    outer: &NostrEvent,
    decrypt: impl FnOnce(&[u8; 32], &str) -> Result<String, SealError>,
) -> Result<NostrEvent, SealError> {
    if outer.kind != KIND_CHANNEL_MESSAGE {
        return Err(SealError::WrongKind(outer.kind));
    }
    let sealed = parse_sealed(&outer.tags).ok_or(SealError::NotSealed)?;
    if sealed.version.to_string() != SEALED_VERSION {
        return Err(SealError::UnsupportedVersion(sealed.version));
    }
    let outer_channel = channel_of(outer).ok_or(SealError::MissingChannel)?;
    let migrator_pk = decode_hex32(&outer.pubkey).ok_or(SealError::Decrypt)?;

    let text = decrypt(&migrator_pk, &outer.content)?;
    let inner: NostrEvent = serde_json::from_str::<InnerWire>(&text)
        .map_err(|_| SealError::MalformedInner)?
        .into();

    // 1. kind
    if inner.kind != KIND_CHANNEL_MESSAGE {
        return Err(SealError::WrongKind(inner.kind));
    }
    // 2. id recomputed + BIP-340 signature
    if !verify_event(&inner) {
        return Err(SealError::InvalidSignature);
    }
    // 3. id bound to the outer marker (verified ids are lowercase hex)
    if inner.id != sealed.inner_id {
        return Err(SealError::IdMismatch);
    }
    // 4. no nesting
    if has_zk_tag(&inner.tags) {
        return Err(SealError::NestedZoneKey);
    }
    // 5. same channel
    if channel_of(&inner) != Some(outer_channel) {
        return Err(SealError::ChannelMismatch);
    }
    // 6. same timestamp
    if inner.created_at != outer.created_at {
        return Err(SealError::CreatedAtMismatch);
    }
    // 7. thread placement and outer shape: the outer envelope may name the
    //    topic the inner event replies to, and nothing else. An outer topic tag must be the
    //    inner `reply` root, and an inner event that replies to nothing (a
    //    topic root) carries none. No other outer `e` tag and no `p` tag, so
    //    quote targets and mentions never leave the ciphertext and a relay
    //    query cannot file the envelope under another thread. Envelopes
    //    sealed before the topic tag existed (no outer topic) still open.
    if !outer_shape_ok(outer, outer_channel) {
        return Err(SealError::ChannelMismatch);
    }
    if let Some(topic) = reply_root_of(outer) {
        if reply_root_of(&inner) != Some(topic) {
            return Err(SealError::ChannelMismatch);
        }
    }
    // A topic-root marker only on a root-shaped inner event.
    let marked = outer
        .tags
        .iter()
        .any(|t| t.len() == 2 && t[0] == "t" && t[1] == TOPIC_MARKER);
    if marked && !is_topic_root(&inner) {
        return Err(SealError::ChannelMismatch);
    }
    Ok(inner)
}

// ── Internals ────────────────────────────────────────────────────────────────

/// Strict mirror of [`NostrEvent`] for the inner payload. `NostrEvent` itself
/// tolerates unknown fields, but the wire format admits exactly seven.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InnerWire {
    id: String,
    pubkey: String,
    created_at: u64,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

impl From<InnerWire> for NostrEvent {
    fn from(w: InnerWire) -> Self {
        NostrEvent {
            id: w.id,
            pubkey: w.pubkey,
            created_at: w.created_at,
            kind: w.kind,
            tags: w.tags,
            content: w.content,
            sig: w.sig,
        }
    }
}

/// Encrypt `inner_json` to the zone key and sign the outer envelope. This does
/// not validate the plaintext, so tests can craft hostile envelopes with it.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn build_envelope(
    inner_json: &str,
    channel: &str,
    topic: Option<&str>,
    root_marker: bool,
    created_at: u64,
    inner_id: &str,
    zone: &str,
    epoch: u32,
    zone_pk: &[u8; 32],
    migrator_sk: &SecretKey,
) -> Result<NostrEvent, SealError> {
    let content = nip44::encrypt(migrator_sk.as_bytes(), zone_pk, inner_json)
        .map_err(|e| SealError::Encrypt(e.to_string()))?;
    assemble_envelope(
        content,
        channel,
        topic,
        root_marker,
        created_at,
        inner_id,
        zone,
        epoch,
        zone_pk,
        migrator_sk,
    )
}

/// The envelope for already-encrypted `content`: the tags, the signer.
#[allow(clippy::too_many_arguments)]
fn assemble_envelope(
    content: String,
    channel: &str,
    topic: Option<&str>,
    root_marker: bool,
    created_at: u64,
    inner_id: &str,
    zone: &str,
    epoch: u32,
    zone_pk: &[u8; 32],
    migrator_sk: &SecretKey,
) -> Result<NostrEvent, SealError> {
    let mut tags = vec![
        vec![
            "e".to_string(),
            channel.to_string(),
            String::new(),
            "root".to_string(),
        ],
        vec![
            ZK_TAG.to_string(),
            zone.to_string(),
            epoch.to_string(),
            hex::encode(zone_pk),
        ],
        vec![
            SEALED_TAG.to_string(),
            inner_id.to_string(),
            SEALED_VERSION.to_string(),
        ],
    ];
    if root_marker && topic.is_none() {
        tags.push(vec!["t".to_string(), TOPIC_MARKER.to_string()]);
    }
    if let Some(topic) = topic {
        tags.push(vec![
            "e".to_string(),
            topic.to_string(),
            String::new(),
            "reply".to_string(),
        ]);
    }
    let unsigned = UnsignedEvent {
        pubkey: migrator_sk.public_key().to_hex(),
        created_at,
        kind: KIND_CHANNEL_MESSAGE,
        tags,
        content,
    };
    let signing_key = SigningKey::from_bytes((migrator_sk.as_bytes()).into())
        .map_err(|e| SealError::Sign(e.to_string()))?;
    sign_event(unsigned, &signing_key).map_err(|e| SealError::Sign(e.to_string()))
}

/// The outer tags are exactly what [`build_envelope`] writes: the channel
/// `["e", channel, "", "root"]`, the `zk` and `sealed` tags, and at most one
/// of: a topic `["e", topic, "", "reply"]` or the root marker `["t", "topic"]`, each with exactly those elements (empty
/// relay hint). Any other tag, hint or extra element is metadata the format
/// does not expose (check 7).
fn outer_shape_ok(outer: &NostrEvent, channel: &str) -> bool {
    let mut channels = 0usize;
    let mut topics = 0usize;
    let mut markers = 0usize;
    for tag in &outer.tags {
        match tag.first().map(String::as_str) {
            Some("e")
                if tag.len() == 4 && tag[2].is_empty() && tag[3] == "root" && tag[1] == channel =>
            {
                channels += 1
            }
            Some("e")
                if tag.len() == 4
                    && tag[2].is_empty()
                    && tag[3] == "reply"
                    && is_hex64(&tag[1]) =>
            {
                topics += 1
            }
            Some("t") if tag.len() == 2 && tag[1] == TOPIC_MARKER => markers += 1,
            Some(ZK_TAG) | Some(SEALED_TAG) => {}
            _ => return false,
        }
    }
    channels == 1 && topics <= 1 && markers <= 1 && !(topics == 1 && markers == 1)
}

fn has_zk_tag(tags: &[Vec<String>]) -> bool {
    tags.iter()
        .any(|t| t.first().map(String::as_str) == Some(ZK_TAG))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if !is_hex64(s) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREATED_AT: u64 = 1_700_000_000;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_bytes([byte; 32]).unwrap()
    }
    fn author() -> SecretKey {
        key(0x11)
    }
    fn migrator() -> SecretKey {
        key(0x22)
    }
    fn zone() -> SecretKey {
        key(0x33)
    }
    fn channel() -> String {
        "c".repeat(64)
    }
    fn zone_pk_hex() -> String {
        zone().public_key().to_hex()
    }

    fn sign(
        sk: &SecretKey,
        kind: u64,
        created_at: u64,
        tags: Vec<Vec<String>>,
        content: &str,
    ) -> NostrEvent {
        let signing_key = SigningKey::from_bytes((sk.as_bytes()).into()).unwrap();
        sign_event(
            UnsignedEvent {
                pubkey: sk.public_key().to_hex(),
                created_at,
                kind,
                tags,
                content: content.to_string(),
            },
            &signing_key,
        )
        .unwrap()
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    /// A threaded reply with a `p` tag, so the test proves the inner tags
    /// survive while only the channel tag is exposed.
    /// The conversation-key path agrees with `open_sealed` on a good envelope
    /// and on every rejection: same result, same check failing.
    #[test]
    fn opening_with_a_conversation_key_matches_open_sealed() {
        let zone_sk = *zone().as_bytes();
        let mpk = *migrator().public_key().as_bytes();
        let ck = nostr_bbs_core::nip44::conversation_key(&zone_sk, &mpk).unwrap();
        let good = seal_original(&original(), "zone2", 1, &zone_pk_hex(), &migrator()).unwrap();
        assert_eq!(
            serde_json::to_string(&open_sealed_with_conversation_key(&good, &mpk, &ck).unwrap())
                .unwrap(),
            serde_json::to_string(&open_sealed(&good, &zone_sk).unwrap()).unwrap()
        );

        let mut variants: Vec<NostrEvent> = Vec::new();
        let mut v = good.clone();
        v.kind = 1;
        variants.push(v);
        let mut v = good.clone();
        v.tags.retain(|t| t[0] != "sealed");
        variants.push(v);
        let mut v = good.clone();
        v.created_at += 1;
        variants.push(v);
        let mut v = good.clone();
        v.content = v.content.replacen('A', "B", 1);
        variants.push(v);
        let mut v = good.clone();
        for t in v.tags.iter_mut().filter(|t| t[0] == "sealed") {
            t[1] = "0".repeat(64);
        }
        variants.push(v);
        for v in &variants {
            assert_eq!(
                format!("{:?}", open_sealed_with_conversation_key(v, &mpk, &ck)),
                format!("{:?}", open_sealed(v, &zone_sk)),
                "{v:?}"
            );
        }

        // A key for another author or another zone secret never opens it.
        let other_pk = *key(0x77).public_key().as_bytes();
        let other = nostr_bbs_core::nip44::conversation_key(&zone_sk, &other_pk).unwrap();
        assert!(matches!(
            open_sealed_with_conversation_key(&good, &mpk, &other),
            Err(SealError::Decrypt)
        ));
    }

    /// The conversation key is bound to `author_pk`: an envelope whose outer
    /// pubkey is anyone else is refused before decryption, even when the
    /// caller hands over the right key for that envelope.
    #[test]
    fn opening_with_a_conversation_key_refuses_a_mismatched_author() {
        let zone_sk = *zone().as_bytes();
        let mpk = *migrator().public_key().as_bytes();
        let ck = nostr_bbs_core::nip44::conversation_key(&zone_sk, &mpk).unwrap();
        let good = seal_original(&original(), "zone2", 1, &zone_pk_hex(), &migrator()).unwrap();
        let other_pk = *key(0x77).public_key().as_bytes();
        assert_eq!(
            open_sealed_with_conversation_key(&good, &other_pk, &ck).unwrap_err(),
            SealError::Decrypt,
            "right key, wrong stated author"
        );
        let mut relabelled = good.clone();
        relabelled.pubkey = hex::encode(other_pk);
        assert_eq!(
            open_sealed_with_conversation_key(&relabelled, &mpk, &ck).unwrap_err(),
            SealError::Decrypt,
            "envelope claims another author"
        );
        assert!(open_sealed_with_conversation_key(&good, &mpk, &ck).is_ok());
    }

    fn original() -> NostrEvent {
        sign(
            &author(),
            42,
            CREATED_AT,
            vec![
                tag(&["e", &channel(), "", "root"]),
                tag(&["e", &"d".repeat(64), "", "reply"]),
                tag(&["p", &"e".repeat(64)]),
            ],
            "the plaintext of a family-zone post",
        )
    }

    /// Envelope around arbitrary plaintext, bypassing `seal_original`'s checks.
    fn craft(inner_json: &str, channel: &str, created_at: u64, inner_id: &str) -> NostrEvent {
        let zone_pk = decode_hex32(&zone_pk_hex()).unwrap();
        build_envelope(
            inner_json,
            channel,
            None,
            false,
            created_at,
            inner_id,
            "zone3",
            1,
            &zone_pk,
            &migrator(),
        )
        .unwrap()
    }

    fn craft_around(inner: &NostrEvent) -> NostrEvent {
        craft(
            &serde_json::to_string(inner).unwrap(),
            &channel(),
            inner.created_at,
            &inner.id,
        )
    }

    fn open(outer: &NostrEvent) -> Result<NostrEvent, SealError> {
        open_sealed(outer, zone().as_bytes())
    }

    // ── Round trip and wire shape ───────────────────────────────────────────

    #[test]
    fn round_trip_restores_the_original_byte_for_byte() {
        let orig = original();
        let outer = seal_original(&orig, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        let inner = open(&outer).unwrap();
        assert_eq!(
            serde_json::to_string(&inner).unwrap(),
            serde_json::to_string(&orig).unwrap()
        );
    }

    #[test]
    fn envelope_matches_the_wire_format() {
        let orig = original();
        let outer = seal_original(&orig, "zone3", 7, &zone_pk_hex(), &migrator()).unwrap();
        assert!(verify_event(&outer));
        assert_eq!(outer.kind, 42);
        assert_eq!(outer.pubkey, migrator().public_key().to_hex());
        assert_eq!(outer.created_at, orig.created_at);
        assert_eq!(
            outer.tags,
            vec![
                tag(&["e", &channel(), "", "root"]),
                tag(&["zk", "zone3", "7", &zone_pk_hex()]),
                tag(&["sealed", &orig.id, "1"]),
                tag(&["e", &"d".repeat(64), "", "reply"]),
            ]
        );
        // The topic is outside; the original's p tag and text are not.
        assert!(!outer.content.contains(&"e".repeat(64)));
        assert!(!outer.content.contains(&"d".repeat(64)));
        assert!(!outer.content.contains("plaintext"));
        assert_eq!(
            parse_sealed(&outer.tags),
            Some(SealedRef {
                inner_id: orig.id.clone(),
                version: 1
            })
        );
    }

    #[test]
    fn inner_json_has_exactly_the_seven_nip01_fields() {
        let json = serde_json::to_value(original()).unwrap();
        let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "content",
                "created_at",
                "id",
                "kind",
                "pubkey",
                "sig",
                "tags"
            ]
        );
    }

    // ── The seven open checks, each failing on its own ────────────────────────

    #[test]
    fn check1_inner_kind_must_be_42() {
        let inner = sign(
            &author(),
            1,
            CREATED_AT,
            vec![tag(&["e", &channel(), "", "root"])],
            "x",
        );
        assert_eq!(
            open(&craft_around(&inner)).unwrap_err(),
            SealError::WrongKind(1)
        );
    }

    #[test]
    fn check2_inner_signature_must_verify() {
        let mut inner = original();
        let mut sig = inner.sig.into_bytes();
        sig[0] = if sig[0] == b'0' { b'1' } else { b'0' };
        inner.sig = String::from_utf8(sig).unwrap();
        assert_eq!(
            open(&craft_around(&inner)).unwrap_err(),
            SealError::InvalidSignature
        );
    }

    #[test]
    fn check2_tampered_inner_content_fails_signature() {
        let mut inner = original();
        inner.content = "words the author never wrote".into();
        assert_eq!(
            open(&craft_around(&inner)).unwrap_err(),
            SealError::InvalidSignature
        );
    }

    #[test]
    fn check3_inner_id_must_match_sealed_tag() {
        let inner = original();
        let outer = craft(
            &serde_json::to_string(&inner).unwrap(),
            &channel(),
            CREATED_AT,
            &"f".repeat(64),
        );
        assert_eq!(open(&outer).unwrap_err(), SealError::IdMismatch);
    }

    #[test]
    fn check3_sealed_tag_id_compare_is_case_insensitive_on_the_tag() {
        let inner = original();
        let outer = craft(
            &serde_json::to_string(&inner).unwrap(),
            &channel(),
            CREATED_AT,
            &inner.id.to_ascii_uppercase(),
        );
        assert_eq!(open(&outer).unwrap().id, inner.id);
    }

    #[test]
    fn check4_inner_must_not_carry_a_zk_tag() {
        let inner = sign(
            &author(),
            42,
            CREATED_AT,
            vec![
                tag(&["e", &channel(), "", "root"]),
                tag(&["zk", "zone3", "1", &zone_pk_hex()]),
            ],
            "x",
        );
        assert_eq!(
            open(&craft_around(&inner)).unwrap_err(),
            SealError::NestedZoneKey
        );
    }

    #[test]
    fn check5_inner_channel_must_match_outer() {
        let inner = original();
        let outer = craft(
            &serde_json::to_string(&inner).unwrap(),
            &"b".repeat(64),
            CREATED_AT,
            &inner.id,
        );
        assert_eq!(open(&outer).unwrap_err(), SealError::ChannelMismatch);
    }

    #[test]
    fn check6_inner_created_at_must_match_outer() {
        let inner = original();
        let outer = craft(
            &serde_json::to_string(&inner).unwrap(),
            &channel(),
            CREATED_AT + 1,
            &inner.id,
        );
        assert_eq!(open(&outer).unwrap_err(), SealError::CreatedAtMismatch);
    }

    // ── Payload strictness and key handling ─────────────────────────────────

    #[test]
    fn extra_json_field_is_rejected() {
        let orig = original();
        let mut value = serde_json::to_value(&orig).unwrap();
        value["relay_hint"] = serde_json::json!("wss://example");
        let outer = craft(&value.to_string(), &channel(), CREATED_AT, &orig.id);
        assert_eq!(open(&outer).unwrap_err(), SealError::MalformedInner);
    }

    #[test]
    fn duplicate_json_field_is_rejected() {
        let orig = original();
        let json = serde_json::to_string(&orig).unwrap();
        let dup = format!("{},\"content\":\"smuggled\"}}", &json[..json.len() - 1]);
        let outer = craft(&dup, &channel(), CREATED_AT, &orig.id);
        assert_eq!(open(&outer).unwrap_err(), SealError::MalformedInner);
    }

    #[test]
    fn missing_json_field_and_non_json_are_rejected() {
        let orig = original();
        let mut value = serde_json::to_value(&orig).unwrap();
        value.as_object_mut().unwrap().remove("sig");
        let outer = craft(&value.to_string(), &channel(), CREATED_AT, &orig.id);
        assert_eq!(open(&outer).unwrap_err(), SealError::MalformedInner);
        let outer = craft("just some text", &channel(), CREATED_AT, &orig.id);
        assert_eq!(open(&outer).unwrap_err(), SealError::MalformedInner);
    }

    #[test]
    fn wrong_zone_key_fails_decrypt() {
        let outer = seal_original(&original(), "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        assert_eq!(
            open_sealed(&outer, key(0x44).as_bytes()).unwrap_err(),
            SealError::Decrypt
        );
    }

    #[test]
    fn tampered_outer_ciphertext_or_author_fails_decrypt() {
        let outer = seal_original(&original(), "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        let mut bad = outer.clone();
        let mut bytes = bad.content.into_bytes();
        let mid = bytes.len() / 2;
        bytes[mid] = if bytes[mid] == b'A' { b'B' } else { b'A' };
        bad.content = String::from_utf8(bytes).unwrap();
        assert_eq!(open(&bad).unwrap_err(), SealError::Decrypt);

        let mut reauthored = outer;
        reauthored.pubkey = key(0x55).public_key().to_hex();
        assert_eq!(open(&reauthored).unwrap_err(), SealError::Decrypt);
    }

    #[test]
    fn outer_preconditions_are_enforced() {
        let outer = seal_original(&original(), "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();

        let mut no_tag = outer.clone();
        no_tag.tags.retain(|t| t[0] != SEALED_TAG);
        assert_eq!(open(&no_tag).unwrap_err(), SealError::NotSealed);

        let mut v2 = outer.clone();
        v2.tags[2][2] = "2".into();
        assert_eq!(open(&v2).unwrap_err(), SealError::UnsupportedVersion(2));

        let mut no_chan = outer.clone();
        no_chan.tags.retain(|t| t[0] != "e");
        assert_eq!(open(&no_chan).unwrap_err(), SealError::MissingChannel);

        let mut kind1 = outer;
        kind1.kind = 1;
        assert_eq!(open(&kind1).unwrap_err(), SealError::WrongKind(1));
    }

    // ── seal_original validation ────────────────────────────────────────────

    #[test]
    fn seal_rejects_invalid_originals() {
        let pk = zone_pk_hex();
        let m = migrator();

        let kind1 = sign(
            &author(),
            1,
            CREATED_AT,
            vec![tag(&["e", &channel(), "", "root"])],
            "x",
        );
        assert_eq!(
            seal_original(&kind1, "zone3", 1, &pk, &m).unwrap_err(),
            SealError::WrongKind(1)
        );

        let mut forged = original();
        forged.content.push('!');
        assert_eq!(
            seal_original(&forged, "zone3", 1, &pk, &m).unwrap_err(),
            SealError::InvalidSignature
        );

        let encrypted = sign(
            &author(),
            42,
            CREATED_AT,
            vec![
                tag(&["e", &channel(), "", "root"]),
                tag(&["zk", "zone3", "1", &pk]),
            ],
            "x",
        );
        assert_eq!(
            seal_original(&encrypted, "zone3", 1, &pk, &m).unwrap_err(),
            SealError::NestedZoneKey
        );

        let orphan = sign(&author(), 42, CREATED_AT, vec![tag(&["p", &pk])], "x");
        assert_eq!(
            seal_original(&orphan, "zone3", 1, &pk, &m).unwrap_err(),
            SealError::MissingChannel
        );
    }

    #[test]
    fn seal_rejects_invalid_zone_parameters() {
        let orig = original();
        let m = migrator();
        let pk = zone_pk_hex();
        assert!(matches!(
            seal_original(&orig, "", 1, &pk, &m),
            Err(SealError::InvalidZoneKey(_))
        ));
        assert!(matches!(
            seal_original(&orig, "zone3", 0, &pk, &m),
            Err(SealError::InvalidZoneKey(_))
        ));
        assert!(matches!(
            seal_original(&orig, "zone3", 1, "abc", &m),
            Err(SealError::InvalidZoneKey(_))
        ));
        // x = 0 is not the x-coordinate of any secp256k1 point.
        assert!(matches!(
            seal_original(&orig, "zone3", 1, &"0".repeat(64), &m),
            Err(SealError::InvalidZoneKey(_))
        ));
    }

    #[test]
    fn seal_lowercases_zone_pubkey() {
        let pk = zone_pk_hex().to_ascii_uppercase();
        let outer = seal_original(&original(), "zone3", 1, &pk, &migrator()).unwrap();
        assert_eq!(outer.tags[1][3], zone_pk_hex());
        assert!(open(&outer).is_ok());
    }

    // ── Tag helpers ─────────────────────────────────────────────────────────

    #[test]
    fn parse_sealed_requires_hex_id_and_numeric_version() {
        let id = "A".repeat(64);
        assert_eq!(
            parse_sealed(&[tag(&["sealed", &id, "1"])]),
            Some(SealedRef {
                inner_id: "a".repeat(64),
                version: 1
            })
        );
        assert_eq!(parse_sealed(&[tag(&["sealed", &id])]), None);
        assert_eq!(parse_sealed(&[tag(&["sealed", &id, "one"])]), None);
        assert_eq!(parse_sealed(&[tag(&["sealed", "abc", "1"])]), None);
        // A malformed marker is still a marker for gatekeeping.
        assert!(has_sealed_tag(&[tag(&["sealed", "abc"])]));
        // First well-formed tag wins.
        assert_eq!(
            parse_sealed(&[tag(&["sealed", "bad", "1"]), tag(&["sealed", &id, "3"])])
                .map(|r| r.version),
            Some(3)
        );
    }

    #[test]
    fn channel_of_prefers_root_marker_then_first_e_tag() {
        let mut ev = original();
        ev.tags = vec![
            tag(&["e", "reply-target", "", "reply"]),
            tag(&["e", "chan", "", "root"]),
        ];
        assert_eq!(channel_of(&ev), Some("chan"));
        ev.tags = vec![
            tag(&["p", "x"]),
            tag(&["e", "first"]),
            tag(&["e", "second"]),
        ];
        assert_eq!(channel_of(&ev), Some("first"));
        ev.tags = vec![tag(&["e"]), tag(&["p", "x"])];
        assert_eq!(channel_of(&ev), None);
    }

    #[test]
    fn seal_uses_root_marked_channel_for_reply_first_originals() {
        let orig = sign(
            &author(),
            42,
            CREATED_AT,
            vec![
                tag(&["e", &"d".repeat(64), "", "reply"]),
                tag(&["e", &channel(), "", "root"]),
            ],
            "reply listed first",
        );
        let outer = seal_original(&orig, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        assert_eq!(channel_of(&outer), Some(channel().as_str()));
        assert_eq!(open(&outer).unwrap().id, orig.id);
    }

    fn inner_with(tags: Vec<Vec<String>>) -> NostrEvent {
        sign(&author(), 42, CREATED_AT, tags, "thread placement")
    }

    fn reseal_tags(outer: &NostrEvent, f: impl FnOnce(&mut Vec<Vec<String>>)) -> NostrEvent {
        // `open_sealed` does not verify the outer signature (the relay does),
        // so tampered outer tags reach check 7 directly.
        let mut o = outer.clone();
        f(&mut o.tags);
        o
    }

    #[test]
    fn the_topic_is_chosen_by_the_reply_marker_and_quotes_stay_inside() {
        let topic = "a".repeat(64);
        let quoted = "b".repeat(64);
        let mention = "f".repeat(64);
        // Quote listed BEFORE the reply: position must not matter.
        let orig = inner_with(vec![
            tag(&["e", &channel(), "", "root"]),
            tag(&["e", &quoted, "", "quote"]),
            tag(&["e", &topic, "wss://relay", "reply"]),
            tag(&["p", &mention]),
        ]);
        let outer = seal_original(&orig, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        let e_values: Vec<&str> = outer
            .tags
            .iter()
            .filter(|t| t[0] == "e")
            .map(|t| t[1].as_str())
            .collect();
        assert_eq!(e_values, vec![channel().as_str(), topic.as_str()]);
        assert_eq!(reply_root_of(&outer), Some(topic.as_str()));
        assert!(outer.tags.iter().all(|t| t[0] != "p"), "no p tag outside");
        assert!(
            outer
                .tags
                .iter()
                .all(|t| !t.iter().any(|v| v == &quoted || v == &mention)),
            "the quote target and the mention never leave the ciphertext"
        );
        assert!(
            outer
                .tags
                .iter()
                .all(|t| !t.iter().any(|v| v == "wss://relay")),
            "the relay hint is not copied"
        );
        assert_eq!(open(&outer).unwrap().id, orig.id);
    }

    #[test]
    fn the_bulk_sealer_produces_what_seal_original_produces() {
        let zone_sk = *zone().as_bytes();
        let sealer = OriginalSealer::new("zone3", 1, &zone_pk_hex(), migrator()).unwrap();
        let reply = original();
        let root = inner_with(vec![tag(&["e", &channel(), "", "root"])]);
        for orig in [&reply, &root] {
            let a = seal_original(orig, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
            let b = sealer.seal(orig).unwrap();
            assert_eq!(a.tags, b.tags, "same tags");
            assert_eq!(
                (a.pubkey.as_str(), a.created_at, a.kind),
                (b.pubkey.as_str(), b.created_at, b.kind)
            );
            assert_ne!(a.content, b.content, "fresh nonce");
            let (oa, ob) = (open(&a).unwrap(), open(&b).unwrap());
            assert_eq!(
                serde_json::to_string(&oa).unwrap(),
                serde_json::to_string(&ob).unwrap()
            );
            assert_eq!(oa.id, orig.id);
            let _ = zone_sk;
        }
        // Same per-original refusals.
        let mut bad = original();
        bad.content.push('x');
        assert_eq!(sealer.seal(&bad).unwrap_err(), SealError::InvalidSignature);
        assert!(matches!(
            OriginalSealer::new("", 1, &zone_pk_hex(), migrator()),
            Err(SealError::InvalidZoneKey(_))
        ));
    }

    #[test]
    fn a_topic_root_carries_the_marker_and_no_topic_tag() {
        let root = inner_with(vec![tag(&["e", &channel(), "", "root"])]);
        let outer = seal_original(&root, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        assert_eq!(outer.tags.iter().filter(|t| t[0] == "e").count(), 1);
        assert_eq!(reply_root_of(&outer), None);
        assert!(outer.tags.contains(&tag(&["t", TOPIC_MARKER])));
        assert!(open(&outer).is_ok());
        // A reply never gets the marker.
        let reply = seal_original(&original(), "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        assert!(reply.tags.iter().all(|t| t[0] != "t"));
    }

    #[test]
    fn check_7_refuses_any_other_thread_placement() {
        let topic = "a".repeat(64);
        let reply = inner_with(vec![
            tag(&["e", &channel(), "", "root"]),
            tag(&["e", &topic, "", "reply"]),
        ]);
        let root = inner_with(vec![tag(&["e", &channel(), "", "root"])]);
        let good = seal_original(&reply, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        let good_root = seal_original(&root, "zone3", 1, &zone_pk_hex(), &migrator()).unwrap();
        let topic_tag = tag(&["e", &topic, "", "reply"]);
        let cases: Vec<(&str, NostrEvent)> = vec![
            (
                "outer topic is another thread",
                reseal_tags(&good, |t| t[3][1] = "9".repeat(64)),
            ),
            (
                "outer topic on a root",
                reseal_tags(&good_root, |t| t.push(topic_tag.clone())),
            ),
            (
                "a second outer topic",
                reseal_tags(&good, |t| t.push(tag(&["e", &"9".repeat(64), "", "reply"]))),
            ),
            (
                "an outer quote tag",
                reseal_tags(&good, |t| t.push(tag(&["e", &"b".repeat(64), "", "quote"]))),
            ),
            (
                "an unmarked outer e tag",
                reseal_tags(&good, |t| t.push(tag(&["e", &"b".repeat(64)]))),
            ),
            (
                "an outer p tag",
                reseal_tags(&good, |t| t.push(tag(&["p", &"f".repeat(64)]))),
            ),
        ];
        for (what, outer) in cases {
            assert_eq!(
                open(&outer).unwrap_err(),
                SealError::ChannelMismatch,
                "{what}"
            );
        }
        // Outer shape is exact (review H1): no other tag kinds, no relay hint,
        // no extra elements on the channel or topic tag.
        let shape_cases: Vec<(&str, NostrEvent)> = vec![
            (
                "an outer t tag",
                reseal_tags(&good, |t| t.push(tag(&["t", "x"]))),
            ),
            (
                "an outer q tag",
                reseal_tags(&good, |t| t.push(tag(&["q", &"b".repeat(64)]))),
            ),
            (
                "a relay hint on the topic",
                reseal_tags(&good, |t| t[3][2] = "wss://x".into()),
            ),
            (
                "an extra element on the topic",
                reseal_tags(&good, |t| t[3].push("x".into())),
            ),
            (
                "a relay hint on the channel",
                reseal_tags(&good, |t| t[0][2] = "wss://x".into()),
            ),
            (
                "a root marker on a reply",
                reseal_tags(&good, |t| {
                    t.truncate(3);
                    t.push(tag(&["t", TOPIC_MARKER]));
                }),
            ),
            (
                "a root marker beside the topic tag",
                reseal_tags(&good, |t| t.push(tag(&["t", TOPIC_MARKER]))),
            ),
            (
                "a second root marker",
                reseal_tags(&good_root, |t| t.push(tag(&["t", TOPIC_MARKER]))),
            ),
            (
                "a non-hex topic",
                reseal_tags(&good, |t| t[3][1] = "not-an-id".into()),
            ),
        ];
        for (what, outer) in shape_cases {
            assert_eq!(
                open(&outer).unwrap_err(),
                SealError::ChannelMismatch,
                "{what}"
            );
        }
        // An envelope sealed before the topic tag existed still opens.
        let legacy = reseal_tags(&good, |t| t.truncate(3));
        assert_eq!(open(&legacy).unwrap().id, reply.id);
    }

    #[test]
    fn error_display_is_log_friendly() {
        assert_eq!(
            SealError::ChannelMismatch.to_string(),
            "sealed original: inner channel or topic does not match the envelope"
        );
        assert_eq!(
            SealError::UnsupportedVersion(9).to_string(),
            "sealed original: unsupported format version 9"
        );
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod proptests {
    use super::*;
    use nostr_bbs_core::keys::generate_keypair;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// seal → open is the identity over arbitrary Unicode content and
        /// timestamps, with fresh keys for every role.
        #[test]
        fn seal_then_open_is_identity(
            content in "\\PC{0,400}",
            created_at in 0u64..=4_000_000_000,
            epoch in 1u32..1000,
        ) {
            let author = generate_keypair().unwrap();
            let migrator = generate_keypair().unwrap();
            let zone = generate_keypair().unwrap();
            let channel = hex::encode(zone.public.as_bytes()).replace('0', "a");
            let signing_key = SigningKey::from_bytes((author.secret.as_bytes()).into()).unwrap();
            let original = sign_event(
                UnsignedEvent {
                    pubkey: author.public.to_hex(),
                    created_at,
                    kind: 42,
                    tags: vec![vec!["e".into(), channel, String::new(), "root".into()]],
                    content,
                },
                &signing_key,
            )
            .unwrap();

            let outer = seal_original(&original, "zone2", epoch, &zone.public.to_hex(), &migrator.secret).unwrap();
            let inner = open_sealed(&outer, zone.secret.as_bytes()).unwrap();
            prop_assert_eq!(
                serde_json::to_string(&inner).unwrap(),
                serde_json::to_string(&original).unwrap()
            );
        }
    }
}
