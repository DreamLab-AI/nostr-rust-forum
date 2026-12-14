//! Shared NIP-78 transport for private, self-encrypted application documents.
//! Each feature owns its schema and conflict policy. The only public tag is
//! its stable application address.

use crate::relay::{Filter, OneShot, RelayConnection};
pub use crate::zone_crypto::inbox_key::KIND_APP_DATA;
use nostr_bbs_core::{signer::Signer, verify_event_strict, NostrEvent, UnsignedEvent};
use std::{cell::RefCell, future::Future, rc::Rc};

/// The relay's content cap (`relay_do/nip_handlers.rs`, `MAX_CONTENT_SIZE`).
pub const RELAY_CONTENT_CAP: usize = 64 * 1024;

/// The largest plaintext sent: NIP-44 v2 pads it to 40,960 bytes, which
/// base64-encodes (with version, nonce, length prefix and MAC) to 54,704
/// bytes, under [`RELAY_CONTENT_CAP`]. The next padding step (49,152) would
/// not fit.
pub const MAX_PLAINTEXT_BYTES: usize = 40_960;

/// How long a fetch or a publish waits for the relay, milliseconds.
const RELAY_WAIT_MS: u32 = 10_000;

/// State of the cross-device copy, for a view to show if it wishes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyncStatus {
    /// Not started: signed out, or waiting for the relay session.
    #[default]
    Idle,
    /// Fetching, merging or publishing.
    Syncing,
    /// The relay copy holds everything this device has, as of the last
    /// exchange.
    Synced,
    /// Kept on this device only, for the reason given. The local list works
    /// as before.
    LocalOnly(LocalOnlyReason),
}

/// Why the cross-device copy is not in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalOnlyReason {
    /// No signer for the signed-in account (yet).
    NoSigner,
    /// The signer cannot encrypt to itself: a NIP-07 extension without
    /// `nip44`. Lasts the session.
    NoNip44,
    /// A relay copy exists that this signer cannot decrypt or read; it is
    /// left alone rather than overwritten. Lasts the session.
    Unreadable,
    /// The list is too large to publish (only when more than
    /// [`MAX_ACTIVE_SUBSCRIPTIONS`](crate::stores::thread_subs::MAX_ACTIVE_SUBSCRIPTIONS)
    /// topics were merged from several devices). Retried after the next
    /// change.
    TooLarge,
    /// The relay did not answer, refused, or the connection dropped (or a
    /// signer call took longer than two minutes). Retried with backoff.
    RelayError,
    /// The signer refused to encrypt or sign (a declined NIP-07 prompt).
    /// No more prompts this session until the member subscribes or
    /// unsubscribes again, or reloads.
    SignerRefused,
}

impl LocalOnlyReason {
    /// Whether this ends syncing for the rest of the session.
    pub(crate) fn ends_session(self) -> bool {
        matches!(
            self,
            LocalOnlyReason::NoNip44 | LocalOnlyReason::Unreadable | LocalOnlyReason::SignerRefused
        )
    }
}

/// Pause after `failures` failed attempts in a row before the next one,
/// milliseconds: one minute, doubling, at most 30 minutes.
pub(crate) fn failure_backoff_ms(failures: u32) -> u64 {
    if failures == 0 {
        return 0;
    }
    (PUBLISH_INTERVAL_MS << (failures - 1).min(16)).min(EXTENSION_MARKER_INTERVAL_MS)
}

/// At most one scheduled publish per this many milliseconds.
pub const PUBLISH_INTERVAL_MS: u64 = 60_000;
// (Now the first step of the failure backoff; see `failure_backoff_ms`.)

/// A copy whose only change is read markers is published at most once per
/// this many milliseconds (30 minutes) by a scheduled publish, for every
/// signer; a local-key signer also publishes them when the page is hidden.
pub const MARKER_PUBLISH_INTERVAL_MS: u64 = 30 * 60_000;

/// The same interval under its earlier name (extension signers had it
/// first).
pub const EXTENSION_MARKER_INTERVAL_MS: u64 = MARKER_PUBLISH_INTERVAL_MS;

/// A fetch older than this when the copy is about to be published is
/// repeated first, milliseconds.
pub const FRESH_FETCH_MS: u64 = 5_000;

/// NIP-44 v2 padded plaintext length for an `n`-byte plaintext.
pub(crate) fn nip44_padded_len(n: usize) -> usize {
    if n <= 32 {
        return 32;
    }
    let next_power = 1usize << (usize::BITS - (n - 1).leading_zeros());
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    chunk * ((n - 1) / chunk + 1)
}

/// Length of the base64 NIP-44 v2 payload for an `n`-byte plaintext:
/// version (1) + nonce (32) + length prefix (2) + padded plaintext + MAC (32).
pub(crate) fn nip44_payload_len(n: usize) -> usize {
    let raw = 1 + 32 + 2 + nip44_padded_len(n) + 32;
    4 * raw.div_ceil(3)
}

fn app_event(owner: &str, tag: &str, content: String, created_at: u64) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: owner.to_string(),
        created_at,
        kind: KIND_APP_DATA,
        tags: vec![vec!["d".to_string(), tag.to_string()]],
        content,
    }
}

pub(super) fn latest_for<'a>(
    events: &'a [NostrEvent],
    owner: &str,
    tag: &str,
) -> Option<&'a NostrEvent> {
    events
        .iter()
        .filter(|e| {
            e.kind == KIND_APP_DATA
                && e.pubkey.eq_ignore_ascii_case(owner)
                && e.tags
                    .iter()
                    .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == tag)
                && verify_event_strict(e).is_ok()
        })
        .max_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| b.id.cmp(&a.id))
        })
}

/// Sign a private, self-encrypted application document with no public references.
pub(super) async fn seal_app(
    signer: &dyn Signer,
    tag: &str,
    plain: &str,
    created_at: u64,
) -> Result<NostrEvent, LocalOnlyReason> {
    let owner = signer.public_key().to_string();
    // Check before prompting a signer.
    if nip44_payload_len(plain.len()) > RELAY_CONTENT_CAP {
        return Err(LocalOnlyReason::TooLarge);
    }
    let content = signer
        .nip44_encrypt(&owner, plain)
        .await
        .map_err(|_| LocalOnlyReason::SignerRefused)?;
    if content.len() > RELAY_CONTENT_CAP {
        return Err(LocalOnlyReason::TooLarge);
    }
    signer
        .sign_event(app_event(&owner, tag, content, created_at))
        .await
        .map_err(|_| LocalOnlyReason::SignerRefused)
}

/// Verify the newest signed copy at the given application address.
pub(super) async fn fetch_app(
    relay: &RelayConnection,
    owner: &str,
    tag: &str,
) -> Result<Option<NostrEvent>, LocalOnlyReason> {
    let slot: Rc<OneShot<Result<(), ()>>> = OneShot::new();
    let events: Rc<RefCell<Vec<NostrEvent>>> = Rc::default();
    let sink = events.clone();
    let answered = slot.clone();
    let refused = slot.clone();
    let sub = relay.subscribe_with_receipt_or_closed(
        vec![Filter {
            authors: Some(vec![owner.to_string()]),
            kinds: Some(vec![KIND_APP_DATA]),
            d_tags: Some(vec![tag.to_string()]),
            limit: Some(10),
            ..Default::default()
        }],
        Rc::new(move |ev| sink.borrow_mut().push(ev)),
        Rc::new(move |_authed| answered.fill(Ok(()))),
        Rc::new(move |_reason| refused.fill(Err(()))),
    );
    let late = slot.clone();
    let _timer = gloo::timers::callback::Timeout::new(RELAY_WAIT_MS, move || late.fill(Err(())));
    let outcome = slot.wait().await;
    relay.unsubscribe(&sub);
    outcome.map_err(|()| LocalOnlyReason::RelayError)?;
    let events = events.borrow();
    Ok(latest_for(&events, owner, tag).cloned())
}

/// Publish `ev` and wait for the relay's `OK`.
pub(crate) async fn publish(
    relay: &RelayConnection,
    ev: &NostrEvent,
) -> Result<(), LocalOnlyReason> {
    let slot: Rc<OneShot<bool>> = OneShot::new();
    let done = slot.clone();
    relay
        .publish_with_ack(ev, Some(Rc::new(move |ok, _msg| done.fill(ok))))
        .map_err(|_| LocalOnlyReason::RelayError)?;
    let late = slot.clone();
    let _timer = gloo::timers::callback::Timeout::new(RELAY_WAIT_MS, move || late.fill(false));
    if slot.wait().await {
        Ok(())
    } else {
        Err(LocalOnlyReason::RelayError)
    }
}

/// Run `fut`, giving up with [`LocalOnlyReason::RelayError`] after `ms`
/// milliseconds (a NIP-07 prompt left open never answers).
pub(super) async fn timed<T>(
    fut: impl Future<Output = Result<T, LocalOnlyReason>>,
    ms: u32,
) -> Result<T, LocalOnlyReason> {
    let slot: Rc<crate::relay::OneShot<()>> = crate::relay::OneShot::new();
    let late = slot.clone();
    let _timer = gloo::timers::callback::Timeout::new(ms, move || late.fill(()));
    let timeout = Box::pin(async move { slot.wait().await });
    match futures_util::future::select(Box::pin(fut), timeout).await {
        futures_util::future::Either::Left((r, _)) => r,
        futures_util::future::Either::Right(_) => Err(LocalOnlyReason::RelayError),
    }
}
