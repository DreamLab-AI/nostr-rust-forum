//! Reading a member's replaceable event before writing a new one.
//!
//! The relay keeps only the newest event of a replaceable kind (a profile, a
//! relay list, application data), so whatever a new one leaves out is lost.
//! A client therefore writes one only after it has read the current one, or
//! has been told that there is none, and it starts from what it read. A read
//! that failed says nothing about what the relay holds: [`ReadError`] is
//! never "none".

use crate::dm::opening::{in_time, offer_extra, withdraw_extra, Extra};
use crate::relay::{Filter, OneShot, RelayConnection};
use crate::toast::{not_saved, ToastVariant};
use crate::utils::host;
use nostr_bbs_core::{
    governance::extract_d_tag, signer::Signer, verify_event_strict, NostrEvent, UnsignedEvent,
};
use std::{cell::RefCell, future::Future, pin::Pin, rc::Rc};

/// How long a read waits for the relay, milliseconds.
pub const READ_WAIT_MS: i32 = 10_000;

/// Why it is not known what the relay holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No answer to a signed-in session within [`READ_WAIT_MS`].
    NoAnswer,
    /// The relay refused the request, for the reason given.
    Refused(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAnswer => f.write_str("the relay did not answer"),
            Self::Refused(why) => write!(f, "the relay refused: {why}"),
        }
    }
}

/// The current event of `kind` by `author` (with the `d` tag `d`, for a kind
/// that has one). `Ok(None)` only when the relay said so to a signed-in
/// session: before the sign-in it may leave out what it holds.
pub async fn read_current(
    relay: &RelayConnection,
    author: &str,
    kind: u64,
    d: Option<&str>,
) -> Result<Option<NostrEvent>, ReadError> {
    let answer: Rc<OneShot<Result<(), ReadError>>> = OneShot::new();
    let events: Rc<RefCell<Vec<NostrEvent>>> = Rc::default();
    let (sink, answered, refused) = (events.clone(), answer.clone(), answer.clone());
    let sub = relay.subscribe_with_receipt_or_closed(
        vec![Filter {
            authors: Some(vec![author.to_string()]),
            kinds: Some(vec![kind]),
            d_tags: d.map(|d| vec![d.to_string()]),
            limit: Some(10),
            ..Default::default()
        }],
        Rc::new(move |event| sink.borrow_mut().push(event)),
        Rc::new(move |signed_in| {
            if signed_in {
                answered.fill(Ok(()));
            }
        }),
        Rc::new(move |why| refused.fill(Err(ReadError::Refused(why)))),
    );
    let outcome = host::within(READ_WAIT_MS, answer.wait()).await;
    relay.unsubscribe(&sub);
    outcome.unwrap_or(Err(ReadError::NoAnswer))?;
    let mut found = events.take();
    found.retain(|e| {
        e.kind == kind
            && e.pubkey.eq_ignore_ascii_case(author)
            && d.is_none_or(|d| extract_d_tag(&e.tags) == Some(d))
            && verify_event_strict(e).is_ok()
    });
    // NIP-01: the newest, and of two from one second the lower id.
    Ok(found.into_iter().max_by(|a, b| {
        let newer = a.created_at.cmp(&b.created_at);
        newer.then_with(|| b.id.cmp(&a.id))
    }))
}

/// `created_at` for the event that replaces `current`: later than it, even
/// when its clock ran ahead of this one.
pub fn created_after(current: Option<&NostrEvent>) -> u64 {
    later_than(current.map(|c| c.created_at))
}

fn later_than(created_at: Option<u64>) -> u64 {
    let now = (host::now_ms() / 1000.0) as u64;
    created_at.map_or(now, |at| now.max(at.saturating_add(1)))
}

/// The part of an event that the one replacing it takes over whatever it
/// changes: every tag as it is, in order, known here or not, and the time it
/// has to be later than. The default is for a member who has none yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Carried {
    tags: Vec<Vec<String>>,
    created_at: Option<u64>,
}

impl From<&NostrEvent> for Carried {
    fn from(event: &NostrEvent) -> Self {
        Self {
            tags: event.tags.clone(),
            created_at: Some(event.created_at),
        }
    }
}

impl Carried {
    /// The event by `author` that replaces the one this came from, with
    /// `content` in place of what that said.
    pub fn into_event(self, author: &str, kind: u64, content: String) -> UnsignedEvent {
        UnsignedEvent {
            pubkey: author.to_string(),
            created_at: later_than(self.created_at),
            kind,
            tags: self.tags,
            content,
        }
    }
}

/// Sign `event`, publish it, and wait until the relay has taken it. The error
/// is what to tell the member and how to show it ([`not_saved`]).
pub async fn publish_replacement(
    relay: &RelayConnection,
    signer: &dyn Signer,
    event: UnsignedEvent,
    failed: &str,
) -> Result<NostrEvent, (String, ToastVariant)> {
    let signed = signer.sign_event(event).await;
    let signed = signed.map_err(|e| (format!("{failed}: {e}"), ToastVariant::Error))?;
    let answer = relay.publish_and_wait(&signed).await;
    answer.map_err(|why| not_saved(failed, &why))?;
    Ok(signed)
}

/// The member's first event of `kind`, signed, or `None` when they have one,
/// which is then left as it is. Nothing is signed when the read fails.
pub async fn sign_first(
    relay: &RelayConnection,
    signer: &dyn Signer,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<Option<NostrEvent>, String> {
    let author = signer.public_key().to_string();
    let current = read_current(relay, &author, kind, None).await;
    if current.map_err(|e| e.to_string())?.is_some() {
        return Ok(None);
    }
    let unsigned = UnsignedEvent {
        pubkey: author,
        created_at: created_after(None),
        kind,
        tags,
        content,
    };
    let signed = signer.sign_event(unsigned).await;
    signed.map(Some).map_err(|e| e.to_string())
}

/// Whether the relay says that `author` has no event of `kind`.
pub async fn has_none(relay: &RelayConnection, author: &str, kind: u64) -> Result<bool, ReadError> {
    Ok(read_current(relay, author, kind, None).await?.is_none())
}

/// For a member with a signing extension: look whether the relay holds a
/// profile (kind 0) of theirs, which asks the extension nothing, and if there
/// is none, offer to sign a first one in the next run the member starts
/// ([`Extra::FirstProfile`]). The run looks again before it signs. `content`
/// is asked for then, and nothing is signed when it gives none; `publish` gets
/// the signed event.
pub async fn offer_first_profile(
    relay: RelayConnection,
    signer: Rc<dyn Signer>,
    content: Rc<dyn Fn() -> Option<String>>,
    publish: Rc<dyn Fn(NostrEvent)>,
) -> Result<(), ReadError> {
    let author = signer.public_key().to_string();
    if read_current(&relay, &author, 0, None).await?.is_some() {
        return Ok(());
    }
    let act = move || -> Pin<Box<dyn Future<Output = bool>>> {
        let (relay, signer) = (relay.clone(), signer.clone());
        let (content, publish) = (content(), publish.clone());
        Box::pin(async move {
            let Some(content) = content else {
                withdraw_extra(Extra::FirstProfile);
                return true;
            };
            let first = sign_first(&relay, &*signer, 0, vec![], content);
            let Some(Ok(event)) = in_time(first).await else {
                return false;
            };
            if let Some(event) = event {
                publish(event);
            }
            withdraw_extra(Extra::FirstProfile);
            true
        })
    };
    offer_extra(Extra::FirstProfile, &author, 1, Rc::new(act));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counting_signer::Counting;
    use crate::utils::host::virtual_time::{advance, settle};
    use crate::zone_crypto::inbox_key::inbox_signer;

    type Outcome = Rc<RefCell<Option<Result<Option<NostrEvent>, String>>>>;

    fn member() -> Counting {
        Counting {
            key: inbox_signer(&"07".repeat(32)).unwrap(),
            held: false,
            asked: Rc::default(),
        }
    }

    fn signed(kind: u64, created_at: u64, content: &str) -> NostrEvent {
        signed_by(7, "", kind, created_at, content)
    }

    fn signed_by(key: u8, d: &str, kind: u64, created_at: u64, content: &str) -> NostrEvent {
        let key = inbox_signer(&hex::encode([key; 32])).unwrap();
        futures::executor::block_on(key.sign_event(UnsignedEvent {
            pubkey: key.public_key().to_string(),
            created_at,
            kind,
            tags: vec![vec!["d".into(), d.into()]],
            content: content.into(),
        }))
        .unwrap()
    }

    /// `sign_first` for a profile, up to its request to the relay: the
    /// connection, the request's id, what comes of it and what was signed.
    fn first() -> (
        RelayConnection,
        String,
        Outcome,
        Rc<std::cell::Cell<[usize; 3]>>,
    ) {
        let relay = RelayConnection::for_tests();
        let me = member();
        let (asked, out) = (me.asked.clone(), Outcome::default());
        let (conn, done) = (relay.clone(), out.clone());
        host::spawn_local(async move {
            let first = sign_first(&conn, &me, 0, vec![], "{}".into()).await;
            *done.borrow_mut() = Some(first);
        });
        settle();
        let id = relay.test_subscriptions()[0].0.clone();
        (relay, id, out, asked)
    }

    #[test]
    fn a_first_event_is_signed_once_the_relay_says_there_is_none() {
        let (relay, id, out, asked) = first();
        relay.test_receipt(&id, true);
        settle();
        let event = out.borrow_mut().take().unwrap().unwrap().unwrap();
        assert_eq!((event.kind, event.content.as_str()), (0, "{}"));
        assert_eq!(asked.get(), [0, 0, 1]);
        assert!(relay.test_subscriptions().is_empty());
    }

    #[test]
    fn one_that_exists_is_left_as_it_is() {
        let (relay, id, out, asked) = first();
        relay.test_deliver(&id, signed(0, 5, r#"{"name":"mem"}"#));
        relay.test_receipt(&id, true);
        settle();
        assert!(matches!(out.borrow_mut().take(), Some(Ok(None))));
        assert_eq!(asked.get(), [0, 0, 0]);
    }

    /// The look at a page load, up to its request to the relay: the
    /// connection, the request's id, the profiles published, what was asked.
    #[allow(clippy::type_complexity)]
    fn load() -> (
        RelayConnection,
        String,
        Rc<RefCell<Vec<NostrEvent>>>,
        Rc<std::cell::Cell<[usize; 3]>>,
    ) {
        load_with_a_name(true)
    }

    #[allow(clippy::type_complexity)]
    fn load_with_a_name(
        named: bool,
    ) -> (
        RelayConnection,
        String,
        Rc<RefCell<Vec<NostrEvent>>>,
        Rc<std::cell::Cell<[usize; 3]>>,
    ) {
        withdraw_extra(Extra::FirstProfile);
        let (relay, me) = (RelayConnection::for_tests(), member());
        let (asked, published) = (me.asked.clone(), Rc::new(RefCell::new(Vec::new())));
        let (conn, out) = (relay.clone(), published.clone());
        host::spawn_local(async move {
            let content = Rc::new(move || named.then(|| "{}".to_string()));
            let publish = Rc::new(move |e| out.borrow_mut().push(e));
            let _ = offer_first_profile(conn, Rc::new(me), content, publish).await;
        });
        settle();
        let id = relay.test_subscriptions()[0].0.clone();
        (relay, id, published, asked)
    }

    fn offered() -> usize {
        crate::dm::opening::key_check_status().extras
    }

    #[test]
    fn an_extension_signs_a_first_profile_in_a_run_the_member_starts() {
        let (relay, id, published, asked) = load();
        relay.test_receipt(&id, true);
        settle();
        assert_eq!((offered(), asked.get()), (1, [0, 0, 0]), "only offered");
        crate::dm::opening::check_keys();
        settle();
        let id = relay.test_subscriptions()[0].0.clone();
        assert_eq!(asked.get(), [0, 0, 0], "it looks again first");
        relay.test_receipt(&id, true);
        settle();
        assert_eq!((offered(), asked.get()), (0, [0, 0, 1]));
        assert_eq!(published.borrow().len(), 1);
    }

    #[test]
    fn nothing_is_signed_for_a_member_without_a_name() {
        let (relay, id, published, asked) = load_with_a_name(false);
        relay.test_receipt(&id, true);
        settle();
        crate::dm::opening::check_keys();
        settle();
        assert_eq!((offered(), asked.get()), (0, [0, 0, 0]));
        assert!(published.borrow().is_empty() && relay.test_subscriptions().is_empty());
    }

    #[test]
    fn a_profile_made_meanwhile_is_left_as_it_is() {
        let (relay, id, published, asked) = load();
        relay.test_receipt(&id, true);
        settle();
        crate::dm::opening::check_keys();
        settle();
        let id = relay.test_subscriptions()[0].0.clone();
        relay.test_deliver(&id, signed(0, 5, r#"{"name":"mem"}"#));
        relay.test_receipt(&id, true);
        settle();
        assert_eq!((offered(), asked.get()), (0, [0, 0, 0]));
        assert!(published.borrow().is_empty());
    }

    #[test]
    fn a_first_profile_is_offered_only_when_the_relay_says_there_is_none() {
        let (relay, id, ..) = load();
        relay.test_deliver(&id, signed(0, 5, "{}"));
        relay.test_receipt(&id, true);
        settle();
        assert_eq!(offered(), 0, "there is one");
        let _ = load();
        advance(READ_WAIT_MS as u64);
        assert_eq!(offered(), 0, "no answer");
        let (relay, id, ..) = load();
        relay.test_feed(&serde_json::json!(["CLOSED", id, "error: too many"]));
        settle();
        assert_eq!(offered(), 0, "refused");
    }

    #[test]
    fn no_answer_is_not_an_answer_of_none() {
        let (relay, _, out, asked) = first();
        advance(READ_WAIT_MS as u64);
        assert!(out.borrow_mut().take().unwrap().is_err());
        assert_eq!(asked.get(), [0, 0, 0]);
        assert!(relay.test_subscriptions().is_empty());
    }

    #[test]
    fn an_answer_from_before_the_sign_in_is_not_an_answer_of_none() {
        let (relay, id, out, asked) = first();
        relay.test_receipt(&id, false);
        settle();
        assert!(out.borrow().is_none());
        relay.test_deliver(&id, signed(0, 5, "{}"));
        relay.test_receipt(&id, true);
        settle();
        assert!(matches!(out.borrow_mut().take(), Some(Ok(None))));
        assert_eq!(asked.get(), [0, 0, 0]);
    }

    #[test]
    fn a_refusal_is_not_an_answer_of_none() {
        let (relay, id, out, asked) = first();
        relay.test_feed(&serde_json::json!(["CLOSED", id, "error: too many"]));
        settle();
        let why = out.borrow_mut().take().unwrap().unwrap_err();
        assert_eq!(why, "the relay refused: error: too many");
        assert_eq!(asked.get(), [0, 0, 0]);
    }

    #[test]
    fn the_newest_of_the_members_own_is_read_and_its_replacement_is_newer() {
        let relay = RelayConnection::for_tests();
        let (conn, out) = (relay.clone(), Rc::new(RefCell::new(None)));
        let done = out.clone();
        host::spawn_local(async move {
            let me = member();
            let read = read_current(&conn, me.public_key(), 30078, Some("here")).await;
            *done.borrow_mut() = Some(read);
        });
        settle();
        let (id, filters) = relay.test_subscriptions()[0].clone();
        assert!(filters.to_string().contains(r##""#d":["here"]"##));
        let ahead = created_after(None) + 90;
        for (key, d, kind, at, content) in [
            (7, "here", 30078, 5, "old"),
            (7, "here", 30078, ahead, "new"),
            (7, "here", 30078, 6, "middle"),
            (7, "elsewhere", 30078, ahead + 1, "another address"),
            (7, "here", 30079, ahead + 1, "another kind"),
            (8, "here", 30078, ahead + 1, "another author"),
        ] {
            relay.test_deliver(&id, signed_by(key, d, kind, at, content));
        }
        let mut forged = signed_by(7, "here", 30078, 7, "forged");
        forged.created_at = ahead + 1;
        relay.test_deliver(&id, forged);
        relay.test_receipt(&id, true);
        settle();
        let current = out.borrow_mut().take().unwrap().unwrap().unwrap();
        assert_eq!(current.content, "new");
        assert_eq!(created_after(Some(&current)), ahead + 1);
    }

    /// A replacement on its way to the relay: the connection, its id and what
    /// comes of it.
    fn replacing() -> (RelayConnection, String, Outcome) {
        let (relay, out) = (RelayConnection::for_tests(), Outcome::default());
        relay.test_accept_auth();
        let (conn, done) = (relay.clone(), out.clone());
        host::spawn_local(async move {
            let me = member();
            let event = Carried::from(&signed(0, 5, "old"));
            let event = event.into_event(me.public_key(), 0, "new".into());
            let sent = publish_replacement(&conn, &me, event, "Not saved").await;
            *done.borrow_mut() = Some(sent.map(Some).map_err(|(said, _)| said));
        });
        settle();
        let sent = relay.test_sent();
        let sent = sent.iter().map(|f| serde_json::from_str(f).unwrap());
        let mut events = sent.filter(|f: &serde_json::Value| f[0] == "EVENT");
        let id = events.next().expect("sent")[1]["id"]
            .as_str()
            .map(String::from);
        let id = id.unwrap();
        assert!(out.borrow().is_none(), "not told before the answer");
        (relay, id, out)
    }

    #[test]
    fn a_replacement_is_done_only_when_the_relay_has_taken_it() {
        let (relay, id, out) = replacing();
        relay.test_feed(&serde_json::json!(["OK", id, true, ""]));
        settle();
        let event = out.borrow_mut().take().unwrap().unwrap().unwrap();
        assert_eq!((event.id, event.content.as_str()), (id, "new"));

        let (relay, id, out) = replacing();
        relay.test_feed(&serde_json::json!(["OK", id, false, "blocked: no"]));
        settle();
        let why = out.borrow_mut().take().unwrap().unwrap_err();
        assert_eq!(why, "Not saved: blocked: no");

        // A banned or muted member reads only that.
        let (relay, id, out) = replacing();
        let banned = nostr_bbs_core::BANNED_OR_MUTED_REFUSAL;
        relay.test_feed(&serde_json::json!(["OK", id, false, banned]));
        settle();
        let why = out.borrow_mut().take().unwrap().unwrap_err();
        assert_eq!(why, "Your change was not saved.");

        let (_relay, _, out) = replacing();
        advance(crate::relay::ANSWER_WAIT_MS as u64);
        let why = out.borrow_mut().take().unwrap().unwrap_err();
        assert_eq!(why, crate::relay::NO_ANSWER);
    }

    #[test]
    fn a_replacement_carries_every_tag_and_is_later() {
        let tags = |all: &[&[&str]]| -> Vec<Vec<String>> {
            let tag = |t: &&[&str]| t.iter().map(|v| v.to_string()).collect();
            all.iter().map(tag).collect()
        };
        let mut held = signed(0, created_after(None) + 400, "old");
        held.tags = tags(&[&["x", "1", "2"], &["i", "a"], &["x", "1", "2"], &[]]);
        let next = Carried::from(&held).into_event("me", 0, "new".into());
        assert_eq!(next.tags, held.tags);
        assert_eq!(next.created_at, held.created_at + 1);
        assert_eq!((next.pubkey.as_str(), next.content.as_str()), ("me", "new"));

        held.created_at = 5;
        let next = Carried::from(&held).into_event("me", 0, String::new());
        assert_eq!(next.created_at, created_after(None), "now, not 6");
        let first = Carried::default().into_event("me", 0, String::new());
        assert_eq!(
            (first.tags.len(), first.created_at),
            (0, created_after(None))
        );
    }
}
