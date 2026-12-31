//! Who may send a private message, with the relay's own schema and member lookup.

use super::super::governance_harness::block_on;
use super::super::mod_cache::Block;
use super::super::storage::WHITELIST_LOOKUP_SQL;
use super::*;
use crate::schema_replay_tests::deployed;
use nostr_bbs_config::ingress::IngressRole;
use rusqlite::{params, Connection};

const NOW: i64 = 1_000;
const MEMBER: &str = "aa";
const LAPSED: &str = "ab";
const ADMIN: &str = "ac";
const DEVICE: &str = "ad";
const REVOKED: &str = "ae";
const ORPHAN: &str = "af";
const FORM: &str = "ba";
const COPY: &str = "bb";
const STRANGER: &str = "ff";

/// `fails`: the lookups that do not answer.
struct Relay {
    db: Connection,
    fails: &'static [&'static str],
}

impl Senders for Relay {
    fn is_configured_admin(&self, key: &str) -> bool {
        key == ADMIN
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        if self.fails.contains(&"member") {
            return Err(LookupFailed);
        }
        let mut found = self.db.prepare(WHITELIST_LOOKUP_SQL).unwrap();
        Ok(found.exists(params![key, NOW]).unwrap())
    }

    async fn device(&self, key: &str) -> Result<Option<DeviceLink>, LookupFailed> {
        if self.fails.contains(&"device") {
            return Err(LookupFailed);
        }
        let (owner, revoked) = match key {
            DEVICE => (MEMBER, 0),
            REVOKED => (MEMBER, 1),
            ORPHAN => (STRANGER, 0),
            _ => return Ok(None),
        };
        let row = serde_json::json!({ "owner_pubkey": owner, "revoked": revoked });
        Ok(Some(serde_json::from_value(row).unwrap()))
    }
}

fn relay(fails: &'static [&'static str]) -> Relay {
    let db = deployed();
    db.execute(
        "INSERT INTO whitelist (pubkey, cohorts, added_at, expires_at) \
         VALUES (?1, '[]', 1, NULL), (?2, '[]', 1, ?3)",
        params![MEMBER, LAPSED, NOW],
    )
    .unwrap();
    Relay { db, fails }
}

fn ingress() -> Vec<IngressRecipient> {
    [FORM, COPY]
        .map(|key| IngressRecipient {
            label: key.into(),
            pubkey: key.into(),
            role: IngressRole::Primary,
            description: String::new(),
            authorised_by: String::new(),
        })
        .into()
}

fn message(kind: u64, to: &[&str]) -> NostrEvent {
    NostrEvent {
        id: String::new(),
        pubkey: "one-time".into(),
        created_at: 1,
        kind,
        tags: to
            .iter()
            .map(|key| vec!["p".into(), key.to_string()])
            .collect(),
        content: String::new(),
        sig: String::new(),
    }
}

fn answer(relay: &Relay, event: &NostrEvent, signed_in: Option<&str>) -> Option<&'static str> {
    block_on(refusal(relay, event, signed_in, &ingress()))
}

const PRIVATE: [u64; 4] = [4, 13, 14, 1059];

#[test]
fn members_and_configured_services_send_private_messages_and_nobody_else() {
    let relay = relay(&[]);
    for kind in PRIVATE {
        let event = message(kind, &[MEMBER]);
        for key in [MEMBER, ADMIN, DEVICE, FORM, COPY] {
            assert_eq!(answer(&relay, &event, Some(key)), None, "{kind}: {key}");
        }
        for key in [STRANGER, LAPSED, REVOKED, ORPHAN] {
            let got = answer(&relay, &event, Some(key));
            assert_eq!(got, Some(MEMBERS_ONLY), "{kind}: {key}");
        }
        // Nobody signed in, which only `AUTH_MODE=allowlist` lets this far.
        let got = answer(&relay, &event, None).unwrap();
        assert!(got.starts_with("auth-required: "), "{kind}: {got}");
    }
}

#[test]
fn a_form_reaches_its_operator_from_anyone_and_nobody_else_with_it() {
    let relay = relay(&["member", "device"]);
    for from in [Some(STRANGER), None] {
        for to in [&[FORM][..], &[FORM, COPY], &["BA"]] {
            assert_eq!(answer(&relay, &message(1059, to), from), None, "{to:?}");
        }
        for to in [&[FORM, MEMBER][..], &[MEMBER, FORM], &[FORM, ""], &[]] {
            let got = answer(&relay, &message(1059, to), from);
            assert!(got.is_some(), "{to:?}");
        }
        let mut bare = message(1059, &[FORM]);
        bare.tags.push(vec!["p".into()]);
        assert!(answer(&relay, &bare, from).is_some());
        assert!(answer(&relay, &message(4, &[FORM]), from).is_some());
    }
}

#[test]
fn a_lookup_that_fails_refuses_and_can_be_tried_again() {
    let event = message(1059, &[MEMBER]);
    let got = |fails, key| answer(&relay(fails), &event, Some(key));
    assert_eq!(got(&["member"], MEMBER), Some(LOOKUP_FAILED_REASON));
    assert_eq!(got(&["device"], DEVICE), Some(LOOKUP_FAILED_REASON));
    // Not needed for a member or a configured key.
    assert_eq!(got(&["device"], MEMBER), None);
    assert_eq!(got(&["member", "device"], ADMIN), None);
}

/// Every other kind is as before, a request to join a section among them.
#[test]
fn nothing_else_is_asked_who_sends_it() {
    let relay = relay(&["member", "device"]);
    for kind in (0..2_000).chain([9021, 10050, 22242, 24133, 30078, 30910, 31402]) {
        if !PRIVATE.contains(&kind) {
            for from in [Some(STRANGER), None] {
                assert_eq!(answer(&relay, &message(kind, &[MEMBER]), from), None);
            }
        }
    }
}

/// The client takes a recipient who is no member for an expected answer and
/// says nothing of it. This one has to be shown.
#[test]
fn the_refusal_is_not_taken_for_a_recipient_who_is_no_member() {
    assert!(!MEMBERS_ONLY.contains("not whitelisted"));
    assert!(!MEMBERS_ONLY.contains("recipient not registered"));
}

/// A relay with one connection. It notes whom each rule asks about.
#[derive(Default)]
struct Noting {
    asked: std::cell::RefCell<std::collections::BTreeSet<(&'static str, String)>>,
}

impl Noting {
    fn note(&self, rule: &'static str, key: &str) {
        self.asked.borrow_mut().insert((rule, key.to_string()));
    }
}

impl Senders for Noting {
    fn is_configured_admin(&self, key: &str) -> bool {
        self.note("senders", key);
        false
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        self.note("senders", key);
        Ok(true)
    }

    async fn device(&self, key: &str) -> Result<Option<DeviceLink>, LookupFailed> {
        self.note("senders", key);
        Ok(None)
    }
}

impl Standings for Noting {
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.note("sanctions", key);
        Ok(None)
    }

    async fn owner_now(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.note("sanctions", key);
        Ok(None)
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        self.note("sanctions", key);
        Ok((false, false))
    }

    async fn standing(&self, key: &str) -> Block {
        self.note("sanctions", key);
        Block::None
    }

    async fn is_admin(&self, key: &str) -> bool {
        self.note("sanctions", key);
        false
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        self.note("sanctions", key);
        Ok(true)
    }

    fn now(&self) -> i64 {
        NOW
    }
}

/// One identity is judged by both rules for the whole of an event: whoever signed in.
/// The rule on sanctions asks about its author beside.
#[test]
fn one_identity_is_judged_for_the_whole_of_an_event() {
    for kind in PRIVATE {
        let relay = Noting::default();
        let event = message(kind, &[MEMBER]);
        let author = [event.pubkey.as_str()];
        let ingress = ingress();
        let asked = sender_refusal(&relay, &event, Some(MEMBER), &ingress, &author);
        let got = block_on(asked);
        assert_eq!(got, None, "{kind}");
        let asked: Vec<_> = relay.asked.into_inner().into_iter().collect();
        let expected = [
            ("sanctions", MEMBER),
            ("sanctions", author[0]),
            ("senders", MEMBER),
        ];
        let expected = expected.map(|(rule, key)| (rule, key.to_string()));
        assert_eq!(asked, expected, "{kind}");
    }
}
