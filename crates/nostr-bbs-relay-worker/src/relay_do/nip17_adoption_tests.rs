//! The adoption conditions of ADR-2027 (NIP-17 overlay), run without switching
//! it on. The fifth condition, the restore drill, is in
//! `schema_replay_tests/restore_drill.rs`.
//!
//! The gate under test is [`admit_recipient`], which the relay runs for every
//! kind-1059 event. The relay answers its lookups from D1; [`Db`] answers them
//! from SQLite with the same statements. The client half is the client's own
//! code (`nostr-bbs-client-core`).

use std::cell::RefCell;

use nostr_bbs_client_core::dm::{delivery, routing};
use nostr_bbs_client_core::relay::event_frame;
use nostr_bbs_client_core::zone_crypto::{
    build_grant_wrap, generate_zone_key, inbox_key, public_inbox, KIND_ZONE_KEY_GRANT,
};
use nostr_bbs_core::gift_wrap::gift_wrap_rumor_pair_with_signer;
use nostr_bbs_core::keys::generate_keypair;
use nostr_bbs_core::signer::{PrfSigner, Signer};
use nostr_bbs_core::{NostrEvent, UnsignedEvent};
use rusqlite::{Connection, OptionalExtension};

use super::governance_harness::{block_on, pubkey, sign, tag};
use super::nip42::{self, AuthMode, AuthVerdict};
use super::nip_handlers::gift_wrap_recipient;
use super::storage::WHITELIST_LOOKUP_SQL;
use crate::recipient_keys::{
    admit_recipient, GateFlags, KeyRow, RecipientIo, EPOCH_ZONE_SQL, LOOKUP_OWNER_SQL,
    REASON_INELIGIBLE, REASON_NOT_REGISTERED, REASON_NOT_WHITELISTED, RECIPIENT_KEYS_ADD_PROOF_SQL,
    RECIPIENT_KEYS_CREATE_SQL,
};

const NOW: u64 = 1_700_000_000;
const OURS: &str = "wss://relay.example";
const MEMBER: [u8; 32] = [7; 32];
const OUTSIDER: [u8; 32] = [9; 32];

const OFF: GateFlags = GateFlags {
    recipient_keys: false,
    zone_groups: false,
};
const ON: GateFlags = GateFlags {
    recipient_keys: true,
    zone_groups: false,
};

/// The gate's lookups over SQLite, recording which were made.
struct Db {
    conn: Connection,
    asked: RefCell<Vec<&'static str>>,
}

impl Db {
    fn new() -> Self {
        let conn = Connection::open_in_memory().unwrap();
        for sql in [
            nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL,
            RECIPIENT_KEYS_CREATE_SQL,
            RECIPIENT_KEYS_ADD_PROOF_SQL,
        ] {
            conn.execute(sql, []).unwrap();
        }
        let db = Self {
            conn,
            asked: RefCell::default(),
        };
        db.member(&pubkey(MEMBER));
        db
    }

    fn member(&self, pk: &str) {
        self.conn
            .execute(
                "INSERT INTO whitelist (pubkey, cohorts, added_at) VALUES (?1, '[\"members\"]', 1)",
                [pk],
            )
            .unwrap();
    }

    fn register(&self, key: &str, owner: &str, role: &str, revoked: bool) {
        let zone = (role == "epoch").then_some("members");
        self.conn
            .execute(
                "INSERT INTO recipient_keys (key, owner_pubkey, zone, role, created_at, revoked) \
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                rusqlite::params![key, owner, zone, role, revoked],
            )
            .unwrap();
    }

    fn admit(&self, flags: GateFlags, wrap: &NostrEvent) -> Result<(), &'static str> {
        let p = gift_wrap_recipient(wrap);
        block_on(admit_recipient(self, flags, p.as_deref(), false))
    }
}

#[async_trait::async_trait(?Send)]
impl RecipientIo for Db {
    async fn is_epoch_key(&self, key: &str) -> bool {
        self.asked.borrow_mut().push("epoch");
        self.conn
            .query_row(EPOCH_ZONE_SQL, [key], |r| r.get::<_, String>(0))
            .optional()
            .unwrap()
            .is_some()
    }

    async fn registration(&self, key: &str) -> Option<KeyRow> {
        self.asked.borrow_mut().push("registration");
        self.conn
            .query_row(LOOKUP_OWNER_SQL, [key], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .unwrap()
    }

    async fn is_member(&self, pubkey: &str) -> bool {
        self.asked.borrow_mut().push("member");
        self.conn
            .query_row(
                WHITELIST_LOOKUP_SQL,
                rusqlite::params![pubkey, NOW as i64],
                |_| Ok(()),
            )
            .optional()
            .unwrap()
            .is_some()
    }
}

fn signer() -> PrfSigner {
    PrfSigner::new(generate_keypair().unwrap())
}

/// `(to_recipient, to_self)` as the client builds them for a chat message.
fn message(from: &dyn Signer, to: &str) -> (NostrEvent, NostrEvent) {
    let rumor = UnsignedEvent {
        pubkey: from.public_key().to_string(),
        created_at: NOW,
        kind: 14,
        tags: vec![tag(&["p", to])],
        content: "hello".into(),
    };
    block_on(gift_wrap_rumor_pair_with_signer(from, to, &rumor)).unwrap()
}

// -- 1. Foreign and own copies are the same bytes -----------------------------

#[test]
fn a_wrap_sent_to_a_foreign_relay_is_byte_identical_to_ours() {
    let me = signer();
    let to = pubkey(MEMBER);
    let list = sign(
        MEMBER,
        10050,
        NOW,
        vec![
            tag(&["relay", "wss://one.example"]),
            tag(&["relay", OURS]),
            tag(&["relay", "wss://two.example"]),
        ],
        "",
    );
    let route = routing::resolve(OURS, &to, &[list]);
    let (to_recipient, to_self) = message(&me, &to);
    let steps = delivery::release_steps(
        &delivery::send_order(&delivery::plan(&route, true)),
        false,
        false,
    );

    let mut ours = Vec::new();
    let mut foreign = Vec::new();
    for (copy, target) in &steps {
        let frame = event_frame(delivery::wrap_for(*copy, &to_recipient, &to_self)).unwrap();
        match (copy, target) {
            (delivery::Copy::Recipient, delivery::Target::Ours) => ours.push(frame),
            (delivery::Copy::Recipient, delivery::Target::Foreign(_)) => foreign.push(frame),
            (delivery::Copy::Own, target) => {
                assert_eq!(*target, delivery::Target::Ours, "own copy never leaves");
                assert_ne!(frame, event_frame(&to_recipient).unwrap());
            }
        }
    }
    assert_eq!((ours.len(), foreign.len()), (1, 2));
    assert!(foreign.iter().all(|f| f.as_bytes() == ours[0].as_bytes()));

    // What this relay parses from that frame verifies and serialises back to
    // the same event, so nothing is lost on the way in either.
    let (_, received): (String, NostrEvent) = serde_json::from_str(&ours[0]).unwrap();
    assert!(nostr_bbs_core::verify_event_strict(&received).is_ok());
    assert_eq!(event_frame(&received).unwrap(), ours[0]);
}

// -- 2. A zone-key grant never goes to a public inbox -------------------------

/// The admin lookup reply for `member`, with a member-signed proof per key.
fn lookup_reply(member: [u8; 32], keys: &[&str]) -> String {
    let rows: Vec<serde_json::Value> = keys
        .iter()
        .map(|k| {
            let proof = sign(member, 27237, NOW, vec![tag(&["k", k])], "");
            serde_json::json!({"key": k, "role": "inbox", "revoked": 0, "created_at": 5, "proof": proof})
        })
        .collect();
    serde_json::json!({ "keys": rows }).to_string()
}

#[test]
fn a_zone_key_grant_is_never_addressed_to_a_public_inbox_key() {
    // What a public inbox publishes is the member's identity key: outsiders
    // write to it, and the member's other clients can open what arrives there.
    let public = pubkey(MEMBER);
    let inbox = signer();
    // Opting in needs a registered inbox key.
    assert_eq!(
        public_inbox::toggle_state(true, false, false, true),
        public_inbox::ToggleState::Disabled(public_inbox::Blocked::NoInboxKey)
    );
    assert_eq!(
        public_inbox::toggle_state(true, false, true, true),
        public_inbox::ToggleState::Enabled
    );

    let admin = signer();
    let zone_key = generate_zone_key("members", 1, admin.public_key(), NOW).unwrap();
    let found = lookup_reply(MEMBER, &[inbox.public_key()]);
    let target =
        inbox_key::grant_target(&public, inbox_key::classify_lookup(Ok(found), &public)).unwrap();
    let grant = block_on(build_grant_wrap(&admin, &target, &zone_key, NOW)).unwrap();
    let p: Vec<&str> = grant
        .tags
        .iter()
        .filter(|t| t[0] == "p")
        .map(|t| t[1].as_str())
        .collect();
    assert_eq!(p, [inbox.public_key()]);
    assert!(!serde_json::to_string(&grant).unwrap().contains(&public));
    let secret = nostr_bbs_core::keys::SecretKey::from_bytes(MEMBER).unwrap();
    let member = PrfSigner::new(nostr_bbs_core::keys::Keypair {
        public: secret.public_key(),
        secret,
    });
    assert!(
        block_on(nostr_bbs_client_core::zone_crypto::unwrap_any(
            &grant, &member
        ))
        .is_err(),
        "a client holding only the public key's secret cannot open it"
    );
    let (sealer, rumor) = block_on(nostr_bbs_client_core::zone_crypto::unwrap_any(
        &grant, &inbox,
    ))
    .unwrap();
    assert_eq!(sealer, admin.public_key());
    assert_eq!(rumor.kind, KIND_ZONE_KEY_GRANT);

    // Every answer that does not settle the question withholds the grant: a
    // failed request, a malformed reply, and a key the member did not vouch for.
    let forged = lookup_reply(OUTSIDER, &[&pubkey(OUTSIDER)]);
    for reply in [
        Err("HTTP 500".to_string()),
        Err("timeout".to_string()),
        Ok("not json".to_string()),
        Ok("{}".to_string()),
        Ok(forged),
    ] {
        let shown = format!("{reply:?}");
        let lookup = inbox_key::classify_lookup(reply, &public);
        assert!(
            inbox_key::grant_target(&public, lookup).is_err(),
            "{shown} must not fall back to the public key"
        );
    }
}

// -- 3. Outsider to non-member stays refused ----------------------------------

#[test]
fn an_authenticated_outsiders_wrap_to_a_non_member_is_refused() {
    let auth = sign(
        OUTSIDER,
        22242,
        NOW,
        vec![tag(&["relay", OURS]), tag(&["challenge", "c1"])],
        "",
    );
    let allowed = nip42::allowed_relay_urls(Some(OURS), None);
    assert_eq!(
        nip42::evaluate_auth_event(&auth, Some("c1"), &allowed, NOW, nip42::AUTH_MAX_SKEW_SECS),
        AuthVerdict::Ok(pubkey(OUTSIDER)),
        "NIP-42 authenticates anyone; it is not membership"
    );
    assert_eq!(nip42::write_auth_ok(AuthMode::Nip42, true), Ok(()));

    let db = Db::new();
    let stranger = pubkey([11; 32]);
    let (wrap, _) = message(&signer(), &stranger);
    assert_eq!(db.admit(OFF, &wrap), Err(REASON_NOT_WHITELISTED));
    assert_eq!(db.admit(ON, &wrap), Err(REASON_NOT_REGISTERED));

    // Registering a key does not make its owner a member.
    let key = pubkey([12; 32]);
    db.register(&key, &stranger, "inbox", false);
    let (wrap, _) = message(&signer(), &key);
    assert_eq!(db.admit(ON, &wrap), Err(REASON_INELIGIBLE));

    // The control: the same outsider may write to a member.
    let (wrap, _) = message(&signer(), &pubkey(MEMBER));
    assert_eq!(db.admit(OFF, &wrap), Ok(()));
    assert_eq!(db.admit(ON, &wrap), Ok(()));
}

/// The client treats "the recipient is not a member" as an expected answer from
/// our relay, not as a failed delivery. It has to know both wordings.
#[test]
fn the_client_recognises_each_non_member_refusal() {
    assert!(delivery::is_non_member_refusal(REASON_NOT_WHITELISTED));
    assert!(delivery::is_non_member_refusal(REASON_NOT_REGISTERED));
    // A member's key that was revoked is a real failure.
    assert!(!delivery::is_non_member_refusal(REASON_INELIGIBLE));
}

// -- 4. A member's registered inbox key is admitted ---------------------------

#[test]
fn a_wrap_to_a_members_registered_inbox_key_is_admitted() {
    let db = Db::new();
    let key = pubkey([21; 32]);
    let (wrap, _) = message(&signer(), &key);
    assert_eq!(db.admit(ON, &wrap), Err(REASON_NOT_REGISTERED));

    db.register(&key, &pubkey(MEMBER), "inbox", false);
    assert_eq!(db.admit(ON, &wrap), Ok(()));
    // With the flag off the row changes nothing.
    assert_eq!(db.admit(OFF, &wrap), Err(REASON_NOT_WHITELISTED));

    db.conn
        .execute("UPDATE recipient_keys SET revoked = 1", [])
        .unwrap();
    assert_eq!(db.admit(ON, &wrap), Err(REASON_INELIGIBLE));

    db.conn
        .execute("UPDATE recipient_keys SET revoked = 0", [])
        .unwrap();
    db.conn
        .execute("UPDATE whitelist SET expires_at = 1", [])
        .unwrap();
    assert_eq!(
        db.admit(ON, &wrap),
        Err(REASON_INELIGIBLE),
        "membership expired"
    );
}

// -- The flag stays off -------------------------------------------------------

/// The rule as it stood before inbox keys existed.
fn original_rule(recipient: Option<&str>, ingress: bool, member: bool) -> Result<(), &'static str> {
    match recipient {
        Some(_) if ingress || member => Ok(()),
        _ => Err(REASON_NOT_WHITELISTED),
    }
}

#[test]
fn with_the_flag_off_the_gate_is_the_original_rule_and_reads_only_the_whitelist() {
    let db = Db::new();
    let member = pubkey(MEMBER);
    let keys: Vec<String> = (30u8..35).map(|n| pubkey([n; 32])).collect();
    db.register(&keys[0], &member, "inbox", false);
    db.register(&keys[1], &member, "inbox", true);
    db.register(&keys[2], &pubkey(OUTSIDER), "inbox", false);
    db.register(&keys[3], &member, "epoch", false);
    // keys[4] is unknown to every table.
    let mut cases: Vec<Option<&str>> = vec![None, Some(&member), Some("not hex")];
    cases.extend(keys.iter().map(|k| Some(k.as_str())));

    for recipient in cases {
        for ingress in [false, true] {
            db.asked.borrow_mut().clear();
            let got = block_on(admit_recipient(&db, OFF, recipient, ingress));
            assert_eq!(
                got,
                original_rule(recipient, ingress, recipient == Some(member.as_str())),
                "{recipient:?} ingress={ingress}"
            );
            assert!(
                db.asked.borrow().iter().all(|q| *q == "member"),
                "{recipient:?} ingress={ingress} read {:?}",
                db.asked.borrow()
            );
        }
    }
}

#[test]
fn every_worker_template_ships_the_flag_off() {
    for (name, toml) in [
        ("relay", include_str!("../../wrangler.toml")),
        (
            "auth",
            include_str!("../../../nostr-bbs-auth-worker/wrangler.toml"),
        ),
    ] {
        let values: Vec<&str> = toml
            .lines()
            .filter_map(|l| l.trim().strip_prefix("RECIPIENT_KEYS_ENABLED"))
            .filter_map(|l| l.trim_start().strip_prefix('='))
            .map(|v| v.trim().trim_matches('"'))
            .collect();
        assert_eq!(values, ["false"], "{name}");
        assert_eq!(
            nostr_bbs_core::switches::RECIPIENT_KEYS_ENABLED.parse(Some(values[0])),
            Ok(false)
        );
    }
}
