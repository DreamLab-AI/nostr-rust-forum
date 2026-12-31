//! What a sanctioned member may publish, from the rows the relay keeps, on
//! SQLite with its own schema and statements.

use super::super::governance_harness::block_on;
use super::super::mod_cache::{resolve_block, ActionRow, MOD_STATE_SQL};
use super::super::nip_handlers::MIRROR_MODERATION_SQL;
use super::*;
use crate::schema_replay_tests::deployed;
use crate::trust::{SuspensionRow, SUSPENSION_SQL};
use crate::user_admin::{SET_SILENCED_SQL, SET_SUSPENDED_SQL};
use nostr_bbs_core::admin_standing::{SILENCED, SUSPENDED};
use rusqlite::{params, Connection};

const NOW: i64 = 1_000;

/// A moderation action and its end time, if it has one.
type Action = (&'static str, Option<i64>);

/// The states a member can be in, by the actions on them, oldest first:
/// (what, [(action, its end)], whether it is in force).
const STATES: [(&str, &[Action], bool); 9] = [
    ("banned", &[("ban", None)], true),
    ("muted for a time", &[("mute", Some(NOW + 1))], true),
    ("muted without an end", &[("mute", None)], true),
    (
        "banned and unmuted",
        &[("ban", None), ("unmute", None)],
        true,
    ),
    (
        "banned again",
        &[("ban", None), ("unban", None), ("ban", None)],
        true,
    ),
    ("never", &[], false),
    ("unbanned", &[("ban", None), ("unban", None)], false),
    ("unmuted", &[("mute", None), ("unmute", None)], false),
    ("muted until now", &[("mute", Some(NOW))], false),
];

/// The standing the relay finds after those actions.
fn standing(db: &Connection, who: &str, actions: &[Action]) -> Block {
    for (at, (action, end)) in actions.iter().enumerate() {
        let id = format!("{who}-{at}");
        db.execute(
            MIRROR_MODERATION_SQL,
            params![id, action, who, "admin", None::<String>, end, id, at as i64],
        )
        .unwrap();
    }
    let mut st = db.prepare(MOD_STATE_SQL).unwrap();
    let rows: Vec<ActionRow> = st
        .query_map([who], |r| {
            Ok(ActionRow {
                action: r.get(0)?,
                expires_at: r.get(1)?,
                created_at: r.get(2)?,
            })
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    resolve_block(&rows, NOW)
}

/// Every kind with a name in this workspace, and others clients use.
const KINDS: [u64; 58] = [
    0, 1, 4, 5, 6, 7, 9, 13, 14, 16, 40, 41, 42, 1014, 1059, 1063, 1111, 1311, 1984, 9000, 9020,
    9021, 9024, 9734, 9735, 9802, 10000, 20000, 21453, 25000, 27235, 27237, 27238, 30000, 30023,
    30301, 30302, 30311, 30315, 30910, 30911, 30912, 30913, 30914, 30915, 30916, 31400, 31402,
    31403, 31405, 31922, 31923, 31924, 31925, 34550, 38000, 38411, 39000,
];

#[test]
fn each_state_is_refused_each_kind_but_the_members_own() {
    let db = deployed();
    for (what, actions, in_force) in STATES {
        let standings = [standing(&db, what, actions)];
        for kind in KINDS {
            let refusal = sanction_refusal(kind, &standings, NOW);
            let want = in_force.then_some(BANNED_OR_MUTED_REFUSAL);
            assert_eq!(refusal, want, "{what}: {kind}");
        }
        for kind in [3, 10002, 10050, 22242, 24133, 30078] {
            assert_eq!(
                sanction_refusal(kind, &standings, NOW),
                None,
                "{what}: {kind}"
            );
        }
    }
}

/// The row's sanctions, as the relay reads them.
fn suspension(db: &Connection, who: &str) -> Result<(bool, bool), LookupFailed> {
    db.query_row(SUSPENSION_SQL, [who], |r| {
        Ok(SuspensionRow {
            suspended_until: r.get(0)?,
            silenced: r.get(1)?,
        })
    })
    .map(|row| row.standing(NOW as u64))
    // A one-time key has no row.
    .or(Ok((false, false)))
}

/// Suspension and silence, set and lifted as an admin does, each refuse every
/// event of the member's own and every event they send for a key nobody knows.
#[test]
fn a_suspended_or_silenced_member_sends_nothing() {
    let db = deployed();
    let member = "ab".repeat(32);
    db.execute(
        "INSERT INTO whitelist (pubkey, cohorts, added_at) VALUES (?1, '[]', 1)",
        [&member],
    )
    .unwrap();
    let suspend = |until: Option<i64>| {
        let changed = db.execute(SET_SUSPENDED_SQL, params![member, until]);
        assert_eq!(changed.unwrap(), 1);
    };
    let silence = |on: i64| {
        let changed = db.execute(SET_SILENCED_SQL, params![member, on]);
        assert_eq!(changed.unwrap(), 1);
    };
    let check = |want: Option<&str>, what: &str| {
        for keys in [
            answerable((&[&member], false), (&[&member], false)),
            answerable((&["one-time"], false), (&[&member], false)),
            answerable((&[&member], false), (&["another"], false)),
        ] {
            let standings: Vec<_> = keys.iter().map(|key| suspension(&db, key)).collect();
            assert_eq!(suspension_refusal(&standings), want, "{what}: {keys:?}");
        }
    };
    check(None, "never");
    suspend(Some(NOW + 1));
    check(Some(SUSPENDED), "suspended for a time");
    silence(1);
    check(Some(SUSPENDED), "suspended and silenced");
    suspend(Some(NOW));
    check(Some(SILENCED), "silenced, the suspension over");
    suspend(None);
    check(Some(SILENCED), "silenced");
    silence(0);
    check(None, "lifted");
}

/// Nobody has to add a new kind to a list for it to be refused: of all kinds
/// there can be, only those named are allowed.
#[test]
fn a_kind_added_later_is_refused() {
    let allowed: Vec<u64> = (0..=u64::from(u16::MAX) + 1)
        .chain([u64::from(u32::MAX), u64::MAX])
        .filter(|kind| sanction_refusal(*kind, &[Block::Banned], NOW).is_none())
        .collect();
    assert_eq!(allowed, [3, 10002, 10050, 22242, 24133, 30078]);
}

/// Whoever is signed in answers for what their connection sends, and the author
/// for what they signed, whoever sends it. An admin answers for neither.
#[test]
fn the_author_and_the_connection_both_answer() {
    let once = answerable((&["one-time"], false), (&["owner", "device"], false));
    assert_eq!(once, ["one-time", "owner", "device"]);
    let own = answerable((&["me", "owner"], false), (&["owner", "me"], false));
    assert_eq!(own, ["me", "owner"]);
    let relayed = answerable((&["admin"], true), (&["me"], false));
    assert_eq!(relayed, ["me"], "an admin's event, sent by a member");
    let by_admin = answerable((&["me"], false), (&["admin"], true));
    assert_eq!(by_admin, ["me"], "a member's event, sent by an admin");
    assert!(answerable((&["admin"], true), (&["admin"], true)).is_empty());
    // Not signed in.
    assert_eq!(
        answerable((&["one-time"], false), (&[], false)),
        ["one-time"]
    );

    // One of them is enough.
    for standings in [
        [Block::None, Block::Banned],
        [Block::MutedUntil(NOW + 1), Block::None],
        [Block::Unknown, Block::Banned],
    ] {
        let refusal = sanction_refusal(1059, &standings, NOW);
        assert_eq!(refusal, Some(BANNED_OR_MUTED_REFUSAL), "{standings:?}");
    }
}

/// A failed lookup refuses, but does not say that anyone is banned: a client
/// takes that for final.
#[test]
fn a_failed_lookup_can_be_tried_again() {
    let refusal = sanction_refusal(0, &[Block::None, Block::Unknown], NOW).unwrap();
    assert!(refusal.starts_with("error: ") && refusal.contains("try again"));
    assert!(!nostr_bbs_core::is_banned_or_muted_refusal(refusal));
    assert_eq!(sanction_refusal(3, &[Block::Unknown], NOW), None);
}

/// The handler asks before it stores or acts on anything, for every kind.
#[test]
fn the_handler_asks_for_every_event() {
    let squeezed = |src: &str| -> String { src.split_whitespace().collect() };
    let src = squeezed(include_str!("nip_handlers.rs"));
    let asked = src
        .find(
            "letrefused=super::private_senders::sender_refusal(self,&event,signed_in.as_deref(),\
             &ingress,&sanction_subjects,);\
             ifletSome(reason)=refused.await{Self::send_ok(ws,&event.id,false,reason);return;}",
        )
        .unwrap();
    assert!(asked < src.find("self.save_event(").unwrap());
}

/// A relay with these device keys, sanctions and admins, and `signed_in` on its
/// one connection.
#[derive(Default)]
struct Relay {
    signed_in: Option<&'static str>,
    /// (device, owner, whether the relay remembers it yet)
    devices: Vec<(&'static str, &'static str, bool)>,
    /// Whether those keys are revoked.
    revoked: bool,
    suspended: Vec<&'static str>,
    silenced: Vec<&'static str>,
    banned: Vec<&'static str>,
    admins: Vec<&'static str>,
    /// Who is no longer a member.
    gone: Vec<&'static str>,
    /// Owners looked up now, not from memory.
    lookups: std::cell::Cell<usize>,
    /// The lookups that fail: `owner`, `owner now`, or a member's suspension.
    failing: Vec<&'static str>,
}

impl Relay {
    fn looked_up(&self, what: &str) -> Result<(), LookupFailed> {
        if self.failing.contains(&what) {
            Err(LookupFailed)
        } else {
            Ok(())
        }
    }
}

impl Standings for Relay {
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.looked_up("owner")?;
        let known = |(device, _, known): &&(&str, _, bool)| *device == key && *known;
        Ok(self.devices.iter().find(known).map(|d| d.1.to_string()))
    }

    async fn owner_now(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.lookups.set(self.lookups.get() + 1);
        self.looked_up("owner now")?;
        let device = self.devices.iter().find(|d| d.0 == key);
        Ok(device.map(|d| d.1.to_string()))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        self.looked_up(key)?;
        Ok((self.suspended.contains(&key), self.silenced.contains(&key)))
    }

    async fn standing(&self, key: &str) -> Block {
        if self.banned.contains(&key) {
            Block::Banned
        } else {
            Block::None
        }
    }

    async fn is_admin(&self, key: &str) -> bool {
        self.admins.contains(&key)
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        self.looked_up("member")?;
        Ok(!self.gone.contains(&key))
    }

    fn now(&self) -> i64 {
        NOW
    }
}

/// The answer to an event of `kind` signed by `author`.
fn answer(relay: &Relay, kind: u64, author: &str) -> Option<&'static str> {
    let event = NostrEvent {
        id: String::new(),
        pubkey: author.into(),
        created_at: 0,
        kind,
        tags: vec![],
        content: String::new(),
        sig: String::new(),
    };
    // As the handler does: the owner of a gift wrap's author is not looked up, and
    // a revoked key acts for nobody.
    let owner = block_on(relay.owner(author)).ok().flatten();
    let owner = owner.filter(|_| needs_owner_lookup(kind) && !relay.revoked);
    let owner = owner.as_deref().unwrap_or(author);
    let subjects = super::super::nip_handlers::sanction_subjects(author, owner);
    block_on(refusal(relay, &event, relay.signed_in, &subjects))
}

/// The three sanctions on `who`, with the refusal each gives.
fn sanctions(who: &'static str) -> [(Relay, &'static str); 3] {
    let relay = Relay::default;
    [
        (
            Relay {
                suspended: vec![who],
                ..relay()
            },
            SUSPENDED,
        ),
        (
            Relay {
                silenced: vec![who],
                ..relay()
            },
            SILENCED,
        ),
        (
            Relay {
                banned: vec![who],
                ..relay()
            },
            BANNED_OR_MUTED_REFUSAL,
        ),
    ]
}

/// Whoever is signed in answers for all their connection sends, whoever signed
/// it: a one-time key, another member or an admin.
#[test]
fn a_sanctioned_members_connection_sends_nothing_for_anyone() {
    for (mut relay, why) in sanctions("member") {
        relay.admins = vec!["admin"];
        for (kind, author) in [(1059, "one-time"), (1, "another"), (1, "admin")] {
            relay.signed_in = Some("member");
            assert_eq!(answer(&relay, kind, author), Some(why), "{author}");
            relay.signed_in = Some("another");
            assert_eq!(answer(&relay, kind, author), None, "{author}");
            relay.signed_in = None;
            assert_eq!(answer(&relay, kind, author), None, "{author}");
        }
        // Their own events, over any connection.
        for by in [Some("member"), Some("another"), Some("admin"), None] {
            relay.signed_in = by;
            assert_eq!(answer(&relay, 1, "member"), Some(why), "{by:?}");
        }
    }
}

/// The owner's sanction holds for a device key that signs or is signed in, also
/// before the relay remembers whose it is, and for one that signs a gift wrap.
/// Revoking the key does not free it.
#[test]
fn a_device_key_answers_for_its_owner() {
    let owners = [false, true].map(|revoked| sanctions("owner").map(|case| (revoked, case)));
    for (revoked, (mut relay, why)) in owners.into_iter().flatten() {
        relay.revoked = revoked;
        for remembered in [true, false] {
            relay.devices = vec![("device", "owner", remembered)];
            relay.signed_in = Some("device");
            for (kind, author) in [(1059, "one-time"), (1059, "device"), (1, "another")] {
                assert_eq!(answer(&relay, kind, author), Some(why), "{author}");
            }
            relay.signed_in = Some("another");
            assert_eq!(answer(&relay, 1059, "device"), Some(why));
            assert_eq!(answer(&relay, 1059, "one-time"), None);
        }
        relay.devices = vec![("device", "owner", true)];
        for by in ["device", "another"] {
            relay.signed_in = Some(by);
            assert_eq!(answer(&relay, 1, "device"), Some(why), "{by}, {revoked}");
        }
    }
    // A sanction on the device key alone leaves its owner's own key free.
    for (mut relay, why) in sanctions("device") {
        relay.devices = vec![("device", "owner", true)];
        relay.signed_in = Some("owner");
        assert_eq!(answer(&relay, 1, "owner"), None);
        assert_eq!(answer(&relay, 1, "device"), Some(why));
    }
}

/// A member's own post costs no lookup of an owner beyond the remembered one.
#[test]
fn an_ordinary_post_looks_no_owner_up() {
    let relay = Relay {
        signed_in: Some("member"),
        ..Relay::default()
    };
    assert_eq!(answer(&relay, 42, "member"), None);
    assert_eq!(relay.lookups.get(), 0);
    assert_eq!(answer(&relay, 1059, "one-time"), None);
    assert_eq!(relay.lookups.get(), 2);
}

/// A banned admin still publishes; a suspended or silenced one does not, and
/// nobody who is banned publishes by an admin's exemption.
#[test]
fn only_a_ban_exempts_admins() {
    for (mut relay, why) in sanctions("admin") {
        relay.admins = vec!["admin"];
        relay.signed_in = Some("admin");
        let expected = (why != BANNED_OR_MUTED_REFUSAL).then_some(why);
        assert_eq!(answer(&relay, 1, "admin"), expected);
        assert_eq!(answer(&relay, 3, "admin"), expected);
    }
    // A suspended member publishes no list either, a banned one does.
    for (mut relay, why) in sanctions("member") {
        relay.signed_in = Some("member");
        let expected = (why != BANNED_OR_MUTED_REFUSAL).then_some(why);
        assert_eq!(answer(&relay, 10002, "member"), expected);
    }
}

/// A suspension or an owner that could not be looked up refuses every kind, and
/// can be tried again. A sanction that is known is said as it is.
#[test]
fn a_failed_suspension_or_owner_lookup_refuses() {
    let relay = |failing| Relay {
        signed_in: Some("me"),
        failing: vec![failing],
        ..Relay::default()
    };
    for (failing, kind, author) in [
        ("me", 1, "me"),
        ("me", 3, "me"),
        ("me", 1059, "one-time"),
        ("another", 1, "another"),
        ("owner", 1, "me"),
        ("owner now", 1059, "one-time"),
        ("owner now", 1, "another"),
    ] {
        let said = answer(&relay(failing), kind, author);
        assert_eq!(said, Some(nip42::LOOKUP_FAILED_REASON), "{failing}, {kind}");
    }
    assert_eq!(answer(&relay("owner now"), 1, "me"), None, "not asked");
    let known = Relay {
        suspended: vec!["me"],
        ..relay("owner")
    };
    assert_eq!(answer(&known, 1, "me"), Some(SUSPENDED));
}

/// The relay reads who is signed in from the connection the event came on.
#[test]
fn who_is_signed_in_is_read_from_the_connection() {
    use super::super::session::{signed_in_on, SessionInfo};
    use wasm_bindgen::JsCast;
    let session = |who: Option<&str>| SessionInfo {
        ws: wasm_bindgen::JsValue::NULL
            .unchecked_into::<worker::web_sys::WebSocket>()
            .into(),
        ip: String::new(),
        subscriptions: Default::default(),
        authed_pubkey: who.map(str::to_string),
        challenge: String::new(),
    };
    let sessions = [(1, session(Some("me"))), (2, session(None))];
    let sessions = sessions.into_iter().collect();
    assert_eq!(signed_in_on(&sessions, 1).as_deref(), Some("me"));
    assert_eq!(signed_in_on(&sessions, 2), None);
    assert_eq!(signed_in_on(&sessions, 3), None);

    // The handler reads it once, for every rule of an event.
    let src: String = include_str!("nip_handlers.rs").split_whitespace().collect();
    let from = src.find("asyncfnhandle_event(").unwrap();
    let handler = &src[from..from + src[from..].find("fnvalidate_event(").unwrap()];
    let read = "letsigned_in=super::session::signed_in_on(&self.sessions.borrow(),session_id);";
    assert_eq!(handler.matches(read).count(), 1);
    assert_eq!(
        handler.matches("session_id").count(),
        2,
        "its argument, and that"
    );
}

/// Topic groups refuse by the answer they get, before they read or change any.
#[test]
fn topic_groups_refuse_by_the_answer() {
    let src: String = include_str!("topic_groups.rs").split_whitespace().collect();
    let refused =
        "ifletSome(refusal)=admin_refusal(author,None,&self.env).await{returnErr(refusal);}";
    let asked = src.find(refused).unwrap();
    assert!(asked < src.find("self.groups_for(channel).await?;").unwrap());
}

/// An admin's device key whose owner is no longer a member publishes nothing but
/// what a banned member may. One that is no admin is judged by itself.
#[test]
fn an_admins_device_key_needs_its_owner() {
    let relay = |signed_in: &'static str| Relay {
        signed_in: Some(signed_in),
        devices: vec![("device", "owner", true)],
        admins: vec!["device"],
        gone: vec!["owner"],
        ..Relay::default()
    };
    for (signed_in, author) in [("device", "device"), ("me", "device"), ("device", "me")] {
        let mut relay = relay(signed_in);
        for revoked in [false, true] {
            relay.revoked = revoked;
            assert_eq!(
                answer(&relay, 1, author),
                Some(OWNER_GONE),
                "{signed_in}, {author}"
            );
        }
        assert_eq!(answer(&relay, 3, author), None);
        relay.failing = vec!["member"];
        assert_eq!(answer(&relay, 1, author), Some(LOOKUP_FAILED_REASON));
        relay.failing.clear();
        relay.admins.clear();
        assert_eq!(answer(&relay, 1, author), None);
        relay.admins.push("device");
        relay.gone.clear();
        assert_eq!(answer(&relay, 1, author), None);
    }
}
