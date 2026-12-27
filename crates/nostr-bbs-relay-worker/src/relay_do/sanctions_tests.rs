//! What a sanctioned member may publish, from the rows the relay keeps, on
//! SQLite with its own schema and statements.

use super::super::mod_cache::{resolve_block, ActionRow, MOD_STATE_SQL};
use super::super::nip_handlers::MIRROR_MODERATION_SQL;
use super::*;
use crate::schema_replay_tests::deployed;
use crate::trust::{SuspensionRow, SUSPENSION_SQL};
use crate::user_admin::{SET_SILENCED_SQL, SET_SUSPENDED_SQL};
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
fn suspension(db: &Connection, who: &str) -> (bool, bool) {
    db.query_row(SUSPENSION_SQL, [who], |r| {
        Ok(SuspensionRow {
            suspended_until: r.get(0)?,
            silenced: r.get(1)?,
        })
    })
    .map(|row| row.standing(NOW as u64))
    // A one-time key has no row.
    .unwrap_or_default()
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

/// The handler asks before it stores or acts on anything, for every kind; and a
/// suspension or silence is asked about before the kind or an admin is.
#[test]
fn the_handler_asks_for_every_event() {
    let squeezed = |src: &str| -> String { src.split_whitespace().collect() };
    let src = squeezed(include_str!("nip_handlers.rs"));
    let asked = src
        .find(
            "ifletSome(reason)=self.sanction_refusal(session_id,&event,&sanction_subjects).await\
             {Self::send_ok(ws,&event.id,false,reason);return;}",
        )
        .unwrap();
    assert!(asked < src.find("self.save_event(").unwrap());

    let src = squeezed(include_str!("sanctions.rs"));
    let at = |line: &str| src.find(&squeezed(line)).expect(line);
    let suspended =
        at("if let Some(refusal) = suspension_refusal(&standings) { return Some(refusal); }");
    assert!(at("answerable((author, false), (&connection, false))") < suspended);
    assert!(
        suspended < at("if allowed_while_sanctioned(event.kind) { return None; } let author_admin")
    );
}
