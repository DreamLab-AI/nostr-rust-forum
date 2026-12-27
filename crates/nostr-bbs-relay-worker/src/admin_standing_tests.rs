//! Which admins' requests are refused, and that every admin route asks.

use super::*;
use crate::relay_do::governance_harness::block_on;

const SUSPENDED: &str = "blocked: account suspended";
const SILENCED: &str = "blocked: account silenced (read-only)";

/// A relay with these admins, sanctions and device keys (`(device, owner)`), on
/// which the lookups of `failing` fail.
#[derive(Default, Clone)]
struct Relay {
    admins: Vec<&'static str>,
    suspended: Vec<&'static str>,
    silenced: Vec<&'static str>,
    devices: Vec<(&'static str, &'static str)>,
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

impl Admins for Relay {
    async fn admins(&self) -> Result<Vec<String>, LookupFailed> {
        self.looked_up("admins")?;
        Ok(self.admins.iter().map(|a| a.to_string()).collect())
    }

    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.looked_up("owner")?;
        let device = self.devices.iter().find(|d| d.0 == key);
        Ok(device.map(|d| d.1.to_string()))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        self.looked_up(key)?;
        Ok((self.suspended.contains(&key), self.silenced.contains(&key)))
    }
}

fn asked(relay: &Relay, admin: &str, lifts: Option<&str>) -> Option<&'static str> {
    block_on(refusal(relay, admin, lifts))
}

/// Two admins, `a` in the state named.
fn two(state: &str) -> (Relay, &'static str) {
    let mut relay = Relay {
        admins: vec!["a", "b"],
        ..Relay::default()
    };
    if state == "suspended" {
        relay.suspended.push("a");
        (relay, SUSPENDED)
    } else {
        relay.silenced.push("a");
        (relay, SILENCED)
    }
}

#[test]
fn a_suspended_or_silenced_admin_changes_nothing() {
    for state in ["suspended", "silenced"] {
        let (relay, why) = two(state);
        for lifts in [None, Some("a"), Some("b"), Some("member")] {
            assert_eq!(asked(&relay, "a", lifts), Some(why), "{state}: {lifts:?}");
            assert_eq!(asked(&relay, "b", lifts), None, "{state}: {lifts:?}");
        }
    }
}

/// With no other admin in good standing an admin lifts their own state, and does
/// nothing else. So of any set of sanctioned admins each can, and none can free
/// another.
#[test]
fn the_last_admin_lifts_only_their_own_state() {
    for state in ["suspended", "silenced"] {
        let (mut alone, why) = two(state);
        alone.admins = vec!["a"];
        let (mut both, _) = two(state);
        both.silenced.push("b");
        // One listed twice, as an admin of the configuration with a flag is.
        let (mut twice, _) = two(state);
        twice.admins = vec!["a", "a"];
        for relay in [&alone, &both, &twice] {
            assert_eq!(asked(relay, "a", Some("a")), None, "{state}");
            for lifts in [None, Some("b"), Some("member")] {
                assert_eq!(asked(relay, "a", lifts), Some(why), "{state}: {lifts:?}");
            }
        }
        assert_eq!(asked(&both, "b", Some("b")), None);
        assert_eq!(asked(&both, "b", Some("a")), Some(SILENCED));

        // Once one of them is free, the other waits for them.
        both.silenced.retain(|key| *key != "b");
        assert_eq!(asked(&both, "a", Some("a")), Some(why));
        assert_eq!(asked(&both, "b", Some("a")), None);
    }
}

/// Whatever the states, some admin can always act or lift their own state.
#[test]
fn the_relay_is_never_left_without_an_admin() {
    let names = ["a", "b", "device"];
    for bits in 0..64 {
        let held = |shift: usize| -> Vec<&'static str> {
            let on = |i: &usize| bits >> (shift + i) & 1 == 1;
            (0..3).filter(on).map(|i| names[i]).collect()
        };
        for admins in [&names[..], &["a"], &["device"], &["a", "device"]] {
            for owner in ["a", "member"] {
                let mut relay = Relay {
                    admins: admins.to_vec(),
                    suspended: held(0),
                    silenced: held(3),
                    devices: vec![("device", owner)],
                    ..Relay::default()
                };
                if owner == "member" && bits & 1 == 1 {
                    relay.suspended.push("member");
                }
                let free = |relay: &Relay, admin: &str| {
                    let own = [admin, if admin == "device" { owner } else { admin }];
                    asked(relay, admin, None).is_none()
                        || own
                            .iter()
                            .all(|key| asked(relay, admin, Some(key)).is_none())
                };
                assert!(
                    admins.iter().any(|admin| free(&relay, admin)),
                    "{admins:?} {:?} {:?}",
                    relay.suspended,
                    relay.silenced
                );
            }
        }
    }
}

/// A device key that is an admin answers for its owner, and its owner's state is
/// its own to lift when nobody else can.
#[test]
fn an_admins_device_key_answers_for_its_owner() {
    let mut relay = Relay {
        admins: vec!["device", "b"],
        suspended: vec!["owner"],
        devices: vec![("device", "owner")],
        ..Relay::default()
    };
    assert_eq!(asked(&relay, "device", None), Some(SUSPENDED));
    assert_eq!(asked(&relay, "device", Some("owner")), Some(SUSPENDED));
    relay.suspended.push("b");
    assert_eq!(asked(&relay, "device", Some("owner")), None);
    // It is no other admin in good standing for `b` either.
    assert_eq!(asked(&relay, "b", Some("b")), None);
}

/// A failed lookup refuses, also one of whether another admin is in good
/// standing, and can be tried again. A known sanction is said as it is.
#[test]
fn a_failed_lookup_refuses() {
    let (sanctioned, why) = two("suspended");
    let failing = |relay: &Relay, what: &'static str| Relay {
        failing: vec![what],
        ..relay.clone()
    };
    for what in ["b", "owner"] {
        let relay = failing(&sanctioned, what);
        assert_eq!(asked(&relay, "b", None), Some(LOOKUP_FAILED_REASON));
    }
    assert_eq!(asked(&failing(&sanctioned, "owner"), "a", None), Some(why));
    for what in ["a", "admins", "b"] {
        let relay = failing(&sanctioned, what);
        let answer = asked(&relay, "a", Some("a"));
        assert_eq!(answer, Some(LOOKUP_FAILED_REASON), "{what}");
    }
    // One known to be in good standing is enough.
    let mut three = failing(&sanctioned, "b");
    three.admins.push("c");
    assert_eq!(asked(&three, "a", Some("a")), Some(why));
}

/// The admins counted are those flagged on the table the relay makes.
#[test]
fn the_flagged_admins_are_listed() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(nostr_bbs_core::whitelist_sql::WHITELIST_CREATE_SQL)
        .unwrap();
    db.execute_batch(
        "INSERT INTO whitelist (pubkey, cohorts, added_at, is_admin) \
         VALUES ('a', '[]', 1, 1), ('b', '[]', 1, 0)",
    )
    .unwrap();
    let mut found = db.prepare(ADMINS_SQL).unwrap();
    let found = found.query_map([], |row| row.get::<_, String>(0)).unwrap();
    assert_eq!(found.map(Result::unwrap).collect::<Vec<_>>(), ["a"]);
}

/// Every admin check of a request that writes asks for the standing: the check
/// that does not is made with `GET` only, in every file of this crate.
#[test]
fn every_admin_write_asks() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&src, &mut files);

    let (any, active) = (
        "auth::require_nip98_admin(",
        "auth::require_nip98_active_admin",
    );
    let (mut reads, mut writes) = (0, 0);
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name == "admin_standing_tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let call = |rest: &str| -> String {
            let end = rest.find(")\n").unwrap_or(rest.len());
            rest[..end].to_string()
        };
        for rest in text.split(any).skip(1) {
            assert!(call(rest).contains("\"GET\""), "{name}: {}", call(rest));
            reads += 1;
        }
        writes += text.matches(active).count();
        // An admin check made without either is one of an event or a socket.
        if text.contains("auth::is_admin(") {
            assert_eq!(name, "topic_groups.rs");
        }
    }
    // 14 routes, and one for the five of the zone rotation.
    assert!(reads > 5);
    assert_eq!(writes, 15);
}

/// Only the two routes that lift a state say whose they lift.
#[test]
fn only_a_lift_can_be_the_exception() {
    let src = include_str!("user_admin.rs");
    for (name, lifts) in [
        ("handle_suspend", "suspension_lifted(&body_bytes)"),
        ("handle_silence", "silence_lifted(&body_bytes)"),
    ] {
        let body = src.split_once(&format!("async fn {name}(")).unwrap().1;
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains(lifts), "{name}");
    }
    assert_eq!(
        src.matches("auth::require_nip98_active_admin_or_own(")
            .count(),
        2
    );
}
