//! Which admins' requests are refused.

use super::*;

/// Run a future that never waits: the relay below answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(future).poll(&mut context) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("waited"),
    }
}

/// A relay with these admins, sanctions and device keys (`(device, owner)`), on
/// which the lookups of `failing` fail.
#[derive(Default, Clone)]
struct Relay {
    admins: Vec<&'static str>,
    suspended: Vec<&'static str>,
    silenced: Vec<&'static str>,
    devices: Vec<(&'static str, &'static str)>,
    /// Who is no longer a member.
    gone: Vec<&'static str>,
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

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        self.looked_up("member")?;
        Ok(!self.gone.contains(&key))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        self.looked_up(key)?;
        Ok((self.suspended.contains(&key), self.silenced.contains(&key)))
    }
}

fn asked(relay: &Relay, admin: &str, lifts: Option<&str>) -> Option<&'static str> {
    block_on(admin_refusal(relay, admin, lifts))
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

/// A device key is not made an admin, nor is a key that may be one.
#[test]
fn a_device_key_is_not_made_an_admin() {
    assert_eq!(grant_refusal(Ok(false)), None);
    let refused = grant_refusal(Ok(true)).unwrap();
    assert_eq!(
        (refused, refusal_status(refused)),
        (DEVICE_KEY_REFUSAL, 403)
    );
    let failed = grant_refusal(Err(LookupFailed)).unwrap();
    assert_eq!(
        (failed, refusal_status(failed)),
        (LOOKUP_FAILED_REASON, 503)
    );
}

/// Once its owner is no longer a member, an admin's device key changes nothing, also
/// with no other admin, and does not count as an admin in good standing.
#[test]
fn a_device_key_without_its_owner_is_no_admin() {
    let mut relay = Relay {
        admins: vec!["device", "a"],
        devices: vec![("device", "owner")],
        ..Relay::default()
    };
    assert_eq!(asked(&relay, "device", None), None);
    relay.suspended.push("a");
    assert_eq!(asked(&relay, "a", Some("a")), Some(SUSPENDED));

    relay.gone.push("owner");
    for lifts in [None, Some("a"), Some("owner"), Some("device")] {
        assert_eq!(
            asked(&relay, "device", lifts),
            Some(OWNER_GONE),
            "{lifts:?}"
        );
    }
    assert_eq!(asked(&relay, "a", Some("a")), None);
    assert_eq!(refusal_status(OWNER_GONE), 403);

    relay.failing.push("member");
    let failed = Some(LOOKUP_FAILED_REASON);
    assert_eq!(asked(&relay, "device", None), failed);
    assert_eq!(asked(&relay, "a", Some("a")), failed);
}
