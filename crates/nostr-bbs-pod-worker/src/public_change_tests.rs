//! Who may change what is public in a pod, and what is public.

use super::*;
use crate::acl::{is_public, makes_public, opens_within, parse_acl_with_cap, AclDocument};
use nostr_bbs_core::admin_standing::{SILENCED, SUSPENDED};
use std::cell::RefCell;

const GOOD: &str = "good";
const OTHER: &str = "other";

/// Keys by what the relay says of them; `device:<owner>` is a device key.
#[derive(Default)]
struct Rows {
    fails: Option<&'static str>,
    asked: RefCell<Vec<&'static str>>,
}

/// Whether the key's own row says `what`. A device key has none.
fn says(key: &str, what: &str) -> bool {
    !key.starts_with("device:") && key.contains(what)
}

impl Rows {
    fn answers(&self, what: &'static str) -> Result<(), LookupFailed> {
        self.asked.borrow_mut().push(what);
        (self.fails != Some(what)).then_some(()).ok_or(LookupFailed)
    }
}

impl Standings for Rows {
    async fn owner(&self, key: &str) -> Result<Option<String>, LookupFailed> {
        self.answers("owner")?;
        Ok(key.strip_prefix("device:").map(str::to_string))
    }

    async fn suspension(&self, key: &str) -> Result<(bool, bool), LookupFailed> {
        self.answers("suspension")?;
        Ok((says(key, "suspended"), says(key, "silenced")))
    }

    async fn block(&self, key: &str) -> Block {
        match self.answers("block") {
            Err(LookupFailed) => Block::Unknown,
            Ok(()) if says(key, "banned") => Block::Banned,
            Ok(()) if says(key, "muted") => Block::MutedUntil(1),
            Ok(()) => Block::None,
        }
    }

    async fn is_admin(&self, key: &str) -> Result<bool, LookupFailed> {
        self.answers("admin")?;
        Ok(says(key, "admin"))
    }
}

fn block_on<T>(asked: impl std::future::Future<Output = T>) -> T {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(asked).as_mut().poll(&mut context) {
        std::task::Poll::Ready(answer) => answer,
        std::task::Poll::Pending => panic!("nothing here waits"),
    }
}

fn answer(rows: &Rows, by: Option<&str>, owner: &str) -> Option<(&'static str, u16)> {
    block_on(refusal(rows, by, owner)).map(|no| (no.message, no.status()))
}

#[test]
fn every_sanction_holds_for_whoever_signs() {
    let rows = Rows::default();
    for (key, why) in [
        ("suspended", Some(SUSPENDED)),
        ("silenced", Some(SILENCED)),
        ("banned", Some(BANNED_OR_MUTED_REFUSAL)),
        ("muted", Some(BANNED_OR_MUTED_REFUSAL)),
        ("device:suspended", Some(SUSPENDED)),
        ("device:banned", Some(BANNED_OR_MUTED_REFUSAL)),
        ("suspended admin", Some(SUSPENDED)),
        ("silenced admin", Some(SILENCED)),
        ("banned admin", None),
        ("muted admin", None),
        (GOOD, None),
        ("device:good", None),
    ] {
        let why = why.map(|why| (why, 403));
        assert_eq!(answer(&rows, Some(key), key), why, "{key}, their own");
        assert_eq!(answer(&rows, Some(key), OTHER), why, "{key}, another's");
    }
}

/// A key the owner let in is held to the owner's sanction, and is not told which.
#[test]
fn a_sanction_on_the_owner_holds_for_whoever_they_let_in() {
    let rows = Rows::default();
    for owner in ["suspended", "silenced", "banned", "muted", "device:banned"] {
        for by in [Some(GOOD), None] {
            let got = answer(&rows, by, owner);
            assert_eq!(got, Some((POD_RESTRICTED, 403)), "{owner}");
        }
    }
    assert_eq!(answer(&rows, Some(GOOD), OTHER), None);
    assert_eq!(answer(&rows, None, OTHER), None);
}

#[test]
fn a_lookup_that_fails_refuses_and_can_be_tried_again() {
    for what in ["owner", "suspension", "admin", "block"] {
        let rows = Rows {
            fails: Some(what),
            ..Rows::default()
        };
        for (by, owner) in [(Some(GOOD), GOOD), (Some(GOOD), OTHER), (None, OTHER)] {
            let got = answer(&rows, by, owner);
            assert_eq!(got, Some((LOOKUP_FAILED_REASON, 503)), "{what}");
        }
    }
    // A sanction that is known goes first.
    let rows = Rows {
        fails: Some("owner"),
        ..Rows::default()
    };
    let got = answer(&rows, Some("suspended"), OTHER);
    assert_eq!(got, Some((SUSPENDED, 403)));
}

fn rule(who: &str, modes: &str, paths: &str) -> String {
    format!(r##"{{"@id":"#ID",{who},{paths},"acl:mode":[{modes}]}}"##)
}

fn document(rules: &[String]) -> AclDocument {
    // Two rules with one id are read as one rule.
    let rules = rules.iter().enumerate();
    let rules: Vec<String> = rules
        .map(|(n, rule)| rule.replace("#ID", &format!("#r{n}")))
        .collect();
    let text = format!(r#"{{"@context":{{}},"@graph":[{}]}}"#, rules.join(","));
    parse_acl_with_cap(text.as_bytes()).unwrap()
}

const READ: &str = r#"{"@id":"acl:Read"}"#;
const HERE: &str = r#""acl:accessTo":{"@id":"/a/"},"acl:default":{"@id":"/a/"}"#;
const OWNER: &str = r#""acl:agent":{"@id":"did:nostr:owner"}"#;

#[test]
fn public_is_what_everyone_or_every_signed_in_agent_may_read() {
    let class = |id: &str| format!(r#""acl:agentClass":{{"@id":"{id}"}}"#);
    for (who, modes, public) in [
        (class("foaf:Agent"), READ, true),
        (class("http://xmlns.com/foaf/0.1/Agent"), READ, true),
        (class("acl:AuthenticatedAgent"), READ, true),
        (
            class("http://www.w3.org/ns/auth/acl#AuthenticatedAgent"),
            READ,
            true,
        ),
        // An inbox: they add to it and do not read it.
        (
            class("acl:AuthenticatedAgent"),
            r#"{"@id":"acl:Append"}"#,
            false,
        ),
        (OWNER.to_string(), READ, false),
        // Named as the agent this module asks for.
        (
            r#""acl:agent":{"@id":"did:nostr:stranger"}"#.to_string(),
            READ,
            false,
        ),
    ] {
        let acl = document(&[rule(OWNER, READ, HERE), rule(&who, modes, HERE)]);
        for path in ["/a/", "/a/file", "/a/deep/er/file"] {
            assert_eq!(is_public(Some(&acl), path), public, "{who}: {path}");
        }
        assert!(!is_public(Some(&acl), "/b/file"), "{who}");
        assert_eq!(makes_public(&acl), public, "{who}");
    }
    assert!(!is_public(None, "/a/file"));
}

/// A rule may sit at one path and open another.
#[test]
fn a_rule_that_opens_anything_makes_something_public() {
    let everyone = r#""acl:agentClass":{"@id":"foaf:Agent"}"#;
    for paths in [
        r#""acl:accessTo":{"@id":"/a/deep/one"}"#,
        r#""acl:default":{"@id":"/a/deep/"}"#,
        r#""acl:accessTo":[{"@id":"/x"},{"@id":"/a/y"}]"#,
    ] {
        let acl = document(&[rule(OWNER, READ, HERE), rule(everyone, READ, paths)]);
        assert!(!is_public(Some(&acl), "/a/other/file"), "{paths}");
        assert!(makes_public(&acl), "{paths}");
    }
}

/// What the rule further up opens once the one at a place is gone: only its
/// `acl:default` counts, and only for that place.
#[test]
fn the_rule_further_up_opens_what_it_covers() {
    let everyone = r#""acl:agentClass":{"@id":"foaf:Agent"}"#;
    let above = |paths: &str| {
        let mut acl = document(&[rule(OWNER, READ, HERE), rule(everyone, READ, paths)]);
        acl.inherited = true;
        acl
    };
    for (paths, open, closed) in [
        (r#""acl:default":{"@id":"/"}"#, "/a/", None),
        (r#""acl:default":{"@id":"/a/"}"#, "/a/b/", Some("/ab/")),
        (r#""acl:default":{"@id":"/a/"}"#, "/a/file", Some("/b")),
        (r#""acl:default":{"@id":"/a/b/c/"}"#, "/a/", Some("/a/d/")),
    ] {
        let acl = above(paths);
        assert!(opens_within(&acl, open), "{paths}: {open}");
        if let Some(closed) = closed {
            assert!(!opens_within(&acl, closed), "{paths}: {closed}");
        }
    }
    assert!(!opens_within(
        &above(r#""acl:accessTo":{"@id":"/"}"#),
        "/a/"
    ));
}
