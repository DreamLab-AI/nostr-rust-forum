//! The policy, as a table: one row per thing that must be refused or allowed.
#![cfg(not(target_arch = "wasm32"))]

use nostr_bbs_agent_signer::policy::{Draft, Grant, Permit, Policy};

const NOW: u64 = 1_800_000_000;

fn id(byte: &str) -> String {
    byte.repeat(32)
}

fn policy_text() -> String {
    format!(
        r#"
version = 1
agent_pubkey = "{agent}"
transport_relays = ["ws://127.0.0.1:1"]
auth_relays = ["wss://forum.example"]
approval = "automatic"
extra_kinds = [31402]

[limits]
max_content_bytes = 100

[[zone]]
name = "support"
channel = "{support}"
kinds = [1, 42]

[[zone]]
name = "one-topic"
channel = "{topic_channel}"
kinds = [7, 42]
threads = ["{thread}"]

[[zone]]
name = "open"
channel = "{open}"
replies_only = false
"#,
        agent = id("aa"),
        support = id("11"),
        topic_channel = id("22"),
        thread = id("33"),
        open = id("44"),
    )
}

fn policy() -> Policy {
    Policy::parse(&policy_text()).expect("policy")
}

fn e(id: &str, marker: &str) -> Vec<String> {
    vec!["e".into(), id.into(), String::new(), marker.into()]
}

fn t(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

fn draft(kind: u64, tags: Vec<Vec<String>>, content: &str) -> Draft {
    Draft {
        kind,
        created_at: NOW,
        tags,
        content: content.into(),
    }
}

fn reply() -> Draft {
    draft(
        42,
        vec![
            e(&id("11"), "root"),
            e(&id("55"), "reply"),
            t(&["p", &id("66")]),
        ],
        "hello",
    )
}

fn code(d: &Draft) -> String {
    match policy().evaluate(d, &Grant::default(), NOW) {
        Ok(p) => format!("ALLOWED {p:?}"),
        Err(r) => r.code.to_owned(),
    }
}

#[test]
fn allowed_drafts() {
    let ok = |d: &Draft| {
        policy()
            .evaluate(d, &Grant::default(), NOW)
            .expect("allowed")
    };
    let zone = |p: Permit| match p {
        Permit::Post { zone, .. } => zone,
        other => panic!("not a post: {other:?}"),
    };
    assert_eq!(zone(ok(&reply())), "support");
    let mut note = reply();
    note.kind = 1;
    assert_eq!(zone(ok(&note)), "support");
    let in_topic = draft(42, vec![e(&id("22"), "root"), e(&id("33"), "reply")], "hi");
    assert_eq!(zone(ok(&in_topic)), "one-topic");
    let reaction = draft(7, vec![t(&["e", &id("33")]), t(&["p", &id("66")])], "+");
    assert_eq!(zone(ok(&reaction)), "one-topic");
    let opening = draft(42, vec![e(&id("44"), "root")], "new topic");
    assert_eq!(zone(ok(&opening)), "open");
    let auth = draft(
        22242,
        vec![
            t(&["relay", "wss://forum.example/"]),
            t(&["challenge", "abc"]),
        ],
        "",
    );
    assert_eq!(ok(&auth), Permit::RelayAuth);
}

#[test]
fn every_kind_the_policy_does_not_name_is_refused() {
    // Profile, contacts, deletion, DMs, seals, wraps, reports, moderation and
    // group administration, relay lists, HTTP auth, app data, governance.
    for kind in [
        0,
        3,
        4,
        5,
        6,
        13,
        14,
        15,
        16,
        40,
        41,
        43,
        44,
        1059,
        1111,
        1984,
        9000,
        9001,
        9005,
        9021,
        10000,
        10002,
        10050,
        24242,
        27235,
        30000,
        30023,
        30078,
        30910,
        31400,
        31401,
        31404,
        31405,
        65535,
        65578,
        4_294_967_338,
    ] {
        let mut d = reply();
        d.kind = kind;
        assert_eq!(code(&d), "kind_not_allowed", "kind {kind}");
    }
}

#[test]
fn governance_decisions_and_signing_messages_are_never_signed() {
    for kind in [31403_u64, 24133] {
        let mut d = reply();
        d.kind = kind;
        let grant = Grant {
            zones: None,
            kinds: Some(vec![kind]),
        };
        let r = policy().evaluate(&d, &grant, NOW).expect_err("refused");
        assert_eq!(r.code, "kind_not_allowed", "kind {kind}");
    }
}

#[test]
fn an_extra_kind_needs_the_clients_own_grant_and_the_owner() {
    let proposal = draft(31402, vec![t(&["d", "x"])], "{}");
    assert_eq!(code(&proposal), "client_kind_not_granted");
    let grant = Grant {
        zones: None,
        kinds: Some(vec![31402]),
    };
    let permit = policy().evaluate(&proposal, &grant, NOW).expect("named");
    assert_eq!(permit, Permit::Extra);
    assert!(
        permit.needs_approval(),
        "waits even when approval = automatic"
    );
}

#[test]
fn placement_rules() {
    let root = || e(&id("11"), "root");
    let to = || e(&id("55"), "reply");
    let rows: Vec<(&str, u64, Vec<Vec<String>>, &str)> = vec![
        ("no tags", 42, vec![], "zone_not_allowed"),
        (
            "other channel",
            42,
            vec![e(&id("99"), "root"), to()],
            "zone_not_allowed",
        ),
        (
            "topic opener in a replies-only zone",
            42,
            vec![root()],
            "not_a_reply",
        ),
        (
            "two roots",
            42,
            vec![root(), e(&id("99"), "root"), to()],
            "bad_tags",
        ),
        (
            "foreign root first",
            42,
            vec![e(&id("99"), "root"), root(), to()],
            "bad_tags",
        ),
        // The relay files a post under its first `e` tag, whatever the marker.
        ("reply before root", 42, vec![to(), root()], "bad_tags"),
        (
            "two replies",
            42,
            vec![root(), to(), e(&id("56"), "reply")],
            "bad_tags",
        ),
        (
            "unmarked e",
            42,
            vec![root(), to(), t(&["e", &id("99")])],
            "bad_tags",
        ),
        (
            "mention marker",
            42,
            vec![root(), to(), e(&id("99"), "mention")],
            "bad_tags",
        ),
        (
            "upper-case id",
            42,
            vec![e(&id("AB"), "root"), to()],
            "bad_tags",
        ),
        (
            "upper-case person",
            42,
            vec![root(), to(), t(&["p", &id("AB")])],
            "bad_tags",
        ),
        (
            "short person",
            42,
            vec![root(), to(), t(&["p", "abc"])],
            "bad_tags",
        ),
        ("empty tag", 42, vec![root(), to(), vec![]], "bad_tags"),
        (
            "unknown tag",
            42,
            vec![root(), to(), t(&["expiration", "1"])],
            "tag_not_allowed",
        ),
        (
            "a-tag",
            42,
            vec![root(), to(), t(&["a", "31403:x:y"])],
            "tag_not_allowed",
        ),
        (
            "wrong topic",
            42,
            vec![e(&id("22"), "root"), to()],
            "thread_not_allowed",
        ),
        (
            "opener in a one-topic zone",
            42,
            vec![e(&id("22"), "root")],
            "not_a_reply",
        ),
        (
            "kind 1 where only 7 and 42 are",
            1,
            vec![e(&id("22"), "root"), e(&id("33"), "reply")],
            "zone_kind_not_allowed",
        ),
        (
            "reaction elsewhere",
            7,
            vec![t(&["e", &id("55")])],
            "zone_not_allowed",
        ),
        ("reaction to nothing", 7, vec![], "zone_not_allowed"),
        (
            "reaction to two events",
            7,
            vec![t(&["e", &id("33")]), t(&["e", &id("99")])],
            "bad_tags",
        ),
    ];
    for (name, kind, tags, want) in rows {
        assert_eq!(code(&draft(kind, tags, "x")), want, "{name}");
    }
}

#[test]
fn size_rules() {
    let mut d = reply();
    d.content = "x".repeat(101);
    assert_eq!(code(&d), "content_too_long");
    d.content = "x".repeat(100);
    assert!(code(&d).starts_with("ALLOWED"), "exactly at the limit");
    d.content = "é".repeat(51);
    assert_eq!(code(&d), "content_too_long", "bytes, not characters");
    d.content = " \n ".into();
    assert_eq!(code(&d), "content_empty");

    let mut d = reply();
    d.tags.push(t(&["p", &id("67")]));
    assert!(code(&d).starts_with("ALLOWED"), "two mentions");
    d.tags.push(t(&["p", &id("68")]));
    assert_eq!(code(&d), "too_many_mentions");
    for _ in 0..8 {
        d.tags.push(t(&["p", &id("68")]));
    }
    assert_eq!(code(&d), "too_many_tags");
    let mut d = reply();
    d.tags[2].push("x".repeat(257));
    assert_eq!(code(&d), "tag_too_long");
    let mut d = draft(
        7,
        vec![t(&["e", &id("33")])],
        "a whole sentence as a reaction",
    );
    assert_eq!(code(&d), "content_too_long");
    d.content = String::new();
    assert!(
        code(&d).starts_with("ALLOWED"),
        "NIP-25 allows an empty reaction"
    );
}

#[test]
fn content_that_hides_or_leaks() {
    for (text, want) in [
        ("a\u{0}b", "content_control_characters"),
        ("a\u{1b}[2Jb", "content_control_characters"),
        ("a\u{202e}b", "content_hidden_characters"),
        ("a\u{2066}b", "content_hidden_characters"),
        ("my key is nsec1qqqq", "content_looks_secret"),
        ("NSEC1QQQQ", "content_looks_secret"),
        ("ncryptsec1qqqq", "content_looks_secret"),
    ] {
        let mut d = reply();
        d.content = text.into();
        assert_eq!(code(&d), want, "{text:?}");
    }
    let mut d = reply();
    d.content = "line\n\ttabbed\nnext 🙂".into();
    assert!(code(&d).starts_with("ALLOWED"));
    let mut d = reply();
    d.tags[2].push("a\u{1b}[2J".into());
    assert_eq!(code(&d), "bad_tags");
}

#[test]
fn time_is_bounded_to_now() {
    for (at, ok) in [
        (NOW, true),
        (NOW - 300, true),
        (NOW - 301, false),
        (NOW + 60, true),
        (NOW + 61, false),
        (0, false),
        (u64::MAX, false),
    ] {
        let mut d = reply();
        d.created_at = at;
        let got = code(&d);
        assert_eq!(got.starts_with("ALLOWED"), ok, "{at}: {got}");
        if !ok {
            assert_eq!(got, "created_at_out_of_range");
        }
    }
}

#[test]
fn relay_sign_in_only_where_named() {
    let relay = || t(&["relay", "wss://forum.example"]);
    let ch = || t(&["challenge", "abc"]);
    let rows: Vec<(&str, Vec<Vec<String>>, &str, &str)> = vec![
        (
            "other relay",
            vec![t(&["relay", "wss://evil.example"]), ch()],
            "",
            "relay_not_allowed",
        ),
        (
            "prefix trick",
            vec![t(&["relay", "wss://forum.example.evil.example"]), ch()],
            "",
            "relay_not_allowed",
        ),
        ("no relay", vec![ch()], "", "bad_tags"),
        ("no challenge", vec![relay()], "", "bad_tags"),
        (
            "empty challenge",
            vec![relay(), t(&["challenge", ""])],
            "",
            "bad_tags",
        ),
        (
            "two relays",
            vec![relay(), t(&["relay", "wss://evil.example"]), ch()],
            "",
            "bad_tags",
        ),
        (
            "extra tag",
            vec![relay(), ch(), t(&["p", &id("66")])],
            "",
            "bad_tags",
        ),
        ("content", vec![relay(), ch()], "hello", "bad_tags"),
    ];
    for (name, tags, content, want) in rows {
        assert_eq!(code(&draft(22242, tags, content)), want, "{name}");
    }
}

#[test]
fn a_grant_only_narrows() {
    let p = policy();
    let zones = |z: &[&str]| Grant {
        zones: Some(z.iter().map(|s| (*s).to_owned()).collect()),
        kinds: None,
    };
    assert!(p.evaluate(&reply(), &zones(&["support"]), NOW).is_ok());
    let r = p
        .evaluate(&reply(), &zones(&["open"]), NOW)
        .expect_err("other zone");
    assert_eq!(r.code, "client_zone_not_granted");
    let r = p.evaluate(&reply(), &zones(&[]), NOW).expect_err("no zone");
    assert_eq!(r.code, "client_zone_not_granted");
    let only_notes = Grant {
        zones: None,
        kinds: Some(vec![1]),
    };
    let r = p
        .evaluate(&reply(), &only_notes, NOW)
        .expect_err("other kind");
    assert_eq!(r.code, "client_kind_not_granted");
    // Naming a kind the policy lacks adds nothing.
    let mut d = reply();
    d.kind = 0;
    let wide = Grant {
        zones: None,
        kinds: Some(vec![0, 42]),
    };
    assert_eq!(
        p.evaluate(&d, &wide, NOW).expect_err("kind 0").code,
        "kind_not_allowed"
    );
}

#[test]
fn approval_defaults_to_manual() {
    let text = policy_text().replace("approval = \"automatic\"\n", "");
    let p = Policy::parse(&text).expect("policy");
    assert!(p
        .evaluate(&reply(), &Grant::default(), NOW)
        .expect("allowed")
        .needs_approval());
}

#[test]
fn unsafe_policies_do_not_load() {
    let good = policy_text();
    let rows = [
        (
            "unknown field",
            good.replace("[limits]", "[limits]\nmax_contents = 5"),
        ),
        (
            "unknown top-level field",
            format!("sign_anything = true\n{good}"),
        ),
        ("version", good.replace("version = 1", "version = 2")),
        ("upper-case agent key", good.replace(&id("aa"), &id("AA"))),
        ("upper-case channel", good.replace(&id("11"), &id("AB"))),
        ("bad thread", good.replace(&id("33"), "33")),
        (
            "decision as an extra kind",
            good.replace("[31402]", "[31403]"),
        ),
        (
            "signing messages as an extra kind",
            good.replace("[31402]", "[24133]"),
        ),
        (
            "relay sign-in as an extra kind",
            good.replace("[31402]", "[22242]"),
        ),
        ("kind above 65535", good.replace("[31402]", "[65578]")),
        (
            "profile kind in a zone",
            good.replace("kinds = [1, 42]", "kinds = [0, 42]"),
        ),
        (
            "proposal kind in a zone",
            good.replace("kinds = [1, 42]", "kinds = [31402]"),
        ),
        (
            "reactions with no threads",
            good.replace("kinds = [1, 42]", "kinds = [7]"),
        ),
        (
            "no transport relay",
            good.replace("[\"ws://127.0.0.1:1\"]", "[]"),
        ),
        (
            "plain ws to another host",
            good.replace("ws://127.0.0.1:1", "ws://relay.example"),
        ),
        (
            "not a relay",
            good.replace("wss://forum.example", "https://forum.example"),
        ),
        ("two zones, one name", good.replace("one-topic", "support")),
        ("two zones, one channel", good.replace(&id("22"), &id("11"))),
        (
            "zero limit",
            good.replace("max_content_bytes = 100", "max_content_bytes = 0"),
        ),
        (
            "day-long backdating",
            good.replace("max_content_bytes = 100", "past_secs = 86400"),
        ),
    ];
    Policy::parse(&good).expect("the unmodified policy loads");
    for (name, text) in rows {
        assert_ne!(text, good, "{name}: the row changes nothing");
        assert!(Policy::parse(&text).is_err(), "{name} must not load");
    }
}

#[test]
fn the_number_of_values_in_one_tag_is_limited() {
    let agent = "aa".repeat(32);
    let policy = |tables: &str| {
        Policy::parse(&format!(
            "version = 1\nagent_pubkey = \"{agent}\"\n\
             transport_relays = [\"ws://127.0.0.1:1\"]\nextra_kinds = [31402]\n{tables}"
        ))
    };
    let grant = Grant {
        zones: None,
        kinds: Some(vec![31402, 22242]),
    };
    let ask = |policy: &Policy, values: usize| {
        let draft = Draft {
            kind: 31402,
            created_at: NOW,
            tags: vec![vec!["d".into(); values]],
            content: "{}".into(),
        };
        policy.evaluate(&draft, &grant, NOW).map_err(|r| r.code)
    };
    let default = policy("").expect("loads");
    assert!(ask(&default, 16).is_ok());
    assert_eq!(ask(&default, 17).unwrap_err(), "too_many_tag_values");
    let raised = policy("[limits]\nmax_tag_values = 100\n").expect("the ceiling");
    assert!(ask(&raised, 100).is_ok());
    assert_eq!(ask(&raised, 3_000).unwrap_err(), "too_many_tag_values");
    for wrong in [0, 101] {
        assert!(policy(&format!("[limits]\nmax_tag_values = {wrong}\n")).is_err());
    }
}

/// A kanban request can leave open what it asks: the forum reads the first of
/// two tags, and the owner may have read the other. The signer can refuse it
/// before it troubles the owner.
#[test]
fn an_unclear_kanban_request_can_be_refused() {
    let policy = |top: &str| {
        let text = policy_text().replace("extra_kinds", &format!("{top}\nextra_kinds"));
        Policy::parse(&text.replace("[limits]", "[limits]\nmax_tags = 20")).expect("loads")
    };
    let grant = Grant {
        zones: None,
        kinds: Some(vec![31402]),
    };
    let ask = |policy: &Policy, tags: Vec<Vec<String>>| {
        let draft = Draft {
            kind: 31402,
            created_at: NOW,
            tags,
            content: "{}".into(),
        };
        policy.evaluate(&draft, &grant, NOW).map_err(|r| r.code)
    };
    let names = [
        "k",
        "a",
        "board",
        "card_d",
        "target_col",
        "card_text",
        "zone",
        "d",
        "e",
    ];
    let clear: Vec<Vec<String>> = names.iter().map(|n| t(&[n, "x"])).collect();
    let strict = policy("refuse_unclear_requests = true");
    assert!(ask(&strict, clear.clone()).is_ok());
    let mut unclear = Vec::new();
    for (i, name) in names.iter().enumerate() {
        for more in [t(&[name, "y"]), t(&[name])] {
            unclear.push([clear.clone(), vec![more]].concat());
        }
        for instead in [t(&[name]), t(&[name, ""]), t(&[name, " "])] {
            let mut tags = clear.clone();
            tags[i] = instead;
            unclear.push(tags);
        }
    }
    for missing in ["board", "card_d", "target_col"] {
        let mut tags = clear.clone();
        tags.retain(|t| t[0] != missing);
        unclear.push(tags);
    }
    for tags in unclear {
        assert!(ask(&policy(""), tags.clone()).is_ok(), "off by default");
        assert_eq!(
            ask(&strict, tags.clone()).unwrap_err(),
            "unclear_request",
            "{tags:?}"
        );
    }
    // Two people named, or a kind 31402 that is not about a card.
    let named = [clear, vec![t(&["p", "x"]), t(&["p", "y"])]].concat();
    assert!(ask(&strict, named).is_ok());
    assert!(ask(
        &strict,
        vec![t(&["d", "x"]), t(&["e", "x"]), t(&["e", "y"])]
    )
    .is_ok());
}
