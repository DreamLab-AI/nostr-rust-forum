//! What an adversarial review of the first version found, as tests.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{approve, deny, refused, reply, request, signed, support, topic, waiting, Rig};
use nostr_bbs_agent_signer::approvals;
use nostr_bbs_agent_signer::audit::{self, Verdict};
use nostr_bbs_agent_signer::clients::{self, NewClient};
use nostr_bbs_agent_signer::keys::TransportKey;
use nostr_bbs_agent_signer::policy::{Draft, Grant};
use nostr_bbs_agent_signer::server::now_secs;
use nostr_bbs_agent_signer::{files, keys, protocol};

const NOW: u64 = 1_800_000_000;
const AUTO: &str = "approval = \"automatic\"";

fn verdict(rig: &Rig, draft: &Draft) -> String {
    match rig.policy.evaluate(draft, &Grant::default(), NOW) {
        Ok(_) => "allowed".into(),
        Err(r) => r.code.to_owned(),
    }
}

// A. Text that rewrites the screen.

#[test]
fn control_characters_are_refused_in_content() {
    let rig = Rig::new("", "");
    for c in (0..=0x1f_u32).chain(0x7f..=0x9f) {
        let c = char::from_u32(c).expect("a character");
        if matches!(c, '\n' | '\t') {
            continue;
        }
        let text = format!("evil{c}good");
        let got = verdict(&rig, &reply(&text, NOW));
        assert_eq!(got, "content_control_characters", "{c:?}");
    }
    for text in ["evil\rgood", "evil\r\ngood", "a\u{1b}[2Kb", "a\u{9b}2Kb"] {
        let got = verdict(&rig, &reply(text, NOW));
        assert_eq!(got, "content_control_characters", "{text:?}");
    }
    assert_eq!(verdict(&rig, &reply("one\ntwo\tthree", NOW)), "allowed");
}

// B. Text nobody can see.

#[test]
fn invisible_characters_are_refused_in_content() {
    let rig = Rig::new("", "");
    for (name, c) in [
        ("soft hyphen", '\u{ad}'),
        ("grapheme joiner", '\u{34f}'),
        ("Arabic letter mark", '\u{61c}'),
        ("Hangul filler", '\u{115f}'),
        ("Khmer inherent vowel", '\u{17b4}'),
        ("Mongolian separator", '\u{180e}'),
        ("zero-width space", '\u{200b}'),
        ("zero-width non-joiner", '\u{200c}'),
        ("zero-width joiner", '\u{200d}'),
        ("left-to-right mark", '\u{200e}'),
        ("right-to-left mark", '\u{200f}'),
        ("line separator", '\u{2028}'),
        ("paragraph separator", '\u{2029}'),
        ("right-to-left override", '\u{202e}'),
        ("word joiner", '\u{2060}'),
        ("isolate", '\u{2066}'),
        ("braille blank", '\u{2800}'),
        ("Hangul filler letter", '\u{3164}'),
        ("private use", '\u{e000}'),
        ("byte order mark", '\u{feff}'),
        ("half-width filler", '\u{ffa0}'),
        ("musical format", '\u{1d173}'),
        ("tag letter", '\u{e0041}'),
        ("variation selector 17", '\u{e0100}'),
        ("variation selector 1", '\u{fe00}'),
        ("variation selector after a letter", '\u{fe0f}'),
    ] {
        let got = verdict(&rig, &reply(&format!("a{c}b"), NOW));
        assert_eq!(got, "content_hidden_characters", "{name}");
    }
    let ordinary =
        "Café, naïve, e\u{301}, हिन्दी, 日本語, 🙂 👍🏽 ❤\u{fe0f} 1\u{fe0f}\u{20e3}, a\u{a0}b";
    assert_eq!(verdict(&rig, &reply(ordinary, NOW)), "allowed");
    let doubled = "❤\u{fe0f}\u{fe0f}";
    assert_eq!(
        verdict(&rig, &reply(doubled, NOW)),
        "content_hidden_characters"
    );
}

#[test]
fn a_post_with_nothing_to_see_is_refused() {
    let rig = Rig::new("", "");
    for text in [
        "\u{200b}",
        "\u{3164} \u{2060}",
        "\u{e0041}\u{e0042}",
        "\u{a0}",
    ] {
        assert_ne!(verdict(&rig, &reply(text, NOW)), "allowed", "{text:?}");
    }
}

// Lows: text that travels in tags.

#[test]
fn tags_carry_no_text_of_their_own() {
    let rig = Rig::new("", "");
    let t = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let (s, r, p) = (support(), topic(), "66".repeat(32));
    let root = || t(&["e", &s, "", "root"]);
    let to = || t(&["e", &r, "", "reply"]);
    let rows = [
        (
            "hint on root",
            vec![t(&["e", &s, "wss://evil.example", "root"]), to()],
            "tag_extra_text",
        ),
        (
            "hint on reply",
            vec![root(), t(&["e", &r, "wss://evil.example", "reply"])],
            "tag_extra_text",
        ),
        (
            "text after a marker",
            vec![t(&["e", &s, "", "root", "buy now"]), to()],
            "tag_extra_text",
        ),
        (
            "hint on a person",
            vec![root(), to(), t(&["p", &p, "wss://evil.example"])],
            "tag_extra_text",
        ),
        (
            "petname",
            vec![root(), to(), t(&["p", &p, "", "The Admin"])],
            "tag_extra_text",
        ),
        (
            "the section as its own reply",
            vec![root(), t(&["e", &s, "", "reply"])],
            "not_a_reply",
        ),
        (
            "invisible text in a tag",
            vec![root(), to(), t(&["p", &p, "\u{200b}"])],
            "bad_tags",
        ),
    ];
    for (name, tags, want) in rows {
        let draft = Draft {
            kind: 42,
            created_at: NOW,
            tags,
            content: "x".into(),
        };
        assert_eq!(verdict(&rig, &draft), want, "{name}");
    }
}

// C. Files other people could have written.

fn program(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
}

#[test]
fn a_policy_others_can_change_is_refused() {
    let rig = Rig::new("", "");
    let dir = tempfile::tempdir().expect("dir");
    let policy = dir.path().join("policy.toml");
    std::fs::write(&policy, toml::to_string(&rig.policy).expect("toml")).expect("write");
    chmod(&policy, 0o644);
    let state = rig.state().to_str().expect("utf-8").to_owned();
    let status = |p: &Path| {
        program(&[
            "status",
            "--policy",
            p.to_str().expect("utf-8"),
            "--state",
            &state,
        ])
    };
    let (ok, text) = status(&policy);
    assert!(ok, "{text}");
    for mode in [0o666, 0o664, 0o646] {
        chmod(&policy, mode);
        let (ok, text) = status(&policy);
        assert!(
            !ok && text.contains("other users can change it"),
            "{mode:o}: {text}"
        );
    }
    chmod(&policy, 0o644);
    chmod(dir.path(), 0o777);
    let (ok, text) = status(&policy);
    assert!(
        !ok && text.contains("other users can change it"),
        "directory: {text}"
    );
    chmod(dir.path(), 0o755);
    let link = dir.path().join("link.toml");
    std::os::unix::fs::symlink(&policy, &link).expect("link");
    assert!(!status(&link).0, "a link");
}

#[test]
fn state_files_others_can_change_are_refused() {
    let rig = Rig::new("", "");
    rig.client("drafts", Grant::default(), None, NOW);
    rig.start(NOW).stop(NOW).expect("stop");
    let state = rig.state().to_str().expect("utf-8").to_owned();
    let audit = || program(&["audit", "--state", &state]);
    assert!(audit().0);
    for name in [
        "clients.json",
        "audit.jsonl",
        "agent.ncryptsec",
        "pending",
        "signed",
    ] {
        let path = rig.state().join(name);
        let mode = path.metadata().expect("there").permissions().mode();
        chmod(&path, mode | 0o022);
        assert!(!audit().0, "{name} is writable by others");
        chmod(&path, mode);
    }
    let log = rig.state().join("audit.jsonl");
    chmod(&log, 0o620);
    let keys = keys::AgentKeys::open(rig.state(), common::PASSPHRASE).expect("unlock");
    let started =
        nostr_bbs_agent_signer::engine::Engine::start(rig.state(), rig.policy.clone(), keys, NOW);
    assert!(started.is_err(), "the engine checks too");
    chmod(&log, 0o600);
    std::os::unix::fs::symlink("/dev/null", rig.state().join("pending/x.json")).expect("link");
    assert!(!audit().0, "a link in the queue");
}

// D. The log.

#[test]
fn a_line_torn_while_running_does_not_swallow_the_next() {
    use std::io::Write;
    let rig = Rig::new(AUTO, "[rate]\nper_minute = 1");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    std::fs::OpenOptions::new()
        .append(true)
        .open(rig.state().join("audit.jsonl"))
        .and_then(|mut f| f.write_all(b"{\"at\":18000"))
        .expect("half a line, as a full disk leaves it");
    let event = signed(peer.sign(&mut engine, "1", &reply("one", NOW), NOW));
    let (log, unreadable) = audit::read(rig.state()).expect("log");
    assert_eq!(unreadable, 1);
    assert!(
        log.iter()
            .any(|e| e.verdict == Verdict::Signed && e.event_id.as_ref() == Some(&event.id)),
        "the released signature has its own line"
    );
    drop(engine);
    let mut engine = rig.start(NOW + 1);
    let r = peer.sign(&mut engine, "2", &reply("two", NOW), NOW + 1);
    assert_eq!(
        refused(r),
        "rate_limited",
        "and still counts after a restart"
    );
}

#[test]
fn a_sign_in_line_names_the_relay() {
    let rig = Rig::new("auth_relays = [\"wss://forum.example\"]", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    for (id, relay, logged) in [
        ("1", "wss://forum.example", "wss://forum.example"),
        ("2", "wss://evil.example", "wss://evil.example"),
        ("3", "wss://x    1800000000 signed", "(not an address)"),
    ] {
        let draft = Draft {
            kind: 22242,
            created_at: NOW,
            tags: vec![
                vec!["relay".into(), relay.into()],
                vec!["challenge".into(), "c".into()],
            ],
            content: String::new(),
        };
        peer.sign(&mut engine, id, &draft, NOW).expect("answer");
        let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
        assert!(
            log.lines().last().expect("line").contains(logged),
            "{relay}"
        );
    }
}

// E. Denials.

#[test]
fn a_denial_is_remembered() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    let other = rig.client("other", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    other.connect(&mut engine, NOW);
    let text = serde_json::to_string(&reply("please", NOW)).expect("json");
    let envelope = peer.seal(&request("1", "sign_event", &[&text]), NOW);
    assert!(engine.receive(&envelope, NOW).is_none());
    deny(&rig, &waiting(&rig)[0]);
    assert_eq!(engine.poll(NOW).len(), 1);

    let again = peer.sign(&mut engine, "1", &reply("please", NOW), NOW + 1);
    assert_eq!(refused(again), "denied", "the same request id");
    let later = peer.sign(&mut engine, "2", &reply("please", NOW + 2), NOW + 2);
    assert_eq!(refused(later), "denied", "a new id and date");
    let r = other.sign(&mut engine, "3", &reply("please", NOW + 2), NOW + 2);
    assert_eq!(refused(r), "denied", "another client");
    drop(engine);
    let mut engine = rig.start(NOW + 5);
    let replayed = engine
        .receive(&envelope, NOW + 5)
        .map(|e| peer.read(&e, NOW + 5));
    assert_eq!(refused(replayed), "denied", "a relay replays the envelope");
    assert!(waiting(&rig).is_empty());
}

// F. Approvals that wait.

#[test]
fn an_approval_given_while_stopped_is_not_honoured() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer.sign(&mut engine, "1", &reply("x", NOW), NOW).is_none());
    drop(engine);
    approve(&rig, &waiting(&rig)[0], NOW + 5);
    let mut engine = rig.start(NOW + 10);
    assert!(engine.poll(NOW + 10).is_empty(), "nothing is signed");
    assert_eq!(waiting(&rig).len(), 1, "it waits for a fresh answer");
}

// Lows.

#[test]
fn revoking_a_client_empties_its_queue_for_good() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer
        .sign(&mut engine, "1", &reply("old", NOW), NOW)
        .is_none());
    clients::revoke(rig.state(), "drafts", NOW + 1).expect("revoke");
    assert!(waiting(&rig).is_empty());
    let again = NewClient {
        name: "again".into(),
        pubkey: peer.key.pubkey().into(),
        grant: Grant::default(),
        expires_at: None,
    };
    clients::add(rig.state(), &rig.policy, &rig.transport, again, NOW + 2).expect("add");
    assert!(engine.poll(NOW + 2).is_empty());
}

#[test]
fn an_unused_connection_secret_expires() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    let connect = request("c", "connect", &[&peer.signer, &peer.secret]);
    let late = NOW + 3_600;
    assert_eq!(
        refused(peer.send(&mut engine, &connect, late)),
        "bad_secret"
    );
}

#[test]
fn weak_passphrases_are_refused() {
    let secret = nostr::Keys::generate().secret_key().clone();
    for weak in [
        "k7#Qz!m2Wp9xTv", // fourteen characters, and nothing else wrong
        "123456789012",
        "123456789012345",
        "aaaaaaaaaaaaaaaaaaaa",
        "Password Password",
        "correct horse battery staple",
        "98237459823745982374",
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let r = nostr_bbs_agent_signer::keys::install(dir.path(), &secret, weak, common::LOG_N);
        assert!(r.is_err(), "{weak}");
    }
}

#[test]
fn a_restored_request_of_a_revoked_client_stays_dead() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer
        .sign(&mut engine, "1", &reply("old", NOW), NOW)
        .is_none());
    let id = waiting(&rig)[0].clone();
    let path = rig.state().join(format!("pending/{id}.json"));
    let kept = std::fs::read_to_string(&path).expect("read");
    clients::revoke(rig.state(), "drafts", NOW + 1).expect("revoke");
    let again = NewClient {
        name: "again".into(),
        pubkey: peer.key.pubkey().into(),
        grant: Grant::default(),
        expires_at: None,
    };
    clients::add(rig.state(), &rig.policy, &rig.transport, again, NOW + 2).expect("add");
    files::create_private(&path, &kept).expect("put back");
    approve(&rig, &id, NOW + 3);
    let answers = engine.poll(NOW + 3);
    assert_eq!(
        refused(Some(peer.read(&answers[0], NOW + 3))),
        "client_removed"
    );
}

// Approvals.

/// An engine with one request waiting, made at `NOW`.
fn one_waiting(rig: &Rig) -> (nostr_bbs_agent_signer::engine::Engine, common::Peer, String) {
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer.sign(&mut engine, "1", &reply("x", NOW), NOW).is_none());
    let id = waiting(rig)[0].clone();
    (engine, peer, id)
}

fn last_verdict(rig: &Rig) -> Verdict {
    let (log, _) = audit::read(rig.state()).expect("log");
    log.last().expect("an entry").verdict
}

#[test]
fn an_approval_must_name_the_event_that_was_shown() {
    let rig = Rig::new("", "");
    let (mut engine, _peer, id) = one_waiting(&rig);
    let file = rig.state().join(format!("pending/{id}.approve"));
    approve(&rig, &id, NOW);
    let good = std::fs::read_to_string(&file).expect("read");
    std::fs::remove_file(&file).expect("remove");
    let shifted = good.replace(&NOW.to_string(), &(NOW + 1).to_string());
    let other = good.replacen(&id, &"0".repeat(64), 1);
    for forged in ["", "yes", "{}", &id, &shifted, &other] {
        files::create_private(&file, forged).expect("write");
        assert!(engine.poll(NOW).is_empty(), "{forged}");
        assert_eq!(last_verdict(&rig), Verdict::Lapsed);
        assert!(!file.exists(), "taken back");
        assert_eq!(waiting(&rig).len(), 1, "still waiting");
    }
    files::create_private(&file, &good).expect("write");
    assert_eq!(engine.poll(NOW).len(), 1);
    assert_eq!(last_verdict(&rig), Verdict::Signed);
}

#[test]
fn an_approval_lapses_after_a_quarter_of_an_hour() {
    let rig = Rig::new("", "[limits]\npast_secs = 3600");
    let (mut engine, _peer, id) = one_waiting(&rig);
    approve(&rig, &id, NOW);
    assert!(engine.poll(NOW + 900).is_empty());
    assert_eq!(last_verdict(&rig), Verdict::Lapsed);
    approve(&rig, &id, NOW + 1_000);
    assert_eq!(engine.poll(NOW + 1_899).len(), 1);
    assert_eq!(last_verdict(&rig), Verdict::Signed);
}

#[test]
fn a_denial_wins_over_an_approval() {
    let rig = Rig::new("", "");
    let (mut engine, peer, id) = one_waiting(&rig);
    approve(&rig, &id, NOW);
    deny(&rig, &id);
    let answers = engine.poll(NOW);
    assert_eq!(refused(Some(peer.read(&answers[0], NOW))), "denied");
}

#[test]
fn a_denial_given_while_stopped_holds() {
    let rig = Rig::new("", "");
    let (engine, peer, id) = one_waiting(&rig);
    drop(engine);
    deny(&rig, &id);
    let mut engine = rig.start(NOW + 5);
    let answers = engine.poll(NOW + 5);
    assert_eq!(refused(Some(peer.read(&answers[0], NOW + 5))), "denied");
}

#[test]
fn the_policy_is_judged_again_at_approval() {
    let mut rig = Rig::new("", "");
    let (engine, peer, id) = one_waiting(&rig);
    drop(engine);
    rig.policy.zones[0].kinds = vec![1];
    let mut engine = rig.start(NOW);
    approve(&rig, &id, NOW);
    let answers = engine.poll(NOW);
    let code = refused(Some(peer.read(&answers[0], NOW)));
    assert!(code.contains("kind"), "{code}");
}

#[test]
fn the_rate_limit_holds_at_approval() {
    let rig = Rig::new("", "[rate]\nper_minute = 1");
    let (mut engine, peer, _) = one_waiting(&rig);
    assert!(peer.sign(&mut engine, "2", &reply("y", NOW), NOW).is_none());
    for id in waiting(&rig) {
        approve(&rig, &id, NOW);
    }
    assert_eq!(engine.poll(NOW).len(), 1);
    assert!(engine.poll(NOW + 30).is_empty());
    assert_eq!(
        engine.poll(NOW + 60).len(),
        1,
        "it goes out when there is room"
    );
}

#[test]
fn one_client_cannot_fill_the_queue() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    for n in 0..20 {
        let draft = reply(&format!("post {n}"), NOW);
        assert!(peer
            .sign(&mut engine, &n.to_string(), &draft, NOW)
            .is_none());
    }
    let r = peer.sign(&mut engine, "20", &reply("one more", NOW), NOW);
    assert_eq!(refused(r), "queue_full");
}

#[test]
fn a_replayed_sign_in_is_not_signed_again_after_a_restart() {
    let rig = Rig::new("auth_relays = [\"wss://forum.example\"]", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    let draft = Draft {
        kind: 22242,
        created_at: NOW,
        tags: vec![
            vec!["relay".into(), "wss://forum.example".into()],
            vec!["challenge".into(), "c".into()],
        ],
        content: String::new(),
    };
    let text = serde_json::to_string(&draft).expect("json");
    let envelope = peer.seal(&request("1", "sign_event", &[&text]), NOW);
    let first = engine.receive(&envelope, NOW).map(|e| peer.read(&e, NOW));
    signed(first);
    drop(engine);
    let mut engine = rig.start(NOW + 5);
    let again = engine
        .receive(&envelope, NOW + 5)
        .map(|e| peer.read(&e, NOW + 5));
    assert_eq!(refused(again), "replayed");
}

// Safeguards the review removed without a test noticing.

#[test]
fn a_governance_decision_is_refused_whatever_the_policy_holds() {
    let mut rig = Rig::new("", "");
    rig.policy.extra_kinds.push(31403);
    let grant = Grant {
        zones: None,
        kinds: Some(vec![31403]),
    };
    let mut draft = reply("x", NOW);
    draft.kind = 31403;
    let refusal = rig.policy.evaluate(&draft, &grant, NOW).expect_err("never");
    assert!(refusal.to_string().contains("never signed"), "{refusal}");
}

#[test]
fn a_message_is_for_one_reader() {
    let (me, other) = ("aa".repeat(32), "bb".repeat(32));
    let keys = nostr::Keys::generate();
    let message = |readers: &[&String]| {
        let tags = readers.iter().map(|r| ["p", r.as_str()]);
        let event = nostr::EventBuilder::new(nostr::Kind::NostrConnect, "x")
            .tags(nostr::Tags::parse(tags).expect("tags"))
            .custom_created_at(nostr::Timestamp::from(NOW))
            .sign_with_keys(&keys)
            .expect("sign");
        nostr_bbs_core::NostrEvent::from_upstream(&event)
    };
    assert!(protocol::check_envelope(&message(&[&me]), &me, NOW).is_ok());
    for readers in [vec![], vec![&other], vec![&me, &other], vec![&other, &me]] {
        assert!(protocol::check_envelope(&message(&readers), &me, NOW).is_err());
    }
}

#[test]
fn links_are_refused() {
    let dir = tempfile::tempdir().expect("dir");
    chmod(dir.path(), 0o700);
    let file = dir.path().join("file");
    files::create_private(&file, "x").expect("write");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).expect("link");
    assert!(files::read_private(&file).is_ok());
    assert!(files::read_private(&link).is_err());
    assert!(files::read_trusted(&link).is_err());
    assert!(files::Lock::attempt(&link).is_err());
    let real = dir.path().join("real");
    files::create_private_dir(&real).expect("dir");
    let dir_link = dir.path().join("dir-link");
    std::os::unix::fs::symlink(&real, &dir_link).expect("link");
    assert!(files::check_private_dir(&dir_link).is_err());
}

#[test]
fn the_installed_key_costs_a_real_scrypt() {
    use nostr::nips::nip49::EncryptedSecretKey;
    use nostr::FromBech32;
    let dir = tempfile::tempdir().expect("dir");
    chmod(dir.path(), 0o700);
    let secret = nostr::Keys::generate().secret_key().clone();
    keys::install(dir.path(), &secret, common::PASSPHRASE, keys::DEFAULT_LOG_N).expect("install");
    let text = std::fs::read_to_string(dir.path().join(keys::AGENT_KEY_FILE)).expect("read");
    let key = EncryptedSecretKey::from_bech32(text.trim()).expect("ncryptsec");
    assert!(key.log_n() >= 18, "{}", key.log_n());
}

// The switch for invisible characters.

#[test]
fn the_switch_allows_invisible_characters_but_no_controls() {
    let rig = Rig::new("allow_hidden_characters = true", "");
    assert_eq!(verdict(&rig, &reply("a\u{200d}b\u{202e}c", NOW)), "allowed");
    let got = verdict(&rig, &reply("a\rb", NOW));
    assert_eq!(got, "content_control_characters");
    assert_eq!(verdict(&rig, &reply("\u{200b}", NOW)), "content_empty");
    let mut draft = reply("x", NOW);
    draft.tags[2][1] = "\u{200b}".into();
    assert_eq!(verdict(&rig, &draft), "bad_tags");
}

/// The signer looks for answers while the owner's command writes one. It must
/// see no approval or a whole one.
#[test]
fn an_approval_is_never_seen_half_written() {
    let rig = Rig::new(
        "",
        "[rate]\nper_minute = 1000\nper_hour = 1000\nper_day = 1000",
    );
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), None, NOW);
    peer.connect(&mut engine, NOW);
    for n in 0..300 {
        let now = NOW + 2 * n;
        let draft = reply(&format!("post {n}"), now);
        assert!(peer
            .sign(&mut engine, &n.to_string(), &draft, now)
            .is_none());
        let id = waiting(&rig)[0].clone();
        std::thread::scope(|scope| {
            let owner = scope.spawn(|| approve(&rig, &id, now));
            while !owner.is_finished() && engine.poll(now).is_empty() {}
        });
        engine.poll(now);
        assert!(waiting(&rig).is_empty(), "approval {n} was lost");
    }
}

#[test]
fn a_permission_that_ends_while_a_request_waits_stops_it() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", Grant::default(), Some(NOW + 60), NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer.sign(&mut engine, "1", &reply("x", NOW), NOW).is_none());
    approve(&rig, &waiting(&rig)[0], NOW + 60);
    let answers = engine.poll(NOW + 60);
    let answer = peer.read(&answers[0], NOW + 60);
    assert_eq!(refused(Some(answer)), "client_expired");
}

// Safeguards a removal showed to have no test.

fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).expect("metadata");
    meta.permissions().mode() & 0o777
}

#[test]
fn an_approval_file_is_private_and_leaves_nothing_beside_it() {
    // What most systems start with; a stricter one would hide a mistake.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let rig = Rig::new("", "");
    let (_engine, _peer, id) = one_waiting(&rig);
    let dir = rig.state().join("pending");
    let names = || {
        let entries = std::fs::read_dir(&dir).expect("dir");
        let name = |e: std::io::Result<std::fs::DirEntry>| {
            e.expect("entry").file_name().into_string().expect("utf-8")
        };
        let mut names: Vec<_> = entries.map(name).collect();
        names.sort();
        names
    };
    let wanted = [format!("{id}.approve"), format!("{id}.json")];
    approve(&rig, &id, NOW);
    assert_eq!(names(), wanted);
    let file = dir.join(&wanted[0]);
    assert_eq!(mode(&file), 0o600);
    assert!(files::create_private(&file, "again").is_err());
    assert_eq!(names(), wanted, "nor after a failure");
}

#[test]
fn an_approval_others_can_read_or_change_is_not_honoured() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new("", "");
    let (mut engine, _peer, id) = one_waiting(&rig);
    let file = rig.state().join(format!("pending/{id}.approve"));
    for bits in [0o644, 0o602, 0o666] {
        approve(&rig, &id, NOW);
        let open = std::fs::Permissions::from_mode(bits);
        std::fs::set_permissions(&file, open).expect("chmod");
        assert!(engine.poll(NOW).is_empty(), "{bits:o}");
        assert_eq!(last_verdict(&rig), Verdict::Lapsed);
    }
    approve(&rig, &id, NOW);
    assert_eq!(engine.poll(NOW).len(), 1);
}

#[test]
fn a_policy_cannot_allow_longer_tag_values_than_the_ceiling() {
    let load = |bytes: u32| {
        let agent = "aa".repeat(32);
        nostr_bbs_agent_signer::policy::Policy::parse(&format!(
            "version = 1\nagent_pubkey = \"{agent}\"\n\
             transport_relays = [\"ws://127.0.0.1:1\"]\nextra_kinds = [31402]\n\
             [limits]\nmax_tag_value_bytes = {bytes}\n"
        ))
    };
    load(1_024).expect("the ceiling itself");
    let why = load(1_025).expect_err("over it").to_string();
    assert!(why.contains("max_tag_value_bytes"), "{why}");
}

/// With `approve_with_passphrase`, writing the approval file is not enough.
#[test]
fn an_approval_without_the_passphrase_is_not_honoured_if_the_policy_asks() {
    let mut rig = Rig::new("approve_with_passphrase = true", "");
    let (mut engine, _peer, id) = one_waiting(&rig);
    assert!(approvals::wants_passphrase(rig.state()));
    let item = approvals::list(rig.state()).expect("list")[0].clone();
    let file = rig.state().join(format!("pending/{id}.approve"));
    let made = |key: Option<&TransportKey>, date: u64| {
        approvals::approve(rig.state(), &item, date, NOW, key).expect("approve");
        let text = std::fs::read_to_string(&file).expect("read");
        std::fs::remove_file(&file).expect("remove");
        serde_json::from_str::<serde_json::Value>(&text).expect("json")
    };
    let key = TransportKey::unlock(rig.state(), common::PASSPHRASE).expect("unlock");
    assert_eq!(key.pubkey(), rig.transport);
    let good = made(Some(&key), NOW);
    let other = TransportKey::generate().expect("key");
    let mut borrowed = made(None, NOW + 1);
    borrowed["proof"] = good["proof"].clone();
    let mut altered = good.clone();
    altered["proof"]["sig"] = "0".repeat(128).into();
    let mut renamed = made(Some(&other), NOW);
    renamed["proof"]["pubkey"] = rig.transport.clone().into();
    // The right key and text, but signed as the sign-in a relay may ask for.
    let copy = rig.dir.path().join("copy");
    key.store(&copy).expect("store");
    let secret = std::fs::read_to_string(&copy).expect("read");
    let mut sign_in = good.clone();
    let text = good["proof"]["content"].as_str().expect("content");
    let event = nostr::EventBuilder::new(nostr::Kind::from(22242), text)
        .sign_with_keys(&nostr::Keys::parse(&secret).expect("key"))
        .expect("sign");
    sign_in["proof"] = serde_json::to_value(event).expect("json");
    let forgeries = [
        ("no proof", made(None, NOW)),
        ("another key's", made(Some(&other), NOW)),
        ("another approval's", borrowed),
        ("a false signature", altered),
        ("a false author", renamed),
        ("another kind", sign_in),
    ];
    for (what, forged) in forgeries {
        files::create_private(&file, &forged.to_string()).expect("write");
        assert!(engine.poll(NOW).is_empty(), "{what}");
        assert_eq!(last_verdict(&rig), Verdict::Lapsed, "{what}");
        assert_eq!(waiting(&rig).len(), 1, "{what}");
    }
    files::create_private(&file, &good.to_string()).expect("write");
    assert_eq!(engine.poll(NOW).len(), 1);
    drop(engine);
    rig.start(NOW);
    assert!(approvals::wants_passphrase(rig.state()));
    // A signer without the setting takes the mark away.
    rig.policy.approve_with_passphrase = false;
    rig.start(NOW);
    assert!(!approvals::wants_passphrase(rig.state()));
}

/// A kill while a file is written leaves the unfinished one behind.
#[test]
fn files_a_kill_left_unfinished_are_removed_at_the_next_start() {
    let rig = Rig::new("", "");
    let (engine, _peer, id) = one_waiting(&rig);
    drop(engine);
    // A process that has ended, and one that still runs.
    let mut ended = std::process::Command::new("true").spawn().expect("spawn");
    ended.wait().expect("wait");
    let (ended, running) = (ended.id(), std::os::unix::process::parent_id());
    let own = std::process::id();
    let other = "ab".repeat(32);
    let stale = [
        format!("pending/{other}.json.tmp-{ended}"),
        format!("pending/{other}.approve.tmp-{ended}"),
        format!("pending/{other}.deny.tmp-{ended}"),
        // A number can be given out again, and this process is only starting.
        format!("pending/{id}.json.tmp-{own}"),
        format!("signed/{other}.json.tmp-{ended}"),
        format!("denied/{other}.json.tmp-{ended}"),
        format!("clients.json.tmp-{ended}"),
        format!("approve-with-passphrase.tmp-{ended}"),
    ];
    let kept = [
        // A command of the owner's may be at work.
        format!("pending/{other}.deny.tmp-{running}"),
        format!("clients.json.tmp-{running}"),
        // Not names this program gives.
        format!("notes.tmp-{ended}"),
        format!("pending/notes.json.tmp-{ended}"),
        format!("pending/{other}.txt.tmp-{ended}"),
        format!("signed/{other}.approve.tmp-{ended}"),
        format!("pending/{other}.json.tmp-"),
        format!("pending/{other}.json.tmp-+{ended}"),
        format!("pending/{other}.json.tmp-{ended}x"),
        format!("pending/{id}.json"),
    ];
    for name in stale.iter().chain(&kept[..9]) {
        let path = rig.state().join(name);
        nostr_bbs_agent_signer::files::create_private(&path, "{").expect("write");
    }
    let beside = tempfile::tempdir().expect("dir");
    let beside = beside.path().join(format!("clients.json.tmp-{ended}"));
    std::fs::write(&beside, "").expect("write");
    let _engine = rig.start(NOW);
    for name in &stale {
        assert!(!rig.state().join(name).exists(), "{name} is still there");
    }
    for name in &kept {
        assert!(rig.state().join(name).exists(), "{name} is gone");
    }
    assert!(beside.exists(), "outside the state directory");
    assert_eq!(waiting(&rig), [id]);
}

/// A kill just after signing leaves the request waiting, though its event was
/// signed and kept. The owner approved that event, so that one is sent. A fresh
/// approval would show another.
#[test]
fn an_event_signed_before_a_kill_is_sent_and_not_offered_again() {
    for again in [false, true] {
        let rig = Rig::new("", "");
        let (mut engine, peer, id) = one_waiting(&rig);
        let file = |end: &str| rig.state().join(format!("pending/{id}.{end}"));
        let request = std::fs::read_to_string(file("json")).expect("read");
        let shown = approve(&rig, &id, NOW + 5);
        let approval = std::fs::read_to_string(file("approve")).expect("read");
        let sent = engine.poll(NOW + 6);
        let first = common::signed(Some(peer.read(&sent[0], NOW + 6)));
        assert_eq!(first.id, shown);
        // As the kill leaves it, before or after the approval was removed.
        drop(engine);
        let restore = |end: &str, text: &str| {
            nostr_bbs_agent_signer::files::create_private(&file(end), text).expect("write");
        };
        restore("json", &request);
        if again {
            restore("approve", &approval);
        }
        let mut engine = rig.start(NOW + 60);
        let sent = engine.poll(NOW + 61);
        assert_eq!(sent.len(), 1, "the signed event is sent");
        let second = common::signed(Some(peer.read(&sent[0], NOW + 61)));
        assert_eq!((&second.id, &second.sig), (&first.id, &first.sig));
        assert!(waiting(&rig).is_empty(), "nothing is left to approve");
        assert_eq!(last_verdict(&rig), Verdict::Recovered);
        let (log, _) = audit::read(rig.state()).expect("log");
        let signed = log.iter().filter(|e| e.verdict == Verdict::Signed);
        assert_eq!(signed.count(), 1);
        assert!(engine.poll(NOW + 62).is_empty());
    }
}

/// A client revoked meanwhile gets nothing.
#[test]
fn an_event_signed_before_a_kill_is_not_sent_to_a_revoked_client() {
    let rig = Rig::new("", "");
    let (mut engine, peer, id) = one_waiting(&rig);
    let file = rig.state().join(format!("pending/{id}.json"));
    let request = std::fs::read_to_string(&file).expect("read");
    approve(&rig, &id, NOW + 5);
    assert_eq!(engine.poll(NOW + 6).len(), 1);
    drop(engine);
    nostr_bbs_agent_signer::clients::revoke(rig.state(), "drafts", NOW + 7).expect("revoke");
    nostr_bbs_agent_signer::files::create_private(&file, &request).expect("write");
    let mut engine = rig.start(NOW + 60);
    let sent = engine.poll(NOW + 61);
    assert_eq!(
        common::refused(Some(peer.read(&sent[0], NOW + 61))),
        "client_revoked"
    );
    assert!(waiting(&rig).is_empty());
}

/// An event leaves only after it was kept, or a second approval of the same
/// request could make a second post.
#[test]
fn an_event_that_cannot_be_kept_is_not_released() {
    let rig = Rig::new("", "");
    let (mut engine, peer, id) = one_waiting(&rig);
    approve(&rig, &id, NOW + 5);
    let signed = rig.state().join("signed");
    chmod(&signed, 0o500);
    let sent = engine.poll(NOW + 6);
    chmod(&signed, 0o700);
    assert_eq!(
        common::refused(Some(peer.read(&sent[0], NOW + 6))),
        "not_kept"
    );
    assert_eq!(last_verdict(&rig), Verdict::Refused, "one line says signed");
}

/// A request whose event was signed and stored, as a kill leaves it, all in
/// real time for the owner's commands. Gives the stored event's file too.
fn signed_and_waiting(rig: &Rig) -> (common::Peer, Draft, String, std::path::PathBuf) {
    let now = now_secs();
    let mut engine = rig.start(now);
    let peer = rig.client("drafts", Grant::default(), None, now);
    peer.connect(&mut engine, now);
    let draft = reply("x", now);
    assert!(peer.sign(&mut engine, "1", &draft, now).is_none());
    let id = waiting(rig)[0].clone();
    let file = rig.state().join(format!("pending/{id}.json"));
    let request = std::fs::read_to_string(&file).expect("read");
    approve(rig, &id, now);
    assert_eq!(engine.poll(now).len(), 1);
    files::create_private(&file, &request).expect("write");
    let stored = std::fs::read_dir(rig.state().join("signed")).expect("directory");
    let stored = stored.map(|e| e.expect("entry").path()).next();
    (peer, draft, id, stored.expect("an event"))
}

/// The same while the signer runs again, and if the owner's command was killed
/// half way.
#[test]
fn a_denial_wins_over_a_stored_event_whatever_the_order() {
    let rig = Rig::new("", "");
    let (peer, draft, id, stored) = signed_and_waiting(&rig);
    let event = std::fs::read_to_string(&stored).expect("read");
    let mut engine = rig.start(now_secs());
    let (done, printed) = common::command(&rig, "deny", &[&id]);
    assert!(done && printed.contains("now withdrawn"), "{printed}");
    assert!(!stored.exists());
    let ask = |engine: &mut nostr_bbs_agent_signer::engine::Engine, id: &str| {
        refused(peer.sign(engine, id, &draft, now_secs()))
    };
    assert_eq!(ask(&mut engine, "2"), "denied", "before the signer looked");
    assert_eq!(engine.poll(now_secs()).len(), 1);
    let (log, _) = audit::read(rig.state()).expect("log");
    let last = log.last().expect("an entry");
    assert_eq!(last.verdict, Verdict::Denied);
    let reason = last.reason.as_deref().unwrap_or_default();
    assert!(reason.contains("withdrawn"), "{reason}");
    assert_eq!(ask(&mut engine, "3"), "denied");
    drop(engine);
    // The denial was written and the stored event is still there.
    files::create_private(&stored, &event).expect("write");
    let mut engine = rig.start(now_secs());
    assert_eq!(
        ask(&mut engine, "4"),
        "denied",
        "the denial is looked for first"
    );
    assert!(engine.poll(now_secs()).is_empty());
}

/// Between the start and the first look at waiting requests a client can ask
/// again and get the event. From then on it may be posted.
#[test]
fn a_request_answered_with_its_stored_event_no_longer_waits() {
    let rig = Rig::new("", "");
    let (peer, draft, id, _) = signed_and_waiting(&rig);
    let mut engine = rig.start(now_secs());
    let event = signed(peer.sign(&mut engine, "2", &draft, now_secs()));
    assert!(waiting(&rig).is_empty(), "the client has it");
    assert_eq!(last_verdict(&rig), Verdict::Recovered);
    let (done, printed) = common::command(&rig, "deny", &[&id]);
    assert!(!done && printed.contains(&event.id), "{printed}");
    assert!(engine.poll(now_secs()).is_empty());
    let again = signed(peer.sign(&mut engine, "3", &draft, now_secs()));
    assert_eq!(again.id, event.id);
    assert_eq!(last_verdict(&rig), Verdict::Repeated);
}

/// If the request cannot be cleared, the event does not leave: `deny` goes by
/// what still waits.
#[test]
fn an_event_does_not_leave_while_its_request_cannot_be_cleared() {
    let rig = Rig::new("", "");
    let (peer, draft, _, _) = signed_and_waiting(&rig);
    let mut engine = rig.start(now_secs());
    let pending = rig.state().join("pending");
    chmod(&pending, 0o500);
    let sent = engine.poll(now_secs());
    let asked = peer.sign(&mut engine, "2", &draft, now_secs());
    chmod(&pending, 0o700);
    assert!(sent.is_empty());
    assert_eq!(refused(asked), "internal");
    assert_eq!(engine.poll(now_secs()).len(), 1, "it leaves when it can");
}

/// `draft`, signed as it should be, but by somebody else.
fn by_another_key(draft: &Draft) -> serde_json::Value {
    let tags = draft
        .tags
        .iter()
        .map(|t| nostr::Tag::parse(t).expect("tag"));
    let event = nostr::EventBuilder::new(nostr::Kind::from(draft.kind as u16), &draft.content)
        .tags(tags)
        .custom_created_at(nostr::Timestamp::from(draft.created_at))
        .sign_with_keys(&nostr::Keys::generate())
        .expect("sign");
    serde_json::to_value(event).expect("json")
}

/// The stored event is given to clients, so it has to be one this signer made
/// for this draft.
#[test]
fn a_stored_event_that_was_altered_is_not_trusted() {
    let rig = Rig::new("", "");
    let (peer, draft, _, stored) = signed_and_waiting(&rig);
    let good = std::fs::read_to_string(&stored).expect("read");
    let mut kept: serde_json::Value = serde_json::from_str(&good).expect("json");
    let mut altered = Vec::new();
    for (field, value) in [
        ("content", serde_json::json!("y")),
        ("id", serde_json::json!("00".repeat(32))),
        ("sig", serde_json::json!("00".repeat(64))),
    ] {
        let mut one = kept.clone();
        one["event"][field] = value;
        altered.push(one);
    }
    // A whole event, but another key's.
    kept["event"] = by_another_key(&draft);
    altered.push(kept);
    let mut engine = rig.start(now_secs());
    // And the agent's own, for another post.
    let other = reply("other", now_secs());
    let sent = engine.poll(now_secs());
    assert_eq!(signed(Some(peer.read(&sent[0], now_secs()))).content, "x");
    assert!(peer.sign(&mut engine, "o", &other, now_secs()).is_none());
    approve(&rig, &waiting(&rig)[0], now_secs());
    assert_eq!(engine.poll(now_secs()).len(), 1);
    let files = std::fs::read_dir(rig.state().join("signed")).expect("directory");
    let mut files_there = files.map(|e| e.expect("entry").path());
    let second = files_there.find(|p| *p != stored).expect("a second");
    let second = std::fs::read_to_string(second).expect("read");
    altered.push(serde_json::from_str(&second).expect("json"));
    let name = stored.file_name().and_then(|n| n.to_str()).expect("name");
    for text in altered.iter().map(ToString::to_string) {
        files::replace_private(&stored, &text).expect("write");
        let answer = peer.sign(&mut engine, &text[text.len() - 90..], &draft, now_secs());
        assert_eq!(refused(answer), "internal", "{text}");
    }
    drop(engine);
    for text in altered.iter().map(ToString::to_string) {
        files::replace_private(&stored, &text).expect("write");
        let keys = keys::AgentKeys::open(rig.state(), common::PASSPHRASE).expect("unlock");
        let policy = rig.policy.clone();
        let start = nostr_bbs_agent_signer::engine::Engine::start;
        let why = start(rig.state(), policy, keys, now_secs()).expect_err("refused");
        assert!(why.to_string().contains(name), "{why}");
    }
    files::replace_private(&stored, &good).expect("write");
    let mut engine = rig.start(now_secs());
    let answer = signed(peer.sign(&mut engine, "last", &draft, now_secs()));
    assert_eq!(answer.content, "x");
}

/// Hold the lock that a denial holds while it is made.
fn denying(rig: &Rig) -> files::Lock {
    files::Lock::wait(&rig.state().join("answers.lock")).expect("lock")
}

/// While the owner is turning a request down, the signer hands out nothing for
/// it: neither what was approved, nor an event signed before a kill.
#[test]
fn nothing_leaves_while_a_denial_is_being_made() {
    let rig = Rig::new("", "");
    let (mut engine, peer, id) = one_waiting(&rig);
    approve(&rig, &id, NOW);
    let lock = denying(&rig);
    assert!(engine.poll(NOW).is_empty(), "approved");
    drop(lock);
    deny(&rig, &id);
    let answers = engine.poll(NOW);
    assert_eq!(refused(Some(peer.read(&answers[0], NOW))), "denied");

    let rig = Rig::new("", "");
    let (peer, _, id, _) = signed_and_waiting(&rig);
    let mut engine = rig.start(now_secs());
    let lock = denying(&rig);
    assert!(engine.poll(now_secs()).is_empty(), "signed before a kill");
    drop(lock);
    let withdrawn = approvals::deny(rig.state(), &id, now_secs()).expect("deny");
    assert!(withdrawn.is_some());
    let answers = engine.poll(now_secs());
    let answer = peer.read(&answers[0], now_secs());
    assert_eq!(refused(Some(answer)), "denied");
}

/// The same when the client asks again just then.
#[test]
fn asking_again_gives_nothing_while_a_denial_is_being_made() {
    let rig = Rig::new("", "");
    let (peer, draft, id, _) = signed_and_waiting(&rig);
    let mut engine = rig.start(now_secs());
    let lock = denying(&rig);
    let answer = peer.sign(&mut engine, "2", &draft, now_secs());
    assert_eq!(refused(answer), "internal");
    drop(lock);
    let withdrawn = approvals::deny(rig.state(), &id, now_secs()).expect("deny");
    assert!(withdrawn.is_some());
    let answer = peer.sign(&mut engine, "3", &draft, now_secs());
    assert_eq!(refused(answer), "denied");
}

/// Kills `deny` for good just after it recorded the denial, or just after it
/// destroyed the stored event.
#[cfg(target_os = "linux")]
const KILLED_WHILE_DENYING: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static void at(const char *point) {
    const char *chosen = getenv("KILLED_WHEN");
    if (chosen && !strcmp(chosen, point)) kill(getpid(), SIGKILL);
}
int rename(const char *from, const char *to) {
    int r = syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, 0);
    if (r == 0 && strstr(to, "/denied/")) at("recorded");
    return r;
}
int unlink(const char *path) {
    int r = syscall(SYS_unlinkat, AT_FDCWD, path, 0);
    if (r == 0 && strstr(path, "/signed/")) at("destroyed");
    return r;
}
"#;

/// Run `deny` and kill it at `point`, before it has answered. `library` is
/// [`KILLED_WHILE_DENYING`], built.
#[cfg(target_os = "linux")]
fn deny_killed(rig: &Rig, id: &str, point: &str, library: &Path) {
    use std::os::unix::process::ExitStatusExt;
    let run = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"))
        .args(["deny", "--state"])
        .arg(rig.state())
        .arg(id)
        .stdin(std::process::Stdio::null())
        .env("LD_PRELOAD", library)
        .env("KILLED_WHEN", point)
        .output()
        .expect("run");
    assert_eq!(run.status.signal(), Some(9), "{point}: {run:?}");
    assert!(run.stdout.is_empty(), "{run:?}");
    let answer = rig.state().join(format!("pending/{id}.deny"));
    assert!(!answer.exists(), "killed too late");
}

/// The denials in the log that name an event as withdrawn.
#[cfg(target_os = "linux")]
fn withdrawals(rig: &Rig) -> Vec<String> {
    let (log, _) = audit::read(rig.state()).expect("log");
    log.into_iter()
        .filter_map(|e| e.reason)
        .filter(|r| r.contains("withdrawn"))
        .collect()
}

/// The signer runs, the denial is recorded, and `deny` got no further. The
/// stored event is still there and must stay there.
#[cfg(target_os = "linux")]
#[test]
fn a_stored_event_does_not_leave_once_its_denial_is_recorded() {
    let rig = Rig::new("", "");
    let (peer, draft, id, stored) = signed_and_waiting(&rig);
    let mut engine = rig.start(now_secs());
    let library = common::preloaded(rig.state(), "denying", KILLED_WHILE_DENYING);
    deny_killed(&rig, &id, "recorded", &library);
    assert!(stored.exists());
    let answers = engine.poll(now_secs());
    let answer = peer.read(&answers[0], now_secs());
    assert_eq!(refused(Some(answer)), "denied");
    let answer = peer.sign(&mut engine, "2", &draft, now_secs());
    assert_eq!(refused(answer), "denied");
}

/// The same for a request that was never signed, if it is approved after that.
#[cfg(target_os = "linux")]
#[test]
fn an_approval_is_not_signed_once_a_denial_is_recorded() {
    let rig = Rig::new("", "");
    let now = now_secs();
    let mut engine = rig.start(now);
    let peer = rig.client("drafts", Grant::default(), None, now);
    peer.connect(&mut engine, now);
    assert!(peer.sign(&mut engine, "1", &reply("x", now), now).is_none());
    let id = waiting(&rig).remove(0);
    let library = common::preloaded(rig.state(), "denying", KILLED_WHILE_DENYING);
    deny_killed(&rig, &id, "recorded", &library);
    approve(&rig, &id, now_secs());
    let answers = engine.poll(now_secs());
    let answer = peer.read(&answers[0], now_secs());
    assert_eq!(refused(Some(answer)), "denied");
    let stored = std::fs::read_dir(rig.state().join("signed"));
    assert_eq!(stored.expect("directory").count(), 0, "nothing was signed");
}

/// The log says that the event was withdrawn, once, wherever `deny` was killed
/// and whoever finishes it: a new start, the signer that runs, or the owner who
/// types `deny` again. A start removes a stored event that is left over.
#[cfg(target_os = "linux")]
#[test]
fn a_killed_denial_is_finished_and_logged() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let library = common::preloaded(dir.path(), "denying", KILLED_WHILE_DENYING);
    for point in ["recorded", "destroyed"] {
        for finished_by in ["a new start", "the running signer", "the owner"] {
            let what = format!("killed when {point}, finished by {finished_by}");
            let rig = Rig::new("", "");
            let (peer, _, id, stored) = signed_and_waiting(&rig);
            let event = std::fs::read_to_string(&stored).expect("read");
            let event: serde_json::Value = serde_json::from_str(&event).expect("json");
            let event = event["event"]["id"].as_str().expect("an id");
            let running = (finished_by == "the running signer").then(|| rig.start(now_secs()));
            deny_killed(&rig, &id, point, &library);
            assert_eq!(stored.exists(), point == "recorded", "{what}");
            if finished_by == "the owner" {
                let withdrawn = approvals::deny(rig.state(), &id, now_secs());
                assert_eq!(withdrawn.expect("deny").as_deref(), Some(event), "{what}");
            }
            let mut engine = running.unwrap_or_else(|| {
                let engine = rig.start(now_secs());
                assert!(!stored.exists(), "{what}");
                engine
            });
            let answers = engine.poll(now_secs());
            assert_eq!(answers.len(), 1, "{what}");
            let answer = peer.read(&answers[0], now_secs());
            assert_eq!(refused(Some(answer)), "denied", "{what}");
            assert!(waiting(&rig).is_empty(), "{what}");
            drop(engine);
            assert!(rig.start(now_secs()).poll(now_secs()).is_empty(), "{what}");
            assert!(!stored.exists(), "{what}");
            let logged = withdrawals(&rig);
            assert_eq!(logged.len(), 1, "{what}: {logged:?}");
            assert!(logged[0].contains(event), "{what}: {logged:?}");
        }
    }
}

/// The error about a damaged file names the field and what belongs there. What
/// stands there instead may be anybody's text and is not repeated.
#[test]
fn a_damaged_stored_event_is_named_by_its_field_only() {
    let rig = Rig::new("", "");
    let (_, _, _, stored) = signed_and_waiting(&rig);
    let good = std::fs::read_to_string(&stored).expect("read");
    let good: serde_json::Value = serde_json::from_str(&good).expect("json");
    let (words, number) = (serde_json::json!("ZQ words"), serde_json::json!(77_441_177));
    for (field, wrong, wanted) in [
        ("/client", &number, "text"),
        ("/request", &number, "text"),
        ("/signed_at", &words, "a whole number"),
        ("/event", &words, "an object"),
        ("/event/id", &number, "text"),
        ("/event/pubkey", &number, "text"),
        ("/event/created_at", &words, "a whole number"),
        ("/event/kind", &words, "a whole number"),
        ("/event/tags", &words, "lists of text"),
        ("/event/content", &number, "text"),
        ("/event/sig", &number, "text"),
    ] {
        let mut damaged = good.clone();
        *damaged.pointer_mut(field).expect("a field") = wrong.clone();
        files::replace_private(&stored, &damaged.to_string()).expect("write");
        let keys = keys::AgentKeys::open(rig.state(), common::PASSPHRASE).expect("unlock");
        let start = nostr_bbs_agent_signer::engine::Engine::start;
        let why = start(rig.state(), rig.policy.clone(), keys, now_secs());
        let why = why.expect_err("refused").to_string();
        let name = field[1..].replace('/', ".");
        assert!(why.contains(&format!("{name} is not {wanted}")), "{why}");
        let file = stored.file_name().and_then(|n| n.to_str()).expect("name");
        assert!(why.contains(file), "{why}");
        for value in ["ZQ", "77441177"] {
            assert!(!why.contains(value), "{why}");
        }
    }
}
