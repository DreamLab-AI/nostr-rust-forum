//! The signer without a network: every request goes in as an encrypted
//! kind-24133 event and every answer comes out as one.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::{refused, reply, request, signed, Rig, PASSPHRASE};
use nostr_bbs_agent_signer::approvals::{self, Decision};
use nostr_bbs_agent_signer::audit::{self, Verdict};
use nostr_bbs_agent_signer::clients::{self, NewClient};
use nostr_bbs_agent_signer::engine::Engine;
use nostr_bbs_agent_signer::keys::AgentKeys;
use nostr_bbs_agent_signer::policy::{Draft, Grant};
use nostr_bbs_agent_signer::protocol;
use nostr_bbs_core::verify_event_strict;

const NOW: u64 = 1_800_000_000;
const AUTO: &str = "approval = \"automatic\"";

fn everything() -> Grant {
    Grant::default()
}

#[test]
fn a_reply_is_signed_and_verifies() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let draft = reply("hello", NOW);
    let event = signed(peer.sign(&mut engine, "1", &draft, NOW));
    verify_event_strict(&event).expect("valid");
    assert_eq!(event.pubkey, rig.agent);
    assert_eq!(event.tags, draft.tags);
    assert_eq!(event.content, "hello");
    assert_ne!(rig.agent, rig.transport, "messages use a separate key");
}

#[test]
fn the_other_offered_methods_answer() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let mut ask = |id: &str, method: &str| {
        peer.send(&mut engine, &request(id, method, &[]), NOW)
            .and_then(|r| r.result)
    };
    assert_eq!(ask("a", "ping").as_deref(), Some("pong"));
    assert_eq!(ask("b", "get_public_key"), Some(rig.agent.clone()));
    assert_eq!(
        ask("c", "switch_relays").as_deref(),
        Some("[\"ws://127.0.0.1:1\"]")
    );
    assert_eq!(ask("d", "logout").as_deref(), Some("ack"));
    let after = peer.send(&mut engine, &request("e", "ping", &[]), NOW);
    assert_eq!(refused(after), "not_connected", "logout ends the session");
}

#[test]
fn every_other_method_is_refused() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let other = "66".repeat(32);
    let methods = [
        "get_private_key",
        "export_key",
        "nip04_encrypt",
        "nip04_decrypt",
        "nip44_encrypt",
        "nip44_decrypt",
        "sign_message",
        "sign_schnorr",
        "create_account",
        "SIGN_EVENT",
        "",
        "describe\u{1b}[2J",
    ];
    for (i, method) in methods.iter().enumerate() {
        let r = peer.send(
            &mut engine,
            &request(&format!("m{i}"), method, &[&other, "text"]),
            NOW,
        );
        assert_eq!(refused(r), "method_not_allowed", "{method:?}");
    }
    let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    assert!(log.contains("get_private_key") && log.contains("(unprintable)"));
    assert!(!log.contains("\\u001b"));
}

#[test]
fn a_connection_secret_works_once_and_only_for_its_own_key() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("one", everything(), None, NOW);
    let other = rig.client("two", everything(), None, NOW);
    let connect = |id: &str, params: &[&str]| request(id, "connect", params);
    let ping = request("p", "ping", &[]);
    assert_eq!(refused(peer.send(&mut engine, &ping, NOW)), "not_connected");
    let s = rig.transport.as_str();
    let rows = [
        ("c1", vec![s], "secret_required"),
        ("c2", vec![s, ""], "secret_required"),
        ("c3", vec![s, "guess"], "bad_secret"),
        ("c4", vec![s, other.secret.as_str()], "bad_secret"),
        (
            "c5",
            vec![rig.agent.as_str(), peer.secret.as_str()],
            "wrong_signer",
        ),
        ("c6", vec![], "wrong_signer"),
    ];
    for (id, params, want) in rows {
        let r = peer.send(&mut engine, &connect(id, &params), NOW);
        assert_eq!(refused(r), want, "{id}");
    }
    peer.connect(&mut engine, NOW);
    let again = peer.send(&mut engine, &connect("c7", &[s, &peer.secret]), NOW);
    assert_eq!(refused(again), "bad_secret", "used secrets are dead");
    let bare = peer.send(&mut engine, &connect("c8", &[s]), NOW);
    assert_eq!(bare.and_then(|r| r.result).as_deref(), Some("ack"));
    // The perms a client asks for change nothing.
    other.send(
        &mut engine,
        &connect("c9", &[s, &other.secret, "sign_event:0,nip44_decrypt"]),
        NOW,
    );
    let mut profile = reply("{}", NOW);
    profile.kind = 0;
    let r = other.sign(&mut engine, "s", &profile, NOW);
    assert_eq!(refused(r), "kind_not_allowed");
    let stored = std::fs::read_to_string(rig.state().join("clients.json")).expect("clients");
    assert!(!stored.contains(&peer.secret) && !stored.contains(&other.secret));
}

#[test]
fn strangers_get_silence() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let foreign = Rig::new(AUTO, "");
    let mut stranger = foreign.client("x", everything(), None, NOW);
    stranger.signer.clone_from(&rig.transport);
    for i in 0..50 {
        let r = stranger.send(&mut engine, &request(&i.to_string(), "ping", &[]), NOW);
        assert!(r.is_none());
    }
    let (log, _) = audit::read(rig.state()).expect("log");
    let dropped = log.iter().filter(|e| e.verdict == Verdict::Dropped).count();
    assert_eq!(dropped, 10, "a flood cannot fill the log");
}

#[test]
fn a_bad_envelope_gets_silence() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let ping = request("1", "ping", &[]);
    let good = peer.seal(&ping, NOW);

    let mut wrong_kind = good.clone();
    wrong_kind.kind = 1;
    let mut tampered = good.clone();
    tampered.content.push('A');
    let mut relabelled = good.clone();
    relabelled.id = "0".repeat(64);
    let mut forged = good.clone();
    forged.pubkey = "66".repeat(32);
    for event in [wrong_kind, tampered, relabelled, forged] {
        assert!(engine.receive(&event, NOW).is_none());
    }
    for at in [NOW - 301, NOW + 301] {
        assert!(engine.receive(&peer.seal(&ping, at), NOW).is_none(), "{at}");
    }
    let elsewhere = protocol::seal(
        &ping,
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        &peer.key,
        NOW,
    )
    .expect("seal");
    assert!(engine.receive(&elsewhere, NOW).is_none());
    assert!(engine.receive(&good, NOW).is_some(), "the original is fine");
    assert!(engine.receive(&good, NOW).is_none(), "and is read once");
}

#[test]
fn the_id_is_recomputed_and_the_author_fixed() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let mut ask = |id: &str, change: &dyn Fn(&mut serde_json::Value)| {
        let mut event = serde_json::to_value(reply(id, NOW)).expect("json");
        change(&mut event);
        peer.send(
            &mut engine,
            &request(id, "sign_event", &[&event.to_string()]),
            NOW,
        )
    };
    let lie = "0".repeat(64);
    assert_eq!(
        refused(ask("1", &|e| e["id"] = lie.clone().into())),
        "id_mismatch"
    );
    assert_eq!(
        refused(ask("2", &|e| e["pubkey"] = lie.clone().into())),
        "wrong_author"
    );
    let upper = rig.agent.to_uppercase();
    assert_eq!(
        refused(ask("3", &|e| e["pubkey"] = upper.clone().into())),
        "wrong_author"
    );
    assert_eq!(refused(ask("4", &|e| e["sig"] = "00".into())), "malformed");
    assert_eq!(refused(ask("5", &|e| e["kind"] = (-1).into())), "malformed");
    assert_eq!(refused(ask("6", &|e| e["kind"] = "42".into())), "malformed");
    let agent = rig.agent.clone();
    let ok = signed(ask("7", &|e| e["pubkey"] = agent.clone().into()));
    verify_event_strict(&ok).expect("valid");
    // A right id is accepted: what a client that computes it would send.
    let honest = signed(ask("8", &|e| {
        let unsigned = nostr_bbs_core::UnsignedEvent {
            pubkey: agent.clone(),
            created_at: NOW,
            kind: 42,
            tags: reply("8", NOW).tags,
            content: "8".into(),
        };
        let id = hex::encode(nostr_bbs_core::event::compute_event_id(&unsigned));
        e["id"] = id.into();
    }));
    verify_event_strict(&honest).expect("valid");
    let none = peer.send(&mut engine, &request("9", "sign_event", &[]), NOW);
    assert_eq!(refused(none), "malformed");
}

#[test]
fn a_replayed_request_is_never_signed_twice() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let draft = reply("once", NOW);
    let first = signed(peer.sign(&mut engine, "1", &draft, NOW));
    // The same request id in a new envelope.
    let again = signed(peer.sign(&mut engine, "1", &draft, NOW + 5));
    assert_eq!((&first.id, &first.sig), (&again.id, &again.sig));
    // The same draft, dated later, under a new request id.
    let later = signed(peer.sign(&mut engine, "2", &reply("once", NOW + 90), NOW + 90));
    assert_eq!((&first.id, &first.sig), (&later.id, &later.sig));
    // The same request id for something else.
    let other = peer.sign(&mut engine, "1", &reply("twice", NOW), NOW);
    assert_eq!(refused(other), "request_id_reused");
    // Another client with the same text.
    let second = rig.client("second", everything(), None, NOW);
    second.connect(&mut engine, NOW);
    let r = second.sign(&mut engine, "1", &draft, NOW);
    assert_eq!(refused(r), "duplicate");
    // It holds across a restart.
    drop(engine);
    let mut engine = rig.start(NOW + 100);
    let after = signed(peer.sign(&mut engine, "3", &reply("once", NOW + 100), NOW + 100));
    assert_eq!(first.sig, after.sig);
    let (log, _) = audit::read(rig.state()).expect("log");
    let signatures = log.iter().filter(|e| e.verdict == Verdict::Signed).count();
    assert_eq!(signatures, 1);
    // And lapses with the window.
    let day = NOW + 86_400;
    let fresh = signed(peer.sign(&mut engine, "4", &reply("once", day), day));
    assert_ne!(first.id, fresh.id);
}

#[test]
fn the_rate_limit_holds_across_clients_and_restarts() {
    let rig = Rig::new(AUTO, "[rate]\nper_minute = 2\nper_hour = 3");
    let mut engine = rig.start(NOW);
    let a = rig.client("a", everything(), None, NOW);
    let b = rig.client("b", everything(), None, NOW);
    a.connect(&mut engine, NOW);
    b.connect(&mut engine, NOW);
    signed(a.sign(&mut engine, "1", &reply("1", NOW), NOW));
    signed(b.sign(&mut engine, "1", &reply("2", NOW), NOW));
    let r = a.sign(&mut engine, "2", &reply("3", NOW), NOW);
    assert_eq!(refused(r), "rate_limited");
    drop(engine);
    let mut engine = rig.start(NOW + 1);
    let r = a.sign(&mut engine, "3", &reply("3", NOW), NOW + 1);
    assert_eq!(refused(r), "rate_limited", "a restart is not a reset");
    let t = NOW + 60;
    signed(a.sign(&mut engine, "4", &reply("3", t), t));
    let r = a.sign(&mut engine, "5", &reply("4", t), t);
    assert_eq!(refused(r), "rate_limited", "now the hour is full");
    let t = NOW + 3_600;
    signed(a.sign(&mut engine, "6", &reply("4", t), t));
}

#[test]
fn a_talkative_client_is_cut_off() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("loud", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let answered = (0..100)
        .filter(|i| {
            peer.send(&mut engine, &request(&format!("n{i}"), "ping", &[]), NOW)
                .is_some()
        })
        .count();
    assert_eq!(
        answered, 59,
        "sixty messages a minute, one spent connecting"
    );
    let later = peer.send(&mut engine, &request("z", "ping", &[]), NOW + 60);
    assert!(later.is_some());
}

#[test]
fn revoked_and_expired_clients_are_refused_at_once() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    let brief = rig.client("brief", everything(), Some(NOW + 10), NOW);
    peer.connect(&mut engine, NOW);
    brief.connect(&mut engine, NOW);
    clients::revoke(rig.state(), "drafts", NOW).expect("revoke");
    let r = peer.sign(&mut engine, "1", &reply("x", NOW), NOW);
    assert_eq!(refused(r), "client_revoked");
    let back = request("2", "connect", &[&peer.signer, &peer.secret]);
    assert_eq!(
        refused(peer.send(&mut engine, &back, NOW)),
        "client_revoked"
    );
    signed(brief.sign(&mut engine, "1", &reply("y", NOW), NOW + 9));
    let r = brief.sign(&mut engine, "2", &reply("z", NOW), NOW + 10);
    assert_eq!(refused(r), "client_expired");
}

#[test]
fn a_clients_grant_is_enforced() {
    let rig = Rig::new("approval = \"automatic\"\nextra_kinds = [31402]", "");
    let mut engine = rig.start(NOW);
    let notes = Grant {
        zones: None,
        kinds: Some(vec![1]),
    };
    let peer = rig.client("notes", notes, None, NOW);
    peer.connect(&mut engine, NOW);
    let r = peer.sign(&mut engine, "1", &reply("x", NOW), NOW);
    assert_eq!(refused(r), "client_kind_not_granted");
    let bad = |pubkey: String, grant: Grant| {
        clients::add(
            rig.state(),
            &rig.policy,
            &rig.transport,
            NewClient {
                name: "bad".into(),
                pubkey,
                grant,
                expires_at: None,
            },
            NOW,
        )
        .is_err()
    };
    let kinds = |k: u64| Grant {
        zones: None,
        kinds: Some(vec![k]),
    };
    let other = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_owned();
    assert!(bad(other.clone(), kinds(0)), "a kind the policy lacks");
    assert!(bad(other.clone(), kinds(31403)));
    assert!(bad(rig.agent.clone(), everything()), "the agent's own key");
    assert!(bad(rig.transport.clone(), everything()));
    assert!(bad(other.to_uppercase(), everything()));
    assert!(
        bad(peer.key.pubkey().into(), everything()),
        "already listed"
    );
    assert!(!bad(other, kinds(31402)));
}

#[test]
fn manual_approval_signs_only_what_the_owner_approved() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let (yes, no) = (reply("yes", NOW), reply("no", NOW));
    assert!(peer.sign(&mut engine, "1", &yes, NOW).is_none(), "waits");
    assert!(peer.sign(&mut engine, "2", &no, NOW).is_none());
    assert!(engine.poll(NOW).is_empty());
    let waiting = approvals::list(rig.state()).expect("list");
    assert_eq!(waiting.len(), 2);
    for item in &waiting {
        let decision = if item.draft.content == "yes" {
            Decision::Approve
        } else {
            Decision::Deny
        };
        approvals::decide(rig.state(), &item.id, decision).expect("decide");
    }
    let answers: Vec<_> = engine
        .poll(NOW + 100)
        .iter()
        .map(|e| peer.read(e, NOW + 100))
        .collect();
    assert_eq!(answers.len(), 2);
    for answer in answers {
        if answer.id == "1" {
            let event = signed(Some(answer));
            assert_eq!(event.content, "yes");
            assert_eq!(event.created_at, NOW, "still in range, so as asked");
        } else {
            assert_eq!(refused(Some(answer)), "denied");
        }
    }
    assert!(approvals::list(rig.state()).expect("list").is_empty());
    let (log, _) = audit::read(rig.state()).expect("log");
    let verdicts: Vec<_> = log.iter().skip(2).map(|e| e.verdict).collect();
    assert_eq!(verdicts[..2], [Verdict::Queued, Verdict::Queued]);
    assert!(verdicts[2..].contains(&Verdict::Signed) && verdicts[2..].contains(&Verdict::Denied));
}

#[test]
fn a_late_approval_is_dated_when_signed_and_survives_a_restart() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer.sign(&mut engine, "1", &reply("x", NOW), NOW).is_none());
    drop(engine);
    let t = NOW + 7_200;
    let mut engine = rig.start(t);
    // The client gave up and asked again; the owner still sees one request.
    assert!(peer.sign(&mut engine, "2", &reply("x", t), t).is_none());
    let waiting = approvals::list(rig.state()).expect("list");
    assert_eq!(waiting.len(), 1);
    approvals::decide(rig.state(), &waiting[0].id, Decision::Approve).expect("approve");
    let answers = engine.poll(t);
    let answer = peer.read(&answers[0], t);
    assert_eq!(answer.id, "2", "the latest request is answered");
    let event = signed(Some(answer));
    verify_event_strict(&event).expect("valid");
    assert_eq!(event.created_at, t);
    let (log, _) = audit::read(rig.state()).expect("log");
    let line = log
        .iter()
        .find(|e| e.verdict == Verdict::Signed)
        .expect("signed");
    assert_eq!(line.approved_as.as_ref(), Some(&waiting[0].id));
    assert_eq!(line.event_id.as_ref(), Some(&event.id));
}

#[test]
fn an_approval_does_not_outrank_the_policy() {
    let rig = Rig::new("", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    let gone = rig.client("gone", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    gone.connect(&mut engine, NOW);
    assert!(gone.sign(&mut engine, "1", &reply("a", NOW), NOW).is_none());
    assert!(peer.sign(&mut engine, "1", &reply("b", NOW), NOW).is_none());
    for item in approvals::list(rig.state()).expect("list") {
        approvals::decide(rig.state(), &item.id, Decision::Approve).expect("approve");
        if item.draft.content == "b" {
            // Someone edits the stored request after the owner read it.
            let path = rig.state().join(format!("pending/{}.json", item.id));
            let text = std::fs::read_to_string(&path).expect("read");
            std::fs::write(&path, text.replace("\"b\"", "\"c\"")).expect("write");
        }
    }
    clients::revoke(rig.state(), "gone", NOW).expect("revoke");
    let mut codes = Vec::new();
    for event in engine.poll(NOW) {
        let to = if event.tags[0][1] == peer.key.pubkey() {
            &peer
        } else {
            &gone
        };
        codes.push(refused(Some(to.read(&event, NOW))));
    }
    codes.sort();
    assert_eq!(codes, ["client_revoked", "id_mismatch"]);
}

#[test]
fn an_unanswered_request_lapses() {
    let rig = Rig::new("approval_timeout_secs = 600", "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    assert!(peer.sign(&mut engine, "1", &reply("x", NOW), NOW).is_none());
    assert!(engine.poll(NOW + 599).is_empty());
    let answers = engine.poll(NOW + 600);
    assert_eq!(
        refused(Some(peer.read(&answers[0], NOW + 600))),
        "approval_expired"
    );
}

#[test]
fn an_extra_kind_waits_even_when_approval_is_automatic() {
    let rig = Rig::new("approval = \"automatic\"\nextra_kinds = [31402]", "");
    let mut engine = rig.start(NOW);
    let proposals = Grant {
        zones: None,
        kinds: Some(vec![31402]),
    };
    let peer = rig.client("proposals", proposals, None, NOW);
    peer.connect(&mut engine, NOW);
    let draft = Draft {
        kind: 31402,
        created_at: NOW,
        tags: vec![vec!["d".into(), "case".into()]],
        content: "{}".into(),
    };
    assert!(peer.sign(&mut engine, "1", &draft, NOW).is_none());
    assert_eq!(approvals::list(rig.state()).expect("list").len(), 1);
}

#[test]
fn a_log_that_is_not_a_plain_file_is_refused() {
    let rig = Rig::new(AUTO, "");
    let log = rig.state().join("audit.jsonl");
    std::os::unix::fs::symlink("/dev/null", &log).expect("link");
    let keys = AgentKeys::open(rig.state(), PASSPHRASE).expect("unlock");
    let e = Engine::start(rig.state(), rig.policy.clone(), keys, NOW);
    assert!(e.is_err(), "a log that keeps nothing");
    assert!(audit::read(rig.state()).is_err());
}

#[test]
fn the_log_holds_verdicts_and_no_content_or_secret() {
    let rig = Rig::new(AUTO, "");
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let event = signed(peer.sign(&mut engine, "r1", &reply("words in the post", NOW), NOW));
    let mut bad = reply("other words", NOW);
    bad.kind = 0;
    refused(peer.sign(&mut engine, "r2", &bad, NOW));
    engine.stop(NOW).expect("stop");
    let (log, unreadable) = audit::read(rig.state()).expect("log");
    assert_eq!(unreadable, 0);
    let verdicts: Vec<_> = log.iter().map(|e| e.verdict).collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Started,
            Verdict::Answered,
            Verdict::Signed,
            Verdict::Refused,
            Verdict::Stopped
        ]
    );
    let line = &log[2];
    assert_eq!(line.client.as_deref(), Some(peer.key.pubkey()));
    assert_eq!(line.client_name.as_deref(), Some("drafts"));
    assert_eq!(line.kind, Some(42));
    assert_eq!(line.zone.as_deref(), Some("support"));
    assert_eq!(line.event_id.as_ref(), Some(&event.id));
    assert!(log[3]
        .reason
        .as_ref()
        .expect("reason")
        .starts_with("kind_not_allowed"));
    let text = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    for hidden in ["words", peer.secret.as_str(), PASSPHRASE, "ncryptsec"] {
        assert!(!text.contains(hidden), "{hidden}");
    }
}

#[test]
fn a_torn_last_line_costs_only_itself() {
    let rig = Rig::new(AUTO, "");
    rig.start(NOW).stop(NOW).expect("stop");
    let path = rig.state().join("audit.jsonl");
    let mut text = std::fs::read_to_string(&path).expect("log");
    text.push_str("{\"at\":18000");
    std::fs::write(&path, &text).expect("tear");
    rig.start(NOW).stop(NOW).expect("stop");
    let (log, unreadable) = audit::read(rig.state()).expect("log");
    assert_eq!((log.len(), unreadable), (4, 1));
    let now = std::fs::read_to_string(&path).expect("log");
    assert!(now.starts_with(&text), "earlier bytes are untouched");
}

#[test]
fn it_refuses_to_start_unsafely() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new(AUTO, "");
    let open = || AgentKeys::open(rig.state(), PASSPHRASE);
    let running = rig.start(NOW);
    let second = Engine::start(rig.state(), rig.policy.clone(), open().expect("keys"), NOW);
    assert!(second.is_err(), "one signer for one directory");
    drop(running);
    let mut other = rig.policy.clone();
    other.agent_pubkey = "66".repeat(32);
    let e = Engine::start(rig.state(), other, open().expect("keys"), NOW);
    assert!(e.is_err(), "the policy names another agent");
    assert!(AgentKeys::open(rig.state(), "another passphrase").is_err());

    let mode = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
    };
    let key = rig.state().join("agent.ncryptsec");
    assert_eq!(
        key.metadata().expect("meta").permissions().mode() & 0o777,
        0o600
    );
    mode(&key, 0o640);
    assert!(open().is_err(), "a key file others can read");
    mode(&key, 0o600);
    mode(rig.state(), 0o750);
    let e = Engine::start(rig.state(), rig.policy.clone(), open().expect("keys"), NOW);
    assert!(e.is_err(), "a directory others can enter");
    mode(rig.state(), 0o700);
}

#[test]
fn relay_sign_in_is_signed_only_for_a_named_relay() {
    let rig = Rig::new(
        "auth_relays = [\"wss://forum.example\"]",
        "[rate]\nauth_per_hour = 1",
    );
    let mut engine = rig.start(NOW);
    let peer = rig.client("drafts", everything(), None, NOW);
    peer.connect(&mut engine, NOW);
    let auth = |relay: &str, challenge: &str| Draft {
        kind: 22242,
        created_at: NOW,
        tags: vec![
            vec!["relay".into(), relay.into()],
            vec!["challenge".into(), challenge.into()],
        ],
        content: String::new(),
    };
    let r = peer.sign(&mut engine, "1", &auth("wss://evil.example", "c"), NOW);
    assert_eq!(refused(r), "relay_not_allowed");
    // Approval is manual here, and a sign-in still does not wait.
    let event = signed(peer.sign(&mut engine, "2", &auth("wss://forum.example", "c"), NOW));
    verify_event_strict(&event).expect("valid");
    let r = peer.sign(&mut engine, "3", &auth("wss://forum.example", "d"), NOW);
    assert_eq!(refused(r), "rate_limited");
}
