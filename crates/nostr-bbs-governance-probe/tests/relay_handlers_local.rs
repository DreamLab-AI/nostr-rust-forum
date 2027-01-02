//! What the relay worker's handlers answer, asked of a worker running locally.
//!
//! The rules have their own tests; the lines that call them run only inside the
//! Workers runtime, and a mutation of one of those lines used to fail nothing.
//! `scripts/tests/relay-handlers-local-relay.sh` starts the worker (`wrangler
//! dev --local`), registers the throwaway keys and runs this.

#[allow(dead_code)]
#[path = "../src/net.rs"]
mod net;

use net::{now_secs, Http, Identity, Ok_, RelaySession};
use nostr_bbs_core::signer::{PrfSigner, Signer};
use nostr_bbs_core::{
    create_card_approval_request_signer, create_card_approval_response_with_reasoning_signer,
    create_card_result_approval_request_signer, KanbanCard, NostrEvent, PinnedRef, RunRef,
    UnsignedEvent, BANNED_OR_MUTED_REFUSAL,
};
use serde_json::{json, Value};

const URL_VAR: &str = "RELAY_HANDLERS_LOCAL";

fn tags(list: &[&[&str]]) -> Vec<Vec<String>> {
    list.iter()
        .map(|t| t.iter().map(|v| v.to_string()).collect())
        .collect()
}

fn signed(id: &Identity, kind: u64, at: u64, t: &[&[&str]], content: &str) -> NostrEvent {
    id.sign(UnsignedEvent {
        pubkey: id.pubkey().to_string(),
        created_at: at,
        kind,
        tags: tags(t),
        content: content.to_string(),
    })
    .unwrap()
}

/// [`signed`], with a zone tag when there is a zone.
fn zoned(id: &Identity, kind: u64, at: u64, t: &[&[&str]], zone: Option<&str>) -> NostrEvent {
    let content = r#"{"fields":{"card_title":"T"}}"#;
    match zone {
        Some(zone) => signed(id, kind, at, &[t, &[&["zone", zone]]].concat(), content),
        None => signed(id, kind, at, t, content),
    }
}

fn refused(ok: &Ok_, why: &str) {
    assert!(!ok.accepted, "accepted, expected {why}");
    assert!(
        ok.message.contains(why),
        "{:?} does not say {why}",
        ok.message
    );
}

fn accepted(ok: &Ok_) {
    assert!(ok.accepted, "refused: {}", ok.message);
}

/// Prints the public keys the script registers.
#[test]
#[ignore = "run by scripts/tests/relay-handlers-local-relay.sh"]
fn print_the_keys() {
    for (name, var) in [
        ("ADMIN_PK", "RELAY_ADMIN_SK"),
        ("MEMBER_PK", "RELAY_MEMBER_SK"),
        ("WRITER_PK", "RELAY_WRITER_SK"),
        ("READER_PK", "RELAY_READER_SK"),
        ("SERVICE_PK", "RELAY_SERVICE_SK"),
        ("DEVICE_PK", "RELAY_DEVICE_SK"),
        ("CONFIGURED_PK", "RELAY_CONFIGURED_SK"),
    ] {
        println!("{name}={}", Identity::from_env(var).unwrap().pubkey());
    }
}

#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn the_handlers_ask_the_rules() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let member = Identity::from_env("RELAY_MEMBER_SK").unwrap();
    let writer = Identity::from_env("RELAY_WRITER_SK").unwrap();
    let reader = Identity::from_env("RELAY_READER_SK").unwrap();
    on_one_thread(async {
        let base = url.replacen("ws://", "http://", 1);
        document(&base).await;
        events(&url, &admin, &member).await;
        cards(&url, [&admin, &member, &writer, &reader]).await;
        requests(&url, &admin, &writer, true).await;
        asked_again(&url, [&admin, &writer, &reader], true).await;
        empty_zones(&url, &admin, &member).await;
        stored_empty_zones(&url, &admin, &member).await;
        removals(&url, &base, &admin, &member).await;
        routes(&base, &admin, &member).await;
    });
}

fn local_relay() -> String {
    let url = std::env::var(URL_VAR).expect(URL_VAR);
    let local = ["ws://127.0.0.1:", "ws://localhost:"];
    assert!(
        local.iter().any(|l| url.starts_with(l)),
        "only a relay on this machine"
    );
    url
}

fn on_one_thread(run: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run);
}

/// Post until the relay's answer is `allowed`. A sanction is recorded just
/// after its `OK`, so the next post may still get the old answer; the limit is
/// well under the minute for which that answer is remembered.
async fn posts_until(session: &mut RelaySession, member: &Identity, allowed: bool) {
    let start = std::time::Instant::now();
    for n in 0.. {
        let text = format!("post {n} {allowed}");
        let post = signed(member, 1, now_secs(), &[], &text);
        let answer = session.publish(&post, member).await.unwrap();
        if answer.accepted == allowed {
            if !allowed {
                refused(&answer, "banned or muted");
            }
            return;
        }
        assert!(start.elapsed().as_secs() < 20, "still: {answer:?}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

async fn events(url: &str, admin: &Identity, member: &Identity) {
    let now = now_secs();
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut m = RelaySession::connect(url, member).await.unwrap();
    assert!(a.authenticated && m.authenticated);

    // The shape check, before the signature check.
    let far = signed(member, 1, now + 10_000_000, &[], "from the future");
    let answer = m.publish(&far, member).await.unwrap();
    refused(&answer, "event validation failed");
    let bare = signed(admin, 30302, now, &[&["d"], &["d", "card1"]], "{}");
    refused(&a.publish(&bare, admin).await.unwrap(), "event_unnamed");

    // A ban or a mute and its lifting act within seconds. The relay remembers for
    // a minute whether a member is banned, and the first post made it remember.
    posts_until(&mut m, member, true).await;
    let later = (now + 86_400).to_string();
    let d = format!("{}:{}", admin.pubkey(), member.pubkey());
    let sanction = |kind: u64, at: u64| {
        let t: &[&[&str]] = &[&["d", &d], &["p", member.pubkey()], &["reason", "test"]];
        let until: &[&[&str]] = &[&["expiration", &later]];
        let t = if kind == 30911 {
            [t, until].concat()
        } else {
            t.to_vec()
        };
        signed(admin, kind, at, &t, "test")
    };
    let one_time = Identity::from_env("RELAY_ONE_TIME_SK").unwrap();
    let to_admin: &[&[&str]] = &[&["d", "x"], &["p", admin.pubkey()]];
    for (kind, lifted, at) in [(30910, 30915, now), (30911, 30916, now + 2)] {
        let state = if kind == 30910 { "banned" } else { "muted" };
        // One-time keys sign gift wraps: the connection says who sends them.
        let wrap = |text: &str| {
            let text = format!("{state} {text}");
            signed(
                &one_time,
                1059,
                now_secs(),
                &[&["p", admin.pubkey()]],
                &text,
            )
        };
        accepted(&m.publish(&wrap("before"), member).await.unwrap());
        accepted(&a.publish(&sanction(kind, at), admin).await.unwrap());
        posts_until(&mut m, member, false).await;
        for kind in [
            0, 4, 5, 6, 7, 14, 16, 40, 42, 1063, 1111, 1311, 1984, 9021, 9734, 9802, 20001, 30023,
            30301, 30302, 30311, 30315, 30913, 31402, 31403, 31923, 31925, 38000, 6789,
        ] {
            let said = signed(member, kind, now, to_admin, "{}");
            let answer = m.publish(&said, member).await.unwrap();
            assert_eq!(answer.message, BANNED_OR_MUTED_REFUSAL, "{state}: {kind}");
            // By another's connection too.
            let answer = a.publish(&said, admin).await.unwrap();
            assert_eq!(answer.message, BANNED_OR_MUTED_REFUSAL, "{state}: {kind}");
        }
        // Their connection carries nothing for anyone else.
        for said in [wrap("during"), signed(admin, 1, now, &[], state)] {
            let answer = m.publish(&said, member).await.unwrap();
            assert_eq!(answer.message, BANNED_OR_MUTED_REFUSAL, "{state}");
            accepted(&a.publish(&said, admin).await.unwrap());
        }
        // Their own lists and settings stay, and they read.
        for kind in [3, 10002, 10050, 30078, 24133] {
            let kept = signed(member, kind, at, to_admin, "{}");
            accepted(&m.publish(&kept, member).await.unwrap());
        }
        let own = json!({"kinds": [10002], "authors": [member.pubkey()]});
        assert_eq!(m.query(own).await.unwrap().len(), 1);
        accepted(&a.publish(&sanction(lifted, at + 1), admin).await.unwrap());
        posts_until(&mut m, member, true).await;
        accepted(&m.publish(&wrap("after"), member).await.unwrap());
    }

    // A suspension or silence, by the admin routes: nothing is taken from the
    // member or from their connection, own lists included. They still read.
    let http = Http::new().unwrap();
    let base = url.replacen("ws://", "http://", 1);
    let set = |path: &str, body: Value| {
        let (http, url) = (&http, format!("{base}/api/admin/{path}"));
        async move {
            let answer = http.post_signed(admin, &url, &body).await.unwrap();
            assert_eq!(answer.status, 200, "{}", answer.body);
        }
    };
    let who = member.pubkey();
    for (path, on, off, why) in [
        (
            "suspend",
            json!({ "pubkey": who, "duration": "1d" }),
            json!({ "pubkey": who, "duration": "clear" }),
            "blocked: account suspended",
        ),
        (
            "silence",
            json!({ "pubkey": who, "silenced": true }),
            json!({ "pubkey": who, "silenced": false }),
            "blocked: account silenced (read-only)",
        ),
    ] {
        let wrap = |text: &str| {
            let to: &[&[&str]] = &[&["p", admin.pubkey()]];
            signed(&one_time, 1059, now_secs(), to, &format!("{path} {text}"))
        };
        accepted(&m.publish(&wrap("before"), member).await.unwrap());
        set(path, on).await;
        for kind in [
            0, 1, 3, 4, 5, 7, 40, 42, 1111, 1984, 6789, 10002, 10050, 20001, 24133, 30023, 30078,
            30301, 30302, 31402, 31923, 38000,
        ] {
            let said = signed(member, kind, now + 5, to_admin, "{}");
            let answer = m.publish(&said, member).await.unwrap();
            assert_eq!(answer.message, why, "{kind}");
            let answer = a.publish(&said, admin).await.unwrap();
            assert_eq!(answer.message, why, "{kind}, by another's connection");
        }
        for said in [wrap("during"), signed(admin, 1, now, &[], path)] {
            let answer = m.publish(&said, member).await.unwrap();
            assert_eq!(answer.message, why, "for another");
            accepted(&a.publish(&said, admin).await.unwrap());
        }
        let mut again = RelaySession::connect(url, member).await.unwrap();
        assert!(again.authenticated);
        let own = json!({"kinds": [10002], "authors": [who]});
        assert_eq!(again.query(own).await.unwrap().len(), 1);
        set(path, off).await;
        accepted(&m.publish(&wrap("after"), member).await.unwrap());
    }

    // Nor does a suspended or silenced admin change what others see by a request
    // that is no event. This is the only admin, so they can lift their own state.
    let channel = "c5".repeat(32);
    for (path, on, off, why) in [
        (
            "suspend",
            json!({ "pubkey": admin.pubkey(), "duration": "1d" }),
            json!({ "pubkey": admin.pubkey(), "duration": "clear" }),
            "blocked: account suspended",
        ),
        (
            "silence",
            json!({ "pubkey": admin.pubkey(), "silenced": true }),
            json!({ "pubkey": admin.pubkey(), "silenced": false }),
            "blocked: account silenced (read-only)",
        ),
    ] {
        for held in [false, true, false] {
            if held {
                set(path, on.clone()).await;
            }
            let undo = json!({
                "channel": channel, "op": "undo", "primary": "d5".repeat(32), "revision": 0,
            });
            a.send(json!(["TOPIC-GROUPS", "g", undo])).await.unwrap();
            let answer = until(&mut a, |m| m[0] == "CLOSED" && m[1] == "g").await;
            let said = answer.unwrap()[2].as_str().unwrap().to_string();
            assert_eq!(said == why, held, "{path}: {said}");

            let gone = json!({ "ids": ["e5".repeat(32)], "n": format!("{path} {held}") });
            let url = format!("{base}/api/admin/events/delete");
            let answer = http.post_signed(admin, &url, &gone).await.unwrap();
            assert_eq!(answer.status == 403, held, "{path}: {}", answer.body);
            assert_eq!(answer.body["error"] == why, held, "{}", answer.body);
            if held {
                set(path, off.clone()).await;
            } else {
                // The next round signs its requests in another second.
                tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            }
        }
    }

    // A consequential case needs the decider's reasons, a rule only the first
    // gate has. The member is also the registered agent that asks.
    let case = format!("handlers-{now}");
    let t: &[&[&str]] = &[&["d", &case], &["risk_tier", "critical"], &["title", "T"]];
    let content = r#"{"risk_tier":"critical","fields":{}}"#;
    let request = signed(member, 31402, now, t, content);
    accepted(&m.publish(&request, member).await.unwrap());
    let decide = |id: &Identity, reasoning: &str| {
        let body = json!({ "action": "approve", "reasoning": reasoning }).to_string();
        let t: &[&[&str]] = &[&["d", &case], &["e", &request.id]];
        signed(id, 31403, now + 1, t, &body)
    };
    let answer = a.publish(&decide(admin, ""), admin).await.unwrap();
    refused(&answer, "rationale");
    let long = "read the sources and agree with them";
    let answer = m.publish(&decide(member, long), member).await.unwrap();
    refused(&answer, "blocked");
    accepted(&a.publish(&decide(admin, long), admin).await.unwrap());
}

/// A card is written by its board's zone, and what is about a card is read by
/// it. The writer and the reader have the cohort of the zone `plain`; the member
/// only that of `other`.
async fn cards(url: &str, [admin, member, writer, reader]: [&Identity; 4]) {
    let now = now_secs();
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut m = RelaySession::connect(url, member).await.unwrap();
    let mut w = RelaySession::connect(url, writer).await.unwrap();

    let d = format!("board-{now}");
    let coord = format!("30301:{}:{d}", writer.pubkey());
    let board = |at: u64, zone: Option<&str>| {
        let t: &[&[&str]] = &[&["d", &d], &["title", "B"], &["col", "todo", "To do", "0"]];
        zoned(writer, 30301, at, t, zone)
    };
    accepted(&w.publish(&board(now, Some("plain")), writer).await.unwrap());

    let card = |id: &Identity, at: u64, zone: Option<&str>| {
        let t: &[&[&str]] = &[
            &["d", "card1"],
            &["a", &coord],
            &["title", "T"],
            &["s", "todo"],
        ];
        zoned(id, 30302, at, t, zone)
    };
    let first = card(writer, now, Some("plain"));
    accepted(&w.publish(&first, writer).await.unwrap());

    // The zone of the tag is the board's, for everyone.
    for zone in [None, Some("other")] {
        let later = card(member, now + 1, zone);
        let answer = m.publish(&later, member).await.unwrap();
        refused(&answer, "referenced event unknown");
        let later = card(admin, now + 1, zone);
        let answer = a.publish(&later, admin).await.unwrap();
        refused(&answer, "kanban_card_zone_mismatch");
        let answer = w.publish(&board(now + 1, zone), writer).await.unwrap();
        refused(&answer, "kanban_board_zone_fixed");
    }
    // To the member, who cannot read that zone, the board is not there, whatever
    // the tag; one that is not there is there for nobody.
    let later = card(member, now + 1, Some("plain"));
    let answer = m.publish(&later, member).await.unwrap();
    refused(&answer, "referenced event unknown");
    let gone = format!("30301:{}:gone", writer.pubkey());
    let t: &[&[&str]] = &[
        &["d", "lost"],
        &["a", &gone],
        &["title", "T"],
        &["s", "todo"],
    ];
    for zone in [None, Some("other"), Some("plain")] {
        for (session, who) in [(&mut m, member), (&mut a, admin), (&mut w, writer)] {
            let lost = zoned(who, 30302, now, t, zone);
            let answer = session.publish(&lost, who).await.unwrap();
            refused(&answer, "referenced event unknown");
        }
    }
    accepted(
        &a.publish(&card(admin, now + 1, Some("plain")), admin)
            .await
            .unwrap(),
    );
    accepted(
        &w.publish(&card(writer, now + 2, Some("plain")), writer)
            .await
            .unwrap(),
    );

    // Intents and requests carry the board's zone, and are read by it.
    let about = |id: &Identity, kind: u64, d: &str, p: &str, zone: Option<&str>| {
        let card = format!("30302:{}:card1", writer.pubkey());
        let t: &[&[&str]] = &[
            &["d", d],
            &["k", "30302"],
            &["a", &card],
            &["board", &coord],
            &["card_d", "card1"],
            &["target_col", "todo"],
            &["card_text", "digest"],
            &["p", p],
        ];
        zoned(id, kind, now, t, zone)
    };
    let request_d = format!("kanban-approval:{now}");
    for (kind, d) in [(38000, "intent"), (31402, request_d.as_str())] {
        let untagged = about(writer, kind, d, admin.pubkey(), None);
        let answer = w.publish(&untagged, writer).await.unwrap();
        refused(&answer, "kanban_reference_zone_mismatch");
        // A board its author cannot read, and one that is not there: one answer.
        let gone = format!("30301:{}:gone", writer.pubkey());
        let card = format!("30302:{}:gone", writer.pubkey());
        let t: &[&[&str]] = &[
            &["d", d],
            &["k", "30302"],
            &["a", &card],
            &["board", &gone],
            &["card_d", "gone"],
            &["target_col", "todo"],
            &["card_text", "digest"],
            &["p", admin.pubkey()],
        ];
        for zone in [None, Some("plain")] {
            let outside = about(member, kind, d, admin.pubkey(), zone);
            let answer = m.publish(&outside, member).await.unwrap();
            refused(&answer, "referenced event unknown");
            let absent = zoned(member, kind, now, t, zone);
            let answer = m.publish(&absent, member).await.unwrap();
            refused(&answer, "referenced event unknown");
            let absent = zoned(admin, kind, now, t, zone);
            let answer = a.publish(&absent, admin).await.unwrap();
            refused(&answer, "referenced event unknown");
        }
    }
    let to_admin = about(writer, 38000, "a", admin.pubkey(), Some("plain"));
    let to_member = about(writer, 38000, "m", member.pubkey(), Some("plain"));
    let request = about(writer, 31402, &request_d, member.pubkey(), Some("plain"));
    for event in [&to_admin, &to_member, &request] {
        accepted(&w.publish(event, writer).await.unwrap());
    }
    // The same three are asked for by everyone below, stored, counted and live.
    let everything = json!({
        "authors": [writer.pubkey()],
        "kinds": [30301, 30302, 31402, 38000],
    });
    let mut r = RelaySession::connect(url, reader).await.unwrap();
    let mut outside = RelaySession::open(url).await.unwrap();
    for (session, who, reads) in [
        (&mut a, "admin", 5),
        (&mut w, "writer", 5),
        (&mut r, "reader", 5),
        // The intent addressed to it, and nothing else of the board.
        (&mut m, "member", 1),
        (&mut outside, "not signed in", 0),
    ] {
        let read = session.query(everything.clone()).await.unwrap();
        assert_eq!(read.len(), reads, "{who}");
        for event in [&to_admin, &to_member, &request] {
            let expected = reads == 5 || (reads == 1 && event.id == to_member.id);
            assert_eq!(read.iter().any(|e| e.id == event.id), expected, "{who}");
        }
        session
            .send(json!(["COUNT", "n", everything]))
            .await
            .unwrap();
        let answer = until(session, |m| m[0] == "COUNT" && m[1] == "n").await;
        assert_eq!(answer.unwrap()[2]["count"], reads, "{who}");
        let live =
            json!({ "authors": [writer.pubkey(), admin.pubkey()], "since": now, "limit": 0 });
        session.send(json!(["REQ", "live", live])).await.unwrap();
        until(session, |m| m[0] == "EOSE" && m[1] == "live")
            .await
            .unwrap();
    }
    // An intent about the board, and a decision signed with its case and request
    // alone, which is read as the request is: live, then stored.
    let later = about(writer, 38000, "later", admin.pubkey(), Some("plain"));
    accepted(&w.publish(&later, writer).await.unwrap());
    let bare: &[&[&str]] = &[&["d", &request_d], &["e", &request.id]];
    let body = json!({ "action": "reject", "reasoning": "not this one, and here is why" });
    let decision = signed(admin, 31403, now + 1, bare, &body.to_string());
    accepted(&a.publish(&decision, admin).await.unwrap());
    let note = signed(writer, 1, now, &[], "to everyone");
    accepted(&w.publish(&note, writer).await.unwrap());
    // Each hears them in this order, so the note first means neither was sent.
    for (session, who, hears) in [
        (&mut r, "reader", vec![&later, &decision, &note]),
        (&mut m, "member", vec![&note]),
        (&mut outside, "not signed in", vec![&note]),
    ] {
        for event in hears {
            let next = until(session, |m| m[0] == "EVENT" && m[1] == "live").await;
            assert_eq!(next.unwrap()[2]["id"], event.id.as_str(), "{who}");
        }
        let ask = json!({ "ids": [decision.id] });
        let read = session.query(ask).await.unwrap().len();
        assert_eq!(read, usize::from(who == "reader"), "{who}");
    }
}

/// The key a script passed in `var`, as the clients' builders sign with it.
fn signer(var: &str) -> PrfSigner {
    let bytes = hex::decode(std::env::var(var).unwrap().trim()).unwrap();
    let secret = nostr_bbs_core::SecretKey::from_bytes(bytes.try_into().unwrap()).unwrap();
    let public = secret.public_key();
    PrfSigner::new(nostr_bbs_core::Keypair { secret, public })
}

/// A kanban approval request is stored in the form the shared builder gives it,
/// with or without a zone and an agent's result. In one no approver could sign
/// for it is refused, whoever sends it, while the approval gate is `enforce`, and
/// not refused for that while it is `warn`.
async fn requests(url: &str, admin: &Identity, writer: &Identity, enforce: bool) {
    let now = now_secs();
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut w = RelaySession::connect(url, writer).await.unwrap();
    let by_writer = signer("RELAY_WRITER_SK");
    assert_eq!(by_writer.public_key(), writer.pubkey());
    let mut good = None;
    for zone in [None, Some("plain")] {
        let d = format!("requests-{now}-{}", zone.unwrap_or("none"));
        let coord = format!("30301:{}:{d}", writer.pubkey());
        let t: &[&[&str]] = &[&["d", &d], &["title", "B"], &["col", "done", "Done", "0"]];
        let board = zoned(writer, 30301, now, t, zone);
        accepted(&w.publish(&board, writer).await.unwrap());
        let t: &[&[&str]] = &[&["d", &d], &["a", &coord], &["title", "T"], &["s", "done"]];
        let stored = zoned(writer, 30302, now, t, zone);
        accepted(&w.publish(&stored, writer).await.unwrap());

        let card = KanbanCard::from_event(&stored).unwrap();
        assert_eq!(card.zone.as_deref(), zone);
        let request = create_card_approval_request_signer(&by_writer, &card, "done", "")
            .await
            .unwrap();
        accepted(&w.publish(&request, writer).await.unwrap());
        // A client that had no answer sends it again as a newer version.
        let again = UnsignedEvent {
            pubkey: request.pubkey.clone(),
            created_at: request.created_at + 1,
            kind: request.kind,
            tags: request.tags.clone(),
            content: request.content.clone(),
        };
        let again = writer.sign(again).unwrap();
        accepted(&w.publish(&again, writer).await.unwrap());
        let case = nostr_bbs_core::governance::extract_d_tag(&request.tags).unwrap();
        let ask = json!({ "kinds": [31402], "#d": [case] });
        let held = w.query(ask).await.unwrap();
        assert_eq!(held.len(), 1, "one request: {held:?}");
        assert_eq!(held[0].id, again.id);

        // An agent's result, as an agent's own builder makes it.
        let result = format!("https://example.org/result.md#sha256={}", "ab".repeat(32));
        let with_result = create_card_result_approval_request_signer(
            &by_writer,
            &stored,
            "done",
            &PinnedRef::parse(&result).unwrap(),
            &RunRef::parse("https://example.org/runs/1").unwrap(),
            "a note",
        )
        .await
        .unwrap();
        accepted(&w.publish(&with_result, writer).await.unwrap());
        good = Some(with_result);
    }

    let good = good.unwrap();
    let no_d = format!("30301:{}:", writer.pubkey());
    type Change = Box<dyn Fn(&mut Vec<Vec<String>>)>;
    let set = |name: &'static str, value: &str| -> Change {
        let value = value.to_string();
        Box::new(move |tags| tags.iter_mut().find(|t| t[0] == name).unwrap()[1] = value.clone())
    };
    let add = |tag: &[&str]| -> Change {
        let tag: Vec<String> = tag.iter().map(|p| p.to_string()).collect();
        Box::new(move |tags| tags.push(tag.clone()))
    };
    let first = |tag: &[&str]| -> Change {
        let tag: Vec<String> = tag.iter().map(|p| p.to_string()).collect();
        Box::new(move |tags| tags.insert(0, tag.clone()))
    };
    let drop =
        |name: &'static str| -> Change { Box::new(move |tags| tags.retain(|t| t[0] != name)) };
    let cases: Vec<(&str, Change)> = vec![
        ("kanban_request_unclear_tag", add(&["target_col", "done"])),
        ("kanban_request_unclear_tag", first(&["k", "1"])),
        ("kanban_request_unclear_tag", set("target_col", "")),
        ("kanban_request_unclear_tag", set("zone", "")),
        ("kanban_request_missing_tag", drop("target_col")),
        ("kanban_request_missing_tag", drop("card_text")),
        ("kanban_request_other_case", set("a", "elsewhere")),
        ("kanban_request_other_case", add(&["panel", "p"])),
        ("kanban_request_bad_board", set("board", "elsewhere")),
        ("kanban_request_bad_board", set("board", "30301::")),
        ("kanban_request_bad_board", set("board", "30301::x")),
        ("kanban_request_bad_board", set("board", &no_d)),
    ];
    for (n, (why, change)) in cases.into_iter().enumerate() {
        for (session, who) in [(&mut w, writer), (&mut a, admin)] {
            let mut tags = good.tags.clone();
            tags[0][1] = format!("kanban-approval:form-{now}-{n}-{}", who.pubkey());
            change(&mut tags);
            let request = who
                .sign(UnsignedEvent {
                    pubkey: who.pubkey().to_string(),
                    created_at: now,
                    kind: 31402,
                    tags,
                    content: good.content.clone(),
                })
                .unwrap();
            let answer = session.publish(&request, who).await.unwrap();
            if enforce {
                refused(&answer, why);
            } else if why == "kanban_request_missing_tag" {
                accepted(&answer);
            } else {
                // The rule on a board's zone may still refuse it.
                assert!(!answer.message.contains("kanban_request_"), "{answer:?}");
            }
            let ask = json!({ "ids": [request.id] });
            let stored = session.query(ask).await.unwrap().len();
            assert_eq!(stored, usize::from(answer.accepted), "{why}");
        }
    }
}

/// Against a worker whose approval gate is `warn`: a request without the card's
/// text, as clients from before that tag send it, is stored, and no other form is
/// refused by the same rule. The script reads the log afterwards.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_request_no_approver_could_sign_for_is_stored_while_the_gate_warns() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let writer = Identity::from_env("RELAY_WRITER_SK").unwrap();
    let reader = Identity::from_env("RELAY_READER_SK").unwrap();
    on_one_thread(async {
        requests(&url, &admin, &writer, false).await;
        asked_again(&url, [&admin, &writer, &reader], false).await;
    });
}

/// A client that had no answer sends its request again as a newer version under
/// the same `d`: which of the two the case holds, what a decision on the other
/// is worth, and who may do it. `signed_at` counts from a time in the past, so
/// that no two versions share a second.
async fn asked_again(url: &str, [admin, writer, reader]: [&Identity; 3], enforce: bool) {
    let start = now_secs() - 1000;
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut w = RelaySession::connect(url, writer).await.unwrap();
    let mut r = RelaySession::connect(url, reader).await.unwrap();
    let by_admin = signer("RELAY_ADMIN_SK");
    let board_d = format!("again-{}-{enforce}", now_secs());
    let coord = format!("30301:{}:{board_d}", writer.pubkey());
    let cols: &[&[&str]] = &[
        &["d", &board_d],
        &["title", "B"],
        &["col", "todo", "To do", "0"],
        &["col", "done", "Done", "1"],
        &["col", "shipped", "Shipped", "2"],
        &["approval_col", "done"],
        &["approval_col", "shipped"],
    ];
    let board = zoned(writer, 30301, start, cols, Some("plain"));
    accepted(&w.publish(&board, writer).await.unwrap());
    // Version `at` of a card, in `col`, waiting for `request` if it names one.
    // Both gate modes run against one database, so each has cards of its own.
    let card = |d: &str, at: u64, col: &str, text: &str, request: Option<&str>| {
        let d = format!("{board_d}-{d}");
        let mut t = vec![
            vec!["d", d.as_str()],
            vec!["a", &coord],
            vec!["title", "T"],
            vec!["s", col],
            vec!["zone", "plain"],
        ];
        t.extend(request.map(|id| vec!["pending_move", "done", id]));
        let t: Vec<&[&str]> = t.iter().map(Vec::as_slice).collect();
        signed(writer, 30302, start + at, &t, text)
    };
    // The same request, by `who`, as signed at `at`.
    let version = |of: &NostrEvent, who: &Identity, at: u64| {
        who.sign(UnsignedEvent {
            pubkey: who.pubkey().to_string(),
            created_at: at,
            kind: of.kind,
            tags: of.tags.clone(),
            content: of.content.clone(),
        })
        .unwrap()
    };
    async fn approve(by: &PrfSigner, request: &NostrEvent) -> NostrEvent {
        let why = Some("read the card and agree with the move");
        create_card_approval_response_with_reasoning_signer(by, request, true, why)
            .await
            .unwrap()
    }
    let held = |request: &NostrEvent| {
        let d = nostr_bbs_core::governance::extract_d_tag(&request.tags).unwrap();
        json!({ "kinds": [31402], "#d": [d] })
    };
    // What the gate says of a move it would not let pass: `warn` only logs it.
    let gated = |answer: &Ok_, why: &str| {
        if enforce {
            refused(answer, why);
        } else {
            accepted(answer);
        }
    };

    // The first version was stored, though its sender never heard so.
    let stored = card("one", 0, "todo", "text", None);
    accepted(&w.publish(&stored, writer).await.unwrap());
    let shown = KanbanCard::from_event(&stored).unwrap();
    let request =
        create_card_approval_request_signer(&signer("RELAY_WRITER_SK"), &shown, "done", "")
            .await
            .unwrap();
    let first = version(&request, writer, start + 10);
    accepted(&w.publish(&first, writer).await.unwrap());

    // Nobody else can replace it, nor can a version of the same second or older.
    let theirs = version(&request, reader, start + 11);
    let answer = r.publish(&theirs, reader).await.unwrap();
    refused(&answer, "case_held_by_another_request");
    let mut same_second = first.clone();
    same_second.content = r#"{"fields":{},"reasoning":"other"}"#.into();
    for at in [10, 9] {
        let other = version(&same_second, writer, start + at);
        let answer = w.publish(&other, writer).await.unwrap();
        refused(&answer, "case_held_by_another_request");
    }
    let now_held = a.query(held(&first)).await.unwrap();
    assert_eq!(now_held.len(), 1, "{now_held:?}");
    assert_eq!(now_held[0].id, first.id);

    // Sent again, it takes the place of the first, also when that comes late.
    let second = version(&request, writer, start + 11);
    accepted(&w.publish(&second, writer).await.unwrap());
    let answer = w.publish(&first, writer).await.unwrap();
    refused(&answer, "case_held_by_another_request");
    let now_held = a.query(held(&first)).await.unwrap();
    assert_eq!(now_held.len(), 1, "{now_held:?}");
    assert_eq!(now_held[0].id, second.id);

    // An approval signed for the first is refused and not stored, and a card
    // that names the first goes nowhere.
    let stale = approve(&by_admin, &first).await;
    let answer = a.publish(&stale, admin).await.unwrap();
    refused(&answer, "decision_request_not_case_request");
    let ask = json!({ "ids": [stale.id] });
    assert!(a.query(ask).await.unwrap().is_empty());
    if enforce {
        let names_first = card("one", 20, "todo", "text", Some(&first.id));
        accepted(&w.publish(&names_first, writer).await.unwrap());
        let moved = card("one", 21, "done", "text", None);
        let answer = w.publish(&moved, writer).await.unwrap();
        refused(&answer, "kanban_approval_request_missing");
    }

    // The one that is held can be approved, for its text, once.
    let names_second = card("one", 22, "todo", "text", Some(&second.id));
    accepted(&w.publish(&names_second, writer).await.unwrap());
    let good = approve(&by_admin, &second).await;
    accepted(&a.publish(&good, admin).await.unwrap());
    if enforce {
        let moved = card("one", 23, "done", "other text", None);
        let answer = w.publish(&moved, writer).await.unwrap();
        refused(&answer, "kanban_approval_text_changed");
    }
    let moved = card("one", 24, "done", "text", None);
    accepted(&w.publish(&moved, writer).await.unwrap());

    // Approved before it was sent again: the second is refused, and the approval
    // is for a card that names the first, and for no other card.
    let stored = card("two", 0, "todo", "text", None);
    accepted(&w.publish(&stored, writer).await.unwrap());
    let shown = KanbanCard::from_event(&stored).unwrap();
    let request =
        create_card_approval_request_signer(&signer("RELAY_WRITER_SK"), &shown, "done", "")
            .await
            .unwrap();
    let first = version(&request, writer, start + 10);
    accepted(&w.publish(&first, writer).await.unwrap());
    accepted(
        &a.publish(&approve(&by_admin, &first).await, admin)
            .await
            .unwrap(),
    );
    let second = version(&request, writer, start + 11);
    let answer = w.publish(&second, writer).await.unwrap();
    refused(&answer, "case_held_by_another_request");
    accepted(
        &w.publish(&card("three", 0, "todo", "text", Some(&first.id)), writer)
            .await
            .unwrap(),
    );
    let answer = w
        .publish(&card("three", 1, "done", "text", None), writer)
        .await
        .unwrap();
    gated(&answer, "kanban_approval_card_mismatch");
    accepted(
        &w.publish(&card("two", 20, "todo", "text", Some(&second.id)), writer)
            .await
            .unwrap(),
    );
    if enforce {
        let answer = w
            .publish(&card("two", 21, "done", "text", None), writer)
            .await
            .unwrap();
        refused(&answer, "kanban_approval_request_missing");
    }
    accepted(
        &w.publish(&card("two", 22, "todo", "text", Some(&first.id)), writer)
            .await
            .unwrap(),
    );
    let moved = card("two", 23, "done", "text", None);
    accepted(&w.publish(&moved, writer).await.unwrap());

    // Under the `d` of an undecided request its author can also send one for
    // another text or column. An approval of the first is then worth nothing, and
    // one of the second does not cover what the first asked for.
    for (n, text, column, why) in [
        (0, "other text", "done", "kanban_approval_text_changed"),
        (1, "text", "shipped", "kanban_approval_column_mismatch"),
    ] {
        let name = format!("swapped-{n}");
        let stored = card(&name, 0, "todo", "text", None);
        accepted(&w.publish(&stored, writer).await.unwrap());
        let shown = KanbanCard::from_event(&stored).unwrap();
        let by_writer = signer("RELAY_WRITER_SK");
        let request = create_card_approval_request_signer(&by_writer, &shown, "done", "")
            .await
            .unwrap();
        let first = version(&request, writer, start + 10);
        accepted(&w.publish(&first, writer).await.unwrap());
        let changed = KanbanCard::from_event(&card(&name, 0, "todo", text, None)).unwrap();
        let mut other = create_card_approval_request_signer(&by_writer, &changed, column, "")
            .await
            .unwrap();
        let d = |e: &NostrEvent| e.tags.iter().position(|t| t[0] == "d").unwrap();
        let at = d(&other);
        other.tags[at] = first.tags[d(&first)].clone();
        let second = version(&other, writer, start + 11);
        accepted(&w.publish(&second, writer).await.unwrap());
        let now_held = a.query(held(&first)).await.unwrap();
        assert_eq!(now_held.len(), 1, "{now_held:?}");
        assert_eq!(now_held[0].id, second.id);

        let stale = approve(&by_admin, &first).await;
        let answer = a.publish(&stale, admin).await.unwrap();
        refused(&answer, "decision_request_not_case_request");
        assert!(a
            .query(json!({ "ids": [stale.id] }))
            .await
            .unwrap()
            .is_empty());
        accepted(
            &a.publish(&approve(&by_admin, &second).await, admin)
                .await
                .unwrap(),
        );
        if !enforce {
            continue; // The first of these moves would be stored.
        }
        let moves = [
            (20, &first, "kanban_approval_request_missing"),
            (22, &second, why),
        ];
        for (at, request, why) in moves {
            let waiting = card(&name, at, "todo", "text", Some(&request.id));
            accepted(&w.publish(&waiting, writer).await.unwrap());
            let moved = card(&name, at + 1, "done", "text", None);
            refused(&w.publish(&moved, writer).await.unwrap(), why);
        }
    }
}

/// Boards stored before the rule on empty zones, which the script puts straight
/// into the database: how each is settled, as the runbook says.
async fn stored_empty_zones(url: &str, admin: &Identity, member: &Identity) {
    let now = now_secs();
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut m = RelaySession::connect(url, member).await.unwrap();
    let board = |who: &Identity, d: &str, at: u64| {
        let t: &[&[&str]] = &[&["d", d], &["title", "B"], &["col", "todo", "To do", "0"]];
        zoned(who, 30301, at, t, Some("other"))
    };
    let card = |who: &Identity, owner: &Identity, d: &str, at: u64| {
        let coord = format!("30301:{}:{d}", owner.pubkey());
        let t: &[&[&str]] = &[&["d", d], &["a", &coord], &["title", "T"], &["s", "todo"]];
        zoned(who, 30302, at, t, Some("other"))
    };
    async fn id_of(s: &mut RelaySession, owner: &Identity, d: &str) -> Option<String> {
        let ask = json!({ "kinds": [30301], "authors": [owner.pubkey()], "#d": [d] });
        let mut found = s.query(ask).await.unwrap();
        assert!(found.len() < 2, "{found:?}");
        found.pop().map(|e| e.id)
    }
    // The relay removes the row just after its `OK` to the deletion.
    async fn gone_soon(s: &mut RelaySession, owner: &Identity, d: &str) {
        let start = std::time::Instant::now();
        while id_of(s, owner, d).await.is_some() {
            assert!(start.elapsed().as_secs() < 20, "{d} is still there");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    // Until its board is settled, a card on it is refused, to an admin too.
    for (owner, d) in [
        (admin, "old-admin"),
        (member, "old-own"),
        (member, "old-gone"),
    ] {
        assert!(id_of(&mut a, owner, d).await.is_some(), "{d}");
        let answer = a.publish(&card(admin, owner, d, now), admin).await.unwrap();
        refused(&answer, "kanban_card_zone_mismatch");
    }

    // An admin's own: published again.
    let new = board(admin, "old-admin", now);
    accepted(&a.publish(&new, admin).await.unwrap());
    assert_eq!(id_of(&mut a, admin, "old-admin").await, Some(new.id));

    // A member's own: deleted by id, then published again.
    let new = board(member, "old-own", now);
    refused(
        &m.publish(&new, member).await.unwrap(),
        "kanban_board_zone_fixed",
    );
    let old = id_of(&mut m, member, "old-own").await.unwrap();
    let gone = signed(member, 5, now, &[&["e", &old]], "");
    accepted(&m.publish(&gone, member).await.unwrap());
    gone_soon(&mut m, member, "old-own").await;
    accepted(&m.publish(&new, member).await.unwrap());

    // A member's, by an admin.
    let old = id_of(&mut a, member, "old-gone").await.unwrap();
    let gone = signed(admin, 5, now, &[&["e", &old]], "");
    accepted(&a.publish(&gone, admin).await.unwrap());
    gone_soon(&mut a, member, "old-gone").await;

    // And the cards of the settled boards can be written.
    for (owner, d) in [(admin, "old-admin"), (member, "old-own")] {
        let answer = m
            .publish(&card(member, owner, d, now), member)
            .await
            .unwrap();
        accepted(&answer);
    }
}

/// A board or card whose zone tag names no zone is not stored, whoever signs.
async fn empty_zones(url: &str, admin: &Identity, member: &Identity) {
    let now = now_secs();
    for who in [admin, member] {
        let mut session = RelaySession::connect(url, who).await.unwrap();
        for (n, zone) in [&["zone", ""][..], &["zone"][..]].into_iter().enumerate() {
            let d = format!("no-zone-{now}-{n}");
            let coord = format!("30301:{}:{d}", who.pubkey());
            let board: &[&[&str]] = &[
                &["d", &d],
                &["title", "B"],
                &["col", "todo", "To do", "0"],
                zone,
            ];
            let card: &[&[&str]] = &[
                &["d", &d],
                &["a", &coord],
                &["title", "T"],
                &["s", "todo"],
                zone,
            ];
            for (kind, tags) in [(30301, board), (30302, card)] {
                let event = signed(who, kind, now, tags, "");
                let answer = session.publish(&event, who).await.unwrap();
                refused(&answer, "kanban_zone_empty");
            }
        }
    }
}

/// The next message `wanted`, passing over the others.
async fn until(
    session: &mut RelaySession,
    wanted: impl Fn(&[Value]) -> bool,
) -> Option<Vec<Value>> {
    let limit = std::time::Duration::from_secs(20);
    tokio::time::timeout(limit, async {
        loop {
            let message = session.recv().await.unwrap()?;
            if wanted(&message) {
                return Some(message);
            }
        }
    })
    .await
    .expect("no such message")
}

/// The information document names the revision of the governance contract.
async fn document(base: &str) {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../contracts/governance/v1/manifest.json"
    ))
    .unwrap();
    let info = Http::new().unwrap().nip11(base).await.unwrap();
    let surface = &info.body["nostr_bbs"]["agent_control_surface"];
    assert_eq!(
        surface["contract_revision"], manifest["revision"],
        "{surface}"
    );
}

/// Two moderators remove one decision, each from a report of their own. The
/// first removal stands, and the other is told so: at the same moment, where
/// both have read the decision before either removes it, and afterwards. Which
/// of the two a pair of requests meets is a race, so there are several pairs.
async fn removals(url: &str, base: &str, admin: &Identity, member: &Identity) {
    let http = Http::new().unwrap();
    let mut a = RelaySession::connect(url, admin).await.unwrap();
    let mut m = RelaySession::connect(url, member).await.unwrap();
    for n in 0..5 {
        let now = now_secs();
        let case = format!("removed-{now}-{n}");
        let t: &[&[&str]] = &[&["d", &case], &["risk_tier", "low"], &["title", "T"]];
        let request = signed(member, 31402, now, t, r#"{"risk_tier":"low","fields":{}}"#);
        accepted(&m.publish(&request, member).await.unwrap());
        let body = json!({ "action": "approve", "reasoning": "read it and agree with it" });
        let t: &[&[&str]] = &[&["d", &case], &["e", &request.id]];
        let decision = signed(admin, 31403, now + 1, t, &body.to_string());
        accepted(&a.publish(&decision, admin).await.unwrap());
        for report in 0..3 {
            let t: &[&[&str]] = &[&["e", &decision.id], &["p", admin.pubkey()]];
            let report = signed(admin, 1984, now, t, &format!("report {report}"));
            accepted(&a.publish(&report, admin).await.unwrap());
        }

        // A report is filed just after its `OK`.
        let start = std::time::Instant::now();
        let mut look = 0;
        let ids: Vec<u64> = loop {
            look += 1;
            let list = format!("{base}/api/reports?status=pending&limit=200&n={n}-{look}");
            let answer = http.get_signed(admin, &list).await.unwrap();
            assert_eq!(answer.status, 200, "{}", answer.body);
            let reports = answer.body["reports"].as_array().unwrap();
            let ours = reports
                .iter()
                .filter(|r| r["reportedEventId"] == decision.id.as_str());
            let ids: Vec<u64> = ours.map(|r| r["id"].as_u64().unwrap()).collect();
            if ids.len() == 3 {
                break ids;
            }
            assert!(start.elapsed().as_secs() < 20, "{} reports", ids.len());
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        };
        let t: &[&[&str]] = &[&["e", &decision.id], &["action", "remove-content"]];
        let attestation = signed(admin, 30914, now, t, "");
        let resolve = |id: u64| {
            let body = json!({
                "report_id": id, "resolution": "delete", "moderation_action": attestation,
            });
            let (http, url) = (&http, format!("{base}/api/reports/resolve"));
            async move { http.post_signed(admin, &url, &body).await.unwrap() }
        };
        let (one, two) = tokio::join!(resolve(ids[0]), resolve(ids[1]));
        let three = resolve(ids[2]).await;
        let mut second = Vec::new();
        for answer in [&one, &two, &three] {
            assert_eq!(answer.status, 200, "{}", answer.body);
            second.push(answer.body["alreadyRemoved"] == true);
        }
        assert!(second[0] != second[1], "{} {}", one.body, two.body);
        assert!(second[2], "{}", three.body);
    }
}

async fn routes(base: &str, admin: &Identity, member: &Identity) {
    let http = Http::new().unwrap();
    // Two equal requests in one second carry the same signed token, and the
    // second is refused as a replay, so each body here is numbered.
    let sent = std::cell::Cell::new(0);
    let post = |path: &'static str, mut body: Value| {
        let http = &http;
        sent.set(sent.get() + 1);
        body["n"] = json!(sent.get());
        async move {
            let url = format!("{base}{path}");
            http.post_signed(admin, &url, &body).await.unwrap()
        }
    };
    let nobody = "0f".repeat(32);

    // Nobody has this key: say so, and never "done".
    let suspend = json!({ "pubkey": nobody, "duration": "1d" });
    let silence = json!({ "pubkey": nobody, "silenced": true });
    for (path, body) in [
        ("/api/admin/suspend", suspend),
        ("/api/admin/silence", silence),
        (
            "/api/admin/notes",
            json!({ "pubkey": nobody, "notes": "n" }),
        ),
        ("/api/admin/user/delete", json!({ "pubkey": nobody })),
    ] {
        let answer = post(path, body).await;
        assert_eq!(answer.status, 404, "{path}: {}", answer.body);
        assert_eq!(answer.body["pubkey"], nobody.as_str(), "{path}");
    }

    // Notes are found whatever the spelling of the key in the path.
    let body = json!({ "pubkey": member.pubkey(), "notes": "met in person" });
    assert_eq!(post("/api/admin/notes", body).await.status, 200);
    for key in [member.pubkey().to_string(), member.pubkey().to_uppercase()] {
        let url = format!("{base}/api/admin/notes/{key}");
        let read = http.get_signed(admin, &url).await.unwrap();
        assert_eq!(read.status, 200, "{}", read.body);
        let text = read.body.to_string();
        assert!(text.contains("met in person"), "{text}");
    }

    // Epochs: encrypted zones only, and nothing written unless asked.
    let path = "/api/admin/zone-rotation/record";
    let record = |zone: &str, apply: bool| {
        let epoch = json!({ "epoch": 1, "pubkey": "ab".repeat(32) });
        json!({ "zone": zone, "epochs": [epoch], "apply": apply })
    };
    for zone in ["plain", "missing"] {
        let answer = post(path, record(zone, true)).await;
        assert_eq!(answer.status, 400, "{zone}: {}", answer.body);
    }
    for (apply, already) in [(false, 0), (true, 0), (false, 1)] {
        let answer = post(path, record("sealed", apply)).await;
        assert_eq!(answer.status, 200, "{}", answer.body);
        assert_eq!(answer.body["applied"], apply);
        let known = answer.body["already_registered"].as_array().unwrap().len();
        assert_eq!(known, already, "{}", answer.body);
    }

    sanctioned_admins(base, admin, member).await;

    // Last: the member is gone, and a second delete says so.
    let gone = json!({ "pubkey": member.pubkey() });
    let path = "/api/admin/user/delete";
    assert_eq!(post(path, gone.clone()).await.status, 200);
    assert_eq!(post(path, gone).await.status, 404);
}

/// With a second admin, one who is suspended or silenced is refused every request
/// that writes, the lifting of their own state too, until no admin is in good
/// standing. `other` is an admin only meanwhile.
async fn sanctioned_admins(base: &str, admin: &Identity, other: &Identity) {
    let http = Http::new().unwrap();
    // As in `routes`: no two requests carry the same token.
    let sent = std::cell::Cell::new(0);
    let post = |who: &'static str, path: &'static str, mut body: Value| {
        let http = &http;
        sent.set(sent.get() + 1);
        body["n"] = json!(format!("s{}", sent.get()));
        let signer = if who == "admin" { admin } else { other };
        async move {
            let url = format!("{base}{path}");
            let answer = http.post_signed(signer, &url, &body).await.unwrap();
            (answer.status, answer.body["error"].clone())
        }
    };
    let (one, two) = (admin.pubkey(), other.pubkey());
    let flag = |key: &str, on: bool| json!({ "pubkey": key, "is_admin": on });
    let set = "/api/whitelist/set-admin";
    assert_eq!(post("admin", set, flag(two, true)).await.0, 200);

    let suspend = |key: &str, on: bool| {
        let duration = if on { "1d" } else { "clear" };
        json!({ "pubkey": key, "duration": duration })
    };
    let silence = |key: &str, on: bool| json!({ "pubkey": key, "silenced": on });
    let (suspending, silencing) = ("/api/admin/suspend", "/api/admin/silence");
    for (path, state, why) in [
        (
            suspending,
            &suspend as &dyn Fn(&str, bool) -> Value,
            "blocked: account suspended",
        ),
        (silencing, &silence, "blocked: account silenced (read-only)"),
    ] {
        assert_eq!(post("other", path, state(one, true)).await.0, 200);
        let stranger = "0e".repeat(32);
        for (route, body) in [
            (suspending, suspend(two, true)),
            (suspending, suspend(one, false)),
            (silencing, silence(two, true)),
            (silencing, silence(one, false)),
            (set, flag(two, false)),
            (set, flag(&stranger, true)),
            ("/api/whitelist/add", json!({ "pubkey": stranger })),
            (
                "/api/whitelist/update-cohorts",
                json!({ "pubkey": two, "remove": ["plain"] }),
            ),
            ("/api/admin/notes", json!({ "pubkey": two, "notes": "n" })),
            ("/api/admin/user/delete", json!({ "pubkey": two })),
            ("/api/admin/profiles/backfill", json!({})),
            ("/api/admin/zone-rotation/dismiss", json!({})),
            ("/api/admin/zone-rotation/record", json!({})),
        ] {
            let refused = post("admin", route, body.clone()).await;
            assert_eq!(refused, (403, json!(why)), "{route} {body}");
        }
        // Nor do they read what is written about members.
        let notes = format!("/api/admin/notes/{two}");
        for route in [notes.as_str(), "/api/admin/audit-log", "/api/reports"] {
            sent.set(sent.get() + 1);
            let url = format!("{base}{route}?n={}", sent.get());
            let refused = http.get_signed(admin, &url).await.unwrap();
            assert_eq!(refused.status, 403, "{route}");
            assert_eq!(refused.body["error"], why, "{route}");
            let read = http.get_signed(other, &url).await.unwrap();
            assert_eq!(read.status, 200, "{route}: {}", read.body);
        }
        // Both now: each lifts their own state, and not the other's.
        assert_eq!(post("other", path, state(two, true)).await.0, 200);
        assert_eq!(post("admin", path, state(two, false)).await.0, 403);
        assert_eq!(post("other", path, state(one, false)).await.0, 403);
        assert_eq!(post("other", path, state(two, false)).await.0, 200);
        // One is in good standing again, so the other waits for them.
        assert_eq!(post("admin", path, state(one, false)).await.0, 403);
        assert_eq!(post("other", path, state(one, false)).await.0, 200);
    }
    assert_eq!(post("admin", set, flag(two, false)).await.0, 200);
}

/// A member's card straight into an approval column, and a deletion that would
/// show an older version there: refused while the approval gate is `enforce`,
/// stored while it is `warn`. The script reads the log afterwards.
fn moves_without_an_approval(enforce: bool) {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let writer = Identity::from_env("RELAY_WRITER_SK").unwrap();
    on_one_thread(async {
        let now = now_secs();
        let mut a = RelaySession::connect(&url, &admin).await.unwrap();
        let mut w = RelaySession::connect(&url, &writer).await.unwrap();
        let d = format!("moves-{now}-{enforce}");
        let coord = format!("30301:{}:{d}", admin.pubkey());
        let board: &[&[&str]] = &[
            &["d", &d],
            &["title", "B"],
            &["col", "todo", "To do", "0"],
            &["col", "done", "Done", "1"],
            &["approval_col", "done"],
        ];
        let board = zoned(&admin, 30301, now - 10, board, Some("plain"));
        accepted(&a.publish(&board, &admin).await.unwrap());
        let card = |who: &Identity, at: u64, d: &str, column: &str| {
            let t: &[&[&str]] = &[&["d", d], &["a", &coord], &["title", "T"], &["s", column]];
            zoned(who, 30302, at, t, Some("plain"))
        };
        let judged = |answer: &Ok_, why: &str| {
            if enforce {
                refused(answer, why);
            } else {
                accepted(answer);
            }
        };

        let entry = card(&writer, now - 9, &format!("{d}-new"), "done");
        let answer = w.publish(&entry, &writer).await.unwrap();
        judged(&answer, "kanban_approval_missing");

        let older = card(&admin, now - 8, &d, "done");
        accepted(&a.publish(&older, &admin).await.unwrap());
        let newer = card(&writer, now - 7, &d, "todo");
        accepted(&w.publish(&newer, &writer).await.unwrap());
        let deletion = signed(&writer, 5, now - 6, &[&["e", &newer.id]], "");
        let answer = w.publish(&deletion, &writer).await.unwrap();
        judged(&answer, "kanban_approval_deletion_entry");
    });
}

#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_move_without_an_approval_is_refused_while_the_gate_enforces() {
    moves_without_an_approval(true);
}

#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_move_without_an_approval_is_stored_while_the_gate_warns() {
    moves_without_an_approval(false);
}

/// The original id of the encrypted post the script stored.
fn sealed_original() -> String {
    std::env::var("RELAY_SEALED_ORIGINAL").unwrap()
}

/// A readable reaction, comment or report on each of `targets`.
fn about(who: &Identity, kind: u64, targets: &[&str]) -> NostrEvent {
    let author = "a".repeat(64);
    let mut tags: Vec<[&str; 2]> = targets.iter().map(|id| ["e", *id]).collect();
    tags.push(["p", &author]);
    let tags: Vec<&[&str]> = tags.iter().map(|t| &t[..]).collect();
    signed(who, kind, now_secs(), &tags, "+")
}

/// The script dropped the indexes the encrypted-post lookups name. Whoever
/// deletes, reacts, comments or reports is told to try again, admins included:
/// an accepted deletion would leave the encrypted copy behind, and an accepted
/// comment would be readable text about an encrypted post.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn what_needs_an_encrypted_post_is_refused_while_an_index_is_missing() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let writer = Identity::from_env("RELAY_WRITER_SK").unwrap();
    let original = sealed_original();
    on_one_thread(async {
        for who in [&admin, &writer] {
            let mut session = RelaySession::connect(&url, who).await.unwrap();
            let deletion = signed(who, 5, now_secs(), &[&["e", &original]], "");
            let answer = session.publish(&deletion, who).await.unwrap();
            refused(&answer, "could not check deletion targets, try again");
            // Twice: the second answer comes from the relay's memo.
            for kind in [7, 1111, 1984, 7, 1111, 1984] {
                let answer = session.publish(&about(who, kind, &[&original]), who).await;
                let why = "could not check the referenced event, try again";
                refused(&answer.unwrap(), why);
            }
        }
    });
}

/// A reaction, comment or report is judged by every post it names, whoever
/// writes it. The script stored the encrypted post, and nine readable ones in a
/// channel of no zone.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn every_post_named_counts_whoever_writes() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let writer = Identity::from_env("RELAY_WRITER_SK").unwrap();
    let sealed = sealed_original();
    let open: Vec<String> = (1..=9).map(|i| format!("{i:x}d").repeat(32)).collect();
    let open: Vec<&str> = open.iter().map(String::as_str).collect();
    let gone = "0f".repeat(32);
    let unknown = "referenced event unknown";
    let readable = "encrypted zone requires zone-key ciphertext";
    on_one_thread(async {
        for who in [&admin, &writer] {
            let mut session = RelaySession::connect(&url, who).await.unwrap();
            for named in [
                vec![&gone, sealed.as_str()],
                vec![&sealed, gone.as_str()],
                [&open[..8], &[&sealed]].concat(),
                [&[sealed.as_str()], &open[..8]].concat(),
                open.clone(),
                vec![&gone],
            ] {
                for kind in [7, 1111, 1984] {
                    let answer = session.publish(&about(who, kind, &named), who).await;
                    refused(&answer.unwrap(), unknown);
                }
            }
            for named in [
                vec![open[0], &sealed],
                vec![&sealed, open[0]],
                [&open[..7], &[&sealed]].concat(),
            ] {
                let answer = session.publish(&about(who, 1111, &named), who).await;
                refused(&answer.unwrap(), readable);
            }
            let answer = session.publish(&about(who, 1111, &open[..8]), who).await;
            accepted(&answer.unwrap());
        }
    });
}

/// Whatever tag names it, and by id or by address, what is in a zone keeps what
/// is said about it to that zone. The writer may write in every zone used here;
/// the reader has the cohort of the boards' zones alone, the member of neither.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn every_form_of_reference_is_judged_by_where_it_leads() {
    let url = local_relay();
    let [admin, member, writer, reader] = ["ADMIN", "MEMBER", "WRITER", "READER"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let original = sealed_original();
    let unknown = "referenced event unknown";
    let readable = "encrypted zone requires zone-key ciphertext";
    let me = writer.pubkey();
    let address = |kind: u64, d: &str| format!("{kind}:{me}:{d}");
    let naming = |who: &Identity, kind: u64, tag: &str, target: &str| {
        signed(who, kind, now_secs(), &[&[tag, target], &["p", me]], tag)
    };
    on_one_thread(async {
        let mut a = RelaySession::connect(&url, &admin).await.unwrap();
        let mut m = RelaySession::connect(&url, &member).await.unwrap();
        let mut w = RelaySession::connect(&url, &writer).await.unwrap();
        let mut r = RelaySession::connect(&url, &reader).await.unwrap();

        // (what, its id, its address if it has one, whether the reader sees it)
        let mut hidden: Vec<(&str, String, Option<String>, bool)> = Vec::new();
        let mut named = Vec::new();
        for (d, zone) in [
            ("forms", Some("plain")),
            ("forms-sealed", Some("sealed")),
            ("forms-open", None),
        ] {
            let coord = address(30301, d);
            let t: &[&[&str]] = &[&["d", d], &["title", "B"], &["col", "todo", "To do", "0"]];
            let board = zoned(&writer, 30301, now_secs(), t, zone);
            accepted(&w.publish(&board, &writer).await.unwrap());
            let t: &[&[&str]] = &[&["d", d], &["a", &coord], &["title", "T"], &["s", "todo"]];
            let card = zoned(&writer, 30302, now_secs(), t, zone);
            accepted(&w.publish(&card, &writer).await.unwrap());
            named.push([(board.id, coord), (card.id, address(30302, d))]);
        }
        let [plain, sealed, open]: [[(String, String); 2]; 3] = named.try_into().unwrap();
        for (id, coord) in plain {
            hidden.push(("board or card", id, Some(coord), true));
        }
        let t: &[&[&str]] = &[&["d", "forms"], &["title", "T"], &["start", "1900000000"]];
        let date = zoned(&writer, 31923, now_secs(), t, Some("business"));
        accepted(&w.publish(&date, &writer).await.unwrap());
        let t: &[&[&str]] = &[&["d", "forms"], &["e", &date.id], &["status", "accepted"]];
        let answer = signed(&writer, 31925, now_secs(), t, "");
        accepted(&w.publish(&answer, &writer).await.unwrap());
        let on_board: &[&[&str]] = &[&["d", "forms"], &["a", &address(30301, "forms")]];
        let intent = zoned(&writer, 38000, now_secs(), on_board, Some("plain"));
        accepted(&w.publish(&intent, &writer).await.unwrap());
        hidden.push(("date", date.id, Some(address(31923, "forms")), false));
        hidden.push(("answer", answer.id, Some(address(31925, "forms")), false));
        hidden.push(("intent", intent.id, Some(address(38000, "forms")), true));

        // What the relay says of something it does not have. An outsider reads
        // the same, to the letter, of what is hidden from them.
        let mut gone = std::collections::BTreeMap::new();
        for kind in [7, 1111, 1984] {
            for target in ["0f".repeat(32), address(31923, "gone")] {
                let said = naming(&member, kind, "a", &target);
                let answer = m.publish(&said, &member).await.unwrap();
                refused(&answer, unknown);
                let before = gone.insert(kind, format!("{answer:?}"));
                assert!(before.is_none_or(|b| b == gone[&kind]));
            }
        }

        for (what, id, coord, reader_sees) in &hidden {
            for target in std::iter::once(id).chain(coord) {
                for tag in ["e", "E", "q", "a", "A"] {
                    // The tags are read alike for all three kinds.
                    let kinds: &[u64] = if tag == "q" {
                        &[7, 1111, 1984]
                    } else {
                        &[1111]
                    };
                    for &kind in kinds {
                        let said = naming(&member, kind, tag, target);
                        let answer = m.publish(&said, &member).await.unwrap();
                        assert_eq!(format!("{answer:?}"), gone[&kind], "{what} by {tag}");
                        for who in [&admin, &writer] {
                            let session = if who.pubkey() == me { &mut w } else { &mut a };
                            let said = naming(who, kind, tag, target);
                            accepted(&session.publish(&said, who).await.unwrap());
                            let asked = json!({"ids": [said.id]});
                            // Of these three, only its writer reads a report.
                            let others = kind != 1984;
                            for (reads, sees) in [
                                (&mut m, false),
                                (&mut r, *reader_sees && others),
                                (&mut w, others || who.pubkey() == me),
                            ] {
                                let seen = reads.query(asked.clone()).await.unwrap().len();
                                assert_eq!(seen, usize::from(sees), "{what} by {tag}, kind {kind}");
                            }
                        }
                    }
                }
            }
        }

        // An encrypted zone takes no readable comment on anything in it.
        let mut encrypted = vec![original];
        for (id, coord) in sealed {
            encrypted.extend([id, coord]);
        }
        for target in &encrypted {
            for tag in ["e", "E", "q", "a", "A"] {
                for (session, who) in [(&mut a, &admin), (&mut w, &writer)] {
                    let said = naming(who, 1111, tag, target);
                    refused(&session.publish(&said, who).await.unwrap(), readable);
                }
                let said = naming(&member, 1111, tag, target);
                let answer = m.publish(&said, &member).await.unwrap();
                assert_eq!(format!("{answer:?}"), gone[&1111], "encrypted, by {tag}");
            }
        }

        // What the relay does not have may be anything.
        for target in ["0f".repeat(32), address(30023, "gone"), "neither".into()] {
            for tag in ["e", "E", "q", "a", "A"] {
                for (session, who) in [(&mut a, &admin), (&mut w, &writer)] {
                    let said = naming(who, 1111, tag, &target);
                    refused(&session.publish(&said, who).await.unwrap(), unknown);
                }
            }
        }

        // An open board and its card are for everyone, and so is a comment.
        for (id, coord) in open {
            for (tag, target) in [("e", &id), ("q", &id), ("a", &coord), ("q", &coord)] {
                let said = naming(&member, 1111, tag, target);
                accepted(&m.publish(&said, &member).await.unwrap());
                let seen = r.query(json!({"ids": [said.id]})).await.unwrap().len();
                assert_eq!(seen, 1, "open, by {tag}");
            }
        }
    });
}

/// Members, and the services the operator has configured, send private messages
/// to members. Anyone writes to a configured service, and to nobody else with it.
/// Whoever has just joined is a member on the connection they have.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn members_and_configured_services_send_private_messages() {
    const MEMBERS_ONLY: &str = "restricted: only members can send private messages to members";
    let url = local_relay();
    let [admin, writer, reader, service, newcomer, one_time, device, configured] = [
        "ADMIN",
        "WRITER",
        "READER",
        "SERVICE",
        "NEWCOMER",
        "ONE_TIME",
        "DEVICE",
        "CONFIGURED",
    ]
    .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let sent = std::cell::Cell::new(0);
    let wrap = |to: &[&Identity]| {
        sent.set(sent.get() + 1);
        let named: Vec<[&str; 2]> = to.iter().map(|who| ["p", who.pubkey()]).collect();
        let named: Vec<&[&str]> = named.iter().map(|tag| tag.as_slice()).collect();
        let text = format!("message {}", sent.get());
        signed(&one_time, 1059, now_secs(), &named, &text)
    };
    let join = || {
        let group: &[&[&str]] = &[&["h", "a-section"]];
        signed(&newcomer, 9021, now_secs(), group, "Please let me in")
    };
    on_one_thread(async {
        let mut a = RelaySession::connect(&url, &admin).await.unwrap();
        let mut w = RelaySession::connect(&url, &writer).await.unwrap();
        let mut r = RelaySession::connect(&url, &reader).await.unwrap();
        let mut s = RelaySession::connect(&url, &service).await.unwrap();
        let mut n = RelaySession::connect(&url, &newcomer).await.unwrap();
        let mut nobody = RelaySession::open(&url).await.unwrap();

        // Members to each other, to an admin and to themselves, and an admin.
        for to in [&reader, &admin, &writer] {
            accepted(&w.publish(&wrap(&[to]), &writer).await.unwrap());
        }
        accepted(&a.publish(&wrap(&[&reader]), &admin).await.unwrap());

        // Somebody who has signed in and is no member.
        for to in [&[&reader][..], &[&admin], &[&service, &reader]] {
            let message = wrap(to);
            let answer = n.publish(&message, &newcomer).await.unwrap();
            assert_eq!(answer.message, MEMBERS_ONLY);
            let kept = r.query(json!({"ids": [message.id]})).await.unwrap();
            assert!(kept.is_empty(), "stored");
        }
        for kind in [4, 13, 14] {
            let to: &[&[&str]] = &[&["p", reader.pubkey()]];
            let message = signed(&writer, kind, now_secs(), to, "secret");
            let answer = n.publish(&message, &newcomer).await.unwrap();
            assert_eq!(answer.message, MEMBERS_ONLY, "{kind}");
            accepted(&w.publish(&message, &writer).await.unwrap());
        }
        accepted(&n.publish(&wrap(&[&service]), &newcomer).await.unwrap());
        let message = wrap(&[&reader]);
        let answer = nobody.publish(&message, &one_time).await.unwrap();
        refused(&answer, "auth-required");
        let answer = n.publish(&join(), &newcomer).await.unwrap();
        assert_eq!(answer.message, "restricted: pubkey not in allowlist");

        // A configured service, which is no member either.
        let message = wrap(&[&reader]);
        accepted(&s.publish(&message, &service).await.unwrap());
        let read = r.query(json!({"ids": [message.id]})).await.unwrap();
        assert_eq!(read.len(), 1);
        // One of an older kind that a member signed, too.
        let to: &[&[&str]] = &[&["p", reader.pubkey()]];
        let message = signed(&writer, 4, now_secs(), to, "by way of the service");
        accepted(&s.publish(&message, &service).await.unwrap());

        // A member's device key, and an admin of the configuration with no member row.
        for who in [&device, &configured] {
            let mut session = RelaySession::connect(&url, who).await.unwrap();
            accepted(&session.publish(&wrap(&[&reader]), who).await.unwrap());
        }

        // Joining makes them a member of no section: they may ask for one, and write.
        let http = Http::new().unwrap();
        let add = url.replacen("ws://", "http://", 1) + "/api/whitelist/add";
        let who = json!({ "pubkey": newcomer.pubkey(), "cohorts": ["members"] });
        let answer = http.post_signed(&admin, &add, &who).await.unwrap();
        assert_eq!(answer.status, 200, "{}", answer.body);
        accepted(&n.publish(&join(), &newcomer).await.unwrap());
        for to in [&admin, &reader] {
            accepted(&n.publish(&wrap(&[to]), &newcomer).await.unwrap());
        }

        // A sanction holds for a configured service as for anybody.
        let t: &[&[&str]] = &[&["d", "s"], &["p", service.pubkey()], &["reason", "test"]];
        let ban = signed(&admin, 30910, now_secs(), t, "test");
        accepted(&a.publish(&ban, &admin).await.unwrap());
        // Remembered for up to a minute that there was none.
        let start = std::time::Instant::now();
        loop {
            let answer = s.publish(&wrap(&[&reader]), &service).await.unwrap();
            if !answer.accepted {
                assert_eq!(answer.message, BANNED_OR_MUTED_REFUSAL);
                break;
            }
            assert!(start.elapsed().as_secs() < 70, "still accepted");
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}

/// Only its sender and recipients write or read about a private message, and
/// whoever may read a moderation event about that. A recipient's report reaches
/// the admins. Once the message is deleted, what was said of it is its author's.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn what_someone_cannot_read_they_cannot_write_about() {
    let url = local_relay();
    let [admin, sender, recipient, outsider] = ["ADMIN", "WRITER", "MEMBER", "READER"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let people = [&admin, &sender, &recipient, &outsider];
    on_one_thread(async {
        let mut sessions = Vec::new();
        for who in people {
            sessions.push(RelaySession::connect(&url, who).await.unwrap());
        }
        let to: &[&str] = &["p", recipient.pubkey()];
        let mut targets = Vec::new();
        for kind in [4, 13, 14, 1059] {
            let message = signed(&sender, kind, now_secs(), &[to], "secret");
            accepted(&sessions[1].publish(&message, &sender).await.unwrap());
            targets.push((message.id, [false, true, true, false]));
        }
        let t: &[&[&str]] = &[&["d", "about"], to, &["reason", "test"]];
        let warning = signed(&admin, 30912, now_secs(), t, "test");
        accepted(&sessions[0].publish(&warning, &admin).await.unwrap());
        targets.push((warning.id.clone(), [true; 4]));

        let mut said_of = Vec::new();
        for (id, reads) in &targets {
            for kind in [7, 1111, 1984] {
                for (writer, who) in people.into_iter().enumerate() {
                    let said = about(who, kind, &[id]);
                    let answer = sessions[writer].publish(&said, who).await.unwrap();
                    if !reads[writer] {
                        refused(&answer, "referenced event unknown");
                        continue;
                    }
                    accepted(&answer);
                    for (reader, session) in sessions.iter_mut().enumerate() {
                        let asked = json!({"ids": [said.id]});
                        let seen = session.query(asked).await.unwrap().len();
                        let sees = match kind {
                            1984 => reader == 0 || reader == writer,
                            _ => reads[reader],
                        };
                        assert_eq!(seen, usize::from(sees), "kind {kind}, reader {reader}");
                    }
                    if *id != warning.id {
                        said_of.push((said.id, kind, writer));
                    }
                }
            }
        }

        // The messages go. A few seconds later the relay remembers none.
        for (id, _) in targets.iter().filter(|(id, _)| *id != warning.id) {
            let deletion = signed(&sender, 5, now_secs(), &[&["e", id]], "");
            accepted(&sessions[1].publish(&deletion, &sender).await.unwrap());
            // The rows go just after the answer.
            let mut left = 1;
            for _ in 0..50 {
                left = sessions[2].query(json!({"ids": [id]})).await.unwrap().len();
                if left == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert_eq!(left, 0, "deleted");
        }
        for wait in [0, 12] {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            for (id, kind, writer) in &said_of {
                for (reader, session) in sessions.iter_mut().enumerate() {
                    let seen = session.query(json!({"ids": [id]})).await.unwrap().len();
                    let sees = reader == *writer || (*kind == 1984 && reader == 0);
                    let party = reader == 1 || reader == 2;
                    // Its parties may read it until the relay forgets where it was.
                    if wait > 0 || !party || sees {
                        let what = format!("deleted, {wait} s: kind {kind}, reader {reader}");
                        assert_eq!(seen, usize::from(sees), "{what}");
                    }
                }
            }
        }
    });
}

/// The relay's answer to `who` deleting `targets`.
async fn deletes(session: &mut RelaySession, who: &Identity, targets: &[&str]) -> Ok_ {
    let tags: Vec<[&str; 2]> = targets.iter().map(|id| ["e", *id]).collect();
    let tags: Vec<&[&str]> = tags.iter().map(|t| &t[..]).collect();
    let deletion = signed(who, 5, now_secs(), &tags, "");
    session.publish(&deletion, who).await.unwrap()
}

/// Whoever deletes what is not theirs, or writes about a report, is told the same
/// as of an id that nothing has. What is theirs they delete, twice if they like.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_refusal_is_the_same_for_what_is_there_and_what_is_not() {
    let url = local_relay();
    let people = ["ADMIN", "WRITER", "READER", "MEMBER"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let one_time = Identity::from_env("RELAY_ONE_TIME_SK").unwrap();
    let [_, writer, reader, member] = &people;
    let (post, gone) = ("1d".repeat(32), "0e".repeat(32));
    on_one_thread(async {
        let mut sessions = Vec::new();
        for who in &people {
            sessions.push(RelaySession::connect(&url, who).await.unwrap());
        }
        let to: &[&str] = &["p", reader.pubkey()];
        let report = signed(writer, 1984, now_secs(), &[&["e", &post], to], "spam");
        let letter = signed(writer, 4, now_secs(), &[to], "secret");
        let open = signed(writer, 1, now_secs(), &[], "open");
        for event in [&report, &letter, &open] {
            accepted(&sessions[1].publish(event, writer).await.unwrap());
        }
        let wrap = signed(&one_time, 1059, now_secs(), &[to], "secret");
        accepted(&sessions[1].publish(&wrap, &one_time).await.unwrap());

        let unknown = deletes(&mut sessions[3], member, &[&gone]).await;
        refused(&unknown, "restricted: ");
        let (hidden, original) = (
            std::env::var("RELAY_SEALED_ENVELOPE").unwrap(),
            sealed_original(),
        );
        let upper = report.id.to_uppercase();
        for (what, id) in [
            ("a report", &report.id),
            ("a report in capitals", &upper),
            ("a private message", &letter.id),
            ("a gift wrap", &wrap.id),
            ("a post of a hidden zone", &hidden),
            ("an encrypted post's original", &original),
            ("an open post", &open.id),
        ] {
            for targets in [&[id.as_str()][..], &[id, &gone], &[&gone, id]] {
                let answer = deletes(&mut sessions[3], member, targets).await;
                assert!(!answer.accepted, "{what}");
                assert_eq!(answer.message, unknown.message, "{what}");
            }
        }
        let own = signed(member, 1, now_secs(), &[], "mine");
        accepted(&sessions[3].publish(&own, member).await.unwrap());
        let mixed = deletes(&mut sessions[3], member, &[&own.id, &report.id]).await;
        assert_eq!(mixed.message, unknown.message, "beside one's own");
        accepted(&deletes(&mut sessions[3], member, &[&own.id]).await);
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        accepted(&deletes(&mut sessions[3], member, &[&own.id]).await);
        for (reader, event) in [(1, &report), (2, &letter), (2, &wrap), (3, &open)] {
            let asked = json!({ "ids": [event.id] });
            let left = sessions[reader].query(asked).await.unwrap().len();
            assert_eq!(left, 1, "kind {} is still there", event.kind);
        }

        for (session, who) in sessions.iter_mut().zip(&people) {
            for kind in [7, 1111, 1984] {
                accepted(
                    &session
                        .publish(&about(who, kind, &[&post]), who)
                        .await
                        .unwrap(),
                );
                let unknown = about(who, kind, &[&gone]);
                let unknown = session.publish(&unknown, who).await.unwrap();
                refused(&unknown, "referenced event unknown");
                for targets in [&[report.id.as_str()][..], &[&post, &report.id]] {
                    let said = about(who, kind, targets);
                    let answer = session.publish(&said, who).await.unwrap();
                    assert!(!answer.accepted, "kind {kind} on a report");
                    assert_eq!(answer.message, unknown.message, "kind {kind}");
                }
            }
        }
    });
}

/// The script stored 50,000 posts in the channel `c` of a zone that the member is
/// not in, all in one topic: too many to count in one go. The member's count, of the
/// channel or of the topic, is of the one readable post that names it, as it is for
/// an id that is not there.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_count_of_a_closed_channel_is_that_of_no_channel() {
    let url = local_relay();
    let [reader, member] =
        ["READER", "MEMBER"].map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let (closed, gone, open) = ("c".repeat(64), "0e".repeat(32), "0".repeat(64));
    let topic = "0f".repeat(32);
    on_one_thread(async {
        let mut asking = RelaySession::connect(&url, &member).await.unwrap();
        for named in [&topic, &closed, &gone] {
            let tags: &[&[&str]] = &[&["e", &open, "", "root"], &["e", named, "", "mention"]];
            let post = signed(&member, 42, now_secs(), tags, "names another channel");
            accepted(&asking.publish(&post, &member).await.unwrap());
            let count = counted(&mut asking, &json!({ "kinds": [42], "#e": [named] })).await;
            assert_eq!(count, json!(1), "{named}");
        }
        // The reader is in the zone, and gets the count of all, taken in steps.
        let mut asking = RelaySession::connect(&url, &reader).await.unwrap();
        for named in [&closed, &topic] {
            let count = json!(["COUNT", named, { "kinds": [42], "#e": [named] }]);
            asking.send(count).await.unwrap();
            let first = loop {
                let frame = asking.recv().await.unwrap().unwrap();
                if frame[1] == *named.as_str() {
                    break frame;
                }
            };
            assert_eq!(first[0], "CLOSED", "more than one go: {first:?}");
        }
    });
}

/// A report about a post everybody reads is read by its writer and, while
/// `RELAY_ADMIN_READS` is `yes`, by the admin: asked for, counted and as it
/// arrives. The script suspends and silences the admin.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_report_is_read_by_its_writer_and_an_admin_in_good_standing() {
    let url = local_relay();
    let admin_reads = std::env::var("RELAY_ADMIN_READS").unwrap() == "yes";
    let people = ["ADMIN", "WRITER", "READER", "MEMBER"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let sees = [admin_reads, true, false, false, false];
    let post = "1d".repeat(32);
    on_one_thread(async {
        let mut sessions = Vec::new();
        for who in &people {
            sessions.push(RelaySession::connect(&url, who).await.unwrap());
        }
        // And somebody who has not signed in.
        sessions.push(RelaySession::open(&url).await.unwrap());
        let writer = &people[1];
        let said = |kind: u64, at: u64, n: &str| {
            let about: &[&[&str]] = &[&["e", &post], &["p", writer.pubkey(), "spam"]];
            signed(writer, kind, at, about, n)
        };
        let n = now_secs().to_string();
        let report = said(1984, now_secs(), &n);
        // The older of the two, though it is sent later.
        let reaction = said(7, now_secs() - 5, "+");
        let ids = json!({ "ids": [report.id, reaction.id] });

        for session in &mut sessions {
            session.send(json!(["REQ", "live", ids])).await.unwrap();
        }
        for event in [&report, &reaction] {
            let mut publisher = RelaySession::connect(&url, writer).await.unwrap();
            accepted(&publisher.publish(event, writer).await.unwrap());
            // The report goes out before the reaction, which all are sent.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        for (at, session) in sessions.iter_mut().enumerate() {
            let mut arrived = Vec::new();
            while !arrived.contains(&reaction.id) {
                let wait = std::time::Duration::from_secs(10);
                let frame = tokio::time::timeout(wait, session.recv()).await;
                let frame = frame.expect("the reaction arrives").unwrap().unwrap();
                if frame[0] == "EVENT" && frame[1] == "live" {
                    arrived.push(frame[2]["id"].as_str().unwrap().to_string());
                }
            }
            assert_eq!(arrived.contains(&report.id), sees[at], "live, {at}");
            session.send(json!(["CLOSE", "live"])).await.unwrap();

            for asked in [ids.clone(), json!({ "kinds": [1984], "limit": 500 })] {
                let found = session.query(asked).await.unwrap();
                let found = found.iter().any(|event| event.id == report.id);
                assert_eq!(found, sees[at], "asked for, {at}");
            }
            let one = json!({ "ids": [report.id, reaction.id], "limit": 1 });
            let newest = session.query(one).await.unwrap();
            let expected = if sees[at] { &report } else { &reaction };
            assert_eq!(newest.len(), 1, "one asked for, {at}");
            assert_eq!(newest[0].id, expected.id, "one asked for, {at}");
            let asked = json!(["COUNT", "count", { "ids": [report.id] }]);
            session.send(asked).await.unwrap();
            let count = loop {
                let frame = session.recv().await.unwrap().unwrap();
                if frame[0] == "COUNT" {
                    break frame[2]["count"].clone();
                }
            };
            assert_eq!(count, json!(u64::from(sees[at])), "counted, {at}");
        }
    });
}

/// How many events the relay counts for `filter`.
async fn counted(session: &mut RelaySession, filter: &Value) -> Value {
    session
        .send(json!(["COUNT", "count", filter]))
        .await
        .unwrap();
    loop {
        let frame = session.recv().await.unwrap().unwrap();
        if frame[0] == "COUNT" {
            return frame[2]["count"].clone();
        }
        assert_ne!(frame[0], "CLOSED", "{frame:?}");
    }
}

/// An answer is built only from events its reader may read: a report, a post of a
/// zone and a private message change no answer for anybody else, whatever they ask
/// by and however few events they ask for. For whoever reads it, it is the newest.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn what_someone_cannot_read_changes_no_answer_of_theirs() {
    let url = local_relay();
    let people = ["ADMIN", "WRITER", "READER", "MEMBER", "ONE_TIME"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let [_, writer, reader, member, one_time] = &people;
    let (post, channel) = ("1d".repeat(32), "d".repeat(64));
    on_one_thread(async {
        let mut sessions = Vec::new();
        for who in &people[..4] {
            sessions.push(RelaySession::connect(&url, who).await.unwrap());
        }
        sessions.push(RelaySession::open(&url).await.unwrap());
        let mut changed = Vec::new();
        // Who reads it, in the order of the sessions; the last has not signed in.
        for (kind, by, to, reads) in [
            (1984, writer, reader, [true, true, false, false, false]),
            (42, writer, reader, [true, true, true, false, false]),
            (1059, one_time, member, [false, false, false, true, false]),
            (4, writer, reader, [false, true, true, false, false]),
        ] {
            // Later than everything the round before stored.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let word = format!("w{kind}x{}", now_secs());
            let place = if kind == 42 { &channel } else { &post };
            let about: &[&[&str]] = &[&["e", place, "", "root"], &["p", to.pubkey()]];
            let open_to_all = signed(writer, 1, now_secs() - 5, about, &format!("{word} seen"));
            let event = signed(by, kind, now_secs(), about, &format!("{word} kept"));
            let (from, to_time) = (open_to_all.created_at, event.created_at);
            let mut asked = vec![
                json!({ "#p": [to.pubkey()], "limit": 1 }),
                json!({ "#p": [to.pubkey()], "limit": 2 }),
                json!({ "#p": [to.pubkey()], "since": from, "until": to_time, "limit": 1 }),
                json!({ "#p": [to.pubkey()], "since": to_time }),
                json!({ "#e": [place], "#p": [to.pubkey()], "limit": 1 }),
                json!({ "ids": [open_to_all.id, event.id], "limit": 1 }),
                json!({ "search": word, "limit": 1 }),
                json!({ "search": format!("{word} kept"), "limit": 1 }),
                json!({ "authors": [writer.pubkey(), by.pubkey()], "limit": 1 }),
                json!({ "authors": [writer.pubkey(), by.pubkey()], "since": from, "limit": 1 }),
            ];
            if matches!(kind, 42 | 1984) {
                asked.push(json!({ "kinds": [1, kind], "#p": [to.pubkey()], "limit": 1 }));
                asked.push(json!({ "kinds": [1, kind], "limit": 1 }));
                asked.push(json!({ "kinds": [kind, 1], "authors": [writer.pubkey()], "limit": 1 }));
            }
            let mut publisher = RelaySession::connect(&url, writer).await.unwrap();
            accepted(&publisher.publish(&open_to_all, writer).await.unwrap());
            let mut answers = Vec::new();
            for after in [false, true] {
                if after {
                    accepted(&publisher.publish(&event, writer).await.unwrap());
                }
                for (at, session) in sessions.iter_mut().enumerate() {
                    for (n, filter) in asked.iter().enumerate() {
                        let found = session.query(filter.clone()).await.unwrap();
                        let found: Vec<String> = found.into_iter().map(|e| e.id).collect();
                        let count = counted(session, filter).await;
                        assert_eq!(count, json!(found.len()), "kind {kind}, {at}: {filter}");
                        if !after {
                            answers.push((found, count));
                            continue;
                        }
                        let shown = found.contains(&event.id);
                        assert_eq!(shown, reads[at], "kind {kind}, {at}: {filter}");
                        let before = &answers[at * asked.len() + n];
                        if !reads[at] && &(found, count) != before {
                            changed.push(format!("kind {kind}, {at}: {filter}"));
                        }
                    }
                }
            }
        }
        assert!(
            changed.is_empty(),
            "{} changed: {changed:#?}",
            changed.len()
        );
    });
}

/// A count over messages of more channels than get a lookup each is of what its
/// reader may read, whether or not there are others. And a filter with as many
/// values as D1 takes is answered to everybody.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_count_over_many_channels_is_of_what_its_reader_may_read() {
    let url = local_relay();
    let [writer, member] =
        ["WRITER", "MEMBER"].map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let kept = "d".repeat(64);
    on_one_thread(async {
        let mut writing = RelaySession::connect(&url, &writer).await.unwrap();
        let mut sessions = vec![
            RelaySession::connect(&url, &writer).await.unwrap(),
            RelaySession::connect(&url, &member).await.unwrap(),
            RelaySession::open(&url).await.unwrap(),
        ];
        let topic = signed(&writer, 1, now_secs(), &[], "a topic of many channels");
        accepted(&writing.publish(&topic, &writer).await.unwrap());
        let asked = json!({ "kinds": [42], "#e": [topic.id], "limit": 1 });
        // Eight channels of no zone, then one of a zone, then one more of none.
        let mut open = 0;
        for n in 0..10 {
            let channel = if n == 8 {
                kept.clone()
            } else {
                format!("{n:064x}")
            };
            let named: &[&[&str]] = &[
                &["e", &channel, "", "root"],
                &["e", &topic.id, "", "mention"],
            ];
            let post = signed(&writer, 42, now_secs(), named, &format!("in channel {n}"));
            accepted(&writing.publish(&post, &writer).await.unwrap());
            open += u64::from(n != 8);
            for (at, session) in sessions.iter_mut().enumerate() {
                let expected = if at == 0 { n + 1 } else { open };
                let count = counted(session, &asked).await;
                assert_eq!(count, json!(expected), "{at}, after {n}");
            }
        }

        let values = |n: usize| -> Vec<String> { (0..n).map(|v| format!("{v:064x}")).collect() };
        for session in &mut sessions {
            for filter in [
                json!({ "authors": values(97), "since": 1, "until": 2 }),
                json!({ "ids": values(99) }),
                json!({ "#p": values(5), "#e": values(5), "search": "x" }),
                json!({ "#e": values(6), "kinds": [1, 7, 40, 41, 42, 1984] }),
            ] {
                assert!(session.query(filter).await.is_ok());
            }
        }
    });
}

/// A channel message names at most 32 events. And what the clients ask on their own
/// about single topics is answered at a fixed rate: beyond it they are told so, and
/// everything else is answered as before. (The script starts the relay anew after
/// this.)
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_message_names_few_events_and_follow_ups_have_a_rate() {
    let url = local_relay();
    let [writer, member] =
        ["WRITER", "MEMBER"].map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    let channel = "d".repeat(64);
    on_one_thread(async {
        let mut writing = RelaySession::connect(&url, &writer).await.unwrap();
        let named: Vec<String> = (0..32).map(|n| format!("{n:064x}")).collect();
        for (kind, more, taken) in [(42, 31, true), (42, 32, false), (1, 32, true)] {
            let mut tags: Vec<Vec<&str>> = vec![vec!["e", &channel, "", "root"]];
            tags.extend(named[..more].iter().map(|id| vec!["e", id.as_str()]));
            let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
            let post = signed(&writer, kind, now_secs(), &tags, "names others");
            let ok = writing.publish(&post, &writer).await.unwrap();
            if taken {
                accepted(&ok);
            } else {
                refused(&ok, "invalid: a channel message names at most 32 events");
            }
        }

        let mut asking = RelaySession::connect(&url, &member).await.unwrap();
        // Any other question to this relay in the last minute used some of the rate.
        let mut answered = 0;
        let closed = loop {
            let filter = json!({ "kinds": [42], "#e": [format!("{answered:064x}")] });
            let count = json!(["COUNT", "count", filter]);
            asking.send(count).await.unwrap();
            let frame = loop {
                let frame = asking.recv().await.unwrap().unwrap();
                if frame[1] == "count" {
                    break frame;
                }
            };
            if frame[0] == "CLOSED" {
                break frame;
            }
            answered += 1;
            assert!(answered < 1_000, "no end to it");
        };
        let why = closed[2].as_str().unwrap();
        assert!(why.starts_with("rate-limited: "), "{why}");
        assert!(answered >= 40, "{answered}");
        // The newest message of topics, as the clients ask for it, on any connection.
        let one = |id: &str| json!({ "kinds": [42], "#e": [id], "limit": 1 });
        let ask = json!(["REQ", "newest", one(&channel), one(&named[0])]);
        writing.send(ask).await.unwrap();
        let frame = loop {
            let frame = writing.recv().await.unwrap().unwrap();
            if frame[1] == "newest" {
                break frame;
            }
        };
        assert_eq!(json!(frame), json!(["CLOSED", "newest", why]));
        // The messages themselves are read as before.
        let page = json!({ "kinds": [42], "#e": [channel], "limit": 50 });
        assert!(!writing.query(page).await.unwrap().is_empty());
    });
}

/// The script has registered an inbox key for the reader. A private message to it
/// is found and counted for its owner, and for nobody else.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_message_to_an_inbox_key_is_found_by_its_owner() {
    let url = local_relay();
    let inbox = std::env::var("RELAY_INBOX_KEY").unwrap();
    let [writer, reader, member, one_time] = ["WRITER", "READER", "MEMBER", "ONE_TIME"]
        .map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    on_one_thread(async {
        let mut writing = RelaySession::connect(&url, &writer).await.unwrap();
        let wrap = |to: &str, at: u64| signed(&one_time, 1059, at, &[&["p", to]], "sealed");
        let mine = wrap(&inbox, now_secs() - 5);
        // Later, and for somebody else.
        let theirs = wrap(member.pubkey(), now_secs());
        for message in [&mine, &theirs] {
            accepted(&writing.publish(message, &writer).await.unwrap());
        }
        let asked = [
            json!({ "ids": [mine.id] }),
            json!({ "ids": [mine.id, theirs.id], "limit": 1 }),
            json!({ "kinds": [1059], "ids": [mine.id] }),
        ];
        for (who, finds) in [(&reader, &mine.id), (&member, &theirs.id)] {
            let mut session = RelaySession::connect(&url, who).await.unwrap();
            for filter in &asked {
                let found = session.query(filter.clone()).await.unwrap();
                let found: Vec<&String> = found.iter().map(|e| &e.id).collect();
                let named = filter["ids"].as_array().unwrap().contains(&json!(finds));
                let expected: Vec<&String> = named.then_some(finds).into_iter().collect();
                assert_eq!(found, expected, "{filter}");
                assert_eq!(counted(&mut session, filter).await, json!(found.len()));
            }
        }
    });
}

/// The script has stored three open posts of somebody, and later ones in a zone, more
/// than the relay looks at. Their card shows each viewer what they may read.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_card_counts_the_posts_its_viewer_may_read() {
    let base = local_relay().replacen("ws://", "http://", 1);
    let author = std::env::var("RELAY_CARD_AUTHOR").unwrap();
    let url = format!("{base}/api/profile-stats?pubkey={author}");
    let [reader, member] =
        ["READER", "MEMBER"].map(|who| Identity::from_env(&format!("RELAY_{who}_SK")).unwrap());
    on_one_thread(async {
        let http = Http::new().unwrap();
        for (viewer, posts, truncated) in [
            (None, 3, false),
            (Some(&member), 3, false),
            (Some(&reader), 5000, true),
        ] {
            let card = match viewer {
                None => http.get_plain(&url).await.unwrap(),
                Some(who) => http.get_signed(who, &url).await.unwrap(),
            };
            assert_eq!(card.status, 200, "{}", card.body);
            assert_eq!(card.body["post_count"], json!(posts), "{}", card.body);
            assert_eq!(card.body["truncated"], json!(truncated));
        }
    });
}

/// The script made the admin flags unreadable: what takes an admin is refused for
/// now, not for want of one.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn what_takes_an_admin_can_be_tried_again_while_nobody_knows_who_is_one() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let again = "error: the relay is busy and could not check membership; try again";
    on_one_thread(async {
        let mut session = RelaySession::connect(&url, &admin).await.unwrap();
        let content = json!({ "action_id": "approve", "reasoning": "r" }).to_string();
        for (kind, tags, content) in [
            (31403, &[&["d", "a-case"][..]][..], content.as_str()),
            (9002, &[&["h", "a-group"]], ""),
        ] {
            let event = signed(&admin, kind, now_secs(), tags, content);
            let answer = session.publish(&event, &admin).await.unwrap();
            refused(&answer, again);
        }
        let body = json!({ "op": "add", "channel": "b".repeat(64), "revision": 0 });
        let asked = json!(["TOPIC-GROUPS", "groups", body]);
        session.send(asked).await.unwrap();
        let why = loop {
            let frame = session.recv().await.unwrap().unwrap();
            if frame[0] == "CLOSED" {
                break frame[2].clone();
            }
        };
        assert_eq!(why, json!(again));
    });
}

/// With the indexes back the encrypted post is found: an admin's readable
/// comment on it is refused for what it is, a reaction is accepted, and so is
/// the deletion; the script then looks for the encrypted copy.
#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn a_moderators_deletion_of_an_encrypted_post_is_accepted() {
    let url = local_relay();
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let original = sealed_original();
    on_one_thread(async {
        let mut session = RelaySession::connect(&url, &admin).await.unwrap();
        let comment = about(&admin, 1111, &[&original]);
        let answer = session.publish(&comment, &admin).await.unwrap();
        refused(&answer, "encrypted zone requires zone-key ciphertext");
        let reaction = about(&admin, 7, &[&original]);
        accepted(&session.publish(&reaction, &admin).await.unwrap());
        let deletion = signed(&admin, 5, now_secs(), &[&["e", &original]], "");
        accepted(&session.publish(&deletion, &admin).await.unwrap());
    });
}
