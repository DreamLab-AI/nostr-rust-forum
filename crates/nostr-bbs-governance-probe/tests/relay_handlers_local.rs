//! What the relay worker's handlers answer, asked of a worker running locally.
//!
//! The rules have their own tests; the lines that call them run only inside the
//! Workers runtime, and a mutation of one of those lines used to fail nothing.
//! `scripts/tests/relay-handlers-local-relay.sh` starts the worker (`wrangler
//! dev --local`), registers the two throwaway keys and runs this.

#[allow(dead_code)]
#[path = "../src/net.rs"]
mod net;

use net::{now_secs, Http, Identity, Ok_, RelaySession};
use nostr_bbs_core::{NostrEvent, UnsignedEvent};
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
    ] {
        println!("{name}={}", Identity::from_env(var).unwrap().pubkey());
    }
}

#[test]
#[ignore = "needs a local relay: scripts/tests/relay-handlers-local-relay.sh"]
fn the_handlers_ask_the_rules() {
    let url = std::env::var(URL_VAR).expect(URL_VAR);
    let local = ["ws://127.0.0.1:", "ws://localhost:"];
    assert!(
        local.iter().any(|l| url.starts_with(l)),
        "only a relay on this machine"
    );
    let admin = Identity::from_env("RELAY_ADMIN_SK").unwrap();
    let member = Identity::from_env("RELAY_MEMBER_SK").unwrap();
    let run = async {
        let base = url.replacen("ws://", "http://", 1);
        document(&base).await;
        events(&url, &admin, &member).await;
        removals(&url, &base, &admin, &member).await;
        routes(&base, &admin, &member).await;
    };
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

    // A ban and its lifting act within seconds. The relay remembers for a
    // minute whether a member is banned, and the first post made it remember.
    posts_until(&mut m, member, true).await;
    let d = format!("{}:{}", admin.pubkey(), member.pubkey());
    let sanction = |kind: u64, at: u64| {
        let t: &[&[&str]] = &[&["d", &d], &["p", member.pubkey()], &["reason", "test"]];
        signed(admin, kind, at, t, "test")
    };
    accepted(&a.publish(&sanction(30910, now), admin).await.unwrap());
    posts_until(&mut m, member, false).await;
    accepted(&a.publish(&sanction(30915, now + 1), admin).await.unwrap());
    posts_until(&mut m, member, true).await;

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

    // Last: the member is gone, and a second delete says so.
    let gone = json!({ "pubkey": member.pubkey() });
    let path = "/api/admin/user/delete";
    assert_eq!(post(path, gone.clone()).await.status, 200);
    assert_eq!(post(path, gone).await.status, 404);
}
