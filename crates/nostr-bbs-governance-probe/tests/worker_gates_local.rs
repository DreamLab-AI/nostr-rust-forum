//! Who the pod, search and auth workers let in, and how the pod serves a file,
//! asked of workers running locally.
//!
//! The rules have their own tests; the lines that call them run only inside the
//! Workers runtime. `scripts/tests/worker-gates-local.sh` starts each worker
//! (`wrangler dev --local`) with a throwaway admin, and runs this.

#[allow(dead_code)]
#[path = "../src/net.rs"]
mod net;

use net::{Http, HttpAnswer, Identity};
use serde_json::json;

fn local(var: &str) -> String {
    let url = std::env::var(var).unwrap_or_else(|_| panic!("{var}"));
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "only a worker on this machine"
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

/// The status of an unsigned `POST`.
async fn unsigned(url: &str) -> u16 {
    let post = reqwest::Client::new().post(url).body("{}");
    post.send().await.unwrap().status().as_u16()
}

/// Prints the public keys the script registers.
#[test]
#[ignore = "run by scripts/tests/worker-gates-local.sh"]
fn print_the_keys() {
    for name in ["ADMIN", "OWNER", "OTHER", "READER", "HELD", "NAMED"] {
        let id = Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
        println!("{name}_PK={}", id.pubkey());
    }
}

/// A pod is torn down by its owner or an admin. Whose pod it is comes from the
/// path, never from who asks, in any spelling. The script stored one object in
/// the pod of the owner and one in the pod of the other member.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_pod_is_torn_down_by_its_owner_or_an_admin() {
    let base = local("GATES_POD");
    let [admin, owner, other] =
        ["ADMIN", "OWNER", "OTHER"].map(|n| Identity::from_env(&format!("GATES_{n}_SK")).unwrap());
    on_one_thread(async {
        let http = Http::new().unwrap();
        // Two equal requests in one second are one signed token, and the second
        // is refused as a replay, so each body here is numbered.
        let sent = std::cell::Cell::new(0);
        let teardown = async |by: &Identity, pod: &str| {
            sent.set(sent.get() + 1);
            let url = format!("{base}/pods/{pod}/.deprovision");
            let body = json!({ "n": sent.get() });
            http.post_signed(by, &url, &body).await.unwrap()
        };
        let deleted = |answer: HttpAnswer, pod: &str, objects: u64| {
            assert_eq!(answer.status, 200, "{}", answer.body);
            assert_eq!(answer.body["pubkey"], pod, "{}", answer.body);
            assert_eq!(answer.body["objectsDeleted"], objects, "{}", answer.body);
        };
        let path = format!("{base}/pods/{}/.deprovision", owner.pubkey());
        assert_eq!(unsigned(&path).await, 401);
        for spelling in [owner.pubkey().to_string(), owner.pubkey().to_uppercase()] {
            let refused = teardown(&other, &spelling).await;
            assert_eq!(refused.status, 403, "{}", refused.body);
        }
        // The owner, by another spelling of their own key: their object goes.
        let answer = teardown(&owner, &owner.pubkey().to_uppercase()).await;
        deleted(answer, owner.pubkey(), 1);
        // An admin, on the other member's pod: that one's object, still there.
        deleted(teardown(&admin, other.pubkey()).await, other.pubkey(), 1);
        // A retry of a finished clean-up is no error.
        deleted(teardown(&admin, other.pubkey()).await, other.pubkey(), 0);
    });
}

/// What an admin may change of another's pod, for an admin in the state the script
/// has set: each is refused with `GATES_REFUSAL`, or by none of that when it is
/// empty. Someone who is no admin is told only that, and the admin's own pod is
/// theirs in every state.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_sanctioned_admin_changes_no_pod() {
    let base = local("GATES_POD");
    let refusal = std::env::var("GATES_REFUSAL").unwrap();
    let id = |name: &str| Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
    let (admin, stranger) = (id("ADMIN"), id("STRANGER"));
    let listed = std::env::var("GATES_LISTED").is_ok();
    // Nobody's pod: nothing of the other tests' is changed.
    let pod = "0e".repeat(32);
    let status = match refusal.as_str() {
        why if why.starts_with("error: ") => 503,
        _ => 403,
    };
    on_one_thread(async {
        let http = Http::new().unwrap();
        let file = format!(
            "/pods/{pod}/media/zones/films/{}",
            std::env::var("GATES_ZONE_VIDEO").unwrap()
        );
        // Whoever keeps a zone's search files has them in their own pod.
        let kept = |by: &Identity| format!("/pods/{}/media/zones/films/search/m.json", by.pubkey());
        for method in ["PUT", "DELETE"] {
            for by in [&admin, &stranger] {
                let url = format!("{base}{}", kept(by));
                let body = (method == "PUT").then(|| format!("{{\"n\":\"{refusal}\"}}"));
                let token = by.nip98(&url, method, body.as_ref().map(|b| b.as_bytes()));
                let request = match body {
                    Some(body) => reqwest::Client::new()
                        .put(&url)
                        .header("Content-Type", "application/json")
                        .body(body),
                    None => reqwest::Client::new().delete(&url),
                };
                let answer = request.header("Authorization", token.unwrap()).send();
                let answer = answer.await.unwrap();
                let answered = answer.status().as_u16();
                let said: serde_json::Value = answer.json().await.unwrap_or_default();
                if by.pubkey() == stranger.pubkey() {
                    assert_eq!((answered, &said["error"]), (403, &json!("Forbidden")));
                } else if refusal.is_empty() {
                    assert!(
                        (200..300).contains(&answered),
                        "{method}: {answered} {said}"
                    );
                } else {
                    // Nobody suspended is let near a zone's files. An upload says why.
                    let near = refusal != "blocked: account suspended" || listed || method == "PUT";
                    let why = if near { &refusal } else { "Forbidden" };
                    assert_eq!(
                        (answered, &said["error"]),
                        (status, &json!(why)),
                        "{method}"
                    );
                }
            }
        }
        for (method, route) in [
            ("DELETE", file),
            ("POST", "/.quota".to_string()),
            ("POST", format!("/pods/{pod}/.provision")),
            ("POST", format!("/pods/{pod}/.deprovision")),
        ] {
            let url = format!("{base}{route}");
            let ask = async |by: &Identity| {
                if method == "POST" {
                    let body = json!({ "pubkey": pod, "limit_mb": null, "n": refusal });
                    let answer = http.post_signed(by, &url, &body).await.unwrap();
                    return (answer.status, answer.body["error"].to_string());
                }
                let token = by.nip98(&url, method, None).unwrap();
                let request = reqwest::Client::new().delete(&url);
                let answer = request.header("Authorization", token).send();
                let answer = answer.await.unwrap();
                let status = answer.status().as_u16();
                let body: serde_json::Value = answer.json().await.unwrap_or_default();
                (status, body["error"].to_string())
            };
            let (answered, said) = ask(&admin).await;
            if refusal.is_empty() {
                assert!(
                    ![401, 403, 503].contains(&answered),
                    "{route}: {answered} {said}"
                );
            } else {
                // Nobody suspended is let near a zone's files: its own answer, but
                // for an admin of `ADMIN_PUBKEYS`, whose row is not read there.
                let zone = method == "DELETE" && refusal == "blocked: account suspended";
                let zone = zone && !listed;
                let why = if zone { "Forbidden" } else { &refusal };
                assert_eq!(
                    (answered, said),
                    (status, json!(why).to_string()),
                    "{route}"
                );
            }
            let (answered, said) = ask(&stranger).await;
            assert_eq!(answered, 403, "{route}: {said}");
            assert!(!said.contains("blocked: account"), "{route}: {said}");
        }
        let own = format!("{base}/pods/{}/.provision", admin.pubkey());
        let body = json!({ "n": refusal });
        let answer = http.post_signed(&admin, &own, &body).await.unwrap();
        // The script puts files there before there is a pod, and the run without a
        // refusal makes it. None is made from what is left while a restriction holds.
        let (status, error) = (answer.status, &answer.body["error"]);
        let busy = refusal.starts_with("error: ");
        if busy {
            assert_eq!((status, error), (503, &json!(refusal)));
        } else if refusal.is_empty() || listed {
            assert!(![401, 403, 503].contains(&status), "{}", answer.body);
        } else {
            let later = "blocked: a new pod can be made when the restriction ends";
            assert_eq!((status, error), (403, &json!(later)));
            assert_eq!(answer.body["reason"], "pod_not_remade");
        }
    });
}

/// A member in the state the script has set, refused with `GATES_REFUSAL`, or by
/// nothing when it is empty, changes nothing public in their pod, and nobody they
/// let in does it for them. They read, keep what is private and take files away.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_sanctioned_member_changes_nothing_public() {
    const RESTRICTED: &str = "blocked: what is public in this storage cannot be changed now";
    let base = local("GATES_POD");
    let refusal = std::env::var("GATES_REFUSAL").unwrap();
    let run = std::env::var("GATES_RUN").unwrap();
    let id = |name: &str| Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
    // A member in good standing and a key nobody knows, both let in by the owner.
    let (held, helper, fresh) = (id("HELD"), id("OTHER"), id("STRANGER"));
    let pod = format!("/pods/{}", held.pubkey());
    let busy = refusal.starts_with("error: ");
    let status = if busy { 503 } else { 403 };
    let rules = |open: bool| {
        let rule = |who: serde_json::Value, modes: &[&str]| {
            let modes: Vec<_> = modes.iter().map(|m| json!({ "@id": m })).collect();
            let mut rule = json!({ "@type": "acl:Authorization", "acl:accessTo": { "@id": "./" },
                "acl:default": { "@id": "./" }, "acl:mode": modes });
            let who = who.as_object().unwrap().clone();
            rule.as_object_mut().unwrap().extend(who);
            rule
        };
        let named = |who: &Identity| json!({ "acl:agent": { "@id": format!("did:nostr:{}", who.pubkey()) } });
        let mut graph = vec![
            rule(named(&held), &["acl:Read", "acl:Write", "acl:Control"]),
            rule(named(&helper), &["acl:Read", "acl:Write", "acl:Control"]),
            rule(named(&fresh), &["acl:Read", "acl:Write"]),
        ];
        if open {
            let everyone = json!({ "acl:agentClass": { "@id": "foaf:Agent" } });
            graph.push(rule(everyone, &["acl:Read"]));
        }
        json!({ "@context": { "acl": "http://www.w3.org/ns/auth/acl#" }, "@graph": graph })
            .to_string()
    };
    on_one_thread(async {
        let client = reqwest::Client::new();
        let ask = async |by: &Identity, method: &str, path: &str, kind: &str, body: &str| {
            let url = format!("{base}{pod}{path}");
            let sent = (method != "DELETE").then_some(body.as_bytes());
            let token = by.nip98(&url, method, sent).unwrap();
            let mut request = client
                .request(method.parse().unwrap(), &url)
                .header("Authorization", token);
            if sent.is_some() {
                request = request.header("Content-Type", kind).body(body.to_string());
            }
            let answer = request.send().await.unwrap();
            let status = answer.status().as_u16();
            let said: serde_json::Value = answer.json().await.unwrap_or_default();
            (status, said)
        };
        let done = |(status, said): (u16, serde_json::Value), what: &str| {
            assert!((200..300).contains(&status), "{what}: {status} {said}");
        };
        let judged = |answer: (u16, serde_json::Value), by: &Identity, what: &str| {
            if refusal.is_empty() {
                return done(answer, what);
            }
            let (why, reason) = match by.pubkey() == held.pubkey() {
                _ if busy => (refusal.as_str(), "standing_unavailable"),
                true => (refusal.as_str(), "account_sanctioned"),
                false => (RESTRICTED, "pod_restricted"),
            };
            assert_eq!(answer.0, status, "{what}: {}", answer.1);
            assert_eq!(answer.1["error"], why, "{what}");
            assert_eq!(answer.1["reason"], reason, "{what}");
        };
        let text = format!("run {run}");
        if run == "0" {
            assert!(refusal.is_empty(), "the first run makes the pod");
            done(
                ask(&held, "POST", "/.provision", "application/json", "{}").await,
                "pod",
            );
            for (path, open) in [("/public/.acl", true), ("/private/.acl", false)] {
                done(
                    ask(&held, "PUT", path, "application/ld+json", &rules(open)).await,
                    path,
                );
            }
        }
        // A file for each run to take away, and a private folder in the public one.
        if refusal.is_empty() {
            for n in 0..9 {
                let path = format!("/public/old-{n}.txt");
                done(ask(&held, "PUT", &path, "text/plain", "old").await, &path);
            }
            let path = "/public/closed/.acl";
            done(
                ask(&held, "PUT", path, "application/ld+json", &rules(false)).await,
                path,
            );
        }

        for by in [&held, &helper, &fresh] {
            let who = &by.pubkey()[..8];
            for (method, path) in [
                ("PUT", format!("/public/new-{who}-{run}.txt")),
                ("PUT", "/public/old-8.txt".to_string()),
                ("POST", format!("/public/posted-{who}-{run}.txt")),
                ("POST", "/public/".to_string()),
            ] {
                let answer = ask(by, method, &path, "text/plain", &text).await;
                judged(answer, by, &format!("{method} {path} by {who}"));
            }
            // Refused before the patch is read.
            let answer = ask(by, "PATCH", "/public/old-8.txt", "text/plain", "x").await;
            match refusal.is_empty() {
                true => assert!(![403, 503].contains(&answer.0), "PATCH: {}", answer.1),
                false => judged(answer, by, "PATCH"),
            }
            // What is private is as ever.
            let path = format!("/private/note-{who}.txt");
            done(ask(by, "PUT", &path, "text/plain", &text).await, &path);
        }
        for path in [
            format!("/profile/picture-{run}"),
            format!("/media/public/{run}.png?for=profile"),
        ] {
            let answer = ask(&held, "PUT", &path, "image/png", &text).await;
            judged(answer, &held, &path);
        }
        let path = format!("/media/zones/films/{run}.png");
        let answer = ask(&held, "PUT", &path, "image/png", &text).await;
        judged(answer, &held, &path);

        // Rules: one that opens something, and the end of one that closes it.
        for by in [&held, &helper] {
            let answer = ask(
                by,
                "PUT",
                "/private/.acl",
                "application/ld+json",
                &rules(true),
            )
            .await;
            judged(answer, by, "a rule that opens");
            let answer = ask(
                by,
                "PUT",
                "/private/.acl",
                "application/ld+json",
                &rules(false),
            )
            .await;
            done(answer, "a rule that closes");
        }
        let answer = ask(&held, "DELETE", "/public/closed/.acl", "", "").await;
        judged(answer, &held, "the end of a rule that closes");
        if refusal.is_empty() {
            let path = "/public/closed/.acl";
            let answer = ask(&held, "PUT", path, "application/ld+json", &rules(false)).await;
            done(answer, "there again for the next run");
        }

        // They read, take a file away, and do not put it back.
        let path = format!("/public/old-{run}.txt");
        let read = client
            .get(format!("{base}{pod}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(read.status().as_u16(), 200);
        done(ask(&held, "DELETE", &path, "", "").await, "taking away");
        let answer = ask(&held, "PUT", &path, "text/plain", "old").await;
        judged(answer, &held, "putting back");
    });
}

/// A pod is made for a member under a ban, as it is for anybody, but the name they
/// chose is not on the card. The script has banned one of two.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_new_pod_names_nobody_under_a_sanction() {
    let base = local("GATES_POD");
    on_one_thread(async {
        let http = Http::new().unwrap();
        for (who, named) in [("NAMED", false), ("READER", true)] {
            let id = Identity::from_env(&format!("GATES_{who}_SK")).unwrap();
            let pod = format!("{base}/pods/{}", id.pubkey());
            let body = json!({ "display_name": "Chosen Name" });
            let url = format!("{pod}/.provision");
            let made = http.post_signed(&id, &url, &body);
            assert_eq!(made.await.unwrap().status, 201, "{who}");
            let card = reqwest::get(format!("{pod}/profile/card.jsonld"))
                .await
                .unwrap();
            assert_eq!(card.status().as_u16(), 200, "{who}");
            let card = card.text().await.unwrap();
            assert_eq!(card.contains("Chosen Name"), named, "{who}: {card}");
        }
        // Taking all of it away stays open to them.
        let id = Identity::from_env("GATES_NAMED_SK").unwrap();
        let url = format!("{base}/pods/{}/.deprovision", id.pubkey());
        let gone = http.post_signed(&id, &url, &json!({})).await.unwrap();
        assert_eq!(gone.status, 200, "{}", gone.body);
    });
}

/// The script sets `MEDIA_PUBLIC_REQUIRE_FOR = true`, without quotes: a public
/// file that does not say what it is for is refused.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn the_pod_reads_a_switch_without_quotes() {
    let base = local("GATES_POD");
    let owner = Identity::from_env("GATES_OWNER_SK").unwrap();
    let secret = hex::decode(std::env::var("GATES_OWNER_SK").unwrap()).unwrap();
    let secret: [u8; 32] = secret.try_into().unwrap();
    on_one_thread(async {
        let pod = format!("{base}/pods/{}", owner.pubkey());
        let http = Http::new().unwrap();
        let url = format!("{pod}/.provision");
        let made = http.post_signed(&owner, &url, &json!({})).await.unwrap();
        assert_eq!(made.status, 201, "{}", made.body);
        for (query, status) in [("", 400), ("?for=profile", 201)] {
            let url = format!("{pod}/media/public/a.jpg{query}");
            let body = [0xff, 0xd8, 0xff, 0xe0, 0, 16];
            let auth =
                nostr_bbs_core::nip98::sign_request_header(&secret, &url, "PUT", Some(&body));
            let put = reqwest::Client::new().put(&url).body(body.to_vec());
            let put = put.header("Authorization", auth.unwrap());
            let answer = put
                .header("Content-Type", "image/jpeg")
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status(), status, "{}", answer.text().await.unwrap());
        }
    });
}

/// The script sets `SEARCH_DEBUG_OPS = true`, without quotes: answers carry the
/// number of storage reads.
#[test]
#[ignore = "needs a local search worker: scripts/tests/worker-gates-local.sh"]
fn the_search_worker_reads_a_switch_without_quotes() {
    let url = format!("{}/health", local("GATES_SEARCH"));
    on_one_thread(async {
        let answer = reqwest::get(url).await.unwrap();
        assert!(answer.headers().contains_key("x-search-r2-ops"));
    });
}

/// The script sets `RECIPIENT_KEYS_ENABLED = true`, without quotes: the route
/// exists, and asks who is calling.
#[test]
#[ignore = "needs a local auth worker: scripts/tests/worker-gates-local.sh"]
fn the_auth_worker_reads_a_switch_without_quotes() {
    let url = format!("{}/api/recipient-keys/lookup", local("GATES_AUTH"));
    on_one_thread(async {
        assert_eq!(reqwest::get(url).await.unwrap().status(), 401);
    });
}

/// A folder is listed for its owner and for a key its rules name, and a file in
/// it opens for whoever the rules let read. The script made five folders in the
/// admin's pod, each with the file `kept-name.txt`: `public/` and
/// `media/public/` have a rule for everyone, `signed/` one for any signed-in
/// key, `shared/` also names the other member, and `unnamed/` does not name
/// its owner.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_folder_is_listed_for_its_owner_and_whom_it_names() {
    const FILE: &str = "kept-name.txt";
    let base = local("GATES_POD");
    let key = |name: &str| -> [u8; 32] {
        let hex = std::env::var(format!("GATES_{name}_SK")).unwrap();
        hex::decode(hex).unwrap().try_into().unwrap()
    };
    let (owner, named, stranger) = (key("ADMIN"), key("OTHER"), key("OWNER"));
    let admin = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let pod = format!("{base}/pods/{}", admin.pubkey());
    on_one_thread(async {
        let client = reqwest::Client::new();
        // Two equal requests in one second are one signed token, and the second
        // is refused as a replay, so each address here is numbered.
        let sent = std::cell::Cell::new(0);
        let ask = async |by: Option<&[u8; 32]>, method: &str, path: &str, extra: (&str, &str)| {
            sent.set(sent.get() + 1);
            let mark = if path.contains('?') { '&' } else { '?' };
            let url = format!("{pod}{path}{mark}n={}", sent.get());
            let mut request = client
                .request(method.parse().unwrap(), &url)
                .header(extra.0, extra.1);
            if let Some(key) = by {
                // The worker reads a method it does not know as GET.
                let signed = if method == "HEAD" { "HEAD" } else { "GET" };
                let auth = nostr_bbs_core::nip98::sign_request_header(key, &url, signed, None);
                request = request.header("Authorization", auth.unwrap());
            }
            let answer = request.send().await.unwrap();
            let status = answer.status().as_u16();
            let headers = format!("{:?}", answer.headers());
            let body = answer.text().await.unwrap();
            (status, headers, body)
        };
        let plain = ("Accept", "*/*");

        let folders = [
            "/public/",
            "/media/public/",
            "/signed/",
            "/shared/",
            "/unnamed/",
            "/public/deep/",
        ];
        for folder in folders {
            // Every way of asking for the folder itself.
            for method in ["GET", "HEAD", "PROPFIND"] {
                let (status, headers, body) = ask(None, method, folder, plain).await;
                assert_eq!(status, 401, "{method} {folder}: {body}");
                assert!(!(headers + &body).contains(FILE), "{method} {folder}");
                let (status, headers, body) = ask(Some(&stranger), method, folder, plain).await;
                assert_eq!(status, 403, "{method} {folder}: {body}");
                assert!(!(headers + &body).contains(FILE), "{method} {folder}");
            }
            for extra in [
                ("Accept", "text/turtle"),
                ("Accept", "text/html"),
                ("Accept", "application/ld+json"),
                ("Range", "bytes=0-9999"),
                ("If-None-Match", "*"),
                ("X-HTTP-Method-Override", "PROPFIND"),
            ] {
                for by in [None, Some(&stranger)] {
                    let (status, _, body) = ask(by, "GET", folder, extra).await;
                    assert!(
                        [401, 403].contains(&status),
                        "{extra:?} {folder}: {status} {body}"
                    );
                }
            }
            // Its neighbours: other spellings, its rules and its own records.
            let bare = folder.trim_end_matches('/');
            for path in [
                bare.to_string(),
                format!("{folder}/"),
                format!("{folder}./"),
                format!("{folder}?format=ascii"),
                format!("{folder}?ticket"),
                format!("{folder}.acl"),
                format!("{folder}.meta"),
                format!("{bare}.acl"),
                format!("{bare}.meta"),
                format!("{folder}.notifications"),
            ] {
                for by in [None, Some(&stranger)] {
                    let (status, headers, body) = ask(by, "GET", &path, plain).await;
                    assert!(status >= 400, "{path}: {status} {body}");
                    assert!(!(headers + &body).contains(FILE), "{path}");
                }
            }
            // The owner lists it, and no cache may keep the answer.
            let (status, headers, body) = ask(Some(&owner), "GET", folder, plain).await;
            assert_eq!(status, 200, "{folder}: {body}");
            assert!(body.contains(FILE), "{folder}: {body}");
            assert!(headers.contains("private, no-store"), "{folder}: {headers}");
        }
        // The folders above them, in both spellings of the root.
        for path in ["", "/", "/media/"] {
            for by in [None, Some(&stranger)] {
                let (status, _, body) = ask(by, "GET", path, plain).await;
                assert!([401, 403].contains(&status), "{path}: {status} {body}");
            }
        }

        // A member the rules name lists that folder, and only that one.
        let (status, _, body) = ask(Some(&named), "GET", "/shared/", plain).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(FILE), "{body}");
        for folder in ["/public/", "/media/public/", "/signed/"] {
            let (status, _, body) = ask(Some(&named), "GET", folder, plain).await;
            assert_eq!(status, 403, "{folder}: {body}");
        }

        // Links to the files themselves follow the rules.
        for folder in ["/public/", "/media/public/", "/shared/", "/public/deep/"] {
            for method in ["GET", "HEAD"] {
                let path = format!("{folder}{FILE}");
                let (status, _, body) = ask(None, method, &path, plain).await;
                assert_eq!(status, 200, "{method} {path}: {body}");
            }
        }
        let file = format!("/signed/{FILE}");
        assert_eq!(ask(None, "GET", &file, plain).await.0, 401);
        assert_eq!(ask(Some(&stranger), "GET", &file, plain).await.0, 200);
    });
}

/// The policy on every answer of the pod worker: no script, no origin.
const POD_POLICY: &str = "default-src 'none'; media-src 'self'; sandbox";

/// What the pod says about a file, whatever type it was stored with: scripts are
/// blocked, the type is never guessed, and only a short list of types is shown
/// in the browser. The script put these files in the bucket itself, so that a
/// stored type can be anything.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_pod_file_cannot_run_a_script_whatever_its_type() {
    let base = local("GATES_POD");
    let admin = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let pod = format!("{base}/pods/{}", admin.pubkey());
    on_one_thread(async {
        let client = reqwest::Client::new();
        // Name in the bucket, type it is served as, shown in the browser.
        for (name, served, shown) in [
            ("picture", "image/png", true),
            ("clip", "video/mp4", true),
            // The type decides, whatever the name or the contents.
            ("fake.html", "video/webm; codecs=\"vp8,opus\"", true),
            ("named.mp4", "text/html", false),
            // A stored type that is a list.
            ("listed", "application/octet-stream", false),
            ("text", "text/plain; charset=utf-8", true),
            ("page", "text/html", false),
            ("drawing", "image/svg+xml", false),
            ("feed", "application/xml", false),
            ("odd", "application/x-odd", false),
            ("shouted", "application/x-odd; charset=utf-8", false),
            ("broken", "application/octet-stream", false),
            ("untyped", "application/octet-stream", false),
        ] {
            let url = format!("{pod}/public/{name}");
            for asked in [
                client.get(&url),
                client.get(&url).header("Range", "bytes=0-1"),
                client.get(&url).header("Accept", "text/html"),
                client.get(format!("{url}?format=html")),
                client.head(&url),
            ] {
                let answer = asked.send().await.unwrap();
                assert!(answer.status().is_success(), "{name}: {}", answer.status());
                let header = |n: &str| {
                    let value = answer.headers().get(n)?;
                    Some(value.to_str().unwrap().to_string())
                };
                assert_eq!(header("content-type").as_deref(), Some(served), "{name}");
                assert_eq!(
                    header("content-security-policy").as_deref(),
                    Some(POD_POLICY),
                    "{name}"
                );
                assert_eq!(
                    header("x-content-type-options").as_deref(),
                    Some("nosniff"),
                    "{name}"
                );
                let download = (!shown).then_some("attachment");
                assert_eq!(header("content-disposition").as_deref(), download, "{name}");
            }
        }
    });
}

/// An upload whose type is not one plain media type is refused, and any other
/// is stored in one spelling.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_pod_stores_a_type_in_one_spelling_or_refuses_it() {
    let base = local("GATES_POD");
    let secret = std::env::var("GATES_ADMIN_SK").unwrap();
    let secret: [u8; 32] = hex::decode(secret).unwrap().try_into().unwrap();
    let admin = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let folder = format!("{base}/pods/{}/public/", admin.pubkey());
    on_one_thread(async {
        let client = reqwest::Client::new();
        for (n, (sent, stored)) in [
            (
                "Text/Plain ;charset=utf-8",
                Some("text/plain; charset=utf-8"),
            ),
            ("image/PNG", Some("image/png")),
            (
                "audio/x-odd;codecs=a1,b2",
                Some("audio/x-odd; codecs=\"a1,b2\""),
            ),
            ("image/png, image/png", None),
            ("text/plain;charset=utf-8, image/png", None),
            ("picture", None),
        ]
        .into_iter()
        .enumerate()
        {
            for method in ["PUT", "POST"] {
                let url = match method {
                    "PUT" => format!("{folder}sent-{n}"),
                    _ => folder.clone(),
                };
                let body = format!("{method} {n}").into_bytes();
                let auth =
                    nostr_bbs_core::nip98::sign_request_header(&secret, &url, method, Some(&body));
                let answer = client
                    .request(method.parse().unwrap(), &url)
                    .header("Authorization", auth.unwrap())
                    .header("Content-Type", sent)
                    .header("Slug", format!("posted-{n}"))
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                let status = answer.status().as_u16();
                let text = answer.text().await.unwrap();
                let Some(stored) = stored else {
                    assert_eq!(status, 415, "{method} {sent}: {text}");
                    assert!(text.contains("bad_content_type"), "{method} {sent}: {text}");
                    continue;
                };
                assert_eq!(status, 201, "{method} {sent}: {text}");
                let name = if method == "PUT" { "sent" } else { "posted" };
                let read = client.get(format!("{folder}{name}-{n}")).send().await;
                let read = read.unwrap();
                assert_eq!(read.headers()["content-type"], stored, "{method} {sent}");
            }
        }
    });
}

fn key(var: &str) -> [u8; 32] {
    let bytes = hex::decode(std::env::var(var).unwrap()).unwrap();
    bytes.try_into().unwrap()
}

/// The addresses that [`every_answer_of_the_pod_worker_blocks_scripts`] walks,
/// for the pods of `me` and `other`.
fn routes(me: &str, other: &str) -> Vec<String> {
    let (pod, other) = (format!("/pods/{me}"), format!("/pods/{other}"));
    let zone = format!("{pod}/media/zones/none/1700000000000-abcd-a.png");
    vec![
        "/".into(),
        "/health".into(),
        "/nothing".into(),
        "/.well-known/solid".into(),
        "/.well-known/webfinger".into(),
        "/.well-known/webledgers/webledgers.json".into(),
        "/.well-known/nostr.json".into(),
        "/.well-known/nostr.json?name=x".into(),
        "/.well-known/did/nostr/x.json".into(),
        format!("/.well-known/did/nostr/{me}.json"),
        format!("/.well-known/webfinger?resource=acct:{me}@example.com"),
        "/.quota".into(),
        "/.pods".into(),
        "/pay/.info".into(),
        "/pay/nothing".into(),
        "/pods/short/x".into(),
        pod.clone(),
        format!("{pod}/"),
        format!("{pod}/public/"),
        format!("{pod}/public/text"),
        format!("{pod}/public/broken"),
        format!("{pod}/public/nothing"),
        format!("{pod}/public/.acl"),
        format!("{pod}/public/%2e%2e/x"),
        format!("{pod}/profile/card"),
        format!("{pod}/profile/card.jsonld"),
        format!("{pod}/private/x"),
        format!("{pod}/.git/HEAD"),
        format!("{pod}/info/refs?service=git-upload-pack"),
        format!("{other}/.provision"),
        format!("{other}/.deprovision"),
        zone.clone(),
        format!("{zone}?ticket"),
        format!("{zone}?exp=1&sig=2"),
    ]
}

/// Every address the worker's router names is walked: a route added to `lib.rs`
/// fails here until it is in [`routes`]. A name that ends in `/` starts a group,
/// and one address of the group is enough.
#[test]
fn the_walk_visits_every_route_the_pod_worker_names() {
    let source = include_str!("../../nostr-bbs-pod-worker/src/lib.rs");
    let source = source.split_once("#[cfg(test)]\nmod tests").unwrap().0;
    let named: std::collections::BTreeSet<&str> = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split('"').skip(1).step_by(2))
        .filter(|text| text.starts_with('/') && !text.contains('{'))
        .collect();
    assert!(named.len() >= 14, "{named:?}");

    let walked = routes("me", "other");
    let walked: Vec<&str> = walked
        .iter()
        .map(|path| path.split('?').next().unwrap())
        .flat_map(|path| {
            let in_pod = ["/pods/me", "/pods/other"].map(|pod| path.strip_prefix(pod));
            [Some(path), in_pod[0], in_pod[1]]
        })
        .flatten()
        .collect();
    for name in named {
        let visited = walked
            .iter()
            .any(|path| *path == name || name.ends_with('/') && path.starts_with(name));
        assert!(visited, "the router names {name}, which no walk visits");
    }
}

/// Every answer carries the script block and forbids guessing the type: each
/// route and method, asked well and badly, by nobody, a stranger and the owner.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn every_answer_of_the_pod_worker_blocks_scripts() {
    let base = local("GATES_POD");
    let (owner, stranger) = (key("GATES_ADMIN_SK"), key("GATES_STRANGER_SK"));
    let me = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let me = me.pubkey();
    let pod = format!("/pods/{me}");
    let other = Identity::from_env("GATES_STRANGER_SK").unwrap();
    on_one_thread(async {
        let client = reqwest::Client::new();
        let sent = std::cell::Cell::new(0);
        // The status and headers of one request; both rules are checked here.
        let ask = async |by: Option<&[u8; 32]>,
                         method: &str,
                         path: &str,
                         body: &str,
                         extra: &[(&str, &str)]| {
            sent.set(sent.get() + 1);
            let mark = if path.contains('?') { '&' } else { '?' };
            let url = format!("{base}{path}{mark}n={}", sent.get());
            let mut request = client.request(method.parse().unwrap(), &url);
            for (name, value) in extra {
                request = request.header(*name, *value);
            }
            let has_body = matches!(method, "PUT" | "POST" | "PATCH");
            if let Some(key) = by {
                let signed = has_body.then_some(body.as_bytes());
                // The worker reads a method it does not know as GET.
                let name = if method == "PROPFIND" { "GET" } else { method };
                let auth = nostr_bbs_core::nip98::sign_request_header(key, &url, name, signed);
                request = request.header("Authorization", auth.unwrap());
            }
            if has_body {
                request = request.body(body.to_string());
            }
            let answer = request.send().await.unwrap();
            let status = answer.status().as_u16();
            let said = |name: &str| {
                answer
                    .headers()
                    .get(name)
                    .map(|v| v.to_str().unwrap().to_string())
            };
            let what = format!("{method} {path} {extra:?} {body:?}: {status}");
            assert_eq!(
                said("content-security-policy").as_deref(),
                Some(POD_POLICY),
                "{what}"
            );
            assert_eq!(
                said("x-content-type-options").as_deref(),
                Some("nosniff"),
                "{what}"
            );
            (status, said("content-disposition"))
        };
        let plain = [("Content-Type", "text/plain")];

        // Every route by every method and every asker, with a body that is good
        // for some of them and one that is good for none.
        let routes = routes(me, other.pubkey());
        for path in &routes {
            for method in [
                "GET", "HEAD", "OPTIONS", "PROPFIND", "PUT", "POST", "PATCH", "DELETE",
            ] {
                // Kept for the tests that read it.
                if method == "DELETE" && path.ends_with("/public/.acl") {
                    continue;
                }
                for by in [None, Some(&stranger), Some(&owner)] {
                    ask(by, method, path, "{", &plain).await;
                    if matches!(method, "PUT" | "POST" | "PATCH") {
                        ask(by, method, path, "[]", &[("Content-Type", "picture")]).await;
                    }
                }
            }
        }

        // The ways a good request ends, and the ways the owner's own goes wrong.
        let own = Some(&owner);
        let file = format!("{pod}/public/walk.json");
        let json = [("Content-Type", "application/json")];
        assert_eq!(ask(own, "PUT", &file, "{\"a\":1}", &json).await.0, 201);
        assert_eq!(
            ask(None, "GET", &file, "", &[("If-None-Match", "*")])
                .await
                .0,
            304
        );
        assert_eq!(
            ask(None, "GET", &file, "", &[("Range", "bytes=0-1")])
                .await
                .0,
            206
        );
        assert_eq!(
            ask(None, "GET", &file, "", &[("Range", "bytes=999-")])
                .await
                .0,
            416
        );
        assert_eq!(
            ask(own, "PUT", &file, "{}", &[json[0], ("If-Match", "\"x\"")])
                .await
                .0,
            412
        );
        let set = "[{\"op\":\"replace\",\"path\":\"/a\",\"value\":2}]";
        assert_eq!(ask(own, "PATCH", &file, set, &json).await.0, 200);
        // A body that is no patch, a patch that does not fit, a file that is no JSON.
        assert_eq!(ask(own, "PATCH", &file, "{", &json).await.0, 500);
        let astray = set.replace("/a", "/b/c");
        assert_eq!(ask(own, "PATCH", &file, &astray, &json).await.0, 500);
        let note = format!("{pod}/public/note.txt");
        assert_eq!(ask(own, "PUT", &note, "note", &plain).await.0, 201);
        assert_eq!(ask(own, "PATCH", &note, set, &json).await.0, 500);
        assert_eq!(ask(own, "DELETE", &file, "", &[]).await.0, 200);

        // A page stored over a video is a page: `ask` checks the policy.
        let over = format!("{pod}/public/replaced");
        let page = [("Content-Type", "text/html")];
        assert_eq!(ask(own, "PUT", &over, "<p>", &page).await.0, 201);
        let shown = ask(None, "GET", &over, "", &[]).await;
        assert_eq!(shown, (200, Some("attachment".into())));

        // The type is judged only once the asker may write.
        let bad = [("Content-Type", "picture")];
        assert_eq!(ask(None, "PUT", &note, "x", &bad).await.0, 401);
        assert_eq!(ask(Some(&stranger), "PUT", &note, "x", &bad).await.0, 403);
        assert_eq!(ask(own, "PUT", &note, "x", &bad).await.0, 415);

        // The worker's own page opens in the browser.
        let (status, shown) = ask(None, "GET", &format!("{pod}/profile/card"), "", &[]).await;
        assert_eq!((status, shown.as_deref()), (200, Some("inline")));
    });
}

/// `Access-Control-Allow-Origin: null` is on a video that anyone with the link
/// gets without signing in, when it is asked for with `Origin: null`, and on
/// nothing else. The script put one video in `public/`, one in `closed/`,
/// which only the owner may read, and one in a zone.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn a_page_without_an_origin_reads_only_videos_open_to_everyone() {
    const ACAO: &str = "access-control-allow-origin";
    let base = local("GATES_POD");
    let me = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let pod = format!("{base}/pods/{}", me.pubkey());
    let zoned = std::env::var("GATES_ZONE_VIDEO").unwrap();
    let zoned = format!("{pod}/media/zones/films/{zoned}");
    let owner = key("GATES_ADMIN_SK");
    on_one_thread(async {
        let http = Http::new().unwrap();
        let minted = http
            .get_signed(&me, &format!("{zoned}?ticket"))
            .await
            .unwrap();
        assert_eq!(minted.status, 200, "{}", minted.body);
        let ticketed = minted.body["url"].as_str().unwrap().to_string();
        let spoilt = format!("{}x", ticketed);
        let client = reqwest::Client::new();
        let ask = async |method: &str, url: &str, signed: bool, extra: &[(&str, &str)]| {
            let mut request = client.request(method.parse().unwrap(), url);
            if signed {
                let auth = nostr_bbs_core::nip98::sign_request_header(&owner, url, method, None);
                request = request.header("Authorization", auth.unwrap());
            }
            for (name, value) in extra {
                request = request.header(*name, *value);
            }
            let answer = request.send().await.unwrap();
            let status = answer.status().as_u16();
            let mut headers = std::collections::BTreeMap::new();
            for (name, value) in answer.headers() {
                if !["date", "cf-ray"].contains(&name.as_str()) {
                    let all: &mut String = headers.entry(name.to_string()).or_default();
                    *all = format!("{all}{}, ", value.to_str().unwrap());
                }
            }
            (status, headers, answer.bytes().await.unwrap())
        };
        let null = ("Origin", "null");

        // The answers that carry it, and the same request without any header.
        for url in [format!("{pod}/public/clip"), ticketed.clone()] {
            let etag = ask("HEAD", &url, false, &[]).await.1["etag"].clone();
            let etag = etag.trim_end_matches(", ");
            for (method, extra, expected) in [
                ("GET", None, 200),
                ("GET", Some(("Range", "bytes=0-1")), 206),
                ("GET", Some(("If-None-Match", etag)), 304),
                ("HEAD", None, 200),
            ] {
                let extra: Vec<_> = extra.into_iter().collect();
                let (status, mut plain, bytes) = ask(method, &url, false, &extra).await;
                assert_eq!(status, expected, "{method} {url}");
                let with_null = [&extra[..], &[null]].concat();
                let (same, mut headers, got) = ask(method, &url, false, &with_null).await;
                assert_eq!((same, got), (status, bytes), "{method} {url}");
                assert_eq!(
                    headers.remove(ACAO).as_deref(),
                    Some("null, "),
                    "{status} {url}"
                );
                assert!(headers["vary"].contains("Origin"), "{headers:?}");
                assert!(!headers.contains_key("access-control-allow-credentials"));
                // Nothing else differs.
                plain.remove(ACAO);
                plain.remove("access-control-allow-credentials");
                assert_eq!(headers, plain, "{method} {url}");
            }
        }

        // None of these does: signed, not a video, refused, missing, not a read,
        // or from any other origin.
        let private = format!("{pod}/closed/clip");
        let [clip, picture, text, page, missing, folder] =
            ["clip", "picture", "text", "named.mp4", "nothing", ""]
                .map(|n| format!("{pod}/public/{n}"));
        for (method, url, signed, status) in [
            ("GET", &private, false, 401),
            ("GET", &private, true, 200),
            ("HEAD", &private, true, 200),
            ("GET", &zoned, false, 401),
            ("GET", &zoned, true, 200),
            ("GET", &spoilt, false, 403),
            ("GET", &format!("{zoned}?exp=1&sig=x"), false, 403),
            ("POST", &ticketed, false, 405),
            ("GET", &clip, true, 200),
            ("GET", &picture, false, 200),
            ("GET", &text, false, 200),
            ("GET", &page, false, 200),
            ("GET", &missing, false, 404),
            ("GET", &format!("{base}/health"), false, 200),
            ("OPTIONS", &clip, false, 204),
            ("PUT", &clip, false, 401),
        ] {
            let (got, headers, _) = ask(method, url, signed, &[null]).await;
            assert_eq!(got, status, "{method} {url} {signed}");
            let acao = headers.get(ACAO).map(String::as_str);
            assert_ne!(acao, Some("null, "), "{method} {url} {signed}");
        }
        assert_ne!(
            ask("GET", &folder, false, &[null])
                .await
                .1
                .get(ACAO)
                .unwrap(),
            "null, "
        );
        let (status, headers, _) = ask("GET", &clip, false, &[null, ("Range", "bytes=999-")]).await;
        assert_eq!((status, headers[ACAO] == "null, "), (416, false));
        for origin in ["https://other.example", "NULL", "null null"] {
            let (status, headers, _) = ask("GET", &clip, false, &[("Origin", origin)]).await;
            assert_eq!(
                (status, headers[ACAO] == "null, "),
                (200, false),
                "{origin}"
            );
        }
    });
}

/// Uploads the files that `pod-open-by-link.mjs` opens, each with its type, but
/// for the videos: the pod takes those only in a zone.
#[test]
#[ignore = "needs a local pod worker: scripts/tests/worker-gates-local.sh"]
fn put_the_files_to_open_by_link() {
    let base = local("GATES_POD");
    let dir = std::env::var("GATES_FILES").unwrap();
    let me = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let list = std::fs::read_to_string(format!("{dir}/list")).unwrap();
    on_one_thread(async {
        for line in list.lines().filter(|line| !line.contains("|video/")) {
            let (name, media) = line.split_once('|').unwrap();
            let url = format!("{base}/pods/{}/public/open/{name}", me.pubkey());
            let bytes = std::fs::read(format!("{dir}/{name}")).unwrap();
            let auth = nostr_bbs_core::nip98::sign_request_header(
                &key("GATES_ADMIN_SK"),
                &url,
                "PUT",
                Some(&bytes),
            );
            let request = reqwest::Client::new().put(&url).body(bytes);
            let request = request
                .header("Authorization", auth.unwrap())
                .header("Content-Type", media);
            assert_eq!(request.send().await.unwrap().status(), 201, "{name}");
        }
        // The rendering as text is the worker's own page, and opens too.
        let picture = format!("{base}/pods/{}/public/open/real-image-png", me.pubkey());
        let page = reqwest::get(format!("{picture}?format=ascii"))
            .await
            .unwrap();
        assert_eq!(page.status(), 200);
        assert_eq!(page.headers()["content-disposition"], "inline");
    });
}

/// Every search route but the status asks for an admin first.
#[test]
#[ignore = "needs a local search worker: scripts/tests/worker-gates-local.sh"]
fn every_search_route_but_the_status_asks_for_an_admin() {
    let base = local("GATES_SEARCH");
    let admin = Identity::from_env("GATES_ADMIN_SK").unwrap();
    let other = Identity::from_env("GATES_OTHER_SK").unwrap();
    on_one_thread(async {
        let http = Http::new().unwrap();
        for path in ["/", "/health", "/status"] {
            let answer = http.get_plain(&format!("{base}{path}")).await.unwrap();
            assert_eq!(answer.status, 200, "{path}: {}", answer.body);
        }
        for path in ["/search", "/embed", "/ingest", "/admin/purge"] {
            let url = format!("{base}{path}");
            assert_eq!(unsigned(&url).await, 401, "{path}");
            let answer = http.post_signed(&other, &url, &json!({})).await.unwrap();
            assert_eq!(answer.status, 403, "{path}: {}", answer.body);
            let answer = http.post_signed(&admin, &url, &json!({})).await.unwrap();
            let refused = [401, 403, 404].contains(&answer.status);
            assert!(!refused, "{path}: {} {}", answer.status, answer.body);
        }
    });
}

/// The search worker's admin routes, for an admin in the state the script has set:
/// each is refused with `GATES_REFUSAL`, or by none of that when it is empty. The
/// status page is served in every state and names `GATES_MISSING`.
#[test]
#[ignore = "needs a local search worker: scripts/tests/worker-gates-local.sh"]
fn a_sanctioned_admin_uses_no_search_route() {
    let base = local("GATES_SEARCH");
    let refusal = std::env::var("GATES_REFUSAL").unwrap();
    let missing: Vec<String> = std::env::var("GATES_MISSING").into_iter().collect();
    let id = |name: &str| Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
    let (admin, other) = (id("ADMIN"), id("OTHER"));
    let status = match refusal.as_str() {
        why if why.starts_with("error: ") => 503,
        _ => 403,
    };
    on_one_thread(async {
        let http = Http::new().unwrap();
        for path in ["/search", "/embed", "/ingest", "/admin/purge"] {
            let url = format!("{base}{path}");
            // Whoever is no admin is told that, and nothing of the lookup.
            let answer = http.post_signed(&other, &url, &json!({})).await.unwrap();
            assert_eq!(answer.status, 403, "{path}: {}", answer.body);
            assert_eq!(answer.body["error"], "Not authorized", "{path}");
            assert_eq!(unsigned(&url).await, 401, "{path}");
            let answer = http.post_signed(&admin, &url, &json!({})).await.unwrap();
            if refusal.is_empty() {
                let refused = [401, 403, 404, 503].contains(&answer.status);
                assert!(!refused, "{path}: {} {}", answer.status, answer.body);
            } else {
                assert_eq!(answer.status, status, "{path}: {}", answer.body);
                assert_eq!(answer.body["error"], json!(refusal), "{path}");
            }
        }
        let answer = http.get_plain(&format!("{base}/status")).await.unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body["missingBindings"], json!(missing));
    });
}

/// A kanban case is served to admins and whoever asked, and a kanban decision to
/// admins; every other case and decision to any signed caller. The script stored
/// one case of each form, all asked for by the owner, and three decisions.
#[test]
#[ignore = "needs a local auth worker: scripts/tests/worker-gates-local.sh"]
fn a_kanban_case_is_served_to_admins_and_whoever_asked() {
    const KANBAN: [&str; 3] = ["kanban-approval:1", "kanban-move-c-1", "older-1"];
    const PANEL: &str = "panel-1";
    let base = local("GATES_AUTH");
    let callers = [
        // caller, sees kanban cases, sees kanban decisions
        ("ADMIN", true, true),
        ("OWNER", true, false),
        // Allow-listed with a cohort, allow-listed without one, not allow-listed.
        ("READER", false, false),
        ("OTHER", false, false),
        ("STRANGER", false, false),
    ];
    on_one_thread(async {
        let ids = |answer: &HttpAnswer, list: &str, key: &str| -> Vec<String> {
            assert_eq!(answer.status, 200, "{}", answer.body);
            let rows = answer.body[list].as_array().unwrap().iter();
            let mut ids: Vec<String> = rows.map(|r| r[key].as_str().unwrap().into()).collect();
            ids.sort();
            ids
        };
        for (n, (name, cases, decisions)) in callers.into_iter().enumerate() {
            // The worker allows 20 requests a minute from one address.
            let mut headers = reqwest::header::HeaderMap::new();
            let address = format!("192.0.2.{}", n + 1);
            headers.insert("CF-Connecting-IP", address.parse().unwrap());
            let http = Http::with_headers(headers).unwrap();
            let caller = Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
            let mut served = vec![PANEL];
            if cases {
                served.splice(0..0, KANBAN);
            }
            let url = format!("{base}/api/governance/cases");
            assert_eq!(http.get_plain(&url).await.unwrap().status, 401);
            let answer = http.get_signed(&caller, &url).await.unwrap();
            assert_eq!(ids(&answer, "cases", "id"), served, "{name}");
            if !cases {
                assert!(!answer.body.to_string().contains("kept"), "{name}");
            }

            for case in KANBAN.into_iter().chain([PANEL]) {
                let status = if cases || case == PANEL { 200 } else { 404 };
                let url = format!("{base}/api/governance/cases/{case}");
                let answer = http.get_signed(&caller, &url).await.unwrap();
                assert_eq!(answer.status, status, "{name} {case}: {}", answer.body);
                let url = format!("{url}/rationale-check");
                let body = json!({ "rationale": "a draft" });
                let answer = http.post_signed(&caller, &url, &body).await.unwrap();
                assert_eq!(answer.status, status, "{name} {case}: {}", answer.body);
            }

            let mut served = vec![PANEL];
            if decisions {
                served.splice(0..0, [KANBAN[0], KANBAN[2]]);
            }
            let url = format!("{base}/api/governance/decisions");
            let answer = http.get_signed(&caller, &url).await.unwrap();
            assert_eq!(ids(&answer, "decisions", "case_id"), served, "{name}");
            for case in [KANBAN[0], KANBAN[2]] {
                let url = format!("{url}?case_id={case}");
                let answer = http.get_signed(&caller, &url).await.unwrap();
                let count = ids(&answer, "decisions", "case_id").len();
                assert_eq!(count, usize::from(decisions), "{name} {case}");
            }
        }
    });
}

/// The script made the admin flags unreadable: a case that is kept from the
/// caller, one that is not and none at all have one answer.
#[test]
#[ignore = "needs a local auth worker: scripts/tests/worker-gates-local.sh"]
fn a_case_and_none_look_alike_while_nobody_knows_who_is_an_admin() {
    let base = local("GATES_AUTH");
    let caller = Identity::from_env("GATES_OTHER_SK").unwrap();
    on_one_thread(async {
        let http = Http::new().unwrap();
        for case in ["kanban-approval:1", "panel-1", "no-such-case"] {
            let url = format!("{base}/api/governance/cases/{case}/rationale-check");
            let body = json!({ "rationale": "a draft" });
            let answer = http.post_signed(&caller, &url, &body).await.unwrap();
            assert_eq!(answer.status, 503, "{case}: {}", answer.body);
        }
    });
}

/// The auth worker's admin routes that write, for an admin in the state the script
/// has set: each is refused with `GATES_REFUSAL`, or by none of that when it is
/// empty. So are the routes that read what is written about members; who the admins
/// are is served in every state.
#[test]
#[ignore = "needs a local auth worker: scripts/tests/worker-gates-local.sh"]
fn a_sanctioned_admin_writes_nothing() {
    let base = local("GATES_AUTH");
    let refusal = std::env::var("GATES_REFUSAL").unwrap();
    let admin = Identity::from_env("GATES_ADMIN_SK").unwrap();
    on_one_thread(async {
        // The worker allows 20 requests a minute from one address.
        let from = |n: usize| {
            let mut headers = reqwest::header::HeaderMap::new();
            let address = format!("198.51.100.{}", n + 1);
            headers.insert("CF-Connecting-IP", address.parse().unwrap());
            Http::with_headers(headers).unwrap()
        };
        let http = from(100);
        let url = format!("{base}/api/admins");
        let read = http.get_signed(&admin, &url).await.unwrap();
        assert_eq!(read.status, 200);
        let routes = [
            "/api/admins/add",
            "/api/admins/remove",
            "/api/admins/delete-member",
            "/api/mod/ban",
            "/api/mod/reports/x/action",
            "/api/admin/registrations/dismiss",
            "/api/admin/user-groups",
            "/api/welcome/configure",
            "/api/welcome/set-bot-key",
            "/api/welcome/test",
            "/api/wot/set-referente",
            "/api/wot/refresh",
            "/api/wot/override/add",
            "/api/governance/agents/register",
            "/api/governance/agents/provision",
            "/api/governance/agents/case-prefix",
            "/api/governance/agents/revoke",
            "/api/governance/roles/grant",
            "/api/governance/roles/revoke",
        ];
        for (n, route) in routes.into_iter().enumerate() {
            let http = from(n);
            // Not a request any of them carries out.
            let body = serde_json::json!({ "pubkey": "nobody", "n": refusal });
            let url = format!("{base}{route}");
            let answer = http.post_signed(&admin, &url, &body).await.unwrap();
            if refusal.is_empty() {
                let said = answer.body["error"].as_str().unwrap_or_default();
                assert!(!said.starts_with("blocked: "), "{route}: {said}");
                assert!(!said.starts_with("error: "), "{route}: {said}");
                assert!(![401, 403].contains(&answer.status), "{route}: {said}");
            } else {
                let status = if refusal.starts_with("error: ") {
                    503
                } else {
                    403
                };
                assert_eq!(answer.status, status, "{route}: {}", answer.body);
                assert_eq!(answer.body["error"], refusal.as_str(), "{route}");
            }
        }
        for route in [
            "/api/mod/actions",
            "/api/mod/reports",
            "/api/moderation/reports",
            "/api/admin/registrations",
        ] {
            let url = format!("{base}{route}");
            let answer = from(101).get_signed(&admin, &url).await.unwrap();
            let status = match refusal.as_str() {
                "" => 200,
                why if why.starts_with("error: ") => 503,
                _ => 403,
            };
            assert_eq!(answer.status, status, "{route}: {}", answer.body);
            if status != 200 {
                assert_eq!(answer.body["error"], refusal.as_str(), "{route}");
            }
        }
    });
}

/// A registered device key is not made an admin, and one that is already both
/// answers for its owner: revoked, or its owner deleted, it is held to the owner's
/// suspension still. Run once for each `GATES_STEP`, against the auth worker and the
/// relay in turn, on one database.
#[test]
#[ignore = "needs local auth and relay workers: scripts/tests/worker-gates-local.sh"]
fn a_device_key_frees_nobody_of_a_suspension() {
    let base = local("GATES_AUTH");
    let step = std::env::var("GATES_STEP").unwrap();
    let id = |name: &str| Identity::from_env(&format!("GATES_{name}_SK")).unwrap();
    let (owner, other, device) = (id("ADMIN"), id("READER"), id("OWNER"));
    let refused = "blocked: a device key cannot be made an admin";
    let suspended = "blocked: account suspended";
    on_one_thread(async {
        let http = Http::new().unwrap();
        let sent = std::cell::Cell::new(0);
        // Asks, and expects to be let through (no reason) or refused with it.
        let ask = async |by: &Identity, route: &str, mut body: serde_json::Value, why: &str| {
            // Two equal requests in one second are a replay.
            sent.set(sent.get() + 1);
            body["n"] = json!(sent.get());
            let url = format!("{base}{route}");
            let answer = http.post_signed(by, &url, &body).await.unwrap();
            let said = answer.body["error"].as_str().unwrap_or_default();
            assert_eq!(said, why, "{step}: {route}");
            assert_eq!(answer.status == 200, why.is_empty(), "{step}: {route}");
        };
        let of = |id: &Identity| json!({ "pubkey": id.pubkey() });
        let grant = json!({ "pubkey": device.pubkey(), "is_admin": true });
        let demote = json!({ "pubkey": other.pubkey(), "is_admin": false });
        match step.as_str() {
            "register" => {
                let now = net::now_secs();
                let link = |device: &Identity, owner: &Identity| {
                    let proof = nostr_bbs_core::UnsignedEvent {
                        pubkey: device.pubkey().into(),
                        created_at: now,
                        kind: 27236,
                        tags: vec![
                            vec!["owner".into(), owner.pubkey().into()],
                            vec!["exp".into(), (now + 120).to_string()],
                        ],
                        content: String::new(),
                    };
                    let proof = device.sign(proof).unwrap();
                    json!({ "device_pubkey": device.pubkey(), "device_proof": proof })
                };
                let register = "/api/devices/register";
                ask(&owner, register, link(&device, &owner), "").await;
                let nested = "a device key cannot register device keys";
                ask(&device, register, link(&id("OTHER"), &device), nested).await;
                ask(&owner, "/api/admins/add", of(&device), refused).await;
            }
            "suspend" => {
                ask(&owner, "/api/whitelist/set-admin", grant, refused).await;
                let suspend = json!({ "pubkey": owner.pubkey(), "duration": "1d" });
                ask(&other, "/api/admin/suspend", suspend, "").await;
                ask(&device, "/api/admin/suspend", of(&owner), suspended).await;
            }
            "revoke" => {
                ask(&device, "/api/admins/remove", of(&other), suspended).await;
                let lost = json!({ "device_pubkey": device.pubkey() });
                ask(&owner, "/api/devices/revoke", lost, "").await;
                ask(&device, "/api/admins/remove", of(&other), suspended).await;
                ask(&other, "/api/admins/add", of(&device), refused).await;
            }
            "lift" => {
                ask(&device, "/api/admin/suspend", of(&owner), suspended).await;
                ask(
                    &device,
                    "/api/whitelist/set-admin",
                    demote.clone(),
                    suspended,
                )
                .await;
                ask(&other, "/api/whitelist/set-admin", grant, refused).await;
                ask(&other, "/api/admin/user/delete", of(&owner), "").await;
                ask(
                    &device,
                    "/api/whitelist/set-admin",
                    demote.clone(),
                    suspended,
                )
                .await;
                // Without the state it kept, it still has no owner to answer for it.
                let clear = json!({ "pubkey": device.pubkey(), "duration": "clear" });
                ask(&other, "/api/admin/suspend", clear, "").await;
                let gone = "blocked: the owner of this device key is no longer a member";
                ask(&device, "/api/whitelist/set-admin", demote, gone).await;
                // Still an admin.
                ask(&other, "/api/admin/notes", of(&device), "").await;
            }
            step => panic!("{step}"),
        }
    });
}
