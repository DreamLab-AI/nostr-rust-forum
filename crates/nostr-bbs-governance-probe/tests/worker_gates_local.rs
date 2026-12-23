//! Who the pod, search and auth workers let in, asked of workers running locally.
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
    for name in ["ADMIN", "OWNER", "OTHER", "READER"] {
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
