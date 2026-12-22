//! Who the pod and search workers let in, asked of workers running locally.
//!
//! The rules have their own tests; the lines that call them run only inside the
//! Workers runtime. `scripts/tests/worker-gates-local.sh` starts both workers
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
    for name in ["ADMIN", "OWNER", "OTHER"] {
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
