//! The calls that delete a member, in order: the relay, the pod, the auth
//! record. They are separate services, so a deletion can stop between them,
//! and deleting the member again must finish it.

use std::future::Future;

use nostr_bbs_client_core::zone_crypto::rotation::CallError;

use crate::auth::nip98::Nip98ClientError;

/// Where each part of a deletion is sent.
pub(super) struct Endpoints {
    /// The relay worker.
    pub relay: String,
    /// The primary pod server.
    pub pod: String,
    /// The auth worker.
    pub auth: String,
}

/// Whether the relay said that it has no member `pubkey`. Its `404` names the
/// key; any other `404` (a wrong address, a relay without the route) says
/// nothing about the member.
fn already_removed(e: &Nip98ClientError, pubkey: &str) -> bool {
    let Nip98ClientError::ServerError(text) = e else {
        return false;
    };
    let answer = CallError::from_server_text(text);
    answer.status == Some(404)
        && serde_json::from_str::<serde_json::Value>(&answer.body)
            .is_ok_and(|b| b["pubkey"].as_str() == Some(pubkey.to_ascii_lowercase().as_str()))
}

/// Delete `pubkey` everywhere. `post` sends a signed POST (url, JSON body).
///
/// 1. Relay: revoke whitelist access, and with `delete_events` purge their
///    messages. Authoritative: any failure stops the deletion, except that the
///    relay has no such member ([`already_removed`]), which is what an earlier,
///    unfinished deletion leaves.
/// 2. Pod: deprovision the member's Solid pod on the PRIMARY pod server (R2
///    prefix-delete and quota release; the relay cannot reach pod R2). A
///    federated pod on another home is left to its own server: the forum never
///    deletes pods it does not host.
/// 3. Auth: drop the member's handle and real name.
///
/// The last two are best effort, because the first already revoked access: a
/// failure is returned as a warning.
pub(super) async fn delete_member<F, Fut>(
    post: F,
    at: &Endpoints,
    pubkey: &str,
    delete_events: bool,
) -> Result<Vec<String>, String>
where
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<String, Nip98ClientError>>,
{
    let body = serde_json::json!({ "pubkey": pubkey, "delete_events": delete_events });
    let relay = post(
        format!("{}/api/admin/user/delete", at.relay),
        body.to_string(),
    );
    if let Err(e) = relay.await {
        if !already_removed(&e, pubkey) {
            return Err(e.to_string());
        }
    }
    let mut warnings = Vec::new();
    let pod = post(
        format!("{}/pods/{pubkey}/.deprovision", at.pod),
        "{}".to_string(),
    );
    if let Err(e) = pod.await {
        warnings.push(format!("pod deprovision failed: {e}"));
    }
    let auth = post(
        format!("{}/api/admins/delete-member", at.auth),
        serde_json::json!({ "pubkey": pubkey }).to_string(),
    );
    if let Err(e) = auth.await {
        warnings.push(format!("auth-side member delete failed: {e}"));
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const KEY: &str = "abababababababababababababababababababababababababababababababab";

    /// Run a deletion against canned answers for the relay, the pod and the
    /// auth worker: its result, and the calls it made.
    fn run(answers: [Result<&str, &str>; 3]) -> (Result<Vec<String>, String>, Vec<String>) {
        let calls = RefCell::new(Vec::new());
        let at = Endpoints {
            relay: "relay:".into(),
            pod: "pod:".into(),
            auth: "auth:".into(),
        };
        let post = |url: String, body: String| {
            let n = ["relay:", "pod:", "auth:"]
                .iter()
                .position(|p| url.starts_with(p))
                .unwrap();
            calls.borrow_mut().push(format!("{url} {body}"));
            std::future::ready(
                answers[n]
                    .map(str::to_string)
                    .map_err(|e| Nip98ClientError::ServerError(e.to_string())),
            )
        };
        let result = {
            let mut run = pin!(delete_member(post, &at, KEY, true));
            match run.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(r) => r,
                Poll::Pending => panic!("nothing here waits"),
            }
        };
        (result, calls.into_inner())
    }

    fn gone() -> String {
        format!(
            r#"HTTP 404: {{"error":"No member has this key; nothing was changed","pubkey":"{KEY}"}}"#
        )
    }

    fn all_three() -> Vec<String> {
        vec![
            format!(r#"relay:/api/admin/user/delete {{"pubkey":"{KEY}","delete_events":true}}"#),
            format!("pod:/pods/{KEY}/.deprovision {{}}"),
            format!(r#"auth:/api/admins/delete-member {{"pubkey":"{KEY}"}}"#),
        ]
    }

    #[test]
    fn a_deletion_calls_all_three_services() {
        assert_eq!(run([Ok("{}"); 3]), (Ok(vec![]), all_three()));
    }

    /// The first attempt removed the member at the relay and stopped there.
    #[test]
    fn deleting_a_member_the_relay_no_longer_has_still_clears_the_pod_and_auth_record() {
        assert_eq!(
            run([Err(&gone()), Ok("{}"), Ok("{}")]),
            (Ok(vec![]), all_three())
        );
    }

    /// Any other failure means the member may still have access.
    #[test]
    fn any_other_relay_failure_stops_the_deletion() {
        for answer in [
            "HTTP 400: {\"error\":\"Cannot delete the last admin\"}",
            "HTTP 403: {\"error\":\"Not authorized\"}",
            "HTTP 404",
            "HTTP 404: {\"error\":\"Not found\"}",
            "HTTP 404: {\"error\":\"x\",\"pubkey\":\"cd\"}",
            &gone().replace("404", "500"),
        ] {
            let (result, calls) = run([Err(answer), Ok("{}"), Ok("{}")]);
            assert!(result.is_err(), "{answer}");
            assert_eq!(calls.len(), 1, "{answer}");
        }
    }

    #[test]
    fn a_failed_pod_clean_up_does_not_skip_the_auth_record() {
        let (result, calls) = run([Ok("{}"), Err("HTTP 500"), Err("HTTP 502")]);
        assert_eq!(result.unwrap().len(), 2);
        assert_eq!(calls, all_three());
    }
}
