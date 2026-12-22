//! The calls that delete a member, in order: the relay, the pod, the auth
//! record. They are separate services, so a deletion can stop between them,
//! and deleting the member again must finish it.

use std::future::Future;

use nostr_bbs_client_core::whitelist::WhitelistUser;
use nostr_bbs_client_core::zone_crypto::rotation::CallError;
use serde::{Deserialize, Serialize};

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

/// What a deletion clears once the relay has revoked access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CleanUp {
    /// The member's Solid pod on the primary pod server.
    Pod,
    /// The member's handle and real name.
    Auth,
}

impl CleanUp {
    /// What is still stored when this part failed.
    pub(crate) fn left(self) -> &'static str {
        match self {
            CleanUp::Pod => "their pod",
            CleanUp::Auth => "their handle and real name",
        }
    }
}

/// A deletion whose clean-up failed. The member is off the relay's list, so
/// nothing else on the page offers to delete them again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Unfinished {
    pub pubkey: String,
    /// What is left, each with the error of the last attempt.
    pub left: Vec<(CleanUp, String)>,
}

/// Put the outcome of an attempt on `pubkey` in the list: what failed replaces
/// what the list had for them, and nothing failed takes them off it.
pub(super) fn note(list: &mut Vec<Unfinished>, pubkey: &str, left: Vec<(CleanUp, String)>) {
    list.retain(|u| !u.pubkey.eq_ignore_ascii_case(pubkey));
    if !left.is_empty() {
        list.push(Unfinished {
            pubkey: pubkey.to_string(),
            left,
        });
    }
}

/// Whether `pubkey` is on the relay's list again. Finishing the old deletion
/// would then delete what they have stored since.
pub(super) fn is_member(users: &[WhitelistUser], pubkey: &str) -> bool {
    users.iter().any(|u| u.pubkey.eq_ignore_ascii_case(pubkey))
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
/// The first already revoked access, so a failure of the last two does not make
/// the deletion fail: it is returned, for [`clean_up`] to try again.
pub(super) async fn delete_member<F, Fut>(
    post: F,
    at: &Endpoints,
    pubkey: &str,
    delete_events: bool,
) -> Result<Vec<(CleanUp, String)>, String>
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
    Ok(clean_up(post, at, pubkey, &[CleanUp::Pod, CleanUp::Auth]).await)
}

/// Clear `parts` of a member the relay no longer has. Every part is tried;
/// returns those that failed, with why.
pub(super) async fn clean_up<F, Fut>(
    post: F,
    at: &Endpoints,
    pubkey: &str,
    parts: &[CleanUp],
) -> Vec<(CleanUp, String)>
where
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<String, Nip98ClientError>>,
{
    let mut left = Vec::new();
    for part in parts {
        let answer = match part {
            CleanUp::Pod => post(
                format!("{}/pods/{pubkey}/.deprovision", at.pod),
                "{}".to_string(),
            ),
            CleanUp::Auth => post(
                format!("{}/api/admins/delete-member", at.auth),
                serde_json::json!({ "pubkey": pubkey }).to_string(),
            ),
        };
        if let Err(e) = answer.await {
            left.push((*part, e.to_string()));
        }
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const KEY: &str = "abababababababababababababababababababababababababababababababab";

    type Left = Vec<(CleanUp, String)>;

    /// Run a deletion against canned answers for the relay, the pod and the
    /// auth worker: its result, and the calls it made.
    fn run(answers: [Result<&str, &str>; 3]) -> (Result<Left, String>, Vec<String>) {
        run_parts(answers, None)
    }

    /// The same, or with `parts` the retry of those.
    fn run_parts(
        answers: [Result<&str, &str>; 3],
        parts: Option<&[CleanUp]>,
    ) -> (Result<Left, String>, Vec<String>) {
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
            let mut run = pin!(async {
                match parts {
                    None => delete_member(post, &at, KEY, true).await,
                    Some(parts) => Ok(clean_up(post, &at, KEY, parts).await),
                }
            });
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
        let parts: Vec<CleanUp> = result.unwrap().into_iter().map(|l| l.0).collect();
        assert_eq!(parts, [CleanUp::Pod, CleanUp::Auth]);
        assert_eq!(calls, all_three());
    }

    /// A retry leaves the relay alone and repeats only what failed.
    #[test]
    fn a_failed_clean_up_is_kept_until_a_retry_clears_it() {
        let mut list = Vec::new();
        let (first, _) = run([Ok("{}"), Err("HTTP 500"), Ok("{}")]);
        note(&mut list, KEY, first.unwrap());
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].left.len(), 1);
        assert_eq!(list[0].left[0].0, CleanUp::Pod);
        assert!(list[0].left[0].1.contains("HTTP 500"));

        let parts = [CleanUp::Pod];
        let (again, calls) = run_parts([Err("no"), Err("HTTP 503"), Err("no")], Some(&parts));
        assert_eq!(calls, [format!("pod:/pods/{KEY}/.deprovision {{}}")]);
        note(&mut list, KEY, again.unwrap());
        assert_eq!(list.len(), 1, "still one entry, with the newer error");
        assert!(list[0].left[0].1.contains("HTTP 503"));

        let (done, _) = run_parts([Err("no"), Ok("{}"), Err("no")], Some(&parts));
        note(&mut list, KEY, done.unwrap());
        assert_eq!(list, []);
    }

    /// The list outlives the page: it is stored as JSON.
    #[test]
    fn an_unfinished_deletion_reads_back_as_it_was_stored() {
        let list = vec![Unfinished {
            pubkey: KEY.into(),
            left: vec![(CleanUp::Auth, "HTTP 502".into())],
        }];
        let text = serde_json::to_string(&list).unwrap();
        assert_eq!(
            text,
            format!(r#"[{{"pubkey":"{KEY}","left":[["auth","HTTP 502"]]}}]"#)
        );
        assert_eq!(
            serde_json::from_str::<Vec<Unfinished>>(&text).unwrap(),
            list
        );
    }

    #[test]
    fn a_member_who_is_back_is_recognised_in_any_spelling() {
        let user: WhitelistUser =
            serde_json::from_value(serde_json::json!({ "pubkey": KEY, "cohorts": [] })).unwrap();
        assert!(is_member(std::slice::from_ref(&user), &KEY.to_uppercase()));
        assert!(!is_member(&[user], &"cd".repeat(32)));
    }
}
