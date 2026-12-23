//! The request/reply contract with the preview Worker.
//!
//! A request is a kind-14 rumor, gift-wrapped (NIP-59) to the fetcher by the
//! pinned Worker key, whose content is
//! `{"v":1,"id":"<64 hex>","url":"<absolute URL>","deadline":<unix seconds>}`.
//! The reply is a kind-14 rumor wrapped to the Worker key only:
//! `{"v":1,"id":…,"status":"ok"|"error","title":…,"description":…,"site_name":…}`
//! with `null` for anything the page does not say. Requests from any other
//! signer, past their deadline, too far ahead, or repeating an id are dropped
//! without a reply.

use std::collections::HashMap;

use nostr_bbs_core::{gift_wrap_kind, unwrap_gift_kind, NostrEvent};
use serde::Deserialize;
use serde_json::json;

use crate::key::Identity;
use crate::meta::Meta;

/// Rumor kind of both directions.
pub const KIND_RUMOR: u64 = 14;
/// A deadline may lie at most this far ahead.
pub const MAX_AHEAD_SECS: u64 = 60;
/// Ids remembered at most; the oldest deadlines are forgotten first.
const MAX_SEEN: usize = 10_000;

/// An accepted request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub url: String,
    pub deadline: u64,
}

/// Why a wrap was dropped (logged, never answered).
#[derive(Debug, PartialEq, Eq)]
pub enum Drop {
    Unwrap(String),
    Stranger,
    Malformed,
    Expired,
    TooFarAhead,
    Duplicate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u64,
    id: String,
    url: String,
    deadline: u64,
}

/// Accepts requests and remembers their ids until their deadlines pass.
pub struct Gate {
    worker: String,
    seen: HashMap<String, u64>,
}

impl Gate {
    /// A gate that admits requests signed by `worker` (64 hex) only.
    pub fn new(worker: &str) -> Self {
        Self {
            worker: worker.to_ascii_lowercase(),
            seen: HashMap::new(),
        }
    }

    /// Unwrap and judge one wrap at unix second `now`.
    pub fn admit(&mut self, wrap: &NostrEvent, me: &Identity, now: u64) -> Result<Request, Drop> {
        let gift = unwrap_gift_kind(wrap, me.secret(), KIND_RUMOR)
            .map_err(|e| Drop::Unwrap(e.to_string()))?;
        // The core has verified the seal's signature and that the rumor's
        // author is the seal's signer; the signer must be the Worker.
        if gift.sender_pubkey != self.worker {
            return Err(Drop::Stranger);
        }
        let wire: Wire = serde_json::from_str(&gift.rumor.content).map_err(|_| Drop::Malformed)?;
        let id_ok = wire.id.len() == 64
            && wire
                .id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if wire.v != 1 || !id_ok {
            return Err(Drop::Malformed);
        }
        if wire.deadline <= now {
            return Err(Drop::Expired);
        }
        if wire.deadline > now + MAX_AHEAD_SECS {
            return Err(Drop::TooFarAhead);
        }
        self.forget(now);
        if self.seen.contains_key(&wire.id) {
            return Err(Drop::Duplicate);
        }
        self.seen.insert(wire.id.clone(), wire.deadline);
        Ok(Request {
            id: wire.id,
            url: wire.url,
            deadline: wire.deadline,
        })
    }

    /// Drop ids whose deadline has passed (a replay of one is refused as
    /// expired anyway), and the oldest when over the cap.
    fn forget(&mut self, now: u64) {
        self.seen.retain(|_, deadline| *deadline > now);
        while self.seen.len() >= MAX_SEEN {
            let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, d)| **d)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.seen.remove(&oldest);
        }
    }

    /// The pinned Worker key.
    pub fn worker(&self) -> &str {
        &self.worker
    }
}

/// The reply content for `id`: the page's metadata, or an error.
pub fn reply_content(id: &str, result: Option<&Meta>) -> String {
    match result {
        Some(m) => json!({"v": 1, "id": id, "status": "ok", "title": m.title, "description": m.description, "site_name": m.site_name}),
        None => json!({"v": 1, "id": id, "status": "error", "title": null, "description": null, "site_name": null}),
    }
    .to_string()
}

/// The reply, wrapped to the Worker.
pub fn reply_wrap(me: &Identity, worker: &str, content: &str) -> Result<NostrEvent, String> {
    gift_wrap_kind(me.secret(), me.pubkey(), worker, KIND_RUMOR, content).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_bbs_core::generate_keypair;

    fn identity() -> Identity {
        Identity::from_secret(*generate_keypair().unwrap().secret.as_bytes()).unwrap()
    }

    fn request(from: &Identity, to: &Identity, kind: u64, content: &str) -> NostrEvent {
        gift_wrap_kind(from.secret(), from.pubkey(), to.pubkey(), kind, content).unwrap()
    }

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn only_the_pinned_worker_within_its_deadline_once() {
        let (me, worker, stranger) = (identity(), identity(), identity());
        let mut gate = Gate::new(worker.pubkey());
        let now = 1_795_000_000;
        let body = |id: &str, deadline: u64| {
            format!(r#"{{"v":1,"id":"{id}","url":"https://example.com/","deadline":{deadline}}}"#)
        };

        let ok = request(&worker, &me, 14, &body(ID, now + 20));
        let req = gate.admit(&ok, &me, now).unwrap();
        assert_eq!(
            req,
            Request {
                id: ID.into(),
                url: "https://example.com/".into(),
                deadline: now + 20
            }
        );
        assert_eq!(
            gate.admit(&ok, &me, now + 1),
            Err(Drop::Duplicate),
            "same id again"
        );

        let other = ID.replace('0', "f");
        assert_eq!(
            gate.admit(
                &request(&stranger, &me, 14, &body(&other, now + 20)),
                &me,
                now
            ),
            Err(Drop::Stranger)
        );
        assert_eq!(
            gate.admit(&request(&worker, &me, 14, &body(&other, now)), &me, now),
            Err(Drop::Expired)
        );
        assert_eq!(
            gate.admit(
                &request(&worker, &me, 14, &body(&other, now + 61)),
                &me,
                now
            ),
            Err(Drop::TooFarAhead)
        );
        assert_eq!(
            gate.admit(&request(&worker, &me, 14, &body("ABC", now + 20)), &me, now),
            Err(Drop::Malformed)
        );
        assert_eq!(
            gate.admit(
                &request(&worker, &me, 14, &body(&ID.to_uppercase(), now + 20)),
                &me,
                now
            ),
            Err(Drop::Malformed),
            "lower-case hex only"
        );
        assert_eq!(
            gate.admit(
                &request(
                    &worker,
                    &me,
                    14,
                    r#"{"v":1,"id":"x","url":"u","deadline":1,"extra":2}"#
                ),
                &me,
                now
            ),
            Err(Drop::Malformed)
        );
        assert!(
            matches!(
                gate.admit(&request(&worker, &me, 7, &body(&other, now + 20)), &me, now),
                Err(Drop::Unwrap(_))
            ),
            "kind 7 is not a request"
        );
        let for_someone_else = request(&worker, &stranger, 14, &body(&other, now + 20));
        assert!(matches!(
            gate.admit(&for_someone_else, &me, now),
            Err(Drop::Unwrap(_))
        ));
        // Once its deadline passes, an id is forgotten; a replay is then expired, not duplicate.
        assert_eq!(gate.admit(&ok, &me, now + 30), Err(Drop::Expired));
    }

    #[test]
    fn the_reply_reaches_the_worker_with_the_contract_fields() {
        let (me, worker) = (identity(), identity());
        let meta = Meta {
            title: Some("T".into()),
            description: None,
            site_name: Some("S".into()),
        };
        let wrap = reply_wrap(&me, worker.pubkey(), &reply_content(ID, Some(&meta))).unwrap();
        let got = unwrap_gift_kind(&wrap, worker.secret(), 14).unwrap();
        assert_eq!(got.sender_pubkey, me.pubkey());
        let v: serde_json::Value = serde_json::from_str(&got.rumor.content).unwrap();
        assert_eq!(
            v,
            json!({"v":1,"id":ID,"status":"ok","title":"T","description":null,"site_name":"S"})
        );
        let err: serde_json::Value = serde_json::from_str(&reply_content(ID, None)).unwrap();
        assert_eq!(err["status"], "error");
        assert!(
            unwrap_gift_kind(&wrap, me.secret(), 14).is_err(),
            "only the Worker can read it"
        );
    }
}
