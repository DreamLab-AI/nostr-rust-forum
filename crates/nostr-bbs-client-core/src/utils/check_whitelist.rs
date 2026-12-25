//! The relay's `GET /api/check-whitelist`, asked so that it can answer in full.
//!
//! The relay says that a key is an admin by `ADMIN_PUBKEYS` alone only to a member
//! who signs the question. A key held in the page signs without anybody noticing;
//! a browser extension may ask its owner each time, so it is not asked, and such a
//! session hears what an unsigned question is told.

use std::future::Future;

use nostr_bbs_core::signer::Signer;

use crate::auth::nip98::{fetch_with_nip98_get_signer, Nip98ClientError};

/// `signer`, if it signs without asking anybody.
pub fn unasked(signer: Option<&dyn Signer>) -> Option<&dyn Signer> {
    signer.filter(|s| s.raw_key_bytes().is_some())
}

/// What a warning says when the relay refused the signature of a question.
pub const CLOCK_WARNING: &str = "The relay did not accept this device's signature, so some of \
     your rights may not show. The device's clock may be wrong: check its date and time.";

/// Why a signed question went without an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unheard {
    /// The relay refused the signature: most often a clock that is off.
    Refused,
    /// The relay, the network or the signer failed.
    Failed,
}

/// What the relay said of a key.
#[derive(Clone, Debug)]
pub struct Answer {
    pub body: serde_json::Value,
    /// Set when a signed question failed and `body` answers the unsigned one,
    /// which is not told of an admin by `ADMIN_PUBKEYS` alone.
    pub unheard: Option<Unheard>,
}

impl Answer {
    /// Whether the key is an admin; `None` while that is open: the relay said
    /// nothing usable, or "no" to an unsigned question after the signed one failed.
    pub fn is_admin(&self) -> Option<bool> {
        let said = self.body.get("isAdmin")?.as_bool()?;
        (said || self.unheard.is_none()).then_some(said)
    }

    /// Whether to put the signed question again.
    pub fn ask_again(&self) -> bool {
        self.unheard.is_some() && self.is_admin() != Some(true)
    }
}

/// How long to wait before asking again, after `failed` earlier waits. A wrong clock
/// is seldom put right by itself, so a refused signature is soon tried once an hour only.
pub fn wait_ms(failed: usize, why: Unheard) -> i32 {
    let at_last = match why {
        Unheard::Refused => 3_600_000,
        Unheard::Failed => 600_000,
    };
    *[5_000, 30_000, 120_000].get(failed).unwrap_or(&at_last)
}

/// Whether `pubkey` is an admin, or why that stays open.
///
/// # Errors
///
/// The relay did not say; ask again after [`wait_ms`].
pub async fn ask_is_admin(pubkey: &str, signer: Option<&dyn Signer>) -> Result<bool, Unheard> {
    let answer = check_whitelist(pubkey, signer).await;
    let answer = answer.map_err(|_| Unheard::Failed)?;
    answer
        .is_admin()
        .ok_or(answer.unheard.unwrap_or(Unheard::Failed))
}

/// The relay's answer about `pubkey`, signed by `signer` where that disturbs
/// nobody. When the signed question fails it is asked once more unsigned, so that
/// access is known all the same; [`Answer::unheard`] says so.
///
/// # Errors
///
/// The relay could not be reached or gave no answer: not a "no".
pub async fn check_whitelist(pubkey: &str, signer: Option<&dyn Signer>) -> Result<Answer, String> {
    #[cfg(test)]
    if let Some(said) = test_relay::answer(pubkey) {
        return said;
    }
    let url = format!(
        "{}/api/check-whitelist?pubkey={pubkey}",
        crate::utils::relay_url::relay_api_base()
    );
    let signed = unasked(signer).map(|signer| async {
        let text = fetch_with_nip98_get_signer(&url, signer).await?;
        serde_json::from_str(&text).map_err(|e| Nip98ClientError::Fetch(e.to_string()))
    });
    let unsigned = async {
        let resp = gloo::net::http::Request::get(&url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.ok() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json().await.map_err(|e| e.to_string())
    };
    signed_then_unsigned(signed, unsigned).await
}

async fn signed_then_unsigned(
    signed: Option<impl Future<Output = Result<serde_json::Value, Nip98ClientError>>>,
    unsigned: impl Future<Output = Result<serde_json::Value, String>>,
) -> Result<Answer, String> {
    let unheard = match signed {
        None => None,
        Some(signed) => match signed.await {
            Ok(body) => {
                return Ok(Answer {
                    body,
                    unheard: None,
                })
            }
            Err(Nip98ClientError::HttpStatus(401)) => Some(Unheard::Refused),
            Err(_) => Some(Unheard::Failed),
        },
    };
    let body = unsigned.await?;
    Ok(Answer { body, unheard })
}

/// A relay for tests of what asks it: what it will say, and when it was asked.
#[cfg(test)]
pub(crate) mod test_relay {
    use super::{Answer, Unheard};
    use std::cell::RefCell;

    type Said = Result<Answer, String>;

    thread_local! {
        static SAYS: RefCell<Option<Said>> = const { RefCell::new(None) };
        static ASKED: RefCell<Vec<(String, f64)>> = const { RefCell::new(Vec::new()) };
    }

    /// From now on every question is answered so.
    pub(crate) fn says(said: Said) {
        SAYS.with(|s| *s.borrow_mut() = Some(said));
    }

    pub(crate) fn admin(is_admin: bool, unheard: Option<Unheard>) -> Said {
        let body = serde_json::json!({ "isAdmin": is_admin, "access": { "home": true } });
        Ok(Answer { body, unheard })
    }

    /// Whom it was asked about since the last call, and the times, in seconds from the first.
    pub(crate) fn asked() -> (Vec<String>, Vec<u64>) {
        let asked = ASKED.with(|a| std::mem::take(&mut *a.borrow_mut()));
        let from = asked.first().map_or(0.0, |(_, at)| *at);
        asked
            .into_iter()
            .map(|(who, at)| (who, ((at - from) / 1000.0) as u64))
            .unzip()
    }

    pub(super) fn answer(pubkey: &str) -> Option<Said> {
        let said = SAYS.with(|s| s.borrow().clone())?;
        let now = crate::utils::host::now_ms();
        ASKED.with(|a| a.borrow_mut().push((pubkey.to_string(), now)));
        Some(said)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counting_signer::Counting;
    use nostr_bbs_core::{generate_keypair, signer::PrfSigner};
    use serde_json::json;

    #[test]
    fn only_a_key_held_in_the_page_signs_the_question() {
        let signer = |held| Counting {
            key: PrfSigner::new(generate_keypair().unwrap()),
            held,
            asked: Default::default(),
        };
        assert!(unasked(Some(&signer(true))).is_some());
        assert!(unasked(Some(&signer(false))).is_none());
        assert!(unasked(None).is_none());
    }

    fn ask(
        signed: Option<Result<serde_json::Value, Nip98ClientError>>,
        unsigned: Result<serde_json::Value, String>,
    ) -> Result<Answer, String> {
        futures::executor::block_on(signed_then_unsigned(
            signed.map(std::future::ready),
            std::future::ready(unsigned),
        ))
    }

    #[test]
    fn a_failed_signed_question_still_gives_access_and_leaves_the_admin_question_open() {
        let member = json!({"isAdmin": false, "access": {"home": true}});
        for (error, why) in [
            (Nip98ClientError::HttpStatus(401), Unheard::Refused),
            (Nip98ClientError::HttpStatus(500), Unheard::Failed),
            (Nip98ClientError::HttpStatus(503), Unheard::Failed),
            (Nip98ClientError::Fetch("away".into()), Unheard::Failed),
        ] {
            let answer = ask(Some(Err(error)), Ok(member.clone())).unwrap();
            assert_eq!(answer.body["access"]["home"], true);
            assert_eq!(answer.unheard, Some(why));
            assert_eq!(answer.is_admin(), None, "not a no");
            assert!(answer.ask_again());
        }
        // A "yes" needs no signature.
        let failed = || Some(Err(Nip98ClientError::HttpStatus(503)));
        let admin = ask(failed(), Ok(json!({"isAdmin": true}))).unwrap();
        assert_eq!((admin.is_admin(), admin.ask_again()), (Some(true), false));
        assert!(ask(failed(), Err("away".into())).is_err());
    }

    #[test]
    fn an_answered_question_is_settled() {
        let no = || json!({"isAdmin": false});
        // A signed answer stands: the unsigned question is not put.
        let signed = ask(Some(Ok(no())), Err("asked unsigned".into())).unwrap();
        let unsigned = ask(None, Ok(no())).unwrap();
        for answer in [signed, unsigned] {
            assert_eq!(answer.is_admin(), Some(false));
            assert!(!answer.ask_again());
        }
        assert!(ask(None, Err("away".into())).is_err());
    }

    #[test]
    fn only_a_plain_yes_or_no_is_an_answer() {
        for bad in [
            json!(true),
            json!({}),
            json!({"isAdmin": "yes"}),
            json!({"isAdmin": 1}),
        ] {
            assert_eq!(
                ask(None, Ok(bad.clone())).unwrap().is_admin(),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_waits_grow_and_then_stay() {
        let waits = |why| (0..5).map(|n| wait_ms(n, why)).collect::<Vec<_>>();
        let failed = [5_000, 30_000, 120_000, 600_000, 600_000];
        assert_eq!(waits(Unheard::Failed), failed);
        let refused = [5_000, 30_000, 120_000, 3_600_000, 3_600_000];
        assert_eq!(waits(Unheard::Refused), refused);
    }
}
