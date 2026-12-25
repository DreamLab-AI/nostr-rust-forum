//! The relay's `GET /api/check-whitelist`, asked so that it can answer in full.
//!
//! The relay says that a key is an admin by `ADMIN_PUBKEYS` alone only to a member
//! who signs the question. A key held in the page signs without anybody noticing;
//! a browser extension may ask its owner each time, so it is not asked, and such a
//! session hears what an unsigned question is told.

use nostr_bbs_core::signer::Signer;

use crate::auth::nip98::{fetch_with_nip98_get_signer, Nip98ClientError};

/// `signer`, if it signs without asking anybody.
pub fn unasked(signer: Option<&dyn Signer>) -> Option<&dyn Signer> {
    signer.filter(|s| s.raw_key_bytes().is_some())
}

/// The relay's answer about `pubkey`, signed by `signer` where that disturbs
/// nobody. When the signed question is refused (a clock that is off, say) it is
/// asked again unsigned.
///
/// # Errors
///
/// The relay could not be reached or gave no answer: not a "no".
pub async fn check_whitelist(
    pubkey: &str,
    signer: Option<&dyn Signer>,
) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/api/check-whitelist?pubkey={pubkey}",
        crate::utils::relay_url::relay_api_base()
    );
    if let Some(signer) = unasked(signer) {
        match fetch_with_nip98_get_signer(&url, signer).await {
            Ok(text) => return serde_json::from_str(&text).map_err(|e| e.to_string()),
            Err(e) if ask_unsigned_after(&e) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    let resp = gloo::net::http::Request::get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.ok() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.json().await.map_err(|e| e.to_string())
}

/// Whether a failed signed question is about the signature, not about the relay.
fn ask_unsigned_after(error: &Nip98ClientError) -> bool {
    !matches!(
        error,
        Nip98ClientError::Fetch(_)
            | Nip98ClientError::NoBrowser
            | Nip98ClientError::HttpStatus(500..)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counting_signer::Counting;
    use nostr_bbs_core::{generate_keypair, signer::PrfSigner};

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

    #[test]
    fn a_relay_that_is_away_is_no_reason_to_ask_unsigned() {
        assert!(ask_unsigned_after(&Nip98ClientError::HttpStatus(401)));
        assert!(!ask_unsigned_after(&Nip98ClientError::HttpStatus(503)));
        assert!(!ask_unsigned_after(&Nip98ClientError::Fetch("away".into())));
    }
}
