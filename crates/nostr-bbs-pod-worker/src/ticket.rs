//! Short-lived HMAC links for zone video (`?exp=&sig=`).
//!
//! A `<video>` element cannot sign a NIP-98 header, so a member first asks for
//! a ticket (`GET …/<name>?ticket`, NIP-98 signed, membership checked like any
//! read) and receives a URL whose query carries an expiry and an HMAC-SHA256
//! tag over the object path. The ticketed URL is then judged on the tag alone.
//!
//! MAC input (UTF-8, `\n` separators):
//! `nostr-bbs/media-ticket/v1\n/pods/<owner>/media/zones/<zone>/<name>\n<exp>`.
//! The tag covers the version label, path and expiry; not the requester (a
//! media element cannot present one) and not the method (GET and HEAD are both
//! reads; anything else is refused before the tag is looked at).
//!
//! The key is the Worker secret `MEDIA_TICKET_KEY`, 64 hex characters, held in
//! a buffer that is zeroed on drop. HMAC comes from RustCrypto `hmac` + `sha2`;
//! verification is constant time (`Mac::verify_slice`). Neither the key nor a
//! tag is ever logged.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Name of the Worker secret holding the ticket key.
pub const TICKET_KEY_SECRET: &str = "MEDIA_TICKET_KEY";

/// Longest life of a minted ticket: 15 minutes.
pub const TICKET_LIFETIME_SECS: u64 = 900;

/// Clock skew allowed on top of [`TICKET_LIFETIME_SECS`] when verifying.
pub const TICKET_SKEW_SECS: u64 = 60;

/// Version label at the head of the MAC input.
const MAC_LABEL: &str = "nostr-bbs/media-ticket/v1";

type HmacSha256 = Hmac<Sha256>;

/// The 32-byte ticket key, zeroed on drop.
pub struct TicketKey(Zeroizing<[u8; 32]>);

impl TicketKey {
    /// Parse 64 hex characters (surrounding whitespace ignored). `None` for
    /// anything else; the caller answers 503 `ticket_key_missing`.
    pub fn from_hex(hex_key: &str) -> Option<Self> {
        let hex_key = hex_key.trim();
        if hex_key.len() != 64 {
            return None;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(hex_key.as_bytes(), key.as_mut_slice()).ok()?;
        Some(Self(key))
    }

    fn mac(&self, path: &str, exp: &str) -> HmacSha256 {
        // HMAC accepts keys of any length, so this cannot fail for 32 bytes.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.0.as_slice())
            .expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(mac_input(path, exp).as_bytes());
        mac
    }
}

/// The exact bytes the tag covers.
pub fn mac_input(path: &str, exp: &str) -> String {
    format!("{MAC_LABEL}\n{path}\n{exp}")
}

/// The base64url (no padding) tag for `path` expiring at `exp`.
pub fn sign(key: &TicketKey, path: &str, exp: u64) -> String {
    let tag = key.mac(path, &exp.to_string()).finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(tag)
}

/// Expiry of a ticket minted at `now` for a video that goes at `expires_at`:
/// at most [`TICKET_LIFETIME_SECS`] away, and never after the video.
pub fn mint_exp(now: u64, expires_at: u64) -> u64 {
    (now + TICKET_LIFETIME_SECS).min(expires_at)
}

/// What a request's raw query says about tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketQuery<'a> {
    /// No ticket parameters: an ordinary request.
    Absent,
    /// Exactly `ticket`: a request to mint one (NIP-98 signed GET).
    Mint,
    /// Exactly `exp=<exp>&sig=<sig>`, in that order.
    Presented {
        /// The raw `exp` value.
        exp: &'a str,
        /// The raw `sig` value.
        sig: &'a str,
    },
    /// Carries `exp` or `sig` in any other shape: 403 `ticket_invalid`.
    Malformed,
}

/// Classify a raw (undecoded) query string.
pub fn classify_query(query: Option<&str>) -> TicketQuery<'_> {
    let Some(q) = query else {
        return TicketQuery::Absent;
    };
    if q == "ticket" {
        return TicketQuery::Mint;
    }
    let mentions_ticket = q.split('&').any(|part| {
        let key = part.split('=').next().unwrap_or("");
        key == "exp" || key == "sig"
    });
    if !mentions_ticket {
        return TicketQuery::Absent;
    }
    let mut parts = q.split('&');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(e), Some(s), None) => match (e.strip_prefix("exp="), s.strip_prefix("sig=")) {
            (Some(exp), Some(sig)) => TicketQuery::Presented { exp, sig },
            _ => TicketQuery::Malformed,
        },
        _ => TicketQuery::Malformed,
    }
}

/// Outcome of [`verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The tag matches and the expiry is in range.
    Valid,
    /// `exp` is not in the future: 403 `ticket_expired`.
    Expired,
    /// Anything else (bad `exp`, too far ahead, bad or wrong tag): 403
    /// `ticket_invalid`.
    Invalid,
}

/// Parse a canonical decimal u64 (digits only, no leading zero, no sign).
fn parse_exp(exp: &str) -> Option<u64> {
    let b = exp.as_bytes();
    if b.is_empty() || b.len() > 20 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    exp.parse().ok()
}

/// Verify a presented ticket for `path` at `now` (unix seconds).
pub fn verify(key: &TicketKey, path: &str, exp: &str, sig: &str, now: u64) -> Verdict {
    let Some(exp_secs) = parse_exp(exp) else {
        return Verdict::Invalid;
    };
    if exp_secs <= now {
        return Verdict::Expired;
    }
    if exp_secs > now + TICKET_LIFETIME_SECS + TICKET_SKEW_SECS {
        return Verdict::Invalid;
    }
    // URL_SAFE_NO_PAD refuses padding and the standard alphabet.
    let Ok(tag) = URL_SAFE_NO_PAD.decode(sig) else {
        return Verdict::Invalid;
    };
    if tag.len() != 32 {
        return Verdict::Invalid;
    }
    match key.mac(path, exp).verify_slice(&tag) {
        Ok(()) => Verdict::Valid,
        Err(_) => Verdict::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const OWNER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NAME: &str = "1800000000000-0a1b-clip.mp4";
    const EXP: u64 = 1_800_000_900;
    /// Computed independently:
    /// `printf '%s' "$MSG" | openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY -binary | base64 | tr '+/' '-_' | tr -d '='`
    const GOLDEN_SIG: &str = "-71S4chkZ-FMLigzJ4diV450Ej9CtzbayYY8bvS_zCM";

    fn key() -> TicketKey {
        TicketKey::from_hex(KEY_HEX).unwrap()
    }

    fn path() -> String {
        format!("/pods/{OWNER}/media/zones/zone2/{NAME}")
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn golden_vector_matches_an_independent_implementation() {
        assert_eq!(sign(&key(), &path(), EXP), GOLDEN_SIG);
        assert_eq!(
            verify(&key(), &path(), &EXP.to_string(), GOLDEN_SIG, EXP - 10),
            Verdict::Valid
        );
    }

    #[test]
    fn a_single_byte_change_anywhere_is_refused() {
        let now = EXP - 10;
        let exp = EXP.to_string();
        let other_path = path().replace("clip", "clap");
        assert_eq!(
            verify(&key(), &other_path, &exp, GOLDEN_SIG, now),
            Verdict::Invalid
        );
        let other_exp = (EXP - 1).to_string();
        assert_eq!(
            verify(&key(), &path(), &other_exp, GOLDEN_SIG, now),
            Verdict::Invalid
        );
        let mut sig = GOLDEN_SIG.as_bytes().to_vec();
        sig[5] = if sig[5] == b'A' { b'B' } else { b'A' };
        let sig = String::from_utf8(sig).unwrap();
        assert_eq!(verify(&key(), &path(), &exp, &sig, now), Verdict::Invalid);
    }

    #[test]
    fn a_ticket_for_another_zone_owner_or_key_is_refused() {
        let now = EXP - 10;
        let exp = EXP.to_string();
        let other_zone = path().replace("zone2", "zone3");
        assert_eq!(
            verify(&key(), &other_zone, &exp, GOLDEN_SIG, now),
            Verdict::Invalid
        );
        let other_owner = path().replace(OWNER, &"b".repeat(64));
        assert_eq!(
            verify(&key(), &other_owner, &exp, GOLDEN_SIG, now),
            Verdict::Invalid
        );
        let other_key = TicketKey::from_hex(&"11".repeat(32)).unwrap();
        assert_eq!(
            verify(&other_key, &path(), &exp, GOLDEN_SIG, now),
            Verdict::Invalid
        );
    }

    #[test]
    fn expiry_edges() {
        let exp = EXP.to_string();
        // exp == now: expired.
        assert_eq!(
            verify(&key(), &path(), &exp, GOLDEN_SIG, EXP),
            Verdict::Expired
        );
        assert_eq!(
            verify(&key(), &path(), &exp, GOLDEN_SIG, EXP + 1),
            Verdict::Expired
        );
        // exp == now + 960: still accepted; one second further is not.
        assert_eq!(
            verify(&key(), &path(), &exp, GOLDEN_SIG, EXP - 960),
            Verdict::Valid
        );
        assert_eq!(
            verify(&key(), &path(), &exp, GOLDEN_SIG, EXP - 961),
            Verdict::Invalid
        );
    }

    #[test]
    fn malformed_exp_and_sig_are_refused() {
        let now = EXP - 10;
        for exp in [
            "",
            "+1800000900",
            "01800000900",
            "1800000900 ",
            "18e8",
            "-1",
        ] {
            assert_eq!(
                verify(&key(), &path(), exp, GOLDEN_SIG, now),
                Verdict::Invalid,
                "{exp:?}"
            );
        }
        let exp = EXP.to_string();
        let padded = format!("{GOLDEN_SIG}=");
        let standard = GOLDEN_SIG.replace('-', "+").replace('_', "/");
        let short = &GOLDEN_SIG[..40];
        for sig in [padded.as_str(), standard.as_str(), short, ""] {
            assert_eq!(
                verify(&key(), &path(), &exp, sig, now),
                Verdict::Invalid,
                "{sig:?}"
            );
        }
    }

    #[test]
    fn query_shapes() {
        assert_eq!(classify_query(None), TicketQuery::Absent);
        assert_eq!(classify_query(Some("format=ascii")), TicketQuery::Absent);
        assert_eq!(classify_query(Some("ticket")), TicketQuery::Mint);
        assert_eq!(
            classify_query(Some("exp=1&sig=abc")),
            TicketQuery::Presented {
                exp: "1",
                sig: "abc"
            }
        );
        for q in [
            "sig=abc&exp=1",
            "exp=1&sig=abc&x=1",
            "x=1&exp=1&sig=abc",
            "exp=1",
            "sig=abc",
            "exp=1&sig=abc&",
            "ticket&exp=1&sig=abc",
            "exp&sig",
        ] {
            assert_eq!(classify_query(Some(q)), TicketQuery::Malformed, "{q}");
        }
    }

    #[test]
    fn minted_expiry_never_outlives_the_video() {
        assert_eq!(mint_exp(1000, 1_000_000), 1900);
        assert_eq!(mint_exp(1000, 1500), 1500);
    }

    #[test]
    fn key_parsing() {
        assert!(TicketKey::from_hex(KEY_HEX).is_some());
        assert!(TicketKey::from_hex(&format!(" {KEY_HEX}\n")).is_some());
        assert!(TicketKey::from_hex(&KEY_HEX[..62]).is_none());
        assert!(TicketKey::from_hex(&"zz".repeat(32)).is_none());
        assert!(TicketKey::from_hex("").is_none());
    }
}
