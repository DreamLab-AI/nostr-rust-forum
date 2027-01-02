//! The upstream `nostr` crate against published vectors: the same tests
//! natively and, for wasm32, in a browser (ADR-2002).
//!
//! The vectors are those of `nostr-bbs-core`, each with its source and commit
//! in its `_meta`. Three parts have none that can be used: NIP-04 opens a
//! message another client sealed (from upstream's own tests), and NIP-59 and
//! NIP-98 check what they made themselves.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use nostr::base64::{engine::general_purpose::STANDARD, Engine};
use nostr::hashes::{sha256::Hash as Sha256, Hash};
use nostr::nips::nip19::{FromBech32, Nip19Profile, ToBech32};
use nostr::nips::nip44::v2::{self, ConversationKey};
use nostr::nips::nip59::UnwrappedGift;
use nostr::nips::nip98::{verify_auth_header, HttpData, HttpMethod};
use nostr::nips::{nip04, nip44};
use nostr::secp256k1::rand::{CryptoRng, Error as RandError, RngCore};
use nostr::secp256k1::{schnorr::Signature, Keypair, Message, XOnlyPublicKey, SECP256K1};
use nostr::{
    Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, SecretKey, Timestamp, UnsignedEvent, Url,
};
use serde_json::Value;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;
#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

macro_rules! vectors {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../nostr-bbs-core/tests/fixtures/",
            $name
        )))
        .unwrap()["vectors"]
            .take()
    };
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().expect("a list of vectors")
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key} in {v}"))
}
fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(text(v, key)).unwrap()
}
fn secret(hex: &str) -> SecretKey {
    SecretKey::from_hex(hex).unwrap()
}

/// Hands out the nonce a vector was made with.
struct Nonce(Vec<u8>);
impl RngCore for Nonce {
    fn next_u32(&mut self) -> u32 {
        unreachable!("a nonce is filled in one call")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("a nonce is filled in one call")
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0);
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(out);
        Ok(())
    }
}
impl CryptoRng for Nonce {}

/// Upstream's signer calls are async; with a key in memory they never wait.
fn now<T>(f: impl Future<Output = T>) -> T {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a key in memory does not wait"),
    }
}

#[test]
fn nip44_conversation_keys() {
    let v = vectors!("nip44-v2.json");
    let valid = list(&v["valid"]["get_conversation_key"]);
    assert_eq!(valid.len(), 35);
    for c in valid {
        let pk = PublicKey::from_hex(text(c, "pub2")).unwrap();
        let key = ConversationKey::derive(&secret(text(c, "sec1")), &pk).unwrap();
        assert_eq!(hex::encode(key.as_bytes()), text(c, "conversation_key"));
    }
    let invalid = list(&v["invalid"]["get_conversation_key"]);
    assert_eq!(invalid.len(), 8);
    for c in invalid {
        let key = SecretKey::from_hex(text(c, "sec1"))
            .ok()
            .zip(PublicKey::from_hex(text(c, "pub2")).ok())
            .and_then(|(sk, pk)| ConversationKey::derive(&sk, &pk).ok());
        assert!(key.is_none(), "{c}");
    }
}

#[test]
fn nip44_payloads_both_ways() {
    let v = vectors!("nip44-v2.json");
    let valid = list(&v["valid"]["encrypt_decrypt"]);
    assert_eq!(valid.len(), 10);
    for c in valid {
        let (sk1, sk2) = (secret(text(c, "sec1")), secret(text(c, "sec2")));
        let key = ConversationKey::derive(&sk1, &Keys::new(sk2.clone()).public_key()).unwrap();
        assert_eq!(hex::encode(key.as_bytes()), text(c, "conversation_key"));
        let sealed = v2::encrypt_to_bytes_with_rng(
            &mut Nonce(bytes(c, "nonce")),
            &key,
            text(c, "plaintext").as_bytes(),
        )
        .unwrap();
        assert_eq!(STANDARD.encode(sealed), text(c, "payload"));
        let sender = Keys::new(sk1).public_key();
        assert_eq!(
            nip44::decrypt(&sk2, &sender, text(c, "payload")).unwrap(),
            text(c, "plaintext")
        );
    }
}

/// The longest messages. NIP-44 v2 seals up to 65,535 bytes, the length of the
/// three long vectors. Upstream seals up to 65,408 and refuses those three.
#[test]
fn nip44_the_longest_messages() {
    const UPSTREAM_MAX: usize = 65_408;
    let v = vectors!("nip44-v2.json");
    let long = list(&v["valid"]["encrypt_decrypt_long_msg"]);
    assert_eq!(long.len(), 3);
    for c in long {
        let key = ConversationKey::from_slice(&bytes(c, "conversation_key")).unwrap();
        let mut seal = |plain: &str| {
            v2::encrypt_to_bytes_with_rng(&mut Nonce(bytes(c, "nonce")), &key, plain.as_bytes())
        };
        let plain = text(c, "pattern").repeat(c["repeat"].as_u64().unwrap() as usize);
        assert_eq!(
            Sha256::hash(plain.as_bytes()).to_string(),
            text(c, "plaintext_sha256")
        );
        assert!(seal(&plain).is_err(), "upstream's limit has moved: {c}");
    }
    let key = ConversationKey::new([7; 32]);
    let plain = "x".repeat(UPSTREAM_MAX);
    let sealed = v2::encrypt_to_bytes(&key, plain.as_bytes()).unwrap();
    assert_eq!(
        v2::decrypt_to_bytes(&key, &sealed).unwrap(),
        plain.as_bytes()
    );
    assert!(v2::encrypt_to_bytes(&key, format!("{plain}x").as_bytes()).is_err());
}

/// A payload the vectors call invalid does not open.
#[test]
fn nip44_invalid_payloads_are_refused() {
    let v = vectors!("nip44-v2.json");
    let invalid = list(&v["invalid"]["decrypt"]);
    assert_eq!(invalid.len(), 12);
    for c in invalid {
        let key = ConversationKey::from_slice(&bytes(c, "conversation_key")).unwrap();
        // the version is read, and the base64 taken off, before the v2 call
        let opened = STANDARD
            .decode(text(c, "payload"))
            .ok()
            .filter(|b| b.first() == Some(&2))
            .and_then(|b| v2::decrypt_to_bytes(&key, &b).ok());
        assert!(opened.is_none(), "{c}");
    }
    // the public entry point reads the version and the base64 itself
    let keys = Keys::new(secret(&"11".repeat(32)));
    for payload in [
        "",
        "#Atqupco0WyaOW2IGDKcshwxI9xO8HgD",
        "not base64!",
        "AA==",
    ] {
        assert!(nip44::decrypt(keys.secret_key(), &keys.public_key(), payload).is_err());
    }
}

/// Upstream signs 32-byte messages, which is what an event id is, so the four
/// vectors with a message of another length do not apply.
#[test]
fn bip340_signatures() {
    let v = vectors!("bip340-schnorr.json");
    let of_32_bytes: Vec<_> = list(&v)
        .iter()
        .filter(|c| text(c, "message_hex").len() == 64)
        .collect();
    assert_eq!((list(&v).len(), of_32_bytes.len()), (19, 15));
    for c in of_32_bytes {
        let msg = Message::from_digest(bytes(c, "message_hex").try_into().unwrap());
        let sig = bytes(c, "signature_hex");
        let valid = XOnlyPublicKey::from_slice(&bytes(c, "public_key_hex"))
            .ok()
            .zip(Signature::from_slice(&sig).ok())
            .is_some_and(|(pk, sig)| SECP256K1.verify_schnorr(&sig, &msg, &pk).is_ok());
        assert_eq!(valid, c["verification_result"].as_bool().unwrap(), "{c}");
        if let Some(sk) = c["secret_key_hex"].as_str().filter(|s| !s.is_empty()) {
            let pair = Keypair::from_seckey_str(SECP256K1, sk).unwrap();
            let aux: [u8; 32] = bytes(c, "aux_rand_hex").try_into().unwrap();
            let signed = SECP256K1.sign_schnorr_with_aux_rand(&msg, &pair, &aux);
            assert_eq!(signed.as_ref().as_slice(), sig, "{c}");
        }
    }
}

/// The entities of the specification, and malformed ones. Three entries the
/// fixture calls valid have a checksum that does not hold, so they are refused.
#[test]
fn nip19_entities() {
    const CHECKSUM_DOES_NOT_HOLD: [&str; 3] = [
        "round-trip-zeroed-pubkey",
        "round-trip-max-pubkey",
        "tlv-special-only-nprofile",
    ];
    let mut read = 0;
    for c in list(&vectors!("nip19-bech32.json")) {
        let (hrp, coded) = (text(c, "hrp"), text(c, "bech32"));
        let holds = !CHECKSUM_DOES_NOT_HOLD.contains(&text(c, "case"));
        let valid = c["valid"].as_bool().unwrap() && holds;
        read += usize::from(valid);
        match hrp {
            "npub" if valid => {
                let hex = text(&c["decoded"], "hex_pubkey");
                let pk = PublicKey::from_bech32(coded).unwrap();
                assert_eq!(
                    (pk.to_hex(), pk.to_bech32().unwrap()),
                    (hex.into(), coded.into())
                );
            }
            "npub" => assert!(PublicKey::from_bech32(coded).is_err(), "{c}"),
            "nsec" if valid => {
                let sk = SecretKey::from_bech32(coded).unwrap();
                assert_eq!(sk.to_secret_hex(), text(&c["decoded"], "hex_privkey"));
                assert_eq!(sk.to_bech32().unwrap(), coded);
            }
            "nprofile" if valid => {
                let hex = text(&c["decoded"]["tlv"][0], "value_hex");
                let profile = Nip19Profile::from_bech32(coded).unwrap();
                assert_eq!(profile.public_key.to_hex(), hex);
            }
            "nprofile" => assert!(Nip19Profile::from_bech32(coded).is_err(), "{c}"),
            other => panic!("no check for {other}"),
        }
    }
    assert_eq!(read, 4, "the specification's own");
}

/// A header is read for its own request, body and time, and for no other. The
/// specification's example event does not hash to the id it states, so it is
/// refused; the header here is made with the machine's clock and random numbers.
#[test]
fn nip98_a_header_is_for_one_request() {
    let example = vectors!("nip98-tokens.json")[0]["event"].to_string();
    let example = Event::from_json(example).unwrap();
    assert!(!example.verify_id() && example.verify().is_err());

    let keys = Keys::generate();
    let url = Url::parse("https://api.example.com/upload?a=1").unwrap();
    let (body, made_at) = (b"hello world", Timestamp::now());
    let data = HttpData::new(url.clone(), HttpMethod::POST).payload(Sha256::hash(body));
    let header = now(data.to_authorization(&keys)).unwrap();
    let at = |secs| Timestamp::from(made_at.as_secs() + secs);
    let read = |url: &Url, method, time, body: &[u8]| {
        verify_auth_header(&header, url, method, time, Some(body))
    };
    assert_eq!(
        read(&url, HttpMethod::POST, at(5), body).unwrap(),
        keys.public_key()
    );
    let other = Url::parse("https://api.example.com/upload?a=2").unwrap();
    assert!(read(&other, HttpMethod::POST, at(5), body).is_err());
    assert!(read(&url, HttpMethod::PUT, at(5), body).is_err());
    assert!(read(&url, HttpMethod::POST, at(600), body).is_err());
    assert!(read(&url, HttpMethod::POST, at(5), b"hello").is_err());
}

#[test]
fn nip04_opens_another_client_s_message_and_its_own() {
    let a = Keys::new(secret(
        "6b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e",
    ));
    let b = Keys::new(secret(
        "7b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e",
    ));
    let plain = "Saturn, bringer of old age";
    let outside = "dJc+WbBgaFCD2/kfg1XCWJParplBDxnZIdJGZ6FCTOg=?iv=M6VxRPkMZu7aIdD+10xPuw==";
    let open = |sealed: &str| nip04::decrypt(b.secret_key(), &a.public_key(), sealed);
    assert_eq!(open(outside).unwrap(), plain);
    let sealed = nip04::encrypt(a.secret_key(), &b.public_key(), plain).unwrap();
    assert_eq!(open(&sealed).unwrap(), plain);
    for c in list(&vectors!("nip04-dm.json")) {
        if let Some(bad) = c["content_invalid"].as_str() {
            assert!(open(bad).is_err(), "{c}");
        }
    }
}

#[test]
fn nip59_a_gift_goes_round() {
    let v = vectors!("nip59-gift-wrap.json");
    let (from, to, other) = (Keys::generate(), Keys::generate(), Keys::generate());
    let content = text(&v[0]["event"], "content");
    let rumor: UnsignedEvent = EventBuilder::text_note(content).build(from.public_key());
    let wrap = now(EventBuilder::gift_wrap(&from, &to.public_key(), rumor, [])).unwrap();
    wrap.verify().unwrap();
    assert_eq!(wrap.kind, Kind::GiftWrap);
    assert_ne!(wrap.pubkey, from.public_key(), "a key used once");
    assert_eq!(
        wrap.tags.public_keys().collect::<Vec<_>>(),
        [&to.public_key()]
    );
    let gift = now(UnwrappedGift::from_gift_wrap(&to, &wrap)).unwrap();
    assert_eq!(gift.sender, from.public_key());
    assert_eq!(gift.rumor.content, content);
    assert!(now(UnwrappedGift::from_gift_wrap(&other, &wrap)).is_err());
}

#[test]
fn the_crate_s_own_smokes() {
    nostr_bbs_upstream_canary::run_all_smokes().unwrap();
}
