//! The cryptography this crate relies on, against the published vectors, and
//! the NIP-46 messages exactly as the specification prints them.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::{Rig, PASSPHRASE};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use nostr_bbs_agent_signer::keys::{AgentKeys, AGENT_KEY_FILE, TRANSPORT_KEY_FILE};
use nostr_bbs_agent_signer::protocol::{Request, Response};
use nostr_bbs_core::event::compute_event_id;
use nostr_bbs_core::{nip44, verify_event_strict, UnsignedEvent};
use sha2::{Digest, Sha256};

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex").try_into().expect("32 bytes")
}

#[test]
fn bip340() {
    let mut signed = 0;
    let mut checked = 0;
    for line in include_str!("vectors/bip340.csv").lines().skip(1) {
        let f: Vec<&str> = line.split(',').collect();
        let (secret, public, aux, msg, sig) = (f[1], f[2], f[3], f[4], f[5]);
        let msg = hex::decode(msg).expect("hex");
        let sig = hex::decode(sig).expect("hex");
        if !secret.is_empty() {
            let key = SigningKey::from_bytes((&hex32(secret)).into()).expect("key");
            let made = key.sign_raw(&msg, &hex32(aux)).expect("sign");
            assert_eq!(made.to_bytes().as_slice(), sig, "vector {}", f[0]);
            signed += 1;
        }
        let valid = VerifyingKey::from_bytes((&hex32(public)).into())
            .ok()
            .zip(Signature::try_from(sig.as_slice()).ok())
            .is_some_and(|(key, sig)| key.verify_raw(&msg, &sig).is_ok());
        assert_eq!(valid, f[6] == "TRUE", "vector {}: {}", f[0], f[7]);
        checked += 1;
    }
    assert!(
        signed >= 4 && checked >= 15,
        "{signed} signed, {checked} checked"
    );
}

#[test]
fn nip44_version_2() {
    let all: serde_json::Value =
        serde_json::from_str(include_str!("vectors/nip44.vectors.json")).expect("json");
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().expect("string").to_owned();
    let rows = |a: &str, b: &str| all["v2"][a][b].as_array().expect("rows").clone();
    for v in rows("valid", "get_conversation_key") {
        let key = nip44::conversation_key(&hex32(&text(&v, "sec1")), &hex32(&text(&v, "pub2")));
        assert_eq!(hex::encode(key.expect("key")), text(&v, "conversation_key"));
    }
    for v in rows("invalid", "get_conversation_key") {
        let (sec, public) = (hex32(&text(&v, "sec1")), hex32(&text(&v, "pub2")));
        assert!(
            nip44::conversation_key(&sec, &public).is_err(),
            "{}",
            v["note"]
        );
    }
    let mut opened = 0;
    for v in rows("valid", "encrypt_decrypt") {
        let public = |k: &str| {
            let key = SigningKey::from_bytes((&hex32(&text(&v, k))).into()).expect("key");
            <[u8; 32]>::from(key.verifying_key().to_bytes())
        };
        let payload = text(&v, "payload");
        for (mine, theirs) in [("sec1", "sec2"), ("sec2", "sec1")] {
            let plain = nip44::decrypt(&hex32(&text(&v, mine)), &public(theirs), &payload);
            assert_eq!(plain.expect("opens"), text(&v, "plaintext"));
            opened += 1;
        }
    }
    assert_eq!(opened, 20);
    for v in rows("invalid", "decrypt") {
        let key = hex32(&text(&v, "conversation_key"));
        let r = nip44::decrypt_with_conversation_key(&key, &text(&v, "payload"));
        assert!(r.is_err(), "{}", v["note"]);
    }
}

#[test]
fn nip49_published_key_file() {
    // NIP-49, "Decryption": password "nostr", log_n 16.
    const SEALED: &str = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
    const SECRET: &str = "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683";
    let rig = Rig::new("", "");
    for name in [AGENT_KEY_FILE, TRANSPORT_KEY_FILE] {
        std::fs::write(rig.state().join(name), SEALED).expect("write");
    }
    let keys = AgentKeys::open(rig.state(), "nostr").expect("opens");
    let expected = SigningKey::from_bytes((&hex32(SECRET)).into()).expect("key");
    assert_eq!(
        keys.agent_pubkey(),
        hex::encode(expected.verifying_key().to_bytes())
    );
    assert!(AgentKeys::open(rig.state(), "Nostr").is_err());
    assert!(!format!("{keys:?}").contains(SECRET), "Debug hides it");
}

#[test]
fn nip01_event_id() {
    // The canonical form written out by hand, with every escape NIP-01 names.
    let author = "ab".repeat(32);
    let event = UnsignedEvent {
        pubkey: author.clone(),
        created_at: 1_714_078_911,
        kind: 42,
        tags: vec![vec![
            "e".into(),
            "11".repeat(32),
            String::new(),
            "root".into(),
        ]],
        content: "line\nquote\" back\\slash\ttab\rreturn / é 🙂".into(),
    };
    let canonical = format!(
        "[0,\"{author}\",1714078911,42,[[\"e\",\"{}\",\"\",\"root\"]],\"line\\nquote\\\" back\\\\slash\\ttab\\rreturn / é 🙂\"]",
        "11".repeat(32)
    );
    let id = hex::encode(compute_event_id(&event));
    assert_eq!(id, hex::encode(Sha256::digest(canonical.as_bytes())));
    // And the `nostr` crate, a separate implementation, agrees.
    let theirs = nostr::event::EventId::compute(
        &nostr::key::PublicKey::from_hex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .expect("key"),
        &nostr::types::Timestamp::from(event.created_at),
        &nostr::event::Kind::from(42),
        &nostr::event::Tags::parse(event.tags.clone()).expect("tags"),
        &event.content,
    );
    let ours = UnsignedEvent {
        pubkey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
        ..event
    };
    assert_eq!(theirs.to_hex(), hex::encode(compute_event_id(&ours)));
}

/// NIP-46, "Example flow for signing an event": the request as printed there,
/// in both the refused form (a top-level note, which this policy does not
/// allow) and, with a place to post, the signed form.
#[test]
fn nip46_example_flow() {
    const AT: u64 = 1_714_078_911;
    let rig = Rig::new("approval = \"automatic\"", "");
    let mut engine = rig.start(AT);
    let peer = rig.client("example", Default::default(), None, AT);
    peer.connect(&mut engine, AT);
    let ask = |id: &str, tags: &str| -> Request {
        let event = format!(
            r#"{{"content":"Hello, I'm signing remotely","kind":1,"tags":{tags},"created_at":{AT}}}"#
        );
        let message = serde_json::json!({"id": id, "method": "sign_event", "params": [event]});
        serde_json::from_value(message).expect("the printed shape parses")
    };
    let printed = peer.send(&mut engine, &ask("1", "[]"), AT).expect("answer");
    assert!(printed.result.is_none());
    assert!(printed
        .error
        .expect("error")
        .starts_with("zone_not_allowed"));

    let tags = format!(
        r#"[["e","{}","","root"],["e","{}","","reply"]]"#,
        common::support(),
        common::topic()
    );
    let answer = peer
        .send(&mut engine, &ask("2", &tags), AT)
        .expect("answer");
    // The response shape: id, result, and no error member at all.
    let json = serde_json::to_value(&answer).expect("json");
    assert_eq!(json["id"], "2");
    assert!(json["result"].is_string() && json.get("error").is_none());
    let event = common::signed(Some(answer));
    verify_event_strict(&event).expect("valid");
    assert_eq!((event.kind, event.created_at), (1, AT));
    assert_eq!(event.content, "Hello, I'm signing remotely");

    // A response as another signer might write it, with a null error.
    let r: Response =
        serde_json::from_str(r#"{"id":"3","result":"pong","error":null}"#).expect("r");
    assert_eq!(r, Response::ok("3", "pong"));
}

#[test]
fn key_files_are_encrypted_and_never_replaced() {
    let rig = Rig::new("", "");
    for name in [AGENT_KEY_FILE, TRANSPORT_KEY_FILE] {
        let text = std::fs::read_to_string(rig.state().join(name)).expect("read");
        assert!(text.starts_with("ncryptsec1"), "{name}");
    }
    let other = nostr::key::Keys::generate();
    let install = |dir: &std::path::Path, pass: &str| {
        nostr_bbs_agent_signer::keys::install(dir, other.secret_key(), pass, common::LOG_N)
    };
    assert!(
        install(rig.state(), PASSPHRASE).is_err(),
        "never overwritten"
    );
    let empty = tempfile::tempdir().expect("directory");
    assert!(install(empty.path(), "short").is_err());
    assert_eq!(std::fs::read_dir(empty.path()).expect("dir").count(), 0);
    let typed = "nsec1thisisnotakeybutmustnotbeechoed";
    let e = nostr_bbs_agent_signer::keys::parse_secret(typed).expect_err("not a key");
    assert!(!e.to_string().contains(typed));
}
