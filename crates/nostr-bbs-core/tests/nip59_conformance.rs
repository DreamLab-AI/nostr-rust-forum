//! NIP-59 gift-wrap unwrap conformance corpus, `contracts/nip59/v1/`.
//!
//! The corpus is a set of kind-1059 gift wraps, each with the recipient's
//! secret key and the outcome a conforming reader must give when it opens the
//! wrap as a NIP-17 direct message (rumor kind 14). Each refusal case breaks
//! exactly one link of the NIP-59 trust chain: the wrap's kind or signature,
//! the wrap layer's encryption, the seal's kind or signature, the rumor's
//! kind, or the binding of the rumor's author to the seal's signer. It is
//! written for other implementations (the DreamLab website's TypeScript and
//! Node readers, for one) to vendor: the file is plain JSON, and
//! `MANIFEST.sha256` (`sha256sum -c` format) pins its bytes.
//!
//! This test:
//! * builds the corpus deterministically with this crate (fixed keys, fixed
//!   timestamps, zero signing aux randomness, a fixed NIP-44 nonce stream) and
//!   compares it byte for byte with the checked-in file;
//! * opens every vector with [`unwrap_gift_kind`] and checks its outcome, and
//!   for accepted vectors the sender and rumor it yields;
//! * checks the manifest hashes against the files on disk.
//!
//! `UPDATE_NIP59_CONTRACT=1 cargo test -p nostr-bbs-core --test nip59_conformance`
//! regenerates `vectors.json` and the manifest.

use std::collections::HashSet;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use nostr::nips::nip44::v2::{encrypt_to_bytes_with_rng, ConversationKey};
use nostr::secp256k1::rand::{Error as RandError, RngCore};
use nostr_bbs_core::event::{sign_event_deterministic, NostrEvent, UnsignedEvent};
use nostr_bbs_core::gift_wrap::{
    rumor_json_with_id, unwrap_gift_kind, GiftWrapError, KIND_GIFT_WRAP,
};
use nostr_bbs_core::keys::signing_key_from_bytes;
use nostr_bbs_core::nip44::conversation_key;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// NIP-59 seal and NIP-17 direct-message kinds (private in the crate).
const KIND_SEAL: u64 = 13;
const KIND_RUMOR: u64 = 14;
/// The sender's key (all `0x11`), the crate's usual fixture key.
const SENDER: [u8; 32] = [0x11; 32];
/// The recipient's key: every vector is opened with it.
const RECIPIENT: [u8; 32] = [0x22; 32];
/// The wrap's throwaway key.
const THROWAWAY: [u8; 32] = [0x33; 32];
/// A third party whose identity the forgery vectors claim.
const VICTIM: [u8; 32] = [0x44; 32];
/// Someone other than the recipient, for the misaddressed wrap.
const STRANGER: [u8; 32] = [0x55; 32];
/// 2026-09-22T12:00:00Z, the instant the crate's other fixtures use.
const NOW: u64 = 1_790_078_400;
/// NIP-59 back-dates the seal and the wrap; fixed offsets keep this reproducible.
const SEAL_AT: u64 = NOW - 3_600;
const WRAP_AT: u64 = NOW - 7_200;
const MESSAGE: &str = "Are you going to the party tonight?";

const FILE: &str = "vectors.json";
const MANIFEST: &str = "MANIFEST.sha256";
const README: &str = "README.md";

/// The outcome codes a vector may expect, in the order a reader checks them.
const OUTCOMES: &[&str] = &[
    "ok",
    "wrap-kind",
    "wrap-signature",
    "wrap-decrypt",
    "seal-kind",
    "seal-signature",
    "seal-decrypt",
    "rumor-kind",
    "author-mismatch",
];

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Corpus {
    contract: String,
    version: u32,
    spec: String,
    note: String,
    recipient_secret_key: String,
    expected_rumor_kind: u64,
    outcomes: Vec<String>,
    vectors: Vec<Vector>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Vector {
    case: String,
    description: String,
    wrap: Wrap,
    expect: String,
    /// For `ok` only: what the reader must yield.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    yields: Option<Yields>,
}

/// A wire event, field for field as relays carry it.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Wrap {
    id: String,
    pubkey: String,
    created_at: u64,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Yields {
    sender_pubkey: String,
    rumor_kind: u64,
    rumor_created_at: u64,
    content: String,
}

impl From<NostrEvent> for Wrap {
    fn from(e: NostrEvent) -> Self {
        Self {
            id: e.id,
            pubkey: e.pubkey,
            created_at: e.created_at,
            kind: e.kind,
            tags: e.tags,
            content: e.content,
            sig: e.sig,
        }
    }
}

impl From<&Wrap> for NostrEvent {
    fn from(w: &Wrap) -> Self {
        Self {
            id: w.id.clone(),
            pubkey: w.pubkey.clone(),
            created_at: w.created_at,
            kind: w.kind,
            tags: w.tags.clone(),
            content: w.content.clone(),
            sig: w.sig.clone(),
        }
    }
}

// ── Deterministic construction ──────────────────────────────────────────────

/// A fixed byte stream standing in for the NIP-44 nonce source, so the
/// ciphertexts are reproducible. Test-only: a real nonce must be random.
struct FixedNonces(u8);

impl RngCore for FixedNonces {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn pubkey_hex(sk: &[u8; 32]) -> String {
    hex::encode(
        signing_key_from_bytes(sk)
            .unwrap()
            .verifying_key()
            .to_bytes(),
    )
}

fn pubkey_bytes(sk: &[u8; 32]) -> [u8; 32] {
    signing_key_from_bytes(sk)
        .unwrap()
        .verifying_key()
        .to_bytes()
        .into()
}

/// NIP-44 v2 from `sk` to `pk` with a nonce drawn from `seed`.
fn encrypt(sk: &[u8; 32], pk: &[u8; 32], plaintext: &str, seed: u8) -> String {
    let ck = ConversationKey::new(conversation_key(sk, pk).unwrap());
    let bytes =
        encrypt_to_bytes_with_rng(&mut FixedNonces(seed), &ck, plaintext.as_bytes()).unwrap();
    BASE64.encode(bytes)
}

fn sign(
    sk: &[u8; 32],
    created_at: u64,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
) -> NostrEvent {
    sign_event_deterministic(
        UnsignedEvent {
            pubkey: pubkey_hex(sk),
            created_at,
            kind,
            tags,
            content,
        },
        &signing_key_from_bytes(sk).unwrap(),
    )
    .unwrap()
}

fn rumor(author: &[u8; 32], kind: u64) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: pubkey_hex(author),
        created_at: NOW,
        kind,
        tags: vec![vec!["p".into(), pubkey_hex(&RECIPIENT)]],
        content: MESSAGE.into(),
    }
}

/// The seal's plaintext as the crate writes it (with the rumor's `id`).
fn rumor_json(r: &UnsignedEvent) -> String {
    rumor_json_with_id(r).unwrap()
}

/// Kind-13 seal by `signer` over `rumor_plaintext`, encrypted to the recipient.
fn seal(signer: &[u8; 32], kind: u64, rumor_plaintext: &str, seed: u8) -> NostrEvent {
    let content = encrypt(signer, &pubkey_bytes(&RECIPIENT), rumor_plaintext, seed);
    sign(signer, SEAL_AT, kind, vec![], content)
}

/// Kind-`kind` wrap of `seal` by the throwaway key, encrypted to `to`.
fn wrap(seal: &NostrEvent, to: &[u8; 32], kind: u64, seed: u8) -> NostrEvent {
    let seal_json = serde_json::to_string(seal).unwrap();
    let content = encrypt(&THROWAWAY, &pubkey_bytes(to), &seal_json, seed);
    sign(
        &THROWAWAY,
        WRAP_AT,
        kind,
        vec![vec!["p".into(), pubkey_hex(to)]],
        content,
    )
}

fn vector(case: &str, description: &str, w: NostrEvent, expect: &str) -> Vector {
    let yields = (expect == "ok").then(|| Yields {
        sender_pubkey: pubkey_hex(&SENDER),
        rumor_kind: KIND_RUMOR,
        rumor_created_at: NOW,
        content: MESSAGE.into(),
    });
    Vector {
        case: case.into(),
        description: description.into(),
        wrap: w.into(),
        expect: expect.into(),
        yields,
    }
}

fn build() -> Corpus {
    let good_rumor = rumor_json(&rumor(&SENDER, KIND_RUMOR));
    let good_seal = seal(&SENDER, KIND_SEAL, &good_rumor, 0x01);
    let mut v = Vec::new();

    v.push(vector(
        "ok",
        "A kind-14 rumor sealed and signed by the sender and wrapped to the recipient.",
        wrap(&good_seal, &RECIPIENT, KIND_GIFT_WRAP, 0x80),
        "ok",
    ));

    let legacy_rumor = serde_json::to_string(&rumor(&SENDER, KIND_RUMOR)).unwrap();
    v.push(vector(
        "ok-rumor-without-id",
        "The rumor carries no `id` field (wraps written before the crate added it); it still opens.",
        wrap(&seal(&SENDER, KIND_SEAL, &legacy_rumor, 0x02), &RECIPIENT, KIND_GIFT_WRAP, 0x81),
        "ok",
    ));

    v.push(vector(
        "wrap-wrong-kind",
        "A correctly signed outer event of kind 4, not 1059.",
        wrap(&good_seal, &RECIPIENT, 4, 0x82),
        "wrap-kind",
    ));

    let mut bad_sig = wrap(&good_seal, &RECIPIENT, KIND_GIFT_WRAP, 0x83);
    bad_sig.sig = "00".repeat(64);
    v.push(vector(
        "wrap-bad-signature",
        "The wrap's signature is zeroed; the wrap must be refused before anything is decrypted.",
        bad_sig,
        "wrap-signature",
    ));

    let mut moved = wrap(&good_seal, &RECIPIENT, KIND_GIFT_WRAP, 0x84);
    moved.created_at += 1;
    v.push(vector(
        "wrap-id-mismatch",
        "The wrap's created_at was changed after signing, so its id no longer matches its fields.",
        moved,
        "wrap-signature",
    ));

    v.push(vector(
        "wrap-not-for-recipient",
        "A valid wrap addressed to someone else; the recipient cannot decrypt it.",
        wrap(
            &seal(&SENDER, KIND_SEAL, &good_rumor, 0x03),
            &STRANGER,
            KIND_GIFT_WRAP,
            0x85,
        ),
        "wrap-decrypt",
    ));

    v.push(vector(
        "seal-wrong-kind",
        "The inner event is signed by the sender but has kind 1, not 13.",
        wrap(
            &seal(&SENDER, 1, &good_rumor, 0x04),
            &RECIPIENT,
            KIND_GIFT_WRAP,
            0x86,
        ),
        "seal-kind",
    ));

    let mut unsigned_seal = seal(&SENDER, KIND_SEAL, &good_rumor, 0x05);
    unsigned_seal.sig = "00".repeat(64);
    v.push(vector(
        "seal-bad-signature",
        "The seal's signature is zeroed. The seal is the only layer the sender signs.",
        wrap(&unsigned_seal, &RECIPIENT, KIND_GIFT_WRAP, 0x87),
        "seal-signature",
    ));

    let mut forged_seal = seal(&SENDER, KIND_SEAL, &good_rumor, 0x06);
    forged_seal.pubkey = pubkey_hex(&VICTIM);
    v.push(vector(
        "seal-pubkey-forged",
        "The seal claims a third party's pubkey over the sender's signature.",
        wrap(&forged_seal, &RECIPIENT, KIND_GIFT_WRAP, 0x88),
        "seal-signature",
    ));

    let foreign = encrypt(&STRANGER, &pubkey_bytes(&RECIPIENT), &good_rumor, 0x0a);
    v.push(vector(
        "seal-content-undecryptable",
        "The sender signs a seal whose content was encrypted under another key pair, so the \
         recipient cannot decrypt it with the seal's pubkey.",
        wrap(
            &sign(&SENDER, SEAL_AT, KIND_SEAL, vec![], foreign),
            &RECIPIENT,
            KIND_GIFT_WRAP,
            0x8c,
        ),
        "seal-decrypt",
    ));

    let impersonating = rumor_json(&rumor(&VICTIM, KIND_RUMOR));
    v.push(vector(
        "rumor-author-mismatch",
        "The sender genuinely signs the seal, but the rumor inside names a third party as its author.",
        wrap(&seal(&SENDER, KIND_SEAL, &impersonating, 0x07), &RECIPIENT, KIND_GIFT_WRAP, 0x89),
        "author-mismatch",
    ));

    v.push(vector(
        "rumor-kind-reaction",
        "A NIP-17 kind-7 reaction rumor: valid NIP-59, but not a direct message.",
        wrap(
            &seal(&SENDER, KIND_SEAL, &rumor_json(&rumor(&SENDER, 7)), 0x08),
            &RECIPIENT,
            KIND_GIFT_WRAP,
            0x8a,
        ),
        "rumor-kind",
    ));

    v.push(vector(
        "rumor-kind-application",
        "An application protocol's rumor (kind 20779, the poker table) carried over a gift wrap.",
        wrap(
            &seal(
                &SENDER,
                KIND_SEAL,
                &rumor_json(&rumor(&SENDER, 20_779)),
                0x09,
            ),
            &RECIPIENT,
            KIND_GIFT_WRAP,
            0x8b,
        ),
        "rumor-kind",
    ));

    Corpus {
        contract: "nip59-unwrap".into(),
        version: 1,
        spec: "NIP-59 gift wrap opened as a NIP-17 direct message".into(),
        note: "Open every wrap with recipient_secret_key, accepting only rumors of expected_rumor_kind. \
               Each refusal breaks one link of the chain; the outcome codes name the first check that \
               fails. Keys are fixed test keys and nonces are fixed: never use either for anything else."
            .into(),
        recipient_secret_key: hex::encode(RECIPIENT),
        expected_rumor_kind: KIND_RUMOR,
        outcomes: OUTCOMES.iter().map(|s| (*s).to_string()).collect(),
        vectors: v,
    }
}

fn outcome(r: &Result<nostr_bbs_core::gift_wrap::UnwrappedGift, GiftWrapError>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(GiftWrapError::InvalidKind { expected, .. }) if *expected == KIND_GIFT_WRAP => {
            "wrap-kind"
        }
        Err(GiftWrapError::InvalidKind { expected, .. }) if *expected == KIND_SEAL => "seal-kind",
        Err(GiftWrapError::InvalidKind { .. }) => "rumor-kind",
        Err(GiftWrapError::WrapVerification(_)) => "wrap-signature",
        Err(GiftWrapError::SealVerification(_)) => "seal-signature",
        Err(GiftWrapError::Decryption(m)) if m.contains("gift wrap") => "wrap-decrypt",
        Err(GiftWrapError::Decryption(_)) => "seal-decrypt",
        Err(GiftWrapError::AuthorMismatch { .. }) => "author-mismatch",
        Err(other) => panic!("unmapped unwrap error: {other:?}"),
    }
}

fn render(corpus: &Corpus) -> String {
    let mut s = serde_json::to_string_pretty(corpus).expect("corpus serialises");
    s.push('\n');
    s
}

fn contract_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/nip59/v1")
        .components()
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn render_manifest(files: &[(&str, &[u8])]) -> String {
    files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256_hex(bytes)))
        .collect()
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[test]
fn corpus_file_matches_the_crate() {
    let dir = contract_dir();
    let rendered = render(&build());
    if std::env::var_os("UPDATE_NIP59_CONTRACT").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), &rendered).unwrap();
        let readme = std::fs::read(dir.join(README)).expect("contracts/nip59/v1/README.md");
        std::fs::write(
            dir.join(MANIFEST),
            render_manifest(&[(FILE, rendered.as_bytes()), (README, &readme)]),
        )
        .unwrap();
    }
    let on_disk = std::fs::read_to_string(dir.join(FILE)).unwrap_or_else(|e| {
        panic!(
            "{} missing ({e}); run UPDATE_NIP59_CONTRACT=1 cargo test -p nostr-bbs-core --test nip59_conformance",
            dir.join(FILE).display()
        )
    });
    assert!(
        on_disk == rendered,
        "contracts/nip59/v1/{FILE} is stale; regenerate with UPDATE_NIP59_CONTRACT=1"
    );
}

#[test]
fn every_vector_gives_its_expected_outcome() {
    let raw = std::fs::read_to_string(contract_dir().join(FILE)).expect("corpus present");
    let corpus: Corpus = serde_json::from_str(&raw).expect("corpus parses");
    let sk: [u8; 32] = hex::decode(&corpus.recipient_secret_key)
        .unwrap()
        .try_into()
        .unwrap();
    let mut cases = HashSet::new();
    let mut seen_outcomes = HashSet::new();
    for v in &corpus.vectors {
        assert!(cases.insert(v.case.clone()), "duplicate case {}", v.case);
        assert!(
            OUTCOMES.contains(&v.expect.as_str()),
            "{}: {}",
            v.case,
            v.expect
        );
        let got = unwrap_gift_kind(&(&v.wrap).into(), &sk, corpus.expected_rumor_kind);
        assert_eq!(
            outcome(&got),
            v.expect,
            "{}: {:?}",
            v.case,
            got.as_ref().err()
        );
        seen_outcomes.insert(v.expect.clone());
        match (&got, &v.yields) {
            (Ok(g), Some(y)) => {
                assert_eq!(g.sender_pubkey, y.sender_pubkey, "{}", v.case);
                assert_eq!(g.rumor.kind, y.rumor_kind, "{}", v.case);
                assert_eq!(g.rumor.created_at, y.rumor_created_at, "{}", v.case);
                assert_eq!(g.rumor.content, y.content, "{}", v.case);
            }
            (Ok(_), None) => panic!("{}: accepted vector has no `yields`", v.case),
            (Err(_), Some(_)) => panic!("{}: refused vector has `yields`", v.case),
            (Err(_), None) => {}
        }
    }
    // Every link of the chain has at least one vector.
    for code in OUTCOMES {
        assert!(seen_outcomes.contains(*code), "no vector expects {code}");
    }
}

#[test]
fn manifest_pins_the_corpus_bytes() {
    let dir = contract_dir();
    let manifest = std::fs::read_to_string(dir.join(MANIFEST)).expect("manifest present");
    let mut listed = Vec::new();
    for line in manifest.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) = line
            .split_once("  ")
            .expect("sha256sum format: <hash>  <file>");
        let bytes = std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(sha256_hex(&bytes), hash, "{name} drifted from {MANIFEST}");
        listed.push(name.to_string());
    }
    assert!(listed.contains(&FILE.to_string()), "{FILE} not in manifest");
    assert!(
        listed.contains(&README.to_string()),
        "{README} not in manifest"
    );
}
