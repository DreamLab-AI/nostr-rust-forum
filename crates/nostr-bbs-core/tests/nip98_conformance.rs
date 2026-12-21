//! NIP-98 conformance corpus, `contracts/nip98/v1/`.
//!
//! The corpus is a set of signed `Authorization: Nostr …` headers, each with
//! the request it is presented against, the verifier's clock and age limit,
//! and the outcome expected for every presentation (a second presentation is
//! how replay is tested). It is written for other verifiers to vendor: the
//! file is plain JSON, and `MANIFEST.sha256` (`sha256sum -c` format) pins its
//! bytes so a consumer can detect drift from this source.
//!
//! This test:
//! * builds the corpus deterministically with this crate (fixed key, fixed
//!   clock, zero aux randomness) and compares it byte for byte with the
//!   checked-in file, so a stale or missing file fails;
//! * runs every vector through [`verify_nip98_with_replay`] with a fresh
//!   in-memory replay store and checks each presentation's outcome;
//! * checks the manifest hashes against the files on disk.
//!
//! `UPDATE_NIP98_CONTRACT=1 cargo test -p nostr-bbs-core --test nip98_conformance`
//! regenerates `vectors.json` and the manifest.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use nostr_bbs_core::event::{sign_event_deterministic, UnsignedEvent};
use nostr_bbs_core::keys::signing_key_from_bytes;
use nostr_bbs_core::nip98::{verify_nip98_with_replay, Nip98Error, Nip98ReplayStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Test-only signing key (all `0x11`), the crate's usual fixture key.
const SECRET: [u8; 32] = [0x11; 32];
/// 2026-09-22T12:00:00Z, the instant the crate's own fixtures use.
const NOW: u64 = 1_790_078_400;
/// The verifier's age limit in every vector (the crate default).
const MAX_AGE: u64 = 60;
const URL: &str = "https://forum.example/api/v1/items";
const URL_Q: &str = "https://forum.example/api/v1/items?page=2&sort=new";
const BODY: &str = "{\"title\":\"hello\"}";

const FILE: &str = "vectors.json";
const MANIFEST: &str = "MANIFEST.sha256";
const README: &str = "README.md";

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Corpus {
    contract: String,
    version: u32,
    spec: String,
    note: String,
    outcomes: Vec<String>,
    vectors: Vec<Vector>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Vector {
    case: String,
    description: String,
    authorization_header: String,
    request: Request,
    now: u64,
    max_age_secs: u64,
    /// One outcome per presentation of the same header, in order, against one
    /// replay store that starts empty for this vector.
    expect: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Request {
    method: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    body_utf8: Option<String>,
}

/// The outcome codes a vector may expect.
const OUTCOMES: &[&str] = &[
    "ok",
    "url_mismatch",
    "method_mismatch",
    "payload_mismatch",
    "missing_payload_tag",
    "timestamp_expired",
    "invalid_signature",
    "wrong_kind",
    "replayed",
];

fn outcome(r: &Result<nostr_bbs_core::nip98::Nip98Token, Nip98Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(Nip98Error::UrlMismatch { .. }) => "url_mismatch",
        Err(Nip98Error::MethodMismatch { .. }) => "method_mismatch",
        Err(Nip98Error::PayloadMismatch) => "payload_mismatch",
        Err(Nip98Error::MissingPayloadTag) => "missing_payload_tag",
        Err(Nip98Error::TimestampExpired { .. }) => "timestamp_expired",
        Err(Nip98Error::InvalidSignature) => "invalid_signature",
        Err(Nip98Error::WrongKind(_)) => "wrong_kind",
        Err(Nip98Error::Replayed) => "replayed",
        Err(other) => panic!("outcome outside the corpus vocabulary: {other}"),
    }
}

// ── Building the corpus ─────────────────────────────────────────────────────

struct Token<'a> {
    kind: u64,
    created_at: u64,
    url: &'a str,
    method: &'a str,
    body: Option<&'a str>,
    /// Replace the `u` tag after signing, so the signature no longer covers it.
    tamper_url: Option<&'a str>,
}

impl<'a> Token<'a> {
    fn new(url: &'a str, method: &'a str) -> Self {
        Token {
            kind: 27235,
            created_at: NOW,
            url,
            method,
            body: None,
            tamper_url: None,
        }
    }

    fn header(&self) -> String {
        let sk = signing_key_from_bytes(&SECRET).expect("fixture key");
        let mut tags = vec![
            vec!["u".to_string(), self.url.to_string()],
            vec!["method".to_string(), self.method.to_string()],
        ];
        if let Some(b) = self.body {
            tags.push(vec![
                "payload".to_string(),
                hex::encode(Sha256::digest(b.as_bytes())),
            ]);
        }
        let mut event = sign_event_deterministic(
            UnsignedEvent {
                pubkey: hex::encode(sk.verifying_key().to_bytes()),
                created_at: self.created_at,
                kind: self.kind,
                tags,
                content: String::new(),
            },
            &sk,
        )
        .expect("pubkey derived from the key");
        if let Some(u) = self.tamper_url {
            event.tags[0][1] = u.to_string();
        }
        let json = serde_json::to_string(&event).expect("event serialises");
        format!("Nostr {}", BASE64.encode(json.as_bytes()))
    }
}

fn vector(
    case: &str,
    description: &str,
    token: Token<'_>,
    method: &str,
    url: &str,
    body: Option<&str>,
    expect: &[&str],
) -> Vector {
    Vector {
        case: case.to_string(),
        description: description.to_string(),
        authorization_header: token.header(),
        request: Request {
            method: method.to_string(),
            url: url.to_string(),
            body_utf8: body.map(str::to_string),
        },
        now: NOW,
        max_age_secs: MAX_AGE,
        expect: expect.iter().map(|s| s.to_string()).collect(),
    }
}

fn build() -> Corpus {
    let post_with_body = || Token {
        body: Some(BODY),
        ..Token::new(URL, "POST")
    };
    let aged = |delta: i64| Token {
        created_at: NOW.checked_add_signed(delta).expect("in range"),
        ..Token::new(URL, "GET")
    };
    let vectors = vec![
        vector(
            "get-ok",
            "A GET token for exactly the request URL.",
            Token::new(URL, "GET"),
            "GET",
            URL,
            None,
            &["ok"],
        ),
        vector(
            "u-query-ok",
            "The u tag carries the query string and the request URL matches it exactly.",
            Token::new(URL_Q, "GET"),
            "GET",
            URL_Q,
            None,
            &["ok"],
        ),
        vector(
            "u-query-differs",
            "Same path, different query: the u tag must equal the absolute request URL including the query.",
            Token::new(URL_Q, "GET"),
            "GET",
            "https://forum.example/api/v1/items?page=3&sort=new",
            None,
            &["url_mismatch"],
        ),
        vector(
            "u-query-dropped",
            "The token omits the query the request carries.",
            Token::new(URL, "GET"),
            "GET",
            URL_Q,
            None,
            &["url_mismatch"],
        ),
        vector(
            "u-query-added",
            "The token carries a query the request does not.",
            Token::new(URL_Q, "GET"),
            "GET",
            URL,
            None,
            &["url_mismatch"],
        ),
        vector(
            "payload-ok",
            "A POST whose payload tag is the SHA-256 of the request body.",
            post_with_body(),
            "POST",
            URL,
            Some(BODY),
            &["ok"],
        ),
        vector(
            "payload-mismatch",
            "The payload tag hashes a different body from the one presented.",
            post_with_body(),
            "POST",
            URL,
            Some("{\"title\":\"goodbye\"}"),
            &["payload_mismatch"],
        ),
        vector(
            "payload-tag-missing",
            "The request has a body but the signed event has no payload tag.",
            Token::new(URL, "POST"),
            "POST",
            URL,
            Some(BODY),
            &["missing_payload_tag"],
        ),
        vector(
            "method-mismatch",
            "A GET token presented on a POST.",
            Token::new(URL, "GET"),
            "POST",
            URL,
            None,
            &["method_mismatch"],
        ),
        vector(
            "method-mismatch-delete",
            "A POST token presented on a DELETE of the same URL.",
            Token::new(URL, "POST"),
            "DELETE",
            URL,
            None,
            &["method_mismatch"],
        ),
        vector(
            "age-at-limit",
            "created_at is exactly max_age_secs in the past: accepted.",
            aged(-(MAX_AGE as i64)),
            "GET",
            URL,
            None,
            &["ok"],
        ),
        vector(
            "age-expired",
            "created_at is one second older than max_age_secs.",
            aged(-(MAX_AGE as i64) - 1),
            "GET",
            URL,
            None,
            &["timestamp_expired"],
        ),
        vector(
            "age-future",
            "created_at is one second further in the future than max_age_secs.",
            aged(MAX_AGE as i64 + 1),
            "GET",
            URL,
            None,
            &["timestamp_expired"],
        ),
        vector(
            "replay",
            "The same valid header presented twice: the first is accepted, the second refused as a replay.",
            Token::new(URL, "GET"),
            "GET",
            URL,
            None,
            &["ok", "replayed"],
        ),
        vector(
            "replay-after-refusal",
            "A refused presentation records nothing: a header refused for its method is still unseen.",
            Token::new(URL, "GET"),
            "POST",
            URL,
            None,
            &["method_mismatch", "method_mismatch"],
        ),
        vector(
            "tampered-u",
            "The u tag was changed after signing, to the URL presented: the id and signature no longer match.",
            Token {
                tamper_url: Some("https://forum.example/api/v1/admin"),
                ..Token::new(URL, "GET")
            },
            "GET",
            "https://forum.example/api/v1/admin",
            None,
            &["invalid_signature"],
        ),
        vector(
            "wrong-kind",
            "A correctly signed kind-1 event is not an HTTP auth token.",
            Token {
                kind: 1,
                ..Token::new(URL, "GET")
            },
            "GET",
            URL,
            None,
            &["wrong_kind"],
        ),
    ];
    Corpus {
        contract: "nip98-conformance".to_string(),
        version: 1,
        spec: "NIP-98 HTTP Auth (kind 27235), https://github.com/nostr-protocol/nips/blob/master/98.md".to_string(),
        note: "Generated by nostr-bbs-core tests/nip98_conformance.rs. Present authorization_header against request at now with max_age_secs; one outcome per presentation, replay store empty at the start of each vector. Test key only: never use it for anything else.".to_string(),
        outcomes: OUTCOMES.iter().map(|s| s.to_string()).collect(),
        vectors,
    }
}

fn render(corpus: &Corpus) -> String {
    let mut s = serde_json::to_string_pretty(corpus).expect("corpus serialises");
    s.push('\n');
    s
}

fn contract_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/nip98/v1")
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

// ── Replay store and executor ───────────────────────────────────────────────

#[derive(Default)]
struct MemoryStore(RefCell<HashSet<String>>);

#[async_trait(?Send)]
impl Nip98ReplayStore for MemoryStore {
    async fn seen_or_record(&self, event_id: &str) -> Result<bool, String> {
        Ok(self.0.borrow_mut().insert(event_id.to_string()))
    }
}

/// The replay store resolves immediately, so polling once suffices.
fn block_on<F: std::future::Future>(f: F) -> F::Output {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("replay store future did not resolve immediately"),
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[test]
fn corpus_file_matches_the_crate() {
    let dir = contract_dir();
    let rendered = render(&build());
    if std::env::var_os("UPDATE_NIP98_CONTRACT").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), &rendered).unwrap();
        let readme = std::fs::read(dir.join(README)).expect("contracts/nip98/v1/README.md");
        std::fs::write(
            dir.join(MANIFEST),
            render_manifest(&[(FILE, rendered.as_bytes()), (README, &readme)]),
        )
        .unwrap();
    }
    let on_disk = std::fs::read_to_string(dir.join(FILE)).unwrap_or_else(|e| {
        panic!(
            "{} missing ({e}); run UPDATE_NIP98_CONTRACT=1 cargo test -p nostr-bbs-core --test nip98_conformance",
            dir.join(FILE).display()
        )
    });
    assert!(
        on_disk == rendered,
        "contracts/nip98/v1/{FILE} is stale; regenerate with UPDATE_NIP98_CONTRACT=1"
    );
}

#[test]
fn every_vector_gives_its_expected_outcomes() {
    let raw = std::fs::read_to_string(contract_dir().join(FILE)).expect("corpus present");
    let corpus: Corpus = serde_json::from_str(&raw).expect("corpus parses");
    assert!(corpus.vectors.len() >= 15);
    let mut cases = HashSet::new();
    for v in &corpus.vectors {
        assert!(cases.insert(v.case.clone()), "duplicate case {}", v.case);
        assert!(!v.expect.is_empty(), "{}: no outcome", v.case);
        let store = MemoryStore::default();
        for (i, want) in v.expect.iter().enumerate() {
            assert!(OUTCOMES.contains(&want.as_str()), "{}: {want}", v.case);
            let got = block_on(verify_nip98_with_replay(
                &v.authorization_header,
                &v.request.url,
                &v.request.method,
                v.request.body_utf8.as_deref().map(str::as_bytes),
                v.now,
                v.max_age_secs,
                &store,
            ));
            assert_eq!(
                outcome(&got),
                want,
                "{} presentation {}: {:?}",
                v.case,
                i + 1,
                got.err()
            );
        }
    }
    // The cases the census asked for are all present.
    for required in [
        "u-query-ok",
        "u-query-differs",
        "payload-mismatch",
        "method-mismatch",
        "age-expired",
        "replay",
    ] {
        assert!(cases.contains(required), "missing case {required}");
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
