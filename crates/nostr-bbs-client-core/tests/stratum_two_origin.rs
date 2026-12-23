//! The forum's page on one origin, its Stratum node on another (ADR-2045).
//!
//! A browser asks the node's gate before it sends a cross-origin request that
//! carries `Authorization`, and hands the page an answer only if the gate
//! names the page's origin on it. These tests take the requests the forum
//! client really builds (`StratumRequest`, `StratumUrl`, `JoinFlow`, the
//! steward, session and voice bodies), work out what a browser would ask and check
//! for each, and judge the gate's answers by the Fetch standard's rules.
//!
//! There are two tests, over one list of requests:
//!
//! - [`every_request_passes_the_gates_published_cors_rules`] always runs. It
//!   is a **model**: [`model`] is a hand copy of the gate's CORS tables, not
//!   the gate. It catches a change in this client, never one in Stratum.
//! - [`every_request_reaches_a_real_gate_from_another_origin`] runs the
//!   `stratum-gate` program itself, named by the environment variable
//!   `STRATUM_GATE_BIN`, on loopback. It is `#[ignore]`d because no published
//!   crate provides that program, and it **fails**, rather than passing
//!   having tested nothing, when it is asked for without the variable. It
//!   also compares the model with the real gate, so a stale copy is found.
//!
//! The model mirrors Stratum 0.1.0-alpha.30, commit
//! `bb4bec94722cd3dca15132d2a18ce9429826526d`,
//! `crates/stratum-gate/src/handler.rs`: the exposed fields (`CORS_EXPOSED`),
//! the request fields (`POD_REQUEST_FIELDS`, `CONTROLLER_REQUEST_FIELDS`),
//! the methods of each route and which list of origins governs it
//! (`CorsRoute`, `Cors::judge`, `cors_route`), the answer's fields, the
//! `Origin` check (`check_host_origin`) and the preflight decision
//! (`preflight`). Session attach and voice are both governed by the session
//! list.
//!
//! The voice requests are built here as the browser-only speech control builds
//! them: its URL and its `speak` and `transcribe` bodies. That control's own
//! code is not run.
//!
//! To run the real one, with a Stratum checkout at that commit:
//!
//! ```text
//! cargo build --locked -p stratum-gate        # in the Stratum checkout
//! STRATUM_GATE_BIN=<its target directory>/debug/stratum-gate \
//!   cargo test -p nostr-bbs-client-core --test stratum_two_origin -- --ignored --nocapture
//! ```
//!
//! What neither test shows: a real browser (the Fetch rules here are this
//! file's reading of the standard), TLS (the node's front end ends it; the
//! gate listens in plain HTTP), or Stratum's controller and pod server, which
//! are small stand-ins behind the real gate. So nothing here shows that the
//! node's controller accepts or answers a voice request. The run recorded in
//! ADR-2045 was a debug build of the gate, on loopback.
#![cfg(all(unix, not(target_arch = "wasm32")))]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::executor::block_on;
use nostr_bbs_client_core::auth::nip98::sign_nip98_token;
use nostr_bbs_client_core::stratum::admission::{
    check_notice, member_did, parse_invitation, AdmissionRoute,
};
use nostr_bbs_client_core::stratum::files::{ANY_ACCEPT, LISTING_ACCEPT};
use nostr_bbs_client_core::stratum::join::{JoinFlow, Next, Step};
use nostr_bbs_client_core::stratum::membership::{from_pod_probe, Membership, Probe};
use nostr_bbs_client_core::stratum::mesh::MeshNode;
use nostr_bbs_client_core::stratum::reply::Reply;
use nostr_bbs_client_core::stratum::session::{attach_url, SessionAttachRequest};
use nostr_bbs_client_core::stratum::steward::{
    check_issued, issue_body, operation_id_for, probe_body, probe_outcome, steward_url,
    StewardStatus,
};
use nostr_bbs_client_core::stratum::{
    authorization, PodPath, StratumNode, StratumRequest, StratumUrl, WritePrecondition,
    READ_RESPONSE_HEADERS,
};
use nostr_bbs_core::keys::{Keypair, SecretKey};
use nostr_bbs_core::signer::{PrfSigner, Signer};
use stratum_node_core::{
    admission_notice_v1_sha256, verify_request, DidNostr, ExpectedRequest, RequestPolicy, UnixTime,
    ADMISSION_NOTICE_V1,
};

/// The variable naming the `stratum-gate` program.
const GATE_ENV: &str = "STRATUM_GATE_BIN";

/// The node's canonical origin. The gate takes it from its directory and
/// compares `Host` with it, so no DNS name or certificate is needed.
const NODE_ORIGIN: &str = "https://stratum.example";
const NODE_HOST: &str = "stratum.example";
const NODE_HEX: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// The forum's origin, listed for storage and for sessions.
const FORUM: &str = "https://forum.example";
/// Listed for storage only: storage access must not open a session.
const STORAGE_ONLY: &str = "https://reader.example";
/// Never listed.
const STRANGER: &str = "https://stranger.example";

const INVITATION: &str = "00112233445566778899aabbccddeeff";
const JOIN_OPERATION: &str = "admission-00112233445566778899aabbccddeeff";

// ------------------------------------------------- what the forum sends

fn signer(seed: u8) -> PrfSigner {
    let secret = SecretKey::from_bytes([seed; 32]).expect("valid secret key");
    let public = secret.public_key();
    PrfSigner::new(Keypair { secret, public })
}

/// An active member who is also a steward of the node.
fn member() -> PrfSigner {
    signer(0x5a)
}

/// A key part-way through joining.
fn joiner() -> PrfSigner {
    signer(0x3c)
}

fn node() -> StratumNode {
    StratumNode::new(NODE_ORIGIN, &format!("did:nostr:{NODE_HEX}")).expect("valid node")
}

fn did(signer: &PrfSigner) -> DidNostr {
    member_did(signer.public_key()).expect("a valid did:nostr key")
}

fn pod_url(owner: &PrfSigner, path: &str) -> StratumUrl {
    let path = PodPath::parse(&format!("/pods/{}/{path}", owner.public_key())).expect("pod path");
    StratumUrl::for_path(&node(), &path)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// Where a request goes. The voice URL has no public constructor, so it is
/// held as the text the speech control formats.
#[derive(Clone)]
enum Target {
    Client(StratumUrl),
    Voice(String),
}

impl Target {
    fn as_str(&self) -> &str {
        match self {
            Self::Client(url) => url.as_str(),
            Self::Voice(url) => url,
        }
    }
}

/// One request of the forum client, before it is signed.
struct Shape {
    name: &'static str,
    url: Target,
    /// `None` is the unsigned notice read, which sets no header.
    request: Option<StratumRequest>,
}

/// Every request shape the forum client sends to the routes a published gate
/// serves, each with the client's own constructors. The writes come in an
/// order a pod can satisfy: create, read, replace, delete.
fn shapes() -> Vec<Shape> {
    let me = member();
    let file = pod_url(&me, "notes/hello.txt");
    let signed = |name, url: &StratumUrl, request| Shape {
        name,
        url: Target::Client(url.clone()),
        request: Some(request),
    };
    let voice = |name, body: serde_json::Value| Shape {
        name,
        url: Target::Voice(format!("{}/api/v1/sessions/voice", node().origin())),
        request: Some(StratumRequest::PostJson {
            body: body.to_string().into_bytes(),
        }),
    };
    let get = |accept: &str| StratumRequest::Get {
        accept: accept.to_owned(),
    };
    let put = |precondition| StratumRequest::Put {
        body: b"hello, stratum".to_vec(),
        content_type: "text/plain".to_owned(),
        precondition,
    };
    let mesh = MeshNode {
        alias: "Node".to_owned(),
        origin: NODE_ORIGIN.to_owned(),
        node: format!("did:nostr:{NODE_HEX}"),
        theme: "amber".to_owned(),
        session: "main".to_owned(),
    };
    let attach = SessionAttachRequest {
        cols: 80,
        rows: 24,
        session: mesh.session.clone(),
    };
    let issue = {
        let subject = did(&joiner());
        let node = DidNostr::from_hex(NODE_HEX).expect("valid");
        issue_body(&node, &operation_id_for(&subject, now()), &subject, None)
    };
    vec![
        Shape {
            name: "admission notice",
            url: Target::Client(AdmissionRoute::Notice.url(&node())),
            request: None,
        },
        signed(
            "admission operation",
            &AdmissionRoute::Operation.url(&node()),
            get("application/json"),
        ),
        signed("pod listing", &pod_url(&me, ""), get(LISTING_ACCEPT)),
        signed("pod create", &file, put(WritePrecondition::CreateOnly)),
        signed("pod read", &file, get(ANY_ACCEPT)),
        signed("pod head", &file, StratumRequest::Head),
        signed(
            "pod replace",
            &file,
            put(WritePrecondition::Replace(FIRST_ETAG.to_owned())),
        ),
        signed("pod delete", &file, StratumRequest::Delete),
        signed(
            "steward probe",
            &steward_url(&node()),
            StratumRequest::PostJson { body: probe_body() },
        ),
        signed(
            "steward issue",
            &steward_url(&node()),
            StratumRequest::PostJson { body: issue },
        ),
        signed(
            "session attach",
            &attach_url(&mesh),
            StratumRequest::PostJson {
                body: serde_json::to_vec(&attach).expect("json"),
            },
        ),
        voice(
            "voice speak",
            serde_json::json!({"op":"speak","voice":"jarvis","text":"Ready."}),
        ),
        voice(
            "voice transcribe",
            serde_json::json!({"op":"transcribe","data":"T2dnUw=="}),
        ),
    ]
}

/// Every request of a join that starts with an invitation, listed by running
/// the client's flow against the stand-ins with no gate between.
fn join_shapes() -> Vec<Shape> {
    let mut control = Control::default();
    let mut shapes = Vec::new();
    let end = drive_join(|planned_name, url, request| {
        shapes.push(Shape {
            name: planned_name,
            url: Target::Client(url.clone()),
            request: Some(request.clone()),
        });
        control.answer_unsigned(request, target_of(url.as_str()), joiner().public_key())
    });
    assert_eq!(end, Next::Joined);
    shapes
}

/// Runs the client's join to its end, asking `send` for each answer.
fn drive_join(mut send: impl FnMut(&'static str, &StratumUrl, &StratumRequest) -> Reply) -> Next {
    let notice = check_notice(notice_json().as_bytes(), &node()).expect("the notice is pinned");
    let invitation = parse_invitation(INVITATION).expect("valid");
    let (mut flow, mut next) = JoinFlow::begin(node(), did(&joiner()), notice, Some(invitation));
    // Longer than any join; a flow that never ends must not hang the test.
    for _ in 0..20 {
        let planned = match &next {
            Next::Send(planned) => planned.clone(),
            Next::SendAfter { delay_ms, planned } => {
                thread::sleep(Duration::from_millis(u64::from(*delay_ms)));
                planned.clone()
            }
            _ => return next,
        };
        let name = match planned.step {
            Step::Operation => "join: operation",
            Step::Redeem => "join: redeem",
            Step::ReadCard => "join: read card",
            Step::WriteCard => "join: write card",
            Step::ReadAcl => "join: read card rules",
            Step::WriteAcl => "join: write card rules",
            Step::Confirm => "join: confirm",
        };
        let reply = send(name, &planned.url, &planned.request);
        next = flow.on_reply(planned.step, Ok(reply));
    }
    panic!("the join did not end: {next:?}");
}

// ----------------------------------------------- what a browser would do

/// A request as the page hands it to `fetch`.
struct Fetch {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

fn target_of(url: &str) -> &str {
    url.strip_prefix(NODE_ORIGIN).expect("a URL on the node")
}

/// The request `signed_fetch` would give the browser: `Authorization`, then
/// `StratumRequest::headers`. A fresh nonce makes each call a new event, as
/// in production.
fn fetch_of(signer: &PrfSigner, url: &Target, request: Option<&StratumRequest>) -> Fetch {
    static NONCE: AtomicU64 = AtomicU64::new(0);
    let mut headers = Vec::new();
    if let Some(request) = request {
        let nonce = format!("two-origin-{}", NONCE.fetch_add(1, Ordering::Relaxed));
        let auth = match url {
            Target::Client(url) => block_on(authorization(signer, url, request, now(), &nonce)),
            // What `authorization` does, for the URL it cannot be given.
            Target::Voice(url) => block_on(sign_nip98_token(
                signer,
                url,
                request.method(),
                request.body(),
                now(),
                &nonce,
            ))
            .map(|token| format!("Nostr {token}")),
        }
        .expect("signed");
        headers.push(("Authorization".to_owned(), auth));
        for (name, value) in request.headers() {
            headers.push((name.to_owned(), value.to_owned()));
        }
    }
    Fetch {
        method: request.map_or("GET", StratumRequest::method).to_owned(),
        target: target_of(url.as_str()).to_owned(),
        headers,
        body: request.and_then(StratumRequest::body).map(<[u8]>::to_vec),
    }
}

/// Fetch, "CORS-safelisted request-header": whether a page may send this
/// field without asking. `Authorization` and the preconditions never are;
/// `Content-Type` only for the three form types.
fn is_safelisted_field(name: &str, value: &str) -> bool {
    let unsafe_byte =
        |b: u8| (b < 0x20 && b != 0x09) || b == 0x7f || b"\"():<>?@[\\]{}".contains(&b);
    if value.len() > 128 {
        return false;
    }
    match name.to_ascii_lowercase().as_str() {
        "accept" => !value.bytes().any(unsafe_byte),
        "content-type" => {
            let essence = value.split(';').next().unwrap_or_default().trim();
            !value.bytes().any(unsafe_byte)
                && [
                    "application/x-www-form-urlencoded",
                    "multipart/form-data",
                    "text/plain",
                ]
                .iter()
                .any(|form| essence.eq_ignore_ascii_case(form))
        }
        _ => false,
    }
}

impl Fetch {
    /// The names a browser puts in `Access-Control-Request-Headers`: the
    /// fields that are not safelisted, in lower case and sorted.
    fn asked_fields(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .headers
            .iter()
            .filter(|(name, value)| !is_safelisted_field(name, value))
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();
        names.sort();
        names
    }

    /// Whether the browser asks first.
    fn needs_preflight(&self) -> bool {
        !["GET", "HEAD", "POST"].contains(&self.method.as_str()) || !self.asked_fields().is_empty()
    }
}

/// An HTTP answer.
#[derive(Debug, Clone)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The members of a comma-separated field.
    fn list(&self, name: &str) -> Vec<String> {
        self.all(name)
            .iter()
            .flat_map(|value| value.split(','))
            .map(|item| item.trim().to_owned())
            .filter(|item| !item.is_empty())
            .collect()
    }

    /// The fields that decide what a page on another origin may do, sorted,
    /// for comparing the model with the gate.
    fn cors_fields(&self) -> Vec<(String, String)> {
        let mut fields: Vec<_> = self
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .filter(|(name, _)| name.starts_with("access-control-") || name == "vary")
            .collect();
        fields.sort();
        fields
    }

    /// Fetch, "CORS check", for a request without credentials. The gate
    /// promises the origin itself, so `*` is not accepted here either.
    fn cors_check(&self, origin: &str) -> Result<(), String> {
        match self.all("access-control-allow-origin").as_slice() {
            [named] if *named == origin => Ok(()),
            other => Err(format!(
                "status {}: Access-Control-Allow-Origin is {other:?}, not {origin}",
                self.status
            )),
        }
    }

    /// Fetch, "CORS-preflight fetch", steps after the answer arrives.
    fn grants(&self, origin: &str, fetch: &Fetch) -> Result<(), String> {
        self.cors_check(origin)?;
        if !(200..300).contains(&self.status) {
            return Err(format!("the preflight's status is {}", self.status));
        }
        let methods = self.list("access-control-allow-methods");
        if !methods.contains(&fetch.method) {
            return Err(format!("{} is not in {methods:?}", fetch.method));
        }
        let allowed = self.list("access-control-allow-headers");
        for field in fetch.asked_fields() {
            if !allowed.iter().any(|name| name.eq_ignore_ascii_case(&field)) {
                return Err(format!("{field} is not in {allowed:?}"));
            }
        }
        Ok(())
    }

    /// The answer as the page's code sees it: a field that is neither
    /// safelisted nor exposed is absent, as in `Headers.get`.
    fn as_the_page_reads_it(&self) -> Reply {
        let exposed = self.list("access-control-expose-headers");
        let read = |name: &str| {
            let safelisted = [
                "Cache-Control",
                "Content-Language",
                "Content-Length",
                "Content-Type",
                "Expires",
                "Last-Modified",
                "Pragma",
            ];
            let readable = safelisted
                .iter()
                .copied()
                .chain(exposed.iter().map(String::as_str))
                .any(|field| field.eq_ignore_ascii_case(name));
            readable
                .then(|| self.all(name).first().map(|value| (*value).to_owned()))
                .flatten()
        };
        Reply {
            status: self.status,
            body: self.body.clone(),
            content_type: read("Content-Type"),
            etag: read("ETag"),
            retry_after: read("Retry-After"),
            truncated: false,
        }
    }

    /// Every field the transport reads that this answer carries is one the
    /// page may read.
    fn assert_readable(&self, name: &str) {
        let exposed = self.list("access-control-expose-headers");
        for field in READ_RESPONSE_HEADERS {
            let safelisted = ["Content-Type", "Content-Length"].contains(&field);
            assert!(
                safelisted || exposed.iter().any(|e| e.eq_ignore_ascii_case(field)),
                "{name}: the page cannot read {field}; exposed: {exposed:?}"
            );
        }
    }
}

// ---------------------------------------------------------------- model

/// A copy of the gate's CORS tables, by hand. The module documentation names
/// the commit and the lines. The real test compares it with the gate.
mod model {
    use super::{Answer, FORUM, STORAGE_ONLY};

    pub const EXPOSED: &str = "ETag, Last-Modified, Location, Link, WAC-Allow, Allow, \
        Accept-Patch, Accept-Post, Accept-Put, Content-Range, Accept-Ranges, Retry-After, \
        WWW-Authenticate, MS-Author-Via, Updates-Via";

    struct Route {
        methods: &'static str,
        fields: &'static str,
        origins: &'static [&'static str],
    }

    fn route(target: &str) -> Option<Route> {
        const CONTROLLER_FIELDS: &str = "Accept, Authorization, Content-Type";
        const STORAGE: &[&str] = &[FORUM, STORAGE_ONLY];
        let (methods, fields, origins): (_, _, &[&str]) = match target {
            "/api/v1/admission/notice"
            | "/api/v1/admission/redeem"
            | "/api/v1/admission/operation"
            | "/api/v1/admission/confirm" => ("GET, HEAD, POST", CONTROLLER_FIELDS, STORAGE),
            "/api/v1/steward/invitations" => ("POST", CONTROLLER_FIELDS, STORAGE),
            "/api/v1/sessions/attach" | "/api/v1/sessions/voice" => {
                ("POST", CONTROLLER_FIELDS, &[FORUM])
            }
            pod if pod.starts_with("/pods/") => (
                "GET, HEAD, PUT, DELETE",
                "Accept, Authorization, Content-Type, If-Match, If-None-Match, Range",
                STORAGE,
            ),
            _ => return None,
        };
        Some(Route {
            methods,
            fields,
            origins,
        })
    }

    fn answer(status: u16, headers: &[(&str, &str)]) -> Answer {
        Answer {
            status,
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: Vec::new(),
        }
    }

    /// The gate's answer to a preflight.
    pub fn preflight(target: &str, origin: &str, method: &str, asked: &[String]) -> Answer {
        let Some(route) = route(target) else {
            return answer(404, &[]);
        };
        let has = |list: &str, item: &str| list.split(", ").any(|i| i.eq_ignore_ascii_case(item));
        if !route.origins.contains(&origin)
            || !route.methods.split(", ").any(|m| m == method)
            || !asked.iter().all(|field| has(route.fields, field))
        {
            return answer(403, &[("Vary", "Origin")]);
        }
        answer(
            204,
            &[
                ("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Methods", route.methods),
                ("Access-Control-Allow-Headers", route.fields),
                ("Access-Control-Max-Age", "600"),
                ("Vary", "Origin"),
            ],
        )
    }

    /// The CORS fields of the gate's answer to the request itself; the
    /// status here says only whether the origin was refused.
    pub fn actual(target: &str, origin: &str) -> Answer {
        match route(target) {
            Some(route) if route.origins.contains(&origin) => answer(
                200,
                &[
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Expose-Headers", EXPOSED),
                    ("Vary", "Origin"),
                ],
            ),
            Some(_) => answer(403, &[("Vary", "Origin")]),
            None => answer(404, &[]),
        }
    }
}

// ------------------------------------------------------- the two tests

/// The requests that `node.session_browser_origins` governs: an origin listed
/// for storage alone is refused them.
const ON_THE_SESSION_LIST: [&str; 3] = ["session attach", "voice speak", "voice transcribe"];

/// Every request shape, with the key that signs it.
fn corpus() -> Vec<(PrfSigner, Shape)> {
    let shapes = shapes().into_iter().map(|shape| (member(), shape));
    let join = join_shapes().into_iter().map(|shape| (joiner(), shape));
    shapes.chain(join).collect()
}

#[test]
fn every_request_passes_the_gates_published_cors_rules() {
    for (signer, shape) in corpus() {
        let name = shape.name;
        let fetch = fetch_of(&signer, &shape.url, shape.request.as_ref());
        assert_eq!(
            fetch.needs_preflight(),
            shape.request.is_some(),
            "{name}: exactly the signed requests are asked about first"
        );
        let asked = fetch.asked_fields();
        let preflight =
            |origin: &str| model::preflight(&fetch.target, origin, &fetch.method, &asked);
        if fetch.needs_preflight() {
            preflight(FORUM)
                .grants(FORUM, &fetch)
                .unwrap_or_else(|why| panic!("{name}: the browser would not send it: {why}"));
        }
        let answer = model::actual(&fetch.target, FORUM);
        answer
            .cors_check(FORUM)
            .unwrap_or_else(|why| panic!("{name}: the page could not read the answer: {why}"));
        answer.assert_readable(name);

        assert!(
            preflight(STRANGER).grants(STRANGER, &fetch).is_err(),
            "{name}: an unlisted origin is refused"
        );
        assert!(
            model::actual(&fetch.target, STRANGER)
                .cors_check(STRANGER)
                .is_err(),
            "{name}: an unlisted origin reads nothing"
        );
        if ON_THE_SESSION_LIST.contains(&name) {
            assert!(
                preflight(STORAGE_ONLY)
                    .grants(STORAGE_ONLY, &fetch)
                    .is_err(),
                "{name}: an origin listed for storage alone is refused"
            );
            assert!(
                model::actual(&fetch.target, STORAGE_ONLY)
                    .cors_check(STORAGE_ONLY)
                    .is_err(),
                "{name}: an origin listed for storage alone reads nothing"
            );
        }
    }
}

#[test]
#[ignore = "needs a stratum-gate program: set STRATUM_GATE_BIN to its path (see the module documentation)"]
fn every_request_reaches_a_real_gate_from_another_origin() {
    let program = std::env::var_os(GATE_ENV).unwrap_or_else(|| {
        panic!(
            "NOT RUN: {GATE_ENV} is not set. Build `stratum-gate` from a Stratum checkout and \
             set {GATE_ENV} to its path; nothing was tested."
        )
    });
    let stack = Stack::start(program.into());

    // The join first, whole: each answer the flow acts on crossed the gate.
    let mut sent = 0;
    let end = drive_join(|name, url, request| {
        sent += 1;
        stack
            .browse(name, &joiner(), &Target::Client(url.clone()), Some(request))
            .as_the_page_reads_it()
    });
    assert_eq!(end, Next::Joined, "the join completes across origins");

    for shape in shapes() {
        sent += 1;
        let answer = stack.browse(shape.name, &member(), &shape.url, shape.request.as_ref());
        check_outcome(shape.name, &answer.as_the_page_reads_it());
    }

    // The other origins, after everything exists, so a refusal is about the
    // origin and not about something missing.
    let mut refused = 0;
    for (signer, shape) in corpus() {
        stack.assert_refused(STRANGER, &signer, &shape);
        refused += 1;
        if ON_THE_SESSION_LIST.contains(&shape.name) {
            stack.assert_refused(STORAGE_ONLY, &signer, &shape);
            refused += 1;
        }
    }

    // The gate's preflight is a decision, not a formality: a field that a
    // pod takes is refused on an admission route.
    let redeem = AdmissionRoute::Redeem.url(&node());
    let asked = ["authorization".to_owned(), "if-match".to_owned()];
    let answer = stack.preflight(target_of(redeem.as_str()), FORUM, "POST", &asked);
    assert_eq!(answer.status, 403, "{answer:?}");
    assert!(answer.cors_check(FORUM).is_err(), "{answer:?}");

    println!("real gate: {sent} requests served to {FORUM}, {refused} refused to other origins");
}

/// What each request of [`shapes`] should come to, read as the client reads
/// it: a gate that let the origin in but refused the request would otherwise
/// pass.
fn check_outcome(name: &str, reply: &Reply) {
    let expected = match name {
        "admission notice" => {
            check_notice(&reply.body, &node()).expect("the notice survives the gate");
            200
        }
        "pod listing" => {
            assert_eq!(
                from_pod_probe(&Ok(reply.clone())),
                Probe::Decided(Membership::Member)
            );
            200
        }
        "pod create" => 201,
        "pod read" => {
            assert_eq!(reply.body, b"hello, stratum");
            200
        }
        "pod head" => {
            // The replace offer is made from this field, so it must be both
            // sent and exposed.
            assert_eq!(reply.etag.as_deref(), Some(FIRST_ETAG));
            200
        }
        "pod replace" | "pod delete" => 204,
        "steward probe" => {
            assert_eq!(probe_outcome(&Ok(reply.clone())), StewardStatus::Steward);
            400
        }
        "steward issue" => {
            check_issued(&reply.body, &node(), &did(&joiner())).expect("a usable invitation");
            201
        }
        "admission operation" | "session attach" | "voice speak" | "voice transcribe" => 200,
        other => panic!("{other} has no expected outcome"),
    };
    assert_eq!(
        reply.status,
        expected,
        "{name}: {}",
        reply.refusal().describe()
    );
}

// ------------------------------------------------- the gate and its peers

/// A running gate, the stand-ins behind it, and what reached them.
struct Stack {
    gate: Child,
    addr: SocketAddr,
    run_dir: PathBuf,
    /// Requests that passed the gate.
    forwarded: Arc<AtomicU64>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        // Also on a failed assertion: no gate outlives its test.
        let _ = self.gate.kill();
        let _ = self.gate.wait();
        let _ = std::fs::remove_dir_all(&self.run_dir);
    }
}

impl Stack {
    fn start(program: PathBuf) -> Self {
        let run_dir = std::env::temp_dir().join(format!("two-origin-{}", std::process::id()));
        std::fs::create_dir_all(&run_dir).expect("a run directory");
        let forwarded = Arc::new(AtomicU64::new(0));

        let directory = UnixListener::bind(run_dir.join("gate.sock")).expect("bind gate.sock");
        thread::spawn(move || {
            for stream in directory.incoming().flatten() {
                thread::spawn(move || {
                    serve(stream, |request| {
                        // The gate names the revision it holds and expects
                        // the answer to wait for a newer one: none comes.
                        if request.target.contains("after=") {
                            thread::sleep(Duration::from_secs(25));
                        }
                        json(200, directory_json())
                    });
                });
            }
        });

        let tenant = UnixListener::bind(run_dir.join("tenant.sock")).expect("bind tenant.sock");
        let control = Arc::new(Mutex::new(Control::default()));
        let (controller, count) = (Arc::clone(&control), Arc::clone(&forwarded));
        thread::spawn(move || {
            for stream in tenant.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                serve(stream, |request| {
                    controller.lock().expect("lock").answer_verified(&request)
                });
            }
        });

        let pod = TcpListener::bind("127.0.0.1:0").expect("bind the pod stand-in");
        let upstream = pod.local_addr().expect("address").to_string();
        let count = Arc::clone(&forwarded);
        thread::spawn(move || {
            for stream in pod.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                serve(stream, |request| {
                    control.lock().expect("lock").pod.answer(&request)
                });
            }
        });

        let mut gate = Command::new(&program)
            .args(["--listen", "127.0.0.1:0", "--upstream", &upstream])
            .arg("--run-dir")
            .arg(&run_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{GATE_ENV}={}: {e}", program.display()));
        // The gate picks its port and says which on standard error. The
        // reader runs on, so a full pipe never blocks the gate.
        let log = BufReader::new(gate.stderr.take().expect("piped"));
        let (tell, told) = mpsc::channel();
        thread::spawn(move || {
            for line in log.lines().map_while(Result::ok) {
                eprintln!("gate: {line}");
                let addr = line
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("addr="))
                    .and_then(|addr| addr.parse::<SocketAddr>().ok());
                if let Some(addr) = addr {
                    let _ = tell.send(addr);
                }
            }
        });
        let addr = told.recv_timeout(Duration::from_secs(20));
        // Built before the check, so a gate that never spoke is stopped too.
        let mut stack = Self {
            gate,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            run_dir,
            forwarded,
        };
        stack.addr = addr.expect("the gate names its address");
        stack.wait_until_it_serves();
        stack
    }

    /// Waits for the gate to hold its directory (503 until then) and to be
    /// past its start hold: for some seconds after a start it answers a
    /// write 503 with `Retry-After`. That refusal, too, is one the page must
    /// be able to read.
    fn wait_until_it_serves(&self) {
        let deadline = Instant::now() + Duration::from_secs(90);
        let notice = Target::Client(AdmissionRoute::Notice.url(&node()));
        while self
            .fetch(FORUM, &fetch_of(&member(), &notice, None))
            .status
            == 503
        {
            assert!(
                Instant::now() < deadline,
                "the gate never got its directory"
            );
            thread::sleep(Duration::from_millis(100));
        }
        let url = Target::Client(pod_url(&member(), "started.txt"));
        let request = StratumRequest::Put {
            body: b"x".to_vec(),
            content_type: "text/plain".to_owned(),
            precondition: WritePrecondition::CreateOnly,
        };
        loop {
            let answer = self.browse("start", &member(), &url, Some(&request));
            if answer.status != 503 {
                assert_eq!(answer.status, 201, "{answer:?}");
                return;
            }
            assert!(Instant::now() < deadline, "the start hold never ended");
            let wait = answer.as_the_page_reads_it().refusal().retry_after;
            thread::sleep(Duration::from_secs(wait.expect("a readable Retry-After")));
        }
    }

    /// Sends what a browser would put on the wire for `fetch` from a page on
    /// `origin`, without asking first.
    fn fetch(&self, origin: &str, fetch: &Fetch) -> Answer {
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {NODE_HOST}\r\nConnection: close\r\nOrigin: {origin}\r\n\
             Referer: {origin}/\r\nUser-Agent: two-origin-test\r\nAccept-Encoding: gzip, br\r\n\
             Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Site: cross-site\r\n",
            fetch.method, fetch.target
        );
        for (name, value) in &fetch.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        // The browser's own default, when the page names none.
        if !fetch.headers.iter().any(|(name, _)| name == "Accept") {
            head.push_str("Accept: */*\r\n");
        }
        if let Some(body) = &fetch.body {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let mut wire = head.into_bytes();
        wire.extend_from_slice(fetch.body.as_deref().unwrap_or_default());

        let mut stream = TcpStream::connect(self.addr).expect("connect to the gate");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        // A refusal may close the connection before the body is taken, so
        // the answer, not the write, decides.
        let _ = stream.write_all(&wire);
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        parse_answer(&raw)
    }

    fn preflight(&self, target: &str, origin: &str, method: &str, asked: &[String]) -> Answer {
        let mut headers = vec![(
            "Access-Control-Request-Method".to_owned(),
            method.to_owned(),
        )];
        if !asked.is_empty() {
            headers.push(("Access-Control-Request-Headers".to_owned(), asked.join(",")));
        }
        let answer = self.fetch(
            origin,
            &Fetch {
                method: "OPTIONS".to_owned(),
                target: target.to_owned(),
                headers,
                body: None,
            },
        );
        let model = model::preflight(target, origin, method, asked);
        assert_eq!(
            (answer.status, answer.cors_fields()),
            (model.status, model.cors_fields()),
            "{method} {target} from {origin}: the gate's preflight is not the model's"
        );
        answer
    }

    /// Does what a browser does with a request from the forum's page, and
    /// fails where the browser would.
    fn browse(
        &self,
        name: &str,
        signer: &PrfSigner,
        url: &Target,
        request: Option<&StratumRequest>,
    ) -> Answer {
        let fetch = fetch_of(signer, url, request);
        if fetch.needs_preflight() {
            let before = self.forwarded.load(Ordering::SeqCst);
            self.preflight(&fetch.target, FORUM, &fetch.method, &fetch.asked_fields())
                .grants(FORUM, &fetch)
                .unwrap_or_else(|why| panic!("{name}: the browser would not send it: {why}"));
            assert_eq!(
                self.forwarded.load(Ordering::SeqCst),
                before,
                "{name}: the gate answers the preflight itself"
            );
        }
        let answer = self.fetch(FORUM, &fetch);
        answer
            .cors_check(FORUM)
            .unwrap_or_else(|why| panic!("{name}: the page could not read the answer: {why}"));
        answer.assert_readable(name);
        assert_eq!(
            answer.cors_fields(),
            model::actual(&fetch.target, FORUM).cors_fields(),
            "{name}: the gate's CORS fields are not the model's"
        );
        answer
    }

    /// `origin` gets no preflight, and if its browser skips the asking (as
    /// it may within a preflight's cache age) the request is refused
    /// unread and goes no further than the gate.
    fn assert_refused(&self, origin: &str, signer: &PrfSigner, shape: &Shape) {
        let name = shape.name;
        let fetch = fetch_of(signer, &shape.url, shape.request.as_ref());
        let before = self.forwarded.load(Ordering::SeqCst);
        let preflight = self.preflight(&fetch.target, origin, &fetch.method, &fetch.asked_fields());
        assert!(
            preflight.grants(origin, &fetch).is_err(),
            "{name} from {origin}: {preflight:?}"
        );
        let answer = self.fetch(origin, &fetch);
        assert_eq!(answer.status, 403, "{name} from {origin}: {answer:?}");
        assert!(
            answer.cors_check(origin).is_err(),
            "{name} from {origin}: {answer:?}"
        );
        assert_eq!(
            self.forwarded.load(Ordering::SeqCst),
            before,
            "{name} from {origin}: nothing is forwarded"
        );
    }
}

/// The member directory in the form the controller sends the gate
/// (`crates/stratum-gate/src/directory.rs`, `Answer`, at the commit above).
fn directory_json() -> String {
    serde_json::json!({
        "epoch": "e1e1e1e1e1e1e1e1",
        "rev": 1,
        "lease_secs": 300,
        "canonical_origin": NODE_ORIGIN,
        "pod_writes": "open",
        "members": [
            { "pk": member().public_key(), "state": "active" },
            { "pk": joiner().public_key(), "state": "provisioned" },
        ],
        "browser_origins": [FORUM, STORAGE_ONLY],
        "session_browser_origins": [FORUM],
        "stewards": [member().public_key()],
        "limits": { "max_pod_body_bytes": 65536, "admission_requests_per_minute": 1000 },
    })
    .to_string()
}

fn notice_json() -> String {
    serde_json::json!({
        "node": format!("did:nostr:{NODE_HEX}"),
        "origin": NODE_ORIGIN,
        "notice": ADMISSION_NOTICE_V1,
        "notice_sha256": admission_notice_v1_sha256().to_hex(),
    })
    .to_string()
}

/// A request as a stand-in receives it.
struct Received {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn json(status: u16, body: String) -> Answer {
    Answer {
        status,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: body.into_bytes(),
    }
}

fn error(status: u16, code: &str) -> Answer {
    let body = serde_json::json!({ "error": { "code": code, "message": "stand-in" } });
    json(status, body.to_string())
}

/// Stands in for Stratum's controller: the answers the client's flows need,
/// in the controller's shapes, after the controller's signature check.
#[derive(Default)]
struct Control {
    redeemed: bool,
    confirmed: bool,
    pod: Pod,
}

impl Control {
    fn answer_verified(&mut self, request: &Received) -> Answer {
        if request.target == "/api/v1/admission/notice" {
            return json(200, notice_json());
        }
        let url = format!("{NODE_ORIGIN}{}", request.target);
        let body = (request.method == "POST").then_some(request.body.as_slice());
        let header = request.headers.get("authorization").map_or("", |v| v);
        match verify_request(
            header,
            &ExpectedRequest::new(&request.method, &url, body),
            UnixTime::from_secs(now()),
            &RequestPolicy::new(),
        ) {
            Ok(verified) => self.route(request, &verified.signer().to_hex()),
            Err(_) => error(401, "unauthorized"),
        }
    }

    /// Answers a planned request with no gate and no signature between, for
    /// listing the shapes of a join.
    fn answer_unsigned(&mut self, request: &StratumRequest, target: &str, who: &str) -> Reply {
        let received = Received {
            method: request.method().to_owned(),
            target: target.to_owned(),
            headers: request
                .headers()
                .into_iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                .collect(),
            body: request.body().unwrap_or_default().to_vec(),
        };
        let answer = if target.starts_with("/pods/") {
            self.pod.answer(&received)
        } else {
            self.route(&received, who)
        };
        Reply {
            status: answer.status,
            content_type: answer.all("content-type").first().map(|v| (*v).to_owned()),
            body: answer.body,
            ..Reply::default()
        }
    }

    fn route(&mut self, request: &Received, who: &str) -> Answer {
        match request.target.as_str() {
            "/api/v1/admission/operation" if who == member().public_key() => {
                membership(who, "active")
            }
            "/api/v1/admission/operation" if self.confirmed => membership(who, "active"),
            "/api/v1/admission/operation" if self.redeemed => membership(who, "provisioned"),
            "/api/v1/admission/operation" => error(403, "forbidden"),
            "/api/v1/admission/redeem" => {
                self.redeemed = true;
                membership(who, "reserved")
            }
            "/api/v1/admission/confirm" => {
                self.confirmed = true;
                membership(who, "active")
            }
            "/api/v1/steward/invitations" if request.body == b"{}" => error(400, "bad_request"),
            "/api/v1/steward/invitations" => {
                let asked: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("the issue body");
                let issued = serde_json::json!({
                    "invitation": INVITATION,
                    "subject": asked["subject"],
                    "expires_at": now() + 86_400,
                    "origin": NODE_ORIGIN,
                    "node": asked["node"],
                    "join_url": format!("{NODE_ORIGIN}/#/join/{INVITATION}"),
                });
                json(201, issued.to_string())
            }
            "/api/v1/sessions/attach" => {
                let ticket = serde_json::json!({
                    "ticket": "ab".repeat(32), "slot": "one", "session": "main",
                    "expires_at": now() + 30,
                });
                json(200, ticket.to_string())
            }
            // Stands in for an answer only: no speech is made or checked.
            "/api/v1/sessions/voice" => {
                let asked: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("the voice body");
                match asked["op"].as_str() {
                    Some("speak") => json(200, r#"{"mimeType":"audio/wav","data":""}"#.to_owned()),
                    Some("transcribe") => json(200, r#"{"text":"ready"}"#.to_owned()),
                    _ => error(400, "bad_request"),
                }
            }
            _ => error(404, "not_found"),
        }
    }
}

fn membership(who: &str, state: &str) -> Answer {
    let pod_url = if state == "reserved" {
        String::new()
    } else {
        format!("{NODE_ORIGIN}/pods/{who}/")
    };
    let body = serde_json::json!({
        "operation_id": JOIN_OPERATION, "did": format!("did:nostr:{who}"),
        "state": state, "pod_url": pod_url,
    });
    json(200, body.to_string())
}

/// The entity tag the pod stand-in gives a new resource.
const FIRST_ETAG: &str = "\"v1\"";

/// Stands in for the pod server: resources in memory, with preconditions.
#[derive(Default)]
struct Pod {
    files: HashMap<String, (String, String, Vec<u8>)>,
}

impl Pod {
    fn answer(&mut self, request: &Received) -> Answer {
        let empty = |status| Answer {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let found = self.files.get(&request.target).cloned();
        match (request.method.as_str(), found) {
            ("GET", None) if request.target.ends_with('/') => {
                json(200, r#"{"ldp:contains":[]}"#.to_owned())
            }
            ("GET" | "HEAD", Some((etag, content_type, body))) => Answer {
                status: 200,
                headers: vec![
                    ("Content-Type".to_owned(), content_type),
                    ("ETag".to_owned(), etag),
                ],
                body,
            },
            ("PUT", found) => {
                let create = request
                    .headers
                    .get("if-none-match")
                    .is_some_and(|v| v == "*");
                let replace = request.headers.get("if-match");
                let current = found.as_ref().map(|(etag, _, _)| etag);
                if (create && found.is_some()) || (replace.is_some() && replace != current) {
                    return empty(412);
                }
                let etag = if found.is_some() {
                    "\"v2\""
                } else {
                    FIRST_ETAG
                };
                let content_type = request.headers.get("content-type").cloned();
                self.files.insert(
                    request.target.clone(),
                    (
                        etag.to_owned(),
                        content_type.unwrap_or_default(),
                        request.body.clone(),
                    ),
                );
                empty(if found.is_some() { 204 } else { 201 })
            }
            ("DELETE", Some(_)) => {
                self.files.remove(&request.target);
                empty(204)
            }
            _ => empty(404),
        }
    }
}

/// Reads one request from `stream`, answers it and closes.
fn serve(mut stream: impl Read + Write, answer: impl FnOnce(Received) -> Answer) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let (request, end, length) = loop {
        if let Some(end) = head_end(&raw) {
            let (line, headers) = parse_head(&raw[..end]);
            let headers: HashMap<_, _> = headers
                .into_iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value))
                .collect();
            let length = headers
                .get("content-length")
                .map_or(0, |v| v.parse::<usize>().expect("a length"));
            let mut words = line.split(' ').map(str::to_owned);
            let request = Received {
                method: words.next().expect("a method"),
                target: words.next().expect("a target"),
                headers,
                body: Vec::new(),
            };
            break (request, end, length);
        }
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    };
    while raw.len() < end + length {
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    let head_only = request.method == "HEAD";
    let answer = answer(Received {
        body: raw[end..end + length].to_vec(),
        ..request
    });
    let mut head = format!("HTTP/1.1 {} Stand-in\r\n", answer.status);
    for (name, value) in &answer.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    // A wrong answer to be dropped: whatever the page may read is the
    // gate's decision, never one relayed from behind it.
    head.push_str("Access-Control-Allow-Origin: *\r\n");
    if answer.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", answer.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(&answer.body);
    }
}

fn head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// The first line and the fields of an HTTP message's head.
fn parse_head(head: &[u8]) -> (String, Vec<(String, String)>) {
    let text = std::str::from_utf8(head).expect("a head in ASCII");
    let mut lines = text.split("\r\n");
    let first = lines.next().expect("a first line").to_owned();
    let fields = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_owned(), value.trim().to_owned()))
        .collect();
    (first, fields)
}

fn parse_answer(raw: &[u8]) -> Answer {
    let end = head_end(raw).unwrap_or_else(|| {
        panic!(
            "the gate gave no whole answer: {:?}",
            String::from_utf8_lossy(raw)
        )
    });
    let (line, headers) = parse_head(&raw[..end]);
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("not a status line: {line}"));
    let answer = Answer {
        status,
        headers,
        body: raw[end..].to_vec(),
    };
    // Every stand-in declares its lengths, so the gate has no reason to
    // send chunks and this small reader need not know them.
    assert!(answer.all("transfer-encoding").is_empty(), "{answer:?}");
    answer
}
