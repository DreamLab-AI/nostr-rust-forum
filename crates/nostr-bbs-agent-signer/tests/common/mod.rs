//! Shared set-up: a signer over a temporary directory, with generated keys.
#![allow(dead_code)]

pub mod relay;
pub mod terminal;

use std::path::Path;

use nostr_bbs_agent_signer::approvals;
use nostr_bbs_agent_signer::clients::{self, NewClient};
use nostr_bbs_agent_signer::engine::Engine;
use nostr_bbs_agent_signer::keys::{self, AgentKeys, TransportKey};
use nostr_bbs_agent_signer::policy::{Draft, Grant, Policy};
use nostr_bbs_agent_signer::protocol::{self, Request, Response};
use nostr_bbs_core::NostrEvent;
use tempfile::TempDir;

pub const PASSPHRASE: &str = "a passphrase for tests only";
/// A cheap scrypt cost; the published vector covers a real one.
pub const LOG_N: u8 = 4;

pub fn support() -> String {
    "11".repeat(32)
}

pub fn topic() -> String {
    "55".repeat(32)
}

/// A policy whose `[limits]`, `[rate]` and top-level lines the test may add to.
pub fn policy_for(agent: &str, relay: &str, top: &str, tables: &str) -> Policy {
    Policy::parse(&format!(
        r#"
version = 1
agent_pubkey = "{agent}"
transport_relays = ["{relay}"]
{top}
{tables}
[[zone]]
name = "support"
channel = "{}"
kinds = [1, 42]
"#,
        support()
    ))
    .expect("test policy")
}

pub struct Rig {
    pub dir: TempDir,
    pub policy: Policy,
    pub agent: String,
    pub transport: String,
}

impl Rig {
    pub fn new(top: &str, tables: &str) -> Self {
        Self::on("ws://127.0.0.1:1", top, tables)
    }

    pub fn on(relay: &str, top: &str, tables: &str) -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("mode");
        let secret = nostr::Keys::generate().secret_key().clone();
        let agent = keys::public_key_of(&secret);
        let transport = keys::install(dir.path(), &secret, PASSPHRASE, LOG_N).expect("install");
        let policy = policy_for(&agent, relay, top, tables);
        Self {
            dir,
            policy,
            agent,
            transport,
        }
    }

    pub fn state(&self) -> &Path {
        self.dir.path()
    }

    pub fn start(&self, now: u64) -> Engine {
        let keys = AgentKeys::open(self.state(), PASSPHRASE).expect("unlock");
        Engine::start(self.state(), self.policy.clone(), keys, now).expect("start")
    }

    /// Authorise a new client and return it with its connection secret.
    pub fn client(&self, name: &str, grant: Grant, expires_at: Option<u64>, now: u64) -> Peer {
        let key = TransportKey::generate().expect("client key");
        let uri = clients::add(
            self.state(),
            &self.policy,
            &self.transport,
            NewClient {
                name: name.into(),
                pubkey: key.pubkey().into(),
                grant,
                expires_at,
            },
            now,
        )
        .expect("add");
        let secret = uri.split("secret=").nth(1).expect("secret").to_owned();
        Peer {
            key,
            secret,
            uri,
            signer: self.transport.clone(),
        }
    }
}

/// A client, speaking NIP-46 to an engine in this process.
pub struct Peer {
    pub key: TransportKey,
    pub secret: String,
    pub uri: String,
    pub signer: String,
}

pub fn request(id: &str, method: &str, params: &[&str]) -> Request {
    Request {
        id: id.into(),
        method: method.into(),
        params: params.iter().map(|p| (*p).to_owned()).collect(),
    }
}

impl Peer {
    pub fn seal(&self, request: &Request, now: u64) -> NostrEvent {
        protocol::seal(request, &self.signer, &self.key, now).expect("seal")
    }

    pub fn read(&self, event: &NostrEvent, now: u64) -> Response {
        assert_eq!(event.pubkey, self.signer);
        protocol::check_envelope(event, self.key.pubkey(), now).expect("envelope");
        protocol::open(event, &self.key).expect("open")
    }

    pub fn send(&self, engine: &mut Engine, request: &Request, now: u64) -> Option<Response> {
        engine
            .receive(&self.seal(request, now), now)
            .map(|e| self.read(&e, now))
    }

    pub fn connect(&self, engine: &mut Engine, now: u64) {
        let r = self
            .send(
                engine,
                &request("connect", "connect", &[&self.signer, &self.secret]),
                now,
            )
            .expect("answer");
        assert_eq!(r.result.as_deref(), Some("ack"), "{r:?}");
    }

    pub fn sign(&self, engine: &mut Engine, id: &str, draft: &Draft, now: u64) -> Option<Response> {
        let text = serde_json::to_string(draft).expect("draft");
        self.send(engine, &request(id, "sign_event", &[&text]), now)
    }
}

pub fn reply(text: &str, now: u64) -> Draft {
    let tag = |id: String, marker: &str| vec!["e".into(), id, String::new(), marker.into()];
    Draft {
        kind: 42,
        created_at: now,
        tags: vec![
            tag(support(), "root"),
            tag(topic(), "reply"),
            vec!["p".into(), "66".repeat(32)],
        ],
        content: text.into(),
    }
}

pub fn signed(response: Option<Response>) -> NostrEvent {
    let response = response.expect("an answer");
    let text = response
        .result
        .unwrap_or_else(|| panic!("refused: {:?}", response.error));
    serde_json::from_str(&text).expect("event")
}

/// The refusal's code.
pub fn refused(response: Option<Response>) -> String {
    let response = response.expect("an answer");
    assert_eq!(response.result, None, "a refusal carries no result");
    let error = response.error.expect("an error");
    error.split(':').next().unwrap_or_default().to_owned()
}

/// Approve a waiting request as the owner's command does. Returns the id of
/// the event shown.
pub fn approve(rig: &Rig, id: &str, now: u64) -> String {
    let items = approvals::list(rig.state()).expect("list");
    let item = items.iter().find(|w| w.id == id).expect("waiting");
    approvals::approve(rig.state(), item, now, now, None).expect("approve")
}

/// Turn a waiting request down as the owner's command does.
pub fn deny(rig: &Rig, id: &str) {
    let items = approvals::list(rig.state()).expect("list");
    let item = items.iter().find(|w| w.id == id).expect("waiting");
    approvals::deny(rig.state(), id, item.queued_at).expect("deny");
}

/// Run a command of the owner's on this rig's state and give its exit and all it
/// printed.
pub fn command(rig: &Rig, name: &str, more: &[&str]) -> (bool, String) {
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"))
        .args([name, "--state"])
        .arg(rig.state())
        .args(more)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run");
    let printed = [run.stdout, run.stderr].concat();
    let printed = String::from_utf8(printed).expect("text");
    (run.status.success(), printed)
}

/// Build a C library in `dir` that a test loads into the program with
/// `LD_PRELOAD`.
pub fn preloaded(dir: &Path, name: &str, source: &str) -> std::path::PathBuf {
    let library = dir.join(format!("{name}.so"));
    let file = dir.join(format!("{name}.c"));
    std::fs::write(&file, source).expect("write");
    let built = std::process::Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".into()))
        .args(["-shared", "-fPIC", "-o"])
        .args([&library, &file])
        .status();
    assert!(built.expect("a C compiler").success());
    library
}

/// The ids now waiting.
pub fn waiting(rig: &Rig) -> Vec<String> {
    approvals::list(rig.state())
        .expect("list")
        .into_iter()
        .map(|w| w.id)
        .collect()
}
