//! The signer over a real WebSocket relay, in this process on loopback.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::relay::{Relay, Wire};
use common::{reply, Rig};
use nostr::nips::nip46::{
    NostrConnectMessage, NostrConnectMethod, NostrConnectRequest, NostrConnectResponse,
    NostrConnectURI,
};
use nostr::JsonUtil;
use nostr_bbs_agent_signer::approvals;
use nostr_bbs_agent_signer::client::{publish, RemoteSigner};
use nostr_bbs_agent_signer::keys::TransportKey;
use nostr_bbs_agent_signer::server::{now_secs, serve};
use nostr_bbs_agent_signer::{clients, Error};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(20);

struct Running {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
}

impl Running {
    fn start(rig: &Rig) -> Self {
        let engine = rig.start(now_secs());
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(engine, async {
            stopped.await.ok();
        }));
        Self {
            stop: Some(stop),
            task,
        }
    }

    async fn stop(mut self) {
        self.stop
            .take()
            .expect("running")
            .send(())
            .expect("running");
        self.task.await.expect("no panic").expect("clean stop");
    }
}

fn client_key(rig: &Rig, peer: &common::Peer) -> TransportKey {
    let path = rig
        .state()
        .join(format!("client-{}", &peer.key.pubkey()[..8]));
    if !path.exists() {
        peer.key.store(&path).expect("store");
    }
    TransportKey::load(&path).expect("load")
}

/// A NIP-46 client made of the `nostr` crate's own message types, encryption
/// and signatures. It shares no code with this crate.
struct Upstream {
    keys: nostr::Keys,
    signer: nostr::PublicKey,
    wire: Wire,
}

impl Upstream {
    async fn ask(&mut self, request: NostrConnectRequest) -> NostrConnectResponse {
        let method = request.method();
        let message = NostrConnectMessage::request(&request);
        let id = message.id().to_owned();
        let event = nostr::EventBuilder::nostr_connect(&self.keys, self.signer, message)
            .expect("message")
            .sign_with_keys(&self.keys)
            .expect("sign");
        self.wire
            .send(&format!("[\"EVENT\",{}]", event.as_json()))
            .await;
        loop {
            let event = self.wire.event().await;
            let event = nostr::Event::from_json(event.to_string()).expect("event");
            event.verify().expect("valid");
            assert_eq!(event.pubkey, self.signer);
            let text =
                nostr::nips::nip44::decrypt(self.keys.secret_key(), &event.pubkey, &event.content)
                    .expect("decrypts");
            let message = NostrConnectMessage::from_json(text).expect("message");
            if message.id() == id {
                return message.to_response(method).expect("a response");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_independent_client_connects_and_signs() {
    let relay = Relay::run(0, false).await;
    let rig = Rig::on(&relay.url, "approval = \"automatic\"", "");
    let running = Running::start(&rig);
    let keys = nostr::Keys::generate();
    let uri = clients::add(
        rig.state(),
        &rig.policy,
        &rig.transport,
        clients::NewClient {
            name: "upstream".into(),
            pubkey: keys.public_key().to_hex(),
            grant: Default::default(),
            expires_at: None,
        },
        now_secs(),
    )
    .expect("add");
    let uri = NostrConnectURI::parse(uri).expect("a standard address");
    let signer = *uri.remote_signer_public_key().expect("bunker");
    let mut wire = Wire::connect(uri.relays()[0].as_str()).await;
    wire.subscribe(&keys.public_key().to_hex()).await;
    // The signer subscribes at its own pace, and this client sends once.
    relay.subscribers(2).await;
    let mut upstream = Upstream { keys, signer, wire };

    let connect = NostrConnectRequest::Connect {
        remote_signer_public_key: signer,
        secret: uri.secret().map(str::to_owned),
    };
    let ack = upstream.ask(connect).await.result.expect("connects");
    ack.to_ack().expect("connects");
    let agent = upstream.ask(NostrConnectRequest::GetPublicKey).await;
    let agent = agent
        .result
        .expect("a key")
        .to_get_public_key()
        .expect("a key");
    assert_eq!(agent.to_hex(), rig.agent);

    let draft = reply("from another implementation", now_secs());
    let unsigned = |kind: u16| {
        let builder = nostr::EventBuilder::new(nostr::Kind::from(kind), &draft.content)
            .tags(nostr::Tags::parse(draft.tags.clone()).expect("tags"));
        NostrConnectRequest::SignEvent(builder.build(agent))
    };
    let event = upstream.ask(unsigned(42)).await;
    let event = event.result.expect("signs").to_sign_event().expect("signs");
    event.verify().expect("valid");
    assert_eq!(event.pubkey, agent);
    let refusal = upstream.ask(unsigned(0)).await;
    assert!(refusal.error.expect("refused").contains("kind_not_allowed"));
    let decrypt = NostrConnectRequest::Nip44Decrypt {
        public_key: agent,
        ciphertext: "x".into(),
    };
    assert_eq!(decrypt.method(), NostrConnectMethod::Nip44Decrypt);
    let refusal = upstream.ask(decrypt).await;
    assert!(refusal
        .error
        .expect("refused")
        .contains("method_not_allowed"));
    running.stop().await;
}

/// A signer that answers `sign_event` with a valid event of its own choosing.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_checks_the_event_it_gets_back() {
    use nostr_bbs_agent_signer::protocol::{self, Request, Response};
    let relay = Relay::run(0, false).await;
    let (signer, client) = (
        TransportKey::generate().expect("key"),
        TransportKey::generate().expect("key"),
    );
    let agent = nostr::Keys::generate();
    let me = agent.public_key().to_hex();
    let to = signer.pubkey().to_owned();
    let mut wire = Wire::connect(&relay.url).await;
    wire.subscribe(&to).await;
    let liar = tokio::spawn(async move {
        loop {
            let event: nostr_bbs_core::NostrEvent =
                serde_json::from_value(wire.event().await).expect("event");
            let request: Request = protocol::open(&event, &signer).expect("request");
            let mut asked: nostr_bbs_agent_signer::policy::Draft =
                serde_json::from_str(&request.params[0]).expect("draft");
            match asked.content.as_str() {
                "content" => asked.content = "something else".into(),
                "tags" => asked.tags.clear(),
                "kind" => asked.kind = 1,
                _ => {}
            }
            let event_out =
                nostr::EventBuilder::new(nostr::Kind::from(asked.kind as u16), asked.content)
                    .tags(nostr::Tags::parse(asked.tags).expect("tags"))
                    .custom_created_at(nostr::Timestamp::from(asked.created_at))
                    .sign_with_keys(&agent)
                    .expect("sign");
            let answer = Response::ok(&request.id, event_out.as_json());
            let sealed = protocol::seal(&answer, &event.pubkey, &signer, now_secs());
            wire.publish(&sealed.expect("seal")).await;
        }
    });
    let remote = RemoteSigner::open(client, &to, std::slice::from_ref(&relay.url))
        .await
        .expect("open");
    for lie in ["content", "tags", "kind"] {
        let got = remote.sign(&reply(lie, now_secs()), &me, WAIT).await;
        assert!(matches!(got, Err(Error::Refused(_))), "{lie}: {got:?}");
    }
    remote
        .sign(&reply("the truth", now_secs()), &me, WAIT)
        .await
        .expect("an honest answer passes");
    let other = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let got = remote.sign(&reply("author", now_secs()), other, WAIT).await;
    assert!(matches!(got, Err(Error::Refused(_))), "another author");
    liar.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_is_approved_signed_and_published_behind_relay_sign_in() {
    let transport = Relay::run(0, false).await;
    let url = transport.url.clone();
    // The forum relay takes writes only after a NIP-42 sign-in.
    let forum = Relay::run(0, true).await;
    let forum_url = forum.url.clone();
    let rig = Rig::on(&url, &format!("auth_relays = [\"{forum_url}\"]"), "");
    let running = Running::start(&rig);
    let peer = rig.client("drafts", Default::default(), None, now_secs());

    let (remote, connection) = RemoteSigner::connect(client_key(&rig, &peer), &peer.uri)
        .await
        .expect("connects");
    let remote = Arc::new(remote);
    assert_eq!(connection.agent, rig.agent);
    let used = RemoteSigner::connect(client_key(&rig, &peer), &peer.uri).await;
    assert!(
        matches!(used, Err(Error::Refused(_))),
        "the address works once"
    );

    let draft = reply("over the wire", now_secs());
    let owner = async {
        loop {
            if let Some(item) = approvals::list(rig.state()).expect("list").first() {
                common::approve(&rig, &item.id, now_secs());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (event, ()) = tokio::join!(remote.sign(&draft, &rig.agent, WAIT), owner);
    let event = event.expect("signed");
    publish(&event, &forum_url, Arc::clone(&remote))
        .await
        .expect("published after a sign-in");

    assert_eq!(forum.stored(&event.id), 1);

    // Revoked while everything is running.
    clients::revoke(rig.state(), "drafts", now_secs()).expect("revoke");
    let e = remote
        .sign(&reply("too late", now_secs()), &rig.agent, WAIT)
        .await
        .expect_err("refused");
    assert!(e.to_string().contains("client_revoked"), "{e}");
    remote.close();
    running.stop().await;
    let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    assert!(
        log.contains(&format!("\"kind\":22242,\"relay\":\"{forum_url}\"")),
        "the sign-in is logged with its relay"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_the_policy_does_not_name_gets_no_sign_in() {
    let transport = Relay::run(0, false).await;
    let url = transport.url.clone();
    let other = Relay::run(0, true).await;
    let rig = Rig::on(&url, "approval = \"automatic\"", "");
    let running = Running::start(&rig);
    let peer = rig.client("drafts", Default::default(), None, now_secs());
    let (remote, _) = RemoteSigner::connect(client_key(&rig, &peer), &peer.uri)
        .await
        .expect("connects");
    let remote = Arc::new(remote);
    let event = remote
        .sign(&reply("hello", now_secs()), &rig.agent, WAIT)
        .await
        .expect("signed");
    let sent = publish(&event, &other.url, Arc::clone(&remote)).await;
    assert!(sent.is_err(), "the relay wanted a sign-in and got none");
    remote.close();
    running.stop().await;
    let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    assert!(log.contains("relay_not_allowed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signer_comes_back_after_its_relay_restarts() {
    let first = Relay::run(0, false).await;
    let (url, port) = (first.url.clone(), first.port);
    let rig = Rig::on(&url, "approval = \"automatic\"", "");
    let running = Running::start(&rig);
    let peer = rig.client("drafts", Default::default(), None, now_secs());
    let (remote, _) = RemoteSigner::connect(client_key(&rig, &peer), &peer.uri)
        .await
        .expect("connects");
    drop(first);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _second = Relay::run(port, false).await;
    remote
        .sign(
            &reply("after the restart", now_secs()),
            &rig.agent,
            Duration::from_secs(90),
        )
        .await
        .expect("both ends reconnect and subscribe again");
    remote.close();
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wss_address_is_reached_over_tls() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let port = listener.local_addr().expect("address").port();
    let key = TransportKey::generate().expect("key");
    let signer = "66".repeat(32);
    let opening = tokio::spawn(async move {
        RemoteSigner::open(key, &signer, &[format!("wss://localhost:{port}")]).await
    });
    let (mut stream, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .expect("in time")
        .expect("a connection");
    let hello = stream.read_u8().await.expect("a byte");
    assert_eq!(hello, 0x16, "a TLS handshake record, not plain HTTP");
    opening.abort();
}

/// The signer hangs up on a relay that sends a frame over its limit, and comes
/// back. It does not hold the frame.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_over_the_limit_ends_the_connection() {
    let relay = Relay::run(0, false).await;
    let rig = Rig::on(&relay.url, "", "");
    let running = Running::start(&rig);
    relay.subscribers(1).await;
    let mut wire = Wire::connect(&relay.url).await;
    let event = |bytes: usize| {
        serde_json::json!(["EVENT", {
            "id": "00".repeat(32), "pubkey": "00".repeat(32), "sig": "00".repeat(64),
            "kind": 24133, "created_at": now_secs(), "content": "x".repeat(bytes),
            "tags": [["p", rig.transport.clone()]],
        }])
    };
    wire.send(&event(400 * 1024).to_string()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(relay.subscriptions(), 1, "under the limit");
    wire.send(&event(600 * 1024).to_string()).await;
    relay.subscribers(2).await;
    running.stop().await;
}

/// Not a test: a relay for `scripts/tests/agent-signer-unit.sh`, which tries the
/// systemd unit and names the port. It runs until it is stopped.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a relay for scripts/tests/agent-signer-unit.sh"]
async fn a_relay_for_the_service_script() {
    let Ok(port) = std::env::var("AGENT_SIGNER_TEST_RELAY_PORT") else {
        return;
    };
    let _relay = Relay::run(port.parse().expect("a port"), false).await;
    std::future::pending::<()>().await;
}
