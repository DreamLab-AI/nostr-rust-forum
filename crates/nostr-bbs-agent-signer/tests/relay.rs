//! The signer over a real WebSocket relay, in this process on loopback.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{reply, Rig};
use nostr::event::{AsyncSignEvent, FinalizeUnsignedEvent};
use nostr::key::AsyncGetPublicKey;
use nostr::nips::nip44::AsyncNip44;
use nostr_bbs_agent_signer::approvals::{self, Decision};
use nostr_bbs_agent_signer::client::{publish, RemoteSigner};
use nostr_bbs_agent_signer::keys::TransportKey;
use nostr_bbs_agent_signer::server::{now_secs, serve};
use nostr_bbs_agent_signer::{clients, Error};
use nostr_connect::client::NostrConnect;
use nostr_sdk::client::Client;
use nostr_sdk::local_relay::{LocalRelay, LocalRelayBuilder, LocalRelayBuilderNip42, MockRelay};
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

#[tokio::test(flavor = "multi_thread")]
async fn the_upstream_client_connects_and_signs() {
    let relay = MockRelay::run().await.expect("relay");
    let url = relay.url().await.to_string();
    let rig = Rig::on(&url, "approval = \"automatic\"", "");
    let running = Running::start(&rig);

    let keys = nostr::key::Keys::generate();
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
    let uri = nostr::nips::nip46::NostrConnectUri::parse(uri).expect("a standard address");
    let upstream = NostrConnect::new(uri, keys, WAIT, None).expect("client");
    let agent = upstream.get_public_key_async().await.expect("connects");
    assert_eq!(agent.to_hex(), rig.agent);

    let draft = reply("from the upstream client", now_secs());
    let unsigned = |kind: u16| {
        nostr::event::EventBuilder::new(nostr::event::Kind::from(kind), &draft.content)
            .tags(nostr::event::Tags::parse(draft.tags.clone()).expect("tags"))
            .finalize_unsigned(agent)
    };
    let event = upstream
        .sign_event_async(unsigned(42))
        .await
        .expect("signs");
    event.verify().expect("valid");
    assert_eq!(event.pubkey, agent);
    let e = upstream
        .sign_event_async(unsigned(0))
        .await
        .expect_err("refused");
    assert!(e.to_string().contains("kind_not_allowed"), "{e}");
    let e = upstream
        .nip44_decrypt_async(&agent, "x")
        .await
        .expect_err("refused");
    assert!(e.to_string().contains("method_not_allowed"), "{e}");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_is_approved_signed_and_published_behind_relay_sign_in() {
    let transport = MockRelay::run().await.expect("relay");
    let url = transport.url().await.to_string();
    // The forum relay takes writes only after a NIP-42 sign-in.
    let forum = LocalRelayBuilder::default()
        .nip42(LocalRelayBuilderNip42::write())
        .build();
    forum.run().await.expect("forum relay");
    let forum_url = forum.url().await.to_string();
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
                approvals::decide(rig.state(), &item.id, Decision::Approve).expect("approve");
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

    // Read it back.
    let reader = Client::new();
    reader.add_relay(forum_url.as_str()).await.expect("add");
    reader.connect().and_wait(WAIT).await;
    let id = nostr::event::EventId::from_hex(&event.id).expect("id");
    let found = reader
        .fetch_events(nostr::filter::Filter::new().id(id))
        .await
        .expect("fetch");
    assert_eq!(found.len(), 1);

    // Revoked while everything is running.
    clients::revoke(rig.state(), "drafts", now_secs()).expect("revoke");
    let e = remote
        .sign(&reply("too late", now_secs()), &rig.agent, WAIT)
        .await
        .expect_err("refused");
    assert!(e.to_string().contains("client_revoked"), "{e}");
    remote.close().await;
    running.stop().await;
    let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    assert!(log.contains("\"kind\":22242"), "the sign-in is logged");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_the_policy_does_not_name_gets_no_sign_in() {
    let transport = MockRelay::run().await.expect("relay");
    let url = transport.url().await.to_string();
    let other = LocalRelayBuilder::default()
        .nip42(LocalRelayBuilderNip42::write())
        .build();
    other.run().await.expect("relay");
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
    let sent = publish(&event, other.url().await.as_str(), Arc::clone(&remote)).await;
    assert!(sent.is_err(), "the relay wanted a sign-in and got none");
    remote.close().await;
    running.stop().await;
    let log = std::fs::read_to_string(rig.state().join("audit.jsonl")).expect("log");
    assert!(log.contains("relay_not_allowed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signer_comes_back_after_its_relay_restarts() {
    let first = LocalRelay::builder().build();
    first.run().await.expect("relay");
    let url = first.url().await.to_string();
    let port: u16 = url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("port");
    let rig = Rig::on(&url, "approval = \"automatic\"", "");
    let running = Running::start(&rig);
    let peer = rig.client("drafts", Default::default(), None, now_secs());
    let (remote, _) = RemoteSigner::connect(client_key(&rig, &peer), &peer.uri)
        .await
        .expect("connects");
    first.shutdown();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = LocalRelay::builder().port(port).build();
    second.run().await.expect("the same port");
    remote
        .sign(
            &reply("after the restart", now_secs()),
            &rig.agent,
            Duration::from_secs(90),
        )
        .await
        .expect("both ends reconnect and subscribe again");
    remote.close().await;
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
