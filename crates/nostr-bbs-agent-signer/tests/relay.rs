//! The signer over a real WebSocket relay, in this process on loopback.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{reply, Rig};
use nostr::signer::NostrSigner;
use nostr_bbs_agent_signer::approvals::{self, Decision};
use nostr_bbs_agent_signer::client::{publish, RemoteSigner};
use nostr_bbs_agent_signer::keys::TransportKey;
use nostr_bbs_agent_signer::server::{now_secs, serve};
use nostr_bbs_agent_signer::{clients, Error};
use nostr_connect::client::NostrConnect;
use nostr_relay_builder::builder::{RelayBuilder, RelayBuilderNip42, RelayBuilderNip42Mode};
use nostr_relay_builder::{LocalRelay, MockRelay};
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
    let uri = nostr::nips::nip46::NostrConnectURI::parse(uri).expect("a standard address");
    let upstream = NostrConnect::new(uri, keys, WAIT, None).expect("client");
    let agent = upstream.get_public_key().await.expect("connects");
    assert_eq!(agent.to_hex(), rig.agent);

    let draft = reply("from the upstream client", now_secs());
    let unsigned = |kind: u16| {
        nostr::EventBuilder::new(nostr::Kind::from(kind), &draft.content)
            .tags(nostr::Tags::parse(draft.tags.clone()).expect("tags"))
            .build(agent)
    };
    let event = upstream.sign_event(unsigned(42)).await.expect("signs");
    event.verify().expect("valid");
    assert_eq!(event.pubkey, agent);
    let e = upstream.sign_event(unsigned(0)).await.expect_err("refused");
    assert!(e.to_string().contains("kind_not_allowed"), "{e}");
    let e = upstream
        .nip44_decrypt(&agent, "x")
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
    let forum = LocalRelay::new(RelayBuilder::default().nip42(RelayBuilderNip42 {
        mode: RelayBuilderNip42Mode::Write,
    }));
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
    let pool = nostr_relay_pool::RelayPool::new();
    pool.add_relay(forum_url.as_str(), Default::default())
        .await
        .expect("add");
    pool.connect().await;
    let id = nostr::EventId::from_hex(&event.id).expect("id");
    let found = pool
        .fetch_events(nostr::Filter::new().id(id), WAIT, Default::default())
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
    let other = LocalRelay::new(RelayBuilder::default().nip42(RelayBuilderNip42 {
        mode: RelayBuilderNip42Mode::Write,
    }));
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
