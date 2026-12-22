//! The relay loop around an [`Engine`].

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nostr::{Filter, Keys, Kind, PublicKey, SecretKey, Timestamp};
use nostr_bbs_core::NostrEvent;
use nostr_relay_pool::{RelayOptions, RelayPool, RelayPoolNotification};
use tokio::sync::broadcast::error::RecvError;

use crate::engine::Engine;
use crate::keys::TransportKey;
use crate::policy::KIND_REMOTE_SIGNING;
use crate::Error;

/// How often the owner's answers are looked for.
const POLL_EVERY: Duration = Duration::from_secs(1);

/// Unix seconds now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Connect to `relays` and subscribe to signing messages addressed to `key`.
/// If a relay asks for a sign-in, `key` signs it, never the agent's key.
pub(crate) async fn join(key: &TransportKey, relays: &[String]) -> Result<RelayPool, Error> {
    let net = |e: &dyn std::fmt::Display| Error::Network(e.to_string());
    let secret = SecretKey::from_slice(key.secret())
        .map_err(|_| Error::Key("the transport key is unusable".into()))?;
    let me = PublicKey::from_hex(key.pubkey())
        .map_err(|_| Error::Key("the transport key is unusable".into()))?;
    let pool = RelayPool::new();
    pool.state().set_signer(Keys::new(secret)).await;
    for url in relays {
        pool.add_relay(url.as_str(), RelayOptions::default())
            .await
            .map_err(|e| net(&e))?;
    }
    pool.connect().await;
    pool.wait_for_connection(Duration::from_secs(10)).await;
    let filter = Filter::new()
        .kind(Kind::from(KIND_REMOTE_SIGNING as u16))
        .pubkey(me)
        .since(Timestamp::from(now_secs().saturating_sub(60)));
    pool.subscribe(filter, Default::default())
        .await
        .map_err(|e| net(&e))?;
    Ok(pool)
}

pub(crate) async fn send(pool: &RelayPool, event: &NostrEvent) -> Result<(), Error> {
    let event = event
        .to_upstream()
        .map_err(|e| Error::Network(e.to_string()))?;
    pool.send_event(&event)
        .await
        .map(|_| ())
        .map_err(|e| Error::Network(e.to_string()))
}

fn send_soon(pool: &RelayPool, event: NostrEvent) {
    let pool = pool.clone();
    tokio::spawn(async move {
        if let Err(e) = send(&pool, &event).await {
            eprintln!("response not delivered: {e}");
        }
    });
}

/// Serve until `stop` resolves. Lost connections are retried by the pool.
///
/// # Errors
///
/// If no subscription can be made, or the log cannot be written at the end.
pub async fn serve(mut engine: Engine, stop: impl Future<Output = ()>) -> Result<(), Error> {
    let relays = engine.policy().transport_relays.clone();
    let pool = join(engine.transport_key(), &relays).await?;
    let mut incoming = pool.notifications();
    let mut tick = tokio::time::interval(POLL_EVERY);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            _ = tick.tick() => {
                for event in engine.poll(now_secs()) {
                    send_soon(&pool, event);
                }
            }
            notification = incoming.recv() => match notification {
                Ok(RelayPoolNotification::Event { event, .. }) => {
                    let event = NostrEvent::from_upstream(&event);
                    if let Some(reply) = engine.receive(&event, now_secs()) {
                        send_soon(&pool, reply);
                    }
                }
                Ok(RelayPoolNotification::Shutdown) | Err(RecvError::Closed) => break,
                Ok(_) => {}
                Err(RecvError::Lagged(n)) => eprintln!("{n} relay messages were missed"),
            }
        }
    }
    pool.shutdown().await;
    engine.stop(now_secs())
}
