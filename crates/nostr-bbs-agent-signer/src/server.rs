//! The relay loop around an [`Engine`].

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use nostr::event::{Event, Kind};
use nostr::filter::Filter;
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::types::Timestamp;
use nostr_bbs_core::NostrEvent;
use nostr_sdk::authenticator::SignerAuthenticator;
use nostr_sdk::client::{Client, ClientNotification};

use crate::engine::Engine;
use crate::keys::TransportKey;
use crate::policy::KIND_REMOTE_SIGNING;
use crate::Error;

/// How often the owner's answers are looked for.
const POLL_EVERY: Duration = Duration::from_secs(1);
/// How long a relay sign-in may take: the client's goes through the signer.
const SIGN_IN_WAIT: Duration = Duration::from_secs(30);

/// Unix seconds now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An event as the relay library holds it. The two libraries pin different
/// versions of the `nostr` crate, so events cross between them as JSON.
pub(crate) fn to_relay(event: &NostrEvent) -> Result<Event, Error> {
    serde_json::to_value(event)
        .and_then(serde_json::from_value)
        .map_err(|e| Error::Network(format!("event: {e}")))
}

/// The reverse of [`to_relay`]. The signature is checked later, by the kit.
pub(crate) fn from_relay(event: &Event) -> Option<NostrEvent> {
    serde_json::to_value(event)
        .and_then(serde_json::from_value)
        .ok()
}

/// Connect to `relays` and subscribe to signing messages addressed to `key`.
/// If a relay asks for a sign-in, `key` signs it, never the agent's key.
pub(crate) async fn join(key: &TransportKey, relays: &[String]) -> Result<Client, Error> {
    let net = |e: &dyn std::fmt::Display| Error::Network(e.to_string());
    let unusable = || Error::Key("the transport key is unusable".into());
    let secret = SecretKey::from_slice(key.secret()).map_err(|_| unusable())?;
    let me = PublicKey::from_hex(key.pubkey()).map_err(|_| unusable())?;
    let pool = Client::builder()
        .authenticator(SignerAuthenticator::new(Keys::new(secret)))
        .build();
    for url in relays {
        pool.add_relay(url.as_str()).await.map_err(|e| net(&e))?;
    }
    pool.connect().and_wait(Duration::from_secs(10)).await;
    let filter = Filter::new()
        .kind(Kind::from(KIND_REMOTE_SIGNING as u16))
        .pubkey(me)
        .since(Timestamp::from(now_secs().saturating_sub(60)));
    pool.subscribe(filter).await.map_err(|e| net(&e))?;
    Ok(pool)
}

/// Send an event, and succeed if at least one relay takes it.
pub(crate) async fn send(pool: &Client, event: &NostrEvent) -> Result<(), Error> {
    let sent = pool
        .send_event(&to_relay(event)?)
        .authentication_timeout(SIGN_IN_WAIT)
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    if !sent.success.is_empty() {
        return Ok(());
    }
    let why = sent.failed.into_values().next();
    Err(Error::Network(
        why.unwrap_or_else(|| "no relay answered".into()),
    ))
}

fn send_soon(pool: &Client, event: NostrEvent) {
    let pool = pool.clone();
    tokio::spawn(async move {
        if let Err(e) = send(&pool, &event).await {
            eprintln!("response not delivered: {e}");
        }
    });
}

/// Serve until `stop` resolves. Lost connections are retried by the library.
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
            notification = incoming.next() => match notification {
                Some(ClientNotification::Event { event, .. }) => {
                    let reply = from_relay(&event).and_then(|e| engine.receive(&e, now_secs()));
                    if let Some(reply) = reply {
                        send_soon(&pool, reply);
                    }
                }
                Some(ClientNotification::Shutdown) | None => break,
                Some(_) => {}
            }
        }
    }
    pool.shutdown().await;
    engine.stop(now_secs())
}
