//! The relay loop around an [`Engine`].

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nostr_bbs_core::{NostrEvent, UnsignedEvent};
use tokio::sync::broadcast::error::RecvError;

use crate::engine::Engine;
use crate::keys::TransportKey;
use crate::policy::KIND_RELAY_AUTH;
use crate::relay::{Relays, SignIn};
use crate::show::{self, Notes};
use crate::Error;

/// How often the owner's answers are looked for.
const POLL_EVERY: Duration = Duration::from_secs(1);
const JOIN_WAIT: Duration = Duration::from_secs(10);

/// Unix seconds now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The tags of a relay sign-in (NIP-42).
pub(crate) fn sign_in_tags(relay: String, challenge: String) -> Vec<Vec<String>> {
    vec![
        vec!["relay".into(), relay],
        vec!["challenge".into(), challenge],
    ]
}

/// Signs in to a relay that carries requests with the key that signs the
/// requests, never the agent's.
impl SignIn for TransportKey {
    fn sign_in(
        &self,
        relay: String,
        challenge: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<NostrEvent, Error>> + Send + '_>> {
        Box::pin(async move {
            self.sign(UnsignedEvent {
                pubkey: self.pubkey().to_owned(),
                created_at: now_secs(),
                kind: KIND_RELAY_AUTH,
                tags: sign_in_tags(relay, challenge),
                content: String::new(),
            })
        })
    }
}

/// Connect to `relays` and subscribe to signing messages addressed to `key`.
pub(crate) async fn join(key: &Arc<TransportKey>, relays: &[String]) -> Arc<Relays> {
    let joined = Relays::open(
        relays,
        Some(key.pubkey()),
        Arc::clone(key) as Arc<dyn SignIn>,
    );
    if !joined.ready(JOIN_WAIT).await {
        show::note("no relay has answered yet; still trying");
    }
    Arc::new(joined)
}

fn send_soon(relays: &Arc<Relays>, notes: &Arc<Mutex<Notes>>, event: NostrEvent) {
    let (relays, notes) = (Arc::clone(relays), Arc::clone(notes));
    tokio::spawn(async move {
        if let Err(e) = relays.send(&event).await {
            let notes = notes.lock();
            let mut notes = notes.unwrap_or_else(PoisonError::into_inner);
            notes.note(&format!("response not delivered: {e}"));
        }
    });
}

/// Serve until `stop` resolves. Lost connections are tried again.
///
/// # Errors
///
/// If the log cannot be written at the end.
pub async fn serve(mut engine: Engine, stop: impl Future<Output = ()>) -> Result<(), Error> {
    let urls = engine.policy().transport_relays.clone();
    let relays = join(&engine.transport_key(), &urls).await;
    let mut incoming = relays.messages();
    // Two allowances, so that a flood cannot hide that an answer was lost.
    let undelivered = Arc::new(Mutex::new(Notes::new()));
    let mut missed = Notes::new();
    let mut tick = tokio::time::interval(POLL_EVERY);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            _ = tick.tick() => {
                for event in engine.poll(now_secs()) {
                    send_soon(&relays, &undelivered, event);
                }
            }
            message = incoming.recv() => match message {
                Ok(event) => {
                    if let Some(reply) = engine.receive(&event, now_secs()) {
                        send_soon(&relays, &undelivered, reply);
                    }
                }
                Err(RecvError::Lagged(n)) => missed.note(&format!("{n} messages were missed")),
                Err(RecvError::Closed) => break,
            }
        }
    }
    relays.close();
    engine.stop(now_secs())
}
