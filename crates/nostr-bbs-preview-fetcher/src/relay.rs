//! The one outbound connection: a NIP-42-authenticated subscription to the
//! relay for gift wraps addressed to the fetcher, and the replies published
//! back over it. Reconnects with backoff; pings so an idle socket stays open.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr_bbs_core::keys::signing_key_from_bytes;
use nostr_bbs_core::{sign_event, NostrEvent, UnsignedEvent};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::fetch::Fetcher;
use crate::key::Identity;
use crate::service::{self, Gate};

const KIND_AUTH: u64 = 22242;
/// Gift-wrap timestamps are backdated up to two days (NIP-59), so the
/// subscription looks back that far; the deadline check drops old requests.
const LOOKBACK_SECS: u64 = 172_800 + 600;
const PING_EVERY: Duration = Duration::from_secs(30);
/// No frame for this long means the connection is dead.
const SILENCE: Duration = Duration::from_secs(95);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Pages fetched at once.
const CONCURRENCY: usize = 4;
const SUB: &str = "preview-requests";

/// Unix seconds now.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn log(line: &str) {
    eprintln!("{line}");
}

/// Serve forever.
pub async fn run(relay_url: String, me: Identity, worker: String) -> ! {
    let me = Arc::new(me);
    let gate = Arc::new(Mutex::new(Gate::new(&worker)));
    let fetcher = Arc::new(Fetcher::new());
    let slots = Arc::new(Semaphore::new(CONCURRENCY));
    let mut backoff = Duration::from_secs(1);
    log(&format!(
        "preview fetcher {} for worker {} on {relay_url}",
        me.pubkey(),
        worker
    ));
    loop {
        match session(&relay_url, &me, &gate, &fetcher, &slots).await {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(e) => log(&format!("relay session ended: {e}")),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

fn auth_event(me: &Identity, relay_url: &str, challenge: &str) -> Result<NostrEvent, String> {
    let sk = signing_key_from_bytes(me.secret()).map_err(|e| e.to_string())?;
    sign_event(
        UnsignedEvent {
            pubkey: me.pubkey().to_string(),
            created_at: now_secs(),
            kind: KIND_AUTH,
            tags: vec![
                vec!["relay".into(), relay_url.into()],
                vec!["challenge".into(), challenge.into()],
            ],
            content: String::new(),
        },
        &sk,
    )
    .map_err(|e| e.to_string())
}

fn subscription(me: &Identity) -> Value {
    json!(["REQ", SUB, {"kinds": [1059], "#p": [me.pubkey()], "since": now_secs().saturating_sub(LOOKBACK_SECS)}])
}

/// One connection, until it fails or goes silent.
async fn session(
    relay_url: &str,
    me: &Arc<Identity>,
    gate: &Arc<Mutex<Gate>>,
    fetcher: &Arc<Fetcher>,
    slots: &Arc<Semaphore>,
) -> Result<(), String> {
    let (ws, _) = connect_async(relay_url)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let (mut sink, mut stream) = ws.split();
    let (tx, mut replies) = mpsc::channel::<NostrEvent>(64);
    sink.send(Message::Text(subscription(me).to_string()))
        .await
        .map_err(|e| e.to_string())?;
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut heard = tokio::time::Instant::now();
    let mut live = false;
    loop {
        tokio::select! {
            frame = stream.next() => {
                heard = tokio::time::Instant::now();
                let text = match frame {
                    None | Some(Ok(Message::Close(_))) => return Err("relay closed the connection".into()),
                    Some(Err(e)) => return Err(e.to_string()),
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(_)) => continue,
                };
                let Ok(Value::Array(msg)) = serde_json::from_str::<Value>(&text) else { continue };
                match msg.first().and_then(Value::as_str) {
                    Some("AUTH") => {
                        if let Some(ch) = msg.get(1).and_then(Value::as_str) {
                            let ev = auth_event(me, relay_url, ch)?;
                            sink.send(Message::Text(json!(["AUTH", ev]).to_string())).await.map_err(|e| e.to_string())?;
                        }
                    }
                    Some("OK") => {
                        let accepted = msg.get(2).and_then(Value::as_bool).unwrap_or(false);
                        let why = msg.get(3).and_then(Value::as_str).unwrap_or_default();
                        if !accepted {
                            log(&format!("relay refused event: {why}"));
                        }
                    }
                    Some("CLOSED") => {
                        let why = msg.get(2).and_then(Value::as_str).unwrap_or_default().to_string();
                        log(&format!("subscription closed: {why}"));
                        if why.starts_with("auth-required") {
                            // The AUTH answer goes out above; ask again shortly after.
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            sink.send(Message::Text(subscription(me).to_string())).await.map_err(|e| e.to_string())?;
                        } else {
                            return Err(format!("subscription closed: {why}"));
                        }
                    }
                    Some("EOSE") => {
                        if !live {
                            live = true;
                            log("subscribed: waiting for requests");
                        }
                    }
                    Some("NOTICE") => log(&format!("notice: {}", msg.get(1).and_then(Value::as_str).unwrap_or_default())),
                    Some("EVENT") => {
                        let Some(ev) = msg.get(2).and_then(|v| serde_json::from_value::<NostrEvent>(v.clone()).ok()) else { continue };
                        handle(ev, me, gate, fetcher, slots, tx.clone()).await;
                    }
                    _ => {}
                }
            }
            Some(reply) = replies.recv() => {
                sink.send(Message::Text(json!(["EVENT", reply]).to_string())).await.map_err(|e| e.to_string())?;
            }
            _ = ping.tick() => {
                if heard.elapsed() > SILENCE {
                    return Err("relay silent".into());
                }
                sink.send(Message::Ping(Vec::new())).await.map_err(|e| e.to_string())?;
            }
        }
    }
}

/// Judge one wrap; fetch and reply in the background when admitted.
async fn handle(
    ev: NostrEvent,
    me: &Arc<Identity>,
    gate: &Arc<Mutex<Gate>>,
    fetcher: &Arc<Fetcher>,
    slots: &Arc<Semaphore>,
    tx: mpsc::Sender<NostrEvent>,
) {
    let now = now_secs();
    let (admitted, worker) = {
        let mut g = gate.lock().await;
        (g.admit(&ev, me, now), g.worker().to_string())
    };
    let req = match admitted {
        Ok(req) => req,
        // Old and repeated requests are routine after a reconnect; log the rest.
        Err(service::Drop::Expired | service::Drop::Duplicate) => return,
        Err(why) => {
            log(&format!(
                "dropped wrap {}: {why:?}",
                &ev.id[..ev.id.len().min(12)]
            ));
            return;
        }
    };
    let (me, fetcher, slots) = (Arc::clone(me), Arc::clone(fetcher), Arc::clone(slots));
    tokio::spawn(async move {
        let Ok(_slot) = slots.acquire_owned().await else {
            return;
        };
        let budget = Duration::from_secs(req.deadline.saturating_sub(now_secs()));
        let result = fetcher.fetch(&req.url, budget).await;
        if now_secs() >= req.deadline {
            return; // the Worker has stopped waiting
        }
        let ok = result.as_ref().ok();
        if let Err(e) = &result {
            log(&format!("request {}: {e}", &req.id[..12]));
        }
        match service::reply_wrap(&me, &worker, &service::reply_content(&req.id, ok)) {
            Ok(wrap) => {
                let _ = tx.send(wrap).await;
            }
            Err(e) => log(&format!("wrap reply: {e}")),
        }
    });
}
