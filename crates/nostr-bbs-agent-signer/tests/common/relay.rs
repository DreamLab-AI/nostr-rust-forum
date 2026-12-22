//! A relay for tests, on loopback, in this process: NIP-01, and NIP-42 for
//! writes if asked. It keeps everything in memory and believes everybody.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{FutureExt, SinkExt, StreamExt};
use nostr_bbs_core::NostrEvent;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async, MaybeTlsStream, WebSocketStream};

struct Shared {
    events: Mutex<Vec<Value>>,
    subscribers: Mutex<usize>,
    live: broadcast::Sender<Value>,
    needs_sign_in: bool,
}

/// Dropping it closes every connection.
pub struct Relay {
    pub url: String,
    pub port: u16,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    pub async fn run(port: u16, needs_sign_in: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("listen");
        let port = listener.local_addr().expect("address").port();
        let shared = Arc::new(Shared {
            events: Mutex::default(),
            subscribers: Mutex::default(),
            live: broadcast::channel(256).0,
            needs_sign_in,
        });
        let state = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                connections.spawn(connection(stream, Arc::clone(&state)));
            }
        });
        Self {
            url: format!("ws://127.0.0.1:{port}"),
            port,
            shared,
            task,
        }
    }

    /// Wait until this many subscriptions were opened.
    pub async fn subscribers(&self, wanted: usize) {
        for _ in 0..400 {
            if *self.shared.subscribers.lock().expect("lock") >= wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("too few subscriptions");
    }

    /// How many subscriptions were opened so far.
    pub fn subscriptions(&self) -> usize {
        *self.shared.subscribers.lock().expect("lock")
    }

    /// How many events with this id were stored.
    pub fn stored(&self, id: &str) -> usize {
        let events = self.shared.events.lock().expect("lock");
        events.iter().filter(|e| e["id"] == id).count()
    }
}

fn wanted(filter: &Value, event: &Value) -> bool {
    let kind = filter["kinds"].as_array();
    let reader = filter["#p"].as_array();
    let tags = event["tags"].as_array().expect("tags");
    kind.is_none_or(|k| k.contains(&event["kind"]))
        && reader.is_none_or(|r| tags.iter().any(|t| t[0] == "p" && r.contains(&t[1])))
        && filter["since"].as_u64() <= event["created_at"].as_u64()
}

async fn connection(stream: TcpStream, shared: Arc<Shared>) {
    const CHALLENGE: &str = "a challenge";
    let Ok(ws) = accept_async(stream).await else {
        return;
    };
    let (mut sink, mut stream) = ws.split();
    let mut live = shared.live.subscribe();
    let mut subscription: Option<(String, Value)> = None;
    let mut signed_in = !shared.needs_sign_in;
    let mut out = Vec::new();
    if shared.needs_sign_in {
        out.push(json!(["AUTH", CHALLENGE]));
    }
    loop {
        for message in out.drain(..) {
            if sink.send(Message::Text(message.to_string())).await.is_err() {
                return;
            }
        }
        tokio::select! {
            event = live.recv() => {
                if let (Ok(event), Some((name, filter))) = (event, &subscription) {
                    if wanted(filter, &event) {
                        out.push(json!(["EVENT", name, event]));
                    }
                }
            }
            frame = stream.next() => {
                let Some(Ok(frame)) = frame else { return };
                let Message::Text(text) = frame else { continue };
                let message: Value = serde_json::from_str(&text).expect("json");
                match message[0].as_str().expect("a word") {
                    "REQ" => {
                        let (name, filter) = (message[1].as_str().expect("name"), &message[2]);
                        for event in shared.events.lock().expect("lock").iter() {
                            if wanted(filter, event) {
                                out.push(json!(["EVENT", name, event]));
                            }
                        }
                        out.push(json!(["EOSE", name]));
                        subscription = Some((name.to_owned(), filter.clone()));
                        *shared.subscribers.lock().expect("lock") += 1;
                    }
                    "AUTH" => {
                        let event: NostrEvent =
                            serde_json::from_value(message[1].clone()).expect("event");
                        let answers = event
                            .tags
                            .iter()
                            .any(|t| t[0] == "challenge" && t[1] == CHALLENGE);
                        signed_in = answers
                            && event.kind == 22242
                            && nostr_bbs_core::event::verify_event_strict(&event).is_ok();
                        out.push(json!(["OK", event.id, signed_in, ""]));
                    }
                    "EVENT" if signed_in => {
                        let event = message[1].clone();
                        out.push(json!(["OK", event["id"], true, ""]));
                        shared.events.lock().expect("lock").push(event.clone());
                        let _ = shared.live.send(event);
                    }
                    "EVENT" => {
                        let why = "auth-required: sign in to publish";
                        out.push(json!(["OK", message[1]["id"], false, why]));
                    }
                    _ => {}
                }
            }
        }
    }
}

/// A bare connection to a relay.
pub struct Wire(WebSocketStream<MaybeTlsStream<TcpStream>>);

impl Wire {
    pub async fn connect(url: &str) -> Self {
        Self(connect_async(url).await.expect("connect").0)
    }

    pub async fn send(&mut self, text: &str) {
        self.0
            .send(Message::Text(text.to_owned()))
            .await
            .expect("send");
    }

    pub async fn publish(&mut self, event: &NostrEvent) {
        self.send(&json!(["EVENT", event]).to_string()).await;
    }

    pub async fn subscribe(&mut self, reader: &str) {
        let filter = json!({"kinds": [24133], "#p": [reader]});
        self.send(&json!(["REQ", "test", filter]).to_string()).await;
    }

    /// The next event of the subscription.
    pub async fn event(&mut self) -> Value {
        let next = async {
            loop {
                let frame = self.0.next().await.expect("open").expect("a frame");
                if let Message::Text(text) = frame {
                    let mut message: Value = serde_json::from_str(&text).expect("json");
                    if message[0] == "EVENT" {
                        return message[2].take();
                    }
                }
            }
        };
        let wait = Duration::from_secs(30);
        tokio::time::timeout(wait, next).await.expect("in time")
    }
}

/// A relay that means harm: once a client has subscribed, it sends `messages`
/// over and over, as fast as they are taken, and reads nothing more.
pub struct Flood {
    pub url: String,
    pub sent: Arc<std::sync::atomic::AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Flood {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Flood {
    pub async fn run(messages: Vec<Value>) -> Self {
        Self::start(messages, None).await
    }

    /// One that reads as well, and refuses every event for this reason.
    pub async fn refusing(messages: Vec<Value>, why: &str) -> Self {
        Self::start(messages, Some(why.to_owned())).await
    }

    async fn start(messages: Vec<Value>, refusal: Option<String>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listen");
        let port = listener.local_addr().expect("address").port();
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&sent);
        let frames: Vec<String> = messages.iter().map(Value::to_string).collect();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (frames, count) = (frames.clone(), Arc::clone(&count));
                let refusal = refusal.clone();
                connections.spawn(async move {
                    let Ok(mut ws) = accept_async(stream).await else {
                        return;
                    };
                    let _ = ws.next().await;
                    for frame in frames.iter().cycle() {
                        while let Some(why) = &refusal {
                            let Some(Some(Ok(got))) = ws.next().now_or_never() else {
                                break;
                            };
                            let Message::Text(text) = got else { continue };
                            let got: Value = serde_json::from_str(&text).expect("json");
                            if got[0] == "EVENT" {
                                let no = json!(["OK", got[1]["id"], false, why]);
                                if ws.send(Message::Text(no.to_string())).await.is_err() {
                                    return;
                                }
                            }
                        }
                        if ws.send(Message::Text(frame.clone())).await.is_err() {
                            return;
                        }
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                });
            }
        });
        Self {
            url: format!("ws://127.0.0.1:{port}"),
            sent,
            task,
        }
    }
}
