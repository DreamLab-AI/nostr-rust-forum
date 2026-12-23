//! Connections to relays: one task for each relay, as the kit's other native
//! services do it, over `tokio-tungstenite`.
//!
//! A task connects, subscribes if it has an inbox, publishes, and reconnects
//! with a growing delay. It signs in (NIP-42) only when the relay refuses
//! something for want of a sign-in. Nothing a relay sends is trusted here:
//! events are checked by [`crate::protocol`], and a relay's own words reach
//! the terminal only through [`crate::show`].

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr_bbs_core::NostrEvent;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

use crate::policy::KIND_REMOTE_SIGNING;
use crate::protocol::MAX_MESSAGE_BYTES;
use crate::server::now_secs;
use crate::{show, Error};

const CONNECT_WAIT: Duration = Duration::from_secs(15);
const PING_EVERY: Duration = Duration::from_secs(30);
/// No frame for this long means the connection is dead.
const SILENCE: Duration = Duration::from_secs(95);
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// How long an event may wait for a relay to take it. A sign-in for the
/// agent goes through the signer, so this leaves room for one.
const SEND_WAIT: Duration = Duration::from_secs(45);
/// Largest frame read from a relay.
const MAX_FRAME_BYTES: usize = 512 * 1024;
/// Messages held from one relay for a slow reader. Older ones are dropped. With
/// [`MAX_HELD_BYTES`] this bounds what one relay can make the program hold to
/// 34 MiB; the unit's `MemoryMax` counts on it.
const INBOX: usize = 256;
/// Memory one held message may take: the longest content that is read, and room
/// for its ids and tags. A client's message has one tag, its address.
const MAX_HELD_BYTES: usize = MAX_MESSAGE_BYTES + 8 * 1024;
const OUTBOX: usize = 256;
const SUBSCRIPTION: &str = "signing";
/// Stored signing messages asked for on connecting.
const LOOKBACK_SECS: u64 = 60;

type Signing<'a> = Pin<Box<dyn Future<Output = Result<NostrEvent, Error>> + Send + 'a>>;

/// Makes the NIP-42 event for a relay that asks for one.
pub(crate) trait SignIn: Send + Sync {
    /// Sign in to `relay` with its `challenge`.
    fn sign_in(&self, relay: String, challenge: String) -> Signing<'_>;
}

struct Outgoing {
    event: NostrEvent,
    done: oneshot::Sender<Result<(), String>>,
}

/// The relays in use. Dropping it closes the connections.
pub(crate) struct Relays {
    outboxes: Vec<mpsc::Sender<Outgoing>>,
    /// One for each relay, so that a flood on one drops only its own messages.
    inboxes: Vec<broadcast::Sender<NostrEvent>>,
    subscribed: Vec<watch::Receiver<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Relays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relays")
            .field("count", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Relays {
    fn drop(&mut self) {
        self.close();
    }
}

impl Relays {
    /// Start connecting to `urls`. With `addressed_to`, subscribe to signing
    /// messages for that key.
    pub(crate) fn open(
        urls: &[String],
        addressed_to: Option<&str>,
        sign_in: Arc<dyn SignIn>,
    ) -> Self {
        // Named here because a build may hold more than one TLS provider. It
        // fails only if one is installed already, which serves as well.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut relays = Self {
            outboxes: Vec::new(),
            inboxes: Vec::new(),
            subscribed: Vec::new(),
            tasks: Vec::new(),
        };
        for url in urls {
            let (outbox, queue) = mpsc::channel(OUTBOX);
            let (ready, subscribed) = watch::channel(false);
            let (inbox, _) = broadcast::channel(INBOX);
            let link = Link {
                url: url.clone(),
                addressed_to: addressed_to.map(str::to_owned),
                sign_in: Arc::clone(&sign_in),
                inbox: inbox.clone(),
                ready,
                queue,
                unsent: VecDeque::new(),
                notes: show::Notes::new(),
            };
            relays.inboxes.push(inbox);
            relays.outboxes.push(outbox);
            relays.subscribed.push(subscribed);
            relays.tasks.push(tokio::spawn(link.run()));
        }
        relays
    }

    /// Wait until one relay has answered the subscription, or `wait` is over.
    pub(crate) async fn ready(&self, wait: Duration) -> bool {
        let any = self.subscribed.iter().cloned().map(|mut r| {
            Box::pin(async move {
                if r.wait_for(|up| *up).await.is_err() {
                    std::future::pending::<()>().await;
                }
            })
        });
        let any: Vec<_> = any.collect();
        !any.is_empty()
            && tokio::time::timeout(wait, futures_util::future::select_all(any))
                .await
                .is_ok()
    }

    /// Messages from now on.
    pub(crate) fn messages(&self) -> Messages {
        Messages {
            inboxes: self
                .inboxes
                .iter()
                .map(broadcast::Sender::subscribe)
                .collect(),
            next: 0,
        }
    }

    /// Publish an event. Succeeds when one relay takes it.
    pub(crate) async fn send(&self, event: &NostrEvent) -> Result<(), Error> {
        let mut waiting = futures_util::stream::FuturesUnordered::new();
        for outbox in &self.outboxes {
            let (done, taken) = oneshot::channel();
            let event = event.clone();
            waiting.push(async move {
                let full = || "too many events are waiting for the relay".to_owned();
                outbox
                    .try_send(Outgoing { event, done })
                    .map_err(|_| full())?;
                taken
                    .await
                    .unwrap_or_else(|_| Err("connection closed".into()))
            });
        }
        let mut last = "no relay answered in time".to_owned();
        let _ = tokio::time::timeout(SEND_WAIT, async {
            while let Some(outcome) = waiting.next().await {
                match outcome {
                    Ok(()) => {
                        last.clear();
                        return;
                    }
                    Err(why) => last = why,
                }
            }
        })
        .await;
        if last.is_empty() {
            Ok(())
        } else {
            Err(Error::Network(last))
        }
    }

    /// Close the connections.
    pub(crate) fn close(&self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

/// The messages of every relay, one from each in turn.
pub(crate) struct Messages {
    inboxes: Vec<broadcast::Receiver<NostrEvent>>,
    next: usize,
}

impl Messages {
    /// The next message, or how many of one relay's were dropped because it
    /// sent more than could be read. Nothing is lost if this is cancelled.
    pub(crate) async fn recv(&mut self) -> Result<NostrEvent, RecvError> {
        // With a flood there is always a message. Let other tasks run.
        tokio::task::yield_now().await;
        loop {
            let count = self.inboxes.len();
            let mut closed = 0;
            for at in (0..count).map(|i| (self.next + i) % count) {
                let got = match self.inboxes[at].try_recv() {
                    Ok(event) => Ok(event),
                    Err(TryRecvError::Lagged(n)) => Err(RecvError::Lagged(n)),
                    Err(TryRecvError::Empty) => continue,
                    Err(TryRecvError::Closed) => {
                        closed += 1;
                        continue;
                    }
                };
                self.next = at + 1;
                return got;
            }
            if closed == count {
                return Err(RecvError::Closed);
            }
            let any = self.inboxes.iter_mut().map(|inbox| Box::pin(inbox.recv()));
            match futures_util::future::select_all(any).await {
                (Err(RecvError::Closed), _, _) => {}
                (got, _, _) => return got,
            }
        }
    }
}

/// Whether an event takes at most [`MAX_HELD_BYTES`]. Short JSON can take much
/// more memory than its own length: `[]` is a list of 24 bytes.
fn fits(event: &NostrEvent) -> bool {
    let list = std::mem::size_of::<Vec<String>>();
    let text = std::mem::size_of::<String>();
    let tag = |t: &Vec<String>| t.capacity() * text + t.iter().map(String::len).sum::<usize>();
    let texts = [&event.id, &event.pubkey, &event.sig, &event.content];
    let held = event.tags.capacity() * list
        + event.tags.iter().map(tag).sum::<usize>()
        + texts.iter().map(|t| t.len()).sum::<usize>();
    held <= MAX_HELD_BYTES
}

/// One relay.
struct Link {
    url: String,
    addressed_to: Option<String>,
    sign_in: Arc<dyn SignIn>,
    inbox: broadcast::Sender<NostrEvent>,
    ready: watch::Sender<bool>,
    queue: mpsc::Receiver<Outgoing>,
    /// Given to us and not yet answered by the relay.
    unsent: VecDeque<Outgoing>,
    /// For all this relay can make us print.
    notes: show::Notes,
}

/// Where one connection stands with NIP-42.
enum Auth<'a> {
    /// Not asked for yet; the latest challenge, if any.
    Idle(Option<String>),
    /// The sign-in is being signed.
    Signing(Signing<'a>),
    /// Sent; waiting for the relay's answer to this event id.
    Sent(String),
    /// Accepted.
    Done,
}

impl Link {
    async fn run(mut self) {
        let mut backoff = FIRST_BACKOFF;
        loop {
            let started = Instant::now();
            let why = self.session().await;
            self.ready.send_replace(false);
            self.notes
                .note(&format!("{}: {why}; trying again", self.url));
            if started.elapsed() > MAX_BACKOFF {
                backoff = FIRST_BACKOFF;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    fn subscription(&self) -> Option<String> {
        self.addressed_to.as_ref().map(|me| {
            let since = now_secs().saturating_sub(LOOKBACK_SECS);
            json!(["REQ", SUBSCRIPTION, {
                "kinds": [KIND_REMOTE_SIGNING], "#p": [me], "since": since
            }])
            .to_string()
        })
    }

    fn settle(&mut self, id: &str, outcome: Result<(), String>) {
        if let Some(at) = self.unsent.iter().position(|o| o.event.id == id) {
            if let Some(out) = self.unsent.remove(at) {
                // The sender may have stopped waiting. It prints the reason, and
                // `post` does so without the limits of `Notes`.
                let _ = out.done.send(outcome.map_err(|why| show::clip(&why)));
            }
        }
    }

    /// One connection, until it fails. Returns why it ended.
    async fn session(&mut self) -> String {
        let config = WebSocketConfig {
            max_message_size: Some(MAX_FRAME_BYTES),
            max_frame_size: Some(MAX_FRAME_BYTES),
            ..WebSocketConfig::default()
        };
        let connecting = connect_async_with_config(self.url.as_str(), Some(config), false);
        let ws = match tokio::time::timeout(CONNECT_WAIT, connecting).await {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(e)) => return format!("could not connect: {e}"),
            Err(_) => return "could not connect in time".into(),
        };
        let (mut sink, mut stream) = ws.split();
        macro_rules! transmit {
            ($message:expr) => {
                if let Err(e) = sink.send($message).await {
                    return e.to_string();
                }
            };
        }
        if let Some(subscription) = self.subscription() {
            transmit!(Message::Text(subscription));
        }
        self.unsent.retain(|o| !o.done.is_closed());
        let again: Vec<_> = self.unsent.iter().map(|o| publish(&o.event)).collect();
        for message in again {
            transmit!(message);
        }
        let sign_in = Arc::clone(&self.sign_in);
        let mut auth = Auth::Idle(None);
        let mut needed = false;
        let mut refusals: HashMap<String, String> = HashMap::new();
        let mut ping = tokio::time::interval(PING_EVERY);
        let mut heard = Instant::now();
        loop {
            if needed {
                if let Auth::Idle(Some(challenge)) = &auth {
                    auth = Auth::Signing(sign_in.sign_in(self.url.clone(), challenge.clone()));
                }
            }
            let signing = async {
                match &mut auth {
                    Auth::Signing(signing) => signing.await,
                    _ => std::future::pending().await,
                }
            };
            tokio::select! {
                signed = signing => match signed {
                    Ok(event) => {
                        transmit!(Message::Text(json!(["AUTH", event]).to_string()));
                        auth = Auth::Sent(event.id);
                    }
                    Err(e) => {
                        // Without a sign-in what was refused stays refused.
                        for (id, why) in refusals.drain() {
                            self.settle(&id, Err(format!("{why} ({e})")));
                        }
                        return format!("could not sign in: {e}");
                    }
                },
                Some(out) = self.queue.recv() => {
                    let message = publish(&out.event);
                    self.unsent.retain(|o| !o.done.is_closed());
                    self.unsent.push_back(out);
                    transmit!(message);
                }
                _ = ping.tick() => {
                    if heard.elapsed() > SILENCE {
                        return "the relay went silent".into();
                    }
                    transmit!(Message::Ping(Vec::new()));
                }
                frame = stream.next() => {
                    heard = Instant::now();
                    let text = match frame {
                        None | Some(Ok(Message::Close(_))) => return "the relay closed the connection".into(),
                        Some(Err(e)) => return e.to_string(),
                        Some(Ok(Message::Text(text))) => text,
                        Some(Ok(_)) => continue,
                    };
                    let Ok(Value::Array(mut message)) = serde_json::from_str(&text) else { continue };
                    let word = |i: usize| message.get(i).and_then(Value::as_str).unwrap_or_default();
                    match word(0) {
                        "EVENT" if word(1) == SUBSCRIPTION => {
                            let event = message.get_mut(2).map(|e| serde_json::from_value(e.take()));
                            match event {
                                // Nobody listening is not an error.
                                Some(Ok(event)) if fits(&event) => {
                                    let _ = self.inbox.send(event);
                                }
                                _ => {}
                            }
                        }
                        "EOSE" => { self.ready.send_replace(true); }
                        "AUTH" => if matches!(auth, Auth::Idle(_)) {
                            auth = Auth::Idle(Some(word(1).to_owned()));
                        },
                        "OK" => {
                            let accepted = message.get(2).and_then(Value::as_bool).unwrap_or(false);
                            let (id, why) = (word(1), word(3));
                            if matches!(&auth, Auth::Sent(sent) if sent == id) {
                                if !accepted {
                                    for (id, _) in refusals.drain() {
                                        self.settle(&id, Err(format!("sign-in refused: {why}")));
                                    }
                                    return format!("sign-in refused: {why}");
                                }
                                auth = Auth::Done;
                                if let Some(subscription) = self.subscription() {
                                    transmit!(Message::Text(subscription));
                                }
                                let again: Vec<_> = self
                                    .unsent
                                    .iter()
                                    .filter(|o| refusals.contains_key(&o.event.id))
                                    .map(|o| publish(&o.event))
                                    .collect();
                                refusals.clear();
                                for message in again {
                                    transmit!(message);
                                }
                            } else if accepted {
                                self.settle(id, Ok(()));
                            } else if why.starts_with("auth-required") && !matches!(auth, Auth::Done) {
                                if self.unsent.iter().any(|o| o.event.id == id) {
                                    refusals.insert(id.to_owned(), why.to_owned());
                                    needed = true;
                                }
                            } else {
                                self.settle(id, Err(why.to_owned()));
                            }
                        }
                        "CLOSED" => {
                            if word(2).starts_with("auth-required") && !matches!(auth, Auth::Done) {
                                needed = true;
                            } else {
                                return format!("subscription closed: {}", word(2));
                            }
                        }
                        "NOTICE" => self.notes.note(&format!("{} says: {}", self.url, word(1))),
                        _ => {}
                    }
                }
            }
        }
    }
}

fn publish(event: &NostrEvent) -> Message {
    Message::Text(json!(["EVENT", event]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(content: &str) -> NostrEvent {
        serde_json::from_value(json!({
            "id": "", "pubkey": "", "sig": "", "kind": 1, "created_at": 1,
            "tags": [], "content": content
        }))
        .expect("event")
    }

    /// A sender is told why a relay refused, and prints it.
    #[test]
    fn a_relays_reason_is_cut_before_it_is_passed_on() {
        let (inbox, _) = broadcast::channel(1);
        let (ready, _) = watch::channel(false);
        let (_, queue) = mpsc::channel(1);
        let (done, mut answer) = oneshot::channel();
        struct Nobody;
        impl SignIn for Nobody {
            fn sign_in(&self, _: String, _: String) -> Signing<'_> {
                Box::pin(std::future::pending())
            }
        }
        let mut link = Link {
            url: String::new(),
            addressed_to: None,
            sign_in: Arc::new(Nobody),
            inbox,
            ready,
            queue,
            unsent: VecDeque::from([Outgoing {
                event: event(""),
                done,
            }]),
            notes: show::Notes::new(),
        };
        link.settle("", Err("x".repeat(400_000)));
        let why = answer.try_recv().expect("an answer").expect_err("refused");
        assert!(why.len() < 1_000, "{} bytes", why.len());
    }

    /// What one relay can make this program hold.
    #[tokio::test]
    async fn a_full_inbox_is_bounded_in_bytes() {
        let own = "x".repeat(128 * 1024);
        assert!(fits(&event(&own)), "the longest message that is read");
        assert!(!fits(&event(&"x".repeat(140 * 1024))));
        // Short in JSON and long in memory.
        let mut tags = event("");
        tags.tags = vec![Vec::new(); 100_000];
        assert!(!fits(&tags));
        tags.tags = vec![vec![String::new(); 100_000]];
        assert!(!fits(&tags));
        tags.tags = vec![vec!["p".into(), "x".repeat(200_000)]];
        assert!(!fits(&tags));
        for field in ["id", "pubkey", "sig"] {
            let mut long = json!(event(""));
            long[field] = "x".repeat(200_000).into();
            assert!(
                !fits(&serde_json::from_value(long).expect("event")),
                "{field}"
            );
        }
        const { assert!(INBOX * MAX_HELD_BYTES <= 36 * 1024 * 1024) };
    }

    /// On one thread: a reader that never waits would keep every other task
    /// from running for as long as a flood lasts.
    #[tokio::test]
    async fn a_reader_with_a_full_inbox_takes_turns() {
        let (flood, (first, second)) = (
            event("flood"),
            (broadcast::channel(8), broadcast::channel(8)),
        );
        let mut messages = Messages {
            inboxes: vec![first.1, second.1],
            next: 0,
        };
        for _ in 0..20 {
            first.0.send(flood.clone()).expect("read");
        }
        second.0.send(event("honest")).expect("read");
        let (ran, mut has_run) = oneshot::channel();
        tokio::spawn(async move { ran.send(()) });
        // The flooded inbox says once that it dropped some of its own.
        assert!(matches!(messages.recv().await, Err(RecvError::Lagged(12))));
        assert_eq!(messages.recv().await.expect("second").content, "honest");
        assert_eq!(messages.recv().await.expect("first").content, "flood");
        assert!(has_run.try_recv().is_ok(), "the other task had no turn");
    }
}
