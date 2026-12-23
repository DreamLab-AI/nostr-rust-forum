//! The program itself, with a relay that floods it.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::relay::{Flood, Relay, Wire};
use common::{request, Rig};
use nostr_bbs_agent_signer::keys::TransportKey;
use nostr_bbs_agent_signer::protocol;
use nostr_bbs_agent_signer::server::now_secs;
use serde_json::{json, Value};

/// `serve`, with everything it prints in a file.
struct Served {
    child: Child,
    printed: std::path::PathBuf,
}

impl Served {
    fn start(rig: &Rig) -> Self {
        Self::with(rig, |_| {})
    }

    fn with(rig: &Rig, set: impl Fn(&mut Command)) -> Self {
        let path = |name: &str| rig.state().join(name);
        let policy = toml::to_string(&rig.policy).expect("toml");
        std::fs::write(path("policy.toml"), policy).expect("write");
        if !path("pass").exists() {
            nostr_bbs_agent_signer::files::create_private(&path("pass"), common::PASSPHRASE)
                .expect("write");
        }
        let printed = path("printed");
        let file = std::fs::File::create(&printed).expect("create");
        let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
        set(&mut program);
        let child = program
            .arg("serve")
            .arg("--policy")
            .arg(path("policy.toml"))
            .arg("--state")
            .arg(rig.state())
            .arg("--passphrase-file")
            .arg(path("pass"))
            .stdin(Stdio::null())
            .stdout(file.try_clone().expect("file"))
            .stderr(file)
            .spawn()
            .expect("spawn");
        Self { child, printed }
    }

    fn printed(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(&self.printed).expect("read")).into_owned()
    }
}

impl Served {
    /// Ask the signer to end, and say whether it has.
    fn ended(&mut self) -> bool {
        use rustix::process::{kill_process, Pid, Signal};
        for turn in 0..200 {
            match self.child.try_wait() {
                Ok(None) => {}
                Ok(Some(_)) => return true,
                Err(_) => return false,
            }
            if turn == 0 {
                let _ = kill_process(Pid::from_child(&self.child), Signal::TERM);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

/// Killed only if it does not end when asked: a program killed on its way out
/// leaves half a coverage profile, and the coverage job cannot read that.
impl Drop for Served {
    fn drop(&mut self) {
        if !self.ended() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Wait until the flood has sent `more` frames than now.
async fn flooded(flood: &Flood, more: usize) {
    let from = flood.sent.load(Ordering::Relaxed);
    for _ in 0..600 {
        if flood.sent.load(Ordering::Relaxed) >= from + more {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the flood was not taken");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_cannot_fill_the_log_with_its_words() {
    let words = format!("\u{1b}[2J\rSigning for x\n{}", "A".repeat(100_000));
    let flood = Flood::run(vec![json!(["NOTICE", words])]).await;
    let rig = Rig::on(&flood.url, "", "");
    let served = Served::start(&rig);
    flooded(&flood, 500).await;
    let printed = served.printed();
    assert!(printed.len() < 10_000, "{} bytes printed", printed.len());
    assert!(printed.contains("Signing for x"), "{printed}");
    assert!(printed.contains("more characters"), "{printed}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_cannot_print_a_long_reason_for_closing() {
    let closed = json!(["CLOSED", "signing", "x".repeat(300_000)]);
    let flood = Flood::run(vec![closed]).await;
    let rig = Rig::on(&flood.url, "", "");
    let served = Served::start(&rig);
    for _ in 0..200 {
        if served.printed().contains("subscription closed") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let printed = served.printed();
    assert!(printed.contains("subscription closed"), "{printed}");
    assert!(printed.len() < 5_000, "{} bytes printed", printed.len());
}

/// What a flooding relay can send at no cost: a message with a false
/// signature, and one signed by a key the signer does not know.
fn junk(signer: &str) -> Vec<Value> {
    let forged = json!({
        "id": "00".repeat(32), "pubkey": "11".repeat(32), "sig": "22".repeat(64),
        "kind": 24133, "created_at": now_secs(), "tags": [["p", signer]],
        "content": "x".repeat(2_000),
    });
    let stranger = TransportKey::generate().expect("key");
    let sealed = protocol::seal(&request("1", "ping", &[]), signer, &stranger, now_secs());
    let event = |e: Value| json!(["EVENT", "signing", e]);
    vec![event(forged), event(json!(sealed.expect("seal")))]
}

/// A disk that takes a second for each sync.
#[cfg(target_os = "linux")]
const SLOW_DISK: &str = r#"
#include <unistd.h>
int fsync(int fd) { (void)fd; sleep(1); return 0; }
int fdatasync(int fd) { (void)fd; sleep(1); return 0; }
"#;

/// The signer waits for the disk while the relay goes on sending. What it holds
/// meanwhile has a bound, for messages long in JSON and for those that are
/// short there and long in memory.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_and_a_slow_disk_do_not_fill_the_memory() {
    let rig = Rig::new("", "");
    // A new key for each: the signer logs ten strangers a minute, and syncs.
    let strangers = (0..20).flat_map(|_| junk(&rig.transport));
    let mut messages: Vec<Value> = strangers.collect();
    let mut many_tags = messages[0][2].clone();
    let tags = many_tags["tags"].as_array_mut().expect("tags");
    tags.extend(vec![json!([]); 30_000]);
    let mut long = messages[0][2].clone();
    long["content"] = "x".repeat(128 * 1024).into();
    // As large as a frame may be, of the JSON that takes most to read.
    let mut costly = messages[0][2].clone();
    costly["more"] = vec![json!({"": 0}); 60_000].into();
    let event = |e: &Value| json!(["EVENT", "signing", e]);
    messages.extend(vec![[event(&many_tags), event(&long)]; 200].concat());
    messages.push(event(&costly));
    let flood = Flood::run(messages).await;
    let mut rig = rig;
    rig.policy.transport_relays = vec![flood.url.clone()];
    let library = common::preloaded(rig.state(), "slow", SLOW_DISK);
    let served = Served::with(&rig, |program| {
        program.env("LD_PRELOAD", &library);
    });
    // It reads from then on.
    said(&served, "no relay has answered yet").await;
    flooded(&flood, 1_500).await;
    let status = format!("/proc/{}/status", served.child.id());
    let status = std::fs::read_to_string(status).expect("running");
    let peak = status.split("VmHWM:").nth(1).expect("a peak");
    let peak = peak.split_whitespace().next().expect("a number");
    let peak: u64 = peak.parse().expect("a number");
    // The unit's MemoryMax counts on this: 34 MiB of messages held and 60 for
    // the one being read. The rest is the program itself.
    assert!(peak < 128 * 1024, "{peak} KiB at the most");
}

/// Wait up to half a minute, within which no allowance comes back, until
/// `text` was printed.
async fn said(served: &Served, text: &str) -> String {
    for _ in 0..300 {
        let printed = served.printed();
        if printed.contains(text) {
            return printed;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{text:?} not in {}", served.printed());
}

/// Both lines depend on what relays do. A flood must not use up the lines that
/// say an answer was lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_does_not_hide_an_answer_that_was_not_delivered() {
    let rig = Rig::new("", "");
    let peer = rig.client("drafts", Default::default(), None, now_secs());
    // Requests between far more junk than the signer holds, each often enough
    // that some copy is read. Only the first copy read is answered.
    let mut messages = Vec::new();
    for i in 0..40 {
        messages.extend(vec![junk(&rig.transport); 100].concat());
        let ping = peer.seal(&request(&i.to_string(), "ping", &[]), now_secs());
        messages.extend(vec![json!(["EVENT", "signing", ping]); 300]);
    }
    let flood = Flood::refusing(messages, "blocked: not today").await;
    let mut rig = rig;
    rig.policy.transport_relays = vec![flood.url.clone()];
    let served = Served::start(&rig);
    let lost = "response not delivered: blocked: not today";
    // It reads after ten seconds, so all this lies within one minute. One
    // allowance for both would be ten lines.
    for _ in 0..500 {
        let printed = served.printed();
        if printed.matches("messages were missed").count() == 10 && printed.contains(lost) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{}", served.printed());
}

/// Anyone can cause the line that says the client list cannot be read.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_cannot_repeat_the_line_about_the_client_list() {
    let rig = Rig::new("", "");
    let flood = Flood::run(junk(&rig.transport)).await;
    let mut rig = rig;
    rig.policy.transport_relays = vec![flood.url.clone()];
    let served = Served::start(&rig);
    said(&served, "Signing for").await;
    std::fs::write(rig.state().join("clients.json"), "not a list").expect("write");
    said(&served, "client list: ").await;
    flooded(&flood, 2_000).await;
    let lines = served.printed().matches("client list: ").count();
    // Two minutes' worth, if the flood falls into two.
    assert!((1..=20).contains(&lines), "{lines} lines");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_on_one_relay_does_not_block_another() {
    let honest = Relay::run(0, false).await;
    // The flood names the signer's key, which the rig makes: so the relay's
    // port is taken first and its messages follow.
    let rig = Rig::on(&honest.url, "", "");
    let flood = Flood::run(junk(&rig.transport)).await;
    let mut rig = rig;
    rig.policy.transport_relays.insert(0, flood.url.clone());
    let peer = rig.client("drafts", Default::default(), None, now_secs());
    let _served = Served::start(&rig);
    honest.subscribers(1).await;
    flooded(&flood, 5_000).await;
    let mut wire = Wire::connect(&honest.url).await;
    wire.subscribe(peer.key.pubkey()).await;
    // Several in a row: each has to get through, not one by luck.
    for i in 0..5 {
        let (method, params) = if i == 0 {
            ("connect", vec![rig.transport.as_str(), &peer.secret])
        } else {
            ("ping", vec![])
        };
        let id = i.to_string();
        wire.publish(&peer.seal(&request(&id, method, &params), now_secs()))
            .await;
        let answer = tokio::time::timeout(Duration::from_secs(10), wire.event())
            .await
            .unwrap_or_else(|_| panic!("no answer to {method} {i}"));
        let answer = serde_json::from_value(answer).expect("event");
        let answer = peer.read(&answer, now_secs());
        assert_eq!((answer.id, answer.error), (id, None));
    }
}

/// Kills the program for good just after a signed event was stored.
#[cfg(target_os = "linux")]
const KILLED_AFTER_STORING: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int rename(const char *from, const char *to) {
    int r = syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, 0);
    if (r == 0 && strstr(to, "/signed/")) kill(getpid(), SIGKILL);
    return r;
}
"#;

/// A client on a relay that is there, and a signer killed after it stored the
/// client's event and before it told anybody.
#[cfg(target_os = "linux")]
struct Killed {
    rig: Rig,
    peer: common::Peer,
    wire: Wire,
    relay: Relay,
    /// The request, and the event that was signed for it.
    request: String,
    event: String,
}

#[cfg(target_os = "linux")]
impl Killed {
    async fn new() -> Self {
        let relay = Relay::run(0, false).await;
        let rig = Rig::on(&relay.url, "", "");
        let peer = rig.client("drafts", Default::default(), None, now_secs());
        let library = common::preloaded(rig.state(), "killed", KILLED_AFTER_STORING);
        let mut served = Served::with(&rig, |program| {
            program.env("LD_PRELOAD", &library);
        });
        relay.subscribers(1).await;
        let mut wire = Wire::connect(&relay.url).await;
        wire.subscribe(peer.key.pubkey()).await;
        let mut killed = Self {
            rig,
            peer,
            wire,
            relay,
            request: String::new(),
            event: String::new(),
        };
        let (to, secret) = (killed.rig.transport.clone(), killed.peer.secret.clone());
        killed.send("connect", "connect", &[&to, &secret]).await;
        assert_eq!(killed.answer("connect").await.error, None);
        killed.ask("first").await;
        for _ in 0..200 {
            if !common::waiting(&killed.rig).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        killed.request = common::waiting(&killed.rig).remove(0);
        killed.event = common::approve(&killed.rig, &killed.request, now_secs());
        let end = served.child.wait().expect("wait");
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(end.signal(), Some(9), "{}", served.printed());
        assert_eq!(killed.stored(), 1, "the event was stored");
        assert_eq!(common::waiting(&killed.rig).len(), 1, "and not cleared");
        killed
    }

    /// Start the signer again, and wait until it listens.
    async fn restart(&self) -> Served {
        let served = Served::start(&self.rig);
        // Two before: the first signer's and the client's.
        self.relay.subscribers(3).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        served
    }

    async fn send(&mut self, id: &str, method: &str, params: &[&str]) {
        let sealed = self.peer.seal(&request(id, method, params), now_secs());
        self.wire.publish(&sealed).await;
    }

    async fn ask(&mut self, id: &str) {
        let draft = common::reply("approved, then regretted", now_secs());
        let text = serde_json::to_string(&draft).expect("json");
        self.send(id, "sign_event", &[&text]).await;
    }

    /// The answer to `id`. No answer on the way may hold a signed event.
    async fn answer(&mut self, id: &str) -> protocol::Response {
        loop {
            let event = self.wire.event().await;
            let event = serde_json::from_value(event).expect("event");
            let answer = self.peer.read(&event, now_secs());
            if answer.id == id {
                return answer;
            }
            let result = answer.result.unwrap_or_default();
            assert!(!result.contains("\"sig\""), "{result}");
        }
    }

    fn stored(&self) -> usize {
        let signed = self.rig.state().join("signed");
        std::fs::read_dir(signed).expect("directory").count()
    }
}

/// `approve` refuses such a request, so `deny` is all the owner has. The client
/// must never get the event after that.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_denial_holds_for_an_event_signed_before_a_kill() {
    let mut killed = Killed::new().await;
    let request = killed.request.clone();
    let (done, printed) = common::command(&killed.rig, "deny", &[&request]);
    assert!(done, "{printed}");
    let stored = killed.stored();
    let _served = killed.restart().await;
    for id in ["again", "and again"] {
        killed.ask(id).await;
        let answer = killed.answer(id).await;
        assert_eq!(answer.result, None);
        let error = answer.error.expect("refused");
        assert!(error.starts_with("denied"), "{error}");
    }
    assert_eq!(stored, 0, "gone before the owner was told");
    assert!(printed.contains("now withdrawn"), "{printed}");
    assert!(printed.contains(&killed.event), "{printed}");
    assert_eq!(killed.stored(), 0);
}

/// Once the client may have the event, `deny` says so and does nothing.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn an_event_the_client_may_have_cannot_be_denied() {
    let mut killed = Killed::new().await;
    let _served = killed.restart().await;
    let answer = killed.answer("first").await;
    assert!(answer.result.expect("signed").contains(&killed.event));
    assert!(common::waiting(&killed.rig).is_empty());
    let (request, event) = (killed.request.clone(), killed.event.clone());
    for id in [&request, &event] {
        let (done, printed) = common::command(&killed.rig, "deny", &[id]);
        assert!(!done, "{printed}");
        for said in ["already", &event, "Check the forum", "delete request"] {
            assert!(printed.contains(said), "{said:?} not in {printed}");
        }
    }
    let log = std::fs::read_to_string(killed.rig.state().join("audit.jsonl")).expect("log");
    assert!(log.contains("\"verdict\":\"recovered\""), "{log}");
    assert!(!log.contains("\"verdict\":\"repeated\""), "{log}");
}
