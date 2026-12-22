//! The program itself, run without a terminal, as an agent would run it.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{reply, support, topic, waiting, Rig};

fn run(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    // The program may exit without reading.
    let _ = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes());
    // A signer that should have refused to start would run for ever.
    for _ in 0..600 {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    child.wait_with_output().expect("wait")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn p(path: &Path) -> &str {
    path.to_str().expect("utf-8")
}

#[test]
fn a_key_is_taken_from_a_terminal_only() {
    let dir = tempfile::tempdir().expect("dir");
    let (policy, state) = (dir.path().join("policy.toml"), dir.path().join("state"));
    let secret = nostr::Keys::generate().secret_key().to_secret_hex();
    let out = run(
        &["init", "--policy", p(&policy), "--state", p(&state)],
        &format!("{secret}\npassphrase for tests\npassphrase for tests\n"),
    );
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("on a terminal"));
    assert!(!text(&out.stderr).contains(&secret) && !text(&out.stdout).contains(&secret));
    assert!(!state.exists() && !policy.exists(), "nothing is written");
    // And there is no option that would take one.
    let help = text(&run(&["init", "--help"], "").stdout).to_lowercase();
    assert!(!help.contains("--key") && !help.contains("--secret") && !help.contains("--nsec"));
}

#[test]
fn approval_needs_a_terminal() {
    let rig = Rig::new("", "");
    let out = run(
        &["approve", "--state", p(rig.state()), &"a".repeat(64)],
        "yes\n",
    );
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("on a terminal"));
}

#[test]
fn serve_without_a_terminal_needs_a_private_passphrase_file() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new("", "");
    let policy = rig.state().join("policy.toml");
    std::fs::write(&policy, toml::to_string(&rig.policy).expect("toml")).expect("write");
    let args = ["serve", "--policy", p(&policy), "--state", p(rig.state())];
    let out = run(&args, "");
    assert!(text(&out.stderr).contains("on a terminal"));
    let file = rig.state().join("pass");
    std::fs::write(&file, common::PASSPHRASE).expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
    let mut args = args.to_vec();
    args.extend(["--passphrase-file", p(&file)]);
    let out = run(&args, "");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("other users can read it"));
}

#[test]
fn a_dry_run_prints_the_event_and_the_verdict() {
    let rig = Rig::new("", "");
    let policy = rig.state().join("policy.toml");
    std::fs::write(&policy, toml::to_string(&rig.policy).expect("toml")).expect("write");
    let draft = rig.state().join("draft.toml");
    let dry = |body: &str| {
        std::fs::write(&draft, body).expect("write");
        let out = run(
            &[
                "post",
                "--client",
                "unused",
                "--draft",
                p(&draft),
                "--dry-run",
                "--policy",
                p(&policy),
            ],
            "",
        );
        (out.status.code(), text(&out.stdout) + &text(&out.stderr))
    };
    let (channel, topic, person) = (support(), topic(), "66".repeat(32));
    let (code, out) = dry(&format!(
        "channel = '{channel}'\nreply_to = '{topic}'\nmentions = ['{person}']\ncontent = 'Hello there'"
    ));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("allowed in zone support, signed after the owner approves it"));
    assert!(out.contains("Hello there") && out.contains(&rig.agent) && !out.contains("\"sig\""));

    let (code, out) = dry(&format!(
        "channel = '{topic}'\nreply_to = '{topic}'\ncontent = 'x'"
    ));
    assert_eq!(code, Some(1));
    assert!(out.contains("refused, zone_not_allowed"), "{out}");
    let (code, out) = dry("kind = 31403\ntags = []\ncontent = 'x'");
    assert_eq!(code, Some(1));
    assert!(out.contains("refused, kind_not_allowed"), "{out}");
    let (code, _) = dry(&format!("channel = '{channel}'\ntags = []\ncontent = 'x'"));
    assert_eq!(code, Some(1), "tags and channel together");
}

#[test]
fn operator_listings_work_and_the_key_command_is_repeatable() {
    let rig = Rig::new("", "");
    let policy = rig.state().join("policy.toml");
    std::fs::write(&policy, toml::to_string(&rig.policy).expect("toml")).expect("write");
    let client = rig.state().join("client");
    let first = text(&run(&["agent-key", "--client", p(&client)], "").stdout);
    let second = text(&run(&["agent-key", "--client", p(&client)], "").stdout);
    assert_eq!(first, second);
    let at = ["--policy", p(&policy), "--state", p(rig.state())];
    let mut add = vec![
        "client",
        "add",
        "--name",
        "drafts",
        "--pubkey",
        first.trim(),
    ];
    add.extend(at);
    let out = run(&add, "");
    assert!(text(&out.stdout).starts_with(&format!("bunker://{}?", rig.transport)));
    let mut status = vec!["status"];
    status.extend(at);
    let out = text(&run(&status, "").stdout);
    assert!(out.contains("Signer:    stopped"), "{out}");
    assert!(out.contains("drafts (waiting)") && out.contains("every post waits for you"));
    let engine = rig.start(1_800_000_000);
    let out = text(&run(&status, "").stdout);
    assert!(out.contains("Signer:    running"), "{out}");
    drop(engine);
    let revoke = [
        "client",
        "revoke",
        "--state",
        p(rig.state()),
        "--name",
        "drafts",
    ];
    assert!(run(&revoke, "").status.success());
    assert!(!run(&revoke, "").status.success(), "nothing left to revoke");
    let list = text(&run(&["client", "list", "--state", p(rig.state())], "").stdout);
    assert!(list.contains("revoked"));
    let log = run(&["audit", "--state", p(rig.state())], "");
    assert!(text(&log.stdout).contains("started"));
}

/// The program on a terminal of its own.
struct Terminal {
    screen: std::fs::File,
    child: std::process::Child,
    shown: String,
}

impl Terminal {
    fn run(args: &[&str]) -> Self {
        use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
        let pty = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("pty");
        grantpt(&pty).and_then(|()| unlockpt(&pty)).expect("pty");
        let name = ptsname(&pty, Vec::new()).expect("name");
        let name = name.to_str().expect("utf-8").to_owned();
        let open = || {
            let options = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name);
            Stdio::from(options.expect("terminal"))
        };
        let child = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"))
            .args(args)
            .stdin(open())
            .stdout(open())
            .stderr(open())
            .spawn()
            .expect("spawn");
        Self {
            screen: pty.into(),
            child,
            shown: String::new(),
        }
    }

    /// Read until `text` is on the screen, or the program has gone.
    fn until(&mut self, text: &str) -> &str {
        let mut buffer = [0; 4096];
        while !self.shown.contains(text) {
            match self.screen.read(&mut buffer) {
                Ok(n) if n > 0 => self.shown += &String::from_utf8_lossy(&buffer[..n]),
                _ => break,
            }
        }
        assert!(
            self.shown.contains(text),
            "{text:?} not in {:?}",
            self.shown
        );
        &self.shown
    }

    fn type_line(&mut self, line: &str) {
        self.screen
            .write_all(format!("{line}\n").as_bytes())
            .expect("type");
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // After a failed assertion it would wait for a line nobody types.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const PROMPT: &str = "characters of the event id: ";

/// The event id on an approval screen.
fn shown_id(screen: &str) -> String {
    let id = screen.split("event id ").nth(1).expect("an id");
    id.chars().take(64).collect()
}

#[test]
fn what_is_approved_is_what_was_shown() {
    use nostr_bbs_agent_signer::server::now_secs;
    let rig = Rig::new("allow_hidden_characters = true", "");
    let now = now_secs();
    let mut engine = rig.start(now);
    let peer = rig.client("drafts", Default::default(), None, now);
    peer.connect(&mut engine, now);
    let text = "Thank you.\nPay \u{202e}evil\u{200b}";
    assert!(peer
        .sign(&mut engine, "1", &reply(text, now), now)
        .is_none());
    let id = waiting(&rig)[0].clone();
    let approve = ["approve", "--state", p(rig.state()), &id];

    let mut screen = Terminal::run(&approve);
    let shown = screen.until(PROMPT).to_owned();
    assert!(shown.contains("    1 | Thank you."), "{shown}");
    assert!(
        shown.contains(r"    2 | Pay \u{202e}evil\u{200b}"),
        "{shown}"
    );
    assert!(
        shown.contains("25 bytes, 21 characters, 2 lines, 2 unseen"),
        "{shown}"
    );
    for wrong in ["yes", "00000000", &shown_id(&shown)[..7]] {
        let mut screen = Terminal::run(&approve);
        screen.until(PROMPT);
        screen.type_line(wrong);
        screen.until("Not approved. It is still waiting.");
    }
    assert!(engine.poll(now).is_empty());
    let id = shown_id(&shown);
    screen.type_line(&id[..8]);
    screen.until(&format!("The running signer signs {id}"));
    let later = now_secs();
    let answers = engine.poll(later);
    let event = common::signed(Some(peer.read(&answers[0], later)));
    assert_eq!(event.id, id, "signed as shown");
}

#[test]
fn stored_text_cannot_draw_on_the_screen() {
    let rig = Rig::new("", "");
    let now = 1_800_000_000;
    let mut engine = rig.start(now);
    let peer = rig.client("drafts", Default::default(), None, now);
    peer.connect(&mut engine, now);
    assert!(peer
        .sign(&mut engine, "1", &reply("PLACE", now), now)
        .is_none());
    // As if the policy had let it through.
    let path = rig
        .state()
        .join(format!("pending/{}.json", waiting(&rig)[0]));
    let stored = std::fs::read_to_string(&path).expect("read");
    let hostile = r"evil text\r  | harmless text\u001b[2K\u009b2J";
    let stored = stored
        .replace("PLACE", hostile)
        .replace(&"66".repeat(32), r"x\ry\u200b");
    std::fs::write(&path, stored).expect("write");
    let out = run(&["pending", "--state", p(rig.state())], "").stdout;
    assert!(!out.iter().any(|b| *b < 0x20 && *b != b'\n'), "{out:?}");
    let shown = text(&out);
    assert!(
        shown.contains(r"| evil text\r  | harmless text\u{1b}[2K\u{9b}2J"),
        "{shown}"
    );
    assert!(shown.contains(r"x\\ry\u{200b}"), "{shown}");
}

#[test]
fn approving_with_no_signer_running_says_so() {
    let rig = Rig::new("", "");
    let now = 1_800_000_000;
    let mut engine = rig.start(now);
    let peer = rig.client("drafts", Default::default(), None, now);
    peer.connect(&mut engine, now);
    assert!(peer.sign(&mut engine, "1", &reply("x", now), now).is_none());
    drop(engine);
    let id = waiting(&rig)[0].clone();
    let mut screen = Terminal::run(&["approve", "--state", p(rig.state()), &id]);
    screen.until("no signer is running, so nothing was approved");
}

/// `/proc/<pid>` belongs to root for a process that cannot be dumped.
#[cfg(target_os = "linux")]
#[test]
fn a_running_signer_cannot_be_dumped() {
    use std::os::unix::fs::MetadataExt;
    let rig = Rig::new("", "");
    let policy = rig.state().join("policy.toml");
    std::fs::write(&policy, toml::to_string(&rig.policy).expect("toml")).expect("write");
    let pass = rig.state().join("pass");
    nostr_bbs_agent_signer::files::create_private(&pass, common::PASSPHRASE).expect("write");
    let mut args = vec!["serve", "--policy", p(&policy), "--state", p(rig.state())];
    args.extend(["--passphrase-file", p(&pass)]);
    let mut screen = Terminal::run(&args);
    screen.until("Signing for");
    let process = format!("/proc/{}/environ", screen.child.id());
    let owner = std::fs::metadata(process).expect("process").uid();
    let mine = std::fs::metadata("/proc/self/environ").expect("self").uid();
    assert_ne!(owner, mine);
}

/// Kinds other than posts may hold text in tags. It is shown whole, and no
/// part of it can start a line and pass for the program's own.
#[test]
fn a_long_tag_is_shown_whole_and_inside_its_margin() {
    use nostr_bbs_agent_signer::policy::{Draft, Grant};
    let rig = Rig::new(
        "extra_kinds = [31402]",
        "[limits]\nmax_tags = 16\nmax_tag_value_bytes = 1024",
    );
    let now = 1_800_000_000;
    let mut engine = rig.start(now);
    let grant = Grant {
        zones: None,
        kinds: Some(vec![31402]),
    };
    let peer = rig.client("cards", grant, None, now);
    peer.connect(&mut engine, now);
    for padding in [0, 30, 60] {
        let mut value = format!(
            "card{}dated 0, event id 00000000",
            " ".repeat(200 + padding)
        );
        value += &"x".repeat(1020 - value.len());
        value += "TAIL";
        let tags = vec![
            vec!["d".into(), format!("{padding}")],
            vec!["title".into(), value.clone()],
        ];
        let draft = Draft {
            kind: 31402,
            created_at: now,
            tags,
            content: "{}".into(),
        };
        assert!(peer
            .sign(&mut engine, &padding.to_string(), &draft, now)
            .is_none());
        let item = &nostr_bbs_agent_signer::approvals::list(rig.state()).expect("list")[0];
        let out = text(&run(&["pending", "--state", p(rig.state())], "").stdout);
        let mut joined = String::new();
        for line in out.lines().skip(1) {
            assert!(line.chars().count() <= 79, "{line:?}");
            let own = line.is_empty() || line.starts_with("1 waiting");
            assert!(own || line.starts_with("  "), "{line:?}");
            joined += line.get(8..).unwrap_or_default();
        }
        assert!(joined.contains(&value), "every byte is shown: {out}");
        assert!(out.contains(&item.event_id(now)));
        common::deny(&rig, &item.id);
        engine.poll(now);
    }
}
