//! The program itself, run without a terminal, as an agent would run it.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::{support, topic, Rig};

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
    let secret = nostr::key::Keys::generate().secret_key().to_secret_hex();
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
