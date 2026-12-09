//! The `forum-env` command: what the deploy pipeline injects.

use std::process::Command;

const NODE: &str = "did:nostr:79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn run(extra: &str, args: &[&str]) -> (i32, String, String) {
    let base = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../forum.example.toml"),
    )
    .unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "forum-env-{}-{}",
        std::process::id(),
        extra.len()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("forum.toml");
    std::fs::write(&path, format!("{base}\n{extra}")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_forum-env"))
        .arg(&path)
        .args(args)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_configured_node_is_printed_for_injection() {
    let section = format!("[stratum]\norigin = \"https://stratum.example\"\nnode = \"{NODE}\"\n");
    let (code, out, err) = run(&section, &[]);
    assert_eq!(code, 0, "{err}");
    let json: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(json["STRATUM_ORIGIN"], "https://stratum.example");
    assert_eq!(json["STRATUM_NODE"], NODE);
    let (code, out, _) = run(&section, &["--script"]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("<script>window.__ENV__=Object.assign("),
        "{out}"
    );
}

#[test]
fn no_node_prints_an_empty_object() {
    let (code, out, _) = run("", &[]);
    assert_eq!((code, out.trim()), (0, "{}"));
}

#[test]
fn an_invalid_section_prints_nothing_and_fails() {
    let (code, out, err) = run("[stratum]\norigin = \"https://stratum.example/\"\n", &[]);
    assert_eq!(code, 1);
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("stratum"), "{err}");
}
