//! `nostr-bbs-emoji-gen` binary: read an extracted `emojibase-data` package
//! and write the forum client's emoji catalogue. See the library docs and
//! `scripts/gen-emoji-catalogue.sh`.
//!
//! ```text
//! nostr-bbs-emoji-gen <emojibase-package-dir> <source-label> <max-version> <out.json>
//! ```
//!
//! The binary is native-only; on wasm32 it compiles to an empty `main` so the
//! workspace-wide wasm32 check still covers the library.

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(summary) => {
            println!("{summary}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nostr-bbs-emoji-gen: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn run() -> Result<String, Box<dyn std::error::Error>> {
    use nostr_bbs_emoji_gen::{build, to_compact_string, Messages, Record, ShortcodeMap};
    use std::path::Path;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [pkg, source, max_version, out] = args.as_slice() else {
        return Err(
            "usage: nostr-bbs-emoji-gen <emojibase-package-dir> <source-label> <max-version> <out.json>"
                .into(),
        );
    };
    let en = Path::new(pkg).join("en");
    let read = |p: &Path| -> Result<String, Box<dyn std::error::Error>> {
        std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()).into())
    };

    let records: Vec<Record> = serde_json::from_str(&read(&en.join("data.json"))?)?;
    let messages: Messages = serde_json::from_str(&read(&en.join("messages.json"))?)?;
    // emojibase's own preset first (covers every emoji), then GitHub's, which
    // adds the codes chat users type from habit (`:+1:`, `:joy:`, `:tada:`).
    let emojibase: ShortcodeMap =
        serde_json::from_str(&read(&en.join("shortcodes/emojibase.json"))?)?;
    let github: ShortcodeMap = serde_json::from_str(&read(&en.join("shortcodes/github.json"))?)?;

    let catalogue = build(
        &records,
        &messages,
        &[&emojibase, &github],
        source,
        max_version,
    )?;
    let text = to_compact_string(&catalogue);
    std::fs::write(out, &text)?;
    let rows = catalogue["e"].as_array().map(Vec::len).unwrap_or(0);
    Ok(format!("wrote {out}: {rows} emoji, {} bytes", text.len()))
}

#[cfg(target_arch = "wasm32")]
fn main() {}
