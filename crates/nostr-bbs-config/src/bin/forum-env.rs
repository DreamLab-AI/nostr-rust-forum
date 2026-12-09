//! Print the `window.__ENV__` entries a validated `forum.toml` projects.
//!
//! Usage: `forum-env [forum.toml] [--script]`. Prints a JSON object, or with
//! `--script` an HTML `<script>` merging it into `window.__ENV__`. Exits 1,
//! printing nothing on stdout, if the file does not validate.

use std::path::PathBuf;

fn main() {
    let mut path = PathBuf::from("forum.toml");
    let mut script = false;
    for arg in std::env::args_os().skip(1) {
        if arg == "--script" {
            script = true;
        } else {
            path = PathBuf::from(arg);
        }
    }
    let cfg = match nostr_bbs_config::load_from_path(&path) {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("invalid {}: {error}", path.display());
            std::process::exit(1);
        }
    };
    let out = if script {
        nostr_bbs_config::client_env::to_script(&cfg)
    } else {
        nostr_bbs_config::client_env::to_json(&cfg)
    };
    match out {
        Ok(text) => println!("{text}"),
        Err(error) => {
            eprintln!("invalid {}: {error}", path.display());
            std::process::exit(1);
        }
    }
}
