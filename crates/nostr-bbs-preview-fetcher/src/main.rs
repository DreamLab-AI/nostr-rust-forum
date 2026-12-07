//! `nostr-bbs-preview-fetcher`: link-preview metadata for the forum's preview
//! Worker, fetched from an isolated host.
//!
//! keygen PATH   create the service secret (0600) and print its public key
//! pubkey PATH   print the public key of an existing secret
//! run           serve; configuration from the environment:
//!               PREVIEW_RELAY_URL     wss:// relay both sides use
//!               PREVIEW_WORKER_PUBKEY the Worker's service key (64 hex), the only
//!                                     signer answered and the only reply recipient
//!               PREVIEW_KEY_FILE      the fetcher's secret, default
//!                                     $CREDENTIALS_DIRECTORY/key (systemd LoadCredential)

mod fetch;
mod key;
mod meta;
mod policy;
mod relay;
mod service;

use std::path::Path;
use std::process::ExitCode;

fn config(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn serve() -> Result<(), String> {
    let relay = config("PREVIEW_RELAY_URL")?;
    if !relay.starts_with("wss://") {
        return Err("PREVIEW_RELAY_URL must be wss://".into());
    }
    let worker = config("PREVIEW_WORKER_PUBKEY")?.trim().to_ascii_lowercase();
    if worker.len() != 64 || !worker.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("PREVIEW_WORKER_PUBKEY must be 64 hex characters".into());
    }
    let key_path = std::env::var("PREVIEW_KEY_FILE")
        .or_else(|_| config("CREDENTIALS_DIRECTORY").map(|d| format!("{d}/key")))?;
    let me = key::Identity::load(Path::new(&key_path))?;
    if me.pubkey() == worker {
        return Err("the Worker key and the fetcher key must differ".into());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(relay::run(relay, me, worker))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", path] => {
            key::Identity::generate(Path::new(path)).map(|id| println!("{}", id.pubkey()))
        }
        ["pubkey", path] => {
            key::Identity::load(Path::new(path)).map(|id| println!("{}", id.pubkey()))
        }
        ["run"] => serve(),
        _ => Err("usage: nostr-bbs-preview-fetcher keygen PATH | pubkey PATH | run".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nostr-bbs-preview-fetcher: {e}");
            ExitCode::FAILURE
        }
    }
}
