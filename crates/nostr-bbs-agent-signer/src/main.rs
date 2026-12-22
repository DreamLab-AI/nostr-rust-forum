//! `nostr-bbs-agent-signer`: the operator's and the agent's commands.
//!
//! The operator runs `init`, `serve`, `status`, `audit`, `pending`, `approve`,
//! `deny` and `client`. The agent runs `agent-key`, `connect` and `post`, and
//! none of those can reach the agent's signing key. See the crate README.

#[cfg(not(target_arch = "wasm32"))]
mod cli;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    cli::main()
}

#[cfg(target_arch = "wasm32")]
fn main() {}
