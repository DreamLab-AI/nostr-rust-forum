//! A NIP-46 remote signer for a forum agent.
//!
//! An agent that drafts posts should not hold the key that signs them. This
//! crate keeps the key in a separate process and signs only what a written
//! policy allows. The agent sends a draft over a relay with the standard
//! remote-signing protocol (NIP-46), and gets back a signed event or a refusal
//! with a reason.
//!
//! # What it enforces
//!
//! - **An allow list.** [`policy::Policy`] names the kinds, channels, threads
//!   and relays. Anything else is refused, including every method except
//!   `connect`, `ping`, `get_public_key`, `switch_relays`, `logout` and
//!   `sign_event`. There is no key export, and no `nip04_*` or `nip44_*`: no
//!   setting turns them on, because they would let a client read the agent's
//!   private messages. Governance decisions (kind 31403) are never signed.
//! - **The owner's approval**, unless the policy says `automatic`. The owner
//!   sees the exact event, with every character that cannot be seen written
//!   out ([`show`]), and types the start of its id. Only that event is signed,
//!   within a quarter of an hour, by the signer that was running then. A denied
//!   draft stays denied for a day.
//! - **Text a person can see.** Control characters are refused, and invisible
//!   ones unless the policy allows them.
//! - **Known clients only.** Each has its own key, on a list, and connects once
//!   with a secret that works once and only for an hour. Revoking one drops
//!   its waiting requests and takes effect at its next one.
//! - **Files nobody else can write.** The policy, keys, client list, queue and
//!   log are checked before use ([`files`]), and the program refuses to run as
//!   root.
//! - **Its own event id.** The id is computed from the canonical form. An id
//!   the client sends is compared and never used.
//! - **Limits** on size, mentions, time and rate, and no second signature for
//!   the same draft.
//! - **A log line on disk before a signature leaves**, in [`audit`].
//!
//! # What it cannot do
//!
//! It does not protect the key from root, or from another process that runs as
//! the same user: such a process can approve requests and rewrite the log. The
//! operating system user is the boundary. The program checks owners and mode
//! bits, and cannot see who may become that user through `sudo` or a shared
//! password. It cannot judge whether an allowed post is true or kind.
//! Run it as a user the agents cannot become, and keep approval manual until
//! the drafts have earned trust.
//!
//! # Where the cryptography is
//!
//! None of it is here. Event ids and BIP-340 signatures are `nostr-bbs-core`
//! over `k256` and `sha2`; NIP-44 and NIP-49 are the `nostr` crate.
//!
//! # Example
//!
//! ```
//! use nostr_bbs_agent_signer::policy::{Draft, Grant, Policy};
//!
//! let policy = Policy::parse(&format!(
//!     r#"
//!     version = 1
//!     agent_pubkey = "{}"
//!     transport_relays = ["wss://relay.example"]
//!
//!     [[zone]]
//!     name = "support"
//!     channel = "{}"
//!     "#,
//!     "aa".repeat(32),
//!     "11".repeat(32),
//! ))?;
//! let profile = Draft {
//!     kind: 0,
//!     created_at: 1_800_000_000,
//!     tags: vec![],
//!     content: "{}".into(),
//! };
//! let refusal = policy
//!     .evaluate(&profile, &Grant::default(), 1_800_000_000)
//!     .unwrap_err();
//! assert_eq!(refusal.code, "kind_not_allowed");
//! # Ok::<(), nostr_bbs_agent_signer::Error>(())
//! ```
//!
//! The crate is native and Unix only. On wasm32 it is empty.
#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod approvals;
pub mod audit;
pub mod client;
pub mod clients;
pub mod draft;
pub mod engine;
pub mod files;
pub mod keys;
pub mod policy;
pub mod protocol;
mod relay;
pub mod server;
pub mod show;

use std::path::Path;

/// Anything that can go wrong outside a policy decision. No variant ever holds
/// key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A file operation failed.
    #[error("{0}")]
    Io(String),
    /// A file, argument or message is not acceptable.
    #[error("{0}")]
    Invalid(String),
    /// A key is missing, locked or unusable.
    #[error("{0}")]
    Key(String),
    /// A relay could not be used.
    #[error("{0}")]
    Network(String),
    /// The signer said no.
    #[error("the signer refused: {0}")]
    Refused(String),
}

impl Error {
    pub(crate) fn io(verb: &str, path: &Path, e: std::io::Error) -> Self {
        Self::Io(format!("could not {verb} {}: {e}", path.display()))
    }
}
