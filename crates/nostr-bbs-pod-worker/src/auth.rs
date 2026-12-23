//! NIP-98 verification wrapper for the pod worker.
//!
//! Delegates to `nostr_bbs_rate_limit::verify_nip98_at` for cryptographic
//! verification AND D1-backed atomic replay protection. The token's clock is
//! checked against the time the request ARRIVED, not the time its body
//! finished arriving, so a slow upload is not refused for its transfer time;
//! the transfer itself is capped at `nostr_bbs_rate_limit::MAX_TRANSFER_SECS`.

use nostr_bbs_core::nip98::{Nip98Error, Nip98Token};
use worker::Env;

/// D1 binding name for the replay store.
const REPLAY_DB: &str = "REPLAY_DB";

/// Verify the NIP-98 `Authorization` header with D1-backed atomic replay
/// protection; `arrival_secs` is the worker clock read before the body.
pub async fn verify_nip98_replay(
    auth_header: &str,
    expected_url: &str,
    expected_method: &str,
    body: Option<&[u8]>,
    arrival_secs: u64,
    env: &Env,
) -> Result<Nip98Token, Nip98Error> {
    nostr_bbs_rate_limit::verify_nip98_at(
        auth_header,
        expected_url,
        expected_method,
        body,
        arrival_secs,
        env,
        REPLAY_DB,
    )
    .await
}
