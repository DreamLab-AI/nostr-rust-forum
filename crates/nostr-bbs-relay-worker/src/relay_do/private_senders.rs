//! Who may send a private message (ADR-2058): members, admins of the
//! configuration, and the services the operator has configured.
//!
//! A gift wrap (kind 1059) is signed by a one-time key, so the connection that
//! brings it says who sends it. The older kinds (4, 13, 14) are held to the same
//! rule, whoever signed them.
//!
//! A wrap for nobody but configured recipients (`[[ingress]]`, ADR-2022) is taken
//! from anyone: that is how a website's forms reach their operator.
//!
//! Who may receive one is decided by `recipient_keys`, and a sanction by
//! `sanctions`. Both hold as well.

use nostr_bbs_config::ingress::{is_ingress_recipient, IngressRecipient};
use nostr_bbs_core::admin_standing::LOOKUP_FAILED_REASON;
use nostr_bbs_core::event::NostrEvent;

use super::nip42::{is_correspondence_kind, write_auth_ok, AuthMode};
use super::nip_handlers::GIFT_WRAP_KIND;
use super::sanctions::{self, Standings};
use super::NostrRelayDO;
use crate::trust::{self, DeviceLink, LookupFailed};

/// The refusal to anybody else who is signed in. The clients take "not
/// whitelisted" for a recipient who is no member, so it does not say that.
pub(crate) const MEMBERS_ONLY: &str =
    "restricted: only members can send private messages to members";

/// What [`refusal`] asks of the relay.
pub(crate) trait Senders {
    /// Whether the key is an admin's of the configuration.
    fn is_configured_admin(&self, key: &str) -> bool;
    /// Whether the key is a member's whose membership has not run out.
    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed>;
    /// Whose device key it is or, once revoked, was, looked up now.
    async fn device(&self, key: &str) -> Result<Option<DeviceLink>, LookupFailed>;
}

/// Whether every recipient `event` names is a configured one, and it names one.
/// Whoever is named may read it, so one member among them is enough to ask.
fn only_for_ingress(event: &NostrEvent, ingress: &[IngressRecipient]) -> bool {
    let mut named = event
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == "p"))
        .peekable();
    named.peek().is_some()
        && named.all(|tag| {
            tag.get(1)
                .is_some_and(|key| is_ingress_recipient(ingress, key))
        })
}

/// Why `event` is refused to whoever is `signed_in` on the connection that
/// brings it, if it is a private message and they may not send one.
async fn refusal<S: Senders>(
    relay: &S,
    event: &NostrEvent,
    signed_in: Option<&str>,
    ingress: &[IngressRecipient],
) -> Option<&'static str> {
    if !is_correspondence_kind(event.kind)
        || (event.kind == GIFT_WRAP_KIND && only_for_ingress(event, ingress))
    {
        return None;
    }
    // With `AUTH_MODE=allowlist` a connection may send without signing in, but
    // nobody can say who sends this then.
    let Some(key) = signed_in else {
        return write_auth_ok(AuthMode::Nip42, false).err();
    };
    if relay.is_configured_admin(key) || is_ingress_recipient(ingress, key) {
        return None;
    }
    let sends = match relay.is_member(key).await {
        Ok(false) => match relay.device(key).await {
            Ok(Some(device)) if !device.is_revoked() => relay.is_member(&device.owner_pubkey).await,
            Ok(_) => Ok(false),
            Err(failed) => Err(failed),
        },
        known => known,
    };
    match sends {
        Ok(true) => None,
        Ok(false) => Some(MEMBERS_ONLY),
        Err(LookupFailed) => Some(LOOKUP_FAILED_REASON),
    }
}

impl Senders for NostrRelayDO {
    fn is_configured_admin(&self, key: &str) -> bool {
        self.env
            .var(nostr_bbs_core::ADMIN_PUBKEYS_VAR)
            .is_ok_and(|admins| nostr_bbs_core::is_static_admin(key, &admins.to_string()))
    }

    async fn is_member(&self, key: &str) -> Result<bool, LookupFailed> {
        self.whitelist_lookup(key).await.or(Err(LookupFailed))
    }

    async fn device(&self, key: &str) -> Result<Option<DeviceLink>, LookupFailed> {
        trust::device_link_if_enabled(key, &self.env).await
    }
}

/// Why `event` is refused because of who sends it: they may not send a private
/// message, or there is a sanction on them or on its `author`. Both judge the same
/// `signed_in`.
pub(crate) async fn sender_refusal<S: Senders + Standings>(
    relay: &S,
    event: &NostrEvent,
    signed_in: Option<&str>,
    ingress: &[IngressRecipient],
    author: &[&str],
) -> Option<&'static str> {
    match refusal(relay, event, signed_in, ingress).await {
        None => sanctions::refusal(relay, event, signed_in, author).await,
        refused => refused,
    }
}

#[cfg(test)]
#[path = "private_senders_tests.rs"]
mod tests;
