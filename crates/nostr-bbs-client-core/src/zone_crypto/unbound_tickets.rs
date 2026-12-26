//! Epoch tickets kept until the relay names their signer (ADR-2028, KF-34).
//!
//! A ticket is accepted only from the group key the relay binds to a zone. One
//! signed by a key bound to no zone may be a forgery, which anyone can address
//! to a member, or genuine and early: the zone is hidden from the relay's
//! information document, the document was cached, or the binding was published
//! after the ticket. Waiting for it on the relay is not enough: once a device
//! has finished its first walk, later sessions stop paging before they reach an
//! old ticket.
//!
//! So the wrap itself is kept on the device, still encrypted, and judged again
//! at the next sign-in by the same code as any delivered wrap. Nothing here
//! decides whether a ticket is genuine.
//!
//! Because forgeries are free, the list is bounded, and what is dropped when it
//! is full is chosen so that a flood pays for itself: see [`hold`].

use nostr_bbs_core::NostrEvent;

use super::key_owner::Owner;

/// Most tickets kept per identity.
pub const MAX_HELD_TICKETS: usize = 64;

/// Largest wrap kept, in bytes of its content. A real ticket's is under 4 KiB.
pub const MAX_HELD_WRAP_BYTES: usize = 16 * 1024;

/// Prefix of the `zone_kv` ids of the held lists.
pub const KV_UNBOUND_TICKETS: &str = "unbound_tickets:v1:";

/// `zone_kv` id of `owner`'s held tickets.
pub fn held_tickets_id(owner: &Owner) -> String {
    format!("{KV_UNBOUND_TICKETS}{owner}")
}

/// A ticket whose signer no binding named when it was read.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct HeldTicket {
    /// The key that signed the ticket.
    pub group: String,
    /// The epoch it names.
    pub epoch: u32,
    /// The gift wrap as the relay delivered it.
    pub wrap: NostrEvent,
}

/// The held tickets to judge again at sign-in. With `ZONE_GROUPS_ENABLED` off
/// there are none, and `stored` (the read of the device's list) does not run.
pub async fn to_replay(
    stored: impl std::future::Future<Output = Option<Vec<HeldTicket>>>,
) -> Vec<HeldTicket> {
    if super::tickets::zone_groups_enabled() {
        stored.await.unwrap_or_default()
    } else {
        Vec::new()
    }
}

/// Add `ticket`, unless its wrap is listed already or is too large. Returns
/// whether the list changed.
///
/// Beyond [`MAX_HELD_TICKETS`], the signer with the most entries loses one, its
/// lowest epoch; between signers with equally many, the one listed last. So one
/// forging key can only displace its own tickets, and many of them can cut a
/// signer already listed to its newest epoch but not remove it. A flood from
/// many keys that arrives before the genuine ticket can still keep it out.
pub fn hold(list: &mut Vec<HeldTicket>, ticket: HeldTicket) -> bool {
    if ticket.wrap.content.len() > MAX_HELD_WRAP_BYTES
        || list.iter().any(|h| h.wrap.id == ticket.wrap.id)
    {
        return false;
    }
    let id = ticket.wrap.id.clone();
    list.push(ticket);
    while list.len() > MAX_HELD_TICKETS {
        let Some(i) = to_drop(list) else { break };
        list.remove(i);
    }
    list.iter().any(|h| h.wrap.id == id)
}

/// The entry [`hold`] drops from an over-full list.
fn to_drop(list: &[HeldTicket]) -> Option<usize> {
    let mut signers: Vec<(&str, usize)> = Vec::new();
    for h in list {
        match signers.iter_mut().find(|(g, _)| *g == h.group) {
            Some((_, n)) => *n += 1,
            None => signers.push((&h.group, 1)),
        }
    }
    // `max_by_key` keeps the last of equals: the signer listed last.
    let (group, _) = signers.into_iter().max_by_key(|(_, n)| *n)?;
    (0..list.len())
        .filter(|i| list[*i].group == group)
        .min_by_key(|i| list[*i].epoch)
}

/// Remove the ticket carried by wrap `wrap_id`, once it is settled. Returns
/// whether it was there.
pub fn release(list: &mut Vec<HeldTicket>, wrap_id: &str) -> bool {
    let n = list.len();
    list.retain(|h| h.wrap.id != wrap_id);
    list.len() != n
}

#[cfg(test)]
mod tests {
    use super::super::tickets::{
        build_ticket, open_ticket, ticket_verdict, wrap_ticket, TicketVerdict, ZoneGroupBindings,
    };
    use super::*;
    use nostr_bbs_core::keys::generate_keypair;
    use nostr_bbs_core::signer::{PrfSigner, Signer};

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("test future parked"),
        }
    }

    fn signer() -> PrfSigner {
        PrfSigner::new(generate_keypair().unwrap())
    }

    fn held(group: &str, epoch: u32, n: usize) -> HeldTicket {
        HeldTicket {
            group: group.to_string(),
            epoch,
            wrap: NostrEvent {
                id: format!("{group}-{n}"),
                pubkey: String::new(),
                created_at: 1,
                kind: 1059,
                tags: vec![],
                content: "c".into(),
                sig: String::new(),
            },
        }
    }

    fn bindings(zone: &str, group: &str) -> ZoneGroupBindings {
        ZoneGroupBindings::from_nip11(&serde_json::json!({
            "nostr_bbs": { "zone_groups": { zone: group } }
        }))
    }

    /// One session of a member's device: judge `wraps` with `bindings`, keeping
    /// and releasing as `ZoneKeyStore::process_ticket` does. The zones opened.
    fn session(
        device: &mut String,
        member: &PrfSigner,
        wraps: &[NostrEvent],
        bindings: &ZoneGroupBindings,
    ) -> Vec<(String, u32)> {
        let mut list: Vec<HeldTicket> = serde_json::from_str(device).unwrap();
        let mut opened = Vec::new();
        for wrap in wraps {
            let ticket = block_on(open_ticket(wrap, None, member));
            match ticket_verdict(ticket, member.public_key(), Some(bindings), 9) {
                TicketVerdict::Unbound { group, epoch } => {
                    hold(
                        &mut list,
                        HeldTicket {
                            group,
                            epoch,
                            wrap: wrap.clone(),
                        },
                    );
                }
                TicketVerdict::Accept(key) => {
                    release(&mut list, &wrap.id);
                    opened.push((key.zone.clone(), key.epoch));
                }
                other => panic!("{other:?}"),
            }
        }
        *device = serde_json::to_string(&list).unwrap();
        opened
    }

    fn kept_wraps(device: &str) -> Vec<NostrEvent> {
        serde_json::from_str::<Vec<HeldTicket>>(device)
            .unwrap()
            .into_iter()
            .map(|h| h.wrap)
            .collect()
    }

    /// KF-34: the relay delivers the ticket once, before its binding shows;
    /// the next session is warm and never delivers it again.
    #[test]
    fn a_ticket_read_before_its_binding_opens_in_a_later_warm_session() {
        let (group, forger, member) = (signer(), signer(), signer());
        let ticket = |by: &PrfSigner| {
            let sk = hex::encode(generate_keypair().unwrap().secret.as_bytes());
            let t = block_on(build_ticket(by, member.public_key(), 3, &sk, 5)).unwrap();
            block_on(wrap_ticket(by, member.public_key(), &t, 5)).unwrap()
        };
        let (genuine, forged) = (ticket(&group), ticket(&forger));
        let mut device = "[]".to_string();

        let none = ZoneGroupBindings::default();
        let first = session(
            &mut device,
            &member,
            &[genuine.clone(), forged.clone()],
            &none,
        );
        assert_eq!(first, []);
        // Nothing readable is kept: the wraps are as delivered.
        assert!(!device.contains("epoch_sk"));

        // Delivered by nobody: read back from the device.
        let bound = bindings("members", group.public_key());
        let kept = kept_wraps(&device);
        let second = session(&mut device, &member, &kept, &bound);
        assert_eq!(second, [("members".to_string(), 3)]);
        let left: Vec<String> = kept_wraps(&device).into_iter().map(|w| w.id).collect();
        assert_eq!(left, [forged.id], "the forgery still opens nothing");
    }

    #[test]
    fn a_wrap_is_listed_once_and_released_once() {
        let mut list = Vec::new();
        assert!(hold(&mut list, held("g", 1, 0)));
        assert!(!hold(&mut list, held("g", 1, 0)));
        assert_eq!(list.len(), 1);
        assert!(release(&mut list, "g-0"));
        assert!(!release(&mut list, "g-0"));
        let mut huge = held("g", 1, 1);
        huge.wrap.content = "x".repeat(MAX_HELD_WRAP_BYTES + 1);
        assert!(!hold(&mut list, huge));
        assert!(list.is_empty());
    }

    #[test]
    fn one_forger_displaces_only_its_own_tickets() {
        let mut list = Vec::new();
        hold(&mut list, held("genuine", 7, 0));
        for n in 0..500 {
            hold(&mut list, held("forger", 9, n));
        }
        assert_eq!(list.len(), MAX_HELD_TICKETS);
        assert_eq!(list[0].wrap.id, "genuine-0");
        // And a genuine ticket arriving after the flood is kept.
        assert!(hold(&mut list, held("genuine2", 1, 0)));
        assert_eq!(list.len(), MAX_HELD_TICKETS);
    }

    #[test]
    fn many_forgers_do_not_displace_a_signer_already_listed() {
        let mut list = Vec::new();
        hold(&mut list, held("genuine", 7, 0));
        for n in 0..500 {
            hold(&mut list, held(&format!("forger{n}"), 9, 0));
        }
        assert_eq!(list.len(), MAX_HELD_TICKETS);
        assert!(list.iter().any(|h| h.wrap.id == "genuine-0"));
    }

    #[test]
    fn a_signer_over_the_cap_keeps_its_newest_epochs() {
        let mut list = Vec::new();
        for epoch in (1..=70).rev() {
            hold(&mut list, held("genuine", epoch, epoch as usize));
        }
        let mut epochs: Vec<u32> = list.iter().map(|h| h.epoch).collect();
        epochs.sort_unstable();
        assert_eq!(epochs, (7..=70).collect::<Vec<_>>());
    }

    #[test]
    fn held_tickets_are_not_even_read_with_the_feature_off() {
        let stored = || async { Some(vec![held("g", 1, 1)]) };
        let unread = async { panic!("read with the feature off") };
        assert!(block_on(to_replay(unread)).is_empty());
        super::super::tickets::with_zone_groups_on(|| {
            assert_eq!(block_on(to_replay(stored())).len(), 1);
            assert!(block_on(to_replay(async { None })).is_empty());
        });
    }
}
