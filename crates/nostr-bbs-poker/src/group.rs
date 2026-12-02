//! Group money tables: three or more members, no-limit, dealt by the house
//! with no seat of its own (forum ADR-2041, slice 2).
//!
//! A heads-up hand owes one transfer, the hero's stack delta
//! ([`crate::rules::settlement`]). A group hand can leave several losers and
//! several winners, so it owes a *set* of transfers. Everything in that set
//! is fixed by the verified replay, so every player computes the same one
//! and none of it is taken on the house's word:
//!
//! - **Seat order** is the members' pubkeys sorted ascending
//!   ([`seat_order`]). The house knows its secret and every nonce before it
//!   deals; letting it order the seats would let it try orderings until the
//!   seed favoured someone. Sorted order leaves it nothing to choose.
//! - **The button** is drawn from the seed ([`button_of`]), so no seat holds
//!   it by sort position.
//! - **The transfers** match losers to winners in seat order
//!   ([`transfers`]): at most `seats − 1` of them, each from one loser to one
//!   winner.
//! - **Each transfer carries two memos**: `hand:<root>` as before, and
//!   `from:<payer pubkey>` ([`from_memo`]). A transfer pays one recipient, so
//!   the recipient comes from the output; the `from:` memo says whose debt it
//!   clears. Without it, two losers owing one winner under one root could
//!   not be told apart, and one payment could clear both debts.
//!
//! - **Every seat is signed for, and its nonce comes from that signature.**
//!   Each member signs a join proof ([`SignedJoin`], a Nostr event of kind
//!   [`JOIN_PROOF_KIND`] whose content is the table's commitment) and its
//!   nonce *is* the hash of that signature ([`nonce_of`]); `Done` carries
//!   every seat's proof. A BIP-340 signature is unpredictable to anyone
//!   without the key, so the house cannot choose a nonce, add one, or put
//!   another key in a seat after the deal: a different key's proof gives a
//!   different nonce, so a different seed, so a different deck, and the hand
//!   no longer replays.
//!
//! [`bind_group`] holds a house's `Done` for a group hand to all of this and
//! to what the member agreed to, and returns what the member pays and is
//! paid.
//!
//! What no check here can rule out: the house holds every hand and sees
//! every card (forum ADR-2020), so a seat whose key the house itself
//! controls plays with the house's knowledge. Members choose whom they sit
//! with; the house cannot sit anyone in a seat without that key's own
//! signature.

use serde::{Deserialize, Serialize};

use crate::engine::Hand;
use crate::fair;
use crate::rules::{HandRecord, Variant};

/// The fewest members a group table deals to.
pub const MIN_SEATS: u32 = 3;
/// The most members a group table can seat (the engine's limit).
pub const MAX_SEATS: u32 = 9;
/// The memo prefix naming whose debt a group transfer pays: `from:<pubkey>`.
pub const FROM_PREFIX: &str = "from:";
/// The kind of a member's signed join proof (an ephemeral kind, never
/// published to a relay on its own: it travels inside the gift-wrapped
/// `Join` and `Done`).
pub const JOIN_PROOF_KIND: u64 = 20780;

/// A member's signed join proof: a Nostr event (NIP-01 shape, so the
/// forum's event type reads and writes it unchanged) of kind
/// [`JOIN_PROOF_KIND`] whose content is [`join_proof_content`], the table's
/// commitment. The member's nonce for the table is [`nonce_of`] the proof.
/// Its signature is checked by the caller's Nostr library; this crate checks
/// what it says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedJoin {
    /// The event id, 64 hex.
    pub id: String,
    /// The member's pubkey, 64 hex.
    pub pubkey: String,
    /// Unix seconds.
    pub created_at: u64,
    /// [`JOIN_PROOF_KIND`].
    pub kind: u64,
    /// Tags (the house's pubkey as a `p` tag).
    pub tags: Vec<Vec<String>>,
    /// `<commit>:<nonce>`.
    pub content: String,
    /// The Schnorr signature, 128 hex.
    pub sig: String,
}

/// What a member signs to join group table `commit`: the commitment itself.
pub fn join_proof_content(commit: &str) -> String {
    commit.to_string()
}

/// The nonce a join proof fixes: SHA-256 of its signature's hex text, as 64
/// lowercase hex. Nobody without the member's key can predict it, and the
/// member cannot usefully choose it (the house's secret is unknown to them).
///
/// Only a signature written in canonical lowercase hex fixes a nonce
/// ([`sig_is_canonical`]): signature checks decode hex in either case, so
/// without that rule whoever relays a proof could recase its signature and
/// so change the nonce without breaking the signature.
pub fn nonce_of(proof: &SignedJoin) -> String {
    fair::commit(&proof.sig)
}

/// Whether a proof's signature is 128 lowercase hex, the one spelling that
/// fixes its nonce.
pub fn sig_is_canonical(proof: &SignedJoin) -> bool {
    proof.sig.len() == 128
        && proof
            .sig
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `proof` is `member`'s join of table `commit` and `nonce` is the
/// nonce it fixes, as far as its content goes (the caller checks its
/// signature).
pub fn proof_says(proof: &SignedJoin, member: &str, commit: &str, nonce: &str) -> bool {
    proof.kind == JOIN_PROOF_KIND
        && proof.pubkey == member
        && proof.content == join_proof_content(commit)
        && sig_is_canonical(proof)
        && fair::is_hex64(nonce)
        && nonce == nonce_of(proof)
}

/// One transfer a group hand owes, by seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    /// The paying seat (a loser).
    pub from: u32,
    /// The paid seat (a winner).
    pub to: u32,
    /// Base units, never zero.
    pub amount: u64,
}

/// Why a group hand's transfers cannot be derived.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    /// The hand is still being played.
    #[error("the hand is not over")]
    NotOver,
    /// The start and end stacks do not describe the same seats.
    #[error("the start and end stacks name different seats")]
    Seats,
    /// Chips appeared or vanished: the stacks do not sum to what was bought in.
    #[error("the stacks do not sum to what was bought in")]
    NotConserved,
    /// A seat lost more than it sat with.
    #[error("seat {0} lost more than its buy-in")]
    ExceedsBuyin(u32),
}

/// The seat order of a group hand: the members' pubkeys sorted ascending,
/// or `None` if two are the same.
pub fn seat_order(members: &[String]) -> Option<Vec<String>> {
    let mut v = members.to_vec();
    v.sort();
    let unique = v.windows(2).all(|w| w[0] != w[1]);
    unique.then_some(v)
}

/// The button seat of a group hand of `seats` seats dealt from `seed_hex`:
/// the seed's first eight hex digits as a number, modulo the seat count.
/// `0` for a seed that is not hex or a seat count of zero.
pub fn button_of(seed_hex: &str, seats: u32) -> u32 {
    if seats == 0 {
        return 0;
    }
    seed_hex
        .get(..8)
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .map_or(0, |n| n % seats)
}

/// The transfers a finished group hand owes, from each seat's stack at the
/// start (`start`) and the end (`end`).
///
/// Losers (end below start) and winners (end above start) are each taken in
/// seat order. The first loser pays the first winner until one of them is
/// settled, then the next of whichever was settled steps up, and so on. The
/// result is deterministic, sums to every loss and every gain, and has at
/// most `seats − 1` transfers.
///
/// # Errors
///
/// A [`GroupError`] when the stacks are not one hand's: different lengths,
/// chips not conserved, or a loss beyond the start stack.
///
/// ```
/// use nostr_bbs_poker::group::{transfers, Transfer};
/// // seat 0 lost 300, seat 1 won 100, seat 2 won 200
/// let t = transfers(&[1000, 1000, 1000], &[700, 1100, 1200]).unwrap();
/// assert_eq!(t, vec![
///     Transfer { from: 0, to: 1, amount: 100 },
///     Transfer { from: 0, to: 2, amount: 200 },
/// ]);
/// ```
pub fn transfers(start: &[u64], end: &[u64]) -> Result<Vec<Transfer>, GroupError> {
    if start.len() != end.len() || start.is_empty() {
        return Err(GroupError::Seats);
    }
    let total = |v: &[u64]| v.iter().map(|&x| u128::from(x)).sum::<u128>();
    if total(start) != total(end) {
        return Err(GroupError::NotConserved);
    }
    // (seat, units still to settle)
    let mut losers: Vec<(u32, u64)> = Vec::new();
    let mut winners: Vec<(u32, u64)> = Vec::new();
    for (i, (&s, &e)) in start.iter().zip(end).enumerate() {
        let seat = i as u32;
        if e < s {
            losers.push((seat, s - e));
        } else if e > s {
            winners.push((seat, e - s));
        }
    }
    let mut out = Vec::new();
    let (mut li, mut wi) = (0, 0);
    while li < losers.len() && wi < winners.len() {
        let pay = losers[li].1.min(winners[wi].1);
        out.push(Transfer {
            from: losers[li].0,
            to: winners[wi].0,
            amount: pay,
        });
        losers[li].1 -= pay;
        winners[wi].1 -= pay;
        if losers[li].1 == 0 {
            li += 1;
        }
        if winners[wi].1 == 0 {
            wi += 1;
        }
    }
    // conservation makes both lists run out together
    debug_assert!(li == losers.len() && wi == winners.len());
    Ok(out)
}

/// The transfers a finished, replayed group hand owes, checked against its
/// buy-in.
///
/// # Errors
///
/// [`GroupError::NotOver`] for a hand still in play, or what [`transfers`]
/// reports.
pub fn transfers_of(hand: &Hand, buyin: u64) -> Result<Vec<Transfer>, GroupError> {
    if hand.in_play() {
        return Err(GroupError::NotOver);
    }
    let start: Vec<u64> = vec![buyin; hand.seats.len()];
    let end: Vec<u64> = hand.seats.iter().map(|s| s.stack).collect();
    for (i, &e) in end.iter().enumerate() {
        // a stack can at most empty: anything else is a broken hand
        if e > buyin.saturating_mul(hand.seats.len() as u64) {
            return Err(GroupError::ExceedsBuyin(i as u32));
        }
    }
    transfers(&start, &end)
}

/// The memo naming whose debt a group transfer pays: `from:<pubkey>`.
pub fn from_memo(payer: &str) -> String {
    format!("{FROM_PREFIX}{payer}")
}

/// The payer a `from:` memo names, if `memo` is exactly `from:` followed by
/// 64 lowercase hex digits.
pub fn parse_from_memo(memo: &str) -> Option<&str> {
    memo.strip_prefix(FROM_PREFIX).filter(|p| fair::is_hex64(p))
}

/// What a member agreed to when they joined a group table, kept by
/// commitment on their side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgreedGroup {
    /// The big blind of the table chosen.
    pub bb: u64,
    /// Its small blind.
    pub sb: u64,
    /// Its buy-in, base units.
    pub buyin: u64,
    /// The most seats the house said the table holds.
    pub max: u32,
}

/// What the house's `Done` claims about a group hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedGroup<'a> {
    /// The hand's commitment.
    pub commit: &'a str,
    /// The nonces in seat order, as the message names them.
    pub nonces: &'a [String],
    /// Every seat's signed join proof, in seat order.
    pub proofs: &'a [SignedJoin],
    /// The member's seat, as the message names it.
    pub seat: u32,
    /// The players in seat order, as the message names them.
    pub players: &'a [String],
    /// The buy-in.
    pub buyin: u64,
    /// The record's root.
    pub root: &'a str,
    /// The transfers, by seat.
    pub transfers: &'a [Transfer],
}

/// What a member pays and is paid for a group hand, derived from the replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundGroup {
    /// The record's root, for the `hand:<root>` memo.
    pub root: String,
    /// The buy-in every seat sat with.
    pub buyin: u64,
    /// The member's seat.
    pub seat: u32,
    /// The players in seat order.
    pub players: Vec<String>,
    /// Every transfer the hand owes, by seat.
    pub transfers: Vec<Transfer>,
    /// What the member pays: (payee pubkey, units), in transfer order.
    pub pay: Vec<(String, u64)>,
    /// What the member is paid: (payer pubkey, units), in transfer order.
    pub receive: Vec<(String, u64)>,
}

/// Why a group hand's report does not match the verified replay.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupBindError {
    /// The seat count is outside what the table holds.
    #[error("the hand seats {0} players, which this table does not")]
    SeatCount(usize),
    /// The players are not in sorted order, repeat, or include the house.
    #[error("the seats are not the members in pubkey order")]
    Order,
    /// The record or the message does not seat this member where it says.
    #[error("the hand does not seat you in seat {0}")]
    NotMe(u32),
    /// The message's players are not the record's.
    #[error("the players named are not the record's")]
    Players,
    /// A seat's nonce or signed join proof is missing, does not say that
    /// key joined this table with that nonce, or is not validly signed.
    #[error("seat {0} has no valid signed join for this table and nonce")]
    Proof(u32),
    /// The button is not the one the seed draws.
    #[error("the button is not the one the seed draws")]
    Button,
    /// The variant, blinds or ante are not the table's.
    #[error("the variant or blinds are not those of the table chosen")]
    Stakes,
    /// The root named is not the record's.
    #[error("the root named is not the record's root")]
    Root,
    /// The buy-in named is not the one agreed to.
    #[error("the buy-in is not the one agreed to")]
    Buyin,
    /// The replayed hand cannot be settled.
    #[error("the replayed hand cannot be settled: {0}")]
    Unsettleable(GroupError),
    /// The transfers named are not the ones the replay gives.
    #[error("the transfers named do not match the replay")]
    Transfers,
}

/// Check what the house reported for a group hand against what the member
/// agreed to and the verified `replayed` hand and its `record`, and derive
/// the member's payments from them.
///
/// `me` is this member's pubkey and `citizen` the house's, pinned by the
/// forum's configuration. The record's seat names are not covered by the
/// replay, so they are held to the rules a group table is dealt by: three or
/// more members, at most the table's size, sorted, none of them the house,
/// this member among them, and the button the seed draws. Every seat must
/// carry exactly one nonce and a join proof its own key signed for this
/// table and that nonce; `sig_ok` checks a proof's id and signature (the
/// caller's Nostr library: `nostr_bbs_core::event::verify_event`).
///
/// # Errors
///
/// A [`GroupBindError`] naming the first claim that does not hold; the member
/// pays nothing then.
pub fn bind_group(
    replayed: &Hand,
    record: &HandRecord,
    me: &str,
    citizen: &str,
    agreed: &AgreedGroup,
    reported: &ReportedGroup<'_>,
    sig_ok: &dyn Fn(&SignedJoin) -> bool,
) -> Result<BoundGroup, GroupBindError> {
    let n = record.seats.len();
    let max = agreed.max.min(MAX_SEATS) as usize;
    if n < MIN_SEATS as usize || n > max || replayed.seats.len() != n {
        return Err(GroupBindError::SeatCount(n));
    }
    let names: Vec<String> = record.seats.iter().map(|s| s.name.clone()).collect();
    if seat_order(&names).as_deref() != Some(names.as_slice())
        || names.iter().any(|p| p == citizen || !fair::is_hex64(p))
    {
        return Err(GroupBindError::Order);
    }
    if reported.players != names.as_slice() {
        return Err(GroupBindError::Players);
    }
    let seat = reported.seat as usize;
    if seat >= n || names[seat] != me {
        return Err(GroupBindError::NotMe(reported.seat));
    }
    if reported.nonces.len() != n || reported.proofs.len() != n {
        return Err(GroupBindError::Proof(n.min(reported.nonces.len()) as u32));
    }
    for (i, name) in names.iter().enumerate() {
        let p = &reported.proofs[i];
        if !proof_says(p, name, reported.commit, &reported.nonces[i]) || !sig_ok(p) {
            return Err(GroupBindError::Proof(i as u32));
        }
    }
    if record.button != button_of(&record.seed, n as u32) {
        return Err(GroupBindError::Button);
    }
    if record.variant != Variant::HoldemNoLimit
        || record.bb != agreed.bb
        || record.sb != agreed.sb
        || record.ante != 0
    {
        return Err(GroupBindError::Stakes);
    }
    match record.root() {
        Ok(r) if r == reported.root => {}
        _ => return Err(GroupBindError::Root),
    }
    let buyin = agreed.buyin;
    if record.seats.iter().any(|s| s.start_stack != buyin) || reported.buyin != buyin {
        return Err(GroupBindError::Buyin);
    }
    let expected = transfers_of(replayed, buyin).map_err(GroupBindError::Unsettleable)?;
    if reported.transfers != expected.as_slice() {
        return Err(GroupBindError::Transfers);
    }
    let me_seat = reported.seat;
    let pay = expected
        .iter()
        .filter(|t| t.from == me_seat)
        .map(|t| (names[t.to as usize].clone(), t.amount))
        .collect();
    let receive = expected
        .iter()
        .filter(|t| t.to == me_seat)
        .map(|t| (names[t.from as usize].clone(), t.amount))
        .collect();
    Ok(BoundGroup {
        root: reported.root.to_string(),
        buyin,
        seat: me_seat,
        players: names,
        transfers: expected,
        pay,
        receive,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{self, Action, HandConfig, SeatConfig};
    use crate::record::record_of;

    fn pk(c: char) -> String {
        c.to_string().repeat(64)
    }

    const COMMIT: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

    fn ok(_: &SignedJoin) -> bool {
        true
    }

    fn nonces_of(names: &[String]) -> Vec<String> {
        proofs_of(names).iter().map(nonce_of).collect()
    }

    /// Proofs that say the right thing; their signatures are the caller's
    /// to check, so these tests stand in a checker.
    fn proofs_of(names: &[String]) -> Vec<SignedJoin> {
        names
            .iter()
            .map(|n| SignedJoin {
                id: "00".repeat(32),
                pubkey: n.clone(),
                created_at: 1,
                kind: JOIN_PROOF_KIND,
                tags: vec![],
                content: join_proof_content(COMMIT),
                // a stand-in signature unique to the key, so each seat's
                // nonce differs
                sig: format!("{:0>128}", &n[..8]),
            })
            .collect()
    }

    const HOUSE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn transfers_match_losers_to_winners_in_seat_order() {
        // nothing moves when nothing changed
        assert_eq!(
            transfers(&[100, 100, 100], &[100, 100, 100]).unwrap(),
            vec![]
        );
        // one winner takes from two losers
        assert_eq!(
            transfers(&[100, 100, 100], &[50, 220, 30]).unwrap(),
            vec![
                Transfer {
                    from: 0,
                    to: 1,
                    amount: 50
                },
                Transfer {
                    from: 2,
                    to: 1,
                    amount: 70
                },
            ]
        );
        // a loser spans two winners, the next loser finishes the second
        assert_eq!(
            transfers(&[100; 4], &[0, 150, 140, 110]).unwrap(),
            vec![
                Transfer {
                    from: 0,
                    to: 1,
                    amount: 50
                },
                Transfer {
                    from: 0,
                    to: 2,
                    amount: 40
                },
                Transfer {
                    from: 0,
                    to: 3,
                    amount: 10
                },
            ]
        );
        assert_eq!(
            transfers(&[100; 4], &[60, 180, 40, 120]).unwrap(),
            vec![
                Transfer {
                    from: 0,
                    to: 1,
                    amount: 40
                },
                Transfer {
                    from: 2,
                    to: 1,
                    amount: 40
                },
                Transfer {
                    from: 2,
                    to: 3,
                    amount: 20
                },
            ]
        );
    }

    #[test]
    fn transfers_settle_every_seat_exactly_for_many_shapes() {
        // every distribution of 3 to 6 seats over a small chip grid: the
        // transfers clear every delta, never exceed seats − 1, never zero
        let mut checked = 0;
        for n in 3..=6usize {
            let mut end = vec![0u64; n];
            let total = 10 * n as u64;
            // enumerate compositions of `total` into n parts of step 5
            fn walk(i: usize, left: u64, end: &mut Vec<u64>, f: &mut dyn FnMut(&[u64])) {
                if i == end.len() - 1 {
                    end[i] = left;
                    f(end);
                    return;
                }
                let mut x = 0;
                while x <= left {
                    end[i] = x;
                    walk(i + 1, left - x, end, f);
                    x += 5;
                }
            }
            walk(0, total, &mut end, &mut |e| {
                let start = vec![10u64; e.len()];
                let t = transfers(&start, e).unwrap();
                assert!(t.len() < e.len().max(1));
                let mut net = vec![0i128; e.len()];
                for tr in &t {
                    assert!(tr.amount > 0 && tr.from != tr.to);
                    net[tr.from as usize] -= i128::from(tr.amount);
                    net[tr.to as usize] += i128::from(tr.amount);
                }
                for i in 0..e.len() {
                    assert_eq!(net[i], i128::from(e[i]) - 10, "{e:?} {t:?}");
                }
                checked += 1;
            });
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn broken_stacks_are_refused() {
        assert_eq!(transfers(&[100, 100], &[100]), Err(GroupError::Seats));
        assert_eq!(
            transfers(&[100, 100, 100], &[100, 100, 101]),
            Err(GroupError::NotConserved)
        );
    }

    #[test]
    fn seat_order_is_sorted_and_unique_and_the_button_comes_from_the_seed() {
        let v = vec![pk('b'), pk('a'), pk('d')];
        assert_eq!(seat_order(&v).unwrap(), vec![pk('a'), pk('b'), pk('d')]);
        assert_eq!(seat_order(&[pk('a'), pk('a'), pk('b')]), None);
        assert_eq!(button_of("0000000a", 3), 1);
        assert_eq!(button_of(&"ff".repeat(32), 6), 0xffff_ffff % 6);
        assert_eq!(button_of("zz", 6), 0);
        assert_eq!(button_of(&"ab".repeat(32), 0), 0);
    }

    #[test]
    fn the_from_memo_names_a_payer_strictly() {
        let p = pk('e');
        assert_eq!(parse_from_memo(&from_memo(&p)), Some(p.as_str()));
        assert_eq!(parse_from_memo(&format!("from:{}", &p[1..])), None);
        assert_eq!(parse_from_memo(&format!("From:{p}")), None);
        assert_eq!(parse_from_memo(&format!("from:{}", "E".repeat(64))), None);
        assert!(
            from_memo(&p).len() <= 255,
            "a sidestr record holds 255 bytes"
        );
    }

    /// A no-limit hand between `names` (already in seat order) where every
    /// seat calls or checks except `folders`, who fold at once.
    fn group_hand(names: &[String], folders: &[u32], buyin: u64) -> (Hand, HandRecord) {
        let seed = "3a".repeat(32);
        let cfg = HandConfig {
            seats: names
                .iter()
                .map(|n| SeatConfig {
                    name: n.clone(),
                    stack: buyin,
                })
                .collect(),
            button: button_of(&seed, names.len() as u32),
            sb: 10,
            bb: 20,
            ante: 0,
            seed_hex: seed,
            limit: false,
        };
        let mut h = engine::new_hand(&cfg).unwrap();
        while h.in_play() {
            let seat = h.to_act as u32;
            let l = engine::legal(&h).unwrap();
            let action = if folders.contains(&seat) && l.allows("fold") {
                "fold"
            } else if l.allows("check") {
                "check"
            } else {
                "call"
            };
            h = engine::act(
                &h,
                &Action {
                    seat,
                    action: action.into(),
                    amount: None,
                },
            )
            .unwrap();
        }
        let rec = record_of(&h, Some(names)).unwrap();
        (h, rec)
    }

    fn agreed() -> AgreedGroup {
        AgreedGroup {
            bb: 20,
            sb: 10,
            buyin: 2_000,
            max: 6,
        }
    }

    #[test]
    fn an_honest_group_report_binds_and_says_who_pays_whom() {
        let names = vec![pk('1'), pk('5'), pk('a'), pk('e')];
        let (h, rec) = group_hand(&names, &[], 2_000);
        let root = rec.root().unwrap();
        let t = transfers_of(&h, 2_000).unwrap();
        assert!(!t.is_empty(), "a showdown between four moves chips");
        let mut paid_total = 0u64;
        let mut got_total = 0u64;
        for (seat, me) in names.iter().enumerate() {
            let r = ReportedGroup {
                commit: COMMIT,
                nonces: &nonces_of(&names),
                proofs: &proofs_of(&names),
                seat: seat as u32,
                players: &names,
                buyin: 2_000,
                root: &root,
                transfers: &t,
            };
            let b = bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok).unwrap();
            assert_eq!(b.players, names);
            let net = h.seats[seat].stack as i128 - 2_000;
            let paid: u64 = b.pay.iter().map(|(_, a)| a).sum();
            let got: u64 = b.receive.iter().map(|(_, a)| a).sum();
            assert_eq!(i128::from(got) - i128::from(paid), net);
            assert!(b.pay.iter().all(|(to, _)| to != me));
            paid_total += paid;
            got_total += got;
        }
        assert_eq!(paid_total, got_total);
    }

    #[test]
    fn every_dishonest_group_report_is_refused() {
        let names = vec![pk('1'), pk('5'), pk('a')];
        let me = &names[1];
        let (h, rec) = group_hand(&names, &[0], 2_000);
        let root = rec.root().unwrap();
        let t = transfers_of(&h, 2_000).unwrap();
        let (nonces, proofs) = (nonces_of(&names), proofs_of(&names));
        let honest = || ReportedGroup {
            commit: COMMIT,
            nonces: &nonces,
            proofs: &proofs,
            seat: 1,
            players: &names,
            buyin: 2_000,
            root: &root,
            transfers: &t,
        };
        assert!(bind_group(&h, &rec, me, HOUSE, &agreed(), &honest(), &ok).is_ok());

        // the wrong seat, or not me at all
        let mut r = honest();
        r.seat = 2;
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::NotMe(2))
        );
        assert_eq!(
            bind_group(&h, &rec, &pk('f'), HOUSE, &agreed(), &honest(), &ok),
            Err(GroupBindError::NotMe(1))
        );
        // a padded or reordered player list
        let other = vec![pk('1'), pk('5'), pk('b')];
        let mut r = honest();
        r.players = &other;
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Players)
        );
        // a tampered transfer set: inflated, redirected, dropped
        for bad in [
            {
                let mut x = t.clone();
                x[0].amount += 1;
                x
            },
            {
                let mut x = t.clone();
                x[0].to = (x[0].to + 1) % 3;
                x
            },
            t[1..].to_vec(),
        ] {
            let mut r = honest();
            r.transfers = &bad;
            assert_eq!(
                bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok),
                Err(GroupBindError::Transfers)
            );
        }
        // a buy-in or root that is not the hand's
        let mut r = honest();
        r.buyin = 1_000;
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Buyin)
        );
        let mut r = honest();
        r.root = "00";
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Root)
        );
        // a table other than the one chosen, or smaller than the hand
        let mut ag = agreed();
        ag.bb = 40;
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &ag, &honest(), &ok),
            Err(GroupBindError::Stakes)
        );
        let mut ag = agreed();
        ag.max = 2;
        assert_eq!(
            bind_group(&h, &rec, me, HOUSE, &ag, &honest(), &ok),
            Err(GroupBindError::SeatCount(3))
        );
        // the house sitting in, or a moved button
        assert_eq!(
            bind_group(&h, &rec, me, &names[2], &agreed(), &honest(), &ok),
            Err(GroupBindError::Order)
        );
        let mut moved = rec.clone();
        moved.button = (moved.button + 1) % 3;
        let r = ReportedGroup {
            root: &moved.root().unwrap(),
            ..honest()
        };
        assert_eq!(
            bind_group(&h, &moved, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Button)
        );
        // a limit hand passed off as the no-limit table
        let mut limit = rec.clone();
        limit.variant = Variant::HoldemLimit;
        let lr = limit.root().unwrap();
        let r = ReportedGroup {
            root: &lr,
            ..honest()
        };
        assert_eq!(
            bind_group(&h, &limit, me, HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Stakes)
        );
    }

    #[test]
    fn unsorted_seats_are_refused_even_when_consistent() {
        // the house deals in an order it chose: every message agrees, but
        // the order is not the sorted one, so the seed could have been ground
        let names = vec![pk('5'), pk('1'), pk('a')];
        let (h, rec) = group_hand(&names, &[], 2_000);
        let root = rec.root().unwrap();
        let t = transfers_of(&h, 2_000).unwrap();
        let r = ReportedGroup {
            commit: COMMIT,
            nonces: &nonces_of(&names),
            proofs: &proofs_of(&names),
            seat: 0,
            players: &names,
            buyin: 2_000,
            root: &root,
            transfers: &t,
        };
        assert_eq!(
            bind_group(&h, &rec, &names[0], HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::Order)
        );
    }

    #[test]
    fn heads_up_is_not_a_group() {
        let names = vec![pk('1'), pk('5')];
        let (h, rec) = group_hand(&names, &[], 2_000);
        let root = rec.root().unwrap();
        let r = ReportedGroup {
            commit: COMMIT,
            nonces: &nonces_of(&names),
            proofs: &proofs_of(&names),
            seat: 0,
            players: &names,
            buyin: 2_000,
            root: &root,
            transfers: &[],
        };
        assert_eq!(
            bind_group(&h, &rec, &names[0], HOUSE, &agreed(), &r, &ok),
            Err(GroupBindError::SeatCount(2))
        );
    }

    #[test]
    fn every_seat_must_carry_its_own_signed_join_with_its_nonce() {
        let names = vec![pk('1'), pk('5'), pk('a')];
        let me = &names[1];
        let (h, rec) = group_hand(&names, &[], 2_000);
        let root = rec.root().unwrap();
        let t = transfers_of(&h, 2_000).unwrap();
        let nonces = nonces_of(&names);
        let proofs = proofs_of(&names);
        let bind = |nonces: &[String], proofs: &[SignedJoin], sig: &dyn Fn(&SignedJoin) -> bool| {
            let r = ReportedGroup {
                commit: COMMIT,
                nonces,
                proofs,
                seat: 1,
                players: &names,
                buyin: 2_000,
                root: &root,
                transfers: &t,
            };
            bind_group(&h, &rec, me, HOUSE, &agreed(), &r, sig)
        };
        assert!(bind(&nonces, &proofs, &ok).is_ok());
        // an extra nonce (to grind the seed), or one missing
        let mut extra = nonces.clone();
        extra.push("ff".repeat(32));
        assert!(matches!(
            bind(&extra, &proofs, &ok),
            Err(GroupBindError::Proof(_))
        ));
        assert!(matches!(
            bind(&nonces[..2], &proofs, &ok),
            Err(GroupBindError::Proof(_))
        ));
        // a nonce the seat's key did not sign
        let mut swapped = nonces.clone();
        swapped[2] = "ee".repeat(32);
        assert_eq!(bind(&swapped, &proofs, &ok), Err(GroupBindError::Proof(2)));
        // a proof by another key in a seat (a winner substituted), for
        // another table, of another kind, or not validly signed
        let mut by_other = proofs.clone();
        by_other[0].pubkey = pk('2');
        assert_eq!(bind(&nonces, &by_other, &ok), Err(GroupBindError::Proof(0)));
        // another key's proof re-signed for the same seat gives another
        // nonce: the seat's nonce no longer matches, so a substituted winner
        // cannot keep the dealt hand
        let mut resigned = proofs.clone();
        resigned[0].sig = format!("{:0>128}", "beef");
        assert_eq!(bind(&nonces, &resigned, &ok), Err(GroupBindError::Proof(0)));
        // the same signature in capitals verifies just as well, but would
        // fix another nonce: a relayer could recase it to grind the seed, so
        // only lowercase signatures count
        let mut lower = proofs.clone();
        let mut lower_nonces = nonces.clone();
        lower[0].sig = "ab".repeat(64);
        lower_nonces[0] = nonce_of(&lower[0]);
        let mut recased = lower.clone();
        let mut recased_nonces = lower_nonces.clone();
        recased[0].sig = lower[0].sig.to_ascii_uppercase();
        recased_nonces[0] = nonce_of(&recased[0]);
        assert_ne!(recased_nonces[0], lower_nonces[0]);
        assert!(!matches!(
            bind(&lower_nonces, &lower, &ok),
            Err(GroupBindError::Proof(0))
        ));
        assert_eq!(
            bind(&recased_nonces, &recased, &ok),
            Err(GroupBindError::Proof(0))
        );
        let mut other_table = proofs.clone();
        other_table[0].content = join_proof_content(&"d1".repeat(32));
        assert_eq!(
            bind(&nonces, &other_table, &ok),
            Err(GroupBindError::Proof(0))
        );
        let mut other_kind = proofs.clone();
        other_kind[0].kind = 1;
        assert_eq!(
            bind(&nonces, &other_kind, &ok),
            Err(GroupBindError::Proof(0))
        );
        let unsigned_seat_2 = |p: &SignedJoin| p.pubkey != names[2];
        assert_eq!(
            bind(&nonces, &proofs, &unsigned_seat_2),
            Err(GroupBindError::Proof(2))
        );
    }
}
