//! The Rust engine and bots against the JavaScript originals on multi-way
//! no-limit hands: three to nine seats, blinds off the button, short stacks
//! all in for different amounts and the side pots cut from them
//! (`tests/fixtures/multiway.json`, made by `tools/gen-multiway.mjs`).
//!
//! Group tables (kit ADR-2041) deal these hands; the heads-up fixtures in
//! `differential.rs` never seat a third player, so without this file the
//! browser and a Rust replay agreeing on a group hand would be unevidenced.

use nostr_bbs_poker::bots;
use nostr_bbs_poker::engine::{self, Action, Hand, HandConfig, Legal, Rng};
use nostr_bbs_poker::fair;
use serde_json::Value;

const FIXTURES: &str = include_str!("fixtures/multiway.json");

fn to_value<T: serde::Serialize>(t: &T) -> Value {
    serde_json::to_value(t).unwrap()
}

#[test]
fn every_multiway_hand_replays_identically() {
    let f: Value = serde_json::from_str(FIXTURES).expect("fixtures parse");
    let hands = f["hands"].as_array().unwrap();
    assert_eq!(hands.len(), 120);
    let (mut steps, mut bot_steps, mut side_pots, mut seat_counts) = (0, 0, 0, [0usize; 10]);
    for (n, hand) in hands.iter().enumerate() {
        let cfg: HandConfig = serde_json::from_value(hand["cfg"].clone()).unwrap();
        assert!(!cfg.limit, "hand {n}: multi-way fixtures are no-limit");
        seat_counts[cfg.seats.len()] += 1;
        let profiles: Vec<String> = serde_json::from_value(hand["profiles"].clone()).unwrap();
        let mut h: Hand = engine::new_hand(&cfg).unwrap();
        assert_eq!(to_value(&h), hand["dealt"], "hand {n}: deal");
        for (i, step) in hand["steps"].as_array().unwrap().iter().enumerate() {
            let l: Legal = engine::legal(&h).expect("in play");
            assert_eq!(to_value(&l), step["legal"], "hand {n} step {i}: legal");
            let recorded: Action = serde_json::from_value(step["action"].clone()).unwrap();
            let seat = u32::try_from(h.to_act).expect("a seat to act");
            if seat != 0 {
                let view = engine::seat_view(&h, seat);
                assert_eq!(
                    to_value(&view),
                    step["viewBefore"],
                    "hand {n} step {i}: bot view"
                );
                let mut rng = Rng::from_seed(&fair::bot_seed(&cfg.seed_hex, h.log.len())).unwrap();
                let decided = bots::decide(&view, &l, &profiles[seat as usize], &mut rng);
                assert_eq!(
                    decided, recorded,
                    "hand {n} step {i}: bot decision (seat {seat})"
                );
                bot_steps += 1;
            }
            h = engine::act(&h, &recorded).unwrap();
            assert_eq!(to_value(&h), step["after"], "hand {n} step {i}: after");
            steps += 1;
        }
        assert!(!h.in_play(), "hand {n} did not finish");
        assert_eq!(to_value(&h), hand["final"], "hand {n}: final");
        for (seat, want) in hand["views"].as_array().unwrap().iter().enumerate() {
            let seat = u32::try_from(seat).unwrap();
            assert_eq!(
                to_value(&engine::seat_view(&h, seat)),
                *want,
                "hand {n}: final view {seat}"
            );
        }
        if h.result.as_ref().is_some_and(|r| r.pots.len() > 1) {
            side_pots += 1;
        }
    }
    assert_eq!(steps, 838);
    assert!(bot_steps > 600, "{bot_steps}");
    assert!(side_pots >= 20, "side pots exercised in {side_pots} hands");
    for (seats, &count) in seat_counts.iter().enumerate().skip(3) {
        assert!(count > 0, "no {seats}-seat hand recorded");
    }
}
