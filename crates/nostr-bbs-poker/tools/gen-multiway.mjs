// gen-multiway.mjs — multi-way no-limit differential fixtures for the Rust
// port of the Libre Poker engine (`nostr-bbs-poker::engine`, `::bots`).
//
// `gen-fixtures.mjs` records heads-up hands only. Group tables (kit ADR-2041)
// seat three to nine players at no-limit, where the blinds move off the
// button, the first to act preflop is left of the big blind, several seats go
// all in for different amounts and the side pots are cut several ways. This
// script drives the vendored JavaScript engine through such hands and records
// every intermediate state, so the Rust engine is held to the same JSON.
//
// Seat 0 is the hero and acts from a separate seeded generator with a random
// legal action (raises to a random legal total); every other seat is a bot
// character deciding from its own seat view under the per-step seed the table
// derives (`sha256("<seed>:bot:<step>")`), exactly as the practice table
// plays its bots.
//
//   node crates/nostr-bbs-poker/tools/gen-multiway.mjs > crates/nostr-bbs-poker/tests/fixtures/multiway.json
//
// Deterministic (fixed master seed): a diff of the fixture file is a diff of
// engine behaviour. It is a separate file from `hands.json` so that file's
// recorded hands stay byte-identical.

import { createHash } from 'node:crypto';
import { act, legal, newHand, rngFromSeed, seatView }
  from '../../nostr-bbs-forum-client/js/librepoker/poker.js';
import { decide, PROFILES } from '../../nostr-bbs-forum-client/js/librepoker/bots.js';

const sha256hex = (s) => createHash('sha256').update(s).digest('hex');
const MASTER = 'nostr-bbs-poker multiway fixtures v1';
const master = rngFromSeed(sha256hex(MASTER));
const seedHex = () => {
  let out = '';
  for (let i = 0; i < 8; i++) out += ((master() * 0x100000000) >>> 0).toString(16).padStart(8, '0');
  return out;
};
const pick = (arr) => arr[(master() * arr.length) | 0];
const profiles = Object.keys(PROFILES);
const clone = (x) => JSON.parse(JSON.stringify(x));

const HANDS = 120;
const hands = [];
for (let n = 0; n < HANDS; n++) {
  const seed = seedHex();
  const players = 3 + (n % 7);                     // 3..9 seats, evenly
  const bb = pick([2, 10, 20, 100, 200]);
  const sb = bb / 2;
  // mixed stacks: deep, short (all in early, side pots), tiny (all in on the
  // blind), and now and then an empty seat (`out`) the deal skips
  const stacks = Array.from({ length: players }, (_, i) => {
    if (i > 0 && n % 5 === 4 && i === players - 1) return 0;
    const kind = pick(['deep', 'deep', 'short', 'tiny', 'mid']);
    return kind === 'deep' ? bb * 100
      : kind === 'mid' ? bb * (20 + ((master() * 30) | 0))
      : kind === 'short' ? bb * (2 + ((master() * 6) | 0)) + sb
      : bb;
  });
  // The engine expects the button on a live seat: with two live seats it
  // makes the button post the small blind and act first, so an empty button
  // seat would be handed the turn. Callers move it to the next live seat,
  // and so does this generator (kit ADR-2041).
  let button = n % players;
  while (stacks[button] === 0) button = (button + 1) % players;
  const seatProfiles = stacks.map(() => pick(profiles));
  const cfg = {
    seats: stacks.map((stack, i) => ({ name: i === 0 ? 'You' : `Bot ${i}`, stack })),
    button, sb, bb, seedHex: seed, limit: false,
  };
  let h = newHand(cfg);
  const dealt = clone(h);
  const steps = [];
  let guard = 0;
  while (h.phase === 'act' && guard++ < 400) {
    const L = legal(h);
    const seat = h.toAct;
    let action;
    let viewBefore = null;
    if (seat !== 0) {
      const botSeed = sha256hex(`${seed}:bot:${h.log.length}`);
      viewBefore = seatView(h, seat);
      action = decide(viewBefore, L, seatProfiles[seat], rngFromSeed(botSeed));
    } else {
      const a = pick(L.actions);
      action = { seat: 0, action: a };
      if (a === 'bet' || a === 'raise') {
        const span = L.maxRaiseTo - L.minRaiseTo;
        action.amount = L.minRaiseTo + (span > 0 ? (master() * (span + 1)) | 0 : 0);
      }
    }
    h = act(h, action);
    steps.push({ legal: L, action, viewBefore, after: clone(h) });
  }
  const views = stacks.map((_, i) => seatView(h, i));
  hands.push({ cfg, profiles: seatProfiles, dealt, steps, final: h, views });
}

process.stdout.write(JSON.stringify({ hands }));
