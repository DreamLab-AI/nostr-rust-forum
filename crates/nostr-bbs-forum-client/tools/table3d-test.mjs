// table3d-test.mjs — node tests for the 3D table's pure modules.
//
//   node crates/nostr-bbs-forum-client/tools/table3d-test.mjs
//
// Drives the director with the engine's 160 recorded hands
// (crates/nostr-bbs-poker/tests/fixtures/hands.json, every intermediate
// state included) from both seats, frame by frame as the table page would
// send them, and requires the beats to land exactly on each view with no
// reconcile drift. Also covers the timeline, the chip breakdown, the card
// atlas, the choreography's beat plans, felt picking and card inspection
// (the state machine, its flourishes and layout, and the keyboard buttons
// on stand-in elements). No browser and no
// three.js: the modules under test import nothing, except overlay.js, whose
// one three.js import (Vector3) a module hook swaps for a stand-in.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  Director,
  applyBeat,
  beatsFor,
  dealOrder,
  diffModels,
  emptyModel,
  modelFromView,
  startStacks,
} from '../js/table3d/director.js';
import { Timeline, Easing, arc } from '../js/table3d/timeline.js';
import { DENOMS, breakdown, pileLayout, shownValue, minDenomIndex, COLUMN_MAX, PILE_TARGET, chipCapacity } from '../js/table3d/stacks.js';
import { AtlasSlots, ATLAS, cardParts, pipLayout, drawFace, drawBack } from '../js/table3d/card-faces.js';
import { planBeat, durations, posesOf, pileAmounts, CARD_IDS, PILE_IDS, deckPose } from '../js/table3d/choreography.js';
import { pickOnFelt, groupCards, groupOnFelt, groupsOf, seatOfGroup, PEEK_GROUPS } from '../js/table3d/picking.js';
import { Inspector, PEEK, FLOURISHES, faceOnLayout, flourishPose } from '../js/table3d/inspect.js';
import { PeekKeys } from '../js/table3d/peek-keys.js';
import { AdaptiveDpr, dprCap, startTier } from '../js/table3d/quality.js';
import {
  LAYOUT, CARD, TABLE, MAX_SEATS, seatLayout, anchorsFor, positionOf, spotsFor, holeYaw, foldYaw, edgeAt, PERIMETER,
} from '../js/table3d/layout.js';
import { bestFive, newHand, act, seatView, legal, rngFromSeed } from '../js/librepoker/poker.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = JSON.parse(
  readFileSync(join(here, '../../nostr-bbs-poker/tests/fixtures/hands.json'), 'utf8'),
);
const testdata = (name) => JSON.parse(readFileSync(join(here, '../../nostr-bbs-client-core/src/poker/testdata', name), 'utf8'));

/** Drain a director's queue the way the choreography does, checking each step. */
function drain(d) {
  let n = 0;
  for (let item = d.next(); item; item = d.next()) {
    assert.deepEqual(applyBeat(item.before, item.beat), item.after, `beat ${item.beat.type} is not pure`);
    n += 1;
  }
  return n;
}

/** The frames the page sends for one recorded hand, seen from `seat`. */
function framesOf(hand, seat) {
  const key = hand.cfg.seedHex;
  const frames = [{ handKey: key, view: seatView(hand.dealt, seat), log: hand.dealt.log }];
  for (const step of hand.steps) {
    frames.push({ handKey: key, view: seat === 0 ? step.view0 : seatView(step.after, seat), log: step.after.log });
  }
  return frames;
}

// ── director ────────────────────────────────────────────────────────────────

test('every recorded hand lands on every view, from both seats, with no drift', () => {
  assert.equal(fixtures.hands.length, 160);
  for (const seat of [0, 1]) {
    const d = new Director({ bestFive, maxQueue: 1e9 });
    assert.equal(d.update(null), 'snap');
    let beats = 0;
    for (const hand of fixtures.hands) {
      for (const frame of framesOf(hand, seat)) {
        d.update(frame);
        beats += drain(d);
        const diff = diffModels(d.model, d.target);
        assert.deepEqual(diff, [], `hand ${hand.cfg.seedHex.slice(0, 8)} seat ${seat}: ${JSON.stringify(diff)}`);
        d.reconcile();
      }
      // the last frame of the hand equals the engine's final view
      const final = modelFromView(seatView(hand.final, seat), hand.cfg.seedHex, bestFive);
      assert.deepEqual(diffModels(d.model, final), []);
    }
    assert.equal(d.drift, 0, `seat ${seat}: ${JSON.stringify(d.lastDiff)}`);
    assert.ok(beats > 160 * 5, `only ${beats} beats`);
  }
});

test('frames that skip states (only every third arrives) still land without drift', () => {
  const d = new Director({ bestFive, maxQueue: 1e9 });
  d.update(null);
  for (const hand of fixtures.hands) {
    const frames = framesOf(hand, 0);
    const sparse = frames.filter((_, i) => i % 3 === 0 || i === frames.length - 1);
    for (const f of sparse) {
      d.update(f);
      drain(d);
      assert.deepEqual(diffModels(d.model, d.target), []);
      d.reconcile();
    }
  }
  assert.equal(d.drift, 0);
});

test('the first frame snaps; a repeated frame queues nothing', () => {
  const hand = fixtures.hands.find((h) => h.steps.length >= 3);
  const frames = framesOf(hand, 0);
  const d = new Director({ bestFive });
  assert.equal(d.update(frames[2]), 'snap');
  assert.equal(d.pending, 0);
  assert.deepEqual(diffModels(d.model, modelFromView(frames[2].view, hand.cfg.seedHex, bestFive)), []);
  assert.equal(d.update(frames[2]), 'none');
  assert.equal(d.update(frames[3]), 'queued');
});

test('a log that goes backwards in the same hand snaps instead of animating', () => {
  const hand = fixtures.hands.find((h) => h.steps.length >= 3);
  const frames = framesOf(hand, 0);
  const d = new Director({ bestFive });
  d.update(null);
  d.update(frames[3]);
  drain(d);
  d.reconcile();
  assert.equal(d.update(frames[1]), 'snap');
  assert.deepEqual(diffModels(d.model, modelFromView(frames[1].view, hand.cfg.seedHex, bestFive)), []);
});

test('a deal is posted blinds, then cards to the big blind first; the hero sees only their own', () => {
  const hand = fixtures.hands[0];
  const d = new Director({ bestFive });
  d.update(null);
  d.update(framesOf(hand, 0)[0]);
  const types = d.queue.map((q) => q.beat.type);
  assert.deepEqual(types, ['reset', 'post', 'post', 'deal']);
  const deal = d.queue[3].beat;
  // button 0 is the small blind heads-up; seat 1 is dealt first
  assert.deepEqual(deal.order, [[1, 0], [0, 0], [1, 1], [0, 1]]);
  assert.deepEqual(deal.holes[0], hand.dealt.seats[0].hole);
  assert.equal(deal.holes[1], null);
  assert.deepEqual(dealOrder(1), [[0, 0], [1, 0], [0, 1], [1, 1]]);
});

test('an all-in run-out reveals both hands before the board comes', () => {
  let seen = 0;
  for (const hand of fixtures.hands) {
    if (!hand.final.log.some((e) => e.ev === 'runout')) continue;
    const d = new Director({ bestFive, maxQueue: 1e9 });
    d.update(null);
    for (const f of framesOf(hand, 0)) d.update(f);
    const types = d.queue.map((q) => q.beat.type);
    const run = types.indexOf('runout');
    const reveal = types.indexOf('reveal');
    assert.ok(run > 0);
    if (hand.final.result.showdown) {
      assert.ok(reveal >= 0 && reveal < run, types.join(','));
      assert.equal(types.filter((t) => t === 'reveal').length, 1, 'shown once, not again at showdown');
    }
    seen += 1;
  }
  assert.ok(seen > 0, 'the fixtures include all-in run-outs');
});

test('a showdown lights the winning five; a fold-out never reveals the folded hand', () => {
  const view = testdata('view_showdown.json');
  const m = modelFromView(view, 'k', bestFive);
  assert.equal(m.highlight.length, 5);
  for (const c of m.highlight) assert.ok([...view.board, ...view.seats[1].hole].includes(c));
  assert.deepEqual(m.winners, [{ seat: 1, amount: 4 }]);
  assert.equal(m.pot, 0);
  assert.deepEqual(m.seats.map((s) => s.bet), [0, 0]);

  const fold = fixtures.hands.find((h) => !h.final.result.showdown);
  const d = new Director({ bestFive, maxQueue: 1e9 });
  d.update(null);
  for (const f of framesOf(fold, 0)) d.update(f);
  assert.ok(!d.queue.some((q) => q.beat.type === 'reveal'));
  const award = d.queue.find((q) => q.beat.type === 'award').beat;
  assert.equal(award.showdown, false);
  assert.deepEqual(award.highlight, []);
});

test('start stacks are read back from any view of the hand', () => {
  for (const hand of fixtures.hands.slice(0, 40)) {
    const want = hand.cfg.seats.map((s) => s.stack);
    for (const f of framesOf(hand, 0)) assert.deepEqual(startStacks(f.view), want);
  }
});

test('a refund comes out of the bet first, then the middle', () => {
  const m = emptyModel();
  m.seats[0] = { ...m.seats[0], stack: 10, bet: 3, cards: [1, 2] };
  m.pot = 20;
  const a = applyBeat(m, { type: 'refund', seat: 0, amount: 5 });
  assert.equal(a.seats[0].bet, 0);
  assert.equal(a.pot, 18);
  assert.equal(a.seats[0].stack, 15);
});

test('clearing the table queues one clear beat and an empty target', () => {
  const d = new Director({ bestFive });
  d.update(null);
  d.update(framesOf(fixtures.hands[0], 0)[0]);
  drain(d);
  d.reconcile();
  assert.equal(d.update(null), 'queued');
  assert.equal(d.next().beat.type, 'clear');
  assert.equal(d.update(null), 'none');
});

test('a backlog is flagged past maxQueue', () => {
  const d = new Director({ bestFive, maxQueue: 3 });
  d.update(null);
  const frames = framesOf(fixtures.hands[5], 0);
  d.update(frames[frames.length - 1]);
  assert.ok(d.backlogged);
});

test('a live engine hand (fresh from poker.js) also lands', () => {
  let h = newHand({
    seats: [{ name: 'A', stack: 40 }, { name: 'B', stack: 40 }],
    button: 1, sb: 1, bb: 2, seedHex: 'c'.repeat(64), limit: true,
  });
  const d = new Director({ bestFive });
  d.update(null);
  const actions = ['call', 'check', 'check', 'check', 'check', 'check', 'check', 'check'];
  for (let i = 0; i < 20 && h.phase === 'act'; i++) {
    d.update({ handKey: 'live', view: seatView(h, 1), log: h.log });
    drain(d);
    assert.deepEqual(diffModels(d.model, d.target), []);
    d.reconcile();
    const want = actions[i] || 'check';
    const seat = h.toAct;
    const call = h.currentBet - h.seats[seat].streetCommit;
    h = act(h, { seat, action: call > 0 && want === 'check' ? 'call' : call === 0 && want === 'call' ? 'check' : want });
  }
  d.update({ handKey: 'live', view: seatView(h, 1), log: h.log });
  drain(d);
  assert.deepEqual(diffModels(d.model, d.target), []);
});

// ── choreography plans ──────────────────────────────────────────────────────

test('every beat in the recorded hands has a plan, and reduced motion is short and arc-free', () => {
  const d = new Director({ bestFive, maxQueue: 1e9 });
  d.update(null);
  const kinds = new Set();
  for (const hand of fixtures.hands.slice(0, 60)) {
    for (const f of framesOf(hand, 1)) {
      d.update(f);
      for (let it = d.next(); it; it = d.next()) {
        kinds.add(it.beat.type);
        const full = planBeat(it, { reducedMotion: false });
        const calm = planBeat(it, { reducedMotion: true });
        assert.ok(full.duration >= 0 && Number.isFinite(full.duration), it.beat.type);
        assert.ok(calm.duration <= durations.reduced.max, `${it.beat.type} reduced ${calm.duration}`);
        assert.ok(calm.moves.every((mv) => !mv.arc), `${it.beat.type} arcs under reduced motion`);
        for (const mv of full.moves) assert.ok(mv.delay >= 0 && mv.duration >= 0);
      }
      d.reconcile();
    }
  }
  for (const k of ['reset', 'post', 'deal', 'call', 'check', 'street', 'award']) assert.ok(kinds.has(k), k);
});

test('a deal plan flies each card from the deck, hero cards turning face up', () => {
  const d = new Director({ bestFive });
  d.update(null);
  d.update(framesOf(fixtures.hands[0], 0)[0]);
  let item;
  while ((item = d.next()) && item.beat.type !== 'deal');
  const plan = planBeat(item, { reducedMotion: false });
  const cards = plan.moves.filter((m) => m.kind === 'card');
  assert.equal(cards.length, 4);
  assert.ok(cards.every((m) => m.from && m.from.x === LAYOUT.deck.x && m.arc));
  const hero = cards.filter((m) => m.id.startsWith('s0'));
  assert.ok(hero.every((m) => m.faceUp));
  const villain = cards.filter((m) => m.id.startsWith('s1'));
  assert.ok(villain.every((m) => !m.faceUp));
  // staggered, in dealing order
  const delays = cards.map((m) => m.delay);
  assert.deepEqual([...delays].sort((a, b) => a - b), delays);
});

// ── timeline ────────────────────────────────────────────────────────────────

test('the timeline runs tweens in order, finishes a backlog at once, and eases within bounds', () => {
  const tl = new Timeline();
  const log = [];
  tl.add({ delay: 0, duration: 100, update: (k) => log.push(['a', k]), done: () => log.push(['a', 'done']) });
  tl.add({ delay: 50, duration: 0, start: () => log.push(['b', 'start']), done: () => log.push(['b', 'done']) });
  tl.tick(40);
  assert.ok(!log.some(([n]) => n === 'b'));
  tl.tick(20);
  assert.ok(log.some(([n, v]) => n === 'b' && v === 'done'));
  assert.ok(tl.active);
  tl.tick(100);
  assert.ok(!tl.active);
  assert.deepEqual(log.filter(([, v]) => v === 'done').map(([n]) => n), ['b', 'a']);

  const t2 = new Timeline();
  let last = 0;
  let chained = false;
  t2.add({ duration: 1000, update: (k) => (last = k), done: () => t2.add({ duration: 5, done: () => (chained = true) }) });
  t2.finish();
  assert.equal(last, 1);
  assert.ok(chained, 'a tween scheduled from done() is finished too');
  assert.ok(!t2.active);

  for (const group of Object.values(Easing)) {
    for (const [name, f] of Object.entries(group)) {
      assert.ok(Math.abs(f(0)) < 1e-9, name);
      assert.ok(Math.abs(f(1) - 1) < 1e-9, name);
    }
  }
  const p = arc({ x: 0, y: 0, z: 0 }, { x: 1, y: 0, z: 0 }, 0.1, 0.5);
  assert.ok(Math.abs(p.y - 0.1) < 1e-9 && Math.abs(p.x - 0.5) < 1e-9);
});

// ── chips ───────────────────────────────────────────────────────────────────

test('chip breakdowns cover the amount, stay within their caps, and fill out small stacks', () => {
  for (const sb of [1, 5, 50, 1000]) {
    for (const amount of [1, 2, 3, 7, 99, 200, 1234, 20000, 987654]) {
      for (const kind of ['stack', 'bet', 'pot', 'flight']) {
        const parts = breakdown(amount, sb, kind);
        const count = parts.reduce((a, p) => a + p.count, 0);
        assert.ok(count > 0);
        assert.ok(count <= { stack: 60, bet: 24, pot: 48, flight: 24 }[kind]);
        assert.ok(parts.every((p) => p.denom >= minDenomIndex(sb)));
        const shown = shownValue(parts);
        if (count < { stack: 60, bet: 24, pot: 48, flight: 24 }[kind]) {
          assert.ok(shown >= amount && shown - amount < DENOMS[minDenomIndex(sb)].value, `${amount}@${sb} → ${shown}`);
        }
      }
    }
  }
  assert.deepEqual(breakdown(0, 1), []);
  // 200 at 1/2 is a stack, not two black chips
  const stack = breakdown(200, 1, 'stack');
  assert.ok(stack.reduce((a, p) => a + p.count, 0) >= 10);
  const layout = pileLayout(stack, 0.02);
  assert.equal(layout.length, stack.reduce((a, p) => a + p.count, 0));
  assert.ok(layout.every((c) => c.level < COLUMN_MAX && c.jitter >= 0 && c.jitter < 1));
});

// ── card atlas ──────────────────────────────────────────────────────────────

test('the card atlas never evicts a card in use, and its rects stay inside the texture', () => {
  const slots = new AtlasSlots();
  for (const hand of fixtures.hands) {
    const inUse = [...hand.final.seats.flatMap((s) => s.hole), ...hand.final.board];
    slots.retain(inUse);
    for (const c of inUse) slots.slotFor(c);
    const got = inUse.map((c) => slots.peek(c));
    assert.ok(got.every((s) => s != null && s >= 1 && s < ATLAS.slots));
    assert.equal(new Set(got).size, new Set(inUse).size, 'two cards share a slot');
  }
  const a = new AtlasSlots();
  const first = a.slotFor(12);
  assert.ok(first.fresh);
  assert.ok(!a.slotFor(12).fresh);
  for (let s = 0; s < ATLAS.slots; s++) {
    const [u, v, du, dv] = a.uvRect(s);
    assert.ok(u >= 0 && v >= 0 && u + du <= 1 && v + dv <= 1);
  }
  assert.deepEqual(cardParts(12), { rank: 'A', suit: 0, court: null });
  assert.deepEqual(cardParts(51), { rank: 'A', suit: 3, court: null });
  assert.deepEqual(cardParts(13 * 2 + 11), { rank: 'K', suit: 2, court: 'king' });
  assert.deepEqual(cardParts(8), { rank: '10', suit: 0, court: null });
  for (let r = 0; r <= 8; r++) assert.equal(pipLayout(r).length, r + 2, `pips for rank ${r}`);
});

test('every face and the back draw on a recording canvas without throwing', () => {
  const calls = [];
  const ctx = new Proxy(
    {},
    {
      get(target, prop) {
        if (prop in target) return target[prop];
        if (prop === 'measureText') return () => ({ width: 10 });
        return (...args) => calls.push(prop);
      },
      set(target, prop, value) {
        target[prop] = value;
        return true;
      },
    },
  );
  for (let c = 0; c < 52; c++) drawFace(ctx, 0, 0, 400, 560, c, { fourColour: c % 2 === 0 });
  drawBack(ctx, 0, 0, 400, 560, { colour: '#7a1d2e', accent: '#d9b46a' });
  assert.ok(calls.includes('fill') && calls.includes('fillText'));
});

// ── picking ─────────────────────────────────────────────────────────────────

test('felt picking finds the hero cards, the pot, the stack and the far seat', () => {
  const m = emptyModel();
  m.seats[0] = { ...m.seats[0], stack: 100, cards: [1, 2] };
  m.seats[1] = { ...m.seats[1], stack: 100, cards: [null, null] };
  m.pot = 10;
  const near = LAYOUT.near;
  assert.deepEqual(pickOnFelt(near.hole[0], m), { type: 'pick', target: 'heroCards', seat: 0 });
  assert.deepEqual(pickOnFelt(LAYOUT.pot, m), { type: 'pick', target: 'pot', seat: null });
  assert.deepEqual(pickOnFelt(near.stack, m), { type: 'pick', target: 'stack', seat: 0 });
  assert.deepEqual(pickOnFelt(LAYOUT.far.hole[0], m), { type: 'pick', target: 'seat', seat: 1 });
  assert.equal(pickOnFelt({ x: 0.7, z: 0.4 }, m), null);
  m.pot = 0;
  assert.equal(pickOnFelt(LAYOUT.pot, m), null);
  assert.ok(CARD.w > 0.06);
});

test('beatsFor ignores entries it does not draw', () => {
  assert.deepEqual(beatsFor({ ev: 'nonsense' }, emptyModel(), testdata('view_new.json')), []);
});

// ── inspection ──────────────────────────────────────────────────────────────

/** A table mid-hand: hero seat 0 with A♠ K♥, three board cards, villain hidden. */
function peekModel() {
  const m = emptyModel();
  m.hero = 0;
  m.button = 0;
  m.seats[0] = { ...m.seats[0], stack: 180, cards: [12, 50] };
  m.seats[1] = { ...m.seats[1], stack: 180, cards: [null, null] };
  m.board = [0, 13, 26];
  m.pot = 40;
  return m;
}

/** Run `insp` for `ms` in 16 ms steps, returning each step's `s` for `group`. */
function run(insp, ms, group) {
  const out = [];
  for (let t = 0; t < ms; t += 16) {
    insp.tick(16);
    const g = insp.groups.get(group);
    out.push(g ? g.s : 0);
  }
  return out;
}

test('inspection groups: the hero cards, the board, and the other seat only once shown', () => {
  const m = peekModel();
  assert.deepEqual(groupCards(m, 'hole'), { ids: ['s0c0', 's0c1'], cards: [12, 50] });
  assert.deepEqual(groupCards(m, 'board'), { ids: ['b0', 'b1', 'b2'], cards: [0, 13, 26] });
  assert.equal(groupCards(m, 'villain'), null, 'face-down cards are never inspected');
  assert.deepEqual(groupsOf(m), ['hole', 'board']);
  m.seats[1].cards = [7, 8];
  assert.deepEqual(groupCards(m, 'villain'), { ids: ['s1c0', 's1c1'], cards: [7, 8] });
  assert.deepEqual(groupsOf(m), ['hole', 'board', 'villain']);
  // from seat 1 the groups follow the hero
  m.hero = 1;
  assert.deepEqual(groupCards(m, 'hole').ids, ['s1c0', 's1c1']);
  assert.deepEqual(groupCards(m, 'villain').ids, ['s0c0', 's0c1']);
  m.hero = 0;
  m.seats[1].mucked = true;
  assert.equal(groupCards(m, 'villain'), null, 'a mucked hand is not shown');
  m.board = [];
  assert.equal(groupCards(m, 'board'), null);
  assert.equal(groupCards(m, 'chips'), null);
});

test('felt points find the group whose cards cover them, and nothing else', () => {
  const m = peekModel();
  assert.equal(groupOnFelt(LAYOUT.near.hole[1], m), 'hole');
  assert.equal(groupOnFelt(LAYOUT.board[2], m), 'board');
  assert.equal(groupOnFelt(LAYOUT.board[4], m), null, 'the river is not out yet');
  assert.equal(groupOnFelt(LAYOUT.far.hole[0], m), null, 'face down');
  assert.equal(groupOnFelt(LAYOUT.pot, m), null);
  assert.equal(groupOnFelt(LAYOUT.near.stack, m), null);
  m.seats[1].cards = [7, 8];
  assert.equal(groupOnFelt(LAYOUT.far.hole[0], m), 'villain');
  assert.equal(groupOnFelt(null, m), null);
});

test('enter lifts on an ease-out in ~700 ms, leave drops on an ease-in in ~500 ms', () => {
  const m = peekModel();
  const events = [];
  const insp = new Inspector({ random: () => 0 });
  insp.onPeek = (e) => events.push(e);
  assert.ok(insp.enter('hole', groupCards(m, 'hole')));
  assert.deepEqual(events, [{ group: 'hole', inspecting: true, cards: [12, 50] }]);
  assert.equal(insp.enter('hole', groupCards(m, 'hole')), false, 'entering again is a no-op');
  const up = run(insp, 704, 'hole');
  assert.equal(up.at(-1), 1);
  assert.equal(insp.moving, false);
  assert.ok(up.findIndex((s) => s >= 1) >= Math.floor(PEEK.rise / 16) - 1, 'takes the whole travel time');
  for (let i = 1; i < up.length; i++) assert.ok(up[i] >= up[i - 1], 'never goes back');
  // ease-out: past half way well before half the time
  assert.ok(up[Math.floor(up.length / 4)] > 0.4);
  assert.ok(insp.leave());
  assert.deepEqual(events[1], { group: 'hole', inspecting: false, cards: [12, 50] });
  const down = run(insp, 512, 'hole');
  assert.ok(insp.idle, 'landed and forgotten');
  assert.ok(down.findIndex((s) => s === 0) >= Math.floor(PEEK.drop / 16) - 1);
  // ease-in: still mostly up a quarter of the way through
  assert.ok(down[Math.floor(down.length / 4)] > 0.9);
  assert.equal(insp.levelOf('s0c0'), 0);
  assert.equal(insp.leave(), false, 'nothing to drop');
});

test('re-entering mid-drop reverses from where the cards are: no snap, same flourish, nothing queued', () => {
  const m = peekModel();
  let r = 0;
  const insp = new Inspector({ random: () => [0.1, 0.9][r++ % 2] });
  insp.enter('board', groupCards(m, 'board'));
  const flourish = insp.groups.get('board').flourish;
  const trace = run(insp, 400, 'board');
  insp.leave();
  trace.push(...run(insp, 160, 'board'));
  const mid = insp.groups.get('board');
  assert.ok(mid.s > 0 && mid.s < 1 && mid.dir < 0);
  insp.enter('board', groupCards(m, 'board'));
  assert.equal(insp.groups.get('board').flourish, flourish, 'a reversal keeps its flourish');
  trace.push(...run(insp, 720, 'board'));
  assert.equal(insp.groups.get('board').s, 1);
  for (let i = 1; i < trace.length; i++) assert.ok(Math.abs(trace[i] - trace[i - 1]) < 0.08, `jump at step ${i}`);
  // rapid in and out never stacks anything up
  for (let i = 0; i < 20; i++) {
    insp.leave();
    insp.tick(5);
    insp.enter('board', groupCards(m, 'board'));
    insp.tick(5);
  }
  assert.equal(insp.groups.size, 1);
  run(insp, 720, 'board');
  assert.equal(insp.groups.get('board').s, 1);
});

test('switching groups drops the old one while the new one rises', () => {
  const m = peekModel();
  const events = [];
  const insp = new Inspector();
  insp.onPeek = (e) => events.push([e.group, e.inspecting]);
  insp.enter('hole', groupCards(m, 'hole'));
  run(insp, 300, 'hole');
  insp.enter('board', groupCards(m, 'board'));
  assert.equal(insp.active, 'board');
  assert.equal(insp.groups.get('hole').dir, -1);
  assert.deepEqual(events, [['hole', true], ['hole', false], ['board', true]]);
  run(insp, 720, 'board');
  assert.deepEqual([...insp.groups.keys()], ['board']);
});

test('a new frame drops the group first; while blocked nothing lifts; fast-forward lands at once', () => {
  const m = peekModel();
  const insp = new Inspector();
  insp.enter('hole', groupCards(m, 'hole'));
  run(insp, 720, 'hole');
  // the scene's update(): a queued beat drops the group, busy blocks lifting
  insp.dropAll();
  insp.setBlocked(true);
  assert.equal(insp.active, null);
  assert.equal(insp.enter('board', groupCards(m, 'board')), false, 'no lift while the director plays');
  assert.equal(insp.idle, false, 'still landing: the next beat waits for idle');
  run(insp, 512, 'hole');
  assert.ok(insp.idle, 'landed: the beat may play');
  insp.setBlocked(false);
  assert.ok(insp.enter('board', groupCards(m, 'board')));
  run(insp, 200, 'board');
  insp.reset();
  assert.ok(insp.idle);
  assert.equal(insp.active, null);
  // the inspector never touched the model
  assert.deepEqual(m, peekModel());
});

test('reduced motion is a short crossfade with no flourish', () => {
  const m = peekModel();
  const insp = new Inspector({ reducedMotion: true });
  insp.enter('hole', groupCards(m, 'hole'));
  assert.equal(insp.groups.get('hole').mode, 'fade');
  const up = run(insp, PEEK.fade + 16, 'hole');
  assert.equal(up.at(-1), 1);
  assert.ok(up.length * 16 <= 240);
  insp.leave();
  run(insp, PEEK.fade + 16, 'hole');
  assert.ok(insp.idle);
  // switching it on mid-way applies from the next tween
  insp.setReducedMotion(false);
  insp.enter('hole', groupCards(m, 'hole'));
  assert.equal(insp.groups.get('hole').mode, 'motion');
});

test('every flourish starts and ends on the plain pose, and is chosen uniformly', () => {
  assert.ok(FLOURISHES.length >= 4);
  for (const name of FLOURISHES) {
    for (const [i, n] of [[0, 2], [1, 2], [0, 5], [4, 5], [2, 5]]) {
      for (const f of [0, 1]) {
        const o = flourishPose(name, f, i, n);
        for (const k of ['dx', 'dy', 'dz', 'roll']) assert.ok(Math.abs(o[k]) < 1e-9, `${name} ${k} at ${f}`);
        // a full turn is the plain pose
        for (const k of ['tumble', 'spin']) {
          const a = ((o[k] % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
          assert.ok(a < 1e-9 || Math.PI * 2 - a < 1e-9, `${name} ${k} at ${f}`);
        }
      }
      // and moves in between
      const mid = flourishPose(name, 0.5, i, n);
      assert.ok(Object.values(mid).some((v) => Math.abs(v) > 1e-3) || (name === 'fan' && i === (n - 1) / 2), `${name} does nothing`);
    }
    assert.ok(flourishPose(name, 0, 0, 2).sheen === 0);
  }
  const seen = new Map();
  for (let k = 0; k < 100; k++) {
    const insp = new Inspector({ random: () => k / 100 });
    insp.enter('hole', groupCards(peekModel(), 'hole'));
    seen.set(insp.lastFlourish, (seen.get(insp.lastFlourish) || 0) + 1);
  }
  assert.equal(seen.size, FLOURISHES.length);
  for (const n of seen.values()) assert.equal(n, 100 / FLOURISHES.length);
});

test('the face-on row fills about 80% of the shorter side and stays between the labels', () => {
  const fovY = (36 * Math.PI) / 180;
  const tan = Math.tan(fovY / 2);
  const px = (metres, d, h) => (metres * h) / (2 * d * tan);
  // two hole cards, landscape: height-bound at 80% of the height
  let lay = faceOnLayout(2, { fovY, w: 1000, h: 625 });
  assert.ok(Math.abs(px(CARD.h, lay.d, 625) - 500) < 1);
  assert.equal(lay.xs.length, 2);
  assert.ok(Math.abs(lay.xs[0] + lay.xs[1]) < 1e-12, 'centred');
  // five board cards: width-bound, inside 92% of the width
  lay = faceOnLayout(5, { fovY, w: 1000, h: 625 });
  const span = lay.xs[4] - lay.xs[0] + CARD.w;
  assert.ok(px(span, lay.d, 625) <= 920 + 1e-6);
  // a square phone stage
  lay = faceOnLayout(2, { fovY, w: 360, h: 360 });
  assert.ok(px(CARD.h, lay.d, 360) <= 0.8 * 360 + 1e-6);
  // labels at the top and bottom: the row fits between them
  const band = { top: 90, bottom: 520 };
  lay = faceOnLayout(2, { fovY, w: 1000, h: 625, band });
  const hPx = px(CARD.h, lay.d, 625);
  const centre = 625 / 2 - (lay.y * 625) / (2 * lay.d * tan);
  assert.ok(centre - hPx / 2 >= band.top - 1e-6 && centre + hPx / 2 <= band.bottom + 1e-6);
  assert.ok(lay.d > 0.05, 'beyond the near plane');
});

/** A stand-in element: attributes, style, hidden, and counted listeners. */
class FakeEl {
  constructor(attrs) {
    this.attrs = { ...attrs };
    this.style = {};
    this.hidden = true;
    this.listeners = new Map();
  }
  getAttribute(k) {
    return this.attrs[k] ?? null;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  addEventListener(t, fn) {
    if (!this.listeners.has(t)) this.listeners.set(t, new Set());
    this.listeners.get(t).add(fn);
  }
  removeEventListener(t, fn) {
    this.listeners.get(t)?.delete(fn);
  }
  get listenerCount() {
    let n = 0;
    for (const s of this.listeners.values()) n += s.size;
    return n;
  }
  fire(t, ev = {}) {
    const e = { ...ev, preventDefault() { e.prevented = true; }, stopPropagation() { e.stopped = true; } };
    for (const fn of this.listeners.get(t) || []) fn(e);
    return e;
  }
}

test('keyboard: Enter and Space toggle, Escape and blur drop, and dispose leaves no listeners', () => {
  const els = PEEK_GROUPS.map((g) => new FakeEl({ 'data-t3d-peek': g }));
  const root = { querySelectorAll: () => els };
  const log = [];
  let up = null;
  const keys = new PeekKeys(root, {
    onToggle: (g) => {
      up = up === g ? null : g;
      log.push(['toggle', g]);
    },
    onDrop: (g) => {
      const was = up === g;
      if (was) up = null;
      log.push(['drop', g]);
      return was;
    },
  });
  assert.ok(els.every((e) => e.listenerCount === 2));
  keys.sync(new Set(['hole', 'board']), null, new Map([['hole', { x: 10, y: 20, w: 100, h: 80 }]]));
  assert.deepEqual(
    els.map((e) => e.hidden),
    PEEK_GROUPS.map((g) => g !== 'hole' && g !== 'board'),
    'the face-down seats have no tab stop',
  );
  assert.equal(els[0].style.transform, 'translate(10.0px, 20.0px)');
  assert.equal(els[0].style.width, '100.0px');
  const enter = els[0].fire('keydown', { key: 'Enter' });
  assert.equal(up, 'hole');
  assert.ok(enter.prevented && enter.stopped, "the page's Enter (next hand) never sees it");
  keys.sync(new Set(['hole', 'board']), up, null);
  assert.equal(els[0].getAttribute('aria-pressed'), 'true');
  assert.equal(els[1].getAttribute('aria-pressed'), 'false');
  els[0].fire('keydown', { key: ' ' });
  assert.equal(up, null, 'Space toggles back down');
  els[1].fire('keydown', { key: 'Enter' });
  const esc = els[1].fire('keydown', { key: 'Escape' });
  assert.equal(up, null);
  assert.ok(esc.prevented && esc.stopped);
  const idle = els[1].fire('keydown', { key: 'Escape' });
  assert.ok(!idle.prevented && !idle.stopped, 'Escape with nothing up is left to the page');
  const other = els[0].fire('keydown', { key: '2' });
  assert.ok(!other.stopped, 'the action keys still reach the page');
  els[1].fire('keydown', { key: 'Enter' });
  els[1].fire('blur');
  assert.equal(up, null, 'Tab away drops');
  els[1].fire('keydown', { key: 'a' });
  assert.deepEqual(log.at(-1), ['drop', 'board'], 'other keys do nothing');
  keys.dispose();
  assert.ok(els.every((e) => e.listenerCount === 0), 'no listeners left');
  assert.ok(els.every((e) => e.hidden));
});

test('a disposed inspector lifts nothing and reports nothing', () => {
  const insp = new Inspector();
  const events = [];
  insp.onPeek = (e) => events.push(e);
  insp.enter('hole', groupCards(peekModel(), 'hole'));
  insp.dispose();
  assert.ok(insp.idle);
  assert.equal(insp.onPeek, null);
  assert.equal(insp.enter('board', groupCards(peekModel(), 'board')), false);
  assert.equal(insp.tick(16), false);
  assert.equal(events.length, 1);
});

// ── quality ─────────────────────────────────────────────────────────────────

test('the pixel ratio drops on slow windows, never below 1, and recovers slowly', () => {
  assert.equal(dprCap(3), 2);
  assert.equal(dprCap(3, { coarsePointer: true }), 1.5);
  assert.equal(dprCap(0.5), 1);
  assert.equal(dprCap(3, { maxDpr: 1.25 }), 1.25);
  assert.equal(startTier('auto', {}), 'high');
  assert.equal(startTier('auto', { coarsePointer: true }), 'low');
  assert.equal(startTier('auto', { cores: 4 }), 'low');
  assert.equal(startTier('low', {}), 'low');

  const a = new AdaptiveDpr({ max: 2 });
  const slow = () => {
    let r = null;
    for (let i = 0; i < 60; i++) r = a.sample(30) ?? r;
    return r;
  };
  assert.equal(slow(), 1.75);
  for (let i = 0; i < 10; i++) slow();
  assert.equal(a.current, 1);
  assert.equal(a.sample(500), null, 'an idle gap is not a slow frame');
  const fast = () => {
    for (let i = 0; i < 60; i++) a.sample(8);
  };
  fast();
  fast();
  assert.equal(a.current, 1, 'two good windows are not enough');
  fast();
  assert.equal(a.current, 1.25);
});


// ── group tables (ADR-2043) ─────────────────────────────────────────────────

const multiway = JSON.parse(readFileSync(join(here, '../../nostr-bbs-poker/tests/fixtures/multiway.json'), 'utf8'));
/** The recorded multi-way hands the scene draws: three to six seats. */
const groupHands = multiway.hands.filter((h) => h.cfg.seats.length <= MAX_SEATS);

/** The frames the page sends for one recorded multi-way hand, seen from `seat`. */
function multiFramesOf(hand, seat) {
  const key = hand.cfg.seedHex;
  const frames = [{ handKey: key, view: seatView(hand.dealt, seat), log: hand.dealt.log }];
  for (const step of hand.steps) frames.push({ handKey: key, view: seatView(step.after, seat), log: step.after.log });
  return frames;
}

/** Play `frames` through a fresh director, requiring no drift at any step. */
function landAll(frames, label) {
  const d = new Director({ bestFive, maxQueue: 1e9 });
  d.update(null);
  for (const frame of frames) {
    d.update(frame);
    drain(d);
    const diff = diffModels(d.model, d.target);
    assert.deepEqual(diff, [], `${label}: ${JSON.stringify(diff)}`);
    d.reconcile();
  }
  assert.equal(d.drift, 0, label);
  return d;
}

/**
 * A seeded multi-way no-limit hand of `n` seats with uneven stacks, played
 * with a mix that goes all in often (side pots, run-outs, refunds), as the
 * frames each seat's page would receive. Returns `{frames(seat), final}`.
 */
function playGroupHand(rng, n, idx) {
  const bb = 10;
  const stacks = Array.from({ length: n }, () => {
    const k = rng();
    return k < 0.3 ? bb * (1 + ((rng() * 5) | 0)) : k < 0.6 ? bb * (8 + ((rng() * 20) | 0)) : bb * 100;
  });
  let seed = '';
  for (let i = 0; i < 8; i++) seed += ((rng() * 0x100000000) >>> 0).toString(16).padStart(8, '0');
  let h = newHand({ seats: stacks.map((stack, i) => ({ name: `P${i}`, stack })), button: idx % n, sb: bb / 2, bb, seedHex: seed });
  const states = [h];
  for (let guard = 0; guard < 400 && h.phase === 'act'; guard++) {
    const L = legal(h);
    const r = rng();
    let a;
    if (L.actions.includes('raise') && r < 0.25) a = { seat: L.seat, action: 'raise', amount: L.maxRaiseTo };
    else if (L.actions.includes('bet') && r < 0.25) a = { seat: L.seat, action: 'bet', amount: L.maxRaiseTo };
    else if (L.actions.includes('raise') && r < 0.35) a = { seat: L.seat, action: 'raise', amount: L.minRaiseTo };
    else if (L.actions.includes('fold') && r > 0.85) a = { seat: L.seat, action: 'fold' };
    else if (L.actions.includes('check')) a = { seat: L.seat, action: 'check' };
    else if (L.actions.includes('call')) a = { seat: L.seat, action: 'call' };
    else a = { seat: L.seat, action: L.actions[0], amount: L.minRaiseTo };
    h = act(h, a);
    states.push(h);
  }
  assert.equal(h.phase, 'done', 'the generated hand finished');
  return {
    final: h,
    frames: (seat) => states.map((st) => ({ handKey: seed, view: seatView(st, seat), log: st.log })),
  };
}

test('group seats ring the felt: the hero at the bottom, play running to the left, heads-up unchanged', () => {
  // heads-up is exactly the near and far sides it always was
  const hu = seatLayout(2);
  for (const k of ['hole', 'stack', 'bet', 'button', 'seat']) {
    assert.deepEqual(hu[0][k], LAYOUT.near[k]);
    assert.deepEqual(hu[1][k], LAYOUT.far[k]);
  }
  assert.equal(holeYaw(hu[0], 0), LAYOUT.near.holeYaw[0]);
  assert.equal(holeYaw(hu[1], 1), LAYOUT.far.holeYaw[1]);
  assert.equal(spotsFor(2).deck, LAYOUT.deck);
  // the far seat heads-up is turned half a revolution: folded to square
  assert.ok(Math.abs(foldYaw(Math.PI)) < 1e-12);
  // the felt's edge is continuous all the way round
  for (let i = 0; i < 400; i++) {
    const a = edgeAt((i / 400) * PERIMETER);
    const b = edgeAt(((i + 1) / 400) * PERIMETER);
    assert.ok(Math.hypot(a.x - b.x, a.z - b.z) < (PERIMETER / 400) * 1.01, `edge jumps at ${i}`);
  }
  for (let n = 3; n <= MAX_SEATS; n++) {
    const ring = seatLayout(n);
    assert.equal(ring.length, n);
    // the hero sits at the bottom centre, nearest the camera
    assert.ok(Math.abs(ring[0].bet.x) < 1e-9 && ring[0].bet.z > 0);
    // the seat to the hero's left is on the −x side; the one to the right on +x
    assert.ok(ring[1].bet.x < 0, `n=${n}: seat 1 sits to the hero's left`);
    assert.ok(ring[n - 1].bet.x > 0, `n=${n}: the last seat sits to the hero's right`);
    for (let hero = 0; hero < n; hero++) {
      for (let seat = 0; seat < n; seat++) {
        assert.equal(anchorsFor(seat, hero, n), ring[positionOf(seat, hero, n)]);
      }
      assert.equal(anchorsFor(hero, hero, n), ring[0], 'the hero is always nearest the camera');
    }
  }
});

/** Every footprint on a table of `n` seats: cards as turned rectangles, piles as discs. */
function footprints(n) {
  const R = { stack: 0.065, bet: 0.05, pot: 0.055, button: 0.032 };
  const hw = CARD.w / 2;
  const hh = CARD.h / 2;
  const out = [];
  seatLayout(n).forEach((a, p) => {
    a.hole.forEach((c, i) => out.push({ who: `p${p}.hole${i}`, pair: `p${p}`, rect: [c.x, c.z, hw, hh, holeYaw(a, i)] }));
    out.push({ who: `p${p}.stack`, circ: [a.stack.x, a.stack.z, R.stack] });
    out.push({ who: `p${p}.bet`, circ: [a.bet.x, a.bet.z, R.bet] });
    out.push({ who: `p${p}.button`, circ: [a.button.x, a.button.z, R.button] });
  });
  LAYOUT.board.forEach((c, i) => out.push({ who: `board${i}`, pair: 'board', rect: [c.x, c.z, hw, hh, 0] }));
  out.push({ who: 'pot', circ: [LAYOUT.pot.x, LAYOUT.pot.z, R.pot] });
  const sp = spotsFor(n);
  out.push({ who: 'deck', rect: [sp.deck.x, sp.deck.z, hw, hh, Math.PI / 2] });
  out.push({ who: 'muck', circ: [sp.muck.x, sp.muck.z, Math.hypot(hw, hh) + 0.014] });
  return out;
}
/** A turned rectangle's corners: three's yaw takes local x to (cos, −sin). */
function corners([x, z, w, h, y]) {
  const c = Math.cos(y);
  const s = Math.sin(y);
  return [[-w, -h], [w, -h], [w, h], [-w, h]].map(([a, b]) => [x + a * c + b * s, z - a * s + b * c]);
}
function overlaps(a, b) {
  if (a.circ && b.circ) return Math.hypot(a.circ[0] - b.circ[0], a.circ[1] - b.circ[1]) < a.circ[2] + b.circ[2];
  if (a.rect && b.rect) {
    const pa = corners(a.rect);
    const pb = corners(b.rect);
    const axes = [a.rect[4], b.rect[4]].flatMap((y) => [[Math.cos(y), -Math.sin(y)], [Math.sin(y), Math.cos(y)]]);
    const span = (ps, ax) => ps.map(([x, z]) => x * ax[0] + z * ax[1]);
    return axes.every((ax) => {
      const p = span(pa, ax);
      const q = span(pb, ax);
      return Math.max(...p) > Math.min(...q) && Math.max(...q) > Math.min(...p);
    });
  }
  const c = a.circ ? a : b;
  const [x, z, w, h, y] = (a.rect ? a : b).rect;
  const dx = c.circ[0] - x;
  const dz = c.circ[1] - z;
  const lx = dx * Math.cos(y) - dz * Math.sin(y);
  const lz = dx * Math.sin(y) + dz * Math.cos(y);
  return Math.hypot(Math.max(Math.abs(lx) - w, 0), Math.max(Math.abs(lz) - h, 0)) < c.circ[2];
}
function onFelt(x, z, r) {
  const straight = TABLE.halfLength - TABLE.halfDepth;
  return Math.hypot(Math.max(Math.abs(x) - straight, 0), z) + r <= TABLE.halfDepth;
}

test('at every table size nothing on the felt overlaps and nothing hangs off it (heads-up is the control)', () => {
  for (let n = 2; n <= MAX_SEATS; n++) {
    const fp = footprints(n);
    for (const f of fp) {
      const pts = f.circ ? [f.circ] : corners(f.rect).map(([x, z]) => [x, z, 0]);
      for (const [x, z, r] of pts) assert.ok(onFelt(x, z, r), `n=${n}: ${f.who} hangs off the felt`);
    }
    for (let i = 0; i < fp.length; i++) {
      for (let j = i + 1; j < fp.length; j++) {
        if (fp[i].pair && fp[i].pair === fp[j].pair) continue;
        assert.ok(!overlaps(fp[i], fp[j]), `n=${n}: ${fp[i].who} overlaps ${fp[j].who}`);
      }
    }
  }
  // the check bites: the heads-up bet line pushed onto the hole cards fails it
  const bad = footprints(2).map((f) => (f.who === 'p0.bet' ? { ...f, circ: [0, 0.33, 0.05] } : f));
  assert.ok(bad.some((f, i) => bad.some((g, j) => j > i && !(f.pair && f.pair === g.pair) && overlaps(f, g))));
});

test('every recorded multi-way hand of three to six seats lands from every seat with no drift', () => {
  const sizes = new Set();
  for (const hand of groupHands) {
    const n = hand.cfg.seats.length;
    sizes.add(n);
    for (let seat = 0; seat < n; seat++) {
      const d = landAll(multiFramesOf(hand, seat), `hand ${hand.cfg.seedHex.slice(0, 8)} n=${n} seat ${seat}`);
      const final = modelFromView(seatView(hand.final, seat), hand.cfg.seedHex, bestFive);
      assert.deepEqual(diffModels(d.model, final), []);
    }
  }
  assert.deepEqual([...sizes].sort(), [3, 4, 5, 6]);
  assert.ok(groupHands.length >= 60, `only ${groupHands.length} hands`);
});

test('multi-way frames that skip states still land without drift', () => {
  for (const hand of groupHands) {
    const n = hand.cfg.seats.length;
    for (let seat = 0; seat < n; seat++) {
      const frames = multiFramesOf(hand, seat);
      landAll(frames.filter((_, i) => i % 3 === 0 || i === frames.length - 1), `sparse ${hand.cfg.seedHex.slice(0, 8)} seat ${seat}`);
    }
  }
});

test('generated all-in-heavy group hands land with no drift, and cover side pots, splits, run-outs, refunds and fold-outs at every size', () => {
  const rng = rngFromSeed('7a'.repeat(32));
  for (let n = 3; n <= MAX_SEATS; n++) {
    const seen = { multiPot: 0, split: 0, runout: 0, refund: 0, foldout: 0, hands: 0 };
    for (let i = 0; i < 400 && !(seen.hands >= 40 && Object.values(seen).every((v) => v > 0)); i++) {
      const g = playGroupHand(rng, n, i);
      seen.hands += 1;
      const r = g.final.result;
      if (r.pots.length > 1) seen.multiPot += 1;
      if (r.winners.length > 1) seen.split += 1;
      if (g.final.log.some((e) => e.ev === 'runout')) seen.runout += 1;
      if (g.final.log.some((e) => e.ev === 'refund')) seen.refund += 1;
      if (g.final.log.some((e) => e.ev === 'win')) seen.foldout += 1;
      for (let seat = 0; seat < n; seat++) {
        const d = landAll(g.frames(seat), `generated n=${n} #${i} seat ${seat}`);
        assert.deepEqual(diffModels(d.model, modelFromView(seatView(g.final, seat), d.handKey, bestFive)), []);
      }
    }
    for (const [k, v] of Object.entries(seen)) assert.ok(v > 0, `n=${n}: no ${k} among ${seen.hands} hands`);
  }
});

// The scene holds `busy` (and so the page's action bar) from the first beat it
// starts until its queue is empty, and re-seats to each beat's `after` as the
// beat starts; a snap re-seats at once. So the group's first frame must reach
// the scene as a snap or as beats whose very first one lands on the group's
// size, whether the heads-up hand before it has finished animating or not.
test('a group hand after a heads-up hand re-seats on its first beat, finished or mid-animation', () => {
  const six = groupHands.find((h) => h.cfg.seats.length === 6);
  const first = multiFramesOf(six, 0)[0];
  assert.equal(first.view.seats.length, 6);
  for (const tail of [false, true]) {
    const d = new Director({ bestFive, maxQueue: 1e9 });
    d.update(null);
    const heads = framesOf(fixtures.hands[0], 0);
    for (const f of heads) {
      d.update(f);
      // tail: the heads-up hand's last beats are still queued when the group deals
      if (!tail || f !== heads[heads.length - 1]) {
        drain(d);
        d.reconcile();
      }
    }
    assert.equal(d.model.seats.length, 2);
    const queuedBefore = d.pending;
    assert.equal(tail, queuedBefore > 0, 'only the tail case leaves heads-up beats queued');
    assert.equal(d.update(first), 'queued', `tail=${tail}: a new hand is never reconcile-only`);
    const items = [];
    for (let it = d.next(); it; it = d.next()) items.push(it);
    const fromGroup = items.slice(queuedBefore);
    assert.equal(fromGroup[0].beat.type, 'reset');
    assert.ok(fromGroup.every((it) => it.after.seats.length === 6), `tail=${tail}: every group beat lands on six seats`);
    // no gap: the heads-up tail runs straight into the reset, so busy never drops between them
    assert.ok(items.slice(0, queuedBefore).every((it) => it.after.seats.length === 2));
  }
  // a scene mounted on the group's first frame snaps straight to six
  const fresh = new Director({ bestFive });
  assert.equal(fresh.update(first), 'snap');
  assert.equal(fresh.model.seats.length, 6);
});

test('one director follows a table that changes size between hands, with no drift', () => {
  const d = new Director({ bestFive, maxQueue: 1e9 });
  d.update(null);
  const seq = [fixtures.hands[0], groupHands.find((h) => h.cfg.seats.length === 6), fixtures.hands[1], groupHands.find((h) => h.cfg.seats.length === 3)];
  for (const hand of seq) {
    const frames = hand.cfg.seats.length === 2 ? framesOf(hand, 0) : multiFramesOf(hand, 0);
    for (const f of frames) {
      d.update(f);
      drain(d);
      assert.deepEqual(diffModels(d.model, d.target), []);
      d.reconcile();
    }
  }
  assert.equal(d.drift, 0);
});

test('every group beat has a plan; cards come from the group deck and rest at their own seat', () => {
  let deals = 0;
  for (const hand of groupHands) {
    const n = hand.cfg.seats.length;
    const seat = 1 % n;
    const d = new Director({ bestFive, maxQueue: 1e9 });
    d.update(null);
    for (const f of multiFramesOf(hand, seat)) {
      d.update(f);
      for (let item = d.next(); item; item = d.next()) {
        const plan = planBeat(item);
        assert.ok(Number.isFinite(plan.duration) && plan.duration >= 0);
        const reduced = planBeat(item, { reducedMotion: true });
        assert.ok(reduced.duration <= durations.reduced.max && reduced.moves.every((m) => !m.arc));
        // piles name every pile id, and past the last seat they are empty
        assert.deepEqual(Object.keys(plan.piles).sort(), [...PILE_IDS].sort());
        for (let s = n; s < MAX_SEATS; s++) assert.equal(plan.piles[`stack${s}`] + plan.piles[`bet${s}`], 0);
        if (item.beat.type === 'deal') {
          deals += 1;
          const flights = plan.moves.filter((m) => m.kind === 'card');
          assert.ok(flights.length >= 2 * hand.final.seats.filter((x) => !x.out).length);
          assert.ok(flights.every((m) => m.from.x === spotsFor(n).deck.x && m.from.z === spotsFor(n).deck.z));
        }
        // every visible hole card rests at its own seat's anchor, or in the muck
        const poses = posesOf(item.after);
        for (let s = 0; s < MAX_SEATS; s++) {
          for (let c = 0; c < 2; c++) {
            const p = poses[`s${s}c${c}`];
            if (s >= n) {
              assert.equal(p.visible, false, `seat ${s} does not exist at n=${n}`);
              continue;
            }
            if (!p.visible || item.after.seats[s].mucked) continue;
            const a = anchorsFor(s, item.after.hero, n).hole[c];
            assert.ok(Math.abs(p.x - a.x) < 1e-9 && Math.abs(p.z - a.z) < 1e-9);
          }
        }
      }
    }
  }
  assert.ok(deals >= groupHands.length);
  assert.equal(CARD_IDS.length, 2 * MAX_SEATS + 5);
});

test('the chip mesh holds every pile at its ceiling and every flight at once', () => {
  const capOf = (kind) => {
    let m = 0;
    for (const amt of [1, 7, 99, 999, 4321, 99999, 1234567, 99999999]) {
      for (const sb of [1, 5, 25, 100]) m = Math.max(m, breakdown(amt, sb, kind).reduce((a, p) => a + p.count, 0));
    }
    return m;
  };
  for (const kind of ['stack', 'bet', 'pot', 'flight']) assert.ok(capOf(kind) <= PILE_TARGET[kind].cap, kind);
  const worst = MAX_SEATS * (capOf('stack') + capOf('bet')) + capOf('pot') + 2 * MAX_SEATS * capOf('flight');
  assert.ok(worst <= chipCapacity(MAX_SEATS, 2 * MAX_SEATS), `${worst} chips`);
});

test('the atlas holds a six-way showdown without evicting a card in use', () => {
  assert.ok(ATLAS.slots - 1 >= 2 * MAX_SEATS + 5);
  assert.ok(ATLAS.cols * ATLAS.cellW <= ATLAS.width && ATLAS.rows * ATLAS.cellH <= ATLAS.height);
  assert.ok(Math.abs(ATLAS.cardW / ATLAS.cardH - 400 / 560) < 1e-9, 'the card keeps its shape');
  const slots = new AtlasSlots();
  const hand = Array.from({ length: 2 * MAX_SEATS + 5 }, (_, i) => (i * 3) % 52);
  slots.retain(hand);
  const got = new Map(hand.map((c) => [c, slots.slotFor(c).slot]));
  assert.equal(new Set(got.values()).size, hand.length, 'every face has its own slot');
  for (const c of hand) assert.equal(slots.peek(c), got.get(c));
});

test('at a group table a tap finds each seat, and each shown hand is its own inspection group', () => {
  for (let n = 3; n <= MAX_SEATS; n++) {
    for (const hero of [0, n - 1]) {
      const m = emptyModel();
      m.hero = hero;
      m.seats = Array.from({ length: n }, (_, i) => ({ stack: 100, bet: 0, folded: false, allIn: false, out: false, cards: i === hero ? [1, 2] : [null, null], mucked: false }));
      m.board = [10, 11, 12];
      for (let s = 0; s < n; s++) {
        const a = anchorsFor(s, hero, n);
        const want = s === hero ? { type: 'pick', target: 'heroCards', seat: hero } : { type: 'pick', target: 'seat', seat: s };
        assert.deepEqual(pickOnFelt(a.hole[0], m), want, `n=${n} hero ${hero} seat ${s}`);
        if (s !== hero) assert.deepEqual(pickOnFelt(a.stack, m), want);
      }
      assert.equal(groupCards(m, 'villain'), null, 'no villain at a group table');
      assert.deepEqual(groupsOf(m), ['hole', 'board']);
      // seat (hero+1) shows down; seat (hero+2) folds face down
      const shown = (hero + 1) % n;
      m.seats[shown].cards = [40, 41];
      m.seats[(hero + 2) % n].folded = true;
      m.seats[(hero + 2) % n].mucked = true;
      assert.deepEqual(groupsOf(m), ['hole', 'board', `seat${shown}`]);
      assert.equal(seatOfGroup(m, `seat${shown}`), shown);
      assert.equal(seatOfGroup(m, `seat${hero}`), null, "the hero's own cards are 'hole'");
      assert.equal(seatOfGroup(m, `seat${n}`), null, 'no such seat');
      assert.equal(groupOnFelt(anchorsFor(shown, hero, n).hole[1], m), `seat${shown}`);
      assert.equal(groupOnFelt(anchorsFor((hero + 2) % n, hero, n).hole[0], m), null);
    }
  }
});

test('seat tags that would touch are lifted apart, nearer seat first', async () => {
  const { separate } = await import('../js/table3d/tags.js');
  // control: tags already clear of each other stay where they project
  const clear = [{ x: 60, y: 300, hw: 50, hh: 15 }, { x: 250, y: 300, hw: 50, hh: 15 }];
  separate(clear);
  assert.deepEqual(clear.map((b) => b.y), [300, 300]);
  // the 390px six-seat case seen in the browser: Gunner (nearer) and Cook
  // overlapped by 4px; Cook, farther (higher), moves up, Gunner stays
  const gunner = { x: 91, y: 340, hw: 54, hh: 16 };
  const cook = { x: 190, y: 321, hw: 48, hh: 16 };
  separate([cook, gunner]);
  assert.equal(gunner.y, 340);
  assert.ok(cook.y <= gunner.y - gunner.hh - cook.hh, `cook lifted clear (${cook.y})`);
  // never above the canvas top, even when that leaves an overlap
  const low = { x: 50, y: 20, hw: 40, hh: 12 };
  const high = { x: 60, y: 15, hw: 40, hh: 12 };
  separate([low, high]);
  assert.equal(high.y, 12);
  // a chain: each farther tag clears the one below it
  const chain = [0, 1, 2].map((i) => ({ x: 100 + i * 10, y: 300 - i * 5, hw: 40, hh: 10 }));
  separate(chain);
  for (let i = 1; i < chain.length; i++) assert.ok(chain[i].y <= chain[i - 1].y - 20, `link ${i}`);
});

test('an empty frame sizes the table before its first hand', async () => {
  const { emptySize } = await import('../js/table3d/director.js');
  // control: no frame, or no size, is the heads-up table it always was
  assert.equal(emptySize(null), 2);
  assert.equal(emptySize({}), 2);
  for (const n of [2, 3, 4, 5, 6]) assert.equal(emptySize({ seats: n }), n);
  // a size the scene does not lay out falls back rather than breaking it
  for (const bad of [1, 7, 9, 2.5, '4x', -3]) assert.equal(emptySize({ seats: bad }), 2, String(bad));
  const d = new Director({ bestFive });
  assert.equal(d.update({ seats: 6 }), 'snap');
  assert.equal(d.model.seats.length, 6);
  // the same empty size again moves nothing; a new size snaps to it
  assert.equal(d.update({ seats: 6 }), 'none');
  assert.equal(d.update({ seats: 4 }), 'snap');
  assert.equal(d.model.seats.length, 4);
  // a clear after a hand keeps the table's size
  assert.equal(applyBeat(emptyModel(5), { type: 'clear', seats: 5 }).seats.length, 5);
  assert.equal(applyBeat(emptyModel(5), { type: 'clear' }).seats.length, 2);
});

test('a table that grows places its new tags in the same frame', async () => {
  // overlay.js imports three.js only for Vector3.project; a module hook
  // points that import at a stand-in whose camera is a plain mapping
  const { register } = await import('node:module');
  const stub = 'export class Vector3 { set(x, y, z) { this.x = x; this.y = y; this.z = z; return this; } project(c) { return c.project(this); } }';
  const hooks = `export async function resolve(s, c, next) {
    if (s === './three.js' && c.parentURL && c.parentURL.endsWith('/table3d/overlay.js')) {
      return { url: 'data:text/javascript,' + encodeURIComponent(${JSON.stringify(stub)}), shortCircuit: true };
    }
    return next(s, c);
  }`;
  register('data:text/javascript,' + encodeURIComponent(hooks));
  const { Overlay } = await import('../js/table3d/overlay.js');

  // stand-in labels, one per anchor the page renders (MAX_SEATS of each)
  const names = [...[0, 1, 2, 3, 4, 5].flatMap((i) => [`seat-${i}`, `bet-${i}`]), 'pot'];
  const els = names.map((name) => ({
    name, hidden: true, isConnected: true, offsetWidth: 80, offsetHeight: 20, style: { transform: '' },
    getAttribute: () => name,
  }));
  const root = { querySelectorAll: (sel) => (sel === '[data-t3d-anchor]' ? els : []) };
  // world x/z in roughly [-1.5, 1.5] onto NDC
  const camera = { project: (v) => ({ x: v.x / 2, y: -v.z / 2 }) };
  const model = (n) => ({ hero: 0, seats: Array.from({ length: n }, () => ({})) });
  const tag = (name) => els.find((e) => e.name === name);

  // control: the heads-up table, as before; the seats it lacks stay hidden
  const o = new Overlay(root);
  o.place(camera, 600, 380, model(2));
  assert.ok(tag('seat-1').style.transform, 'heads-up opponent placed');
  assert.equal(tag('seat-2').hidden, true);
  assert.equal(tag('seat-2').style.transform, '');

  // the group view arrives: one place() with the new model sizes and
  // places every seat, without waiting for a later frame that an idle
  // table (the hero to act) never draws
  o.place(camera, 600, 380, model(6));
  for (let s = 0; s < 6; s++) {
    assert.equal(tag(`seat-${s}`).hidden, false, `seat-${s} shown`);
    assert.match(tag(`seat-${s}`).style.transform, /^translate\(/, `seat-${s} placed`);
  }
  // and shrinking again hides the seats that left
  o.place(camera, 600, 380, model(3));
  assert.equal(tag('seat-3').hidden, true);
  assert.equal(tag('seat-2').hidden, false);
});
