// picking.js — what a tap on the table means. Pure: no DOM, no three.
//
// The scene turns a pointer into a point on the felt (one ray against the
// y = 0 plane, no mesh raycasts); this file turns that point into a target.
// Only a handful of things are worth a tap — your own cards, the pot, your
// stack, another seat — so a few distance tests beat a raycast against every
// instance, and they run in node.

import { CARD, LAYOUT, MAX_SEATS, anchorsFor } from './layout.js';

/** How close (metres) a tap must land to a pile's anchor to pick it. */
const PILE_RADIUS = 0.075;

const dist = (a, b) => Math.hypot(a.x - b.x, a.z - b.z);

/**
 * Whether `p` lies within a card's footprint at `a`, turned `yaw` about +y
 * (a group seat's cards are turned towards it; heads-up the yaw is small).
 */
function onCard(p, a, slack = 0.01, yaw = 0) {
  const dx = p.x - a.x;
  const dz = p.z - a.z;
  const c = Math.cos(yaw);
  const s = Math.sin(yaw);
  // into the card's own frame: the inverse of the turn
  const lx = dx * c - dz * s;
  const lz = dx * s + dz * c;
  return Math.abs(lx) <= CARD.w / 2 + slack && Math.abs(lz) <= CARD.h / 2 + slack;
}

/** Whether `p` lies on either hole card of the seat with `anchors`. */
const onHole = (p, anchors, slack) => anchors.hole.some((a) => onCard(p, a, slack, anchors.yaw || 0));

/**
 * The pick event for a point `{x, z}` on the felt, or `null` for empty felt.
 * Seats are the engine's seat numbers; the hero's is `model.hero`.
 */
export function pickOnFelt(p, model) {
  if (!p || !model) return null;
  const hero = model.hero | 0;
  const n = model.seats.length;
  const near = anchorsFor(hero, hero, n);
  const heroSeat = model.seats[hero];
  if (heroSeat && heroSeat.cards && !heroSeat.mucked && onHole(p, near, 0.01)) {
    return { type: 'pick', target: 'heroCards', seat: hero };
  }
  if (model.pot > 0 && dist(p, LAYOUT.pot) <= PILE_RADIUS) {
    return { type: 'pick', target: 'pot', seat: null };
  }
  if (heroSeat && heroSeat.stack > 0 && dist(p, near.stack) <= PILE_RADIUS) {
    return { type: 'pick', target: 'stack', seat: hero };
  }
  // another seat: its cards, its stack, or the rail in front of it; the
  // nearest wins where a group table's reaches meet
  let best = null;
  let bestD = Infinity;
  for (let seat = 0; seat < n; seat++) {
    if (seat === hero || !model.seats[seat]) continue;
    const a = anchorsFor(seat, hero, n);
    const d = Math.min(
      onHole(p, a, 0.02) ? 0 : Infinity,
      dist(p, a.stack) <= PILE_RADIUS ? dist(p, a.stack) : Infinity,
      dist(p, a.seat) <= 0.12 ? dist(p, a.seat) : Infinity,
    );
    if (d < bestD) {
      best = seat;
      bestD = d;
    }
  }
  return best == null ? null : { type: 'pick', target: 'seat', seat: best };
}

// ── inspection groups ───────────────────────────────────────────────────────
//
// What a hover (or a tap, or a key) can lift up for a closer look: the
// hero's hole cards together, the board together, and, once they are shown,
// each other seat's cards together. A face-down card is never inspected.
// Heads-up the other seat's group is `villain`; at a group table each other
// seat's is `seat<N>`, by engine seat.

/** The inspectable groups, in tab order. */
export const PEEK_GROUPS = Object.freeze([
  'hole',
  'board',
  'villain',
  ...Array.from({ length: MAX_SEATS }, (_, i) => `seat${i}`),
]);

/** The engine seat whose cards `group` is in `model`, or null. */
export function seatOfGroup(model, group) {
  const hero = model.hero | 0;
  const n = model.seats.length;
  if (group === 'hole') return hero;
  if (group === 'villain') return n === 2 ? (hero === 0 ? 1 : 0) : null;
  const m = /^seat(\d)$/.exec(group);
  if (!m || n === 2) return null;
  const seat = Number(m[1]);
  return seat !== hero && seat < n ? seat : null;
}

/**
 * The cards of `group` in `model` as `{ids, cards}` (place ids and engine
 * card numbers), or `null` when the group has nothing face up to show.
 */
export function groupCards(model, group) {
  if (!model) return null;
  const seatCards = (seat) => {
    const s = model.seats[seat];
    if (!s || !s.cards || s.mucked || s.cards.length !== 2 || s.cards.some((c) => c == null)) return null;
    return { ids: [`s${seat}c0`, `s${seat}c1`], cards: [...s.cards] };
  };
  if (group === 'board') {
    return model.board.length ? { ids: model.board.map((_, i) => `b${i}`), cards: [...model.board] } : null;
  }
  const seat = seatOfGroup(model, group);
  return seat == null ? null : seatCards(seat);
}

/** Every group `model` can show, in tab order. */
export function groupsOf(model) {
  return PEEK_GROUPS.filter((g) => groupCards(model, g));
}

/**
 * The group whose cards, resting on the felt, cover point `p` (`{x, z}`),
 * or `null`. Only groups with something face up count.
 */
export function groupOnFelt(p, model) {
  if (!p || !model) return null;
  const hero = model.hero | 0;
  const n = model.seats.length;
  for (const g of PEEK_GROUPS) {
    if (!groupCards(model, g)) continue;
    if (g === 'board') {
      if (LAYOUT.board.slice(0, model.board.length).some((a) => onCard(p, a, 0.006))) return g;
      continue;
    }
    if (onHole(p, anchorsFor(seatOfGroup(model, g), hero, n), 0.006)) return g;
  }
  return null;
}
