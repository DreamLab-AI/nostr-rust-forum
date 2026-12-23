// layout.js — where everything sits on the table, in metres. Pure: no DOM,
// no three.
//
// The scene is modelled at real scale (a poker card is 63.5 × 88.9 mm, a
// chip 39 × 3.3 mm) so shadows, the environment map and the camera's near
// and far planes behave physically. +y is up, the felt is the y = 0 plane
// and the hero always sits at +z, nearest the camera.
//
// Heads-up, the other seat sits opposite at −z (`LAYOUT.near` and
// `LAYOUT.far`). A group table of three to six seats spaces its seats evenly
// round the rail, the hero at the bottom and play running to the hero's left
// as it does at a real table (`seatLayout`). Seats are placed by their
// position from the hero, never by engine seat number: `anchorsFor` is the
// one place that mapping happens.

/**
 * Cards are drawn half again over real size: at true scale a face is a few
 * dozen pixels tall in a phone-sized canvas, and the board must read there.
 */
export const CARD_SCALE = 1.55;

/** One playing card. `t` is the thickness, `r` the corner radius. */
export const CARD = Object.freeze({
  w: 0.0635 * CARD_SCALE,
  h: 0.0889 * CARD_SCALE,
  t: 0.0004,
  r: 0.0032 * CARD_SCALE,
});

/** One casino chip. */
export const CHIP = Object.freeze({ r: 0.0195, h: 0.0033 });

/**
 * The table: a stadium (a rectangle with semicircular ends) of felt, ringed by
 * a lacquered wood racetrack and a padded rail. `halfLength` runs along x,
 * `halfDepth` along z and is also the end radius.
 */
export const TABLE = Object.freeze({
  halfLength: 0.92,
  halfDepth: 0.54,
  trim: 0.034, // width of the wood racetrack outside the felt
  railWidth: 0.085,
  railHeight: 0.055,
  bodyDepth: 0.16, // apron below the rail, for silhouette
});

const v = (x, z, y = 0) => Object.freeze({ x, y, z });

/** Gap between board cards. */
const BOARD_GAP = 0.012;

/**
 * The anchors of one side of the table. The far side is the near side turned
 * half a revolution about the centre, so a seat's stack is always on its own
 * right hand, as a player would keep it.
 */
function side(sign) {
  const s = sign; // +1 near, −1 far
  return Object.freeze({
    // hole cards: a slight fan, each turned a few degrees outwards
    hole: Object.freeze([v(-0.054 * s, 0.37 * s), v(0.054 * s, 0.37 * s)]),
    holeYaw: Object.freeze([0.07, -0.07]),
    stack: v(0.29 * s, 0.36 * s),
    bet: v(0.0, 0.225 * s),
    button: v(-0.175 * s, 0.31 * s),
    // the seat's label sits just beyond the rail, clear of the cards
    seat: v(0.0, (TABLE.halfDepth + TABLE.trim + TABLE.railWidth + 0.02) * s),
  });
}

/** Every anchor on the table. */
export const LAYOUT = Object.freeze({
  near: side(1),
  far: side(-1),
  board: Object.freeze(
    [-2, -1, 0, 1, 2].map((i) => v(i * (CARD.w + BOARD_GAP), -0.03)),
  ),
  pot: v(0.0, 0.118),
  deck: v(0.52, -0.03),
  muck: v(-0.5, -0.04),
  // where the cards of a finished hand are swept to before the next deal
  sweep: v(0.52, -0.03),
});

// ── group tables ────────────────────────────────────────────────────────────

/** The most seats the scene lays out: the engine's group table maximum. */
export const MAX_SEATS = 6;

/** Half the length of the stadium's straight sides. */
const STRAIGHT = TABLE.halfLength - TABLE.halfDepth;
/** The stadium's end radius. */
const END_R = TABLE.halfDepth;
/** The felt's edge, all the way round. */
export const PERIMETER = 4 * STRAIGHT + 2 * Math.PI * END_R;

/**
 * The felt's edge at arc length `s` from the hero's place (bottom centre),
 * running to the hero's left (−x), along the top, and back round the right:
 * `{x, z, nx, nz}`, where `(nx, nz)` points into the felt.
 */
export function edgeAt(s) {
  let d = ((s % PERIMETER) + PERIMETER) % PERIMETER;
  const arc = Math.PI * END_R;
  if (d <= STRAIGHT) return { x: -d, z: END_R, nx: 0, nz: -1 };
  d -= STRAIGHT;
  if (d <= arc) {
    const a = d / END_R;
    return { x: -STRAIGHT - Math.sin(a) * END_R, z: Math.cos(a) * END_R, nx: Math.sin(a), nz: -Math.cos(a) };
  }
  d -= arc;
  if (d <= 2 * STRAIGHT) return { x: -STRAIGHT + d, z: -END_R, nx: 0, nz: 1 };
  d -= 2 * STRAIGHT;
  if (d <= arc) {
    const a = d / END_R;
    return { x: STRAIGHT + Math.sin(a) * END_R, z: -Math.cos(a) * END_R, nx: -Math.sin(a), nz: Math.cos(a) };
  }
  d -= arc;
  return { x: STRAIGHT - d, z: END_R, nx: 0, nz: -1 };
}

/**
 * Where a group seat keeps things, in its own frame: `u` along its right
 * hand, `w` in from the felt's edge. Tighter than heads-up, where each seat
 * has a whole side of the table.
 */
const GROUP_SEAT = Object.freeze({
  hole: 0.16,
  holeGap: 0.054,
  stack: Object.freeze({ u: 0.17, w: 0.17 }),
  bet: 0.3,
  button: Object.freeze({ u: -0.15, w: 0.14 }),
});

/**
 * An angle folded into [−π/2, π/2]: a card turned towards its seat, but
 * never upside down for the hero. The far seat heads-up (turned π) folds to
 * 0, which is why its cards have always lain square to the hero.
 */
export function foldYaw(a) {
  let y = Math.atan2(Math.sin(a), Math.cos(a));
  if (y > Math.PI / 2) y -= Math.PI;
  if (y < -Math.PI / 2) y += Math.PI;
  return y;
}

/** The anchors of the group seat whose felt edge is `e`. */
function groupSide(e) {
  // the seat's right hand, facing the middle
  const rx = -e.nz;
  const rz = e.nx;
  // a turn of `yaw` about +y takes a card's x axis to (cos, −sin): its width
  // then runs along the seat's right hand
  const yaw = foldYaw(Math.atan2(-rz, rx));
  const at = (u, w) => v(e.x + e.nx * w + rx * u, e.z + e.nz * w + rz * u);
  const label = -(TABLE.trim + TABLE.railWidth + 0.02);
  return Object.freeze({
    hole: Object.freeze([at(-GROUP_SEAT.holeGap, GROUP_SEAT.hole), at(GROUP_SEAT.holeGap, GROUP_SEAT.hole)]),
    holeYaw: Object.freeze(LAYOUT.near.holeYaw.map((f) => yaw + f)),
    yaw,
    stack: at(GROUP_SEAT.stack.u, GROUP_SEAT.stack.w),
    bet: at(0, GROUP_SEAT.bet),
    button: at(GROUP_SEAT.button.u, GROUP_SEAT.button.w),
    seat: at(0, label),
    // the seat's right hand, for labels set beside its piles
    right: Object.freeze({ x: rx, z: rz }),
  });
}

/**
 * The deck and the muck at a group table: in line with the board, closer in
 * than heads-up, where the ends of the table hold no seat.
 */
const GROUP_SPOTS = Object.freeze({
  deck: v(0.4, -0.03),
  muck: v(-0.42, -0.03),
  sweep: v(0.4, -0.03),
});

const HEADS_UP = Object.freeze([
  Object.freeze({ ...LAYOUT.near, yaw: 0, right: Object.freeze({ x: 1, z: 0 }) }),
  Object.freeze({ ...LAYOUT.far, yaw: 0, right: Object.freeze({ x: -1, z: 0 }) }),
]);

const RINGS = new Map();

/**
 * Every seat's anchors at a table of `n` seats, by position from the hero
 * (0 is the hero, 1 the seat to the hero's left, …). Two seats is exactly
 * the heads-up layout; three to six are spaced evenly round the felt's edge.
 */
export function seatLayout(n) {
  const k = Math.max(2, Math.min(MAX_SEATS, n | 0));
  if (k === 2) return HEADS_UP;
  if (!RINGS.has(k)) {
    const ring = [];
    for (let p = 0; p < k; p++) ring.push(groupSide(edgeAt((p * PERIMETER) / k)));
    RINGS.set(k, Object.freeze(ring));
  }
  return RINGS.get(k);
}

/** A seat's position from the hero: 0 for the hero, then round to the left. */
export function positionOf(seat, hero, n) {
  const k = Math.max(2, n | 0);
  return (((seat - hero) % k) + k) % k;
}

/** The anchors for engine `seat`, given the hero's seat and the seat count. */
export function anchorsFor(seat, hero, n = 2) {
  return seatLayout(n)[positionOf(seat, hero, n)];
}

/** The deck, the muck and the sweep spot for a table of `n` seats. */
export function spotsFor(n = 2) {
  return (n | 0) > 2 ? GROUP_SPOTS : LAYOUT;
}

/**
 * The resting yaw of hole card `idx` of the seat with `anchors`: a slight
 * fan, turned towards the seat but never upside down for the hero, because
 * the hero is the only person looking at this table. Heads-up both seats'
 * cards lie square to the hero.
 */
export function holeYaw(anchors, idx) {
  return anchors.holeYaw[idx] ?? anchors.yaw ?? 0;
}

/**
 * A muck pile position for the `n`th mucked card: a loose heap, the same
 * each time for a given `n`, so a reconcile never shuffles the heap.
 */
export function muckSpot(n, seats = 2) {
  const a = (n * 2.399963) % (Math.PI * 2); // golden angle: no two cards align
  const r = 0.006 + 0.004 * (n % 3);
  const muck = spotsFor(seats).muck;
  return {
    x: muck.x + Math.cos(a) * r,
    y: CARD.t * (n + 1),
    z: muck.z + Math.sin(a) * r,
    yaw: 0.6 + ((n * 0.73) % 1.0) - 0.5,
  };
}
