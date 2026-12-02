// tags.js — keeps the seat tags off one another, in screen space.
//
// Pure (no three.js), so the Node tests can hold it. overlay.js projects each
// tag's anchor, clamps it inside the canvas, then hands the seat tags here.

/** Pixels kept between two seat tags that would otherwise touch. */
const TAG_GAP = 3;

/**
 * Lift seat tags clear of one another. `boxes` are centres and half sizes in
 * CSS pixels ({x, y, hw, hh}); a nearer seat (lower on screen) keeps its
 * place and a farther one that would overlap it moves up, never above the
 * canvas top. On a narrow canvas a group table's tags, each clamped inside
 * the edge, can meet; heads-up they never do. Mutates and returns `boxes`.
 */
export function separate(boxes) {
  const order = [...boxes].sort((a, b) => b.y - a.y);
  const settled = [];
  for (const b of order) {
    for (let moved = true, guard = 0; moved && guard < 8; guard++) {
      moved = false;
      for (const o of settled) {
        const overlapX = Math.abs(b.x - o.x) < b.hw + o.hw;
        const overlapY = Math.abs(b.y - o.y) < b.hh + o.hh + TAG_GAP;
        if (overlapX && overlapY) {
          const y = Math.max(b.hh, o.y - o.hh - b.hh - TAG_GAP);
          if (y < b.y) {
            b.y = y;
            moved = true;
          }
        }
      }
    }
    settled.push(b);
  }
  return boxes;
}
