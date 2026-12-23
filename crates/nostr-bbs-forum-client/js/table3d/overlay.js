// overlay.js — pins the DOM labels to the table.
//
// Names, stacks, bets and the pot are DOM, not canvas text: they stay sharp,
// selectable and readable by assistive technology, and the Leptos page owns
// them. The page renders them inside the table's container, marked with
// `data-t3d-anchor` (where on the table) and `data-t3d-field` (which number
// this module may write). This module only moves anchors to their projected
// spot and writes the numbers the animation has reached, so a bet label
// changes when the chips land, not before.
//
// Labels are by engine seat: `seat-<N>` (the name and stack tag, its number
// in field `stack-<N>`), `bet-<N>` (field `bet-<N>`) and `pot`. The page
// renders one of each for every seat a table can have; where a seat sits
// depends on the hero's seat and the table's size, so anchors are placed
// from the model, and a seat the table does not have is hidden.

import * as THREE from './three.js';
import { CHIP, LAYOUT, anchorsFor } from './layout.js';
import { separate } from './tags.js';

/** How far a bet's label sits beside its chips, along the seat's right hand. */
const BET_LABEL = 0.085;

/**
 * The world point anchor `name` hangs from at a table of `n` seats with the
 * hero in `hero`, or null when that table has no such seat.
 */
export function anchorPoint(name, hero = 0, n = 2) {
  if (name === 'pot') return { x: LAYOUT.pot.x, y: 0.0, z: LAYOUT.pot.z + CHIP.r * 2.6 };
  const m = /^(seat|bet)-(\d)$/.exec(name || '');
  if (!m) return null;
  const seat = Number(m[2]);
  if (seat >= n) return null;
  const a = anchorsFor(seat, hero, n);
  if (m[1] === 'seat') return { ...a.seat, y: 0.0 };
  return { x: a.bet.x + a.right.x * BET_LABEL, y: 0.0, z: a.bet.z + a.right.z * BET_LABEL };
}

/** Thousands separated, as the DOM table prints them. */
const fmt = (n) => Math.round(n).toLocaleString('en-GB');

export class Overlay {
  /** @param {HTMLElement|null} root the element holding the labels */
  constructor(root) {
    this.root = root;
    this.anchors = [];
    this.fields = new Map();
    this.last = new Map();
    this.hero = 0;
    this.seats = 2;
    this._v = new THREE.Vector3();
    this.scan();
  }

  /** Find the labels (again, after the page re-rendered them). */
  scan() {
    if (!this.root) return;
    this.anchors = [...this.root.querySelectorAll('[data-t3d-anchor]')].map((el) => ({
      el,
      name: el.getAttribute('data-t3d-anchor'),
      at: null,
    }));
    this.fields = new Map([...this.root.querySelectorAll('[data-t3d-field]')].map((el) => [el.getAttribute('data-t3d-field'), el]));
    this.last.clear();
    this.locate();
  }

  /** Work out every anchor's world point for the current table. */
  locate() {
    for (const a of this.anchors) {
      a.at = anchorPoint(a.name, this.hero, this.seats);
      // a seat this table does not have: its tags stay out of sight
      const off = a.at == null;
      if (a.el.hidden !== off) a.el.hidden = off;
    }
    this.last.clear();
  }

  /** The table's hero seat and size; labels move when either changes. */
  configure(hero, seats) {
    if (hero === this.hero && seats === this.seats) return;
    this.hero = hero;
    this.seats = seats;
    this.locate();
  }

  /**
   * Move every label to where its anchor projects, in CSS pixels, for the
   * table `model` describes. The size comes first: a table that grows (the
   * group view arriving) shows and places its new seats in this frame, as an
   * idle table waiting on the hero draws no later frame to catch them.
   */
  place(camera, width, height, model = null) {
    if (this.anchors.some((a) => !a.el.isConnected)) this.scan();
    if (model) this.configure(model.hero | 0, model.seats.length);
    const spots = [];
    for (const a of this.anchors) {
      if (!a.at) continue;
      this._v.set(a.at.x, a.at.y, a.at.z).project(camera);
      // clamp inside the canvas by the label's own size, so no seat's label
      // (a corner seat's at a group table, the near seat's heads-up) is cut
      // off by the canvas edge. Transforms do not dirty layout, so this read
      // costs a layout only after write() changed a label's text.
      const hw = Math.max(56, a.el.offsetWidth / 2 + 4);
      const hh = Math.max(16, a.el.offsetHeight / 2 + 2);
      const x = Math.max(hw, Math.min(width - hw, ((this._v.x + 1) / 2) * width));
      const y = Math.max(hh, Math.min(height - hh, ((1 - this._v.y) / 2) * height));
      spots.push({ a, x, y, hw: a.el.offsetWidth / 2, hh: a.el.offsetHeight / 2 });
    }
    separate(spots.filter((s) => s.a.name.startsWith('seat-')));
    for (const { a, x, y } of spots) {
      const t = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -50%)`;
      if (this.last.get(a.el) !== t) {
        a.el.style.transform = t;
        this.last.set(a.el, t);
      }
    }
  }

  /**
   * Write the amounts the chips show now, and mark the seat to act and the
   * winners. `amounts` are pile amounts by pile id; `model` the director's.
   */
  write(amounts, model, winners = []) {
    this.configure(model.hero | 0, model.seats.length);
    const set = (key, text, hidden) => {
      const el = this.fields.get(key);
      if (!el) return;
      if (el.textContent !== text) el.textContent = text;
      // a stack hides only its number; a bet or the pot hides its whole tag
      const holder = key.startsWith('stack-') ? el.parentElement || el : el.closest('[data-t3d-anchor]') || el;
      if (hidden !== undefined) holder.style.visibility = hidden ? 'hidden' : 'visible';
    };
    for (let s = 0; s < model.seats.length; s++) {
      // before the first hand there is no stack to show
      set(`stack-${s}`, fmt(amounts[`stack${s}`] || 0), model.phase === 'idle');
      const bet = amounts[`bet${s}`] || 0;
      set(`bet-${s}`, fmt(bet), bet <= 0);
      const anchor = this.anchors.find((a) => a.name === `seat-${s}`);
      if (anchor) {
        const toAct = model.phase === 'act' && model.toAct === s;
        anchor.el.toggleAttribute('data-t3d-active', toAct);
        anchor.el.toggleAttribute('data-t3d-winner', winners.includes(s));
        const seat = model.seats[s];
        anchor.el.toggleAttribute('data-t3d-allin', !!(seat && seat.allIn && model.phase === 'act'));
        anchor.el.toggleAttribute('data-t3d-folded', !!(seat && seat.folded));
        anchor.el.toggleAttribute('data-t3d-button', model.button === s);
      }
    }
    set('pot', fmt(amounts.pot || 0), (amounts.pot || 0) <= 0);
  }

  /** Flash a seat's label (a check: the knuckle tap). */
  pulse(seat, ms) {
    const anchor = this.anchors.find((a) => a.name === `seat-${seat}`);
    if (!anchor) return;
    anchor.el.setAttribute('data-t3d-check', '');
    setTimeout(() => anchor.el.removeAttribute('data-t3d-check'), ms);
  }
}
