// The private-speech media adapter against fake browser objects. No audio
// device, browser account or network request. The adapter is client-core's;
// the test lives here because CI runs `tests/*.test.mjs` in this directory.
import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";

const url = new URL("../../nostr-bbs-client-core/js/session-audio.js", import.meta.url);
const {media, cancelMedia, record, finish, prepare, play, selectedReply} =
  await import("data:text/javascript;base64," + (await readFile(url)).toString("base64"));

// Installs the globals the adapter reads; returns what the fakes observed.
// A real recorder reports `stop` later, so the fake waits for `seen.settle()`.
function browser({grant = () => Promise.resolve(), recorderFails = false, during = {}} = {}) {
  const seen = {asked: 0, stopped: 0, recorderStops: 0, sources: 0, closed: 0, constraints: null,
    decoded: 0, settle: () => {}};
  const track = {stop() { seen.stopped++; }};
  const stream = {getTracks: () => [track]};
  globalThis.document = {hidden: false};
  Object.defineProperty(globalThis, "navigator", {configurable: true, value: {mediaDevices: {
    async getUserMedia(c) { seen.asked++; seen.constraints = c; await grant(); return stream; },
  }}});
  globalThis.AudioEncoder = class {};
  globalThis.MediaRecorder = class {
    constructor() { if (recorderFails) throw Error("no recorder"); this.state = "inactive"; }
    start() { this.state = "recording"; }
    stop() {
      this.state = "inactive";
      seen.recorderStops++;
      seen.settle = () => this.onstop();
    }
  };
  globalThis.OfflineAudioContext = class {
    async decodeAudioData() {
      seen.decoded++;
      during.decode?.();
      return {duration: 1, length: 960, numberOfChannels: 1, getChannelData: () => new Float32Array(960)};
    }
  };
  globalThis.AudioData = class { close() {} };
  globalThis.AudioEncoder = class {
    constructor({output}) { this.output = output; this.state = "configured"; }
    configure() {}
    encode() { this.output({duration: 20000, byteLength: 3, copyTo() {}}); }
    async flush() { during.flush?.(); }
    close() { this.state = "closed"; }
  };
  globalThis.AudioContext = class {
    resume() { return Promise.resolve(); }
    close() { seen.closed++; return Promise.resolve(); }
    decodeAudioData() { return Promise.resolve({}); }
    createBufferSource() {
      return {connect() {}, start() { seen.sources++; this.onended(); }};
    }
  };
  return seen;
}

test("making a handle opens nothing; record asks for audio only", async (t) => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  const seen = browser();
  const m = media();
  assert.equal(seen.asked, 0);
  await record(m);
  assert.equal(seen.asked, 1);
  assert.deepEqual(seen.constraints, {audio: {channelCount: 1}, video: false});
  cancelMedia(m);
});

test("a hidden page or missing encoder never asks for the microphone", async () => {
  let seen = browser();
  document.hidden = true;
  await assert.rejects(record(media()));
  assert.equal(seen.asked, 0);
  seen = browser();
  delete globalThis.AudioEncoder;
  await assert.rejects(record(media()));
  assert.equal(seen.asked, 0);
  seen = browser();
  delete globalThis.MediaRecorder;
  await assert.rejects(record(media()));
  assert.equal(seen.asked, 0);
});

for (const [name, change] of [
  ["cancelled", (m) => cancelMedia(m)],
  ["hidden", () => { document.hidden = true; }],
]) {
  test(`a stream granted after the page is ${name} is stopped at once`, async (t) => {
    t.mock.timers.enable({apis: ["setTimeout"]});
    let allow;
    const seen = browser({grant: () => new Promise((r) => { allow = r; })});
    const m = media();
    const pending = record(m);
    change(m);
    allow();
    await assert.rejects(pending);
    assert.equal(seen.stopped, 1);
    assert.equal(m.recorder, undefined);
  });
}

test("a recorder that cannot be made leaves no open track", async () => {
  const seen = browser({recorderFails: true});
  await assert.rejects(record(media()));
  assert.equal(seen.stopped, 1);
});

test("cancel stops the track and the recorder", async (t) => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  const seen = browser();
  const m = media();
  await record(m);
  assert.equal(seen.stopped, 0);
  cancelMedia(m);
  // At once, not when the recorder gets round to reporting that it stopped.
  assert.equal(seen.stopped, 1);
  assert.equal(m.recorder.state, "inactive");
});

// Records, gives the recorder a clip and leaves it recording.
async function recorded(t, options) {
  t.mock.timers.enable({apis: ["setTimeout"]});
  const seen = browser(options?.(() => m));
  const m = media();
  await record(m);
  m.recorder.ondataavailable({data: new Blob(["clip"])});
  return {seen, m};
}

test("stop closes the microphone before the recorder reports or anything decodes", async (t) => {
  const {seen, m} = await recorded(t);
  const done = finish(m);
  assert.equal(seen.stopped, 1);
  assert.equal(seen.decoded, 0);
  seen.settle();
  assert.equal((await done).length, 1);
});

test("a recorder error closes the microphone", async (t) => {
  const {seen, m} = await recorded(t);
  m.recorder.onerror();
  assert.equal(seen.stopped, 1);
  assert.equal(await m.blob, null);
});

test("a clip cancelled while the recorder stops is never decoded", async (t) => {
  const {seen, m} = await recorded(t);
  const done = finish(m);
  cancelMedia(m);
  seen.settle();
  await assert.rejects(done);
  assert.equal(seen.decoded, 0);
});

for (const step of ["decode", "flush"]) {
  test(`a clip cancelled during ${step} yields no packets`, async (t) => {
    const {seen, m} = await recorded(t, (handle) => ({during: {[step]: () => cancelMedia(handle())}}));
    const done = finish(m);
    seen.settle();
    await assert.rejects(done);
  });
}

test("the microphone closes by itself after 5.1 s", async (t) => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  const seen = browser();
  const m = media();
  await record(m);
  t.mock.timers.tick(5099);
  assert.equal(seen.stopped, 0);
  t.mock.timers.tick(1);
  assert.equal(seen.stopped, 1);
  assert.equal(seen.recorderStops, 1);
});

for (const [name, change] of [
  ["cancelled", (m) => cancelMedia(m)],
  ["hidden", () => { document.hidden = true; }],
]) {
  test(`audio that arrives after the page is ${name} does not play`, async () => {
    const seen = browser();
    const m = media();
    await prepare(m);
    change(m);
    await assert.rejects(play(m, new Uint8Array(46)));
    assert.equal(seen.sources, 0);
  });
}

test("cancel closes the playback context", async () => {
  const seen = browser();
  const m = media();
  await prepare(m);
  cancelMedia(m);
  assert.equal(seen.closed, 1);
});

test("only a selection wholly inside the window output can be read", () => {
  browser();
  const inside = {}, outside = {};
  const output = {contains: (n) => n === inside};
  const select = (anchorNode, focusNode, rangeCount = 1) => {
    document.getSelection = () => ({rangeCount, anchorNode, focusNode, toString: () => " chosen "});
  };
  document.querySelector = (q) => (q === "[data-session-output]" ? output : null);
  select(inside, inside);
  assert.equal(selectedReply(), "chosen");
  for (const [a, f, n] of [[outside, inside], [inside, outside], [outside, outside], [inside, inside, 0], [inside, inside, 2]]) {
    select(a, f, n);
    assert.equal(selectedReply(), "");
  }
  select(inside, inside);
  document.querySelector = () => null;
  assert.equal(selectedReply(), "");
});
