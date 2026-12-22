// Guards of the BBS browser-speech adapter that
// `scripts/tests/bbs_browser_speech.test.mjs` does not reach. No audio device,
// browser account or network request.
import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";

const url = new URL("../../nostr-bbs-client-core/js/bbs-browser-speech.js", import.meta.url);
const {browserJob, recogniseBrowser, stopBrowser, abortBrowser, speakBrowser} =
  await import("data:text/javascript;base64," + (await readFile(url)).toString("base64"));

function browser() {
  const seen = {starts: 0, aborts: 0, spoken: []};
  globalThis.document = {hidden: false};
  globalThis.window = {
    SpeechRecognition: class {
      start() { seen.starts++; }
      stop() { throw Error("broken stop"); }
      abort() { seen.aborts++; }
    },
    speechSynthesis: {speaking: false, pending: false, speak(u) { seen.spoken.push(u.text); }, cancel() {}},
  };
  globalThis.SpeechSynthesisUtterance = class { constructor(text) { this.text = text; } };
  return seen;
}

test("a job cancelled before it starts neither listens nor speaks", async () => {
  const seen = browser();
  const job = browserJob();
  abortBrowser(job);
  await assert.rejects(recogniseBrowser(job));
  await assert.rejects(speakBrowser(job, "chosen"));
  assert.equal(seen.starts, 0);
  assert.deepEqual(seen.spoken, []);
});

test("a hidden page, or queued speech, plays nothing", async () => {
  let seen = browser();
  document.hidden = true;
  await assert.rejects(speakBrowser(browserJob(), "chosen"));
  assert.deepEqual(seen.spoken, []);
  seen = browser();
  window.speechSynthesis.pending = true;
  await assert.rejects(speakBrowser(browserJob(), "chosen"));
  assert.deepEqual(seen.spoken, []);
});

test("a stop that throws still closes the microphone", async () => {
  const seen = browser();
  const job = browserJob();
  const draft = recogniseBrowser(job);
  stopBrowser(job);
  assert.equal(seen.aborts, 1);
  await assert.rejects(draft);
});
