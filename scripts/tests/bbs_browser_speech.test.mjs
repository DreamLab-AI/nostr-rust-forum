// No audio devices, browser accounts or network requests.
import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";

const url = new URL("../../crates/nostr-bbs-client-core/js/bbs-browser-speech.js", import.meta.url);
const {browserJob, recogniseBrowser, stopBrowser, abortBrowser, speakBrowser} =
  await import("data:text/javascript;base64," + (await readFile(url)).toString("base64"));
globalThis.document = {hidden: false};
globalThis.window = {};

test("unsupported or hidden recognition never starts", async () => {
  await assert.rejects(recogniseBrowser(browserJob()));
  let starts = 0;
  window.SpeechRecognition = class {start(){ starts++; }};
  document.hidden = true;
  await assert.rejects(recogniseBrowser(browserJob()));
  assert.equal(starts, 0);
  document.hidden = false;
  delete window.SpeechRecognition;
});

test("one-shot prefixed recognition returns a draft only on end", async () => {
  window.webkitSpeechRecognition = class {
    start() { this.onresult({results: [[{transcript:"two"}],[{transcript:"words"}]]}); }
    stop() { this.onend(); }
  };
  const job = browserJob();
  const draft = recogniseBrowser(job);
  assert.equal(job.recognition.continuous, false);
  stopBrowser(job);
  assert.equal(await draft, "two words");
  assert.equal(job.recognition, null);
});

test("target disposal detaches callbacks and cancels recognition only once", async () => {
  let aborts = 0;
  window.SpeechRecognition = class {start(){} abort(){aborts++;}};
  const job = browserJob();
  const draft = recogniseBrowser(job);
  const rec = job.recognition;
  abortBrowser(job);
  abortBrowser(job);
  await assert.rejects(draft);
  assert.equal(aborts, 1);
  assert.equal(rec.onresult, null);
  assert.equal(rec.onend, null);
});

test("cancel owned playback, leave unrelated speech alone", async () => {
  const calls = [];
  globalThis.SpeechSynthesisUtterance = class { constructor(text){ this.text = text; } };
  const synth = window.speechSynthesis = {
    speaking: true, speak(u){ calls.push(u.text); }, cancel(){ calls.push("cancel"); }
  };
  const busy = browserJob();
  await assert.rejects(speakBrowser(busy,"unrelated"));
  abortBrowser(busy);
  assert.deepEqual(calls,[]);
  synth.speaking = false;
  const job = browserJob();
  const playback = speakBrowser(job,"chosen");
  abortBrowser(job);
  await assert.rejects(playback);
  assert.deepEqual(calls,["chosen","cancel"]);
});
