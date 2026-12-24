// Run with node --test tests/sw-launch.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const name = 'nostr-bbs-forum-client-3721cf0cc17b7d9_bg.wasm';
const scope = 'https://example.test/community/';
const wasm = scope + name;

for (const source of ['http', 'previous', 'miss', 'private', 'bbs']) {
  test('activation: ' + source, async () => {
    const bbs = source === 'bbs';
    const file = bbs ? '../../nostr-bbs-bbs-client/bbs-sw.js' : '../sw.js';
    const code = readFileSync(new URL(file, import.meta.url), 'utf8')
      .replaceAll('__SW_BUILD__', 'new').replace('__FORUM_WASM__', name);
    const stores = new Map(['other', 'bbs-assets-old', 'nostr-bbs-forum-old']
      .map(key => [key, new Map()]));
    const headers = { 'Content-Type': 'application/wasm' };
    if (source === 'private') headers['Cache-Control'] = 'private, no-store';
    const response = new Response('bytes', { headers });
    stores.get('other').set(wasm, new Response('unrelated'));
    if (source === 'previous') stores.get('nostr-bbs-forum-old').set(wasm, response);
    const events = {};
    const requests = [];
    runInNewContext(code, {
      URL,
      self: {
        registration: { scope },
        clients: { claim() {} },
        addEventListener(type, callback) { events[type] = callback; },
      },
      caches: {
        async keys() { return [...stores.keys()]; },
        async delete(key) { return stores.delete(key); },
        async match(url, { cacheName }) {
          assert.equal(cacheName, 'nostr-bbs-forum-old');
          return stores.get(cacheName).get(String(url));
        },
        async open(key) {
          if (!stores.has(key)) stores.set(key, new Map());
          const data = stores.get(key);
          return {
            async match(url) { return data.get(String(url)); },
            async put(url, value) { data.set(String(url), value); },
          };
        },
      },
      async fetch(url, options) {
        if (url === './index.html') return new Response('shell');
        requests.push([String(url), options.mode, options.cache]);
        if (source === 'miss') throw new Error('HTTP cache miss');
        return response;
      },
    });
    let done;
    events.activate({ waitUntil(promise) { done = promise; } });
    await done;
    assert(stores.has('other'));
    assert.equal(stores.has('bbs-assets-old'), !bbs);
    assert.equal(stores.has('nostr-bbs-forum-old'), bbs);
    assert.deepEqual(requests, bbs || source === 'previous' ? [] :
      [[wasm, 'same-origin', 'only-if-cached']]);
    if (!bbs) assert.equal(stores.get('nostr-bbs-forum-new').get(wasm),
      ['miss', 'private'].includes(source) ? undefined : response);
  });
}

// Drive the launch timer explicitly so there are no timing-sensitive sleeps.
function launchWorker(build = 'aaaaaaa') {
  const events = {};
  const state = { updates: 0, writes: 0 };
  const cache = {
    async put(key, response) {
      assert.equal(key, './index.html');
      state.shell = response;
      state.writes++;
    },
    async delete() { state.shell = undefined; },
  };
  const code = readFileSync(new URL('../sw.js', import.meta.url), 'utf8')
    .replaceAll('__SW_BUILD__', build);
  runInNewContext(code, {
    URL, Response,
    self: {
      location: new URL(scope),
      registration: { scope, async update() { state.updates++; } },
      addEventListener(type, callback) { events[type] = callback; },
      skipWaiting() {},
    },
    caches: {
      async open() { return cache; },
      async match(key, options) {
        assert.equal(key, './index.html');
        assert.equal(options.cacheName, 'nostr-bbs-forum-' + build);
        return state.shell?.clone();
      },
    },
    fetch(request, options) {
      state.request = request;
      state.options = options;
      if (request === './index.html' && state.recover) return state.recover();
      return new Promise((resolve, reject) => { state.reply = resolve; state.offline = reject; });
    },
    setTimeout(callback, ms) { state.deadline = callback; state.ms = ms; },
    clearTimeout() {},
  });
  state.start = (path = '?pwa=1') => {
    state.deadline = state.output = undefined;
    events.fetch({
      request: { url: scope + path, mode: 'navigate', method: 'GET' },
      respondWith(value) { state.output = value; },
      waitUntil(value) { state.done = value; },
    });
  };
  state.install = async response => {
    events.install({ waitUntil(value) { state.done = value; } });
    assert.equal(state.options.credentials, 'omit');
    assert.equal(state.options.redirect, 'error');
    state.reply(response);
    await state.done;
  };
  return state;
}

function page(build, headers = {}) {
  const body = 'window.__ENV__={BUILD_HASH:"' + build + '"}';
  const response = new Response(body, { headers: { 'content-type': 'text/html', ...headers } });
  // Node's synthetic responses have no network URL, even after cloning.
  Object.defineProperty(response, 'url', { value: scope + 'index.html' });
  response.clone = () => page(build, headers);
  return response;
}

test('launch prefers fresh network and retires known obsolete shell', async () => {
  const worker = launchWorker();
  await worker.install(page('aaaaaaa'));
  worker.start();
  assert.equal(worker.options.cache, 'reload');
  worker.reply(page('bbbbbbb'));
  assert.match(await (await worker.output).text(), /bbbbbbb/);
  await worker.done;
  assert.equal(worker.updates, 1);
  assert.equal(worker.shell, undefined);
});

test('late response triggers update after bounded installed launch', async () => {
  const worker = launchWorker();
  await worker.install(page('aaaaaaa'));
  worker.start();
  assert.equal(worker.ms, 1500);
  worker.deadline();
  assert.match(await (await worker.output).text(), /aaaaaaa/);
  worker.reply(page('bbbbbbb'));
  await worker.done;
  assert.equal(worker.updates, 1);
  assert.equal(worker.shell, undefined);
  assert.equal(worker.writes, 1);
});

test('private, no-store, varying and mismatched shells cannot prime fallback', async () => {
  for (const candidate of [page('bbbbbbb'), page('aaaaaaa', { 'cache-control': 'private' }),
    page('aaaaaaa', { 'cache-control': 'no-store' }), page('aaaaaaa', { vary: 'Cookie' })]) {
    const worker = launchWorker();
    await worker.install(candidate);
    assert.equal(worker.writes, 0);
    worker.start();
    worker.deadline();
    worker.reply(page('ccccccc'));
    assert.match(await (await worker.output).text(), /ccccccc/);
  }
});

test('ordinary, deep, extra-query and BBS routes do not use installed deadline', async () => {
  const worker = launchWorker();
  for (const path of ['', 'forums', '?pwa=1&other=1', 'connect?pwa=1']) {
    worker.start(path);
    assert.equal(worker.deadline, undefined);
    worker.reply(page('aaaaaaa', { 'cache-control': 'private' }));
    await worker.output;
  }
  assert.equal(worker.writes, 0);
  worker.start('bbs/?pwa=1');
  assert.equal(worker.output, undefined);
});

test('a newer build seen on a normal home visit also retires the installed fallback', async () => {
  const worker = launchWorker();
  await worker.install(page('aaaaaaa'));
  worker.start('');
  assert.equal(worker.deadline, undefined);
  worker.reply(page('bbbbbbb'));
  assert.match(await (await worker.output).text(), /bbbbbbb/);
  await worker.done;
  assert.equal(worker.updates, 1);
  assert.equal(worker.shell, undefined);
});

test('unstamped development worker cannot use the launch deadline', async () => {
  const worker = launchWorker('__SW_BUILD__');
  worker.start();
  assert.equal(worker.deadline, undefined);
  worker.reply(page('aaaaaaa'));
  assert.match(await (await worker.output).text(), /aaaaaaa/);
});

test('a healthy home visit repairs a mixed rollout for subsequent offline launch', async () => {
  const worker = launchWorker();
  await worker.install(page('bbbbbbb'));
  assert.equal(worker.shell, undefined);
  worker.recover = async () => page('aaaaaaa');
  worker.start('');
  worker.reply(page('aaaaaaa', { 'cache-control': 'private' }));
  await worker.output;
  await worker.done;
  assert.equal(worker.request, './index.html');
  assert.equal(worker.options.credentials, 'omit');
  assert.equal(worker.writes, 1);
  worker.start();
  worker.offline(new Error('offline'));
  assert.equal((await worker.output).status, 200);
});

test('a delayed repair cannot restore a retired shell', async () => {
  const worker = launchWorker();
  let finish;
  worker.recover = () => new Promise(resolve => { finish = resolve; });
  worker.start();
  worker.reply(page('aaaaaaa'));
  await worker.output;
  const repair = worker.done;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(typeof finish, 'function');
  worker.start('');
  worker.reply(page('bbbbbbb'));
  await worker.output;
  await worker.done;
  finish(page('aaaaaaa'));
  await repair;
  assert.equal(worker.shell, undefined);
  assert.equal(worker.updates, 1);
});
