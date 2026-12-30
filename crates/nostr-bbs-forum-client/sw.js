/// Service worker for the nostr-bbs community forum.
///
/// Freshness strategy (PWA standard — fixes stale-deploy bug):
///   * Navigation / HTML document  -> NETWORK-FIRST with HTTP-cache BYPASS.
///     index.html carries the deploy's `window.__ENV__.BUILD_HASH` and the
///     content-hashed WASM/JS bundle references, so it MUST be re-fetched from
///     the network (not the browser HTTP cache) on every load. A stale shell
///     pins a stale build hash and a stale bundle pointer across reloads.
///   * Content-hashed static assets (wasm/js/css/img/font) -> CACHE-FIRST.
///     Trunk fingerprints these (`name-<hex>.ext`, the wasm as `name-<hex>_bg.wasm`, and wasm-bindgen
///     snippets under `snippets/`), so a new build emits a new URL; cache-first
///     on an immutable URL is safe and fast.
///   * Other static files (Trunk `copy-file` / `copy-dir` output such as
///     `icons/`, which keeps a stable URL) -> NETWORK-FIRST, cache fallback, so
///     a changed icon is never pinned behind a stale cache entry.
///   * Everything else (API, WS upgrades) -> NETWORK-ONLY.
///
/// The cache name embeds a build token so each deploy gets a fresh cache and
/// `activate` deletes prior forum caches. `__SW_BUILD__` is rewritten by the
/// operator deploy pipeline (sed) to the build SHA; if left unsubstituted it
/// falls back to a static tag and the navigation-network-first rule alone still
/// guarantees a fresh index.html (and thus a fresh build) on every load.

const BUILD_TOKEN = '__SW_BUILD__';
const CACHE_VERSION =
  BUILD_TOKEN === ('__SW_' + 'BUILD__') ? 'v2' : BUILD_TOKEN;
const CACHE_NAME = `nostr-bbs-forum-${CACHE_VERSION}`;

const LAUNCH_BUDGET_MS = 1500;
// An older request can finish after this worker has seen a newer shell.
let shellRetired = false;
const STAMPED = /^[a-f0-9]{7,40}$/.test(BUILD_TOKEN);

async function shellBuild(response) {
  const html = await response.clone().text();
  return html.match(/BUILD_HASH:"([a-f0-9]{7,40})"/)?.[1];
}

// CacheStorage does not enforce HTTP cache directives on cache.put().
function publicResponse(response) {
  return response.status === 200 && !response.redirected &&
    !/private|no-store/i.test(response.headers.get('cache-control') || '') &&
    !/cookie|authorization|\*/i.test(response.headers.get('vary') || '');
}

// Only the anonymous, query-free public document may populate the fallback.
// Never store navigation bodies (deep links, sign-in responses or API pages).
async function refreshShell() {
  const response = await fetch('./index.html', {
    cache: 'reload', credentials: 'omit', redirect: 'error',
  });
  if (!publicResponse(response) ||
      !/^text\/html(?:;|$)/i.test(response.headers.get('content-type') || '')) return;
  if (STAMPED && await shellBuild(response) !== BUILD_TOKEN) return;
  const cache = await caches.open(CACHE_NAME);
  if (shellRetired) return;
  await cache.put('./index.html', response);
  if (shellRetired) await cache.delete('./index.html');
}

async function cachedShell() {
  const response = await caches.match('./index.html', { cacheName: CACHE_NAME });
  if (!response || !publicResponse(response) || response.url !== new URL('index.html', self.registration.scope).href) return;
  if (STAMPED && await shellBuild(response) !== BUILD_TOKEN) return;
  if (!shellRetired) return response;
}

async function offlineShell() {
  return await cachedShell().catch(() => undefined) ||
    new Response('Offline', { status: 503, statusText: 'Offline' });
}

// Trunk fingerprints bundle output as `name-<hex>.ext` (`_bg.wasm`
// for the wasm binary); wasm-bindgen
// JS snippets live under `snippets/` and are content-addressed by their path.
// Anything else static keeps a stable URL, so it must not be served cache-first.
const STATIC_EXT = /\.(wasm|js|css|png|jpg|jpeg|svg|ico|webp|woff2?)$/;
const FINGERPRINTED = /-[0-9a-f]{8,16}(_bg)?\./;

function isContentHashed(pathname) {
  return FINGERPRINTED.test(pathname) || pathname.includes('/snippets/');
}

self.addEventListener('install', (event) => {
  event.waitUntil(refreshShell().catch(() => undefined));
  // Take over without waiting for existing tabs to close.
  self.skipWaiting();
});

// Registration follows mount, so the first WASM request bypasses this worker.
// Also recover unchanged bytes when a website-only deploy rotates CACHE_NAME.
// A miss must never trigger a speculative network download.
async function seedWasm() {
  const name = '__FORUM_WASM__';
  if (!/^nostr-bbs-forum-client-[a-f0-9]{1,16}_bg\.wasm$/.test(name)) return;
  const url = new URL(name, self.registration.scope);
  const cache = await caches.open(CACHE_NAME);
  if (await cache.match(url)) return;
  // CacheStorage is shared with other applications on the origin.
  let response;
  for (const key of await caches.keys()) {
    if (key === CACHE_NAME || !key.startsWith('nostr-bbs-forum-')) continue;
    response = await caches.match(url, { cacheName: key });
    if (response) break;
  }
  response ??= await fetch(url, { mode: 'same-origin', cache: 'only-if-cached' });
  if (publicResponse(response) && response.headers.get('content-type') === 'application/wasm') {
    await cache.put(url, response);
  }
}

self.addEventListener('activate', (event) => {
  event.waitUntil(
    seedWasm().catch(() => undefined)
      .then(() => caches.keys())
      .then((keys) =>
        Promise.all(
          keys.filter((k) => k.startsWith('nostr-bbs-forum-') && k !== CACHE_NAME).map((k) => caches.delete(k))
        )
      )
      // Refresh the offline-fallback shell on activation, bypassing the HTTP
      // cache, so the cached fallback never pins stale content-hashed refs.
      .then(() => refreshShell().catch(() => undefined))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Skip non-GET and cross-origin requests (API/WS handled by the network).
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) {
    return;
  }

  // The retro BBS is a SEPARATE SPA mounted under this SW's scope at
  // `<scope>bbs/` (e.g. /community/bbs/). It has its own index.html and its own
  // assets — the forum SW must NOT touch it. Without this bypass the navigate
  // branch below would (a) cache the BBS index.html under this SW's
  // `./index.html` key, poisoning the forum's offline shell with BBS markup,
  // and (b) on any offline/stale path serve the forum shell for a /bbs/ URL,
  // which the forum router can't resolve (→ NotFound / "404"). Leave every
  // BBS request to the network so both apps stay independent.
  const scopePath = new URL(self.registration.scope).pathname;
  if (!url.pathname.startsWith(scopePath)) return;
  if (url.pathname === scopePath + 'bbs' || url.pathname.startsWith(scopePath + 'bbs/')) {
    return; // no respondWith → default browser network handling
  }

  // Always bypass HTTP cache. Only the exact installed launch may race
  // the network against this worker's public shell. Keep the fetch alive
  // so a slow deploy response can still trigger the normal update/reload.
  if (event.request.mode === 'navigate') {
    const network = fetch(event.request, { cache: 'reload' });
    const launch = url.pathname === scopePath && url.search === '?pwa=1';
    const home = !url.search &&
      (url.pathname === scopePath || url.pathname === scopePath + 'index.html');
    if (!STAMPED || (!launch && !home)) {
      event.respondWith(network.catch(offlineShell));
      return;
    }

    // Wait for the small shell body too: headers can arrive before a stall.
    // Once a deploy is known, retire the old fallback even if sw.js lags.
    const inspected = network.then(async response => {
      const html = response.ok && !response.redirected &&
        response.headers.get('content-type')?.startsWith('text/html');
      return { response, build: html ? await shellBuild(response) : undefined };
    });
    // Storage failures must never suppress a good network response.
    event.waitUntil(inspected.then(async ({ build }) => {
      if (!build) return;
      if (build === BUILD_TOKEN) {
        // Install and activation can both miss during CDN propagation.
        // Recover only from a separate anonymous, build-checked fetch.
        if (!shellRetired && !await cachedShell()) await refreshShell();
        return;
      }
      shellRetired = true;
      await Promise.all([
        caches.open(CACHE_NAME).then(cache => cache.delete('./index.html')),
        self.registration.update(),
      ]);
    }).catch(() => undefined));
    // A normal home visit can see a new build before the next PWA launch.
    // Inspect its clone in the background without delaying the navigation.
    if (!launch) {
      event.respondWith(network.catch(offlineShell));
      return;
    }
    const document = inspected.then(({ response }) => response);

    let timer;
    const deadline = new Promise(resolve => {
      timer = setTimeout(resolve, LAUNCH_BUDGET_MS);
    });
    const fallback = deadline.then(async () => {
      const shell = await cachedShell().catch(() => undefined);
      return shell || document;
    });
    event.respondWith(Promise.race([document, fallback])
      .finally(() => clearTimeout(timer))
      .catch(offlineShell));
    return;
  }

  // Query strings and authorization can carry member-specific credentials.
  // Keep them out of both cache lookups and writes, even on asset-like URLs.
  if (STATIC_EXT.test(url.pathname)) {
    const request = event.request;
    if (url.search || request.headers.has('authorization') ||
        request.headers.has('range') || request.cache === 'no-store') return;

    const cached = async () => {
      const hit = await caches.match(request, { cacheName: CACHE_NAME }).catch(() => undefined);
      return hit && publicResponse(hit) ? hit : undefined;
    };
    const immutable = isContentHashed(url.pathname);
    const result = (async () => {
      if (immutable) {
        const hit = await cached();
        if (hit) return { response: hit };
      }
      try {
        const response = await fetch(request);
        const copy = publicResponse(response) ? response.clone() : undefined;
        return { response, copy };
      } catch (error) {
        if (immutable) throw error;
        return { response: await cached() || new Response('Offline', { status: 503 }) };
      }
    })();
    event.respondWith(result.then(({ response }) => response));
    event.waitUntil(result.then(async ({ copy }) => {
      if (copy) await (await caches.open(CACHE_NAME)).put(request, copy);
    }).catch(() => undefined));
    return;
  }

  // Everything else (the manifest, JSON data) is network-only: left to the
  // browser. Answering with a bare fetch() here added nothing, and turned
  // each dropped or cancelled request into an uncaught error of this worker.
});

// Allow the page to ask a waiting worker to activate immediately.
self.addEventListener('message', (event) => {
  if (event.data === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

// ---------------------------------------------------------------------------
// Web Push (ADR-2023): content-free wake-ups.
//
// The relay sends an EMPTY push. We wake, read the drain credentials the page
// stored in IndexedDB ("nostr-bbs-push" / "kv" / "cfg" — written by js/push.js),
// ask the relay over HTTPS what is pending, and show generic notifications.
// Nothing about a message ever travels through the push service, and the
// Nostr key is never needed here.
// ---------------------------------------------------------------------------

const PUSH_DB = 'nostr-bbs-push';
const PUSH_STORE = 'kv';
const PUSH_CFG_KEY = 'cfg';

function readPushCfg() {
  return new Promise((resolve) => {
    try {
      const open = indexedDB.open(PUSH_DB, 1);
      open.onupgradeneeded = () => open.result.createObjectStore(PUSH_STORE);
      open.onerror = () => resolve(null);
      open.onsuccess = () => {
        const db = open.result;
        const get = db.transaction(PUSH_STORE, 'readonly').objectStore(PUSH_STORE).get(PUSH_CFG_KEY);
        get.onsuccess = () => {
          db.close();
          try {
            resolve(get.result ? JSON.parse(get.result) : null);
          } catch (_) {
            resolve(null);
          }
        };
        get.onerror = () => {
          db.close();
          resolve(null);
        };
      };
    } catch (_) {
      resolve(null);
    }
  });
}

async function drainPending(cfg) {
  if (!cfg || !cfg.api || !cfg.id || !cfg.token) return null;
  try {
    const resp = await fetch(`${cfg.api}/api/push/drain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: cfg.id, token: cfg.token }),
    });
    return resp.ok ? await resp.json() : null;
  } catch (_) {
    return null;
  }
}

function plural(n, one, many) {
  return n === 1 ? one : `${n} ${many}`;
}

/** Notifications to show for a drain result: [{tag, body, url}]. */
function composePushNotifications(drained) {
  const out = [];
  if (!drained) return out;
  if (drained.dm > 0) {
    out.push({ tag: 'nbbs-dm', body: plural(drained.dm, 'New direct message', 'new direct messages'), url: 'dm' });
  }
  if (drained.reply > 0) {
    out.push({
      tag: 'nbbs-reply',
      body: plural(drained.reply, 'New reply or mention', 'new replies and mentions'),
      url: (drained.link_reply || '').replace(/^\//, '') || '',
    });
  }
  if (drained.topic > 0) {
    out.push({
      tag: 'nbbs-topic',
      body: plural(drained.topic, 'New section', 'new sections'),
      url: (drained.link_topic || '').replace(/^\//, '') || '',
    });
  }
  if (drained.post > 0) {
    out.push({
      tag: 'nbbs-post',
      body: plural(drained.post, 'New message', 'new messages'),
      url: (drained.link_post || '').replace(/^\//, '') || '',
    });
  }
  return out;
}

/**
 * Windows that belong to the forum app: inside this SW's scope, and not the
 * retro BBS (a separate SPA under scope/bbs/ with its own service worker).
 * `matchAll` returns every window on the origin, and on a branded deployment
 * the marketing site shares it, so an unfiltered check would let a visible
 * marketing tab swallow every forum alert.
 */
async function forumWindows() {
  const scope = self.registration.scope;
  const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  return all.filter((w) => w.url.startsWith(scope) && !w.url.startsWith(scope + 'bbs'));
}

async function handlePush() {
  // A visible, focused window already shows the activity in-app.
  const cfg = await readPushCfg();
  const drained = await drainPending(cfg);
  if ((await forumWindows()).some((c) => c.visibilityState === 'visible')) {
    // The member is looking at the app, which already shows this. Draining
    // anyway clears the counters server side: if they stayed above zero the
    // relay would see an outstanding burst and keep waking this device.
    return;
  }

  const items = composePushNotifications(drained);
  const title = (cfg && cfg.brand) || 'Community';
  if (items.length === 0) {
    // Another device already drained, or the relay was unreachable. A push
    // must still show something (userVisibleOnly), so keep it generic.
    items.push({ tag: 'nbbs-generic', body: 'There is new activity. Open to catch up.', url: '' });
  }
  await Promise.all(
    items.map((n) =>
      self.registration.showNotification(title, {
        body: n.body,
        tag: n.tag,
        renotify: true,
        icon: 'icons/icon-192.png',
        badge: 'icons/icon-192.png',
        data: { url: n.url },
      })
    )
  );
}

self.addEventListener('push', (event) => {
  event.waitUntil(handlePush());
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const rel = (event.notification.data && event.notification.data.url) || '';
  // Only ever open a page inside our own scope: a click target is data that
  // came over the network, so an off-origin value falls back to the app root.
  const scope = new URL(self.registration.scope);
  let targetUrl = new URL(rel, scope);
  if (targetUrl.origin !== scope.origin || !targetUrl.pathname.startsWith(scope.pathname)) {
    targetUrl = scope;
  }
  const target = targetUrl.href;
  event.waitUntil(
    (async () => {
      for (const w of await forumWindows()) {
        if ('focus' in w) {
          await w.focus();
          if ('navigate' in w) {
            try {
              await w.navigate(target);
            } catch (_) {
              /* cross-scope or uncontrolled: focus is enough */
            }
          }
          return;
        }
      }
      await self.clients.openWindow(target);
    })()
  );
});
