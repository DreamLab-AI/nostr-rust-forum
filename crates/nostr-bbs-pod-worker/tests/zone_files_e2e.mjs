// Zone files on the built worker: upload, confirm, sweep, delete.
//
// The Rust tests run the same functions on SQLite and a bucket in memory. This
// script runs what they cannot: the request handler, and its calls to D1 and
// R2, as workerd implements them. Everything is local and in memory.
//
// CI runs it as its own job. It needs Node, miniflare 4, @noble/curves and
// wasm-bindgen of the version in Cargo.lock. Run locally:
//   cargo build -p nostr-bbs-pod-worker --release --target wasm32-unknown-unknown
//   wasm-bindgen --target web --out-dir OUT --out-name index <the .wasm>
//   MODULES=/path/to/node_modules OUT=OUT \
//     node crates/nostr-bbs-pod-worker/tests/zone_files_e2e.mjs
// Exits 0 on success, 1 on any mismatch.
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { deepStrictEqual as same } from "node:assert";

const { MODULES, OUT } = process.env;
const { Miniflare } = await import(`${MODULES}/miniflare/dist/src/index.js`);
const { schnorr } = await import(`${MODULES}/@noble/curves/secp256k1.js`);

const ORIGIN = "https://pods.example.com";
const sha = (data) => createHash("sha256").update(data).digest("hex");
const secret = randomBytes(32);
const owner = Buffer.from(schnorr.getPublicKey(secret)).toString("hex");

const zones = JSON.stringify([
  { id: "plain", required_cohorts: ["m"] },
  { id: "sealed", required_cohorts: ["m"], encrypted: true },
]);
// The entry worker-build would write: the module is instantiated once, and the
// exports named by `#[event]` answer fetch and scheduled.
const shim = `import init, * as worker from "./index.js";
import wasm from "./index_bg.wasm";
const ready = init({ module_or_path: wasm });
export default {
  async fetch(req, env, ctx) {
    await ready;
    if (new URL(req.url).pathname === "/__sweep") {
      await worker.scheduled({ cron: "", scheduledTime: Date.now() }, env, ctx);
      return new Response("swept");
    }
    return worker.fetch(req, env, ctx);
  },
};`;

const worker = (vars) =>
  new Miniflare({
    modules: [
      { type: "ESModule", path: "shim.mjs", contents: shim },
      ...readdirSync(OUT, { recursive: true })
        .filter((path) => path.endsWith(".js"))
        .map((path) => ({ type: "ESModule", path, contents: readFileSync(`${OUT}/${path}`, "utf8") })),
      { type: "CompiledWasm", path: "index_bg.wasm", contents: readFileSync(`${OUT}/index_bg.wasm`) },
    ],
    compatibilityDate: "2025-09-01",
    r2Buckets: ["PODS"],
    kvNamespaces: ["POD_META"],
    d1Databases: { REPLAY_DB: "auth", RELAY_DB: "relay" },
    bindings: { EXPECTED_ORIGIN: "https://example.com", ZONE_CONFIG: zones, ...vars },
  });

const signed = (method, path, body) => {
  const url = ORIGIN + path;
  const event = { pubkey: owner, created_at: Math.floor(Date.now() / 1000), kind: 27235, content: "" };
  event.tags = [["u", url], ["method", method], ["nonce", randomBytes(8).toString("hex")]];
  if (body) event.tags.push(["payload", sha(body)]);
  event.id = sha(JSON.stringify([0, owner, event.created_at, event.kind, event.tags, ""]));
  event.sig = Buffer.from(schnorr.sign(Buffer.from(event.id, "hex"), secret)).toString("hex");
  return "Nostr " + Buffer.from(JSON.stringify(event)).toString("base64");
};

async function start(vars) {
  const mf = worker(vars);
  const relay = await mf.getD1Database("RELAY_DB");
  for (const sql of [
    "CREATE TABLE whitelist (pubkey TEXT, cohorts TEXT, is_admin INTEGER, suspended_until INTEGER, expires_at INTEGER, silenced INTEGER)",
    "CREATE TABLE device_keys (device_pubkey TEXT PRIMARY KEY, owner_pubkey TEXT, revoked INTEGER)",
    "CREATE TABLE moderation_actions (action TEXT, target_pubkey TEXT, expires_at INTEGER, created_at INTEGER)",
  ])
    await relay.prepare(sql).run();
  await relay.prepare("INSERT INTO whitelist VALUES (?, '[\"m\"]', 0, NULL, NULL, 0)").bind(owner).run();
  const db = await mf.getD1Database("REPLAY_DB");
  const bucket = await mf.getR2Bucket("PODS");
  return {
    mf,
    db,
    relay,
    async send(method, path, type, body) {
      const headers = { Authorization: signed(method, path, body) };
      if (body) Object.assign(headers, { "Content-Type": type, "Content-Length": `${body.length}` });
      const resp = await mf.dispatchFetch(ORIGIN + path, { method, headers, body });
      const text = await resp.text();
      let reason;
      try {
        reason = JSON.parse(text).reason;
      } catch {}
      return [resp.status, reason];
    },
    sweep: async () => (await mf.dispatchFetch(`${ORIGIN}/__sweep`)).text(),
    // [files in zone folders, rows, billed bytes]
    async state() {
      const { objects } = await bucket.list({ prefix: `pods/${owner}/media/zones/` });
      const rows = await db.prepare("SELECT COUNT(*) AS n FROM media_expiry").first("n");
      const used = await db.prepare("SELECT used_bytes AS n FROM quota_usage WHERE pubkey = ?").bind(owner).first("n");
      return [objects.length, rows, used];
    },
  };
}

// A pod with its access rules, which `media/public/` needs and zones do not.
const provisioned = async (vars) => {
  const w = await start(vars);
  same((await w.send("POST", `/pods/${owner}/.provision`))[0], 201);
  return w;
};

const local = (() => {
  const h = Buffer.alloc(30);
  h.write("PK\x03\x04", "latin1");
  h.writeUInt32LE(20, 18);
  h.writeUInt32LE(20, 22);
  h.writeUInt16LE(8, 26);
  return h;
})();
const book = Buffer.concat([local, Buffer.from("mimetypeapplication/epub+zip"), Buffer.alloc(200, 7)]);
const mp4 = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from("ftypisom"), Buffer.alloc(4096, 1)]);
const at = (zone, name) => `/pods/${owner}/media/zones/${zone}/${Date.now()}-0a1b-${name}`;
const EPUB = "application/epub+zip";

const checks = {
  async "a book is confirmed, survives the sweep, and is deleted and refunded once"() {
    const w = await start({});
    const path = at("plain", "book.epub");
    same(await w.send("PUT", path, EPUB, book), [201, undefined]);
    const [, , before] = await w.state();
    same(await w.db.prepare("SELECT expires_at AS n FROM media_expiry").first("n"), 253402300799);
    await w.sweep();
    same(await w.state(), [1, 1, before]);
    same((await w.send("GET", path))[0], 200);
    same(await w.send("PUT", path, EPUB, book), [412, "exists"]);
    same((await w.send("DELETE", path))[0], 200);
    same(await w.state(), [0, 0, before - book.length]);
    same((await w.send("DELETE", path))[0], 404);
    return w;
  },
  async "a video is swept once it is due, and not before"() {
    const w = await start({});
    same(await w.send("PUT", at("plain", "clip.mp4"), "video/mp4", mp4), [201, undefined]);
    const [, , before] = await w.state();
    await w.sweep();
    same(await w.state(), [1, 1, before]);
    await w.db.prepare("UPDATE media_expiry SET expires_at = ?").bind(Math.floor(Date.now() / 1000)).run();
    await w.sweep();
    same(await w.state(), [0, 0, before - mp4.length]);
    return w;
  },
  async "the settings reach the handler"() {
    const w = await provisioned({ ENCRYPTION_ENABLED: "on", MEDIA_PUBLIC_REQUIRE_FOR: "1" });
    same(await w.send("PUT", at("sealed", "book.epub"), EPUB, book), [415, "encryption_required"]);
    const open = `/pods/${owner}/media/public/a.jpg`;
    const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16]);
    same(await w.send("PUT", open, "image/jpeg", jpeg), [400, "public_purpose_required"]);
    same((await w.send("PUT", `${open}?for=profile`, "image/jpeg", jpeg))[0], 201);
    return w;
  },
  async "a disabled kind and an unstated purpose, with the switches off"() {
    const w = await provisioned({ ZONE_MEDIA_VIDEO_EPUB: "false", ENCRYPTION_ENABLED: "0" });
    same(await w.send("PUT", at("plain", "book.epub"), EPUB, book), [415, "media_type_disabled"]);
    const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16]);
    same((await w.send("PUT", `/pods/${owner}/media/public/a.jpg`, "image/jpeg", jpeg))[0], 201);
    return w;
  },
};

Object.assign(checks, {
  async "an unknown zone, a file that is too large and a full pod"() {
    const w = await start({ ADMIN_PUBKEYS: owner, POD_QUOTA_MB: "1" });
    same(await w.send("PUT", at("nowhere", "book.epub"), EPUB, book), [400, undefined]);
    const large = Buffer.concat([book, Buffer.alloc(20 * 1024 * 1024)]);
    same(await w.send("PUT", at("plain", "large.epub"), EPUB, large), [413, "too_large"]);
    const half = Buffer.concat([book, Buffer.alloc(600 * 1024)]);
    same(await w.send("PUT", at("plain", "one.epub"), EPUB, half), [201, undefined]);
    const before = await w.state();
    same(await w.send("PUT", at("plain", "two.epub"), EPUB, half), [413, undefined]);
    same(await w.state(), before);
    return w;
  },
  async "a value without quotes means what it says, and a list is unclear"() {
    const w = await provisioned({ ENCRYPTION_ENABLED: false, MEDIA_PUBLIC_REQUIRE_FOR: ["off"] });
    same(await w.send("PUT", at("sealed", "book.epub"), EPUB, book), [201, undefined]);
    const open = `/pods/${owner}/media/public/a.jpg`;
    same(await w.send("PUT", open, "image/jpeg", Buffer.from([0xff, 0xd8, 0xff])), [400, "public_purpose_required"]);
    return w;
  },
  async "a banned member adds no file to a zone until the ban is lifted"() {
    const w = await start({});
    const act = (action, at) =>
      w.relay.prepare("INSERT INTO moderation_actions VALUES (?, ?, NULL, ?)").bind(action, owner, at).run();
    await act("ban", 1);
    same(await w.send("PUT", at("plain", "book.epub"), EPUB, book), [403, "account_sanctioned"]);
    await act("unban", 2);
    same(await w.send("PUT", at("plain", "book.epub"), EPUB, book), [201, undefined]);
    return w;
  },
  // The auth worker makes the table when the first device key is registered.
  async "without a table of device keys no key is one, and with one that cannot be read nothing is added"() {
    const w = await start({});
    await w.relay.prepare("DROP TABLE device_keys").run();
    same(await w.send("PUT", at("plain", "one.epub"), EPUB, book), [201, undefined]);
    await w.relay.prepare("CREATE TABLE device_keys (other TEXT)").run();
    same(await w.send("PUT", at("plain", "two.epub"), EPUB, book), [503, "standing_unavailable"]);
    return w;
  },
  async "an empty gate leaves encryption on"() {
    const w = await start({ ENCRYPTION_ENABLED: "" });
    same(await w.send("PUT", at("sealed", "book.epub"), EPUB, book), [415, "encryption_required"]);
    return w;
  },
});

for (const [name, check] of Object.entries(checks)) {
  try {
    await (await check()).mf.dispose();
    console.log("ok   ", name);
  } catch (e) {
    console.error("FAILED", name, "\n", e.message);
    process.exitCode = 1;
  }
}
process.exit();
