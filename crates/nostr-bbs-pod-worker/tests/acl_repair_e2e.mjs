// The owner puts right a stored access rule that cannot be read, on the built
// worker: at a folder and at the root, for each way a rule can be unreadable, with
// everybody else refused, and with another request coming between.
//
// Everything is local and in memory. CI runs it beside zone_files_e2e.mjs, which
// says how to build what OUT and MODULES name.
// Exits 0 on success, 1 on any mismatch.
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { deepStrictEqual as same } from "node:assert";

const { MODULES, OUT } = process.env;
const { Miniflare } = await import(`${MODULES}/miniflare/dist/src/index.js`);
const { schnorr } = await import(`${MODULES}/@noble/curves/secp256k1.js`);

const ORIGIN = "https://pods.example.com";
const sha = (data) => createHash("sha256").update(data).digest("hex");
const person = () => {
  const secret = randomBytes(32);
  return { secret, key: Buffer.from(schnorr.getPublicKey(secret)).toString("hex") };
};
const [owner, member, admin, delegate, device] = Array.from({ length: 5 }, person);
const others = { member, admin, delegate, device, "signed out": null };

// The entry worker-build would write, and one thing more: a request may bring a rule
// (`x-between`) that lands in the bucket just before the worker's first put or
// delete of one, or just after its first read of one (`x-between-at`).
const shim = `import init, * as worker from "./index.js";
import wasm from "./index_bg.wasm";
const ready = init({ module_or_path: wasm });
export default {
  async fetch(req, env, ctx) {
    await ready;
    let rule = req.headers.get("x-between");
    const at = req.headers.get("x-between-at");
    const PODS = new Proxy(env.PODS, {
      get(bucket, name) {
        const found = bucket[name];
        if (typeof found !== "function" || name === "constructor") return found;
        return async (key, ...rest) => {
          const now = rule !== null && name === at && String(key).endsWith(".acl");
          const land = () => { const it = rule; rule = null; return bucket.put(key, it); };
          if (now && name !== "get") await land();
          const answer = await found.call(bucket, key, ...rest);
          if (!now || name !== "get" || answer === null) return answer;
          // The old bytes are read out before the new ones land.
          const old = new Response(await answer.arrayBuffer());
          await land();
          return new Proxy(answer, {
            get: (object, field) => (field === "body" ? old.body : Reflect.get(object, field, object)),
          });
        };
      },
    });
    return worker.fetch(req, { ...env, PODS }, ctx);
  },
};`;

const mf = new Miniflare({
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
  bindings: { EXPECTED_ORIGIN: "https://example.com", ADMIN_PUBKEYS: admin.key, DEVICE_KEYS_ENABLED: "true" },
});

const signed = ({ secret, key }, method, url, body) => {
  const event = { pubkey: key, created_at: Math.floor(Date.now() / 1000), kind: 27235, content: "" };
  event.tags = [["u", url], ["method", method], ["nonce", randomBytes(8).toString("hex")]];
  if (body) event.tags.push(["payload", sha(body)]);
  event.id = sha(JSON.stringify([0, key, event.created_at, event.kind, event.tags, ""]));
  event.sig = Buffer.from(schnorr.sign(Buffer.from(event.id, "hex"), secret)).toString("hex");
  return "Nostr " + Buffer.from(JSON.stringify(event)).toString("base64");
};

const pod = `/pods/${owner.key}`;
/** The status of a request by `who` (null: signed out). */
async function ask(who, method, path, body, between = {}) {
  const url = ORIGIN + pod + path;
  const headers = { ...between };
  if (who) headers.Authorization = signed(who, method, url, body);
  if (body) {
    headers["Content-Type"] = path.endsWith(".acl") ? "application/ld+json" : "text/plain";
    headers["Content-Length"] = `${Buffer.byteLength(body)}`;
  }
  const resp = await mf.dispatchFetch(url, { method, headers, body });
  await resp.arrayBuffer();
  return resp.status;
}

const READ = "acl:Read";
const ALL = [READ, "acl:Write", "acl:Control"];
/** A rule that grants each `[who, modes]`, for the folder it is stored in. */
const rule = (...grants) =>
  JSON.stringify({
    "@context": { acl: "http://www.w3.org/ns/auth/acl#" },
    "@graph": grants.map(([who, modes], n) => ({
      "@id": `#${n}`,
      "@type": "acl:Authorization",
      "acl:agent": { "@id": `did:nostr:${who.key}` },
      "acl:accessTo": { "@id": "./" },
      "acl:default": { "@id": "./" },
      "acl:mode": modes.map((mode) => ({ "@id": mode })),
    })),
  });
const good = rule([owner, ALL]);
const shared = rule([owner, ALL], [delegate, ALL]);
const withoutOwner = rule([delegate, ALL]);
const unreadable = {
  "broken JSON": "{nope",
  "an empty file": " ",
  "cut short": good.slice(0, 200),
  "refused by the parser": good.replace('"./"', '"https://ACL-BASE.INVALID/box/"'),
  "too large": good + " ".repeat(64 * 1024),
};

const relay = await mf.getD1Database("RELAY_DB");
const bucket = await mf.getR2Bucket("PODS");
const put = (path, body) => bucket.put(`pods/${owner.key}${path}`, body);
const stored = async (path) => (await bucket.get(`pods/${owner.key}${path}`))?.text();

let failed = false;
async function test(name, run) {
  try {
    await run();
    console.log(`ok    ${name}`);
  } catch (error) {
    failed = true;
    console.error(`FAIL  ${name}\n${error.stack}`);
  }
}

try {
  for (const sql of [
    "CREATE TABLE whitelist (pubkey TEXT, cohorts TEXT, is_admin INTEGER, suspended_until INTEGER, expires_at INTEGER, silenced INTEGER)",
    "CREATE TABLE device_keys (device_pubkey TEXT PRIMARY KEY, owner_pubkey TEXT, revoked INTEGER)",
    ...[owner, member, delegate].map(({ key }) => `INSERT INTO whitelist VALUES ('${key}', '[]', 0, NULL, NULL, 0)`),
    `INSERT INTO whitelist VALUES ('${admin.key}', '[]', 1, NULL, NULL, 0)`,
    `INSERT INTO device_keys VALUES ('${device.key}', '${owner.key}', 0)`,
  ])
    await relay.prepare(sql).run();
  same(await ask(owner, "POST", "/.provision"), 201);
  await put("/box/a.txt", "hi");

  // The rule's own folder: what a request about files there may touch.
  for (const [place, path] of [["a folder", "/box"], ["the root", ""]]) {
    const acl = `${path}/.acl`;
    const file = "/box/a.txt";
    const reset = async (body) => {
      await bucket.delete(`pods/${owner.key}/box/.acl`);
      await put("/.acl", good);
      await put(acl, body);
    };
    for (const [cause, body] of Object.entries(unreadable)) {
      await test(`${place}, ${cause}: refused to everybody but for the repair`, async () => {
        // The delegate has Control under the rule that was there before.
        await reset(shared);
        same(await ask(delegate, "GET", acl), 200);
        same(await ask(delegate, "GET", file), 200);
        await reset(body);
        for (const [name, who] of Object.entries(others)) {
          const no = who ? 403 : 401;
          for (const replacement of [good, shared, withoutOwner])
            same(await ask(who, "PUT", acl, replacement), no, `${name} PUT`);
          same(await ask(who, "DELETE", acl), no, `${name} DELETE`);
          same(await ask(who, "GET", acl), no, `${name} GET`);
          same(await ask(who, "GET", file), no, `${name} GET file`);
        }
        // The owner reads and writes nothing under it either, nor past it.
        for (const [method, target, sent] of [
          ["GET", acl],
          ["HEAD", acl],
          ["GET", file],
          ["PUT", file, "new"],
          ["DELETE", file],
          ["PUT", "/box/b.txt", "new"],
          ["PUT", "/box/sub/.acl", good],
          ["DELETE", "/box/sub/.acl"],
          ["PUT", "/box/a.txt.acl", good],
        ])
          same(await ask(owner, method, target, sent), 403, `${method} ${target}`);
        // What replaces it must be readable, and leave the owner in control.
        for (const bad of [...Object.values(unreadable), withoutOwner])
          same([413, 422].includes(await ask(owner, "PUT", acl, bad)), true, bad.slice(0, 40));
        same(await stored(acl), body);
        same(await stored(file), "hi");
      });
      await test(`${place}, ${cause}: the owner puts a rule over it`, async () => {
        await reset(body);
        same(await ask(owner, "PUT", acl, shared), 201);
        same(await stored(acl), shared);
        same(await ask(owner, "GET", file), 200);
        same(await ask(delegate, "GET", file), 200);
        same(await ask(member, "GET", file), 403);
      });
      await test(`${place}, ${cause}: the owner deletes it`, async () => {
        await reset(body);
        same(await ask(owner, "DELETE", acl), 200);
        same(await stored(acl), undefined);
        // A folder is under the root's rule again. Without any rule nobody is let in.
        same(await ask(owner, "GET", file), path ? 200 : 403);
        same(await ask(owner, "PUT", acl, good), path ? 201 : 403);
      });
    }
    await test(`${place}: a rule that can be read and leaves the owner out stands`, async () => {
      for (const body of [withoutOwner, rule([owner, [READ]]), '{"@graph":[]}', "{}"]) {
        await reset(body);
        same(await ask(owner, "PUT", acl, good), 403);
        same(await ask(owner, "DELETE", acl), 403);
        same(await stored(acl), body);
      }
    });
    await test(`${place}: a repair goes over the rule it was let through for`, async () => {
      const between = (at, body) => ({ "x-between-at": at, "x-between": body });
      // Another repair is first: it stands, and the later one is told to try again.
      await reset("{nope");
      same(await ask(owner, "PUT", acl, good, between("put", shared)), 409);
      same(await stored(acl), shared);
      same(await ask(owner, "PUT", acl, good), 201);
      // So does any rule that can be read by then.
      await reset("{nope");
      same(await ask(owner, "PUT", acl, good, between("put", withoutOwner)), 409);
      same(await stored(acl), withoutOwner);
      // Two at once: one of the two rules is there in the end, whole.
      await reset("{nope");
      const both = await Promise.all([good, shared].map((body) => ask(owner, "PUT", acl, body)));
      same(both.includes(201) && both.every((status) => [201, 409].includes(status)), true, `${both}`);
      same([good, shared].includes(await stored(acl)), true);
      // A deletion after another repair deletes a rule its owner controls.
      await reset("{nope");
      same(await ask(owner, "DELETE", acl, undefined, between("delete", shared)), 200);
      same(await stored(acl), undefined);
    });
    await test(`${place}: a read under way keeps to the rule it read`, async () => {
      const between = { "x-between-at": "get", "x-between": shared };
      for (const who of [owner, delegate]) {
        await reset("{nope");
        same(await ask(who, "GET", file, undefined, between), 403);
        same(await stored(acl), shared);
        same(await ask(who, "GET", file), 200);
      }
      // Nor does a repair by anybody else come of it.
      await reset("{nope");
      same(await ask(delegate, "PUT", acl, withoutOwner, between), 403);
      same(await stored(acl), shared);
    });
  }
} finally {
  await mf.dispose();
}
process.exit(failed ? 1 : 0);
