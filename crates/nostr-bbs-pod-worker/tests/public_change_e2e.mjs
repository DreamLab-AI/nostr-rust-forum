// What a sanction covers in a pod (ADR-2059), on the built worker: taking an access
// rule away, making a pod, and writes that are still under way meanwhile. And what that
// rests on: every write makes the pod's `quota_usage` row before it stores anything.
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
const admin = person();

// The entry worker-build would write, and three things more, each asked for by a header:
// `x-hold` holds the worker's put of that key until the object `go` is there (`held` says
// that it waits), `x-hold-after` the same once it is stored, `x-hold-list` holds the answer
// to what is stored in a pod, `x-fail` has the put of that key fail, and `x-no-quota` has every statement on `quota_usage` fail. `x-row` notes, at each put and delete, whether the row was there.
const shim = `import init, * as worker from "./index.js";
import wasm from "./index_bg.wasm";
const ready = init({ module_or_path: wasm });
export default {
  async fetch(req, env, ctx) {
    await ready;
    const { PODS: bucket, REPLAY_DB: db } = env;
    const is = (name, key) => req.headers.get(name) !== null && key.endsWith(req.headers.get(name));
    const wait = async () => {
      await bucket.put("held", "");
      while (!(await bucket.head("go"))) await scheduler.wait(5);
    };
    const PODS = new Proxy(bucket, {
      get(_, name) {
        const found = bucket[name];
        if (typeof found !== "function" || name === "constructor") return found;
        return async (key, ...rest) => {
          if (name === "list" && req.headers.get("x-hold-list") !== null) {
            const listed = await found.call(bucket, key, ...rest);
            await wait();
            return listed;
          }
          if (name !== "put" && name !== "delete") return found.call(bucket, key, ...rest);
          if (name === "put" && is("x-fail", key)) throw new Error("no storage");
          if (is("x-hold", key)) await wait();
          if (req.headers.get("x-row") !== null) {
            const owner = key.split("/")[1];
            const row = await db.prepare("SELECT 1 FROM quota_usage WHERE pubkey = ?1").bind(owner).first();
            await bucket.put("row", row ? "yes" : "no");
          }
          const answer = await found.call(bucket, key, ...rest);
          if (is("x-hold-after", key)) await wait();
          return answer;
        };
      },
    });
    const REPLAY_DB = new Proxy(db, {
      get(_, name) {
        const found = db[name];
        if (typeof found !== "function" || name === "constructor") return found;
        return (...given) => {
          if (name === "prepare" && req.headers.get("x-no-quota") !== null && given[0].includes("quota_usage"))
            return db.prepare("SELECT * FROM there_is_no_such_table WHERE ?1 = ?1");
          return found.apply(db, given);
        };
      },
    });
    return worker.fetch(req, { ...env, PODS, REPLAY_DB }, ctx);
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
  bindings: {
    EXPECTED_ORIGIN: "https://example.com",
    ADMIN_PUBKEYS: admin.key,
    ZONE_CONFIG: JSON.stringify([{ id: "lobby", required_cohorts: ["m"] }]),
  },
});
const relay = await mf.getD1Database("RELAY_DB");
const auth = await mf.getD1Database("REPLAY_DB");
const bucket = await mf.getR2Bucket("PODS");

const signed = ({ secret, key }, method, url, body) => {
  const event = { pubkey: key, created_at: Math.floor(Date.now() / 1000), kind: 27235, content: "" };
  event.tags = [["u", url], ["method", method], ["nonce", randomBytes(8).toString("hex")]];
  if (body !== undefined) event.tags.push(["payload", sha(body)]);
  event.id = sha(JSON.stringify([0, key, event.created_at, event.kind, event.tags, ""]));
  event.sig = Buffer.from(schnorr.sign(Buffer.from(event.id, "hex"), secret)).toString("hex");
  return "Nostr " + Buffer.from(JSON.stringify(event)).toString("base64");
};
const TYPES = { acl: "application/ld+json", png: "image/png", json: "application/json" };
/** The answer to a request by `who` (null: signed out) to `owner`'s pod: status, then reason if any. */
async function ask(who, owner, method, path, body, { type, url = `${ORIGIN}/pods/${owner.key}${path}`, ...extra } = {}) {
  const headers = { ...extra };
  if (who) headers.Authorization = signed(who, method, url, body);
  if (body !== undefined) {
    headers["Content-Type"] = type ?? TYPES[path.split(".").pop()] ?? "text/plain";
    headers["Content-Length"] = `${Buffer.byteLength(body)}`;
  }
  const resp = await mf.dispatchFetch(url, { method, headers, body });
  const text = await resp.text();
  const { reason } = text.startsWith("{") ? JSON.parse(text) : {};
  return reason ? `${resp.status} ${reason}` : resp.status;
}
const provision = (owner, name, extra) =>
  ask(owner, owner, "POST", "/.provision", name && JSON.stringify({ display_name: name }), extra);
/** The other way to ask for one's own pod. */
const named = (owner, _, extra) =>
  ask(owner, owner, "POST", "", JSON.stringify({ name: owner.key }), { url: `${ORIGIN}/.pods`, type: TYPES.json, ...extra });
const takeAway = (who, owner) => ask(who, owner, "POST", "/.deprovision");
const seen = (owner, path) => ask(null, owner, "GET", path);

/** A rule for `place` that gives each of `all` everything and, when `open`, lets everyone read. */
const rule = (all, open = false, place = "./") => {
  const at = { "acl:accessTo": { "@id": place }, "acl:default": { "@id": place } };
  const modes = ["acl:Read", "acl:Write", "acl:Control"].map((mode) => ({ "@id": mode }));
  const graph = all.map(({ key }) => ({ "acl:agent": { "@id": `did:nostr:${key}` }, "acl:mode": modes, ...at }));
  if (open) graph.push({ "acl:agentClass": { "@id": "foaf:Agent" }, "acl:mode": { "@id": "acl:Read" }, ...at });
  return JSON.stringify({ "@context": { acl: "http://www.w3.org/ns/auth/acl#" }, "@graph": graph });
};
const ban = ({ key }, action = "ban") =>
  relay.prepare("INSERT INTO moderation_actions VALUES (?1, ?2, NULL, (SELECT COUNT(*) FROM moderation_actions))").bind(action, key).run();
const row = ({ key }) => auth.prepare("SELECT pubkey FROM quota_usage WHERE pubkey = ?1").bind(key).first("pubkey");
const stored = async ({ key }) => (await bucket.list({ prefix: `pods/${key}/` })).objects.length;
/** Starts `request` and, once it is held, runs `meanwhile`; then lets it go on. */
async function held(request, meanwhile) {
  await bucket.delete(["go", "held"]);
  const answer = request();
  while (!(await bucket.head("held"))) await new Promise((next) => setTimeout(next, 5));
  try {
    await meanwhile();
  } finally {
    await bucket.put("go", "");
  }
  return answer;
}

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
const SANCTIONED = "403 account_sanctioned";
const NOT_REMADE = "403 pod_not_remade";

try {
  for (const sql of [
    "CREATE TABLE whitelist (pubkey TEXT, cohorts TEXT, is_admin INTEGER, suspended_until INTEGER, expires_at INTEGER, silenced INTEGER)",
    "CREATE TABLE device_keys (device_pubkey TEXT PRIMARY KEY, owner_pubkey TEXT, revoked INTEGER)",
    "CREATE TABLE moderation_actions (action TEXT, target_pubkey TEXT, expires_at INTEGER, created_at INTEGER)",
  ])
    await relay.prepare(sql).run();
  await relay.prepare("INSERT INTO whitelist VALUES (?1, '[]', 1, NULL, NULL, 0)").bind(admin.key).run();
  const joins = ({ key }) => relay.prepare("INSERT INTO whitelist VALUES (?1, ?2, 0, NULL, NULL, 0)").bind(key, '["m"]').run();
  const member = async () => {
    const who = person();
    await joins(who);
    return who;
  };

  // ── An access rule taken away ─────────────────────────────────────────────
  for (const [closed, flat] of [["/a/.acl", "/a.acl"], ["/a/b/.acl", "/a/b.acl"]]) {
    await test(`${flat} opens what ${closed} closes: the end of the second is refused`, async () => {
      const owner = await member();
      const folder = closed.slice(0, -4);
      same(await provision(owner), 201);
      same(await ask(owner, owner, "PUT", flat, rule([owner], true, folder.slice(0, -1))), 201);
      same(await ask(owner, owner, "PUT", closed, rule([owner])), 201);
      await ban(owner);
      same(await ask(owner, owner, "PUT", `${folder}pic`, "mine"), 201);
      same(await seen(owner, `${folder}pic`), 401);
      same(await ask(owner, owner, "DELETE", closed), SANCTIONED);
      same(await seen(owner, `${folder}pic`), 401);
      await ban(owner, "unban");
      same(await ask(owner, owner, "DELETE", closed), 200);
      same(await seen(owner, `${folder}pic`), 200);
    });
  }
  await test("a rule is taken away where nothing opens, and not where the rule above cannot be read", async () => {
    const owner = await member();
    same(await provision(owner), 201);
    for (const path of ["/a/.acl", "/a/b/.acl"]) same(await ask(owner, owner, "PUT", path, rule([owner])), 201);
    await ban(owner);
    same(await ask(owner, owner, "DELETE", "/a/b/.acl"), 200);
    same(await ask(owner, owner, "PUT", "/a/b/.acl", rule([owner])), 201);
    await bucket.put(`pods/${owner.key}/a/.acl`, "{nope");
    same(await ask(owner, owner, "DELETE", "/a/b/.acl"), SANCTIONED);
    // They can put a private rule over the one that cannot be read, not an open one.
    same(await ask(owner, owner, "PUT", "/a/.acl", rule([owner], true)), SANCTIONED);
    same(await ask(owner, owner, "PUT", "/a/.acl", rule([owner])), 201);
    same(await ask(owner, owner, "DELETE", "/a/b/.acl"), 200);
  });

  // ── A pod made while a sanction is in force ───────────────────────────────
  await test("a first pod is made, and what is stored while it is made finds the open rules", async () => {
    const owner = await member();
    await ban(owner);
    const answer = await held(
      () => ask(owner, owner, "POST", "/.provision", undefined, { "x-hold-after": `${owner.key}/.acl` }),
      async () => {
        for (const path of ["/profile/pic.png", "/public/a", "/media/public/a.png", "/settings/publicTypeIndex.jsonld"])
          same(await ask(owner, owner, "PUT", path, "mine"), SANCTIONED, path);
        same(await ask(owner, owner, "PUT", "/private/a", "mine"), 201);
      },
    );
    same(answer, 201);
    same(await seen(owner, "/private/a"), 401);
  });
  await test("what is left of a pod gets no rule at its root and no new pod", async () => {
    const owner = await member();
    await ban(owner);
    await bucket.put(`pods/${owner.key}/left-over`, "x");
    same(await ask(owner, owner, "PUT", "/.acl", rule([owner])), SANCTIONED);
    same(await ask(owner, owner, "PUT", "/profile/pic.png", "mine"), 403);
    same(await provision(owner), NOT_REMADE);
    same(await provision(owner, "Chosen"), NOT_REMADE);
    same(await named(owner), NOT_REMADE);
    // In good standing both are as before.
    await ban(owner, "unban");
    same(await ask(owner, owner, "PUT", "/.acl", rule([owner])), 201);
    same(await provision(owner), 201);
  });
  await test("a file that is still being stored when its pod is taken away does not become public", async () => {
    const owner = await member();
    same(await provision(owner), 201);
    await ban(owner);
    same(await ask(owner, owner, "PUT", "/profile/.acl", rule([owner])), 201);
    const answer = await held(
      () => ask(owner, owner, "PUT", "/profile/pic.png", "mine", { "x-hold": "/profile/pic.png" }),
      async () => {
        same(await takeAway(owner, owner), 200);
        same(await stored(owner), 0);
        same(await provision(owner), NOT_REMADE);
        same(await named(owner), NOT_REMADE);
      },
    );
    same(answer, 201);
    same(await seen(owner, "/profile/pic.png"), 401);
    // They can take away what arrived late.
    same(await takeAway(owner, owner), 200);
    same(await stored(owner), 0);
  });
  // Both requests find that there is no pod. One makes it, and its owner closes a folder
  // and stores a file there before the other goes on.
  for (const [what, late, first, name] of [
    [".provision twice", provision, provision],
    [".provision twice, with a name", provision, provision, "Chosen"],
    [".pods, then .provision", provision, named],
    [".provision, then .pods", named, provision],
  ])
    for (const sanction of [true, false])
      await test(`a closed folder stays closed: ${what}, ${sanction ? "under a sanction" : "in good standing"}`, async () => {
        const owner = await member();
        if (sanction) await ban(owner);
        const files = ["/public/a", "/media/public/a.png", "/profile/pic.png"];
        const index = "/settings/publicTypeIndex.jsonld";
        const answer = await held(
          () => late(owner, name, { "x-hold-list": "1" }),
          async () => {
            same(await first(owner, name), 201);
            same(await seen(owner, index), 200);
            for (const path of files) {
              same(await ask(owner, owner, "DELETE", path.replace(/[^/]*$/, ".acl")), 200, path);
              same(await ask(owner, owner, "PUT", path, "mine"), 201, path);
              same(await seen(owner, path), 401, path);
            }
            same(await ask(owner, owner, "DELETE", `${index}.acl`), 200);
          },
        );
        for (const path of [...files, index]) same(await seen(owner, path), 401, `${path} afterwards`);
        same(answer, sanction ? NOT_REMADE : 201);
      });
  await test("of two requests at once under a sanction one makes the pod, and it is whole", async () => {
    const owner = await member();
    await ban(owner);
    const answers = await Promise.all([provision(owner), provision(owner), named(owner)]);
    same(answers.filter((answer) => answer === 201).length, 1, String(answers));
    same(await seen(owner, "/settings/publicTypeIndex.jsonld"), 200);
    same(await seen(owner, "/profile/card.jsonld"), 200);
    same(await ask(owner, owner, "PUT", "/private/a", "mine"), 201);
  });
  await test("the name is on the card of a member in good standing only", async () => {
    for (const sanction of [true, false]) {
      const owner = await member();
      if (sanction) await ban(owner);
      same(await provision(owner, "Chosen"), 201);
      const card = await mf.dispatchFetch(`${ORIGIN}/pods/${owner.key}/profile/card.jsonld`);
      same(card.status, 200);
      same((await card.text()).includes("Chosen"), !sanction);
    }
  });
  await test("without an answer about sanctions no named pod is made, and the key stays new", async () => {
    const owner = await member();
    await ban(owner);
    await relay.prepare("ALTER TABLE moderation_actions RENAME TO elsewhere").run();
    try {
      same(await provision(owner, "Chosen"), "503 standing_unavailable");
      same(await named(owner), 201);
    } finally {
      await relay.prepare("ALTER TABLE elsewhere RENAME TO moderation_actions").run();
    }
    const other = await member();
    await ban(other);
    await relay.prepare("ALTER TABLE moderation_actions RENAME TO elsewhere").run();
    try {
      same(await provision(other, "Chosen"), "503 standing_unavailable");
    } finally {
      await relay.prepare("ALTER TABLE elsewhere RENAME TO moderation_actions").run();
    }
    same([await row(other), await stored(other)], [null, 0]);
    same(await provision(other, "Chosen"), 201);
  });
  await test("a first pod whose making stops after the root rule takes private files", async () => {
    const owner = await member();
    await ban(owner);
    const answer = await ask(owner, owner, "POST", "/.provision", undefined, { "x-fail": `${owner.key}/profile/` });
    same(String(answer).slice(0, 1), "5");
    same(await provision(owner), NOT_REMADE);
    same(await ask(owner, owner, "PUT", "/private/a", "mine"), 201);
    same(await seen(owner, "/private/a"), 401);
    same(await ask(owner, owner, "PUT", "/profile/pic.png", "mine"), SANCTIONED);
    await ban(owner, "unban");
    same(await provision(owner), 201);
    same(await seen(owner, "/profile/card.jsonld"), 200);
    same(await seen(owner, "/private/a"), 401);
  });
  await test("an opening rule that was taken away is gone for everybody who looks", async () => {
    const owner = await member();
    same(await provision(owner), 201);
    const inside = async () => {
      const url = `${ORIGIN}/pods/${owner.key}/profile/`;
      const list = await mf.dispatchFetch(url, { headers: { Authorization: signed(owner, "GET", url) } });
      return (await list.json())["ldp:contains"].map((member) => member["@id"]);
    };
    same((await inside()).includes("/profile/.acl"), true);
    same(await ask(owner, owner, "DELETE", "/profile/.acl"), 200);
    for (const method of ["GET", "HEAD", "DELETE"]) same(await ask(owner, owner, method, "/profile/.acl"), 404, method);
    same((await inside()).includes("/profile/.acl"), false);
    same((await inside()).includes("/profile/card.jsonld"), true);
    // The rule further up decides, also once it is another one.
    same(await seen(owner, "/profile/card.jsonld"), 401);
    same(await ask(owner, owner, "PUT", "/.acl", rule([owner], true)), 201);
    same(await seen(owner, "/profile/card.jsonld"), 200);
    // It can be put back, and a pod made again has its own.
    same(await ask(owner, owner, "PUT", "/profile/.acl", rule([owner])), 201);
    same(await ask(owner, owner, "GET", "/profile/.acl"), 200);
    same(await seen(owner, "/profile/card.jsonld"), 401);
    same(await ask(owner, owner, "DELETE", "/profile/.acl"), 200);
    same(await takeAway(owner, owner), 200);
    same(await stored(owner), 0);
    same(await provision(owner), 201);
    same(await seen(owner, "/profile/card.jsonld"), 200);
  });
  await test("a key with a rule from before rules were stored in pods had one", async () => {
    const owner = await member();
    await (await mf.getKVNamespace("POD_META")).put(`acl:${owner.key}`, rule([owner]));
    await ban(owner);
    same(await provision(owner), NOT_REMADE);
    same(await row(owner), null);
  });
  for (const by of ["the owner", "an admin"]) {
    await test(`a pod that ${by} took away is made again when the sanction ends`, async () => {
      const owner = await member();
      same(await provision(owner), 201);
      same(await takeAway(by === "an admin" ? admin : owner, owner), 200);
      await ban(owner);
      same(await provision(owner), NOT_REMADE);
      same(await ask(admin, owner, "POST", "/.provision"), NOT_REMADE);
      same(await takeAway(owner, owner), 200);
      await ban(owner, "unban");
      same(await provision(owner), 201);
      same(await ask(owner, owner, "PUT", "/profile/pic.png", "mine"), 201);
      same(await seen(owner, "/profile/pic.png"), 200);
    });
  }

  await test("a first pod is made by either request, a second one by neither", async () => {
    const owner = await member();
    await ban(owner);
    same(await named(owner), 201);
    same(await takeAway(owner, owner), 200);
    same(await named(owner), NOT_REMADE);
    await ban(owner, "unban");
    same(await named(owner), 201);
  });
  await test("a file in a zone is storage too, and an upload there says why it is refused", async () => {
    const [owner, other] = [await member(), await member()];
    const file = "/media/zones/lobby/a.png";
    same(await ask(owner, owner, "PUT", file, "png"), 201);
    const suspend = (who, until) =>
      relay.prepare("UPDATE whitelist SET suspended_until = ?2 WHERE pubkey = ?1").bind(who.key, until).run();
    await suspend(owner, 99999999999);
    same(await ask(owner, owner, "PUT", "/media/zones/lobby/b.png", "png"), SANCTIONED);
    same(await ask(owner, owner, "PUT", "/media/zones/no-such/b.png", "png"), SANCTIONED);
    // Nobody else learns of it, and reading is answered as before.
    same(await ask(other, owner, "PUT", "/media/zones/no-such/b.png", "png"), 403);
    same(await ask(owner, owner, "GET", "/media/zones/no-such/b.png"), 404);
    same(await provision(owner), NOT_REMADE);
    await suspend(owner, null);
    same(await provision(owner), 201);
  });

  // ── The row that says a key had a pod ─────────────────────────────────────
  await test("every write makes the row before it stores anything", async () => {
    const [owner, delegate] = [await member(), await member()];
    same(await provision(owner), 201);
    same(await ask(owner, owner, "PUT", "/box/.acl", rule([owner, delegate])), 201);
    same(await ask(owner, owner, "PUT", "/box/a.json", '{"a":1}'), 201);
    const patch = '[{"op":"replace","path":"/a","value":2}]';
    for (const [who, method, path, body, type] of [
      [owner, "PUT", "/box/b", "text"],
      [owner, "PUT", "/box/empty", ""],
      [delegate, "PUT", "/box/c", "text"],
      [owner, "POST", "/box/", "text"],
      [owner, "POST", "/box/d", "text"],
      [owner, "PATCH", "/box/a.json", patch, "application/json-patch+json"],
      [owner, "PUT", "/box/.acl", rule([owner, delegate])],
      [delegate, "PUT", "/box/.acl", rule([owner, delegate])],
      [owner, "PUT", "/media/zones/lobby/a.png", "png"],
      [owner, "DELETE", "/box/b"],
      [owner, "DELETE", "/box/.acl"],
      [owner, "DELETE", "/profile/.acl"],
    ]) {
      const what = `${method} ${path} by ${who === owner ? "the owner" : "somebody let in"}`;
      const send = (extra) => ask(who, owner, method, path, body, { ...extra, type });
      await auth.prepare("DELETE FROM quota_usage WHERE pubkey = ?1").bind(owner.key).run();
      await bucket.delete("row");
      const refused = await send({ "x-row": "1", "x-no-quota": "1" });
      same(String(refused).slice(0, 3), "503", `${what}, no answer about the row`);
      same(await bucket.head("row"), null, `${what} stored something all the same`);
      const answer = await send({ "x-row": "1" });
      same([200, 201, 204].includes(answer), true, `${what}: ${answer}`);
      same(await (await bucket.get("row"))?.text(), "yes", what);
    }
  });
  await test("taking a pod away makes the row, and keeps it", async () => {
    const owner = await member();
    same(await provision(owner), 201);
    same(await row(owner), owner.key);
    same(await takeAway(owner, owner), 200);
    same(await row(owner), owner.key);
    // One from before there were rows.
    const old = await member();
    await bucket.put(`pods/${old.key}/`, "{}");
    same(await row(old), null);
    same(await takeAway(old, old), 200);
    same(await row(old), old.key);
  });
} finally {
  await mf.dispose();
}
process.exit(failed ? 1 : 0);
