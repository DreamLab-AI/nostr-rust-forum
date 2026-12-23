// What the message composer uploads, in a real browser.
//
// The composer needs a browser, so Rust tests cannot press its Send button.
// This serves the built forum client next to a relay and a pod that exist only
// here, attaches a file, sends it, and looks at what reached the pod. All keys
// are made for the run and nothing leaves this machine.
//
// CI runs it as its own job. Locally (package versions as in ci.yml):
//   cargo build -p nostr-bbs-forum-client --release --target wasm32-unknown-unknown
//   wasm-bindgen --target web --out-dir OUT --out-name app <the .wasm>
//   MODULES=/path/to/node_modules OUT=OUT [CHROME=/path/to/chromium] \
//     node crates/nostr-bbs-forum-client/tests/composer_browser.mjs
// Exits 0 on success, 1 on any mismatch.
import { deepStrictEqual as same, ok } from "node:assert";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import { extname, join, normalize } from "node:path";

const { MODULES, OUT, CHROME } = process.env;
const { chromium } = (await import(`${MODULES}/playwright-core/index.js`)).default;
const { WebSocketServer } = await import(`${MODULES}/ws/wrapper.mjs`);
const { schnorr } = await import(`${MODULES}/@noble/curves/secp256k1.js`);

const WAIT = Number(process.env.WAIT ?? 60_000);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const newKey = () => {
  const secret = randomBytes(32);
  return { secret: hex(secret), pubkey: hex(schnorr.getPublicKey(secret)) };
};
const signed = (key, kind, content, tags) => {
  const created_at = Math.floor(Date.now() / 1000) - 60;
  const body = JSON.stringify([0, key.pubkey, created_at, kind, tags, content]);
  const id = createHash("sha256").update(body).digest();
  const sig = hex(schnorr.sign(id, Buffer.from(key.secret, "hex")));
  return { id: hex(id), pubkey: key.pubkey, created_at, kind, tags, content, sig };
};

const [admin, member, zoneKey] = [newKey(), newKey(), newKey()];
const zones = [
  { id: "plain", display_name: "Plain", required_cohorts: ["friends"], visibility: "locked" },
  { id: "sealed", display_name: "Sealed", required_cohorts: ["friends"], visibility: "locked", encrypted: true },
];
const channel = Object.fromEntries(
  zones.map(({ id, display_name }) => [
    id,
    signed(admin, 40, JSON.stringify({ name: `${display_name} chat`, about: "" }), [["section", `${id}-chat`]]),
  ]),
);
const profile = signed(member, 0, JSON.stringify({ name: "mem", display_name: "Mem" }), []);

const events = [...Object.values(channel), profile];
const puts = [];
const posted = [];

const matches = (filter, event) =>
  (!filter.ids || filter.ids.includes(event.id)) &&
  (!filter.kinds || filter.kinds.includes(event.kind)) &&
  (!filter.authors || filter.authors.includes(event.pubkey)) &&
  Object.entries(filter).every(
    ([name, values]) => name[0] !== "#" || event.tags.some((t) => t[0] === name[1] && values.includes(t[1])),
  );

const TYPES = { ".js": "text/javascript", ".wasm": "application/wasm" };
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" };
const server = http.createServer(async (req, resp) => {
  const { pathname } = new URL(req.url, "http://localhost");
  const json = (status, body) => {
    resp.writeHead(status, { ...CORS, "content-type": "application/json" });
    resp.end(JSON.stringify(body));
  };
  if (req.method === "OPTIONS") return json(200, {});
  if (pathname === "/api/check-whitelist") {
    return json(200, {
      isWhitelisted: true,
      isAdmin: false,
      cohorts: ["friends"],
      access: { home: true, members: true, private: true },
    });
  }
  if (pathname.startsWith("/api/") || pathname.startsWith("/pods/")) return json(404, { error: "none" });
  const file = join(OUT, normalize(pathname));
  if (TYPES[extname(file)] && existsSync(file)) {
    resp.writeHead(200, { "content-type": TYPES[extname(file)] });
    return resp.end(readFileSync(file));
  }
  const { port } = server.address();
  const [api, relay] = [`http://127.0.0.1:${port}`, `ws://127.0.0.1:${port}/`];
  const env = {
    VITE_RELAY_URL: relay,
    RELAY_URL: relay,
    RELAY_API_URL: api,
    VITE_AUTH_API_URL: api,
    AUTH_API_URL: api,
    ZONE_CONFIG: JSON.stringify(zones),
    ENCRYPTION_ENABLED: "true",
  };
  resp.writeHead(200, { "content-type": "text/html" });
  // `/blank` is a page of this origin without the client, to seed its storage.
  const start = `import init from "/app.js"; init({ module_or_path: "/app_bg.wasm" });`;
  resp.end(`<!DOCTYPE html><html><head><base href="/">
    <script>window.__ENV__ = ${JSON.stringify(env)}</script></head>
    <body>${pathname === "/blank" ? "" : `<script type="module">${start}</script>`}</body></html>`);
});

new WebSocketServer({ server }).on("connection", (socket) => {
  const send = (frame) => socket.send(JSON.stringify(frame));
  send(["AUTH", hex(randomBytes(16))]);
  socket.on("message", (data) => {
    const [verb, ...rest] = JSON.parse(data);
    if (verb === "AUTH") send(["OK", rest[0].id, true, ""]);
    if (verb === "EVENT") {
      posted.push(rest[0]);
      send(["OK", rest[0].id, true, ""]);
    }
    if (verb === "COUNT") send(["COUNT", rest[0], { count: 0 }]);
    if (verb === "REQ") {
      const [sub, ...filters] = rest;
      for (const event of events) if (filters.some((f) => matches(f, event))) send(["EVENT", sub, event]);
      send(["EOSE", sub]);
    }
  });
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const origin = `http://127.0.0.1:${server.address().port}`;

// A signed-in member who holds the sealed zone's key, as the client stores them.
const seed = async ({ member, admin, zoneKey }) => {
  const session = {
    _v: 2,
    publicKey: member.pubkey,
    isNip07: false,
    isPasskey: false,
    isLocalKey: true,
    extensionName: null,
    nickname: "Mem",
    avatar: null,
    accountStatus: "complete",
    nsecBackedUp: true,
  };
  localStorage.setItem("nostr_bbs_keys", JSON.stringify(JSON.stringify(session)));
  localStorage.setItem("nostr_bbs_sk", member.secret);
  sessionStorage.setItem("nostr_bbs_sk", member.secret);
  const stores = [
    ["messages", "event_id", "channel_created", ["channel_id", "created_at"]],
    ["channels", "channel_id", "section", "section_id"],
    ["profiles", "pubkey", "updated", "updated_at"],
    ["deletions", "event_id", "target", "target_id"],
    ["outbox", null, "created", "created_at"],
    ["zone_keys", "id"],
    ["zone_kv", "id"],
  ];
  await new Promise((done, failed) => {
    const open = indexedDB.open("members-forum", 2);
    open.onupgradeneeded = () => {
      for (const [name, keyPath, index, on] of stores) {
        const store = open.result.createObjectStore(name, keyPath ? { keyPath } : { autoIncrement: true });
        if (index) store.createIndex(index, on);
      }
    };
    open.onerror = failed;
    open.onsuccess = () => {
      const write = open.result.transaction("zone_keys", "readwrite");
      write.objectStore("zone_keys").put({
        id: `${member.pubkey}/sealed:1`,
        zone: "sealed",
        epoch: 1,
        secret: zoneKey.secret,
        pubkey: zoneKey.pubkey,
        granted_by: admin.pubkey,
        received_at: 1,
        group: null,
        pending_delivery: false,
        owner: member.pubkey,
      });
      write.onerror = failed;
      write.oncomplete = () => done(open.result.close());
    };
  });
};

const local = Buffer.alloc(30);
local.write("PK\x03\x04", "latin1");
local.writeUInt32LE(20, 18);
local.writeUInt32LE(20, 22);
local.writeUInt16LE(8, 26);
const book = {
  name: "book.epub",
  mimeType: "application/epub+zip",
  buffer: Buffer.concat([local, Buffer.from("mimetypeapplication/epub+zip"), Buffer.alloc(200, 7)]),
};
const EXTRA = 200_000;
const AGE = "age-encryption.org/v1\n";
const isAge = ({ body }) => body.subarray(0, AGE.length).toString() === AGE;
const isJpeg = ({ body }) => body.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]));

const browser = await chromium.launch({ executablePath: CHROME, args: ["--no-sandbox"] });

// Attach `file` to a new topic on the zone's board, send it, and return what was
// uploaded once the message itself has gone out.
async function attach(zone, file) {
  puts.length = posted.length = 0;
  const context = await browser.newContext({ serviceWorkers: "block" });
  // The pod's address is fixed when the client is built. Whatever it is, and
  // any other address, is answered here: nothing goes out.
  await context.route((url) => url.origin !== origin, async (route) => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    const upload = request.method() === "PUT" && pathname.startsWith("/pods/");
    if (upload) puts.push({ path: pathname, type: await request.headerValue("content-type"), body: request.postDataBuffer() });
    const status = upload ? 201 : request.method() === "OPTIONS" ? 200 : 404;
    await route.fulfill({ status, headers: CORS, json: {} });
  });
  const page = await context.newPage();
  const log = [];
  page.on("console", (m) => log.push(m.text()));
  page.on("pageerror", (e) => log.push(String(e)));
  try {
    await page.goto(`${origin}/blank`);
    await page.evaluate(seed, { member, admin, zoneKey });
    const picture = async () => {
      const data = await page.evaluate(() => {
        const canvas = Object.assign(document.createElement("canvas"), { width: 64, height: 48 });
        canvas.getContext("2d").fillRect(0, 0, 40, 30);
        return canvas.toDataURL("image/png").split(",")[1];
      });
      // What follows the picture stands for a camera's metadata: resizing drops it.
      const buffer = Buffer.concat([Buffer.from(data, "base64"), Buffer.alloc(EXTRA, 7)]);
      return { name: "photo.png", mimeType: "image/png", buffer };
    };
    const chosen = file ?? (await picture());
    await page.goto(`${origin}/chat/${channel[zone].id}`);
    await page.getByRole("button", { name: "New Topic" }).click({ timeout: WAIT });
    const [chooser] = await Promise.all([
      page.waitForEvent("filechooser", { timeout: WAIT }),
      page.getByRole("button", { name: "Attach a file" }).click({ timeout: WAIT }),
    ]);
    await chooser.setFiles(chosen);
    await page.getByTitle("Remove attachment").waitFor({ timeout: WAIT });
    await page.getByRole("button", { name: "Send message" }).click({ timeout: WAIT });
    const end = Date.now() + WAIT;
    while (!posted.some((e) => e.kind === 42)) {
      ok(Date.now() < end, "no message was sent");
      await page.waitForTimeout(50);
    }
    return { sent: puts.map((p) => p), file: chosen, message: posted.find((e) => e.kind === 42).content };
  } catch (e) {
    e.message += `\nat ${page.url()}\n${log.join("\n")}\n--- page ---\n${await page.innerText("body")}`;
    throw e;
  } finally {
    await context.close();
  }
}

const folder = (zone) => `/pods/${member.pubkey}/media/zones/${zone}/`;
const checks = {
  async "a book on an encrypted board is uploaded encrypted"() {
    const { sent, file, message } = await attach("sealed", book);
    same(sent.map(isAge), [true]);
    ok(sent[0].path.startsWith(folder("sealed")) && sent[0].path.endsWith(".age"), sent[0].path);
    ok(!sent[0].body.includes(file.buffer.subarray(30)), "the book is readable in the upload");
    ok(!message.includes("/pods/"), "the link is readable in the message");
  },
  async "a picture on an encrypted board is uploaded encrypted"() {
    const { sent, message } = await attach("sealed", null);
    same(sent.map(isAge), [true]);
    // Encryption hides the contents from this test, but hardly changes the size.
    ok(sent[0].body.length < EXTRA, "the picture was encrypted as chosen, not resized");
    ok(sent[0].path.startsWith(folder("sealed")) && sent[0].path.endsWith(".age"), sent[0].path);
    ok(!message.includes("/pods/"), "the link is readable in the message");
  },
  async "a book on an ordinary board is uploaded as it is"() {
    const { sent, file, message } = await attach("plain", book);
    same(sent.map((p) => [p.type, p.body.equals(file.buffer)]), [["application/epub+zip", true]]);
    ok(sent[0].path.startsWith(folder("plain")) && sent[0].path.endsWith(".epub"), sent[0].path);
    ok(message.includes(sent[0].path), message);
  },
  async "a picture on an ordinary board is resized and gets a thumbnail"() {
    const { sent, message } = await attach("plain", null);
    same(sent.map((p) => [p.type, isJpeg(p)]), [["image/jpeg", true], ["image/jpeg", true]]);
    ok(sent.every((p) => p.path.startsWith(folder("plain"))));
    ok(sent.some((p) => message.includes(p.path)), message);
  },
};

for (const [name, check] of Object.entries(checks)) {
  try {
    await check();
    console.log("ok   ", name);
  } catch (e) {
    console.error("FAILED", name, "\n", e.message.slice(0, 3000));
    process.exitCode = 1;
  }
}
await browser.close();
process.exit();
