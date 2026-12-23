// Opens a pod's files by their own links in a headless Chromium: each type on
// the worker's short list shows, everything else downloads, and no script runs.
//
// scripts/tests/worker-gates-local.sh runs this in two steps: `files <dir>`
// writes what is needed there, and `<dir>/list` names each file and its type,
// which the script and a test store; `open <address>` then visits them on the local pod
// worker. Env: PLAYWRIGHT, the directory of the playwright-core package, and
// CHROME, a Chromium to use instead of the one that package installs;
// FORUM_ORIGIN, the origin the worker is told the forum has: a page is served there.
import { mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";

const [step, arg] = process.argv.slice(2);
const real = {
  "image/jpeg":
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAAIAAgDAREAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAVAQEBAAAAAAAAAAAAAAAAAAAHCf/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/ADoDFU3/2Q==",
  "image/png":
    "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAIAQMAAAD+wSzIAAAAA1BMVEX/AAAZ4gk3AAAAC0lEQVQI12NgQAUAABAAAaHFIcEAAAAASUVORK5CYII=",
  "image/webp":
    "UklGRjwAAABXRUJQVlA4IDAAAADQAQCdASoIAAgAAgA0JaACdLoB+AADsAD+8MQL/yC5YXXI1/8gP+QH/ID/+PIAAAA=",
  "image/gif":
    "R0lGODlhCAAIAPAAAP8AAAAAACH5BAAAAAAALAAAAAAIAAgAAAIHhI+py+1dAAA7",
  "image/avif":
    "AAAAHGZ0eXBhdmlmAAAAAG1pZjFhdmlmbWlhZgAAANZtZXRhAAAAAAAAACFoZGxyAAAAAAAAAABwaWN0AAAAAAAAAAAAAAAAAAAAACJpbG9jAAAAAERAAAEAAQAAAAAA+gABAAAAAAAAACkAAAAjaWluZgAAAAAAAQAAABVpbmZlAgAAAAABAABhdjAxAAAAAA5waXRtAAAAAAABAAAAVmlwcnAAAAA4aXBjbwAAAAxhdjFDgUBsAAAAABRpc3BlAAAAAAAAAAgAAAAIAAAAEHBpeGkAAAAAAwwMDAAAABZpcG1hAAAAAAAAAAEAAQOBAgMAAAAxbWRhdBIACglYCL9rQENBuEAyGhlHh4YhiaaaZoAAAJA/mwxhSytNj1FFTqQg",
  "image/bmp":
    "Qk1KAQAAAAAAAIoAAAB8AAAACAAAAAgAAAABABgAAAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/AAD/AAD/AAAAAAAA/0JHUnOPwvUoUbgeFR6F6wEzMzMTZmZmJmZmZgaZmZkJPQrXAyhcjzIAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/AAD/",
  "video/mp4":
    "AAAAHGZ0eXBpc29tAAACAGlzb21pc28ybXA0MQAAAxptb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAAPoAAABkAABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAACRXRyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAABkAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAIAAAACAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAAZAAAAAAAAEAAAAAAb1tZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAACgAAAAQAFXEAAAAAAAtaGRscgAAAAAAAAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAFobWluZgAAABR2bWhkAAAAAQAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAABKHN0YmwAAACoc3RzZAAAAAAAAAABAAAAmHZwMDkAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAIAAgAEgAAABIAAAAAAAAAAEXTGF2YzYzLjEuMTAyIGxpYnZweC12cDkAAAAAAAAAAAAY//8AAAAUdnBjQwEAAAAACoICAgIAAAAAAApmaWVsAQAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAAEYAAAAAAAAAAYc3R0cwAAAAAAAAABAAAAAgAACAAAAAAUc3RzcwAAAAAAAAABAAAAAQAAABxzdHNjAAAAAAAAAAEAAAABAAAAAgAAAAEAAAAcc3RzegAAAAAAAAAAAAAAAgAAACkAAAAPAAAAFHN0Y28AAAAAAAAAAQAAA0YAAABhdWR0YQAAAFltZXRhAAAAAAAAACFoZGxyAAAAAAAAAABtZGlyYXBwbAAAAAAAAAAAAAAAACxpbHN0AAAAJKl0b28AAAAcZGF0YQAAAAEAAAAATGF2ZjYzLjEuMTAyAAAACGZyZWUAAABAbWRhdIJJg0IAAfAB9gA4JBwYSgAAMGAAACo///8REf////5u2/////9QCgAAhgBAkpwAUAAAAyAAAENA",
  "video/webm":
    "GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwEAAAAAAAImEU2bdLpNu4tTq4QVSalmU6yBoU27i1OrhBZUrmtTrIHWTbuMU6uEElTDZ1OsggEyTbuMU6uEHFO7a1OsggIQ7AEAAAAAAABZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmsCrXsYMPQkBNgIxMYXZmNjMuMS4xMDJXQYxMYXZmNjMuMS4xMDJEiYhAeQAAAAAAABZUrmvXrgEAAAAAAABO14EBc8WIXlUZuRk5/tWcgQAitZyDdW5kiIEAhoVWX1ZQOIOBASPjg4QL68IA4JCwgSC6gSCagQJVsIRVuYEBVe6BAOwBAAAAAAAAAgAAElTDZ/pzc59jwIBnyJlFo4dFTkNPREVSRIeMTGF2ZjYzLjEuMTAyc3PVY8CLY8WIXlUZuRk5/tVnyKBFo4dFTkNPREVSRIeTTGF2YzYzLjEuMTAyIGxpYnZweGfIoUWjiERVUkFUSU9ORIeTMDA6MDA6MDAuNDAwMDAwMDAwAB9DtnXa54EAo76BAACAEAMAnQEqIAAgAABHCIWFiIWEiAICAnWqA/gD+gIIWQy9AP79bvP/45k3MMT/jm3/8WE8DijI//FRAKOVgQDIALEBAAUQrAAYABhYL/QACHAAHFO7a5G7j7OBALeK94EB8YIBsfCBAw==",
  "video/quicktime":
    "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",
};
const json = '{"kept":"as written"}';
const text = {
  "text/plain": "kept as written",
  "application/json": json,
  "application/ld+json": json,
  "application/did+json": json,
  "application/jrd+json": json,
};
const downloads = ["text/html", "application/xhtml+xml", "image/svg+xml", "application/xml", "application/x-odd"];
const page =
  `<html xmlns="http://www.w3.org/1999/xhtml"><body><script>` +
  `document.documentElement.setAttribute('ran','yes')</script></body></html>`;

// [name, type, contents, what a member sees]
const files = [];
const add = (kind, type, body, sees, end = "") =>
  files.push([`${kind}-${type.replace(/[^a-z0-9]/g, "-")}${end}`, type, body, sees]);
for (const [type, base64] of Object.entries(real)) {
  const bytes = Buffer.from(base64, "base64");
  // Chromium saves a MOV; a browser that plays it instead is as good.
  const sees = type === "video/quicktime" ? ["download", "video"] : type.split("/")[0];
  add("real", type, bytes, sees);
  // The same file with a page that has a script after its end.
  add("tail", type, Buffer.concat([bytes, Buffer.from(page)]), sees);
  // Not a video at all: only the browser's own page around it opens.
  if (type.startsWith("video/")) add("page", type, page, ["a dead player", "download"], ".html");
}
for (const [type, body] of Object.entries(text)) {
  add("real", type, body, body);
  add("page", type, page, page);
}
for (const type of downloads) add("page", type, page, "download");

if (step === "files") {
  mkdirSync(arg, { recursive: true });
  for (const [name, , body] of files) writeFileSync(`${arg}/${name}`, body);
  writeFileSync(`${arg}/list`, files.map(([name, type]) => `${name}|${type}\n`).join(""));
  process.exit(0);
}

if (!arg?.startsWith("http://127.0.0.1:")) throw new Error("only a worker on this machine");
const { chromium } = (await import(`${process.env.PLAYWRIGHT}/index.js`)).default;
const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined, args: ["--no-sandbox"] });
console.log(`Chromium ${browser.version()}`);

// What the page shows now, or null for a video that is not ready yet.
const look = () => {
  if (document.documentElement.hasAttribute("ran")) return "A SCRIPT RAN";
  const video = document.querySelector("video");
  if (video?.error) return "a dead player";
  if (video) return video.readyState >= 2 && video.videoWidth > 0 ? "video" : null;
  const picture = document.images[0];
  if (picture) return picture.naturalWidth > 0 ? "image" : "a broken picture";
  return document.body.innerText;
};

const visitor = await browser.newContext();
async function open(url) {
  const tab = await visitor.newPage();
  try {
    await tab.goto(url, { timeout: 60_000 });
    // Asked again from here: with scripts blocked, the page's own timers never fire.
    for (let i = 0; i < 200; i++) {
      const saw = await tab.evaluate(look);
      if (saw !== null) return saw;
      await new Promise((next) => setTimeout(next, 100));
    }
    return "a dead player";
  } catch (error) {
    return /Download is starting|ERR_ABORTED/.test(error.message) ? "download" : `error: ${error.message}`;
  } finally {
    await tab.close();
  }
}

let failed = 0;
const check = (name, saw, sees) => {
  const right = [sees].flat().includes(saw);
  if (!right) failed++;
  console.log(right ? `ok     ${name}` : `FAILED ${name}: ${saw}`);
};
for (const [name, , , sees] of files) {
  check(name, await open(`${arg}/${name}`), sees);
  // Again, now that the browser has a copy.
  if (sees === "video") check(`${name} again`, await open(`${arg}/${name}`), sees);
}

// A page on the forum's own origin, as the clients load the pod's files: in a
// player, in a picture, and by `fetch` into an object URL.
const forum = process.env.FORUM_ORIGIN;
const client = await visitor.newPage();
const server = createServer((_, answer) => answer.setHeader("Content-Type", "text/html").end("<!doctype html>"));
await new Promise((ready) => server.listen(new URL(forum).port, "127.0.0.1", ready));
await client.goto(forum);
const load = ([tag, url, fetched]) =>
  new Promise(async (done) => {
    const element = document.createElement(tag);
    element.onerror = () => done("broken");
    element.onloadeddata = element.onload = () => done("loaded");
    if (tag === "video") Object.assign(element, { muted: true, preload: "auto" });
    try {
      element.src = fetched ? URL.createObjectURL(await (await fetch(url)).blob()) : url;
    } catch (error) {
      done(`fetch: ${error.message}`);
    }
    document.body.append(element);
  });
for (const [name, , , sees] of files) {
  if (sees !== "video" && sees !== "image") continue;
  const tag = sees === "video" ? "video" : "img";
  for (const fetched of [false, true]) {
    const saw = await client.evaluate(load, [tag, `${arg}/${name}`, fetched]);
    check(`${name} in the forum${fetched ? ", fetched" : ""}`, saw, "loaded");
  }
}
await browser.close();
process.exit(failed ? 1 : 0);
