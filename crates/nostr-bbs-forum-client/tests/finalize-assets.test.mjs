// Exercise the release hook and the forum worker substitution in deploy.yml.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const crate = fileURLToPath(new URL('../', import.meta.url));

// 3721cf0cc17b7d9 is an actual unpadded Trunk 0.21.12 fingerprint.
for (const hash of ['1234567890abcdef', '3721cf0cc17b7d9']) {
  test('release hook stamps WASM and repairs preload integrity for ' + hash, t => {
    const stage = mkdtempSync(join(tmpdir(), 'forum-assets-'));
    t.after(() => rmSync(stage, { recursive: true, force: true }));
    const name = 'nostr-bbs-forum-client-' + hash + '_bg.wasm';
    const module = join(stage, name);
    writeFileSync(module, Buffer.from('0061736d01000000', 'hex'));
    writeFileSync(join(stage, 'sw.js'), readFileSync(join(crate, 'sw.js')));
    const js = '<link rel="modulepreload" href="/community/app.js" integrity="sha384-keep">';
    const preload = '<link rel="preload" href="/community/' + name +
      '" crossorigin="anonymous" integrity="sha384-old" as="fetch" type="application/wasm">';
    writeFileSync(join(stage, 'index.html'), js + preload);
    execFileSync('bash', ['tools/finalize-assets.sh'], {
      cwd: crate,
      env: { ...process.env, TRUNK_STAGING_DIR: stage, TRUNK_PUBLIC_URL: '/community/' },
    });
    const digest = createHash('sha384').update(readFileSync(module)).digest('base64');
    assert.equal(readFileSync(join(stage, 'index.html'), 'utf8').trim(),
      js + preload.replace('sha384-old', 'sha384-' + digest));
    const worker = readFileSync(join(stage, 'sw.js'), 'utf8');
    assert(worker.includes("const name = '" + name + "'"));
    assert(!worker.includes('__FORUM_WASM__'));
    const stamped = worker.replaceAll('__SW_BUILD__', 'd7665af');
    assert(stamped.includes("const BUILD_TOKEN = 'd7665af'"));
    assert(stamped.includes("BUILD_TOKEN === ('__SW_' + 'BUILD__')"));
  });
}
