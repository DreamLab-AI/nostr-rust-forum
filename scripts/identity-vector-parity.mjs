#!/usr/bin/env node
/**
 * ADR-2003 acceptance — JavaScript half of the shared identity-vector parity proof.
 *
 * This runner loads the SAME versioned fixture as the Rust suite
 * (`crates/nostr-bbs-core/tests/vectors/identity-subkey-vectors.v1.json`,
 * also exercised by `crates/nostr-bbs-core/tests/identity_subkey_vectors.rs`)
 * and re-derives every vector with Node's built-in `crypto`. No npm
 * dependencies. Node 22.
 *
 * ── Why a second implementation ─────────────────────────────────────────────
 *
 * This is an independent re-implementation of `derive_subkey` on Node's own
 * `crypto`, so the fixture is checked by two unrelated HMAC stacks (Rust
 * `hmac`/`sha2` and OpenSSL through Node). Any consumer in another language
 * can vendor the fixture and run the same construction.
 *
 * Until 20 December 2026 this runner also pinned the Agentbox JavaScript call
 * sites that mirrored the derivation (`nostr-live-mirror.cjs`,
 * `nostr-send.cjs`, `gateway.cjs`) by checking out the Agentbox repository in
 * CI. Agentbox is retired as the agent runtime and its repository is private,
 * so that checkout failed every run; Stratum, its replacement, does not use
 * this derivation. The pinning step was removed with the checkout. What was
 * lost: CI no longer notices if Agentbox's private copy of the construction
 * drifts.
 *
 * ── The construction ────────────────────────────────────────────────────────
 *
 *   child_sk = HMAC-SHA-256(key = root's 32 secret bytes, msg = utf8(tag))
 *
 * Deliberately NOT HKDF. Do not "upgrade" it: device keys already derived
 * with Rust `derive_subkey` depend on these exact bytes.
 *
 * Exit code 0 on full parity, 1 on any mismatch or structural problem.
 * Prints a machine-readable JSON summary on stdout.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE_RELATIVE = 'crates/nostr-bbs-core/tests/vectors/identity-subkey-vectors.v1.json';
const FIXTURE_PATH = path.join(REPO_ROOT, FIXTURE_RELATIVE);
const EXPECTED_VERSION = 1;
const EXPECTED_ALGORITHM_ID = 'agentbox-subkey-hmac-sha256-v1';

/** secp256k1 group order n. Valid secret scalars satisfy 0 < x < n. */
const SECP256K1_ORDER =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_ORDER_HEX = SECP256K1_ORDER.toString(16);

// ── The derivation ──────────────────────────────────────────────────────────

/**
 * Independent implementation of Rust `derive_subkey`.
 *
 * The tag is hashed as UTF-8, which is what Rust's `tag.as_bytes()` produces;
 * `'utf8'` is passed explicitly so the encoding is not left to a default.
 *
 * @param {Buffer} rootBytes 32 raw secret-key bytes
 * @param {string} tag purpose tag
 * @returns {Buffer} 32-byte child secret key
 */
function deriveSubkey(rootBytes, tag) {
  return crypto.createHmac('sha256', rootBytes).update(tag, 'utf8').digest();
}

/** secp256k1 secret-scalar range check (0 < x < n) — the same validity gate Rust applies. */
function isValidScalar(bytes) {
  if (bytes.length !== 32) return false;
  const v = BigInt('0x' + bytes.toString('hex'));
  return v > 0n && v < SECP256K1_ORDER;
}

// ── Harness ─────────────────────────────────────────────────────────────────

const failures = [];
const checks = [];

function check(name, ok, detail) {
  checks.push({ name, ok: !!ok, detail: detail ?? null });
  if (!ok) failures.push({ name, detail: detail ?? null });
  return !!ok;
}

function hexBuf(value, label) {
  if (typeof value !== 'string' || !/^[0-9a-f]+$/i.test(value) || value.length % 2 !== 0) {
    throw new Error(`${label}: not an even-length hex string`);
  }
  return Buffer.from(value, 'hex');
}

function die(message, extra = {}) {
  const summary = {
    schema: 'adr-2003.identity-vector-parity.v1',
    ok: false,
    error: message,
    fixture: FIXTURE_RELATIVE,
    ...extra,
  };
  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
  process.exit(1);
}

// ── 1. Load the shared fixture ──────────────────────────────────────────────

let fixture;
try {
  fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
} catch (err) {
  die(
    `identity-vector fixture missing or unreadable at ${FIXTURE_PATH}: ${err.message}. ` +
      'This fixture is the shared Rust/JS contract and is not optional.',
  );
}

const fixtureSha256 = crypto
  .createHash('sha256')
  .update(fs.readFileSync(FIXTURE_PATH))
  .digest('hex');

check('fixture.version', fixture.version === EXPECTED_VERSION, `expected ${EXPECTED_VERSION}, got ${fixture.version}`);
check(
  'fixture.algorithm_id',
  fixture.algorithm_id === EXPECTED_ALGORITHM_ID,
  `expected ${EXPECTED_ALGORITHM_ID}, got ${fixture.algorithm_id}`,
);
check(
  'fixture.algorithm.is_hmac_not_hkdf',
  typeof fixture.algorithm === 'string' &&
    fixture.algorithm.includes('HMAC-SHA-256') &&
    !fixture.algorithm.includes('HKDF'),
  `algorithm = ${JSON.stringify(fixture.algorithm)}`,
);
check(
  'fixture.secp256k1_order_hex',
  fixture.secp256k1_order_hex === SECP256K1_ORDER_HEX,
  `expected ${SECP256K1_ORDER_HEX}, got ${fixture.secp256k1_order_hex}`,
);
check('fixture.vectors.non_empty', Array.isArray(fixture.vectors) && fixture.vectors.length > 0);
check('fixture.invalid.non_empty', Array.isArray(fixture.invalid) && fixture.invalid.length > 0);

if (!Array.isArray(fixture.vectors) || !Array.isArray(fixture.invalid)) {
  die('fixture is structurally invalid: `vectors` and `invalid` must both be arrays', {
    fixture_sha256: fixtureSha256,
  });
}

// ── 2. Execute every vector ─────────────────────────────────────────────────

let vectorsPassed = 0;
const vectorResults = [];
const seenIds = new Set();

for (const vector of fixture.vectors) {
  const id = vector?.id ?? '<unknown>';
  const result = { id, ok: false };
  try {
    if (seenIds.has(id)) throw new Error(`duplicate vector id '${id}'`);
    seenIds.add(id);

    const rootBytes = hexBuf(vector.root_secret_hex, `${id}.root_secret_hex`);
    if (rootBytes.length !== 32) throw new Error(`root_secret_hex must be 32 bytes, got ${rootBytes.length}`);
    if (!isValidScalar(rootBytes)) throw new Error('root_secret_hex is not a valid secp256k1 scalar');

    const tag = vector.tag;
    if (typeof tag !== 'string') throw new Error('tag must be a string');

    const declaredLen = vector.tag_utf8_bytes;
    const actualLen = Buffer.byteLength(tag, 'utf8');
    if (declaredLen !== actualLen) {
      throw new Error(
        `tag is ${actualLen} UTF-8 bytes but the fixture declares ${declaredLen} — ` +
          'the tag was re-encoded or normalised somewhere',
      );
    }

    const child = deriveSubkey(rootBytes, tag);
    const actual = child.toString('hex');
    const expected = vector.expected_child_secret_hex;

    if (actual !== expected) {
      throw new Error(`MISMATCH: expected ${expected}, the JS construction produced ${actual}`);
    }
    if (!isValidScalar(child)) {
      throw new Error(`derived child ${actual} is not a valid secp256k1 scalar`);
    }
    // Determinism.
    if (deriveSubkey(rootBytes, tag).toString('hex') !== actual) {
      throw new Error('derivation is not deterministic');
    }

    result.ok = true;
    result.tag_utf8_bytes = actualLen;
    result.child_secret_hex = actual;
    vectorsPassed += 1;
  } catch (err) {
    result.error = err.message;
    failures.push({ name: `vector.${id}`, detail: err.message });
  }
  vectorResults.push(result);
}

check('vectors.all_passed', vectorsPassed === fixture.vectors.length, `${vectorsPassed}/${fixture.vectors.length}`);

// ── 3. Rotation must actually rotate ────────────────────────────────────────

const byId = new Map(fixture.vectors.map((v) => [v.id, v]));
for (const [v1Id, v2Id] of [
  ['canonical-mirror-v1', 'rotation-mirror-v2'],
  ['canonical-gateway-v1', 'rotation-gateway-v2'],
]) {
  const v1 = byId.get(v1Id);
  const v2 = byId.get(v2Id);
  if (!v1 || !v2) {
    check(`rotation.${v1Id}->${v2Id}`, false, 'fixture is missing one half of the rotation pair');
    continue;
  }
  const sameRoot = v1.root_secret_hex === v2.root_secret_hex;
  const differentChild =
    deriveSubkey(hexBuf(v1.root_secret_hex, v1Id), v1.tag).toString('hex') !==
    deriveSubkey(hexBuf(v2.root_secret_hex, v2Id), v2.tag).toString('hex');
  check(
    `rotation.${v1Id}->${v2Id}`,
    sameRoot && differentChild,
    sameRoot ? 'tag rotation yields a distinct child' : 'rotation pair does not share a root',
  );
}

// ── 4. Invalid roots must be rejected ───────────────────────────────────────

let invalidRejected = 0;
const invalidResults = [];
for (const entry of fixture.invalid) {
  const id = entry?.id ?? '<unknown>';
  const item = { id, ok: false };
  try {
    const rootBytes = hexBuf(entry.root_secret_hex, `${id}.root_secret_hex`);
    if (isValidScalar(rootBytes)) {
      throw new Error('root was ACCEPTED by the secp256k1 scalar range check but must be rejected');
    }
    if (entry.js_expects !== 'scalar_out_of_range') {
      throw new Error(`unexpected js_expects value ${JSON.stringify(entry.js_expects)}`);
    }
    item.ok = true;
    item.rejected_as = 'scalar_out_of_range';
    invalidRejected += 1;
  } catch (err) {
    item.error = err.message;
    failures.push({ name: `invalid.${id}`, detail: err.message });
  }
  invalidResults.push(item);
}
check('invalid.all_rejected', invalidRejected === fixture.invalid.length, `${invalidRejected}/${fixture.invalid.length}`);

// ── 5. Prove the construction is not HKDF ───────────────────────────────────

{
  const root = Buffer.alloc(32, 0x01);
  const tag = 'agentbox-mirror-v1';
  const hmacOut = deriveSubkey(root, tag).toString('hex');
  check(
    'construction.canonical_known_answer',
    hmacOut === '2d07f2ce93d0361687fdd81d2690082b5d6c35b93e3ece2d44bcf115ef8f695d',
    hmacOut,
  );
  // HKDF-Expand(prk = root, info = tag, L = 32) via node's built-in hkdfSync.
  const hkdfOut = Buffer.from(
    crypto.hkdfSync('sha256', root, Buffer.alloc(0), Buffer.from(tag, 'utf8'), 32),
  ).toString('hex');
  check(
    'construction.is_not_hkdf',
    hkdfOut !== hmacOut,
    'raw HMAC-SHA-256 output must differ from HKDF over the same inputs',
  );
}

// ── Summary ─────────────────────────────────────────────────────────────────

const ok = failures.length === 0;
const summary = {
  schema: 'adr-2003.identity-vector-parity.v1',
  ok,
  fixture: FIXTURE_RELATIVE,
  fixture_version: fixture.version,
  fixture_algorithm_id: fixture.algorithm_id,
  fixture_sha256: fixtureSha256,
  node_version: process.version,
  js_source: 'independent',
  vectors_total: fixture.vectors.length,
  vectors_passed: vectorsPassed,
  invalid_total: fixture.invalid.length,
  invalid_rejected: invalidRejected,
  checks_total: checks.length,
  checks_passed: checks.filter((c) => c.ok).length,
  failures,
  vector_results: vectorResults,
  invalid_results: invalidResults,
};

process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
process.exit(ok ? 0 : 1);
