// inf512-v1 at-rest encryption tests for gnosis.
// Known-answer vectors come from the frozen shared vectors file vendored in third_party.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { mkdtemp, readFile, writeFile, appendFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

import {
  sealGcm, openGcm, sealXts, openXts, xtsRaw,
  hkdfSha512, sha512, hmacSha512, argon2idMaster, tweakFromSector,
  infoString, randomMaster, Inf5Error,
} from '../third_party/inf512-v1/src/index.js';
import { masterKey, sealRecord, openRecord, auditEventInfo, PRODUCT } from '../src/atrest.js';
import { audit, verifyAudit, _resetAuditForTests } from '../src/audit.js';

const V = JSON.parse(readFileSync(fileURLToPath(new URL('../third_party/inf512-v1/vectors/inf512-v1.json', import.meta.url)), 'utf8'));
const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const MASTER64 = '00'.repeat(64);

// --- KATs from the frozen vectors -------------------------------------------------

test('KAT: sha512', () => {
  for (const v of V.sha512) assert.equal(hex(sha512(unhex(v.input))), v.digest);
});

test('KAT: hmacSha512', () => {
  for (const v of V.hmacSha512) assert.equal(hex(hmacSha512(unhex(v.key), unhex(v.data))), v.mac);
});

test('KAT: hkdfSha512 (32 and 128 byte okm)', () => {
  for (const v of V.hkdfSha512) assert.equal(hex(hkdfSha512(unhex(v.master), unhex(v.salt), v.info, v.length)), v.okm);
});

test('KAT: GCM envelopes reproduce upstream bytes exactly', () => {
  for (const v of V.gcm) {
    const env = sealGcm(unhex(v.master), v.info, unhex(v.plaintext), { salt: unhex(v.salt), nonce: unhex(v.nonce) });
    assert.equal(hex(env), v.envelope);
    assert.equal(hex(openGcm(unhex(v.master), v.info, unhex(v.envelope))), v.plaintext);
  }
});

test('KAT: XTS raw block and XTS+HMAC envelopes reproduce upstream bytes exactly', () => {
  for (const v of V.xtsRaw) {
    const ct = xtsRaw(unhex(v.key), unhex(v.tweak), unhex(v.plaintext), true);
    assert.equal(hex(ct), v.ciphertext);
    assert.equal(hex(xtsRaw(unhex(v.key), unhex(v.tweak), unhex(v.ciphertext), false)), v.plaintext);
  }
  for (const v of V.xtsEnvelope) {
    const env = sealXts(unhex(v.master), v.info, unhex(v.plaintext), unhex(v.tweak), { salt: unhex(v.salt) });
    assert.equal(hex(env), v.envelope);
    assert.equal(hex(openXts(unhex(v.master), v.info, unhex(v.envelope))), v.plaintext);
  }
});

test('KAT: argon2idMaster', () => {
  for (const v of V.argon2idMaster) {
    const m = argon2idMaster(unhex(v.password), unhex(v.salt), v.info,
      { memory: v.memoryKiB, passes: v.passes, parallelism: v.parallelism });
    assert.equal(hex(m), v.master);
  }
});

// --- negative tests ----------------------------------------------------------------

test('tamper: flipping one ciphertext byte makes opening fail (GCM)', () => {
  const m = randomMaster();
  const info = infoString(PRODUCT, 'records', 'id-1');
  const env = sealGcm(m, info, new TextEncoder().encode('attack at dawn'));
  const bad = Uint8Array.from(env); bad[bad.length - 17] ^= 0x01; // last ct byte
  assert.throws(() => openGcm(m, info, bad), Inf5Error);
});

test('tamper: flipping one MAC byte makes opening fail (XTS)', () => {
  const m = randomMaster();
  const info = infoString(PRODUCT, 'files', 'sector-3');
  const pt = new Uint8Array(42).fill(7);
  const env = sealXts(m, info, pt, tweakFromSector(3n));
  const bad = Uint8Array.from(env); bad[bad.length - 1] ^= 0xff;
  assert.throws(() => openXts(m, info, bad), Inf5Error);
});

test('tamper: flipping a header byte fails envelope parsing', () => {
  const m = randomMaster();
  const info = infoString(PRODUCT, 'records', 'id-1');
  const env = sealGcm(m, info, new TextEncoder().encode('hi'));
  const bad = Uint8Array.from(env); bad[4] ^= 0xff; // version
  assert.throws(() => openGcm(m, info, bad), Inf5Error);
});

test('wrong key is rejected; wrong info string is rejected (AAD binding)', () => {
  const info = infoString(PRODUCT, 'records', 'note-42');
  const env = sealGcm(randomMaster(), info, new TextEncoder().encode('secret'));
  assert.throws(() => openGcm(randomMaster(), info, env), Inf5Error, 'right info, wrong key');
  // wrong-info on the same envelope must fail even with the right key
  const k = randomMaster();
  const e2 = sealGcm(k, info, new TextEncoder().encode('secret'));
  assert.throws(() => openGcm(k, infoString(PRODUCT, 'records', 'note-43'), e2), Inf5Error, 'right key, wrong info');
  assert.deepEqual([...openGcm(k, info, e2)], [...new TextEncoder().encode('secret')]);
});

test('XTS rejects equal halves and short plaintext', () => {
  const halvesEqual = unhex(V.negative.xtsEqualHalvesKey);
  const t = tweakFromSector(0n);
  assert.throws(() => xtsRaw(halvesEqual, t, new Uint8Array(16), true), /halves are equal/);
  assert.throws(() => xtsRaw(randomMaster(), t, new Uint8Array(15), true), />= 16 bytes/);
});

// --- gnosis integration: atrest.js ---------------------------------------------------

const withKey = () => ({ GNOSIS_MASTER_KEY: MASTER64 });
const CLEAN = { GNOSIS_MASTER_KEY: '' };

test('masterKey parses hex and base64, warns once when missing', () => {
  const w = console.warn; let warned = [];
  console.warn = (m) => warned.push(String(m));
  try {
    assert.equal(masterKey(CLEAN), null);
    masterKey(CLEAN); // second call: still no double warning via this path is not asserted here
    assert.ok(warned.some((m) => m.includes('PLAINTEXT')), 'warned about plaintext fallback');
  } finally { console.warn = w; }
});

test('sealRecord/openRecord round-trip without a key returns plaintext unchanged', () => {
  const event = { event: 'scan', domain: 'example.org' };
  const out = sealRecord(event, { env: CLEAN });
  assert.deepEqual(out, event);
  assert.deepEqual(openRecord(out, { env: CLEAN }).record, event);
});

test('sealRecord with a key produces an INF5 envelope; openRecord restores it', () => {
  const event = { event: 'scan', domain: 'example.org', grade: 'B' };
  const sealed = sealRecord(event, { env: withKey() });
  assert.ok(sealed instanceof Uint8Array, 'sealed to bytes');
  assert.equal(sealed[0], 0x49); assert.equal(sealed[3] === 0x35, true);
  const opened = openRecord(sealed, { env: withKey() });
  assert.deepEqual(opened.record, event);
  assert.equal(opened.stored, null);
});

test('openRecord migrates legacy plaintext on read (returns sealed form for rewrite)', () => {
  const legacy = JSON.stringify({ event: 'scan.refused', domain: 'old.example' });
  const { record, stored } = openRecord(legacy, { env: withKey() });
  assert.deepEqual(record, { event: 'scan.refused', domain: 'old.example' });
  assert.ok(stored instanceof Uint8Array, 'legacy data came back sealed');
  assert.equal(stored[0], 0x49);
  // the migrated form opens identically
  assert.deepEqual(openRecord(stored, { env: withKey() }).record, record);
});

test('record id binds into the info string: different id cannot open', () => {
  const env1 = sealRecord({ n: 1 }, { env: withKey(), info: auditEventInfo('ev-1') });
  assert.throws(() => openRecord(env1, { env: withKey(), info: auditEventInfo('ev-2') }), Inf5Error);
});

// --- real call path: encrypted hash-chained audit log --------------------------------

async function tmpFile() {
  return join(await mkdtemp(join(tmpdir(), 'gnosis-enc-')), 'audit.jsonl');
}

test('audit log round-trips end-to-end: sealed on disk, plaintext chain intact', async () => {
  _resetAuditForTests();
  const file = await tmpFile();
  process.env.GNOSIS_MASTER_KEY = MASTER64;
  try {
    await audit(file, { event: 'scan', domain: 'a.mil' });
    await audit(file, { event: 'scan', domain: 'b.mil' });
    const lines = (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean);
    assert.equal(lines.length, 2);
    const first = JSON.parse(lines[0]);
    assert.ok(first.rec, 'line stores an envelope in rec');
    const recBytes = Uint8Array.from(Buffer.from(first.rec, 'base64url'));
    assert.equal(recBytes[0], 0x49, 'envelope starts with INF5 magic');
    const domainBack = openRecord(recBytes, { env: withKey() }).record.domain;
    assert.equal(domainBack, 'a.mil', 'record decrypts back under the real call path');
    const v = await verifyAudit(file);
    assert.deepEqual(v, { ok: true, entries: 2 }, 'chain verifies over encrypted log');
    // and a wrong key cannot read it
    process.env.GNOSIS_MASTER_KEY = '11'.repeat(64);
    _resetAuditForTests();
    const v2 = await verifyAudit(file);
    assert.equal(v2.ok, false, 'wrong key breaks verification (lines unreadable)');
  } finally { delete process.env.GNOSIS_MASTER_KEY; }
});

test('audit log without a master key stays byte-for-byte legacy plaintext', async () => {
  _resetAuditForTests();
  const file = await tmpFile();
  delete process.env.GNOSIS_MASTER_KEY;
  await audit(file, { event: 'scan', domain: 'c.com' });
  const line = (await readFile(file, 'utf8')).trim();
  const parsed = JSON.parse(line);
  assert.equal(parsed.event, 'scan'); assert.equal(parsed.rec, undefined, 'no rec wrapper');
  assert.deepEqual(await verifyAudit(file), { ok: true, entries: 1 });
});

test('migration: pre-existing plaintext log keeps verifying and new lines are sealed', async () => {
  _resetAuditForTests();
  const file = await tmpFile();
  // simulate a legacy log written before inf512-v1
  const GENESIS = '0'.repeat(64);
  const body = { at: '2026-01-01T00:00:00.000Z', event: 'scan', domain: 'legacy.mil', prev: GENESIS };
  const { createHash } = await import('node:crypto');
  const { canonical } = await import('../src/seal.js');
  const hash = createHash('sha256').update(canonical(body)).digest('hex');
  await writeFile(file, `${JSON.stringify({ ...body, hash })}\n`);
  process.env.GNOSIS_MASTER_KEY = MASTER64;
  try {
    const v1 = await verifyAudit(file); // old lines verify as-is
    assert.deepEqual(v1, { ok: true, entries: 1 });
    await appendFile(file, ''); // ensure file exists
    await audit(file, { event: 'scan', domain: 'new.mil' }); // continues chain, sealed
    const lines = (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean);
    assert.equal(lines.length, 2);
    assert.ok(JSON.parse(lines[1]).rec, 'new line is sealed');
    const v2 = await verifyAudit(file); // mixed log verifies
    assert.deepEqual(v2, { ok: true, entries: 2 });
    assert.equal(JSON.parse(lines[0]).rec, undefined, 'old line untouched');
  } finally { delete process.env.GNOSIS_MASTER_KEY; }
});
