// Audit log durability and the verify-audit command (hash chaining itself: editions.test.js, atrest.test.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { audit, verifyAudit } from '../src/audit.js';

const script = fileURLToPath(new URL('../scripts/verify-audit.js', import.meta.url));
const logFile = async () => join(await mkdtemp(join(tmpdir(), 'gnosis-audit-')), 'audit.jsonl');
const linesOf = async (file) => (await readFile(file, 'utf8')).trim().split('\n');
const withMaster = async (key, fn) => {
  const before = process.env.GNOSIS_MASTER_KEY;
  process.env.GNOSIS_MASTER_KEY = key;
  try { return await fn(); } finally {
    if (before === undefined) delete process.env.GNOSIS_MASTER_KEY; else process.env.GNOSIS_MASTER_KEY = before;
  }
};
const cli = (args, env = {}) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env: { ...process.env, GNOSIS_MASTER_KEY: '', ...env } });

// The head hash differs per run: compare the rest of the verdict.
const verdict = async (file) => { const { head, ...v } = await verifyAudit(file); return v; };

test('a torn last line does not swallow the next entry or restart the chain', async () => {
  const file = await logFile();
  const first = await audit(file, { event: 'scan', domain: 'a.mil' });
  const torn = '{"at":"2026-12-12T00:00:00.000Z","prev":"ab';
  await writeFile(file, `${await readFile(file, 'utf8')}${torn}`); // crash or full disk mid-write: no newline
  const next = await audit(file, { event: 'scan', domain: 'b.mil' });
  assert.equal(next.prev, first.hash);
  const lines = await linesOf(file);
  assert.equal(lines.length, 3);
  assert.equal(lines[1], torn, 'the damaged line is kept as evidence');
  assert.equal(JSON.parse(lines[2]).domain, 'b.mil');
  assert.deepEqual(await verifyAudit(file), { ok: false, brokenAt: 2, entries: 3 });
});

test('a writer without the right master key still chains onto the last entry', async () => {
  const file = await logFile();
  const first = await withMaster('00'.repeat(64), () => audit(file, { event: 'scan', domain: 'a.mil' }));
  const second = await withMaster('', () => audit(file, { event: 'scan', domain: 'b.mil' }));
  const third = await withMaster('11'.repeat(64), () => audit(file, { event: 'scan', domain: 'c.mil' }));
  assert.equal(second.prev, first.hash);
  assert.equal(third.prev, second.hash);
});

test('an undefined field does not make the entry fail verification', async () => {
  const file = await logFile();
  await audit(file, { event: 'scan', domain: 'a.mil', grade: undefined, extra: { note: undefined } });
  assert.deepEqual(await verdict(file), { ok: true, entries: 1 });
});

test('verify-audit: exit 0 with the head hash when intact, 1 naming the line when changed', async () => {
  const file = await logFile();
  await audit(file, { event: 'scan', domain: 'a.mil' });
  const last = await audit(file, { event: 'scan', domain: 'b.mil' });
  const ok = cli([file]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /2 entries/);
  assert.ok(ok.stdout.includes(last.hash));
  assert.equal(cli([], { GNOSIS_AUDIT_FILE: file }).status, 0, 'defaults to GNOSIS_AUDIT_FILE');
  await writeFile(file, (await readFile(file, 'utf8')).replace('a.mil', 'x.mil'));
  const bad = cli([file]);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /broken at line 1 of 2/);
});

test('verify-audit: exit 2 (cannot check, not "tampered") for a missing file or a sealed log without its key', async () => {
  const file = await logFile();
  const missing = cli([file]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /cannot read/);
  const key = '00'.repeat(64);
  await withMaster(key, () => audit(file, { event: 'scan', domain: 'a.mil' }));
  const locked = cli([file]);
  assert.equal(locked.status, 2);
  assert.match(locked.stderr, /GNOSIS_MASTER_KEY/);
  assert.equal(cli([file], { GNOSIS_MASTER_KEY: key }).status, 0);
});

test('verify-audit --expect-head: catches entries cut from the end, which leave a valid chain', async () => {
  const file = await logFile();
  const first = await audit(file, { event: 'scan', domain: 'a.mil' });
  const second = await audit(file, { event: 'scan', domain: 'b.mil' });
  const third = await audit(file, { event: 'scan', domain: 'c.mil' });
  const atHead = cli([file, '--expect-head', third.hash]);
  assert.equal(atHead.status, 0, atHead.stderr);
  assert.match(atHead.stdout, /found at entry 3 \(0 entries since\)/);
  const older = cli([`--expect-head=${second.hash.toUpperCase()}`, file]);
  assert.equal(older.status, 0, older.stderr);
  assert.match(older.stdout, /found at entry 2 \(1 entries since\)/);
  // Cut the last entry: the chain itself still verifies, but the remembered head is gone.
  const lines = await linesOf(file);
  await writeFile(file, `${lines.slice(0, 2).join('\n')}\n`);
  assert.equal(cli([file]).status, 0, 'without a head, truncation is invisible');
  const cut = cli([file, '--expect-head', third.hash]);
  assert.equal(cut.status, 1);
  assert.match(cut.stderr, /does not contain the expected head/);
  assert.equal(cli([file, '--expect-head', first.hash]).status, 0);
});

test('verify-audit: exit 2 for a malformed --expect-head or unknown option', async () => {
  const file = await logFile();
  await audit(file, { event: 'scan', domain: 'a.mil' });
  assert.equal(cli([file, '--expect-head', 'abc']).status, 2);
  assert.equal(cli([file, '--expect-head']).status, 2);
  assert.equal(cli([file, '--bogus']).status, 2);
  assert.equal(cli([file, file]).status, 2);
});
