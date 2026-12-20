import test from 'node:test';
import assert from 'node:assert';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyActions } from '../src/ontology/actions.js';
import { verifyAudit } from '../src/audit.js';

function setup(ledger) {
  const registry = new OntologyRegistry();
  registry.registerObjectType({
    name: 'Claim',
    primaryKey: 'id',
    properties: { id: 'string', text: 'string', verified: 'boolean' }
  });
  const actions = new OntologyActions(registry, ledger);
  actions.registerActionType({
    name: 'verify_claim',
    targetObjectType: 'Claim',
    parameters: { verifiedStatus: 'boolean' },
    policy: { roles: ['editor'] },
    handler: (inst, params) => { inst.verified = params.verifiedStatus; return inst; }
  });
  return actions;
}

const lines = async (file) => (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));

test('ontology actions write hash-chained audit entries that detect tampering', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-audit-'));
  const file = join(dir, 'audit.jsonl');
  try {
    const actions = setup(file);
    const editor = { user: { id: 'u1', roles: ['editor'] } };
    const claim = { id: 'c1', text: 'secret wording', verified: false };

    // Dry run writes nothing
    const dry = await actions.perform('verify_claim', claim, { verifiedStatus: true }, { ...editor, dryRun: true });
    assert.strictEqual(dry.dryRun, true);
    await actions.flush();
    await assert.rejects(readFile(file, 'utf8'), { code: 'ENOENT' });

    const r1 = await actions.perform('verify_claim', claim, { verifiedStatus: true }, editor);
    assert.strictEqual(r1.instance.verified, true);
    assert.match(r1.auditEntry.hash, /^[0-9a-f]{64}$/);

    // Denial is audited as well, and still rejected
    await assert.rejects(
      actions.perform('verify_claim', claim, { verifiedStatus: true }, { user: { id: 'u2', roles: ['viewer'] } }),
      /Policy denied/
    );
    // Sync execute() also records (fire-and-forget); flush waits for it
    const r3 = actions.execute('verify_claim', { id: 'c2', text: 'x', verified: false }, { verifiedStatus: true }, editor);
    assert.ok(r3.audit instanceof Promise);
    await actions.flush();

    const entries = await lines(file);
    assert.deepStrictEqual(entries.map((e) => e.type), ['ONTOLOGY_ACTION', 'ONTOLOGY_ACTION_DENIED', 'ONTOLOGY_ACTION']);
    assert.strictEqual(entries[0].action, 'verify_claim');
    assert.strictEqual(entries[0].primaryKey, 'c1');
    assert.strictEqual(entries[0].userId, 'u1');
    assert.deepStrictEqual(entries[0].changedFields, ['verified']);
    assert.deepStrictEqual(entries[0].params, ['verifiedStatus']);
    assert.notStrictEqual(entries[0].beforeDigest, entries[0].afterDigest);
    assert.strictEqual(entries[1].userId, 'u2');
    assert.match(entries[1].reason, /lacks required roles/);
    // Object content is not copied into the log
    assert.ok(!(await readFile(file, 'utf8')).includes('secret wording'));
    // Chained: each entry commits to the previous one
    assert.strictEqual(entries[1].prev, entries[0].hash);
    assert.strictEqual(entries[2].prev, entries[1].hash);
    assert.deepStrictEqual(await verifyAudit(file), { ok: true, entries: 3 });

    // Rewriting history (e.g. turning the denial into a different user) breaks the chain
    const raw = (await readFile(file, 'utf8')).split('\n');
    raw[1] = raw[1].replace('"u2"', '"u1"');
    await writeFile(file, raw.join('\n'));
    const v = await verifyAudit(file);
    assert.strictEqual(v.ok, false);
    assert.strictEqual(v.brokenAt, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('ontology actions: strict perform() fails when the audit entry cannot be written', async () => {
  const actions = setup({ append: async () => { throw new Error('disk full'); } });
  await assert.rejects(
    actions.perform('verify_claim', { id: 'c1', text: 't', verified: false }, { verifiedStatus: true }, { user: { roles: ['editor'] } }),
    /audit entry was not written: disk full/
  );
  await assert.rejects(actions.flush(), /audit write failed: disk full/);
});

test('ontology actions: a custom ledger receives events and bad ledgers are rejected', async () => {
  const events = [];
  const actions = setup({ append: async (e) => { events.push(e); return { hash: 'h' }; } });
  const r = await actions.perform('verify_claim', { id: 'c9', text: 't', verified: false }, { verifiedStatus: true }, { user: { roles: ['editor'] } });
  assert.deepStrictEqual(r.auditEntry, { hash: 'h' });
  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].userId, 'anonymous');
  assert.throws(() => setup({ sealRecord() {} }), /auditLedger must be/);
  // No ledger: execute works and returns no audit promise
  const plain = setup(null).execute('verify_claim', { id: 'c1', text: 't', verified: false }, { verifiedStatus: true }, { user: { roles: ['editor'] } });
  assert.strictEqual(plain.audit, undefined);
});
