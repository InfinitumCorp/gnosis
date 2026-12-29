import test from 'node:test';
import assert from 'node:assert';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyActions } from '../src/ontology/actions.js';
import { verifyAudit } from '../src/audit.js';

test('ontology audit log: deleting a middle entry breaks the hash chain', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-audit-del-'));
  const file = join(dir, 'audit.jsonl');
  try {
    const registry = new OntologyRegistry();
    registry.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', verified: 'boolean' } });
    const actions = new OntologyActions(registry, file);
    actions.registerActionType({
      name: 'verify_claim',
      targetObjectType: 'Claim',
      parameters: { verifiedStatus: 'boolean' },
      policy: { roles: ['editor'] },
      handler: (inst, p) => { inst.verified = p.verifiedStatus; return inst; }
    });
    const ctx = { user: { id: 'u1', roles: ['editor'] } };
    for (const id of ['a', 'b', 'c']) {
      await actions.perform('verify_claim', { id, verified: false }, { verifiedStatus: true }, ctx);
    }
    assert.deepStrictEqual(await verifyAudit(file), { ok: true, entries: 3 });

    const rows = (await readFile(file, 'utf8')).split('\n').filter(Boolean);
    rows.splice(1, 1);
    await writeFile(file, rows.join('\n') + '\n');
    const v = await verifyAudit(file);
    assert.strictEqual(v.ok, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
