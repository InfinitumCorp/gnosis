import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GnosisOntology } from '../src/ontology/gnosis.js';

test('persistence round-trip keeps governed fields and still refuses direct writes after load', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-rt-'));
  const file = join(dir, 'onto.json');
  try {
    const a = new GnosisOntology();
    a.upsert('Claim', { id: 'c1', text: 'SPF lives in DNS' });
    await a.save(file);
    const b = new GnosisOntology();
    await b.load(file);
    assert.equal(b.store.getObject('Claim', 'c1').status, 'unverified');
    assert.throws(() => b.upsert('Claim', { id: 'c1', text: 'x', status: 'supported' }), /action-governed/);
    assert.deepEqual(b.registry.objectTypes.get("Claim").columnPolicies.verifiedBy.roles, ['reviewer', 'admin']);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
