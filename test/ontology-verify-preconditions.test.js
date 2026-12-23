import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

const reviewer = { user: { id: 'r-1', roles: ['reviewer'] } };
const viewer = { user: { id: 'v-1', roles: ['viewer'] } };

test('verify_claim preconditions: bad verdict, no source and non-reviewer leave the claim untouched', async () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'c1', text: 'A' });
  const run = (params, ctx = reviewer) => onto.runAction('verify_claim', 'c1', params, ctx);
  await assert.rejects(run({ verdict: 'maybe' }), /verdict must be/);
  await assert.rejects(run({ verdict: 'supported' }), /supported_by source/);
  await assert.rejects(run({ verdict: 'refuted' }, viewer));
  let c = onto.store.getObject('Claim', 'c1');
  assert.strictEqual(c.status, 'unverified');
  assert.ok(!c.verifiedBy);
  // refuting needs no source and records the reviewer
  await run({ verdict: 'refuted' });
  c = onto.store.getObject('Claim', 'c1');
  assert.strictEqual(c.status, 'refuted');
  assert.strictEqual(c.verifiedBy, 'r-1');
});
