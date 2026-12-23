import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

const user = { user: { id: 'u-1', roles: ['viewer'] } };

test('flag_contradiction preconditions: self, missing, blank and oversized reason leave the claim untouched', async () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'c1', text: 'A' });
  onto.upsert('Claim', { id: 'c2', text: 'B' });
  const run = (params) => onto.runAction('flag_contradiction', 'c1', params, user);
  await assert.rejects(run({ otherClaimId: 'c1', reason: 'x' }), /cannot contradict itself/);
  await assert.rejects(run({ otherClaimId: 'nope', reason: 'x' }), /does not exist/);
  await assert.rejects(run({ otherClaimId: 'c2', reason: '   ' }), /must not be empty/);
  await assert.rejects(run({ otherClaimId: 'c2', reason: 'a'.repeat(1001) }), /at most 1000/);
  const c = onto.store.getObject('Claim', 'c1');
  assert.strictEqual(c.status, 'unverified');
  assert.deepStrictEqual(c.contradicts || [], []);
  await run({ otherClaimId: 'c2', reason: 'a'.repeat(1000) });
  assert.strictEqual(onto.store.getObject('Claim', 'c1').status, 'contested');
});
