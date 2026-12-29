import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

test('verify_claim stamps verifiedAt from ctx.now, and dry-run does not stamp', async () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'c1', text: 'A' });
  const ctx = { user: { id: 'r-9', roles: ['reviewer'] }, now: new Date('2026-12-28T12:00:00Z') };
  await onto.runAction('verify_claim', 'c1', { verdict: 'refuted' }, { ...ctx, dryRun: true });
  assert.ok(!onto.store.getObject('Claim', 'c1').verifiedAt);
  await onto.runAction('verify_claim', 'c1', { verdict: 'refuted' }, ctx);
  const c = onto.store.getObject('Claim', 'c1');
  assert.strictEqual(c.verifiedAt, '2026-12-28T12:00:00.000Z');
  assert.strictEqual(c.verifiedBy, 'r-9');
});
