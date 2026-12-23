import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

const editor = { user: { id: 'ed-1', roles: ['editor'] } };

test('link_concept refuses a missing target and leaves no link behind', async () => {
  const onto = new GnosisOntology();
  onto.upsert('Concept', { id: 'spf', name: 'SPF', definition: 'Sender Policy Framework' });
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'nope' }, editor), /does not exist/);
  assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 0);
  assert.deepStrictEqual(onto.store.getObject('Concept', 'spf').relatedConceptIds || [], []);
});
