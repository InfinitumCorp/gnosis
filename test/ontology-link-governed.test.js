import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('related_to links change only through link_concept, not ontology_link', async () => {
  const events = [];
  const onto = new GnosisOntology({ auditLedger: { append: async (e) => { events.push(e); } } });
  const editor = { user: { id: 'e1', roles: ['editor'] } };
  for (const id of ['k1', 'k2']) await callOntologyTool(onto, 'ontology_upsert', { type: 'Concept', object: { id, name: id } }, editor);
  await assert.rejects(() => callOntologyTool(onto, 'ontology_link', { linkType: 'related_to', sourceId: 'k1', targetId: 'k2' }, editor), (e) => e.status === 403);
  assert.equal(onto.store.neighbours('Concept', 'k1', { linkType: 'related_to' }).length, 0);
  assert.ok(events.some((e) => e.type === 'ONTOLOGY_WRITE_DENIED' && e.reason === 'action-governed' && e.userId === 'e1'));
  const reviewer = { user: { id: 'r1', roles: ['reviewer'] } };
  await callOntologyTool(onto, 'ontology_action', { action: 'link_concept', id: 'k1', params: { relatedConceptId: 'k2' } }, reviewer);
  assert.equal(onto.store.neighbours('Concept', 'k1', { linkType: 'related_to' }).length, 1);
});
