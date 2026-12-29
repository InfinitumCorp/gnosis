import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('supported_by links via ontology_link keep Claim.sourceCount', async () => {
  const onto = new GnosisOntology({ auditLedger: { append: async () => {} } });
  const editor = { user: { id: 'e1', roles: ['editor'] } };
  await callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'x' } }, editor);
  await callOntologyTool(onto, 'ontology_upsert', { type: 'Source', object: { id: 's1', title: 's' } }, editor);
  assert.equal((await callOntologyTool(onto, 'ontology_get', { type: 'Claim', id: 'c1' }, editor)).result.sourceCount, 0);
  await callOntologyTool(onto, 'ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }, editor);
  assert.equal((await callOntologyTool(onto, 'ontology_get', { type: 'Claim', id: 'c1' }, editor)).result.sourceCount, 1);
});
