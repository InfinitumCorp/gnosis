import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('ontology_link rejects unknown link types and missing endpoints without changing state', async () => {
  const onto = new GnosisOntology({ auditLedger: { append: async () => {} } });
  const editor = { user: { id: 'e1', roles: ['editor'] } };
  await callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'x' } }, editor);
  await callOntologyTool(onto, 'ontology_upsert', { type: 'Source', object: { id: 's1', title: 's' } }, editor);
  for (const args of [
    { linkType: 'nope', sourceId: 'c1', targetId: 's1' },
    { linkType: 'supported_by', sourceId: 'c1', targetId: 'missing' },
    { linkType: 'supported_by', sourceId: 'missing', targetId: 's1' },
  ]) {
    await assert.rejects(callOntologyTool(onto, 'ontology_link', args, editor), (e) => e.status >= 400 && e.status < 500);
  }
  const claim = (await callOntologyTool(onto, 'ontology_get', { type: 'Claim', id: 'c1' }, editor)).result;
  assert.equal(claim.sourceCount, 0);
});
