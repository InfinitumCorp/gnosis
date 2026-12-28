import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const viewer = { user: { id: 'v1', roles: ['viewer'] } };
const editor = { user: { id: 'e1', roles: ['editor'] } };
const reviewer = { user: { id: 'r1', roles: ['reviewer'] } };

test('ontology_paths returns only node keys and hops, never restricted column values', async () => {
  const onto = new GnosisOntology();
  const up = (type, object) => callOntologyTool(onto, 'ontology_upsert', { type, object }, editor);
  await up('Source', { id: 's1', title: 'RFC 7208' });
  await up('Claim', { id: 'c1', text: 'SPF lives in DNS TXT records' });
  await up('Answer', { id: 'a1', text: 'SPF is...' });
  await callOntologyTool(onto, 'ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }, editor);
  await callOntologyTool(onto, 'ontology_link', { linkType: 'cites', sourceId: 'a1', targetId: 'c1' }, editor);
  await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, reviewer);
  assert.equal(onto.store.getObject('Claim', 'c1').verifiedBy, 'r1');

  const args = { fromType: 'Answer', fromId: 'a1', toType: 'Source', toId: 's1', maxDepth: 3 };
  const asViewer = (await callOntologyTool(onto, 'ontology_paths', args, viewer)).result;
  const asReviewer = (await callOntologyTool(onto, 'ontology_paths', args, reviewer)).result;
  assert.equal(asViewer.length, 1);
  assert.equal(asViewer[0].length, 2);
  assert.deepEqual(asViewer, asReviewer);
  assert.ok(!JSON.stringify(asViewer).includes('r1'));
  assert.ok(!JSON.stringify(asViewer).includes('verifiedBy'));
});
