import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('unknown tool name is rejected without mutating the store', async () => {
  const onto = new GnosisOntology();
  let threw = null, res = null;
  try { res = await callOntologyTool(onto, 'ontology_nope', {}, { user: { id: 'e1', roles: ['editor'] } }); } catch (e) { threw = e; }
  assert.ok(threw || (res && (res.error || res.status >= 400 || res.ok === false)));
  assert.equal(onto.store.listObjects ? onto.store.listObjects('Claim').length : 0, 0);
});
