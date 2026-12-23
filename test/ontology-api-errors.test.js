import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const viewer = { user: { id: 'v1', roles: ['viewer'] } };
const editor = { user: { id: 'e1', roles: ['editor'] } };
const err = (p) => p.then(() => null, (e) => e);

test('API surface rejects unknown tools, unknown types and viewer writes without changing state', async () => {
  const onto = new GnosisOntology();
  const unknownTool = await err(callOntologyTool(onto, 'ontology_nope', {}, editor));
  assert.ok(unknownTool && unknownTool.status >= 400 && unknownTool.status < 500);

  const unknownType = await err(callOntologyTool(onto, 'ontology_upsert', { type: 'Nope', object: { id: 'x' } }, editor));
  assert.ok(unknownType && unknownType.status >= 400 && unknownType.status < 500);

  const denied = await err(callOntologyTool(onto, 'ontology_upsert', { type: 'Source', object: { id: 's1', title: 'T' } }, viewer));
  assert.equal(denied.status, 403);
  assert.equal(onto.store.getObject('Source', 's1') ?? null, null);
});
