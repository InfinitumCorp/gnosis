import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const ctx = { user: { id: 'e1', roles: ['editor'] } };
const call = (onto, name, args) => callOntologyTool(onto, name, args, ctx);
const status = async (p) => { try { await p; return 200; } catch (e) { return e.status; } };

test('hostile type, property, metric and tool names are refused with 4xx, never reach prototypes', async () => {
  const onto = new GnosisOntology();
  assert.equal(await status(call(onto, 'ontology_get', { type: '__proto__', id: 'a' })), 400);
  assert.equal(await status(call(onto, 'ontology_get', { type: 'Claim', id: '../x' })), 404);
  assert.equal(await status(call(onto, 'ontology_search', { type: 'Claim', orderBy: '__proto__' })), 400);
  assert.equal(await status(call(onto, 'ontology_search', { type: 'Claim', where: { constructor: 1 } })), 400);
  assert.equal(await status(call(onto, 'ontology_aggregate', { metric: 'constructor' })), 400);
  assert.equal(await status(call(onto, 'constructor', {})), 404);
});

test('malformed filters, limits and object ids are rejected', async () => {
  const onto = new GnosisOntology();
  assert.equal(await status(call(onto, 'ontology_search', { type: 'Claim', limit: -1 })), 400);
  assert.equal(await status(call(onto, 'ontology_search', { type: 'Claim', where: { text: { in: 'x' } } })), 400);
  assert.equal(await status(call(onto, 'ontology_search', { type: 'Claim', where: { text: { bogus: 1 } } })), 400);
  assert.equal(await status(call(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'a b', text: 'x' } })), 400);
  assert.equal(await status(call(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'a', text: 'x', extra: 1 } })), 400);
  assert.ok(!onto.store.getObject('Claim', 'a'));
});
