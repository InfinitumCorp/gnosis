import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';

test('describe() exposes the seeded Gnosis domain and is JSON-serialisable', () => {
  const d = new GnosisOntology().describe();
  const types = d.objectTypes.map((t) => t.name);
  for (const t of ['Document', 'Concept', 'Claim', 'Source', 'Question', 'Answer']) assert.ok(types.includes(t), t);
  const actions = d.actions.map((a) => a.name);
  for (const a of ['verify_claim', 'link_concept', 'flag_contradiction']) assert.ok(actions.includes(a), a);
  assert.ok(d.metrics.length >= 2);
  assert.ok(d.linkTypes.length >= 4);
  for (const t of types) assert.ok(Array.isArray(d.schemaHistory[t]) && d.schemaHistory[t].length >= 1, t);
  assert.deepEqual(JSON.parse(JSON.stringify(d)).actions, d.actions);
  // Action descriptors never leak policy functions.
  assert.ok(d.actions.every((a) => a.abac === true || a.abac === false));
});
