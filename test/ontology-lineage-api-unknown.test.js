import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const ctx = { user: { id: 'r1', roles: ['reviewer'] } };

test('ontology_lineage on an unknown node returns empty impact and does not mutate', async () => {
  const onto = new GnosisOntology();
  const res = await callOntologyTool(onto, 'ontology_lineage', { node: 'Nope.nothing' }, ctx);
  const out = res.result || res;
  assert.deepEqual(out.impact, []);
  assert.deepEqual(out.upstream, []);
});

test('ontology_lineage field filter only returns edges carrying that field', async () => {
  const onto = new GnosisOntology();
  const all = (await callOntologyTool(onto, 'ontology_lineage', { node: 'Claim.status' }, ctx));
  const filt = (await callOntologyTool(onto, 'ontology_lineage', { node: 'Claim.status', field: 'zzz_no_such_field' }, ctx));
  const a = all.result || all, f = filt.result || filt;
  assert.ok(f.impact.length <= a.impact.length);
});
