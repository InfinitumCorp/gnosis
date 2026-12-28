import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const ctx = { user: { id: 'r1', roles: ['reviewer'] } };

async function attempt(onto, name, args) {
  try { return { res: await callOntologyTool(onto, name, args, ctx) }; } catch (e) { return { err: e }; }
}

test('ontology_get on a missing key or unknown type fails without creating data', async () => {
  const onto = new GnosisOntology();
  for (const args of [{ type: 'Claim', id: 'nope' }, { type: 'NoSuchType', id: 'x' }]) {
    const { res, err } = await attempt(onto, 'ontology_get', args);
    const failed = err || !res || res.error || res.status >= 400 || res.ok === false
      || res.result == null || res.result.object == null;
    assert.ok(failed, `expected failure/empty for ${JSON.stringify(args)}`);
  }
  assert.equal(onto.store.listObjects ? onto.store.listObjects('Claim').length : 0, 0);
});
