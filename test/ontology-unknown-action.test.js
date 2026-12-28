import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('unknown action name is rejected, including dry-run, without creating objects', async () => {
  const onto = new GnosisOntology();
  const ctx = { user: { id: 'e1', roles: ['editor'] } };
  for (const dryRun of [false, true]) {
    let threw = null;
    try { await callOntologyTool(onto, 'ontology_action', { action: 'delete_everything', id: 'c1', dryRun }, ctx); } catch (e) { threw = e; }
    assert.ok(threw, 'expected rejection');
    assert.match(String(threw.message), /must be one of: verify_claim, link_concept, flag_contradiction/);
  }
  assert.equal(onto.store.getObject('Claim', 'c1') ?? null, null);
});
