import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('agent ontology_upsert cannot set action-governed Claim fields and writes nothing', async () => {
  const onto = new GnosisOntology();
  const ctx = { user: { id: 'e1', roles: ['editor'] } };
  for (const field of ['status', 'verifiedBy', 'verifiedAt']) {
    await assert.rejects(
      callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c9', text: 't', [field]: field === 'status' ? 'supported' : 'x' } }, ctx),
      /action-governed/
    );
  }
  assert.ok(!onto.store.getObject('Claim', 'c9'));
});

test('agent ontology_upsert cannot set contradicts or flagReason and writes nothing', async () => {
  const onto = new GnosisOntology();
  const ctx = { user: { id: 'e1', roles: ['editor'] } };
  for (const [field, value] of [['contradicts', ['c1']], ['flagReason', 'bogus']]) {
    await assert.rejects(
      callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c8', text: 't', [field]: value } }, ctx),
      /action-governed/
    );
  }
  assert.ok(!onto.store.getObject('Claim', 'c8'));
});
