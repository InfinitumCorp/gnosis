import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('an upsert that touches an action-governed field is refused and audited', async () => {
  const events = [];
  const onto = new GnosisOntology({ auditLedger: { append: async (e) => { events.push(e); } } });
  const editor = { user: { id: 'e1', roles: ['editor'] } };
  await callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'SPF lives in DNS' } }, editor);
  await assert.rejects(
    () => callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'SPF lives in DNS', status: 'supported' } }, editor),
    (e) => e.status === 400 && /action-governed/.test(e.message),
  );
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');
  const denied = events.filter((e) => e.type === 'ONTOLOGY_WRITE_DENIED' && e.reason === 'action-governed');
  assert.equal(denied.length, 1);
  assert.equal(denied[0].userId, 'e1');
  assert.equal(denied[0].targetType, 'Claim');
  assert.equal(denied[0].primaryKey, 'c1');
});
