import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

test('viewer upsert and link are denied with 403, audited, and store nothing', async () => {
  const events = [];
  const onto = new GnosisOntology({ auditLedger: { append: async (e) => { events.push(e); } } });
  const ctx = { user: { id: 'v1', roles: ['viewer'] } };
  for (const [tool, args] of [
    ['ontology_upsert', { type: 'Source', object: { id: 's1' } }],
    ['ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }],
  ]) {
    await assert.rejects(() => callOntologyTool(onto, tool, args, ctx), (e) => e.status === 403);
  }
  assert.equal(onto.store.listObjects ? onto.store.listObjects('Source').length : 0, 0);
  const denied = events.filter((e) => e.type === 'ONTOLOGY_WRITE_DENIED' && e.userId === 'v1');
  assert.equal(denied.length, 2);
});
