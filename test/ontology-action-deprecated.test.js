import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

const reviewer = { user: { id: 'rev-1', roles: ['reviewer'] } };

test('governed action on a deprecated target type is refused and leaves the object unchanged', async () => {
  const entries = [];
  const onto = new GnosisOntology({ auditLedger: { append: (e) => entries.push(e) } });
  onto.upsert('Source', { id: 's1', title: 'RFC 7208', uri: 'https://www.rfc-editor.org/rfc/rfc7208', kind: 'rfc', reliability: 0.9 });
  onto.upsert('Claim', { id: 'c1', text: 'SPF records live in DNS TXT records' });
  onto.link('supported_by', 'c1', 's1');
  const def = onto.registry.objectTypes.get('Claim');
  onto.registry.registerObjectType({ ...def, deprecated: true });
  await assert.rejects(onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, reviewer), /deprecated/);
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');
});

test('refused action on a deprecated type appends no success audit entry', async () => {
  const entries = [];
  const onto = new GnosisOntology({ auditLedger: { append: (e) => entries.push(e) } });
  onto.upsert('Source', { id: 's1', title: 'RFC 7208', uri: 'https://www.rfc-editor.org/rfc/rfc7208', kind: 'rfc', reliability: 0.9 });
  onto.upsert('Claim', { id: 'c1', text: 'SPF records live in DNS TXT records' });
  onto.link('supported_by', 'c1', 's1');
  onto.registry.registerObjectType({ ...onto.registry.objectTypes.get('Claim'), deprecated: true });
  const before = entries.length;
  await assert.rejects(onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, reviewer), /deprecated/);
  const added = entries.slice(before);
  assert.ok(!added.some((e) => /ACTION_(COMMITTED|EXECUTED|APPLIED)|ACTION_OK/.test(JSON.stringify(e))), JSON.stringify(added));
});
