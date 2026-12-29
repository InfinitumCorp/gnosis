import test from 'node:test';
import assert from 'node:assert/strict';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';

const editor = { user: { id: 'e1', roles: ['editor'] } };
const reviewer = { user: { id: 'r1', roles: ['reviewer'] } };

test('registry validates actionGoverned declarations', () => {
  const r = new OntologyRegistry();
  const base = { name: 'T', primaryKey: 'id', properties: { id: 'string', s: 'string' } };
  assert.throws(() => r.registerObjectType({ ...base, actionGoverned: { nope: 'act' } }), /unknown property 'nope'/);
  assert.throws(() => r.registerObjectType({ ...base, actionGoverned: { id: 'act' } }), /primary key/);
  assert.throws(() => r.registerObjectType({ ...base, actionGoverned: { s: '' } }), /needs an action name/);
  assert.throws(() => r.registerObjectType({ ...base, actionGoverned: { s: { action: 'act', default: 5 } } }), /must be a string/);
  assert.throws(() => r.registerObjectType({ ...base, actionGoverned: [] }), /actionGoverned must be an object/);
  const rec = r.registerObjectType({ ...base, actionGoverned: { s: { actions: ['a', 'b'], default: 'x' } } });
  assert.deepEqual(rec.actionGoverned.s, { actions: ['a', 'b'], default: 'x' });
});

test('Claim action-governed fields cannot be set or changed through upsert', async () => {
  const onto = new GnosisOntology();
  onto.upsert('Source', { id: 's1', title: 'RFC 7208' });
  onto.upsert('Claim', { id: 'c1', text: 'SPF lives in DNS' });
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');
  assert.throws(() => onto.upsert('Claim', { id: 'c2', text: 't', status: 'supported' }), /action-governed/);
  assert.throws(() => onto.upsert('Claim', { id: 'c2', text: 't', verifiedBy: 'me' }), /action-governed/);
  assert.throws(() => onto.upsert('Claim', { id: 'c2', text: 't', flagReason: 'because' }), /action-governed/);
  assert.throws(() => onto.upsert('Claim', { id: 'c1', text: 'SPF lives in DNS', status: 'refuted' }), /action-governed/);
  // Sending the default status is harmless, and an omitted governed field keeps its stored value.
  assert.equal(onto.upsert('Claim', { id: 'c1', text: 'SPF lives in DNS TXT', status: 'unverified' }).status, 'unverified');

  onto.link('supported_by', 'c1', 's1');
  await onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, { user: { id: 'r1', roles: ['reviewer'] } });
  const verified = onto.store.getObject('Claim', 'c1');
  assert.equal(verified.status, 'supported');
  assert.equal(verified.verifiedBy, 'r1');

  // A plain rewrite of the text keeps status, verifiedBy and verifiedAt.
  const after = onto.upsert('Claim', { id: 'c1', text: 'SPF records live in DNS TXT' });
  assert.equal(after.text, 'SPF records live in DNS TXT');
  assert.equal(after.status, 'supported');
  assert.equal(after.verifiedBy, 'r1');
  assert.equal(after.verifiedAt, verified.verifiedAt);
  assert.throws(() => onto.upsert('Claim', { id: 'c1', text: 'x', status: 'refuted' }), /action-governed/);
});

test('the store itself enforces action-governed fields; only action writes bypass', () => {
  const onto = new GnosisOntology();
  const s = onto.store;
  s.upsertObject('Claim', { id: 'c1', text: 't' });
  assert.equal(s.getObject('Claim', 'c1').status, 'unverified');
  assert.throws(() => s.upsertObject('Claim', { id: 'c1', text: 't', status: 'supported' }), /action-governed/);
  assert.equal(s.upsertObject('Claim', { id: 'c1', text: 't', status: 'supported' }, { fromAction: true }).status, 'supported');
  assert.throws(() => onto.upsert('Concept', { id: 'x', name: 'X', relatedConceptIds: ['y'] }), /action-governed/);
});

test('agents cannot bypass verify_claim or link_concept through ontology_upsert', async () => {
  const onto = new GnosisOntology();
  const up = (type, object) => callOntologyTool(onto, 'ontology_upsert', { type, object }, editor);
  await up('Source', { id: 's1', title: 'RFC 7208' });
  await up('Claim', { id: 'c1', text: 'SPF lives in DNS' });
  await up('Claim', { id: 'c2', text: 'SPF allows unlimited lookups' });
  await up('Concept', { id: 'spf', name: 'SPF' });
  await up('Concept', { id: 'dmarc', name: 'DMARC' });
  await callOntologyTool(onto, 'ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }, editor);

  const denied = await up('Claim', { id: 'c1', text: 'SPF lives in DNS', status: 'supported' }).then(() => null, (e) => e);
  assert.equal(denied.status, 400);
  assert.match(denied.message, /action-governed/);
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');

  const dry = await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' }, dryRun: true }, reviewer);
  assert.equal(dry.result.after.status, 'supported');
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');
  const real = await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, reviewer);
  assert.equal(real.result.object.status, 'supported');

  const deniedConcept = await up('Concept', { id: 'spf', name: 'SPF', relatedConceptIds: ['dmarc'] }).then(() => null, (e) => e);
  assert.equal(deniedConcept.status, 400);
  const linked = await callOntologyTool(onto, 'ontology_action', { action: 'link_concept', id: 'spf', params: { relatedConceptId: 'dmarc' } }, editor);
  assert.deepEqual(linked.result.object.relatedConceptIds, ['dmarc']);

  // flag_contradiction is the other action allowed to change status.
  const flagged = await callOntologyTool(onto, 'ontology_action', { action: 'flag_contradiction', id: 'c2', params: { otherClaimId: 'c1', reason: 'RFC 7208 limits lookups' } }, editor);
  assert.equal(flagged.result.object.status, 'contested');
});

test('every actionGoverned action in the Gnosis ontology is a registered action type targeting that object type', () => {
  const onto = new GnosisOntology();
  for (const [typeName, def] of onto.registry.objectTypes) {
    for (const [prop, g] of Object.entries(def.actionGoverned || {})) {
      const names = g.actions || [g.action];
      for (const n of names) {
        const at = onto.actions.actionTypes.get(n);
        assert.ok(at, `${typeName}.${prop} names unregistered action ${n}`);
        assert.equal(at.targetObjectType, typeName, `${n} must target ${typeName} to govern ${prop}`);
      }
    }
  }
});

test('registry normalises string-shorthand actionGoverned entries', () => {
  const r = new OntologyRegistry();
  const rec = r.registerObjectType({ name: 'T2', primaryKey: 'id', properties: { id: 'string', s: 'string' }, actionGoverned: { s: 'act' } });
  assert.ok(rec.actionGoverned.s);
  assert.ok(JSON.stringify(rec.actionGoverned.s).includes('act'));
});

test('ontology_upsert rejects malformed object/type arguments with 400', async () => {
  const onto = new GnosisOntology();
  for (const args of [{ type: 'Claim' }, { type: 'Claim', object: null }, { type: 'Claim', object: [1] }, { type: 'Claim', object: 'x' }, { type: 'Nope', object: {} }]) {
    const err = await callOntologyTool(onto, 'ontology_upsert', args, editor).then(() => null, (e) => e);
    assert.equal(err && err.status, 400, JSON.stringify(args));
  }
});

test('derived attributes cannot be spoofed through upsert', () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'cd', text: 'x', sourceCount: 99 });
  assert.equal(onto.store.getObject('Claim', 'cd').sourceCount, 0);
  onto.upsert('Answer', { id: 'ad', text: 'a', confidence: 1, citationCoverage: 1 });
  const a = onto.store.getObject('Answer', 'ad');
  assert.notEqual(a.confidence, 1);
  assert.notEqual(a.citationCoverage, 1);
});

test('verifiedAt and contradicts are also action-governed on create', () => {
  const onto = new GnosisOntology();
  assert.throws(() => onto.upsert('Claim', { id: 'c9', text: 't', verifiedAt: '2026-01-01T00:00:00Z' }), /action-governed/);
  assert.throws(() => onto.upsert('Claim', { id: 'c9', text: 't', contradicts: ['c1'] }), /action-governed/);
});

test('verifiedAt cannot be forged through upsert and a rejected write leaves the claim unchanged', () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'c9', text: 'DKIM signs headers' });
  assert.throws(() => onto.upsert('Claim', { id: 'c9', text: 'DKIM signs headers', verifiedAt: '2026-01-01T00:00:00Z' }), /action-governed/);
  const stored = onto.store.getObject('Claim', 'c9');
  assert.equal(stored.status, 'unverified');
  assert.equal(stored.verifiedAt, undefined);
});
