import test from 'node:test';
import assert from 'node:assert/strict';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { callOntologyTool } from '../src/ontology/api.js';
import { hiddenColumns, maskObject, assertReadable, referencedColumns, metricColumns } from '../src/ontology/policy.js';

const viewer = { user: { id: 'v1', roles: ['viewer'] } };
const editor = { user: { id: 'e1', roles: ['editor'] } };
const reviewer = { user: { id: 'r1', roles: ['reviewer'] } };

test('registry validates column policies', () => {
  const reg = new OntologyRegistry();
  const base = { name: 'T', primaryKey: 'id', properties: { id: 'string', secret: 'string' } };
  assert.throws(() => reg.registerObjectType({ ...base, columnPolicies: [] }), /must be an object/);
  assert.throws(() => reg.registerObjectType({ ...base, columnPolicies: { nope: { roles: ['a'] } } }), /unknown property 'nope'/);
  assert.throws(() => reg.registerObjectType({ ...base, columnPolicies: { id: { roles: ['a'] } } }), /primary key/);
  assert.throws(() => reg.registerObjectType({ ...base, columnPolicies: { secret: { roles: [] } } }), /non-empty roles/);
  assert.throws(() => reg.registerObjectType({ ...base, columnPolicies: { secret: { roles: [''] } } }), /non-empty roles/);
  const t = reg.registerObjectType({ ...base, columnPolicies: { secret: { roles: ['admin', ' admin '] } } });
  assert.deepEqual(t.columnPolicies, { secret: { roles: ['admin'] } });
  assert.deepEqual(reg.registerObjectType({ ...base, name: 'U' }).columnPolicies, {});
});

test('mask, hidden columns and read assertions', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string', a: 'string', secret: 'string' }, columnPolicies: { secret: { roles: ['admin'] } } });
  assert.deepEqual(hiddenColumns(reg, 'T', ['viewer']), ['secret']);
  assert.deepEqual(hiddenColumns(reg, 'T', ['admin']), []);
  assert.deepEqual(hiddenColumns(reg, 'Missing', []), []);
  const obj = { id: '1', a: 'x', secret: 's' };
  assert.deepEqual(maskObject(reg, 'T', obj, []), { id: '1', a: 'x' });
  assert.equal(obj.secret, 's', 'masking never mutates the stored object');
  assert.deepEqual(maskObject(reg, 'T', obj, ['admin']), obj);
  assert.equal(maskObject(reg, 'T', null, []), null);
  assert.throws(() => assertReadable(reg, 'T', ['a', 'secret'], ['viewer']), /^Error: Policy denied: column T\.secret/);
  assert.doesNotThrow(() => assertReadable(reg, 'T', ['a', 'secret'], ['admin']));
  assert.deepEqual(referencedColumns({ where: { a: 1 }, orderBy: '-secret', groupBy: 'b' }).sort(), ['a', 'b', 'secret']);
  assert.deepEqual(metricColumns({ aggregation: { fn: 'ratio', property: 'p', where: { status: 'x' } } }).sort(), ['p', 'status']);
  // The store itself is unaffected: policies apply at the agent/API surface.
  const store = new OntologyStore(reg);
  store.upsertObject('T', obj);
  assert.equal(store.getObject('T', '1').secret, 's');
});

async function seeded() {
  const onto = new GnosisOntology();
  const up = (type, object) => callOntologyTool(onto, 'ontology_upsert', { type, object }, editor);
  await up('Source', { id: 's1', title: 'RFC 7208' });
  await up('Claim', { id: 'c1', text: 'SPF lives in DNS TXT records' });
  await up('Claim', { id: 'c2', text: 'SPF allows unlimited lookups' });
  await up('Answer', { id: 'a1', text: 'SPF is...' });
  await callOntologyTool(onto, 'ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }, editor);
  await callOntologyTool(onto, 'ontology_link', { linkType: 'cites', sourceId: 'a1', targetId: 'c1' }, editor);
  await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, reviewer);
  return onto;
}

test('Gnosis hides Claim.verifiedBy from non-reviewers on every read path', async () => {
  const onto = await seeded();
  const as = (ctx) => (name, args) => callOntologyTool(onto, name, args, ctx).then((r) => r.result);
  const v = as(viewer);
  const r = as(reviewer);

  const got = await v('ontology_get', { type: 'Claim', id: 'c1' });
  assert.equal(got.status, 'supported');
  assert.equal(got.verifiedAt !== undefined, true);
  assert.equal(Object.hasOwn(got, 'verifiedBy'), false);
  assert.equal((await r('ontology_get', { type: 'Claim', id: 'c1' })).verifiedBy, 'r1');

  const found = await v('ontology_search', { type: 'Claim' });
  assert.equal(found.total, 2);
  assert.ok(found.items.every((o) => !Object.hasOwn(o, 'verifiedBy')));
  assert.equal((await r('ontology_search', { type: 'Claim', where: { id: 'c1' } })).items[0].verifiedBy, 'r1');

  const n = await v('ontology_neighbours', { type: 'Answer', id: 'a1', linkType: 'cites' });
  assert.equal(n[0].id, 'c1');
  assert.equal(Object.hasOwn(n[0].object, 'verifiedBy'), false);
  const nr = await r('ontology_neighbours', { type: 'Answer', id: 'a1', linkType: 'cites' });
  assert.equal(nr[0].object.verifiedBy, 'r1');

  // Masking only affects what the caller sees; the stored value is untouched.
  assert.equal(onto.store.getObject('Claim', 'c1').verifiedBy, 'r1');

  // Action results (dry run and committed) are masked for the caller as well.
  const dry = await v('ontology_action', { action: 'flag_contradiction', id: 'c1', params: { otherClaimId: 'c2', reason: 'conflict' }, dryRun: true });
  assert.equal(dry.dryRun, true);
  assert.equal(Object.hasOwn(dry.before, 'verifiedBy'), false);
  assert.equal(Object.hasOwn(dry.after, 'verifiedBy'), false);
  const done = await v('ontology_action', { action: 'flag_contradiction', id: 'c1', params: { otherClaimId: 'c2', reason: 'conflict' } });
  assert.equal(done.object.status, 'contested');
  assert.equal(Object.hasOwn(done.object, 'verifiedBy'), false);
});

test('filtering, sorting or grouping on a hidden column is refused with 403', async () => {
  const onto = await seeded();
  const call = (args, ctx, name = 'ontology_search') => callOntologyTool(onto, name, args, ctx);
  const denied = (p) => assert.rejects(p, (e) => e.status === 403 && /Policy denied: column Claim\.verifiedBy/.test(e.message));

  await denied(call({ type: 'Claim', where: { verifiedBy: 'r1' } }, viewer));
  await denied(call({ type: 'Claim', where: { verifiedBy: { exists: true } } }, editor));
  await denied(call({ type: 'Claim', orderBy: '-verifiedBy' }, viewer));
  await denied(call({ metric: 'claim_verification_rate', groupBy: ['verifiedBy'] }, viewer, 'ontology_aggregate'));
  await denied(call({ metric: 'claim_verification_rate', where: { verifiedBy: 'r1' } }, viewer, 'ontology_aggregate'));

  assert.equal((await call({ type: 'Claim', where: { verifiedBy: 'r1' } }, reviewer)).result.total, 1);
  const grouped = (await call({ metric: 'claim_verification_rate', groupBy: ['verifiedBy'] }, reviewer, 'ontology_aggregate')).result;
  assert.deepEqual(grouped.map((g) => g.group.verifiedBy).sort(), ['r1', null].sort());
  // Metrics over unrestricted columns stay open to every signed-in caller.
  const rate = (await call({ metric: 'claim_verification_rate', groupBy: ['status'] }, viewer, 'ontology_aggregate')).result;
  assert.ok(rate.length >= 1);
  // The schema shows the policy so agents know why a column is missing.
  const model = (await call({}, viewer, 'ontology_describe')).result;
  assert.deepEqual(model.objectTypes.find((t) => t.name === 'Claim').columnPolicies, { verifiedBy: { roles: ['reviewer', 'admin'] } });
});

test('column policies survive a store snapshot round-trip', () => {
  const onto = new GnosisOntology();
  const snap = JSON.parse(JSON.stringify(onto.store.toJSON()));
  const again = new GnosisOntology();
  again.store.loadJSON(snap);
  assert.deepEqual(again.registry.objectTypes.get('Claim').columnPolicies, { verifiedBy: { roles: ['reviewer', 'admin'] } });
});
