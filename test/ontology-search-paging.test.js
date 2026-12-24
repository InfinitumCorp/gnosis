import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', text: 'string', confidence: 'number' } });
  const store = new OntologyStore(reg);
  for (let i = 1; i <= 5; i++) store.upsertObject('Claim', { id: `c${i}`, text: `t${i}`, confidence: i / 10 });
  store.upsertObject('Claim', { id: 'c6', text: 't6' });
  return store;
}

test('search paging: limit/offset slice with stable total', () => {
  const s = build();
  const r = s.search('Claim', { orderBy: 'id', limit: 2, offset: 2 });
  assert.equal(r.total, 6);
  assert.deepEqual(r.items.map((o) => o.id), ['c3', 'c4']);
  assert.deepEqual(s.search('Claim', { limit: 0 }).items, []);
  assert.deepEqual(s.search('Claim', { offset: 99 }).items, []);
});

test('search ordering: descending puts missing values last', () => {
  const s = build();
  const ids = s.search('Claim', { orderBy: '-confidence' }).items.map((o) => o.id);
  assert.deepEqual(ids, ['c5', 'c4', 'c3', 'c2', 'c1', 'c6']);
});

test('search rejects invalid paging and unknown orderBy', () => {
  const s = build();
  assert.throws(() => s.search('Claim', { limit: -1 }), /limit/);
  assert.throws(() => s.search('Claim', { offset: 1.5 }), /offset/);
  assert.throws(() => s.search('Claim', { orderBy: 'nope' }), /Unknown property/);
  assert.throws(() => s.search('Claim', { orderBy: 5 }), /orderBy/);
});

test('search rejects malformed where and honours limit 0', () => {
  const s = build();
  assert.throws(() => s.search('Claim', { where: [] }), /where/);
  assert.throws(() => s.search('Claim', { where: { nope: 1 } }), /Unknown property/);
  assert.throws(() => s.search('Nope', {}));
  const r = s.search('Claim', { limit: 0 });
  assert.strictEqual(r.items.length, 0);
  assert.strictEqual(r.total, 6);
});

test('search returns defensive copies: mutating results never alters the store', () => {
  const s = build();
  const r = s.search('Claim', { where: { id: 'c1' } });
  r.items[0].text = 'tampered';
  r.items.push({ id: 'zz' });
  assert.equal(s.getObject('Claim', 'c1').text, 't1');
  assert.equal(s.search('Claim').total, 6);
});
