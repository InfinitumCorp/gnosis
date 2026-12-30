import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build(n) {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', confidence: 'number' } });
  const store = new OntologyStore(reg);
  for (let i = 0; i < n; i++) store.upsertObject('Claim', { id: `c${String(i).padStart(4, '0')}`, confidence: i % 2 ? i : undefined });
  return store;
}

test('search caps page size at 1000 while total stays exact', () => {
  const r = build(1005).search('Claim', { limit: 5000 });
  assert.equal(r.total, 1005);
  assert.equal(r.items.length, 1000);
});

test('search ascending order puts missing values last', () => {
  const ids = build(4).search('Claim', { orderBy: 'confidence' }).items.map((o) => o.id);
  assert.deepEqual(ids, ['c0001', 'c0003', 'c0000', 'c0002']);
});
