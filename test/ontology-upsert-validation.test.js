import test from 'node:test';
import assert from 'node:assert/strict';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function mk() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', title: 'string', n: 'number' } });
  return new OntologyStore(reg);
}

test('upsert rejects missing key, wrong types, unknown props and unknown types without writing', () => {
  const s = mk();
  assert.throws(() => s.upsertObject('Doc', { title: 'x' }));
  assert.throws(() => s.upsertObject('Doc', { id: 'd1', n: 'not-a-number' }));
  assert.throws(() => s.upsertObject('Doc', { id: 'd1', bogus: 1 }));
  assert.throws(() => s.upsertObject('Nope', { id: 'd1' }));
  assert.equal(s.search('Doc', {}).items.length, 0);
  s.upsertObject('Doc', { id: 'd1', title: 'ok', n: 2 });
  assert.equal(s.search('Doc', {}).items.length, 1);
});
