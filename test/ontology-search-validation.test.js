import test from 'node:test';
import assert from 'node:assert/strict';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function mk() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', title: 'string' } });
  const s = new OntologyStore(reg);
  s.upsertObject('Doc', { id: 'd1', title: 'a' });
  return s;
}

test('search rejects bad where/orderBy/limit/offset and unknown properties', () => {
  const s = mk();
  assert.throws(() => s.search('Doc', { where: [] }), /where must be an object/);
  assert.throws(() => s.search('Doc', { where: { nope: 1 } }), /Unknown property 'nope'/);
  assert.throws(() => s.search('Doc', { orderBy: 'nope' }), /Unknown property 'nope'/);
  assert.throws(() => s.search('Doc', { orderBy: 5 }), /orderBy must be a property name string/);
  assert.throws(() => s.search('Doc', { limit: -1 }), /limit must be a non-negative integer/);
  assert.throws(() => s.search('Doc', { offset: 1.5 }), /offset must be a non-negative integer/);
  assert.equal(s.search('Doc', { limit: 5000 }).items.length, 1);
});
