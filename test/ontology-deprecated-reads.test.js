import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

test('deprecated type: existing objects stay readable, searchable and deletable; writes refused', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string', label: 'string' } });
  const store = new OntologyStore(reg);
  store.upsertObject('Concept', { id: 'k1', label: 'a' });
  store.upsertObject('Concept', { id: 'k2', label: 'b' });
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string', label: 'string' }, deprecated: true });
  assert.equal(store.getObject('Concept', 'k1').label, 'a');
  assert.equal(store.search('Concept').total, 2);
  assert.throws(() => store.upsertObject('Concept', { id: 'k1', label: 'z' }), /deprecated/);
  assert.equal(store.getObject('Concept', 'k1').label, 'a');
  store.deleteObject('Concept', 'k2');
  assert.equal(store.search('Concept').total, 1);
});
