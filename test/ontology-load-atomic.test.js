import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', text: 'string' } });
  const store = new OntologyStore(reg);
  store.upsertObject('Claim', { id: 'a', text: 'kept' });
  return store;
}

test('loadJSON is atomic: a failing snapshot leaves existing data untouched', () => {
  const store = build();
  const bad = { format: store.toJSON().format, objects: { Claim: [{ id: 'x', text: 'new' }, { id: 'y', text: 5 }] }, links: [] };
  assert.throws(() => store.loadJSON(bad));
  assert.equal(store.search('Claim').total, 1);
  assert.equal(store.getObject('Claim', 'a').text, 'kept');
  assert.equal(store.getObject('Claim', 'x'), undefined);
});
