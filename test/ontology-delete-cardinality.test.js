import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', text: 'string' } });
  reg.registerObjectType({ name: 'Source', primaryKey: 'id', properties: { id: 'string', url: 'string' } });
  reg.registerLinkType({ name: 'primary_source', sourceType: 'Claim', targetType: 'Source', cardinality: 'many-to-one' });
  return { reg, store: new OntologyStore(reg) };
}

test('deleting a linked object frees its cardinality slot and the deletion survives a round-trip', () => {
  const { reg, store } = build();
  store.upsertObject('Claim', { id: 'c1', text: 'a' });
  store.upsertObject('Source', { id: 's1', url: 'u1' });
  store.upsertObject('Source', { id: 's2', url: 'u2' });
  store.addLink('primary_source', 'c1', 's1');
  // many-to-one: a claim has at most one primary source.
  assert.throws(() => store.addLink('primary_source', 'c1', 's2'), /ardinality/);

  assert.strictEqual(store.deleteObject('Source', 's1'), true);
  assert.strictEqual(store.deleteObject('Source', 's1'), false);
  store.addLink('primary_source', 'c1', 's2');

  const loaded = new OntologyStore(reg).loadJSON(JSON.parse(JSON.stringify(store.toJSON())));
  assert.deepStrictEqual(loaded.toJSON(), store.toJSON());
  assert.strictEqual(loaded.getObject('Source', 's1'), null);
  assert.throws(() => loaded.addLink('primary_source', 'c1', 's1'), /./);
});
