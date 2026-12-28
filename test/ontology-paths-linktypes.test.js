import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string' } });
  reg.registerLinkType({ name: 'related_to', sourceType: 'Concept', targetType: 'Concept' });
  reg.registerLinkType({ name: 'part_of', sourceType: 'Concept', targetType: 'Concept' });
  const s = new OntologyStore(reg);
  for (const id of ['a', 'b', 'c']) s.upsertObject('Concept', { id });
  s.addLink('related_to', 'a', 'b');
  s.addLink('part_of', 'b', 'c');
  s.addLink('part_of', 'a', 'c');
  return s;
}

test('paths: linkTypes restricts traversal to the named link types', () => {
  const s = build();
  const only = s.paths('Concept', 'a', 'Concept', 'c', { linkTypes: ['part_of'] });
  assert.equal(only.length, 1);
  assert.equal(only[0].length, 1);
  const rel = s.paths('Concept', 'a', 'Concept', 'c', { linkTypes: ['related_to'] });
  assert.deepStrictEqual(rel, []);
  assert.equal(s.paths('Concept', 'a', 'Concept', 'c').length, 2);
});

test('paths: maxPaths 0 returns nothing and unknown link types are rejected', () => {
  const s = build();
  assert.deepStrictEqual(s.paths('Concept', 'a', 'Concept', 'c', { maxPaths: 0 }), []);
  assert.throws(() => s.paths('Concept', 'a', 'Concept', 'c', { linkTypes: ['nope'] }), /Unknown link type/);
});
