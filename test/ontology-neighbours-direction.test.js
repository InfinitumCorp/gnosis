import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function setup() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string' } });
  reg.registerLinkType({ name: 'related_to', sourceType: 'Concept', targetType: 'Concept' });
  const s = new OntologyStore(reg);
  for (const id of ['a', 'b', 'c']) s.upsertObject('Concept', { id });
  s.addLink('related_to', 'a', 'b');
  s.addLink('related_to', 'c', 'a');
  return s;
}

test('neighbours: direction out/in/both returns the right sides', () => {
  const s = setup();
  const ids = (d) => s.neighbours('Concept', 'a', { direction: d }).map((n) => n.id ?? n.key ?? n.properties?.id).sort();
  assert.equal(s.neighbours('Concept', 'a', { direction: 'out' }).length, 1);
  assert.equal(s.neighbours('Concept', 'a', { direction: 'in' }).length, 1);
  assert.equal(s.neighbours('Concept', 'a').length, 2);
  assert.notDeepStrictEqual(ids('out'), ids('in'));
});

test('neighbours: invalid direction, unknown link type and missing object throw', () => {
  const s = setup();
  assert.throws(() => s.neighbours('Concept', 'a', { direction: 'sideways' }), /Invalid direction/);
  assert.throws(() => s.neighbours('Concept', 'a', { linkType: 'nope' }), /Unknown link type/);
  assert.throws(() => s.neighbours('Concept', 'zzz'), /does not exist/);
});
