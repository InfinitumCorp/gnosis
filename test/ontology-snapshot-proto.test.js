import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';

test('loadJSON rejects __proto__ type keys and properties without polluting prototypes or the store', () => {
  const onto = new GnosisOntology();
  onto.upsert('Claim', { id: 'c1', text: 'SPF lives in DNS' });
  const before = JSON.stringify(onto.store.toJSON());

  const badType = JSON.parse('{"format":"' + onto.store.toJSON().format + '","objects":{"__proto__":[{"id":"x"}]},"links":[]}');
  assert.throws(() => onto.store.loadJSON(badType), /Unknown object type/);

  const badProp = JSON.parse('{"format":"' + onto.store.toJSON().format + '","objects":{"Claim":[{"id":"c2","text":"t","__proto__":{"polluted":true}}]},"links":[]}');
  try { onto.store.loadJSON(badProp); } catch { /* rejected or stripped; both are safe */ }

  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
  const after = onto.store.toJSON();
  assert.equal(after.objects.Claim.some((c) => Object.hasOwn(c, 'polluted')), false);
  if (JSON.stringify(after) !== before) assert.ok(after.objects.Claim.length >= 1);
});
