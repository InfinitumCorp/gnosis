import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function chain(n) {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string' } });
  reg.registerLinkType({ name: 'related_to', sourceType: 'Concept', targetType: 'Concept' });
  const s = new OntologyStore(reg);
  for (let i = 0; i < n; i++) s.upsertObject('Concept', { id: `k${i}` });
  for (let i = 0; i < n - 1; i++) s.addLink('related_to', `k${i}`, `k${i + 1}`);
  return s;
}

test('paths: maxDepth is capped at 6 hops regardless of request', () => {
  const s = chain(10);
  const ok = s.paths('Concept', 'k0', 'Concept', 'k6', { maxDepth: 99 });
  assert.equal(ok.length, 1);
  assert.equal(ok[0].length, 6);
  assert.deepStrictEqual(s.paths('Concept', 'k0', 'Concept', 'k9', { maxDepth: 99 }), []);
});

test('paths: shortest first and maxPaths limits results', () => {
  const s = chain(4);
  s.addLink('related_to', 'k0', 'k3');
  const all = s.paths('Concept', 'k0', 'Concept', 'k3', { maxDepth: 4 });
  assert.deepStrictEqual(all.map((p) => p.length), [1, 3]);
  assert.equal(s.paths('Concept', 'k0', 'Concept', 'k3', { maxPaths: 1 }).length, 1);
});

test('paths: cycles never revisit a node and still terminate', () => {
  const s = chain(4);
  s.addLink('related_to', 'k3', 'k0');
  s.addLink('related_to', 'k1', 'k0');
  const found = s.paths('Concept', 'k0', 'Concept', 'k3', { maxDepth: 6 });
  assert.ok(found.length >= 1);
  for (const p of found) assert.equal(new Set(p.nodes).size, p.nodes.length, 'no node repeated in a path');
  assert.ok(found[0].length <= found[found.length - 1].length);
});
