import test from 'node:test';
import assert from 'node:assert';
import { OntologyLineage } from '../src/ontology/lineage.js';

test('lineage: cyclic graphs terminate for impact and provenance', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'A', target: 'B' });
  l.addEdge({ source: 'B', target: 'C' });
  l.addEdge({ source: 'C', target: 'A' });
  assert.strictEqual(l.getImpact('A').length, 3);
  assert.strictEqual(l.getProvenance('A').length, 3);
});

test('lineage: field-level impact filters only the first hop; returned edges are copies', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'Claim:1', target: 'M:x', fields: ['text'] });
  l.addEdge({ source: 'Claim:1', target: 'M:y', fields: ['status'] });
  l.addEdge({ source: 'M:x', target: 'Agent:z', fields: ['other'] });
  const hit = l.getImpact('Claim:1', { field: 'text' });
  assert.deepStrictEqual(hit.map(e => e.target).sort(), ['Agent:z', 'M:x']);
  hit[0].fields.push('mutated');
  assert.ok(!l.getImpact('Claim:1', { field: 'text' })[0].fields.includes('mutated'));
  assert.deepStrictEqual(l.getImpact(''), []);
  assert.throws(() => l.addEdge({ source: ' ', target: 'B' }));
});
