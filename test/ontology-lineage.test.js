import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyLineage } from '../src/ontology/lineage.js';

test('OntologyLineage: records edges and performs impact analysis', () => {
  const registry = new OntologyRegistry();
  registry.registerObjectType({ name: 'Source', primaryKey: 'id', properties: { id: 'string', url: 'string' } });
  registry.registerObjectType({ name: 'Document', primaryKey: 'id', properties: { id: 'string', title: 'string' } });
  registry.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', text: 'string' } });

  const lineage = new OntologyLineage(registry);

  lineage.addEdge({
    source: 'Source:crt.sh',
    target: 'Document:doc-1',
    transformation: 'fetch_certificates',
    fields: ['url', 'title']
  });

  lineage.addEdge({
    source: 'Document:doc-1',
    target: 'Claim:claim-1',
    transformation: 'nlp_extraction',
    fields: ['text']
  });

  lineage.addEdge({
    source: 'Claim:claim-1',
    target: 'Metric:citation_coverage',
    transformation: 'aggregation'
  });

  const upstream = lineage.getUpstream('Claim:claim-1');
  assert.strictEqual(upstream.length, 1);
  assert.strictEqual(upstream[0].source, 'Document:doc-1');

  const impact = lineage.getImpact('Source:crt.sh');
  assert.strictEqual(impact.length, 3);
  assert.strictEqual(impact[0].target, 'Document:doc-1');
  assert.strictEqual(impact[1].target, 'Claim:claim-1');
  assert.strictEqual(impact[2].target, 'Metric:citation_coverage');
});

test('OntologyLineage: impact analysis terminates on cycles and unknown nodes', () => {
  const lineage = new OntologyLineage(new OntologyRegistry());
  lineage.addEdge({ source: 'A:1', target: 'B:1', transformation: 't1' });
  lineage.addEdge({ source: 'B:1', target: 'A:1', transformation: 't2' });
  assert.strictEqual(lineage.getImpact('A:1').length, 2);
  assert.deepStrictEqual(lineage.getImpact('Nope:1'), []);
  assert.deepStrictEqual(lineage.getImpact(''), []);
});

test('OntologyLineage: edges trim names, copy inputs and reject blank endpoints', () => {
  const lineage = new OntologyLineage(new OntologyRegistry());
  const fields = ['text'];
  const metadata = { note: 'x' };
  const rec = lineage.addEdge({ source: '  Source:s1 ', target: ' Claim:c1  ', fields, metadata });
  fields.push('mutated');
  metadata.note = 'changed';
  assert.strictEqual(rec.source, 'Source:s1');
  assert.strictEqual(rec.target, 'Claim:c1');
  assert.strictEqual(rec.transformation, 'direct');
  assert.deepStrictEqual(rec.fields, ['text']);
  assert.strictEqual(rec.metadata.note, 'x');
  assert.strictEqual(lineage.getUpstream('Claim:c1').length, 1);
  assert.deepStrictEqual(lineage.getUpstream(''), []);
  assert.throws(() => lineage.addEdge({ source: '   ', target: 'B:1' }), /source/);
  assert.throws(() => lineage.addEdge({ source: 'A:1', target: '  ' }), /target/);
  assert.throws(() => lineage.addEdge(null), /source/);
});

test('OntologyLineage: returned edges are copies; mutating them cannot corrupt the graph', () => {
  const lineage = new OntologyLineage(new OntologyRegistry());
  const added = lineage.addEdge({ source: 'A:1', target: 'B:1', fields: ['x'] });
  added.target = 'Z:9';
  added.fields.push('evil');
  lineage.getUpstream('B:1')[0].source = 'Q:1';
  lineage.getImpact('A:1')[0].metadata.k = 1;
  const again = lineage.getImpact('A:1');
  assert.strictEqual(again.length, 1);
  assert.strictEqual(again[0].target, 'B:1');
  assert.deepStrictEqual(again[0].fields, ['x']);
  assert.deepStrictEqual(again[0].metadata, {});
  assert.strictEqual(lineage.getUpstream('B:1')[0].source, 'A:1');
});

test('OntologyLineage: lookups trim node names and ignore non-string input', () => {
  const lineage = new OntologyLineage(new OntologyRegistry());
  lineage.addEdge({ source: 'A:1', target: 'B:1' });
  assert.strictEqual(lineage.getUpstream('  B:1 ').length, 1);
  assert.strictEqual(lineage.getImpact(' A:1  ').length, 1);
  assert.deepStrictEqual(lineage.getImpact('   '), []);
  assert.deepStrictEqual(lineage.getImpact(42), []);
  assert.deepStrictEqual(lineage.getUpstream({}), []);
});

test('OntologyLineage: impact analysis terminates on cyclic edges and unknown nodes', () => {
  const lineage = new OntologyLineage();
  lineage.addEdge({ source: 'A:1', target: 'B:1', transformation: 't1' });
  lineage.addEdge({ source: 'B:1', target: 'A:1', transformation: 't2' });
  const impact = lineage.getImpact('A:1');
  assert.ok(Array.isArray(impact) || typeof impact === 'object');
  assert.doesNotThrow(() => lineage.getImpact('Nope:9'));
  assert.doesNotThrow(() => lineage.getUpstream('Nope:9'));
});

test('OntologyLineage: diamond graph impact lists each edge exactly once', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'A', target: 'B' });
  l.addEdge({ source: 'A', target: 'C' });
  l.addEdge({ source: 'B', target: 'D' });
  l.addEdge({ source: 'C', target: 'D' });
  l.addEdge({ source: 'D', target: 'E' });
  const impact = l.getImpact('A');
  assert.equal(impact.length, 5);
  assert.deepEqual(impact.map(e => `${e.source}>${e.target}`).sort(), ['A>B', 'A>C', 'B>D', 'C>D', 'D>E']);
  assert.equal(l.getImpact('D').length, 1);
});

test('OntologyLineage: getProvenance returns transitive upstream edges once, cycle-safe', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'A', target: 'B' });
  l.addEdge({ source: 'A', target: 'C' });
  l.addEdge({ source: 'B', target: 'D' });
  l.addEdge({ source: 'C', target: 'D' });
  l.addEdge({ source: 'D', target: 'E' });
  l.addEdge({ source: 'E', target: 'A' });
  const prov = l.getProvenance('D');
  assert.equal(prov.length, 6);
  assert.deepEqual(l.getProvenance(' '), []);
  assert.deepEqual(l.getProvenance('Nope'), []);
  prov[0].source = 'X';
  assert.notEqual(l.getProvenance('D')[0].source, 'X');
});

test('OntologyLineage: getProvenance handles unknown/invalid nodes and keeps field metadata', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'raw', target: 'Claim', transformation: 'etl', fields: ['text'] });
  assert.deepStrictEqual(l.getProvenance('Nope'), []);
  assert.deepStrictEqual(l.getProvenance(''), []);
  assert.deepStrictEqual(l.getProvenance(42), []);
  const p = l.getProvenance('  Claim ');
  assert.strictEqual(p.length, 1);
  assert.deepStrictEqual(p[0].fields, ['text']);
  p[0].fields.push('x');
  assert.deepStrictEqual(l.getProvenance('Claim')[0].fields, ['text']);
});

test('OntologyLineage: field-level impact follows only edges carrying that field from the start node', () => {
  const l = new OntologyLineage();
  l.addEdge({ source: 'Document:d', target: 'Claim:c', fields: ['text'] });
  l.addEdge({ source: 'Document:d', target: 'Concept:k', fields: ['title'] });
  l.addEdge({ source: 'Document:d', target: 'Answer:a' });
  l.addEdge({ source: 'Claim:c', target: 'Answer:b', fields: ['other'] });
  const targets = (o) => l.getImpact('Document:d', o).map(e => e.target).sort();
  assert.deepStrictEqual(targets(), ['Answer:a', 'Answer:b', 'Claim:c', 'Concept:k']);
  assert.deepStrictEqual(targets({ field: 'text' }), ['Answer:a', 'Answer:b', 'Claim:c']);
  assert.deepStrictEqual(targets({ field: 'title' }), ['Answer:a', 'Concept:k']);
  assert.deepStrictEqual(targets({ field: '  ' }), targets());
  assert.deepStrictEqual(targets({ field: 'nope' }), ['Answer:a']);
});

test('OntologyLineage: field-level impact ignores blank field, filters only the first hop and survives cycles', () => {
  const registry = new OntologyRegistry();
  const lineage = new OntologyLineage(registry);
  lineage.addEdge({ source: 'A:1', target: 'B:1', fields: ['x'] });
  lineage.addEdge({ source: 'A:1', target: 'C:1', fields: ['y'] });
  lineage.addEdge({ source: 'B:1', target: 'D:1', fields: ['z'] });
  lineage.addEdge({ source: 'B:1', target: 'A:1', fields: ['x'] });
  // blank / non-string field means no field filter
  assert.strictEqual(lineage.getImpact('A:1', { field: '   ' }).length, 4);
  assert.strictEqual(lineage.getImpact('A:1', { field: 7 }).length, 4);
  // field x: first hop A->B only, then downstream hops are unrestricted (B->D, B->A, A->B revisit skipped, A->C not reached)
  const targets = lineage.getImpact('A:1', { field: 'x' }).map((e) => e.target).sort();
  assert.deepStrictEqual(targets, ['A:1', 'B:1', 'D:1']);
  assert.deepStrictEqual(lineage.getImpact('A:1', { field: 'nope' }), []);
});
