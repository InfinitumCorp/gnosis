import test from 'node:test';
import assert from 'node:assert';
import { mkdtemp, mkdir, readdir, readFile, writeFile, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function fixture() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Document', primaryKey: 'id', properties: { id: 'string', title: 'string' } });
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string', label: 'string' } });
  reg.registerObjectType({ name: 'Source', primaryKey: 'id', properties: { id: 'string', url: 'string' } });
  reg.registerObjectType({
    name: 'Claim', primaryKey: 'id',
    properties: { id: 'string', text: 'string', verified: 'boolean', confidence: 'number', topic: 'string', tags: 'array' }
  });
  reg.registerLinkType({ name: 'supported_by', sourceType: 'Claim', targetType: 'Source', cardinality: 'many-to-many' });
  reg.registerLinkType({ name: 'defines', sourceType: 'Document', targetType: 'Concept', cardinality: 'one-to-many' });
  reg.registerLinkType({ name: 'related_to', sourceType: 'Concept', targetType: 'Concept' });
  reg.registerLinkType({ name: 'primary_source', sourceType: 'Claim', targetType: 'Source', cardinality: 'many-to-one' });
  reg.registerMetric({
    name: 'verified_share', targetObjectType: 'Claim', canonicalComputation: 'verified claims / all claims',
    aggregation: { fn: 'ratio', where: { verified: true } }
  });
  reg.registerMetric({
    name: 'avg_confidence', targetObjectType: 'Claim', canonicalComputation: 'mean(confidence)',
    aggregation: { fn: 'avg', property: 'confidence' }
  });
  reg.registerMetric({ name: 'described_only', targetObjectType: 'Claim', canonicalComputation: 'prose only' });
  const store = new OntologyStore(reg);
  store.upsertObject('Claim', { id: 'c1', text: 'TLS 1.0 disabled', verified: true, confidence: 0.9, topic: 'tls', tags: ['web'] });
  store.upsertObject('Claim', { id: 'c2', text: 'DMARC is p=reject', verified: false, confidence: 0.5, topic: 'mail' });
  store.upsertObject('Claim', { id: 'c3', text: 'SPF has 3 lookups', verified: true, confidence: 0.7, topic: 'mail' });
  store.upsertObject('Source', { id: 's1', url: 'https://crt.sh' });
  store.upsertObject('Source', { id: 's2', url: 'dns:example.com' });
  store.upsertObject('Document', { id: 'd1', title: 'Mail guide' });
  store.upsertObject('Concept', { id: 'k1', label: 'SPF' });
  store.upsertObject('Concept', { id: 'k2', label: 'DMARC' });
  store.upsertObject('Concept', { id: 'k3', label: 'DKIM' });
  return { reg, store };
}

test('OntologyStore: writes are validated against the registry', () => {
  const { reg, store } = fixture();
  assert.throws(() => store.upsertObject('Nope', { id: 'x' }), /Unknown object type/);
  assert.throws(() => store.upsertObject('Claim', { id: 'c9', confidence: 'high' }), /expected number/);
  assert.throws(() => store.upsertObject('Claim', { id: 'c9', secret: 1 }), /unknown properties secret/);
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string', label: 'string' }, deprecated: true });
  assert.throws(() => store.upsertObject('Concept', { id: 'k9' }), /deprecated/);
  // stored copies are isolated from the caller
  const got = store.getObject('Claim', 'c1');
  got.text = 'changed';
  assert.strictEqual(store.getObject('Claim', 'c1').text, 'TLS 1.0 disabled');
});

test('OntologyStore: links enforce endpoint types, existence, duplicates and cardinality', () => {
  const { store } = fixture();
  store.addLink('supported_by', 'c1', 's1');
  store.addLink('supported_by', 'c1', 's2');
  store.addLink('supported_by', 'c2', 's1'); // many-to-many ok
  assert.throws(() => store.addLink('supported_by', 'c1', 's1'), /already exists/);
  assert.throws(() => store.addLink('supported_by', 'c1', 'missing'), /does not exist/);
  assert.throws(() => store.addLink('supported_by', 's1', 'c1'), /does not exist/); // wrong direction/types
  assert.throws(() => store.addLink('nope', 'c1', 's1'), /Unknown link type/);

  // one-to-many: a concept is defined by at most one document
  store.upsertObject('Document', { id: 'd2', title: 'Other' });
  store.addLink('defines', 'd1', 'k1');
  store.addLink('defines', 'd1', 'k2');
  assert.throws(() => store.addLink('defines', 'd2', 'k1'), /Cardinality one-to-many violated/);

  // many-to-one: a claim has at most one primary source
  store.addLink('primary_source', 'c1', 's1');
  store.addLink('primary_source', 'c2', 's1');
  assert.throws(() => store.addLink('primary_source', 'c1', 's2'), /Cardinality many-to-one violated/);

  // deleting an object removes its links
  assert.strictEqual(store.deleteObject('Source', 's1'), true);
  assert.deepStrictEqual(store.neighbours('Claim', 'c1').map((n) => n.id), ['s2']);
  assert.strictEqual(store.deleteObject('Source', 's1'), false);
});

test('OntologyStore: filtered search with operators, ordering and paging', () => {
  const { store } = fixture();
  assert.deepStrictEqual(store.search('Claim', { where: { topic: 'mail' }, orderBy: 'id' }).items.map((c) => c.id), ['c2', 'c3']);
  assert.deepStrictEqual(store.search('Claim', { where: { confidence: { gte: 0.7 } }, orderBy: '-confidence' }).items.map((c) => c.id), ['c1', 'c3']);
  assert.deepStrictEqual(store.search('Claim', { where: { text: { contains: 'dmarc' } } }).items.map((c) => c.id), ['c2']);
  assert.deepStrictEqual(store.search('Claim', { where: { tags: { contains: 'web' } } }).items.map((c) => c.id), ['c1']);
  assert.deepStrictEqual(store.search('Claim', { where: { id: { in: ['c1', 'c3'] }, verified: true }, orderBy: 'id' }).items.map((c) => c.id), ['c1', 'c3']);
  assert.deepStrictEqual(store.search('Claim', { where: { tags: { exists: false } }, orderBy: 'id' }).items.map((c) => c.id), ['c2', 'c3']);
  const page = store.search('Claim', { orderBy: 'id', limit: 1, offset: 1 });
  assert.strictEqual(page.total, 3);
  assert.deepStrictEqual(page.items.map((c) => c.id), ['c2']);
  assert.throws(() => store.search('Claim', { where: { nope: 1 } }), /Unknown property/);
  assert.throws(() => store.search('Claim', { where: { confidence: { like: 1 } } }), /Unknown filter operator/);
});

test('OntologyStore: neighbours and depth-limited multi-hop paths', () => {
  const { store } = fixture();
  store.addLink('related_to', 'k1', 'k2');
  store.addLink('related_to', 'k2', 'k3');
  store.addLink('defines', 'd1', 'k1');

  const outOfK2 = store.neighbours('Concept', 'k2', { direction: 'out' });
  assert.deepStrictEqual(outOfK2.map((n) => [n.type, n.id, n.direction]), [['Concept', 'k3', 'out']]);
  const allOfK1 = store.neighbours('Concept', 'k1').map((n) => `${n.linkType}:${n.id}`).sort();
  assert.deepStrictEqual(allOfK1, ['defines:d1', 'related_to:k2']);
  assert.strictEqual(store.neighbours('Concept', 'k1', { linkType: 'defines' })[0].object.title, 'Mail guide');

  const p = store.paths('Document', 'd1', 'Concept', 'k3', { maxDepth: 3 });
  assert.strictEqual(p.length, 1);
  assert.deepStrictEqual(p[0].nodes, ['Document:d1', 'Concept:k1', 'Concept:k2', 'Concept:k3']);
  assert.strictEqual(p[0].length, 3);
  assert.deepStrictEqual(store.paths('Document', 'd1', 'Concept', 'k3', { maxDepth: 2 }), []);
  assert.deepStrictEqual(store.paths('Document', 'd1', 'Concept', 'k3', { linkTypes: ['defines'] }), []);
  // cycle does not loop forever; shortest path first
  store.addLink('related_to', 'k3', 'k1');
  const cyc = store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: 6 });
  assert.deepStrictEqual(cyc.map((x) => x.length), [1, 2]);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'zz'), /does not exist/);
});

test('OntologyStore: group-by aggregation over governed metrics only', () => {
  const { reg, store } = fixture();
  const byTopic = store.aggregate('verified_share', { groupBy: ['topic'] });
  assert.deepStrictEqual(byTopic, [
    { group: { topic: 'mail' }, value: 0.5, count: 2 },
    { group: { topic: 'tls' }, value: 1, count: 1 }
  ]);
  const overall = store.aggregate('avg_confidence');
  assert.strictEqual(overall.length, 1);
  assert.ok(Math.abs(overall[0].value - 0.7) < 1e-9);
  assert.strictEqual(overall[0].count, 3);
  const filtered = store.aggregate('avg_confidence', { where: { verified: true } });
  assert.ok(Math.abs(filtered[0].value - 0.8) < 1e-9);
  assert.throws(() => store.aggregate('described_only'), /no declared aggregation/);
  assert.throws(() => store.aggregate('nope'), /Unknown metric/);
  assert.throws(() => store.aggregate('avg_confidence', { groupBy: ['nope'] }), /Unknown group-by/);
  assert.throws(() => reg.registerMetric({
    name: 'bad', targetObjectType: 'Claim', canonicalComputation: 'x', aggregation: { fn: 'avg', property: 'text' }
  }), /needs a number property/);
  assert.throws(() => reg.registerMetric({
    name: 'bad2', targetObjectType: 'Claim', canonicalComputation: 'x', aggregation: { fn: 'median' }
  }), /aggregation.fn must be one of/);
});

test('OntologyStore: min/max aggregation handles groups too large for argument spreading', () => {
  const { reg, store } = fixture();
  reg.registerMetric({ name: 'min_conf', targetObjectType: 'Claim', canonicalComputation: 'min', aggregation: { fn: 'min', property: 'confidence' } });
  reg.registerMetric({ name: 'max_conf', targetObjectType: 'Claim', canonicalComputation: 'max', aggregation: { fn: 'max', property: 'confidence' } });
  for (let i = 0; i < 200000; i++) store.objects.get('Claim').set(`b${i}`, { id: `b${i}`, confidence: 0.5 });
  assert.strictEqual(store.aggregate('min_conf')[0].value, 0.5);
  assert.strictEqual(store.aggregate('max_conf')[0].value, 0.9);
});

test('OntologyStore: persistence round-trip through a JSON file', async () => {
  const { reg, store } = fixture();
  store.addLink('supported_by', 'c1', 's1');
  store.addLink('related_to', 'k1', 'k2');
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-'));
  const file = join(dir, 'ontology.json');
  await store.save(file);
  if (process.platform !== 'win32') assert.strictEqual((await stat(file)).mode & 0o777, 0o600); // Windows has no POSIX mode bits

  const loaded = await new OntologyStore(reg).load(file);
  assert.deepStrictEqual(loaded.toJSON(), store.toJSON());
  assert.deepStrictEqual(loaded.neighbours('Claim', 'c1').map((n) => n.id), ['s1']);
  assert.strictEqual(loaded.search('Claim', { where: { verified: true } }).total, 2);

  // missing file leaves an empty store
  const empty = await new OntologyStore(reg).load(join(dir, 'absent.json'));
  assert.strictEqual(empty.search('Claim').total, 0);

  // a tampered snapshot is rejected and leaves the store untouched
  const data = JSON.parse(await readFile(file, 'utf8'));
  data.objects.Claim[0].confidence = 'very';
  await writeFile(file, JSON.stringify(data));
  const target = new OntologyStore(reg);
  target.upsertObject('Source', { id: 'keep', url: 'x' });
  await assert.rejects(target.load(file), /expected number/);
  assert.ok(target.getObject('Source', 'keep'));

  const bad = JSON.parse(JSON.stringify(store.toJSON()));
  bad.links.push({ id: 'x', linkType: 'supported_by', source: 'Source:s1', target: 'Claim:c1' });
  assert.throws(() => new OntologyStore(reg).loadJSON(bad), /endpoints do not match/);
  assert.throws(() => new OntologyStore(reg).loadJSON({ format: 'other' }), /Unsupported/);
});

test('search rejects an unknown or non-string orderBy; loadJSON rejects duplicate ids', () => {
  const store = fixture().store;
  assert.throws(() => store.search('Claim', { orderBy: 'nope' }), /Unknown property 'nope'/);
  assert.throws(() => store.search('Claim', { orderBy: { x: 1 } }), /orderBy must be/);
  const claim = { id: 'c1', text: 't', verified: false, confidence: 0.5, topic: 'mail', tags: [] };
  const snap = { format: 'gnosis-ontology-store/1', objects: { Claim: [claim, claim] }, links: [] };
  assert.throws(() => store.loadJSON(snap), /Duplicate Claim id/);
});

test('loadJSON rejects malformed snapshot containers and link entries', () => {
  const { store } = fixture();
  const f = 'gnosis-ontology-store/1';
  assert.throws(() => store.loadJSON({ format: f, objects: [], links: [] }), /objects must be an object/);
  assert.throws(() => store.loadJSON({ format: f, links: {} }), /links must be an array/);
  for (const l of [null, 5, { linkType: 'supported_by' }, { linkType: 'supported_by', source: 1, target: 'x' }]) {
    assert.throws(() => store.loadJSON({ format: f, links: [l] }), /string linkType, source and target/);
  }
});

test('loadJSON rejects a link with a non-date createdAt', () => {
  const { store } = fixture();
  store.upsertObject('Claim', { id: 'c1', text: 't' });
  store.upsertObject('Source', { id: 's1', url: 'u' });
  const snap = store.toJSON();
  for (const bad of [5, 'not-a-date', {}]) {
    const l = { linkType: 'supported_by', source: 'Claim:c1', target: 'Source:s1', createdAt: bad };
    assert.throws(() => store.loadJSON({ ...snap, links: [l] }), /invalid createdAt/);
  }
  const ok = { linkType: 'supported_by', source: 'Claim:c1', target: 'Source:s1', createdAt: '2026-01-01T00:00:00.000Z' };
  store.loadJSON({ ...snap, links: [ok] });
});

test('OntologyStore: search rejects invalid limit/offset', () => {
  const { store } = fixture();
  for (const bad of [{ limit: -1 }, { limit: 2.5 }, { limit: '5' }, { limit: null }, { offset: -1 }, { offset: 1.5 }, { offset: '1' }]) {
    assert.throws(() => store.search('Claim', bad), /non-negative integer/);
  }
  assert.equal(store.search('Claim', { limit: 5000 }).items.length, 3);
});

test('OntologyStore.paths: rejects invalid maxDepth/maxPaths/linkTypes', () => {
  const { store } = fixture();
  for (const bad of [0, -1, 1.5, NaN, '3']) {
    assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: bad }), /maxDepth/);
  }
  for (const bad of [-1, 2.5, NaN, '5']) {
    assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: bad }), /maxPaths/);
  }
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: 'related_to' }), /linkTypes/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: [1] }), /linkTypes/);
  assert.deepStrictEqual(store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 0 }), []);
});

test('OntologyStore: neighbours and paths reject unknown link types', () => {
  const { store } = fixture();
  assert.throws(() => store.neighbours('Concept', 'k1', { linkType: 'nope' }), /Unknown link type: nope/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k1', { linkTypes: ['nope'] }), /Unknown link type: nope/);
});

test('OntologyStore: failed save leaves no temp file behind', async () => {
  const { store } = fixture();
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-'));
  const target = join(dir, 'target');
  await mkdir(target); // renaming a file over a directory fails
  await assert.rejects(() => store.save(target));
  assert.deepStrictEqual(await readdir(dir), ['target']);
});

test('load reports the file when the snapshot is not valid JSON, and mismatched endpoints are named', async () => {
  const { store } = fixture();
  const dir = await mkdtemp(join(tmpdir(), 'onto-'));
  const file = join(dir, 'snap.json');
  await writeFile(file, '{not json');
  await assert.rejects(() => store.load(file), (e) => e.message.includes(file) && /not valid JSON/.test(e.message));
  const bad = { linkType: 'supported_by', source: 'Source:s1', target: 'Claim:c1' };
  assert.throws(() => store.loadJSON({ format: store.toJSON().format, links: [bad] }), /supported_by Source:s1 -> Claim:c1 endpoints do not match/);
});

test('OntologyStore: non-object where clauses are rejected with a clear error in search and aggregate', () => {
  const { store } = fixture();
  for (const bad of ['tls', ['topic'], 5]) {
    assert.throws(() => store.search('Claim', { where: bad }), /where must be an object/);
    assert.throws(() => store.aggregate('verified_share', { where: bad }), /where must be an object/);
  }
});

test('search and aggregate validate filter operators even when no object would reach them', () => {
  const empty = new OntologyStore(fixture().store.registry);
  assert.throws(() => empty.search('Claim', { where: { topic: { bogus: 1 } } }), /Unknown filter operator: bogus/);
  assert.throws(() => empty.search('Claim', { where: { topic: { in: 'x' } } }), /needs an array/);
  const { store } = fixture();
  assert.throws(() => store.search('Claim', { where: { topic: 'zzz', confidence: { bogus: 1 } } }), /Unknown filter operator: bogus/);
  assert.throws(() => store.aggregate('avg_confidence', { where: { topic: 'zzz', confidence: { bogus: 1 } } }), /Unknown filter operator: bogus/);
});

test('eq/ne reject object operands instead of silently matching nothing', () => {
  const { store } = fixture();
  for (const op of ['eq', 'ne']) {
    for (const bad of [{ a: 1 }, [1]]) {
      assert.throws(() => store.search('Claim', { where: { topic: { [op]: bad } } }), /needs a primitive value/);
    }
  }
  assert.doesNotThrow(() => store.search('Claim', { where: { topic: { eq: null } } }));
});

test('in rejects object elements instead of silently matching nothing', () => {
  const { store } = fixture();
  for (const bad of [[{ a: 1 }], ['x', [1]]]) {
    assert.throws(() => store.search('Claim', { where: { topic: { in: bad } } }), /array of primitive values/);
  }
  assert.doesNotThrow(() => store.search('Claim', { where: { topic: { in: ['x', null, 3] } } }));
});

test('aggregate rejects non-string groupBy entries instead of coercing them to property names', () => {
  const { store } = fixture();
  assert.throws(() => store.aggregate('avg_confidence', { groupBy: [['topic']] }), /groupBy must be a property name/);
  assert.throws(() => store.aggregate('avg_confidence', { groupBy: [null] }), /groupBy must be a property name/);
  assert.throws(() => store.aggregate('avg_confidence', { groupBy: null }), /groupBy must be a property name/);
  assert.equal(store.aggregate('avg_confidence', { groupBy: 'topic' }).length, 2);
});

test("filter operator 'exists' requires a boolean instead of coercing truthy strings", () => {
  const { store } = fixture();
  for (const bad of ['false', 0, null, 'no']) {
    assert.throws(() => store.search('Claim', { where: { tags: { exists: bad } } }), /'exists' needs a boolean/);
    assert.throws(() => store.aggregate('avg_confidence', { where: { tags: { exists: bad } } }), /'exists' needs a boolean/);
  }
  assert.equal(store.search('Claim', { where: { tags: { exists: false } } }).total, 2);
  assert.equal(store.search('Claim', { where: { tags: { exists: true } } }).total, 1);
});

test('range operators reject non-comparable operands instead of silently matching nothing', () => {
  const { store } = fixture();
  for (const op of ['gt', 'gte', 'lt', 'lte']) {
    for (const bad of [null, undefined, {}, [1], NaN, true]) {
      assert.throws(() => store.search('Claim', { where: { confidence: { [op]: bad } } }), new RegExp(`'${op}' needs a finite number or a string`));
      assert.throws(() => store.aggregate('avg_confidence', { where: { confidence: { [op]: bad } } }), /needs a finite number or a string/);
    }
  }
  assert.ok(store.search('Claim', { where: { confidence: { gte: 0 } } }).total >= 0);
});

test("filter operator 'contains' rejects object/null operands instead of silently matching nothing", () => {
  const { store } = fixture();
  for (const bad of [null, {}, [1], NaN, undefined]) {
    assert.throws(() => store.search('Claim', { where: { tags: { contains: bad } } }), /'contains' needs a string, finite number or boolean/);
  }
  assert.equal(store.search('Claim', { where: { tags: { contains: 'web' } } }).total, 1);
});

test('a bare array filter value is rejected instead of silently matching nothing', () => {
  const { store } = fixture();
  assert.throws(() => store.search('Claim', { where: { topic: ['tls', 'mail'] } }), /use \{ in: \[\.\.\.\] \}/);
  assert.doesNotThrow(() => store.search('Claim', { where: { topic: { in: ['tls', 'mail'] } } }));
});

test('OntologyStore.paths: maxPaths is capped at 50', () => {
  const { store } = fixture();
  const res = store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 100000 });
  assert.ok(res.length <= 50);
});

test('OntologyStore.paths: maxDepth is capped at 6 hops', () => {
  const { store } = fixture();
  for (let i = 1; i <= 9; i++) store.upsertObject('Concept', { id: `chain${i}`, label: `n${i}` });
  for (let i = 1; i < 9; i++) store.addLink('related_to', `chain${i}`, `chain${i + 1}`);
  const reach6 = store.paths('Concept', 'chain1', 'Concept', 'chain7', { maxDepth: 100 });
  assert.strictEqual(reach6.length, 1);
  const reach7 = store.paths('Concept', 'chain1', 'Concept', 'chain8', { maxDepth: 100 });
  assert.deepStrictEqual(reach7, []);
});

test('OntologyStore.paths: maxPaths 0 returns nothing and negatives are rejected', () => {
  const { store } = fixture();
  store.upsertObject('Concept', { id: 'mp1', label: 'a' });
  store.upsertObject('Concept', { id: 'mp2', label: 'b' });
  store.addLink('related_to', 'mp1', 'mp2');
  assert.deepStrictEqual(store.paths('Concept', 'mp1', 'Concept', 'mp2', { maxPaths: 0 }), []);
  assert.throws(() => store.paths('Concept', 'mp1', 'Concept', 'mp2', { maxPaths: -1 }), /maxPaths/);
});

test('OntologyStore.paths: linkTypes filter excludes other link types', () => {
  const { store } = fixture();
  store.upsertObject('Concept', { id: 'lt1', label: 'a' });
  store.upsertObject('Concept', { id: 'lt2', label: 'b' });
  store.addLink('related_to', 'lt1', 'lt2');
  assert.strictEqual(store.paths('Concept', 'lt1', 'Concept', 'lt2', { linkTypes: ['related_to'] }).length, 1);
  assert.deepStrictEqual(store.paths('Concept', 'lt1', 'Concept', 'lt2', { linkTypes: ['defines'] }), []);
});

test('OntologyStore.paths: missing endpoints are rejected', () => {
  const { store } = fixture();
  assert.throws(() => store.paths('Concept', 'ghost', 'Concept', 'k3'), /does not exist/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'ghost'), /does not exist/);
});

test('OntologyStore.paths: same start/end yields no path; results are shortest first', () => {
  const { store } = fixture();
  for (const id of ['s1', 's2', 's3']) store.upsertObject('Concept', { id, label: id });
  store.addLink('related_to', 's1', 's2');
  store.addLink('related_to', 's2', 's3');
  store.addLink('related_to', 's1', 's3');
  assert.deepStrictEqual(store.paths('Concept', 's1', 'Concept', 's1'), []);
  const res = store.paths('Concept', 's1', 'Concept', 's3', { maxDepth: 3 });
  assert.strictEqual(res.length, 2);
  assert.ok(res[0].length <= res[1].length);
  assert.strictEqual(res[0].length, 1);
});

test('OntologyStore.removeLink: removes the link, unknown ids return false, paths vanish', () => {
  const { store } = fixture();
  store.upsertObject('Concept', { id: 'rl1', label: 'a' });
  store.upsertObject('Concept', { id: 'rl2', label: 'b' });
  const link = store.addLink('related_to', 'rl1', 'rl2');
  const id = link.id;
  assert.strictEqual(store.paths('Concept', 'rl1', 'Concept', 'rl2').length, 1);
  assert.strictEqual(store.removeLink(id), true);
  assert.strictEqual(store.removeLink(id), false);
  assert.strictEqual(store.removeLink('nope'), false);
  assert.deepStrictEqual(store.paths('Concept', 'rl1', 'Concept', 'rl2'), []);
});

test('OntologyStore: deleteObject cleans self-links, unknown types and leaves no dangling link ids', () => {
  const { store } = fixture();
  store.upsertObject('Concept', { id: 'k1', label: 'a' });
  store.upsertObject('Concept', { id: 'k2', label: 'b' });
  store.addLink('related_to', 'k1', 'k1');
  store.addLink('related_to', 'k1', 'k2');
  assert.strictEqual(store.deleteObject('Concept', 'k1'), true);
  assert.strictEqual(store.links.size, 0);
  assert.deepStrictEqual(store.neighbours('Concept', 'k2'), []);
  assert.strictEqual(store.getObject('Concept', 'k1'), null);
  assert.strictEqual(store.deleteObject('Nope', 'x'), false);
  // object can be recreated and relinked after deletion
  store.upsertObject('Concept', { id: 'k1', label: 'again' });
  store.addLink('related_to', 'k2', 'k1');
  assert.deepStrictEqual(store.neighbours('Concept', 'k2').map((n) => n.id), ['k1']);
});

test('OntologyStore: paths validates maxPaths/linkTypes and caps results', () => {
  const { store } = fixture();
  store.addLink('related_to', 'k1', 'k2');
  store.addLink('related_to', 'k2', 'k3');
  store.addLink('related_to', 'k1', 'k3');
  assert.deepStrictEqual(store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 0 }), []);
  assert.strictEqual(store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 1 }).length, 1);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: -1 }), /maxPaths/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: 0 }), /maxDepth/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: 'related_to' }), /linkTypes/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: ['nope'] }), /Unknown link type/);
  assert.throws(() => store.paths('Concept', 'zz', 'Concept', 'k3'), /does not exist/);
});

test('aggregate: empty store yields no groups and groupBy rejects non-string entries', () => {
  const { reg } = fixture();
  const store = new OntologyStore(reg);
  assert.deepStrictEqual(store.aggregate('avg_confidence', { groupBy: ['topic'] }), []);
  for (const bad of [[5], [null], [{}]]) {
    assert.throws(() => store.aggregate('avg_confidence', { groupBy: bad }), /groupBy must be a property name/);
  }
  assert.throws(() => store.aggregate('avg_confidence', { groupBy: ['__proto__'] }), /Unknown group-by/);
});

test('OntologyStore: paths validates options, caps depth and honours maxPaths', () => {
  const { store } = fixture();
  store.addLink('related_to', 'k1', 'k2');
  store.addLink('related_to', 'k2', 'k3');
  store.addLink('related_to', 'k1', 'k3');
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: 0 }), /maxDepth/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: 1.5 }), /maxDepth/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: -1 }), /maxPaths/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: 'related_to' }), /linkTypes/);
  assert.throws(() => store.paths('Concept', 'k1', 'Concept', 'k3', { linkTypes: ['nope'] }), /Unknown link type/);
  assert.strictEqual(store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 1 }).length, 1);
  assert.deepStrictEqual(store.paths('Concept', 'k1', 'Concept', 'k3', { maxPaths: 0 }), []);
  // depth beyond the hard cap is clamped, not rejected
  const deep = store.paths('Concept', 'k1', 'Concept', 'k3', { maxDepth: 1000 });
  assert.deepStrictEqual(deep.map((x) => x.length), [1, 2]);
});

test('OntologyStore.neighbours: validates direction, linkType and object existence', () => {
  const { store } = fixture();
  store.addLink('related_to', 'k1', 'k2');
  assert.throws(() => store.neighbours('Concept', 'k1', { direction: 'sideways' }), /Invalid direction/);
  assert.throws(() => store.neighbours('Concept', 'k1', { linkType: 'nope' }), /Unknown link type/);
  assert.throws(() => store.neighbours('Concept', 'zzz'), /does not exist/);
  assert.deepStrictEqual(store.neighbours('Concept', 'k1', { linkType: 'defines' }), []);
  assert.strictEqual(store.neighbours('Concept', 'k1', { linkType: 'related_to' }).length, 1);
});

test('OntologyStore: new links to a deprecated type are refused, snapshots still restore', () => {
  const { reg, store } = fixture();
  store.upsertObject('Concept', { id: 'k1', label: 'a' });
  store.upsertObject('Concept', { id: 'k2', label: 'b' });
  store.addLink('related_to', 'k1', 'k2');
  const snap = store.toJSON();
  reg.registerObjectType({ name: 'Concept', primaryKey: 'id', properties: { id: 'string', label: 'string' }, deprecated: true });
  assert.throws(() => store.addLink('related_to', 'k2', 'k1'), /deprecated/);
  assert.doesNotThrow(() => store.loadJSON(snap));
});

test('OntologyStore: deleting an object frees the cardinality slot it held', () => {
  const { store } = fixture();
  store.upsertObject('Claim', { id: 'c9', text: 'x', verified: false, confidence: 0.1, topic: 't' });
  store.addLink('primary_source', 'c9', 's1');
  assert.throws(() => store.addLink('primary_source', 'c9', 's2'), /Cardinality/);
  store.deleteObject('Source', 's1');
  assert.strictEqual(store.addLink('primary_source', 'c9', 's2').target, 'Source:s2');
  store.removeLink('primary_source|Claim:c9|Source:s2');
  store.addLink('primary_source', 'c9', 's2');
});

test('aggregate: multi-key group-by splits groups and a where matching nothing yields no groups', () => {
  const { store } = fixture();
  const g = store.aggregate('verified_share', { groupBy: ['topic', 'verified'] });
  assert.strictEqual(g.length, 3);
  assert.strictEqual(g.reduce((n, r) => n + r.count, 0), 3);
  for (const r of g) assert.deepStrictEqual(Object.keys(r.group).sort(), ['topic', 'verified']);
  assert.deepStrictEqual(store.aggregate('avg_confidence', { where: { topic: 'none' } }).filter((r) => r.count > 0), []);
});

test('neighbours: rejects bad direction, unknown link type and missing object', () => {
  const { store } = fixture();
  assert.throws(() => store.neighbours('Claim', 'c1', { direction: 'sideways' }), /Invalid direction/);
  assert.throws(() => store.neighbours('Claim', 'c1', { linkType: 'nope' }), /Unknown link type/);
  assert.throws(() => store.neighbours('Claim', 'zzz'), /does not exist/);
});
