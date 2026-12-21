import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';

test('OntologyRegistry: registers object types with validation and version bumps', () => {
  const reg = new OntologyRegistry();

  const docType = reg.registerObjectType({
    name: 'Document',
    primaryKey: 'id',
    properties: { id: 'string', title: 'string', wordCount: 'number' },
    metadata: { domain: 'knowledge' }
  });

  assert.strictEqual(docType.name, 'Document');
  assert.strictEqual(docType.version, 1);
  assert.strictEqual(docType.primaryKey, 'id');

  // Update same type bumps version
  const docTypeV2 = reg.registerObjectType({
    name: 'Document',
    primaryKey: 'id',
    properties: { id: 'string', title: 'string', wordCount: 'number', tags: 'array' }
  });

  assert.strictEqual(docTypeV2.version, 2);
  assert.deepStrictEqual(docTypeV2.properties.tags, 'array');

  // Validation of instances
  assert.strictEqual(reg.validateObjectInstance('Document', { id: 'doc-1', title: 'Test Doc', wordCount: 100 }), true);

  // Missing primary key throws
  assert.throws(() => {
    reg.validateObjectInstance('Document', { title: 'No ID' });
  }, /Missing primary key/);

  // Wrong property type throws
  assert.throws(() => {
    reg.validateObjectInstance('Document', { id: 'doc-2', wordCount: 'not-a-number' });
  }, /expected number/);
});

test('OntologyRegistry: registers link types with cardinality and source/target checks', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string' } });
  reg.registerObjectType({ name: 'Source', primaryKey: 'id', properties: { id: 'string' } });

  assert.throws(() => {
    reg.registerLinkType({ name: 'unsupported', sourceType: 'Claim', targetType: 'NonExistent' });
  }, /requires a registered targetType/);

  const link = reg.registerLinkType({
    name: 'supported_by',
    sourceType: 'Claim',
    targetType: 'Source',
    cardinality: 'many-to-one'
  });

  assert.strictEqual(link.name, 'supported_by');
  assert.strictEqual(link.cardinality, 'many-to-one');
});

test('OntologyRegistry: registers metrics with canonical computations', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Answer', primaryKey: 'id', properties: { id: 'string' } });

  assert.throws(() => {
    reg.registerMetric({ name: 'confidence', targetObjectType: 'Missing', canonicalComputation: 'avg' });
  }, /requires a registered targetObjectType/);

  const metric = reg.registerMetric({
    name: 'answer_confidence',
    targetObjectType: 'Answer',
    canonicalComputation: 'Mean confidence score across verified answers',
    unit: 'percentage'
  });

  assert.strictEqual(metric.name, 'answer_confidence');
  assert.strictEqual(metric.unit, 'percentage');
});

test('OntologyRegistry: records a schema change history for every version bump', () => {
  const r = new OntologyRegistry();
  r.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', title: 'string', n: 'number' } });
  r.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', title: 'string', n: 'string', tag: 'string' } });
  r.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', title: 'string', n: 'string', tag: 'string' }, deprecated: true });
  const h = r.getSchemaHistory('Doc');
  assert.deepEqual(h.map((e) => [e.version, e.kind]), [[1, 'created'], [2, 'updated'], [3, 'updated']]);
  assert.deepEqual(h[1].addedProperties, ['tag']);
  assert.deepEqual(h[1].retypedProperties, ['n']);
  assert.deepEqual(h[1].removedProperties, []);
  assert.equal(h[2].deprecationChanged, true);
  h[0].version = 99; // returned copies cannot alter the record
  assert.equal(r.getSchemaHistory('Doc')[0].version, 1);
  assert.deepEqual(r.getSchemaHistory('Nope'), []);
});

test('OntologyRegistry: ratio metric where is validated at registration', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Finding', primaryKey: 'id', properties: { id: 'string', open: 'boolean', score: 'number' } });
  const base = { name: 'm', targetObjectType: 'Finding', canonicalComputation: 'share' };
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { nope: true } } }), /unknown property 'nope'/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { bogus: 1 } } } }), /unknown filter operator: bogus/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { in: 3 } } } }), /needs an array/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { open: { exists: 'yes' } } } }), /'exists' needs a boolean/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { id: { contains: {} } } } }), /'contains' needs/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { gt: null } } } }), /'gt' needs a finite number or a string/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { lt: NaN } } } }), /'lt' needs a finite number or a string/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: [1, 2] } } }), /use \{ in: \[\.\.\.\] \}/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { eq: {} } } } }), /'eq' needs a primitive value/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { in: [{}] } } } }), /array of primitive values/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { eq: undefined } } } }), /'eq' needs a primitive value/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { ne: NaN } } } }), /'ne' needs a primitive value/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: { in: [1, undefined] } } } }), /array of primitive values/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: undefined } } }), /JSON-serializable primitive/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: {} } }), /where object is empty/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'count', where: { score: 1 } } }), /does not support where/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'count', property: 'score' } }), /does not support property/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', property: 'score', where: { open: true } } }), /does not support property/);
  assert.throws(() => reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { score: {} } } }), /is empty and would match every object/);
  const ok = reg.registerMetric({ ...base, aggregation: { fn: 'ratio', where: { open: true, score: { gte: 5 } } } });
  assert.strictEqual(ok.aggregation.fn, 'ratio');
});

test('OntologyRegistry: rejects non-finite numbers and array instances', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Doc', primaryKey: 'id', properties: { id: 'string', n: 'number' } });
  for (const bad of [NaN, Infinity, -Infinity]) {
    assert.throws(() => reg.validateObjectInstance('Doc', { id: 'a', n: bad }), /finite number/);
  }
  assert.throws(() => reg.validateObjectInstance('Doc', [{ id: 'a' }]), /must be an object/);
  assert.strictEqual(reg.validateObjectInstance('Doc', { id: 'a', n: 1.5 }), true);
});

test('OntologyRegistry: primaryKey must be a declared property and re-registration ignores name padding', () => {
  const reg = new OntologyRegistry();
  assert.throws(() => reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { title: 'string' } }), /primaryKey 'id' must be one of its properties/);
  assert.throws(() => reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: [] }), /must be one of its properties/);
  assert.strictEqual(reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string' } }).version, 1);
  assert.strictEqual(reg.registerObjectType({ name: ' T ', primaryKey: 'id', properties: { id: 'string' } }).version, 2);
});

test('OntologyRegistry: rejects unsupported property types at registration', () => {
  const reg = new OntologyRegistry();
  assert.throws(() => reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string', n: 'int' } }), /property 'n' has unsupported type 'int'/);
  assert.throws(() => reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string', n: null } }), /unsupported type 'null'/);
  assert.strictEqual(reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string', a: 'array', o: 'object', b: 'boolean', n: 'number' } }).version, 1);
});

test('OntologyRegistry: object-typed property rejects arrays', () => {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: 'string', o: 'object' } });
  assert.strictEqual(reg.validateObjectInstance('T', { id: 'a', o: { x: 1 } }), true);
  assert.throws(() => reg.validateObjectInstance('T', { id: 'a', o: [1] }), /expected object, got array/);
});

test('OntologyRegistry: primaryKey property must be a string or number', () => {
  const reg = new OntologyRegistry();
  for (const t of ['object', 'array', 'boolean']) {
    assert.throws(() => reg.registerObjectType({ name: 'T', primaryKey: 'id', properties: { id: t } }), /must be of type string or number/);
  }
  assert.strictEqual(reg.registerObjectType({ name: 'N', primaryKey: 'id', properties: { id: 'number' } }).version, 1);
});
