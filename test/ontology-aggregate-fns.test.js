import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function setup() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Item', primaryKey: 'id', properties: { id: 'string', grp: 'string', n: 'number' } });
  for (const fn of ['sum', 'avg', 'min', 'max']) {
    reg.registerMetric({ name: `m_${fn}`, targetObjectType: 'Item', canonicalComputation: 'x', aggregation: { fn, property: 'n' } });
  }
  reg.registerMetric({ name: 'm_none', targetObjectType: 'Item', canonicalComputation: 'x' });
  const s = new OntologyStore(reg);
  s.upsertObject('Item', { id: 'a', grp: 'x', n: 2 });
  s.upsertObject('Item', { id: 'b', grp: 'x', n: 6 });
  s.upsertObject('Item', { id: 'c', n: 10 });
  return s;
}

test('aggregate: sum/avg/min/max per group, ungrouped rows land in a null group', () => {
  const s = setup();
  const by = (m) => Object.fromEntries(s.aggregate(m, { groupBy: ['grp'] }).map((r) => [r.group.grp, r.value]));
  assert.deepStrictEqual(by('m_sum'), { x: 8, null: 10 });
  assert.deepStrictEqual(by('m_avg'), { x: 4, null: 10 });
  assert.deepStrictEqual(by('m_min'), { x: 2, null: 10 });
  assert.deepStrictEqual(by('m_max'), { x: 6, null: 10 });
  assert.equal(s.aggregate('m_sum')[0].value, 18);
});

test('aggregate: rejects unknown metric, undeclared aggregation, bad groupBy and where', () => {
  const s = setup();
  assert.throws(() => s.aggregate('nope'), /Unknown metric/);
  assert.throws(() => s.aggregate('m_none'), /no declared aggregation/);
  assert.throws(() => s.aggregate('m_sum', { groupBy: ['zzz'] }), /Unknown group-by/);
  assert.throws(() => s.aggregate('m_sum', { groupBy: [1] }), /groupBy must be/);
  assert.throws(() => s.aggregate('m_sum', { where: { zzz: 1 } }), /Unknown property/);
});
