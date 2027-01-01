import test from 'node:test';
import assert from 'node:assert/strict';
import { GnosisOntology } from '../src/ontology/gnosis.js';

test('Claim.status impact reaches answer_confidence, verification rate and the API consumer', () => {
  const onto = new GnosisOntology();
  const targets = new Set(onto.lineage.getImpact('Claim.status').map(e => e.target));
  for (const t of ['Answer.confidence', 'Metric:answer_confidence', 'Metric:claim_verification_rate', 'Consumer:ontology-api']) {
    assert.ok(targets.has(t), `missing ${t}`);
  }
  assert.ok(!targets.has('Metric:citation_coverage'));
});

test('field-filtered impact from Source.* excludes unrelated fields and seed graph is deterministic', () => {
  const a = new GnosisOntology().lineage.getImpact('Claim.sourceCount', { field: 'citationCoverage' });
  const b = new GnosisOntology().lineage.getImpact('Claim.sourceCount', { field: 'citationCoverage' });
  const strip = l => l.map(({ timestamp, ...r }) => r);
  assert.deepEqual(strip(a), strip(b));
  assert.ok(a.some(e => e.target === 'Metric:citation_coverage'));
  assert.deepEqual(new GnosisOntology().lineage.getImpact('Claim.sourceCount', { field: 'nope' }), []);
});
