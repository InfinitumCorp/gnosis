import test from 'node:test';
import assert from 'node:assert/strict';
import { computeAnswerConfidence, CLAIM_STATUS_WEIGHT } from '../src/ontology/gnosis.js';

test('answer confidence is 0 with no citations', () => {
  assert.equal(computeAnswerConfidence([]), 0);
});

test('answer confidence is the mean status weight of cited claims', () => {
  const claims = ['supported', 'unverified', 'contested', 'refuted'].map((status) => ({ status }));
  const expected = Object.values(CLAIM_STATUS_WEIGHT).reduce((a, b) => a + b, 0) / 4;
  assert.ok(Math.abs(computeAnswerConfidence(claims) - expected) < 1e-9);
  assert.equal(computeAnswerConfidence([{ status: 'supported' }]), 1);
  assert.equal(computeAnswerConfidence([{ status: 'refuted' }]), 0);
});
