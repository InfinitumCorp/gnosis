// The organization name typed for a scan decides what the news search looks for, and so the narrative
// grade. A seal must say which name was searched, or an unrelated name buys a clean grade unnoticed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { issueSeal, verifySeal, encodeSeal, decodeSeal } from '../src/seal.js';

const scan = (name, query = name) => ({
  domain: 'example.com',
  name,
  scannedAt: new Date().toISOString(),
  overall: { grade: 'A', score: 95 },
  pillars: { self: { grade: 'A' }, enemy: { grade: 'A' } },
  sections: { narrative: { findings: [{ id: 'nar.tone', status: 'pass', weight: 2 }], facts: query ? { query } : null } },
});

test('a seal records the supplied name the news search used, under the signature', () => {
  const seal = decodeSeal(encodeSeal(issueSeal(scan('Unrelated "Quiet" Co', 'Unrelated Quiet Co'))));
  assert.equal(seal.payload.newsName, 'Unrelated Quiet Co');
  assert.equal(verifySeal(seal).valid, true);
  const { newsName, ...stripped } = seal.payload;
  assert.equal(verifySeal({ ...seal, payload: stripped }).valid, false);
});

test('a seal has no name when none was supplied or no news search ran', () => {
  assert.equal('newsName' in issueSeal(scan(null, 'example')).payload, false);
  assert.equal('newsName' in issueSeal(scan('Acme', null)).payload, false);
});

async function verifyPageText(payload) {
  const nodes = {};
  const document = { getElementById: (id) => (nodes[id] ||= { textContent: '', style: {} }) };
  const fetch = async () => ({ json: async () => ({ valid: true, stale: false, ageDays: 0, payload }) });
  await vm.runInNewContext(await readFile(new URL('../public/verify.js', import.meta.url), 'utf8'), { document, fetch, location: { hash: '#abc' }, encodeURIComponent });
  return nodes['v-detail'].textContent;
}

test('the verify page names the supplied organization name', async () => {
  const payload = issueSeal(scan('Unrelated Quiet Co')).payload;
  assert.match(await verifyPageText(payload), /News coverage was searched for “Unrelated Quiet Co”, a name supplied by whoever ran the scan\./);
  assert.doesNotMatch(await verifyPageText(issueSeal(scan(null, 'example')).payload), /searched for/);
});
