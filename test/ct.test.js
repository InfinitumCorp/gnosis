import { test } from 'node:test';
import assert from 'node:assert/strict';
import { certSpotterRows, scanCt } from '../src/scan/ct.js';

// scanCt with both CT sources faked: no network.
async function withSources(crtsh, certspotter, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = async (url) => (new URL(url).hostname === 'crt.sh' ? crtsh() : certspotter());
  try { return await fn(); } finally { globalThis.fetch = real; }
}
const json = (body, status = 200) => () => new Response(JSON.stringify(body), { status });
const spotted = json([{ dns_names: ['admin.example.com'], not_after: '2099-01-01T00:00:00Z' }]);

test('scanCt falls back to Cert Spotter when crt.sh fails', async () => {
  const r = await withSources(json({}, 502), spotted, () => scanCt('example.com'));
  assert.deepEqual(r.facts.risky, ['admin.example.com']);
  assert.equal(r.findings.find((f) => f.id === 'ct.risky').status, 'warn');
});

test('scanCt does not read a non-list crt.sh answer as an empty log', async () => {
  const r = await withSources(json({ error: 'overloaded' }), spotted, () => scanCt('example.com'));
  assert.deepEqual(r.facts.risky, ['admin.example.com']);
});

test('scanCt gives no verdict when neither source answers with a list', async () => {
  const r = await withSources(json({ error: 'overloaded' }), json({}, 429), () => scanCt('example.com'));
  assert.equal(r.facts, null);
  assert.deepEqual(r.findings.map((f) => [f.id, f.status, f.weight]), [['ct.subdomains', 'info', 0]]);
});

const firstPage = () => new Response(JSON.stringify([{ dns_names: ['admin.example.com'], not_after: '2099-01-01T00:00:00Z' }]),
  { headers: { link: '</v1/issuances?after=1>; rel="next"' } });

test('a later Cert Spotter page that fails in transit keeps the pages already read', async () => {
  for (const second of [
    () => { throw new DOMException('timed out', 'TimeoutError'); },
    () => new Response(new ReadableStream({ pull(c) { c.error(new TypeError('terminated')); } })),
    () => new Response('<html>'),
  ]) {
    let pages = 0;
    const r = await withSources(json({}, 502), () => (pages++ ? second() : firstPage()), () => scanCt('example.com'));
    assert.deepEqual(r.facts.risky, ['admin.example.com']);
    assert.match(r.findings.find((f) => f.id === 'ct.subdomains').detail, /^At least 1 /);
  }
});

test('certSpotterRows stops inside its time budget and returns what it has', async () => {
  const stuck = (signal) => new Promise((_, reject) => {
    const alive = setTimeout(() => reject(new Error('the page outlived the budget')), 2000);
    signal.addEventListener('abort', () => { clearTimeout(alive); reject(signal.reason); });
  });
  let pages = 0;
  const r = await certSpotterRows('example.com', { budgetMs: 100, fetchImpl: async (u, o) => (pages++ ? stuck(o.signal) : firstPage()) });
  assert.equal(r.rows.length, 1);
  assert.equal(r.complete, false);
});
