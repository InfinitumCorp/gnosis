import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanCt } from '../src/scan/ct.js';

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
