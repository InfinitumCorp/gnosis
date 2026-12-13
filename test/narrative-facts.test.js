import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { scanNarrative } from '../src/scan/narrative.js';

// GDELT stubbed: the listed modes answer HTTP 500, the others with a small result.
async function narrativeWith(name, failing) {
  const realFetch = globalThis.fetch;
  const gap = process.env.GNOSIS_GDELT_GAP_MS;
  process.env.GNOSIS_GDELT_GAP_MS = '0';
  globalThis.fetch = async (url) => {
    const mode = new URL(url).searchParams.get('mode');
    if (failing.includes(mode)) return new Response('', { status: 500 });
    const body = mode === 'artlist'
      ? { articles: [{ title: 'Quiet quarter', url: 'https://news.example.org/a' }] }
      : { timeline: [{ data: [{ date: '20261201T000000Z', value: 2 }] }] };
    return new Response(JSON.stringify(body));
  };
  try { return await scanNarrative('example.com', name); } finally {
    globalThis.fetch = realFetch;
    if (gap === undefined) delete process.env.GNOSIS_GDELT_GAP_MS; else process.env.GNOSIS_GDELT_GAP_MS = gap;
  }
}

test('a surge that could not be checked is null, not 0', async () => {
  const { facts } = await narrativeWith('No Volume Co', ['timelinevolraw']);
  assert.equal(facts.spikeZ, null);
  assert.equal(facts.mentions30d, null);
  assert.equal(facts.riskShare, 0);
});

test('a risk share with no headlines to read is null, not 0', async () => {
  const { facts } = await narrativeWith('No Articles Co', ['artlist']);
  assert.equal(facts.riskShare, null);
  assert.equal(facts.spikeZ, 0);
});

// Runs public/app.js against a minimal DOM and returns the text of the four headline numbers.
async function shownStats(facts) {
  const node = (tag) => ({
    tag, nodeType: 1, kids: [], textContent: '', value: '', hidden: false, classList: { toggle() {} }, listeners: {},
    setAttribute() {}, append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; },
    addEventListener(type, fn) { this.listeners[type] = fn; }, scrollIntoView() {}, remove() {},
  });
  const byId = new Map();
  const $ = (id) => { if (!byId.has(id)) byId.set(id, node(id)); return byId.get(id); };
  $('domain').value = 'example.com';
  const report = {
    domain: 'example.com', scannedAt: '2026-12-01T00:00:00Z', durationMs: 1000, version: '0.1.0',
    overall: { grade: 'A', score: 95 }, pillars: { self: { grade: 'A' }, enemy: { grade: 'A' } },
    priorities: [], sections: { narrative: { findings: [], facts } },
  };
  vm.runInNewContext(await readFile(new URL('../public/app.js', import.meta.url), 'utf8'), {
    document: { getElementById: $, createElement: node, createElementNS: (_, t) => node(t), createTextNode: (t) => ({ textContent: t, nodeType: 3 }), querySelector: () => null },
    window: {}, location: { search: '' }, URL, URLSearchParams,
    fetch: async (url) => (String(url).startsWith('/api/scan') ? { ok: true, status: 200, json: async () => report } : new Promise(() => {})),
  });
  await $('scan-form').listeners.submit({ preventDefault() {} });
  const stats = $('r-narrative').kids.find((k) => k.kids?.length === 4);
  return stats.kids.map((d) => d.kids[0].textContent);
}

test('the web report shows a dash for numbers that could not be read', async () => {
  assert.deepEqual(await shownStats({ query: 'x', mentions30d: null, avgTone: null, spikeZ: null, riskShare: null }), ['–', '–', '–', '–']);
  assert.deepEqual((await shownStats({ query: 'x', mentions30d: 0, avgTone: -1.26, spikeZ: 0, riskShare: 0 })).map(String), ['0', '-1.3', '0σ', '0%']);
});
