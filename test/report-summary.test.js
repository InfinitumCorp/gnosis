import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const script = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
const page = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');

// Run app.js as the page does, with just enough of a browser around it. `reports` are answered in order.
async function openPage(reports) {
  const node = () => ({
    textContent: '', className: '', value: '', hidden: false, listeners: {}, children: [],
    classList: { toggle() {} }, setAttribute() {}, scrollIntoView() {}, remove() {},
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) { this.children = kids; },
    addEventListener(type, fn) { this.listeners[type] = fn; },
  });
  const nodes = {};
  const byId = (id) => (nodes[id] ??= node());
  const document = { getElementById: byId, createElement: node, createElementNS: node, createTextNode: (t) => ({ ...node(), textContent: t }), querySelector: () => null };
  const fetch = async (url) => (url === '/api/config'
    ? { json: async () => { throw new Error('no config'); } }
    : { ok: true, status: 200, json: async () => reports.shift() });
  vm.runInNewContext(script, { document, fetch, window: {}, location: { search: '' }, URL, URLSearchParams });
  byId('domain').value = 'example.com';
  return { byId, scan: () => byId('scan-form').listeners.submit({ preventDefault() {} }) };
}

const report = (extra = {}) => ({
  domain: 'example.com', scannedAt: '2026-12-16T21:00:00.000Z', durationMs: 1200, version: '0.1.0',
  overall: { grade: 'C', score: 70 }, pillars: { self: { grade: 'C' }, enemy: { grade: '–' } },
  priorities: [], sections: { narrative: { title: 'Narrative exposure', grade: '–', findings: [], facts: null } }, ...extra,
});

test('web report shows the AI summary and says which model wrote it', async () => {
  const text = 'Forged mail can reach your customers.\n<b>Fix DMARC first.</b>';
  const p = await openPage([report({ aiSummary: { text, provider: 'google', model: 'gemini-x' } })]);
  await p.scan();
  assert.equal(p.byId('r-summary').hidden, false);
  assert.equal(p.byId('r-summary-text').textContent, text); // plain text, never markup
  assert.match(p.byId('r-summary-by').textContent, /Written by AI \(google gemini-x\)/);
  assert.match(page, /id="r-summary" hidden/);
  assert.match(page, /id="r-summary-text"/);
  assert.match(page, /id="r-summary-by"/);
});

test('a report without a summary does not keep the previous domain\'s summary', async () => {
  const p = await openPage([report({ aiSummary: { text: 'Old summary.' } }), report()]);
  await p.scan();
  assert.equal(p.byId('r-summary-by').textContent, 'Written by AI from the findings in this report. Check it against them.');
  await p.scan();
  assert.equal(p.byId('r-summary').hidden, true);
  assert.equal(p.byId('r-summary-text').textContent, '');
});
