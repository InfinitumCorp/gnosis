import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const script = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');

const report = (domain) => ({
  domain, scannedAt: '2026-12-16T21:00:00.000Z', durationMs: 1200, version: '0.1.0',
  overall: { grade: 'C', score: 70 }, pillars: { self: { grade: 'C' }, enemy: { grade: '–' } },
  priorities: [], sections: { narrative: { title: 'Narrative exposure', grade: '–', findings: [], facts: null } },
});

// app.js with just enough of a browser around it. /api/seal stays unanswered until the test settles it.
function openPage() {
  const node = () => ({
    textContent: '', className: '', value: '', hidden: false, listeners: {},
    classList: { toggle() {} }, setAttribute() {}, scrollIntoView() {}, remove() {}, append() {}, replaceChildren() {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
  });
  const nodes = {};
  const byId = (id) => (nodes[id] ??= node());
  const document = { getElementById: byId, createElement: node, createElementNS: node, createTextNode: node, querySelector: () => null };
  const seals = [];
  const fetch = (url) => {
    if (url === '/api/config') return Promise.reject(new Error('no config'));
    if (url.startsWith('/api/seal')) return new Promise((resolve, reject) => seals.push({ resolve, reject }));
    const domain = new URL(url, 'http://local').searchParams.get('domain');
    return Promise.resolve({ ok: true, status: 200, json: async () => report(domain) });
  };
  vm.runInNewContext(script, { document, fetch, window: {}, location: { search: '' }, URL, URLSearchParams });
  const scan = (domain) => { byId('domain').value = domain; return byId('scan-form').listeners.submit({ preventDefault() {} }); };
  return { byId, scan, seals, seal: () => byId('seal-btn').listeners.click() };
}

const issued = (domain) => ({ ok: true, json: async () => ({ badgeUrl: `/badge/${domain}.svg`, verifyUrl: `/verify.html#${domain}` }) });

test('a seal that answers for the report on screen is shown with that domain', async () => {
  const p = openPage();
  await p.scan('first.example');
  const pending = p.seal();
  p.seals[0].resolve(issued('first.example'));
  await pending;
  assert.equal(p.byId('seal-out').hidden, false);
  assert.match(p.byId('seal-embed').value, /badge\/first\.example\.svg.*Readiness Seal: first\.example"/);
});

test('a seal that answers after another domain was rendered is not shown under it', async () => {
  const p = openPage();
  await p.scan('first.example');
  const pending = p.seal();
  await p.scan('second.example');
  p.seals[0].resolve(issued('first.example'));
  await pending;
  assert.equal(p.byId('seal-out').hidden, true);
  assert.equal(p.byId('seal-img').src, undefined);
});

test('a late seal failure does not put an error over the newer report', async () => {
  const p = openPage();
  await p.scan('first.example');
  const pending = p.seal();
  await p.scan('second.example');
  p.seals[0].reject(new Error('network down'));
  await pending;
  assert.equal(p.byId('status').textContent, '');
});
