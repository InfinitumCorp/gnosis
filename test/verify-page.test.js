import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const script = await readFile(new URL('../public/verify.js', import.meta.url), 'utf8');

// Run verify.js as the page does, with just enough of a browser around it.
async function openPage(hash) {
  const nodes = {};
  const listeners = {};
  let reloads = 0;
  const document = { getElementById: (id) => (nodes[id] ??= { textContent: '', style: {} }) };
  const fetch = async () => ({ json: async () => ({ valid: false, reason: 'The seal contents were changed.' }) });
  const location = { hash, reload: () => { reloads++; } };
  const addEventListener = (type, fn) => { listeners[type] = fn; };
  await vm.runInNewContext(script, { document, fetch, location, addEventListener, encodeURIComponent });
  return { nodes, listeners, reloads: () => reloads };
}

// A link that differs only after '#' does not load a new page: without this the verdict of the
// previous seal would stay on screen under the new seal's address.
for (const [label, hash] of [['a seal', '#abc'], ['no seal', '']]) {
  test(`verify page opened with ${label} checks again when the seal in the address changes`, async () => {
    const page = await openPage(hash);
    assert.equal(typeof page.listeners.hashchange, 'function');
    assert.equal(page.reloads(), 0);
    page.listeners.hashchange();
    assert.equal(page.reloads(), 1);
  });
}
