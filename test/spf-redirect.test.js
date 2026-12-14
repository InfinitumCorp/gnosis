// RFC 7208 6.1: a redirect= chain is followed to its end; a macro target cannot be expanded from outside.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveSpfVerdict, scanEmail } from '../src/scan/email.js';

const chain = {
  'a.test': ['v=spf1 redirect=b.test'],
  'b.test': ['v=spf1 redirect=c.test'],
  'c.test': ['v=spf1 redirect=d.test'],
  'd.test': ['v=spf1 -all'],
  'macro.test': ['v=spf1 redirect=%{d}._spf.vendor.test'],
};
const look = async (n) => chain[n] ?? [];

test('a redirect chain longer than three hops gets the verdict of its last record', async () => {
  assert.deepEqual(await resolveSpfVerdict('v=spf1 redirect=a.test', look), { verdict: 'strict', via: 'd.test' });
});

test('a macro redirect= is reported as unverifiable, not as a missing all rule', async () => {
  assert.deepEqual(await resolveSpfVerdict('v=spf1 redirect=%{d}._spf.vendor.test', look), { verdict: 'macro', via: null });
  assert.deepEqual(await resolveSpfVerdict('v=spf1 redirect=macro.test', look), { verdict: 'macro', via: 'macro.test' });
  // An all mechanism wins over redirect=, macro or not.
  assert.equal((await resolveSpfVerdict('v=spf1 -all redirect=%{d}.vendor.test', look)).verdict, 'strict');
});

test('scanEmail words a macro redirect as unverified and still fails an include that passes everyone (mocked DoH)', async () => {
  const txt = {
    'macro.test': ['v=spf1 redirect=%{d}._spf.vendor.test'],
    'open.test': ['v=spf1 include:anyone.test redirect=%{d}._spf.vendor.test'],
    'anyone.test': ['v=spf1 +all'],
  };
  const orig = globalThis.fetch, offline = process.env.GNOSIS_OFFLINE;
  delete process.env.GNOSIS_OFFLINE;
  globalThis.fetch = async (url) => {
    const q = new URL(url).searchParams;
    const data = q.get('type') === 'TXT' ? txt[q.get('name')] || [] : [];
    return new Response(JSON.stringify({ Status: 0, Answer: data.map((d) => ({ type: 16, data: `"${d}"` })) }));
  };
  try {
    const spf = async (d) => (await scanEmail(d)).findings.find((f) => f.id === 'mail.spf');
    const macro = await spf('macro.test');
    assert.equal(macro.status, 'warn');
    assert.match(macro.detail, /macros/);
    const open = await spf('open.test');
    assert.equal(open.status, 'fail');
    assert.match(open.detail, /anyone\.test/);
  } finally {
    globalThis.fetch = orig;
    if (offline !== undefined) process.env.GNOSIS_OFFLINE = offline;
  }
});
