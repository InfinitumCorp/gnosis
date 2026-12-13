import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spfSyntaxError, resolveSpfVerdict, spfLookupCount, scanEmail } from '../src/scan/email.js';

const none = async () => [];

test('valid SPF terms are not reported as syntax errors', () => {
  for (const rec of [
    'v=spf1 -all',
    'v=spf1',
    'V=SPF1 IP4:192.0.2.0/24 ip4:198.51.100.7 ip6:2001:db8::/32 ip6:::1 -ALL',
    'v=spf1 +a mx a/24 mx//64 a:mail.example.com/24//64 ptr ptr:example.com ~all',
    'v=spf1 include:_spf.example.com exists:%{ir}.%{v}._spf.%{d2} ?all',
    'v=spf1 a:%{d}/24 exp=explain._spf.%{d} ra=postmaster op.tion_x-1=y redirect=_spf.example.com',
  ]) assert.equal(spfSyntaxError(rec), null, rec);
});

test('a mistyped or malformed SPF term is named', () => {
  for (const term of [
    'ipv4:192.0.2.1', 'includes:_spf.example.com', 'include', 'include:', 'exists', 'a:', 'ip4', 'ip4:192.0.2',
    'ip4:192.0.2.1/33', 'ip4:2001:db8::1', 'ip6:192.0.2.1', 'ip6:2001:db8::/129', 'all.', '-al',
    '192.0.2.1', 'a/x', 'a/33', 'mx:example.com;', 'ptr/24',
  ]) assert.equal(spfSyntaxError(`v=spf1 ${term} -all`), term, term);
});

test('a syntax error voids the record, including one reached through redirect=', async () => {
  // Receivers check the whole record first, so a typo after -all counts too.
  assert.deepEqual(await resolveSpfVerdict('v=spf1 -all ipv4:192.0.2.1', none), { verdict: 'syntax', via: null, term: 'ipv4:192.0.2.1' });
  const lookup = async () => ['v=spf1 ip4:192.0.2.1 includes:x.example -all'];
  assert.deepEqual(await resolveSpfVerdict('v=spf1 redirect=_spf.example.com', lookup), { verdict: 'syntax', via: '_spf.example.com', term: 'includes:x.example' });
  assert.equal((await resolveSpfVerdict('v=spf1 ip4:192.0.2.1 -all', none)).verdict, 'strict');
});

test('spfLookupCount collects include: targets whose own record is a permanent error', async () => {
  const zone = {
    'ok.test': ['v=spf1 ip4:192.0.2.1 -all'],
    'typo.test': ['v=spf1 ipv4:192.0.2.1 -all'],
    'dup.test': ['v=spf1 redirect=ok.test redirect=ok.test'],
    'outer.test': ['v=spf1 include:typo.test -all'],
    'hop.test': ['v=spf1 redirect=typo.test'],
    'late.test': ['v=spf1 -all include:typo.test'],
  };
  const look = async (n) => zone[n] ?? [];
  const run = async (rec) => { const invalid = []; await spfLookupCount(rec, look, { invalid }); return invalid; };
  const typo = [{ name: 'typo.test', term: 'ipv4:192.0.2.1' }];
  assert.deepEqual(await run('v=spf1 include:ok.test include:typo.test -all'), typo);
  // Any qualifier: a permanent error inside an include ends the whole check (RFC 7208 5.2).
  assert.deepEqual(await run('v=spf1 -include:typo.test -all'), typo);
  assert.deepEqual(await run('v=spf1 include:outer.test -all'), typo, 'nested include');
  assert.deepEqual(await run('v=spf1 include:hop.test -all'), typo, 'redirect inside an included record');
  assert.deepEqual(await run('v=spf1 redirect=outer.test'), typo, 'include inside a redirect target');
  assert.deepEqual(await run('v=spf1 include:dup.test -all'), [{ name: 'dup.test', dup: 'redirect' }]);
  assert.deepEqual(await run('v=spf1 -all include:typo.test'), [], 'after the all is never evaluated');
  assert.deepEqual(await run('v=spf1 include:late.test -all'), [], 'after the all inside an include');
  assert.deepEqual(await run('v=spf1 redirect=typo.test'), [], 'a top-level redirect is judged by resolveSpfVerdict');
});

test('scanEmail: a syntax error in an included record fails SPF (mocked DoH)', async () => {
  const txt = { 'syn.test': ['v=spf1 include:_spf.vendor.test -all'], '_spf.vendor.test': ['v=spf1 ipv4:192.0.2.1 +all'] };
  const realFetch = globalThis.fetch, offline = process.env.GNOSIS_OFFLINE;
  process.env.GNOSIS_OFFLINE = '0';
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    const name = u.searchParams.get('name').replace(/\.$/, ''), type = u.searchParams.get('type');
    const Answer = type === 'TXT' ? (txt[name] || []).map((r) => ({ type: 16, data: `"${r}"` })) : [];
    return new Response(JSON.stringify({ Status: 0, Answer }), { status: 200 });
  };
  try {
    const f = (await scanEmail('syn.test')).findings.find((x) => x.id === 'mail.spf');
    assert.equal(f.status, 'fail');
    // The broken record is a permanent error, so its +all never takes effect.
    assert.match(f.detail, /includes _spf\.vendor\.test, whose record has a syntax error \("ipv4:192\.0\.2\.1"\)/);
  } finally {
    globalThis.fetch = realFetch;
    if (offline === undefined) delete process.env.GNOSIS_OFFLINE; else process.env.GNOSIS_OFFLINE = offline;
  }
});
