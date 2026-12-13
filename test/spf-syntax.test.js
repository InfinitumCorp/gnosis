import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spfSyntaxError, resolveSpfVerdict } from '../src/scan/email.js';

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
