// RFC 7489 7.1: reports go to another domain only when that domain publishes
// <policy domain>._report._dmarc.<destination> TXT "v=DMARC1".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ruaUnauthorized, scanEmail } from '../src/scan/email.js';

const look = (zone) => async (n) => zone[n] ?? [];

test('ruaUnauthorized names external report domains only when none of them accepts the reports', async () => {
  const none = look({});
  assert.deepEqual(await ruaUnauthorized('mailto:a@vendor.net', 'shop.org', none), ['vendor.net']);
  assert.deepEqual(await ruaUnauthorized(' MAILTO:a@Vendor.NET.!10m , mailto:b@other.io', 'shop.org', none), ['vendor.net', 'other.io']);
  const ok = look({ 'shop.org._report._dmarc.vendor.net': ['v=DMARC1'] });
  assert.equal(await ruaUnauthorized('mailto:a@vendor.net', 'shop.org', ok), null);
  assert.equal(await ruaUnauthorized('mailto:a@other.io,mailto:a@vendor.net', 'shop.org', ok), null, 'one working destination is enough');
  const junk = look({ 'shop.org._report._dmarc.vendor.net': ['v=spf1 -all'] });
  assert.deepEqual(await ruaUnauthorized('mailto:a@vendor.net', 'shop.org', junk), ['vendor.net']);
});

test('ruaUnauthorized says nothing about internal or unverifiable destinations', async () => {
  const none = look({});
  for (const [rua, at] of [
    ['mailto:d@shop.org', 'shop.org'],
    ['mailto:d@reports.shop.org', 'shop.org'],
    ['mailto:d@shop.org', 'eu.shop.org'],
    ['mailto:d@mail.shop.org', 'eu.shop.org'], // a sibling shares the organizational domain
    ['mailto:a@vendor.net,mailto:d@shop.org', 'shop.org'],
    ['mailto:a@vendor.net,https://collector.example/dmarc', 'shop.org'],
    ['mailto:not-an-address', 'shop.org'],
    ['mailto:a@v1.net,mailto:a@v2.net,mailto:a@v3.net,mailto:a@v4.net,mailto:a@v5.net,mailto:a@v6.net', 'shop.org'],
  ]) assert.equal(await ruaUnauthorized(rua, at, none), null, `${rua} at ${at}`);
  assert.equal(await ruaUnauthorized('mailto:a@vendor.net', 'shop.org', async () => null), null, 'failed lookup');
});

test('scanEmail warns when the only report address never receives reports (mocked DoH)', async () => {
  const txt = {
    'lost.test': ['v=spf1 -all'], '_dmarc.lost.test': ['v=DMARC1; p=reject; rua=mailto:d@vendor.example.net'],
    'fine.test': ['v=spf1 -all'], '_dmarc.fine.test': ['v=DMARC1; p=reject; rua=mailto:d@vendor.example.net'],
    'fine.test._report._dmarc.vendor.example.net': ['v=DMARC1'],
  };
  const realFetch = globalThis.fetch, offline = process.env.GNOSIS_OFFLINE;
  process.env.GNOSIS_OFFLINE = '0';
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    const name = u.searchParams.get('name').replace(/\.$/, ''), type = u.searchParams.get('type');
    const Answer = type === 'TXT' ? (txt[name] || []).map((r) => ({ type: 16, data: `"${r}"` })) : [];
    return new Response(JSON.stringify({ Status: 0, Answer }), { status: 200 });
  };
  try {
    const rua = async (d) => (await scanEmail(d)).findings.find((f) => f.id === 'mail.dmarc.rua');
    const lost = await rua('lost.test');
    assert.equal(lost.status, 'warn');
    assert.match(lost.detail, /vendor\.example\.net/);
    assert.match(lost.fix, /lost\.test\._report\._dmarc\.vendor\.example\.net/);
    assert.equal(await rua('fine.test'), undefined);
  } finally {
    globalThis.fetch = realFetch;
    if (offline === undefined) delete process.env.GNOSIS_OFFLINE; else process.env.GNOSIS_OFFLINE = offline;
  }
});
