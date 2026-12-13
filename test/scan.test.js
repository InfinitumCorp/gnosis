// runScan end to end with the network replaced: DNS-over-HTTPS answers come from a table, and every
// address lookup fails, so no socket is ever opened.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns';
import { syncBuiltinESMExports } from 'node:module';

delete process.env.GNOSIS_OFFLINE;
const refused = () => Object.assign(new Error('no network in tests'), { code: 'ENOTFOUND' });
mock.method(dns.promises, 'lookup', async () => { throw refused(); });
mock.method(dns, 'lookup', (host, opts, cb) => (cb || opts)(refused()));
syncBuiltinESMExports();

const { runScan, SCAN_VERSION } = await import('../src/scan/index.js');

const TYPES = { A: 1, NS: 2, TXT: 16 };
const ZONE = {
  'gnosis-fixture.com A': ['93.184.216.34'],
  'gnosis-fixture.com NS': ['ns1.gnosis-fixture.com.', 'ns2.gnosis-fixture.com.'],
  'gnosis-fixture.com TXT': ['"v=spf1 -all"'],
  '_dmarc.gnosis-fixture.com TXT': ['"v=DMARC1; p=reject"'],
};

let requests = [];
mock.method(globalThis, 'fetch', async (input) => {
  const url = new URL(String(input));
  requests.push(url);
  if (!['cloudflare-dns.com', 'dns.google'].includes(url.hostname)) throw refused();
  const name = url.searchParams.get('name');
  const type = url.searchParams.get('type');
  const exists = Object.keys(ZONE).some((k) => k.startsWith(`${name} `));
  const Answer = (ZONE[`${name} ${type}`] || []).map((data) => ({ type: TYPES[type], data }));
  return Response.json({ Status: exists ? 0 : 3, AD: false, Answer });
});

const byId = (scan) => Object.fromEntries(Object.values(scan.sections).flatMap((s) => s.findings).map((f) => [f.id, f]));

test('runScan rejects input that is not a public domain before any request', async () => {
  requests = [];
  for (const bad of ['', 'localhost', 'http://127.0.0.1/', 'printer.local', null]) {
    await assert.rejects(runScan(bad, { external: false }), { status: 400 });
  }
  assert.equal(requests.length, 0);
});

test('runScan rejects a name with no DNS records instead of grading it', async () => {
  await assert.rejects(runScan('no-such-name.com', { external: false }), { status: 400, message: /no DNS records/ });
});

test('runScan without third-party sources: assembles and grades a report, and only asks DNS resolvers', async () => {
  requests = [];
  const scan = await runScan('https://WWW.Gnosis-Fixture.com/path', { name: 'Fixture Co', external: false });

  assert.equal(scan.domain, 'gnosis-fixture.com');
  assert.equal(scan.name, 'Fixture Co');
  assert.equal(scan.edition, 'business');
  assert.equal(scan.version, SCAN_VERSION);
  assert.deepEqual(Object.keys(scan.sections), ['web', 'mail', 'dns', 'surface', 'narrative']);

  const f = byId(scan);
  assert.equal(f['mail.spf'].status, 'pass');
  assert.equal(f['mail.dmarc'].status, 'pass');
  assert.equal(f['ct.subdomains'].status, 'info');
  assert.equal(f['nar.available'].status, 'info');

  // Skipped sections carry no score: the overall grade comes from the cyber pillar alone.
  assert.equal(scan.sections.surface.grade, '–');
  assert.deepEqual(scan.pillars.enemy, { title: 'Know the enemy', subtitle: 'Narrative exposure', score: null, grade: '–' });
  assert.equal(scan.overall.score, scan.pillars.self.score);
  assert.equal(scan.aiSummary, undefined);

  assert.ok(requests.length > 0);
  assert.deepEqual(requests.map((u) => u.hostname).filter((h) => !['cloudflare-dns.com', 'dns.google', 'gnosis-fixture.com', 'mta-sts.gnosis-fixture.com'].includes(h)), []);
});

test('runScan with narrative off leaves the narrative section empty', async () => {
  const scan = await runScan('gnosis-fixture.com', { narrative: false, external: false });
  assert.deepEqual(scan.sections.narrative.findings, []);
  assert.equal(scan.name, null);
});
