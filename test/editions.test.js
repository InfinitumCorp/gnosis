import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { currentEdition, inScope, allowedDomains, publicConfig, EDITIONS } from '../src/edition.js';
import { audit, verifyAudit, _resetAuditForTests } from '../src/audit.js';
import { whoIs, userinfoUrl, clearAuthCache, MAX_REJECTED_SIGNINS, REJECT_WINDOW_MS } from '../src/auth.js';
import { parseAnswer } from '../src/scan/resolve.js';
import { cleanEnv } from '../src/env.js';

test('GNOSIS_* settings lose a stray byte-order mark and whitespace', () => {
  const env = cleanEnv({ GNOSIS_PUBLIC_ORIGIN: '﻿https://gnosis.example\r\n', GNOSIS_EDITION: ' military ', OTHER: '﻿keep' });
  assert.equal(env.GNOSIS_PUBLIC_ORIGIN, 'https://gnosis.example');
  assert.equal(env.GNOSIS_EDITION, 'military');
  assert.equal(env.OTHER, '﻿keep', 'only GNOSIS_* is touched');
});

test('editions: civilian, business and military have the right guard rails', () => {
  assert.equal(currentEdition({}).id, 'business');
  assert.equal(currentEdition({ GNOSIS_EDITION: 'nonsense' }).id, 'business');
  assert.equal(currentEdition({ GNOSIS_EDITION: 'MIL' }).id, 'military');
  const mil = currentEdition({ GNOSIS_EDITION: 'military' });
  assert.equal(mil.analytics, false, 'military products are excluded from Amplitude');
  assert.equal(mil.publicSeals, false);
  assert.equal(mil.requireSignIn, true);
  assert.equal(mil.scopeLocked, true);
  assert.equal(mil.audit, true);
  assert.equal(currentEdition({ GNOSIS_EDITION: 'military', GNOSIS_OFFLINE: '1' }).externalSources, false);
  for (const id of ['civilian', 'business']) {
    const e = currentEdition({ GNOSIS_EDITION: id });
    assert.equal(e.analytics, true); assert.equal(e.scopeLocked, false); assert.ok(e.plans.length);
  }
  assert.equal(EDITIONS.military.plans.length, 0);
});

test('military scope lock allows only authorized domains and their subdomains', () => {
  const mil = currentEdition({ GNOSIS_EDITION: 'military' });
  const env = { GNOSIS_ALLOWED_DOMAINS: 'unit.example.mil, https://www.base-housing.org/' };
  assert.deepEqual(allowedDomains(env), ['unit.example.mil', 'base-housing.org']);
  assert.equal(inScope('unit.example.mil', mil, env), true);
  assert.equal(inScope('mail.unit.example.mil', mil, env), true);
  assert.equal(inScope('someone-else.com', mil, env), false);
  assert.equal(inScope('evilunit.example.mil', mil, env), false);
  assert.equal(inScope('unit.example.mil', mil, {}), false, 'no list = nothing in scope');
  assert.equal(inScope('anything.com', currentEdition({}), {}), true);
});

test('public config never exposes server-only switches', () => {
  const c = publicConfig(currentEdition({ GNOSIS_EDITION: 'military' }));
  assert.equal('analytics' in c, false);
  assert.equal('audit' in c, false);
  assert.equal('externalSources' in c, false);
});

test('audit log is hash-chained and detects tampering', async () => {
  _resetAuditForTests();
  const file = join(await mkdtemp(join(tmpdir(), 'gnosis-')), 'audit.jsonl');
  await audit(file, { event: 'scan', domain: 'a.mil' });
  await audit(file, { event: 'scan', domain: 'b.mil' });
  await audit(file, { event: 'scan.refused', domain: 'c.com' });
  assert.deepEqual(await verifyAudit(file), { ok: true, entries: 3 });
  const lines = (await readFile(file, 'utf8')).trim().split('\n');
  lines[1] = lines[1].replace('b.mil', 'x.mil');
  await writeFile(file, lines.join('\n') + '\n');
  const v = await verifyAudit(file);
  assert.equal(v.ok, false); assert.equal(v.brokenAt, 2);
});

test('audit verification reports a garbled line as the break point instead of throwing', async () => {
  _resetAuditForTests();
  const file = join(await mkdtemp(join(tmpdir(), 'gnosis-')), 'audit.jsonl');
  await audit(file, { event: 'scan', domain: 'a.mil' });
  await audit(file, { event: 'scan', domain: 'b.mil' });
  const lines = (await readFile(file, 'utf8')).trim().split('\n');
  await writeFile(file, `${lines[0]}\n${lines[1].slice(0, 20)}\n`);
  assert.deepEqual(await verifyAudit(file), { ok: false, brokenAt: 2, entries: 2 });
  await writeFile(file, `${lines[0]}\nnull\n`);
  assert.deepEqual(await verifyAudit(file), { ok: false, brokenAt: 2, entries: 2 });
  _resetAuditForTests();
});

test('audit chains onto the file as it is now (shared log, rotated log, log past the 64 KB tail)', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-'));
  const file = join(dir, 'audit.jsonl');
  await audit(file, { event: 'scan', domain: 'a.mil' });
  // Another writer (the CLI, a second server) appends to the same log: the next entry must chain onto it.
  const other = join(dir, 'other.jsonl');
  await writeFile(other, await readFile(file, 'utf8'));
  await audit(other, { event: 'scan', domain: 'cli.mil' });
  await writeFile(file, await readFile(other, 'utf8'));
  await audit(file, { event: 'scan', domain: 'b.mil' });
  assert.deepEqual(await verifyAudit(file), { ok: true, entries: 3 });
  // The log is rotated away: a fresh file starts a fresh chain.
  await writeFile(file, '');
  const first = await audit(file, { event: 'scan', domain: 'c.mil' });
  assert.equal(first.prev, '0'.repeat(64));
  // Many entries, well past the bytes tail() reads, and one entry larger than that window.
  const big = join(dir, 'big.jsonl');
  for (let i = 0; i < 40; i++) await audit(big, { event: 'scan', domain: `d${i}.mil`, note: 'x'.repeat(3000) });
  await audit(big, { event: 'scan', domain: 'huge.mil', note: 'y'.repeat(70 * 1024) });
  await audit(big, { event: 'scan', domain: 'after.mil' });
  assert.deepEqual(await verifyAudit(big), { ok: true, entries: 42 });
});

test('sign-in check asks the Cumulus://ID userinfo endpoint and rejects junk', async () => {
  assert.equal(userinfoUrl({}), 'https://id.cumuluscloud.app/realms/cumulus/protocol/openid-connect/userinfo');
  assert.equal(userinfoUrl({ GNOSIS_CID_ISSUER: 'https://ru-id.cumuluscloud.app/' }), 'https://ru-id.cumuluscloud.app/realms/cumulus/protocol/openid-connect/userinfo');
  let calls = 0;
  const ok = async () => { calls++; return { ok: true, json: async () => ({ sub: 'u1', cid: 'alex', email: 'alex@cumuluscloud.app' }) }; };
  const req = (h) => ({ headers: h ? { authorization: h } : {} });
  assert.equal(await whoIs(req(null), { fetchImpl: ok }), null);
  assert.equal(await whoIs(req('Basic abc'), { fetchImpl: ok }), null);
  const tok = 'Bearer ' + 'a'.repeat(40);
  assert.equal((await whoIs(req(tok), { fetchImpl: ok })).sub, 'u1');
  await whoIs(req(tok), { fetchImpl: ok });
  assert.equal(calls, 1, 'cached');
  const deny = async () => ({ ok: false, json: async () => ({}) });
  assert.equal(await whoIs(req('Bearer ' + 'b'.repeat(40)), { fetchImpl: deny }), null);
  assert.equal((await whoIs(req('bearer ' + 'c'.repeat(40)), { fetchImpl: ok })).sub, 'u1', 'scheme is case-insensitive');
  // A rejected token (401) is "not signed in"; the issuer being down or unreachable is not (503, not cached).
  const rejected = async () => ({ ok: false, status: 401, json: async () => ({}) });
  assert.equal(await whoIs(req('Bearer ' + 'd'.repeat(40)), { fetchImpl: rejected }), null);
  const down = async () => ({ ok: false, status: 502, json: async () => ({}) });
  await assert.rejects(whoIs(req('Bearer ' + 'e'.repeat(40)), { fetchImpl: down }), (e) => e.status === 503);
  const offline = async () => { throw new TypeError('fetch failed'); };
  await assert.rejects(whoIs(req('Bearer ' + 'e'.repeat(40)), { fetchImpl: offline }), (e) => e.status === 503 && /could not be reached/.test(e.message));
  assert.equal((await whoIs(req('Bearer ' + 'e'.repeat(40)), { fetchImpl: ok })).sub, 'u1', 'an outage is not cached');
});

test('a rejected token is remembered briefly; throttling and unreadable answers are not', async () => {
  clearAuthCache();
  const req = (t) => ({ headers: { authorization: 'Bearer ' + t } });
  let calls = 0;
  const rejected = async () => { calls++; return { ok: false, status: 401, json: async () => ({}) }; };
  const tok = 'r'.repeat(40);
  assert.equal(await whoIs(req(tok), { fetchImpl: rejected }), null);
  assert.equal(await whoIs(req(tok), { fetchImpl: rejected }), null);
  assert.equal(calls, 1, 'a replayed rejected token does not reach the issuer again');
  calls = 0;
  const noSub = async () => { calls++; return { ok: true, status: 200, json: async () => ({ email: 'x@y' }) }; };
  await whoIs(req('s'.repeat(40)), { fetchImpl: noSub });
  await whoIs(req('s'.repeat(40)), { fetchImpl: noSub });
  assert.equal(calls, 1, 'an answer without a subject is a rejection');
  const ok = async () => ({ ok: true, status: 200, json: async () => ({ sub: 'u9' }) });
  const throttled = async () => ({ ok: false, status: 429, json: async () => ({}) });
  await assert.rejects(whoIs(req('t'.repeat(40)), { fetchImpl: throttled }), (e) => e.status === 503);
  assert.equal((await whoIs(req('t'.repeat(40)), { fetchImpl: ok })).sub, 'u9', 'throttling is not cached as a rejection');
  const garbled = async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); } });
  assert.equal(await whoIs(req('g'.repeat(40)), { fetchImpl: garbled }), null);
  assert.equal((await whoIs(req('g'.repeat(40)), { fetchImpl: ok })).sub, 'u9', 'an unreadable answer is not cached');
  clearAuthCache();
});

test('repeated rejected tokens from one client stop reaching the issuer (429); other clients are unaffected', async () => {
  clearAuthCache();
  const req = (t) => ({ headers: { authorization: 'Bearer ' + t } });
  const junk = (i) => req(`junk-${String(i).padStart(30, '0')}`);
  let calls = 0;
  const ok = async () => { calls++; return { ok: true, status: 200, json: async () => ({ sub: 'u2' }) }; };
  const rejected = async () => { calls++; return { ok: false, status: 401, json: async () => ({}) }; };
  const down = async () => { calls++; return { ok: false, status: 502, json: async () => ({}) }; };
  const t0 = 1_000_000;
  const good = req('g'.repeat(40));
  assert.equal((await whoIs(good, { fetchImpl: ok, bucket: 'a', now: t0 })).sub, 'u2');
  // Accepted tokens and issuer outages do not count against the client.
  for (let i = 0; i < MAX_REJECTED_SIGNINS; i++) {
    await whoIs(req(`fine-${String(i).padStart(30, '0')}`), { fetchImpl: ok, bucket: 'a', now: t0 });
    await assert.rejects(whoIs(req(`down-${String(i).padStart(30, '0')}`), { fetchImpl: down, bucket: 'a', now: t0 }), (e) => e.status === 503);
  }
  // A parallel burst is held to the limit too.
  calls = 0;
  const burst = await Promise.allSettled(Array.from({ length: MAX_REJECTED_SIGNINS + 5 }, (_, i) => whoIs(junk(i), { fetchImpl: rejected, bucket: 'a', now: t0 })));
  assert.equal(calls, MAX_REJECTED_SIGNINS);
  assert.equal(burst.filter((r) => r.status === 'rejected' && r.reason.status === 429).length, 5);
  await assert.rejects(whoIs(junk(100), { fetchImpl: rejected, bucket: 'a', now: t0 + 1000 }), (e) => e.status === 429 && e.retryAfter === REJECT_WINDOW_MS / 1000 - 1);
  assert.equal(calls, MAX_REJECTED_SIGNINS, 'the issuer is not asked once the limit is reached');
  assert.equal((await whoIs(good, { fetchImpl: ok, bucket: 'a', now: t0 })).sub, 'u2', 'a cached sign-in still passes');
  assert.equal(await whoIs(junk(101), { fetchImpl: rejected, bucket: 'b', now: t0 }), null, 'another client is not limited');
  assert.equal(await whoIs(junk(102), { fetchImpl: rejected, bucket: 'a', now: t0 + REJECT_WINDOW_MS }), null, 'the window expires');
  clearAuthCache();
});

test('DNS-over-HTTPS answers parse for every record type', () => {
  assert.equal(parseAnswer('TXT', '"v=spf1 include:a" " -all"'), 'v=spf1 include:a -all');
  assert.equal(parseAnswer('TXT', 'note="quoted" text'), 'note="quoted" text'); // Google DoH: bare text
  // RFC 1035 5.1 escapes in Cloudflare's presentation form: \DDD is a byte (UTF-8 rebuilt), \X is X.
  assert.equal(parseAnswer('TXT', '"v=spf1 \\034a\\" -all"'), 'v=spf1 "a" -all');
  assert.equal(parseAnswer('TXT', '"caf\\195\\169"'), 'caf\u00e9');
  assert.equal(parseAnswer('TXT', '"a\\\\b"'), 'a\\b');
  assert.equal(parseAnswer('TXT', '"x\\09"'), 'x09');
  assert.equal(parseAnswer('TXT', '"\u{1F512}\\032ok"'), '\u{1F512} ok');
  assert.deepEqual(parseAnswer('MX', '10 route1.mx.cloudflare.net.'), { priority: 10, exchange: 'route1.mx.cloudflare.net' });
  assert.equal(parseAnswer('NS', 'cecelia.ns.cloudflare.com.'), 'cecelia.ns.cloudflare.com');
  assert.deepEqual(parseAnswer('CAA', '0 issue "letsencrypt.org"'), { tag: 'issue', value: 'letsencrypt.org' });
  // RFC 3597 generic form some resolvers send for CAA
  assert.deepEqual(parseAnswer('CAA', '\\# 22 00 05 69 73 73 75 65 6c 65 74 73 65 6e 63 72 79 70 74 2e 6f 72 67'), { tag: 'issue', value: 'letsencrypt.org' });
  assert.deepEqual(parseAnswer('CAA', '\\# 2 00 09'), { tag: '', value: '\\# 2 00 09' }, 'truncated hex is not misread');
});

test('CLI scan keeps the MIL scope lock: an unlisted domain is refused before any lookup (exit 2)', async () => {
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const cli = fileURLToPath(new URL('../scripts/scan.js', import.meta.url));
  const env = { ...process.env, GNOSIS_EDITION: 'military', GNOSIS_ALLOWED_DOMAINS: 'allowed-unit.org', GNOSIS_OFFLINE: '1' };
  const r = spawnSync(process.execPath, [cli, 'not-allowed-unit.com'], { env, encoding: 'utf8', timeout: 20000 });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /not-allowed-unit\.com is not on GNOSIS_ALLOWED_DOMAINS/);
  assert.equal(r.stdout, '', 'no scan output');
});

test('MIL server audits a scan refused by the rate limit (every scan attempt leaves a trace)', async () => {
  const http = await import('node:http');
  const { spawn } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const idp = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ sub: 'u-audit' })); });
  await new Promise((r) => idp.listen(0, '127.0.0.1', r));
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-'));
  const file = join(dir, 'audit.jsonl');
  const port = 20000 + Math.floor(Math.random() * 20000);
  const env = { ...process.env, PORT: String(port), GNOSIS_EDITION: 'military', GNOSIS_ALLOWED_DOMAINS: 'allowed-unit.org', GNOSIS_OFFLINE: '1',
    GNOSIS_SCANS_PER_HOUR: '0', GNOSIS_AUDIT_FILE: file, GNOSIS_CID_USERINFO: `http://127.0.0.1:${idp.address().port}/userinfo`, GNOSIS_TRUST_PROXY: 'none' };
  const srv = spawn(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url))], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    await new Promise((resolve, reject) => {
      srv.stdout.on('data', (d) => { if (/listening/.test(d)) resolve(); });
      srv.on('exit', (c) => reject(new Error(`server exited ${c}`)));
      setTimeout(() => reject(new Error('server did not start')), 15000);
    });
    const r = await fetch(`http://127.0.0.1:${port}/api/scan?domain=allowed-unit.org`, { headers: { authorization: `Bearer ${'t'.repeat(40)}` } });
    assert.equal(r.status, 429);
    const entries = (await readFile(file, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(entries.length, 1);
    assert.equal(entries[0].event, 'scan.refused');
    assert.equal(entries[0].reason, 'rate-limit');
    assert.equal(entries[0].domain, 'allowed-unit.org');
    assert.equal(entries[0].sub, 'u-audit');
    assert.equal((await verifyAudit(file)).ok, true);
  } finally { srv.kill(); idp.close(); }
});

test('MIL server answers 429 with Retry-After after repeated rejected sign-ins', async () => {
  const http = await import('node:http');
  const { spawn } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  let calls = 0;
  const idp = http.createServer((req, res) => { calls++; res.writeHead(401); res.end(); });
  await new Promise((r) => idp.listen(0, '127.0.0.1', r));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const env = { ...process.env, PORT: String(port), GNOSIS_EDITION: 'military', GNOSIS_ALLOWED_DOMAINS: 'allowed-unit.org', GNOSIS_OFFLINE: '1',
    GNOSIS_CID_USERINFO: `http://127.0.0.1:${idp.address().port}/userinfo`, GNOSIS_TRUST_PROXY: 'none' };
  const srv = spawn(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url))], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    await new Promise((resolve, reject) => {
      srv.stdout.on('data', (d) => { if (/listening/.test(d)) resolve(); });
      srv.on('exit', (c) => reject(new Error(`server exited ${c}`)));
      setTimeout(() => reject(new Error('server did not start')), 15000);
    });
    const scan = (i) => fetch(`http://127.0.0.1:${port}/api/scan?domain=allowed-unit.org`, { headers: { authorization: `Bearer ${String(i).padStart(40, 'x')}` } });
    for (let i = 0; i < MAX_REJECTED_SIGNINS; i++) assert.equal((await scan(i)).status, 401);
    const r = await scan(MAX_REJECTED_SIGNINS);
    assert.equal(r.status, 429);
    assert.ok(Number(r.headers.get('retry-after')) > 0);
    assert.match((await r.json()).error, /failed sign-in/);
    assert.equal(calls, MAX_REJECTED_SIGNINS);
  } finally { srv.kill(); idp.close(); }
});
