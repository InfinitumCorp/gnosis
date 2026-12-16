import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { MAX_SEAL_TOKEN } from '../src/seal.js';
import { handle, staticPath, MAX_URL_LENGTH, BADGE_CSP, allow, refund, retryAfter, scanLimit, rateKey, publicOrigin, sealable, sealGaps, claimScan, _inflightForTests, _sizesForTests } from '../server.js';

function rawRequest(port, text) {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, '127.0.0.1', () => c.write(text));
    let buf = '';
    c.on('data', (d) => { buf += d; });
    c.on('end', () => resolve(buf));
    c.on('error', reject);
  });
}

test('a malformed absolute-form request URL gets 400 instead of crashing the server', async () => {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const out = await rawRequest(srv.address().port, 'GET http://[bad HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
    assert.match(out.split('\r\n')[0], /^HTTP\/1\.1 400/);
  } finally { srv.close(); }
});

test('an over-long request URL gets 414 before parsing; the longest seal link still fits', async () => {
  assert.ok(MAX_URL_LENGTH >= '/badge/'.length + MAX_SEAL_TOKEN + '.svg'.length);
  assert.ok(MAX_URL_LENGTH >= '/api/verify?seal='.length + MAX_SEAL_TOKEN);
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = srv.address().port;
    const long = await fetch(`http://127.0.0.1:${port}/api/health?x=${'a'.repeat(MAX_URL_LENGTH)}`);
    assert.equal(long.status, 414);
    assert.equal((await long.json()).error, 'Request URL too long');
    assert.equal(long.headers.get('cache-control'), 'no-store');
    const atLimit = `/api/health?x=${'a'.repeat(MAX_URL_LENGTH - '/api/health?x='.length)}`;
    assert.equal(atLimit.length, MAX_URL_LENGTH);
    const ok = await fetch(`http://127.0.0.1:${port}${atLimit}`);
    assert.equal(ok.status, 200);
  } finally { srv.close(); }
});

test('static files: only shipped file types are served; hidden names and traversal are refused', async () => {
  assert.equal(staticPath('/'), 'index.html');
  assert.equal(staticPath('/app.js'), 'app.js');
  assert.equal(staticPath('/verify.html'), 'verify.html');
  assert.equal(staticPath('/infinitum-logo.png'), 'infinitum-logo.png');
  for (const bad of ['/.env', '/.git/config', '/sub/.DS_Store', '/app.js.map', '/app.js.bak', '/backup.tar.gz', '/README', '/a\\b.js', '/x.js\0', '//']) {
    assert.equal(staticPath(bad), null, bad);
  }
  // A leading .. is collapsed at the root, so it can only ever name a file inside public/.
  assert.equal(staticPath('/../server.js'), 'server.js');
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = srv.address().port;
    const app = await fetch(`http://127.0.0.1:${port}/app.js`);
    assert.equal(app.status, 200);
    assert.match(app.headers.get('content-type'), /^text\/javascript/);
    for (const path of ['/.env', '/app.js.map', '/server.js.bak']) {
      const r = await fetch(`http://127.0.0.1:${port}${path}`);
      assert.equal(r.status, 404, path);
      await r.text();
    }
  } finally { srv.close(); }
});

test('405 answers carry Allow; HEAD /api/scan is refused instead of running a scan', async () => {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = srv.address().port;
    const post = await fetch(`http://127.0.0.1:${port}/api/health`, { method: 'POST' });
    assert.equal(post.status, 405);
    assert.equal(post.headers.get('allow'), 'GET, HEAD');
    const head = await fetch(`http://127.0.0.1:${port}/api/scan?domain=example.org`, { method: 'HEAD' });
    assert.equal(head.status, 405);
    assert.equal(head.headers.get('allow'), 'GET');
    const ok = await fetch(`http://127.0.0.1:${port}/api/health`, { method: 'HEAD' });
    assert.equal(ok.status, 200);
  } finally { srv.close(); }
});

test('rate-limit memory stays bounded and expired clients are swept', () => {
  const t0 = 1e12;
  for (let i = 0; i < 10050; i++) allow(`flood-${i}`, 12, t0);
  assert.ok(_sizesForTests().hits <= 10000);
  allow('late', 12, t0 + 3600001 + 60000);
  assert.equal(_sizesForTests().hits, 1);
});

test('readCapped stops reading an endless body at the cap', async () => {
  const { readCapped } = await import('../src/scan/web.js');
  let pulls = 0;
  const body = new ReadableStream({ pull(c) { pulls++; c.enqueue(new TextEncoder().encode('Contact: x\n'.repeat(100))); } });
  const text = await readCapped(new Response(body), 5000);
  assert.equal(text.length, 5000);
  assert.ok(pulls < 50);
  assert.equal(await readCapped(new Response('Contact: mailto:a@b.c'), 5000), 'Contact: mailto:a@b.c');
});

test('CT summary ignores look-alike domains that merely end with the same letters', async () => {
  const { summarizeCt } = await import('../src/scan/ct.js');
  const s = summarizeCt([
    { name_value: 'www.acme.com\nnotacme.com\ndev.notacme.com', not_after: '2999-01-01T00:00:00' },
    { name_value: '*.acme.com', not_after: '2999-01-01T00:00:00' },
  ], 'acme.com', 0);
  assert.equal(s.total, 1);
  assert.deepEqual(s.sample, ['www.acme.com']);
  assert.deepEqual(s.risky, []);
});

test('DMARC pct: absent or malformed means 100', async () => {
  const { dmarcPct } = await import('../src/scan/email.js');
  assert.equal(dmarcPct(undefined), 100);
  assert.equal(dmarcPct('abc'), 100);
  assert.equal(dmarcPct('150'), 100);
  assert.equal(dmarcPct('25'), 25);
  assert.equal(dmarcPct('0'), 0);
});

test('clientIp trusts only the configured proxy header', async () => {
  const { clientIp } = await import('../server.js');
  const req = { headers: { 'cf-connecting-ip': '1.1.1.1', 'x-forwarded-for': '2.2.2.2, 10.0.0.1' }, socket: { remoteAddress: '3.3.3.3' } };
  assert.equal(clientIp(req, undefined), '1.1.1.1');
  assert.equal(clientIp(req, 'cloudflare'), '1.1.1.1');
  assert.equal(clientIp(req, 'xff'), '2.2.2.2');
  assert.equal(clientIp(req, 'none'), '3.3.3.3');
  assert.equal(clientIp({ headers: {}, socket: { remoteAddress: '3.3.3.3' } }, 'cloudflare'), '3.3.3.3');
});

test('clientIp on Vercel ignores a CF-Connecting-IP the client sent itself', async () => {
  const { clientIp } = await import('../server.js');
  const on = (forged, from, extra = {}) => ({ behindVercel: true, headers: { 'cf-connecting-ip': forged, 'x-forwarded-for': from, ...extra }, socket: { remoteAddress: '10.0.0.1' } });
  assert.equal(clientIp(on('1.1.1.1', '203.0.113.9'), undefined), '203.0.113.9');
  assert.equal(clientIp(on('1.1.1.1', '2001:db8::9'), ''), '2001:db8::9');
  // Cloudflare in front of Vercel: the connecting address is Cloudflare's, so its header names the visitor.
  assert.equal(clientIp(on('198.51.100.7', '104.16.1.1'), undefined), '198.51.100.7');
  assert.equal(clientIp(on('198.51.100.7', '2606:4700::1'), undefined), '198.51.100.7');
  assert.equal(clientIp({ behindVercel: true, headers: { 'x-forwarded-for': '104.16.1.1' } }, undefined), '104.16.1.1');
  // An explicit setting still wins.
  assert.equal(clientIp(on('1.1.1.1', '203.0.113.9'), 'cloudflare'), '1.1.1.1');
});

test('the Vercel entry marks requests so the client address is read the Vercel way', async () => {
  const { default: vercel } = await import('../api/index.js');
  const req = { method: 'POST', url: '/api/index?p=/api/health', headers: {} };
  await vercel(req, { writeHead() {}, end() {} });
  assert.equal(req.behindVercel, true);
});

test('readAll returns small bodies and refuses oversized ones', async () => {
  const { readAll, TooLargeError } = await import('../src/scan/util.js');
  assert.equal(await readAll(new Response('{"a":1}'), 100), '{"a":1}');
  await assert.rejects(readAll(new Response('x'.repeat(200)), 100), TooLargeError);
  const declared = new Response('tiny', { headers: { 'content-length': '999999' } });
  await assert.rejects(readAll(declared, 100), TooLargeError);
  const stream = new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(64)); } }); // endless
  await assert.rejects(readAll(new Response(stream), 1000), TooLargeError);
});

test('hstsMaxAge accepts quoted values and spacing (RFC 6797)', async () => {
  const { hstsMaxAge } = await import('../src/scan/web.js');
  assert.equal(hstsMaxAge('max-age=31536000; includeSubDomains'), 31536000);
  assert.equal(hstsMaxAge('max-age="31536000"'), 31536000);
  assert.equal(hstsMaxAge('includeSubDomains; Max-Age = 600'), 600);
  assert.equal(hstsMaxAge('preload'), 0);
  assert.equal(hstsMaxAge(null), 0);
  assert.equal(hstsMaxAge('includeSubDomains, max-age=31536000'), 0, 'only the first header counts (RFC 6797 8.1)');
  assert.equal(hstsMaxAge('max-age=600, max-age=31536000'), 600);
  assert.equal(hstsMaxAge('max-age=31536000abc'), 0, 'not delta-seconds');
  assert.equal(hstsMaxAge('max-age="600'), 0, 'unterminated quote');
  assert.equal(hstsMaxAge('max-age=31536000 ; preload'), 31536000);
});

test('securityTxtStatus needs Contact and flags a past Expires (RFC 9116)', async () => {
  const { securityTxtStatus } = await import('../src/scan/web.js');
  const now = Date.parse('2026-12-10T00:00:00Z');
  assert.equal(securityTxtStatus('Contact: mailto:s@x.com\nExpires: 2027-06-01T00:00:00.000Z\n', now), 'ok');
  assert.equal(securityTxtStatus('Contact: mailto:s@x.com\r\nExpires: 2025-01-01T00:00:00Z\r\n', now), 'expired');
  assert.equal(securityTxtStatus('contact: https://x.com/sec\n', now), 'ok', 'no Expires is not held against it');
  assert.equal(securityTxtStatus('Contact: x\nExpires: soon\n', now), 'ok', 'unparseable Expires ignored');
  assert.equal(securityTxtStatus('<html>hello</html>', now), 'missing');
  assert.equal(securityTxtStatus(null, now), 'missing');
  assert.equal(securityTxtStatus('Contact:\nExpires: 2027-06-01T00:00:00.000Z\n', now), 'nocontact', 'empty Contact names nobody, but the file is there');
  // A served file without the standard Contact field (dropbox.com, seen live) is not 'missing'.
  assert.equal(securityTxtStatus('# Dropbox uses Intigriti\nBug Bounty Contact: bugbounty@x.com\nHiring: https://x.com/jobs\n', now, 'text/plain'), 'nocontact');
  assert.equal(securityTxtStatus('Policy: https://x.com/p\n', now), 'nocontact');
  assert.equal(securityTxtStatus('Not Found\n', now, 'text/plain'), 'missing', 'a plain soft 404 is not a file');
  assert.equal(securityTxtStatus('{"statusCode":404,"contact":"x"}', now, 'application/json'), 'missing');
  assert.equal(securityTxtStatus('<html><body>Hiring: yes</body></html>', now, 'text/html'), 'missing', 'HTML stays missing');
  assert.equal(securityTxtStatus('Contact:   \r\nContact: mailto:s@x.com\n', now), 'ok', 'a later Contact with a value counts');
  const soft404 = '<!doctype html>\n<html><body>\nContact: our sales team\n</body></html>';
  assert.equal(securityTxtStatus(soft404, now, 'text/html; charset=utf-8'), 'missing', 'HTML page with a Contact line is not a security.txt');
  assert.equal(securityTxtStatus('Contact: mailto:s@x.com\n', now, 'text/html'), 'ok', 'plain file mislabeled as HTML still counts');
});

test('securityTxtHomeHost: security.txt is also looked for where the home page leads, inside the domain', async () => {
  const { securityTxtHomeHost } = await import('../src/scan/web.js');
  // lufthansa.com (seen live): the apex has no file, the home page redirects to www, which publishes one.
  assert.equal(securityTxtHomeHost('lufthansa.com', 'lufthansa.com', 'https://www.lufthansa.com/'), 'www.lufthansa.com');
  assert.equal(securityTxtHomeHost('Example.com', 'example.com', 'https://Shop.Example.com/en/'), 'shop.example.com');
  assert.equal(securityTxtHomeHost('example.com', 'www.example.com', 'https://example.com/'), 'example.com', 'scanned on www, home on the apex');
  assert.equal(securityTxtHomeHost('example.com', 'example.com', 'https://example.com/home'), null, 'same host: nothing new to ask');
  assert.equal(securityTxtHomeHost('example.com', 'example.com', 'https://parent-brand.com/'), null, "another company's file does not count");
  assert.equal(securityTxtHomeHost('example.com', 'example.com', 'https://notexample.com/'), null, 'suffix match needs a dot');
  assert.equal(securityTxtHomeHost('example.com', 'example.com', 'http://www.example.com/'), null, 'plain HTTP is not where security.txt is read');
  assert.equal(securityTxtHomeHost('example.com', 'example.com', null), null, 'home page not read');
  assert.equal(securityTxtHomeHost('example.com', 'example.com', 'not a url'), null);
});

test('securityTxtCheck: falls back to the home page host only when the scanned host has no file', async () => {
  const { securityTxtCheck } = await import('../src/scan/web.js');
  const reader = (files) => {
    const asked = [];
    const read = async (h) => { asked.push(h); const v = files[h]; if (v instanceof Error) throw v; return v ?? 'missing'; };
    return { read, asked };
  };
  const one = (out) => { assert.equal(out.length, 1); assert.equal(out[0].id, 'web.securitytxt'); return out[0]; };
  const home = (u) => async () => u;

  // lufthansa.com (seen live): nothing on the apex, a valid file on www, where the home page goes.
  let r = reader({ 'www.lufthansa.com': 'ok' });
  let f = one(await securityTxtCheck('lufthansa.com', 'lufthansa.com', home('https://www.lufthansa.com/'), r.read));
  assert.equal(f.status, 'pass');
  assert.match(f.detail, /on www\.lufthansa\.com, where the home page leads/);
  assert.deepEqual(r.asked, ['lufthansa.com', 'www.lufthansa.com']);

  // A file on the scanned host is judged as it is; the home page is not even awaited.
  r = reader({ 'a.com': 'expired', 'www.a.com': 'ok' });
  let homeAsked = false;
  f = one(await securityTxtCheck('a.com', 'a.com', async () => { homeAsked = true; return 'https://www.a.com/'; }, r.read));
  assert.equal(f.status, 'warn');
  assert.doesNotMatch(f.detail, /where the home page leads/);
  assert.equal(homeAsked, false);
  assert.deepEqual(r.asked, ['a.com']);

  // Fallback file with problems names its host too.
  f = one(await securityTxtCheck('a.com', 'a.com', home('https://www.a.com/'), reader({ 'www.a.com': 'nocontact' }).read));
  assert.equal(f.status, 'warn'); assert.equal(f.weight, 0.5); assert.match(f.detail, /published \(on www\.a\.com/);
  f = one(await securityTxtCheck('a.com', 'a.com', home('https://www.a.com/'), reader({ 'www.a.com': 'expired' }).read));
  assert.match(f.detail, /security\.txt \(on www\.a\.com, where the home page leads\) has expired/);

  // Missing in both places: missing. Home page elsewhere (another company) or unread: no second request.
  for (const u of ['https://www.a.com/', 'https://parent.example/', null]) {
    r = reader({});
    f = one(await securityTxtCheck('a.com', 'a.com', home(u), r.read));
    assert.equal(f.status, 'warn'); assert.match(f.detail, /^No security\.txt/);
    assert.equal(r.asked.length, u === 'https://www.a.com/' ? 2 : 1);
  }

  // autodesk.com (seen live): none on the apex, www refuses with 403: unanswered, not missing.
  f = one(await securityTxtCheck('autodesk.com', 'autodesk.com', home('https://www.autodesk.com/'), reader({ 'www.autodesk.com': new Error('HTTP 403') }).read));
  assert.equal(f.status, 'info'); assert.equal(f.weight, 0);
  assert.match(f.detail, /could not be read right now on www\.autodesk\.com, where the home page leads \(HTTP 403\)/);

  // The scanned host itself blocked: unanswered, and no fallback.
  r = reader({ 'a.com': new Error('HTTP 403'), 'www.a.com': 'ok' });
  f = one(await securityTxtCheck('a.com', 'a.com', home('https://www.a.com/'), r.read));
  assert.equal(f.status, 'info'); assert.match(f.detail, /could not be read right now \(HTTP 403\)/);
  assert.deepEqual(r.asked, ['a.com']);
});

test('a hung scan section is cut off and reported, not left holding the request', async () => {
  const { settle } = await import('../src/scan/index.js');
  const t = Date.now();
  const r = await settle('narrative', new Promise(() => {}), 20);
  assert.ok(Date.now() - t < 1000);
  assert.equal(r.findings[0].id, 'narrative.error');
  assert.match(r.findings[0].detail, /timed out/);
  assert.deepEqual(await settle('dns', Promise.resolve({ findings: [], facts: 1 })), { findings: [], facts: 1 });
});

test('website requests: private IP literals refused; responses become standard Response objects', async () => {
  const { request } = await import('../src/scan/web.js');
  await assert.rejects(request('http://127.0.0.1:9/'), /non-public/);
  await assert.rejects(request('http://[::1]:9/'), /non-public/);
  await assert.rejects(request('ftp://example.org/'), /unsupported/);
  const srv = http.createServer((req, res) => {
    if (req.url === '/r') { res.writeHead(301, { location: 'https://x.example/' }); return res.end(); }
    if (req.url === '/empty') { res.writeHead(204); return res.end(); }
    // Over Node's 16 KB default, as webflow.com's two 8 KB CSP headers are; /huge is past the 64 KB cap.
    if (req.url === '/big') { res.writeHead(200, { 'x-big': 'a'.repeat(20000) }); return res.end('ok'); }
    if (req.url === '/huge') { res.writeHead(200, { 'x-big': 'a'.repeat(70000) }); return res.end('ok'); }
    if (req.url === '/slow') { res.writeHead(200); res.write('a'); return; } // never ends
    // Some anti-DDoS front ends never answer 'Connection: close' (mts.ru, beeline.ru, seen live).
    if (req.url === '/echo-cookie') { res.writeHead(200); return res.end(req.headers.cookie || '-'); }
    if (req.url === '/stall-on-close') { if (/close/i.test(req.headers.connection || '')) return; res.writeHead(200); return res.end('ok'); }
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': ['a=1', 'b=2'] }); res.end('Contact: mailto:s@x.com\n');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const anyLookup = (h, o, cb) => (typeof o === 'function' ? o : cb)(null, '127.0.0.1', 4);
  try {
    const ok = await request(`${base}/`, { lookup: anyLookup });
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('content-type'), 'text/plain');
    assert.match(await ok.text(), /^Contact:/);
    // Each Set-Cookie stays separate (the redirect follower's cookie jar reads them), and a cookie is sent back.
    assert.deepEqual(ok.headers.getSetCookie(), ['a=1', 'b=2']);
    assert.equal(await (await request(`${base}/echo-cookie`, { lookup: anyLookup, cookie: 'a=1; b=2' })).text(), 'a=1; b=2');
    assert.equal(await (await request(`${base}/echo-cookie`, { lookup: anyLookup })).text(), '-');
    const redir = await request(`${base}/r`, { lookup: anyLookup });
    assert.equal(redir.status, 301);
    assert.equal(redir.headers.get('location'), 'https://x.example/');
    assert.equal((await request(`${base}/empty`, { lookup: anyLookup })).body, null);
    assert.equal((await request(`${base}/big`, { lookup: anyLookup })).status, 200);
    await assert.rejects(request(`${base}/huge`, { lookup: anyLookup }), /Header overflow/i);
    const ka = await request(`${base}/stall-on-close`, { lookup: anyLookup, timeoutMs: 1000 });
    assert.equal(await ka.text(), 'ok');
    // keep-alive is only what is said: with no agent, the socket still closes once the response is read.
    for (let i = 0; i < 50 && await new Promise((r) => srv.getConnections((e, n) => r(n))); i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(await new Promise((r) => srv.getConnections((e, n) => r(n))), 0);
    const slow = await request(`${base}/slow`, { lookup: anyLookup, timeoutMs: 300 });
    await assert.rejects(slow.text());
  } finally { srv.closeAllConnections?.(); srv.close(); }
});

test('a refused scan (bad input) gives its rate-limit slot back', () => {
  const now = Date.now();
  for (let i = 0; i < 3; i++) assert.equal(allow('refund-ip', 3, now), true);
  assert.equal(allow('refund-ip', 3, now), false);
  refund('refund-ip');
  assert.equal(allow('refund-ip', 3, now), true);
  refund('nobody-ip'); // no entry: no-op
});

test('GNOSIS_SCANS_PER_HOUR: malformed values fall back to 12 instead of disabling the limit', () => {
  assert.equal(scanLimit(undefined), 12);
  assert.equal(scanLimit(''), 12);
  assert.equal(scanLimit('abc'), 12);
  assert.equal(scanLimit('-5'), 12);
  assert.equal(scanLimit('2.5'), 12);
  assert.equal(scanLimit('30'), 30);
  assert.equal(scanLimit('0'), 0);
});

test('rate-limit buckets: IPv6 per /64, IPv4-mapped as IPv4, everything else unchanged', () => {
  assert.equal(rateKey('2001:db8:1:2:aaaa::1'), '2001:db8:1:2::/64');
  assert.equal(rateKey('2001:DB8:1:2:ffff:ffff:ffff:ffff'), rateKey('2001:db8:1:2::9'));
  assert.notEqual(rateKey('2001:db8:1:3::1'), rateKey('2001:db8:1:2::1'));
  assert.equal(rateKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(rateKey('203.0.113.7'), '203.0.113.7');
  assert.equal(rateKey(''), '');
  assert.equal(rateKey('not-an-ip'), 'not-an-ip');
});

test('publicOrigin: seal links never get a double slash; junk falls back to localhost', () => {
  assert.equal(publicOrigin('https://gnosis.example/', 8787), 'https://gnosis.example');
  assert.equal(publicOrigin('https://gnosis.example//', 8787), 'https://gnosis.example');
  assert.equal(publicOrigin('https://example.net/gnosis/?x=1#y', 8787), 'https://example.net/gnosis');
  assert.equal(publicOrigin('HTTPS://Gnosis.Example:8443', 8787), 'https://gnosis.example:8443');
  assert.equal(publicOrigin('', 9000), 'http://localhost:9000');
  assert.equal(publicOrigin('gnosis.example', 8787), 'http://localhost:8787');
  assert.equal(publicOrigin('javascript:alert(1)', 8787), 'http://localhost:8787');
});

test('sealable: no seal for a scan that graded nothing (overall score null)', () => {
  assert.equal(sealable({ overall: { score: 72, grade: 'C' } }), true);
  assert.equal(sealable({ overall: { score: 0, grade: 'F' } }), true);
  assert.equal(sealable({ overall: { score: null, grade: '–' } }), false);
  assert.equal(sealable({}), false);
  assert.equal(sealable(null), false);
});

test('sealGaps: no seal when a core check (website, SPF, DMARC) could not complete', () => {
  const f = (id, status) => ({ id, status, weight: status === 'info' ? 0 : 2 });
  const scan = (web, mail, facts = {}) => ({ overall: { score: 100, grade: 'A' }, sections: { web: { findings: web, facts }, mail: { findings: mail }, dns: { findings: [f('dns.resolve', 'pass')] } } });
  const mailOk = [f('mail.spf', 'pass'), f('mail.dmarc', 'fail')];
  // Complete scan (a failing check is still graded).
  assert.deepEqual(sealGaps(scan([f('web.tls', 'pass'), f('web.h.content-security-policy', 'fail')], mailOk)), []);
  assert.deepEqual(sealGaps(scan([f('web.tls', 'fail')], mailOk)), []);
  // Both web ports timed out: web.tls is info, so the website was never graded (seen live: microsoft.com scored A 100).
  assert.deepEqual(sealGaps(scan([f('web.tls', 'info'), f('web.redirect', 'info')], mailOk)), ['website (HTTPS and security headers)']);
  // Certificate read, but the home page timed out: headers (CSP, HSTS, weight 2 each) never graded.
  assert.deepEqual(sealGaps(scan([f('web.tls', 'pass'), f('web.headers', 'info')], mailOk)), ['website (HTTPS and security headers)']);
  // The web section ran out of time.
  assert.deepEqual(sealGaps(scan([f('web.error', 'info')], mailOk)), ['website (HTTPS and security headers)']);
  // SPF / DMARC lookups that did not finish (a missing DMARC would otherwise be a weight-3 fail).
  assert.deepEqual(sealGaps(scan([f('web.tls', 'pass')], [f('mail.spf', 'info'), f('mail.dmarc', 'info')])), ['SPF', 'DMARC']);
  assert.deepEqual(sealGaps(scan([f('web.tls', 'pass')], [f('mail.error', 'info')])), ['SPF', 'DMARC']);
  // No public web address is an answer about the domain, not a gap; a failed lookup is a gap.
  assert.deepEqual(sealGaps(scan([f('web.reach', 'info')], mailOk, { skipped: 'none' })), []);
  assert.deepEqual(sealGaps(scan([f('web.reach', 'info')], mailOk, { skipped: 'private' })), []);
  assert.deepEqual(sealGaps(scan([f('web.reach', 'info')], mailOk, { skipped: 'unknown' })), ['website (HTTPS and security headers)']);
  assert.deepEqual(sealGaps(null), ['website (HTTPS and security headers)', 'SPF', 'DMARC']);
});

test('badge cache-control never outlives the seal', async () => {
  const { issueSeal, encodeSeal } = await import('../src/seal.js');
  const mk = (msAgo) => encodeSeal(issueSeal({
    domain: 'acme.com', scannedAt: new Date(Date.now() - msAgo).toISOString(), overall: { grade: 'B', score: 84 },
    pillars: { self: { grade: 'B' }, enemy: { grade: 'A' } }, sections: { web: { findings: [{ id: 'web.tls', status: 'pass', weight: 3 }] } },
  }));
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = srv.address().port;
    const get = (tok) => fetch(`http://127.0.0.1:${port}/badge/${tok}.svg`);
    const fresh = await get(mk(86400000));
    assert.equal(fresh.status, 200);
    assert.equal(fresh.headers.get('cache-control'), 'public, max-age=3600');
    // Two minutes before expiry: cached at most those two minutes.
    const near = await get(mk(30 * 86400000 - 120000));
    const age = Number(/max-age=(\d+)/.exec(near.headers.get('cache-control'))?.[1]);
    assert.ok(age > 0 && age <= 120, near.headers.get('cache-control'));
    const bad = await get('garbage');
    assert.equal(bad.status, 200);
    assert.equal(bad.headers.get('cache-control'), 'public, max-age=3600');
  } finally { srv.close(); }
});

test('badge SVGs get a lockdown CSP and stay embeddable cross-origin; pages keep the site CSP', async () => {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const port = srv.address().port;
    const badge = await fetch(`http://127.0.0.1:${port}/badge/garbage.svg`);
    assert.equal(badge.status, 200);
    assert.equal(badge.headers.get('content-type'), 'image/svg+xml');
    const csp = badge.headers.get('content-security-policy');
    assert.equal(csp, BADGE_CSP);
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /(^|; )sandbox($|;)/);
    assert.doesNotMatch(csp, /script-src|'self'/);
    assert.equal(badge.headers.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(badge.headers.get('x-content-type-options'), 'nosniff');
    await badge.arrayBuffer();
    const api = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.match(api.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(api.headers.get('cross-origin-resource-policy'), null);
    await api.arrayBuffer();
  } finally { srv.close(); }
});

test('retryAfter: seconds until the oldest counted scan leaves the hour window', () => {
  const t0 = 5_000_000_000;
  assert.equal(retryAfter('ra-none', t0), 3600); // nothing counted (e.g. limit 0): a full hour
  assert.equal(allow('ra-ip', 2, t0), true);
  assert.equal(allow('ra-ip', 2, t0 + 600_000), true);
  assert.equal(allow('ra-ip', 2, t0 + 900_000), false);
  assert.equal(retryAfter('ra-ip', t0 + 900_000), 2700); // oldest at t0 expires at t0 + 3600 s
  assert.equal(retryAfter('ra-ip', t0 + 3_599_999), 1); // rounds up, never 0
  assert.equal(retryAfter('ra-ip', t0 + 3_600_000), 600); // t0 gone; next oldest (+600 s) expires at +4200 s
});

test('GET /api/scan over the limit answers 429 with a Retry-After header', async () => {
  const prev = process.env.GNOSIS_SCANS_PER_HOUR;
  process.env.GNOSIS_SCANS_PER_HOUR = '0';
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const res = await fetch(`http://127.0.0.1:${srv.address().port}/api/scan?domain=ratelimit-retry-test.com`);
    assert.equal(res.status, 429);
    const ra = Number(res.headers.get('retry-after'));
    assert.ok(Number.isInteger(ra) && ra >= 1 && ra <= 3600, `retry-after ${ra}`);
  } finally {
    srv.close();
    if (prev === undefined) delete process.env.GNOSIS_SCANS_PER_HOUR; else process.env.GNOSIS_SCANS_PER_HOUR = prev;
  }
});

test('claimScan: joining an identical running scan costs no rate-limit slot', async () => {
  let release;
  let starts = 0;
  const start = () => { starts++; return new Promise((r) => { release = r; }); };
  const key = 'claim-join.example|';
  const first = claimScan(key, 'claim-ip', start, 1, 7_000_000_000);
  assert.ok(first && first.chargedAt === 7_000_000_000);
  assert.ok(_inflightForTests(key));
  // The bucket is now at its limit of 1, but a second tab for the same scan still joins it, uncharged.
  const second = claimScan(key, 'claim-ip', start, 1, 7_000_000_001);
  assert.equal(second.job, first.job);
  assert.equal(second.chargedAt, null);
  // A different scan from the same bucket needs a slot and is refused.
  assert.equal(claimScan('claim-other.example|', 'claim-ip', start, 1, 7_000_000_002), null);
  await new Promise((r) => setImmediate(r));
  assert.equal(starts, 1);
  release({ overall: { grade: 'A', score: 95 } });
  assert.deepEqual(await second.job, { overall: { grade: 'A', score: 95 } });
  assert.equal(_inflightForTests(key), false);
});

test('claimScan: a start function that throws synchronously rejects the job instead of escaping', async () => {
  const claim = claimScan('claim-throw.example|', 'claim-throw-ip', () => { throw Object.assign(new Error('bad'), { status: 400 }); }, 5);
  await assert.rejects(claim.job, /bad/);
  assert.equal(_inflightForTests('claim-throw.example|'), false);
});

test('refund(ip, at) removes that exact slot, not a newer one from a concurrent request', () => {
  const t = 8_000_000_000;
  assert.equal(allow('refund-at', 2, t), true);
  assert.equal(allow('refund-at', 2, t + 1000), true);
  refund('refund-at', t); // the first request's scan was bad input
  assert.equal(retryAfter('refund-at', t + 2000), 3599); // only the t + 1000 slot is still counted
  refund('refund-at', t); // already gone: no-op
  assert.equal(allow('refund-at', 2, t + 2000), true);
  assert.equal(allow('refund-at', 2, t + 3000), false);
});

test('another website cannot start scans from a visitor\'s browser', async () => {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  // http.get, not fetch(): fetch writes its own Sec-Fetch-Mode. The domain is invalid, so an accepted
  // request ends at input validation (400) without any scan.
  const status = (headers) => new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: srv.address().port, path: '/api/scan?domain=bad', headers, agent: false }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
  });
  const fetched = (site, mode, dest) => ({ 'sec-fetch-site': site, 'sec-fetch-mode': mode, 'sec-fetch-dest': dest });
  try {
    for (const [mode, dest] of [['no-cors', 'image'], ['no-cors', 'script'], ['cors', 'empty'], ['navigate', 'iframe']]) {
      assert.equal(await status(fetched('cross-site', mode, dest)), 403, `${mode} ${dest}`);
    }
    // The app's own calls, a followed link or typed address, and non-browser clients still work.
    assert.equal(await status(fetched('same-origin', 'cors', 'empty')), 400);
    assert.equal(await status(fetched('same-site', 'cors', 'empty')), 400);
    assert.equal(await status(fetched('none', 'navigate', 'document')), 400);
    assert.equal(await status(fetched('cross-site', 'navigate', 'document')), 400);
    assert.equal(await status({}), 400);
  } finally { srv.close(); }
});
