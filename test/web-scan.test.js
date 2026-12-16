// scanWeb end to end with the network replaced: DNS lookups, the TLS handshake and HTTP(S) requests
// are answered from a table, so no socket is ever opened.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { syncBuiltinESMExports } from 'node:module';

const noAddress = () => Object.assign(new Error('no address in tests'), { code: 'ENOTFOUND' });
let hosts, pages, requested;

mock.method(dns.promises, 'lookup', async (host) => {
  if (!hosts[host]) throw noAddress();
  return [{ address: hosts[host], family: 4 }];
});

mock.method(tls, 'connect', (opts, onConnect) => {
  const sock = new EventEmitter();
  Object.assign(sock, {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    getPeerCertificate: () => ({ issuer: { O: 'Test CA' }, valid_from: new Date(Date.now() - 30 * 86400000).toUTCString(), valid_to: new Date(Date.now() + 60 * 86400000).toUTCString(), subjectaltname: `DNS:${opts.host}` }),
    end() {},
    destroy() {},
  });
  queueMicrotask(onConnect);
  return sock;
});

for (const mod of [http, https]) {
  mock.method(mod, 'request', (url, opts, onResponse) => {
    const req = new EventEmitter();
    req.destroy = (e) => req.emit('error', e);
    req.end = () => queueMicrotask(() => {
      requested.push(url.href);
      const page = pages[url.href] || { status: 404 };
      const res = Readable.from(page.body ? [Buffer.from(page.body)] : []);
      Object.assign(res, { statusCode: page.status || 200, statusMessage: '', headers: page.headers || {} });
      onResponse(res);
    });
    return req;
  });
}
syncBuiltinESMExports();

const { scanWeb } = await import('../src/scan/web.js');

const DOMAIN = 'gnosis-fixture.com';
const HTML = 'text/html; charset=utf-8';
const redirect = (location) => ({ status: 301, headers: { location } });
const GOOD_HEADERS = {
  'content-type': HTML,
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=()',
};
const HEADER_IDS = ['web.h.strict-transport-security', 'web.h.content-security-policy', 'web.h.x-content-type-options', 'web.h.referrer-policy', 'web.h.permissions-policy'];

async function scan(home, { extra = {}, addresses = { [DOMAIN]: '93.184.216.34' } } = {}) {
  hosts = addresses;
  requested = [];
  const host = Object.keys(addresses)[0];
  pages = {
    [`http://${host}/`]: redirect(`https://${host}/`),
    [`https://${host}/`]: home,
    [`https://${host}/.well-known/security.txt`]: { headers: { 'content-type': 'text/plain' }, body: 'Contact: mailto:security@gnosis-fixture.com\n' },
    ...extra,
  };
  const { findings, facts } = await scanWeb(DOMAIN);
  return { findings, facts, f: Object.fromEntries(findings.map((x) => [x.id, x])) };
}

test('scanWeb passes a site that sends every header', async () => {
  const { findings, facts, f } = await scan({ headers: GOOD_HEADERS });
  assert.deepEqual(findings.map((x) => x.id), ['web.tls', 'web.tlsver', 'web.redirect', ...HEADER_IDS, 'web.h.frame', 'web.securitytxt']);
  assert.deepEqual(findings.filter((x) => x.status !== 'pass'), []);
  assert.equal(facts.status, 200);
});

test('scanWeb fails or warns each missing header and names the software version', async () => {
  const { facts, f } = await scan({ headers: { 'content-type': HTML, server: 'nginx/1.18.0' }, body: '<html><head></head></html>' });
  assert.deepEqual(HEADER_IDS.map((id) => f[id].status), ['fail', 'fail', 'warn', 'warn', 'warn']);
  assert.equal(f['web.h.frame'].status, 'warn');
  assert.equal(f['web.banner'].status, 'warn');
  assert.equal(facts.server, 'nginx/1.18.0');
});

test('scanWeb reads <meta> policies, but not for clickjacking protection', async () => {
  const body = `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'"><meta name="referrer" content="no-referrer"></head></html>`;
  const { f } = await scan({ headers: { 'content-type': HTML }, body });
  for (const id of ['web.h.content-security-policy', 'web.h.referrer-policy']) {
    assert.equal(f[id].status, 'pass', id);
    assert.match(f[id].detail, /<meta>/);
  }
  assert.equal(f['web.h.frame'].status, 'warn');
});

test('scanWeb does not grade the headers of a bot check or a refusal', async () => {
  for (const home of [{ status: 403 }, { status: 503 }, { headers: { 'content-type': HTML, 'cf-mitigated': 'challenge' } }]) {
    const { findings, f } = await scan(home);
    assert.equal(f['web.headers'].status, 'info');
    assert.deepEqual(findings.filter((x) => x.id.startsWith('web.h.')), []);
  }
});

test('scanWeb fails a home page that redirects to plain HTTP, and its HSTS with it', async () => {
  const { f } = await scan(redirect(`http://plain.${DOMAIN}/`), {
    addresses: { [DOMAIN]: '93.184.216.34', [`plain.${DOMAIN}`]: '93.184.216.34' },
    extra: { [`http://plain.${DOMAIN}/`]: { headers: GOOD_HEADERS } },
  });
  assert.equal(f['web.downgrade'].status, 'fail');
  assert.equal(f['web.h.strict-transport-security'].status, 'fail');
});

test('scanWeb never requests a redirect target on a private address', async () => {
  const { f } = await scan(redirect(`https://intranet.${DOMAIN}/`), {
    addresses: { [DOMAIN]: '93.184.216.34', [`intranet.${DOMAIN}`]: '10.0.0.5' },
  });
  assert.equal(f['web.headers'].status, 'info');
  assert.match(f['web.headers'].detail, /non-public address/);
  assert.deepEqual(requested.filter((u) => u.includes('intranet.')), []);
});

test('scanWeb checks www when the bare domain has no address, and skips a private one', async () => {
  const www = await scan({ headers: GOOD_HEADERS }, { addresses: { [`www.${DOMAIN}`]: '93.184.216.34' } });
  assert.equal(www.facts.host, `www.${DOMAIN}`);
  assert.equal(www.f['web.host'].status, 'info');
  assert.equal(www.f['web.h.content-security-policy'].status, 'pass');

  const priv = await scan({ headers: GOOD_HEADERS }, { addresses: { [DOMAIN]: '192.168.1.10' } });
  assert.equal(priv.facts.skipped, 'private');
  assert.deepEqual(priv.findings.map((x) => x.id), ['web.reach']);
  assert.deepEqual(requested, []);
});

// LinkedIn answers bots with 999, which Response refuses; the report must say what was answered.
test('scanWeb reports a status outside HTTP\'s range as a refusal, not as a failed request', async () => {
  const refusal = { status: 999 };
  const { findings, facts, f } = await scan(refusal, {
    extra: { [`http://${DOMAIN}/`]: refusal, [`https://${DOMAIN}/.well-known/security.txt`]: refusal },
  });
  assert.equal(facts.refused, 999);
  for (const id of ['web.headers', 'web.securitytxt']) {
    assert.equal(f[id].status, 'info', id);
    assert.match(f[id].detail, /HTTP 999/);
  }
  assert.equal(f['web.redirect'].status, 'info');
  assert.match(f['web.redirect'].detail, /Plain HTTP answered 999/);
  assert.deepEqual(findings.filter((x) => x.id.startsWith('web.h.')), []);
});
