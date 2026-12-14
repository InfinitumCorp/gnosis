// Shared helpers for {GNOSIS} scans. Every network call is passive, public and time-boxed.
import { lookup } from 'node:dns/promises';
import { lookup as dnsLookup } from 'node:dns';
import net from 'node:net';
import { domainToASCII } from 'node:url';

export const UA = 'GNOSIS-ExposureScan/0.1 (+https://infinitumcorporation.ai; passive public checks)';
// A browser-compatible user agent that still names the scanner, for the HTTP->HTTPS check's second try.
// Some sites serve crawlers and non-browsers plain HTTP but redirect visitors (seen live: http://duckduckgo.com/
// answers 200 to a user agent carrying a URL; http://www.google.com/ answers 200 to any non-browser and 302 to
// https:// for Chrome and for this string), so only a browser-like client sees the redirect visitors get.
export const UA_VISITOR = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 GNOSIS-ExposureScan/0.1';

// A registrable hostname: letters, digits, hyphens, dots; at least one dot; no IP literals.
const HOST = /^(?=.{4,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}[a-z0-9]$/;

export function normalizeDomain(input) {
  if (typeof input !== 'string') return null;
  let s = input.trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');      // scheme
  s = s.split(/[/?#]/)[0];                              // path, query, fragment
  s = s.replace(/^[^@]*@/, '');                         // userinfo
  s = s.replace(/:\d+$/, '');                           // port
  s = s.replace(/[。．｡]/g, '.');          // ideographic / full-width dots
  s = s.replace(/\.$/, '');                             // trailing dot
  // Internationalized names (münchen.de, пример.рф) become their punycode form (xn--...), which is
  // what DNS, TLS and CT logs use. Invalid IDNs come back empty and are rejected below.
  if (/[^\x00-\x7f]/.test(s)) s = domainToASCII(s);
  s = s.replace(/^www\./, '');
  if (net.isIP(s)) return null;
  if (!HOST.test(s)) return null;
  // Special-use names (RFC 6761, 7686, 9476): also reverse-DNS zones (.arpa), Tor (.onion) and .alt.
  if (/(^|\.)(localhost|localdomain|local|internal|intranet|lan|home|corp|test|invalid|example|onion|arpa|alt)$/.test(s)) return null;
  return s;
}

// Optional company name, as used by the server and the CLI. Control characters and bidirectional controls
// (which could reorder the text of a report) are removed, whitespace is collapsed, and the name is cut to 80
// whole characters: a cut through an emoji or other non-BMP character would leave half of a surrogate pair,
// which makes encodeURIComponent throw and lose the narrative section.
export const MAX_NAME_CHARS = 80;
export function cleanName(input) {
  const s = String(input || '').toWellFormed().replace(/\s+/g, ' ')
    .replace(/[\p{Cc}\p{Bidi_Control}]/gu, '').replace(/ {2,}/g, ' ').trim();
  return Array.from(s).slice(0, MAX_NAME_CHARS).join('').trim();
}

export function ipv6Groups(ip) {
  let s = String(ip).toLowerCase().replace(/%.*$/, '');
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) {
    const p = dotted[1].split('.').map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    s = s.slice(0, -dotted[1].length) + `${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (parts.length === 1 ? head.length !== 8 : missing < 1) return null;
  const raw = [...head, ...(parts.length === 2 ? Array(missing).fill('0') : []), ...tail];
  if (raw.length !== 8 || raw.some((h) => !/^[0-9a-f]{1,4}$/.test(h))) return null;
  return raw.map((h) => parseInt(h, 16));
}
export const embeddedV4 = (g, i) => `${g[i] >> 8}.${g[i] & 255}.${g[i + 1] >> 8}.${g[i + 1] & 255}`;

// Private, loopback, link-local, CGNAT, multicast and reserved ranges are never fetched (SSRF guard).
// IPv4-mapped, NAT64 and 6to4 are judged by the IPv4 address they carry, in dotted or hex form.
export function isPublicAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    // Only 192.0.0.0/24 (IETF) and 192.0.2.0/24 (TEST-NET-1) are reserved: the rest of 192.0.0.0/16 is
    // public (WordPress.com serves from 192.0.78.0/24).
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return false;  // TEST-NET-3
    if (a === 192 && b === 88 && c === 99) return false;  // deprecated 6to4 relay anycast
    if (a === 198 && (b === 18 || b === 19)) return false;
    return true;
  }
  if (net.isIPv6(ip)) {
    const g = ipv6Groups(ip);
    if (!g) return false;
    const zeros = (n) => g.slice(0, n).every((x) => x === 0);
    if (zeros(5) && g[5] === 0xffff) return isPublicAddress(embeddedV4(g, 6));
    // IPv4-translated ::ffff:0:a.b.c.d (SIIT, RFC 2765/6052) reaches the IPv4 address it carries.
    if (zeros(4) && g[4] === 0xffff && g[5] === 0) return isPublicAddress(embeddedV4(g, 6));
    if (zeros(6)) return false;
    if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isPublicAddress(embeddedV4(g, 6));
    if (g[0] === 0x64 && g[1] === 0xff9b) return false;
    if (g[0] === 0x2002) return isPublicAddress(embeddedV4(g, 1));
    if (g[0] === 0x2001 && (g[1] === 0 || g[1] === 0xdb8)) return false;
    // Not globally reachable (IANA IPv6 special-purpose registry): discard-only and dummy 100::/63
    // (RFC 6666, 9780), benchmarking 2001:2::/48, documentation 3fff::/20 (RFC 9637), SRv6 SIDs 5f00::/16.
    if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] <= 1) return false;
    if (g[0] === 0x2001 && g[1] === 2 && g[2] === 0) return false;
    // The rest of IETF protocol assignments 2001::/23 is not globally reachable either (e.g. deprecated
    // ORCHID 2001:10::/28), except the registry's listed exceptions: anycast 2001:1::1-3/128, AMT
    // 2001:3::/32, AS112 2001:4:112::/48, LISP EIDs 2001:5::/32, ORCHIDv2 2001:20::/28, DRIP 2001:30::/28.
    if (g[0] === 0x2001 && g[1] < 0x200) {
      const anycast = g[1] === 1 && g.slice(2, 7).every((x) => x === 0) && g[7] >= 1 && g[7] <= 3;
      if (!(anycast || g[1] === 3 || (g[1] === 4 && g[2] === 0x112) || g[1] === 5 || (g[1] >= 0x20 && g[1] <= 0x3f))) return false;
    }
    if (g[0] === 0x3fff && g[1] <= 0x0fff) return false;
    if (g[0] === 0x5f00) return false;
    if ((g[0] & 0xfe00) === 0xfc00) return false;
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return false;
    if ((g[0] & 0xff00) === 0xff00) return false;
    return true;
  }
  return false;
}

export async function assertPublicHost(host) {
  const addrs = await lookup(host, { all: true });
  if (!addrs.length) throw new Error('no address');
  for (const a of addrs) if (!isPublicAddress(a.address)) throw new Error('resolves to a non-public address');
  return addrs.map((a) => a.address);
}

// A net/tls `lookup` that refuses non-public addresses at connect time, so a name that re-resolves
// between assertPublicHost and the connection (DNS rebinding) still cannot reach a private address.
export function publicLookup(hostname, opts, cb) {
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  dnsLookup(hostname, { ...opts, all: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!addrs.length || addrs.some((a) => !isPublicAddress(a.address))) {
      return cb(Object.assign(new Error('resolves to a non-public address'), { code: 'ENOTPUBLIC' }));
    }
    if (opts.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}

export async function withTimeout(promise, ms, label = 'operation') {
  let t;
  const timer = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`${label} timed out`)), ms); });
  try { return await Promise.race([promise, timer]); } finally { clearTimeout(t); }
}

export class TooLargeError extends Error {}

// Read a whole body but give up past `max` bytes (crt.sh answers tens of MB for very large domains,
// which would blow the serverless memory budget once parsed).
export async function readAll(r, max) {
  if (!r.body) return '';
  const declared = Number(r.headers?.get?.('content-length'));
  if (declared > max) { r.body.cancel().catch(() => {}); throw new TooLargeError('response too large'); }
  const reader = r.body.getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) { reader.cancel().catch(() => {}); throw new TooLargeError('response too large'); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function fetchJson(url, ms = 12000, { maxBytes = 16 * 1024 * 1024 } = {}) {
  const r = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json' }, signal: AbortSignal.timeout(ms) });
  if (!r.ok) { r.body?.cancel().catch(() => {}); throw new Error(`HTTP ${r.status}`); }
  const text = await readAll(r, maxBytes);
  try { return JSON.parse(text); } catch { throw new Error('not JSON'); }
}

// One finding. status: pass | warn | fail | info. weight: how much it moves the score.
export const finding = (id, title, status, detail, fix = null, weight = 1) => ({ id, title, status, detail, fix, weight });
