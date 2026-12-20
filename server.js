// {GNOSIS}™ by Infinitum Corporation. Zero-dependency Node server: static app + scan API + Readiness Seal.
import './src/env.js'; // must stay first: cleans GNOSIS_* settings before other modules read them
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from './src/scan/index.js';
import net from 'node:net';
import { normalizeDomain, cleanName, ipv6Groups, embeddedV4 } from './src/scan/util.js';
import { issueSeal, verifySeal, encodeSeal, decodeSeal, sealKeys, badgeMaxAge } from './src/seal.js';
import { badgeSvg } from './src/badge.js';
import { currentEdition, inScope, publicConfig } from './src/edition.js';
import { whoIs } from './src/auth.js';
import { audit } from './src/audit.js';
import { createOntologyService, parseRoleMap, readJsonBody } from './src/ontology/api.js';

const EDITION = currentEdition();
const AUDIT_FILE = process.env.GNOSIS_AUDIT_FILE || 'gnosis-audit.jsonl';
// The Gnosis ontology (docs/ONTOLOGY.md): persisted to GNOSIS_ONTOLOGY_FILE, actions and writes audited in the
// hash-chained audit log. GNOSIS_ONTOLOGY_ROLES maps Cumulus://ID subjects to roles ("sub:reviewer|editor,sub2:admin").
const ONTOLOGY = createOntologyService({
  file: process.env.GNOSIS_ONTOLOGY_FILE || 'gnosis-ontology.json',
  auditLedger: AUDIT_FILE,
  roles: parseRoleMap(process.env.GNOSIS_ONTOLOGY_ROLES),
});

const ROOT = fileURLToPath(new URL('./public/', import.meta.url));
const PORT = Number(process.env.PORT || 8787);
// Seal links are built as <origin>/verify.html: a configured origin with a trailing slash would give
// https://host//verify.html, so trailing slashes (and any query or fragment) are dropped; a path prefix
// is kept for proxied deployments. Unparseable or non-http(s) values fall back to localhost.
export function publicOrigin(v, port = 8787) {
  try { const u = new URL(String(v || '')); if (u.protocol === 'https:' || u.protocol === 'http:') return u.origin + u.pathname.replace(/\/+$/, ''); } catch { /* fall back */ }
  return `http://localhost:${port}`;
}
const CONFIG = {
  // Cumulus://ID issuer. Russia deployments set GNOSIS_CID_ISSUER=https://ru-id.cumuluscloud.app (reachable without a VPN).
  cidIssuer: process.env.GNOSIS_CID_ISSUER || 'https://id.cumuluscloud.app',
  cidClient: process.env.GNOSIS_CID_CLIENT || 'gnosis',
  // Public Amplitude API key only (never the Secret key). Empty = analytics idle.
  amplitudeKey: process.env.GNOSIS_AMPLITUDE_KEY || '',
  publicOrigin: publicOrigin(process.env.GNOSIS_PUBLIC_ORIGIN, PORT),
};

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8', '.webmanifest': 'application/manifest+json' };

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  EDITION.analytics ? "connect-src 'self' https://api2.amplitude.com https://api.amplitude.com" : "connect-src 'self'",
  "form-action 'self' https://id.cumuluscloud.app https://ru-id.cumuluscloud.app",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "object-src 'none'",
].join('; ');

const SECURITY_HEADERS = {
  'content-security-policy': CSP,
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'cross-origin-opener-policy': 'same-origin',
  'x-frame-options': 'DENY',
};

// Badges are embedded with <img> on third-party pages, where scripts never run. Opened directly, though, an SVG
// is a document: lock it down so it can load and run nothing even if escaping ever slipped, and let other
// origins (including cross-origin-isolated pages) embed it.
export const BADGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox";
const BADGE_HEADERS = { 'content-security-policy': BADGE_CSP, 'cross-origin-resource-policy': 'cross-origin' };

// --- small in-memory rate limit and scan cache (single instance; swap for KV/Redis when scaled out) ---
const cache = new Map(); // key -> { at, scan }
const CACHE_MS = 10 * 60 * 1000;
const inflight = new Map(); // key -> Promise<scan> for scans still running
const hits = new Map();
const MAX_TRACKED = 10000; // bound memory: one map entry per client IP / cached scan
let lastSweep = 0;
function sweep(now) {
  if (now - lastSweep < 60000 && hits.size < MAX_TRACKED && cache.size < MAX_TRACKED) return;
  lastSweep = now;
  for (const [ip, list] of hits) if (!list.some((t) => now - t < 3600000)) hits.delete(ip);
  for (const [k, v] of cache) if (now - v.at >= CACHE_MS) cache.delete(k);
  // Still over the cap after dropping expired entries: drop the oldest (Map keeps insertion order).
  for (const m of [hits, cache]) for (const k of m.keys()) { if (m.size < MAX_TRACKED) break; m.delete(k); }
}
export const _sizesForTests = () => ({ hits: hits.size, cache: cache.size });
// Scans per client IP per hour. A malformed value (NaN, negative) would disable the limit outright
// (length >= NaN is never true), so anything but a whole number >= 0 falls back to 12.
export function scanLimit(v = process.env.GNOSIS_SCANS_PER_HOUR) {
  const n = Number(v);
  return v !== undefined && String(v).trim() !== '' && Number.isInteger(n) && n >= 0 ? n : 12;
}
export function allow(ip, limit = scanLimit(), now = Date.now()) {
  sweep(now);
  const list = (hits.get(ip) || []).filter((t) => now - t < 3600000);
  if (list.length >= limit) { hits.set(ip, list); return false; }
  list.push(now); hits.set(ip, list); return true;
}

// Seconds until the oldest counted scan for this bucket leaves the one-hour window, for the Retry-After
// header on a 429. At least 1 (a header of 0 invites an immediate retry loop); with a limit of 0 nothing
// ever frees up, so the full hour is reported.
export function retryAfter(ip, now = Date.now()) {
  const live = (hits.get(ip) || []).filter((t) => now - t < 3600000);
  if (!live.length) return 3600;
  return Math.max(1, Math.ceil((Math.min(...live) + 3600000 - now) / 1000));
}

// The rate-limit bucket for a client address. One IPv6 subscriber or cloud VM is handed a whole /64, so
// counting single IPv6 addresses would let one client rotate through endless free scans: IPv6 is counted
// per /64, and an IPv4-mapped address (::ffff:1.2.3.4, as a dual-stack socket reports it) as its IPv4.
export function rateKey(ip) {
  const s = String(ip || '');
  if (!net.isIPv6(s)) return s;
  const g = ipv6Groups(s);
  if (!g) return s;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return embeddedV4(g, 6);
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(':')}::/64`;
}

// Give back a slot (a scan refused as bad input, e.g. a domain with no DNS records, is not a scan). With
// `at`, the slot counted at that time is removed, so a concurrent request from the same bucket keeps its own;
// without it, the newest slot goes.
export function refund(ip, at) {
  const list = hits.get(ip);
  if (!list?.length) return;
  const i = at === undefined ? list.length - 1 : list.lastIndexOf(at);
  if (i >= 0) list.splice(i, 1);
}

// Join an identical scan that is already running, or start one if the bucket has a slot left. Joining costs
// no slot: like a cache hit, it starts no new scan and contacts nobody, so N tabs waiting on one scan are not
// charged N times. Returns null when a new scan is needed but the bucket is over its limit; otherwise
// { job, chargedAt } where chargedAt is the counted slot's time (null for a joiner) for refund().
export function claimScan(key, ip, start, limit = scanLimit(), now = Date.now()) {
  const running = inflight.get(key);
  if (running) return { job: running, chargedAt: null };
  if (!allow(ip, limit, now)) return null;
  const job = Promise.resolve().then(start)
    .then((s) => { cache.set(key, { at: Date.now(), scan: s }); return s; })
    .finally(() => inflight.delete(key));
  inflight.set(key, job);
  return { job, chargedAt: now };
}
export const _inflightForTests = (key) => inflight.has(key);

// A seal vouches for a grade. A scan where no check completed has no overall score (grade '–'):
// a signed, embeddable badge saying so would look like an endorsement, so none is issued.
export const sealable = (scan) => Number.isFinite(scan?.overall?.score);

// Core checks a seal's grade must include. A check that could not complete (both web ports timed out, an
// SPF or DMARC lookup that did not finish, a section that ran out of time) carries no weight, so the grade
// is computed from what is left: a host that drops this scanner's traffic would otherwise get a signed
// A without its website or a missing DMARC ever being graded. Returns the names of the missing checks
// ([] = complete). A domain with no public web address has no website to grade; a failed lookup is a gap.
const GRADED = ['pass', 'warn', 'fail'];
export function sealGaps(scan) {
  const all = Object.values(scan?.sections || {}).flatMap((s) => s?.findings || []);
  const graded = (id) => all.some((f) => f.id === id && GRADED.includes(f.status));
  const gaps = [];
  const noWebsite = ['none', 'private'].includes(scan?.sections?.web?.facts?.skipped);
  if (!noWebsite && (!graded('web.tls') || all.some((f) => f.id === 'web.headers'))) gaps.push('website (HTTPS and security headers)');
  if (!graded('mail.spf')) gaps.push('SPF');
  if (!graded('mail.dmarc')) gaps.push('DMARC');
  return gaps;
}

function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body);
  const payload = isBuf || typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(status, { ...SECURITY_HEADERS, 'content-type': isBuf || typeof body === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(payload);
}

// The public/ file a request path may serve, or null. Only file types the app ships (TYPES) are served:
// a stray source map, backup, archive or editor file dropped into public/ is never handed out as
// application/octet-stream. Hidden names (.env, .git/, .DS_Store) and backslashes are refused outright.
export function staticPath(path) {
  const rel = normalize(path === '/' ? '/index.html' : String(path || '')).replace(/^([/\\])+/, '');
  if (!rel || rel.includes('..') || rel.includes('\\') || rel.includes('\0')) return null;
  if (rel.split('/').some((seg) => seg.startsWith('.'))) return null;
  if (!Object.hasOwn(TYPES, extname(rel).toLowerCase())) return null;
  return rel;
}

async function serveStatic(res, path) {
  const rel = staticPath(path);
  if (!rel) return send(res, 404, 'Not found');
  const file = join(ROOT, rel);
  if (!file.startsWith(ROOT)) return send(res, 404, 'Not found');
  try {
    let data = await readFile(file);
    const type = TYPES[extname(file).toLowerCase()];
    if (type.startsWith('text/html')) {
      let html = data.toString('utf8')
        .replaceAll('%%CID_ISSUER%%', CONFIG.cidIssuer)
        .replaceAll('%%CID_CLIENT%%', CONFIG.cidClient)
        .replaceAll('%%AMPLITUDE_KEY%%', EDITION.analytics ? CONFIG.amplitudeKey : '')
        .replace('<html lang="en">', `<html lang="en" data-edition="${EDITION.id}">`);
      // Editions without analytics (MIL) never ship the Amplitude SDK at all.
      if (!EDITION.analytics) html = html.replace(/^\s*<(script|meta)[^>]*amplitude[^>]*>(<\/script>)?\s*$/gim, '');
      // Public editions have no sign-in: drop the Cumulus://ID bar, its script and the footer line.
      if (!EDITION.requireSignIn) html = html.replace(/<(script|div|span)\b[^>]*\bdata-signin\b[^>]*>[^<]*<\/\1>\s*/g, '');
      data = Buffer.from(html);
    } else if (!EDITION.analytics && /amplitude/.test(rel)) {
      return send(res, 404, 'Not found');
    }
    send(res, 200, data, { 'content-type': type, 'cache-control': type.startsWith('text/html') ? 'no-cache' : 'public, max-age=3600' });
  } catch { send(res, 404, 'Not found'); }
}

// Cloudflare's published edge ranges (https://www.cloudflare.com/ips/).
const CLOUDFLARE = new net.BlockList();
for (const cidr of ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
  '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14',
  '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
  '2a06:98c0::/29', '2c0f:f248::/32']) {
  const [address, prefix] = cidr.split('/');
  CLOUDFLARE.addSubnet(address, Number(prefix), net.isIPv6(address) ? 'ipv6' : 'ipv4');
}
const fromCloudflare = (ip) => net.isIP(ip) > 0 && CLOUDFLARE.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
const firstAddress = (v) => String(v || '').split(',')[0].trim().slice(0, 64);

// Which header carries the real client IP (used for the rate limit and the audit log). Clients can send
// these headers themselves, so trust only the one your proxy overwrites:
// GNOSIS_TRUST_PROXY=cloudflare (CF-Connecting-IP) | xff (first X-Forwarded-For, e.g. Vercel) | none (socket).
// Unset on Vercel (req.behindVercel, set by api/index.js): X-Forwarded-For, which Vercel overwrites, and
// CF-Connecting-IP only when that address is Cloudflare's, i.e. Cloudflare really is in front.
// Unset elsewhere keeps the original behaviour: CF-Connecting-IP, then X-Forwarded-For, then the socket.
export function clientIp(req, mode = process.env.GNOSIS_TRUST_PROXY) {
  const h = req.headers || {};
  const sock = req.socket?.remoteAddress || '';
  const m = String(mode || '').trim().toLowerCase();
  if (m === 'none') return firstAddress(sock);
  if (m === 'cloudflare') return firstAddress(h['cf-connecting-ip'] || sock);
  if (m === 'xff') return firstAddress(h['x-forwarded-for'] || sock);
  if (req.behindVercel) {
    const from = firstAddress(h['x-forwarded-for'] || sock);
    return (fromCloudflare(from) && firstAddress(h['cf-connecting-ip'])) || from;
  }
  return firstAddress(h['cf-connecting-ip'] || h['x-forwarded-for'] || sock);
}

// Optional company name, cleaned (see cleanName) so the scan cache and the seal lookup see the same key
// however the name was typed.
const nameParam = (url) => cleanName(url.searchParams.get('name'));

// Longest request target served. The largest legitimate one is a badge or verify link carrying a seal token
// (MAX_SEAL_TOKEN, 8192 chars; real tokens are about 550), so anything longer is refused before parsing.
export const MAX_URL_LENGTH = 10240;

// A scan is started by a plain GET, so any web page could make its visitors' browsers run scans (an <img> or a
// script tag is enough): using up their hourly limit, and spreading scans of a chosen domain over many addresses
// that the per-client limit cannot see. Browsers label such requests Sec-Fetch-Site: cross-site, which a page
// cannot forge. A link the person follows (a top-level navigation) and clients without the header still work.
export function crossSiteSubrequest(headers = {}) {
  return headers['sec-fetch-site'] === 'cross-site' && !(headers['sec-fetch-mode'] === 'navigate' && headers['sec-fetch-dest'] === 'document');
}

export async function handle(req, res) {
  if (typeof req.url !== 'string' || req.url.length > MAX_URL_LENGTH) return send(res, 414, { error: 'Request URL too long' });
  let url;
  // An absolute-form target like "http://[bad" makes URL() throw; unhandled, that would crash the process.
  try { url = new URL(req.url, 'http://local'); } catch { return send(res, 400, { error: 'Bad request' }); }
  const p = url.pathname;
  if (p === '/api/ontology/call') {
    if (req.method !== 'POST') return send(res, 405, { error: 'Method not allowed' }, { allow: 'POST' });
    return ontologyCall(req, res);
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' }, { allow: 'GET, HEAD' });
  // A HEAD scan would run the whole minute-long scan and use up a rate-limit slot just to drop the body.
  if (req.method === 'HEAD' && (p === '/api/scan' || p === '/api/seal')) return send(res, 405, { error: 'Method not allowed' }, { allow: 'GET' });

  try {
    if (p === '/api/health') return send(res, 200, { ok: true, product: '{GNOSIS}', edition: EDITION.id, sealKey: sealKeys().kid, devSealKey: sealKeys().dev });

    if (p === '/api/config') return send(res, 200, publicConfig(EDITION));

    // Schema only (types, links, metrics, actions, tool descriptors); no ontology data.
    if (p === '/api/ontology') return send(res, 200, await ONTOLOGY.describe());
    if (p === '/api/ontology/tools') return send(res, 200, { tools: await ONTOLOGY.tools() });

    if (p === '/api/scan') {
      if (crossSiteSubrequest(req.headers)) return send(res, 403, { error: 'Scans cannot be started from another website. Open {GNOSIS} and run the scan there.' });
      const domain = normalizeDomain(url.searchParams.get('domain') || '');
      if (!domain) return send(res, 400, { error: 'Enter a public domain name, like example.com.' });
      let who = null;
      if (EDITION.requireSignIn) {
        who = await whoIs(req, { bucket: rateKey(clientIp(req)) });
        if (!who) return send(res, 401, { error: 'Sign in with your Cumulus://ID to run a scan.' });
      }
      if (!inScope(domain, EDITION)) {
        if (EDITION.audit) await audit(AUDIT_FILE, { event: 'scan.refused', reason: 'out-of-scope', domain, sub: who?.sub || null, ip: clientIp(req) });
        return send(res, 403, { error: `${domain} is not on this organization's authorized domain list. {GNOSIS} MIL scans only your own assets.` });
      }
      const name = nameParam(url) || undefined;
      const key = `${domain}|${name || ''}`;
      const hit = cache.get(key);
      if (hit && Date.now() - hit.at < CACHE_MS) {
        if (EDITION.audit) await audit(AUDIT_FILE, { event: 'scan.cached', domain, sub: who?.sub || null, ip: clientIp(req) });
        return send(res, 200, { ...hit.scan, cached: true });
      }
      const ip = rateKey(clientIp(req));
      // Identical scans already running are shared rather than started again (each one queues GDELT calls).
      const claim = claimScan(key, ip, () => runScan(domain, { name, external: EDITION.externalSources, edition: EDITION.id }));
      if (!claim) {
        if (EDITION.audit) await audit(AUDIT_FILE, { event: 'scan.refused', reason: 'rate-limit', domain, sub: who?.sub || null, ip: clientIp(req) });
        return send(res, 429, { error: 'Scan limit reached for this hour. Sign in for continuous monitoring with {GNOSIS} Watch.' }, { 'retry-after': String(retryAfter(ip)) });
      }
      let scan;
      try { scan = await claim.job; } catch (e) {
        if (e.status === 400 && claim.chargedAt !== null) refund(ip, claim.chargedAt);
        // MIL audits every scan: one that failed still contacted (or tried to contact) the target.
        if (EDITION.audit) await audit(AUDIT_FILE, { event: 'scan.failed', reason: e.status === 400 ? 'bad-input' : 'error', domain, sub: who?.sub || null, ip: clientIp(req) });
        throw e;
      }
      if (EDITION.audit) await audit(AUDIT_FILE, { event: 'scan', domain, sub: who?.sub || null, ip: clientIp(req), grade: scan.overall.grade });
      return send(res, 200, scan);
    }

    if (!EDITION.publicSeals && (p === '/api/seal' || p.startsWith('/badge/'))) {
      return send(res, 404, { error: 'Public Readiness Seals are not available in this edition.' });
    }

    if (p === '/api/seal') {
      const domain = normalizeDomain(url.searchParams.get('domain') || '');
      const name = nameParam(url);
      const hit = domain && cache.get(`${domain}|${name}`);
      if (!hit || Date.now() - hit.at >= CACHE_MS) return send(res, 404, { error: 'Run a scan first; seals are issued only for a scan from the last 10 minutes.' });
      if (!sealable(hit.scan)) return send(res, 409, { error: 'This scan could not grade anything (no check completed), so there is nothing to seal. Scan again later.' });
      const gaps = sealGaps(hit.scan);
      if (gaps.length) return send(res, 409, { error: `This scan could not complete every core check (${gaps.join(', ')}), so its grade is incomplete and no seal is issued. Scan again in 10 minutes.` });
      const seal = issueSeal(hit.scan);
      const token = encodeSeal(seal);
      return send(res, 200, { seal, token, verifyUrl: `${CONFIG.publicOrigin}/verify.html#${token}`, badgeUrl: `${CONFIG.publicOrigin}/badge/${token}.svg` });
    }

    if (p === '/api/verify') {
      const seal = decodeSeal(url.searchParams.get('seal'));
      const v = verifySeal(seal);
      // Contents that failed the check are whatever the sender typed: never hand them back to be read as a grade.
      return send(res, 200, { ...v, payload: v.valid ? seal.payload : null });
    }

    if (p.startsWith('/badge/') && p.endsWith('.svg')) {
      const seal = decodeSeal(p.slice(7, -4));
      const v = verifySeal(seal);
      const maxAge = badgeMaxAge(seal, v);
      return send(res, 200, badgeSvg(seal?.payload, v), { ...BADGE_HEADERS, 'content-type': 'image/svg+xml', 'cache-control': maxAge ? `public, max-age=${maxAge}` : 'no-cache' });
    }

    return serveStatic(res, p);
  } catch (e) {
    return send(res, e.status || 500, { error: e.status ? e.message : 'The scan failed unexpectedly. Try again.' }, e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {});
  }
}

// POST /api/ontology/call {"tool": name, "arguments": {...}}: the agent surface. Signed-in callers only; a
// JSON body (which a cross-site form cannot send without a CORS preflight) and no cross-site subrequests.
async function ontologyCall(req, res) {
  try {
    if (crossSiteSubrequest(req.headers)) return send(res, 403, { error: 'The ontology cannot be called from another website.' });
    const who = await whoIs(req, { bucket: rateKey(clientIp(req)) });
    if (!who) return send(res, 401, { error: 'Sign in with your Cumulus://ID to use the ontology.' });
    const body = await readJsonBody(req);
    if (!body || typeof body !== 'object' || Array.isArray(body) || typeof body.tool !== 'string') return send(res, 400, { error: 'Send { "tool": name, "arguments": { ... } }.' });
    const result = await ONTOLOGY.call(body.tool, body.arguments ?? {}, who);
    return send(res, 200, { tool: body.tool, result });
  } catch (e) {
    return send(res, e.status || 500, { error: e.status ? e.message : 'The ontology request failed unexpectedly.' }, e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {});
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === normalize(process.argv[1])) {
  http.createServer(handle).listen(PORT, () => {
    const k = sealKeys();
    console.log(`{GNOSIS} listening on http://localhost:${PORT}${k.dev ? '  (development seal key: set GNOSIS_SEAL_KEY for production)' : ''}`);
  });
}
