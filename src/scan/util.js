// Shared helpers for {GNOSIS} scans. Every network call is passive, public and time-boxed.
import { lookup } from 'node:dns/promises';
import net from 'node:net';

export const UA = 'GNOSIS-ExposureScan/0.1 (+https://infinitumcorporation.ai; passive public checks)';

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
  s = s.replace(/\.$/, '');                             // trailing dot
  s = s.replace(/^www\./, '');
  if (net.isIP(s)) return null;
  if (!HOST.test(s)) return null;
  if (/(^|\.)(localhost|local|internal|intranet|lan|home|corp|test|invalid|example)$/.test(s)) return null;
  return s;
}

// Private, loopback, link-local, CGNAT, multicast and reserved ranges are never fetched (SSRF guard).
export function isPublicAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    return true;
  }
  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    if (x === '::' || x === '::1') return false;
    if (x.startsWith('fe8') || x.startsWith('fe9') || x.startsWith('fea') || x.startsWith('feb')) return false;
    if (x.startsWith('fc') || x.startsWith('fd') || x.startsWith('ff')) return false;
    if (x.startsWith('::ffff:')) return isPublicAddress(x.slice(7));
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

export async function withTimeout(promise, ms, label = 'operation') {
  let t;
  const timer = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`${label} timed out`)), ms); });
  try { return await Promise.race([promise, timer]); } finally { clearTimeout(t); }
}

export async function fetchJson(url, ms = 12000) {
  const r = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json' }, signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const text = await r.text();
  try { return JSON.parse(text); } catch { throw new Error('not JSON'); }
}

// One finding. status: pass | warn | fail | info. weight: how much it moves the score.
export const finding = (id, title, status, detail, fix = null, weight = 1) => ({ id, title, status, detail, fix, weight });
