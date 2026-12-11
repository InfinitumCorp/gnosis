// DNS lookups that tell "no record" apart from "could not ask". Captive resolvers, VPNs and some
// ISPs silently drop MX/NS/TXT queries; reporting those as "missing" would hand customers a false F.
// Order: Cloudflare DNS-over-HTTPS -> Google DNS-over-HTTPS -> the system resolver.
import { Resolver } from 'node:dns/promises';
import { UA } from './util.js';

const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
const DOH = [
  (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}&do=1`,
  (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}&do=1`,
];
const sys = new Resolver({ timeout: 4000, tries: 2 });

export class LookupError extends Error {}

// Cloudflare returns TXT in presentation form ("part1" "part2"); Google returns the bare text, which may
// itself contain quotes, so only data that starts and ends with a quote is split into strings.
const unquote = (s) => {
  const str = String(s).trim();
  if (!(str.length >= 2 && str.startsWith('"') && str.endsWith('"'))) return String(s);
  const parts = str.match(/"((?:[^"\\]|\\.)*)"/g);
  return parts ? decodeTxt(parts.map((p) => p.slice(1, -1)).join('')) : String(s);
};

// Presentation-form escapes (RFC 1035 5.1): \DDD is one byte by decimal value (non-ASCII or control
// bytes, e.g. UTF-8 in a verification token), \X is X itself. Bytes are rebuilt and read as UTF-8.
function decodeTxt(s) {
  if (!s.includes('\\')) return s;
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const d = s[i] === '\\' ? s.slice(i + 1, i + 4) : '';
    if (/^\d{3}$/.test(d) && Number(d) < 256) { out.push(Buffer.from([Number(d)])); i += 3; continue; }
    if (s[i] === '\\' && i + 1 < s.length) i++;
    const ch = String.fromCodePoint(s.codePointAt(i));
    out.push(Buffer.from(ch, 'utf8'));
    i += ch.length - 1;
  }
  return Buffer.concat(out).toString('utf8');
}

// A CAA property; critical: true only when the issuer-critical flag (128) is set (RFC 8659 4.1).
const caaRecord = (flags, tag, value) => ({ tag: String(tag).toLowerCase(), value, ...(Number(flags) & 128 ? { critical: true } : {}) });

export function parseAnswer(type, data) {
  if (type === 'TXT') return unquote(data);
  if (type === 'MX') { const [pri, ...host] = String(data).trim().split(/\s+/); return { priority: Number(pri), exchange: host.join(' ').replace(/\.$/, '') }; }
  if (type === 'NS' || type === 'CNAME') return String(data).replace(/\.$/, '');
  if (type === 'CAA' && /^\s*\\#\s+\d+/.test(String(data))) {
    // Generic RFC 3597 form (\# <len> <hex>), sent by some DoH resolvers: flags(1) taglen(1) tag value.
    const b = Buffer.from(String(data).trim().replace(/^\\#\s+\d+/, '').replace(/\s+/g, ''), 'hex');
    const n = b[1] || 0;
    return b.length >= 2 + n ? caaRecord(b[0], b.subarray(2, 2 + n).toString('latin1'), b.subarray(2 + n).toString('utf8')) : { tag: '', value: String(data) };
  }
  if (type === 'CAA') { const m = String(data).match(/^\s*(\d+)\s+(\w+)\s+"?([^"]*)"?/); return m ? caaRecord(m[1], m[2], m[3]) : { tag: '', value: String(data) }; }
  return String(data);
}

async function viaDoh(name, type, timeoutMs) {
  let lastErr;
  for (const url of DOH) {
    try {
      const r = await fetch(url(name, type), { headers: { accept: 'application/dns-json', 'user-agent': UA }, signal: AbortSignal.timeout(timeoutMs) });
      if (!r.ok) throw new Error(`DoH HTTP ${r.status}`);
      const j = await r.json();
      if (j.Status !== 0 && j.Status !== 3) throw new Error(`DNS status ${j.Status}`); // SERVFAIL etc. = unknown
      const answers = (j.Answer || []).filter((a) => a.type === TYPES[type]).map((a) => parseAnswer(type, a.data));
      // NXDOMAIN with no answer section: the name does not exist. A dangling CNAME also ends in NXDOMAIN
      // (for its target) but carries the CNAME, so it still counts as existing.
      return { answers, secure: Boolean(j.AD), nxdomain: j.Status === 3 && !(j.Answer || []).length };
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}

// Node's resolveCaa gives { critical, type: 'CAA', <tag>: value }. The tag is read from the key, not from a truthy
// value: 'issue ""' (empty value, no CA may issue) must stay an issue record, not become iodef.
export function caaFromSystem(c) {
  const tag = Object.keys(c || {}).find((k) => k !== 'critical' && k !== 'type');
  return tag ? caaRecord(c.critical, tag, String(c[tag] ?? '')) : { tag: '', value: '' };
}

async function viaSystem(name, type) {
  try {
    switch (type) {
      case 'A': return { answers: await sys.resolve4(name) };
      case 'AAAA': return { answers: await sys.resolve6(name) };
      case 'NS': return { answers: await sys.resolveNs(name) };
      case 'MX': return { answers: (await sys.resolveMx(name)).map((m) => ({ priority: m.priority, exchange: m.exchange })) };
      case 'TXT': return { answers: (await sys.resolveTxt(name)).map((p) => p.join('')) };
      case 'CAA': return { answers: (await sys.resolveCaa(name)).map(caaFromSystem) };
      default: throw new Error(`unsupported type ${type}`);
    }
  } catch (e) {
    if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') return { answers: [], nxdomain: e.code === 'ENOTFOUND' }; // a real "no record"
    throw e;
  }
}

// Returns { answers, secure } or throws LookupError when no resolver could answer.
export async function lookupDns(name, type, { timeoutMs = 6000 } = {}) {
  if (process.env.GNOSIS_OFFLINE !== '1') {
    try { return await viaDoh(name, type, timeoutMs); } catch { /* fall back */ }
  }
  try { return { ...(await viaSystem(name, type)), secure: null }; } catch (e) {
    throw new LookupError(`DNS ${type} lookup for ${name} failed (${e.code || e.message})`);
  }
}

// Same, but a failed lookup becomes null so callers can say "could not check".
export const tryDns = (name, type) => lookupDns(name, type).catch(() => null);
