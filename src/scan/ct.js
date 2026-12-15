// Shadow IT and forgotten hosts: every subdomain that ever received a public certificate is in
// Certificate Transparency logs. Attackers read these logs first; so should you.
import { fetchJson, finding, readAll, TooLargeError, UA, withTimeout } from './util.js';

// A numbered instance (dev2, staging01, db-1, jenkins3) is the same kind of host, so trailing digits count.
const RISKY = /(^|[.-])(dev|test|staging|stage|uat|qa|old|legacy|backup|bak|tmp|temp|admin|internal|vpn|jenkins|gitlab|grafana|kibana|jira|confluence|phpmyadmin|db|sql|ftp|beta|demo|sandbox)\d*([.-]|$)/;

export function summarizeCt(entries, domain, now = Date.now()) {
  const names = new Map(); // name -> latest not_after
  let wildcard = false; // a certificate for exactly *.<domain> (not *.<domain>.au, not *.sub.<domain>)
  for (const e of entries) {
    for (const raw of String(e.name_value || '').split('\n')) {
      const lower = raw.trim().toLowerCase();
      if (lower === `*.${domain}`) wildcard = true;
      const n = lower.replace(/^\*\./, '');
      if (n !== domain && !n.endsWith(`.${domain}`)) continue; // not look-alikes such as notexample.com
      if (!/^[a-z0-9_.-]+$/.test(n)) continue; // e-mail SANs (S/MIME certs: user@mail.example.com) and junk are not hosts
      const exp = Date.parse(e.not_after || '') || 0;
      if (!names.has(n) || names.get(n) < exp) names.set(n, exp);
    }
  }
  const all = [...names.keys()].filter((n) => n !== domain).sort();
  const live = all.filter((n) => names.get(n) > now);
  // Shortest names first: the report shows a handful, and admin.example.com says more than a 32-hex host.
  const risky = all.filter((n) => RISKY.test(n.slice(0, -domain.length))).sort((a, b) => a.length - b.length || (a < b ? -1 : 1));
  return { total: all.length, live: live.length, risky, wildcard, sample: all.slice(0, 40) };
}

const CERTSPOTTER = 'https://api.certspotter.com';

// Fallback CT source for when crt.sh is down (it often answers 502 under load): SSLMate Cert Spotter,
// free and unauthenticated with a small hourly quota. It returns unexpired issuances, paginated via
// Link rel="next"; at most `pages` pages are read within `budgetMs`, and complete=false means the counts
// are a floor. A later page that fails (quota, timeout, dropped or garbled answer) keeps the ones before it.
export async function certSpotterRows(domain, { fetchImpl = fetch, pages = 3, ms = 8000, budgetMs = Infinity, maxBytes = 4 * 1024 * 1024 } = {}) {
  let url = `${CERTSPOTTER}/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
  const rows = [];
  const deadline = Date.now() + budgetMs;
  for (let i = 0; i < pages; i++) {
    let r, j;
    try {
      r = await fetchImpl(url, { headers: { 'user-agent': UA, accept: 'application/json' }, signal: AbortSignal.timeout(Math.max(1, Math.min(ms, deadline - Date.now()))) });
      if (!r.ok) {
        r.body?.cancel().catch(() => {});
        throw new Error(`HTTP ${r.status}`);
      }
      try { j = JSON.parse(await readAll(r, maxBytes)); } catch (e) { if (e instanceof TooLargeError) throw e; throw new Error('not JSON'); }
      if (!Array.isArray(j)) throw new Error('unexpected answer');
    } catch (e) {
      if (i === 0 || e instanceof TooLargeError) throw e;
      return { rows, complete: false };
    }
    for (const c of j) rows.push({ name_value: (Array.isArray(c?.dns_names) ? c.dns_names : []).join('\n'), not_after: c?.not_after });
    const next = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(r.headers.get('link') || '');
    if (!next || !j.length) return { rows, complete: true };
    const u = new URL(next[1], url);
    if (u.origin !== CERTSPOTTER) return { rows, complete: false }; // never follow a link off the API host
    url = u.href;
  }
  return { rows, complete: false };
}

// crt.sh first; on failure Cert Spotter; then one more crt.sh try if time remains. Whole step <= budgetMs.
async function ctRows(domain, budgetMs = 45000) {
  const deadline = Date.now() + budgetMs;
  const left = () => deadline - Date.now();
  const url = `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json&exclude=expired`;
  const crtsh = (ms) => withTimeout(fetchJson(url, ms - 500), ms, 'Certificate Transparency')
    .then((rows) => {
      // An error object is not an empty log: reading it as one would report a clean pass.
      if (!Array.isArray(rows)) throw new Error('unexpected answer');
      return { rows, complete: true };
    });
  let firstErr;
  try { return await crtsh(Math.min(20000, left())); } catch (e) {
    if (e instanceof TooLargeError) throw e; // a retry would only download it again
    firstErr = e;
  }
  const room = Math.min(15000, left()); // the pages stop first, so a slow later one cannot lose the earlier ones
  try { return await withTimeout(certSpotterRows(domain, { budgetMs: room - 500 }), room, 'Certificate Transparency'); } catch (e) {
    if (e instanceof TooLargeError) throw e;
  }
  if (left() < 5000) throw firstErr;
  return crtsh(left());
}

export async function scanCt(domain) {
  const out = [];
  let s, complete;
  try {
    const r = await ctRows(domain);
    complete = r.complete;
    s = summarizeCt(r.rows, domain);
  } catch (e) {
    if (e instanceof TooLargeError) {
      out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', 'info', 'This domain has more certificates in public logs than a quick scan can summarize.', 'Review your certificate inventory with a dedicated CT monitoring tool.', 0));
      return { findings: out, facts: null };
    }
    out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', 'info', `Certificate Transparency logs did not answer in time (${e.message}). Try again shortly.`, null, 0));
    return { findings: out, facts: null };
  }
  out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', s.live > 50 ? 'warn' : 'info',
    complete
      ? `${s.total} subdomain(s) appear in public certificate logs; ${s.live} have a currently valid certificate.`
      : `At least ${s.total} subdomain(s) appear in public certificate logs; at least ${s.live} have a currently valid certificate.`,
    s.live > 50 ? 'Inventory these hosts and retire the ones nobody owns.' : null, s.live > 50 ? 1 : 0));
  if (s.risky.length) {
    out.push(finding('ct.risky', 'Exposed staging and admin hosts', 'warn',
      `${s.risky.length} hostname(s) look like staging, admin or internal tools: ${s.risky.slice(0, 6).join(', ')}${s.risky.length > 6 ? '…' : ''}.`,
      'Put these behind SSO or a VPN, or take them off the public internet.', 2));
  } else {
    out.push(complete
      ? finding('ct.risky', 'Exposed staging and admin hosts', 'pass', 'No staging, admin or internal-looking hostnames in certificate logs.', null, 2)
      // Only part of the log was read (quota or page limit): a clean sample is not a clean bill.
      : finding('ct.risky', 'Exposed staging and admin hosts', 'info', 'No staging, admin or internal-looking hostnames in the part of the certificate logs that could be read.', null, 0));
  }
  return { findings: out, facts: s };
}
