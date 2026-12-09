// Shadow IT and forgotten hosts: every subdomain that ever received a public certificate is in
// Certificate Transparency logs. Attackers read these logs first; so should you.
import { fetchJson, finding, TooLargeError, withTimeout } from './util.js';

const RISKY = /(^|[.-])(dev|test|staging|stage|uat|qa|old|legacy|backup|bak|tmp|temp|admin|internal|vpn|jenkins|gitlab|grafana|kibana|jira|confluence|phpmyadmin|db|sql|ftp|beta|demo|sandbox)([.-]|$)/;

export function summarizeCt(entries, domain, now = Date.now()) {
  const names = new Map(); // name -> latest not_after
  for (const e of entries) {
    for (const raw of String(e.name_value || '').split('\n')) {
      const n = raw.trim().toLowerCase().replace(/^\*\./, '');
      if (n !== domain && !n.endsWith(`.${domain}`)) continue; // not look-alikes such as notexample.com
      const exp = Date.parse(e.not_after || '') || 0;
      if (!names.has(n) || names.get(n) < exp) names.set(n, exp);
    }
  }
  const all = [...names.keys()].filter((n) => n !== domain).sort();
  const live = all.filter((n) => names.get(n) > now);
  const risky = all.filter((n) => RISKY.test(n.slice(0, -domain.length)));
  const wildcard = entries.some((e) => String(e.name_value || '').includes(`*.${domain}`));
  return { total: all.length, live: live.length, risky, wildcard, sample: all.slice(0, 40) };
}

export async function scanCt(domain) {
  const out = [];
  let s;
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json&exclude=expired`;
    // crt.sh is a free public service and often answers 502 under load: retry once after a pause.
    const rows = await withTimeout(fetchJson(url, 20000), 21000, 'Certificate Transparency')
      .catch(async (e) => {
        if (e instanceof TooLargeError) throw e; // a retry would only download it again
        await new Promise((r) => setTimeout(r, 2500));
        return withTimeout(fetchJson(url, 20000), 21000, 'Certificate Transparency');
      });
    s = summarizeCt(Array.isArray(rows) ? rows : [], domain);
  } catch (e) {
    if (e instanceof TooLargeError) {
      out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', 'info', 'This domain has more certificates in public logs than a quick scan can summarize.', 'Review your certificate inventory with a dedicated CT monitoring tool.', 0));
      return { findings: out, facts: null };
    }
    out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', 'info', `Certificate Transparency logs did not answer in time (${e.message}). Try again shortly.`, null, 0));
    return { findings: out, facts: null };
  }
  out.push(finding('ct.subdomains', 'Subdomain sprawl (CT logs)', s.live > 50 ? 'warn' : 'info',
    `${s.total} subdomain(s) appear in public certificate logs; ${s.live} have a currently valid certificate.`,
    s.live > 50 ? 'Inventory these hosts and retire the ones nobody owns.' : null, s.live > 50 ? 1 : 0));
  if (s.risky.length) {
    out.push(finding('ct.risky', 'Exposed staging and admin hosts', 'warn',
      `${s.risky.length} hostname(s) look like staging, admin or internal tools: ${s.risky.slice(0, 6).join(', ')}${s.risky.length > 6 ? '…' : ''}.`,
      'Put these behind SSO or a VPN, or take them off the public internet.', 2));
  } else {
    out.push(finding('ct.risky', 'Exposed staging and admin hosts', 'pass', 'No staging, admin or internal-looking hostnames in certificate logs.', null, 2));
  }
  return { findings: out, facts: s };
}
