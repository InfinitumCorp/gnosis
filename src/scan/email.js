// Email impersonation defense: can someone send mail that looks like it came from this domain?
import net from 'node:net';
import { tryDns } from './resolve.js';
import { assertPublicHost, finding, withTimeout } from './util.js';
import { request, readCapped, tlsReason } from './web.js';

// null = lookup failed (unknown), [] = no records.
const txt = async (name) => { const r = await tryDns(name, 'TXT'); return r ? r.answers : null; };

export function parseDmarc(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k) tags[k.trim().toLowerCase()] = v.join('=').trim();
  }
  return tags;
}

// RFC 7489 6.4: DMARC records use the DKIM tag-value syntax, where a tag name that occurs more than once makes
// the entire tag-list invalid (RFC 6376 3.2). 'v=DMARC1; p=none; p=reject' is therefore not a usable record,
// and receivers that do read it may take either value. Returns the first repeated tag (lower-cased) or null.
export function dmarcDuplicateTag(record) {
  const seen = new Set();
  for (const part of String(record || '').split(';')) {
    const k = part.split('=')[0].trim().toLowerCase();
    if (!k) continue;
    if (seen.has(k)) return k;
    seen.add(k);
  }
  return null;
}

// DMARC pct: an integer 0-100; absent or malformed means 100 (RFC 7489 6.3).
export function dmarcPct(v) {
  const n = Number(v);
  return v !== undefined && v !== '' && Number.isInteger(n) && n >= 0 && n <= 100 ? n : 100;
}

// RFC 7208 4.5: an SPF record is exactly "v=spf1" followed by a space or the end; "v=spf1-all" or
// "v=spf10" are not SPF and receivers ignore them.
export const isSpfRecord = (r) => /^v=spf1(\s|$)/i.test(String(r));

// A pass-qualified ip4/ip6 (or a/mx prefix) range wider than any single network holds (shorter than /8 for IPv4, /12 for
// IPv6, e.g. ip4:0.0.0.0/0 or the ip4:0.0.0.0/1 + ip4:128.0.0.0/1 pair) lets nearly any server pass SPF,
// whatever the final all says. Returns the first such term before the all mechanism, or null.
export function spfWideRange(spf) {
  if (!spf) return null;
  for (const t of spf.trim().split(/\s+/)) {
    if (/^[+\-~?]?all$/i.test(t)) break;
    const m = t.match(/^\+?(ip4|ip6):[^/]+\/(\d+)$/i);
    if (m && Number(m[2]) < (m[1].toLowerCase() === 'ip4' ? 8 : 12)) return t;
    // a and mx take the same prefix lengths (RFC 7208 5.3-5.4, dual-cidr-length): 'a/0' matches every
    // IPv4 address, 'mx//0' every IPv6 one, whatever the domain's own addresses are.
    const d = t.match(/^\+?(?:a|mx)(?::[^/]*)?(?:\/(\d+))?(?:\/\/(\d+))?$/i);
    if (d && ((d[1] !== undefined && Number(d[1]) < 8) || (d[2] !== undefined && Number(d[2]) < 12))) return t;
  }
  return null;
}

export function spfVerdict(spf) {
  if (!spf) return 'missing';
  if (spfWideRange(spf)) return 'wide';
  const all = spf.trim().split(/\s+/).find((t) => /^[+\-~?]?all$/i.test(t));
  if (!all) return 'neutral';
  const q = '+-~?'.includes(all[0]) ? all[0] : '+';
  return { '+': 'open', '-': 'strict', '~': 'soft', '?': 'neutral' }[q];
}

// SPF redirect= modifier (RFC 7208 6.1): used only when the record has no all mechanism.
// Returns the target domain, or null (none, or it uses macros we cannot expand).
export function spfRedirect(spf) {
  if (!spf || spf.trim().split(/\s+/).some((t) => /^[+\-~?]?all$/i.test(t))) return null;
  const m = spf.trim().split(/\s+/).map((t) => t.match(/^redirect=(.+)$/i)).find(Boolean);
  const target = m ? m[1].trim().toLowerCase().replace(/\.$/, '') : '';
  return target && !target.includes('%') && /^[a-z0-9_.-]+$/.test(target) ? target : null;
}

// RFC 7208 6: redirect= and exp= may each appear once; a record repeating either makes check_host() end
// in a permanent error, so SPF protects nothing (whatever the all says). Returns the repeated modifier or null.
export function spfDuplicateModifier(spf) {
  const seen = new Set();
  for (const t of String(spf || '').trim().split(/\s+/)) {
    const m = t.match(/^(redirect|exp)=/i);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (seen.has(k)) return k;
    seen.add(k);
  }
  return null;
}

// RFC 7208 4.6: a syntax error anywhere in a record (a mistyped mechanism such as ipv4: or includes:, a bad
// address or prefix length) is a permanent error, even when it follows the all. Returns the first bad term or
// null. Domain names and macros are not validated, so an unusual but working record is never condemned.
export function spfSyntaxError(spf) {
  const prefix = (v, max) => v === undefined || Number(v) <= max;
  const address = (value, isIp, max) => {
    const [ip, len, ...rest] = value.split('/');
    return !rest.length && isIp(ip) && (len === undefined || (/^\d{1,3}$/.test(len) && Number(len) <= max));
  };
  const valid = (term) => {
    if (/^[a-z][a-z0-9_.-]*=/i.test(term)) return true; // modifier: redirect=, exp=, or one receivers ignore
    const t = term.replace(/^[+\-~?]/, '');
    if (/^all$/i.test(t)) return true;
    if (/[;,]$/.test(t)) return false; // no domain or address ends this way (a pasted separator)
    if (/^(include|exists):./i.test(t)) return true;
    if (/^ptr(:.+)?$/i.test(t)) return true;
    const ip = t.match(/^ip([46]):(.+)$/i);
    if (ip) return ip[1] === '4' ? address(ip[2], net.isIPv4, 32) : address(ip[2], net.isIPv6, 128);
    if (/^(a|mx):[^/]*%/i.test(t)) return true; // macro delimiters may include '/'
    const host = t.match(/^(?:a|mx)(?::[^/]+)?(?:\/(\d{1,3}))?(?:\/\/(\d{1,3}))?$/i);
    return Boolean(host) && prefix(host[1], 32) && prefix(host[2], 128);
  };
  return String(spf || '').trim().split(/\s+/).slice(1).find((t) => !valid(t)) ?? null;
}

// A redirect= in force (no all mechanism) whose target uses macros: only a receiver can expand it.
const hasMacroRedirect = (spf) => {
  const terms = String(spf || '').trim().split(/\s+/);
  return !terms.some((t) => /^[+\-~?]?all$/i.test(t)) && terms.some((t) => /^redirect=.*%/i.test(t));
};

// Follow up to `hops` SPF redirects (receivers allow 10 DNS lookups, RFC 7208 4.6.4). Returns
// { verdict, via } where via is the last redirect target, or null when a redirect target could not be looked up.
export async function resolveSpfVerdict(spf, lookupTxt, hops = 10) {
  let rec = spf, via = null;
  const dup = spfDuplicateModifier(spf);
  if (dup) return { verdict: 'dupmod', via, mod: dup };
  const bad = spfSyntaxError(spf);
  if (bad) return { verdict: 'syntax', via, term: bad };
  // Mechanisms before a redirect are evaluated first, so a wide range there authorizes everyone too.
  const wide = spfWideRange(spf);
  if (wide) return { verdict: 'wide', via, wide };
  for (let i = 0; i < hops; i++) {
    const target = spfRedirect(rec);
    if (!target) break;
    const recs = await lookupTxt(target);
    if (!recs) return null;
    const next = recs.filter(isSpfRecord);
    via = target;
    // RFC 7208 6.1: a redirect to a domain without exactly one SPF record is a permanent error.
    if (next.length !== 1) return { verdict: 'broken', via };
    rec = next[0];
    const d = spfDuplicateModifier(rec);
    if (d) return { verdict: 'dupmod', via, mod: d };
    const term = spfSyntaxError(rec);
    if (term) return { verdict: 'syntax', via, term };
  }
  const w = spfWideRange(rec);
  if (w) return { verdict: 'wide', via, wide: w };
  return { verdict: hasMacroRedirect(rec) ? 'macro' : spfVerdict(rec), via };
}

// DNS-querying terms in an SPF evaluation (RFC 7208 4.6.4): include, a, mx, ptr, exists and redirect,
// counted through nested includes. Receivers stop at 10 and treat SPF as a permanent error.
// Returns the count (stops counting once past `limit`), or null when a lookup failed or the query
// budget ran out (unknown). Each include/redirect term counts before it is followed, so loops end.
// `broken`, when given, collects include: targets without exactly one SPF record (RFC 7208 5.2: permanent error).
// `open`, when given, collects { name, term } for pass-qualified include: targets (reached through
// pass-qualified includes before the all, or a redirect inside one) whose record passes every sender (+all or a wide range).
// `invalid`, when given, collects { name, term } (syntax error) or { name, dup } (repeated modifier) for targets
// reached through any include before the all whose own record is a permanent error.
export async function spfLookupCount(spf, lookupTxt, { limit = 10, maxQueries = 25, broken = null, open = null, invalid = null } = {}) {
  let count = 0, queries = 0;
  const walk = async (rec, passing = true, nested = false, reached = true) => {
    const terms = rec.trim().split(/\s+/).slice(1);
    const hasAll = terms.some((t) => /^[+\-~?]?all$/i.test(t));
    const targets = [];
    let beforeAll = true;
    for (const t of terms) {
      const inc = t.match(/^[+\-~?]?include:(.+)$/i);
      const red = t.match(/^redirect=(.+)$/i);
      if (/^[+\-~?]?all$/i.test(t)) beforeAll = false;
      if (inc) { count++; targets.push({ raw: inc[1], include: true, pass: passing && beforeAll && /^\+?include:/i.test(t), reach: reached && beforeAll }); }
      else if (red && !hasAll) { count++; targets.push({ raw: red[1], include: false, pass: passing, reach: reached }); }
      else if (/^[+\-~?]?(a|mx|ptr)([:/]|$)/i.test(t) || /^[+\-~?]?exists:/i.test(t)) count++;
    }
    for (const { raw, include, pass, reach } of targets) {
      if (count > limit) return;
      const name = raw.trim().toLowerCase().replace(/\.$/, '');
      if (name.includes('%') || !/^[a-z0-9_.-]+$/.test(name)) continue; // macros cannot be expanded here
      if (++queries > maxQueries) throw new Error('budget');
      const recs = await lookupTxt(name);
      if (!recs) throw new Error('lookup failed');
      const next = recs.filter(isSpfRecord);
      if (next.length === 1) {
        const dup = spfDuplicateModifier(next[0]);
        const bad = dup ? null : spfSyntaxError(next[0]);
        if (invalid && reach && (include || nested) && (dup || bad)) invalid.push(dup ? { name, dup } : { name, term: bad });
        // A redirect inside an included record hands that record's result to the include, so it counts too.
        if (open && pass && (include || nested)) {
          const term = spfWideRange(next[0]) || (spfVerdict(next[0]) === 'open' ? next[0].trim().split(/\s+/).find((x) => /^\+?all$/i.test(x)) : null);
          if (term) open.push({ name, term });
        }
        await walk(next[0], pass, nested || include, reach);
      }
      else if (broken && include) broken.push(name); // a broken redirect target is judged by resolveSpfVerdict
    }
  };
  try { await walk(spf); } catch { return null; }
  return count;
}

// MTA-STS policy file (RFC 8461 3.2): "key: value" lines. Returns { mode, mx, maxAge } or null when the
// body is not a valid STSv1 policy: wrong version, a mode other than enforce/testing/none, max_age missing
// or not an integer 0..31557600, or no mx line in enforce/testing mode. All of these are required fields,
// and senders (e.g. postfix-mta-sts-resolver) discard such a policy as a fetch error.
export function parseMtaStsPolicy(body) {
  const kv = { mx: [] };
  for (const line of String(body || '').split(/\r?\n/)) {
    const m = line.match(/^\s*([a-z_]+)\s*:\s*(.*?)\s*$/i);
    if (!m) continue;
    const k = m[1].toLowerCase();
    if (k === 'mx') kv.mx.push(m[2].toLowerCase());
    else if (!(k in kv)) kv[k] = m[2];
  }
  const mode = String(kv.mode || '').toLowerCase();
  if (kv.version !== 'STSv1' || !['enforce', 'testing', 'none'].includes(mode)) return null;
  if (!/^\d{1,10}$/.test(kv.max_age || '') || Number(kv.max_age) > 31557600) return null;
  if (mode !== 'none' && !kv.mx.length) return null;
  return { mode, mx: kv.mx, maxAge: Number(kv.max_age) };
}

// TXT records that are an _mta-sts / _smtp._tls record: the version must be followed by optional
// spaces and ';' (or the end), per the ABNF of RFC 8461 3.1 and RFC 8460 3. 'v=STSv1.0' or
// 'v=TLSRPTv1-x' is not a record, and senders ignore it.
export const isMtaStsRecord = (r) => /^v=STSv1[ \t]*(;|$)/i.test(String(r));
export const isTlsRptRecord = (r) => /^v=TLSRPTv1[ \t]*(;|$)/i.test(String(r));

// The id= of an _mta-sts TXT record (RFC 8461 3.1: sts-id = "id=" 1*32(ALPHA / DIGIT), REQUIRED), or null
// when it is missing or malformed. Senders treat a record without a valid id as no MTA-STS policy at all.
export function mtaStsRecordId(r) {
  const m = /;[ \t]*id=([A-Za-z0-9]{1,32})[ \t]*(;|$)/.exec(String(r || ''));
  return m ? m[1] : null;
}

// Does an MX host match a policy mx: pattern? "*.example.com" covers exactly one extra leftmost label (RFC 8461 4.1).
export function mxMatchesPolicy(host, patterns) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  return (patterns || []).some((p) => {
    const q = String(p).toLowerCase().replace(/\.$/, '');
    if (!q.startsWith('*.')) return h === q;
    const dot = h.indexOf('.');
    return dot > 0 && h.slice(dot + 1) === q.slice(2);
  });
}

// Fetch the policy the way a sending server does (RFC 8461 3.3): HTTPS with a valid certificate,
// no redirects, 200 only. Returns { policy } | { problem } (the policy is definitely not usable) |
// { unknown } (a timeout or reset: it may work for senders, it just did not answer us).
export async function fetchMtaStsPolicy(domain, { fetchUrl = (u) => request(u, { timeoutMs: 8000 }), checkHost = assertPublicHost } = {}) {
  const host = `mta-sts.${domain}`;
  try {
    await checkHost(host);
    const r = await fetchUrl(`https://${host}/.well-known/mta-sts.txt`);
    const body = await readCapped(r, 64 * 1024);
    if (r.status !== 200) return { problem: `the policy file returned HTTP ${r.status}${r.status >= 300 && r.status < 400 ? ' (senders do not follow redirects)' : ''}` };
    const policy = parseMtaStsPolicy(body);
    return policy ? { policy } : { problem: 'the policy file is not a valid STSv1 policy' };
  } catch (e) {
    // Certificate errors (expired, wrong name) are why senders refuse a policy, so they are named.
    const why = /CERT|certificate/i.test(`${e?.code} ${e?.message}`) ? 'invalid certificate' : tlsReason(e) || 'request failed';
    // No answer, no route from here (e.g. IPv6-only host, no IPv6 egress) or a lookup that did not complete.
    if (['timed out', 'connection reset', 'network unreachable', 'DNS lookup failed'].includes(why)) return { unknown: why };
    if (why === 'no address') return { problem: `${host}, where the policy file must be served, has no address` };
    return { problem: `the policy file at https://${host}/ could not be fetched (${why})` };
  }
}

// Classify MX answers. A null MX (RFC 7505, exchange ".") means the domain accepts no mail,
// so a lone null record must not be reported as a mail server or trigger mail-transport checks.
export function mxStatus(answers) {
  const mx = (answers || []).filter((m) => m.exchange);
  return { sendsMail: mx.length > 0, nullMx: (answers || []).length > 0 && mx.length === 0, mx };
}

// RFC 7489 6.4: a DMARC record starts with the v tag, whitespace allowed around '=' ("v = DMARC1; p=reject"),
// and DMARC1 is followed by ';', whitespace or the end; "v=DMARC10" or "v=DMARC1x" are not DMARC.
export const isDmarcRecord = (r) => /^v[ \t]*=[ \t]*DMARC1([ \t;]|$)/i.test(String(r));

// Relevant DMARC record set: _dmarc.<domain>, else the nearest parent's (RFC 7489 6.6.3 organizational
// domain, done as the DMARCbis tree walk since we carry no public suffix list; the bare TLD is never asked).
// Returns { records, at } (at = the domain whose _dmarc answered, null when none did) or null when a
// lookup on the way failed (unknown, not "missing").
export async function findDmarc(domain, lookupTxt = txt) {
  const labels = domain.split('.');
  for (let i = 0; labels.length - i >= 2 && i < 8; i++) {
    const name = labels.slice(i).join('.');
    const recs = await lookupTxt(`_dmarc.${name}`);
    if (!recs) return null;
    const records = recs.filter(isDmarcRecord);
    if (records.length) return { records, at: name };
  }
  return { records: [], at: null };
}

// RFC 7489 7.1: a report address outside the policy domain's organization gets reports only if its domain
// publishes "<policy domain>._report._dmarc.<destination>" TXT "v=DMARC1"; otherwise receivers send it nothing.
// Returns the destination domains when every rua address is such an unauthorized one, else null. Anything not
// certain is null: an internal address (without a public suffix list, a shared last two labels counts), an
// https: or unreadable URI, a failed lookup, or more than `limit` destinations.
export async function ruaUnauthorized(rua, at, lookupTxt, limit = 5) {
  const org = (d) => d.split('.').slice(-2).join('.');
  const hosts = new Set();
  for (const uri of String(rua || '').split(',')) {
    if (!uri.trim()) continue;
    const m = uri.trim().match(/^mailto:[^!?@\s]+@([a-z0-9_.-]+?)\.?(?:![0-9]+[kmgt]?)?$/i);
    const host = m?.[1].toLowerCase();
    if (!host || !host.includes('.') || org(host) === org(at)) return null;
    hosts.add(host);
  }
  if (!hosts.size || hosts.size > limit) return null;
  const answers = await Promise.all([...hosts].map((h) => lookupTxt(`${at}._report._dmarc.${h}`)));
  return answers.every((recs) => recs && !recs.some(isDmarcRecord)) ? [...hosts] : null;
}

export async function scanEmail(domain) {
  const out = [];
  const unknown = (id, title) => finding(id, title, 'info', 'This could not be checked from here right now (the DNS lookup did not complete).', null, 0);
  const [mxR, rootTxt, dmarcSet, stsTxt, rptTxt] = await Promise.all([
    tryDns(domain, 'MX'), txt(domain), findDmarc(domain), txt(`_mta-sts.${domain}`), txt(`_smtp._tls.${domain}`),
  ]);
  const { mx, nullMx, sendsMail } = mxStatus(mxR ? mxR.answers : []);

  out.push(mxR
    ? finding('mail.mx', 'Mail servers', 'info', nullMx
      ? 'This domain publishes a null MX record and does not accept email.'
      : sendsMail ? `Mail is handled by ${[...mx].sort((a, b) => a.priority - b.priority || (a.exchange < b.exchange ? -1 : a.exchange > b.exchange ? 1 : 0)).slice(0, 3).map((m) => m.exchange).join(', ')}${mx.length > 3 ? ', …' : '.'}` : 'No MX record: this domain does not receive email.', null, 0)
    : unknown('mail.mx', 'Mail servers'));

  const spfRecords = rootTxt ? rootTxt.filter(isSpfRecord) : null;
  const spf = spfRecords?.[0] || null;
  const dmarcAll = dmarcSet ? dmarcSet.records : null;
  // Inherited from a parent: the parent's sp= (subdomain policy) applies, else its p=.
  const inherited = dmarcSet?.at && dmarcSet.at !== domain ? dmarcSet.at : null;
  const from = inherited ? ` (inherited from ${inherited})` : '';
  const dmarcRec = dmarcAll ? dmarcAll[0] || null : undefined;
  // Effective DMARC policy rejects all unauthenticated mail (a single record, p=reject or inherited sp=reject, pct=100).
  const dmarcTags = dmarcRec && dmarcAll.length === 1 ? parseDmarc(dmarcRec) : null;
  // An invalid sp= falls back to p= (RFC 7489 6.3).
  const validPolicy = (v) => ['none', 'quarantine', 'reject'].includes(String(v || '').toLowerCase());
  const dmarcTag = inherited && validPolicy(dmarcTags?.sp) ? 'sp' : 'p';
  // RFC 7489 6.6.3 step 6: a record whose sp= is present but not none/quarantine/reject is not applied as
  // written: receivers act as p=none (when rua is valid) or skip DMARC, for the domain itself too.
  const dmarcBadSp = Boolean(dmarcTags) && dmarcTags.sp !== undefined && !validPolicy(dmarcTags.sp);
  const dmarcDup = dmarcTags ? dmarcDuplicateTag(dmarcRec) : null;
  const dmarcRejectsAll = Boolean(dmarcTags) && !dmarcBadSp && !dmarcDup && String(dmarcTags[dmarcTag] || '').toLowerCase() === 'reject' && dmarcPct(dmarcTags.pct) === 100;
  const mtaSts = stsTxt ? stsTxt.find(isMtaStsRecord) || null : undefined;
  // RFC 8461 3.1: more than one STSv1 record means senders assume no MTA-STS policy at all.
  const stsCount = stsTxt ? stsTxt.filter(isMtaStsRecord).length : 0;
  const tlsRpt = rptTxt ? rptTxt.find(isTlsRptRecord) || null : undefined;
  // RFC 8460 3: unless exactly one v=TLSRPTv1 record remains, senders assume no TLS-RPT at all.
  const rptCount = rptTxt ? rptTxt.filter(isTlsRptRecord).length : 0;

  if (!spfRecords) {
    out.push(unknown('mail.spf', 'Sender policy (SPF)'));
  } else if (spfRecords.length > 1) {
    out.push(finding('mail.spf', 'Sender policy (SPF)', 'fail', 'More than one SPF record: receivers treat this as a permanent error and SPF stops protecting you.', 'Merge them into a single v=spf1 record.', 2));
  } else {
    // The lookup count is best effort: time-boxed, and an unknown count never changes the verdict.
    const broken = [], open = [], invalid = [];
    const [r, lookups] = await Promise.all([
      resolveSpfVerdict(spf, txt),
      spf ? withTimeout(spfLookupCount(spf, txt, { broken, open, invalid }), 8000, 'SPF lookups').catch(() => null) : null,
    ]);
    let v = r ? r.verdict : 'unknown';
    // Verdicts that a failing or wide-open include: overrides.
    const gradedByAll = ['strict', 'soft', 'neutral', 'macro'];
    if (lookups > 10 && v !== 'missing' && v !== 'unknown') v = 'toomany';
    // Forged mail matches no mechanism, so evaluation always reaches a broken include and ends in a
    // permanent error before -all/~all applies. Only trusted when the whole walk completed.
    else if (lookups !== null && broken.length && gradedByAll.includes(v)) v = 'badinclude';
    // Likewise an included record with a syntax error or repeated modifier is a permanent error.
    else if (invalid.length && gradedByAll.includes(v)) v = 'invalidinclude';
    // An included record that passes every sender makes the include match any server, so the final
    // -all/~all is never reached. A found one is certain even if the rest of the walk did not finish.
    else if (open.length && gradedByAll.includes(v)) v = 'openinclude';
    const via = r?.via ? ` (via redirect to ${r.via})` : '';
    const map = {
      unknown: ['info', 'SPF redirects to another domain whose record could not be looked up right now.', null, 0],
      dupmod: ['fail', `The SPF record${via ? ` at ${r?.via}` : ''} contains ${r?.mod}= more than once, so receivers treat SPF as a permanent error and it protects nothing.`, `Keep a single ${r?.mod}= in the record.`, 2],
      syntax: ['fail', `The SPF record${via ? ` at ${r?.via}` : ''} has a syntax error ("${r?.term?.slice(0, 60)}"), so receivers treat SPF as a permanent error and it protects nothing.`, 'Correct or remove that term (for example ip4:, not ipv4:).', 2],
      broken: ['fail', `SPF redirects to ${r?.via}, which does not publish exactly one SPF record, so receivers treat SPF as a permanent error.`, 'Point redirect= at a domain with a single valid v=spf1 record.', 2],
      missing: dmarcRejectsAll
        ? ['warn', `No SPF record. DMARC ${dmarcTag}=reject${from} still stops forged mail at receivers that check it, but some filters rely on SPF alone.`, 'Publish v=spf1 with your real senders and -all (just v=spf1 -all if this domain sends no mail).', 2]
        : ['fail', 'No SPF record: anyone can claim to send mail from this domain.', 'Publish v=spf1 with your real senders and end it with -all (or ~all while testing); just v=spf1 -all if this domain sends no mail.', 2],
      badinclude: ['fail', `SPF includes ${broken[0]}, which does not publish exactly one SPF record, so receivers stop with a permanent error before the final all rule, and forged mail is not rejected by SPF.`, `Remove or correct include:${broken[0]}.`, 2],
      invalidinclude: ['fail', `SPF includes ${invalid[0]?.name}, whose record ${invalid[0]?.dup ? `contains ${invalid[0].dup}= more than once` : `has a syntax error ("${invalid[0]?.term?.slice(0, 60)}")`}, so receivers treat your SPF as a permanent error and it protects nothing.`, `Remove include:${invalid[0]?.name} or have its owner correct that record.`, 2],
      openinclude: ['fail', `SPF includes ${open[0]?.name}, whose record contains ${open[0]?.term}, so every server on the internet passes your SPF through that include.`, `Remove include:${open[0]?.name} or have its owner replace ${open[0]?.term} with their real sending addresses.`, 2],
      toomany: ['fail', `SPF needs more than 10 DNS lookups through its includes, so receivers treat it as a permanent error and it protects nothing.`, 'Remove unused include: entries or flatten the record to 10 lookups or fewer.', 2],
      open: ['fail', `SPF ends in +all${via}, which authorizes every server on the internet.`, 'Replace +all with -all.', 2],
      wide: ['fail', `SPF authorizes ${r?.wide}${via}, an address range so wide that almost any server on the internet passes SPF.`, `Replace ${r?.wide} with the exact addresses of your mail senders.`, 2],
      neutral: ['warn', `SPF exists but does not tell receivers to reject other senders${via}.`, 'End the record with -all or ~all.', 2],
      macro: ['warn', `SPF hands the decision to a redirect= that uses macros${via}, which this scan cannot expand, so it could not confirm that unknown senders are rejected.`, 'Point redirect= at a fixed domain, or end the record with -all or ~all.', 2],
      soft: ['pass', `SPF soft-fails unknown senders (~all)${via}.`, null, 2],
      strict: ['pass', `SPF rejects unknown senders (-all)${via}.`, null, 2],
    };
    const [s, d, f, w] = map[v];
    out.push(finding('mail.spf', 'Sender policy (SPF)', s, d, f, w));
  }

  if (dmarcRec === undefined) {
    out.push(unknown('mail.dmarc', 'Spoofing enforcement (DMARC)'));
  } else if (dmarcAll.length > 1) {
    // RFC 7489 6.6.3: more than one DMARC record means receivers apply no DMARC policy at all.
    out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', 'More than one DMARC record: receivers ignore all of them, so forged mail is delivered.', 'Keep a single v=DMARC1 record at _dmarc.', 3));
  } else if (!dmarcRec) {
    out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', 'No DMARC record: forged mail from this domain lands in inboxes, which is how most invoice and CEO fraud starts.', 'Publish _dmarc with p=none and a rua address, review reports, then move to p=quarantine and p=reject.', 3));
  } else {
    const t = dmarcTags;
    const tag = dmarcTag; // which tag governs this name (sp= when inherited from a parent that sets it)
    const p = (t[tag] || '').toLowerCase();
    const pct = dmarcPct(t.pct);
    if (dmarcDup) out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', `The DMARC record${from} contains ${dmarcDup.slice(0, 20)}= more than once, which makes the whole record invalid, so receivers ignore it or apply either value: forged mail may still be delivered.`, `Keep a single ${dmarcDup.slice(0, 20)}= in the record.`, 3));
    else if (dmarcBadSp) out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', `The DMARC record${from} has an invalid sp=${String(t.sp).slice(0, 20)}, so receivers treat the whole record as monitor-only (p=none) or ignore it: forged mail is still delivered.`, 'Set sp= to none, quarantine or reject, or remove it.', 3));
    else if (p === 'reject' && pct === 100) out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'pass', `DMARC rejects forged mail (${tag}=reject)${from}.`, null, 3));
    else if (p === 'quarantine') out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'warn', `DMARC sends forged mail to spam (${tag}=quarantine${pct < 100 ? `, only ${pct}%` : ''})${from}.`, `Move to ${tag}=reject once reports are clean.`, 3));
    else if (p === 'reject') out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'warn', `DMARC ${tag}=reject applies to only ${pct}% of mail${from}.`, 'Raise pct to 100.', 3));
    else if (p !== 'none') out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', `The DMARC record${from} has ${t.p === undefined ? 'no p= tag' : `an invalid p=${String(t.p).slice(0, 20)}`}, so receivers ignore it or treat it as monitor-only: forged mail is still delivered.`, 'Set p=quarantine or p=reject (p= must come right after v=DMARC1).', 3));
    else out.push(finding('mail.dmarc', 'Spoofing enforcement (DMARC)', 'fail', `DMARC is monitor-only (${tag}=none)${from}: forged mail is still delivered.`, 'Review aggregate reports, then enforce with p=quarantine and p=reject.', 3));
    if (!t.rua) out.push(finding('mail.dmarc.rua', 'DMARC reporting', 'warn', 'No rua address: you never see who is sending as you.', 'Add rua=mailto:dmarc@your-domain.', 1));
    // rua is a list of URIs (RFC 7489 6.4): a bare address (rua=dmarc@example.com) is ignored by receivers.
    else if (!t.rua.split(',').some((u) => /^\s*(mailto|https):\S/i.test(u))) out.push(finding('mail.dmarc.rua', 'DMARC reporting', 'warn', `The rua value "${t.rua.slice(0, 60)}" is not a mailto: address, so receivers send no reports.`, 'Write it as rua=mailto:dmarc@your-domain.', 1));
    else {
      // Time-boxed and best effort: no answer means no finding.
      const lost = await withTimeout(ruaUnauthorized(t.rua, dmarcSet.at, txt), 8000, 'DMARC report authorization').catch(() => null);
      if (lost) out.push(finding('mail.dmarc.rua', 'DMARC reporting', 'warn', `Reports are addressed to ${lost.slice(0, 2).join(', ')}, which has not authorized receiving them for ${dmarcSet.at}, so receivers that check send none and you never see who is sending as you.`, `Ask that provider to publish TXT "v=DMARC1" at ${dmarcSet.at}._report._dmarc.${lost[0]}, or use an address on your own domain.`, 1));
    }
  }

  if (sendsMail && mtaSts !== undefined && tlsRpt !== undefined) {
    const T = 'Encrypted mail delivery (MTA-STS)';
    // The TXT record only announces a policy; the policy file says whether senders must use TLS.
    const pol = stsCount === 1 && mtaStsRecordId(mtaSts) ? await withTimeout(fetchMtaStsPolicy(domain), 10000, 'MTA-STS policy').catch(() => ({ unknown: 'timed out' })) : null;
    out.push(stsCount > 1
      ? finding('mail.mtasts', T, 'warn', 'More than one MTA-STS TXT record: senders ignore MTA-STS entirely, so mail can be downgraded to plaintext.', 'Keep a single v=STSv1 record at _mta-sts.', 1)
      : !mtaSts
      ? finding('mail.mtasts', T, 'warn', 'No MTA-STS policy: mail to you can be downgraded to plaintext in transit.', 'Publish an MTA-STS policy and the _mta-sts TXT record.', 1)
      : !mtaStsRecordId(mtaSts)
      ? finding('mail.mtasts', T, 'warn', 'The _mta-sts record has no valid id= field (1 to 32 letters or digits), so senders ignore it and apply no policy: mail can be downgraded to plaintext.', 'Publish _mta-sts as v=STSv1; id=<a new value each time the policy changes>.', 1)
      : pol.policy?.mode === 'enforce' && mx.some((m) => !mxMatchesPolicy(m.exchange, pol.policy.mx))
      ? finding('mail.mtasts', T, 'warn', `MTA-STS enforce mode does not list ${mx.filter((m) => !mxMatchesPolicy(m.exchange, pol.policy.mx)).slice(0, 2).map((m) => m.exchange).join(', ')}, so senders that apply it refuse to deliver mail there.`, 'Add every MX host (or a *.domain pattern) as an mx: line in the policy file.', 1)
      : pol.policy?.mode === 'enforce'
      ? finding('mail.mtasts', T, 'pass', 'MTA-STS is published in enforce mode, so senders must use TLS to reach you.', null, 1)
      : pol.policy?.mode === 'testing'
      ? finding('mail.mtasts', T, 'warn', 'MTA-STS is in testing mode: senders only report TLS failures and still deliver, so mail can be downgraded to plaintext.', 'Set mode: enforce in the policy file once TLS-RPT reports are clean.', 1)
      : pol.policy
      ? finding('mail.mtasts', T, 'warn', 'The MTA-STS policy sets mode: none, which switches MTA-STS off.', 'Set mode: enforce in the policy file.', 1)
      : pol.problem
      ? finding('mail.mtasts', T, 'warn', `The _mta-sts record is published but ${pol.problem}, so senders apply no policy.`, `Serve a valid policy at https://mta-sts.${domain}/.well-known/mta-sts.txt (HTTP 200, valid certificate, no redirect).`, 1)
      : finding('mail.mtasts', T, 'info', `The _mta-sts record is published, but its policy file could not be read from here right now (${pol.unknown}).`, null, 0));
    // RFC 8460 3: rua= (mailto: or https:) is required; without it no report can be sent.
    out.push(rptCount > 1
      ? finding('mail.tlsrpt', 'Mail TLS reporting', 'info', 'More than one TLS-RPT record: senders ignore all of them, so no reports are sent.', 'Keep a single v=TLSRPTv1 record at _smtp._tls.', 0)
      : tlsRpt && !/(^|;)\s*rua\s*=\s*(mailto|https):/i.test(tlsRpt)
      ? finding('mail.tlsrpt', 'Mail TLS reporting', 'info', 'A TLS-RPT record is published but has no valid rua= address, so no reports are sent.', 'Add rua=mailto:... to the _smtp._tls record.', 0)
      : tlsRpt
      ? finding('mail.tlsrpt', 'Mail TLS reporting', 'pass', 'TLS-RPT reports are enabled.', null, 0)
      : finding('mail.tlsrpt', 'Mail TLS reporting', 'info', 'No TLS-RPT record, so delivery failures are invisible.', 'Add _smtp._tls with rua=mailto:...', 0));
  }

  return { findings: out, facts: { mx: mx.map((m) => m.exchange), spf, dmarc: dmarcRec, mtaSts: Boolean(mtaSts) } };
}
