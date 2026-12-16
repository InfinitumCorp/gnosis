// The public website: TLS certificate, HTTPS redirect, security headers, security.txt.
// Only the home page, its redirect and /.well-known/security.txt are requested: the same pages any visitor sees.
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import { Readable } from 'node:stream';
import net from 'node:net';
import { assertPublicHost, finding, isPublicAddress, publicLookup, UA, UA_VISITOR, withTimeout } from './util.js';

// Facts from a peer certificate. Never throws: a hostile server controls these fields, and an exception
// inside the TLS connect callback would escape every try/catch and crash the process.
export function certFacts(sock, c) {
  const d = c?.valid_to ? new Date(c.valid_to) : null;
  const f = c?.valid_from ? new Date(c.valid_from) : null;
  return {
    authorized: !!sock.authorized,
    authError: sock.authorizationError ? String(sock.authorizationError) : null,
    protocol: sock.getProtocol?.() || null,
    issuer: c?.issuer?.O || c?.issuer?.CN || null,
    validTo: d && !Number.isNaN(d.getTime()) ? d.toISOString() : null,
    validFrom: f && !Number.isNaN(f.getTime()) ? f.toISOString() : null,
    altNames: String(c?.subjectaltname || '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean),
  };
}

// The web.tls verdict for a certificate that was read. Under 14 days left is a warn, unless the
// certificate is short-lived and still in the first two thirds of its life: Let's Encrypt's six-day
// certificates (and other short-lifetime profiles) always have under 14 days left, and ACME clients renew
// them at about two thirds of their lifetime, so only a short-lived certificate past that point is late.
export function certFinding(cert, now = Date.now()) {
  const left = cert.validTo ? Date.parse(cert.validTo) - now : null;
  const days = left === null ? null : Math.floor(left / 86400000);
  const life = cert.validFrom && cert.validTo ? Date.parse(cert.validTo) - Date.parse(cert.validFrom) : null;
  const shortOnTime = life !== null && life > 0 && life < 14 * 86400000 && left >= life / 3;
  if (!cert.authorized) return finding('web.tls', 'HTTPS certificate', 'fail', `The certificate is not trusted (${certErrorText(cert.authError)}).`, 'Install a certificate from a public CA that covers this hostname.', 3);
  if (days !== null && days < 14 && !shortOnTime) return finding('web.tls', 'HTTPS certificate', 'warn', `Trusted, but it expires in ${days} day(s).`, 'Renew now and automate renewal.', 3);
  return finding('web.tls', 'HTTPS certificate', 'pass', `Trusted certificate from ${cert.issuer || 'a public CA'}${days === null ? '' : shortOnTime ? `, short-lived (${Math.round(life / 86400000)} days) and valid for ${days} more day(s)` : `, valid for ${days} more days`}.`, null, 3);
}

// Node refuses TLS 1.0/1.1 by default, so a legacy-only server would look like "no HTTPS at all" and the
// deprecated-TLS check could never fire. Such a handshake is retried once with legacy versions allowed
// (only to read the certificate and protocol); modern servers keep the default, stricter settings.
const LEGACY = { minVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0' };

// Key-exchange groups offered by the scanner's TLS connections: the classic ones curl and older OpenSSL
// offer, without the post-quantum hybrid (X25519MLKEM768) that Node 24+ adds by default. Its much larger
// ClientHello gets the connection closed right after the handshake by some front ends (seen live:
// www.baidu.com, every time; the same request with these groups answers 200), which left the home page unread.
export const TLS_GROUPS = 'X25519:P-256:P-384:P-521:X448';
export const isProtocolError = (e) => /UNSUPPORTED_PROTOCOL|WRONG_VERSION|VERSION_TOO_LOW|NO_PROTOCOLS|HANDSHAKE_FAILURE|NO_SHARED_CIPHER|alert protocol version/i.test(`${e?.code || ''} ${e?.message || ''}`);

// A short, plain reason for a failed TLS connection (OpenSSL messages are unreadable in a report).
export function tlsReason(e) {
  const t = `${e?.code || ''} ${e?.name === 'TimeoutError' ? 'TimeoutError' : ''} ${e?.message || ''}`;
  if (/ECONNREFUSED/.test(t)) return 'connection refused';
  if (/timed out|ETIMEDOUT|TimeoutError/i.test(t)) return 'timed out';
  if (/ECONNRESET|socket hang up|EPIPE/i.test(t)) return 'connection reset';
  // No route from the scanner to the host: most often an IPv6-only site scanned from a host without IPv6
  // (AWS Lambda / Vercel functions have no IPv6 egress). That is the scanner's network, not the site.
  if (/ENETUNREACH|EHOSTUNREACH|EADDRNOTAVAIL/.test(t)) return 'network unreachable';
  // EAI_AGAIN is a temporary resolver failure (the lookup did not complete), not an answer of "no address".
  if (/EAI_AGAIN/.test(t)) return 'DNS lookup failed';
  if (/ENOTFOUND|ENODATA/.test(t)) return 'no address';
  if (/ENOTPUBLIC/.test(t)) return 'not a public address';
  // The server answered, but only with what current TLS refuses (seen with dh480/rc4.badssl.com): a
  // Diffie-Hellman key too small to accept, or a handshake_failure alert because no cipher is shared.
  if (/MODULUS_TOO_SMALL|DH_KEY_TOO_SMALL|dh key too small|UNKNOWN_SECURITY_BITS/i.test(t)) return 'key exchange too weak';
  if (/ALERT_HANDSHAKE_FAILURE|alert handshake failure|NO_SHARED_CIPHER|no shared cipher/i.test(t)) return 'no cipher in common';
  if (/SSL|TLS|EPROTO|handshake|wrong version/i.test(t)) return 'TLS handshake failed';
  return '';
}

// Plain words for the certificate verification codes Node reports (OpenSSL codes are unreadable in a report).
const CERT_ERRORS = {
  CERT_HAS_EXPIRED: 'the certificate has expired',
  CERT_NOT_YET_VALID: 'the certificate is not valid yet',
  ERR_TLS_CERT_ALTNAME_INVALID: 'the certificate does not cover this hostname',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'the certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'the certificate chains to an untrusted root',
  UNABLE_TO_GET_ISSUER_CERT: 'the issuing certificate authority is not trusted',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'the issuing certificate authority is not trusted',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'the server does not send its intermediate certificate',
  CERT_REVOKED: 'the certificate has been revoked',
  CERT_SIGNATURE_FAILURE: 'the certificate signature is invalid',
};
export const certErrorText = (code) => CERT_ERRORS[code] || (code ? String(code) : 'unknown reason');

// Why a page request failed, in a few words: a certificate rejection carries Node's long altnames message.
export const readFailure = (e) => e?.name === 'TimeoutError' ? 'timed out' : CERT_ERRORS[e?.code] || tlsReason(e) || e?.message || 'unknown error';

// No certificate could be read. When port 443 and port 80 both timed out or were reset, nothing on the host
// answered this scanner: that is a network path problem (scanner blocked or filtered, host down for the
// moment), not proof that the site has no HTTPS, so it is reported without weight instead of failing the
// whole section. A refusal is a real answer (nothing listens), and a reset on 443 alone is a broken HTTPS.
// Reasons that say the scanner got no answer (rather than a refusal or a broken handshake from the site).
const NO_ANSWER = ['timed out', 'connection reset', 'network unreachable', 'DNS lookup failed'];
const HANDSHAKE_FAILED = ['TLS handshake failed', 'key exchange too weak', 'no cipher in common'];
export function noHttpsFinding(tlsWhy, httpWhy) {
  if (NO_ANSWER.includes(tlsWhy) && NO_ANSWER.includes(httpWhy)) {
    const why = [...new Set([tlsWhy, httpWhy])].join(', ');
    return finding('web.tls', 'HTTPS certificate', 'info', `Neither port 443 nor port 80 answered this scanner (${why}), so HTTPS could not be checked. The site may be down, or blocking or filtering scanners; try again shortly.`, null, 0);
  }
  // Something answered on 443, but no secure connection could be set up: say so, not 'no HTTPS service'.
  if (HANDSHAKE_FAILED.includes(tlsWhy)) return finding('web.tls', 'HTTPS certificate', 'fail', `Port 443 answered, but the TLS handshake failed (${tlsWhy}), so browsers cannot open the site securely.`, tlsWhy === 'TLS handshake failed' ? 'Serve the site over HTTPS with a valid certificate and TLS 1.2 or 1.3.' : 'Enable TLS 1.2/1.3 with modern ciphers (ECDHE with AES-GCM or ChaCha20) and drop weak Diffie-Hellman groups.', 3);
  return finding('web.tls', 'HTTPS certificate', 'fail', `No HTTPS service answered on port 443${tlsWhy ? ` (${tlsWhy})` : ''}.`, 'Serve the site over HTTPS with a valid certificate.', 3);
}

export async function certInfo(host, port = 443) {
  try { return await certInfoOnce(host, port, {}); } catch (e) {
    if (!isProtocolError(e)) throw e;
    return certInfoOnce(host, port, LEGACY);
  }
}

// The certificate as scanWeb reads it: 9 s per attempt, and a timeout or reset is tried once more before
// it counts. A single dropped SYN or reset on 443 would otherwise grade a working site 'No HTTPS service'
// (a weight-3 fail) when port 80 answered, since only both ports failing is treated as unreachable.
export async function certInfoRetry(host, { fetchCert = (h) => withTimeout(certInfo(h), 9000, 'TLS'), tries = 2 } = {}) {
  for (let i = 1; ; i++) {
    try { return await fetchCert(host); } catch (e) {
      if (i >= tries || !NO_ANSWER.includes(tlsReason(e))) throw e;
    }
  }
}

function certInfoOnce(host, port, extra) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host, port, servername: host, timeout: 8000, rejectUnauthorized: false, lookup: publicLookup, ecdhCurve: TLS_GROUPS, ...extra }, () => {
      try { resolve(certFacts(sock, sock.getPeerCertificate())); } catch (e) { reject(e); } finally { sock.end(); }
    });
    sock.on('timeout', () => { sock.destroy(); reject(new Error('TLS timed out')); });
    sock.on('error', reject);
  });
}

// Response headers accepted per request. Node's default (16 KB) is below what browsers take (Chrome about
// 256 KB): webflow.com answers security.txt with two 8 KB CSP headers (16.5 KB in all), which Node refused
// as 'Header overflow' although the file is served. 64 KB still bounds what a hostile host can send.
export const MAX_HEADER_BYTES = 65536;

// One GET without following redirects, as a standard Response. Uses node:http(s) rather than fetch() so
// the connection goes through publicLookup: a name that re-resolves to a private address after
// assertPublicHost (DNS rebinding) is refused at connect time. The timer covers headers and body.
export function request(url, { timeoutMs = 10000, lookup = publicLookup, ua = UA, maxHeaderSize = MAX_HEADER_BYTES, cookie = '' } = {}) {
  const u = new URL(url);
  const mod = u.protocol === 'https:' ? https : u.protocol === 'http:' ? http : null;
  if (!mod) return Promise.reject(new Error('unsupported protocol'));
  // An IP-literal URL never goes through `lookup`, so it is checked here.
  const literal = u.hostname.replace(/^\[|\]$/g, '');
  if (lookup === publicLookup && net.isIP(literal) && !isPublicAddress(literal)) return Promise.reject(Object.assign(new Error('resolves to a non-public address'), { code: 'ENOTPUBLIC' }));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' })), timeoutMs);
    // Connection: keep-alive, as browsers, curl and fetch() send it: without it Node's agent-less request says
    // 'Connection: close', which some anti-DDoS front ends never answer (seen live: mts.ru and beeline.ru took
    // the TLS handshake, then stalled until the timeout, so their headers went ungraded). With no agent to
    // return it to, the socket is still closed once the response is done.
    const req = mod.request(u, { method: 'GET', agent: false, lookup, maxHeaderSize, ...(mod === https ? { ecdhCurve: TLS_GROUPS } : {}), headers: { 'user-agent': ua, accept: 'text/html,*/*', connection: 'keep-alive', ...(cookie ? { cookie } : {}) } }, (res) => {
      res.on('close', () => clearTimeout(timer));
      try {
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          for (const one of Array.isArray(v) ? v : [v]) { try { headers.append(k, String(one)); } catch { /* skip a header fetch would reject */ } }
        }
        const nullBody = [101, 204, 205, 304].includes(res.statusCode);
        if (nullBody) res.resume();
        // Response only takes 200-599, but servers send others (LinkedIn answers bots with 999). Built as a
        // non-ok 599 and then given the real code, so it reads as an answer rather than as a failed request.
        const code = res.statusCode;
        const standard = code >= 200 && code <= 599;
        const response = new Response(nullBody ? null : Readable.toWeb(res), { status: standard ? code : 599, statusText: res.statusMessage || '', headers });
        if (!standard) Object.defineProperty(response, 'status', { value: code });
        resolve(response);
      } catch (e) { res.destroy(); reject(e); }
    });
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
    req.end();
  });
}

// Cookies set along one redirect chain, sent back on its later hops as a browser does. Cookie-based bot
// checks answer a cookie-less client with a redirect that sets a cookie (seen live: 2gis.ru answers
// security.txt with a 307 to itself plus Set-Cookie; with the cookie it answers the real 404), so without
// this the file went unread. Lives for one get() call only. Domain (RFC 6265 5.2.3, 5.3), Secure and
// Max-Age/Expires deletion are honoured; Path is not (a chain stays on a few pages). Bounded in size.
export function cookieJar() {
  const jar = new Map(); // `${domain}|${name}` -> { name, value, domain, hostOnly, secure }
  return {
    take(url, setCookies) {
      const host = url.hostname.toLowerCase();
      for (const line of setCookies || []) {
        const [pair, ...attrs] = String(line).split(';');
        const eq = pair.indexOf('=');
        const name = (eq < 0 ? '' : pair.slice(0, eq)).trim();
        const value = (eq < 0 ? pair : pair.slice(eq + 1)).trim();
        if (!name || name.length + value.length > 4096) continue;
        let domain = host, hostOnly = true, secure = false, expired = false;
        for (const a of attrs) {
          const i = a.indexOf('=');
          const k = (i < 0 ? a : a.slice(0, i)).trim().toLowerCase();
          const v = i < 0 ? '' : a.slice(i + 1).trim();
          if (k === 'domain' && v) {
            const d = v.replace(/^\./, '').toLowerCase();
            // Not this host's domain, or a bare top-level domain: the cookie is ignored, as browsers do.
            if (!d.includes('.') || (host !== d && !host.endsWith(`.${d}`))) { domain = null; break; }
            domain = d; hostOnly = false;
          } else if (k === 'secure') secure = true;
          else if (k === 'max-age' && /^-?\d+$/.test(v)) expired = Number(v) <= 0;
          else if (k === 'expires' && !attrs.some((x) => /^\s*max-age\s*=/i.test(x))) { const t = Date.parse(v); expired = !Number.isNaN(t) && t <= Date.now(); }
        }
        if (!domain) continue;
        const key = `${domain}|${name}`;
        if (expired) { jar.delete(key); continue; }
        if (!jar.has(key) && jar.size >= 50) continue;
        jar.set(key, { name, value, domain, hostOnly, secure });
      }
    },
    header(url) {
      const host = url.hostname.toLowerCase();
      return [...jar.values()]
        .filter((c) => (c.hostOnly ? host === c.domain : host === c.domain || host.endsWith(`.${c.domain}`)) && (!c.secure || url.protocol === 'https:'))
        .map((c) => `${c.name}=${c.value}`).join('; ');
    },
  };
}

// With redirect 'follow', a hop that timed out or was reset is tried once more (once per call, so the
// worst case stays within the web section's budget): seen live, a login hop in a redirect chain
// (mail.ru -> login.vk.ru) drops about one connection in three, which left the home page unread and its
// headers ungraded (no seal) although every browser gets through.
export async function get(url, { redirect = 'manual', fetchHop = request, checkHost = assertPublicHost, retries = 1 } = {}) {
  if (redirect !== 'follow') return fetchHop(url);
  // Follow redirects by hand so every hop is checked against private address space (SSRF guard).
  let u = new URL(url);
  const seen = new Set();
  const jar = cookieJar();
  for (let hop = 0; hop < 5; hop++) {
    const cookie = jar.header(u);
    // A hop back to a URL already asked with the same cookies is a loop, not a long chain (a cookie-based
    // bot check that never accepts this client), so the report says what happened. Asked again with a new
    // cookie, as a browser would, the same URL is a new request.
    const key = `${u.href} ${cookie}`;
    if (seen.has(key)) throw new Error('it redirects in a loop, as cookie-based bot checks do');
    seen.add(key);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('unsupported redirect');
    await checkHost(u.hostname);
    let r;
    for (;;) {
      try { r = await fetchHop(u.href, cookie ? { cookie } : undefined); break; } catch (e) {
        if (retries-- <= 0 || !['timed out', 'connection reset'].includes(tlsReason(e))) throw e;
      }
    }
    jar.take(u, r.headers.getSetCookie?.() || []);
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) { r.body?.cancel().catch(() => {}); u = new URL(loc, u); continue; }
    r.finalUrl = u.href; // a constructed Response has no url of its own
    return r;
  }
  throw new Error('too many redirects');
}

// Read at most `max` bytes of a response body, then drop the connection (a hostile host could stream forever).
export async function readCapped(r, max) {
  if (!r.body) return '';
  const reader = r.body.getReader();
  const chunks = [];
  let n = 0;
  try {
    while (n < max) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value); n += value.length;
    }
  } finally { reader.cancel().catch(() => {}); }
  return Buffer.concat(chunks).subarray(0, max).toString('utf8');
}

// Does a plain-HTTP request end up on HTTPS? Follows up to `hops` plain-HTTP redirects (e.g.
// http://a.com -> http://www.a.com -> https://www.a.com), checking each new host is public.
// Returns { upgraded, status } where status is the first response's status.
// Cookies set along the way are sent back on later hops, as in get(): a cookie-based bot check on port 80
// (a 307 to itself plus Set-Cookie, as 2gis.ru does on HTTPS) would otherwise read as 'answered 307
// without redirecting to HTTPS' although every browser is sent on to https://.
export async function httpUpgrade(domain, { fetchHop = (u, o) => request(u, o), checkHost = assertPublicHost, hops = 4 } = {}) {
  let u = new URL(`http://${domain}/`), first = null;
  const jar = cookieJar();
  for (let i = 0; i < hops; i++) {
    const cookie = jar.header(u);
    const r = await fetchHop(u.href, cookie ? { cookie } : undefined);
    r.body?.cancel?.().catch(() => {});
    jar.take(u, r.headers.getSetCookie?.() || []);
    first ??= r.status;
    const loc = r.headers.get('location') || '';
    if (!(r.status >= 300 && r.status < 400 && loc)) return { upgraded: false, status: first };
    let next;
    try { next = new URL(loc, u); } catch { return { upgraded: false, status: first }; }
    if (next.protocol === 'https:') return { upgraded: true, status: first };
    if (next.protocol !== 'http:') return { upgraded: false, status: first };
    if (next.hostname !== u.hostname) await checkHost(next.hostname);
    u = next;
  }
  return { upgraded: false, status: first };
}

// The HTTP->HTTPS check as visitors see it. Plain HTTP that ends without reaching HTTPS (a 2xx, or
// redirects that stay on http://) is asked once more with a browser-compatible user agent: sites that
// serve crawlers or non-browsers over plain HTTP (duckduckgo.com, www.google.com) still redirect visitors,
// and that redirect is what counts. Only an upgrade on the second try changes the answer.
export async function upgradeCheck(domain, { fetchHop = request, checkHost } = {}) {
  const r = await httpUpgrade(domain, { fetchHop: (u, o) => fetchHop(u, o), checkHost });
  if (r.upgraded || r.status < 200 || r.status >= 400) return r;
  const again = await httpUpgrade(domain, { fetchHop: (u, o) => fetchHop(u, { ...o, ua: UA_VISITOR }), checkHost }).catch(() => null);
  return again?.upgraded ? again : r;
}

// A Server / X-Powered-By value that names a software version (nginx/1.18.0, Microsoft-IIS/10.0, PHP/8.1),
// as opposed to opaque edge identifiers such as "ECS (dcb/7F84)".
// An IPv4 address in the header (nic.ru sends "Server: 31.177.76.4") names a host, not a software version;
// four numbers glued to a product name ("Kestrel/5.0.0.0", "Apache/2.4.6.1") are still a version.
export const revealsVersion = (v) => /\d+\.\d+/.test(String(v || '').replace(/(?<![\w./-])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])/g, ''));

// The software-disclosure finding, or null. X-Powered-By exists only to advertise the framework, so any value
// counts; Server counts only when it names a version, and a bare product name ('cloudflare', 'nginx') is
// neither reported nor listed next to an X-Powered-By value (seen live: openai.com 'Headers reveal
// cloudflare / Next.js', fix 'Remove version numbers' where none was sent). The fix names what was sent.
export function bannerFinding(server, poweredBy) {
  const srv = revealsVersion(server) ? String(server) : null;
  const pb = String(poweredBy || '').trim() || null;
  if (!srv && !pb) return null;
  const fix = pb ? `Remove the X-Powered-By header${srv ? ' and the version number from Server' : ''}.` : 'Remove the version number from the Server header.';
  return finding('web.banner', 'Software version disclosure', 'warn', `Headers reveal ${[srv, pb].filter(Boolean).join(' / ')}, which tells attackers what to target.`, fix, 0.5);
}

// A bot check served in place of the page, often with status 200 (or AWS WAF's 202), so its missing
// headers would be graded as the site's. Returns the service's name or null. Cloudflare marks challenges
// with cf-mitigated, AWS WAF with x-amzn-waf-action; Imperva (Incapsula) sends 200 with a page that only
// loads its challenge script (seen live: ssi.gouv.fr, graded D on the challenge page's headers).
export function botChallenge(headers, html = '') {
  const h = (k) => String(headers?.get?.(k) || '');
  if (/challenge/i.test(h('cf-mitigated'))) return 'Cloudflare';
  if (/^(challenge|captcha)$/i.test(h('x-amzn-waf-action').trim())) return 'AWS WAF';
  // Qrator answers its JavaScript check with 401, an empty page loading /__qrator/qauth.js and a
  // qrator_jsr cookie (seen live: qrator.net graded D on that page's missing headers).
  if (/(?:^|[\s,;])qrator_jsr=/i.test(h('set-cookie')) || /\/__qrator\/qauth/i.test(String(html || '').slice(0, 65536))) return 'Qrator';
  const page = String(html || '').slice(0, 65536);
  // Sucuri's JavaScript check is a 200 page whose script builds a cookie in sucuri_cloudproxy_js and reloads.
  if (/\bsucuri_cloudproxy_js\b/.test(page)) return 'Sucuri';
  // AWS WAF's challenge page is also served without x-amzn-waf-action (seen live: www.booking.com answers
  // 202 with its own copy, graded C on that page's missing CSP/XCTO/frame headers). It runs the WAF script
  // (AwsWafIntegration) in an empty challenge-container, or carries the stock page's gokuProps; a normal
  // page that only uses the WAF SDK for its own requests has neither.
  if (/\bAwsWafIntegration\b/.test(page) && (/id=["']?challenge-container\b/i.test(page) || /\bgokuProps\b/.test(page))) return 'AWS WAF';
  // Normal Imperva pages also load an /_Incapsula_Resource script; only the block page frames its incident
  // page (SWUDNSAI) or names an incident ID, and the JavaScript challenge is a tiny page whose empty body
  // only loads that script.
  if (/_Incapsula_Resource\?SWUDNSAI=/i.test(page) || /<iframe[^>]*id=["']?main-iframe[^>]*_Incapsula_Resource/i.test(page) || /Incapsula incident ID/i.test(page)
    || (page.length < 2048 && /_Incapsula_Resource\?/i.test(page) && /<body[^>]*>\s*<\/body>/i.test(page))) return 'Imperva';
  return null;
}
export const botCheckText = (name) => `${/^[aeiou]/i.test(name) ? 'an' : 'a'} ${name} bot check`;

// Statuses a bot wall, WAF or geo-block answers with instead of the site: 406 (ModSecurity's default
// block), 417 (the scanner sends no Expect header, so this refuses the client: outlook.com answers its
// /mail/ page with 417 to non-browser clients), 418, 423 (nic.ru's JavaScript challenge page), 429 (rate
// limit), 451 (blocked for legal reasons), 5xx and codes outside HTTP's range (999). Headers or a missing file on
// such a page describe the block, not the site.
export const refusedScan = (s) => s === 406 || s === 417 || s === 418 || s === 423 || s === 429 || s === 451 || s >= 500 || s < 200;

// HSTS max-age in seconds (RFC 6797 6.1.1: the value may be quoted, the directive name is case-insensitive).
// Only the first header counts (8.1; several arrive comma-joined), so 'includeSubDomains, max-age=31536000'
// has no max-age, and the value must be all digits ('max-age=31536000abc' is not a delta-seconds).
export const hstsMaxAge = (v) => Number((String(v || '').split(',')[0].match(/(?:^|;)\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*(?:;|$)/i) || []).slice(1).find(Boolean) || 0);

// Why browsers would ignore this Strict-Transport-Security value, or null. Only the first header counts
// (RFC 6797 8.1; several arrive comma-joined), and a directive may appear only once (6.1), so
// 'max-age=31536000; max-age=0' is dropped as a whole rather than graded on the first max-age.
export function hstsInvalid(v) {
  const first = String(v || '').split(',')[0];
  const seen = new Set();
  for (const d of first.split(';')) {
    const name = d.split('=')[0].trim().toLowerCase();
    if (!name) continue;
    if (seen.has(name)) return `the ${name} directive appears more than once`;
    seen.add(name);
  }
  return null;
}

// Does a Content-Security-Policy value limit scripts? Only default-src and script-src do; a policy of just
// frame-ancestors or upgrade-insecure-requests does not stop injected scripts. Several headers arrive
// comma-joined, and every policy is enforced, so one restricting policy is enough.
export const cspRestrictsScripts = (v) => String(v || '').split(',').some((policy) =>
  policy.split(';').some((d) => /^\s*(default-src|script-src)(\s|$)/i.test(d)));

// The Content-Security-Policy a page sets in <meta http-equiv="Content-Security-Policy" content="..."> tags
// in its head (HTML 4.2.5.3: enforced like the header, except frame-ancestors, report-uri and sandbox, which
// browsers ignore there; so the clickjacking check never reads it). Comments and scripts are skipped, the
// body is not searched, entities in the value are decoded. Several tags are all enforced, so they are
// comma-joined like several headers. Returns the policy or null.
const ENTITIES = { quot: '"', apos: "'", amp: '&', lt: '<', gt: '>', nbsp: ' ' };
const decodeEntities = (t) => t.replace(/&(?:#(\d+)|#x([0-9a-f]+)|([a-z]+));/gi, (m, d, x, n) =>
  d || x ? String.fromCodePoint(Math.min(Number.parseInt(d || x, d ? 10 : 16), 0x10ffff)) : ENTITIES[n.toLowerCase()] ?? m);
// The attributes of every <meta> tag in the head, in order, names lower-cased and values entity-decoded.
function headMetas(html) {
  const head = String(html || '').replace(/<!--[\s\S]*?(?:-->|$)/g, '').replace(/<script\b[\s\S]*?(?:<\/script\s*>|$)/gi, '').split(/<body[\s>]/i)[0];
  return [...head.matchAll(/<meta\b[^>]*>/gi)].map(([tag]) => {
    const attrs = {};
    for (const a of tag.slice(5).matchAll(/([^\s"'=<>/]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g)) attrs[a[1].toLowerCase()] ??= decodeEntities(a[2] ?? a[3] ?? a[4]);
    return attrs;
  });
}
export function metaCsp(html) {
  const policies = headMetas(html)
    .filter((a) => (a['http-equiv'] || '').trim().toLowerCase() === 'content-security-policy' && (a.content || '').trim())
    .map((a) => a.content.trim());
  return policies.length ? policies.join(', ') : null;
}

// Does this policy limit scripts, with no bare 'unsafe-inline' and no wildcard script source?
export const cspSound = (v) => cspRestrictsScripts(v) && !cspAllowsInlineScripts(v) && !cspAllowsAnyScriptHost(v);

// The policy browsers enforce on the home page: the header's and the <meta> tags' together (CSP3: every
// policy applies), so a header that only sets frame-ancestors does not hide a script policy in the page.
export const effectiveCsp = (header, html) => [header, metaCsp(html)].filter(Boolean).join(', ') || null;

// The referrer policy a page sets in <meta name="referrer" content="..."> (HTML 4.2.5.1, honoured by browsers
// like the header). Legacy values are mapped (never, default, always, origin-when-crossorigin); each tag with
// a known policy replaces the previous one and an unknown one is ignored, so the last known one wins. Only
// unknown values: the last is returned, so it is reported as a value browsers ignore. None: null.
const LEGACY_REFERRER = { never: 'no-referrer', default: 'strict-origin-when-cross-origin', always: 'unsafe-url', 'origin-when-crossorigin': 'origin-when-cross-origin' };
export function metaReferrer(html) {
  const values = headMetas(html)
    .filter((a) => (a.name || '').trim().toLowerCase() === 'referrer' && (a.content || '').trim())
    .map((a) => { const v = a.content.trim().toLowerCase(); return LEGACY_REFERRER[v] || v; });
  return values.filter((v) => REFERRER_TOKENS.includes(v)).at(-1) || values.at(-1) || null;
}

// Referrer-Policy that still sends full URLs cross-origin. Browsers use the last token they recognise
// (W3C Referrer Policy 11.1), so 'no-referrer, unsafe-url' leaks. An unrecognised value is not a leak claim.
const REFERRER_TOKENS = ['no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin', 'strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'unsafe-url'];
export function referrerPolicyLeaks(v) {
  const known = String(v || '').split(',').map((t) => t.trim().toLowerCase()).filter((t) => REFERRER_TOKENS.includes(t));
  const last = known[known.length - 1];
  return last === 'unsafe-url' || last === 'no-referrer-when-downgrade' ? last : null;
}

// Does Referrer-Policy hold any token browsers recognise? With none ('foo', empty), browsers ignore the
// header and fall back to their default (W3C Referrer Policy 11.1), exactly as if it were missing.
export function referrerPolicyRecognised(v) {
  return String(v ?? '').split(',').some((t) => REFERRER_TOKENS.includes(t.trim().toLowerCase()));
}

// Does Permissions-Policy parse as a Structured Fields dictionary (RFC 8941 4.2.2)? Browsers ignore a
// header that does not, such as one in the older Feature-Policy syntax ("camera 'none'; microphone 'none'")
// or with upper-case feature names, so it restricts nothing.
export function permissionsPolicyParses(v) {
  const s = String(v ?? '');
  let i = 0;
  const ows = () => { while (s[i] === ' ' || s[i] === '\t') i++; };
  const sp = () => { while (s[i] === ' ') i++; };
  const key = () => {
    if (!/[a-z*]/.test(s[i] || '')) return false;
    while (/[a-z0-9_\-.*]/.test(s[i] || '')) i++;
    return true;
  };
  const bare = () => {
    const c = s[i] || '';
    if (c === '"') {
      for (i++; i < s.length; i++) {
        if (s[i] === '\\') { if (!/["\\]/.test(s[i + 1] || '')) return false; i++; } else if (s[i] === '"') { i++; return true; } else if (s.charCodeAt(i) < 0x20 || s.charCodeAt(i) > 0x7e) return false;
      }
      return false;
    }
    if (c === '?') { if (!/[01]/.test(s[i + 1] || '')) return false; i += 2; return true; }
    if (c === ':') { const m = /^:[A-Za-z0-9+/=]*:/.exec(s.slice(i)); if (!m) return false; i += m[0].length; return true; }
    if (/[-0-9]/.test(c)) { const m = /^-?[0-9]{1,15}(\.[0-9]{1,3})?/.exec(s.slice(i)); if (!m) return false; i += m[0].length; return true; }
    if (/[A-Za-z*]/.test(c)) { while (/[!#$%&'*+\-.^_`|~0-9A-Za-z:/]/.test(s[i] || '')) i++; return true; }
    return false;
  };
  const params = () => {
    while (s[i] === ';') { i++; sp(); if (!key()) return false; if (s[i] === '=') { i++; if (!bare()) return false; } }
    return true;
  };
  const item = () => bare() && params();
  const member = () => {
    if (s[i] !== '(') return item();
    i++;
    for (;;) {
      sp();
      if (s[i] === ')') { i++; return params(); }
      if (!item()) return false;
      if (s[i] !== ' ' && s[i] !== ')') return false;
    }
  };
  sp();
  if (i >= s.length) return false;
  for (;;) {
    if (!key()) return false;
    if (s[i] === '=') { i++; if (!member()) return false; } else if (!params()) return false;
    ows();
    if (i >= s.length) return true;
    if (s[i] !== ',') return false;
    i++; ows();
    if (i >= s.length) return false;
  }
}

// X-Content-Type-Options turns sniffing off only when its first comma-split value is 'nosniff'
// (Fetch 'determine nosniff'), so 'foo, nosniff' is ignored by browsers.
export function nosniffEnabled(v) {
  return String(v ?? '').split(',')[0].trim().toLowerCase() === 'nosniff';
}

// Does the CSP still let injected inline scripts run? A directive blocks them when it lacks 'unsafe-inline',
// or has a nonce/hash or 'strict-dynamic' (which make browsers ignore 'unsafe-inline'). Inline <script>
// elements obey script-src-elem, else script-src, else default-src; inline event handlers (onerror=...)
// obey script-src-attr, else script-src, else default-src (CSP3), so a policy blocks injected inline
// script only when both chains do. Every policy is enforced, so one blocking policy is enough.
export function cspAllowsInlineScripts(v) {
  const blocks = (policy) => {
    const dirs = policy.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]);
    const find = (n) => dirs.find((d) => d[0].toLowerCase() === n);
    const chainBlocks = (first) => {
      const d = find(first) || find('script-src') || find('default-src');
      if (!d) return false;
      const src = d.slice(1).map((x) => x.toLowerCase());
      return !src.includes("'unsafe-inline'") || src.some((x) => /^'(nonce-|sha(256|384|512)-)/.test(x) || x === "'strict-dynamic'");
    };
    return chainBlocks('script-src-elem') && chainBlocks('script-src-attr');
  };
  return !String(v || '').split(',').some(blocks);
}

// Does the CSP let an injected <script src> load from any site? It does when the effective directive
// (script-src-elem, else script-src, else default-src) holds a wildcard: *, a bare http:/https:/data:
// scheme or http(s)://*. 'strict-dynamic' makes browsers ignore host and scheme sources, so it does not.
// Every policy is enforced, so one policy without such a wildcard is enough.
export function cspAllowsAnyScriptHost(v) {
  const wild = (x) => x === '*' || /^(https?|data):$/.test(x) || /^https?:\/\/\*(:\*)?\/?$/.test(x);
  const blocks = (policy) => {
    const dirs = policy.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]);
    const find = (n) => dirs.find((d) => d[0].toLowerCase() === n);
    const d = find('script-src-elem') || find('script-src') || find('default-src');
    if (!d) return false;
    const src = d.slice(1).map((x) => x.toLowerCase());
    return src.includes("'strict-dynamic'") || !src.some(wild);
  };
  // A policy with no script directive at all is cspRestrictsScripts' finding, not a wildcard.
  return cspRestrictsScripts(v) && !String(v || '').split(',').some(blocks);
}

// Clickjacking protection: X-Frame-Options DENY or SAMEORIGIN (browsers ignore ALLOW-FROM and anything
// else), or a CSP frame-ancestors directive that does not allow every site (*, https:, https://*).
// When CSP has frame-ancestors, browsers use it and ignore X-Frame-Options.
export function framingRestricted(xfo, csp) {
  // A repeated directive in one policy is ignored (CSP3 'parse a serialized CSP'), so only the first counts.
  const fa = String(csp || '').split(',')
    .map((policy) => policy.split(';').map((d) => d.trim().match(/^frame-ancestors(?:\s+(.*))?$/i)).find(Boolean))
    .filter(Boolean);
  // A bare scheme (https:) or a scheme-wide wildcard (https://*) lets any site of that scheme frame the page.
  const anySite = (src) => src === '*' || /^[a-z][a-z0-9+.-]*:(\/\/\*(:\*)?\/?)?$/i.test(src);
  if (fa.length) return fa.some((m) => !(m[1] || '').trim().split(/\s+/).some(anySite));
  // HTML 'check a navigation response's adherence to X-Frame-Options': the comma-split values form a
  // set; several distinct values block framing when any is deny, sameorigin or allowall, else allow it.
  if (xfo == null) return false;
  const set = new Set(String(xfo).split(',').map((t) => t.trim().toLowerCase()));
  if (set.size > 1) return ['deny', 'sameorigin', 'allowall'].some((t) => set.has(t));
  return set.has('deny') || set.has('sameorigin');
}

// security.txt (RFC 9116): 'ok' with a Contact line that has a value (2.5.3: a URI is required, so an
// empty 'Contact:' tells researchers nothing), 'expired' when its Expires date has passed,
// 'missing' otherwise. A missing or unreadable Expires is not held against the file. An HTML page
// (a site answering every path with its home page or a soft 404) is not a security.txt (RFC 9116 3: text/plain).
// 'nocontact': a file is served with other RFC 9116 fields, or a field naming a contact under another name,
// but no usable Contact line (seen live: dropbox.com publishes 'Bug Bounty Contact: ...' and 'Hiring: ...'),
// so it is there for people but tools that read the standard field find no way to report.
const SECTXT_FIELD = /^(?:expires|encryption|acknowledg(?:e)?ments|canonical|policy|hiring|preferred-languages|csaf|contact|[a-z][\w -]*contact)[ \t]*:/im;
export function securityTxtStatus(body, now = Date.now(), contentType = '') {
  const text = String(body || '');
  if (/html/i.test(String(contentType || '')) && /^\s*</.test(text)) return 'missing';
  if (!/^contact:[ \t]*\S/im.test(text)) return SECTXT_FIELD.test(text) ? 'nocontact' : 'missing';
  const m = text.match(/^expires:[ \t]*(\S+)/im);
  const exp = m ? Date.parse(m[1]) : NaN;
  return !Number.isNaN(exp) && exp < now ? 'expired' : 'ok';
}

// Where else to look for security.txt when the scanned host has none: the HTTPS host the home page leads to,
// when it belongs to the same domain (seen live: lufthansa.com answers /.well-known/security.txt with a
// 200 HTML maintenance page while its home page redirects to www.lufthansa.com, which publishes a valid
// file). Researchers follow the site to where it lives, so that file counts. Returns the host, or null when
// the home page stayed on `host`, left the domain (another company's file says nothing about this one) or
// ended on plain HTTP.
export function securityTxtHomeHost(domain, host, finalUrl) {
  let u;
  try { u = new URL(String(finalUrl || '')); } catch { return null; }
  const h = u.hostname.toLowerCase();
  const base = String(domain || '').toLowerCase();
  if (u.protocol !== 'https:' || h === String(host || '').toLowerCase()) return null;
  return h === base || h.endsWith(`.${base}`) ? h : null;
}

// A present HSTS header judged by its max-age. max-age=0 (or none readable) tells browsers to forget
// HSTS for the site (RFC 6797 6.1.1), so it protects nothing.
// plain: the header came on a plain-HTTP page (the HTTPS home page redirected there), and browsers
// ignore HSTS received over HTTP (RFC 6797 8.1), so it protects nothing.
// A max-age as a report reads it. Whole days are rounded down, so 15551999 s (just short of the 180-day bar)
// is not shown as "only 180 days", and an age under a day is shown in hours or seconds, not "0 days".
export function hstsAgeText(age) {
  if (age >= 86400) return `${Math.floor(age / 86400)} days`;
  if (age >= 3600) return `${Math.floor(age / 3600)} hour(s)`;
  return `${age} second(s)`;
}

export function hstsFinding(v, label = 'HSTS', w = 2, { plain = false } = {}) {
  const age = hstsMaxAge(v);
  const id = 'web.h.strict-transport-security';
  if (plain) return finding(id, label, 'fail', 'Sent only on a plain-HTTP page, where browsers ignore it.', 'Keep the home page on HTTPS and send Strict-Transport-Security: max-age=31536000; includeSubDomains there.', w);
  const bad = hstsInvalid(v);
  if (bad) return finding(id, label, 'fail', `Present but invalid (${bad}), so browsers ignore it.`, 'Send one Strict-Transport-Security header: max-age=31536000; includeSubDomains, each directive once.', w);
  if (age >= 15552000) return finding(id, label, 'pass', `Present (max-age ${hstsAgeText(age)}).`, null, w);
  if (age === 0) return finding(id, label, 'fail', 'Present but max-age is 0 (or missing), which tells browsers to drop HSTS for this site.', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.', w);
  return finding(id, label, 'warn', `Present but max-age is only ${hstsAgeText(age)}.`, 'Raise max-age to at least 180 days.', w);
}

export const HEADER_CHECKS = [
  ['strict-transport-security', 'HSTS', 'Browsers can be tricked into plain HTTP on first visit.', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.', 2],
  ['content-security-policy', 'Content-Security-Policy', 'No CSP: one injected script can read every page.', 'Add a Content-Security-Policy, starting in report-only mode.', 2],
  ['x-content-type-options', 'X-Content-Type-Options', 'Browsers may guess file types and run uploads as scripts.', 'Send X-Content-Type-Options: nosniff.', 1],
  ['referrer-policy', 'Referrer-Policy', 'No Referrer-Policy: current browsers send only your origin by default, but older ones send full page URLs to every site you link to.', 'Send Referrer-Policy: strict-origin-when-cross-origin.', 1],
  ['permissions-policy', 'Permissions-Policy', 'Embedded content may ask for camera, microphone or location.', 'Send a Permissions-Policy that disables features you do not use.', 0.5],
];

// The HTTPS home page ended up on plain HTTP (a redirect from https:// to http://): visitors who typed
// or bookmarked https are moved off encryption. Returns that finding, or null.
export function downgradeFinding(finalUrl) {
  let u;
  try { u = new URL(String(finalUrl || '')); } catch { return null; }
  if (u.protocol !== 'http:') return null;
  return finding('web.downgrade', 'Home page stays on HTTPS', 'fail', `The HTTPS home page redirects to plain HTTP (${u.host}), so visitors are moved off encryption.`, 'Serve the home page over HTTPS and redirect http:// to https://, never the reverse.', 2);
}

// Plain words for why the website checks were skipped (the raw resolver error, e.g. 'getaddrinfo
// EAI_AGAIN proton.me', means nothing to a reader of the report).
export function skipReason(kind, domain, e) {
  if (kind === 'none') return `${domain} has no web address (no A or AAAA record)`;
  if (kind === 'private') return `${domain} resolves to a non-public address`;
  const why = tlsReason(e);
  return why === 'timed out' || e?.code === 'ETIMEOUT' ? 'the DNS lookup timed out' : 'the DNS lookup did not complete';
}

// The plain-HTTP redirect finding when the HTTPS home page did not show the site. The same bot check
// usually answers plain HTTP with 200 too (ssi.gouv.fr, seen live), and a site that refuses the scanner on
// its HTTPS home page (403: an access-denied or geo-block wall, seen with hm.com's Akamai 'Access Denied'
// from Russia) refuses plain HTTP the same way; either answer says nothing about the redirect visitors get.
export function wallRedirect(findings, facts) {
  const why = facts.botCheck ? { re: /answered (2\d\d) /, text: `${botCheckText(facts.botCheck)} guards this site` }
    : facts.refused === 403 ? { re: /answered (40[13]) /, text: 'the HTTPS home page refused the scanner too (HTTP 403)' } : null;
  return findings.map((f) => {
    const m = why && f.id === 'web.redirect' && f.status === 'warn' && f.detail.match(why.re);
    return m ? finding('web.redirect', 'HTTP upgrades to HTTPS', 'info', `Plain HTTP answered ${m[1]}, but ${why.text}, so the redirect could not be checked right now.`, null, 0) : f;
  });
}

// security.txt as it is fetched: its status ('ok' | 'nocontact' | 'expired' | 'missing'), or a throw when
// the answer says nothing about the file (blocked, failed, a bot check).
async function readSecurityTxt(h) {
  const r = await get(`https://${h}/.well-known/security.txt`, { redirect: 'follow' });
  // Blocked or failing (WAF 401/403, a refusedScan status) says nothing about whether the file exists.
  if (r.status === 401 || r.status === 403 || refusedScan(r.status)) {
    r.body?.cancel().catch(() => {});
    throw new Error(`HTTP ${r.status}`);
  }
  const body = r.ok ? await readCapped(r, 32768) : (r.body?.cancel().catch(() => {}), '');
  const wall = r.ok && botChallenge(r.headers, body);
  if (wall) throw new Error(`${botCheckText(wall)} answered instead of the file`);
  return r.ok ? securityTxtStatus(body, Date.now(), r.headers.get('content-type')) : 'missing';
}

// The security.txt finding(s) for `host`. homeUrl() resolves to where the home page ended up (or null);
// it is only awaited when the host itself has no file. `read` is injectable for tests.
export async function securityTxtCheck(domain, host, homeUrl = async () => null, read = readSecurityTxt) {
  const out = [];
  const title = 'Vulnerability disclosure (security.txt)';
  try {
    let st = await read(host);
    let at = null;
    if (st === 'missing') {
      const alt = securityTxtHomeHost(domain, host, await homeUrl());
      if (alt) {
        // The site lives there, so a blocked or failed read there leaves the check unanswered (seen live:
        // autodesk.com has no file on the apex, and www.autodesk.com refuses this scanner with 403).
        let st2;
        try { st2 = await read(alt); } catch (e) {
          out.push(finding('web.securitytxt', title, 'info', `security.txt could not be read right now on ${alt}, where the home page leads (${readFailure(e)}).`, null, 0));
          return out;
        }
        if (st2 !== 'missing') { st = st2; at = alt; }
      }
    }
    const where = at ? ` (on ${at}, where the home page leads)` : '';
    out.push(st === 'ok'
      ? finding('web.securitytxt', title, 'pass', `Researchers know where to report problems${where}.`, null, 1)
      : st === 'nocontact'
      ? finding('web.securitytxt', title, 'warn', `security.txt is published${where} but has no Contact field (RFC 9116 requires one), so tools that read it find no way to reach you.`, 'Add a Contact: line (a mailto: or https: address) to /.well-known/security.txt, plus Expires.', 0.5)
      : st === 'expired'
      ? finding('web.securitytxt', title, 'warn', `security.txt${where} has expired, so researchers are told not to trust its contact details.`, 'Update the Expires date (at most a year ahead) and review the contacts.', 1)
      : finding('web.securitytxt', title, 'warn', 'No security.txt: people who find a hole in your systems have no safe way to tell you.', 'Publish /.well-known/security.txt with Contact and Expires.', 1));
  } catch (e) {
    // Report it rather than silently dropping the check (timeouts here are usually transient).
    out.push(finding('web.securitytxt', title, 'info', `security.txt could not be read right now (${readFailure(e)}).`, null, 0));
  }
  return out;
}

export async function scanWeb(domain) {
  const out = [];
  const facts = { host: domain };
  // Input is normalized without "www.", so a site that lives only on www (no address on the bare name,
  // as for gov.au or bund.de) is checked there instead of being skipped.
  let host = domain;
  try {
    await assertPublicHost(domain);
  } catch (e) {
    const noAddress = /ENOTFOUND|ENODATA|EAI_NODATA|EAI_NONAME/.test(e.code || '') || e.message === 'no address';
    const www = `www.${domain}`;
    let onWww = false;
    if (noAddress) { try { await assertPublicHost(www); onWww = true; } catch { /* report the original reason */ } }
    if (!onWww) {
      // Why the website was skipped: 'none' (no address) and 'private' (not a public address) are answers
      // about the domain; 'unknown' (the lookup itself failed) is not, so a seal is not issued on it.
      facts.skipped = noAddress ? 'none' : e.message === 'resolves to a non-public address' ? 'private' : 'unknown';
      out.push(finding('web.reach', 'Website reachable', 'info', `Website checks skipped: ${skipReason(facts.skipped, domain, e)}.`, null, 0));
      return { findings: out, facts };
    }
    host = facts.host = www;
    out.push(finding('web.host', 'Website host', 'info', `${domain} has no address of its own, so the website checks ran on ${www}.`, null, 0));
  }

  // HTTP -> HTTPS runs alongside everything else. The checks are independent; run one after another,
  // a slow host could push the scan past the platform's 120 s limit. Findings keep their order.
  const upgradeP = (async (out) => {
    try {
      const r = await upgradeCheck(host);
      // A rate-limit or error answer says nothing about whether HTTP would have redirected.
      out.push(!r.upgraded && refusedScan(r.status)
        ? finding('web.redirect', 'HTTP upgrades to HTTPS', 'info', `Plain HTTP answered ${r.status}, so the redirect could not be checked right now.`, null, 0)
        : r.upgraded
        ? finding('web.redirect', 'HTTP upgrades to HTTPS', 'pass', `Plain HTTP redirects (${r.status}) to HTTPS.`, null, 1)
        : finding('web.redirect', 'HTTP upgrades to HTTPS', 'warn', `Plain HTTP answered ${r.status} without redirecting to HTTPS.`, 'Redirect every http:// request to https://.', 1));
    } catch (e) {
      facts.httpReason = tlsReason(e) || readFailure(e);
      out.push(finding('web.redirect', 'HTTP upgrades to HTTPS', 'info', 'Port 80 did not answer (fine if HSTS preload covers you).', null, 0));
    }
    return out;
  })([]);

  // TLS certificate
  let cert = null;
  try { cert = await certInfoRetry(host); } catch (e) { facts.tlsError = e.message; facts.tlsReason = tlsReason(e); }
  if (!cert) {
    // Say why (refused, timed out, handshake error): a timeout can be transient, a refusal is not.
    if (NO_ANSWER.includes(facts.tlsReason)) await upgradeP; // need to know whether port 80 answered
    out.push(noHttpsFinding(facts.tlsReason, facts.httpReason));
  } else {
    facts.tls = cert;
    out.push(certFinding(cert));
    if (cert.protocol && /TLSv1(\.1)?$/.test(cert.protocol)) out.push(finding('web.tlsver', 'Modern TLS', 'fail', `Negotiated ${cert.protocol}, which is deprecated.`, 'Disable TLS 1.0 and 1.1.', 2));
    else if (cert.protocol) out.push(finding('web.tlsver', 'Modern TLS', 'pass', `Negotiated ${cert.protocol}.`, null, 1));
  }

  // Security headers on the home page (follow redirects, but only to public hosts).
  let homeUrl = null; // where the home page ended up (even on a 403), for the security.txt fallback
  const headersP = !cert ? [] : (async (out) => {
    try {
      const r = await get(`https://${host}/`, { redirect: 'follow' });
      homeUrl = r.finalUrl || null;
      // Only the headers are needed, unless the CSP header does not settle the verdict or Referrer-Policy is
      // missing: browsers also honour both when set in <meta> tags in the page's head, so the start of an HTML
      // page is read for them. A <meta> CSP adds to the header's; a Referrer-Policy header is judged alone.
      // An Imperva response (X-Iinfo) is also read, as its bot check can only be told from the page.
      const html = (!cspSound(r.headers.get('content-security-policy')) || !r.headers.get('referrer-policy') || r.headers.get('x-iinfo')) && r.status >= 200 && r.status < 300 && /html/i.test(r.headers.get('content-type') || '')
        ? await readCapped(r, 65536).catch(() => '')
        : (r.body?.cancel().catch(() => {}), '');
      const referrerMeta = html ? metaReferrer(html) : null;
      // A bot-protection, rate-limit or error page is not the site: its missing headers would be false fails.
      if (r.status === 403 || refusedScan(r.status)) { facts.refused = r.status; throw new Error(`HTTP ${r.status}`); }
      const wall = botChallenge(r.headers, html);
      if (wall) { facts.botCheck = wall; throw new Error(`${botCheckText(wall)} answered instead of the page`); }
      const h = r.headers;
      facts.status = r.status;
      // Redirected to another site (a parent brand, a hosting page): the headers judged below are that site's.
      const finalHost = r.finalUrl ? new URL(r.finalUrl).hostname.toLowerCase() : host;
      const base = domain.toLowerCase();
      if (finalHost !== base && !finalHost.endsWith(`.${base}`)) {
        facts.finalHost = finalHost;
        out.push(finding('web.final', 'Home page location', 'info', `The home page redirects to ${finalHost}, so the header checks below describe that site.`, null, 0));
      }
      const downgrade = downgradeFinding(r.finalUrl);
      if (downgrade) out.push(downgrade);
      facts.server = h.get('server') || null;
      facts.poweredBy = h.get('x-powered-by') || null;
      for (const [name, label, risk, fix, w] of HEADER_CHECKS) {
        const v = name === 'content-security-policy' ? effectiveCsp(h.get(name), html)
          : h.get(name) || (name === 'referrer-policy' && referrerMeta) || null;
        if (name === 'strict-transport-security' && v) { out.push(hstsFinding(v, label, w, { plain: Boolean(downgrade) })); continue; }
        if (name === 'content-security-policy' && !v && h.get('content-security-policy-report-only')) {
          out.push(finding(`web.h.${name}`, label, 'warn', 'CSP is report-only, so nothing is blocked yet.', 'Enforce the policy once reports are clean.', w));
          continue;
        }
        if (name === 'content-security-policy' && v && !cspRestrictsScripts(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', 'A CSP is sent, but it has no default-src or script-src, so injected scripts still run.', "Add script-src (or default-src) to the policy, e.g. default-src 'self'.", w));
          continue;
        }
        if (name === 'content-security-policy' && v && cspAllowsInlineScripts(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', "The CSP allows 'unsafe-inline' scripts without a nonce or hash, so injected inline scripts still run.", "Replace 'unsafe-inline' in script-src with nonces or hashes.", w));
          continue;
        }
        if (name === 'content-security-policy' && v && cspAllowsAnyScriptHost(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', 'The CSP lets scripts load from any site (a wildcard such as *, https: or data: in script-src or default-src), so an injected script tag still runs.', "List the script hosts you use instead of a wildcard, e.g. script-src 'self' https://cdn.example.com.", w));
          continue;
        }
        if (name === 'x-content-type-options' && v && !nosniffEnabled(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', `X-Content-Type-Options is "${v.slice(0, 40)}", which browsers ignore; only "nosniff" is recognised.`, fix, w));
          continue;
        }
        if (name === 'referrer-policy' && v && !referrerPolicyRecognised(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', `Referrer-Policy is "${v.slice(0, 40)}", which browsers ignore because it names no known policy. ${risk}`, fix, w));
          continue;
        }
        if (name === 'permissions-policy' && v && !permissionsPolicyParses(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', `Permissions-Policy is "${v.slice(0, 40)}", which browsers ignore because it is not valid syntax (the old Feature-Policy form "camera 'none'" does not work here). ${risk}`, 'Write it as a list of feature=(allowlist), e.g. camera=(), microphone=(), geolocation=().', w));
          continue;
        }
        if (name === 'referrer-policy' && v && referrerPolicyLeaks(v)) {
          out.push(finding(`web.h.${name}`, label, 'warn', `Referrer-Policy is ${referrerPolicyLeaks(v)}, which still sends full page URLs to other HTTPS sites.`, fix, w));
          continue;
        }
        out.push(v ? finding(`web.h.${name}`, label, 'pass', (name === 'content-security-policy' ? cspSound(h.get(name)) : h.get(name)) ? 'Present.' : 'Present (in a <meta> tag on the home page).', null, w) : finding(`web.h.${name}`, label, w >= 2 ? 'fail' : 'warn', risk, fix, w));
      }
      const frame = framingRestricted(h.get('x-frame-options'), h.get('content-security-policy'));
      out.push(frame ? finding('web.h.frame', 'Clickjacking protection', 'pass', 'Framing is restricted.', null, 1)
        : finding('web.h.frame', 'Clickjacking protection', 'warn', 'Any site can frame these pages and trick clicks.', "Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.", 1));
      const banner = bannerFinding(facts.server, facts.poweredBy);
      if (banner) out.push(banner);
    } catch (e) {
      out.push(finding('web.headers', 'Security headers', 'info', `The home page could not be read (${readFailure(e)}).`, null, 0));
    }
    return out;
  })([]);

  const securityTxtP = !cert ? [] : securityTxtCheck(domain, host, async () => { await headersP; return homeUrl; });

  const parts = await Promise.all([upgradeP, headersP, securityTxtP]);
  parts[0] = wallRedirect(parts[0], facts);
  for (const part of parts) out.push(...part);
  return { findings: out, facts };
}
