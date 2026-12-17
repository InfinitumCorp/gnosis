# {GNOSIS}

Exposure intelligence by Infinitum Corporation: passive, public checks of a domain's website/TLS, email
impersonation, DNS and certificate surface ("know yourself") plus narrative exposure ("know the enemy"),
graded A-F, with a signed, verifiable Readiness Seal. Zero runtime dependencies; Node 24.7+.

## Run
- `npm start` - server on `PORT` (default 8787). Configuration: see `.env.example`.
- `npm test` - unit tests (no network; AI providers are mocked).
- `npm run scan -- example.com` - one scan from the command line (needs network). Input may be a URL or an
  internationalized name (`münchen.de` is scanned as `xn--mnchen-3ya.de`); bad input, or a name with no
  DNS records at all (typo, lapsed domain), is refused (HTTP 400; CLI exit code 2), as are IP addresses and
  special-use names (`.local`, `.internal`, `.arpa`, `.onion`, `.alt`, ...). The CLI prints the AI summary when
  one was written, and shows control characters in any printed text (site-controlled DNS/security.txt values, model
  output) as visible `\uXXXX` escapes, so a scanned site cannot drive your terminal. The server answers `GET` and `HEAD` only
  (`HEAD` is refused on `/api/scan` and `/api/seal` so it cannot start a scan).
- `npm run smoke` - starts all three editions locally (ports 8781-8783) and checks what differs between them.
- `npm run verify-audit -- [file] [--expect-head <hash>]` - checks the hash chain of the MIL audit log (default: `GNOSIS_AUDIT_FILE`,
  else `gnosis-audit.jsonl`). Exit 0: intact, printing the entry count and the head hash; 1: broken, naming
  the first bad line; 2: could not check (no such file, or a sealed log without `GNOSIS_MASTER_KEY`). Entries
  removed from the end leave a valid chain, so keep the head hash outside the server and check that a later
  log still contains it with `--expect-head <hash>` (exit 1 if that entry is gone). A line cut short by a crash or full disk stays in the file (and is reported); the
  next entry starts on a new line, chained onto the last whole one.
- Editions (`GNOSIS_EDITION`): `civilian`, `business` (default), `military` (sign-in, scope lock via
  `GNOSIS_ALLOWED_DOMAINS`, hash-chained audit log of every scan attempt: run, cached, failed, or refused as out of scope or over the rate limit; no analytics, no public seals).
  Sign-in is checked at the Cumulus://ID userinfo endpoint: a rejected token is 401, but an issuer that is down
  or unreachable is 503 (not 401, which would send a signed-in person back to sign-in in a loop).
  After 30 rejected tokens from one client in 10 minutes, further unknown tokens get 429 with `Retry-After`
  and the issuer is not asked; tokens already accepted keep working while cached (5 minutes). The count is
  in-memory, per instance, and keyed like the scan rate limit (see `GNOSIS_TRUST_PROXY`).
- Production: set `GNOSIS_SEAL_KEY` (Ed25519 PKCS#8 PEM) or seals stop verifying after a restart.
  `/api/verify` answers `valid: false` with a reason: changed contents, a signature mismatch, a seal
  signed by another key, or a link that could not be read (truncated or garbled). `payload` is then `null`, so
  unverified contents cannot be read as a grade (an expired seal is still `valid` with `stale: true`).
  `/api/seal` answers 409 for a scan that graded nothing (every check unreachable, overall grade `–`).
  It also answers 409 when a core check could not complete (website HTTPS/headers unreachable, SPF or DMARC
  lookup unfinished), so a host that drops scanner traffic is not sealed with a grade missing those checks.
  When the scan was given an organization name, the signed payload records the name the news search used
  (`newsName`) and `verify.html` shows it, since an unrelated name would find no bad press. The badge image
  does not show it, so check the verify page.
  A seal expires 30 days after its scan; `/badge/<seal>.svg` is cached at most an hour and never past
  that expiry (`no-cache` once due), so an embedded badge does not keep showing a grade from an expired seal.
  Badges are served with their own lockdown CSP (`default-src 'none'` and `sandbox`, so an SVG opened directly
  can load and run nothing) and `Cross-Origin-Resource-Policy: cross-origin`, so any site can embed them.
  A long domain is set smaller, then cut at the front (`…attacker.example`), so a badge never shows only a
  name's leading labels; the SVG's accessible label and `verify.html` carry the whole domain.
  Rate limit and scan cache are in-memory, per instance. Set `GNOSIS_TRUST_PROXY` (`cloudflare`, `xff` or
  `none`) to the proxy in front of the server, or clients can dodge the rate limit with a forged IP header.
  Unset on Vercel, the address comes from `X-Forwarded-For` (which Vercel overwrites), and `CF-Connecting-IP`
  counts only when that address is in Cloudflare's published ranges.
  IPv6 clients are counted per /64 (one subscriber or VM gets a whole /64), IPv4-mapped addresses as IPv4.
  `/api/scan` answers 403 to requests another website makes in a visitor's browser (`Sec-Fetch-Site: cross-site`:
  images, scripts, fetches, frames), so a third-party page cannot spend visitors' scan limits or spread scans
  over their addresses. Followed links, same-site pages and clients that send no `Sec-Fetch-*` headers (curl,
  server-side integrations) are not affected.
  Identical scans (same domain and name) that are already running are shared: the later request waits for that
  result and uses no rate-limit slot.
  Request URLs longer than 10240 characters get `414` before parsing (the longest seal link is about 8200).
  Static files are served only from `public/` and only for shipped types (html, js, css, svg, png, ico, json,
  txt, webmanifest); hidden names (`.env`, `.git/`) and stray `.map`/`.bak` files answer 404.
  Over the limit (`GNOSIS_SCANS_PER_HOUR`, default 12), `/api/scan` answers 429 with `Retry-After` set to the
  seconds until the oldest counted scan leaves the hour window.

## Data sources (what a scan contacts)
- DNS: Cloudflare and Google DNS-over-HTTPS, then the system resolver. Subdomains inherit CAA, NS and
  DMARC from their parent zone when they publish none of their own.
- The scanned site itself: TLS on 443, `http://` (redirect check), the home page headers and
  `/.well-known/security.txt` (on `www.<domain>` when the bare name has no address). TLS 1.0/1.1-only
  servers are detected (a version-mismatch handshake is retried with legacy versions). A handshake that still fails is reported as port 443 answering without a usable secure connection, naming a Diffie-Hellman key too weak to accept or no cipher in common (dh480/rc4.badssl.com), not as "No HTTPS service". A TLS connection that times out or is reset is tried once more before it counts, so one dropped packet does not grade a working site "No HTTPS service". Reading the home page and security.txt (redirects followed) also tries a hop that timed out or was reset once more per request, so a login hop that drops the odd connection (seen with mail.ru via login.vk.ru) does not leave the headers ungraded. Cookies set along such a redirect chain are sent back on its later hops, as a browser does (Domain and Secure honoured, kept for that one request only), so a cookie-based bot check that redirects to the same URL while setting a cookie is passed (seen with 2gis.ru's security.txt, whose 307 to itself answers the real 404 once the cookie is sent); the same URL asked again with the same cookies is reported as a redirect loop. The plain-HTTP redirect check sends such cookies back too (a Secure cookie is not sent over http://), so a port-80 bot check that bounces to itself before redirecting to HTTPS is not graded as a missing redirect. Responses may carry up to 64 KB of headers (Node's default is 16 KB; browsers take more), so a site with very long CSP headers, such as webflow.com's security.txt, is still read. TLS connections offer the classic key-exchange groups (X25519, P-256, P-384, P-521, X448) without Node's default post-quantum hybrid, whose larger handshake some front ends close (seen with www.baidu.com). Requests say `Connection: keep-alive` as browsers and curl do (the socket is still closed after each response), since some anti-DDoS front ends never answer `Connection: close` (seen with mts.ru and beeline.ru, whose headers otherwise timed out). When neither port 443 nor port 80 can be reached from the scanner (timed out, reset, no network route, as for an IPv6-only site scanned from a host without IPv6 such as Vercel functions, or a DNS lookup that did not complete), HTTPS is reported as not checked (info, no weight, no seal) rather than failed. Every hop is checked against private address space and the other non-global IANA special-purpose ranges, including IPv6 ones that carry an IPv4 address (mapped, SIIT, NAT64, 6to4) (SSRF guard); the TLS
  connection and every website request re-check the address they dial (DNS-rebinding guard). Headers count only when they protect: CSP needs
  `default-src` or `script-src` without a bare `'unsafe-inline'` (a nonce, hash or `'strict-dynamic'` is fine; `script-src-elem` and `script-src-attr`, which inline event handlers follow, are each checked) and without a wildcard script source (`*`, `https:`, `data:`); a policy set in a `<meta http-equiv="Content-Security-Policy">` tag in the home page's head counts too, alone (seen on crates.io) or together with a CSP header (browsers enforce both, so a header that only sets `frame-ancestors` does not hide it), though its `frame-ancestors` does not (browsers ignore it there); likewise `<meta name="referrer">` stands in for a missing `Referrer-Policy` header (legacy `never`/`default`/`always` mapped, the last known value wins; seen on ria.ru as `unsafe-url`), `X-Content-Type-Options` must be `nosniff` (only its first value counts), `Permissions-Policy` must be valid structured-field syntax such as `camera=()` (the old Feature-Policy form is ignored), `Referrer-Policy` must name a known policy (else browsers ignore it) that is not `unsafe-url` or `no-referrer-when-downgrade`, framing needs
  `X-Frame-Options: DENY|SAMEORIGIN` (several distinct values block framing when any is DENY, SAMEORIGIN or ALLOWALL, per the HTML spec) or a non-wildcard CSP `frame-ancestors` (which wins over XFO; only the first `frame-ancestors` of a policy counts, as browsers ignore a repeat).
  CAA counts as locked only with an `issue` property (`issuewild` alone covers wildcards only); a critical-flagged property with a tag CAs do not know forbids all issuance (RFC 8659 4.1) and is reported as such.
  `security.txt` counts only with a `Contact:` line that has a value (an empty `Contact:` names nobody, RFC 9116 2.5.3); an HTML page at that path (soft 404) does not. A file that is served with other RFC 9116 fields, or a contact under another name (dropbox.com's `Bug Bounty Contact:`), but no usable `Contact:` line is reported as published without a Contact field (warn, half weight), not as missing. When the scanned host has no file but its home page leads to another HTTPS host in the same domain, security.txt is also read there (seen with lufthansa.com, whose apex answers the path with an HTML maintenance page while www.lufthansa.com, where its home page goes, publishes a valid file); the finding names that host, and a file there that cannot be read (blocked or timed out, as www.autodesk.com answers 403 while its apex has none) leaves the check unanswered (info) rather than missing. A home page that leaves the domain does not count.
  When plain `http://` ends without reaching HTTPS (a 200, or redirects that stay on `http://`), it is asked
  once more with a browser-compatible user agent that still names the scanner, because some sites serve
  crawlers and non-browsers over plain HTTP and redirect visitors (seen with duckduckgo.com and google.com,
  whose `http://www.google.com/` answers 200 to non-browsers); only a redirect to HTTPS on that second try
  changes the answer.
  When the home page redirects to another site, an info finding names it (the headers are that site's).
  When `https://` redirects to a plain `http://` page, that downgrade is a fail, and HSTS sent there is
  graded a fail too (browsers ignore HSTS over HTTP, RFC 6797 8.1).
  An HSTS header with a repeated directive (`max-age=31536000; max-age=0`) is invalid and ignored by
  browsers (RFC 6797 6.1), so it is a fail too. Only the first of several HSTS headers is read, and a
  max-age that is not all digits (`max-age=31536000abc`) counts as missing. A max-age is reported in whole days rounded down
  (or hours/seconds under a day), so one just short of the 180-day pass mark never reads as 180 days.
  A home page or security.txt answering 403/406/417/418/423/429/451/5xx or a code outside HTTP's range (LinkedIn's 999) (bot protection, WAF or JavaScript challenge,
  rate limit, legal block, outage) is reported as unreadable, not scored. So is a bot check served in place of the page, often with status 200: Cloudflare (`cf-mitigated: challenge`), AWS WAF (`x-amzn-waf-action`, or its challenge page served without that header, as www.booking.com does with status 202), Qrator's 401 JavaScript check (`qrator_jsr` cookie, `/__qrator/qauth.js`, seen with qrator.net) Sucuri's JavaScript check (`sucuri_cloudproxy_js`) and Imperva/Incapsula's block or JavaScript-challenge page (seen with ssi.gouv.fr); a plain-HTTP 2xx from such a site is then not graded as a missing HTTPS redirect. Likewise, when the HTTPS home page refuses the scanner with 403 (an access-denied or geo-block wall, seen with hm.com's Akamai "Access Denied"), a 401/403 on plain HTTP is that same wall and is reported as unchecked, not as a missing redirect. A `Server` header holding only an IPv4
  address names a host, not a software version, so it is not flagged; a `Server` header with no version (`cloudflare`, `nginx`) is neither flagged nor listed, while any `X-Powered-By` value is (it only advertises the framework), and the fix names the header actually sent. An untrusted certificate is reported with its reason in plain words (expired,
  does not cover the hostname, missing intermediate, self-signed). A trusted certificate with under 14 days left is a warn, except a
  short-lived one (a lifetime under 14 days, such as Let's Encrypt's six-day certificates) still in the first two thirds of its life,
  when ACME clients renew it; past that point it is late and warned like any other.
- Mail: an SPF record (or its redirect target) repeating `redirect=` or `exp=` is a permanent error for receivers
  (RFC 7208 6), so it is a fail.
  So is a syntax error anywhere in the record or its redirect target, such as `ipv4:` or `includes:` (RFC 7208 4.6).
  The same errors in a record reached through `include:` before the `all` also fail, whatever the include's
  qualifier (RFC 7208 5.2).
  `redirect=` chains are followed for up to 10 hops; a target that uses macros cannot be expanded from outside,
  so it is a warning that says the rejection rule could not be confirmed.
  An `_mta-sts` record without a valid `id=` (1-32 letters or digits) is a warning, as senders ignore it.
  When a valid `_mta-sts` is published and the domain has MX hosts, the policy at
  `https://mta-sts.<domain>/.well-known/mta-sts.txt` is fetched the way a sending server does (valid
  certificate, no redirects, HTTP 200). Only `mode: enforce` covering every MX passes; `testing`, `none`, or an
  unreadable policy is a warning; a policy missing a required field (`max_age` as an integer up to 31557600, or
  an `mx:` line outside `mode: none`, RFC 8461 3.2) counts as unreadable, as senders discard it. A DMARC record without a valid `p=`, or with an `sp=` that is not none/quarantine/reject (receivers then act as `p=none`, RFC 7489 6.6.3), or repeating any tag (`p=none; p=reject` voids the record, RFC 6376 3.2), is a fail; a `rua=` that is a bare
  address rather than a `mailto:` URI is a warning (receivers send no reports to it). So is one whose
  addresses are all on other organizations' domains that have not published
  `<your domain>._report._dmarc.<their domain>` TXT `v=DMARC1` (RFC 7489 7.1); unverifiable cases are not flagged.
- AI summary input is the finding text, clipped and marked as untrusted data (it can quote the scanned site).
- DNS TXT data in presentation form (Cloudflare DoH) is unescaped per RFC 1035 5.1: `\DDD` decimal bytes are rebuilt and read as UTF-8, `\X` is `X`.
- Certificate Transparency: crt.sh, falling back to SSLMate Cert Spotter (free tier, small hourly quota).
  If a later Cert Spotter page fails or runs out of time, the pages already read are reported as a minimum.
- Narrative: the GDELT news index (a call that fails is reported as unknown, never as "no coverage" or a silently missing check; the numbers that depend on it are `null` in the report facts and show as a dash in the web report; a query GDELT refuses is reported as such, not as a timeout; calls share one rate-limited queue, and a call still queued when its scan stops waiting is dropped without being sent, so a busy server never works through a backlog of abandoned lookups; when the first call is still refused with 429 after its retry, the other two are not sent, since GDELT is rate-limiting the scanner's address); the headline lists show a story reprinted by several outlets once, while the risk-language share still counts every copy; the risk terms are English and Russian, so the share is computed over headlines in those two languages only, the finding says how many in other languages were not checked, and with fewer than 5 English or Russian headlines among other-language coverage it is reported as not judged instead of a pass). AI summary: the configured LLM providers (below).
- `GNOSIS_OFFLINE=1` skips CT, GDELT and AI and uses only the system resolver for DNS.


## Google free AI (Gemini free tier)
When `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) is set, scans get a short plain-language `aiSummary` written by Google's Gemini API free tier (key from the AI Studio project on theinfinitumcorp@gmail.com; see `.env.example`). Models are chosen automatically ("auto/best"): the model list is fetched and cached ~6 h, ranked by tier, and on 429/403/404/5xx/timeout, or a reply with no answer in it (empty, or cut off inside its reasoning block), the next model is tried. With no key, on any failure, or when the summary takes longer than `GNOSIS_AI_SUMMARY_MS` (default 30 s), the scan is returned unchanged. The web report shows it under "In plain language", marked as AI-written with the model's name, as plain text; the CLI prints it too. The military edition sends no findings to an AI provider (no `aiSummary`) unless `GNOSIS_MIL_AI=1` opts in, e.g. for a provider run on premises.

- The key stays on the server; clients never hold it.
- Only the public scan result is sent. Never send end-to-end-encrypted content or keys to a model. The free tier lets Google use prompts to improve its products.
- The Gemini API does not serve Russia. A "User location is not supported" error is treated as a failover (Google is skipped for 1 hour); nothing is proxied around it.
- Code: `src/ai/google.js` (provider/router), `src/ai/summary.js`.

## Add any LLM (by configuration only)
Set `AI_PROVIDERS_JSON` (or point `AI_PROVIDERS_FILE` at a JSON file) to an array of providers. No code change needed. Fields: `name`, `kind` (`openai` = any OpenAI-compatible server, `anthropic` = Messages API, `gemini` = the Google provider), `baseUrl`, `apiKeyEnv` (the NAME of the env var holding the key), `smart` / `fast` (list tried in order, also for `gemini` entries, or `"auto"` to discover via `GET /models` / Google's own ranking), `priority` (Google is 10; lower runs first; default 50), optional `headers` (no secrets) and `enabled`.
Keys are never stored in the JSON: an entry with a literal key, a credential-named header (`Authorization`, `Cookie`, anything with key, token, secret or password in its name), a header value that is plainly a key (`Bearer ...`, `sk-...`, `AIza...`), or credentials in the URL is rejected, and a bad entry is skipped with one warning. Failover and cool-downs match the Google provider (429/5xx/timeout moves on; zero-quota cools 24 h; an empty answer moves on without a cool-down). `AI_PROVIDER_ORDER=google,mistral` overrides priority. If every provider fails, the scan is returned unchanged.

```json
[
 {"name":"mistral","kind":"openai","baseUrl":"https://api.mistral.ai/v1","apiKeyEnv":"MISTRAL_API_KEY","smart":["mistral-large-latest"],"fast":["mistral-small-latest"],"priority":20},
 {"name":"claude","kind":"anthropic","baseUrl":"https://api.anthropic.com/v1","apiKeyEnv":"ANTHROPIC_API_KEY","smart":["<model-id>"],"fast":"auto","priority":30},
 {"name":"local","kind":"openai","baseUrl":"http://localhost:11434/v1","smart":["llama3.1"],"fast":["llama3.1"],"priority":40}
]
```
The first is any OpenAI-compatible host (OpenRouter, Groq, Together, DeepSeek, xAI, vLLM, LM Studio, OmniRoute, Azure-style URLs); the last is a local Ollama (no key needed). Code: `src/ai/providers.js` (validate), `src/ai/adapters.js` (formats), `src/ai/router.js` (order and failover).
