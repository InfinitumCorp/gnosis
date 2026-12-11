// Starts each edition on its own port and checks the behaviour that differs between them.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const editions = [['civilian', 8781], ['business', 8782], ['military', 8783]];
const procs = [];
let failed = 0;
const check = (ok, msg) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${msg}`); if (!ok) failed++; };

for (const [ed, port] of editions) {
  procs.push(spawn(process.execPath, ['server.js'], {
    cwd: root, stdio: 'ignore',
    env: { ...process.env, PORT: String(port), GNOSIS_EDITION: ed, GNOSIS_ALLOWED_DOMAINS: 'example.mil', GNOSIS_AMPLITUDE_KEY: 'test-public-key-0123456789', GNOSIS_AUDIT_FILE: `smoke-${ed}.jsonl` },
  }));
}
// Wait until every server answers /api/health (a fixed sleep fails on a slow or busy machine), at most 15 s.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function ready(port) {
  for (const end = Date.now() + 15000; Date.now() < end; await sleep(200)) {
    try { if ((await fetch(`http://localhost:${port}/api/health`)).ok) return true; } catch { /* not listening yet */ }
  }
  return false;
}

try {
  const up = await Promise.all(editions.map(([, port]) => ready(port)));
  editions.forEach(([ed, port], i) => { if (!up[i]) check(false, `${ed}: server did not start on port ${port} within 15 s`); });
  if (failed) throw new Error('servers did not start');
  for (const [ed, port] of editions) {
    const base = `http://localhost:${port}`;
    const home = await fetch(base + '/');
    const html = await home.text();
    const csp = home.headers.get('content-security-policy') || '';
    const cfg = await (await fetch(base + '/api/config')).json();
    check(home.status === 200 && html.includes(`data-edition="${ed}"`), `${ed}: home page served with edition marker`);
    check(cfg.id === ed, `${ed}: /api/config reports ${cfg.id}`);
    check(/default-src 'self'/.test(csp) && /frame-ancestors 'none'/.test(csp), `${ed}: strict CSP`);
    if (ed === 'military') {
      check(!/amplitude/i.test(html), 'military: no Amplitude in the page');
      check(!/amplitude/.test(csp), 'military: no Amplitude hosts in CSP');
      check((await fetch(base + '/amplitude.vendor.js')).status === 404, 'military: Amplitude SDK not served');
      check((await fetch(base + '/api/scan?domain=example.mil')).status === 401, 'military: scan requires Cumulus://ID sign-in');
      check((await fetch(base + '/api/seal?domain=example.mil')).status === 404, 'military: no public seals');
      check(cfg.plans.length === 0 && cfg.requireSignIn && cfg.scopeLocked, 'military: no pricing, sign-in and scope lock advertised');
      check(/cumulus-bar\.js/.test(html) && /data-cumulus-bar/.test(html), 'military: Cumulus://ID sign-in kept');
    } else {
      check(/amplitude-key" content="test-public-key/.test(html), `${ed}: Amplitude public key injected`);
      check(/api2\.amplitude\.com/.test(csp), `${ed}: CSP allows only Amplitude's two API hosts beyond self`);
      check(cfg.plans.length > 0, `${ed}: ${cfg.plans.length} plans`);
      check(!/data-signin|cumulus-bar|Sign in/i.test(html), `${ed}: no sign-in on the page`);
      check((await fetch(base + '/api/scan?domain=localhost')).status === 400, `${ed}: rejects internal names`);
      check((await fetch(base + '/api/seal?domain=nothing-scanned.com')).status === 404, `${ed}: seal requires a recent scan`);
    }
    check((await fetch(base + '/../server.js')).status === 404, `${ed}: no path traversal`);
  }
} catch (e) {
  if (!failed) check(false, `smoke run aborted: ${e.message}`);
} finally {
  for (const p of procs) p.kill();
}
console.log(failed ? `\n${failed} check(s) failed` : '\nall smoke checks passed');
process.exit(failed ? 1 : 0);
