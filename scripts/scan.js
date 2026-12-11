// CLI: node scripts/scan.js example.com ["Organization name"]
import '../src/env.js'; // first, as in server.js: strips a BOM or stray whitespace from GNOSIS_* settings (e.g. GNOSIS_OFFLINE)
import { runScan } from '../src/scan/index.js';
import { normalizeDomain } from '../src/scan/util.js';
import { currentEdition, inScope } from '../src/edition.js';

const [domain, rawName] = process.argv.slice(2);
if (!domain) { console.error('usage: npm run scan -- <domain> ["Organization name"]'); process.exit(2); }
// Same rules as the server: the edition's source setting and label, the MIL scope lock, and the name trimmed to 80 characters.
const EDITION = currentEdition();
const name = String(rawName || '').replace(/\s+/g, ' ').trim().slice(0, 80).trim() || undefined;
const norm = normalizeDomain(domain);
if (norm && !inScope(norm, EDITION)) { console.error(`${norm} is not on GNOSIS_ALLOWED_DOMAINS; the ${EDITION.name} edition scans only authorized domains.`); process.exit(2); }
let r;
try { r = await runScan(domain, { name, external: EDITION.externalSources, edition: EDITION.id }); } catch (e) {
  // Bad input (status 400) is the user's to fix: print the message, not a stack trace.
  console.error(e.status === 400 ? `${e.message} (got "${String(domain).slice(0, 100)}")` : `scan failed: ${e.message}`);
  process.exit(e.status === 400 ? 2 : 1);
}
console.log(`\n{GNOSIS} ${r.domain}  overall ${r.overall.grade} (${r.overall.score})  self ${r.pillars.self.grade}  enemy ${r.pillars.enemy.grade}  ${r.durationMs}ms\n`);
for (const s of Object.values(r.sections)) {
  console.log(`${s.title}  [${s.grade}]`);
  for (const f of s.findings) console.log(`  ${f.status.padEnd(5)} ${f.title}: ${f.detail}`);
}
console.log('\nFix first:');
for (const p of r.priorities) console.log(`  - ${p.title}: ${p.fix}`);
