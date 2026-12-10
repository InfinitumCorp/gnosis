// CLI: node scripts/scan.js example.com ["Organization name"]
import '../src/env.js'; // first, as in server.js: strips a BOM or stray whitespace from GNOSIS_* settings (e.g. GNOSIS_OFFLINE)
import { runScan } from '../src/scan/index.js';

const [domain, name] = process.argv.slice(2);
if (!domain) { console.error('usage: npm run scan -- <domain> ["Organization name"]'); process.exit(2); }
let r;
try { r = await runScan(domain, { name }); } catch (e) {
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
