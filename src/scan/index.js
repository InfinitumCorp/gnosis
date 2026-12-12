// One {GNOSIS} exposure scan: "know yourself" (cyber exposure) + "know the enemy" (narrative exposure).
import { normalizeDomain, withTimeout } from './util.js';
import { scanDns, domainExists } from './dns.js';
import { scanEmail } from './email.js';
import { scanWeb } from './web.js';
import { scanCt } from './ct.js';
import { scanNarrative } from './narrative.js';
import { aiSummary } from '../ai/summary.js';
import { pillarScore, grade, overall, priorities } from './score.js';

export const SCAN_VERSION = '0.1.0';

// No section may hold the scan longer than this. With the AI summary deadline (30 s by default) after it,
// a scan stays under the 120 s serverless request limit. Sections have tighter budgets of their own.
const SECTION_MS = 80000;

export const settle = async (label, p, ms = SECTION_MS) => {
  try { return await withTimeout(p, ms, label); } catch (e) { return { findings: [{ id: `${label}.error`, title: label, status: 'info', detail: `This check could not run (${e.message}).`, fix: null, weight: 0 }], facts: null }; }
};

// Whether a finished scan may be sent to the AI summary provider. The summary sends the findings (every weakness
// found on the organization's assets) to a third-party model API, by default Google's free Gemini tier, whose
// prompts may be kept and used by the provider. MIL scans of a defense organization's own assets are handled in
// confidence, so they get no AI summary unless GNOSIS_MIL_AI=1 opts in (e.g. a provider run on premises).
export const aiAllowed = (edition, external, env = process.env) => Boolean(external) && (edition !== 'military' || env.GNOSIS_MIL_AI === '1');

const skipped = (id, title) => ({ findings: [{ id, title, status: 'info', detail: 'Skipped: this deployment runs without third-party data sources.', fix: null, weight: 0 }], facts: null });

export async function runScan(input, { name, narrative = true, external = process.env.GNOSIS_OFFLINE !== '1', edition = 'business' } = {}) {
  const domain = normalizeDomain(input);
  if (!domain) throw Object.assign(new Error('Enter a public domain name, like example.com.'), { status: 400 });
  const started = Date.now();
  // A typo or lapsed domain would otherwise spend a minute on CT logs and news and still get a grade.
  // Capped at 5 s (then the scan just runs) so 5 + 80 s sections + 30 s AI stays under the 120 s limit.
  if (!(await withTimeout(domainExists(domain), 5000, 'DNS').catch(() => true))) {
    throw Object.assign(new Error(`${domain} has no DNS records. Check the spelling.`), { status: 400 });
  }

  const [dns, email, web, ct, nar] = await Promise.all([
    settle('dns', scanDns(domain)),
    settle('mail', scanEmail(domain)),
    settle('web', scanWeb(domain)),
    external ? settle('ct', scanCt(domain)) : skipped('ct.subdomains', 'Subdomain sprawl (CT logs)'),
    !narrative ? { findings: [], facts: null } : external ? settle('narrative', scanNarrative(domain, name)) : skipped('nar.available', 'Narrative intelligence'),
  ]);

  const sections = {
    web: { title: 'Website & TLS', findings: web.findings, facts: web.facts },
    mail: { title: 'Email impersonation', findings: email.findings, facts: email.facts },
    dns: { title: 'DNS & certificates', findings: dns.findings, facts: dns.facts },
    surface: { title: 'Attack surface', findings: ct.findings, facts: ct.facts },
    narrative: { title: 'Narrative exposure', findings: nar.findings, facts: nar.facts },
  };
  for (const s of Object.values(sections)) { s.score = pillarScore(s.findings); s.grade = grade(s.score); }

  const selfFindings = [...web.findings, ...email.findings, ...dns.findings, ...ct.findings];
  const pillars = {
    self: { title: 'Know yourself', subtitle: 'Cyber exposure', score: pillarScore(selfFindings) },
    enemy: { title: 'Know the enemy', subtitle: 'Narrative exposure', score: pillarScore(nar.findings) },
  };
  for (const p of Object.values(pillars)) p.grade = grade(p.score);

  const result = {
    product: '{GNOSIS}',
    edition,
    version: SCAN_VERSION,
    domain,
    name: name || null,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    overall: overall(pillars),
    pillars,
    sections,
    priorities: priorities([...selfFindings, ...nar.findings]),
  };
  const ai = aiAllowed(edition, external) ? await aiSummary(result) : null;
  if (ai) result.aiSummary = ai;
  return result;
}
