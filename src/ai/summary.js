// Plain-language exposure summary of a finished scan, written by Google's free Gemini tier (auto/best).
// Input is only the public scan result (grades, finding titles/details); never keys or private content.
// Any failure (no key, geo-block, quota) returns null and the scan result is unchanged.
import { aiAvailable, aiChat } from './router.js';

export function summaryPrompt(scan) {
  const lines = [];
  for (const s of Object.values(scan.sections || {})) {
    for (const f of s.findings || []) if (f.status !== 'pass') lines.push(`- [${f.status}] ${f.title}: ${f.detail}`);
  }
  return [
    { role: 'system', content: 'You are an exposure analyst. Write a 3-4 sentence plain-language summary of this domain\'s exposure for a non-technical executive: the biggest risks first, then one next step. Use only the findings given. No invented facts.' },
    { role: 'user', content: `Domain: ${scan.domain}\nOverall grade: ${scan.overall?.grade}\nFindings:\n${lines.slice(0, 25).join('\n') || '- none'}` },
  ];
}

// Whole-summary deadline. Failover can walk several providers x 5 models x the per-call timeout, which
// would hold the scan response for minutes (past Vercel's 120 s limit); the summary is optional, so give up.
export const summaryDeadlineMs = (env = process.env) => {
  const n = Number(env.GNOSIS_AI_SUMMARY_MS);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 90000) : 30000;
};

export async function aiSummary(scan, opts = {}) {
  const env = opts.env || process.env;
  if (!aiAvailable(env)) return null;
  const deadline = opts.deadlineMs ?? summaryDeadlineMs(env);
  let timer;
  const late = new Promise((resolve) => { timer = setTimeout(resolve, deadline, null); });
  const work = (async () => {
    try {
      const { deadlineMs, ...rest } = opts;
      const r = await aiChat(summaryPrompt(scan), { tier: 'fast', max_tokens: 400, timeoutMs: Math.min(20000, deadline), ...rest });
      const text = (r.text || '').trim();
      return text ? { text, model: r.model, provider: r.provider } : null;
    } catch { return null; }
  })();
  try { return await Promise.race([work, late]); } finally { clearTimeout(timer); }
}
