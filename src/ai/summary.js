// Plain-language exposure summary of a finished scan, written by Google's free Gemini tier (auto/best).
// Input is only the public scan result (grades, finding titles/details); never keys or private content.
// Any failure (no key, geo-block, quota) returns null and the scan result is unchanged.
import { googleAvailable, googleChat } from './google.js';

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

export async function aiSummary(scan, opts = {}) {
  const env = opts.env || process.env;
  if (!googleAvailable(env)) return null;
  try {
    const r = await googleChat(summaryPrompt(scan), { tier: 'fast', max_tokens: 400, ...opts });
    const text = (r.text || '').trim();
    return text ? { text, model: r.model, provider: r.provider } : null;
  } catch { return null; }
}
