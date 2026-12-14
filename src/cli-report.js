// Plain-text report for the CLI (scripts/scan.js). Kept apart from the script so it can be unit-tested.

// Finding text can quote what the scanned site controls (DNS TXT records, whose \DDD escapes are decoded
// to raw bytes, security.txt fields) and the AI summary is model output over that text, so either could
// carry terminal escape sequences (clear the screen, rewrite earlier lines, set the window title). Control
// characters are shown as visible \uXXXX escapes; only newlines and tabs are kept, and only where asked.
export function terminalText(s, { multiline = false } = {}) {
  const re = multiline ? /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g : /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
  return String(s ?? '').replace(re, (c) => (c === '\n' || c === '\t' || c === '\r' ? ' ' : `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`));
}

export function cliReport(r) {
  const t = (s) => terminalText(s);
  const lines = [`\n{GNOSIS} ${t(r.domain)}  overall ${r.overall.grade} (${r.overall.score ?? 'not scored'})  self ${r.pillars.self.grade}  enemy ${r.pillars.enemy.grade}  ${r.durationMs}ms\n`];
  // The scan waits for the AI summary (up to GNOSIS_AI_SUMMARY_MS), so show it when one was written.
  if (r.aiSummary?.text) lines.push(`Summary (${t(r.aiSummary.provider || 'AI')}${r.aiSummary.model ? ` ${t(r.aiSummary.model)}` : ''}):\n${terminalText(r.aiSummary.text, { multiline: true }).replace(/^/gm, '  ')}\n`);
  for (const s of Object.values(r.sections)) {
    lines.push(`${t(s.title)}  [${s.grade}]`);
    for (const f of s.findings) lines.push(`  ${t(f.status).padEnd(5)} ${t(f.title)}: ${t(f.detail)}`);
  }
  // Nothing to fix is only good news for a scan that was scored; when no check completed, say nothing.
  if (r.priorities.length || r.overall.score !== null) lines.push('\nFix first:');
  for (const p of r.priorities) lines.push(`  - ${t(p.title)}: ${t(p.fix)}`);
  if (!r.priorities.length && r.overall.score !== null) lines.push('  Nothing urgent.');
  return lines.join('\n');
}
