// Turn findings into a 0–100 score and a letter grade, per pillar and overall.
const VALUE = { pass: 1, warn: 0.5, fail: 0 };

export function pillarScore(findings) {
  let got = 0;
  let max = 0;
  for (const f of findings) {
    if (!(f.status in VALUE) || !f.weight) continue;
    got += VALUE[f.status] * f.weight;
    max += f.weight;
  }
  return max ? Math.round((got / max) * 100) : null;
}

export function grade(score) {
  if (score === null || score === undefined) return '–';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

// "Know yourself" (cyber) carries 70%, "know the enemy" (narrative) 30%; a missing pillar drops out.
export function overall(pillars) {
  const parts = [['self', 0.7], ['enemy', 0.3]].filter(([k]) => pillars[k]?.score !== null && pillars[k]?.score !== undefined);
  const w = parts.reduce((a, [, x]) => a + x, 0);
  if (!w) return { score: null, grade: '–' };
  const score = Math.round(parts.reduce((a, [k, x]) => a + pillars[k].score * x, 0) / w);
  return { score, grade: grade(score) };
}

// The fixes that move the score most, worst first.
export function priorities(findings, n = 5) {
  return findings
    .filter((f) => (f.status === 'fail' || f.status === 'warn') && f.fix)
    .sort((a, b) => (b.weight * (b.status === 'fail' ? 2 : 1)) - (a.weight * (a.status === 'fail' ? 2 : 1)))
    .slice(0, n)
    .map(({ id, title, status, fix, weight }) => ({ id, title, status, fix, weight }));
}
