// Embeddable {GNOSIS} Readiness Seal badge (SVG). Verified seals show the grade; anything else says so.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function badgeSvg(payload, verdict) {
  const ok = verdict?.valid && payload;
  const stale = ok && verdict.stale;
  const right = ok ? (stale ? `${payload.grade} · EXPIRED` : `GRADE ${payload.grade}`) : 'UNVERIFIED';
  const domain = ok ? payload.domain : 'seal not valid';
  const date = ok ? payload.scannedAt.slice(0, 10) : '';
  const accent = !ok || stale ? '#52606b' : '#111820';
  return `<svg xmlns="http://www.w3.org/2000/svg" width="300" height="64" viewBox="0 0 300 64" role="img" aria-label="{GNOSIS} Readiness Seal: ${esc(domain)} ${esc(right)}">
<rect width="300" height="64" rx="8" fill="#ffffff" stroke="#111820" stroke-width="2"/>
<rect x="0" y="0" width="64" height="64" rx="8" fill="#111820"/>
<text x="32" y="38" text-anchor="middle" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="15" font-weight="700" fill="#ffffff">{G}</text>
<text x="76" y="22" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="10" letter-spacing="1.5" fill="#111820">{GNOSIS}™ READINESS SEAL</text>
<text x="76" y="41" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="14" font-weight="700" fill="#111820">${esc(domain.length > 26 ? domain.slice(0, 25) + '…' : domain)}</text>
<text x="76" y="55" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="9" fill="#5b6067">${esc(date ? 'Scanned ' + date + ' · Infinitum Corporation' : 'Infinitum Corporation')}</text>
<text x="290" y="41" text-anchor="end" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="13" font-weight="700" fill="${accent}">${esc(right)}</text>
</svg>`;
}
