// Embeddable {GNOSIS} Readiness Seal badge (SVG). Verified seals show the grade; anything else says so.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Helvetica-Bold advance widths (1/1000 em; Arial and Liberation Sans match) for what the badge's bold line
// can hold: domain characters and the grade labels. Anything else counts as a wide capital.
const WIDTHS = Object.fromEntries([
  [278, ' ./ijlI'], [333, '-ft'], [389, 'r'], [500, 'z'], [556, 'aceksvxy_·–0123456789'], [611, 'bdghnopquF'],
  [667, 'EPVXY'], [722, 'ADNRU'], [778, 'wG'], [833, 'M'], [889, 'm'], [1000, '…'],
].flatMap(([w, chars]) => [...chars].map((c) => [c, w])));
const textWidth = (s, size) => [...s].reduce((n, c) => n + (WIDTHS[c] ?? 722), 0) * size / 1000;

// Fit a domain into `room` px: smaller type first (14 down to 11), then cut characters from the FRONT. The end
// of a name says whose it is: cut at the back, yourbank.com.evil.example would read as "yourbank.com…".
function fitDomain(domain, room) {
  for (let size = 14; size >= 11; size--) if (textWidth(domain, size) <= room) return { text: domain, size };
  let tail = domain;
  while (tail && textWidth(`…${tail}`, 11) > room) tail = tail.slice(1);
  return { text: `…${tail}`, size: 11 };
}

export function badgeSvg(payload, verdict) {
  const ok = verdict?.valid && payload;
  const stale = ok && verdict.stale;
  const right = ok ? (stale ? `${payload.grade} · EXPIRED` : `GRADE ${payload.grade}`) : 'UNVERIFIED';
  const domain = ok ? payload.domain : 'seal not valid';
  const date = ok ? payload.scannedAt.slice(0, 10) : '';
  const accent = !ok || stale ? '#52606b' : '#111820';
  // textLength holds both texts to the measured widths, so a wider fallback font cannot make them collide.
  const rightWidth = Math.ceil(textWidth(right, 13));
  const name = fitDomain(domain, 290 - rightWidth - 10 - 76);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="300" height="64" viewBox="0 0 300 64" role="img" aria-label="{GNOSIS} Readiness Seal: ${esc(domain)} ${esc(right)}">
<rect width="300" height="64" rx="8" fill="#ffffff" stroke="#111820" stroke-width="2"/>
<rect x="0" y="0" width="64" height="64" rx="8" fill="#111820"/>
<text x="32" y="38" text-anchor="middle" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="15" font-weight="700" fill="#ffffff">{G}</text>
<text x="76" y="22" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="10" letter-spacing="1.5" fill="#111820">{GNOSIS}™ READINESS SEAL</text>
<text x="76" y="41" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="${name.size}" font-weight="700" textLength="${Math.floor(textWidth(name.text, name.size))}" lengthAdjust="spacingAndGlyphs" fill="#111820">${esc(name.text)}</text>
<text x="76" y="55" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="9" fill="#5b6067">${esc(date ? 'Scanned ' + date + ' · Infinitum Corporation' : 'Infinitum Corporation')}</text>
<text x="290" y="41" text-anchor="end" font-family="Helvetica Neue,Helvetica,Arial,sans-serif" font-size="13" font-weight="700" textLength="${rightWidth}" lengthAdjust="spacingAndGlyphs" fill="${accent}">${esc(right)}</text>
</svg>`;
}
