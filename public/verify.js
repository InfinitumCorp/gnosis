(async () => {
  // Another seal pasted into the same tab changes only the part after '#', which loads no new page: reload,
  // so the previous seal's verdict never stays on screen under the new address.
  globalThis.addEventListener?.('hashchange', () => location.reload());
  const token = location.hash.slice(1);
  const out = document.getElementById('v-result');
  const detail = document.getElementById('v-detail');
  if (!token) { out.textContent = 'No seal to verify.'; return; }
  try {
    const r = await (await fetch(`/api/verify?seal=${encodeURIComponent(token)}`)).json();
    // A server error ({ error }) is not a verdict: say verification is unavailable, not that the seal is invalid.
    if (typeof r?.valid !== 'boolean') throw new Error('no verdict');
    if (!r.valid) { out.textContent = 'Not valid'; out.style.color = '#111820'; out.style.fontWeight = '700'; detail.textContent = r.reason || 'This seal could not be verified.'; return; }
    const p = r.payload;
    out.textContent = r.stale ? `Valid, but ${r.ageDays} days old` : `Verified: grade ${p.grade}`;
    detail.textContent = `${p.domain} scored ${p.score}/100 (cyber ${p.self}, narrative ${p.enemy}) in a {GNOSIS} scan on ${new Date(p.scannedAt).toUTCString()}. ${p.checks.length} checks are covered by the signature.`
      + (p.newsName ? ` News coverage was searched for “${p.newsName}”, a name supplied by whoever ran the scan.` : '');
    const img = document.getElementById('v-badge'); img.src = `/badge/${token}.svg`; img.alt = `Readiness Seal for ${p.domain}`; img.hidden = false;
  } catch { out.textContent = 'Verification is unavailable right now.'; }
})();
