// {GNOSIS} client. Builds every node with DOM APIs (no innerHTML) because scan results contain
// third-party text such as news headlines.
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') n.className = v; else if (k === 'text') n.textContent = v; else n.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c !== null && c !== undefined) n.append(c.nodeType ? c : document.createTextNode(String(c)));
    return n;
  };
  const safeUrl = (u) => { try { const x = new URL(u); return x.protocol === 'https:' || x.protocol === 'http:' ? x.href : null; } catch { return null; } };
  const gradeClass = (g) => `g-${g}`;
  let last = null;

  function setStatus(id, msg, err = false) { const s = $(id); s.textContent = msg; s.classList.toggle('err', err); }

  function chart(volume, tone) {
    const W = 600, H = 120, P = 8;
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('class', 'chart'); svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'News volume (ink) and tone (grey) over 30 days');
    const line = (vals, color, lo, hi) => {
      if (vals.length < 2) return;
      const span = hi - lo || 1;
      const pts = vals.map((v, i) => `${P + (i * (W - 2 * P)) / (vals.length - 1)},${H - P - ((v - lo) / span) * (H - 2 * P)}`).join(' ');
      const pl = document.createElementNS(svgNS, 'polyline');
      pl.setAttribute('points', pts); pl.setAttribute('fill', 'none'); pl.setAttribute('stroke', color); pl.setAttribute('stroke-width', '2');
      svg.append(pl);
    };
    const v = volume.map((d) => d.value); line(v, '#111820', 0, Math.max(...v, 1));
    const t = tone.map((d) => d.value); if (t.length) line(t, '#52606b', Math.min(...t, -5), Math.max(...t, 5));
    return svg;
  }

  function renderNarrative(sec) {
    const box = $('r-narrative'); box.replaceChildren();
    const f = sec.facts;
    box.append(el('h3', { class: 'section-title', text: `${edition?.narrativeLabel || 'Narrative exposure'} · “${f?.query || ''}”` }));
    if (!f || f.mentions30d === undefined) { box.append(el('p', { class: 'meta', text: 'The news index did not answer for this scan.' })); return; }
    // A number the news index did not give us (null) shows as a dash, never as a blank or a clean zero.
    const stat = (v, show = String) => (v === null || v === undefined ? '–' : show(v));
    box.append(el('div', { class: 'stats' },
      el('div', {}, el('b', { text: stat(f.mentions30d) }), 'mentions, 30 days'),
      el('div', {}, el('b', { text: stat(f.avgTone, (v) => v.toFixed(1)) }), 'average tone'),
      el('div', {}, el('b', { text: stat(f.spikeZ, (v) => `${v}σ`) }), 'last-3-day surge'),
      el('div', {}, el('b', { text: stat(f.riskShare, (v) => `${Math.round(v * 100)}%`) }), 'risk-language headlines')));
    if (f.volume?.length) box.append(chart(f.volume, f.tone || []));
    const items = (f.riskHeadlines?.length ? f.riskHeadlines.map((h) => ({ ...h, risk: true })) : (f.recent || []).slice(0, 5));
    if (items.length) {
      box.append(el('p', { class: 'eyebrow', text: f.riskHeadlines?.length ? 'Risk stories forming' : 'Latest coverage' }));
      box.append(el('ul', {}, items.map((a) => {
        const href = safeUrl(a.url);
        const title = a.title || a.url || 'Untitled';
        return el('li', {}, a.risk ? el('span', { class: 'tag', text: a.term }) : null,
          href ? el('a', { href, target: '_blank', rel: 'noopener noreferrer nofollow', text: title }) : title);
      })));
    }
  }

  function render(r) {
    last = r;
    $('report').hidden = false;
    $('r-domain').textContent = r.domain;
    $('r-meta').textContent = `Scanned ${new Date(r.scannedAt).toLocaleString()} · ${Math.round(r.durationMs / 100) / 10}s${r.cached ? ' · cached' : ''} · {GNOSIS} ${r.version}`;
    $('r-grade').textContent = r.overall.grade; $('r-grade').className = `grade ${gradeClass(r.overall.grade)}`;
    $('r-score').textContent = r.overall.score === null ? '' : `${r.overall.score} / 100`;
    for (const k of ['self', 'enemy']) { const g = r.pillars[k].grade; $(`p-${k}`).textContent = g; $(`p-${k}`).className = `pgrade ${gradeClass(g)}`; }

    // Always reset: a scan with no summary must not sit under the previous domain's one.
    const ai = r.aiSummary;
    $('r-summary').hidden = !ai?.text;
    $('r-summary-text').textContent = ai?.text || '';
    const by = [ai?.provider, ai?.model].filter(Boolean).join(' ');
    $('r-summary-by').textContent = ai?.text ? `Written by AI${by ? ` (${by})` : ''} from the findings in this report. Check it against them.` : '';

    const pri = $('r-priorities'); pri.replaceChildren();
    if (!r.priorities.length) pri.append(el('li', {}, el('b', { text: 'Nothing urgent.' }), 'Keep watching: exposure changes every time someone ships.'));
    for (const p of r.priorities) pri.append(el('li', {}, el('b', {}, el('span', { class: `chip ${p.status}`, text: p.status }), ' ', p.title), p.fix));

    renderNarrative(r.sections.narrative);

    const secs = $('r-sections'); secs.replaceChildren();
    for (const [key, s] of Object.entries(r.sections)) {
      if (key === 'narrative' && !s.findings.length) continue;
      secs.append(el('div', { class: 'sec' },
        el('h4', {}, el('span', { text: s.title }), el('span', { class: gradeClass(s.grade), text: s.grade })),
        s.findings.map((f) => el('div', { class: 'row' }, el('span', { class: `chip ${f.status}`, text: f.status }),
          el('div', {}, el('span', { class: 't', text: f.title }), ' ', el('span', { class: 'd', text: f.detail }), f.fix ? el('span', { class: 'f', text: `Fix: ${f.fix}` }) : null)))));
    }
    $('seal-out').hidden = true;
    $('report').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  $('scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const domain = $('domain').value.trim(); const name = $('name').value.trim();
    if (!domain) return;
    $('go').disabled = true;
    setStatus('status', 'Reading DNS, certificates, headers, certificate logs and 30 days of global news. This takes about a minute…');
    try {
      const q = new URLSearchParams({ domain }); if (name) q.set('name', name);
      const token = window.CumulusID?.token?.();
      const res = await fetch(`/api/scan?${q}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
      if (res.status === 401) { setStatus('status', 'Sign in with your Cumulus://ID to run a scan.', true); window.CumulusID?.signIn?.(); return; }
      // A platform error page (e.g. a gateway timeout) is not JSON: show the normal failure message, not a parser error.
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.overall) throw new Error(data.error || 'The scan failed.');
      setStatus('status', '');
      render(data);
    } catch (err) { setStatus('status', err.message, true); } finally { $('go').disabled = false; }
  });

  $('print-btn').addEventListener('click', () => window.print());

  $('seal-btn').addEventListener('click', async () => {
    const scan = last;
    if (!scan) return;
    const q = new URLSearchParams({ domain: scan.domain }); if (scan.name) q.set('name', scan.name);
    // Same failure handling as the scan form: a network error or a non-JSON platform error page shows a message.
    let res, data;
    try { res = await fetch(`/api/seal?${q}`); data = await res.json().catch(() => ({})); } catch (err) { if (scan === last) setStatus('status', err.message, true); return; }
    // Another report was rendered while this seal was on its way: it belongs to the earlier one.
    if (scan !== last) return;
    if (!res.ok || !data.badgeUrl) { setStatus('status', data.error || 'The scan failed.', true); return; }
    $('seal-img').src = data.badgeUrl; $('seal-verify').href = data.verifyUrl;
    $('seal-embed').value = `<a href="${data.verifyUrl}"><img src="${data.badgeUrl}" alt="{GNOSIS} Readiness Seal: ${scan.domain}" width="300" height="64"></a>`;
    $('seal-out').hidden = false;
  });

  // Billing is not live yet: paid plans go to Infinitum's contact section (no sign-in on the public editions).
  function planButton(plan) {
    if (plan.action === 'scan') return el('a', { class: 'btn', href: '#scan', text: 'Run a scan' });
    const contact = 'https://infinitumcorporation.ai/#contact';
    if (plan.action === 'contact') return el('a', { class: 'btn', href: contact, target: '_blank', rel: 'noopener', text: 'Contact us' });
    return el('a', { class: `btn${plan.featured ? ' primary' : ''}`, href: contact, target: '_blank', rel: 'noopener', text: 'Get early access' });
  }

  function applyEdition(cfg) {
    edition = cfg;
    $('edition-name').textContent = `${cfg.name.replace('{GNOSIS}', '{GNOSIS}™')} · Exposure intelligence`;
    if (cfg.tagline) $('lede').textContent = `${cfg.tagline} In about a minute, {GNOSIS} reads your public cyber exposure and the ${cfg.narrativeLabel.toLowerCase()} around you, grades both, and tells you what to fix first.`;
    if (!cfg.publicSeals) $('seal-action').remove();
    if (cfg.cta) { $('cta-link').textContent = cfg.cta.label; $('cta-link').href = cfg.cta.href; } else $('cta-action').remove();
    const grid = $('plans-grid');
    if (!cfg.plans.length) { $('plans').remove(); document.querySelector('.nav a[href="#plans"]')?.remove(); }
    else grid.replaceChildren(...cfg.plans.map((p) => el('article', { class: `plan${p.featured ? ' featured' : ''}` },
      el('h3', { text: p.name }), el('p', { class: 'price' }, p.price, p.per ? el('span', { text: p.per }) : null),
      el('ul', {}, p.items.map((i) => el('li', { text: i }))), planButton(p))));
    if (cfg.requireSignIn) $('scan-note').textContent = `Sign-in required. ${cfg.scopeLocked ? 'Only your organization\'s authorized domains can be scanned, and every scan is recorded in a tamper-evident audit log.' : ''} Passive checks only: nothing an ordinary visitor could not see.`;
  }

  let edition = null;
  fetch('/api/config').then((r) => r.json()).then(applyEdition).catch(() => {});

  const pre = new URLSearchParams(location.search).get('domain');
  if (pre) { $('domain').value = pre; $('scan-form').requestSubmit(); }
})();
