// "Know the enemy": what the world's news is saying about you, from the public GDELT 2.0 index.
// Volume over 30 days, average tone, spike detection, and how much coverage carries risk language
// (the RiskFab™ / DoubtSprout™ patterns Infinitum's Reflexive Capital Warfare™ practice tracks).
import { domainToUnicode } from 'node:url';
import { fetchJson, finding, withTimeout } from './util.js';

const GDELT = 'https://api.gdeltproject.org/api/v2/doc/doc';

// GDELT asks for at most one request every 5 seconds per client. Every call in this process goes
// through one queue, 429s retry once, and results are cached per organization for six hours.
// Read per call so tests (and a running process's env changes) take effect.
const gapMs = () => { const v = process.env.GNOSIS_GDELT_GAP_MS, n = Number(v); return v !== undefined && v !== '' && Number.isFinite(n) && n >= 0 ? n : 5500; };
let queue = Promise.resolve();
let lastCall = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// `deadline` (epoch ms) is when the caller stops waiting. A call whose turn in the queue comes too late
// is dropped without contacting GDELT: under load, calls already given up on would otherwise still run
// one by one, each 5 s apart, and push every later scan's news lookup past its own deadline too.
export function gdelt(url, timeoutMs = 15000, { deadline = Infinity } = {}) {
  const run = async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const wait = lastCall + gapMs() - Date.now();
      if (Date.now() + Math.max(wait, 0) + 1000 > deadline) throw new Error('timed out in the GDELT queue');
      if (wait > 0) await sleep(wait);
      lastCall = Date.now();
      try { return await fetchJson(url, Math.max(1000, Math.min(timeoutMs, deadline - Date.now()))); } catch (e) {
        if (!/HTTP 429/.test(e.message) || attempt) throw e;
      }
    }
    throw new Error('rate limited');
  };
  const p = queue.then(run, run);
  queue = p.catch(() => {});
  return p;
}
const NEWS_CACHE_MS = 6 * 3600 * 1000;
const PARTIAL_CACHE_MS = 10 * 60 * 1000;
const NARRATIVE_MS = 70000; // whole news lookup
const newsCache = new Map();

export const RISK_TERMS = [
  'fraud', 'lawsuit', 'sued', 'breach', 'hack', 'hacked', 'leak', 'probe', 'investigation', 'investigated',
  'short seller', 'short report', 'scandal', 'bankrupt', 'bankruptcy', 'insolvency', 'layoffs',
  'sanction', 'fined', 'penalty', 'whistleblower', 'ransomware', 'leaked', 'penalties', 'outage', 'downgrade', 'collapse', 'scam',
  'misconduct', 'resigns', 'indicted', 'delisted',
  // Bare 'default' and 'recall' matched "on by default" and Microsoft's Recall feature: only the risk senses.
  'defaulted', 'defaults on', 'debt default', 'loan default', 'bond default', 'recalls', 'recalled', 'product recall',
];

// Common multi-part public suffixes (co.uk, com.au, …): the registrable name is one label earlier.
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'mil', 'ne', 'nom', 'or', 'gen', 'asn', 'gouv', 'ltd', 'plc']);

export function orgNameFromDomain(domain) {
  // Punycode (xn--mnchen-3ya.de) is searched as the name people write (münchen).
  const parts = domainToUnicode(String(domain)).split('.').filter(Boolean);
  const tld = parts.at(-1) || '';
  const idx = tld.length === 2 && SECOND_LEVEL.has((parts.at(-2) || '').toLowerCase()) ? parts.length - 3 : parts.length - 2;
  return (parts[idx] || domain).replace(/[-_]+/g, ' ');
}

// Mean and standard deviation of the baseline, then a z-score for the most recent days.
export function spike(values, recentDays = 3) {
  if (values.length < recentDays + 7) return { z: 0, recent: 0, baseline: 0 };
  const base = values.slice(0, -recentDays);
  const recent = values.slice(-recentDays);
  const mean = base.reduce((a, b) => a + b, 0) / base.length;
  const sd = Math.sqrt(base.reduce((a, b) => a + (b - mean) ** 2, 0) / base.length) || 1;
  const r = recent.reduce((a, b) => a + b, 0) / recent.length;
  return { z: (r - mean) / sd, recent: r, baseline: mean };
}

// How many points of a GDELT timeline fall in its last `days` days. The spike test compares those with
// the rest, so it must not assume one point per day (GDELT picks the resolution). Falls back to `days`
// when the dates cannot be read (YYYYMMDDTHHMMSSZ).
export function recentPoints(series, days = 3) {
  const ts = series.map((d) => { const m = String(d.date || '').match(/^(\d{4})(\d{2})(\d{2})T?(\d{2})?(\d{2})?(\d{2})?Z?$/); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : NaN; });
  if (!ts.length || ts.some(Number.isNaN)) return days;
  const last = ts[ts.length - 1];
  return Math.max(1, ts.filter((t) => t > last - days * 86400000).length);
}

// The same patterns in Russian, as [label, forms]. Russian words inflect, and \b only knows Latin letters, so
// each entry is matched between non-letters. Where a bare stem would catch an ordinary word (искать,
// санкционировать, штрафной, крахмал, отзывы) the endings are listed. ё is read as е.
const RU_RISK_TERMS = [
  ['мошенничество', 'мошенни\\p{L}*'],
  ['иск', 'иск(?:а|у|ом|е|и|ов|ам|ами|ах)?|исков(?:ое|ого|ым|ой|ые|ых)|пода(?:л|ла|ли|ет|ют) в суд'],
  ['утечка', 'утеч(?:к|ек)\\p{L}*'],
  ['взлом', 'взлом\\p{L}*'],
  ['уголовное дело', 'уголовн\\p{L}* дел\\p{L}*'],
  ['расследование', 'расследовани\\p{L}*'],
  ['обыски', 'обыск(?:а|у|ом|е|и|ов|ами|ах)?'],
  ['обвинение', 'обвин\\p{L}*'],
  ['хищение', 'хищени\\p{L}*|растрат\\p{L}*'],
  ['взятка', 'взятк\\p{L}*|взяток|взяточни\\p{L}*'],
  ['скандал', 'скандал\\p{L}*'],
  ['банкротство', 'банкрот\\p{L}*'],
  ['увольнения', 'увольнени\\p{L}*|сокращени\\p{L}* (?:штата|персонала|сотрудников)'],
  ['санкции', 'санкци(?:я|и|ю|ей|й|ям|ями|ях)|(?:под)?санкционн\\p{L}*'],
  ['штраф', 'штраф(?:а|у|ом|е|ы|ов|ам|ами|ах)?|(?:о)?штрафова\\p{L}*|оштраф\\p{L}*'],
  ['вымогатели', 'вымогател\\p{L}*'],
  ['сбой', 'сбо(?:й|я|ю|ем|е|и|ев|ям|ями|ях)'],
  ['обвал', 'обвал\\p{L}*'],
  ['крах', 'крах(?:а|у|ом|е)?'],
  ['дефолт', 'дефолт\\p{L}*'],
  ['отзыв лицензии', '(?:отозва\\p{L}*|отзыв(?:а|е)?) лицензи\\p{L}*'],
].map(([term, forms]) => [term, new RegExp(`(?<![\\p{L}\\p{M}])(?:${forms.replace(/ /g, '\\s+')})(?![\\p{L}\\p{M}])`, 'u')]);

export function riskShare(titles) {
  if (!titles.length) return { share: 0, hits: [] };
  const hits = [];
  for (const t of titles) {
    const low = t.normalize('NFC').toLowerCase().replace(/ё/g, 'е');
    // Plurals count too: "sanctions", "lawsuits", "outages", "breaches".
    const term = RISK_TERMS.find((w) => new RegExp(`\\b${w.replace(/ /g, '\\s+')}(?:s|es)?\\b`).test(low))
      || RU_RISK_TERMS.find(([, forms]) => forms.test(low))?.[0];
    if (term) hits.push({ title: t, term });
  }
  return { share: hits.length / titles.length, hits };
}

// The risk terms are English and Russian words, while GDELT returns coverage in every language (each article
// names its own). A German or Chinese fraud headline matches none of them, so counting it as clean would pass
// coverage nobody read. An article that names no language is checked.
const READABLE = ['English', 'Russian'];
const readableAs = (a) => READABLE.find((l) => l.toLowerCase() === String(a.language || '').toLowerCase());
const checkable = (a) => !a.language || Boolean(readableAs(a));
const MIN_HEADLINES = 5; // fewer than this is too little to judge a share by

// Wire stories are reprinted by many outlets under the same headline (spacing, case and punctuation vary).
// The lists shown to people keep the first copy of each; an item without a title is never treated as a copy.
export function uniqueByTitle(items) {
  const seen = new Set();
  return items.filter((a) => {
    const key = String(a.title || '').normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ').trim();
    if (!key) return true;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const series = (j) => (j?.timeline?.[0]?.data || []).map((d) => ({ date: d.date, value: Number(d.value) || 0 }));

export async function scanNarrative(domain, name) {
  // Quotes would break the exact-phrase query; a name that is only quotes/spaces falls back to the domain.
  const org = String(name || '').replace(/["“”]/g, '').replace(/\s+/g, ' ').trim() || orgNameFromDomain(domain);
  const q = `"${org}"`;
  const base = `${GDELT}?query=${encodeURIComponent(q)}&format=json&timespan=30d`;
  const out = [];
  const facts = { query: org };

  const key = org.toLowerCase();
  const cached = newsCache.get(key);
  let vol, tone, arts;
  if (cached && Date.now() - cached.at < (cached.partial ? PARTIAL_CACHE_MS : NEWS_CACHE_MS)) {
    ({ vol, tone, arts } = cached);
  } else {
    // Sequential through the shared queue; settle each so one failure does not lose the others.
    const settle = (p) => p.then((value) => ({ status: 'fulfilled', value }), (reason) => ({ status: 'rejected', reason }));
    // One time budget for all three calls (3 x 40 s would outlast the platform's 120 s request limit).
    // A call that would start with under 3 s left is skipped rather than queued at GDELT for nothing.
    const deadline = Date.now() + NARRATIVE_MS;
    const call = (url, label) => {
      const left = Math.min(40000, deadline - Date.now());
      return settle(left < 3000 ? Promise.reject(new Error(`${label} timed out`)) : withTimeout(gdelt(url, 15000, { deadline: Date.now() + left }), left, label));
    };
    arts = await call(`${base}&mode=artlist&maxrecords=75&sort=datedesc`, 'news articles');
    // Still 429 after gdelt()'s retry: GDELT is rate-limiting this address, and the other two calls would
    // only be refused the same way (seen live: each refusal takes ~10 s, so a scan spent ~70 s on three).
    const limited = arts.status === 'rejected' && /HTTP 429/.test(arts.reason?.message || '');
    vol = limited ? arts : await call(`${base}&mode=timelinevolraw`, 'news volume');
    tone = limited ? arts : await call(`${base}&mode=timelinetone`, 'news tone');
    if ([vol, tone, arts].some((x) => x.status === 'fulfilled')) {
      // A result with a failed part is kept briefly only, so one timeout does not hide data for six hours.
      if (newsCache.size >= 1000) newsCache.delete(newsCache.keys().next().value);
      newsCache.set(key, { at: Date.now(), vol, tone, arts, partial: [vol, tone, arts].some((x) => x.status === 'rejected') });
    }
  }

  if (vol.status === 'rejected' && tone.status === 'rejected' && arts.status === 'rejected') {
    // GDELT answers a query it will not run (e.g. a name too short to search) with text instead of JSON.
    const rejected = [vol, tone, arts].every((x) => /not JSON/.test(x.reason?.message || ''));
    out.push(finding('nar.available', 'Narrative intelligence', 'info', rejected
      ? `The global news index answered with an error instead of results for “${org}”. A fuller organization name may work.`
      : 'The global news index did not answer in time. Try again shortly.', null, 0));
    return { findings: out, facts };
  }

  const volume = vol.status === 'fulfilled' ? series(vol.value) : [];
  const toneSeries = tone.status === 'fulfilled' ? series(tone.value) : [];
  const articles = arts.status === 'fulfilled' ? (arts.value?.articles || []) : [];
  const total = volume.reduce((a, b) => a + b.value, 0);
  const tones = toneSeries.map((d) => d.value).filter((v) => v !== 0);
  const avgTone = tones.length ? tones.reduce((a, b) => a + b, 0) / tones.length : null;
  const sp = spike(volume.map((d) => d.value), recentPoints(volume));
  const titles = (list) => list.map((a) => a.title || '');
  const readable = articles.filter(checkable);
  const otherLanguages = articles.length - readable.length;
  const tooFewReadable = otherLanguages > 0 && readable.length < MIN_HEADLINES;
  const risk = riskShare(titles(readable));

  Object.assign(facts, {
    mentions30d: vol.status === 'fulfilled' ? total : null, // null = the count could not be read (not zero)
    avgTone,
    spikeZ: vol.status === 'fulfilled' ? Number(sp.z.toFixed(2)) : null, // null = not checked, as above
    volume,
    tone: toneSeries,
    riskShare: arts.status === 'fulfilled' && !tooFewReadable ? Number(risk.share.toFixed(3)) : null,
    // Shown from all coverage: a foreign headline that does carry a term is still worth reading.
    riskHeadlines: uniqueByTitle(riskShare(titles(articles)).hits).slice(0, 6).map((h) => ({ ...h, url: articles.find((a) => a.title === h.title)?.url })),
    recent: uniqueByTitle(articles).slice(0, 8).map((a) => ({ title: a.title, url: a.url, source: a.domain, seen: a.seendate })),
  });

  // A failed volume call is not "no coverage": say what is known instead.
  out.push(finding('nar.volume', 'Media footprint (30 days)', 'info',
    vol.status !== 'fulfilled'
      ? (articles.length ? `At least ${articles.length} recent article(s) mention “${org}”; the full 30-day count could not be read right now.` : `The 30-day mention count for “${org}” could not be read right now.`)
      : total ? `${total} news mention(s) of “${org}” across the global news index.` : `No news coverage of “${org}” in 30 days. Quiet is good, until the first story defines you.`, null, 0));

  if (avgTone !== null) {
    out.push(avgTone < -3
      ? finding('nar.tone', 'Narrative tone', 'fail', `Coverage is strongly negative (average tone ${avgTone.toFixed(1)}).`, 'Map who is driving the story and prepare evidence-led responses before it hardens.', 2)
      : avgTone < -1
        ? finding('nar.tone', 'Narrative tone', 'warn', `Coverage leans negative (average tone ${avgTone.toFixed(1)}).`, 'Watch which outlets and claims repeat; pre-bunk the predictable ones.', 2)
        : finding('nar.tone', 'Narrative tone', 'pass', `Coverage is neutral to positive (average tone ${avgTone.toFixed(1)}).`, null, 2));
  } else if (tone.status === 'rejected') {
    // A failed call is reported, not silently dropped (the section would otherwise look complete).
    out.push(finding('nar.tone', 'Narrative tone', 'info', 'The tone of coverage could not be read from the news index right now.', null, 0));
  }

  if (total >= 10) {
    out.push(sp.z >= 3
      ? finding('nar.spike', 'Attention spike', 'warn', `Mentions in the last 3 days are ${sp.z.toFixed(1)}σ above the 30-day baseline. Something is moving.`, 'Find the trigger story now; early, low-volume signals are cheapest to answer.', 2)
      : finding('nar.spike', 'Attention spike', 'pass', 'No unusual surge in coverage.', null, 1));
  } else if (vol.status === 'rejected') {
    // Without the volume timeline there is no baseline to compare with: say so instead of dropping the check.
    out.push(finding('nar.spike', 'Attention spike', 'info', 'The 30-day volume of coverage could not be read right now, so surges were not checked.', null, 0));
  }

  if (tooFewReadable && articles.length >= MIN_HEADLINES) {
    out.push(finding('nar.risk', 'Risk-story density (RiskFab™)', 'info', `Risk language is checked in English and Russian headlines only, and just ${readable.length} of ${articles.length} recent headlines are in those languages, too few to judge.`, null, 0));
  } else if (articles.length >= MIN_HEADLINES) {
    // Name the languages read whenever that says something: others were skipped, or Russian terms applied.
    const read = READABLE.filter((l) => readable.some((a) => readableAs(a) === l));
    const named = otherLanguages || read.includes('Russian');
    const which = named && read.length ? `recent ${read.join(' and ')} headlines` : 'recent headlines';
    const unread = otherLanguages ? ` ${otherLanguages} headline(s) in other languages were not checked.` : '';
    out.push(risk.share >= 0.25
      ? finding('nar.risk', 'Risk-story density (RiskFab™)', 'fail', `${Math.round(risk.share * 100)}% of ${which} carry risk language (${[...new Set(risk.hits.map((h) => h.term))].slice(0, 5).join(', ')}).${unread}`, 'A risk story is forming. This is where Reflexive Capital Warfare™ exposure assessment starts.', 3)
      : risk.share >= 0.1
        ? finding('nar.risk', 'Risk-story density (RiskFab™)', 'warn', `${Math.round(risk.share * 100)}% of ${which} carry risk language.${unread}`, 'Track repeat claims and sources before algorithms amplify them.', 3)
        : finding('nar.risk', 'Risk-story density (RiskFab™)', 'pass', `Few ${which} carry risk language.${unread}`, null, 2));
  } else if (arts.status === 'rejected') {
    out.push(finding('nar.risk', 'Risk-story density (RiskFab™)', 'info', 'Recent headlines could not be read from the news index right now, so risk language was not checked.', null, 0));
  }

  return { findings: out, facts };
}
