// Routes a chat request across Google (priority 10 by default) and any configured providers, with failover and cool-downs.
// AI_PROVIDER_ORDER (comma list of provider names, "google" included) overrides priority order.
import { googleAvailable, googleChat, answerText } from './google.js';
import { loadProviders } from './providers.js';
import { authHeaders, buildRequest, parseResponse, rankDiscovered } from './adapters.js';

const LIST_TTL_MS = 6 * 3600 * 1000;
const COOL_ZERO_QUOTA = 24 * 3600 * 1000, COOL_BUSY = 60 * 1000;
const st = { cool: new Map(), lists: new Map(), warned: new Set() };
export function resetRouterState() { st.cool.clear(); st.lists.clear(); st.warned.clear(); }

const warnOnce = (m) => { if (!st.warned.has(m)) { st.warned.add(m); console.warn(m); } };

// Ordered list of usable providers: [{ name, kind, priority, ... }], Google first by default.
export function activeProviders(env = process.env, read) {
  const { providers, warnings } = loadProviders(env, read);
  warnings.forEach(warnOnce);
  const all = [...providers];
  if (googleAvailable(env) && !all.some((p) => p.kind === 'gemini' && !p.apiKeyEnv)) {
    all.push({ name: 'google', kind: 'gemini', priority: 10, baseUrl: '', headers: {}, apiKeyEnv: null, smart: 'auto', fast: 'auto' });
  }
  const order = String(env.AI_PROVIDER_ORDER || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (order.length) {
    const rank = (p) => { const i = order.indexOf(p.name.toLowerCase()); return i < 0 ? order.length : i; };
    return all.map((p, i) => [p, i]).sort((a, b) => rank(a[0]) - rank(b[0]) || a[1] - b[1]).map((x) => x[0]);
  }
  return all.map((p, i) => [p, i]).sort((a, b) => a[0].priority - b[0].priority || a[1] - b[1]).map((x) => x[0]);
}

// How long to bench a model after a failed call. Retry-After is in seconds and is bounded to 24 h, as for
// Google: a bogus or hostile value (or an HTTP date, which reads as NaN) must not bench a model for weeks.
export function coolMs(status, text = '', retryAfter = null) {
  if (status === 429 && /limit:\s*0\b|check your plan and billing|insufficient_quota/i.test(text)) return COOL_ZERO_QUOTA;
  if (status >= 500) return COOL_BUSY;
  const ra = Math.min(Math.max(Number(retryAfter) || 0, 0), COOL_ZERO_QUOTA / 1000);
  return ra ? ra * 1000 : status === 429 ? 60000 : 300000;
}

async function modelsFor(p, tier, key, fetchImpl) {
  const want = p[tier];
  if (Array.isArray(want)) return want;
  const hit = st.lists.get(p.name);
  if (hit && Date.now() - hit.at < LIST_TTL_MS) return hit.v[tier];
  let v = null;
  try {
    const r = await fetchImpl(`${p.baseUrl}/models`, { headers: authHeaders(p, key), signal: AbortSignal.timeout(8000) });
    if (r.ok) v = rankDiscovered(await r.json());
  } catch { /* no list */ }
  st.lists.set(p.name, { v: v || { smart: [], fast: [] }, at: v ? Date.now() : Date.now() - LIST_TTL_MS + 5 * 60 * 1000 });
  return (v || { smart: [], fast: [] })[tier];
}

async function tryProvider(p, messages, { tier, env, fetchImpl, timeoutMs, extra }) {
  if (p.kind === 'gemini') {
    const key = p.apiKeyEnv ? env[p.apiKeyEnv] : null;
    // A configured smart/fast list is honoured for Gemini too ("auto" keeps Google's own ranking).
    const fixed = Array.isArray(p[tier]) ? { models: p[tier] } : {};
    return googleChat(messages, { tier, env: key ? { ...env, GEMINI_API_KEY: key } : env, fetchImpl, timeoutMs, ...extra, ...fixed });
  }
  const key = p.apiKeyEnv ? String(env[p.apiKeyEnv] || '').trim() : '';
  const list = (await modelsFor(p, tier, key, fetchImpl)).filter((m) => (st.cool.get(`${p.name}/${m}`) || 0) <= Date.now());
  if (!list.length) throw new Error(`${p.name}: no usable models`);
  let last;
  for (const model of list.slice(0, 5)) {
    const id = `${p.name}/${model}`;
    try {
      const { url, body } = buildRequest(p, model, messages, extra);
      const r = await fetchImpl(url, { method: 'POST', headers: authHeaders(p, key), body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
      if (!r.ok) {
        const text = await r.text().catch(() => '');
        if (![429, 403, 404, 408].includes(r.status) && r.status < 500 && !/RESOURCE_EXHAUSTED|overloaded/i.test(text)) throw Object.assign(new Error(`${p.name}: HTTP ${r.status}`), { code: 'FATAL' });
        st.cool.set(id, Date.now() + coolMs(r.status, text, r.headers?.get?.('retry-after')));
        last = new Error(`${p.name}: HTTP ${r.status}`); continue;
      }
      const out = parseResponse(p, await r.json());
      const text = answerText(out.text);
      if (!text && !out.tool_calls.length) { last = new Error(`${p.name}: empty answer`); continue; }
      return { text, tool_calls: out.tool_calls, model, provider: p.name };
    } catch (e) {
      if (e.code === 'FATAL') throw e;
      st.cool.set(id, Date.now() + 120000); last = e;
    }
  }
  throw last || new Error(`${p.name} failed`);
}

export function aiAvailable(env = process.env, read) { return activeProviders(env, read).length > 0; }

// Try each provider in order; a provider that fails entirely (or hits a fatal 4xx) hands over to the next one.
export async function aiChat(messages, { tier = 'smart', env = process.env, fetchImpl = fetch, timeoutMs = 25000, read, ...extra } = {}) {
  const list = activeProviders(env, read);
  if (!list.length) throw Object.assign(new Error('no AI provider configured'), { code: 'NO_KEY' });
  let last;
  for (const p of list) {
    try { return await tryProvider(p, messages, { tier, env, fetchImpl, timeoutMs, extra }); } catch (e) { last = e; }
  }
  throw last;
}
