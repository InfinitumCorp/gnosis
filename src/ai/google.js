// Google AI (Gemini API free tier, AI Studio key from theinfinitumcorp@gmail.com) with "auto/best" model choice.
// The key lives only on the server (GEMINI_API_KEY or GOOGLE_API_KEY). No key = provider absent.
// Never log or print the key. Not Vertex AI, not paid.
const BASE = 'https://generativelanguage.googleapis.com/v1beta';
const LIST_TTL_MS = 6 * 3600 * 1000;
const STATIC_FALLBACK = ['gemini-flash-latest', 'gemini-flash-lite-latest'];
// Models that list but must never be chosen for chat.
const EXCLUDE = /tts|image|nano-banana|lyria|omni|transcribe|robotics|computer-use|antigravity|deep-research|customtools|embed|live|audio|aqa|imagen|veo|learnlm/i;
const COOL_ZERO_QUOTA = 24 * 3600 * 1000; // free tier has no quota for this model (limit 0)
const COOL_BUSY = 60 * 1000;              // 503 "high demand"

const state = { list: null, listAt: 0, cool: new Map(), hostCoolUntil: 0 };
export function resetGoogleState() { state.list = null; state.listAt = 0; state.cool.clear(); state.hostCoolUntil = 0; }

export const googleKey = (env = process.env) => (env.GEMINI_API_KEY || env.GOOGLE_API_KEY || '').trim();
export const googleAvailable = (env = process.env) => !!googleKey(env);

function version(id) {
  const m = id.match(/(\d+(?:\.\d+)?)/);
  return m ? parseFloat(m[1]) : 0;
}
const stable = (id) => !/preview|exp|-\d{2}-\d{2}|-\d{3}$/.test(id);
const byNewest = (a, b) => (stable(b) - stable(a)) || (version(b) - version(a)) || a.localeCompare(b);

// Rank text-generation model ids into smart ("best") and fast ("auto") tiers.
export function rankModels(models) {
  const ids = models
    .filter((m) => (m.supportedGenerationMethods || []).includes('generateContent'))
    .map((m) => String(m.name || '').replace(/^models\//, ''))
    .filter((id) => id && !EXCLUDE.test(id));
  const pick = (re, ex) => ids.filter((i) => re.test(i) && !(ex && ex.test(i))).sort(byNewest);
  const g4 = ids.filter((i) => /^gemini-4-/.test(i)).sort(byNewest); // gemini-4-<element>, no pro/flash word
  const pro = pick(/gemini.*pro/), flash = pick(/gemini.*flash/, /lite/), lite = pick(/gemini.*flash.*lite/);
  const has = (id) => ids.includes(id) ? [id] : [];
  const rest = (a, ...skip) => a.filter((i) => !skip.includes(i));
  const gemma = ids.filter((i) => /gemma/.test(i) && i !== 'gemma-4-31b-it' && i !== 'gemma-4-26b-a4b-it').sort(byNewest);
  const uniq = (a) => [...new Set(a)];
  return {
    smart: uniq([...g4, ...flash, ...pro, ...has('gemma-4-31b-it'), ...lite, ...has('gemma-4-26b-a4b-it'), ...gemma]),
    fast: uniq([...rest(lite, 'gemini-flash-lite-latest'), ...has('gemini-flash-lite-latest'), ...has('gemma-4-26b-a4b-it'), ...has('gemma-4-31b-it'), ...flash, ...gemma]),
  };
}

const THOUGHT_OPEN = /^\s*<(thought|think)>/i;
// Strip any leading <thought>...</thought> / <think>...</think> blocks (Gemma 4 replies start with one).
export function stripThought(text) {
  let s = String(text ?? '');
  for (;;) {
    const m = s.match(/^\s*<(thought|think)>[\s\S]*?<\/\1>\s*/i);
    if (!m) return s;
    s = s.slice(m[0].length);
  }
}

// The answer in a complete reply, or '' when there is none. A reply cut off by max_tokens can end inside its
// reasoning block: that unfinished reasoning is not an answer and must not be shown as one.
export function answerText(text) {
  const s = stripThought(text);
  return THOUGHT_OPEN.test(s) || !s.trim() ? '' : s;
}

// Streaming version: push(chunk) returns the text safe to emit; buffers until a leading block closes.
export function createThoughtStripper() {
  let buf = '', decided = false;
  const maybeOpen = (t) => ['<thought>', '<think>'].some((o) => o.startsWith(t.toLowerCase()) || t.toLowerCase().startsWith(o));
  return {
    push(chunk) {
      if (decided) return chunk;
      buf += chunk;
      const t = buf.trimStart();
      if (!t) return '';
      if (THOUGHT_OPEN.test(t)) {
        const out = stripThought(t);
        if (out === t) return ''; // closing tag not seen yet
        decided = true; buf = '';
        return out;
      }
      if (maybeOpen(t)) return '';
      decided = true; const out = buf; buf = '';
      return out;
    },
    end() { const out = buf; buf = ''; decided = true; return out; },
  };
}

async function models(env, fetchImpl) {
  if (state.list && Date.now() - state.listAt < LIST_TTL_MS) return state.list;
  let list;
  try {
    const r = await fetchImpl(`${BASE}/models?pageSize=200`, { headers: { 'x-goog-api-key': googleKey(env) }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const j = await r.json();
    list = rankModels(j.models || []);
    if (!list.smart.length) throw new Error('no models');
  } catch {
    let fb = STATIC_FALLBACK;
    try { const x = JSON.parse(env.GEMINI_MODELS_JSON || ''); if (Array.isArray(x) && x.length) fb = x.map(String); } catch { /* ignore */ }
    list = { smart: fb, fast: [...fb].reverse() };
    state.list = list; state.listAt = Date.now() - LIST_TTL_MS + 5 * 60 * 1000; // retry listing in 5 minutes
    return list;
  }
  state.list = list; state.listAt = Date.now();
  return list;
}

export async function candidates(tier = 'smart', env = process.env, fetchImpl = fetch) {
  const pin = String((tier === 'fast' ? env.GEMINI_FAST_MODEL : env.GEMINI_SMART_MODEL) || '').trim();
  const l = await models(env, fetchImpl);
  const ranked = (tier === 'fast' ? l.fast : l.smart);
  const all = pin ? [pin, ...ranked.filter((m) => m !== pin)] : ranked;
  const now = Date.now();
  return all.filter((m) => (state.cool.get(m) || 0) <= now);
}

function cool(model, ms) { state.cool.set(model, Date.now() + ms); }

// Chat completion through Google. Returns { text, model, provider } or throws if every Google model failed
// (callers then fall through to the product's other providers). Extra OpenAI-style fields (tools, stream) pass through.
// `models` (a list of ids, e.g. a provider entry's configured smart/fast list) replaces the automatic choice.
export async function googleChat(messages, { tier = 'smart', env = process.env, fetchImpl = fetch, timeoutMs = 25000, models: fixed, ...extra } = {}) {
  if (!googleAvailable(env)) throw Object.assign(new Error('google provider not configured'), { code: 'NO_KEY' });
  if (state.hostCoolUntil > Date.now()) throw Object.assign(new Error('google unavailable in this region'), { code: 'GEO' });
  const list = Array.isArray(fixed) && fixed.length
    ? fixed.filter((m) => (state.cool.get(m) || 0) <= Date.now())
    : await candidates(tier, env, fetchImpl);
  if (!list.length) throw new Error('all Google models cooling down');
  let last;
  for (const model of list.slice(0, 5)) {
    try {
      const r = await fetchImpl(`${BASE}/openai/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${googleKey(env)}` },
        body: JSON.stringify({ model, messages, ...extra }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!r.ok) {
        const body = await r.text().catch(() => '');
        if (r.status === 400 && /location is not supported/i.test(body)) {
          state.hostCoolUntil = Date.now() + 3600 * 1000;
          throw Object.assign(new Error('google geo-blocked'), { code: 'GEO' });
        }
        // Retry-After in seconds; bounded so a bogus value cannot bench a model for weeks.
        const ra = Math.min(Math.max(Number(r.headers?.get?.('retry-after')) || 0, 0), COOL_ZERO_QUOTA / 1000);
        const failover = [429, 403, 404, 408].includes(r.status) || r.status >= 500 || /RESOURCE_EXHAUSTED/.test(body);
        if (!failover) throw Object.assign(new Error(`HTTP ${r.status}`), { code: 'FATAL' });
        const zeroQuota = r.status === 429 && /limit:\s*0\b|check your plan and billing/i.test(body);
        cool(model, zeroQuota ? COOL_ZERO_QUOTA : r.status >= 500 ? COOL_BUSY : ra ? ra * 1000 : r.status === 429 ? 60000 : 300000);
        last = new Error(`HTTP ${r.status}`);
        continue;
      }
      const j = await r.json();
      const msg = j.choices?.[0]?.message;
      const text = answerText(msg?.content ?? '');
      // No text and no tool call: try the next model. Not benched, as the cause may be this one request.
      if (!text && !msg?.tool_calls?.length) { last = new Error('empty answer'); continue; }
      return { text, model, provider: 'google', raw: j };
    } catch (e) {
      if (e.code === 'GEO' || e.code === 'FATAL') throw e;
      cool(model, 120000); last = e; // timeout / network
    }
  }
  throw last || new Error('google failed');
}
