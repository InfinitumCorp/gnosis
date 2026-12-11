// Pluggable LLM provider registry: any LLM can be added by configuration alone (AI_PROVIDERS_JSON / AI_PROVIDERS_FILE).
// Keys are read only from the env var named in apiKeyEnv; a literal key in the JSON is rejected. Never log keys.
import { readFileSync } from 'node:fs';

export const KINDS = ['openai', 'anthropic', 'gemini'];
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
const ENV_RE = /^[A-Z_][A-Z0-9_]*$/;
const KEY_FIELDS = /^(api[-_]?key|key|(access[-_]?|auth[-_]?)?token|(client[-_]?)?secret|password|authorization|bearer)$/i;
// Any header named like a credential (x-auth-token, x-api-secret, cookie, ...), not only the well-known ones.
const SECRET_HEADER = /^(proxy-)?authorization$|^cookie$|api[-_]?key|token|secret|passw/i;
// Values that are plainly credentials: a Bearer/Basic scheme or a well-known key prefix (OpenAI/Anthropic sk-,
// Google AIza, Groq gsk_, GitHub ghp_/github_pat_, xAI xai-, Hugging Face hf_).
const SECRET_VALUE = /^\s*(bearer|basic)\s+\S|^\s*(sk-|sk_|aiza|gsk_|ghp_|github_pat_|xai-|hf_)\S{8,}/i;

function models(v, field) {
  if (v === undefined || v === 'auto') return 'auto';
  if (Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim())) return v.map((x) => x.trim());
  throw new Error(`${field} must be "auto" or a list of model ids`);
}

// Validate one entry; returns a normalised provider or throws an Error whose message never contains a key.
export function validateEntry(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error('entry must be an object');
  const name = String(e.name || '');
  if (!NAME_RE.test(name)) throw new Error('name must be 1-32 letters, digits, - or _');
  for (const k of Object.keys(e)) if (KEY_FIELDS.test(k)) throw new Error(`"${name}": literal key field "${k}" is not allowed; use apiKeyEnv`);
  if (!KINDS.includes(e.kind)) throw new Error(`"${name}": kind must be one of ${KINDS.join(', ')}`);
  const headers = {};
  for (const [h, v] of Object.entries(e.headers || {})) {
    if (SECRET_HEADER.test(h)) throw new Error(`"${name}": secret header "${h}" is not allowed; use apiKeyEnv`);
    // A key pasted as the value of an innocent-looking header (X-Org: sk-...) is refused as well.
    if (SECRET_VALUE.test(String(v))) throw new Error(`"${name}": header "${h}" looks like it holds a key; use apiKeyEnv`);
    headers[h] = String(v);
  }
  if (e.apiKeyEnv !== undefined && (typeof e.apiKeyEnv !== 'string' || !ENV_RE.test(e.apiKeyEnv) || /^(sk-|AIza|gsk_)/.test(e.apiKeyEnv))) {
    throw new Error(`"${name}": apiKeyEnv must be the NAME of an environment variable, not a key`);
  }
  let baseUrl = e.baseUrl ? String(e.baseUrl).replace(/\/+$/, '') : '';
  if (e.kind !== 'gemini') {
    if (!/^https?:\/\/[^\s/]+/i.test(baseUrl)) throw new Error(`"${name}": baseUrl must be an http(s) URL`);
    if (/^https?:\/\/[^/]*@/i.test(baseUrl) || /[?&][^=&#]*(key|token|secret|sig)=/i.test(baseUrl)) throw new Error(`"${name}": no credentials in baseUrl`);
  }
  const priority = e.priority === undefined ? 50 : Number(e.priority);
  if (!Number.isFinite(priority)) throw new Error(`"${name}": priority must be a number`);
  return {
    name, kind: e.kind, baseUrl, headers, apiKeyEnv: e.apiKeyEnv || null, priority,
    smart: models(e.smart, 'smart'), fast: models(e.fast, 'fast'), enabled: e.enabled !== false,
  };
}

// Parse AI_PROVIDERS_JSON and/or the file in AI_PROVIDERS_FILE. A bad entry is skipped with ONE warning, never a crash.
export function loadProviders(env = process.env, read = (p) => readFileSync(p, 'utf8')) {
  const warnings = [];
  const raw = [];
  for (const [label, get] of [['AI_PROVIDERS_JSON', () => env.AI_PROVIDERS_JSON], ['AI_PROVIDERS_FILE', () => (env.AI_PROVIDERS_FILE ? read(env.AI_PROVIDERS_FILE) : '')]]) {
    let text = '';
    try { text = String(get() || '').replace(/^﻿/, '').trim(); } catch { warnings.push(`${label}: cannot read`); }
    if (!text) continue;
    try { const j = JSON.parse(text); if (!Array.isArray(j)) throw new Error('not an array'); raw.push(...j); } catch { warnings.push(`${label}: must be a JSON array`); }
  }
  const out = [], seen = new Set();
  for (const e of raw) {
    try {
      const p = validateEntry(e);
      if (!p.enabled) continue;
      if (seen.has(p.name.toLowerCase())) throw new Error(`duplicate name "${p.name}"`);
      if (p.apiKeyEnv && !String(env[p.apiKeyEnv] || '').trim()) throw new Error(`"${p.name}": ${p.apiKeyEnv} is not set`);
      seen.add(p.name.toLowerCase()); out.push(p);
    } catch (err) { warnings.push(`AI provider skipped: ${err.message}`); }
  }
  return { providers: out, warnings };
}
