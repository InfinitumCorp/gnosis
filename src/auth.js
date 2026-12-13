// Server-side Cumulus://ID check for editions that require sign-in. The browser's Cumulus://ID bar
// holds the access token; the API receives it as "Authorization: Bearer" and asks the issuer's
// userinfo endpoint who it belongs to. Results are cached briefly so scans do not hammer the issuer.
// Returns the profile, or null for a missing or rejected token; throws (status 503) when the issuer
// could not be asked. A token the issuer definitively rejected (4xx, or no subject) is remembered for
// a shorter time, so replaying a revoked or forged token cannot turn every request into an issuer call.
// Fresh junk tokens miss that cache, so rejections are also counted per client (`bucket`): over the limit,
// further unknown tokens are refused (status 429) without asking the issuer. Cached sign-ins still pass.
import { createHash } from 'node:crypto';

const cache = new Map(); // sha256(token) -> { at, profile } (profile null = rejected)
const TTL = 5 * 60 * 1000;
const NEG_TTL = 60 * 1000;
const MAX = 5000;

const ttlOf = (v) => (v.profile ? TTL : NEG_TTL);

function remember(key, profile) {
  const now = Date.now();
  if (cache.size >= MAX) { // bound memory: drop expired entries, then the oldest
    for (const [k, v] of cache) if (now - v.at >= ttlOf(v)) cache.delete(k);
    for (const k of cache.keys()) { if (cache.size < MAX) break; cache.delete(k); }
  }
  cache.delete(key); // re-insert so Map order stays oldest-first
  cache.set(key, { at: now, profile });
  return profile;
}

export const MAX_REJECTED_SIGNINS = 30;
export const REJECT_WINDOW_MS = 10 * 60 * 1000;
const rejects = new Map(); // bucket -> [{ at }], oldest first: issuer calls rejected or still unanswered

// Reserve a slot before asking the issuer, so a parallel burst cannot slip past the limit. The caller
// releases it unless the issuer rejects the token.
function reserve(bucket, now) {
  const list = (rejects.get(bucket) || []).filter((s) => now - s.at < REJECT_WINDOW_MS);
  if (list.length >= MAX_REJECTED_SIGNINS) {
    rejects.set(bucket, list);
    const retryAfter = Math.max(1, Math.ceil((list[0].at + REJECT_WINDOW_MS - now) / 1000));
    throw Object.assign(new Error('Too many failed sign-in attempts from your network. Try again later.'), { status: 429, retryAfter });
  }
  const slot = { at: now };
  list.push(slot);
  if (!rejects.has(bucket)) for (const k of rejects.keys()) { if (rejects.size < MAX) break; rejects.delete(k); }
  rejects.set(bucket, list);
  return () => {
    const live = rejects.get(bucket);
    const i = live ? live.indexOf(slot) : -1;
    if (i >= 0) live.splice(i, 1);
    if (live && !live.length) rejects.delete(bucket);
  };
}

/** Test hook: forget every cached sign-in result and rejection count. */
export function clearAuthCache() { cache.clear(); rejects.clear(); }

export function userinfoUrl(env = process.env) {
  if (env.GNOSIS_CID_USERINFO) return env.GNOSIS_CID_USERINFO;
  const issuer = (env.GNOSIS_CID_ISSUER || 'https://id.cumuluscloud.app').replace(/\/+$/, '');
  return `${issuer}/realms/cumulus/protocol/openid-connect/userinfo`;
}

export async function whoIs(req, { fetchImpl = fetch, env = process.env, bucket = null, now = Date.now() } = {}) {
  const h = String(req.headers.authorization || '');
  const m = h.match(/^Bearer\s+([A-Za-z0-9._~+/=-]{20,4096})$/i); // the scheme name is case-insensitive (RFC 7235)
  if (!m) return null;
  const key = createHash('sha256').update(m[1]).digest('hex');
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < ttlOf(hit)) return hit.profile;
  const release = bucket === null ? () => {} : reserve(bucket, now);
  let rejected = false;
  try {
    return await ask(m[1], key, fetchImpl, env, () => { rejected = true; });
  } finally { if (!rejected) release(); }
}

async function ask(token, key, fetchImpl, env, reject) {
  // The issuer not answering (network error, timeout, 5xx) says nothing about the token. Answering 401
  // would send a signed-in person back to sign-in in a loop while the issuer is down, so it is a 503.
  const unavailable = () => Object.assign(new Error('Cumulus://ID could not be reached to check your sign-in. Try again shortly.'), { status: 503 });
  let r;
  try {
    r = await fetchImpl(userinfoUrl(env), { headers: { authorization: `Bearer ${token}`, accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
  } catch { throw unavailable(); }
  if (r.status >= 500 || r.status === 429 || r.status === 408) { // overloaded/throttled: not a verdict on the token
    r.body?.cancel?.().catch(() => {}); throw unavailable(); }
  if (!r.ok) { r.body?.cancel?.().catch(() => {}); reject(); return remember(key, null); }
  let u;
  try { u = await r.json(); } catch { return null; } // unreadable answer: not cached, could be transient
  if (!u?.sub) { reject(); return remember(key, null); }
  return remember(key, { sub: u.sub, cid: u.cid || null, email: u.email || null, name: u.name || u.preferred_username || null });
}
