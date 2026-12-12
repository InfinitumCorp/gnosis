// Server-side Cumulus://ID check for editions that require sign-in. The browser's Cumulus://ID bar
// holds the access token; the API receives it as "Authorization: Bearer" and asks the issuer's
// userinfo endpoint who it belongs to. Results are cached briefly so scans do not hammer the issuer.
// Returns the profile, or null for a missing or rejected token; throws (status 503) when the issuer
// could not be asked. A token the issuer definitively rejected (4xx, or no subject) is remembered for
// a shorter time, so replaying a revoked or forged token cannot turn every request into an issuer call.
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

/** Test hook: forget every cached sign-in result. */
export function clearAuthCache() { cache.clear(); }

export function userinfoUrl(env = process.env) {
  if (env.GNOSIS_CID_USERINFO) return env.GNOSIS_CID_USERINFO;
  const issuer = (env.GNOSIS_CID_ISSUER || 'https://id.cumuluscloud.app').replace(/\/+$/, '');
  return `${issuer}/realms/cumulus/protocol/openid-connect/userinfo`;
}

export async function whoIs(req, { fetchImpl = fetch, env = process.env } = {}) {
  const h = String(req.headers.authorization || '');
  const m = h.match(/^Bearer\s+([A-Za-z0-9._~+/=-]{20,4096})$/i); // the scheme name is case-insensitive (RFC 7235)
  if (!m) return null;
  const key = createHash('sha256').update(m[1]).digest('hex');
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < ttlOf(hit)) return hit.profile;
  // The issuer not answering (network error, timeout, 5xx) says nothing about the token. Answering 401
  // would send a signed-in person back to sign-in in a loop while the issuer is down, so it is a 503.
  const unavailable = () => Object.assign(new Error('Cumulus://ID could not be reached to check your sign-in. Try again shortly.'), { status: 503 });
  let r;
  try {
    r = await fetchImpl(userinfoUrl(env), { headers: { authorization: `Bearer ${m[1]}`, accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
  } catch { throw unavailable(); }
  if (r.status >= 500 || r.status === 429 || r.status === 408) { // overloaded/throttled: not a verdict on the token
    r.body?.cancel?.().catch(() => {}); throw unavailable(); }
  if (!r.ok) { r.body?.cancel?.().catch(() => {}); return remember(key, null); }
  let u;
  try { u = await r.json(); } catch { return null; } // unreadable answer: not cached, could be transient
  if (!u?.sub) return remember(key, null);
  return remember(key, { sub: u.sub, cid: u.cid || null, email: u.email || null, name: u.name || u.preferred_username || null });
}
