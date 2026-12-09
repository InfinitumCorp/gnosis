// Server-side Cumulus://ID check for editions that require sign-in. The browser's Cumulus://ID bar
// holds the access token; the API receives it as "Authorization: Bearer" and asks the issuer's
// userinfo endpoint who it belongs to. Results are cached briefly so scans do not hammer the issuer.
import { createHash } from 'node:crypto';

const cache = new Map(); // sha256(token) -> { at, profile }
const TTL = 5 * 60 * 1000;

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
  if (hit && Date.now() - hit.at < TTL) return hit.profile;
  try {
    const r = await fetchImpl(userinfoUrl(env), { headers: { authorization: `Bearer ${m[1]}`, accept: 'application/json' }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) return null;
    const u = await r.json();
    if (!u?.sub) return null;
    const profile = { sub: u.sub, cid: u.cid || null, email: u.email || null, name: u.name || u.preferred_username || null };
    const now = Date.now();
    if (cache.size >= 5000) { // bound memory: drop expired entries, then the oldest
      for (const [k, v] of cache) if (now - v.at >= TTL) cache.delete(k);
      for (const k of cache.keys()) { if (cache.size < 5000) break; cache.delete(k); }
    }
    cache.set(key, { at: now, profile });
    return profile;
  } catch { return null; }
}
