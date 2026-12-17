// Vercel entry: every request is rewritten here as /api/index?p=<original path>&<original query>.
// Restore the original URL, then hand off to the same handler the local server uses.
import { handle } from '../server.js';

export const config = { maxDuration: 120 };

export default function vercel(req, res) {
  req.behindVercel = true; // the client address is read the way Vercel sets it (see clientIp)
  let u;
  try { u = new URL(req.url, 'http://local'); } catch { return handle(req, res); } // handle() answers 400
  if (u.pathname === '/api/index') {
    const p = u.searchParams.get('p') || '/';
    u.searchParams.delete('p');
    const q = u.searchParams.toString();
    req.url = (p.startsWith('/') ? p : `/${p}`) + (q ? `?${q}` : '');
  }
  return handle(req, res);
}