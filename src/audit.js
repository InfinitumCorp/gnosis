// Append-only, hash-chained audit log (JSON lines). Each entry commits to the previous entry's hash,
// so deleting or editing any line breaks the chain. Used by the MIL edition for every scan.
import { appendFile, open, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { canonical } from './seal.js';

const GENESIS = '0'.repeat(64);
let chain = Promise.resolve();

const hashOf = (entry) => createHash('sha256').update(canonical(entry)).digest('hex');

// The hash of the last entry, read from the file on every write (not cached), so the server and the CLI
// (or two server processes) can share one log without one of them chaining onto a stale hash.
// Only the end of the file is read: entries are small, so the last 64 KB always holds a whole line.
const TAIL_BYTES = 64 * 1024;
async function tail(file) {
  let fh;
  try { fh = await open(file, 'r'); } catch (e) { if (e.code === 'ENOENT') return GENESIS; throw e; }
  try {
    const { size } = await fh.stat();
    const len = Math.min(size, TAIL_BYTES);
    const buf = Buffer.alloc(len);
    await fh.read(buf, 0, len, size - len);
    let lines = buf.toString('utf8').trim().split('\n').filter(Boolean);
    if (len < size) lines = lines.slice(1); // the first line of a partial read may be cut
    if (!lines.length) return size ? JSON.parse((await readFile(file, 'utf8')).trim().split('\n').at(-1)).hash : GENESIS;
    return JSON.parse(lines.at(-1)).hash;
  } finally { await fh.close(); }
}

export function audit(file, event) {
  const run = async () => {
    const body = { at: new Date().toISOString(), ...event, prev: await tail(file) };
    const entry = { ...body, hash: hashOf(body) };
    await appendFile(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    return entry;
  };
  const p = chain.then(run, run);
  chain = p.catch(() => {});
  return p;
}

export async function verifyAudit(file) {
  let prev = GENESIS;
  const lines = (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean);
  for (let i = 0; i < lines.length; i++) {
    // A garbled or truncated line (a torn write, a hand edit) breaks the chain at that line; it must be
    // reported as where the chain breaks, not crash the check.
    let entry;
    try { entry = JSON.parse(lines[i]); } catch { entry = null; }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return { ok: false, brokenAt: i + 1, entries: lines.length };
    const { hash, ...body } = entry;
    if (body.prev !== prev || hashOf(body) !== hash) return { ok: false, brokenAt: i + 1, entries: lines.length };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}

export const _resetAuditForTests = () => {}; // nothing is cached any more; kept for existing tests
