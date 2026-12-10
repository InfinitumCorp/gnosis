// Append-only, hash-chained audit log (JSON lines). Each entry commits to the previous entry's hash,
// so deleting or editing any line breaks the chain. Used by the MIL edition for every scan.
import { appendFile, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { canonical } from './seal.js';

const GENESIS = '0'.repeat(64);
let lastHash = null;
let chain = Promise.resolve();

const hashOf = (entry) => createHash('sha256').update(canonical(entry)).digest('hex');

async function tail(file) {
  try {
    const lines = (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean);
    return lines.length ? JSON.parse(lines.at(-1)).hash : GENESIS;
  } catch (e) { if (e.code === 'ENOENT') return GENESIS; throw e; }
}

export function audit(file, event) {
  const run = async () => {
    if (lastHash === null) lastHash = await tail(file);
    const body = { at: new Date().toISOString(), ...event, prev: lastHash };
    const entry = { ...body, hash: hashOf(body) };
    await appendFile(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    lastHash = entry.hash;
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

export const _resetAuditForTests = () => { lastHash = null; };
