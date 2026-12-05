// Append-only, hash-chained audit log (JSON lines). Each entry commits to the previous entry's hash,
// so deleting or editing any line breaks the chain. Used by the MIL edition for every scan.
//
// inf512-v1 at rest: each line's record is sealed with AES-256-GCM under the deployment master key
// (GNOSIS_MASTER_KEY) before it hits disk; the chain hash is computed over the record itself, not
// the envelope, so verification is independent of encryption and old plaintext logs stay verifiable.
// Without a master key lines are written as plaintext exactly as before.
import { appendFile, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { canonical } from './seal.js';
import { sealRecord, openRecord } from './atrest.js';

const GENESIS = '0'.repeat(64);
let lastHash = null;
let chain = Promise.resolve();

const hashOf = (entry) => createHash('sha256').update(canonical(entry)).digest('hex');

// One line of the file: an encrypted INF5 envelope in the `rec` field, or legacy bare JSON.
function decodeLine(line) {
  let parsed;
  try { parsed = JSON.parse(line); } catch { return null; }
  if (parsed && typeof parsed === 'object' && parsed.rec !== undefined) {
    const envBytes = typeof parsed.rec === 'string'
      ? Uint8Array.from(Buffer.from(parsed.rec, 'base64url'))
      : parsed.rec;
    try {
      const { record } = openRecord(envBytes);
      const { rec, ...rest } = parsed;
      return { ...rest, ...record };
    } catch { return null; }
  }
  return parsed; // legacy plaintext line
}
const encodeLine = (entry, info) => {
  const { hash, prev, at, ...record } = entry; // chain bookkeeping stays plaintext...
  const rec = sealRecord(record, { info }); // ...the record content is what gets sealed
  return typeof rec === 'string' || !(rec instanceof Uint8Array)
    ? JSON.stringify({ at, prev, ...record, hash })
    : JSON.stringify({ at, prev, rec: Buffer.from(rec).toString('base64url'), hash });
};

async function tail(file) {
  try {
    const lines = (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean);
    if (!lines.length) return GENESIS;
    const last = decodeLine(lines.at(-1));
    return last?.hash || GENESIS;
  } catch (e) { if (e.code === 'ENOENT') return GENESIS; throw e; }
}

export function audit(file, event) {
  const run = async () => {
    if (lastHash === null) lastHash = await tail(file);
    const body = { at: new Date().toISOString(), ...event, prev: lastHash };
    const entry = { ...body, hash: hashOf(body) };
    await appendFile(file, `${encodeLine(entry)}\n`, { mode: 0o600 });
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
    const decoded = decodeLine(lines[i]);
    if (!decoded) return { ok: false, brokenAt: i + 1, entries: lines.length };
    const { hash, ...body } = decoded;
    if (body.prev !== prev || hashOf(body) !== hash) return { ok: false, brokenAt: i + 1, entries: lines.length };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}

export const _resetAuditForTests = () => { lastHash = null; };
