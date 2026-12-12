// Append-only, hash-chained audit log (JSON lines). Each entry commits to the previous entry's hash,
// so editing a line, or deleting one that others follow, breaks the chain (lines cut from the end show
// only against a head hash kept elsewhere). Used by the MIL edition for every scan.
//
// inf512-v1 at rest: each line's record is sealed with AES-256-GCM under the deployment master key
// (GNOSIS_MASTER_KEY) before it hits disk; the chain hash is computed over the record itself, not
// the envelope, so verification is independent of encryption and old plaintext logs stay verifiable.
// Without a master key lines are written as plaintext exactly as before.
import { appendFile, open, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { canonical } from './seal.js';
import { sealRecord, openRecord } from './atrest.js';

const GENESIS = '0'.repeat(64);
let chain = Promise.resolve();

const hashOf = (entry) => createHash('sha256').update(canonical(entry)).digest('hex');

// The hash of the last entry, read from the file on every write (not cached), so the server and the CLI
// (or two server processes) can share one log without one of them chaining onto a stale hash.
// Only the end of the file is read: entries are small, so the last 64 KB always holds a whole line.
const TAIL_BYTES = 64 * 1024;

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

// Every line carries its hash in the clear, sealed or not, so chaining never needs the master key: a writer
// with a missing or rotated key must not restart the chain.
const lineHash = (line) => {
  try { const h = JSON.parse(line)?.hash; return typeof h === 'string' && /^[0-9a-f]{64}$/.test(h) ? h : null; } catch { return null; }
};
const lastHash = (lines) => {
  for (let i = lines.length - 1; i >= 0; i--) { const h = lineHash(lines[i]); if (h) return h; }
  return null;
};

// Where the next entry goes: the hash it chains onto (that of the last whole entry) and whether the file
// ends mid-line (a torn write: crash, full disk), in which case the new entry must start on a fresh line.
async function tail(file) {
  let fh;
  try { fh = await open(file, 'r'); } catch (e) { if (e.code === 'ENOENT') return { prev: GENESIS, torn: false }; throw e; }
  try {
    const { size } = await fh.stat();
    if (!size) return { prev: GENESIS, torn: false };
    const len = Math.min(size, TAIL_BYTES);
    const buf = Buffer.alloc(len);
    await fh.read(buf, 0, len, size - len);
    let lines = buf.toString('utf8').split('\n');
    if (len < size) lines = lines.slice(1); // the first line of a partial read may be cut
    const prev = lastHash(lines) || (len < size ? lastHash((await readFile(file, 'utf8')).split('\n')) : null);
    return { prev: prev || GENESIS, torn: buf[len - 1] !== 0x0a };
  } finally { await fh.close(); }
}

export function audit(file, event) {
  const run = async () => {
    const { prev, torn } = await tail(file);
    // Hash exactly what will be on disk: JSON drops undefined fields, which canonical() would not.
    const body = JSON.parse(JSON.stringify({ at: new Date().toISOString(), ...event, prev }));
    const entry = { ...body, hash: hashOf(body) };
    await appendFile(file, `${torn ? '\n' : ''}${encodeLine(entry)}\n`, { mode: 0o600 });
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
    const decoded = decodeLine(lines[i]);
    if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) return { ok: false, brokenAt: i + 1, entries: lines.length };
    const { hash, ...body } = decoded;
    if (body.prev !== prev || hashOf(body) !== hash) return { ok: false, brokenAt: i + 1, entries: lines.length };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}

export const _resetAuditForTests = () => {}; // nothing is cached any more; kept for existing tests
