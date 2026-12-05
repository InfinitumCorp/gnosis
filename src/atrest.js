// inf512-v1 encryption at rest for {GNOSIS}. "512" means 512-bit key material:
// a 64-byte master key, AES-256-GCM (records) and AES-256-XTS + HMAC-SHA-512 (files),
// HKDF-SHA-512 subkeys. There is no such thing as "AES-512".
//
// What gnosis persists, and what this module covers:
//   - audit log (src/audit.js): JSON lines on disk -> every line's event record sealed.
//   - in-memory scan cache / token cache (server.js, src/auth.js): process memory only,
//     gone on restart -> not persisted, nothing to seal.
// Everything else gnosis holds (scan results served to clients, Readiness Seals) is
// *public by design* — it is the product. Seals are already Ed25519-signed.
//
// Master key: GNOSIS_MASTER_KEY env var, 64 bytes hex (128 chars) or base64 of 64 bytes.
// Generate with `randomMaster()` from third_party/inf512-v1. One per deployment.
// No key configured => plaintext passthrough with ONE warning (no behaviour change).
import {
  sealGcm, openGcm, migrateToGcm,
  infoString, randomMaster,
} from '../third_party/inf512-v1/src/index.js';

export const PRODUCT = 'gnosis';

let warned = false;
let master = null; // cache Uint8Array; parse env once

function decodeKey(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^[0-9a-fA-F]{128}$/.test(s)) return Uint8Array.from(Buffer.from(s, 'hex'));
  const b64 = Buffer.from(s.replace(/[-_]/g, (c) => (c === '-' ? '+' : '_')), 'base64');
  if (b64.length === 64) return new Uint8Array(b64);
  throw new Error('GNOSIS_MASTER_KEY must be 64 bytes as hex (128 hex chars) or base64');
}

/** The 64-byte master key, or null when none is configured (plaintext fallback). */
export function masterKey(env = process.env) {
  if (master && master.env === env.GNOSIS_MASTER_KEY) return master.key;
  let key = null;
  try {
    key = decodeKey(env.GNOSIS_MASTER_KEY);
    if (!key && !warned && typeof console !== 'undefined') {
      warned = true;
      console.warn('inf512-v1: no GNOSIS_MASTER_KEY set - data at rest stays PLAINTEXT.');
    }
  } catch (e) {
    // A malformed key must not silently disable encryption or crash startup before
    // anyone looks: warn once and treat as unconfigured.
    if (!warned && typeof console !== 'undefined') {
      warned = true;
      console.warn(`inf512-v1: ${e.message} - falling back to plaintext.`);
    }
  }
  master = { env: env.GNOSIS_MASTER_KEY, key };
  return key;
}

export const PURPOSE_AUDIT_EVENT = 'audit-event';

export const auditEventInfo = (id) => infoString(PRODUCT, PURPOSE_AUDIT_EVENT, id);

/**
 * Seal an event record for at-rest storage. Returns plaintext unchanged when no master
 * key is configured (the warning was logged once by masterKey()).
 */
export function sealRecord(event, { info, env = process.env } = {}) {
  const m = masterKey(env);
  if (!m) return event;
  return sealGcm(m, info ?? auditEventInfo(event.id ?? 'record'), utf8(event));
}

/**
 * Open a sealRecord() envelope. Plaintext input migrates (is sealed) and both forms are
 * returned so callers can store the migrated form: `{ record }` from plaintext,
 * `{ record, stored }` where `stored` is the INF5 envelope bytes when migration happened.
 */
export function openRecord(stored, { info, env = process.env } = {}) {
  const pt = stored instanceof Uint8Array || Buffer.isBuffer(stored)
    ? stored : utf8(stored);
  const m = masterKey(env);
  if (!m) return { record: parse(pt), stored: null };
  if (!isInf5(pt)) {
    // Legacy plaintext written before inf512-v1: read it and hand back its sealed form.
    const enc = migrateToGcm(m, info ?? auditEventInfo('record'), pt);
    return { record: parse(pt), stored: enc };
  }
  const enc = stored instanceof Uint8Array ? stored : Uint8Array.from(Buffer.from(stored));
  return { record: parse(openGcm(m, info ?? auditEventInfo('record'), enc)), stored: null };
}

export { randomMaster };

const utf8 = (v) => new TextEncoder().encode(typeof v === 'string' ? v : JSON.stringify(v));
const parse = (b) => JSON.parse(new TextDecoder().decode(b));
const isInf5 = (b) => b.length >= 8 && b[0] === 0x49 && b[1] === 0x4e && b[2] === 0x46 && b[3] === 0x35;
