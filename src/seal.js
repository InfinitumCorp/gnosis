// The {GNOSIS} Readiness Seal: a signed, tamper-evident summary of a scan that an organization can
// show customers, insurers or a board, and anyone can verify. Ed25519 signatures over canonical JSON.
// The seal digest is the hook for anchoring on $Firmament Network™ later (no chain writes here).
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';

let keys = null;

// GNOSIS_SEAL_KEY holds a PKCS#8 PEM (or its base64). Without it, a per-process development key is used
// and seals stop verifying on restart: fine for local work, never for production.
export function sealKeys() {
  if (keys) return keys;
  const raw = process.env.GNOSIS_SEAL_KEY;
  if (raw) {
    const pem = raw.includes('BEGIN') ? raw : Buffer.from(raw, 'base64').toString('utf8');
    const privateKey = createPrivateKey(pem);
    // Seals are documented and verified as Ed25519; an RSA or EC key would sign something else entirely.
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error(`GNOSIS_SEAL_KEY must be an Ed25519 private key (got ${privateKey.asymmetricKeyType || 'unknown'})`);
    keys = { privateKey, publicKey: createPublicKey(privateKey), dev: false };
  } else {
    const kp = generateKeyPairSync('ed25519');
    keys = { ...kp, dev: true };
  }
  keys.kid = createHash('sha256').update(keys.publicKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
  return keys;
}

export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

export function sealPayload(scan) {
  // A supplied organization name decides what the news search looks for, and so the narrative grade: an
  // unrelated one finds no bad press. The seal records the searched name so a verifier can judge it.
  const newsName = scan.name ? scan.sections.narrative?.facts?.query : null;
  return {
    ...(newsName ? { newsName } : {}),
    v: 1,
    product: '{GNOSIS}',
    domain: scan.domain,
    scannedAt: scan.scannedAt,
    grade: scan.overall.grade,
    score: scan.overall.score,
    self: scan.pillars.self.grade,
    enemy: scan.pillars.enemy.grade,
    checks: Object.values(scan.sections).flatMap((s) => s.findings).filter((f) => f.weight).map((f) => `${f.id}:${f.status}`).sort(),
  };
}

export function issueSeal(scan) {
  const k = sealKeys();
  const payload = sealPayload(scan);
  const body = Buffer.from(canonical(payload));
  const digest = createHash('sha256').update(body).digest('hex');
  const sig = sign(null, body, k.privateKey).toString('base64url');
  return { payload, digest, sig, kid: k.kid, dev: k.dev };
}

// A seal older than this reads as expired.
export const STALE_DAYS = 30;

// How long a badge may be cached (seconds). A badge for a valid seal must not outlive the seal: cached for
// the usual hour, a badge fetched shortly before day 30 kept showing the grade after the seal had expired.
export function badgeMaxAge(seal, verdict, now = Date.now()) {
  if (!verdict?.valid || verdict.stale) return 3600;
  const left = Math.floor((Date.parse(seal?.payload?.scannedAt) + STALE_DAYS * 86400000 - now) / 1000);
  return Number.isFinite(left) ? Math.max(0, Math.min(3600, left)) : 0;
}

export function verifySeal(seal) {
  try {
    const k = sealKeys();
    // A truncated or garbled link decodes to nothing usable: that is unreadable, not a foreign key.
    if (!seal || typeof seal !== 'object' || !seal.payload || typeof seal.payload !== 'object' || typeof seal.sig !== 'string') return { valid: false, reason: 'The seal could not be read.' };
    if (seal.kid !== k.kid) return { valid: false, reason: 'Signed by an unknown key.' };
    const body = Buffer.from(canonical(seal.payload));
    if (createHash('sha256').update(body).digest('hex') !== seal.digest) return { valid: false, reason: 'The seal contents were changed.' };
    const ok = verify(null, body, k.publicKey, Buffer.from(seal.sig, 'base64url'));
    if (!ok) return { valid: false, reason: 'The signature does not match.' };
    const ageDays = (Date.now() - Date.parse(seal.payload.scannedAt)) / 86400000;
    return { valid: true, stale: ageDays > STALE_DAYS, ageDays: Math.floor(ageDays) };
  } catch {
    return { valid: false, reason: 'The seal could not be read.' };
  }
}

export const encodeSeal = (seal) => Buffer.from(JSON.stringify(seal)).toString('base64url');
// Real tokens are well under 1 KB. /badge/<token>.svg and /api/verify are public and unauthenticated, so an
// oversized or non-base64url token is refused before any decoding or JSON parsing work is done.
export const MAX_SEAL_TOKEN = 8192;
export const decodeSeal = (s) => {
  if (typeof s !== 'string' || !s.length || s.length > MAX_SEAL_TOKEN || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const v = JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch { return null; }
};
