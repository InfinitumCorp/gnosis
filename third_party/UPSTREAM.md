# Vendored: inf512-v1 reference library

Source repo: `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`
Upstream commit SHA: `6d7b7751354059ee594cf3635e9cdf07780da371` ("Add README and SECURITY-ENCRYPTION.md")

## What is vendored

- `src/format.js`, `src/node.js`, `src/index.js` — the **compiled JS output** of upstream
  `src/format.ts` / `src/node.ts` / `src/index.ts` (upstream ships TypeScript; gnosis is a
  zero-dependency plain-JS repo, so it consumes the build artifacts).
  `node.js` re-exports from `format.js`; `index.js` re-exports both. Files are byte-identical
  to upstream `dist/src/` of the commit above (verified with `git hash-object`).
- `vectors/inf512-v1.json` — byte-identical copy of upstream frozen known-answer vectors.

Not vendored: `web.ts` (WebCrypto path — gnosis's at-rest encryption runs server-side in Node only),
Kotlin/Swift references, `dist/scripts/gen-vectors.js` (regeneration belongs to upstream CI;
envelope bytes are frozen so the copied vectors remain the contract).

Rules: never edit these files by hand; re-copy from a newer upstream commit instead and update
the SHA above. The envelope format is FROZEN — changing bytes invalidates every stored envelope.
