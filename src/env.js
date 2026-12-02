// Cleans GNOSIS_* settings before anything reads them. Values set through some shells (for
// example Windows PowerShell 5 piping into a CLI) arrive with a UTF-8 byte-order mark or a
// trailing newline, which would otherwise leak into URLs and edition names.
export function cleanEnv(env = process.env) {
  for (const k of Object.keys(env)) {
    if (k.startsWith('GNOSIS_') && typeof env[k] === 'string') env[k] = env[k].replace(/^﻿+/, '').trim();
  }
  return env;
}

cleanEnv();
