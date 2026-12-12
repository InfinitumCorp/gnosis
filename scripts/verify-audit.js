// CLI: node scripts/verify-audit.js [file] [--expect-head <hash>]. Checks the hash chain of the {GNOSIS} audit log.
// Exit 0: intact. 1: broken, or the expected head hash is missing (entries cut from the end, or another log).
// 2: could not be checked (no such file, sealed lines and no master key, or bad arguments).
import '../src/env.js'; // first, as in server.js: strips a BOM or stray whitespace from GNOSIS_* settings
import { readFile } from 'node:fs/promises';
import { verifyAudit } from '../src/audit.js';
import { masterKey } from '../src/atrest.js';

const stop = (code, message) => { console.error(message); process.exit(code); };

// Arguments: one optional file, plus --expect-head <hash> / --expect-head=<hash>.
let file;
let expectHead;
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--expect-head') {
    if (i + 1 >= args.length) stop(2, 'usage: verify-audit [file] [--expect-head <hash>]');
    expectHead = args[++i];
  } else if (a.startsWith('--expect-head=')) expectHead = a.slice('--expect-head='.length);
  else if (a.startsWith('--')) stop(2, `unknown option ${a}; usage: verify-audit [file] [--expect-head <hash>]`);
  else if (file === undefined) file = a;
  else stop(2, 'usage: verify-audit [file] [--expect-head <hash>]');
}
if (expectHead !== undefined) {
  expectHead = expectHead.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectHead)) stop(2, '--expect-head must be a 64-character hex hash, as printed by an earlier verify-audit run.');
}
file = file || process.env.GNOSIS_AUDIT_FILE || 'gnosis-audit.jsonl';

let text;
try { text = await readFile(file, 'utf8'); } catch (e) { stop(2, `cannot read ${file}: ${e.code || e.message}`); }
// Sealed lines cannot be opened without the key; calling that "broken" would accuse an intact log.
if (/"rec":"/.test(text) && !masterKey()) stop(2, `cannot check ${file}: it holds sealed entries; set GNOSIS_MASTER_KEY to the key it was written under.`);
const v = await verifyAudit(file);
if (!v.ok) stop(1, `${file}: chain broken at line ${v.brokenAt} of ${v.entries} (edited, deleted or cut short${/"rec":"/.test(text) ? ', or sealed under a different GNOSIS_MASTER_KEY' : ''}).`);
// The chain is intact, so every line holds its hash in the clear (sealed or not) and the last one is the head.
const hashes = v.entries ? text.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l).hash) : [];
const head = hashes.length ? hashes.at(-1) : 'none (empty log)';
if (expectHead !== undefined) {
  // A chain stays valid when entries are cut from the end; only a head kept elsewhere shows that.
  const at = hashes.indexOf(expectHead);
  if (at < 0) stop(1, `${file}: chain intact (${v.entries} entries, head ${head}) but it does not contain the expected head ${expectHead}: entries were removed from the end, or this is a different log.`);
  console.log(`${file}: chain intact, ${v.entries} entries, head ${head}; expected head found at entry ${at + 1} (${hashes.length - at - 1} entries since)`);
} else {
  console.log(`${file}: chain intact, ${v.entries} entries, head ${head}`);
}
