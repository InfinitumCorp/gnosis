// CLI: node scripts/verify-audit.js [file]. Checks the hash chain of the {GNOSIS} audit log.
// Exit 0: intact. 1: broken. 2: could not be checked (no such file, or sealed lines and no master key).
import '../src/env.js'; // first, as in server.js: strips a BOM or stray whitespace from GNOSIS_* settings
import { readFile } from 'node:fs/promises';
import { verifyAudit } from '../src/audit.js';
import { masterKey } from '../src/atrest.js';

const file = process.argv[2] || process.env.GNOSIS_AUDIT_FILE || 'gnosis-audit.jsonl';
const stop = (code, message) => { console.error(message); process.exit(code); };

let text;
try { text = await readFile(file, 'utf8'); } catch (e) { stop(2, `cannot read ${file}: ${e.code || e.message}`); }
// Sealed lines cannot be opened without the key; calling that "broken" would accuse an intact log.
if (/"rec":"/.test(text) && !masterKey()) stop(2, `cannot check ${file}: it holds sealed entries; set GNOSIS_MASTER_KEY to the key it was written under.`);
const v = await verifyAudit(file);
if (!v.ok) stop(1, `${file}: chain broken at line ${v.brokenAt} of ${v.entries} (edited, deleted or cut short${/"rec":"/.test(text) ? ', or sealed under a different GNOSIS_MASTER_KEY' : ''}).`);
// The chain is intact, so the last line holds the head hash (in the clear, sealed or not).
const head = v.entries ? JSON.parse(text.trim().split('\n').at(-1)).hash : 'none (empty log)';
console.log(`${file}: chain intact, ${v.entries} entries, head ${head}`);
