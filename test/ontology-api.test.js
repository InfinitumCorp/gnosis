import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { ontologyToolDescriptors, callOntologyTool, createOntologyService, parseRoleMap } from '../src/ontology/api.js';
import { verifyAudit } from '../src/audit.js';

const viewer = { user: { id: 'v1', roles: ['viewer'] } };
const editor = { user: { id: 'e1', roles: ['editor'] } };
const reviewer = { user: { id: 'r1', roles: ['reviewer'] } };

async function seed(onto, ctx = editor) {
  const up = (type, object) => callOntologyTool(onto, 'ontology_upsert', { type, object }, ctx);
  const link = (linkType, sourceId, targetId) => callOntologyTool(onto, 'ontology_link', { linkType, sourceId, targetId }, ctx);
  await up('Document', { id: 'd1', title: 'Mail auth' });
  await up('Concept', { id: 'spf', name: 'SPF' });
  await up('Concept', { id: 'dmarc', name: 'DMARC' });
  await up('Source', { id: 's1', title: 'RFC 7208', kind: 'rfc' });
  await up('Claim', { id: 'c1', text: 'SPF lives in DNS TXT records' });
  await up('Claim', { id: 'c2', text: 'SPF allows unlimited lookups' });
  await up('Question', { id: 'q1', text: 'What is SPF?' });
  await up('Answer', { id: 'a1', text: 'SPF is...', confidence: 1 });
  await link('defines', 'd1', 'spf');
  await link('supported_by', 'c1', 's1');
  await link('cites', 'a1', 'c1');
  await link('cites', 'a1', 'c2');
  await link('answers', 'a1', 'q1');
}

test('tool descriptors are MCP-style and their enums come from the live registry', () => {
  const tools = ontologyToolDescriptors(new GnosisOntology());
  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
  for (const n of ['ontology_describe', 'ontology_get', 'ontology_search', 'ontology_neighbours', 'ontology_paths', 'ontology_aggregate', 'ontology_lineage', 'ontology_action', 'ontology_upsert', 'ontology_link']) {
    assert.ok(byName[n], n);
    assert.equal(byName[n].inputSchema.type, 'object');
    assert.equal(typeof byName[n].description, 'string');
  }
  assert.deepEqual(byName.ontology_search.inputSchema.properties.type.enum.sort(), ['Answer', 'Claim', 'Concept', 'Document', 'Question', 'Source']);
  assert.deepEqual(byName.ontology_action.inputSchema.properties.action.enum.sort(), ['flag_contradiction', 'link_concept', 'verify_claim']);
  assert.ok(byName.ontology_aggregate.inputSchema.properties.metric.enum.includes('citation_coverage'));
  assert.equal(byName.ontology_search.annotations.readOnlyHint, true);
  assert.equal(byName.ontology_action.annotations.readOnlyHint, false);
});

test('agent reads: search, get, neighbours, paths, aggregate and lineage', async () => {
  const onto = new GnosisOntology();
  await seed(onto);
  const call = (name, args) => callOntologyTool(onto, name, args, viewer).then((r) => r.result);

  const found = await call('ontology_search', { type: 'Claim', where: { sourceCount: { gte: 1 } } });
  assert.equal(found.total, 1);
  assert.equal(found.items[0].id, 'c1');
  assert.equal((await call('ontology_get', { type: 'Answer', id: 'a1' })).citationCoverage, 0.5);
  const n = await call('ontology_neighbours', { type: 'Answer', id: 'a1', linkType: 'cites', direction: 'out' });
  assert.deepEqual(n.map((x) => x.id).sort(), ['c1', 'c2']);
  const paths = await call('ontology_paths', { fromType: 'Source', fromId: 's1', toType: 'Question', toId: 'q1', maxDepth: 3 });
  assert.equal(paths[0].length, 3);
  const agg = await call('ontology_aggregate', { metric: 'answer_confidence' });
  assert.equal(agg[0].value, 0.5); // c1 and c2 unverified (0.5 each); the caller's confidence: 1 was dropped
  const lin = await call('ontology_lineage', { node: 'Claim.status' });
  assert.ok(Array.isArray(lin.provenance));
  const prov = await call('ontology_lineage', { node: 'Metric:answer_confidence' });
  assert.ok(prov.provenance.some((e) => e.source === 'Claim.status'));
  assert.ok(lin.impact.some((e) => e.target === 'Metric:answer_confidence'));
  assert.ok(lin.impact.some((e) => e.target === 'Consumer:ontology-api'));
  const linField = await call('ontology_lineage', { node: 'Claim.status', field: 'status' });
  assert.ok(Array.isArray(linField.impact));
  assert.ok(linField.impact.length <= lin.impact.length);
});

test('agent calls are checked: sign-in, argument schema, inherited property names, roles', async () => {
  const onto = new GnosisOntology();
  await seed(onto);
  const status = (p) => p.then(() => 200, (e) => e.status);

  assert.equal(await status(callOntologyTool(onto, 'ontology_search', { type: 'Claim' }, {})), 401);
  assert.equal(await status(callOntologyTool(onto, 'nope', {}, viewer)), 404);
  assert.equal(await status(callOntologyTool(onto, 'ontology_search', { type: 'Claim', evil: 1 }, viewer)), 400);
  assert.equal(await status(callOntologyTool(onto, 'ontology_search', { type: 'Nope' }, viewer)), 400);
  assert.equal(await status(callOntologyTool(onto, 'ontology_search', { type: 'Claim', limit: 5000 }, viewer)), 400);
  assert.equal(await status(callOntologyTool(onto, 'ontology_get', { type: 'Claim', id: 'zz' }, viewer)), 404);
  // Names inherited from Object.prototype are not properties of any object type.
  assert.equal(await status(callOntologyTool(onto, 'ontology_search', { type: 'Claim', where: { constructor: { exists: true } } }, viewer)), 400);
  assert.equal(await status(callOntologyTool(onto, 'ontology_aggregate', { metric: 'answer_confidence', groupBy: ['toString'] }, viewer)), 400);
  const proto = JSON.parse('{"id":"x1","text":"t","__proto__":{"polluted":true}}');
  assert.equal(await status(callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: proto }, editor)), 400);
  assert.equal({}.polluted, undefined);
  assert.equal(await status(callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'bad id!', text: 't' } }, editor)), 400);
  // Writes need editor/admin; actions keep their own policies.
  assert.equal(await status(callOntologyTool(onto, 'ontology_upsert', { type: 'Claim', object: { id: 'c9', text: 't' } }, viewer)), 403);
  assert.equal(await status(callOntologyTool(onto, 'ontology_link', { linkType: 'cites', sourceId: 'a1', targetId: 'c1' }, viewer)), 403);
  assert.equal(await status(callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, viewer)), 403);
  assert.equal(await status(callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c2', params: { verdict: 'supported' } }, reviewer)), 400);
  assert.equal(onto.store.getObject('Claim', 'c9'), null);

  const dry = await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' }, dryRun: true }, reviewer);
  assert.equal(dry.changed, false);
  assert.equal(dry.result.after.status, 'supported');
  assert.equal(onto.store.getObject('Claim', 'c1').status, 'unverified');
  const real = await callOntologyTool(onto, 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, reviewer);
  assert.equal(real.changed, true);
  assert.equal(onto.store.getObject('Answer', 'a1').confidence, 0.75);
});

test('parseRoleMap reads "sub:role|role" pairs and ignores junk', () => {
  const m = parseRoleMap(' a:reviewer|editor , b:admin, :x, c:, d:Bad Role|admin');
  assert.deepEqual(m.get('a'), ['reviewer', 'editor']);
  assert.deepEqual(m.get('b'), ['admin']);
  assert.deepEqual(m.get('d'), ['admin']);
  assert.equal(m.has('c'), false);
  assert.equal(m.size, 3);
});

test('the service persists every change and audits it in the hash chain', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-api-'));
  try {
    const file = join(dir, 'onto.json');
    const auditFile = join(dir, 'audit.jsonl');
    const roles = parseRoleMap('ed:editor,rev:reviewer');
    const svc = createOntologyService({ file, auditLedger: auditFile, roles });
    await svc.call('ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'x' } }, { sub: 'ed' });
    await svc.call('ontology_upsert', { type: 'Source', object: { id: 's1', title: 'y' } }, { sub: 'ed' });
    await svc.call('ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' }, { sub: 'ed' });
    await assert.rejects(svc.call('ontology_upsert', { type: 'Claim', object: { id: 'c2', text: 'x' } }, { sub: 'someone' }), (e) => e.status === 403);
    await svc.call('ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } }, { sub: 'rev' });

    const again = createOntologyService({ file, auditLedger: auditFile, roles });
    // verifiedBy is column-restricted to reviewers/admins, so read the round-trip back as the reviewer.
    const c1 = await again.call('ontology_get', { type: 'Claim', id: 'c1' }, { sub: 'rev' });
    assert.equal(c1.status, 'supported');
    assert.equal(c1.sourceCount, 1);
    assert.equal(c1.verifiedBy, 'rev');
    const asViewer = await again.call('ontology_get', { type: 'Claim', id: 'c1' }, { sub: 'anyone' });
    assert.equal(asViewer.status, 'supported');
    assert.equal(Object.hasOwn(asViewer, 'verifiedBy'), false);

    const v = await verifyAudit(auditFile);
    assert.equal(v.ok, true);
    const types = (await readFile(auditFile, 'utf8')).trim().split('\n').map((l) => JSON.parse(l).type);
    assert.deepEqual(types, ['ONTOLOGY_WRITE', 'ONTOLOGY_WRITE', 'ONTOLOGY_LINK', 'ONTOLOGY_WRITE_DENIED', 'ONTOLOGY_ACTION']);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('HTTP: /api/ontology, /api/ontology/tools and POST /api/ontology/call through server.js', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-http-'));
  // A local stand-in for the Cumulus://ID userinfo endpoint: the token names the subject.
  const idp = http.createServer((req, res) => {
    const tok = String(req.headers.authorization || '').replace(/^Bearer /, '');
    if (!tok.startsWith('token-for-')) { res.writeHead(401); return res.end(); }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ sub: tok.slice('token-for-'.length).replace(/-x+$/, '') }));
  });
  await new Promise((r) => idp.listen(0, '127.0.0.1', r));
  process.env.GNOSIS_CID_USERINFO = `http://127.0.0.1:${idp.address().port}/userinfo`;
  process.env.GNOSIS_ONTOLOGY_FILE = join(dir, 'onto.json');
  process.env.GNOSIS_AUDIT_FILE = join(dir, 'audit.jsonl');
  process.env.GNOSIS_ONTOLOGY_ROLES = 'editor1:editor,rev1:reviewer';
  const { handle } = await import('../server.js');
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const pad = 'xxxxxxxxxxxxxxxxxxxx';
  const call = (sub, tool, args, headers = {}) => fetch(`${base}/api/ontology/call`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(sub ? { authorization: `Bearer token-for-${sub}-${pad}` } : {}), ...headers },
    body: JSON.stringify({ tool, arguments: args }),
  });
  try {
    const model = await (await fetch(`${base}/api/ontology`)).json();
    assert.deepEqual(model.objectTypes.map((t) => t.name).sort(), ['Answer', 'Claim', 'Concept', 'Document', 'Question', 'Source']);
    for (const t of model.objectTypes) assert.equal(model.schemaHistory[t.name].at(-1).version, t.version);
    const { tools } = await (await fetch(`${base}/api/ontology/tools`)).json();
    assert.ok(tools.some((t) => t.name === 'ontology_action'));

    const get = await fetch(`${base}/api/ontology/call`);
    assert.equal(get.status, 405);
    assert.equal(get.headers.get('allow'), 'POST');
    assert.equal((await fetch(`${base}/api/health`, { method: 'POST' })).status, 405); // other routes stay GET-only
    assert.equal((await call(null, 'ontology_describe', {})).status, 401);
    assert.equal((await call('editor1', 'ontology_describe', {}, { 'content-type': 'text/plain' })).status, 415);
    assert.equal((await call('editor1', 'ontology_describe', {}, { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'cors' })).status, 403);
    const big = await fetch(`${base}/api/ontology/call`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer token-for-editor1-${pad}` }, body: JSON.stringify({ tool: 'ontology_describe', arguments: {}, junk: 'y'.repeat(70000) }) });
    assert.equal(big.status, 413);

    assert.equal((await call('editor1', 'ontology_upsert', { type: 'Claim', object: { id: 'c1', text: 'SPF is in DNS' } })).status, 200);
    assert.equal((await call('editor1', 'ontology_upsert', { type: 'Source', object: { id: 's1', title: 'RFC 7208' } })).status, 200);
    assert.equal((await call('editor1', 'ontology_link', { linkType: 'supported_by', sourceId: 'c1', targetId: 's1' })).status, 200);
    assert.equal((await call('rev1', 'ontology_upsert', { type: 'Claim', object: { id: 'c2', text: 'x' } })).status, 403);

    const dry = await (await call('rev1', 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' }, dryRun: true })).json();
    assert.equal(dry.result.dryRun, true);
    const denied = await call('editor1', 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } });
    assert.equal(denied.status, 403);
    const done = await (await call('rev1', 'ontology_action', { action: 'verify_claim', id: 'c1', params: { verdict: 'supported' } })).json();
    assert.equal(done.result.object.status, 'supported');
    assert.match(done.result.auditHash, /^[0-9a-f]{64}$/);

    const rate = await (await call('someone', 'ontology_aggregate', { metric: 'claim_verification_rate' })).json();
    assert.equal(rate.result[0].value, 1);

    const saved = JSON.parse(await readFile(process.env.GNOSIS_ONTOLOGY_FILE, 'utf8'));
    assert.ok(JSON.stringify(saved).includes('"supported"'));
    assert.equal((await verifyAudit(process.env.GNOSIS_AUDIT_FILE)).ok, true);
  } finally {
    srv.close(); idp.close();
    await rm(dir, { recursive: true, force: true });
  }
});
