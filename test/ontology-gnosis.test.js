import test from 'node:test';
import assert from 'node:assert';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GnosisOntology, computeAnswerConfidence, computeCitationCoverage } from '../src/ontology/gnosis.js';
import { verifyAudit } from '../src/audit.js';

const reviewer = { user: { id: 'rev-1', roles: ['reviewer'] } };
const editor = { user: { id: 'ed-1', roles: ['editor'] } };
const viewer = { user: { id: 'view-1', roles: ['viewer'] } };

// Deterministic fixture: two documents, three concepts, three claims, two sources, one question, two answers.
function seed(onto) {
  onto.upsert('Document', { id: 'd1', title: 'Intro to DNS', uri: 'file:///docs/dns.md', tags: ['dns'] });
  onto.upsert('Document', { id: 'd2', title: 'Mail auth', uri: 'file:///docs/mail.md', tags: ['mail'] });
  onto.upsert('Concept', { id: 'spf', name: 'SPF', definition: 'Sender Policy Framework', tags: ['mail'] });
  onto.upsert('Concept', { id: 'dmarc', name: 'DMARC', definition: 'Domain-based Message Authentication', tags: ['mail'] });
  onto.upsert('Concept', { id: 'dns', name: 'DNS', definition: 'Domain Name System', tags: ['dns'] });
  onto.upsert('Source', { id: 's1', title: 'RFC 7208', uri: 'https://www.rfc-editor.org/rfc/rfc7208', kind: 'rfc', reliability: 0.95 });
  onto.upsert('Source', { id: 's2', title: 'RFC 7489', uri: 'https://www.rfc-editor.org/rfc/rfc7489', kind: 'rfc', reliability: 0.95 });
  onto.upsert('Claim', { id: 'c1', text: 'SPF records are published in DNS TXT records' });
  onto.upsert('Claim', { id: 'c2', text: 'DMARC builds on SPF and DKIM' });
  onto.upsert('Claim', { id: 'c3', text: 'SPF allows unlimited DNS lookups' });
  onto.upsert('Question', { id: 'q1', text: 'How does SPF relate to DMARC?' });
  onto.upsert('Answer', { id: 'a1', text: 'DMARC uses SPF...', citationCoverage: 1, confidence: 1 });
  onto.upsert('Answer', { id: 'a2', text: 'No citations here' });
  onto.link('defines', 'd2', 'spf');
  onto.link('defines', 'd2', 'dmarc');
  onto.link('defines', 'd1', 'dns');
  onto.link('supported_by', 'c1', 's1');
  onto.link('supported_by', 'c2', 's2');
  onto.link('cites', 'a1', 'c1');
  onto.link('cites', 'a1', 'c2');
  onto.link('cites', 'a1', 'c3');
  onto.link('answers', 'a1', 'q1');
  onto.link('answers', 'a2', 'q1');
}

test('gnosis ontology registers the domain types, links, metrics and actions', () => {
  const d = new GnosisOntology().describe();
  assert.deepStrictEqual(d.objectTypes.map((t) => t.name).sort(), ['Answer', 'Claim', 'Concept', 'Document', 'Question', 'Source']);
  const links = Object.fromEntries(d.linkTypes.map((l) => [l.name, `${l.sourceType}->${l.targetType}`]));
  assert.strictEqual(links.supported_by, 'Claim->Source');
  assert.strictEqual(links.defines, 'Document->Concept');
  assert.strictEqual(links.cites, 'Answer->Claim');
  assert.strictEqual(links.related_to, 'Concept->Concept');
  assert.ok(d.metrics.some((m) => m.name === 'citation_coverage'));
  assert.ok(d.metrics.some((m) => m.name === 'answer_confidence'));
  assert.deepStrictEqual(d.actions.map((a) => a.name).sort(), ['flag_contradiction', 'link_concept', 'verify_claim']);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(d)), d, 'describe() is JSON-safe');
});

test('derived attributes and governed metrics are computed from links, not from caller input', () => {
  const onto = new GnosisOntology();
  seed(onto);
  const a1 = onto.store.getObject('Answer', 'a1');
  // c1 and c2 have sources, c3 does not -> 2/3; all unverified -> 0.5. Caller-supplied 1/1 ignored.
  assert.strictEqual(a1.citationCoverage, 2 / 3);
  assert.strictEqual(a1.confidence, 0.5);
  assert.strictEqual(onto.store.getObject('Answer', 'a2').citationCoverage, 0);
  assert.strictEqual(onto.store.getObject('Claim', 'c1').sourceCount, 1);
  assert.strictEqual(onto.store.getObject('Claim', 'c3').status, 'unverified');

  const [cov] = onto.store.aggregate('citation_coverage');
  assert.strictEqual(cov.count, 2);
  assert.ok(Math.abs(cov.value - (2 / 3 + 0) / 2) < 1e-12);
  assert.strictEqual(onto.store.aggregate('answer_confidence')[0].value, 0.25);
  assert.strictEqual(onto.store.aggregate('claim_verification_rate')[0].value, 0);

  assert.strictEqual(computeCitationCoverage([]), 0);
  assert.strictEqual(computeAnswerConfidence([{ status: 'supported' }, { status: 'refuted' }]), 0.5);
  assert.throws(() => onto.upsert('Claim', { id: 'cx', text: 't', status: 'true-ish' }), /status must be one of/);
  assert.throws(() => onto.link('supported_by', 's1', 'c1'), /does not exist/);
});

test('governed actions: verify_claim, link_concept, flag_contradiction with policy, pre-conditions, dry run and audit chain', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-domain-'));
  const auditFile = join(dir, 'audit.jsonl');
  try {
    const onto = new GnosisOntology({ auditLedger: auditFile });
    seed(onto);
    const now = new Date('2026-12-20T12:00:00Z');

    // Policy: viewers cannot verify; denial is audited.
    await assert.rejects(onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, viewer), /Policy denied/);
    // Pre-conditions: verdict enum and "supported needs a source".
    await assert.rejects(onto.runAction('verify_claim', 'c1', { verdict: 'maybe' }, reviewer), /verdict must be/);
    await assert.rejects(onto.runAction('verify_claim', 'c3', { verdict: 'supported' }, reviewer), /at least one supported_by source/);
    await assert.rejects(onto.runAction('verify_claim', 'nope', { verdict: 'supported' }, reviewer), /does not exist/);
    await assert.rejects(onto.runAction('verify_claim', 'c1', {}, reviewer), /Missing required parameter 'verdict'/);

    // Dry run: planned change returned, nothing stored.
    const dry = await onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, { ...reviewer, dryRun: true, now });
    assert.strictEqual(dry.dryRun, true);
    assert.strictEqual(dry.after.status, 'supported');
    assert.strictEqual(onto.store.getObject('Claim', 'c1').status, 'unverified');

    const v = await onto.runAction('verify_claim', 'c1', { verdict: 'supported' }, { ...reviewer, now });
    assert.strictEqual(v.object.status, 'supported');
    assert.strictEqual(v.object.verifiedBy, 'rev-1');
    assert.strictEqual(v.object.verifiedAt, '2026-12-20T12:00:00.000Z');
    assert.match(v.auditHash, /^[0-9a-f]{64}$/);
    await onto.runAction('verify_claim', 'c3', { verdict: 'refuted' }, reviewer);
    // a1 cites c1 (supported 1), c2 (unverified 0.5), c3 (refuted 0) -> 0.5; coverage unchanged.
    assert.strictEqual(onto.store.getObject('Answer', 'a1').confidence, 0.5);
    assert.ok(Math.abs(onto.store.aggregate('claim_verification_rate')[0].value - 1 / 3) < 1e-12);

    // link_concept creates the related_to link instance; dry run only plans it.
    const plan = await onto.runAction('link_concept', 'spf', { relatedConceptId: 'dmarc' }, { ...editor, dryRun: true });
    assert.deepStrictEqual(plan.plannedLinks, [['related_to', 'spf', 'dmarc']]);
    assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 0);
    const lc = await onto.runAction('link_concept', 'spf', { relatedConceptId: 'dmarc' }, editor);
    assert.deepStrictEqual(lc.object.relatedConceptIds, ['dmarc']);
    assert.deepStrictEqual(onto.store.neighbours('Concept', 'dmarc', { linkType: 'related_to' }).map((n) => n.id), ['spf']);
    await assert.rejects(onto.runAction('link_concept', 'dmarc', { relatedConceptId: 'spf' }, editor), /already related/);
    await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'spf' }, editor), /itself/);
    await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'dns' }, viewer), /Policy denied/);
    // Multi-hop: Document d2 -> spf -> dmarc
    const paths = onto.store.paths('Document', 'd1', 'Concept', 'dmarc', { maxDepth: 3 });
    assert.strictEqual(paths.length, 0, 'd1 only defines DNS');
    assert.ok(onto.store.paths('Document', 'd2', 'Concept', 'dmarc', { maxDepth: 1 }).length >= 1);

    // flag_contradiction: ABAC requires a signed-in user.
    await assert.rejects(onto.runAction('flag_contradiction', 'c2', { otherClaimId: 'c1', reason: 'x' }, {}), /Policy denied by custom ABAC/);
    await assert.rejects(onto.runAction('flag_contradiction', 'c2', { otherClaimId: 'c2', reason: 'x' }, viewer), /itself/);
    const fc = await onto.runAction('flag_contradiction', 'c2', { otherClaimId: 'c1', reason: '  conflicts with RFC  ' }, viewer);
    assert.strictEqual(fc.object.status, 'contested');
    assert.deepStrictEqual(fc.object.contradicts, ['c1']);
    assert.strictEqual(fc.object.flagReason, 'conflicts with RFC');
    // a1: c1 1 + c2 0.25 + c3 0 -> 1.25/3
    assert.ok(Math.abs(onto.store.getObject('Answer', 'a1').confidence - 1.25 / 3) < 1e-12);

    await onto.actions.flush();
    const entries = (await readFile(auditFile, 'utf8')).trim().split('\n').map((l) => JSON.parse(l));
    const kinds = entries.map((e) => `${e.type}:${e.action}`);
    assert.deepStrictEqual(kinds, [
      'ONTOLOGY_ACTION_DENIED:verify_claim',
      'ONTOLOGY_ACTION:verify_claim',
      'ONTOLOGY_ACTION:verify_claim',
      'ONTOLOGY_ACTION:link_concept',
      'ONTOLOGY_ACTION_DENIED:link_concept',
      'ONTOLOGY_ACTION_DENIED:flag_contradiction',
      'ONTOLOGY_ACTION:flag_contradiction'
    ]);
    assert.ok(!JSON.stringify(entries).includes('conflicts with RFC'), 'audit log holds digests, not content');
    const verdict = await verifyAudit(auditFile);
    assert.strictEqual(verdict.ok, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('lineage: impact of a Source reaches the governed metrics and the agent surface', () => {
  const onto = new GnosisOntology();
  const targets = new Set(onto.lineage.getImpact('Source').map((e) => e.target));
  for (const t of ['Claim.sourceCount', 'Answer.citationCoverage', 'Metric:citation_coverage', 'Consumer:ontology-api']) {
    assert.ok(targets.has(t), `Source impacts ${t}`);
  }
  assert.ok(!targets.has('Metric:answer_confidence'), 'sources do not feed confidence');
  const claimStatus = new Set(onto.lineage.getImpact('Claim.status').map((e) => e.target));
  assert.ok(claimStatus.has('Metric:answer_confidence'));
  assert.ok(claimStatus.has('Metric:claim_verification_rate'));
  assert.deepStrictEqual(onto.lineage.getUpstream('Metric:citation_coverage').map((e) => e.source), ['Answer.citationCoverage']);
});

test('gnosis ontology persists and reloads with links and derived metrics intact', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gnosis-onto-persist-'));
  const file = join(dir, 'ontology.json');
  try {
    const onto = new GnosisOntology();
    seed(onto);
    await onto.runAction('link_concept', 'spf', { relatedConceptId: 'dmarc' }, editor);
    await onto.save(file);
    if (process.platform !== 'win32') assert.strictEqual((await stat(file)).mode & 0o777, 0o600); // Windows has no POSIX mode bits

    const again = await new GnosisOntology().load(file);
    assert.deepStrictEqual(again.store.toJSON().objects, onto.store.toJSON().objects);
    assert.strictEqual(again.store.links.size, onto.store.links.size);
    assert.deepStrictEqual(again.store.aggregate('citation_coverage'), onto.store.aggregate('citation_coverage'));
    assert.deepStrictEqual(again.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).map((n) => n.id), ['dmarc']);
    // Missing file: empty ontology, no error.
    const empty = await new GnosisOntology().load(join(dir, 'missing.json'));
    assert.strictEqual(empty.store.links.size, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('flag_contradiction keeps a reviewer refutation but contests other claims', async () => {
  const onto = new GnosisOntology();
  seed(onto);
  await onto.runAction('verify_claim', 'c3', { verdict: 'refuted' }, reviewer);
  await onto.runAction('flag_contradiction', 'c3', { otherClaimId: 'c1', reason: 'conflicts' }, viewer);
  assert.strictEqual(onto.store.getObject('Claim', 'c3').status, 'refuted');
  assert.deepStrictEqual(onto.store.getObject('Claim', 'c3').contradicts, ['c1']);
  await onto.runAction('flag_contradiction', 'c1', { otherClaimId: 'c3', reason: 'conflicts' }, viewer);
  assert.strictEqual(onto.store.getObject('Claim', 'c1').status, 'contested');
});
