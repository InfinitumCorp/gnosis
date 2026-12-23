import test from 'node:test';
import assert from 'node:assert';
import { GnosisOntology } from '../src/ontology/gnosis.js';

const editor = { user: { id: 'ed-1', roles: ['editor'] } };
const viewer = { user: { id: 'v-1', roles: ['viewer'] } };

function seeded() {
  const onto = new GnosisOntology();
  onto.upsert('Concept', { id: 'spf', name: 'SPF', definition: 'Sender Policy Framework' });
  onto.upsert('Concept', { id: 'dkim', name: 'DKIM', definition: 'DomainKeys Identified Mail' });
  return onto;
}

test('link_concept refuses a self-link', async () => {
  const onto = seeded();
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'spf' }, editor), /itself/);
  assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 0);
});

test('link_concept refuses a duplicate link and keeps exactly one edge', async () => {
  const onto = seeded();
  await onto.runAction('link_concept', 'spf', { relatedConceptId: 'dkim' }, editor);
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'dkim' }, editor), /already related/);
  assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 1);
});

test('link_concept is denied to viewers', async () => {
  const onto = seeded();
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'dkim' }, viewer));
  assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 0);
});

test('link_concept dry run still enforces preconditions and policy, and writes nothing', async () => {
  const onto = seeded();
  const dry = { ...editor, dryRun: true };
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'spf' }, dry), /itself/);
  await assert.rejects(onto.runAction('link_concept', 'spf', { relatedConceptId: 'dkim' }, { ...viewer, dryRun: true }));
  const plan = await onto.runAction('link_concept', 'spf', { relatedConceptId: 'dkim' }, dry);
  assert.strictEqual(plan.dryRun, true);
  assert.strictEqual(onto.store.neighbours('Concept', 'spf', { linkType: 'related_to' }).length, 0);
});
