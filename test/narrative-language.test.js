import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanNarrative } from '../src/scan/narrative.js';

// GDELT stubbed: artlist answers with the given articles, the timelines are empty.
async function narrativeOf(org, articles) {
  const realFetch = globalThis.fetch;
  const gap = process.env.GNOSIS_GDELT_GAP_MS;
  process.env.GNOSIS_GDELT_GAP_MS = '0';
  globalThis.fetch = async (url) => new Response(JSON.stringify(
    new URL(url).searchParams.get('mode') === 'artlist' ? { articles } : { timeline: [{ data: [] }] }));
  try {
    const { findings, facts } = await scanNarrative('example.com', org);
    return { risk: findings.find((f) => f.id === 'nar.risk'), facts };
  } finally {
    globalThis.fetch = realFetch;
    if (gap === undefined) delete process.env.GNOSIS_GDELT_GAP_MS; else process.env.GNOSIS_GDELT_GAP_MS = gap;
  }
}

const many = (n, language, title) => Array.from({ length: n }, (_, i) => ({ title: `${title} ${i}`, url: `https://news.example.org/${language}/${i}`, language }));

test('headlines in a language the risk terms cannot read are not a clean pass', async () => {
  const { risk, facts } = await narrativeOf('Only Russian Co', many(8, 'Russian', 'Компания обвиняется в мошенничестве'));
  assert.equal(risk.status, 'info');
  assert.equal(risk.weight, 0);
  assert.match(risk.detail, /English/);
  assert.equal(facts.riskShare, null);
});

test('other-language headlines do not dilute the share of risky English ones', async () => {
  const { risk, facts } = await narrativeOf('Mixed Co', [
    ...many(3, 'English', 'Mixed Co faces fraud probe'),
    ...many(3, 'English', 'Mixed Co opens office'),
    ...many(30, 'German', 'Mixed Co eröffnet Büro'),
  ]);
  assert.equal(risk.status, 'fail');
  assert.match(risk.detail, /50% of recent English headlines/);
  assert.match(risk.detail, /30 headline\(s\) in other languages were not checked/);
  assert.equal(facts.riskShare, 0.5);
});

test('too few English headlines among many others are not judged', async () => {
  const { risk, facts } = await narrativeOf('Mostly German Co', [
    ...many(4, 'English', 'Mostly German Co opens office'),
    ...many(20, 'German', 'Betrugsverdacht'),
  ]);
  assert.equal(risk.status, 'info');
  assert.match(risk.detail, /4 of 24/);
  assert.equal(facts.riskShare, null);
});

test('English-only coverage reads as before', async () => {
  const { risk, facts } = await narrativeOf('English Co', many(6, 'English', 'English Co opens office'));
  assert.equal(risk.status, 'pass');
  assert.equal(risk.detail, 'Few recent headlines carry risk language.');
  assert.equal(facts.riskShare, 0);
});
