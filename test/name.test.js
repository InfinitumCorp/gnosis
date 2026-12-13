import test from 'node:test';
import assert from 'node:assert/strict';
import { cleanName, MAX_NAME_CHARS } from '../src/scan/util.js';
import { summaryPrompt } from '../src/ai/summary.js';

test('cleanName collapses whitespace and handles missing input', () => {
  assert.equal(cleanName('  Acme \t\r\n  Corp  '), 'Acme Corp');
  for (const v of [undefined, null, '', '   ']) assert.equal(cleanName(v), '');
});

test('cleanName removes control characters and bidirectional overrides', () => {
  assert.equal(cleanName('Ac\u0000me\u001b[31m ‮proC⁩‏'), 'Acme[31m proC');
  assert.equal(cleanName('Acme \u0007 Corp'), 'Acme Corp');
});

test('cleanName keeps non-Latin names and joiners', () => {
  for (const v of ['Газпром', 'می‌خواهم', '👩‍💻 Labs']) assert.equal(cleanName(v), v);
});

test('cleanName never splits a surrogate pair at the length limit', () => {
  const out = cleanName(`${'a'.repeat(MAX_NAME_CHARS - 1)}😀tail`);
  assert.equal(out, `${'a'.repeat(MAX_NAME_CHARS - 1)}😀`);
  assert.doesNotThrow(() => encodeURIComponent(out));
  assert.doesNotThrow(() => encodeURIComponent(cleanName('lone \ud83d half')));
});

test('clipped finding text in the AI prompt stays well-formed', () => {
  const detail = `${'a'.repeat(299)}😀`;
  const [, user] = summaryPrompt({ domain: 'example.com', sections: { web: { findings: [{ status: 'fail', title: 't', detail }] } } });
  assert.equal(user.content.isWellFormed(), true);
});
