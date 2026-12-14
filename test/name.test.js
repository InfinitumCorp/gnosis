import test from 'node:test';
import assert from 'node:assert/strict';
import { cleanName, MAX_NAME_CHARS } from '../src/scan/util.js';
import { summaryPrompt } from '../src/ai/summary.js';
import { terminalText } from '../src/cli-report.js';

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

test('cleanName and the CLI report neutralize every bidirectional control, marks included', () => {
  const controls = Array.from({ length: 0x10000 }, (_, i) => String.fromCharCode(i)).filter((c) => /\p{Bidi_Control}/u.test(c));
  assert.equal(controls.length, 12); // U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069
  for (const c of controls) {
    const hex = `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`;
    assert.equal(cleanName(`Ac${c}me`), 'Acme', hex);
    assert.equal(terminalText(`Ac${c}me`), `Ac${hex}me`);
    assert.equal(terminalText(`Ac${c}me`, { multiline: true }), `Ac${hex}me`);
  }
});
