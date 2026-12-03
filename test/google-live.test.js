import test from 'node:test';
import assert from 'node:assert/strict';
import { rankModels, googleChat, resetGoogleState, stripThought, createThoughtStripper, candidates } from '../src/ai/google.js';

const M = (n) => ({ name: `models/${n}`, supportedGenerationMethods: ['generateContent'] });
const NAMES = ['gemini-4-hydrogen', 'gemini-4-argon', 'gemini-flash-latest', 'gemini-3.8-flash', 'gemini-pro-latest', 'gemini-3.1-pro-preview',
  'gemma-4-31b-it', 'gemma-4-26b-a4b-it', 'gemini-3.5-flash-lite', 'gemini-flash-lite-latest'];
const BAD = ['gemini-3-flash-tts', 'gemini-3-pro-image-preview', 'nano-banana-pro', 'lyria-3', 'gemini-omni-flash', 'gemini-3-transcribe', 'gemini-robotics-er',
  'gemini-3-computer-use', 'antigravity-x', 'deep-research-pro', 'gemini-3-pro-customtools', 'gemini-embedding-001', 'gemini-3-flash-live', 'gemini-3-audio'];
const LIST = { models: [...NAMES, ...BAD].map(M) };
const env = { GEMINI_API_KEY: 'k' };
const res = (status, body, headers = {}) => ({ ok: status < 300, status, headers: { get: (h) => headers[h.toLowerCase()] }, json: async () => body, text: async () => typeof body === 'string' ? body : JSON.stringify(body) });
const ok = (t) => res(200, { choices: [{ message: { content: t } }] });

test('filter drops every non-chat model family', () => {
  const r = rankModels(LIST.models);
  for (const id of BAD) assert.ok(![...r.smart, ...r.fast].includes(id), id);
});

test('smart (best) order', () => {
  const s = rankModels(LIST.models).smart;
  assert.deepEqual(s.slice(0, 2), ['gemini-4-hydrogen', 'gemini-4-argon'].sort((a, b) => a.localeCompare(b)));
  const at = (id) => s.indexOf(id);
  assert.ok(at('gemini-4-argon') < at('gemini-3.8-flash'));
  assert.ok(at('gemini-3.8-flash') < at('gemini-3.1-pro-preview'));
  assert.ok(at('gemini-pro-latest') < at('gemma-4-31b-it'));
  assert.ok(at('gemma-4-31b-it') < at('gemini-3.5-flash-lite'));
  assert.ok(at('gemini-3.5-flash-lite') < at('gemma-4-26b-a4b-it'));
});

test('fast (auto) order', () => {
  const f = rankModels(LIST.models).fast;
  assert.deepEqual(f.slice(0, 4), ['gemini-3.5-flash-lite', 'gemini-flash-lite-latest', 'gemma-4-26b-a4b-it', 'gemma-4-31b-it']);
  assert.ok(f.indexOf('gemma-4-31b-it') < f.indexOf('gemini-3.8-flash'));
});

test('zero-quota 429 cools the model for 24 h', async () => {
  resetGoogleState();
  const f = async (url, o) => {
    if (url.includes('/models')) return res(200, LIST);
    const m = JSON.parse(o.body).model;
    return m === 'gemini-4-argon' ? res(429, 'Quota exceeded, limit: 0, check your plan and billing') : ok('fine');
  };
  const r = await googleChat([], { env, fetchImpl: f });
  assert.notEqual(r.model, 'gemini-4-argon');
  const realNow = Date.now;
  Date.now = () => realNow() + 23 * 3600 * 1000;
  assert.ok(!(await candidates('smart', env, f)).includes('gemini-4-argon'));
  Date.now = () => realNow() + 25 * 3600 * 1000;
  assert.ok((await candidates('smart', env, f)).includes('gemini-4-argon'));
  Date.now = realNow;
});

test('503 fails over and cools only about a minute', async () => {
  resetGoogleState();
  const used = [];
  const f = async (url, o) => {
    if (url.includes('/models')) return res(200, LIST);
    used.push(JSON.parse(o.body).model);
    return used.length === 1 ? res(503, 'high demand') : ok('next');
  };
  assert.equal((await googleChat([], { env, fetchImpl: f })).text, 'next');
  const realNow = Date.now;
  Date.now = () => realNow() + 61 * 1000;
  assert.ok((await candidates('smart', env, f)).includes(used[0]));
  Date.now = realNow;
});

test('Gemma <thought> blocks are stripped (plain and streaming)', async () => {
  assert.equal(stripThought('<thought>plan\nmore</thought>\nAnswer'), 'Answer');
  assert.equal(stripThought('<think>x</think> <thought>y</thought>Hi'), 'Hi');
  assert.equal(stripThought('Hi <thought>keep</thought>'), 'Hi <thought>keep</thought>');
  const s = createThoughtStripper();
  const out = ['<tho', 'ught>reason', 'ing</thou', 'ght>\nHel', 'lo'].map((c) => s.push(c)).join('') + s.end();
  assert.equal(out, 'Hello');
  const p = createThoughtStripper();
  assert.equal(p.push('Plain '), 'Plain ');
  assert.equal(p.push('text'), 'text');
  resetGoogleState();
  const f = async (url) => url.includes('/models') ? res(200, LIST) : ok('<thought>t</thought>Final');
  assert.equal((await googleChat([], { env, fetchImpl: f })).text, 'Final');
});
