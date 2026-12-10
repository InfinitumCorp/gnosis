import test from 'node:test';
import assert from 'node:assert/strict';
import { rankModels, googleChat, googleAvailable, resetGoogleState } from '../src/ai/google.js';
import { aiSummary } from '../src/ai/summary.js';

const M = (n) => ({ name: `models/${n}`, supportedGenerationMethods: ['generateContent'] });
const LIST = { models: [M('gemini-2.5-pro'), M('gemini-3-pro-preview'), M('gemini-2.5-flash'), M('gemini-2.5-flash-lite'), M('gemini-embedding-001'), M('gemini-2.5-flash-preview-tts'), M('gemma-3-27b-it'), { name: 'models/x', supportedGenerationMethods: ['embedContent'] }] };
const env = { GEMINI_API_KEY: 'k' };
const res = (status, body, headers = {}) => ({ ok: status < 300, status, headers: { get: (h) => headers[h.toLowerCase()] }, json: async () => body, text: async () => typeof body === 'string' ? body : JSON.stringify(body) });
const ok = (t) => res(200, { choices: [{ message: { content: t } }] });

test('rankModels tiers, drops non-text models', () => {
  const r = rankModels(LIST.models);
  assert.equal(r.smart[0], 'gemini-2.5-flash');
  assert.ok(r.smart.indexOf('gemini-2.5-pro') < r.smart.indexOf('gemma-3-27b-it'));
  assert.equal(r.fast[0], 'gemini-2.5-flash-lite');
  assert.ok(![...r.smart, ...r.fast].some((m) => /embed|tts/.test(m)));
  assert.ok(r.smart.includes('gemma-3-27b-it'));
});

test('no key = provider absent', async () => {
  assert.equal(googleAvailable({}), false);
  assert.equal(await aiSummary({ domain: 'a.com', sections: {} }, { env: {} }), null);
});

test('fails over on 429 to next model', async () => {
  resetGoogleState();
  const used = [];
  const f = async (url, o) => {
    if (url.includes('/models')) return res(200, LIST);
    const m = JSON.parse(o.body).model; used.push(m);
    return used.length === 1 ? res(429, 'RESOURCE_EXHAUSTED', { 'retry-after': '30' }) : ok('hi');
  };
  const r = await googleChat([{ role: 'user', content: 'x' }], { env, fetchImpl: f });
  assert.equal(r.text, 'hi');
  assert.equal(used.length, 2);
  assert.notEqual(used[0], used[1]);
});

test('a 408 (request timeout) fails over to the next model, like the router', async () => {
  resetGoogleState();
  const used = [];
  const f = async (url, o) => {
    if (url.includes('/models')) return res(200, LIST);
    used.push(JSON.parse(o.body).model);
    return used.length === 1 ? res(408, 'timeout') : ok('hi');
  };
  const r = await googleChat([{ role: 'user', content: 'x' }], { env, fetchImpl: f });
  assert.equal(r.text, 'hi');
  assert.equal(used.length, 2);
});

test('a huge Retry-After benches a model for at most a day', async () => {
  resetGoogleState();
  const used = [];
  const f = async (url, o) => {
    if (url.includes('/models')) return res(200, LIST);
    used.push(JSON.parse(o.body).model);
    return used.length === 1 ? res(429, 'RESOURCE_EXHAUSTED', { 'retry-after': '99999999' }) : ok('hi');
  };
  await googleChat([{ role: 'user', content: 'x' }], { env, fetchImpl: f });
  const { candidates } = await import('../src/ai/google.js');
  assert.ok(!(await candidates('smart', env, f)).includes(used[0]));
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 25 * 3600 * 1000;
    assert.ok((await candidates('smart', env, f)).includes(used[0]));
  } finally { Date.now = realNow; }
});

test('geo-block is a failover error and cools Google for the hour', async () => {
  resetGoogleState();
  let calls = 0;
  const f = async (url) => { if (url.includes('/models')) return res(200, LIST); calls++; return res(400, 'User location is not supported for the API use.'); };
  await assert.rejects(googleChat([], { env, fetchImpl: f }), (e) => e.code === 'GEO');
  await assert.rejects(googleChat([], { env, fetchImpl: f }), (e) => e.code === 'GEO');
  assert.equal(calls, 1);
  assert.equal(await aiSummary({ domain: 'a.com', sections: {} }, { env, fetchImpl: f }), null);
});

test('static fallback when model list fails', async () => {
  resetGoogleState();
  const used = [];
  const f = async (url, o) => { if (url.includes('/models')) return res(500, 'x'); used.push(JSON.parse(o.body).model); return ok('ok'); };
  await googleChat([], { env, fetchImpl: f });
  assert.equal(used[0], 'gemini-flash-latest');
});

test('aiSummary gives up at its deadline instead of holding the scan', async () => {
  resetGoogleState();
  const hang = (url, o) => url.includes('/models') ? Promise.resolve(res(200, LIST))
    : new Promise((_, reject) => o.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  const t0 = Date.now();
  assert.equal(await aiSummary({ domain: 'a.com', sections: {} }, { env, fetchImpl: hang, deadlineMs: 150 }), null);
  assert.ok(Date.now() - t0 < 2000);
  resetGoogleState();
  const fast = async (url) => url.includes('/models') ? res(200, LIST) : ok('Summary.');
  const r = await aiSummary({ domain: 'a.com', sections: {} }, { env, fetchImpl: fast, deadlineMs: 5000 });
  assert.equal(r.text, 'Summary.');
});
