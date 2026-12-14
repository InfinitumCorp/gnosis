import test from 'node:test';
import assert from 'node:assert/strict';
import { aiChat, resetRouterState } from '../src/ai/router.js';
import { googleChat, resetGoogleState } from '../src/ai/google.js';
import { aiSummary } from '../src/ai/summary.js';

// A 200 reply can carry no answer: a reasoning model may spend all of max_tokens before writing one.
const ok = (body) => ({ ok: true, status: 200, headers: { get: () => undefined }, json: async () => body, text: async () => JSON.stringify(body) });
const chat = (content, extra = {}) => ok({ choices: [{ message: { content, ...extra } }] });
const provider = (name, models, priority) => ({ name, kind: 'openai', baseUrl: `https://${name}.invalid/v1`, smart: models, fast: models, priority });
const envFor = (...p) => ({ AI_PROVIDERS_JSON: JSON.stringify(p) });
const byModel = (answers, asked) => async (url, o) => { const { model } = JSON.parse(o.body); asked.push(model); return answers[model](); };

test('an empty answer moves on to the next model and provider', async () => {
  resetRouterState();
  const asked = [];
  const env = envFor(provider('one', ['blank', 'spaces'], 20), provider('two', ['good'], 30));
  const f = byModel({ blank: () => chat(''), spaces: () => chat(' \n '), good: () => chat('Fix DMARC.') }, asked);
  const r = await aiChat([{ role: 'user', content: 'x' }], { env, fetchImpl: f });
  assert.equal(r.text, 'Fix DMARC.');
  assert.equal(r.provider, 'two');
  assert.deepEqual(asked, ['blank', 'spaces', 'good']);
});

test('a reply that is only a tool call is an answer, and an empty one does not bench the model', async () => {
  resetRouterState();
  const asked = [];
  const env = envFor(provider('one', ['tools'], 20));
  const call = { id: 't1', type: 'function', function: { name: 'lookup', arguments: '{}' } };
  let n = 0;
  const f = byModel({ tools: () => (n++ ? chat(null, { tool_calls: [call] }) : chat('')) }, asked);
  await assert.rejects(aiChat([], { env, fetchImpl: f }), /empty answer/);
  const r = await aiChat([], { env, fetchImpl: f });
  assert.deepEqual(r.tool_calls, [call]);
  assert.equal(asked.length, 2);
});

test('Google: an empty or cut-off reasoning reply tries the next model', async () => {
  resetGoogleState();
  const asked = [];
  const f = byModel({
    blank: () => chat(''),
    cut: () => chat('<thought>The user wants a summary. First I will'),
    second: () => chat('<think>a</think><think>and then'),
    good: () => chat('<thought>ok</thought>Fix DMARC.'),
  }, asked);
  const r = await googleChat([], { env: { GEMINI_API_KEY: 'g' }, fetchImpl: f, models: ['blank', 'cut', 'second', 'good'] });
  assert.equal(r.text, 'Fix DMARC.');
  assert.equal(r.model, 'good');
  assert.deepEqual(asked, ['blank', 'cut', 'second', 'good']);
});

test('an unfinished reasoning block is never published as the summary', async () => {
  resetRouterState();
  const env = envFor(provider('one', ['cut'], 20));
  const f = byModel({ cut: () => chat('<think>Grade is F, so I should say') }, []);
  const scan = { domain: 'example.com', overall: { grade: 'F' }, sections: {} };
  assert.equal(await aiSummary(scan, { env, fetchImpl: f }), null);
});
