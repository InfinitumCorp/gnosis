import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProviders, validateEntry } from '../src/ai/providers.js';
import { activeProviders, aiChat, resetRouterState, coolMs } from '../src/ai/router.js';
import { toAnthropic, fromAnthropic } from '../src/ai/adapters.js';
import { resetGoogleState } from '../src/ai/google.js';

const res = (status, body, headers = {}) => ({ ok: status < 300, status, headers: { get: (h) => headers[h.toLowerCase()] }, json: async () => body, text: async () => typeof body === 'string' ? body : JSON.stringify(body) });
const MISTRAL = { name: 'mistral', kind: 'openai', baseUrl: 'https://api.mistral.ai/v1/', apiKeyEnv: 'MISTRAL_API_KEY', smart: ['mistral-large-latest'], fast: ['mistral-small-latest'], priority: 20 };
const CLAUDE = { name: 'claude', kind: 'anthropic', baseUrl: 'https://api.anthropic.com/v1', apiKeyEnv: 'ANTHROPIC_API_KEY', smart: ['m-big'], fast: 'auto', priority: 30 };
const mk = (...e) => ({ AI_PROVIDERS_JSON: JSON.stringify(e), MISTRAL_API_KEY: 'k1', ANTHROPIC_API_KEY: 'k2' });
const quiet = (fn) => { const w = console.warn; console.warn = () => {}; return Promise.resolve(fn()).finally(() => { console.warn = w; }); };

test('parse and validate entries', () => {
  const { providers, warnings } = loadProviders(mk(MISTRAL, CLAUDE));
  assert.equal(warnings.length, 0);
  assert.deepEqual(providers.map((p) => p.name), ['mistral', 'claude']);
  assert.equal(providers[0].baseUrl, 'https://api.mistral.ai/v1');
  assert.equal(providers[1].fast, 'auto');
  assert.throws(() => validateEntry({ ...MISTRAL, kind: 'cohere' }), /kind/);
  assert.throws(() => validateEntry({ ...MISTRAL, baseUrl: 'ftp://x' }), /baseUrl/);
  assert.equal(loadProviders({ AI_PROVIDERS_JSON: '{nope' }).warnings.length, 1);
  const f = loadProviders({ AI_PROVIDERS_FILE: 'p.json', MISTRAL_API_KEY: 'k' }, () => JSON.stringify([MISTRAL]));
  assert.equal(f.providers.length, 1);
});

test('literal keys are rejected, never echoed, and bad entries are skipped', () => {
  const secret = 'sk-live-SECRET123';
  const bad = [{ ...MISTRAL, apiKey: secret }, { ...MISTRAL, name: 'b', apiKeyEnv: secret }, { ...MISTRAL, name: 'c', headers: { Authorization: `Bearer ${secret}` } },
    { ...MISTRAL, name: 'd', baseUrl: `https://x.com/v1?api_key=${secret}` }];
  for (const e of bad) assert.throws(() => validateEntry(e), (err) => !err.message.includes(secret));
  const { providers, warnings } = loadProviders(mk(...bad, MISTRAL));
  assert.deepEqual(providers.map((p) => p.name), ['mistral']);
  assert.equal(warnings.length, 4);
  assert.ok(!warnings.join().includes(secret));
  assert.equal(loadProviders({ AI_PROVIDERS_JSON: JSON.stringify([MISTRAL]) }).providers.length, 0); // env var unset => skipped
  // Credentials under other names are refused too; ordinary vendor headers are kept.
  for (const h of ['X-Auth-Token', 'x-api-secret', 'Cookie', 'X-Goog-Api-Key', 'api_key']) assert.throws(() => validateEntry({ ...MISTRAL, headers: { [h]: secret } }), /secret header/);
  for (const k of ['api-key', 'accessToken', 'client_secret']) assert.throws(() => validateEntry({ ...MISTRAL, [k]: secret }), /literal key/);
  assert.throws(() => validateEntry({ ...MISTRAL, baseUrl: `https://x.com/v1?access_token=${secret}` }), /credentials/);
  for (const v of ['Bearer abc.def', 'sk-ant-0123456789abcdef', 'AIzaSyD0123456789', 'gsk_0123456789abcdef']) assert.throws(() => validateEntry({ ...MISTRAL, headers: { 'X-Org': v } }), /looks like it holds a key/);
  const ok = validateEntry({ ...MISTRAL, headers: { 'HTTP-Referer': 'https://a.b', 'X-Title': 'g', 'anthropic-version': '2023-06-01', 'OpenAI-Organization': 'org' } });
  assert.equal(Object.keys(ok.headers).length, 4);
});

test('priority ordering: Google (10) first, AI_PROVIDER_ORDER overrides', async () => {
  const e = { ...mk(MISTRAL, { ...CLAUDE, priority: 5 }), GEMINI_API_KEY: 'g' };
  assert.deepEqual(activeProviders(e).map((p) => p.name), ['claude', 'google', 'mistral']);
  assert.deepEqual(activeProviders({ ...e, AI_PROVIDER_ORDER: 'mistral,google' }).map((p) => p.name).slice(0, 2), ['mistral', 'google']);
  assert.deepEqual(activeProviders({ ...mk(MISTRAL), GEMINI_API_KEY: 'g' }).map((p) => p.name), ['google', 'mistral']);
});

test('openai adapter sends bearer key and parses reply', async () => {
  resetRouterState();
  let seen;
  const f = async (url, o) => { seen = { url, o, body: JSON.parse(o.body) }; return res(200, { choices: [{ message: { content: 'hello' } }] }); };
  const r = await aiChat([{ role: 'user', content: 'x' }], { env: mk(MISTRAL), fetchImpl: f, tier: 'fast', stream: true });
  assert.equal(r.text, 'hello'); assert.equal(r.provider, 'mistral');
  assert.equal(seen.url, 'https://api.mistral.ai/v1/chat/completions');
  assert.equal(seen.body.model, 'mistral-small-latest');
  assert.equal(seen.body.stream, undefined);
  assert.equal(seen.o.headers.authorization, 'Bearer k1');
});

test('anthropic adapter maps messages, tools and replies', async () => {
  resetRouterState();
  const tools = [{ type: 'function', function: { name: 'lookup', description: 'd', parameters: { type: 'object', properties: { q: { type: 'string' } } } } }];
  const b = toAnthropic([{ role: 'system', content: 'sys' }, { role: 'user', content: 'hi' },
    { role: 'assistant', content: '', tool_calls: [{ id: 't1', function: { name: 'lookup', arguments: '{"q":"a"}' } }] }, { role: 'tool', tool_call_id: 't1', content: 'ok' }], { tools, max_tokens: 50 });
  assert.equal(b.system, 'sys'); assert.equal(b.max_tokens, 50);
  assert.deepEqual(b.messages[1].content[0], { type: 'tool_use', id: 't1', name: 'lookup', input: { q: 'a' } });
  assert.equal(b.messages[2].content[0].type, 'tool_result');
  assert.equal(b.tools[0].input_schema.type, 'object');
  const out = fromAnthropic({ content: [{ type: 'text', text: 'a' }, { type: 'tool_use', id: 't2', name: 'lookup', input: { q: 'z' } }] });
  assert.equal(out.text, 'a'); assert.equal(out.tool_calls[0].function.arguments, '{"q":"z"}');
  let seen;
  const f = async (url, o) => { seen = { url, o }; return res(200, { content: [{ type: 'text', text: 'yo' }] }); };
  const r = await aiChat([{ role: 'user', content: 'x' }], { env: mk(CLAUDE), fetchImpl: f });
  assert.equal(r.text, 'yo'); assert.equal(seen.url, 'https://api.anthropic.com/v1/messages');
  assert.equal(seen.o.headers['x-api-key'], 'k2'); assert.equal(seen.o.headers['anthropic-version'], '2023-06-01');
});

test('"auto" discovers models from GET /models', async () => {
  resetRouterState();
  const used = [];
  const f = async (url, o) => url.endsWith('/models') ? res(200, { data: [{ id: 'big-2' }, { id: 'tiny-mini' }, { id: 'x-embed' }] }) : (used.push(JSON.parse(o.body).model), res(200, { choices: [{ message: { content: 'ok' } }] }));
  await aiChat([], { env: mk({ ...MISTRAL, smart: 'auto', fast: 'auto' }), fetchImpl: f, tier: 'fast' });
  assert.deepEqual(used, ['tiny-mini']);
});

test('failover from a custom provider to the next one, and to Google', async () => {
  resetRouterState(); resetGoogleState();
  const calls = [];
  const f = async (url, o) => {
    calls.push(url);
    if (url.includes('mistral')) return res(503, 'high demand');
    if (url.includes('anthropic')) return res(200, { content: [{ type: 'text', text: 'from claude' }] });
    return res(200, { choices: [{ message: { content: 'from google' } }] });
  };
  let r = await aiChat([{ role: 'user', content: 'x' }], { env: mk(MISTRAL, CLAUDE), fetchImpl: f });
  assert.equal(r.provider, 'claude'); assert.equal(r.text, 'from claude');
  resetRouterState();
  r = await aiChat([], { env: { ...mk({ ...MISTRAL, priority: 5 }), GEMINI_API_KEY: 'g', GEMINI_MODELS_JSON: '["gemini-flash-latest"]' }, fetchImpl: async (u, o) => u.includes('mistral') ? res(500, 'x') : u.endsWith('/models?pageSize=200') ? res(500, 'x') : f(u, o) });
  assert.equal(r.provider, 'google');
  await assert.rejects(aiChat([], { env: mk(MISTRAL), fetchImpl: async () => res(500, 'x') }));
  await assert.rejects(aiChat([], { env: {} }), (e) => e.code === 'NO_KEY');
});

test('cool-down: zero-quota 429 skips that model for 24 h', async () => {
  resetRouterState();
  let n = 0;
  const f = async () => (n++, res(429, 'insufficient_quota'));
  await quiet(() => assert.rejects(aiChat([], { env: mk(MISTRAL), fetchImpl: f })));
  await assert.rejects(aiChat([], { env: mk(MISTRAL), fetchImpl: f }), /no usable models/);
  assert.equal(n, 1);
});

test('cool-down: Retry-After is honoured but bounded to 24 h; junk falls back to the default', () => {
  assert.equal(coolMs(429, '', '30'), 30000);
  assert.equal(coolMs(429, '', '999999999'), 24 * 3600 * 1000);
  assert.equal(coolMs(429, '', '-5'), 60000);
  assert.equal(coolMs(429, '', 'Wed, 21 Oct 2026 07:28:00 GMT'), 60000);
  assert.equal(coolMs(404, '', null), 300000);
  assert.equal(coolMs(503, '', '9999'), 60000);
  assert.equal(coolMs(429, 'insufficient_quota', '5'), 24 * 3600 * 1000);
});

test('adapters: auth headers, request shapes, OpenAI parsing and /models ranking', async () => {
  const { authHeaders, buildRequest, fromOpenAI, parseResponse, rankDiscovered } = await import('../src/ai/adapters.js');
  const oa = { kind: 'openai', baseUrl: 'https://x.test/v1', headers: { 'X-Title': 'g' } };
  const an = { kind: 'anthropic', baseUrl: 'https://a.test/v1', headers: {} };
  assert.deepEqual(authHeaders(oa, 'k'), { 'content-type': 'application/json', 'X-Title': 'g', authorization: 'Bearer k' });
  assert.equal(authHeaders(an, 'k')['x-api-key'], 'k');
  assert.equal(authHeaders(an, 'k')['anthropic-version'], '2023-06-01');
  assert.equal(authHeaders(an, 'k').authorization, undefined);
  assert.equal(authHeaders(oa, '').authorization, undefined); // keyless local server
  const msgs = [{ role: 'system', content: 's' }, { role: 'user', content: 'u' }];
  const o = buildRequest(oa, 'm1', msgs, { max_tokens: 9, stream: true });
  assert.equal(o.url, 'https://x.test/v1/chat/completions');
  assert.deepEqual(o.body, { model: 'm1', messages: msgs, max_tokens: 9 }); // stream is dropped
  const a = buildRequest(an, 'm2', msgs, { max_tokens: 9 });
  assert.equal(a.url, 'https://a.test/v1/messages');
  assert.equal(a.body.system, 's'); assert.equal(a.body.max_tokens, 9); assert.equal(a.body.messages.length, 1);
  assert.deepEqual(fromOpenAI({ choices: [{ message: { content: 'hi' } }] }), { text: 'hi', tool_calls: [] });
  assert.deepEqual(fromOpenAI({ choices: [{ message: { content: [{ type: 'text' }] } }] }), { text: '', tool_calls: [] });
  assert.deepEqual(fromOpenAI(null), { text: '', tool_calls: [] });
  assert.equal(parseResponse(an, { content: [{ type: 'text', text: 'x' }] }).text, 'x');
  const r = rankDiscovered({ data: [{ id: 'model-7b' }, { id: 'big-2' }, { id: 'big-10' }, { id: 'text-embed-3' }, { id: 'whisper-1' }] });
  assert.deepEqual(r.smart, ['big-10', 'big-2', 'model-7b']);
  assert.deepEqual(r.fast, ['model-7b', 'big-10', 'big-2']);
  assert.equal(rankDiscovered({ models: [{ name: 'models/x-embed' }] }), null);
  assert.equal(rankDiscovered({}), null);
});

test('AI summary deadline: default 30 s, capped at 90 s, junk ignored', async () => {
  const { summaryDeadlineMs } = await import('../src/ai/summary.js');
  assert.equal(summaryDeadlineMs({}), 30000);
  assert.equal(summaryDeadlineMs({ GNOSIS_AI_SUMMARY_MS: '5000' }), 5000);
  assert.equal(summaryDeadlineMs({ GNOSIS_AI_SUMMARY_MS: '999999' }), 90000);
  for (const v of ['0', '-5', 'abc', '']) assert.equal(summaryDeadlineMs({ GNOSIS_AI_SUMMARY_MS: v }), 30000);
});

test('a gemini provider entry with a smart/fast list uses exactly those models', async () => {
  resetRouterState(); resetGoogleState();
  const sent = [];
  const f = async (url, o) => {
    if (url.includes('/models?')) return res(200, { models: [{ name: 'models/gemini-9-flash', supportedGenerationMethods: ['generateContent'] }] });
    const body = JSON.parse(o.body);
    sent.push(body.model);
    assert.equal(body.models, undefined); // the option is not sent to the API
    return body.model === 'my-pick-2' ? res(200, { choices: [{ message: { content: 'ok' } }] }) : res(503, 'busy');
  };
  const env = { AI_PROVIDERS_JSON: JSON.stringify([{ name: 'gem', kind: 'gemini', apiKeyEnv: 'GEM_KEY', fast: ['my-pick-1', 'my-pick-2'], smart: 'auto' }]), GEM_KEY: 'k' };
  const r = await aiChat([{ role: 'user', content: 'x' }], { tier: 'fast', env, fetchImpl: f });
  assert.equal(r.text, 'ok'); assert.equal(r.model, 'my-pick-2');
  assert.deepEqual(sent, ['my-pick-1', 'my-pick-2']);
  // "auto" keeps Google's own ranking from the model list.
  sent.length = 0;
  await assert.rejects(aiChat([{ role: 'user', content: 'x' }], { tier: 'smart', env, fetchImpl: f }));
  assert.deepEqual(sent, ['gemini-9-flash']);
});
