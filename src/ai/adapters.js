// Adapters map the repo's one neutral format (OpenAI-style chat messages, tools, tool_calls) to each provider kind and back.
// Streaming is not used by this repo's callers; `stream` is dropped here. Keys are only ever put in request headers.
export const DISCOVER_EXCLUDE = /tts|image|embed|moderat|whisper|transcribe|audio|realtime|dall-e|imagen|veo|rerank|guard|vision-only/i;
const FAST_HINT = /mini|small|flash|lite|haiku|fast|instant|nano|8b|7b/i;

export function authHeaders(p, key) {
  const h = { 'content-type': 'application/json', ...p.headers };
  if (key) { if (p.kind === 'anthropic') { h['x-api-key'] = key; h['anthropic-version'] = h['anthropic-version'] || '2023-06-01'; } else h.authorization = `Bearer ${key}`; }
  return h;
}

// Neutral -> Anthropic Messages API.
export function toAnthropic(messages, extra = {}) {
  const system = messages.filter((m) => m.role === 'system').map((m) => String(m.content ?? '')).join('\n\n');
  const out = [];
  for (const m of messages) {
    if (m.role === 'system') continue;
    if (m.role === 'tool') { out.push({ role: 'user', content: [{ type: 'tool_result', tool_use_id: m.tool_call_id, content: String(m.content ?? '') }] }); continue; }
    if (m.role === 'assistant' && m.tool_calls?.length) {
      const blocks = m.content ? [{ type: 'text', text: String(m.content) }] : [];
      for (const c of m.tool_calls) {
        let input = {}; try { input = JSON.parse(c.function?.arguments || '{}'); } catch { /* keep {} */ }
        blocks.push({ type: 'tool_use', id: c.id, name: c.function?.name, input });
      }
      out.push({ role: 'assistant', content: blocks }); continue;
    }
    out.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content ?? '') });
  }
  const { max_tokens, max_completion_tokens, tools, tool_choice, temperature, top_p, stop } = extra;
  const body = { messages: out, max_tokens: max_tokens || max_completion_tokens || 1024 };
  if (system) body.system = system;
  if (temperature !== undefined) body.temperature = temperature;
  if (top_p !== undefined) body.top_p = top_p;
  if (stop) body.stop_sequences = [].concat(stop);
  if (tools?.length) body.tools = tools.map((t) => ({ name: t.function.name, description: t.function.description, input_schema: t.function.parameters || { type: 'object', properties: {} } }));
  if (tool_choice === 'required') body.tool_choice = { type: 'any' };
  else if (tool_choice?.function?.name) body.tool_choice = { type: 'tool', name: tool_choice.function.name };
  return body;
}

// Anthropic response -> { text, tool_calls }.
export function fromAnthropic(j) {
  const blocks = Array.isArray(j?.content) ? j.content : [];
  const text = blocks.filter((b) => b.type === 'text').map((b) => b.text).join('');
  const tool_calls = blocks.filter((b) => b.type === 'tool_use').map((b) => ({ id: b.id, type: 'function', function: { name: b.name, arguments: JSON.stringify(b.input || {}) } }));
  return { text, tool_calls };
}

export function fromOpenAI(j) {
  const m = j?.choices?.[0]?.message || {};
  return { text: typeof m.content === 'string' ? m.content : '', tool_calls: m.tool_calls || [] };
}

// Build the request for one model: { url, body } in the provider's native shape.
export function buildRequest(p, model, messages, extra) {
  const { stream, ...rest } = extra; // eslint-disable-line no-unused-vars
  if (p.kind === 'anthropic') return { url: `${p.baseUrl}/messages`, body: { model, ...toAnthropic(messages, rest) } };
  return { url: `${p.baseUrl}/chat/completions`, body: { model, messages, ...rest } };
}
export const parseResponse = (p, j) => (p.kind === 'anthropic' ? fromAnthropic(j) : fromOpenAI(j));

// "auto" discovery from GET /models; returns { smart, fast } id lists (or null when the provider has no list).
export function rankDiscovered(j) {
  const ids = (j?.data || j?.models || []).map((m) => String(m.id || m.name || '').replace(/^models\//, '')).filter((i) => i && !DISCOVER_EXCLUDE.test(i));
  if (!ids.length) return null;
  const sorted = [...ids].sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
  const small = sorted.filter((i) => FAST_HINT.test(i)), big = sorted.filter((i) => !FAST_HINT.test(i));
  return { smart: [...big, ...small], fast: [...small, ...big] };
}
