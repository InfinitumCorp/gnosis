# {GNOSIS}

## Google free AI (Gemini free tier)
When `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) is set, scans get a short plain-language `aiSummary` written by Google's Gemini API free tier (key from the AI Studio project on theinfinitumcorp@gmail.com; see `.env.example`). Models are chosen automatically ("auto/best"): the model list is fetched and cached ~6 h, ranked by tier, and on 429/403/404/5xx/timeout the next model is tried. With no key, or on any failure, the scan is returned unchanged.

- The key stays on the server; clients never hold it.
- Only the public scan result is sent. Never send end-to-end-encrypted content or keys to a model. The free tier lets Google use prompts to improve its products.
- The Gemini API does not serve Russia. A "User location is not supported" error is treated as a failover (Google is skipped for 1 hour); nothing is proxied around it.
- Code: `src/ai/google.js` (provider/router), `src/ai/summary.js`.

## Add any LLM (by configuration only)
Set `AI_PROVIDERS_JSON` (or point `AI_PROVIDERS_FILE` at a JSON file) to an array of providers. No code change needed. Fields: `name`, `kind` (`openai` = any OpenAI-compatible server, `anthropic` = Messages API, `gemini` = the Google provider), `baseUrl`, `apiKeyEnv` (the NAME of the env var holding the key), `smart` / `fast` (list tried in order, or `"auto"` to discover via `GET /models`), `priority` (Google is 10; lower runs first; default 50), optional `headers` (no secrets) and `enabled`.
Keys are never stored in the JSON: an entry with a literal key, a secret header, or credentials in the URL is rejected, and a bad entry is skipped with one warning. Failover and cool-downs match the Google provider (429/5xx/timeout moves on; zero-quota cools 24 h). `AI_PROVIDER_ORDER=google,mistral` overrides priority. If every provider fails, the scan is returned unchanged.

```json
[
 {"name":"mistral","kind":"openai","baseUrl":"https://api.mistral.ai/v1","apiKeyEnv":"MISTRAL_API_KEY","smart":["mistral-large-latest"],"fast":["mistral-small-latest"],"priority":20},
 {"name":"claude","kind":"anthropic","baseUrl":"https://api.anthropic.com/v1","apiKeyEnv":"ANTHROPIC_API_KEY","smart":["<model-id>"],"fast":"auto","priority":30},
 {"name":"local","kind":"openai","baseUrl":"http://localhost:11434/v1","smart":["llama3.1"],"fast":["llama3.1"],"priority":40}
]
```
The first is any OpenAI-compatible host (OpenRouter, Groq, Together, DeepSeek, xAI, vLLM, LM Studio, OmniRoute, Azure-style URLs); the last is a local Ollama (no key needed). Code: `src/ai/providers.js` (validate), `src/ai/adapters.js` (formats), `src/ai/router.js` (order and failover).
