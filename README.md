# {GNOSIS}

## Google free AI (Gemini free tier)
When `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) is set, scans get a short plain-language `aiSummary` written by Google's Gemini API free tier (key from the AI Studio project on theinfinitumcorp@gmail.com; see `.env.example`). Models are chosen automatically ("auto/best"): the model list is fetched and cached ~6 h, ranked by tier, and on 429/403/404/5xx/timeout the next model is tried. With no key, or on any failure, the scan is returned unchanged.

- The key stays on the server; clients never hold it.
- Only the public scan result is sent. Never send end-to-end-encrypted content or keys to a model. The free tier lets Google use prompts to improve its products.
- The Gemini API does not serve Russia. A "User location is not supported" error is treated as a failover (Google is skipped for 1 hour); nothing is proxied around it.
- Code: `src/ai/google.js` (provider/router), `src/ai/summary.js`.
