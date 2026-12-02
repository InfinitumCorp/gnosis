/* Boots the vendored Amplitude Browser SDK 2.49.2 (page views and sessions only, US, no IP).
 * The public API key comes from <meta name="amplitude-key">; empty means analytics stays off. */
(() => {
  const key = document.querySelector('meta[name="amplitude-key"]')?.content || '';
  if (key && !key.includes('%%') && typeof window.initInfinitumAmplitude === 'function') window.initInfinitumAmplitude(key);
})();
