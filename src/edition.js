// {GNOSIS} editions, following Infinitum's Civilian / Business / Military product line.
// Set GNOSIS_EDITION=civilian | business | military (default business).
import { normalizeDomain } from './scan/util.js';

export const EDITIONS = {
  civilian: {
    id: 'civilian',
    name: '{GNOSIS} Civilian',
    tagline: 'Keep your organization safe from impersonation and bad press, in plain language.',
    audience: 'Independent professionals, nonprofits, schools, clinics and community organizations.',
    analytics: true, publicSeals: true, requireSignIn: false, scopeLocked: false, externalSources: true, audit: false,
    narrativeLabel: 'What people are saying',
    cta: { label: 'Ask Infinitum for help', href: 'https://infinitumcorporation.ai/' },
    plans: [
      { id: 'scan', name: 'Scan', price: 'Free', items: ['On-demand exposure scans', 'Plain-language fix list', 'Readiness Seal for your site'], action: 'scan' },
      { id: 'watch-personal', name: 'Watch Personal', price: '$9', per: '/month', items: ['Weekly rescans of 1 domain', 'Email alert when your grade drops', 'Seal that stays current'], action: 'early', featured: true },
      { id: 'community', name: 'Community', price: 'Free', per: ' for eligible nonprofits', items: ['Watch Personal at no cost', 'For registered nonprofits and schools', 'Verified with your Cumulus://ID'], action: 'early' },
    ],
  },
  business: {
    id: 'business',
    name: '{GNOSIS} Business',
    tagline: 'See your organization the way an attacker and a short-seller see it.',
    audience: 'Companies, their boards, investors and insurers.',
    analytics: true, publicSeals: true, requireSignIn: false, scopeLocked: false, externalSources: true, audit: false,
    narrativeLabel: 'Narrative exposure',
    cta: { label: 'Talk to Infinitum', href: 'https://infinitumcorporation.ai/' },
    plans: [
      { id: 'scan', name: 'Scan', price: 'Free', items: ['On-demand exposure scans', 'Ranked fix list', 'Board brief and Readiness Seal'], action: 'scan' },
      { id: 'watch', name: 'Watch', price: '$49', per: '/month', items: ['Daily rescans of up to 5 domains', 'Alerts when a grade drops or a story surges', 'Seal that stays current', 'Domain-verified deep checks'], action: 'early', featured: true },
      { id: 'command', name: 'Command', price: '$490', per: '/month', items: ['Everything in Watch, 50 domains', 'Competitor and vendor exposure', 'Narrative monitoring and red-team scenarios', 'Quarterly review with an Infinitum analyst'], action: 'early' },
      { id: 'mil', name: 'Government & defense', price: 'Scoped', items: ['For authorized organizations', 'Delivered through ODIN°™', 'Handled in confidence'], action: 'contact' },
    ],
  },
  military: {
    id: 'military',
    name: '{GNOSIS} MIL',
    tagline: 'Defensive exposure and information-environment awareness for authorized defense organizations. Delivered through ODIN°™.',
    audience: 'Authorized military and defense-support organizations, for their own assets only.',
    // No analytics (military products are excluded), no public badges (do not advertise posture),
    // sign-in required, scans limited to the organization's authorized domains, every scan audited.
    analytics: false, publicSeals: false, requireSignIn: true, scopeLocked: true, externalSources: process.env.GNOSIS_OFFLINE !== '1', audit: true,
    narrativeLabel: 'Information environment',
    cta: null,
    plans: [],
  },
};

export function currentEdition(env = process.env) {
  const raw = String(env.GNOSIS_EDITION || 'business').trim().toLowerCase();
  const id = raw === 'mil' ? 'military' : raw;
  // Unknown values keep the documented business fallback, but say so: a typo of "military" would
  // otherwise silently drop sign-in, the scope lock and the audit log.
  if (!EDITIONS[id]) console.warn(`{GNOSIS} unknown GNOSIS_EDITION "${raw.slice(0, 40)}"; running the business edition (valid: civilian, business, military).`);
  const e = EDITIONS[id] || EDITIONS.business;
  // GNOSIS_OFFLINE=1: no third-party sources (news index, CT logs, public DoH); system DNS only.
  return { ...e, externalSources: env.GNOSIS_OFFLINE !== '1' };
}

// Military scope lock: only domains (and their subdomains) on GNOSIS_ALLOWED_DOMAINS may be scanned.
export function allowedDomains(env = process.env) {
  return String(env.GNOSIS_ALLOWED_DOMAINS || '').split(/[\s,]+/).map((d) => normalizeDomain(d)).filter(Boolean);
}

export function inScope(domain, edition, env = process.env) {
  if (!edition.scopeLocked) return true;
  const list = allowedDomains(env);
  return list.some((d) => domain === d || domain.endsWith(`.${d}`));
}

// What the browser needs to know (never secrets).
export function publicConfig(edition) {
  const { id, name, tagline, audience, publicSeals, requireSignIn, scopeLocked, narrativeLabel, cta, plans } = edition;
  return { id, name, tagline, audience, publicSeals, requireSignIn, scopeLocked, narrativeLabel, cta, plans };
}
