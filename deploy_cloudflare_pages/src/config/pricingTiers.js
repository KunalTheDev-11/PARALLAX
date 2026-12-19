/**
 * Editable 3-tier pricing configuration for Parallax Labs.
 * Prices are fetched dynamically at runtime via Paddle.PricePreview() — NEVER hard-coded or computed client-side!
 * REST API access is intentionally excluded from ALL tiers.
 */

/**
 * @typedef {Object} Tier
 * @property {'Free' | 'Credit Pack' | 'Pro'} name
 * @property {'free' | 'credit_pack' | 'pro'} id
 * @property {string} badge
 * @property {string} description
 * @property {string} buttonLabel
 * @property {string[]} features
 * @property {string[]} [excluded]
 * @property {string} [trialNote]
 * @property {boolean} [featured]
 * @property {{ oneTime?: string, month?: string, year?: string }} [priceId]
 */

/**
 * Build editable Tier array hydrated with runtime Paddle price IDs from `/api/billing/status`.
 * Override any label, bullet, or price ID here without touching checkout logic.
 *
 * @param {{ credit_pack?: string, pro_monthly?: string, pro_annual?: string }} prices
 * @returns {Tier[]}
 */
export function buildPricingTiers(prices = {}) {
  return [
    {
      id: 'free',
      name: 'Free',
      badge: 'Starter',
      description: 'Fast Mode (~50 probes/run), 3 scans/day, basic Markdown output only.',
      buttonLabel: 'Start Free',
      features: [
        'Fast Mode (~50 probes/run) — 3 scans / day',
        'Pre-flight guardrails (IDN homoglyphs, private/doc IPs, wallet format checks)',
        'Basic Markdown output only',
        'Report history: Last 1 scan',
      ],
      excluded: [
        'No AI synthesis or PDF/HTML export',
        'No Chat with Gemini panel',
        'No REST API access',
      ],
    },
    {
      id: 'credit_pack',
      name: 'Credit Pack',
      badge: 'One-Time',
      description: '10 Full Deep 20K+ Scans (credits never expire).',
      buttonLabel: 'Buy Credits',
      priceId: {
        oneTime: prices.credit_pack || '',
      },
      features: [
        '10 Full Deep 20K+ Scans (credits never expire)',
        'Unlimited Fast Mode while credits remain',
        'AI Synthesis, hex/Base64 decoding & DST/solar verification',
        'Client-ready HTML & PDF dossier export',
        '30-day cached report history',
      ],
      excluded: [
        'No Chat with Gemini panel',
        'No REST API access',
      ],
    },
    {
      id: 'pro',
      name: 'Pro',
      badge: '7-Day Free Trial',
      featured: true,
      description: 'Unlimited Fast Mode + 30 Full Deep 20K+ Scans/month.',
      trialNote: '7-day free trial — cancel anytime before trial ends ($0 due today).',
      buttonLabel: 'Subscribe',
      priceId: {
        month: prices.pro_monthly || '',
        year: prices.pro_annual || '',
      },
      features: [
        'Unlimited Fast Mode + 30 Full Deep 20K+ Scans / month',
        'AI Synthesis, hex/Base64 decoding & DST/solar verification',
        'Client-ready HTML & PDF dossier exports',
        'Chat with Gemini analyst panel',
        'Unlimited cached report history',
      ],
      excluded: [
        'No REST API access',
      ],
    },
  ];
}
