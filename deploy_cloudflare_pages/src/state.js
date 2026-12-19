/** Central reactive application state for PARALLAX v2.0 */

export const SAMPLE_CASES = [
  {
    id: 'persona',
    title: 'Persona & Handle',
    text: 'I am auditing an open-source contributor using the name John Doe, Instagram handle @jdoe92, and email jdoe@example.com. He mentioned living in Berlin, Germany around 2023-07-14 and previously registered example.com.',
  },
  {
    id: 'infra',
    title: 'Domain & Infra Audit',
    text: 'Investigating suspicious infrastructure tied to Acme Holdings Ltd. Observed domain acme-portal-example.org resolving to IP 203.0.113.10 with contact email admin@acme-portal-example.org and phone +1-555-0199.',
  },
  {
    id: 'geo_crypto',
    title: 'Crypto & Media Lead',
    text: 'Received a tip mentioning Ethereum wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e, vehicle plate ABC-1234 spotted near Zurich, Switzerland on 2024-05-12, and photo file evidence_street.jpg.',
  },
  {
    id: 'meridian',
    title: 'Meridian Benchmark',
    text: 'Authorized public OSINT benchmark: "Alex Mercer", baseline controls octocat, 1.1.1.1, synthetic domain meridian-ops-test.example, free-mail a.mercer.test@gmail.com, IPv4-mapped ::ffff:198.51.100.42, BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, ETH 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045, SOL 11111111111111111111111111111111, Sydney (-33.8688, 151.2093) 2024-07-15 12:15 +10:00. Clue A (Hex): 50 41 52 41 4c 4c 41 58. Clue B (Base64): U2Vjb25kIGNsdWU6IFp1ZywgU3dpdHplcmxhbmQ=',
  },
];

export const state = {
  view: 'investigate', // investigate | catalogue | launchpad | runs | settings | pricing
  theme: document.documentElement.getAttribute('data-theme') || 'dark',

  // Server & AI metadata
  health: null,
  summary: null,
  aiStatus: null,
  doctor: null,
  integrated50: [],

  // Investigation pipeline state
  step: 1,
  rawInput: '',
  uploadedImages: [],
  authConfirmed: false,
  useAi: true,
  scanProfile: 'fast', // fast | standard | full
  useCache: true,
  cacheStats: null,
  busyAction: '',

  extractionResult: null,
  executionPlan: null,
  executionOutput: null,
  planSubTab: 'integrated',
  planTypeFilter: 'all',
  planPage: 0,
  planPageSize: 100,
  planFilter: '',
  aiVerdicts: {},

  triageNotes: [],
  reportResult: null,
  reportSubTab: 'rendered', // rendered | graph | markdown | json
  reportSplitMode: true,

  // Interactive Case Q&A / Puzzle Solver Chat state
  chat: {
    sessionId: `web_${Math.random().toString(36).slice(2, 10)}`,
    runId: null,
    messages: [],
    input: '',
    busy: false,
    error: '',
  },

  // Catalogue Vault state
  catalogue: {
    q: '',
    source: 'all',
    mode: 'all',
    policy: 'free_usable',
    accepts: 'all',
    viewMode: 'grid', // grid | table
    offset: 0,
    limit: 60,
    total: 0,
    items: [],
    loading: false,
  },

  // Launchpad state
  launchpadInputs: {
    username: '',
    email: '',
    domain: '',
    ip: '',
    name: '',
    phone: '',
    location: '',
    company: '',
    wallet: '',
  },
  launchpadResults: null,

  runs: [],

  // Billing & Entitlements (Paddle Billing v2)
  billing: null,
  billingCycle: 'annual', // monthly | annual
  pricePreview: {},
  pricePreviewLoading: false,
  pricePreviewError: '',
  pricePreviewCurrencyCountry: '',

  // Auth & Firebase Modal state
  authModalOpen: false,
  authModalMode: 'signin',
  authModalBusy: false,
  authModalError: '',
  authModalEmailDraft: '',
  authUser: null,
  firebaseReady: false,

  // Overlays
  drawerTool: null,
  paletteOpen: false,
  paletteQuery: '',
  paletteResults: [],
};

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify() {
  for (const fn of listeners) fn(state);
}

export function resetChatState(newRunId = null) {
  state.chat = {
    sessionId: state.chat?.sessionId || `web_${Math.random().toString(36).slice(2, 10)}`,
    runId: newRunId,
    messages: [],
    input: '',
    busy: false,
    error: '',
  };
}

export function showToast(message, kind = 'info') {
  const host = document.getElementById('toast-root');
  if (!host) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  host.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 200ms ease';
    setTimeout(() => el.remove(), 220);
  }, 3400);
}
