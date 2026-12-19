import { api } from '../api.js?v=20261219h';
import { firebaseSignOut, getAuthSnapshot } from '../auth/firebaseAuth.js?v=20261219h';
import { buildPricingTiers } from '../config/pricingTiers.js?v=20261219h';
import { notify, showToast, state } from '../state.js?v=20261219h';
import { esc } from '../utils.js?v=20261219h';

const FALLBACK_MATRIX = [
  { feature: 'Fast Mode (~50 probes/run)', free: '3 scans / day', credits: 'Unlimited (while credits > 0)', pro: 'Unlimited' },
  { feature: 'Deep Scan (20K+ rules)', free: 'Locked', credits: '10 scans total (never expire)', pro: '30 scans / month' },
  { feature: 'Free Trial', free: '—', credits: 'None (one-time)', pro: '7-day free trial' },
  { feature: 'Pre-Flight Guardrails (IDN, private/doc IPs, wallet format)', free: 'Included', credits: 'Included', pro: 'Included' },
  { feature: 'Basic Markdown Output', free: 'Included', credits: 'Included', pro: 'Included' },
  { feature: 'AI Synthesis & Deductions (Hex/Base64, DST/solar checks)', free: 'Locked', credits: 'Included', pro: 'Included' },
  { feature: 'HTML & PDF Dossier Export', free: 'Locked', credits: 'Included', pro: 'Included' },
  { feature: 'Chat with Gemini Analyst Panel', free: 'Locked', credits: 'Locked', pro: 'Included' },
  { feature: 'Cached Report History (24-hr)', free: 'Last 1 scan', credits: '30 days', pro: 'Unlimited' },
];

let paddleLoadPromise = null;
let paddleInitSignature = '';
let lastPreviewSignature = '';

function ensurePaddleJs(paddleCfg, pwCustomerId = '') {
  const env = paddleCfg?.environment;
  const token = paddleCfg?.client_token;
  if (!env || (env !== 'sandbox' && env !== 'production')) {
    return Promise.reject(new Error('PADDLE_ENV must be explicitly set to sandbox or production.'));
  }
  if (!token) {
    return Promise.reject(new Error('PADDLE_CLIENT_TOKEN is not configured yet.'));
  }
  const retainId = pwCustomerId && /^ctm_[a-zA-Z0-9]+$/.test(pwCustomerId) ? pwCustomerId : '';
  const sig = `${env}:${token}:${retainId}`;
  if (window.Paddle && paddleInitSignature === sig) {
    return Promise.resolve(window.Paddle);
  }
  const initInstance = () => {
    // Only set sandbox environment explicitly; production omits sandbox override!
    if (env === 'sandbox') {
      window.Paddle.Environment.set('sandbox');
    }
    const initOpts = {
      token,
      eventCallback: (ev) => {
        if (ev?.name === 'checkout.completed') {
          showToast('Checkout completed! Syncing Paddle webhook entitlements...', 'ok');
          setTimeout(() => refreshBilling(), 1800);
        } else if (ev?.name === 'checkout.payment.failed') {
          const reason = ev?.data?.error?.detail || ev?.detail || 'Payment was declined by the card issuer. Try another card.';
          console.warn('[Paddle] checkout.payment.failed', ev);
          showToast(`Payment declined: ${reason}`, 'err');
        } else if (ev?.type === 'checkout.warning') {
          console.warn('[Paddle]', ev.detail);
        } else if (ev?.name === 'checkout.error' || ev?.name === 'checkout.payment.error') {
          console.error('[Paddle]', ev.name, ev.code, ev.detail);
          showToast(ev.detail || 'Checkout error — please try again.', 'err');
        }
      },
    };
    // Paddle Retain: pass ONLY the signed-in user's Paddle customer ID (`ctm_...`), never internal ID or email
    if (retainId) {
      initOpts.pwCustomer = { id: retainId };
    }
    window.Paddle.Initialize(initOpts);
    paddleInitSignature = sig;
    return window.Paddle;
  };
  if (window.Paddle) {
    try {
      return Promise.resolve(initInstance());
    } catch (err) {
      return Promise.reject(err);
    }
  }
  if (paddleLoadPromise) return paddleLoadPromise;
  paddleLoadPromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'https://cdn.paddle.com/paddle/v2/paddle.js';
    s.async = true;
    s.onload = () => {
      try {
        resolve(initInstance());
      } catch (e) {
        reject(e);
      }
    };
    s.onerror = () => {
      paddleLoadPromise = null;
      reject(new Error('Could not load Paddle.js script.'));
    };
    document.head.appendChild(s);
  });
  return paddleLoadPromise;
}

/**
 * Fetch country-localized formattedTotals directly from Paddle.PricePreview().
 * Zero client-side math, zero Intl.NumberFormat, zero rounding!
 * If server detected no valid 2-letter ISO header, omits `address` so Paddle infers from visitor IP.
 */
async function loadPricePreviews(billing) {
  const paddleCfg = billing?.paddle || {};
  const prices = paddleCfg.prices || {};
  const items = [prices.credit_pack, prices.pro_monthly, prices.pro_annual]
    .filter(Boolean)
    .map((priceId) => ({ priceId, quantity: 1 }));
  if (!paddleCfg.checkout_ready || !items.length) return;

  const countryCode = billing?.country_code || null; // null when header absent (never 'OTHERS')
  const sig = `${paddleCfg.environment}:${countryCode || 'AUTO_IP'}:${items.map((x) => x.priceId).join(',')}`;
  if (sig === lastPreviewSignature && Object.keys(state.pricePreview || {}).length) return;
  lastPreviewSignature = sig;
  state.pricePreviewLoading = true;
  state.pricePreviewError = '';
  notify();

  try {
    const Paddle = await ensurePaddleJs(paddleCfg, billing?.pw_customer_id || '');
    const params = { items };
    if (countryCode && /^[A-Z]{2}$/.test(countryCode) && countryCode !== 'OTHERS') {
      params.address = { countryCode };
    }
    const response = await Paddle.PricePreview(params);
    const map = {};
    const lineItems = response?.data?.details?.lineItems || [];
    for (const item of lineItems) {
      if (item?.price?.id && item?.formattedTotals?.total) {
        map[item.price.id] = item.formattedTotals.total;
      }
    }
    state.pricePreview = map;
    state.pricePreviewCurrencyCountry = response?.data?.address?.countryCode || countryCode || 'Auto-IP';
  } catch (err) {
    console.error('Paddle.PricePreview failed', err);
    state.pricePreviewError = 'Could not load localized prices from Paddle. Please refresh.';
  } finally {
    state.pricePreviewLoading = false;
    notify();
  }
}

export async function refreshBilling() {
  try {
    const data = await api.billingStatus();
    state.billing = data;
    notify();
    if (data?.paddle?.checkout_ready) {
      loadPricePreviews(data);
    }
  } catch (err) {
    showToast(`Billing load error: ${err.message}`, 'err');
  }
}

function statusPill(val) {
  const s = String(val || '');
  if (s === 'Locked' || s === '—') return `<span class="badge ${s === 'Locked' ? 'badge-rose' : ''}">${esc(s)}</span>`;
  if (s === 'Included') return `<span class="badge badge-emerald">Included</span>`;
  if (s.toLowerCase().includes('unlimited') || s.toLowerCase().includes('trial')) return `<span class="badge badge-cyan">${esc(s)}</span>`;
  return `<span class="small mono">${esc(s)}</span>`;
}

export function renderPricingView() {
  const b = state.billing;
  const paddle = b?.paddle || {};
  const acc = b?.account || {};
  const ent = acc.entitlements || {};
  const billingOn = Boolean(b?.billing_enabled);
  const matrix = b?.feature_matrix || FALLBACK_MATRIX;
  const prices = paddle.prices || {};
  const isAnnual = state.billingCycle === 'annual';
  const checkoutReady = Boolean(paddle.checkout_ready);
  const effTier = acc.effective_tier || 'free';
  const tiers = buildPricingTiers(prices);
  const preview = state.pricePreview || {};
  const previewLoading = Boolean(state.pricePreviewLoading);
  const sessionEmail = b?.session_email || acc.email || '';
  const authenticated = Boolean(b?.authenticated);
  const countryLabel = b?.country_code || state.pricePreviewCurrencyCountry || 'Auto (Paddle IP)';

  const formatSlot = (priceId, fallbackLabel) => {
    if (priceId && preview[priceId]) return esc(preview[priceId]);
    if (priceId && checkoutReady && previewLoading) return '…';
    return esc(fallbackLabel);
  };

  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between">
          <div>
            <div class="stat-label">Parallax Labs • Paddle Billing v2 • Region: ${esc(countryLabel)}</div>
            <h2 style="font-family:var(--font-display);font-size:23px;margin:4px 0 4px;">
              Transparent OSINT Pricing — Free Fast Mode, Pay Only for Deep Scale
            </h2>
            <p class="card-subtitle">
              Localized totals are fetched live via <code>Paddle.PricePreview()</code> (formatted verbatim by Paddle — zero client math).
            </p>
          </div>
          <div class="flex-row">
            <span class="badge ${billingOn ? 'badge-amber' : 'badge-emerald'}">
              ${billingOn ? `Billing ON • ${esc((paddle.environment || 'UNSET').toUpperCase())}` : 'Local OSS Unrestricted'}
            </span>
            <span class="badge ${checkoutReady ? 'badge-cyan' : 'badge-rose'}">
              ${checkoutReady ? 'Paddle Checkout Ready' : 'Sandbox Keys Pending'}
            </span>
            <button class="btn btn-sm" id="btn-refresh-billing">Refresh</button>
          </div>
        </div>
      </div>

      ${
        !billingOn
          ? `<div class="alert alert-emerald mb-4">
              <span>✓</span>
              <div>
                <strong>Local Open-Source Mode Active (PARALLAX_BILLING_ENABLED=false):</strong>
                All workbench modules run unrestricted locally. Set <code>PARALLAX_BILLING_ENABLED=true</code>, explicit <code>PADDLE_ENV=sandbox</code>, and your Parallax Labs Paddle Sandbox keys/price IDs in <code>.env</code> to activate live overlay checkout and webhook metering.
              </div>
            </div>`
          : ''
      }
      ${state.pricePreviewError ? `<div class="alert alert-amber mb-3"><span>!</span><div>${esc(state.pricePreviewError)}</div></div>` : ''}

      <div class="flex-between mb-3">
        <div>
          <h3 class="card-title">Parallax Labs Plans</h3>
          <div class="small muted">One-page overlay checkout • UK (GBP), Ireland (EUR), Australia (AUD) regional overrides supported.</div>
        </div>
        <div class="billing-toggle" role="group" aria-label="Pro billing cycle">
          <button class="btn btn-xs ${!isAnnual ? 'btn-primary' : ''}" data-bill-cycle="monthly">Monthly</button>
          <button class="btn btn-xs ${isAnnual ? 'btn-primary' : ''}" data-bill-cycle="annual">Yearly (Pro)</button>
        </div>
      </div>

      <div class="pricing-grid mb-4">
        ${tiers
          .map((tier) => {
            const isFree = tier.id === 'free';
            const isCredit = tier.id === 'credit_pack';
            const isPro = tier.id === 'pro';
            const activePriceId = isCredit ? tier.priceId?.oneTime : isPro ? (isAnnual ? tier.priceId?.year : tier.priceId?.month) : '';
            const fallbackText = isFree ? '$0' : isCredit ? '$12.00' : isAnnual ? '$199.00' : '$24.00';
            const unitText = isFree ? ' / forever' : isCredit ? ' one-time' : isAnnual ? ' / year' : ' / month';
            const isCurrent = (isFree && effTier === 'free') || (isCredit && effTier === 'credits_10') || (isPro && acc.is_pro);
            const btnDisabled = !isFree && (!checkoutReady || !activePriceId);
            const btnCls = isPro ? 'btn-primary' : isCredit ? 'btn-cyan' : '';
            const cardCls = `price-card ${isPro ? 'featured' : isCredit ? 'accent-cyan' : ''} ${isCurrent ? 'current' : ''}`;
            const trialBanner = isPro ? `<div class="small mono mb-2" style="color:var(--emerald);">${esc(tier.trialNote || '')}</div>` : '<div class="small mb-2" style="min-height:18px;"></div>';

            return `
              <div class="${cardCls}">
                <div class="flex-between mb-2">
                  <span class="stat-label" ${isPro ? 'style="color:var(--amber);"' : isCredit ? 'style="color:var(--cyan);"' : ''}>${esc(tier.name)}</span>
                  <span class="badge ${isPro ? 'badge-amber' : isCredit ? 'badge-cyan' : isCurrent ? 'badge-emerald' : ''}">${isCurrent ? 'Current' : esc(tier.badge)}</span>
                </div>
                <div class="price-amount">
                  ${isFree ? '$0' : formatSlot(activePriceId, fallbackText)}<span class="price-unit">${unitText}</span>
                </div>
                ${trialBanner}
                <p class="price-desc">${esc(tier.description)}</p>
                <ul class="price-perks">
                  ${tier.features.map((f) => `<li><span class="perk-ok">✓</span><span>${esc(f)}</span></li>`).join('')}
                  ${(tier.excluded || []).map((f) => `<li class="muted"><span class="perk-lock">✕</span><span>${esc(f)}</span></li>`).join('')}
                </ul>
                ${
                  isFree
                    ? `<button class="btn" style="width:100%;" data-nav-go="investigate">${esc(tier.buttonLabel)} →</button>`
                    : `<button class="btn ${btnCls}" style="width:100%;" data-checkout-price="${esc(activePriceId)}" ${btnDisabled ? 'disabled' : ''}>
                        ${btnDisabled ? 'Pending Sandbox Price ID' : esc(tier.buttonLabel)}
                      </button>`
                }
              </div>
            `;
          })
          .join('')}
      </div>

      <div class="card mb-4">
        <div class="card-header">
          <div>
            <h3 class="card-title">Feature-by-Feature Entitlement Matrix</h3>
            <p class="card-subtitle">No REST API access in any tier. Pro grants access on both <code>active</code> and <code>trialing</code> statuses.</p>
          </div>
          <span class="badge badge-violet">Server-Mirrored</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Feature Inside Parallax Labs</th>
                <th>Free ($0)</th>
                <th>Credit Pack (One-Time)</th>
                <th>Pro (7-Day Free Trial)</th>
              </tr>
            </thead>
            <tbody>
              ${matrix
                .map(
                  (row) => `
                <tr>
                  <td><strong>${esc(row.feature)}</strong></td>
                  <td>${statusPill(row.free)}</td>
                  <td>${statusPill(row.credits)}</td>
                  <td>${statusPill(row.pro)}</td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card mb-4">
        <div class="card-header">
          <div>
            <h3 class="card-title">Account &amp; Paddle Self-Service Portal</h3>
            <p class="card-subtitle">Sign in to prefill checkout email and open the Paddle-hosted portal (update card, cancel Pro, view Credit Pack receipts).</p>
          </div>
          <span class="badge ${acc.is_pro ? 'badge-amber' : effTier === 'credits_10' ? 'badge-cyan' : 'badge-emerald'}">
            ${esc(acc.plan_name || 'Free')}${acc.subscription_status && acc.subscription_status !== 'none' ? ` • ${esc(acc.subscription_status)}` : ''}
          </span>
        </div>

        ${
          acc.scheduled_change_action && acc.is_pro
            ? `<div class="alert alert-amber mb-3"><span>!</span><div>Scheduled change: <strong>${esc(acc.scheduled_change_action)}</strong>${acc.scheduled_change_at ? ` at ${esc(acc.scheduled_change_at)}` : ''}. Pro access stays active until status becomes <code>canceled</code>.</div></div>`
            : ''
        }

        <div class="grid-3 mb-3">
          <div class="stat-card accent-emerald">
            <div class="stat-label">Fast Mode Today</div>
            <div class="stat-value" style="font-size:21px;">
              ${ent.fast_per_day == null ? '∞' : `${acc.daily_fast_used || 0} / ${ent.fast_per_day}`}
            </div>
            <div class="stat-note">${ent.fast_per_day == null ? 'Unlimited active' : `${ent.fast_remaining_today ?? 0} left today`}</div>
          </div>
          <div class="stat-card accent-cyan">
            <div class="stat-label">Deep Credits</div>
            <div class="stat-value" style="font-size:21px;">${Number(acc.credits || 0)}</div>
            <div class="stat-note">Never expire (one-time)</div>
          </div>
          <div class="stat-card accent-amber">
            <div class="stat-label">Pro Deep Quota</div>
            <div class="stat-value" style="font-size:21px;">
              ${acc.is_pro ? `${acc.monthly_deep_used || 0} / 30` : '—'}
            </div>
            <div class="stat-note">History: ${esc(ent.history_mode || 'last_1')}</div>
          </div>
        </div>

        <div class="flex-between">
          <div class="flex-row" style="flex:1;min-width:260px;">
            ${
              authenticated
                ? `<span class="badge badge-emerald">✓ ${esc(sessionEmail)}${state.authUser?.provider ? ` (${esc(state.authUser.provider.replace('.com', ''))})` : ''}</span>
                   <button class="btn btn-xs" id="btn-auth-logout">Sign Out</button>`
                : getAuthSnapshot().firebaseReady
                  ? `<button class="btn btn-sm btn-emerald" id="btn-open-fb-auth">Sign In with Google / Email</button>
                     <span class="small muted">Prefills checkout &amp; links your Paddle billing portal.</span>`
                  : `<input class="input" id="billing-email-input" type="email" value="${esc(sessionEmail)}" placeholder="you@company.com (signs in & prefills checkout)" style="max-width:340px;flex:1;" />
                     <button class="btn btn-sm btn-emerald" id="btn-auth-signin">Sign In</button>`
            }
          </div>
          <button class="btn btn-sm btn-primary" id="btn-open-portal" ${authenticated && acc.has_paddle_customer && paddle.has_api_key ? '' : 'disabled'} title="${!authenticated ? 'Sign in first' : !acc.has_paddle_customer ? 'Complete a checkout first so a Paddle customer record exists' : 'Open Paddle Customer Portal'}">
            Manage Billing in Paddle Portal ↗
          </button>
        </div>
      </div>

      <details class="card founder-details">
        <summary class="founder-summary">
          <span>Founder Unit Economics &amp; Parallax Labs Sandbox Checklist</span>
          <span class="small mono muted">5% + $0.50 fee math • webhook mirror</span>
        </summary>
        <div class="mt-3">
          <div class="table-wrap mb-3">
            <table class="data-table">
              <thead><tr><th>Tier</th><th>Base USD</th><th>Paddle Fee (5% + $0.50)</th><th>You Keep (approx.)</th><th>Trial</th></tr></thead>
              <tbody>
                <tr><td><strong>Free</strong></td><td class="mono">$0.00</td><td class="mono">$0.00</td><td class="mono">$0.00</td><td class="small muted">—</td></tr>
                <tr><td><strong>Credit Pack</strong></td><td class="mono">$12.00 one-time</td><td class="mono">$1.10</td><td class="mono" style="color:var(--emerald);">~$10.90</td><td class="small muted">None</td></tr>
                <tr><td><strong>Pro Monthly</strong></td><td class="mono">$24.00 / mo</td><td class="mono">$1.70</td><td class="mono" style="color:var(--emerald);">~$22.30 / mo</td><td class="small muted">7-day free trial</td></tr>
                <tr><td><strong>Pro Annual</strong></td><td class="mono">$199.00 / yr</td><td class="mono">$10.45</td><td class="mono" style="color:var(--emerald);">~$188.55 / yr</td><td class="small muted">7-day free trial</td></tr>
              </tbody>
            </table>
          </div>
          <div class="small muted mb-2">
            Webhook endpoint: <code>POST /api/webhooks/paddle</code> (raw body HMAC-SHA256 verified via <code>PADDLE_NOTIFICATION_WEBHOOK_SECRET</code>). Permanent entities (products, prices, notification destination, customers, subscriptions, credits) must never be deleted.
          </div>
          <div class="flex-row">
            <span class="badge ${paddle.environment ? 'badge-emerald' : 'badge-amber'}">PADDLE_ENV: ${esc(paddle.environment || 'unset')}</span>
            <span class="badge ${paddle.client_token ? 'badge-emerald' : 'badge-amber'}">PADDLE_CLIENT_TOKEN: ${paddle.client_token ? 'set' : 'missing'}</span>
            <span class="badge ${paddle.has_api_key ? 'badge-emerald' : 'badge-amber'}">PADDLE_API_KEY: ${paddle.has_api_key ? 'set' : 'missing'}</span>
            <span class="badge ${paddle.has_webhook_secret ? 'badge-emerald' : 'badge-amber'}">WEBHOOK_SECRET: ${paddle.has_webhook_secret ? 'set' : 'missing'}</span>
            <span class="badge ${prices.credit_pack ? 'badge-emerald' : 'badge-amber'}">PRICE_CREDIT_PACK: ${prices.credit_pack ? 'set' : 'missing'}</span>
            <span class="badge ${prices.pro_monthly ? 'badge-emerald' : 'badge-amber'}">PRICE_PRO_MONTHLY: ${prices.pro_monthly ? 'set' : 'missing'}</span>
            <span class="badge ${prices.pro_annual ? 'badge-emerald' : 'badge-amber'}">PRICE_PRO_ANNUAL: ${prices.pro_annual ? 'set' : 'missing'}</span>
          </div>
        </div>
      </details>

      <div class="flex-between mt-4" style="padding:10px 4px;border-top:1px solid var(--border-hairline);font-size:12px;">
        <span class="muted">Parallax Labs • Merchant of Record: Paddle.com</span>
        <div class="flex-row" style="gap:14px;">
          <a href="/terms" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">Terms &amp; Conditions</a>
          <a href="/privacy" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">Privacy Policy</a>
          <a href="/refunds" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">Refund &amp; Cancellation</a>
          <a href="/contact" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">Contact</a>
        </div>
      </div>
    </div>
  `;
}

export function bindPricingEvents(root) {
  root.querySelector('#btn-refresh-billing')?.addEventListener('click', () => {
    lastPreviewSignature = '';
    refreshBilling();
  });

  root.querySelectorAll('[data-bill-cycle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.billingCycle = btn.dataset.billCycle;
      notify();
    });
  });

  root.querySelectorAll('[data-nav-go]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.view = btn.dataset.navGo;
      notify();
    });
  });

  root.querySelectorAll('[data-checkout-price]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const priceId = btn.dataset.checkoutPrice;
      const paddleCfg = state.billing?.paddle;
      const email = state.billing?.session_email || state.billing?.account?.email || '';
      const aid = state.billing?.account?.account_id || 'local_default';
      if (!priceId || !paddleCfg?.checkout_ready) {
        showToast('Configure PADDLE_ENV, PADDLE_CLIENT_TOKEN, and Sandbox Price IDs in .env first.', 'err');
        return;
      }
      try {
        const Paddle = await ensurePaddleJs(paddleCfg, state.billing?.pw_customer_id || '');
        const openOpts = {
          items: [{ priceId, quantity: 1 }],
          customData: { account_id: aid, ...(email ? { email } : {}) },
          settings: {
            displayMode: 'overlay',
            variant: 'one-page',
            theme: state.theme === 'light' ? 'light' : 'dark',
            successUrl: `${window.location.origin}/welcome`,
          },
        };
        if (email) openOpts.customer = { email };
        Paddle.Checkout.open(openOpts);
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
  });

  root.querySelector('#btn-open-fb-auth')?.addEventListener('click', () => {
    state.authModalOpen = true;
    state.authModalMode = 'signin';
    state.authModalError = '';
    notify();
  });

  root.querySelector('#btn-auth-signin')?.addEventListener('click', async () => {
    const email = root.querySelector('#billing-email-input')?.value?.trim() || '';
    try {
      await api.authSignIn({ email });
      await refreshBilling();
      showToast(`Signed in as ${email}`, 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  root.querySelector('#btn-auth-logout')?.addEventListener('click', async () => {
    try {
      await firebaseSignOut();
      await refreshBilling();
      showToast('Signed out', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  root.querySelector('#btn-open-portal')?.addEventListener('click', async () => {
    try {
      const res = await api.createPortalSession();
      if (res.url) {
        window.location.href = res.url;
      } else {
        showToast('No portal URL returned.', 'err');
      }
    } catch (err) {
      showToast(err.message, 'err');
    }
  });
}
