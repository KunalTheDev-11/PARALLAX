import { api } from './api.js?v=20261219h';
import { initFirebaseAuth, onAuthUserChanged } from './auth/firebaseAuth.js?v=20261219h';
import { bindAuthModalEvents, renderAuthModal } from './components/authModal.js?v=20261219h';
import { notify, showToast, state, subscribe } from './state.js?v=20261219h';
import { esc, modeBadge, policyBadge, safeUrl } from './utils.js?v=20261219h';
import { bindInvestigateEvents, renderInvestigateView } from './views/investigateView.js?v=20261219h';
import { bindCatalogueEvents, refreshCatalogue, renderCatalogueView } from './views/catalogueView.js?v=20261219h';
import { bindLaunchpadEvents, renderLaunchpadView } from './views/launchpadView.js?v=20261219h';
import { bindRunsEvents, refreshRuns, renderRunsView } from './views/runsView.js?v=20261219h';
import { bindSettingsEvents, refreshDiagnostics, renderSettingsView } from './views/settingsView.js?v=20261219h';
import { bindPricingEvents, refreshBilling, renderPricingView } from './views/pricingView.js?v=20261219h';

const NAV_ITEMS = [
  {
    id: 'investigate',
    code: '01',
    label: 'Investigate',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/><path d="M11 8v6M8 11h6"/></svg>',
  },
  {
    id: 'catalogue',
    code: '02',
    label: 'Tool Vault',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 2 7l10 5 10-5-10-5Z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/></svg>',
  },
  {
    id: 'launchpad',
    code: '03',
    label: 'Query Forge',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8Z"/></svg>',
  },
  {
    id: 'runs',
    code: '04',
    label: 'Case Dossiers',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg>',
  },
  {
    id: 'settings',
    code: '05',
    label: 'Core & AI',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>',
  },
  {
    id: 'pricing',
    code: '06',
    label: 'Pricing & Billing',
    icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/></svg>',
  },
];

function renderSidebar() {
  const ai = state.aiStatus || {};
  const sum = state.summary || {};
  const gpu = state.doctor?.gpu || {};
  return `
    <div>
      <div class="brand-lockup sidebar-brand">
        <div class="brand-reticle" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.5"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>
          </svg>
        </div>
        <div>
          <div class="brand-name">PARALLAX<span class="brand-ver">v2</span></div>
          <div class="brand-sub">Tactical OSINT Command</div>
        </div>
      </div>

      <div class="nav-section-label">Workbench</div>
      <nav class="nav-list">
        ${NAV_ITEMS.map((item) => {
          let countHtml = '';
          if (item.id === 'catalogue' && sum.total_unique) {
            countHtml = `<span class="nav-count">${Number(sum.total_unique).toLocaleString()}</span>`;
          } else if (item.id === 'runs' && state.runs.length) {
            countHtml = `<span class="nav-count">${state.runs.length.toLocaleString()}</span>`;
          } else if (item.id === 'pricing' && state.billing?.account?.plan_name) {
            countHtml = `<span class="nav-count">${esc(state.billing.billing_enabled ? state.billing.account.plan_name.split(' ')[0] : 'OSS')}</span>`;
          }
          return `
            <button class="nav-item ${state.view === item.id ? 'active' : ''}" data-nav="${item.id}" title="${esc(item.label)}">
              <span class="nav-item-left">
                <span class="nav-ico" aria-hidden="true">${item.icon}</span>
                <span class="nav-text">${esc(item.label)}</span>
              </span>
              ${countHtml}
            </button>
          `;
        }).join('')}
      </nav>
    </div>

    <div class="sidebar-footer">
      <div class="telemetry-box">
        <div class="flex-between" style="gap:6px;">
          <span class="small mono" style="font-weight:600;display:flex;align-items:center;gap:6px;">
            <span class="status-dot ${!state.health ? 'pulse-dot' : ai.offline_only ? 'warn' : ai.has_key ? '' : 'err'}"></span>
            ${!state.health ? 'SYNCING' : ai.offline_only ? 'Offline Regex' : esc((ai.provider || 'gemini').toUpperCase())}
          </span>
          <span class="small mono muted">${!state.health ? '...' : esc((ai.model || '3.5-flash-lite').replace('gemini-', ''))}</span>
        </div>
        <div class="small mono muted">
          ${!state.health ? 'Probing GPU...' : gpu.available ? `GPU: ${esc((gpu.primary_gpu || 'CUDA').replace('NVIDIA GeForce ', '').slice(0, 18))}` : 'CPU Engine'}
        </div>
        <div class="small mono muted">
          ${(sum.total_unique || 20416).toLocaleString()} tools • ${(sum.raw_rows_parsed || 23329).toLocaleString()} rows
        </div>
      </div>
      <div class="flex-row mt-2" style="gap:8px;font-size:10.5px;justify-content:center;flex-wrap:wrap;">
        <a href="/terms" target="_blank" rel="noopener noreferrer" class="muted">Terms</a>
        <a href="/privacy" target="_blank" rel="noopener noreferrer" class="muted">Privacy</a>
        <a href="/refunds" target="_blank" rel="noopener noreferrer" class="muted">Refunds</a>
        <a href="/contact" target="_blank" rel="noopener noreferrer" class="muted">Contact</a>
      </div>
    </div>
  `;
}

function renderTopbar() {
  const current = NAV_ITEMS.find((n) => n.id === state.view) || NAV_ITEMS[0];
  const ai = state.aiStatus || {};
  const gpu = state.doctor?.gpu || {};
  const totalTools = (state.integrated50?.length || state.summary?.total_unique || 20454).toLocaleString();
  return `
    <div class="topbar-title-group">
      <span class="topbar-crumb topbar-hide-sm">PARALLAX // ${esc(current.code)}</span>
      <h1 class="topbar-title">${esc(current.label)}</h1>
      <span class="badge ${!state.health ? 'badge-cyan' : ai.has_key && !ai.offline_only ? 'badge-emerald' : 'badge-amber'} topbar-hide-sm">
        ${!state.health ? 'Connecting...' : ai.has_key && !ai.offline_only ? `AI Ready • ${esc(ai.masked_key)}` : 'Offline Mode'}
      </span>
      <span class="badge badge-cyan topbar-hide-sm">${totalTools} Ready</span>
      ${gpu.opencl_active ? `<span class="badge badge-violet topbar-hide-sm">OpenCL ON</span>` : ''}
    </div>

    <div class="topbar-actions">
      <button class="btn btn-sm" id="btn-open-palette" title="Command Palette (Ctrl+K)">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <span class="topbar-hide-sm">Search</span>
        <kbd class="kbd">Ctrl+K</kbd>
      </button>
      <button class="btn btn-sm" id="btn-toggle-theme" aria-label="Toggle color theme">
        ${state.theme === 'dark' ? '☀ Light' : '☾ Dark'}
      </button>
      <button class="btn btn-sm ${state.authUser ? 'btn-emerald' : 'btn-primary'}" id="btn-open-auth" title="Account Sign In / Sign Up">
        ${state.authUser ? `● ${esc((state.authUser.displayName || state.authUser.email || 'Account').split('@')[0].slice(0, 14))}` : 'Sign In'}
      </button>
    </div>
  `;
}

function renderDrawer() {
  const t = state.drawerTool;
  if (!t) return '';
  const href = safeUrl(t.url);
  return `
    <div class="backdrop" id="drawer-backdrop"></div>
    <aside class="drawer" aria-label="Tool dossier">
      <div class="flex-between mb-3">
        <div>
          <h2 class="card-title">${esc(t.name)}</h2>
          <div class="small mono muted">${esc(t.category)}</div>
        </div>
        <button class="btn btn-sm" id="drawer-close">Close</button>
      </div>

      <div class="flex-row mb-3">
        ${policyBadge(t.policy_status)}
        ${modeBadge(t.mode)}
        ${(t.source_lists || []).map((s) => `<span class="badge">${esc(s)}</span>`).join('')}
      </div>

      <div class="card card-compact mb-3" style="background:var(--bg-elevated);">
        <div class="stat-label mb-2">Description</div>
        <div>${esc(t.description || 'No description provided.')}</div>
      </div>

      <div class="card card-compact mb-3" style="background:var(--bg-elevated);">
        <div class="stat-label mb-2">Accepted Entity Inputs</div>
        <div class="flex-row">${(t.accepts || []).map((a) => `<span class="badge badge-cyan">${esc(a)}</span>`).join('')}</div>
      </div>

      ${t.url_template ? `<div class="card card-compact mb-3" style="background:var(--bg-elevated);"><div class="stat-label mb-2">URL Template</div><div class="code-block">${esc(t.url_template)}</div></div>` : ''}
      ${t.cli_template ? `<div class="card card-compact mb-3" style="background:var(--bg-elevated);"><div class="stat-label mb-2">CLI Command Template</div><div class="code-block">${esc(t.cli_template)}</div></div>` : ''}
      ${t.install ? `<div class="card card-compact mb-3" style="background:var(--bg-elevated);"><div class="stat-label mb-2">Install / Source Info</div><div class="code-block">${esc(t.install)}</div></div>` : ''}
      ${
        (t.overlaps || []).length
          ? `<div class="card card-compact mb-3" style="background:var(--bg-elevated);"><div class="stat-label mb-2">Merged Overlaps (${t.overlaps.length})</div><ul class="small muted" style="padding-left:18px;margin:0;">${t.overlaps.map((o) => `<li>${esc(o)}</li>`).join('')}</ul></div>`
          : ''
      }

      ${href ? `<a class="btn btn-primary mt-2" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open External Resource ↗</a>` : ''}
    </aside>
  `;
}

function renderPalette() {
  if (!state.paletteOpen) return '';
  return `
    <div class="backdrop" id="palette-backdrop"></div>
    <div class="palette-modal" role="dialog" aria-label="Command palette">
      <div style="padding:12px 14px;display:flex;gap:8px;align-items:center;">
        <input class="input" id="palette-input" value="${esc(state.paletteQuery)}" placeholder="Search ${(state.summary?.total_unique || 20416).toLocaleString()} free OSINT tools or jump to a view..." autofocus />
        <button class="btn btn-sm" id="palette-close">Esc</button>
      </div>
      <div class="palette-results">
        ${NAV_ITEMS.filter((n) => !state.paletteQuery || n.label.toLowerCase().includes(state.paletteQuery.toLowerCase()))
          .map(
            (n) => `
          <button class="palette-row" data-pal-nav="${n.id}">
            <span style="display:flex;align-items:center;gap:8px;">${n.icon} <strong>View:</strong> ${esc(n.label)}</span>
            <span class="badge">${n.code}</span>
          </button>
        `
          )
          .join('')}
        ${state.paletteResults
          .map(
            (t) => `
          <button class="palette-row" data-pal-tool="${esc(t.tool_id)}">
            <div>
              <div><strong>${esc(t.name)}</strong> <span class="small muted">• ${esc(t.category)}</span></div>
              <div class="small muted">${esc((t.description || '').slice(0, 95))}</div>
            </div>
            ${policyBadge(t.policy_status)}
          </button>
        `
          )
          .join('')}
      </div>
    </div>
  `;
}

function renderAll() {
  const sb = document.getElementById('sidebar-root');
  const tb = document.getElementById('topbar-root');
  const ws = document.getElementById('workspace-root');
  const dr = document.getElementById('drawer-root');
  const pl = document.getElementById('palette-root');

  if (sb) sb.innerHTML = renderSidebar();
  if (tb) tb.innerHTML = renderTopbar();

  if (ws) {
    if (state.view === 'investigate') ws.innerHTML = renderInvestigateView();
    else if (state.view === 'catalogue') ws.innerHTML = renderCatalogueView();
    else if (state.view === 'launchpad') ws.innerHTML = renderLaunchpadView();
    else if (state.view === 'runs') ws.innerHTML = renderRunsView();
    else if (state.view === 'settings') ws.innerHTML = renderSettingsView();
    else if (state.view === 'pricing') ws.innerHTML = renderPricingView();
  }

  if (dr) dr.innerHTML = renderDrawer();
  if (pl) pl.innerHTML = renderPalette();
  const am = document.getElementById('auth-modal-root');
  if (am) am.innerHTML = renderAuthModal();

  bindShellEvents();
  bindAuthModalEvents(() => refreshBilling());
  if (ws) {
    if (state.view === 'investigate') bindInvestigateEvents(ws);
    else if (state.view === 'catalogue') bindCatalogueEvents(ws);
    else if (state.view === 'launchpad') bindLaunchpadEvents(ws);
    else if (state.view === 'runs') bindRunsEvents(ws);
    else if (state.view === 'settings') bindSettingsEvents(ws);
    else if (state.view === 'pricing') bindPricingEvents(ws);
  }
}

let paletteTimer = null;

function switchView(viewId) {
  state.view = viewId;
  notify();
  if (viewId === 'catalogue' && !state.catalogue.items.length) refreshCatalogue();
  if (viewId === 'runs') refreshRuns();
  if (viewId === 'settings') refreshDiagnostics();
  if (viewId === 'pricing') refreshBilling();
}

function bindShellEvents() {
  document.querySelectorAll('[data-nav]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.nav));
  });

  document.getElementById('btn-toggle-theme')?.addEventListener('click', () => {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    try { localStorage.setItem('parallax_theme', state.theme); } catch {}
    notify();
  });

  document.getElementById('btn-open-auth')?.addEventListener('click', () => {
    state.authModalOpen = true;
    state.authModalMode = 'signin';
    state.authModalError = '';
    notify();
  });

  document.getElementById('btn-open-palette')?.addEventListener('click', () => {
    state.paletteOpen = true;
    state.paletteQuery = '';
    state.paletteResults = [];
    notify();
    document.getElementById('palette-input')?.focus();
  });

  document.getElementById('drawer-backdrop')?.addEventListener('click', () => { state.drawerTool = null; notify(); });
  document.getElementById('drawer-close')?.addEventListener('click', () => { state.drawerTool = null; notify(); });
  document.getElementById('palette-backdrop')?.addEventListener('click', () => { state.paletteOpen = false; notify(); });
  document.getElementById('palette-close')?.addEventListener('click', () => { state.paletteOpen = false; notify(); });

  const palIn = document.getElementById('palette-input');
  if (palIn) {
    palIn.addEventListener('input', () => {
      state.paletteQuery = palIn.value;
      clearTimeout(paletteTimer);
      const q = palIn.value.trim();
      if (!q) {
        state.paletteResults = [];
        notify();
        document.getElementById('palette-input')?.focus();
        return;
      }
      paletteTimer = setTimeout(async () => {
        try {
          const res = await api.queryTools({ q, policy: 'all', limit: 15 });
          state.paletteResults = res.items || [];
          notify();
          const el = document.getElementById('palette-input');
          if (el) {
            el.focus();
            el.setSelectionRange(el.value.length, el.value.length);
          }
        } catch {}
      }, 150);
    });
  }

  document.querySelectorAll('[data-pal-nav]').forEach((btn) => {
    btn.addEventListener('click', () => { state.paletteOpen = false; switchView(btn.dataset.palNav); });
  });
  document.querySelectorAll('[data-pal-tool]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const t = state.paletteResults.find((x) => x.tool_id === btn.dataset.palTool);
      if (t) { state.paletteOpen = false; state.drawerTool = t; notify(); }
    });
  });
}

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    state.paletteOpen = !state.paletteOpen;
    notify();
    if (state.paletteOpen) document.getElementById('palette-input')?.focus();
  } else if (e.key === 'Escape') {
    if (state.paletteOpen || state.drawerTool || state.authModalOpen) {
      state.paletteOpen = false;
      state.drawerTool = null;
      state.authModalOpen = false;
      notify();
    }
  } else if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (!['input', 'textarea', 'select'].includes(tag)) {
      const targetSearch = document.getElementById('cat-search') || document.getElementById('plan-filter-input');
      if (targetSearch) {
        e.preventDefault();
        targetSearch.focus();
      }
    }
  }
});

async function bootstrap() {
  subscribe(renderAll);
  onAuthUserChanged((snap) => {
    state.firebaseReady = snap.firebaseReady;
    state.authUser = snap.user;
    notify();
    refreshBilling();
  });
  renderAll();
  initFirebaseAuth().catch(() => {});
  try {
    const [health, sum, runsRes, int50, doc, bill] = await Promise.all([
      api.health().catch(() => null),
      api.toolsSummary().catch(() => null),
      api.listRuns().catch(() => ({ runs: [] })),
      api.integratedTools().catch(() => ({ items: [] })),
      api.doctor().catch(() => null),
      api.billingStatus().catch(() => null),
    ]);
    state.health = health;
    state.aiStatus = health?.ai || null;
    state.summary = sum;
    state.runs = runsRes?.runs || [];
    state.integrated50 = int50?.items || [];
    state.doctor = doc;
    state.billing = bill;
    notify();
  } catch (err) {
    showToast(`Server init error: ${err.message}`, 'err');
  }
}

bootstrap();
