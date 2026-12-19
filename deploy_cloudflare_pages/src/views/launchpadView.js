import { api } from '../api.js?v=20261219h';
import { notify, showToast, state } from '../state.js?v=20261219h';
import { copyText, esc, safeUrl } from '../utils.js?v=20261219h';

const FIELDS = [
  ['username', 'Username / Handle', 'e.g. jdoe92'],
  ['email', 'Email Address', 'e.g. jdoe@example.com'],
  ['domain', 'Domain', 'e.g. example.com'],
  ['ip', 'IP Address', 'e.g. 203.0.113.10'],
  ['name', 'Full Name', 'e.g. John Doe'],
  ['phone', 'Phone Number', 'e.g. +15550100'],
  ['location', 'Location / City', 'e.g. Zurich'],
  ['company', 'Company / Org', 'e.g. Acme GmbH'],
  ['wallet', 'Crypto Wallet', 'e.g. 0xd8dA6BF26964...'],
];

export function renderLaunchpadView() {
  const res = state.launchpadResults;
  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between">
          <div>
            <div class="stat-label">Instant Parameterized Pivot Generator</div>
            <h2 style="font-family:var(--font-display);font-size:22px;margin:4px 0 2px;">Query Forge — Zero-Key OSINT Launchpad</h2>
            <p class="card-subtitle">Enter any identifiers below to instantly build clickable dorks, free web pivot URLs, and shell-escaped CLI commands.</p>
          </div>
          <div class="flex-row">
            <button class="btn btn-sm btn-cyan" id="lp-sample">Fill Sample Targets</button>
            <button class="btn btn-sm" id="lp-clear">Clear</button>
            <button class="btn btn-sm btn-primary" id="lp-generate">Generate Checks →</button>
          </div>
        </div>
      </div>

      <div class="card mb-4">
        <div class="grid-3">
          ${FIELDS.map(
            ([k, label, ph]) => `
            <div>
              <label class="stat-label" style="display:block;margin-bottom:5px;">${esc(label)}</label>
              <input class="input mono" data-lp-field="${esc(k)}" value="${esc(state.launchpadInputs[k] || '')}" placeholder="${esc(ph)}" />
            </div>
          `
          ).join('')}
        </div>
      </div>

      ${
        res
          ? `
        <div class="grid-3 mb-4">
          <div class="stat-card accent-cyan"><div class="stat-label">Web / Dork Checks</div><div class="stat-value" style="color:var(--cyan);">${Number(res.counts.applicable_url || 0).toLocaleString()}</div></div>
          <div class="stat-card accent-amber"><div class="stat-label">CLI Commands</div><div class="stat-value" style="color:var(--amber);">${Number(res.counts.applicable_cli || 0).toLocaleString()}</div></div>
          <div class="stat-card accent-emerald"><div class="stat-label">Manual / Auth Checks</div><div class="stat-value" style="color:var(--emerald);">${Number(res.counts.needs_human || 0).toLocaleString()}</div></div>
        </div>

        <div class="card mb-4">
          <h3 class="card-title mb-3">Ready-to-Launch Free Web &amp; Dork Queries (${res.url_checks.length.toLocaleString()})</h3>
          <div class="grid-2">
            ${res.url_checks
              .slice(0, 60)
              .map(
                (t) => `
              <div class="card card-compact" style="background:var(--bg-elevated);">
                <div class="flex-between">
                  <strong>${esc(t.name)}</strong>
                  <span class="badge badge-cyan">${esc(t.category)}</span>
                </div>
                <div class="small muted mt-2 mb-2">${esc(t.description)}</div>
                <div class="flex-row">
                  ${(t.invocations || [])
                    .map((inv) => {
                      const u = safeUrl(inv.url);
                      return u ? `<a class="btn btn-xs btn-cyan" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(inv.entity_type)}: ${esc(inv.entity_value)} ↗</a>` : '';
                    })
                    .join('')}
                </div>
              </div>
            `
              )
              .join('')}
          </div>
        </div>

        <div class="card">
          <h3 class="card-title mb-3">CLI Command Previews (Top ${res.cli_previews.length.toLocaleString()})</h3>
          <div class="grid-2">
            ${res.cli_previews
              .map(
                (c) => `
              <div class="card card-compact" style="background:var(--bg-elevated);">
                <div class="flex-between mb-2">
                  <strong>${esc(c.name)}</strong>
                  <span class="badge badge-amber">${esc(c.target_preview)}</span>
                </div>
                <div class="code-block">${esc(c.command_preview)}</div>
                <div class="flex-row mt-2">
                  <button class="btn btn-xs" data-lp-copy="${esc(c.command_preview)}">Copy</button>
                  ${safeUrl(c.url) ? `<a class="btn btn-xs" href="${esc(safeUrl(c.url))}" target="_blank" rel="noopener noreferrer">Repo ↗</a>` : ''}
                </div>
              </div>
            `
              )
              .join('')}
          </div>
        </div>
      `
          : `<div class="alert alert-cyan"><span>i</span><div>Fill one or more fields above and press <strong>Enter</strong> (or click <strong>Generate Checks</strong>) to forge instant free OSINT pivots.</div></div>`
      }
    </div>
  `;
}

export function bindLaunchpadEvents(root) {
  root.querySelectorAll('[data-lp-field]').forEach((inp) => {
    inp.addEventListener('input', () => { state.launchpadInputs[inp.dataset.lpField] = inp.value; });
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); root.querySelector('#lp-generate')?.click(); }
    });
  });

  root.querySelector('#lp-sample')?.addEventListener('click', () => {
    state.launchpadInputs.username = 'octocat';
    state.launchpadInputs.domain = 'cloudflare.com';
    state.launchpadInputs.ip = '1.1.1.1';
    state.launchpadInputs.location = 'Zurich';
    state.launchpadInputs.wallet = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
    notify();
    showToast('Loaded safe public sample targets', 'ok');
  });

  root.querySelector('#lp-clear')?.addEventListener('click', () => {
    for (const k of Object.keys(state.launchpadInputs)) state.launchpadInputs[k] = '';
    state.launchpadResults = null;
    notify();
  });

  root.querySelector('#lp-generate')?.addEventListener('click', async () => {
    if (!Object.values(state.launchpadInputs).some((v) => v.trim())) {
      showToast('Enter at least one entity value', 'err');
      return;
    }
    try {
      state.launchpadResults = await api.launchpad(state.launchpadInputs);
      notify();
      showToast('Generated free OSINT checks', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  root.querySelectorAll('[data-lp-copy]').forEach((btn) => {
    btn.addEventListener('click', () => copyText(btn.dataset.lpCopy, showToast));
  });
}
