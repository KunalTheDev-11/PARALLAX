import { api } from '../api.js?v=20261219d';
import { notify, showToast, state } from '../state.js?v=20261219d';
import { esc, modeBadge, policyBadge, safeUrl } from '../utils.js?v=20261219d';

const SOURCES = [
  ['all', 'All Sources'],
  ['core', 'Core (TOOL_LIST.md)'],
  ['bellingcat', 'Bellingcat Toolkit'],
  ['inteltechniques', 'IntelTechniques (#1–#25)'],
  ['whatsmyname-maigret', 'WhatsMyName / Sherlock / Maigret'],
  ['local-repo-sites', 'Local Repo Checkers (Investigo/Blackbird/Linkook)'],
  ['osint-framework', 'OSINT Framework (MIT)'],
  ['cipher387', 'Cipher387 OSINT Collection'],
  ['awesome-cti-dfir', 'Blue Team / Threat Detection / IR'],
  ['awesome-geospatial', 'GEOINT / GIS / Earth Observation'],
  ['awesome-forensics', 'DFIR / Forensics / PCAP / Stego / Mobile'],
  ['awesome-cli-selfhosted', 'Free CLI & Self-Hosted Tools'],
  ['awesome-blockchain', 'Blockchain / DeFi / Cryptography'],
  ['awesome-web-arch', 'Web Archiving & Network Analysis'],
  ['awesome-public-datasets', 'Public Open Datasets'],
  ['misp-feeds', 'MISP OSINT Threat Feeds'],
  ['iana-rdap', 'IANA TLD RDAP Registries'],
  ['opensanctions', 'OpenSanctions Watchlists'],
  ['dataportals-apis', 'Open Gov Portals & No-Key APIs'],
  ['osintshifu', 'osintshifu/awesome-osint-repos'],
  ['awesome-osint-arsenal', 'rawfilejson/awesome-osint-arsenal'],
  ['jivoi', 'jivoi/awesome-osint'],
  ['awelist', 'awelist/awesome-osint'],
  ['curated-modern', 'Curated-Modern-OSINT-Tools'],
  ['astrosp', 'Astrosp/Awesome-OSINT-List'],
];

function buildDistSegments(bySource) {
  const sumKeys = (keys) => keys.reduce((acc, k) => acc + (Number(bySource?.[k]) || 0), 0);
  const groups = [
    ['Social & Account', 'var(--cyan)', sumKeys(['whatsmyname-maigret', 'local-repo-sites'])],
    ['CTI & DFIR', 'var(--amber)', sumKeys(['awesome-cti-dfir', 'awesome-forensics', 'misp-feeds'])],
    ['GEOINT & GIS', 'var(--emerald)', sumKeys(['awesome-geospatial', 'awesome-web-arch'])],
    ['Awesome & Open Lists', 'var(--violet)', sumKeys(['astrosp', 'jivoi', 'cipher387', 'awesome-osint-arsenal', 'awesome-cli-selfhosted', 'awesome-blockchain', 'osint-framework', 'osintshifu', 'curated-modern', 'awelist'])],
    ['Gov / RDAP / APIs', '#38bdf8', sumKeys(['dataportals-apis', 'iana-rdap', 'opensanctions', 'awesome-public-datasets'])],
    ['Core / Bellingcat / IT', '#fb923c', sumKeys(['core', 'bellingcat', 'inteltechniques'])],
  ];
  const tot = groups.reduce((acc, g) => acc + g[2], 0) || 1;
  return groups.map(([lbl, col, cnt]) => [lbl, col, cnt ? Math.max(2, (cnt / tot) * 100) : 0, cnt]);
}

export async function refreshCatalogue() {
  state.catalogue.loading = true;
  notify();
  try {
    const res = await api.queryTools({
      q: state.catalogue.q,
      source: state.catalogue.source,
      mode: state.catalogue.mode,
      policy: state.catalogue.policy,
      accepts: state.catalogue.accepts,
      offset: state.catalogue.offset,
      limit: state.catalogue.limit,
    });
    state.catalogue.total = res.total;
    state.catalogue.items = res.items;
  } catch (err) {
    showToast(err.message, 'err');
  } finally {
    state.catalogue.loading = false;
    notify();
  }
}

export function renderCatalogueView() {
  const c = state.catalogue;
  const s = state.summary || {};
  const pageNum = Math.floor(c.offset / c.limit) + 1;
  const totalPages = Math.max(1, Math.ceil(c.total / c.limit));
  const startIdx = c.total ? c.offset + 1 : 0;
  const endIdx = Math.min(c.offset + c.items.length, c.total);
  const hasActiveFilter = Boolean(c.q || c.source !== 'all' || c.policy !== 'free_usable' || c.mode !== 'all' || c.accepts !== 'all');

  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between mb-3">
          <div>
            <div class="stat-label">Read-Only Markdown Source of Truth • Zero Paid APIs</div>
            <h2 style="font-family:var(--font-display);font-size:24px;margin:4px 0 2px;letter-spacing:-0.02em;">
              Free OSINT Tool Vault — ${(s.total_unique || 20416).toLocaleString()} Tools
            </h2>
            <p class="card-subtitle">
              Unified across ${(s.raw_rows_parsed || 23329).toLocaleString()} parsed rows in <code>TOOL_LIST.md</code>, <code>TOOL_LIST_BELLINGCAT.md</code>, and <code>TOOL_LIST_INTEL_TECHNIQUES.md</code>.
            </p>
          </div>
          <div class="flex-row">
            <div class="segmented-group" role="group" aria-label="Catalogue layout">
              <button class="btn btn-xs ${c.viewMode === 'grid' ? 'btn-primary' : ''}" data-cat-view="grid">Grid</button>
              <button class="btn btn-xs ${c.viewMode === 'table' ? 'btn-primary' : ''}" data-cat-view="table">Table</button>
            </div>
            ${hasActiveFilter ? `<button class="btn btn-xs btn-rose" id="cat-reset">Reset Filters</button>` : ''}
            <span class="badge badge-amber">${Number(c.total || 0).toLocaleString()} matching</span>
          </div>
        </div>

        <div class="dist-bar mb-2" aria-hidden="true">
          ${buildDistSegments(s.by_source).map(([lbl, col, pct, cnt]) => `<div class="dist-seg" style="width:${pct.toFixed(1)}%;background:${col};" title="${esc(lbl)}: ${cnt.toLocaleString()} entries"></div>`).join('')}
        </div>
        <div class="flex-row" style="gap:14px;">
          ${buildDistSegments(s.by_source).map(([lbl, col, , cnt]) => `<span class="small muted" style="display:inline-flex;align-items:center;gap:5px;"><span style="width:7px;height:7px;border-radius:50%;background:${col};"></span>${esc(lbl)}${cnt ? ` <span class="mono" style="opacity:0.8;">(${cnt.toLocaleString()})</span>` : ''}</span>`).join('')}
        </div>
      </div>

      <div class="card card-compact mb-4">
        <div class="grid-4">
          <div class="search-clear-wrap">
            <input class="input" id="cat-search" value="${esc(c.q)}" placeholder="Search tools... (press /)" />
            ${c.q ? `<button class="search-clear-btn" id="cat-search-clear" title="Clear search">×</button>` : ''}
          </div>
          <select class="select" id="cat-source">
            ${SOURCES.map(([val, lbl]) => `<option value="${val}" ${c.source === val ? 'selected' : ''}>${esc(lbl)}</option>`).join('')}
          </select>
          <select class="select" id="cat-policy">
            <option value="free_usable" ${c.policy === 'free_usable' ? 'selected' : ''}>Free & Usable Only (Default)</option>
            <option value="all" ${c.policy === 'all' ? 'selected' : ''}>All Policy Statuses</option>
            <option value="active_free" ${c.policy === 'active_free' ? 'selected' : ''}>Active Free Only</option>
            <option value="free_caveat" ${c.policy === 'free_caveat' ? 'selected' : ''}>Free w/ Caveat</option>
            <option value="excluded_paid" ${c.policy === 'excluded_paid' ? 'selected' : ''}>Rejected Paid / Commercial</option>
            <option value="blocked_policy" ${c.policy === 'blocked_policy' ? 'selected' : ''}>Blocked Offensive Policy</option>
            <option value="blocked_malware" ${c.policy === 'blocked_malware' ? 'selected' : ''}>Blocked Malware Risk</option>
            <option value="reference" ${c.policy === 'reference' ? 'selected' : ''}>Reference / Guides</option>
            <option value="hardware" ${c.policy === 'hardware' ? 'selected' : ''}>Hardware Devices</option>
          </select>
          <div class="flex-row" style="flex-wrap:nowrap;">
            <select class="select" id="cat-mode" style="flex:1;">
              <option value="all" ${c.mode === 'all' ? 'selected' : ''}>All Modes</option>
              <option value="url" ${c.mode === 'url' ? 'selected' : ''}>URL</option>
              <option value="cli" ${c.mode === 'cli' ? 'selected' : ''}>CLI</option>
              <option value="manual" ${c.mode === 'manual' ? 'selected' : ''}>Manual</option>
              <option value="mcp_agent" ${c.mode === 'mcp_agent' ? 'selected' : ''}>MCP / Agent</option>
              <option value="skill_reference" ${c.mode === 'skill_reference' ? 'selected' : ''}>Skill Ref</option>
            </select>
            <select class="select" id="cat-accepts" style="flex:1;">
              <option value="all" ${c.accepts === 'all' ? 'selected' : ''}>All Inputs</option>
              ${['username', 'email', 'phone', 'domain', 'ip', 'location', 'image', 'name', 'company', 'wallet', 'plate', 'date', 'document', 'any']
                .map((a) => `<option value="${a}" ${c.accepts === a ? 'selected' : ''}>${a}</option>`)
                .join('')}
            </select>
          </div>
        </div>
      </div>

      ${
        c.loading
          ? '<div class="card muted" style="display:flex;align-items:center;gap:10px;"><span class="spinner"></span> Querying 20,000+ tool vault...</div>'
          : !c.items.length
            ? '<div class="card muted">No tools matched these filters. Try resetting filters or broadening search keywords.</div>'
            : c.viewMode === 'table'
              ? `<div class="card card-compact">
                  <div class="table-wrap">
                    <table class="data-table">
                      <thead><tr><th>Tool</th><th>Category</th><th>Description</th><th>Source & Mode</th><th>Action</th></tr></thead>
                      <tbody>
                        ${c.items
                          .map(
                            (t) => `
                          <tr>
                            <td><strong>${esc(t.name)}</strong><div class="small mt-1">${policyBadge(t.policy_status)}</div></td>
                            <td class="small mono muted">${esc(t.category)}</td>
                            <td class="small" style="max-width:340px;">${esc((t.description || '').slice(0, 140))}</td>
                            <td>${modeBadge(t.mode)}<div class="small mono muted mt-1">${esc((t.source_lists || []).join(', '))}</div></td>
                            <td>
                              <div class="flex-row">
                                ${safeUrl(t.url) ? `<a class="btn btn-xs" href="${esc(safeUrl(t.url))}" target="_blank" rel="noopener noreferrer">Link ↗</a>` : ''}
                                <button class="btn btn-xs btn-cyan" data-inspect-tool="${esc(t.tool_id)}">Dossier</button>
                              </div>
                            </td>
                          </tr>
                        `
                          )
                          .join('')}
                      </tbody>
                    </table>
                  </div>
                </div>`
              : `<div class="grid-auto">
                  ${c.items
                    .map(
                      (t) => `
                    <div class="card card-compact" style="display:flex;flex-direction:column;justify-content:space-between;gap:10px;">
                      <div>
                        <div class="flex-between">
                          <strong style="font-size:13.8px;line-height:1.25;">${esc(t.name)}</strong>
                          ${modeBadge(t.mode)}
                        </div>
                        <div class="small mono muted mt-1">${esc(t.category)}</div>
                        <p class="small mt-2 mb-2 line-clamp-3" style="color:var(--text-secondary);" title="${esc(t.description || '')}">${esc(t.description || 'No description provided.')}</p>
                      </div>
                      <div>
                        <div class="flex-row mb-2">
                          ${policyBadge(t.policy_status)}
                          ${(t.accepts || []).slice(0, 3).map((a) => `<span class="badge">${esc(a)}</span>`).join('')}
                        </div>
                        <div class="flex-between">
                          <span class="small mono muted">${esc((t.source_lists || []).join(', '))}</span>
                          <div class="flex-row">
                            ${safeUrl(t.url) ? `<a class="btn btn-xs" href="${esc(safeUrl(t.url))}" target="_blank" rel="noopener noreferrer">Link ↗</a>` : ''}
                            <button class="btn btn-xs btn-cyan" data-inspect-tool="${esc(t.tool_id)}">Dossier</button>
                          </div>
                        </div>
                      </div>
                    </div>
                  `
                    )
                    .join('')}
                </div>`
      }

      <div class="flex-between mt-4">
        <span class="small mono muted">Showing ${startIdx.toLocaleString()}–${endIdx.toLocaleString()} of ${Number(c.total || 0).toLocaleString()} tools</span>
        <div class="flex-row">
          <button class="btn btn-sm" id="cat-prev" ${c.offset === 0 ? 'disabled' : ''}>← Prev</button>
          <span class="small mono muted">Page <input class="page-jump" id="cat-page-jump" type="number" min="1" max="${totalPages}" value="${pageNum}" aria-label="Jump to catalogue page" /> of ${totalPages.toLocaleString()}</span>
          <button class="btn btn-sm" id="cat-next" ${c.offset + c.limit >= c.total ? 'disabled' : ''}>Next →</button>
        </div>
      </div>
    </div>
  `;
}

let searchTimer = null;

export function bindCatalogueEvents(root) {
  const searchEl = root.querySelector('#cat-search');
  if (searchEl) {
    searchEl.addEventListener('input', () => {
      state.catalogue.q = searchEl.value;
      state.catalogue.offset = 0;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        refreshCatalogue().then(() => {
          const el = document.querySelector('#cat-search');
          if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
        });
      }, 220);
    });
  }

  root.querySelectorAll('[data-cat-view]').forEach((btn) => {
    btn.addEventListener('click', () => { state.catalogue.viewMode = btn.dataset.catView; notify(); });
  });

  for (const [id, key] of [
    ['#cat-source', 'source'],
    ['#cat-policy', 'policy'],
    ['#cat-mode', 'mode'],
    ['#cat-accepts', 'accepts'],
  ]) {
    const el = root.querySelector(id);
    if (el) {
      el.addEventListener('change', () => { state.catalogue[key] = el.value; state.catalogue.offset = 0; refreshCatalogue(); });
    }
  }

  root.querySelector('#cat-reset')?.addEventListener('click', () => {
    state.catalogue.q = '';
    state.catalogue.source = 'all';
    state.catalogue.mode = 'all';
    state.catalogue.policy = 'free_usable';
    state.catalogue.accepts = 'all';
    state.catalogue.offset = 0;
    refreshCatalogue();
  });

  root.querySelector('#cat-search-clear')?.addEventListener('click', () => {
    state.catalogue.q = '';
    state.catalogue.offset = 0;
    refreshCatalogue();
  });

  root.querySelector('#cat-page-jump')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const maxP = Math.max(1, Math.ceil(state.catalogue.total / state.catalogue.limit));
      const p = Math.min(Math.max(1, Number(e.target.value) || 1), maxP);
      state.catalogue.offset = (p - 1) * state.catalogue.limit;
      refreshCatalogue();
    }
  });

  root.querySelector('#cat-prev')?.addEventListener('click', () => {
    state.catalogue.offset = Math.max(0, state.catalogue.offset - state.catalogue.limit);
    refreshCatalogue();
  });
  root.querySelector('#cat-next')?.addEventListener('click', () => {
    state.catalogue.offset += state.catalogue.limit;
    refreshCatalogue();
  });
  root.querySelectorAll('[data-inspect-tool]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tool = state.catalogue.items.find((t) => t.tool_id === btn.dataset.inspectTool);
      if (tool) { state.drawerTool = tool; notify(); }
    });
  });
}
