import { api } from '../api.js?v=20261219h';
import { notify, showToast, state } from '../state.js?v=20261219h';
import { esc } from '../utils.js?v=20261219h';

export async function refreshDiagnostics() {
  try {
    const [ai, doc, cache] = await Promise.all([api.aiStatus(), api.doctor(), api.cacheStats()]);
    state.aiStatus = ai;
    state.doctor = doc;
    state.cacheStats = cache;
    notify();
  } catch (err) {
    showToast(err.message, 'err');
  }
}

export function renderSettingsView() {
  const ai = state.aiStatus || {};
  const doc = state.doctor || {};
  const sum = state.summary || {};
  const stats = sum.file_stats || {};
  const itCats = sum.inteltechniques_categories || [];
  const bins = doc.binaries || {};
  const gpu = doc.gpu || {};
  const allInt = doc.integrated_tools || doc.integrated_50 || state.integrated50 || [];
  const cliC = allInt.filter((t) => t.type === 'cli').length;
  const pyC = allInt.filter((t) => t.type === 'python_live').length;
  const urlC = allInt.filter((t) => t.type === 'url').length;
  const readyC = allInt.filter((t) => t.available).length;
  const winOnlyC = allInt.filter((t) => t.platform === 'windows').length;

  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between">
          <div>
            <div class="stat-label">System Core, GPU Engine &amp; Tool Readiness</div>
            <h2 style="font-family:var(--font-display);font-size:22px;margin:4px 0 2px;">Core &amp; AI Diagnostics</h2>
            <p class="card-subtitle">Python ${esc(doc.python_version || '3.11')} • ${esc(gpu.primary_gpu || 'CPU Engine')} • ${allInt.length.toLocaleString()} integrated tools ready</p>
          </div>
          <div class="flex-row">
            <span class="badge badge-emerald">✓ Ready: ${readyC.toLocaleString()} / ${allInt.length.toLocaleString()}</span>
            <span class="badge ${gpu.opencl_active ? 'badge-violet' : 'badge-amber'}">${gpu.opencl_active ? 'OpenCL UMat ON' : 'CPU Mode'}</span>
          </div>
        </div>
      </div>

      <div class="grid-4 mb-4">
        <div class="stat-card accent-emerald"><div class="stat-label">Unique Catalog Tools</div><div class="stat-value" style="color:var(--emerald);">${(sum.total_unique || 0).toLocaleString()}</div><div class="stat-note">${(sum.raw_rows_parsed || 0).toLocaleString()} raw • ${(sum.duplicates_merged || 0).toLocaleString()} merged</div></div>
        <div class="stat-card accent-cyan"><div class="stat-label">Python Live APIs</div><div class="stat-value" style="color:var(--cyan);">${pyC.toLocaleString()}</div><div class="stat-note">Keyless live protocol probes</div></div>
        <div class="stat-card accent-amber"><div class="stat-label">Installed CLIs</div><div class="stat-value" style="color:var(--amber);">${cliC.toLocaleString()}</div><div class="stat-note">${Object.values(bins).filter(Boolean).length}/${Object.keys(bins).length} host binaries verified</div></div>
        <div class="stat-card accent-violet"><div class="stat-label">URL / Dork Pivots</div><div class="stat-value" style="color:var(--violet);">${urlC.toLocaleString()}</div><div class="stat-note">${(allInt.length - winOnlyC).toLocaleString()} cross-platform</div></div>
      </div>

      <div class="grid-2 mb-4">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Free AI Provider &amp; Dual-Model Config</h2>
              <p class="card-subtitle">Stored server-side in <code>.env</code> (masked in UI).</p>
            </div>
            <span class="badge ${ai.has_key && !ai.offline_only ? 'badge-emerald' : 'badge-amber'}">
              ${ai.offline_only ? 'Offline Regex Only' : ai.has_key ? 'Key Active' : 'No Key'}
            </span>
          </div>

          <div class="mb-3">
            <label class="stat-label">Provider</label>
            <select class="select mt-2" id="cfg-provider">
              <option value="gemini" ${ai.provider === 'gemini' ? 'selected' : ''}>Google Gemini (Free Tier)</option>
              <option value="groq" ${ai.provider === 'groq' ? 'selected' : ''}>Groq (Free Tier)</option>
              <option value="openrouter" ${ai.provider === 'openrouter' ? 'selected' : ''}>OpenRouter (Free Models)</option>
              <option value="ollama" ${ai.provider === 'ollama' ? 'selected' : ''}>Ollama (Local Offline)</option>
            </select>
          </div>

          <div class="mb-3">
            <label class="stat-label">Extraction / Classification Model</label>
            <input class="input mono mt-2" id="cfg-model" value="${esc(ai.model || 'gemini-3.5-flash-lite')}" />
            <label class="stat-label mt-2" style="display:block;">Synthesis &amp; Chat Model</label>
            <input class="input mono mt-1" id="cfg-synth-model" value="${esc(ai.synthesis_model || 'gemini-4-hydrogen')}" />
            <div class="flex-row mt-2">
              ${(ai.available_models || ['gemini-4-hydrogen', 'gemini-3.5-flash-lite', 'gemini-3.1-flash-lite', 'gemini-flash-lite-latest', 'gemini-3-flash-preview'])
                .map((m) => `<button class="btn btn-xs ${ai.model === m ? 'btn-cyan' : ''}" data-pick-model="${esc(m)}">${esc(m)}</button>`)
                .join('')}
            </div>
          </div>

          <div class="mb-3">
            <label class="stat-label">API Key (Masked: <span class="mono">${esc(ai.masked_key || 'none')}</span>)</label>
            <input class="input mono mt-2" type="password" id="cfg-key" placeholder="Leave blank to keep existing key..." />
          </div>

          <div class="mb-3">
            <label class="checkbox-row small">
              <input type="checkbox" id="cfg-offline" ${ai.offline_only ? 'checked' : ''} />
              <span>Force Offline Regex / Template Fallback (zero external AI calls)</span>
            </label>
          </div>

          <div class="flex-between">
            <button class="btn btn-cyan" id="btn-test-ai">Test AI Connection</button>
            <button class="btn btn-primary" id="btn-save-ai">Save Config to .env</button>
          </div>
          <div id="ai-test-output" class="small mono mt-3 muted"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">3-Markdown Integrity &amp; 24h Cache</h2>
              <p class="card-subtitle">Cache: <span class="mono">${state.cacheStats?.active_24h ?? doc.cache?.active_24h ?? 0} active (24h TTL)</span></p>
            </div>
            <div class="flex-row">
              <button class="btn btn-sm" id="btn-clear-cache">Clear Cache</button>
              <button class="btn btn-sm" id="btn-reload-md">Reload .md</button>
            </div>
          </div>

          <div class="table-wrap mb-3">
            <table class="data-table">
              <thead><tr><th>Catalogue File</th><th>Lines</th><th>SHA-256 Prefix</th></tr></thead>
              <tbody>
                ${Object.entries(stats)
                  .map(
                    ([fname, info]) => `
                  <tr>
                    <td class="mono"><strong>${esc(fname)}</strong></td>
                    <td class="mono">${Number(info.lines || 0).toLocaleString()}</td>
                    <td class="mono small muted" title="${esc(info.sha256)}">${esc((info.sha256 || '').slice(0, 18))}...</td>
                  </tr>
                `
                  )
                  .join('')}
              </tbody>
            </table>
          </div>

          <div class="stat-label mb-2">GPU &amp; Hardware Acceleration</div>
          <div class="flex-row">
            <span class="badge ${gpu.available ? 'badge-emerald' : 'badge-amber'}">${gpu.available ? '✓' : '·'} ${esc(gpu.primary_gpu || 'CPU')}</span>
            <span class="badge">Workers: ${gpu.recommended_workers || 24}</span>
            ${(gpu.accelerated_tasks || []).map((t) => `<span class="badge">${esc(t)}</span>`).join('')}
          </div>
        </div>
      </div>

      ${(() => {
        const srcEntries = Object.entries(sum.by_source || {}).sort((a, b) => b[1] - a[1]);
        const maxSrc = srcEntries[0]?.[1] || 1;
        if (!srcEntries.length) return '';
        return `
          <div class="card mb-4">
            <div class="card-header">
              <div>
                <h3 class="card-title">Catalogue Source Breakdown (${srcEntries.length} Open Sources)</h3>
                <p class="card-subtitle">Live deduplicated entry counts across all 3 Markdown source-of-truth catalogues.</p>
              </div>
              <span class="badge badge-cyan">${(sum.total_unique || 0).toLocaleString()} unique</span>
            </div>
            <div class="source-bar-grid">
              ${srcEntries
                .map(
                  ([k, cnt]) => `
                <div class="source-bar-row">
                  <div class="flex-between" style="font-size:11.5px;">
                    <span class="mono">${esc(k)}</span>
                    <span class="mono muted">${Number(cnt).toLocaleString()}</span>
                  </div>
                  <div class="source-bar-track"><div class="source-bar-fill" style="width:${Math.max(2, (cnt / maxSrc) * 100).toFixed(1)}%;"></div></div>
                </div>
              `
                )
                .join('')}
            </div>
          </div>
        `;
      })()}

      <div class="card mb-4">
        <div class="card-header">
          <div>
            <h3 class="card-title">Host &amp; .venv Binary Matrix</h3>
            <p class="card-subtitle">All ${Object.keys(bins).length} probed CLI tools, forensics binaries, Go executables, and native shims.</p>
          </div>
          <span class="badge badge-emerald">${Object.values(bins).filter(Boolean).length} / ${Object.keys(bins).length} Ready</span>
        </div>
        <div class="flex-row">
          ${Object.entries(bins)
            .map(([b, ok]) => `<span class="badge ${ok ? 'badge-emerald' : 'badge-rose'}">${ok ? '✓' : '✕'} ${esc(b)}</span>`)
            .join('')}
        </div>
      </div>

      <div class="card">
        <h3 class="card-title mb-2">IntelTechniques 25 Category Coverage Audit</h3>
        <p class="card-subtitle mb-3">From <code>TOOL_LIST_INTEL_TECHNIQUES.md</code>: all 25 categories expanded with free query buttons and URL templates (zero paid/freemium brokers).</p>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>#</th><th>Category</th><th>Fully Free?</th><th>Notes</th></tr></thead>
            <tbody>
              ${itCats
                .map(
                  (c) => `
                <tr>
                  <td class="mono">${esc(c.index)}</td>
                  <td><strong>${esc(c.category)}</strong></td>
                  <td><span class="badge ${c.fully_free.includes('Yes') ? 'badge-emerald' : 'badge-amber'}">${esc(c.fully_free)}</span></td>
                  <td class="small muted">${esc(c.notes)}</td>
                </tr>
              `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

export function bindSettingsEvents(root) {
  root.querySelectorAll('[data-pick-model]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const inp = root.querySelector('#cfg-model');
      if (inp) inp.value = btn.dataset.pickModel;
    });
  });

  root.querySelector('#btn-save-ai')?.addEventListener('click', async () => {
    try {
      const payload = {
        provider: root.querySelector('#cfg-provider').value,
        model: root.querySelector('#cfg-model').value.trim(),
        synthesis_model: root.querySelector('#cfg-synth-model')?.value.trim() || undefined,
        offline_only: root.querySelector('#cfg-offline').checked,
      };
      const k = root.querySelector('#cfg-key').value.trim();
      if (k) payload.api_key = k;
      state.aiStatus = await api.updateAiConfig(payload);
      notify();
      showToast('Saved AI configuration', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  root.querySelector('#btn-test-ai')?.addEventListener('click', async () => {
    const out = root.querySelector('#ai-test-output');
    if (out) out.textContent = 'Testing live AI connection...';
    try {
      const res = await api.testAi();
      if (out) {
        out.textContent = res.ok
          ? `OK — ${res.provider}/${res.model} responded in ${res.latency_ms}ms: ${JSON.stringify(res.response)}`
          : `FAILED — ${res.error}`;
      }
      showToast(res.ok ? `Connected (${res.model})` : 'AI test failed', res.ok ? 'ok' : 'err');
    } catch (err) {
      if (out) out.textContent = `ERROR — ${err.message}`;
    }
  });

  root.querySelector('#btn-reload-md')?.addEventListener('click', async () => {
    try {
      state.summary = await api.reloadTools();
      notify();
      showToast(`Reloaded ${Number(state.summary.total_unique).toLocaleString()} tools`, 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  root.querySelector('#btn-clear-cache')?.addEventListener('click', async () => {
    try {
      const res = await api.clearCache();
      state.cacheStats = res.stats || { entries: 0, active_24h: 0 };
      notify();
      showToast(`Cleared ${res.cleared_entries || 0} cached tool entries`, 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });
}
