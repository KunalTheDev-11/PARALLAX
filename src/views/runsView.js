import { api } from '../api.js?v=20261219d';
import { notify, resetChatState, showToast, state } from '../state.js?v=20261219d';
import { esc } from '../utils.js?v=20261219d';

let runsFilter = '';

export async function refreshRuns() {
  try {
    const res = await api.listRuns();
    state.runs = res.runs || [];
    notify();
  } catch (err) {
    showToast(err.message, 'err');
  }
}

export function renderRunsView() {
  const fq = runsFilter.trim().toLowerCase();
  const filteredRuns = fq
    ? state.runs.filter((r) => `${r.run_id} ${r.title} ${r.synthesis_mode || ''}`.toLowerCase().includes(fq))
    : state.runs;
  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between">
          <div>
            <div class="stat-label">Immutable Audit Archive • runs/</div>
            <h2 style="font-family:var(--font-display);font-size:22px;margin:4px 0 2px;">Saved Case Dossiers (${filteredRuns.length.toLocaleString()}${fq ? ` / ${state.runs.length.toLocaleString()}` : ''})</h2>
            <p class="card-subtitle">Each dossier stores verbatim raw input, authorization seal, 3-Markdown SHA-256 checksums, interactive <code>graph.html</code>, and Markdown/JSON reports.</p>
          </div>
          <div class="flex-row">
            <div class="search-clear-wrap" style="width:230px;">
              <input class="input" id="runs-filter-input" value="${esc(runsFilter)}" placeholder="Filter dossiers..." />
              ${runsFilter ? `<button class="search-clear-btn" id="runs-filter-clear" title="Clear filter">×</button>` : ''}
            </div>
            <button class="btn btn-sm" id="runs-refresh">Refresh Archive</button>
          </div>
        </div>
      </div>

      <div class="card">
        ${
          filteredRuns.length
            ? `<div class="table-wrap">
                <table class="data-table">
                  <thead>
                    <tr>
                      <th>Run ID</th>
                      <th>Case Title</th>
                      <th>Created (UTC)</th>
                      <th>Engine</th>
                      <th>Auth Seal</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filteredRuns
                      .map(
                        (r) => `
                      <tr>
                        <td class="mono" style="white-space:nowrap;">${esc(r.run_id)}</td>
                        <td><strong>${esc(r.title)}</strong></td>
                        <td class="small mono muted" style="white-space:nowrap;">${esc(r.created_at)}</td>
                        <td><span class="badge badge-cyan">${esc(r.synthesis_mode || 'template')}</span></td>
                        <td><span class="badge ${r.authorization_confirmed ? 'badge-emerald' : 'badge-rose'}">${r.authorization_confirmed ? 'Confirmed' : 'Missing'}</span></td>
                        <td>
                          <div class="flex-row" style="flex-wrap:nowrap;">
                            <button class="btn btn-xs btn-primary" data-load-run="${esc(r.run_id)}">Open Studio</button>
                            <a class="btn btn-xs btn-cyan" href="${esc(api.graphUrl(r.run_id))}" target="_blank" rel="noopener noreferrer">Graph ↗</a>
                          </div>
                        </td>
                      </tr>
                    `
                      )
                      .join('')}
                  </tbody>
                </table>
              </div>`
            : `<div class="alert alert-cyan"><span>i</span><div>No saved investigation runs yet. Complete an investigation inside <strong>01 Investigate</strong> to archive a dossier here.</div></div>`
        }
      </div>
    </div>
  `;
}

export function bindRunsEvents(root) {
  root.querySelector('#runs-refresh')?.addEventListener('click', refreshRuns);
  const rf = root.querySelector('#runs-filter-input');
  if (rf) {
    rf.addEventListener('input', () => {
      runsFilter = rf.value;
      notify();
      const el = document.querySelector('#runs-filter-input');
      if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
    });
  }
  root.querySelector('#runs-filter-clear')?.addEventListener('click', () => { runsFilter = ''; notify(); });
  root.querySelectorAll('[data-load-run]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const data = await api.loadRun(btn.dataset.loadRun);
        state.rawInput = data.raw_input || '';
        state.authConfirmed = Boolean(data.metadata?.authorization_confirmed);
        state.extractionResult = data.known_information || null;
        state.triageNotes = data.triage_notes || [];
        state.reportResult = {
          run_id: data.run_id,
          report: data.report,
          markdown: data.markdown,
        };
        resetChatState(data.run_id);
        api.resetChat({ session_id: state.chat.sessionId, run_id: data.run_id }).catch(() => {});
        if (data.known_information?.known_information) {
          state.executionPlan = await api.buildPlan(data.known_information.known_information);
        }
        state.view = 'investigate';
        state.step = 5;
        notify();
        showToast(`Loaded ${data.run_id}`, 'ok');
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
  });
}
