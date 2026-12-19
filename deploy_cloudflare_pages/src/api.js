/** PARALLAX Backend API Client (auto-attaches Firebase ID Token when signed in) */

import { getCurrentIdToken } from './auth/firebaseAuth.js?v=20261219h';

function accountHeaders() {
  const h = {};
  const fbTok = getCurrentIdToken();
  if (fbTok) {
    h['Authorization'] = `Bearer ${fbTok}`;
  }
  try {
    const aid = localStorage.getItem('parallax_account_id') || '';
    if (aid && /^[a-zA-Z0-9._-]{1,64}$/.test(aid)) {
      h['X-PARALLAX-Account'] = aid;
    }
  } catch {}
  return h;
}

async function request(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...accountHeaders(), ...(options.headers || {}) },
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const err = new Error(data.detail || data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

async function downloadExport(runId, ext) {
  const path = ext === 'pdf'
    ? `/api/runs/${encodeURIComponent(runId)}/export.pdf`
    : `/api/runs/${encodeURIComponent(runId)}/export.html?download=1`;
  const res = await fetch(path, { headers: { ...accountHeaders() } });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      detail = data.detail || data.error || detail;
    } catch {}
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${runId}_PARALLAX_Dossier.${ext}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

export const api = {
  health: () => request('/api/health'),
  aiStatus: () => request('/api/ai/status'),
  updateAiConfig: (payload) => request('/api/ai/config', { method: 'POST', body: JSON.stringify(payload) }),
  testAi: () => request('/api/ai/test', { method: 'POST' }),
  toolsSummary: () => request('/api/tools/summary'),
  reloadTools: () => request('/api/tools/reload', { method: 'POST' }),
  queryTools: (params) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/api/tools?${qs}`);
  },
  doctor: () => request('/api/doctor'),
  integratedTools: () => request('/api/integrated-tools'),
  executeTools: (payload) => request('/api/investigate/execute', { method: 'POST', body: JSON.stringify(payload) }),
  formatFindings: (payload) => request('/api/investigate/format-findings', { method: 'POST', body: JSON.stringify(payload) }),
  extractEntities: (payload) => request('/api/investigate/extract', { method: 'POST', body: JSON.stringify(payload) }),
  uploadImage: (payload) => request('/api/upload/image', { method: 'POST', body: JSON.stringify(payload) }),
  inspectImage: (payload) => request('/api/investigate/inspect-image', { method: 'POST', body: JSON.stringify(payload) }),
  buildPlan: (knownInformation) =>
    request('/api/investigate/plan', { method: 'POST', body: JSON.stringify({ known_information: knownInformation }) }),
  aiJudgeCandidates: (candidates, entityPairs) =>
    request('/api/investigate/ai-judge', {
      method: 'POST',
      body: JSON.stringify({ candidates, entity_pairs: entityPairs }),
    }),
  synthesizeReport: (payload) => request('/api/investigate/report', { method: 'POST', body: JSON.stringify(payload) }),
  chatCase: (payload) => request('/api/investigate/chat', { method: 'POST', body: JSON.stringify(payload) }),
  resetChat: (payload) => request('/api/investigate/chat/reset', { method: 'POST', body: JSON.stringify(payload) }),
  cacheStats: () => request('/api/cache/stats'),
  clearCache: () => request('/api/cache/clear', { method: 'POST' }),
  listRuns: () => request('/api/runs'),
  loadRun: (runId) => request(`/api/runs/${encodeURIComponent(runId)}`),
  graphUrl: (runId) => `/api/runs/${encodeURIComponent(runId)}/graph.html`,
  exportHtmlUrl: (runId) => `/api/runs/${encodeURIComponent(runId)}/export.html`,
  exportPdfUrl: (runId) => `/api/runs/${encodeURIComponent(runId)}/export.pdf`,
  downloadExport,
  billingStatus: () => request('/api/billing/status'),
  updateBillingAccount: (payload) => request('/api/billing/account', { method: 'POST', body: JSON.stringify(payload) }),
  authMe: () => request('/api/auth/me'),
  authSignIn: (payload) => request('/api/auth/session', { method: 'POST', body: JSON.stringify(payload) }),
  authLogout: () => request('/api/auth/logout', { method: 'POST' }),
  createPortalSession: () => request('/api/billing/portal-session', { method: 'POST' }),
  launchpad: (params) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/api/launchpad?${qs}`);
  },
};
