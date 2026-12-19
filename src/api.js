/** PARALLAX Backend API Client */

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    throw new Error(data.detail || data.error || `HTTP ${res.status}`);
  }
  return data;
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
  launchpad: (params) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/api/launchpad?${qs}`);
  },
};
