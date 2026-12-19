import { api } from '../api.js?v=20261219h';
import { SAMPLE_CASES, notify, resetChatState, showToast, state } from '../state.js?v=20261219h';
import { copyText, downloadFile, esc, modeBadge, policyBadge, renderMarkdown, safeUrl } from '../utils.js?v=20261219h';

let planFilterTimer = null;

const BUCKET_LABELS = {
  names: 'Names',
  usernames: 'Usernames',
  emails: 'Emails',
  phones: 'Phone Numbers',
  domains: 'Domains',
  ips: 'IP Addresses',
  social_handles: 'Social Handles',
  wallets: 'Crypto Wallets',
  plates: 'License Plates',
  locations: 'Locations',
  dates: 'Dates',
  companies: 'Companies',
  documents: 'Documents & Files',
  images: 'Images / Media',
  other: 'Other Leads',
};

const BUCKET_ACCENTS = {
  names: 'var(--amber)',
  usernames: 'var(--cyan)',
  emails: 'var(--emerald)',
  phones: 'var(--violet)',
  domains: 'var(--cyan)',
  ips: 'var(--violet)',
  wallets: 'var(--amber)',
  locations: 'var(--emerald)',
  dates: 'var(--amber)',
  images: 'var(--cyan)',
};

function scanLiveRadar(text, imgCount) {
  const s = String(text || '');
  const emails = (s.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).length;
  const ips = (s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:.]+/g) || []).length;
  const doms = (s.match(/\b(?:[a-zA-Z0-9\u0400-\u04FF-]+\.)+(?:com|org|net|io|ai|gov|edu|example|de|uk|pl|ch|au|no|xyz|info)\b/gi) || []).length;
  const handles = (s.match(/(?:^|[\s,(])@[A-Za-z0-9_.-]{2,}/g) || []).length;
  const wallets = (s.match(/\b(?:0x[0-9a-fA-F]{40}|(?:1|3)[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{11,71}|[1-9A-HJ-NP-Za-km-z]{32,44})\b/g) || []).length;
  const dates = (s.match(/\b20\d{2}-\d{2}-\d{2}\b/g) || []).length;
  return [
    ['Emails', emails],
    ['Domains', doms],
    ['IPs', ips],
    ['Handles', handles],
    ['Wallets', wallets],
    ['Dates', dates],
    ['Images', imgCount || 0],
    ['Chars', s.length],
    ['Words', s.trim() ? s.trim().split(/\s+/).length : 0],
  ];
}

function renderStepper() {
  const totalTools = (state.summary?.total_unique || 20416).toLocaleString();
  const steps = [
    { id: 1, title: 'Intake & Gate', sub: 'Case text & images', enabled: true },
    { id: 2, title: 'Entity Board', sub: 'Knowns & guardrails', enabled: Boolean(state.extractionResult) },
    { id: 3, title: 'Tool Matrix', sub: `${totalTools} tools`, enabled: Boolean(state.executionPlan) },
    { id: 4, title: 'Audit & Triage', sub: 'Funnel & findings', enabled: Boolean(state.executionPlan) },
    { id: 5, title: 'Report Studio', sub: 'Dossier, Graph & AI', enabled: Boolean(state.executionPlan) },
  ];

  return `
    <div class="stepper" role="tablist" aria-label="Investigation pipeline steps">
      ${steps
        .map((s) => {
          const isAct = state.step === s.id;
          const isDone =
            (s.id === 1 && Boolean(state.extractionResult)) ||
            (s.id === 2 && Boolean(state.executionPlan)) ||
            (s.id === 3 && state.step > 3) ||
            (s.id === 4 && Boolean(state.reportResult)) ||
            (s.id === 5 && Boolean(state.reportResult));
          return `
            <button class="step-pill ${isAct ? 'active' : ''} ${isDone ? 'done' : ''}"
                    data-goto-step="${s.id}" ${s.enabled ? '' : 'disabled'}>
              <span class="step-num">${isDone && !isAct ? '✓' : s.id}</span>
              <div style="min-width:0;">
                <div style="font-weight:700;font-size:12.5px;white-space:nowrap;">${esc(s.title)}</div>
                <div class="small muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(s.sub)}</div>
              </div>
            </button>
          `;
        })
        .join('')}
    </div>
  `;
}

function renderRadarHtml() {
  const metrics = scanLiveRadar(state.rawInput, state.uploadedImages.length);
  return metrics
    .map(
      ([lbl, val]) => `
    <div class="radar-cell ${val > 0 && lbl !== 'Chars' && lbl !== 'Words' ? 'hit' : ''}">
      <div class="radar-num" style="color:${val > 0 && lbl !== 'Chars' && lbl !== 'Words' ? 'var(--cyan)' : 'var(--text-primary)'};">${Number(val).toLocaleString()}</div>
      <div class="radar-lbl">${esc(lbl)}</div>
    </div>
  `
    )
    .join('');
}

function renderStep1() {
  const sensitiveHint = /\b(minor|child|teenager|underage|home address|ssn|aadhaar)\b/i.test(state.rawInput);
  const canSubmit = state.authConfirmed && (state.rawInput.trim() || state.uploadedImages.length) && !state.busyAction;

  return `
    <div class="intake-grid animate-in">
      <div class="card">
        <div class="card-header">
          <div>
            <div class="stat-label">Plain-English Intelligence Input</div>
            <h2 class="card-title">Step 1 — Case Intake &amp; Media Evidence</h2>
            <p class="card-subtitle">Paste messy notes, handles, domains, IPs, crypto wallets, coordinates, or drop evidence photos.</p>
          </div>
          <div class="flex-row" style="flex-wrap:nowrap;">
            <label class="btn btn-sm" style="cursor:pointer;">
              <span>Load .txt / .md</span>
              <input type="file" id="intake-file-input" accept=".txt,.md,.log,.json" style="display:none;" />
            </label>
            <button class="btn btn-sm" id="btn-clear-intake">Clear</button>
          </div>
        </div>

        <div class="flex-row mb-3">
          <span class="small muted mono">PRESETS:</span>
          ${SAMPLE_CASES.map((c) => `<button class="btn btn-xs" data-sample-case="${esc(c.id)}">${esc(c.title)}</button>`).join('')}
        </div>

        <textarea
          id="raw-input-box"
          class="textarea mono"
          style="font-size:13px;"
          placeholder="Example: John Doe, Instagram @jdoe92, email jdoe@example.com, domain example.com, IP 203.0.113.10, Berlin 2023-07-14... (Ctrl+Enter to analyze)"
        >${esc(state.rawInput)}</textarea>

        <div class="image-dropzone mt-3" id="image-dropzone">
          <div class="flex-between" style="flex-wrap:nowrap;">
            <div style="flex:1;min-width:0;">
              <div style="font-weight:700;font-size:13px;">Image Forensics Deck (EXIF/GPS, pHash, ELA &amp; Vision)</div>
              <div class="small muted">Drop images, paste (Ctrl+V), or attach JPG/PNG/WEBP/TIFF files.</div>
            </div>
            <label class="btn btn-xs btn-cyan" style="cursor:pointer;">
              <span>+ Attach Image(s)</span>
              <input type="file" id="image-file-input" accept="image/*,.jpg,.jpeg,.png,.webp,.gif,.bmp,.tif,.tiff" multiple style="display:none;" />
            </label>
          </div>
          ${
            state.uploadedImages.length
              ? `<div class="image-strip mt-3">
                  ${state.uploadedImages
                    .map(
                      (img, i) => `
                    <div class="image-card">
                      <img class="img-thumb" src="${esc(img.preview_url)}" alt="${esc(img.filename)}" />
                      <div style="min-width:0;flex:1;">
                        <div class="mono" style="font-size:11.5px;font-weight:700;word-break:break-all;">${esc(img.filename)}</div>
                        <div class="small muted">${esc(img.format)} ${img.width}×${img.height}</div>
                        ${img.gps ? `<div class="small" style="color:var(--emerald);">GPS: ${img.gps.lat}, ${img.gps.lon}</div>` : '<div class="small muted">No EXIF GPS</div>'}
                        ${img.datetime_original ? `<div class="small muted">${esc(img.datetime_original)}</div>` : ''}
                        ${img.visionPreview ? `<div class="small mt-1" style="color:var(--cyan);">${esc(img.visionPreview.slice(0, 120))}</div>` : ''}
                        <div class="flex-row mt-2">
                          <button class="btn btn-xs btn-cyan" data-inspect-img="${i}" ${!state.authConfirmed || state.busyAction ? 'disabled' : ''}>EXIF + Vision</button>
                          <button class="btn btn-xs btn-rose" data-del-upload-img="${i}">×</button>
                        </div>
                      </div>
                    </div>
                  `
                    )
                    .join('')}
                </div>`
              : ''
          }
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:14px;">
        <div class="card card-compact">
          <div class="flex-between mb-2">
            <span class="stat-label">Live Pre-Intake Signal Radar</span>
            <span class="badge badge-cyan">Client-Side</span>
          </div>
          <div class="radar-grid" id="live-radar-grid">${renderRadarHtml()}</div>
        </div>

        <div class="card card-compact">
          <div class="stat-label mb-2">Engine &amp; Scan Profile</div>
          <label class="checkbox-row small mb-3">
            <input type="checkbox" id="toggle-use-ai" ${state.useAi ? 'checked' : ''} style="accent-color:var(--amber);" />
            <span>Use Gemini AI (<strong>${esc(state.aiStatus?.model || 'gemini-3.5-flash-lite')}</strong> / synthesis <strong>${esc((state.aiStatus?.synthesis_model || 'gemini-4-hydrogen').replace('gemini-', ''))}</strong>)</span>
          </label>
          <div class="segmented-group" style="width:100%;justify-content:space-between;" role="group" aria-label="Default scan profile">
            ${[
              ['fast', 'Fast (≤50)'],
              ['standard', 'Standard'],
              ['full', 'Full (All)'],
            ]
              .map(([p, lbl]) => `<button class="btn btn-xs ${state.scanProfile === p ? 'btn-primary' : ''}" style="flex:1;" data-scan-profile="${p}">${lbl}</button>`)
              .join('')}
          </div>
        </div>

        ${
          sensitiveHint
            ? `<div class="alert alert-rose"><span>⚠</span><div><strong>Sensitive-Target Guardrail:</strong> Input mentions potentially sensitive attributes. Verify lawful authority before running.</div></div>`
            : ''
        }

        <div class="auth-gate ${state.authConfirmed ? 'unlocked' : ''}">
          <label class="checkbox-row">
            <input type="checkbox" id="auth-confirm-cb" ${state.authConfirmed ? 'checked' : ''} />
            <div>
              <div style="font-weight:700;font-size:13px;">${state.authConfirmed ? '✓ Authorization Verified' : 'Authorized-Use Gate (Required)'}</div>
              <div class="small muted mt-1">
                I confirm authorization, self-audit, or lawful public-interest OSINT use. Zero paid brokers, zero privacy bypass.
              </div>
            </div>
          </label>
        </div>

        <div style="display:flex;flex-direction:column;gap:8px;">
          <button class="btn btn-primary" style="width:100%;padding:11px 16px;font-size:13.5px;" id="btn-extract-ai" ${canSubmit ? '' : 'disabled'}>
            ${state.busyAction === 'extracting' ? '<span class="spinner" aria-hidden="true"></span> Extracting Entities...' : 'Analyze with Gemini AI →'}
          </button>
          <button class="btn" style="width:100%;" id="btn-extract-regex" ${canSubmit ? '' : 'disabled'}>
            Extract Offline (Regex Fallback)
          </button>
        </div>
      </div>
    </div>
  `;
}

function renderStep2() {
  const res = state.extractionResult;
  if (!res) return '';
  const ki = res.known_information || {};
  let totalEntities = 0;
  for (const b of Object.keys(BUCKET_LABELS)) totalEntities += (ki[b] || []).length;

  return `
    <div class="animate-in">
      <div class="card mb-4">
        <div class="card-header">
          <div>
            <div class="stat-label">Structured Entity Classification</div>
            <h2 class="card-title">Step 2 — "What Is Known" Intelligence Board</h2>
            <p class="card-subtitle">${esc(res.summary || 'Structured entity extraction ready for verification.')}</p>
          </div>
          <div class="flex-row">
            <span class="badge ${res.extraction_mode === 'ai' ? 'badge-cyan' : 'badge-amber'}">
              ${res.extraction_mode === 'ai' ? `AI: ${esc(res.ai_meta?.model || 'gemini')} (${res.ai_meta?.latency_ms || 0}ms)` : 'Offline Regex'}
            </span>
            <span class="badge badge-emerald">${totalEntities} Entities</span>
          </div>
        </div>

        ${res.ai_error ? `<div class="alert alert-amber mb-3"><span>!</span><div>AI fallback triggered: <span class="mono small">${esc(res.ai_error)}</span></div></div>` : ''}
        ${(res.sensitive_warnings || []).length ? `<div class="alert alert-rose mb-3"><span>⚠</span><div>${res.sensitive_warnings.map((w) => esc(w)).join('<br>')}</div></div>` : ''}

        <div class="grid-3 mt-3">
          ${Object.entries(BUCKET_LABELS)
            .map(([bucket, label]) => {
              const items = (ki[bucket] || []).filter((it) => it.role !== 'baseline_control');
              if (!items.length) return '';
              const acc = BUCKET_ACCENTS[bucket] || 'var(--cyan)';
              return `
                <div class="entity-bucket" style="border-top:2px solid ${acc};">
                  <div class="flex-between">
                    <span class="stat-label">${esc(label)}</span>
                    <span class="badge">${items.length}</span>
                  </div>
                  ${items
                    .map((it) => {
                      const idx = (ki[bucket] || []).indexOf(it);
                      const thumbUrl = it.preview_url || (String(it.value || '').includes('runs/uploads/') ? `/api/uploads/${String(it.value).split('/').pop()}` : '');
                      return `
                      <div class="entity-chip">
                        ${bucket === 'images' && thumbUrl ? `<img class="img-thumb" style="width:42px;height:42px;" src="${esc(thumbUrl)}" alt="${esc(it.value)}" />` : ''}
                        <div style="min-width:0;flex:1;">
                          <div class="mono" style="font-size:12px;font-weight:700;word-break:break-all;">${esc(it.value)}</div>
                          <div class="small muted">${Math.round((it.confidence || 0.7) * 100)}% conf${it.context ? ` • ${esc(it.context)}` : ''}${it.gps ? ` • GPS ${it.gps.lat}, ${it.gps.lon}` : ''}</div>
                        </div>
                        <button class="btn btn-xs btn-rose" data-del-entity="${esc(bucket)}:${idx}" title="Remove entity">×</button>
                      </div>
                    `;
                    })
                    .join('')}
                </div>
              `;
            })
            .join('')}
        </div>

        ${(() => {
          const baseItems = [];
          for (const [bucket, label] of Object.entries(BUCKET_LABELS)) {
            (ki[bucket] || []).forEach((it, idx) => {
              if (it.role === 'baseline_control') baseItems.push({ bucket, label, it, idx });
            });
          }
          if (!baseItems.length) return '';
          return `
            <div class="card card-compact mt-3" style="background:var(--bg-elevated);border:1px dashed var(--cyan-border);">
              <div class="flex-between mb-2">
                <span class="stat-label">Baseline Controls Vault (Isolated from Subject Attribution)</span>
                <span class="badge badge-cyan">${baseItems.length} isolated</span>
              </div>
              <div class="flex-row">
                ${baseItems
                  .map(
                    ({ bucket, it, idx }) => `
                  <span class="badge" style="gap:6px;">
                    <span class="mono">${esc(bucket.replace(/s$/, ''))}:${esc(it.value)}</span>
                    <button class="btn btn-xs btn-rose" data-del-entity="${esc(bucket)}:${idx}" title="Remove baseline control">×</button>
                  </span>
                `
                  )
                  .join('')}
              </div>
            </div>
          `;
        })()}

        <div class="card card-compact mt-4" style="background:var(--bg-elevated);">
          <div class="stat-label mb-2">+ Add Manual Entity</div>
          <div class="flex-row">
            <select class="select" id="add-entity-bucket" style="max-width:190px;">
              ${Object.entries(BUCKET_LABELS).map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('')}
            </select>
            <input class="input mono" id="add-entity-value" placeholder="Value (Enter to add)..." style="flex:1;min-width:200px;" />
            <input class="input" id="add-entity-context" placeholder="Optional context" style="max-width:220px;" />
            <button class="btn btn-sm btn-emerald" id="btn-add-entity">+ Add</button>
          </div>
        </div>
      </div>

      <div class="grid-2 mb-4">
        <div class="card">
          <h3 class="card-title mb-2">Observation Tuple Timeline (${(res.observation_tuples || []).length})</h3>
          ${
            (res.observation_tuples || []).length
              ? res.observation_tuples
                  .map(
                    (ot) => `
                  <div class="tuple-card">
                    <div class="flex-between">
                      <span class="mono" style="font-weight:700;font-size:12px;">${esc(ot.date)} ${esc(ot.local_time || '')} ${esc(ot.timezone || '')}</span>
                      <span class="badge badge-cyan">${esc(ot.location_claim || 'unspecified')}</span>
                    </div>
                    ${ot.visual_clue ? `<div class="small muted mt-1">Visual: <em>${esc(ot.visual_clue)}</em></div>` : ''}
                    ${ot.weather_clue ? `<div class="small muted">Weather: ${esc(ot.weather_clue)}</div>` : ''}
                  </div>
                `
                  )
                  .join('')
              : '<div class="small muted">No bound date+time/visual Observation Tuples extracted.</div>'
          }
          ${
            ((res.preflight || {}).flagged || []).length
              ? `<div class="mt-3"><div class="stat-label mb-1">Active Pre-Flight Guardrails</div><ul class="small muted" style="padding-left:18px;margin:0;">${res.preflight.flagged
                  .map((pf) => `<li style="margin:4px 0;"><span class="badge badge-amber">${esc(pf.tag)}</span> <span class="mono">${esc(pf.entity_type)}:${esc(pf.value)}</span> — ${esc(pf.reason)}</li>`)
                  .join('')}</ul></div>`
              : ''
          }
        </div>
        <div class="card">
          <h3 class="card-title mb-2">Ambiguities &amp; Missing Leads</h3>
          ${(res.ambiguities || []).length ? `<ul class="small muted" style="padding-left:18px;margin:0;">${res.ambiguities.map((a) => `<li>${esc(a)}</li>`).join('')}</ul>` : '<div class="small muted">No major ambiguities detected.</div>'}
          ${(res.missing_but_useful || []).length ? `<div class="stat-label mt-3 mb-1">Useful Missing Leads</div><ul class="small muted" style="padding-left:18px;margin:0;">${res.missing_but_useful.map((m) => `<li>${esc(m)}</li>`).join('')}</ul>` : ''}
        </div>
      </div>

      <div class="flex-between">
        <button class="btn" data-goto-step="1">← Edit Intake</button>
        <button class="btn btn-primary" id="btn-build-plan" ${totalEntities === 0 || state.busyAction ? 'disabled' : ''}>
          ${state.busyAction === 'planning' ? '<span class="spinner" aria-hidden="true"></span> Matching Tools...' : `Check All ${(state.summary?.total_unique || 20416).toLocaleString()} Tools →`}
        </button>
      </div>
    </div>
  `;
}

function renderConfBars(attrConf, execConf) {
  const ap = Math.round((attrConf ?? 0.5) * 100);
  const ep = Math.round((execConf ?? 0.85) * 100);
  const aCol = ap >= 75 ? 'var(--emerald)' : ap >= 45 ? 'var(--amber)' : 'var(--rose)';
  return `
    <div class="conf-meters">
      <div class="conf-row"><span style="width:28px;">ATTR</span><div class="conf-track"><div class="conf-fill" style="width:${ap}%;background:${aCol};"></div></div><span>${ap}%</span></div>
      <div class="conf-row"><span style="width:28px;">EXEC</span><div class="conf-track"><div class="conf-fill" style="width:${ep}%;background:var(--cyan);"></div></div><span>${ep}%</span></div>
    </div>
  `;
}

function renderAiFormattedSection(execOut) {
  if (!execOut) return '';
  const agg = execOut.aggregated || {};
  const aiFmt = execOut.ai_formatted || agg.ai_formatted || null;
  if (!aiFmt) return '';
  const dedup = agg.dedup_stats || {};
  const cards = aiFmt.formatted_findings || [];
  const isAi = aiFmt.mode === 'ai';
  const badgeText = isAi ? `AI: ${aiFmt.ai_meta?.model || 'gemini'} (${aiFmt.ai_meta?.latency_ms || 0}ms)` : 'Deterministic Formatter';

  return `
    <div class="card mb-4" id="ai-formatted-findings-card" style="border-color: var(--cyan-border);">
      <div class="card-header">
        <div>
          <div class="stat-label">Two-Tier Intelligence Synthesis</div>
          <h3 class="card-title">AI-Formatted Findings (${cards.length} curated • ${(dedup.substantive_findings || dedup.unique_findings || 0).toLocaleString()} substantive signals)</h3>
          <p class="card-subtitle">${execOut.executed_count || 0} probes run • ${execOut.preflight_skipped_count || 0} pre-flight guarded • ${dedup.verified_facts || 0} verified • ${dedup.suppressed_noise_count || 0} noise stripped • ${dedup.cross_entity_clusters_merged || 0} infra clusters merged</p>
        </div>
        <div class="flex-row">
          <span class="badge ${isAi ? 'badge-emerald' : 'badge-amber'}">${esc(badgeText)}</span>
          <button class="btn btn-xs btn-cyan" id="btn-ai-format-findings" ${state.busyAction ? 'disabled' : ''}>
            ${state.busyAction === 'formatting' ? '<span class="spinner" aria-hidden="true"></span> Formatting...' : '✨ Re-Format via AI'}
          </button>
        </div>
      </div>

      <div class="card card-compact mb-3" style="background: var(--bg-elevated);">
        <div class="small" style="line-height:1.58;"><strong>Executive Digest:</strong> ${esc(aiFmt.executive_digest || '')}</div>
        ${(aiFmt.key_highlights || []).length ? `<ul class="small mt-2 mb-0" style="padding-left:18px;">${aiFmt.key_highlights.map((h) => `<li>${esc(h)}</li>`).join('')}</ul>` : ''}
        ${(aiFmt.correlations || []).length ? `<div class="small mt-2" style="color:var(--emerald);"><strong>Analytical Correlations:</strong> ${aiFmt.correlations.map((c) => esc(c)).join(' • ')}</div>` : ''}
        ${aiFmt.operator_profile ? `<div class="small mt-2" style="color:var(--cyan);"><strong>Operator Profile:</strong> ${esc(aiFmt.operator_profile)}</div>` : ''}
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Status &amp; Confidence</th><th>Finding &amp; Entity</th><th>Value</th><th>Why Useful</th><th>Source</th></tr></thead>
          <tbody>
            ${
              cards.length
                ? cards
                    .map((c) => {
                      const sb = (c.status_badge || '').toLowerCase();
                      const cls = sb.includes('verified') ? 'badge-emerald' : sb.includes('high') ? 'badge-amber' : 'badge-cyan';
                      const actU = safeUrl(c.action_url) || safeUrl(c.formatted_value);
                      return `
                        <tr>
                          <td style="min-width:165px;">
                            <span class="badge ${cls}">${esc(c.status_badge || 'Lead')}</span>
                            ${renderConfBars(c.attribution_confidence ?? c.confidence, c.execution_confidence ?? c.confidence)}
                            ${c.attribution_status ? `<div class="small muted mt-1">${esc(c.attribution_status)}</div>` : ''}
                          </td>
                          <td>
                            <div style="font-weight:700;">${esc(c.title || 'Finding')}</div>
                            <div class="small mono muted">${esc(c.entity || '')}</div>
                          </td>
                          <td style="max-width:320px;word-break:break-word;">
                            ${actU ? `<a href="${esc(actU)}" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);font-weight:500;">${esc(c.formatted_value || actU)} ↗</a>` : `<span class="mono" style="font-size:12px;">${esc(c.formatted_value || '')}</span>`}
                          </td>
                          <td style="max-width:260px;"><div class="small">${esc(c.why_useful || '')}</div>${c.next_action ? `<div class="small muted mt-1">Next: ${esc(c.next_action)}</div>` : ''}</td>
                          <td>
                            <span class="badge ${c.source_badge === 'Input Artifact / Case Note' ? 'badge-amber' : 'badge-cyan'}">${esc(c.source_badge || 'Verified Tool Telemetry')}</span>
                            <div class="flex-row mt-1">${(c.source_tools || []).slice(0, 3).map((s) => `<span class="badge">${esc(s)}</span>`).join('')}</div>
                          </td>
                        </tr>
                      `;
                    })
                    .join('')
                : '<tr><td colspan="5" class="muted">No substantive findings extracted yet.</td></tr>'
            }
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderStep3() {
  const plan = state.executionPlan;
  if (!plan) return '';
  const c = plan.counts || {};
  const tab = state.planSubTab;
  const q = state.planFilter.trim().toLowerCase();

  const entityTypesSet = new Set(plan.entity_types || []);
  const execByToolId = new Map((state.executionOutput?.results || []).map((r) => [r.tool_id, r]));
  const int50 = (state.integrated50 || []).map((t) => {
    const matches = (t.accepts || []).some((a) => entityTypesSet.has(a) || (a === 'any' && entityTypesSet.size > 0));
    return { ...t, applicable_now: matches, execRec: execByToolId.get(t.runner_id) };
  });
  const applicable50Count = int50.filter((t) => t.applicable_now).length;

  const tabMap = {
    integrated: int50,
    url: plan.applicable_url || [],
    cli: plan.applicable_cli || [],
    mcp: plan.applicable_mcp || [],
    manual: plan.needs_human || [],
    not_applicable: plan.not_applicable || [],
    policy: plan.policy_filtered || [],
  };
  let rows = tabMap[tab] || [];
  if (tab === 'integrated') {
    if (state.planTypeFilter === 'applicable') rows = rows.filter((r) => r.applicable_now);
    else if (state.planTypeFilter === 'python_live') rows = rows.filter((r) => r.type === 'python_live');
    else if (state.planTypeFilter === 'cli') rows = rows.filter((r) => r.type === 'cli');
    else if (state.planTypeFilter === 'url') rows = rows.filter((r) => r.type === 'url');
  }
  if (q) {
    rows = rows.filter(
      (r) =>
        (r.name || '').toLowerCase().includes(q) ||
        (r.category || '').toLowerCase().includes(q) ||
        (r.description || '').toLowerCase().includes(q) ||
        (r.target_preview || '').toLowerCase().includes(q) ||
        (r.source || '').toLowerCase().includes(q) ||
        (r.type || '').toLowerCase().includes(q) ||
        (r.accepts || []).join(' ').toLowerCase().includes(q)
    );
  }
  const pageSize = state.planPageSize || 100;
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const curPage = Math.min(Math.max(0, state.planPage || 0), totalPages - 1);
  const start = curPage * pageSize;
  const visibleRows = rows.slice(start, start + pageSize);
  const totalInt = int50.length || 20454;

  return `
    <div class="animate-in">
      <div class="grid-4 mb-4">
        <div class="stat-card accent-emerald"><div class="stat-label">Integrated Live</div><div class="stat-value" style="color:var(--emerald);">${applicable50Count.toLocaleString()}</div><div class="stat-note">of ${totalInt.toLocaleString()} ready runners</div></div>
        <div class="stat-card accent-cyan"><div class="stat-label">Web / Dork URLs</div><div class="stat-value" style="color:var(--cyan);">${(c.applicable_url || 0).toLocaleString()}</div><div class="stat-note">Instant free pivots</div></div>
        <div class="stat-card accent-amber"><div class="stat-label">CLI Previews</div><div class="stat-value" style="color:var(--amber);">${(c.applicable_cli || 0).toLocaleString()}</div><div class="stat-note">Shell-escaped commands</div></div>
        <div class="stat-card accent-violet"><div class="stat-label">Skipped / Gated</div><div class="stat-value" style="color:var(--text-secondary);">${((c.not_applicable || 0) + (c.policy_filtered || 0)).toLocaleString()}</div><div class="stat-note">${(c.policy_filtered || 0).toLocaleString()} paid / blocked filtered</div></div>
      </div>

      ${renderAiFormattedSection(state.executionOutput)}

      <div class="card mb-4">
        <div class="card-header">
          <div>
            <div class="stat-label">High-Speed Paginated Matrix</div>
            <h2 class="card-title">Step 3 — Applicability Matrix &amp; ${totalInt.toLocaleString()}-Tool Runner</h2>
            <p class="card-subtitle">All ${(c.total_registry || 0).toLocaleString()} registry rules evaluated cleanly. Choose profile and execute with 24h SQLite cache.</p>
          </div>
          <div class="flex-row">
            <div class="segmented-group" role="group" aria-label="Scan Profile">
              ${[
                ['fast', 'Fast (≤50)'],
                ['standard', 'Standard'],
                ['full', `Full (${totalInt.toLocaleString()})`],
              ]
                .map(([p, lbl]) => `<button class="btn btn-xs ${state.scanProfile === p ? 'btn-primary' : ''}" data-scan-profile="${p}">${lbl}</button>`)
                .join('')}
            </div>
            <label class="flex-row small" style="cursor:pointer;padding:0 4px;">
              <input type="checkbox" id="toggle-use-cache" ${state.useCache ? 'checked' : ''} style="accent-color:var(--emerald);" />
              <span>24h Cache</span>
            </label>
            <button class="btn btn-sm btn-emerald" id="btn-exec-50" ${applicable50Count === 0 || state.busyAction ? 'disabled' : ''}>
              ${state.busyAction === 'executing' ? '<span class="spinner" aria-hidden="true"></span> Executing...' : `▶ Execute (${esc(state.scanProfile)})`}
            </button>
            <button class="btn btn-sm btn-cyan" id="btn-ai-judge" ${state.busyAction ? 'disabled' : ''}>
              ${state.busyAction === 'judging' ? '<span class="spinner" aria-hidden="true"></span> Judging...' : 'AI Judge Top 45'}
            </button>
            <button class="btn btn-sm btn-primary" data-goto-step="4">Triage &amp; Funnel →</button>
          </div>
        </div>

        <div class="tabs">
          <button class="tab-btn ${tab === 'integrated' ? 'active' : ''}" data-plan-tab="integrated">Live Integrated (${applicable50Count.toLocaleString()}/${totalInt.toLocaleString()})</button>
          <button class="tab-btn ${tab === 'url' ? 'active' : ''}" data-plan-tab="url">Web / URLs (${(c.applicable_url || 0).toLocaleString()})</button>
          <button class="tab-btn ${tab === 'cli' ? 'active' : ''}" data-plan-tab="cli">CLI Previews (${(c.applicable_cli || 0).toLocaleString()})</button>
          <button class="tab-btn ${tab === 'mcp' ? 'active' : ''}" data-plan-tab="mcp">MCP / Agents (${(c.applicable_mcp || 0).toLocaleString()})</button>
          <button class="tab-btn ${tab === 'manual' ? 'active' : ''}" data-plan-tab="manual">Needs Human (${(c.needs_human || 0).toLocaleString()})</button>
          <button class="tab-btn ${tab === 'not_applicable' ? 'active' : ''}" data-plan-tab="not_applicable">Not Applicable (${(c.not_applicable || 0).toLocaleString()})</button>
          <button class="tab-btn ${tab === 'policy' ? 'active' : ''}" data-plan-tab="policy">Policy Filtered (${(c.policy_filtered || 0).toLocaleString()})</button>
        </div>

        <div class="flex-between mb-3">
          <div class="search-clear-wrap" style="max-width:340px;flex:1;">
            <input class="input" id="plan-filter-input" value="${esc(state.planFilter)}" placeholder="Filter tools... (press /)" />
            ${state.planFilter ? `<button class="search-clear-btn" id="plan-filter-clear" title="Clear filter">×</button>` : ''}
          </div>
          ${
            tab === 'integrated'
              ? `<div class="flex-row">
                  ${[
                    ['all', `All (${totalInt.toLocaleString()})`],
                    ['applicable', `Applicable (${applicable50Count.toLocaleString()})`],
                    ['python_live', 'Python Live'],
                    ['cli', 'CLI'],
                    ['url', 'URL / Catalog'],
                  ]
                    .map(([k, lbl]) => `<button class="btn btn-xs ${state.planTypeFilter === k ? 'btn-cyan' : ''}" data-type-filter="${k}">${lbl}</button>`)
                    .join('')}
                </div>`
              : ''
          }
          <span class="small mono muted">${rows.length ? `${(start + 1).toLocaleString()}–${Math.min(start + pageSize, rows.length).toLocaleString()} of ${rows.length.toLocaleString()}` : '0 entries'}</span>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Tool</th><th>Category &amp; Source</th><th>Details / Invocation</th><th>Status / Policy</th><th>Action</th></tr></thead>
            <tbody>
              ${
                visibleRows.length
                  ? visibleRows
                      .map((r) => {
                        if (tab === 'integrated') {
                          const execRec = r.execRec;
                          const fList = execRec?.findings || [];
                          return `
                            <tr>
                              <td><div style="font-weight:700;">${esc(r.name)}</div><div class="small mono muted">Accepts: ${esc((r.accepts || []).join(', '))}</div></td>
                              <td><div>${esc(r.category)}</div><div class="small mono muted">${esc(r.source)} • ${esc(r.type)}</div></td>
                              <td style="min-width:280px;">
                                ${
                                  execRec
                                    ? `<div><span class="badge ${execRec.status === 'success' ? 'badge-emerald' : 'badge-amber'}">${esc(execRec.status)}</span> <span class="small muted">${fList.length} findings</span></div>
                                       ${
                                         fList.length
                                           ? `<ul class="small" style="margin:6px 0 0;padding-left:16px;">${fList
                                               .slice(0, 3)
                                               .map((f) => {
                                                 const fu = safeUrl(f.finding_value);
                                                 const valHtml = fu ? `<a href="${esc(fu)}" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">${esc(f.finding_value)} ↗</a>` : `<span class="mono">${esc(f.finding_value)}</span>`;
                                                 return `<li><strong>${esc(f.finding_type)}:</strong> ${valHtml}</li>`;
                                               })
                                               .join('')}</ul>`
                                           : `<div class="small muted mt-1">${esc((execRec.raw_output || execRec.error || '').slice(0, 140))}</div>`
                                       }`
                                    : `<div class="small muted">${r.applicable_now ? 'Ready to run against confirmed entities.' : 'Not applicable to current entities.'}</div>`
                                }
                              </td>
                              <td><span class="badge ${r.available ? 'badge-emerald' : 'badge-amber'}">${r.available ? 'Ready' : 'Missing'}</span> <span class="badge ${r.applicable_now ? 'badge-cyan' : ''}">${r.applicable_now ? 'Match' : 'Skip'}</span></td>
                              <td><button class="btn btn-xs btn-primary" data-run-single="${esc(r.runner_id)}" ${!r.applicable_now || state.busyAction ? 'disabled' : ''}>Run</button></td>
                            </tr>
                          `;
                        }
                        const verdict = state.aiVerdicts[r.tool_id];
                        const safeHref = safeUrl(r.url);
                        let invocationHtml = '';
                        if (tab === 'url') {
                          invocationHtml = `<div class="small muted mb-2">${esc(r.description || '')}</div><div class="flex-row">${(r.invocations || [])
                            .map((inv) => {
                              const u = safeUrl(inv.url);
                              return u ? `<a class="btn btn-xs btn-cyan" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(inv.entity_type)}: ${esc(inv.entity_value)} ↗</a>` : '';
                            })
                            .join('')}</div>`;
                        } else if (tab === 'cli') {
                          invocationHtml = `<div class="small muted mb-2">${esc(r.description || '')}</div><div class="code-block">${esc(r.command_preview)}</div><div class="flex-row mt-2"><button class="btn btn-xs" data-copy-cmd="${esc(r.command_preview)}">Copy</button>${safeHref ? `<a class="btn btn-xs" href="${esc(safeHref)}" target="_blank" rel="noopener noreferrer">Repo ↗</a>` : ''}</div>`;
                        } else if (tab === 'manual' || tab === 'mcp') {
                          invocationHtml = `<div class="small">${esc(r.instructions || r.description || '')}</div>${safeHref ? `<div class="mt-2"><a class="btn btn-xs btn-cyan" href="${esc(safeHref)}" target="_blank" rel="noopener noreferrer">Open Tool ↗</a></div>` : ''}`;
                        } else {
                          invocationHtml = `<div class="small muted">${esc(r.reason || r.description || '')}</div>`;
                        }
                        return `
                          <tr>
                            <td><div style="font-weight:700;">${esc(r.name)}</div>${r.target_preview ? `<div class="small mono" style="color:var(--amber);">${esc(r.target_preview)}</div>` : ''}</td>
                            <td><div>${esc(r.category)}</div><div class="small mono muted">${esc((r.source_lists || []).join(', '))}</div></td>
                            <td style="min-width:280px;">${invocationHtml}</td>
                            <td>${r.policy_status ? policyBadge(r.policy_status) : ''} ${verdict ? `<span class="badge ${verdict.status === 'applicable' ? 'badge-emerald' : 'badge-amber'}">AI: ${esc(verdict.status)}</span>` : ''}</td>
                            <td>${tab === 'not_applicable' || tab === 'policy' ? '<span class="small muted">—</span>' : `<div class="flex-row" style="flex-wrap:nowrap;"><button class="btn btn-xs btn-emerald" data-triage-add="confirmed:${esc(r.tool_id)}">Hit</button><button class="btn btn-xs" data-triage-add="lead:${esc(r.tool_id)}">Lead</button><button class="btn btn-xs btn-rose" data-triage-add="dead_end:${esc(r.tool_id)}">Dead</button></div>`}</td>
                          </tr>
                        `;
                      })
                      .join('')
                  : '<tr><td colspan="5" class="muted">No tools match this filter.</td></tr>'
              }
            </tbody>
          </table>
        </div>

        <div class="flex-between mt-3">
          <span class="small mono muted">${pageSize}/page • instant O(1) lookup</span>
          <div class="flex-row">
            <button class="btn btn-xs" id="btn-plan-prev" ${curPage <= 0 ? 'disabled' : ''}>← Prev</button>
            <span class="small mono muted">Page <input class="page-jump" id="plan-page-jump" type="number" min="1" max="${totalPages}" value="${curPage + 1}" aria-label="Jump to tool matrix page" /> of ${totalPages.toLocaleString()}</span>
            <button class="btn btn-xs" id="btn-plan-next" data-max="${totalPages - 1}" ${curPage >= totalPages - 1 ? 'disabled' : ''}>Next →</button>
          </div>
        </div>
      </div>

      <div class="flex-between">
        <button class="btn" data-goto-step="2">← Entity Board</button>
        <button class="btn btn-primary" data-goto-step="4">Open Audit Funnel &amp; Triage →</button>
      </div>
    </div>
  `;
}

function renderStep4() {
  const plan = state.executionPlan;
  if (!plan) return '';
  const execOut = state.executionOutput;
  const agg = execOut?.aggregated || null;
  const aggFindings = agg?.findings || [];
  const dedup = agg?.dedup_stats || {};
  const funnel = agg?.funnel_stats || {};
  const infraClusters = agg?.infra_clusters || [];
  const preflightSkippedCount = funnel.preflight_skipped_count ?? (execOut?.preflight_skipped || []).length;
  const eligibleTotal = (plan.counts.applicable_url || 0) + (plan.counts.applicable_cli || 0) + (plan.counts.applicable_mcp || 0);

  const hitCounts = {};
  for (const n of state.triageNotes) {
    if (n.status === 'confirmed' || n.status === 'lead') {
      const k = (n.entity_value || '').toLowerCase();
      hitCounts[k] = (hitCounts[k] || 0) + 1;
    }
  }

  return `
    <div class="animate-in">
      ${
        execOut
          ? `<div class="funnel-flow mb-4">
              <div class="stat-card accent-violet">
                <div class="stat-label">Stage 1 • Registry Evaluated</div>
                <div class="stat-value">${(plan.counts.total_registry || 0).toLocaleString()}</div>
                <div class="stat-note">Paid / malware / policy gated</div>
              </div>
              <div class="stat-card accent-cyan">
                <div class="stat-label">Stage 2 • Eligible Matched</div>
                <div class="stat-value" style="color:var(--cyan);">${eligibleTotal.toLocaleString()}</div>
                <div class="stat-note">${(plan.counts.applicable_url || 0).toLocaleString()} URL • ${(plan.counts.applicable_cli || 0).toLocaleString()} CLI • ${(plan.counts.applicable_mcp || 0).toLocaleString()} MCP</div>
              </div>
              <div class="stat-card accent-amber">
                <div class="stat-label">Stage 3 • Live Probes Run</div>
                <div class="stat-value" style="color:var(--amber);">${(funnel.executed_count ?? execOut.executed_count ?? 0).toLocaleString()}</div>
                <div class="stat-note">${preflightSkippedCount.toLocaleString()} blocked by Pre-Flight</div>
              </div>
              <div class="stat-card accent-emerald">
                <div class="stat-label">Stage 4 • Distinct Signals</div>
                <div class="stat-value" style="color:var(--emerald);">${(dedup.substantive_findings ?? aggFindings.length).toLocaleString()}</div>
                <div class="stat-note">+${(dedup.investigation_pivots || 0).toLocaleString()} pivots • ${(dedup.suppressed_noise_count || 0).toLocaleString()} noise cut</div>
              </div>
            </div>`
          : ''
      }

      ${renderAiFormattedSection(execOut)}

      ${
        execOut
          ? `<div class="card mb-4">
              <div class="card-header">
                <div>
                  <h2 class="card-title">Complete Aggregated Signals (${aggFindings.length.toLocaleString()})</h2>
                  <p class="card-subtitle">Run ID: <span class="mono">${esc(execOut.run_id)}</span> • Merged ${dedup.duplicates_merged || 0} duplicates • ${dedup.corroborated_findings || 0} multi-tool corroborated</p>
                </div>
                <span class="badge badge-emerald">tool_results/*.json saved</span>
              </div>

              ${
                infraClusters.length
                  ? `<div class="alert alert-cyan mb-4">
                      <span>◈</span>
                      <div>
                        <strong>Cross-Entity Infrastructure Clusters (${infraClusters.length} groups, ${dedup.cross_entity_clusters_merged || 0} rows collapsed):</strong>
                        <div class="small mt-1">${infraClusters.slice(0, 6).map((cl) => `<div>• <span class="mono">[${esc(cl.attribute_type)}]</span> <code>${esc(cl.shared_value)}</code> → <span class="mono">${esc((cl.targets || []).join(', '))}</span></div>`).join('')}</div>
                      </div>
                    </div>`
                  : ''
              }

              <div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>Entity</th><th>Label &amp; Category</th><th>Value</th><th>Why Useful</th><th>Two-Tier Confidence &amp; Sources</th></tr></thead>
                  <tbody>
                    ${
                      aggFindings.length
                        ? aggFindings
                            .slice(0, 120)
                            .map((f) => {
                              const u = safeUrl(f.action_url || f.finding_value);
                              return `
                                <tr>
                                  <td class="mono">${esc(f.entity_type)}: ${esc(f.entity_value)}</td>
                                  <td><span class="badge badge-cyan">${esc(f.human_label || f.finding_type)}</span><div class="small muted mt-1">${esc(f.category || '')}</div></td>
                                  <td style="max-width:320px;word-break:break-all;">${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">${esc(f.finding_value)} ↗</a>` : `<span class="mono">${esc(f.finding_value)}</span>`}</td>
                                  <td style="max-width:250px;"><div class="small">${esc(f.why_useful || f.details || '')}</div></td>
                                  <td style="min-width:170px;">
                                    <div class="flex-row">${(f.source_tools || []).slice(0, 3).map((s) => `<span class="badge">${esc(s)}</span>`).join('')}${f.corroborated_by >= 2 ? `<span class="badge badge-emerald">${f.corroborated_by}x</span>` : ''}</div>
                                    ${renderConfBars(f.attribution_confidence ?? f.confidence, f.execution_confidence ?? f.confidence)}
                                  </td>
                                </tr>
                              `;
                            })
                            .join('')
                        : '<tr><td colspan="5" class="muted">Tools ran cleanly with zero hits for these targets.</td></tr>'
                    }
                  </tbody>
                </table>
              </div>
            </div>`
          : ''
      }

      <div class="card mb-4">
        <div class="card-header">
          <div>
            <h2 class="card-title">Step 4 — Investigator Triage Log</h2>
            <p class="card-subtitle">Add manual observations alongside automated tool telemetry before synthesizing the dossier.</p>
          </div>
          <button class="btn btn-primary" id="btn-generate-report" ${state.busyAction ? 'disabled' : ''}>
            ${state.busyAction === 'reporting' ? '<span class="spinner" aria-hidden="true"></span> Synthesizing...' : 'Synthesize Whole Report →'}
          </button>
        </div>

        <div class="card card-compact mb-4" style="background:var(--bg-elevated);">
          <div class="flex-row">
            <select class="select" id="triage-status" style="max-width:155px;">
              <option value="confirmed">Confirmed Hit</option>
              <option value="lead">Unconfirmed Lead</option>
              <option value="dead_end">Dead End</option>
            </select>
            <input class="input" id="triage-tool" placeholder="Source tool" style="max-width:200px;" />
            <input class="input mono" id="triage-entity" placeholder="Entity value" style="max-width:180px;" />
            <input class="input" id="triage-note" placeholder="Observation or URL (Enter to log)..." style="flex:1;min-width:200px;" />
            <button class="btn btn-sm btn-emerald" id="btn-add-triage-manual">+ Log</button>
          </div>
        </div>

        ${
          state.triageNotes.length
            ? `<div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>Status</th><th>Tool</th><th>Entity</th><th>Observation</th><th>Conf</th><th></th></tr></thead>
                  <tbody>
                    ${state.triageNotes
                      .map((n, i) => {
                        const corr = hitCounts[(n.entity_value || '').toLowerCase()] || 1;
                        const conf = n.status === 'confirmed' ? Math.min(0.99, 0.75 + (corr > 1 ? 0.2 : 0)) : n.status === 'lead' ? 0.55 : 0.15;
                        const badgeCls = n.status === 'confirmed' ? 'badge-emerald' : n.status === 'lead' ? 'badge-amber' : 'badge-rose';
                        return `
                          <tr>
                            <td><span class="badge ${badgeCls}">${esc(n.status)}</span></td>
                            <td><strong>${esc(n.tool_name)}</strong></td>
                            <td class="mono">${esc(n.entity_value || n.entity_type)}</td>
                            <td><div>${esc(n.note || 'Logged during triage')}</div>${safeUrl(n.url) ? `<a class="small" style="color:var(--cyan);" href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer">${esc(n.url)}</a>` : ''}</td>
                            <td class="mono">${Math.round(conf * 100)}%</td>
                            <td><button class="btn btn-xs btn-rose" data-del-triage="${i}">×</button></td>
                          </tr>
                        `;
                      })
                      .join('')}
                  </tbody>
                </table>
              </div>`
            : `<div class="alert alert-cyan"><span>i</span><div>No manual triage notes logged yet. Click <strong>Synthesize Whole Report</strong> to generate the complete dossier, graph, and Chat with Gemini workspace.</div></div>`
        }
      </div>

      <div class="flex-between">
        <button class="btn" data-goto-step="3">← Back to Tool Matrix</button>
        <button class="btn btn-primary" id="btn-generate-report-2" ${state.busyAction ? 'disabled' : ''}>
          ${state.busyAction === 'reporting' ? '<span class="spinner" aria-hidden="true"></span> Synthesizing...' : 'Synthesize &amp; Save Dossier →'}
        </button>
      </div>
    </div>
  `;
}

function renderStep5() {
  const rep = state.reportResult;
  if (!rep) {
    return `
      <div class="card animate-in">
        <h2 class="card-title">Step 5 — Report Studio</h2>
        <p class="muted">Synthesize a report from Step 4 to unlock the Dossier, Embedded Graph, and Chat with Gemini.</p>
        <button class="btn btn-primary" data-goto-step="4">← Go to Step 4</button>
      </div>
    `;
  }

  const r = rep.report || {};
  const tab = state.reportSubTab;
  const gUrl = api.graphUrl(rep.run_id);
  const billOn = Boolean(state.billing?.billing_enabled);
  const ent = state.billing?.account?.entitlements || {};
  const exportUnlocked = !billOn || Boolean(ent.exports_html_pdf);
  const chatUnlocked = !billOn || Boolean(ent.chat_analyst);

  return `
    <div class="animate-in">
      <div class="hero-banner mb-4">
        <div class="flex-between">
          <div>
            <div class="stat-label">Case Dossier • Interactive Studio</div>
            <h2 style="font-family:var(--font-display);font-size:21px;margin:4px 0 2px;">${esc(r.title || 'PARALLAX Investigation Report')}</h2>
            <p class="card-subtitle">
              Run: <span class="mono">${esc(rep.run_id)}</span> •
              Engine: <span class="badge ${r.synthesis_mode === 'ai' ? 'badge-cyan' : 'badge-amber'}">${esc(r.synthesis_mode || 'template')}</span>
            </p>
          </div>
          <div class="flex-row">
            <button class="btn btn-xs ${state.reportSplitMode ? 'btn-cyan' : ''}" id="btn-toggle-split">${state.reportSplitMode ? 'Split: Side-by-Side' : 'Layout: Stacked'}</button>
            <button class="btn btn-xs" id="btn-copy-md">Copy .md</button>
            <button class="btn btn-xs btn-emerald" id="btn-dl-md">Download .md</button>
            <button class="btn btn-xs btn-cyan" id="btn-dl-json">Download .json</button>
            <button class="btn btn-xs ${exportUnlocked ? '' : 'btn-amber'}" id="btn-dl-html" title="${exportUnlocked ? 'Export print-ready client HTML dossier' : 'Requires Credit Pack ($12) or Pro'}">${exportUnlocked ? 'Export HTML' : '🔒 HTML'}</button>
            <button class="btn btn-xs ${exportUnlocked ? 'btn-primary' : 'btn-amber'}" id="btn-dl-pdf" title="${exportUnlocked ? 'Export client-ready PDF dossier' : 'Requires Credit Pack ($12) or Pro'}">${exportUnlocked ? 'Export PDF' : '🔒 PDF'}</button>
            <a class="btn btn-xs" id="btn-open-graph" href="${esc(gUrl)}" target="_blank" rel="noopener noreferrer">Full Graph ↗</a>
          </div>
        </div>
      </div>
      ${rep.billing_notice ? `<div class="alert alert-amber mb-3"><span>!</span><div class="flex-between" style="flex:1;"><span>${esc(rep.billing_notice)}</span><button class="btn btn-xs btn-primary" id="btn-go-pricing-notice">View Plans →</button></div></div>` : ''}

      <div class="studio-split ${state.reportSplitMode ? '' : 'stacked'} mb-4">
        <div class="card">
          <div class="tabs">
            <button class="tab-btn ${tab === 'rendered' ? 'active' : ''}" data-rep-tab="rendered">Rendered Dossier</button>
            <button class="tab-btn ${tab === 'graph' ? 'active' : ''}" data-rep-tab="graph">Live Entity Graph</button>
            <button class="tab-btn ${tab === 'markdown' ? 'active' : ''}" data-rep-tab="markdown">Raw Markdown</button>
            <button class="tab-btn ${tab === 'json' ? 'active' : ''}" data-rep-tab="json">JSON</button>
          </div>

          ${
            tab === 'rendered'
              ? `<div class="report-prose" style="max-height:600px;overflow-y:auto;padding-right:6px;">${renderMarkdown(rep.markdown)}</div>`
              : tab === 'graph'
                ? `<iframe class="graph-iframe" src="${esc(gUrl)}" title="Interactive Entity-Link Graph"></iframe>`
                : tab === 'markdown'
                  ? `<pre class="code-block" style="white-space:pre-wrap;color:var(--text-primary);max-height:600px;overflow-y:auto;">${esc(rep.markdown)}</pre>`
                  : `<pre class="code-block" style="white-space:pre-wrap;color:var(--cyan);max-height:600px;overflow-y:auto;">${esc(JSON.stringify(r, null, 2))}</pre>`
          }
        </div>

        <div class="card chat-panel" id="case-chat-panel">
          <div class="card-header" style="margin-bottom:10px;">
            <div>
              <div class="stat-label">Deterministic Context • Temp 0.1</div>
              <h3 class="card-title">Chat with Gemini</h3>
            </div>
            <div class="flex-row">
              <span class="badge ${state.chat.messages.length ? 'badge-emerald' : 'badge-cyan'}">
                ${state.chat.messages.length ? `Turn ${Math.ceil(state.chat.messages.length / 2)}` : 'Turn 1 Ready'}
              </span>
              <button class="btn btn-xs" id="btn-chat-reset" ${state.chat.busy ? 'disabled' : ''}>Reset</button>
            </div>
          </div>

          <div class="flex-row mb-2">
            ${[
              'Decode any Hex, Base64, ROT/Caesar, or Punycode clues in the case and solve the puzzle.',
              'Why are homonyms, shared CDNs/registrars, freemail defaults, or baseline controls isolated from attribution?',
              'Summarize Verified Tool Telemetry vs Input Artifacts, DST/solar mismatches, and blocked synthetic targets.',
            ]
              .map((p, idx) => `<button class="btn btn-xs" data-chat-chip="${esc(p)}">${idx === 0 ? 'Decode Clues' : idx === 1 ? 'Attribution' : 'Guardrails'}</button>`)
              .join('')}
          </div>

          ${!chatUnlocked ? `<div class="alert alert-amber mb-2"><span>🔒</span><div class="flex-between" style="flex:1;"><span class="small">Chat with Gemini Analyst Panel requires Pro ($24/mo or $199/yr).</span><button class="btn btn-xs btn-primary" id="btn-go-pricing-chat">Upgrade →</button></div></div>` : ''}
          ${state.chat.error ? `<div class="alert alert-amber mb-2"><span>!</span><div class="small">${esc(state.chat.error)}</div></div>` : ''}

          <div class="chat-thread mb-3" id="case-chat-thread" style="flex:1;">
            ${
              state.chat.messages.length
                ? state.chat.messages
                    .map(
                      (m, mIdx) => `
                    <div class="chat-bubble ${m.role === 'user' ? 'chat-user' : 'chat-ai'}">
                      <div class="chat-role">
                        <span>${m.role === 'user' ? 'Investigator' : 'Gemini Analyst'}</span>
                        <span class="flex-row" style="gap:6px;">
                          <span class="mono">${m.role === 'assistant' ? `T${m.turn || 1}${m.contextInjected ? ' ctx' : ' mem'}${m.aiMeta?.latency_ms ? ` • ${m.aiMeta.latency_ms}ms` : ''}` : ''}</span>
                          ${m.role === 'assistant' ? `<button class="btn btn-xs" data-copy-chat="${mIdx}">Copy</button>` : ''}
                        </span>
                      </div>
                      ${m.role === 'user' ? `<div>${esc(m.content)}</div>` : `<div class="report-prose">${renderMarkdown(m.content)}</div>`}
                    </div>
                  `
                    )
                    .join('')
                : '<div class="small muted">Ask about decoded clues, entities, timelines, dead ends, or attribution discipline in this run. Turn 1 auto-injects the full report; follow-ups stay in memory.</div>'
            }
          </div>

          <div class="flex-row" style="flex-wrap:nowrap;align-items:stretch;">
            <textarea class="textarea" id="chat-input-box" rows="2" style="min-height:54px;flex:1;" placeholder="Ask about this run (Enter to send)..." ${state.chat.busy ? 'disabled' : ''}>${esc(state.chat.input || '')}</textarea>
            <button class="btn btn-primary" id="btn-chat-send" ${state.chat.busy ? 'disabled' : ''}>
              ${state.chat.busy ? '<span class="spinner" aria-hidden="true"></span>' : 'Send →'}
            </button>
          </div>
        </div>
      </div>

      <div class="flex-between">
        <button class="btn" data-goto-step="4">← Back to Triage</button>
        <button class="btn" id="btn-new-case">Start New Investigation</button>
      </div>
    </div>
  `;
}

export function renderInvestigateView() {
  return `
    ${renderStepper()}
    ${state.step === 1 ? renderStep1() : ''}
    ${state.step === 2 ? renderStep2() : ''}
    ${state.step === 3 ? renderStep3() : ''}
    ${state.step === 4 ? renderStep4() : ''}
    ${state.step === 5 ? renderStep5() : ''}
  `;
}

async function runExtraction(useAiFlag) {
  if (!state.authConfirmed || (!state.rawInput.trim() && !state.uploadedImages.length)) return;
  state.busyAction = 'extracting';
  notify();
  try {
    const res = await api.extractEntities({
      raw_input: state.rawInput,
      authorization_confirmed: state.authConfirmed,
      use_ai: useAiFlag,
      uploaded_images: state.uploadedImages,
    });
    state.extractionResult = res;
    state.executionPlan = null;
    state.executionOutput = null;
    state.reportResult = null;
    state.step = 2;
    showToast(res.extraction_mode === 'ai' ? 'Entities extracted via Gemini AI' : 'Extracted via regex fallback', 'ok');
  } catch (err) {
    showToast(err.message, 'err');
  } finally {
    state.busyAction = '';
    notify();
  }
}

async function runBuildPlan() {
  if (!state.extractionResult) return;
  state.busyAction = 'planning';
  notify();
  try {
    const plan = await api.buildPlan(state.extractionResult.known_information);
    state.executionPlan = plan;
    state.planPage = 0;
    state.step = 3;
    showToast(`Evaluated ${Number(plan.counts.total_registry).toLocaleString()} tools`, 'ok');
  } catch (err) {
    showToast(err.message, 'err');
  } finally {
    state.busyAction = '';
    notify();
  }
}

async function runExecuteIntegrated(selectedIds = null) {
  if (!state.extractionResult || !state.authConfirmed) return;
  state.busyAction = 'executing';
  notify();
  try {
    const res = await api.executeTools({
      authorization_confirmed: state.authConfirmed,
      known_information: state.extractionResult,
      raw_input: state.rawInput,
      run_id: state.executionOutput?.run_id || null,
      selected_runner_ids: selectedIds,
      include_cli: true,
      use_ai: state.useAi,
      profile: state.scanProfile || 'fast',
      use_cache: Boolean(state.useCache),
    });
    if (selectedIds && state.executionOutput) {
      const mergedMap = new Map((state.executionOutput.results || []).map((r) => [`${r.tool_id}:${r.entity_value}`, r]));
      for (const r of res.results || []) mergedMap.set(`${r.tool_id}:${r.entity_value}`, r);
      const aggMap = new Map((state.executionOutput.aggregated?.findings || []).map((f) => [`${f.entity_type}:${f.entity_value}:${f.finding_type}:${f.finding_value}`.toLowerCase(), f]));
      for (const f of res.aggregated?.findings || []) {
        const k = `${f.entity_type}:${f.entity_value}:${f.finding_type}:${f.finding_value}`.toLowerCase();
        if (!aggMap.has(k)) aggMap.set(k, f);
      }
      const mergedFindings = Array.from(aggMap.values());
      const mergedPfSkipped = [...(state.executionOutput.preflight_skipped || []), ...(res.preflight_skipped || [])];
      state.executionOutput = {
        ...res,
        executed_count: mergedMap.size,
        preflight_skipped: mergedPfSkipped,
        results: Array.from(mergedMap.values()),
        aggregated: {
          ...(res.aggregated || {}),
          findings: mergedFindings,
          dedup_stats: { ...(res.aggregated?.dedup_stats || {}), unique_findings: mergedFindings.length },
        },
      };
    } else {
      state.executionOutput = res;
    }
    if (res.billing_account && state.billing) state.billing.account = res.billing_account;
    if (res.billing_notice) showToast(res.billing_notice, 'err');
    showToast(`Executed ${res.executed_count} checks [${res.profile || 'fast'}] • ${res.aggregated?.dedup_stats?.unique_findings || 0} findings`, 'ok');
  } catch (err) {
    if (err.status === 402) {
      showToast(`${err.message} — opening Pricing & Billing`, 'err');
      state.view = 'pricing';
    } else {
      showToast(`Execution error: ${err.message}`, 'err');
    }
  } finally {
    state.busyAction = '';
    notify();
  }
}

async function runReformatFindings() {
  if (!state.executionOutput || !state.extractionResult || !state.authConfirmed) return;
  state.busyAction = 'formatting';
  notify();
  try {
    const res = await api.formatFindings({
      authorization_confirmed: state.authConfirmed,
      known_information: state.extractionResult,
      raw_input: state.rawInput,
      aggregated: state.executionOutput.aggregated,
      executed_count: state.executionOutput.executed_count || 0,
      run_id: state.executionOutput.run_id || null,
      use_ai: state.useAi,
    });
    state.executionOutput.ai_formatted = res.ai_formatted;
    if (state.executionOutput.aggregated) state.executionOutput.aggregated.ai_formatted = res.ai_formatted;
    showToast(`Formatted ${(res.ai_formatted?.formatted_findings || []).length} findings (${res.ai_formatted?.mode})`, 'ok');
  } catch (err) {
    showToast(`AI format error: ${err.message}`, 'err');
  } finally {
    state.busyAction = '';
    notify();
  }
}

async function runGenerateReport() {
  if (!state.extractionResult || !state.executionPlan) return;
  state.busyAction = 'reporting';
  notify();
  try {
    const rep = await api.synthesizeReport({
      raw_input: state.rawInput,
      authorization_confirmed: state.authConfirmed,
      known_information: state.extractionResult,
      plan_counts: state.executionPlan.counts,
      triage_notes: state.triageNotes,
      use_ai: state.useAi,
      run_id: state.executionOutput?.run_id || null,
      aggregated: state.executionOutput?.aggregated || null,
    });
    state.reportResult = rep;
    resetChatState(rep.run_id);
    api.resetChat({ session_id: state.chat.sessionId, run_id: rep.run_id }).catch(() => {});
    state.step = 5;
    showToast(`Saved run ${rep.run_id}`, 'ok');
  } catch (err) {
    showToast(err.message, 'err');
  } finally {
    state.busyAction = '';
    notify();
  }
}

async function runCaseChat(questionText) {
  const rep = state.reportResult;
  const q = (questionText ?? state.chat.input ?? '').trim();
  if (!rep || !q || state.chat.busy) return;
  if (state.chat.runId !== rep.run_id) resetChatState(rep.run_id);
  state.chat.busy = true;
  state.chat.error = '';
  state.chat.input = '';
  state.chat.messages.push({ role: 'user', content: q });
  notify();
  try {
    const res = await api.chatCase({
      run_id: rep.run_id,
      session_id: state.chat.sessionId,
      message: q,
      authorization_confirmed: state.authConfirmed,
      report_context: {
        raw_input: state.rawInput,
        known_information: state.extractionResult,
        report: rep.report,
        markdown: rep.markdown,
      },
    });
    if (!res.ok) {
      state.chat.error = res.error || 'Chat request failed.';
      state.chat.messages.pop();
    } else {
      state.chat.messages.push({
        role: 'assistant',
        content: res.reply,
        turn: res.turn,
        contextInjected: res.context_injected_this_turn,
        aiMeta: res.ai_meta,
      });
    }
  } catch (err) {
    if (err.status === 402) {
      state.chat.error = `${err.message} Open 06 Pricing & Billing to upgrade.`;
    } else {
      state.chat.error = err.message;
    }
    state.chat.messages.pop();
  } finally {
    state.chat.busy = false;
    notify();
  }
}

export function bindInvestigateEvents(root) {
  root.querySelectorAll('[data-goto-step]').forEach((btn) => {
    btn.addEventListener('click', () => { state.step = Number(btn.dataset.gotoStep); notify(); });
  });

  // Step 1
  async function handleImageFiles(filesList) {
    for (const f of Array.from(filesList || [])) {
      if (!f.type.startsWith('image/') && !/\.(jpe?g|png|webp|gif|bmp|tiff?)$/i.test(f.name)) continue;
      const b64 = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ''));
        reader.onerror = reject;
        reader.readAsDataURL(f);
      });
      try {
        const uploaded = await api.uploadImage({ filename: f.name, data_base64: b64 });
        if (!state.uploadedImages.some((x) => x.filename === uploaded.filename)) state.uploadedImages.push(uploaded);
        showToast(`Attached ${f.name} (${uploaded.width}×${uploaded.height}${uploaded.gps ? ' • GPS' : ''})`, 'ok');
      } catch (err) {
        showToast(`Upload error (${f.name}): ${err.message}`, 'err');
      }
    }
    notify();
  }

  const rawBox = root.querySelector('#raw-input-box');
  if (rawBox) {
    rawBox.addEventListener('input', () => {
      state.rawInput = rawBox.value;
      const radar = root.querySelector('#live-radar-grid');
      if (radar) radar.innerHTML = renderRadarHtml();
      const disabled = !state.authConfirmed || (!state.rawInput.trim() && !state.uploadedImages.length) || Boolean(state.busyAction);
      const bAi = root.querySelector('#btn-extract-ai');
      const bRx = root.querySelector('#btn-extract-regex');
      if (bAi) bAi.disabled = disabled;
      if (bRx) bRx.disabled = disabled;
    });
    rawBox.addEventListener('paste', (ev) => { if (ev.clipboardData?.files?.length) handleImageFiles(ev.clipboardData.files); });
    rawBox.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && state.authConfirmed && !state.busyAction) {
        e.preventDefault();
        runExtraction(state.useAi);
      }
    });
  }
  const imgDrop = root.querySelector('#image-dropzone');
  if (imgDrop) {
    imgDrop.addEventListener('dragover', (e) => { e.preventDefault(); imgDrop.classList.add('dragover'); });
    imgDrop.addEventListener('dragleave', () => imgDrop.classList.remove('dragover'));
    imgDrop.addEventListener('drop', (e) => { e.preventDefault(); imgDrop.classList.remove('dragover'); if (e.dataTransfer?.files?.length) handleImageFiles(e.dataTransfer.files); });
  }
  root.querySelector('#image-file-input')?.addEventListener('change', (e) => { if (e.target.files?.length) handleImageFiles(e.target.files); });
  root.querySelectorAll('[data-del-upload-img]').forEach((btn) => { btn.addEventListener('click', () => { state.uploadedImages.splice(Number(btn.dataset.delUploadImg), 1); notify(); }); });
  root.querySelectorAll('[data-inspect-img]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const item = state.uploadedImages[Number(btn.dataset.inspectImg)];
      if (!item) return;
      state.busyAction = 'extracting';
      notify();
      try {
        const res = await api.inspectImage({ image: item.stored_path, authorization_confirmed: state.authConfirmed });
        item.visionPreview = (res.vision_and_exif?.findings || []).map((f) => `${f.finding_type}: ${f.finding_value}`).slice(0, 3).join(' | ') || 'EXIF & ELA scanned.';
        showToast(`Inspected ${item.filename}`, 'ok');
      } catch (err) {
        showToast(`Inspect failed: ${err.message}`, 'err');
      } finally {
        state.busyAction = '';
        notify();
      }
    });
  });
  root.querySelector('#auth-confirm-cb')?.addEventListener('change', (e) => { state.authConfirmed = e.target.checked; notify(); });
  root.querySelector('#toggle-use-ai')?.addEventListener('change', (e) => { state.useAi = e.target.checked; });
  root.querySelectorAll('[data-scan-profile]').forEach((btn) => { btn.addEventListener('click', () => { state.scanProfile = btn.dataset.scanProfile; notify(); }); });
  root.querySelectorAll('[data-sample-case]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const found = SAMPLE_CASES.find((c) => c.id === btn.dataset.sampleCase);
      if (found) { state.rawInput = found.text; notify(); }
    });
  });
  root.querySelector('#intake-file-input')?.addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    state.rawInput = await f.text();
    notify();
    showToast(`Loaded ${f.name}`, 'ok');
  });
  root.querySelector('#btn-clear-intake')?.addEventListener('click', () => { state.rawInput = ''; state.uploadedImages = []; notify(); });
  root.querySelector('#btn-extract-ai')?.addEventListener('click', () => runExtraction(state.useAi));
  root.querySelector('#btn-extract-regex')?.addEventListener('click', () => runExtraction(false));

  // Step 2
  root.querySelectorAll('[data-del-entity]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [bucket, idx] = btn.dataset.delEntity.split(':');
      state.extractionResult.known_information[bucket].splice(Number(idx), 1);
      notify();
    });
  });
  root.querySelector('#btn-add-entity')?.addEventListener('click', () => {
    const bucket = root.querySelector('#add-entity-bucket').value;
    const val = root.querySelector('#add-entity-value').value.trim();
    const ctx = root.querySelector('#add-entity-context').value.trim();
    if (!val) return;
    if (!state.extractionResult.known_information[bucket]) state.extractionResult.known_information[bucket] = [];
    state.extractionResult.known_information[bucket].push({ value: val, confidence: 1.0, context: ctx || 'added manually' });
    notify();
  });
  root.querySelector('#add-entity-value')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); root.querySelector('#btn-add-entity')?.click(); }
  });
  root.querySelector('#btn-build-plan')?.addEventListener('click', runBuildPlan);

  // Step 3
  root.querySelectorAll('[data-plan-tab]').forEach((btn) => {
    btn.addEventListener('click', () => { state.planSubTab = btn.dataset.planTab; state.planPage = 0; notify(); });
  });
  const pFilter = root.querySelector('#plan-filter-input');
  if (pFilter) {
    pFilter.addEventListener('input', () => {
      state.planFilter = pFilter.value;
      state.planPage = 0;
      clearTimeout(planFilterTimer);
      planFilterTimer = setTimeout(() => {
        notify();
        const el = document.querySelector('#plan-filter-input');
        if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
      }, 120);
    });
  }
  root.querySelector('#plan-filter-clear')?.addEventListener('click', () => {
    state.planFilter = '';
    state.planPage = 0;
    notify();
  });
  root.querySelector('#plan-page-jump')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const maxP = Number(root.querySelector('#btn-plan-next')?.dataset.max || 0) + 1;
      const p = Math.min(Math.max(1, Number(e.target.value) || 1), maxP);
      state.planPage = p - 1;
      notify();
    }
  });
  root.querySelectorAll('[data-copy-cmd]').forEach((btn) => btn.addEventListener('click', () => copyText(btn.dataset.copyCmd, showToast)));
  root.querySelector('#toggle-use-cache')?.addEventListener('change', (e) => { state.useCache = e.target.checked; });
  root.querySelector('#btn-exec-50')?.addEventListener('click', () => runExecuteIntegrated(null));
  root.querySelector('#btn-ai-format-findings')?.addEventListener('click', runReformatFindings);
  root.querySelectorAll('[data-type-filter]').forEach((btn) => {
    btn.addEventListener('click', () => { state.planTypeFilter = btn.dataset.typeFilter; state.planPage = 0; notify(); });
  });
  root.querySelector('#btn-plan-prev')?.addEventListener('click', () => { state.planPage = Math.max(0, (state.planPage || 0) - 1); notify(); });
  const nextBtn = root.querySelector('#btn-plan-next');
  nextBtn?.addEventListener('click', () => { state.planPage = Math.min(Number(nextBtn.dataset.max || 0), (state.planPage || 0) + 1); notify(); });
  root.querySelectorAll('[data-run-single]').forEach((btn) => btn.addEventListener('click', () => runExecuteIntegrated([btn.dataset.runSingle])));
  root.querySelector('#btn-ai-judge')?.addEventListener('click', async () => {
    const plan = state.executionPlan;
    if (!plan) return;
    const candidates = [...(plan.applicable_url || []).slice(0, 25), ...(plan.applicable_cli || []).slice(0, 20)];
    state.busyAction = 'judging';
    notify();
    try {
      const res = await api.aiJudgeCandidates(candidates, plan.entity_pairs);
      for (const d of res.decisions || []) state.aiVerdicts[d.tool_id] = { status: d.status, reason: d.reason };
      showToast(`Gemini judged ${(res.decisions || []).length} candidates`, 'ok');
    } catch (err) {
      showToast(`AI judge error: ${err.message}`, 'err');
    } finally {
      state.busyAction = '';
      notify();
    }
  });
  root.querySelectorAll('[data-triage-add]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [status, tid] = btn.dataset.triageAdd.split(':');
      const plan = state.executionPlan;
      const pool = [...(plan.applicable_url || []), ...(plan.applicable_cli || []), ...(plan.applicable_mcp || []), ...(plan.needs_human || [])];
      const tool = pool.find((t) => t.tool_id === tid);
      if (!tool) return;
      const ev = (tool.target_preview || '').split(':').slice(1).join(':').trim();
      const et = (tool.target_preview || '').split(':')[0].trim();
      state.triageNotes.push({ id: `${tid}_${Date.now()}`, tool_id: tid, tool_name: tool.name, entity_type: et || 'lead', entity_value: ev || tool.name, status, note: `Marked ${status} from Tool Matrix`, url: tool.url || '', command_preview: tool.command_preview || '' });
      showToast(`Logged ${status} for ${tool.name}`, 'ok');
    });
  });

  // Step 4
  root.querySelector('#btn-add-triage-manual')?.addEventListener('click', () => {
    const status = root.querySelector('#triage-status').value;
    const toolName = root.querySelector('#triage-tool').value.trim() || 'Manual Check';
    const entity = root.querySelector('#triage-entity').value.trim();
    const note = root.querySelector('#triage-note').value.trim();
    if (!note && !entity) return;
    state.triageNotes.push({ id: `manual_${Date.now()}`, tool_id: 'manual', tool_name: toolName, entity_type: 'manual', entity_value: entity, status, note, url: /^https?:\/\//i.test(note) ? note : '' });
    notify();
  });
  root.querySelector('#triage-note')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); root.querySelector('#btn-add-triage-manual')?.click(); } });
  root.querySelectorAll('[data-del-triage]').forEach((btn) => btn.addEventListener('click', () => { state.triageNotes.splice(Number(btn.dataset.delTriage), 1); notify(); }));
  root.querySelector('#btn-generate-report')?.addEventListener('click', runGenerateReport);
  root.querySelector('#btn-generate-report-2')?.addEventListener('click', runGenerateReport);

  // Step 5
  root.querySelector('#btn-toggle-split')?.addEventListener('click', () => { state.reportSplitMode = !state.reportSplitMode; notify(); });
  root.querySelectorAll('[data-rep-tab]').forEach((btn) => btn.addEventListener('click', () => { state.reportSubTab = btn.dataset.repTab; notify(); }));
  root.querySelector('#btn-copy-md')?.addEventListener('click', () => copyText(state.reportResult?.markdown || '', showToast));
  root.querySelector('#btn-dl-md')?.addEventListener('click', () => downloadFile(`${state.reportResult.run_id}_INVESTIGATION_REPORT.md`, state.reportResult.markdown, 'text/markdown'));
  root.querySelector('#btn-dl-json')?.addEventListener('click', () => downloadFile(`${state.reportResult.run_id}_report.json`, JSON.stringify(state.reportResult.report, null, 2), 'application/json'));
  const triggerExport = async (ext) => {
    try {
      await api.downloadExport(state.reportResult.run_id, ext);
      showToast(`Exported ${ext.toUpperCase()} dossier`, 'ok');
    } catch (err) {
      if (err.status === 402) {
        showToast(`${err.message} — opening Pricing & Billing`, 'err');
        state.view = 'pricing';
        notify();
      } else {
        showToast(`Export failed: ${err.message}`, 'err');
      }
    }
  };
  root.querySelector('#btn-dl-html')?.addEventListener('click', () => triggerExport('html'));
  root.querySelector('#btn-dl-pdf')?.addEventListener('click', () => triggerExport('pdf'));
  root.querySelector('#btn-go-pricing-notice')?.addEventListener('click', () => { state.view = 'pricing'; notify(); });
  root.querySelector('#btn-go-pricing-chat')?.addEventListener('click', () => { state.view = 'pricing'; notify(); });
  root.querySelector('#btn-new-case')?.addEventListener('click', () => {
    state.step = 1;
    state.uploadedImages = [];
    state.extractionResult = null;
    state.executionPlan = null;
    state.executionOutput = null;
    state.triageNotes = [];
    state.reportResult = null;
    state.aiVerdicts = {};
    resetChatState(null);
    notify();
  });

  const chatIn = root.querySelector('#chat-input-box');
  if (chatIn) {
    chatIn.addEventListener('input', () => { state.chat.input = chatIn.value; });
    chatIn.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); runCaseChat(chatIn.value); }
    });
  }
  root.querySelector('#btn-chat-send')?.addEventListener('click', () => runCaseChat(state.chat.input));
  root.querySelector('#btn-chat-reset')?.addEventListener('click', async () => {
    const rid = state.reportResult?.run_id || null;
    resetChatState(rid);
    try { await api.resetChat({ session_id: state.chat.sessionId, run_id: rid }); } catch {}
    notify();
    showToast('Chat session memory cleared', 'ok');
  });
  root.querySelectorAll('[data-chat-chip]').forEach((btn) => btn.addEventListener('click', () => runCaseChat(btn.dataset.chatChip)));
  root.querySelectorAll('[data-copy-chat]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const msg = state.chat.messages[Number(btn.dataset.copyChat)];
      if (msg?.content) copyText(msg.content, showToast);
    });
  });
  const threadEl = root.querySelector('#case-chat-thread');
  if (threadEl && state.chat.messages.length) requestAnimationFrame(() => { threadEl.scrollTop = threadEl.scrollHeight; });
}
