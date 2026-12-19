/** Escapes HTML special characters to prevent XSS. */
export function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Validates an external HTTP/HTTPS URL before rendering into href. */
export function safeUrl(url) {
  const u = String(url ?? '').trim();
  return /^https?:\/\//i.test(u) ? u : '';
}

/** Lightweight safe Markdown-to-HTML formatter for investigation reports & Gemini Chat. */
export function renderMarkdown(mdText) {
  const lines = String(mdText ?? '').split(/\r?\n/);
  const out = [];
  let inList = false;
  let inOl = false;
  let inFence = false;
  let fenceLines = [];

  const closeLists = () => {
    if (inList) { out.push('</ul>'); inList = false; }
    if (inOl) { out.push('</ol>'); inOl = false; }
  };

  const inline = (s) => {
    let t = esc(s);
    t = t.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer" style="color:var(--cyan);">$1 ↗</a>');
    t = t.replace(/`([^`]+)`/g, '<code>$1</code>');
    t = t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    t = t.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    return t;
  };

  const parsePipeRow = (rowLine) =>
    rowLine
      .trim()
      .replace(/^\|/, '')
      .replace(/\|$/, '')
      .split('|')
      .map((cell) => cell.trim());

  const isTableSep = (rowLine) => /^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$/.test(rowLine || '');

  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx];
    const line = raw.trimEnd();
    const trimmed = line.trim();

    if (trimmed.startsWith('```')) {
      closeLists();
      if (!inFence) {
        inFence = true;
        fenceLines = [];
      } else {
        out.push(`<pre><code>${esc(fenceLines.join('\n'))}</code></pre>`);
        inFence = false;
        fenceLines = [];
      }
      continue;
    }
    if (inFence) {
      fenceLines.push(raw);
      continue;
    }

    if (!trimmed) {
      const nextNonEmpty = lines.slice(idx + 1).find((l) => l.trim());
      if (inOl && nextNonEmpty && /^\d+[.)]\s+/.test(nextNonEmpty.trim())) continue;
      if (inList && nextNonEmpty && /^[-*]\s+/.test(nextNonEmpty.trim())) continue;
      closeLists();
      continue;
    }

    if (/^([-*_])\1{2,}$/.test(trimmed)) {
      closeLists();
      out.push('<hr>');
      continue;
    }

    // Markdown pipe table detection (header + separator row)
    if (trimmed.includes('|') && idx + 1 < lines.length && isTableSep(lines[idx + 1])) {
      closeLists();
      const headers = parsePipeRow(trimmed);
      idx += 1; // skip separator
      const rows = [];
      while (idx + 1 < lines.length && lines[idx + 1].trim().includes('|') && lines[idx + 1].trim()) {
        idx += 1;
        rows.push(parsePipeRow(lines[idx]));
      }
      out.push(
        `<div class="table-wrap"><table><thead><tr>${headers.map((h) => `<th>${inline(h)}</th>`).join('')}</tr></thead><tbody>${rows
          .map((r) => `<tr>${headers.map((_, cIdx) => `<td>${inline(r[cIdx] ?? '')}</td>`).join('')}</tr>`)
          .join('')}</tbody></table></div>`
      );
      continue;
    }

    const cleanTrimmed = trimmed.replace(/^\d+[.)]\s*(?=>\s+)/, '');
    const olMatch = cleanTrimmed.match(/^(\d+)[.)]\s+(.*)$/);
    if (cleanTrimmed.startsWith('# ')) {
      closeLists();
      out.push(`<h1>${inline(cleanTrimmed.slice(2))}</h1>`);
    } else if (cleanTrimmed.startsWith('## ')) {
      closeLists();
      out.push(`<h2>${inline(cleanTrimmed.slice(3))}</h2>`);
    } else if (cleanTrimmed.startsWith('### ')) {
      closeLists();
      out.push(`<h3>${inline(cleanTrimmed.slice(4))}</h3>`);
    } else if (cleanTrimmed.startsWith('> ')) {
      closeLists();
      out.push(`<blockquote>${inline(cleanTrimmed.slice(2))}</blockquote>`);
    } else if (/^[-*]\s+/.test(cleanTrimmed)) {
      if (inOl) { out.push('</ol>'); inOl = false; }
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${inline(cleanTrimmed.replace(/^[-*]\s+/, ''))}</li>`);
    } else if (olMatch) {
      if (inList) { out.push('</ul>'); inList = false; }
      if (!inOl) { out.push(`<ol start="${Number(olMatch[1]) || 1}">`); inOl = true; }
      out.push(`<li value="${Number(olMatch[1])}">${inline(olMatch[2])}</li>`);
    } else {
      closeLists();
      out.push(`<p>${inline(cleanTrimmed)}</p>`);
    }
  }
  if (inFence && fenceLines.length) {
    out.push(`<pre><code>${esc(fenceLines.join('\n'))}</code></pre>`);
  }
  closeLists();
  return out.join('\n');
}

export async function copyText(text, toastFn) {
  try {
    await navigator.clipboard.writeText(text);
    if (toastFn) toastFn('Copied to clipboard', 'ok');
  } catch {
    if (toastFn) toastFn('Clipboard copy unavailable in this browser context', 'err');
  }
}

export function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(a.href);
    a.remove();
  }, 150);
}

export function policyBadge(policyStatus) {
  const map = {
    active_free: ['Free', 'badge-emerald'],
    free_caveat: ['Free (Caveat)', 'badge-amber'],
    excluded_paid: ['Paid Rejected', 'badge-rose'],
    blocked_malware: ['Malware Blocked', 'badge-rose'],
    blocked_policy: ['Policy Blocked', 'badge-rose'],
    hardware: ['Hardware', 'badge'],
    reference: ['Reference', 'badge-violet'],
    ui_helper: ['UI Helper', 'badge'],
  };
  const [label, cls] = map[policyStatus] || [policyStatus || 'Unknown', 'badge'];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

export function modeBadge(mode) {
  const map = {
    url: ['URL', 'badge-cyan'],
    cli: ['CLI', 'badge-amber'],
    manual: ['Manual', 'badge'],
    mcp_agent: ['MCP / Agent', 'badge-violet'],
    skill_reference: ['Skill Ref', 'badge-violet'],
    reference: ['Reference', 'badge'],
    excluded_paid: ['Excluded Paid', 'badge-rose'],
    blocked_policy: ['Policy Blocked', 'badge-rose'],
    blocked: ['Blocked', 'badge-rose'],
    hardware: ['Hardware', 'badge'],
    ui_helper: ['UI Helper', 'badge'],
  };
  const [label, cls] = map[mode] || [mode || 'manual', 'badge'];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}
