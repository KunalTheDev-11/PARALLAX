"""Standalone zero-server interactive entity-link graph exporter (graph.html) for PARALLAX."""

from __future__ import annotations

import datetime as dt
import html
import json
from pathlib import Path
from typing import Any

from .preflight import is_baseline_control, is_freemail_domain

GROUP_COLORS = {
    "verified_telemetry": {"fill": "#10b981", "stroke": "#34d399", "label": "Verified Tool Telemetry"},
    "input_artifact": {"fill": "#38bdf8", "stroke": "#7dd3fc", "label": "Input Artifact"},
    "downgraded_shared": {"fill": "#f59e0b", "stroke": "#fbbf24", "label": "Downgraded Shared Provider / Low-Signal"},
    "baseline_suppressed": {"fill": "#64748b", "stroke": "#94a3b8", "label": "Baseline Control / Pre-Flight Suppressed"},
}


def build_graph_payload(
    known_info: dict[str, Any],
    aggregated: dict[str, Any] | None = None,
    report_obj: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble color-coded entity, finding, cluster, and guardrail graph nodes and edges."""
    ki = known_info.get("known_information") if isinstance(known_info.get("known_information"), dict) else (known_info or {})
    pf = known_info.get("preflight") or {}
    flagged = pf.get("flagged") or []
    agg = aggregated or (report_obj or {}).get("aggregated") or {}
    findings = agg.get("findings") or []
    clusters = agg.get("infra_clusters") or []

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    flagged_map: dict[str, dict[str, Any]] = {}
    for x in flagged:
        k = f"{x.get('entity_type')}:{str(x.get('value') or '').strip().lower()}"
        flagged_map[k] = x

    def _add_node(nid: str, label: str, ntype: str, group: str, meta: dict[str, Any]) -> None:
        if nid in nodes:
            return
        nodes[nid] = {
            "id": nid,
            "label": label[:72],
            "entity_type": ntype,
            "group": group,
            "color": GROUP_COLORS.get(group, GROUP_COLORS["input_artifact"])["fill"],
            "meta": meta,
        }

    def _add_edge(src: str, dst: str, label: str, group: str) -> None:
        k = (src, dst, label)
        if src == dst or k in seen_edges or src not in nodes or dst not in nodes:
            return
        seen_edges.add(k)
        edges.append({"source": src, "target": dst, "label": label[:48], "group": group})

    # 1. Input Artifact entity nodes
    for bucket, items in ki.items():
        if not isinstance(items, list):
            continue
        etype = "username" if bucket == "usernames" else ("ip" if bucket == "ips" else ("social_handle" if bucket == "social_handles" else bucket.rstrip("s")))
        for it in items:
            val = str(it.get("value") or "").strip()
            if not val:
                continue
            nid = f"{etype}:{val.lower()}"
            fl = flagged_map.get(nid, {})
            if it.get("role") == "baseline_control" or is_baseline_control(etype, val) or fl.get("tag") in ("synthetic_domain", "synthetic_email", "documentation_ip", "local_resolver_or_private_ip", "cgnat_ip", "vague_region", "malformed_wallet"):
                grp = "baseline_suppressed"
            elif (bucket == "emails" and is_freemail_domain(val)) or fl.get("tag") == "provider_default_policy":
                grp = "downgraded_shared"
            else:
                grp = "input_artifact"
            _add_node(nid, val, etype, grp, {
                "bucket": bucket,
                "confidence": it.get("confidence", 0.7),
                "tag": fl.get("tag", it.get("policy_tag", "")),
                "reason": fl.get("reason", it.get("context", "")),
            })

    # 2. Verified Tool Telemetry / Downgraded finding nodes
    for idx, f in enumerate(findings[:80]):
        et = str(f.get("entity_type") or "lead")
        ev = str(f.get("entity_value") or "").strip()
        ft = str(f.get("finding_type") or "finding")
        fv = str(f.get("finding_value") or "").strip()
        if not ev or not fv:
            continue
        src_nid = f"{et}:{ev.lower()}"
        if src_nid not in nodes:
            _add_node(src_nid, ev, et, "baseline_suppressed" if f.get("baseline_control") else "input_artifact", {"origin": "finding_anchor"})

        ac = float(f.get("attribution_confidence", f.get("confidence", 0.5)))
        if f.get("baseline_control"):
            f_grp = "baseline_suppressed"
        elif ft in ("provider_default_policy", "cluster_finding") and ac <= 0.25:
            f_grp = "downgraded_shared"
        elif ac < 0.35 or f.get("utility_tier") == "investigation_pivot":
            f_grp = "downgraded_shared"
        elif f.get("source_badge") == "Verified Tool Telemetry":
            f_grp = "verified_telemetry"
        else:
            f_grp = "input_artifact"

        dst_nid = f"sig:{idx}:{ft}:{fv[:36].lower()}"
        _add_node(dst_nid, f"{f.get('human_label') or ft}: {fv[:46]}", ft, f_grp, {
            "finding_type": ft,
            "finding_value": fv,
            "source_badge": f.get("source_badge", ""),
            "source_tools": f.get("source_tools", []),
            "execution_confidence": f.get("execution_confidence"),
            "attribution_confidence": f.get("attribution_confidence"),
            "attribution_status": f.get("attribution_status", ""),
        })
        _add_edge(src_nid, dst_nid, ft, f_grp)

    # 3. Cross-Entity Infrastructure Clusters
    for c_idx, cl in enumerate(clusters[:25]):
        low_sig = bool(cl.get("low_signal_shared_infra") or cl.get("low_signal_shared_ca"))
        grp = "downgraded_shared" if low_sig else "verified_telemetry"
        shared_val = str(cl.get("shared_value") or "")
        attr_type = str(cl.get("attribute_type") or "infra")
        cid = f"cluster:{c_idx}:{attr_type}:{shared_val[:32].lower()}"
        _add_node(cid, f"[{attr_type}] {shared_val}", "cluster", grp, {
            "low_signal_shared_infra": low_sig,
            "targets": cl.get("targets") or [],
            "note": cl.get("note", ""),
        })
        for tgt in cl.get("targets") or []:
            t_low = str(tgt).strip().lower()
            cand = next((nid for nid in nodes if nid.endswith(f":{t_low}")), None)
            if cand:
                _add_edge(cand, cid, "shared_infra", grp)

    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "title": (report_obj or {}).get("title") or "PARALLAX Entity-Link Graph",
        "run_id": (report_obj or {}).get("run_id") or "",
        "legend": GROUP_COLORS,
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def render_standalone_graph_html(
    known_info: dict[str, Any],
    aggregated: dict[str, Any] | None = None,
    report_obj: dict[str, Any] | None = None,
) -> str:
    """Render a completely standalone, zero-server interactive graph.html document."""
    payload = build_graph_payload(known_info, aggregated=aggregated, report_obj=report_obj)
    safe_json = json.dumps(payload).replace("</", "<\\/")
    title_esc = html.escape(payload["title"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title_esc} — PARALLAX Interactive Graph</title>
<style>
  :root {{
    --bg:#090d14; --panel:#101724; --border:#1f2b3e; --text:#e2e8f0; --muted:#94a3b8;
    --verified:#10b981; --input:#38bdf8; --shared:#f59e0b; --suppressed:#64748b;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); display:grid; grid-template-rows:auto 1fr; height:100vh; overflow:hidden; }}
  header {{ display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; padding:8px 14px; background:var(--panel); border-bottom:1px solid var(--border); gap:8px; }}
  .brand {{ font-weight:700; letter-spacing:0.04em; font-size:14px; white-space:nowrap; }}
  .legend {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; font-size:11.5px; }}
  .pill {{ display:inline-flex; align-items:center; gap:5px; padding:3px 8px; border-radius:999px; border:1px solid var(--border); background:#0c121c; cursor:pointer; color:var(--text); font-size:11px; }}
  .pill.off {{ opacity:0.4; }}
  .dot {{ width:8px; height:8px; border-radius:50%; display:inline-block; }}
  .main {{ display:grid; grid-template-columns:1fr 330px; min-height:0; height:100%; }}
  #canvas-wrap {{ position:relative; overflow:hidden; background:radial-gradient(circle at 30% 20%, #111b2d, #090d14 70%); }}
  svg {{ width:100%; height:100%; cursor:grab; display:block; }}
  svg:active {{ cursor:grabbing; }}
  aside {{ background:var(--panel); border-left:1px solid var(--border); padding:16px; overflow-y:auto; font-size:13px; }}
  .card {{ background:#0b111b; border:1px solid var(--border); border-radius:10px; padding:12px; margin-bottom:12px; }}
  input.search {{ width:100%; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#090d14; color:var(--text); font-size:13px; margin-bottom:10px; }}
  .kv {{ display:flex; justify-content:space-between; gap:8px; padding:4px 0; border-bottom:1px solid rgba(255,255,255,0.05); font-size:12px; }}
  .kv span:first-child {{ color:var(--muted); }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; word-break:break-word; }}
  button.ctrl {{ background:#162033; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:5px 10px; cursor:pointer; font-size:12px; }}
  button.ctrl:hover {{ border-color:#38bdf8; }}
  @media (max-width: 900px) {{ .main {{ grid-template-columns:1fr; grid-template-rows:1fr 220px; }} aside {{ border-left:none; border-top:1px solid var(--border); }} }}
</style>
</head>
<body>
<header>
  <div class="brand">PARALLAX GRAPH <span id="run-badge" style="color:var(--muted);font-weight:400;font-size:12px;"></span></div>
  <div class="legend" id="legend-bar"></div>
  <div style="display:flex;gap:6px;">
    <button class="ctrl" id="btn-fit">Reset View</button>
  </div>
</header>
<div class="main">
  <div id="canvas-wrap">
    <svg id="graph-svg" viewBox="0 0 1200 800"></svg>
  </div>
  <aside>
    <input class="search" id="node-search" placeholder="Search node, domain, wallet, tool..." />
    <div class="card" id="stats-card"></div>
    <div class="card" id="inspector-card">
      <div style="font-weight:600;margin-bottom:6px;">Node Inspector</div>
      <div style="color:var(--muted);font-size:12px;">Click any node on the graph to inspect confidence scores, source badges, and guardrail tags.</div>
    </div>
  </aside>
</div>
<script id="graph-data" type="application/json">{safe_json}</script>
<script>
(() => {{
  const data = JSON.parse(document.getElementById('graph-data').textContent);
  const svg = document.getElementById('graph-svg');
  const legendBar = document.getElementById('legend-bar');
  const inspector = document.getElementById('inspector-card');
  const statsCard = document.getElementById('stats-card');
  const searchBox = document.getElementById('node-search');
  document.getElementById('run-badge').textContent = data.run_id ? `• ${{data.run_id}}` : '';

  const enabledGroups = new Set(Object.keys(data.legend));
  Object.entries(data.legend).forEach(([k, info]) => {{
    const btn = document.createElement('button');
    btn.className = 'pill';
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = info.fill;
    const lbl = document.createElement('span');
    lbl.textContent = info.label;
    btn.append(dot, lbl);
    btn.addEventListener('click', () => {{
      if (enabledGroups.has(k)) enabledGroups.delete(k); else enabledGroups.add(k);
      btn.classList.toggle('off', !enabledGroups.has(k));
      render();
    }});
    legendBar.appendChild(btn);
  }});

  // Simple deterministic radial + force-relaxed initialization
  const nodes = data.nodes.map((n, i) => {{
    const ring = n.group === 'input_artifact' ? 140 : (n.group === 'verified_telemetry' ? 280 : 360);
    const angle = (i / Math.max(1, data.nodes.length)) * Math.PI * 2;
    return {{ ...n, x: 600 + Math.cos(angle) * ring, y: 400 + Math.sin(angle) * ring, vx: 0, vy: 0 }};
  }});
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const edges = data.edges.map((e) => ({{ ...e, s: byId.get(e.source), t: byId.get(e.target) }})).filter((e) => e.s && e.t);

  for (let iter = 0; iter < 120; iter++) {{
    for (let i = 0; i < nodes.length; i++) {{
      for (let j = i + 1; j < nodes.length; j++) {{
        const dx = nodes[j].x - nodes[i].x || 0.1;
        const dy = nodes[j].y - nodes[i].y || 0.1;
        const d2 = Math.max(60, dx * dx + dy * dy);
        const f = 3200 / d2;
        nodes[i].vx -= dx * f * 0.05; nodes[i].vy -= dy * f * 0.05;
        nodes[j].vx += dx * f * 0.05; nodes[j].vy += dy * f * 0.05;
      }}
    }}
    for (const e of edges) {{
      const dx = e.t.x - e.s.x;
      const dy = e.t.y - e.s.y;
      const dist = Math.hypot(dx, dy) || 1;
      const k = (dist - 125) * 0.03;
      e.s.vx += (dx / dist) * k; e.s.vy += (dy / dist) * k;
      e.t.vx -= (dx / dist) * k; e.t.vy -= (dy / dist) * k;
    }}
    for (const n of nodes) {{
      n.vx = (n.vx + (600 - n.x) * 0.008) * 0.72;
      n.vy = (n.vy + (400 - n.y) * 0.008) * 0.72;
      n.x += n.vx; n.y += n.vy;
    }}
  }}

  let pan = {{ x: 0, y: 0, scale: 1 }};
  let dragPan = null;
  svg.addEventListener('wheel', (ev) => {{
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    pan.scale = Math.max(0.25, Math.min(4, pan.scale * factor));
    updateTransform();
  }});
  svg.addEventListener('mousedown', (ev) => {{
    if (ev.target === svg) dragPan = {{ sx: ev.clientX - pan.x, sy: ev.clientY - pan.y }};
  }});
  window.addEventListener('mousemove', (ev) => {{
    if (dragPan) {{ pan.x = ev.clientX - dragPan.sx; pan.y = ev.clientY - dragPan.sy; updateTransform(); }}
  }});
  window.addEventListener('mouseup', () => {{ dragPan = null; }});
  document.getElementById('btn-fit').addEventListener('click', () => {{ pan = {{ x: 0, y: 0, scale: 1 }}; updateTransform(); }});

  let viewportG = null;
  function updateTransform() {{
    if (viewportG) viewportG.setAttribute('transform', `translate(${{pan.x}}, ${{pan.y}}) scale(${{pan.scale}})`);
  }}

  function showNodeDetails(n) {{
    inspector.replaceChildren();
    const h = document.createElement('div');
    h.style.cssText = 'font-weight:700;margin-bottom:6px;word-break:break-word;';
    h.textContent = n.label;
    const grp = document.createElement('div');
    grp.style.cssText = `display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;margin-bottom:8px;background:${{n.color}}22;color:${{n.color}};border:1px solid ${{n.color}}66;`;
    grp.textContent = (data.legend[n.group]?.label || n.group);
    inspector.append(h, grp);
    const entries = [['Type', n.entity_type], ...Object.entries(n.meta || {{}})];
    for (const [k, v] of entries) {{
      if (v === '' || v === null || v === undefined || (Array.isArray(v) && !v.length)) continue;
      const row = document.createElement('div');
      row.className = 'kv';
      const s1 = document.createElement('span'); s1.textContent = k;
      const s2 = document.createElement('span'); s2.className = 'mono';
      s2.textContent = Array.isArray(v) ? v.join(', ') : String(v);
      row.append(s1, s2);
      inspector.appendChild(row);
    }}
  }}

  function render() {{
    const q = searchBox.value.trim().toLowerCase();
    svg.replaceChildren();
    viewportG = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    svg.appendChild(viewportG);
    updateTransform();

    const visibleIds = new Set(nodes.filter((n) => enabledGroups.has(n.group) && (!q || n.label.toLowerCase().includes(q) || n.entity_type.toLowerCase().includes(q))).map((n) => n.id));
    edges.filter((e) => visibleIds.has(e.s.id) && visibleIds.has(e.t.id)).forEach((e) => {{
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', e.s.x); line.setAttribute('y1', e.s.y);
      line.setAttribute('x2', e.t.x); line.setAttribute('y2', e.t.y);
      line.setAttribute('stroke', (data.legend[e.group]?.fill || '#475569'));
      line.setAttribute('stroke-opacity', e.group === 'baseline_suppressed' ? '0.28' : '0.45');
      line.setAttribute('stroke-width', '1.4');
      if (e.group === 'downgraded_shared' || e.group === 'baseline_suppressed') line.setAttribute('stroke-dasharray', '4 3');
      viewportG.appendChild(line);
    }});

    nodes.filter((n) => visibleIds.has(n.id)).forEach((n) => {{
      const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      g.style.cursor = 'pointer';
      const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      c.setAttribute('cx', n.x); c.setAttribute('cy', n.y);
      c.setAttribute('r', n.group === 'input_artifact' ? 11 : (n.entity_type === 'cluster' ? 10 : 8));
      c.setAttribute('fill', n.color);
      c.setAttribute('stroke', '#090d14'); c.setAttribute('stroke-width', '2');
      const txt = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      txt.setAttribute('x', n.x + 12); txt.setAttribute('y', n.y + 4);
      txt.setAttribute('fill', '#cbd5e1'); txt.setAttribute('font-size', '11');
      txt.textContent = n.label.length > 28 ? n.label.slice(0, 26) + '..' : n.label;
      g.append(c, txt);
      g.addEventListener('click', () => showNodeDetails(n));
      viewportG.appendChild(g);
    }});

    statsCard.replaceChildren();
    const t = document.createElement('div');
    t.style.cssText = 'font-weight:600;margin-bottom:4px;';
    t.textContent = `Graph Summary (${{visibleIds.size}} / ${{nodes.length}} nodes)`;
    const s = document.createElement('div');
    s.style.cssText = 'color:var(--muted);font-size:12px;';
    s.textContent = `${{edges.length}} linked relationships • Scroll to zoom, drag background to pan.`;
    statsCard.append(t, s);
  }}

  searchBox.addEventListener('input', render);
  render();
}})();
</script>
</body>
</html>"""


def write_standalone_graph_html(
    run_path: Path,
    known_info: dict[str, Any],
    aggregated: dict[str, Any] | None = None,
    report_obj: dict[str, Any] | None = None,
) -> Path:
    run_path.mkdir(parents=True, exist_ok=True)
    out = run_path / "graph.html"
    out.write_text(render_standalone_graph_html(known_info, aggregated=aggregated, report_obj=report_obj), encoding="utf-8")
    return out
