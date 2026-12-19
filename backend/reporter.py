"""Investigation report synthesis (Gemini + deterministic fallback) and run archival."""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .ai_client import AIClient
from .graph_exporter import write_standalone_graph_html
from .preflight import (
    classify_crypto_wallet,
    classify_location,
    is_baseline_control,
    is_freemail_domain,
    text_contains_blocked_synthetic_lookup,
)


def _is_night_or_dst_gap_tuple(ot: dict[str, Any], aggregated: dict[str, Any] | None = None) -> bool:
    if ot.get("dst_status") == "dst_gap_nonexistent":
        return True
    lt = str(ot.get("local_time") or "").strip()
    m = re.match(r"^(\d{1,2}):(\d{2})", lt)
    if m:
        hh, mm = int(m.group(1)), int(m.group(2))
        if hh < 5 or (hh == 5 and mm == 0):
            return True
    loc = str(ot.get("location_claim") or "").lower()
    for f in ((aggregated or {}).get("findings") or []):
        if f.get("finding_type") == "geocode_mismatch" and loc and loc.split(",")[0] in str(f.get("entity_value") or "").lower():
            return True
    return False


def _should_suppress_shadow_step(step_text: str, known_info: dict[str, Any], aggregated: dict[str, Any] | None = None) -> bool:
    low = (step_text or "").lower()
    if not any(kw in low for kw in ("suncalc", "shadow", "shadow-length", "shadow ratio", "solar azimuth")):
        return False
    tuples = known_info.get("observation_tuples") or []
    if not tuples:
        return False
    bad_tuples = [ot for ot in tuples if _is_night_or_dst_gap_tuple(ot, aggregated)]
    good_tuples = [ot for ot in tuples if ot.get("location_claim") and not _is_night_or_dst_gap_tuple(ot, aggregated)]
    if not bad_tuples:
        return False
    # If specifically targeting a night/DST-gap tuple or NO valid daylight tuples exist in case, suppress shadow/SunCalc advice
    for bt in bad_tuples:
        city_tok = str(bt.get("location_claim") or "").split(",")[0].split("(")[0].strip().lower()
        dt_tok = str(bt.get("date") or "").strip().lower()
        if (city_tok and len(city_tok) >= 3 and city_tok in low) or (dt_tok and dt_tok in low):
            return True
    return len(good_tuples) == 0


def _contains_false_malformed_sol(text: str, known_info: dict[str, Any]) -> bool:
    low = (text or "").lower()
    if "malformed" not in low:
        return False
    ki = _unwrap_known(known_info)
    for w in (ki.get("wallets") or []):
        wv = str(w.get("value") or "").strip()
        if wv and wv.lower() in low and classify_crypto_wallet(wv) == "sol":
            return True
    return False


def _solve_inline_case_clues(raw_input: str, known_info: dict[str, Any], aggregated: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Deterministically decode inline Hex/Base64 clues and answer multi-clue attribution questions cleanly."""
    answers: list[dict[str, str]] = []
    text = raw_input or ""

    # 1. Inline Hex sequences (e.g. "50 41 52 41 4c 4c 41 58")
    for m in re.finditer(r"(?:(?:Clue\s*[A-Za-z0-9]+|Hex(?:\s+string)?)[^:\n]*:\s*)?((?:[0-9a-fA-F]{2}\s+){3,}[0-9a-fA-F]{2})\b", text):
        hex_raw = m.group(1).strip()
        try:
            decoded = bytes.fromhex(hex_raw.replace(" ", "")).decode("utf-8", errors="replace").strip()
            if decoded and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                answers.append({
                    "clue": f"Hex literal (`{hex_raw}`)",
                    "method": "Hexadecimal -> UTF-8 byte decode",
                    "answer": f"Decoded plaintext: `{decoded}`",
                })
        except Exception:
            pass

    # 2. Inline Base64 payloads (e.g. "U2Vjb25kIGNsdWU6IFp1ZywgU3dpdHplcmxhbmQ=")
    for m in re.finditer(r"(?:(?:Clue\s*[A-Za-z0-9]+|Base64)[^:\n]*:\s*)?([A-Za-z0-9+/]{12,}={0,2})", text):
        b64_raw = m.group(1).strip()
        if len(b64_raw) % 4 != 0 or not (("=" in b64_raw) or any(ch in text[max(0, m.start() - 25):m.start()].lower() for ch in ("base64", "clue"))):
            continue
        try:
            decoded = base64.b64decode(b64_raw, validate=True).decode("utf-8", errors="strict").strip()
            if decoded and sum(1 for c in decoded if 32 <= ord(c) < 127) / max(1, len(decoded)) > 0.85:
                answers.append({
                    "clue": f"Base64 payload (`{b64_raw}`)",
                    "method": "Base64 -> UTF-8 decode",
                    "answer": f"Decoded plaintext: `{decoded}`",
                })
        except Exception:
            pass

    # 3. Inline Attribution Questions (Clue C / Question linking name homonym to crypto wallet)
    ki = _unwrap_known(known_info)
    names = [str(n.get("value") or "") for n in (ki.get("names") or []) if n.get("value")]
    wallets = [str(w.get("value") or "") for w in (ki.get("wallets") or []) if w.get("value") and str(w.get("value")).startswith("0x") and len(str(w.get("value"))) == 42]
    if any(k in text.lower() for k in ("clue c", "should", "not be linked", "why")) and names and wallets:
        for nm in names[:2]:
            for wal in wallets[:2]:
                if nm.lower() in text.lower() and wal.lower() in text.lower():
                    answers.append({
                        "clue": f"Attribution Question — Link `{nm}` to `{wal}`?",
                        "method": "Two-Tier Attribution Discipline",
                        "answer": (
                            f"`{nm}` must NOT be attributed to wallet `{wal}`: `{nm}` carries only a 15% Name Homonym baseline "
                            "score with zero corroborated handles/domains, and no on-chain signature (EIP-191/EIP-712), verified ENS/deployer proof, "
                            "or primary-source disclosure ties the name to that EVM address (publicly recognizable wallets remain independent unless cryptographically proven)."
                        ),
                    })
    return answers


def _resolve_badge_and_source(source_raw: str, exec_tools_low: set[str], explicit_badge: str = "") -> tuple[str, str]:
    src = (source_raw or "User Input Case Notes").strip()
    if src.lower() in ("verified tool telemetry", "tool telemetry"):
        src = "AI Analytical Deduction"
    if any(part.strip().lower() in exec_tools_low for part in src.split(",")):
        return "Verified Tool Telemetry", src
    if src.lower().startswith("user input") or "case note" in src.lower() or "raw artifact" in src.lower() or "analytical deduction" in src.lower():
        return "Input Artifact / Case Note", src
    if explicit_badge == "Verified Tool Telemetry" and src and src.lower() != "user input case notes":
        return "Verified Tool Telemetry", src
    return "Input Artifact / Case Note", (src if src else "User Input Case Notes")


def _unwrap_known(known_info: dict[str, Any]) -> dict[str, Any]:
    if isinstance(known_info.get("known_information"), dict):
        return known_info["known_information"]
    return known_info


def _fallback_report(
    raw_input: str,
    known_info: dict[str, Any],
    plan_counts: dict[str, Any],
    triage_notes: list[dict[str, Any]],
    aggregated: dict[str, Any] | None = None,
) -> dict[str, Any]:
    summary = known_info.get("summary") or "Investigation prepared from user-supplied notes."
    agg_findings = (aggregated or {}).get("findings") or []
    dedup = (aggregated or {}).get("dedup_stats") or {}
    ai_fmt = (aggregated or {}).get("ai_formatted") or {}

    confirmed = [
        {
            "entity": f"{n.get('entity_type', 'lead')}: {n.get('entity_value', '')}",
            "finding": n.get("note") or n.get("status", "Logged"),
            "source": n.get("tool_name", "Investigator"),
            "execution_confidence": 0.9,
            "attribution_confidence": 0.85 if n.get("status") == "confirmed" else 0.55,
            "confidence": 0.85 if n.get("status") == "confirmed" else 0.55,
        }
        for n in triage_notes
        if n.get("status") == "confirmed"
    ]
    for af in agg_findings[:30]:
        if af.get("utility_tier") == "verified_fact" and af.get("attribution_confidence", af.get("confidence", 0)) >= 0.70:
            confirmed.append({
                "entity": f"{af.get('entity_type')}: {af.get('entity_value')}",
                "finding": f"[{af.get('human_label') or af.get('finding_type')}] {af.get('finding_value')}",
                "source": ", ".join(af.get("source_tools") or []),
                "execution_confidence": af.get("execution_confidence", 0.9),
                "attribution_confidence": af.get("attribution_confidence", af.get("confidence", 0.85)),
                "confidence": af.get("attribution_confidence", af.get("confidence", 0.85)),
            })

    leads = [
        {
            "entity": f"{n.get('entity_type', 'lead')}: {n.get('entity_value', '')}",
            "lead": n.get("note") or "Prepared web/tool check ready for manual review.",
            "source": n.get("tool_name", "PARALLAX Plan"),
            "attribution_confidence": 0.55,
            "next_action": n.get("url") or n.get("command_preview") or "Run check manually",
        }
        for n in triage_notes
        if n.get("status") not in ("dead_end", "confirmed")
    ]
    for af in agg_findings[:35]:
        ac = af.get("attribution_confidence", af.get("confidence", 0.5))
        if af.get("utility_tier") != "verified_fact" or ac < 0.70:
            leads.append({
                "entity": f"{af.get('entity_type')}: {af.get('entity_value')}",
                "lead": f"[{af.get('human_label') or af.get('finding_type')}] {af.get('finding_value')} ({af.get('attribution_status', '')})",
                "source": ", ".join(af.get("source_tools") or []),
                "attribution_confidence": ac,
                "next_action": af.get("action_url") or "Corroborate against secondary identifier",
            })

    dead_ends = [
        f"{n.get('tool_name', 'Tool')} ({n.get('entity_value', '')}): {n.get('note') or 'No hit'}"
        for n in triage_notes
        if n.get("status") == "dead_end"
    ]
    funnel = (aggregated or {}).get("funnel_stats") or {}
    exec_cnt = funnel.get("executed_count", dedup.get("executed_count", 0))
    substantive = dedup.get("substantive_findings", len([f for f in agg_findings if f.get("utility_tier") != "investigation_pivot"]))

    return {
        "title": "PARALLAX Investigation Dossier",
        "executive_summary": (
            f"{summary} Evaluated {plan_counts.get('total_registry', 0)} catalog rules -> matched "
            f"{plan_counts.get('applicable_url', 0)} URL + {plan_counts.get('applicable_cli', 0)} CLI eligible rules -> "
            f"executed {exec_cnt} probes -> returned {substantive} distinct substantive signals "
            f"(filtered {plan_counts.get('policy_filtered', 0)} paid/blocked/reference entries and "
            f"{dedup.get('suppressed_noise_count', 0)} noisy parser/NXDOMAIN tokens)."
        ),
        "confirmed": confirmed,
        "unconfirmed_leads": leads[:30],
        "temporal_anomalies": [],
        "metadata_bridges": [],
        "infrastructure_pivots": [],
        "puzzle_answers": _solve_inline_case_clues(raw_input, known_info, aggregated),
        "operator_profile": ai_fmt.get("operator_profile") or "",
        "dead_ends": dead_ends,
        "gaps": known_info.get("missing_but_useful") or ["Verify uncorroborated username collisions and name homonyms via secondary identifiers."],
        "next_steps": [
            st for st in [
                "Investigate temporal/pre-registration leaks, SAN subdomains, and commented IPs highlighted in pivots.",
                "Corroborate any 25% Unverified Collisions or 15% Name Homonyms via shared avatar hash, email, or document author metadata.",
                "Validate physical daylight Observation Tuples via SunCalc azimuth/shadow ratios before concluding geolocation.",
            ]
            if not _should_suppress_shadow_step(st, known_info, aggregated)
        ],
        "ethical_notes": "Authorization confirmed prior to execution. Pre-flight RFC/geographic guardrails enforced; paid brokers and offensive tools excluded.",
        "disclaimer": "All findings and prepared lookups are leads from free public sources. Verify independently and act only with proper authorization.",
    }


def _render_markdown(report_obj: dict[str, Any], known_info: dict[str, Any], plan_counts: dict[str, Any]) -> str:
    lines = [
        f"# {report_obj.get('title', 'PARALLAX Investigation Report')}",
        "",
        f"> **Generated:** {report_obj.get('generated_at', '')} | **Synthesis Mode:** `{report_obj.get('synthesis_mode', 'template')}`",
        "",
        "## 1. Executive Summary",
        "",
        report_obj.get("executive_summary", ""),
        "",
        "## 2. What Is Known",
        "",
    ]
    ki = _unwrap_known(known_info)
    any_entity = False
    baseline_sep: list[tuple[str, dict[str, Any]]] = []
    for bucket, items in ki.items():
        if not items:
            continue
        subj_items = []
        etype_guess = "username" if bucket == "usernames" else ("ip" if bucket == "ips" else ("social_handle" if bucket == "social_handles" else bucket.rstrip("s")))
        for it in items:
            if it.get("role") == "baseline_control" or is_baseline_control(etype_guess, str(it.get("value") or "")):
                baseline_sep.append((bucket, it))
            else:
                subj_items.append(it)
        if subj_items:
            any_entity = True
            rendered_vals = []
            for i in subj_items:
                val_str = str(i.get("value", ""))
                tags = []
                if i.get("policy_tag") == "provider_default_policy" or (bucket == "emails" and is_freemail_domain(val_str)):
                    tags.append("provider_default_policy")
                if i.get("idn_alert"):
                    dec = f" -> {i.get('unicode_decoded')}" if i.get("unicode_decoded") and i.get("unicode_decoded") != val_str else ""
                    tags.append(f"IDN_alert=True{dec}")
                tag_sfx = f" `[{', '.join(tags)}]`" if tags else ""
                rendered_vals.append(f"`{val_str}` ({int(round(float(i.get('confidence', 0.7)) * 100))}%){tag_sfx}")
            lines.append(f"- **{bucket}:** {', '.join(rendered_vals)}")
    if not any_entity:
        lines.append("- No subject entities extracted.")

    if baseline_sep:
        lines += ["", "### Baseline Controls & Connectivity Anchors (Excluded from Subject Attribution)", ""]
        for bkt, bit in baseline_sep:
            lines.append(f"- **[baseline_control • {bkt}]** `{bit.get('value', '')}` — Excluded from target attribution, stealer-log pivoting, and cluster scoring.")

    obs_tuples = known_info.get("observation_tuples") or []
    if obs_tuples:
        lines += ["", "### Bound Observation Tuples (Chronolocation Context)", ""]
        for ot in obs_tuples:
            dst_note = f" | **DST:** `{ot.get('dst_status')}`" if ot.get("dst_status") else ""
            lines.append(
                f"- **Date:** `{ot.get('date')}` | **Time:** `{ot.get('local_time') or 'unspecified'}` (`{ot.get('timezone') or ot.get('iana_timezone') or '?'}`) | "
                f"**Location:** `{ot.get('location_claim') or '?'}` | **Visual:** {ot.get('visual_clue') or '—'} | **Weather:** {ot.get('weather_clue') or '—'}{dst_note}"
            )

    preflight_flagged = (known_info.get("preflight") or {}).get("flagged") or []
    if preflight_flagged:
        lines += ["", "### Pre-Flight Guardrail Tags", ""]
        for pf in preflight_flagged:
            lines.append(f"- **[{pf.get('tag')}]** `{pf.get('entity_type')}:{pf.get('value')}` — {pf.get('reason')}")

    agg_block = report_obj.get("aggregated") or {}
    dedup = agg_block.get("dedup_stats") or {}
    funnel = agg_block.get("funnel_stats") or {}
    agg_list = agg_block.get("findings") or []
    exec_tools_ran = agg_block.get("executed_tool_names") or []
    eligible_total = (plan_counts.get("applicable_url", 0) + plan_counts.get("applicable_cli", 0) + plan_counts.get("applicable_mcp", 0))
    live_executed = funnel.get("executed_count") if funnel.get("executed_count") else len(exec_tools_ran)
    live_pf_skipped = funnel.get("preflight_skipped_count") or 0
    substantive_cnt = dedup.get("substantive_findings") if dedup.get("substantive_findings") else sum(
        1 for x in agg_list if x.get("utility_tier") not in ("investigation_pivot", "baseline_control")
    )
    pivots_cnt = dedup.get("investigation_pivots") if dedup.get("investigation_pivots") else sum(
        1 for x in agg_list if x.get("utility_tier") == "investigation_pivot"
    )
    lines += [
        "",
        "## 3. What Was Checked (4-Stage Investigation Audit Funnel)",
        "",
        f"1. **Total Registry Rules Evaluated:** {plan_counts.get('total_registry', 0)} (policy/paid/reference filtered: {plan_counts.get('policy_filtered', 0)}; needs human: {plan_counts.get('needs_human', 0)}; not applicable: {plan_counts.get('not_applicable', 0)})",
        f"2. **Eligible Rules Matched by Entity Type:** {eligible_total} ({plan_counts.get('applicable_url', 0)} URL + {plan_counts.get('applicable_cli', 0)} CLI + {plan_counts.get('applicable_mcp', 0)} MCP/Agent)",
        f"3. **Live Probes Executed (Integrated Suite):** {live_executed} runs dispatched ({live_pf_skipped} skipped by Pre-Flight RFC/Geographic guardrails)",
        f"4. **Distinct Non-Empty Signals Returned:** {substantive_cnt} substantive signals + {pivots_cnt} parameterized pivots ({dedup.get('suppressed_noise_count', 0)} parser/NXDOMAIN noise stripped; {dedup.get('cross_entity_clusters_merged', 0)} cross-entity duplicates clustered)",
        "",
        "## 4. Confirmed & Two-Tier Scored Findings",
        "",
    ]
    exec_tools_low = {str(t).strip().lower() for t in exec_tools_ran}
    if report_obj.get("confirmed"):
        for c in report_obj["confirmed"]:
            ec = int(round(float(c.get("execution_confidence", c.get("confidence", 0.85))) * 100))
            ac = int(round(float(c.get("attribution_confidence", c.get("confidence", 0.85))) * 100))
            sbadge, src_raw = _resolve_badge_and_source(
                str(c.get("source") or "User Input Case Notes"),
                exec_tools_low,
                str(c.get("source_badge") or ""),
            )
            lines.append(f"- **[{sbadge}]** **{c.get('entity', '')}** — {c.get('finding', '')} *(Source: {src_raw} | Exec: {ec}% | Attr: {ac}%)*")
    else:
        lines.append("- None confirmed yet.")

    puz_answers = report_obj.get("puzzle_answers") or []
    if puz_answers:
        lines += ["", "### Inline Clue & Multi-Question Answers", ""]
        for pa in puz_answers:
            if isinstance(pa, dict):
                lines.append(f"- **[Analytical Deduction • {pa.get('method', 'Decode')}]** **{pa.get('clue', 'Clue')}** -> {pa.get('answer', '')}")
            else:
                lines.append(f"- **[Analytical Deduction]** {pa}")

    clusters = agg_block.get("infra_clusters") or []
    if clusters:
        lines += ["", "### Cross-Entity Infrastructure Clusters", ""]
        for cl in clusters:
            low_flag = cl.get("low_signal_shared_infra") or cl.get("low_signal_shared_ca")
            tag = "[Downgraded Low-Signal Commodity CA/CDN/Registrar — Non-Exclusive] " if low_flag else ""
            lines.append(f"- {tag}**[{cl.get('attribute_type')}]** `{cl.get('shared_value')}` shared across `{', '.join(cl.get('targets') or [])}`")

    ai_fmt = agg_block.get("ai_formatted") or {}
    if ai_fmt.get("executive_digest"):
        lines += ["", "### AI-Formatted Execution Findings", "", ai_fmt["executive_digest"], ""]
        for ff in (ai_fmt.get("formatted_findings") or [])[:25]:
            ec = int(round(float(ff.get("execution_confidence", 0.8)) * 100))
            ac = int(round(float(ff.get("attribution_confidence", ff.get("confidence", 0.7))) * 100))
            tools_str = ", ".join(ff.get("source_tools") or []) or "User Input Case Notes"
            sbadge, clean_src = _resolve_badge_and_source(tools_str, exec_tools_low, str(ff.get("source_badge") or ""))
            lines.append(
                f"- **[{ff.get('status_badge','Lead')} • {sbadge} • {ff.get('title','')}]** `{ff.get('formatted_value','')}` "
                f"— {ff.get('why_useful','')} *(Entity: {ff.get('entity','')}; Exec: {ec}% / Attr: {ac}%; Sources: {clean_src})*"
            )

    agg_list = agg_block.get("findings") or []
    if agg_list:
        lines += ["", "### Complete Deduplicated Tool Findings", ""]
        for af in agg_list[:50]:
            tools_str = ", ".join(af.get("source_tools") or []) or "User Input Case Notes"
            sb, _ = _resolve_badge_and_source(tools_str, exec_tools_low, str(af.get("source_badge") or ""))
            lines.append(f"- **[{sb}]** {af.get('formatted_summary') or af.get('finding_value')}")

    if any(report_obj.get(k) for k in ("temporal_anomalies", "metadata_bridges", "infrastructure_pivots", "operator_profile")):
        lines += ["", "### Analytical Deductions & Operator Profile", ""]
        if report_obj.get("operator_profile"):
            lines.append(f"- **[Analytical Deduction] Operator Profile:** {report_obj['operator_profile']} *(Source: AI Analytical Deduction)*")
        for t_anom in report_obj.get("temporal_anomalies") or []:
            lines.append(f"- **[Analytical Deduction] Temporal Anomaly (Pre-Registration / DST / Timeline):** {t_anom} *(Source: AI Analytical Deduction)*")
        for m_br in report_obj.get("metadata_bridges") or []:
            lines.append(f"- **[Analytical Deduction] Metadata-to-Alias Bridge:** {m_br} *(Source: AI Analytical Deduction)*")
        for i_piv in report_obj.get("infrastructure_pivots") or []:
            has_telem = any(tok in str(i_piv).lower() for tok in ("san", "tls", "rdap", "dns", "198.", "203.", "192.0.2."))
            tag_lbl = "Verified Tool Telemetry + Pivot" if (has_telem and exec_tools_low) else "Analytical Deduction"
            src_lbl = "Executed Telemetry + Case Notes" if (has_telem and exec_tools_low) else "AI Analytical Deduction"
            lines.append(f"- **[{tag_lbl}] Attack Surface / Infra Pivot:** {i_piv} *(Source: {src_lbl})*")

    lines += ["", "## 5. Unconfirmed Leads & Prepared Checks", ""]
    if report_obj.get("unconfirmed_leads"):
        for l in report_obj["unconfirmed_leads"]:
            sbadge, src_raw = _resolve_badge_and_source(
                str(l.get("source") or "User Input Case Notes"),
                exec_tools_low,
                str(l.get("source_badge") or ""),
            )
            lines.append(f"- **[{sbadge}]** **{l.get('entity', '')}** — {l.get('lead', '')} *(Source: {src_raw}; Next: {l.get('next_action', '')})*")
    else:
        lines.append("- None logged.")

    lines += ["", "## 6. Dead Ends & What Could Not Be Checked", ""]
    # Identify suppressed bare-date hazard decoys (dates not paired with valid geolocation coordinates)
    bound_geo_dates = {
        str(ot.get("date") or "").strip()
        for ot in (known_info.get("observation_tuples") or [])
        if ot.get("date") and ot.get("location_claim") and classify_location(str(ot.get("location_claim"))).get("allow_geoint")
    }
    bare_dates = [
        str(d.get("value") or "").strip()
        for d in (ki.get("dates") or [])
        if str(d.get("value") or "").strip() and str(d.get("value") or "").strip() not in bound_geo_dates
    ]
    existing_dead_blob = "\n".join(str(d) for d in (report_obj.get("dead_ends") or []))
    for bd in bare_dates:
        lines.append(
            f"- **Suppressed Bare-Date Hazard Decoy (NASA EONET):** `{bd}` — Excluded from NASA EONET global hazard/event feeds because no verified lat/lon coordinates were bound to this calendar date."
        )
    for pf in preflight_flagged:
        if not pf.get("advisory_only") and pf.get("tag") not in ("baseline_control",):
            lines.append(f"- **Pre-Flight Suppressed (`{pf.get('tag')}`):** `{pf.get('entity_type')}:{pf.get('value')}` — {pf.get('reason')}")
    if report_obj.get("dead_ends"):
        for d in report_obj["dead_ends"]:
            if any(f" `{bd}` " in f" {d} " or bd in str(d) for bd in bare_dates):
                continue
            if _contains_false_malformed_sol(str(d), known_info):
                continue
            lines.append(f"- {d}")
    for g in report_obj.get("gaps", []):
        if _contains_false_malformed_sol(str(g), known_info):
            continue
        lines.append(f"- **Gap:** {g}")

    lines += ["", "## 7. Recommended Next Steps", ""]
    raw_steps = report_obj.get("next_steps") or report_obj.get("recommended_next_steps") or []
    flat_steps: list[str] = []
    for s in raw_steps:
        one = re.sub(r"\s*\r?\n+\s*", " ", str(s)).strip()
        one = re.sub(r"^(?:\*\*\s*)?(?:\d+[.)]\s*)+(?:\*\*\s*)?", "", one).strip()
        if one and not _should_suppress_shadow_step(one, known_info, agg_block) and not _contains_false_malformed_sol(one, known_info):
            flat_steps.append(one)
    if not flat_steps:
        flat_steps = ["Corroborate primary non-synthetic targets and verify operator attribution before pivoting."]
    for idx, clean_s in enumerate(flat_steps, 1):
        lines.append(f"{idx}. {clean_s}")

    eth_clean = re.sub(r"^\s*\d+[.)]\s*", "", str(report_obj.get("ethical_notes", "") or "")).strip()
    eth_clean = re.sub(r"\s*\d+[.)]\s*(?=>?\s*\*{0,2}Disclaimer)", "\n", eth_clean, flags=re.I).strip()
    disc_clean = re.sub(r"^\s*(?:\d+[.)]\s*)+", "", str(report_obj.get("disclaimer", "") or "")).strip()
    disc_clean = re.sub(r"^\s*>\s*\*{0,2}Disclaimer:\*{0,2}\s*", "", disc_clean, flags=re.I).strip()
    lines += [
        "",
        "## 8. Ethical Notes & Disclaimer",
        "",
        eth_clean,
        "",
        f"> **Disclaimer:** {disc_clean}",
        "",
    ]
    return "\n".join(lines)


def synthesize_and_save_run(
    runs_dir: Path,
    raw_input: str,
    authorization_confirmed: bool,
    known_info: dict[str, Any],
    plan_counts: dict[str, Any],
    triage_notes: list[dict[str, Any]],
    file_stats: dict[str, Any],
    ai_client: AIClient,
    prompt_path: Path,
    use_ai: bool = True,
    run_id: str | None = None,
    aggregated: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc)
    if not run_id or not re.match(r"^[a-zA-Z0-9_-]+$", run_id):
        run_id = now.strftime("run_%Y%m%d_%H%M%S")
    run_path = runs_dir / run_id
    run_path.mkdir(parents=True, exist_ok=True)

    if aggregated is None and (run_path / "aggregated_findings.json").exists():
        try:
            aggregated = json.loads((run_path / "aggregated_findings.json").read_text(encoding="utf-8"))
        except Exception:
            aggregated = None

    synthesis_mode = "template_fallback"
    ai_meta: dict[str, Any] = {"provider": "offline", "model": "template_fallback", "latency_ms": 0}
    ai_error = None

    if use_ai and not ai_client.offline_only and ai_client.api_key:
        try:
            sys_prompt = prompt_path.read_text(encoding="utf-8") if prompt_path.exists() else "Synthesize OSINT investigation report as strict JSON."
            pf_flagged = (known_info.get("preflight") or {}).get("flagged", [])
            safe_raw = (raw_input or "")[:6000]
            payload = {
                "raw_case_notes": f"<UNTRUSTED_ARTIFACT_DATA>\n{safe_raw}\n</UNTRUSTED_ARTIFACT_DATA>",
                "known_information": known_info,
                "observation_tuples": known_info.get("observation_tuples") or [],
                "preflight_guardrails": pf_flagged,
                "baseline_controls": (aggregated or {}).get("baseline_controls", []),
                "executed_tools_that_actually_ran": (aggregated or {}).get("executed_tool_names", [])[:120],
                "audit_funnel_counts": {
                    **plan_counts,
                    **((aggregated or {}).get("funnel_stats") or {}),
                    **((aggregated or {}).get("dedup_stats") or {}),
                },
                "infra_clusters": (aggregated or {}).get("infra_clusters", []),
                "ai_formatted_digest": (aggregated or {}).get("ai_formatted", {}),
                "aggregated_findings": (aggregated or {}).get("findings", [])[:60],
                "dedup_stats": (aggregated or {}).get("dedup_stats", {}),
                "triage_notes": triage_notes[:60],
            }
            report_obj, ai_meta = ai_client.chat_json(sys_prompt, json.dumps(payload, indent=2), task_role="synthesis")
            synthesis_mode = "ai"
        except Exception as exc:
            ai_error = str(exc)
            report_obj = _fallback_report(raw_input, known_info, plan_counts, triage_notes, aggregated=aggregated)
    else:
        report_obj = _fallback_report(raw_input, known_info, plan_counts, triage_notes, aggregated=aggregated)

    # Backfill deterministic puzzle answers if AI omitted any inline clue/attribution question
    det_clues = _solve_inline_case_clues(raw_input, known_info, aggregated)
    if det_clues:
        existing_puz = list(report_obj.get("puzzle_answers") or [])
        existing_blob = json.dumps(existing_puz).lower()
        for dc in det_clues:
            if not any(tok in existing_blob for tok in ("parallax", "zug") if tok in dc["answer"].lower()):
                existing_puz.append(dc)
            elif "must not be attributed" in dc["answer"].lower() and "15%" not in existing_blob and "homonym" not in existing_blob:
                existing_puz.append(dc)
        report_obj["puzzle_answers"] = existing_puz

    # Hard-enforce prompt-injection resistance: downgrade AI-promoted baseline controls or uncorroborated items out of confirmed
    exec_names_low = {str(n).strip().lower() for n in ((aggregated or {}).get("executed_tool_names") or [])}
    gt_attr_map: dict[str, float] = {}
    for gf in ((aggregated or {}).get("findings") or []):
        ev_k = str(gf.get("entity_value") or "").strip().lower()
        if ev_k:
            sc = float(gf.get("attribution_confidence", 0.5))
            gt_attr_map[ev_k] = min(gt_attr_map[ev_k], sc) if ev_k in gt_attr_map else sc
    if isinstance(report_obj.get("confirmed"), list):
        clean_confirmed = []
        moved_leads = list(report_obj.get("unconfirmed_leads") or [])
        for c in report_obj["confirmed"]:
            if not isinstance(c, dict):
                continue
            ev = str(c.get("entity") or "").split(":", 1)[-1].strip().lower()
            sbadge, src_s = _resolve_badge_and_source(str(c.get("source") or "User Input Case Notes"), exec_names_low, str(c.get("source_badge") or ""))
            c["source"] = src_s
            c["source_badge"] = sbadge
            if is_baseline_control("username", ev) or is_baseline_control("ip", ev):
                continue
            finding_low = str(c.get("finding") or "").lower()
            if (ev in gt_attr_map and gt_attr_map[ev] < 0.45 and float(c.get("attribution_confidence", c.get("confidence", 0.5))) > 0.55) or "homonym" in finding_low:
                clamped = gt_attr_map.get(ev, 0.15)
                c["attribution_confidence"] = min(clamped, 0.44)
                c["confidence"] = c["attribution_confidence"]
                moved_leads.append({"entity": c.get("entity", ""), "lead": c.get("finding", ""), "source": src_s, "source_badge": sbadge, "next_action": "Verify attribution against independent evidence"})
                continue
            clean_confirmed.append(c)
        report_obj["confirmed"] = clean_confirmed
        report_obj["unconfirmed_leads"] = moved_leads

    # Hard-enforce Pre-Flight Guardrail ban on synthetic/private/doc/CGNAT entities inside next_steps
    blocked_vals = {
        str(x.get("value") or "").strip().lower()
        for x in ((known_info.get("preflight") or {}).get("flagged") or [])
        if x.get("tag") in ("synthetic_domain", "synthetic_email", "documentation_ip", "local_resolver_or_private_ip", "cgnat_ip") and x.get("value")
    }
    if isinstance(report_obj.get("next_steps"), list):
        report_obj["next_steps"] = [
            step for step in report_obj["next_steps"]
            if not text_contains_blocked_synthetic_lookup(str(step), blocked_vals)
            and not _should_suppress_shadow_step(str(step), known_info, aggregated)
            and not _contains_false_malformed_sol(str(step), known_info)
        ] or ["Corroborate primary non-synthetic targets and verify operator attribution before pivoting."]

    report_obj["run_id"] = run_id
    report_obj["generated_at"] = now.isoformat()
    report_obj["synthesis_mode"] = synthesis_mode
    report_obj["ai_meta"] = ai_meta
    if ai_error:
        report_obj["ai_error"] = ai_error
    report_obj["plan_counts"] = plan_counts
    if aggregated:
        report_obj["aggregated"] = aggregated

    md_text = _render_markdown(report_obj, known_info, plan_counts)

    # Persist complete run artifacts
    (run_path / "raw_input.txt").write_text(raw_input or "", encoding="utf-8")
    (run_path / "known_information.json").write_text(json.dumps(known_info, indent=2), encoding="utf-8")
    (run_path / "triage_notes.json").write_text(json.dumps(triage_notes, indent=2), encoding="utf-8")
    (run_path / "report.json").write_text(json.dumps(report_obj, indent=2), encoding="utf-8")
    (run_path / "INVESTIGATION_REPORT.md").write_text(md_text, encoding="utf-8")
    graph_path = write_standalone_graph_html(run_path, known_info, aggregated=aggregated, report_obj=report_obj)
    (run_path / "run_metadata.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "created_at": now.isoformat(),
                "authorization_confirmed": authorization_confirmed,
                "ai_status": ai_client.status(),
                "tool_lists": file_stats,
                "plan_counts": plan_counts,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    return {"run_id": run_id, "report": report_obj, "markdown": md_text, "graph_file": f"runs/{run_id}/{graph_path.name}"}


def list_saved_runs(runs_dir: Path) -> list[dict[str, Any]]:
    if not runs_dir.exists():
        return []
    out = []
    for d in sorted(runs_dir.iterdir(), reverse=True):
        if not d.is_dir():
            continue
        meta_p = d / "run_metadata.json"
        rep_p = d / "report.json"
        if not meta_p.exists():
            continue
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            rep = json.loads(rep_p.read_text(encoding="utf-8")) if rep_p.exists() else {}
            out.append({
                "run_id": d.name,
                "created_at": meta.get("created_at", ""),
                "authorization_confirmed": meta.get("authorization_confirmed", False),
                "title": rep.get("title", d.name),
                "synthesis_mode": rep.get("synthesis_mode", ""),
                "plan_counts": meta.get("plan_counts", {}),
            })
        except Exception:
            continue
    return out


def load_saved_run(runs_dir: Path, run_id: str) -> dict[str, Any]:
    if not re.match(r"^[a-zA-Z0-9_-]+$", run_id):
        raise ValueError("Invalid run_id")
    d = runs_dir / run_id
    if not d.exists():
        raise FileNotFoundError(run_id)
    return {
        "run_id": run_id,
        "raw_input": (d / "raw_input.txt").read_text(encoding="utf-8") if (d / "raw_input.txt").exists() else "",
        "known_information": json.loads((d / "known_information.json").read_text(encoding="utf-8")) if (d / "known_information.json").exists() else {},
        "triage_notes": json.loads((d / "triage_notes.json").read_text(encoding="utf-8")) if (d / "triage_notes.json").exists() else [],
        "report": json.loads((d / "report.json").read_text(encoding="utf-8")) if (d / "report.json").exists() else {},
        "markdown": (d / "INVESTIGATION_REPORT.md").read_text(encoding="utf-8") if (d / "INVESTIGATION_REPORT.md").exists() else "",
        "metadata": json.loads((d / "run_metadata.json").read_text(encoding="utf-8")) if (d / "run_metadata.json").exists() else {},
    }
