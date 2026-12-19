"""Tool applicability planner and safe URL / CLI preview / manual instruction generator."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from .ai_client import AIClient

BUCKET_TO_ENTITY_TYPE = {
    "names": "name",
    "usernames": "username",
    "emails": "email",
    "phones": "phone",
    "domains": "domain",
    "ips": "ip",
    "images": "image",
    "social_handles": "username",
    "wallets": "wallet",
    "plates": "plate",
    "locations": "location",
    "dates": "date",
    "companies": "company",
    "documents": "document",
    "other": "other",
}


def collect_entity_pairs(known_information: dict[str, list[dict[str, Any]]]) -> list[dict[str, str]]:
    pairs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for bucket, items in (known_information or {}).items():
        etype = BUCKET_TO_ENTITY_TYPE.get(bucket, "other")
        for it in items or []:
            val = str(it.get("value", "")).strip()
            if etype == "username":
                val = val.lstrip("@")
            if not val:
                continue
            key = (etype, val.lower())
            if key in seen:
                continue
            seen.add(key)
            pairs.append({"entity_type": etype, "value": val})
    return pairs


def _render_url(template: str, entity_type: str, value: str, primary_date: str = "") -> str:
    if not template or "{" not in template:
        return template
    q = quote_plus(value)
    qq = quote_plus(f'"{value}"')
    out = template
    out = out.replace("{query_quoted}", qq)
    out = out.replace("{name_quoted}", qq)
    out = out.replace("{query}", q)
    out = out.replace("{username}", quote_plus(value.lstrip("@")))
    out = out.replace("{domain}", quote_plus(value))
    out = out.replace("{ip}", quote_plus(value))
    out = out.replace("{email}", quote_plus(value))
    out = out.replace("{company}", quote_plus(value))
    out = out.replace("{location}", quote_plus(value))
    out = out.replace("{date}", quote_plus(primary_date or "2020-01-01"))
    return out


def _render_cli(template: str, value: str) -> str:
    if not template:
        return ""
    safe_val = shlex.quote(value)
    out = template
    for ph in ["{username}", "{email}", "{phone}", "{domain}", "{ip}", "{image}", "{wallet}", "{query}"]:
        out = out.replace(ph, safe_val)
    out = out.replace("{output_file}", "output.json").replace("{output_dir}", "results/")
    return out


def build_execution_plan(
    tools: list[dict[str, Any]],
    known_information: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    pairs = collect_entity_pairs(known_information)
    entity_types = {p["entity_type"] for p in pairs}
    primary_date = next((p["value"] for p in pairs if p["entity_type"] == "date"), "")

    applicable_url: list[dict[str, Any]] = []
    applicable_cli: list[dict[str, Any]] = []
    applicable_mcp: list[dict[str, Any]] = []
    needs_human: list[dict[str, Any]] = []
    not_applicable: list[dict[str, Any]] = []
    policy_filtered: list[dict[str, Any]] = []

    for tool in tools:
        pol = tool.get("policy_status", "active_free")
        mode = tool.get("mode", "manual")

        # Policy / Non-Free / Non-Tool gates (transparently tracked, never silently dropped)
        if pol in ("excluded_paid", "blocked_malware", "blocked_policy", "hardware", "reference", "ui_helper"):
            policy_filtered.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "policy_status": pol,
                "mode": mode,
                "source_lists": tool.get("source_lists", []),
                "reason": {
                    "excluded_paid": "Rejected by zero-cost guarantee (paid/commercial service).",
                    "blocked_malware": "Blocked security risk (PyStoreRAT threat intelligence alert).",
                    "blocked_policy": "Blocked by §12 passive public-OSINT-only guardrail.",
                    "hardware": "Physical hardware/RF device; not software-executable.",
                    "reference": "Methodology guide, skill pack, or curated repository directory.",
                    "ui_helper": "Local UI helper control (not an external query).",
                }.get(pol, pol),
            })
            continue

        accepts = set(tool.get("accepts") or ["any"])
        matching_pairs = [
            p for p in pairs
            if p["entity_type"] in accepts or ("any" in accepts and p["entity_type"] in ("name", "username", "email", "domain", "company", "phone", "location", "wallet"))
        ]

        if not matching_pairs:
            not_applicable.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "accepts": tool.get("accepts", []),
                "mode": mode,
                "source_lists": tool.get("source_lists", []),
                "reason": f"Requires {list(accepts)}, none present in confirmed entities.",
            })
            continue

        # Limit broad "any" tools to top 3 distinct high-signal entities to avoid noise explosion
        if "any" in accepts and len(matching_pairs) > 3:
            priority = {"email": 0, "username": 1, "domain": 2, "name": 3, "company": 4, "phone": 5, "wallet": 6, "ip": 7}
            matching_pairs = sorted(matching_pairs, key=lambda x: priority.get(x["entity_type"], 9))[:3]

        primary_pair = matching_pairs[0]
        if mode == "url":
            invocations = []
            for mp in matching_pairs[:4]:
                rendered = _render_url(tool.get("url_template") or tool.get("url") or "", mp["entity_type"], mp["value"], primary_date)
                invocations.append({"entity_type": mp["entity_type"], "entity_value": mp["value"], "url": rendered})
            applicable_url.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "description": tool["description"],
                "policy_status": pol,
                "accepts": tool.get("accepts", []),
                "source_lists": tool.get("source_lists", []),
                "mode": "url",
                "target_preview": f"{primary_pair['entity_type']}: {primary_pair['value']}",
                "invocations": invocations,
                "url": invocations[0]["url"] if invocations else tool.get("url", ""),
                "ai_judgement": "pending",
            })
        elif mode == "cli":
            cmd = _render_cli(tool.get("cli_template", ""), primary_pair["value"])
            applicable_cli.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "description": tool["description"],
                "policy_status": pol,
                "accepts": tool.get("accepts", []),
                "source_lists": tool.get("source_lists", []),
                "mode": "cli",
                "target_preview": f"{primary_pair['entity_type']}: {primary_pair['value']}",
                "command_preview": cmd or f"# Review repo/install instructions: {tool.get('install') or tool.get('url')}",
                "install": tool.get("install", ""),
                "url": tool.get("url", ""),
                "execution_note": "Frontend preview only — CLI tools are not executed or auto-installed.",
                "ai_judgement": "pending",
            })
        elif mode == "mcp_agent":
            applicable_mcp.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "description": tool["description"],
                "policy_status": pol,
                "accepts": tool.get("accepts", []),
                "source_lists": tool.get("source_lists", []),
                "mode": "mcp_agent",
                "target_preview": f"{primary_pair['entity_type']}: {primary_pair['value']}",
                "url": tool.get("url", ""),
            })
        else:
            needs_human.append({
                "tool_id": tool["tool_id"],
                "name": tool["name"],
                "category": tool["category"],
                "description": tool["description"],
                "policy_status": pol,
                "accepts": tool.get("accepts", []),
                "source_lists": tool.get("source_lists", []),
                "mode": "manual",
                "target_preview": f"{primary_pair['entity_type']}: {primary_pair['value']}",
                "url": tool.get("url", ""),
                "instructions": f"Open {tool['name']} manually ({tool.get('url') or 'local app/extension'}) and check {primary_pair['entity_type']} `{primary_pair['value']}`.",
            })

    # Prioritize parameterized URL & CLI templates at top of lists
    applicable_url.sort(key=lambda x: (0 if "{" not in x["url"] and x["url"] and any(k in x["url"] for k in ["?", "#", "/user/", "/check/", "/search"]) else 1, x["name"].lower()))
    applicable_cli.sort(key=lambda x: (0 if not x["command_preview"].startswith("#") else 1, x["name"].lower()))

    return {
        "entity_pairs": pairs,
        "entity_types": sorted(entity_types),
        "counts": {
            "total_registry": len(tools),
            "applicable_url": len(applicable_url),
            "applicable_cli": len(applicable_cli),
            "applicable_mcp": len(applicable_mcp),
            "needs_human": len(needs_human),
            "not_applicable": len(not_applicable),
            "policy_filtered": len(policy_filtered),
        },
        "applicable_url": applicable_url,
        "applicable_cli": applicable_cli,
        "applicable_mcp": applicable_mcp,
        "needs_human": needs_human,
        "not_applicable": not_applicable,
        "policy_filtered": policy_filtered,
    }


def ai_refine_applicability(
    candidates: list[dict[str, Any]],
    entity_pairs: list[dict[str, str]],
    ai_client: AIClient,
    prompt_path: Path,
) -> dict[str, Any]:
    """Run Gemini relevance review on top candidate tools."""
    compact_tools = [
        {
            "tool_id": t["tool_id"],
            "name": t["name"],
            "category": t["category"],
            "description": t["description"][:140],
            "accepts": t["accepts"],
            "mode": t["mode"],
        }
        for t in candidates[:45]
    ]
    sys_prompt = prompt_path.read_text(encoding="utf-8") if prompt_path.exists() else "Judge tool applicability as JSON."
    usr_prompt = json.dumps({"known_entities": entity_pairs, "candidate_tools": compact_tools}, indent=2)
    data, meta = ai_client.chat_json(sys_prompt, usr_prompt)
    return {"decisions": data.get("decisions", []), "ai_meta": meta}
