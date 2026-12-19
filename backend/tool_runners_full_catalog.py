"""Complete Dynamic Catalog Integration for All Safe Free Tools Across the 3 PARALLAX Markdown Files."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .tool_loader import _norm, load_tool_registry
from .tool_runners_common import make_rich_url_runner, make_workflow_runner

# Parameterize popular free sites whose raw Markdown entry only lists the root URL
_ENRICHED_TEMPLATES: dict[str, str] = {
    "archivetoday": "https://archive.today/{domain}",
    "blockchair": "https://blockchair.com/search?q={query}",
    "blockchaincomexplorer": "https://www.blockchain.com/explorer/search?search={query}",
    "shodan": "https://www.shodan.io/search?query={query}",
    "censys": "https://search.censys.io/search?resource=hosts&q={query}",
    "securitytrails": "https://securitytrails.com/domain/{domain}/dns",
    "dnslytics": "https://dnslytics.com/domain/{domain}",
    "virustotal": "https://www.virustotal.com/gui/search/{query}",
    "urlscan": "https://urlscan.io/search/#{query}",
    "crtsh": "https://crt.sh/?q={domain}",
    "grepapp": "https://grep.app/search?q={query}",
    "opencorporates": "https://opencorporates.com/companies?q={company}",
    "opensanctions": "https://www.opensanctions.org/search/?q={query}",
    "haveibeenpwned": "https://haveibeenpwned.com/account/{email}",
    "hudsonrockcavalier": "https://www.hudsonrock.com/free-tools",
    "tineye": "https://tineye.com/",
    "what3words": "https://what3words.com/",
    "openstreetmap": "https://www.openstreetmap.org/search?query={location}",
    "wikidata": "https://www.wikidata.org/w/index.php?search={query}",
    "wikipedia": "https://en.wikipedia.org/w/index.php?search={query}",
    "github": "https://github.com/search?q={query}",
    "gitlab": "https://gitlab.com/search?search={query}",
    "reddit": "https://www.reddit.com/search/?q={query}",
    "leakcheck": "https://leakcheck.io/",
    "leakpeek": "https://leakpeek.com/",
}

_ALIASES = {
    "icannlookup": "whoislookupicann",
    "gitrecongithubapi": "gitrecon",
    "ripestatasnlookup": "asn",
    "crypttraceblockexplorer": "crypttrace",
    "osinthub": "osinthubcli",
    "docketosint": "docketcli",
    "osrframework": "domainfy",
    "bellingcatautoarchiver": "autoarchivercli",
    "bellingcatosmsearch": "bellingcatopenstreetmapsearch",
    "shadowfinder": "shadowtimeinversesolver",
    "bitcraft": "cryptoheuristictxpivot",
    "metagoofil": "metagoofilpublicdocs",
}


def build_remaining_md_tools(
    curated_tools: list[dict[str, Any]],
    tool_lists_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Build runnable PARALLAX runners for EVERY remaining active_free/free_caveat tool across all 3 MD files."""
    if tool_lists_dir is None:
        root_dir = Path(__file__).resolve().parent.parent
        raw_dir = (os.getenv("PARALLAX_TOOL_LISTS_DIR") or ".").strip() or "."
        cand = Path(raw_dir)
        tl_dir = cand if cand.is_absolute() else (root_dir / cand).resolve()
        if not (tl_dir / "TOOL_LIST.md").exists():
            tl_dir = root_dir
        tool_lists_dir = tl_dir

    reg = load_tool_registry(tool_lists_dir)

    seen_ids: set[str] = {t["runner_id"] for t in curated_tools}
    seen_norms: set[str] = {_norm(t["runner_id"]) for t in curated_tools} | {_norm(t["name"]) for t in curated_tools}
    for t in curated_tools:
        if t.get("cli_bin"):
            seen_norms.add(_norm(t["cli_bin"].split("/")[-1]))

    extra_runners: list[dict[str, Any]] = []
    for entry in reg["tools"]:
        pol = entry.get("policy_status", "active_free")
        # Strictly exclude paid/blocked/malware/hardware/guides/UI helper per §3.2 & §12
        if pol not in ("active_free", "free_caveat"):
            continue

        tid = entry["tool_id"]
        name = entry["name"]
        k_id = _norm(tid)
        k_name = _norm(name)
        if tid in seen_ids or k_id in seen_norms or k_name in seen_norms or _ALIASES.get(k_name) in seen_norms:
            continue

        rid = tid
        idx = 2
        while rid in seen_ids:
            rid = f"{tid}_{idx}"
            idx += 1
        seen_ids.add(rid)
        seen_norms.add(k_name)

        src = (entry.get("source_lists") or ["catalog"])[0]
        cat = entry.get("category") or "OSINT"
        desc = entry.get("description") or ""
        if pol == "free_caveat":
            note_txt = entry.get("notes") or "free tier / registration caveat"
            desc = f"{desc} ({note_txt})".strip()
        accepts = entry.get("accepts") or ["any"]
        cli_hint = entry.get("cli_template") or ""
        install_hint = entry.get("install") or ""
        raw_url = (entry.get("url_template") or entry.get("url") or "").strip()
        url = _ENRICHED_TEMPLATES.get(k_name, raw_url)
        if url and not url.startswith("http"):
            url = ""

        if url:
            fn = make_rich_url_runner(
                template=url,
                tool_name=name,
                category=cat,
                source=src,
                description=desc,
                ftype="free_tier_lookup_url" if pol == "free_caveat" else "catalog_lookup_url",
                cli_hint=cli_hint or install_hint,
            )
            rtype = "url"
        else:
            # Known non-URL web lookup enrichments where canonical URL is unambiguous
            canonical_url = _ENRICHED_TEMPLATES.get(k_name, "")
            if canonical_url:
                fn = make_rich_url_runner(
                    template=canonical_url,
                    tool_name=name,
                    category=cat,
                    source=src,
                    description=desc,
                    ftype="catalog_lookup_url",
                    cli_hint=cli_hint or install_hint,
                )
                rtype = "url"
            else:
                fn = make_workflow_runner(
                    tool_name=name,
                    category=cat,
                    source=src,
                    description=desc,
                    cli_hint=cli_hint,
                    install_hint=install_hint,
                    notes=entry.get("notes") or "",
                    ftype="workflow_guidance",
                )
                rtype = "url"  # Keep compatible with existing URL/Catalog filter tab while tagging guidance

        extra_runners.append({
            "runner_id": rid,
            "name": name,
            "category": cat,
            "source": src,
            "accepts": accepts,
            "type": rtype,
            "policy_status": pol,
            "md_mode": entry.get("mode", "url"),
            "fn": fn,
        })

    return extra_runners
