"""Aggregation, Cross-Entity Infrastructure Clustering, Two-Tier Confidence Scoring & AI Formatting."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .ai_client import AIClient
from .preflight import classify_location, is_baseline_control, is_freemail_domain, text_contains_blocked_synthetic_lookup
from .tool_runners_common import strict_identity_match

_SUPPRESSED_FINDING_TYPES = {
    "registered_domain",
    "public_suffix",
    "subdomain_label",
    "cli_ready",
}

_CLUSTERABLE_INFRA_TYPES = {
    "rdap_handle",
    "rdap_network",
    "rdap_nameserver",
    "rir_rdap_block",
    "abuse_contact_email",
    "netblock_holder",
    "dns_mx",
    "doh_mx",
    "dns_ns",
    "doh_ns",
    "tls_issuer",
    "asn",
    "asn_holder",
    "cymru_asn_origin",
    "bgp_prefix",
    "ads_txt_publisher_id",
    "favicon_mmh3_hash",
    "whois_org",
    "whois_registrar",
    "mail_infrastructure_provider",
}

_USERNAME_COLLISION_TYPES = {
    "profile_found",
    "pypi_package",
    "npm_package",
    "hf_model",
    "bsky_stats",
    "reddit_mention",
    "hn_discussion",
    "account_exists_hint",
    "pgp_",
    "git_repo_refs",
}

_LOW_SIGNAL_SHARED_CA_OR_CDN = (
    "google trust services", "let's encrypt", "letsencrypt", "isrg", "zerossl",
    "cloudflare", "amazon trust", "amazon", "aws", "cloudfront", "microsoft", "azure",
    "gts ca", "globalsign", "e5", "e6", "r3", "r10", "r11", "r12", "r13",
    "fastly", "akamai", "sectigo", "digicert", "entrust", "buypass", "identrust", "comodo",
    "markmonitor", "csc corporate domains", "csc corporate", "verisign",
    "corporation service company", "godaddy", "namecheap", "tucows", "enom",
    "porkbun", "gandi", "network solutions", "squarespace", "wikimedia",
)

_BASELINE_NOISE_TYPES = {"infostealer", "breach", "breach_hint", "infostealer_exposure"}

_EMAIL_POLICY_PREFIXES = ("spf_", "dmarc_", "dkim_", "bimi_", "mta_sts", "dns_spf", "dns_dmarc", "email_domain_classification", "email_spf", "email_dmarc", "email_provider")

_NAME_HOMONYM_TYPES = {
    "wikipedia_article",
    "wikidata_entity",
    "web_research_answer",
    "web_page_excerpt",
    "orcid_profile",
    "academic_doi",
    "arxiv_preprint",
    "published_book",
    "openalex_scholar",
    "pubmed_article_id",
    "open_access_paper",
    "irs_990_nonprofit",
    "federal_register_doc",
    "pgp_key_uid",
    "corporate_registry_url",
}

_GEOCODE_TYPES = {
    "geocoded_coordinates",
    "coordinate_dms",
    "plus_code",
    "geo_uri",
    "reverse_geocoded_address",
}

_FINDING_META: list[tuple[str, str, str, str]] = [
    ("profile_found", "Verified Public Account / Profile", "People & Identity", "high_signal_lead"),
    ("dns_", "DNS Infrastructure Record", "Domain & Infrastructure", "verified_fact"),
    ("doh_", "DNS-over-HTTPS Resolution", "Domain & Infrastructure", "verified_fact"),
    ("tls_", "TLS / SSL Certificate Attribute", "Domain & Infrastructure", "verified_fact"),
    ("rdap_", "Authoritative RDAP Registration", "Domain & Infrastructure", "verified_fact"),
    ("rir_rdap", "Regional Internet Registry Allocation", "Domain & Infrastructure", "verified_fact"),
    ("whois_", "WHOIS Registry Attribution", "Domain & Infrastructure", "verified_fact"),
    ("cymru_", "Team Cymru BGP Origin ASN", "Domain & Infrastructure", "verified_fact"),
    ("asn", "Autonomous System (ASN) Routing", "Domain & Infrastructure", "verified_fact"),
    ("bgp_", "BGP Routing & Peering Topology", "Domain & Infrastructure", "verified_fact"),
    ("peeringdb", "PeeringDB Network / IXP Record", "Domain & Infrastructure", "verified_fact"),
    ("open_ports", "Exposed Service Ports (InternetDB)", "Security & Threat Intel", "verified_fact"),
    ("cpe_", "Fingerprinted Software Stack (CPE)", "Domain & Infrastructure", "verified_fact"),
    ("reported_cve", "Associated CVE Vulnerability", "Security & Threat Intel", "high_signal_lead"),
    ("nvd_cve", "NVD Public CVE Advisory", "Security & Threat Intel", "high_signal_lead"),
    ("osv_advisory", "OSV.dev Package Advisory", "Security & Threat Intel", "high_signal_lead"),
    ("threat_feed", "Threat Feed / Botnet Blocklist Match", "Security & Threat Intel", "verified_fact"),
    ("blocklist", "AbuseIP / Blocklist Match", "Security & Threat Intel", "verified_fact"),
    ("dnsbl", "DNS Blacklist (DNSBL) Hit", "Security & Threat Intel", "verified_fact"),
    ("tor_", "Tor Relay / Exit Node Detection", "Security & Threat Intel", "verified_fact"),
    ("infostealer", "Infostealer Credential Exposure", "Security & Threat Intel", "verified_fact"),
    ("breach", "Breach / Exposure Hit", "Security & Threat Intel", "high_signal_lead"),
    ("phishing", "Active Phishing Feed Match", "Security & Threat Intel", "verified_fact"),
    ("spf_", "Email SPF Authorization Policy", "Email & Communications", "verified_fact"),
    ("dmarc_", "Email DMARC Enforcement Policy", "Email & Communications", "verified_fact"),
    ("dkim_", "Email DKIM Cryptographic Selector", "Email & Communications", "verified_fact"),
    ("bimi_", "Email BIMI Brand Verification", "Email & Communications", "verified_fact"),
    ("mta_sts", "Email MTA-STS Transport Policy", "Email & Communications", "verified_fact"),
    ("email_", "Email Address / Provider Intelligence", "Email & Communications", "verified_fact"),
    ("pgp_", "PGP Public Key Identity", "Email & Communications", "high_signal_lead"),
    ("waf_", "Web Application Firewall Detection", "Domain & Infrastructure", "verified_fact"),
    ("web_technology", "Detected Web Technology", "Domain & Infrastructure", "verified_fact"),
    ("security_header", "HTTP Security Header Posture", "Security & Threat Intel", "verified_fact"),
    ("cookie_security", "HTTP Cookie Security Flags", "Security & Threat Intel", "verified_fact"),
    ("cors_policy", "HTTP CORS Access Control Policy", "Security & Threat Intel", "verified_fact"),
    ("favicon_mmh3", "Shodan Favicon Murmur3 Fingerprint", "Domain & Infrastructure", "verified_fact"),
    ("subdomain", "Discovered Subdomain Hostname", "Domain & Infrastructure", "verified_fact"),
    ("lookalike", "Lookalike / Typosquat Domain", "Security & Threat Intel", "high_signal_lead"),
    ("archived_", "Historical Web Archive Snapshot", "Domain & Infrastructure", "verified_fact"),
    ("wayback_", "Wayback Machine Discovery", "Domain & Infrastructure", "verified_fact"),
    ("earliest_wayback", "Earliest Public Archive Timestamp", "Domain & Infrastructure", "verified_fact"),
    ("robots_disallow", "robots.txt Hidden / Sensitive Route", "Domain & Infrastructure", "high_signal_lead"),
    ("ads_txt", "AdTech Publisher Ownership ID", "Domain & Infrastructure", "verified_fact"),
    ("linked_mobile_app", "Linked Android/iOS App Bundle ID", "Domain & Infrastructure", "verified_fact"),
    ("gleif_lei", "GLEIF Legal Entity Identifier", "Corporate & Public Records", "high_signal_lead"),
    ("irs_990", "IRS Form 990 Nonprofit Registry", "Corporate & Public Records", "high_signal_lead"),
    ("sec_edgar", "SEC EDGAR Corporate Filing", "Corporate & Public Records", "high_signal_lead"),
    ("federal_register", "US Federal Register Document", "Corporate & Public Records", "high_signal_lead"),
    ("openalex", "OpenAlex Academic Researcher Profile", "Corporate & Public Records", "high_signal_lead"),
    ("orcid", "ORCID Persistent Researcher ID", "Corporate & Public Records", "high_signal_lead"),
    ("academic_doi", "Crossref Published Paper (DOI)", "Corporate & Public Records", "high_signal_lead"),
    ("arxiv", "arXiv Preprint Publication", "Corporate & Public Records", "high_signal_lead"),
    ("btc_", "Bitcoin Blockchain Ledger State", "Crypto & Financial", "verified_fact"),
    ("eth_", "Ethereum EVM Account State", "Crypto & Financial", "verified_fact"),
    ("sol_", "Solana Mainnet Account Balance", "Crypto & Financial", "verified_fact"),
    ("wallet_", "Multi-Chain Address Classification", "Crypto & Financial", "verified_fact"),
    ("geocoded", "Geocoded Coordinates", "Geolocation & Media", "high_signal_lead"),
    ("plus_code", "Google Plus Code Geolocation", "Geolocation & Media", "high_signal_lead"),
    ("coordinate_dms", "DMS Precision Coordinates", "Geolocation & Media", "high_signal_lead"),
    ("historical_weather", "Historical Weather Chronolocation", "Geolocation & Media", "verified_fact"),
    ("solar_", "Solar Azimuth / Shadow Physics", "Geolocation & Media", "verified_fact"),
    ("shadow_", "Shadow-Ratio Chronolocation Bound", "Geolocation & Media", "verified_fact"),
    ("daylight_", "Astronomical Daylight Window", "Geolocation & Media", "verified_fact"),
    ("terrain_elevation", "Elevation Above Sea Level", "Geolocation & Media", "verified_fact"),
    ("exif_gps", "EXIF Embedded GPS Coordinates", "Geolocation & Media", "verified_fact"),
    ("exif_", "Embedded Image EXIF Metadata", "Geolocation & Media", "verified_fact"),
    ("vision_", "AI Vision Scene, OCR & Shadow Clue", "Geolocation & Media", "high_signal_lead"),
    ("image_sha256", "Cryptographic Image Hash (SHA-256)", "Geolocation & Media", "verified_fact"),
    ("image_perceptual_hash", "Perceptual Image Hashes (pHash/dHash/aHash)", "Geolocation & Media", "verified_fact"),
    ("image_", "Image Forensic Measurement", "Geolocation & Media", "verified_fact"),
    ("pdf_", "PDF Document Forensics / Metadata", "Geolocation & Media", "verified_fact"),
    ("nhtsa_vin", "NHTSA Official Vehicle VIN Decode", "Geolocation & Media", "verified_fact"),
    ("ais_mmsi", "AIS Maritime Flag Attribution", "Geolocation & Media", "verified_fact"),
    ("icao24", "ICAO24 Aircraft Country Allocation", "Geolocation & Media", "verified_fact"),
    ("phone_", "Telecom E.164 / Carrier Attribution", "People & Identity", "verified_fact"),
    ("reddit_mention", "Reddit Discussion Reference", "People & Identity", "high_signal_lead"),
    ("hn_discussion", "Hacker News Discussion Reference", "People & Identity", "high_signal_lead"),
    ("wikipedia_", "Wikipedia Knowledge Reference", "Corporate & Public Records", "high_signal_lead"),
    ("wikidata_", "Wikidata Entity Identifier", "Corporate & Public Records", "high_signal_lead"),
    ("web_research_answer", "Public Web Search Answer Extract", "Corporate & Public Records", "high_signal_lead"),
    ("web_page_excerpt", "Extracted Public Web Page Excerpt", "Corporate & Public Records", "high_signal_lead"),
    ("catalog_lookup_url", "OSINT Resource Query Pivot", "Investigation Pivots", "investigation_pivot"),
    ("dork_url", "Targeted Search Engine Dork", "Investigation Pivots", "investigation_pivot"),
    ("search_url", "OSINT Web Search Pivot", "Investigation Pivots", "investigation_pivot"),
    ("pivot_url", "OSINT Pivot Link", "Investigation Pivots", "investigation_pivot"),
    ("suncalc_url", "SunCalc Interactive Timeline Pivot", "Investigation Pivots", "investigation_pivot"),
    ("geocode_mismatch", "Solar vs Visual Clue Mismatch", "Geolocation & Media", "investigation_pivot"),
    ("provider_default_policy", "Global Email Provider Default Policy", "Email & Communications", "investigation_pivot"),
    ("dst_nonexistent_local_time", "DST Spring-Forward Non-Existent Timestamp", "Chronology", "investigation_pivot"),
    ("dst_ambiguous_fold_time", "DST Fall-Back Ambiguous Timestamp", "Chronology", "investigation_pivot"),
    ("wallet_malformed", "Malformed Crypto Address Rejected", "Crypto & Financial", "investigation_pivot"),
    ("wallet_balance_discrepancy", "Multi-Source Wallet Balance Discrepancy", "Crypto & Financial", "high_signal_lead"),
    ("baseline_control_check", "Baseline Connectivity Verification", "Investigation Pivots", "baseline_control"),
]


def _classify_finding(ftype: str, tool_cat: str) -> tuple[str, str, str]:
    ft = (ftype or "lead").lower()
    for prefix, label, cat, tier in _FINDING_META:
        if ft.startswith(prefix) or prefix == ft:
            return label, cat, tier
    if "url" in ft:
        return "Actionable Investigation Link", "Investigation Pivots", "investigation_pivot"
    return ft.replace("_", " ").title(), tool_cat or "General OSINT", "high_signal_lead"


def _extract_action_url(finding_value: str, details: str) -> str | None:
    for text in (finding_value, details):
        m = re.search(r"https?://[^\s)>\"']+", text or "")
        if m:
            return m.group(0).rstrip(".,;)")
    return None


def _collect_corroboration_tokens(known_information: dict[str, Any] | None) -> set[str]:
    """Build secondary context tokens (city, company, email, handle, alt names) excluding vague/synthetic/baseline noise."""
    from .preflight import classify_domain
    tokens: set[str] = set()
    ki = (
        known_information.get("known_information")
        if isinstance((known_information or {}).get("known_information"), dict)
        else (known_information or {})
    )
    for bucket in ("names", "usernames", "emails", "domains", "companies", "locations"):
        for it in ki.get(bucket) or []:
            v = str(it.get("value") or "").strip().lower()
            if not v or len(v) < 3:
                continue
            if bucket == "usernames" and is_baseline_control("username", v):
                continue
            if bucket == "locations" and not classify_location(v).get("allow_geoint"):
                continue
            if bucket == "domains" and not classify_domain(v).get("allow_live_network"):
                continue
            if bucket == "emails" and "@" in v:
                local, dom = v.split("@", 1)
                if not is_freemail_domain(dom) and classify_domain(dom).get("allow_live_network"):
                    tokens.add(dom)
                if len(local) >= 4 and local not in ("info", "admin", "test", "support", "contact"):
                    tokens.add(local)
                tokens.add(v)
                continue
            tokens.add(v)
    # Also check initial.lastname pattern from full names (e.g. "Tomasz Kowal" -> "t.kowal")
    for it in ki.get("names") or []:
        parts = [p.lower() for p in str(it.get("value") or "").split() if len(p) >= 2]
        if len(parts) >= 2:
            tokens.add(f"{parts[0][0]}.{parts[-1]}")
            tokens.add(f"{parts[0][0]}{parts[-1]}")
    return tokens


def _score_two_tier_confidence(
    etype: str,
    eval_str: str,
    ftype: str,
    fval: str,
    details: str,
    exec_conf: float,
    corroborated_by: int,
    has_geo_corroboration: bool,
    secondary_tokens: set[str],
    had_error: bool,
) -> tuple[float, float, str]:
    """Return (execution_confidence, attribution_confidence, attribution_status)."""
    et = (etype or "").lower()
    ft = (ftype or "").lower()
    blob = f"{fval} {details}".lower()

    # Tokens *other than* the direct query value itself prove cross-attribute corroboration (word-boundary guarded!)
    other_tokens = {t for t in secondary_tokens if t != eval_str.lower() and len(t) >= 4}
    cross_hits = [t for t in other_tokens if re.search(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", blob)]

    # 0. Baseline control isolation (never attribute connectivity baselines to target)
    if et == "baseline_control" or is_baseline_control(et, eval_str):
        return exec_conf, 0.0, "Baseline Control (Reachability Only — Excluded from Target Attribution)"

    # 0b. Solar vs Visual sanity mismatch downgrade
    if ft == "geocode_mismatch":
        return exec_conf, round(min(0.15, exec_conf), 2), "Geocode Mismatch (Solar Elevation Contradicts Visual Clue)"

    # 0c. Global freemail provider default email policy (not target OPSEC)
    if ft == "provider_default_policy":
        return exec_conf, 0.20, "Provider Default Policy (Global Webmail, Not Target OPSEC)"

    # 1. Exact Username Match -> 25% baseline unless corroborated by shared email/domain/name/company/avatar
    if et == "username" and ft in _USERNAME_COLLISION_TYPES:
        # Strict initial + surname enforcement when username has initial format (e.g. m.nowak)
        if re.match(r"^[a-zA-Z][._\-][a-zA-Z]{2,}$", eval_str.strip()):
            cand_m = re.search(r"([a-zA-Z0-9._-]+)", fval)
            if cand_m and "." in cand_m.group(1) and not strict_identity_match(eval_str, cand_m.group(1)):
                return exec_conf, 0.05, "Rejected Name Mismatch (First-Initial Constraint Violated)"
        if cross_hits or "avatar" in blob or "shared" in blob:
            return exec_conf, 0.88, f"Escalated Attribution (linked {', '.join(cross_hits[:3]) or 'profile signal'})"
        return exec_conf, 0.25, "Unverified Collision (exact username only)"

    # 2. Common Full Name Match -> 15% baseline (Name Homonym) unless corroborated by handle/city/company/doc
    if et == "name" and (ft in _NAME_HOMONYM_TYPES or "author" in ft or "search" in ft):
        if cross_hits:
            return exec_conf, 0.86, f"Corroborated Homonym ({', '.join(cross_hits[:3])})"
        return exec_conf, 0.15, "Name Homonym (requires secondary identifier)"

    # 3. Single-Source Geocode -> 0% if vague region, 60% city-level, 88% if timezone/solar/weather corroborated
    if ft in _GEOCODE_TYPES:
        loc_info = classify_location(eval_str)
        if not loc_info.get("allow_geoint"):
            return exec_conf, 0.0, "Vague Region (Suppressed)"
        if has_geo_corroboration or corroborated_by >= 2:
            return exec_conf, 0.88, "Corroborated Geolocation (solar/weather/multi-tool)"
        return exec_conf, 0.60, "City-Level Single Source"

    # 4. Investigation pivots / search URLs stay lead confidence (~0.65)
    if "url" in ft:
        return exec_conf, round(min(0.75, exec_conf), 2), "Actionable Investigation Pivot"

    # 5. Direct technical/protocol facts (DNS, TLS, RDAP, Solar Math, Weather, Malware feeds, Wallet state)
    attr = exec_conf + (0.05 if corroborated_by >= 2 else 0.0) - (0.25 if had_error else 0.0)
    attr = round(max(0.05, min(0.99, attr)), 2)
    return exec_conf, attr, "Verified Tool Telemetry"


def aggregate_results(
    tool_results: list[dict[str, Any]],
    out_path: Path | None = None,
    known_information: dict[str, Any] | None = None,
    funnel_stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge, suppress noise, cluster shared infra, score two-tier confidence, and deduplicate."""
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    baseline_controls: list[dict[str, Any]] = []
    executed_tool_names: set[str] = set()
    total_raw_findings = 0
    suppressed_noise_count = 0

    for res in tool_results:
        if res.get("status") in ("error", "skipped"):
            continue
        etype = res.get("entity_type", "unknown")
        eval_str = res.get("entity_value", "")
        tool_name = res.get("tool_name", res.get("tool_id", "unknown"))
        executed_tool_names.add(tool_name)
        tool_cat = res.get("category", "OSINT")
        src = res.get("source_list", "core")
        is_ctrl = bool(res.get("baseline_control")) or is_baseline_control(etype, eval_str)

        for f in res.get("findings") or []:
            total_raw_findings += 1
            ftype = str(f.get("finding_type", "lead")).strip()
            fval = str(f.get("finding_value", "")).strip()
            if not fval:
                suppressed_noise_count += 1
                continue

            # Exclude baseline controls (octocat, 1.1.1.1, 1.0.0.1, 8.8.8.8) from target risk/stealer-log pivoting
            if is_ctrl:
                if ftype.lower() in _BASELINE_NOISE_TYPES or "infostealer" in ftype.lower() or "breach" in ftype.lower():
                    suppressed_noise_count += 1
                    continue
                if len(baseline_controls) < 60:
                    baseline_controls.append({
                        "entity_type": etype,
                        "entity_value": eval_str,
                        "role": "baseline_control",
                        "tool": tool_name,
                        "finding_type": ftype,
                        "finding_value": fval[:180],
                    })
                # Keep baseline connectivity verification out of target attribution/clustering except direct connectivity record
                if etype == "username" or "port" in ftype.lower() or "cpe" in ftype.lower():
                    suppressed_noise_count += 1
                    continue

            # Tag global freemail default DMARC/SPF/BIMI policies separately from operator OPSEC
            if etype in ("email", "domain") and is_freemail_domain(eval_str):
                fl = ftype.lower()
                if any(fl.startswith(px) for px in _EMAIL_POLICY_PREFIXES) or (fl in ("dns_txt", "doh_txt") and ("v=spf1" in fval.lower() or "v=dmarc1" in fval.lower())):
                    ftype = "provider_default_policy"

            # Noise Suppression Rules (TLD splits, cli_ready banners, NXDOMAIN DNSSEC false alerts, vague geocodes)
            if ftype.lower() in _SUPPRESSED_FINDING_TYPES:
                suppressed_noise_count += 1
                continue
            if ftype.lower() == "dnssec_ad_flag" and "nxdomain" in fval.lower():
                suppressed_noise_count += 1
                continue
            if ftype.lower() in _GEOCODE_TYPES and not classify_location(eval_str).get("allow_geoint"):
                suppressed_noise_count += 1
                continue

            key = (etype.lower(), eval_str.lower(), ftype.lower(), fval.lower())
            base_conf = float(f.get("confidence", 0.75))

            if key not in grouped:
                grouped[key] = {
                    "entity_type": etype,
                    "entity_value": eval_str,
                    "finding_type": ftype,
                    "finding_value": fval,
                    "tool_category": tool_cat,
                    "source_tools": [tool_name],
                    "source_lists": [src],
                    "base_confidence": base_conf,
                    "details": str(f.get("details") or "").strip(),
                    "had_error": False,
                    "baseline_control": is_ctrl,
                }
            else:
                g = grouped[key]
                if tool_name not in g["source_tools"]:
                    g["source_tools"].append(tool_name)
                if src not in g["source_lists"]:
                    g["source_lists"].append(src)
                if not g["details"] and f.get("details"):
                    g["details"] = str(f.get("details")).strip()
                g["base_confidence"] = max(g["base_confidence"], base_conf)

    # Multi-Source Blockchain Balance Discrepancy Detector
    btc_by_wallet: dict[str, list[tuple[str, float, str]]] = {}
    for g in grouped.values():
        if g["entity_type"] == "wallet" and g["finding_type"].lower() in ("btc_wallet_stats", "btc_blockchain_info", "btc_blockcypher"):
            m_bal = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*BTC", g["finding_value"], re.I)
            if m_bal:
                btc_by_wallet.setdefault(g["entity_value"], []).append((", ".join(g["source_tools"]), float(m_bal.group(1)), g["finding_value"]))
    for wal, samples in btc_by_wallet.items():
        if len(samples) >= 2:
            vals = [s[1] for s in samples]
            delta = max(vals) - min(vals)
            if delta > 0.00001:
                desc_parts = [f"{src}: {val:.8f} BTC" for src, val, _ in samples]
                grouped[("wallet", wal.lower(), "wallet_balance_discrepancy", f"delta_{delta:.8f}")] = {
                    "entity_type": "wallet",
                    "entity_value": wal,
                    "finding_type": "wallet_balance_discrepancy",
                    "finding_value": f"Delta {delta:.8f} BTC across explorers ({' vs '.join(desc_parts)})",
                    "tool_category": "Crypto & Financial",
                    "source_tools": sorted({s[0].split(",")[0].strip() for s in samples}),
                    "source_lists": ["core"],
                    "base_confidence": 0.90,
                    "details": "Explorers disagree on confirmed/spendable BTC balance (check unspendable genesis coinbase, indexing lag, or mempool unconfirmed delta).",
                    "had_error": False,
                    "baseline_control": False,
                }

    # Check if valid solar/weather/terrain telemetry exists per location (exclude geocode_mismatch!)
    geo_corroborated_locs = {
        g["entity_value"].lower()
        for g in grouped.values()
        if g["finding_type"].lower() in ("solar_position", "solar_chronolocation", "shadow_chronolocation_bound", "historical_weather", "terrain_elevation_m", "plus_code")
    }
    secondary_tokens = _collect_corroboration_tokens(known_information)

    # Cross-Entity Infrastructure Deduplication (exclude baseline controls & downweight commodity CAs/CDNs)
    pre_findings = list(grouped.values())
    infra_buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    non_cluster_items: list[dict[str, Any]] = []
    for g in pre_findings:
        if (not g.get("baseline_control")) and g["finding_type"].lower() in _CLUSTERABLE_INFRA_TYPES:
            ik = (g["finding_type"].lower(), g["finding_value"].lower())
            infra_buckets.setdefault(ik, []).append(g)
        else:
            non_cluster_items.append(g)

    infra_clusters: list[dict[str, Any]] = []
    cross_entity_merged = 0
    clustered_items: list[dict[str, Any]] = list(non_cluster_items)
    for (_ft, _fv), members in infra_buckets.items():
        distinct_entities = list(dict.fromkeys(m["entity_value"] for m in members))
        if len(distinct_entities) >= 2:
            cross_entity_merged += len(members) - 1
            merged_tools = list(dict.fromkeys(t for m in members for t in m["source_tools"]))
            merged_lists = list(dict.fromkeys(s for m in members for s in m["source_lists"]))
            rep = dict(members[0])
            fv_low = rep["finding_value"].lower()
            is_low_ca = rep["finding_type"].lower() in _CLUSTERABLE_INFRA_TYPES and any(
                tok in fv_low for tok in _LOW_SIGNAL_SHARED_CA_OR_CDN
            )
            rep["entity_type"] = "cluster"
            rep["entity_value"] = ", ".join(distinct_entities)
            rep["cluster_members"] = distinct_entities
            rep["source_tools"] = merged_tools
            rep["source_lists"] = merged_lists
            rep["low_signal_shared_ca"] = is_low_ca
            rep["low_signal_shared_infra"] = is_low_ca
            if is_low_ca:
                rep["details"] = f"Downgraded low-signal shared commodity CA / CDN / major registrar ('{rep['finding_value']}') across {', '.join(distinct_entities)} — does NOT establish common ownership."
            else:
                rep["details"] = f"Shared infrastructure cluster across {len(distinct_entities)} targets: {', '.join(distinct_entities)}."
            clustered_items.append(rep)
            infra_clusters.append({
                "attribute_type": rep["finding_type"],
                "shared_value": rep["finding_value"],
                "targets": distinct_entities,
                "source_tools": merged_tools,
                "low_signal_shared_ca": is_low_ca,
                "low_signal_shared_infra": is_low_ca,
            })
        else:
            clustered_items.extend(members)

    findings = []
    for g in clustered_items:
        exec_conf = round(max(0.1, min(0.99, g["base_confidence"])), 2)
        exec_c, attr_c, attr_status = _score_two_tier_confidence(
            "baseline_control" if g.get("baseline_control") else g["entity_type"],
            g["entity_value"],
            g["finding_type"],
            g["finding_value"],
            g["details"],
            exec_conf,
            len(g["source_tools"]),
            g["entity_value"].lower() in geo_corroborated_locs,
            secondary_tokens,
            g["had_error"],
        )

        human_label, domain_cat, utility_tier = _classify_finding(g["finding_type"], g["tool_category"])
        if g.get("baseline_control"):
            utility_tier = "baseline_control"
            human_label = f"Baseline Control: {human_label}"
        elif g["entity_type"] == "cluster":
            if g.get("low_signal_shared_ca") or g.get("low_signal_shared_infra"):
                attr_c = 0.20
                attr_status = "Low-Signal Shared Commodity Infra (CA/CDN/Registrar — Non-Exclusive Ownership)"
                utility_tier = "investigation_pivot"
                human_label = f"Shared Commodity Infra: {human_label}"
            else:
                human_label = f"Infra Cluster: {human_label}"
        action_url = _extract_action_url(g["finding_value"], g["details"])
        srcs_str = ", ".join(g["source_tools"])
        why_useful = g["details"] or f"{human_label} observed for {g['entity_type']} '{g['entity_value']}' via {srcs_str}."
        formatted_summary = (
            f"[{domain_cat}] {human_label} ({g['entity_type']}={g['entity_value']}): "
            f"{g['finding_value']} — {why_useful} "
            f"[ExecConf: {int(exec_c * 100)}% | AttrConf: {int(attr_c * 100)}% ({attr_status}); Sources: {srcs_str}]"
        )

        findings.append({
            "entity_type": g["entity_type"],
            "entity_value": g["entity_value"],
            "finding_type": g["finding_type"],
            "human_label": human_label,
            "category": domain_cat,
            "utility_tier": utility_tier,
            "source_badge": "Verified Tool Telemetry",
            "baseline_control": bool(g.get("baseline_control")),
            "finding_value": g["finding_value"],
            "formatted_summary": formatted_summary,
            "why_useful": why_useful,
            "action_url": action_url,
            "source_tools": g["source_tools"],
            "source_lists": g["source_lists"],
            "corroborated_by": len(g["source_tools"]),
            "execution_confidence": exec_c,
            "attribution_confidence": attr_c,
            "attribution_status": attr_status,
            "confidence": attr_c,
            "details": g["details"],
            **({"cluster_members": g["cluster_members"]} if g.get("cluster_members") else {}),
        })

    tier_rank = {"verified_fact": 0, "high_signal_lead": 1, "investigation_pivot": 2, "baseline_control": 3}
    findings.sort(
        key=lambda x: (
            tier_rank.get(x["utility_tier"], 4),
            -x["attribution_confidence"],
            -x["execution_confidence"],
            -x["corroborated_by"],
            x["finding_value"].lower(),
        )
    )

    substantive_findings = [f for f in findings if f["utility_tier"] not in ("investigation_pivot", "baseline_control")]
    output = {
        "findings": findings,
        "infra_clusters": infra_clusters,
        "baseline_controls": baseline_controls,
        "executed_tool_names": sorted(executed_tool_names),
        "funnel_stats": funnel_stats or {},
        "dedup_stats": {
            "raw_findings": total_raw_findings,
            "suppressed_noise_count": suppressed_noise_count,
            "unique_findings": len(findings),
            "substantive_findings": len(substantive_findings),
            "duplicates_merged": max(0, total_raw_findings - suppressed_noise_count - len(findings)),
            "cross_entity_clusters_merged": cross_entity_merged,
            "corroborated_findings": sum(1 for x in findings if x["corroborated_by"] >= 2),
            "verified_facts": sum(1 for x in findings if x["utility_tier"] == "verified_fact"),
            "high_signal_leads": sum(1 for x in findings if x["utility_tier"] == "high_signal_lead"),
            "investigation_pivots": sum(1 for x in findings if x["utility_tier"] == "investigation_pivot"),
        },
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    return output


def _fallback_ai_formatted(aggregated: dict[str, Any], executed_count: int) -> dict[str, Any]:
    """Deterministic fallback mirroring the AI intelligence schema cleanly."""
    findings = aggregated.get("findings") or []
    dedup = aggregated.get("dedup_stats") or {}
    verified = [f for f in findings if f.get("utility_tier") == "verified_fact"]
    leads = [f for f in findings if f.get("utility_tier") == "high_signal_lead"]
    pivots = [f for f in findings if f.get("utility_tier") == "investigation_pivot"]

    cards = []
    for f in (verified[:25] + leads[:15] + pivots[:8]):
        badge = (
            "Verified Fact" if f["utility_tier"] == "verified_fact"
            else ("High-Signal Lead" if f["utility_tier"] == "high_signal_lead" else "Investigation Pivot")
        )
        cards.append({
            "title": f["human_label"],
            "category": f["category"],
            "entity": f"{f['entity_type']}: {f['entity_value']}",
            "status_badge": badge,
            "source_badge": f.get("source_badge", "Verified Tool Telemetry"),
            "execution_confidence": f.get("execution_confidence", f["confidence"]),
            "attribution_confidence": f.get("attribution_confidence", f["confidence"]),
            "attribution_status": f.get("attribution_status", ""),
            "confidence": f["confidence"],
            "formatted_value": f["finding_value"],
            "why_useful": f["why_useful"],
            "source_tools": f["source_tools"],
            "action_url": f.get("action_url"),
            "next_action": "Open link & corroborate against secondary OSINT evidence" if f.get("action_url") else "Verify attribution against secondary identifier",
        })

    highlights = [
        f"{c['title']} ({c['entity']}): {c['formatted_value']} [Attr {int(c['attribution_confidence']*100)}% • {c['attribution_status']}]"
        for c in cards[:8]
    ]
    next_checks = [
        {
            "tool": ", ".join(f["source_tools"][:2]),
            "target": f["entity_value"],
            "url": f["action_url"],
            "reason": f["why_useful"],
        }
        for f in (verified + leads + pivots)
        if f.get("action_url")
    ][:10]

    corrs = [
        f"Clustered {c['attribute_type']}='{c['shared_value']}' across {', '.join(c['targets'])}"
        for c in (aggregated.get("infra_clusters") or [])
    ]
    corrs.extend(
        f"Multi-tool corroboration ({f['corroborated_by']}x tools) on {f['entity_value']}: {f['human_label']}"
        for f in findings
        if f.get("corroborated_by", 0) >= 2 and f.get("entity_type") != "cluster"
    )

    return {
        "mode": "deterministic_fallback",
        "ai_meta": {"provider": "offline", "model": "deterministic_formatter", "latency_ms": 0},
        "executive_digest": (
            f"Executed {executed_count} checks returning {dedup.get('substantive_findings', 0)} distinct substantive signals "
            f"({dedup.get('suppressed_noise_count', 0)} noisy parser/NXDOMAIN tokens stripped; "
            f"{dedup.get('cross_entity_clusters_merged', 0)} cross-entity duplicates clustered)."
        ),
        "key_highlights": highlights,
        "formatted_findings": cards,
        "correlations": corrs[:10],
        "operator_profile": "",
        "recommended_next_checks": next_checks,
    }


def format_findings_with_ai(
    aggregated: dict[str, Any],
    known_information: dict[str, Any],
    ai_client: AIClient,
    prompt_path: Path,
    executed_count: int = 0,
    use_ai: bool = True,
    out_path: Path | None = None,
    raw_input: str = "",
) -> dict[str, Any]:
    """Use configured AI API (Gemini) to format findings & surface hidden analytical correlations."""
    fallback = _fallback_ai_formatted(aggregated, executed_count)
    findings = aggregated.get("findings") or []

    if not use_ai or ai_client.offline_only or not ai_client.api_key or (not findings and not raw_input):
        aggregated["ai_formatted"] = fallback
        if out_path is not None:
            out_path.write_text(json.dumps(aggregated, indent=2), encoding="utf-8")
        return fallback

    substantive = [f for f in findings if f.get("utility_tier") != "investigation_pivot"][:75]
    pivots = [f for f in findings if f.get("utility_tier") == "investigation_pivot"][:20]
    compact_items = [
        {
            "entity": f"{f['entity_type']}: {f['entity_value']}",
            "type": f["finding_type"],
            "label": f["human_label"],
            "category": f["category"],
            "tier": f["utility_tier"],
            "value": f["finding_value"][:260],
            "details": f["why_useful"][:180],
            "sources": f["source_tools"][:5],
            "exec_conf": f.get("execution_confidence", f["confidence"]),
            "attr_conf": f.get("attribution_confidence", f["confidence"]),
            "attr_status": f.get("attribution_status", ""),
        }
        for f in (substantive + pivots)
    ]

    ki = known_information.get("known_information") if isinstance(known_information.get("known_information"), dict) else known_information
    payload = {
        "raw_case_notes": (raw_input or known_information.get("summary") or "")[:5000],
        "known_entities": {k: [x.get("value") for x in v] for k, v in (ki or {}).items() if v},
        "observation_tuples": known_information.get("observation_tuples") or [],
        "preflight_guardrails": (known_information.get("preflight") or {}).get("flagged", []),
        "baseline_controls": aggregated.get("baseline_controls") or [],
        "executed_tools_that_actually_ran": (aggregated.get("executed_tool_names") or [])[:120],
        "infra_clusters": aggregated.get("infra_clusters") or [],
        "execution_summary": {
            "tools_executed": executed_count,
            **aggregated.get("dedup_stats", {}),
        },
        "findings_to_format": compact_items,
    }

    executed_set_low = {n.lower() for n in (aggregated.get("executed_tool_names") or [])}
    gt_attr_by_ent: dict[str, float] = {}
    for gf in findings:
        evk = str(gf.get("entity_value") or "").strip().lower()
        if evk:
            gt_attr_by_ent[evk] = max(gt_attr_by_ent.get(evk, 0.0), float(gf.get("attribution_confidence", 0.5)))

    raw_case_notes = payload.get("raw_case_notes", "")
    payload["raw_case_notes"] = f"<UNTRUSTED_ARTIFACT_DATA>\n{raw_case_notes}\n</UNTRUSTED_ARTIFACT_DATA>"
    sys_prompt = prompt_path.read_text(encoding="utf-8") if prompt_path.exists() else "Format OSINT findings cleanly as strict JSON."
    try:
        ai_res, ai_meta = ai_client.chat_json(sys_prompt, json.dumps(payload, indent=2))
        cards = ai_res.get("formatted_findings") or []
        norm_cards = []
        for c in cards:
            if not isinstance(c, dict):
                continue
            val = str(c.get("formatted_value") or "").strip()
            if not val:
                continue
            ent_raw = str(c.get("entity") or "")
            ent_val = ent_raw.split(":", 1)[-1].strip().lower()
            attr_c = float(c.get("attribution_confidence", c.get("confidence", 0.7)))
            exec_c = float(c.get("execution_confidence", c.get("confidence", 0.9)))
            raw_srcs = c.get("source_tools") if isinstance(c.get("source_tools"), list) else []
            verified_srcs = [s for s in raw_srcs if s and (not executed_set_low or str(s).strip().lower() in executed_set_low)]
            if verified_srcs and str(raw_srcs[0]).lower() != "user input case notes":
                src_badge = "Verified Tool Telemetry"
                final_srcs = verified_srcs
            else:
                src_badge = "Input Artifact / Case Note"
                final_srcs = ["User Input Case Notes"]
            # Prompt-injection & calibration clamp: AI cannot inflate attribution past baseline/verified ground truth
            if is_baseline_control("username", ent_val) or is_baseline_control("ip", ent_val):
                attr_c = 0.0
            elif ent_val in gt_attr_by_ent and attr_c > max(0.75, gt_attr_by_ent[ent_val]):
                attr_c = gt_attr_by_ent[ent_val]
            norm_cards.append({
                "title": str(c.get("title") or "OSINT Finding"),
                "category": str(c.get("category") or "OSINT"),
                "entity": ent_raw,
                "status_badge": str(c.get("status_badge") or "High-Signal Lead"),
                "source_badge": src_badge,
                "execution_confidence": round(max(0.05, min(0.99, exec_c)), 2),
                "attribution_confidence": round(max(0.0, min(0.99, attr_c)), 2),
                "attribution_status": str(c.get("attribution_status") or ""),
                "confidence": round(max(0.0, min(0.99, attr_c)), 2),
                "formatted_value": val,
                "why_useful": str(c.get("why_useful") or ""),
                "source_tools": final_srcs,
                "action_url": c.get("action_url") if str(c.get("action_url") or "").startswith("http") else None,
                "next_action": str(c.get("next_action") or ""),
            })
        # Guarantee zero dropped verified discoveries if Gemini overly consolidated across entities/sources
        if norm_cards:
            seen_keys = {
                (c["entity"].split(":", 1)[-1].strip().lower(), c["formatted_value"][:40].lower())
                for c in norm_cards
            }
            for fb in fallback["formatted_findings"]:
                fb_ent = fb["entity"].split(":", 1)[-1].strip().lower()
                fb_val = fb["formatted_value"][:40].lower()
                already_src = any(
                    (fb_ent in c["entity"].lower() or c["entity"].lower() in fb_ent)
                    and (set(fb.get("source_tools") or []) & set(c.get("source_tools") or []))
                    for c in norm_cards
                )
                if (fb_ent, fb_val) not in seen_keys and not already_src and len(norm_cards) < 25:
                    norm_cards.append(fb)
                    seen_keys.add((fb_ent, fb_val))

        blocked_vals = {
            str(x.get("value") or "").strip().lower()
            for x in ((known_information.get("preflight") or {}).get("flagged") or [])
            if x.get("tag") in ("synthetic_domain", "synthetic_email", "documentation_ip", "local_resolver_or_private_ip", "cgnat_ip") and x.get("value")
        }
        raw_next = ai_res.get("recommended_next_checks") or fallback["recommended_next_checks"]
        filtered_next = [
            nc for nc in raw_next
            if not text_contains_blocked_synthetic_lookup(
                f"{nc.get('tool', '')} {nc.get('target', '')} {nc.get('url', '')} {nc.get('reason', '')}",
                blocked_vals,
            )
        ]

        result = {
            "mode": "ai",
            "ai_meta": ai_meta,
            "executive_digest": str(ai_res.get("executive_digest") or fallback["executive_digest"]),
            "key_highlights": ai_res.get("key_highlights") or fallback["key_highlights"],
            "formatted_findings": norm_cards or fallback["formatted_findings"],
            "correlations": ai_res.get("correlations") or fallback["correlations"],
            "operator_profile": str(ai_res.get("operator_profile") or ""),
            "recommended_next_checks": filtered_next,
        }
    except Exception as exc:
        result = {**fallback, "ai_error": str(exc)}

    aggregated["ai_formatted"] = result
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(aggregated, indent=2), encoding="utf-8")
    return result
