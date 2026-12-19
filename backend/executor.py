"""Tool Execution Layer — executes all applicable Integrated Runners across the 3 MD files concurrently."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .cache_store import default_cache_db_path, get_cached_result, make_cache_key, set_cached_result
from .gpu_accelerator import get_gpu_status
from .planner import collect_entity_pairs
from .preflight import check_tool_entity_preflight, classify_location, evaluate_preflight, is_baseline_control
from .tool_runners import INTEGRATED_TOOLS
from .tool_runners_common import clear_runner_cache

_SOLAR_TOOLS = {"suncalc", "solar_azimuth_calculator", "solar_twilight_calculator", "shadow_time_inverse_solver"}
_WEATHER_TOOLS = {"open_meteo_historical"}
_EONET_TOOLS = {"nasa_eonet_events"}
_WEATHER_HINT_RE = re.compile(r"\b(rain|raining|snow|snowy|clear sky|clear skies|overcast|cloudy|clouds|wind|windy|fog|mist|storm|frost|sunny|cold|drizzle|winter weather)\b", re.I)

# Curated ~50 fast high-signal keyless checks (<15s) for profile="fast"
FAST_PROFILE_RUNNERS = {
    "domain_idn_homoglyph_detector", "dnsx", "doh_google_resolver", "ssl_cert_inspector",
    "icann_lookup", "crtsh", "hackertarget_subdomains", "wayback_cdx_lookup",
    "domain_first_seen_wayback", "urlscan", "email_gravatar_domain_correlator",
    "email_spf_mechanism_parser", "email_dmarc_policy_grader", "ip_cidr_subnet_calc",
    "ip_geolocation_ipapi", "ripestat_bgp", "shodan_internetdb_free", "bgpview_asn_lookup",
    "tor_bulk_exit_check", "feodo_botnet_c2", "blockchain_info_btc", "blockcypher_btc_api",
    "eth_mainnet_rpc", "solana_rpc_wallet", "evm_eip55_checksum", "wallet_chain_classifier",
    "phoneinfoga", "libphonenumber_carrier", "phone_itu_dialplan_decoder", "sherlock",
    "maigret", "github_user_osint", "reddit_osint", "hackernews_user", "pypi_user",
    "solar_azimuth_calculator", "open_meteo_historical", "nasa_eonet_events",
    "bellingcat_openstreetmap_search", "openlocationcode_pluscode", "wikimedia_wikipedia_api",
    "wikidata_entity_lookup", "parallax_web_research", "date_epoch_window_converter",
    "seasonal_daylight_verifier", "name_transliteration_variants",
    "company_legal_form_classifier", "sec_edgar_search", "exiftool", "pypdf_metadata_iocs",
    "gemini_vision_osint", "imagehash_perceptual", "image_ela_forensics",
    "image_color_histogram_lsb", "file_magic_bytes_spoof_check",
    "yandex_images", "google_lens", "tineye_reverse",
}


def execute_integrated_tools(
    known_information: dict[str, Any],
    runs_dir: Path,
    run_id: str | None = None,
    selected_runner_ids: list[str] | None = None,
    include_cli: bool = True,
    max_workers: int | None = None,
    profile: str = "standard",
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run applicable integrated tools with scan profiles (fast/standard/full), 24h SQLite cache & Pre-Flight Guardrails."""
    clear_runner_cache()
    if max_workers is None:
        max_workers = get_gpu_status().get("recommended_workers", 32)
    eff_profile = (profile or "standard").strip().lower()
    if eff_profile not in ("fast", "standard", "full"):
        eff_profile = "standard"
    cache_db = default_cache_db_path(runs_dir)
    ki = known_information.get("known_information") if isinstance(known_information.get("known_information"), dict) else known_information
    obs_tuples = known_information.get("observation_tuples") or []
    preflight = known_information.get("preflight") or evaluate_preflight(ki or {}, obs_tuples)

    pairs = collect_entity_pairs(ki or {})
    primary_date = next((p["value"] for p in pairs if p["entity_type"] == "date"), "")

    # Pre-compute qualifying Observation Tuples for targeted Solar & Historical Weather tools
    solar_tuples = [
        ot for ot in obs_tuples
        if ot.get("date")
        and (ot.get("local_time") or ot.get("visual_clue"))
        and ot.get("location_claim")
        and classify_location(ot["location_claim"]).get("allow_geoint")
    ]
    weather_tuples = [
        ot for ot in obs_tuples
        if ot.get("date")
        and (ot.get("weather_clue") or _WEATHER_HINT_RE.search(str(ot.get("visual_clue") or "")))
        and ot.get("location_claim")
        and classify_location(ot["location_claim"]).get("allow_geoint")
    ]

    if not run_id:
        run_id = dt.datetime.now(dt.timezone.utc).strftime("run_%Y%m%d_%H%M%S")
    results_dir = runs_dir / run_id / "tool_results"
    results_dir.mkdir(parents=True, exist_ok=True)

    tasks: list[tuple[dict[str, Any], dict[str, Any]]] = []
    skipped_tools: list[dict[str, Any]] = []
    preflight_skipped: list[dict[str, Any]] = []
    standard_url_count = 0

    for tool in INTEGRATED_TOOLS:
        rid = tool["runner_id"]
        if selected_runner_ids and rid not in selected_runner_ids:
            continue
        if not selected_runner_ids:
            if eff_profile == "fast" and rid not in FAST_PROFILE_RUNNERS:
                continue
            if eff_profile == "standard":
                if tool["type"] == "url":
                    if standard_url_count >= 50:
                        continue
                    standard_url_count += 1
        if not include_cli and tool["type"] == "cli":
            skipped_tools.append({"runner_id": rid, "name": tool["name"], "status": "skipped", "reason": "CLI execution disabled by user"})
            continue

        # 1. Contextual GEOINT Trigger Gate (Solar / Weather tools only execute on matching Observation Tuples)
        if rid in _SOLAR_TOOLS:
            if not solar_tuples:
                preflight_skipped.append({
                    "runner_id": rid,
                    "name": tool["name"],
                    "guardrail_tag": "missing_observation_tuple",
                    "reason": "Requires an Observation Tuple with date + local_time/sunlight-shadow clue and specific location.",
                })
                continue
            for ot in solar_tuples[:6]:
                tasks.append((tool, {
                    "entity_type": "location",
                    "value": ot["location_claim"],
                    "date": ot["date"],
                    "local_time": ot.get("local_time", ""),
                    "timezone": ot.get("iana_timezone") or ot.get("timezone") or "+00:00",
                    "location_claim": ot["location_claim"],
                    "visual_clue": ot.get("visual_clue", ""),
                }))
            continue

        if rid in _EONET_TOOLS:
            eonet_locs = [
                {"entity_type": "location", "value": ot["location_claim"], "date": ot["date"], "location_claim": ot["location_claim"]}
                for ot in obs_tuples
                if ot.get("location_claim") and classify_location(ot["location_claim"]).get("allow_geoint")
            ]
            if not eonet_locs:
                eonet_locs = [
                    {"entity_type": "location", "value": p["value"], "date": primary_date, "location_claim": p["value"]}
                    for p in pairs
                    if p["entity_type"] == "location" and classify_location(p["value"]).get("allow_geoint")
                ]
            if not eonet_locs:
                preflight_skipped.append({
                    "runner_id": rid,
                    "name": tool["name"],
                    "guardrail_tag": "missing_coordinates",
                    "reason": "NASA EONET skipped — requires confirmed coordinates/specific municipality, never fires on bare calendar dates.",
                })
                continue
            for eloc in eonet_locs[:4]:
                tasks.append((tool, eloc))
            continue

        if rid in _WEATHER_TOOLS:
            if not weather_tuples:
                preflight_skipped.append({
                    "runner_id": rid,
                    "name": tool["name"],
                    "guardrail_tag": "missing_weather_context",
                    "reason": "Historical weather skipped — no Observation Tuple mentions weather conditions on a specific date/location.",
                })
                continue
            for ot in weather_tuples[:4]:
                tasks.append((tool, {
                    "entity_type": "location",
                    "value": ot["location_claim"],
                    "date": ot["date"],
                    "location_claim": ot["location_claim"],
                }))
            continue

        accepts = set(tool["accepts"])
        if "any" in accepts:
            priority = {"email": 0, "username": 1, "domain": 2, "name": 3, "company": 4, "phone": 5, "wallet": 6, "ip": 7, "location": 8}
            matches = sorted(
                [p for p in pairs if p["entity_type"] in priority],
                key=lambda x: priority.get(x["entity_type"], 99),
            )
            max_targets = 1
        else:
            matches = [p for p in pairs if p["entity_type"] in accepts]
            matches.sort(key=lambda m: 1 if is_baseline_control(m["entity_type"], m["value"]) else 0)
            if selected_runner_ids:
                max_targets = 4
            elif eff_profile == "fast":
                max_targets = 2 if tool["type"] != "cli" else 1
            else:
                max_targets = 1 if (tool["type"] == "cli" and len(INTEGRATED_TOOLS) > 500) else 3
        if not matches:
            skipped_tools.append({"runner_id": rid, "name": tool["name"], "status": "not_applicable", "reason": f"Requires {list(accepts)}"})
            continue

        # 2. Pre-Flight Network & Geographic Specificity Guardrails per matched entity
        queued = 0
        for m in matches:
            ok, tag, reason = check_tool_entity_preflight(rid, tool["type"], m["entity_type"], m["value"])
            if not ok:
                preflight_skipped.append({
                    "runner_id": rid,
                    "name": tool["name"],
                    "entity_type": m["entity_type"],
                    "entity_value": m["value"],
                    "guardrail_tag": tag,
                    "reason": reason,
                })
                continue
            extra_ctx = {}
            if m["entity_type"] == "date":
                matching_ot = next((ot for ot in obs_tuples if ot.get("date") == m["value"]), None)
                if matching_ot:
                    extra_ctx = {
                        "local_time": matching_ot.get("local_time", ""),
                        "timezone": matching_ot.get("iana_timezone") or matching_ot.get("timezone") or "",
                        "location_claim": matching_ot.get("location_claim", ""),
                    }
            tasks.append((tool, {**m, "date": primary_date, **extra_ctx}))
            queued += 1
            if queued >= max_targets:
                break

    def _run_one(tool: dict[str, Any], pair: dict[str, Any]) -> dict[str, Any]:
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        ckey = make_cache_key(tool["runner_id"], pair)
        cached_hit = get_cached_result(ckey, db_path=cache_db) if use_cache else None
        is_cached = False
        if cached_hit is not None:
            res = cached_hit
            is_cached = True
        else:
            try:
                res = tool["fn"](
                    pair["value"],
                    entity_type=pair["entity_type"],
                    date=pair.get("date") or primary_date,
                    local_time=pair.get("local_time", ""),
                    timezone=pair.get("timezone", "+00:00"),
                    location_claim=pair.get("location_claim", ""),
                    visual_clue=pair.get("visual_clue", ""),
                )
            except Exception as exc:
                res = {"status": "error", "error": str(exc), "raw_output": "", "findings": []}
            if use_cache:
                set_cached_result(ckey, tool["runner_id"], pair["entity_type"], pair["value"], res, db_path=cache_db)
        finished = dt.datetime.now(dt.timezone.utc).isoformat()

        is_ctrl = is_baseline_control(pair["entity_type"], pair["value"])
        record = {
            "tool_id": tool["runner_id"],
            "tool_name": tool["name"],
            "category": tool["category"],
            "source_list": tool["source"],
            "mode": tool["type"],
            "entity_type": pair["entity_type"],
            "entity_value": pair["value"],
            "baseline_control": is_ctrl,
            "cached": is_cached,
            "status": res.get("status", "success"),
            "started_at": started,
            "finished_at": finished,
            "raw_output": res.get("raw_output", ""),
            "findings": res.get("findings", []),
            "error": res.get("error"),
            "install": res.get("install"),
        }

        h = hashlib.sha256(f"{pair['entity_type']}:{pair['value']}".encode("utf-8")).hexdigest()[:8]
        out_file = results_dir / f"{tool['runner_id']}__{pair['entity_type']}__{h}.json"
        out_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return record

    executed: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(_run_one, t, p) for t, p in tasks]
        for fut in concurrent.futures.as_completed(futs):
            executed.append(fut.result())

    executed.sort(key=lambda r: (0 if r["findings"] else 1, r["tool_name"].lower()))
    cache_hits = sum(1 for r in executed if r.get("cached"))

    return {
        "run_id": run_id,
        "profile": eff_profile,
        "use_cache": bool(use_cache),
        "cache_hits": cache_hits,
        "cache_misses": len(executed) - cache_hits,
        "results_dir": f"runs/{run_id}/tool_results",
        "executed_count": len(executed),
        "skipped_count": len(skipped_tools),
        "preflight_skipped_count": len(preflight_skipped),
        "preflight_summary": preflight.get("counts", {}),
        "preflight_flagged": preflight.get("flagged", []),
        "observation_tuples_bound": obs_tuples,
        "results": executed,
        "skipped": skipped_tools,
        "preflight_skipped": preflight_skipped,
    }
