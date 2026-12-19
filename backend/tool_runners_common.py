"""Shared subprocess, caching, normalization, and rich finding formatting helpers."""

from __future__ import annotations

import datetime as dt
import math
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import certifi
import httpx

USER_AGENT = "PARALLAX-OSINT/1.0 (+https://github.com/parallax-osint; research-only)"
HTTP_TIMEOUT = 7.0

_CACHE_LOCK = threading.Lock()
_HTTP_CACHE: dict[tuple[str, str], tuple[int, str, dict[str, str]]] = {}
_GEO_CACHE: dict[str, tuple[float, float, str] | None] = {}
_DNS_CACHE: dict[tuple[str, str, str], list[str]] = {}


def clear_runner_cache() -> None:
    """Reset per-run short-lived HTTP/DNS/geocode caches before batch execution."""
    with _CACHE_LOCK:
        _HTTP_CACHE.clear()
        _GEO_CACHE.clear()
        _DNS_CACHE.clear()


def _venv_bin(cmd: str) -> str | None:
    """Resolve a CLI executable across .venv/Scripts, bin/, bin/go/, tool_envs/*/Scripts/, bin/shims/, and PATH."""
    root_dir = Path(__file__).resolve().parent.parent
    scripts_dir = Path(sys.executable).resolve().parent

    exe_suffixes = (".exe", ".cmd", ".bat", ".com") if sys.platform == "win32" else (".exe", ".cmd", ".bat", "")

    if cmd.startswith("go/"):
        go_name = cmd.split("/", 1)[1]
        for suffix in exe_suffixes:
            cand = root_dir / "bin" / "go" / f"{go_name}{suffix}"
            if cand.exists():
                return str(cand)
        return None

    search_dirs: list[Path] = [
        scripts_dir,
        root_dir / "bin",
        root_dir / "bin" / "shims",
        root_dir / "bin" / "go",
    ]
    tool_envs_dir = root_dir / "tool_envs"
    if tool_envs_dir.exists():
        for env_dir in sorted(tool_envs_dir.iterdir()):
            if env_dir.is_dir():
                sc = env_dir / "Scripts"
                if sc.exists():
                    search_dirs.append(sc)

    for d in search_dirs:
        for suffix in exe_suffixes:
            cand = d / f"{cmd}{suffix}"
            if cand.exists() and cand.is_file():
                return str(cand)
    return shutil.which(cmd)


def _run_cli(cmd_args: list[str], timeout: int = 25, stdin_text: str | None = None) -> tuple[int, str, str]:
    """Run an OSINT CLI cleanly in an isolated sandbox dir without interactive stdin hangs, terminating process trees on timeout."""
    import os
    root_dir = Path(__file__).resolve().parent.parent
    extra_path = os.pathsep.join([
        str(root_dir / "bin"),
        str(root_dir / "bin" / "exiftool_pkg"),
        str(root_dir / "bin" / "shims"),
        str(root_dir / "bin" / "go"),
        os.environ.get("PATH", ""),
    ])
    safe_args = [str(Path(a).resolve()) if (i > 0 and os.path.isfile(str(a))) else a for i, a in enumerate(cmd_args)]
    with tempfile.TemporaryDirectory(prefix="prlx_cli_", ignore_cleanup_errors=True) as sandbox_dir:
        env = {
            **os.environ,
            "PATH": extra_path,
            "PYTHONIOENCODING": "utf-8",
            "NO_COLOR": "1",
            "TERM": "dumb",
            "HOME": os.environ.get("HOME") or os.environ.get("USERPROFILE") or sandbox_dir,
            "XDG_DATA_HOME": os.environ.get("XDG_DATA_HOME") or sandbox_dir,
        }
        proc = subprocess.Popen(
            safe_args,
            cwd=sandbox_dir,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        try:
            out, err = proc.communicate(input=stdin_text, timeout=timeout)
            return proc.returncode, out or "", err or ""
        except subprocess.TimeoutExpired:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
            else:
                proc.kill()
            try:
                out, err = proc.communicate(timeout=3)
            except Exception:
                out, err = "", ""
            return 0, out or "", ((err or "") + f"\n[PARALLAX timeout boundary reached at {timeout}s — partial output preserved]").strip()


def sanitize_domain(entity: str) -> str:
    d = re.sub(r"^https?://", "", (entity or "").strip().lower()).split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


def parse_iso_date(date_str: str) -> dt.date:
    s = (date_str or "").strip()
    m = re.search(r"(\d{4})-(\d{1,2})-(\d{1,2})", s)
    if m:
        try:
            return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            pass
    m_yr = re.search(r"\b(19\d{2}|20\d{2})\b", s)
    if m_yr:
        return dt.date(int(m_yr.group(1)), 7, 1)
    return dt.date.today()


def cached_http_get(
    url: str,
    timeout: float = HTTP_TIMEOUT,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, dict[str, str]]:
    """Perform an HTTPS/HTTP GET with thread-safe per-run caching."""
    hdr_key = ",".join(f"{k}:{v}" for k, v in sorted((headers or {}).items()))
    ckey = (url, hdr_key)
    with _CACHE_LOCK:
        if ckey in _HTTP_CACHE:
            return _HTTP_CACHE[ckey]
    req_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    last_exc: Exception | None = None
    for attempt in range(2):
        eff_timeout = max(timeout, 10.0) if attempt > 0 else max(timeout, 8.0)
        try:
            with httpx.Client(headers=req_headers, timeout=eff_timeout, follow_redirects=True, verify=certifi.where()) as client:
                r = client.get(url)
                res = (r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})
            with _CACHE_LOCK:
                if len(_HTTP_CACHE) < 1500:
                    _HTTP_CACHE[ckey] = res
            return res
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
    return (599, f"Transient upstream network/timeout after retry: {last_exc}", {})


from .preflight import classify_location


def compute_solar_position(
    lat: float,
    lon: float,
    date_str: str,
    local_time: str = "12:00",
    tz_str: str = "+00:00",
) -> dict[str, Any]:
    """Compute solar elevation, compass azimuth, shadow ratio, and SunCalc URL for an exact date/time."""
    d = parse_iso_date(date_str)
    hh, mm = 12, 0
    mt = re.match(r"^\s*(\d{1,2}):(\d{2})", (local_time or "").strip())
    if mt:
        hh = max(0, min(23, int(mt.group(1))))
        mm = max(0, min(59, int(mt.group(2))))

    tz_offset_hr = 0.0
    mtz = re.match(r"^\s*([+-]?)(\d{1,2})(?::?(\d{2}))?\s*$", (tz_str or "").strip())
    if mtz:
        sign = -1.0 if mtz.group(1) == "-" else 1.0
        tz_offset_hr = sign * (int(mtz.group(2)) + int(mtz.group(3) or 0) / 60.0)
    elif (tz_str or "").strip().upper() in ("CET",):
        tz_offset_hr = 1.0
    elif (tz_str or "").strip().upper() in ("CEST",):
        tz_offset_hr = 2.0
    elif (tz_str or "").strip().upper() in ("AEST",):
        tz_offset_hr = 10.0
    elif (tz_str or "").strip().upper() in ("AEDT",):
        tz_offset_hr = 11.0
    elif "/" in (tz_str or ""):
        try:
            from zoneinfo import ZoneInfo
            local_dt = dt.datetime(d.year, d.month, d.day, hh, mm, tzinfo=ZoneInfo(tz_str.strip()))
            off = local_dt.utcoffset()
            if off is not None:
                tz_offset_hr = off.total_seconds() / 3600.0
        except Exception:
            pass

    # Spencer's equations for solar declination & equation of time
    n = d.timetuple().tm_yday
    gamma = (2.0 * math.pi / 365.0) * (n - 1 + ((hh + mm / 60.0) - 12.0) / 24.0)
    eq_time = 229.18 * (
        0.000075
        + 0.001868 * math.cos(gamma)
        - 0.032077 * math.sin(gamma)
        - 0.014615 * math.cos(2 * gamma)
        - 0.040849 * math.sin(2 * gamma)
    )
    decl = (
        0.006918
        - 0.399912 * math.cos(gamma)
        + 0.070257 * math.sin(gamma)
        - 0.006758 * math.cos(2 * gamma)
        + 0.000907 * math.sin(2 * gamma)
        - 0.002697 * math.cos(3 * gamma)
        + 0.00148 * math.sin(3 * gamma)
    )
    time_offset = eq_time + 4.0 * lon - 60.0 * tz_offset_hr
    tst = (hh * 60.0 + mm + time_offset) % 1440.0
    ha_deg = (tst / 4.0) - 180.0
    ha = math.radians(ha_deg)
    lat_r = math.radians(lat)

    cos_zen = max(-1.0, min(1.0, math.sin(lat_r) * math.sin(decl) + math.cos(lat_r) * math.cos(decl) * math.cos(ha)))
    zen = math.acos(cos_zen)
    elev_deg = round(90.0 - math.degrees(zen), 2)

    sin_az_den = math.cos(lat_r) * math.sin(zen)
    if abs(sin_az_den) < 1e-6:
        az_deg = 180.0
    else:
        cos_az = max(-1.0, min(1.0, (math.sin(lat_r) * math.cos(zen) - math.sin(decl)) / sin_az_den))
        az_base = math.degrees(math.acos(cos_az))
        az_deg = round(180.0 + az_base if ha_deg > 0 else 180.0 - az_base, 2) % 360.0

    shadow_ratio = round(1.0 / math.tan(math.radians(elev_deg)), 2) if elev_deg > 0.5 else None
    solar_noon_utc_min = 720.0 - 4.0 * lon - eq_time
    sn_h = int((solar_noon_utc_min // 60) % 24)
    sn_m = int(solar_noon_utc_min % 60)
    suncalc_url = f"https://www.suncalc.org/#/{lat:.4f},{lon:.4f},13/{d.strftime('%Y.%m.%d')}/{hh:02d}:{mm:02d}/1/3"
    return {
        "date": d.isoformat(),
        "local_time": f"{hh:02d}:{mm:02d}",
        "timezone": tz_str or f"{tz_offset_hr:+.1f}h",
        "lat": round(lat, 5),
        "lon": round(lon, 5),
        "solar_elevation_deg": elev_deg,
        "solar_azimuth_deg": az_deg,
        "shadow_multiplier": shadow_ratio,
        "solar_declination_deg": round(math.degrees(decl), 2),
        "solar_noon_utc": f"{sn_h:02d}:{sn_m:02d} UTC",
        "suncalc_url": suncalc_url,
    }


def cached_geocode(location: str) -> tuple[float, float, str] | None:
    """Resolve specific municipality or coordinates into (lat, lon, display_name), blocking vague regions."""
    key = (location or "").strip().lower()
    if not key:
        return None
    info = classify_location(location)
    if not info.get("allow_geoint"):
        return None
    if info.get("canonical_centroid"):
        return info["canonical_centroid"]

    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,\s]\s*(-?\d+(?:\.\d+)?)\s*$", location or "")
    if m:
        return float(m.group(1)), float(m.group(2)), location.strip()
    m_emb = re.search(r"\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)", location or "")
    if m_emb:
        return float(m_emb.group(1)), float(m_emb.group(2)), re.sub(r"\s*\([^)]+\)", "", location).strip()
    with _CACHE_LOCK:
        if key in _GEO_CACHE:
            return _GEO_CACHE[key]
    val: tuple[float, float, str] | None = None
    try:
        import json
        query = info.get("normalized") or location
        status, txt, _ = cached_http_get(
            f"https://nominatim.openstreetmap.org/search?q={quote_plus(query)}&format=json&limit=1",
            timeout=6.0,
        )
        if status == 200 and txt:
            rows = json.loads(txt)
            if rows:
                val = (float(rows[0]["lat"]), float(rows[0]["lon"]), rows[0].get("display_name", query))
    except Exception:
        val = None
    if val is None:
        try:
            import json
            query = info.get("normalized") or location
            status, txt, _ = cached_http_get(
                f"https://geocoding-api.open-meteo.com/v1/search?name={quote_plus(query)}&count=1&language=en&format=json",
                timeout=6.0,
            )
            if status == 200 and txt:
                res_om = (json.loads(txt).get("results") or [])
                if res_om:
                    r0 = res_om[0]
                    disp = ", ".join(p for p in (r0.get("name"), r0.get("admin1"), r0.get("country")) if p)
                    val = (float(r0["latitude"]), float(r0["longitude"]), disp or query)
        except Exception:
            val = None
    if val is not None:
        with _CACHE_LOCK:
            if len(_GEO_CACHE) < 400:
                _GEO_CACHE[key] = val
    return val


def cached_dns_query(qname: str, rdtype: str = "A", nameserver: str = "default") -> list[str]:
    """Resolve DNS records with thread-safe per-run caching."""
    ckey = (qname.lower(), rdtype.upper(), nameserver)
    with _CACHE_LOCK:
        if ckey in _DNS_CACHE:
            return list(_DNS_CACHE[ckey])
    import dns.resolver

    res = dns.resolver.Resolver(configure=(nameserver == "default"))
    if nameserver != "default":
        res.nameservers = [nameserver]
    res.lifetime = 3.5
    vals: list[str] = []
    try:
        ans = res.resolve(qname, rdtype)
        vals = [rr.to_text().strip('"') for rr in ans]
    except Exception:
        vals = []
    with _CACHE_LOCK:
        if len(_DNS_CACHE) < 1500:
            _DNS_CACHE[ckey] = vals
    return list(vals)


def render_target_url(template: str, entity: str, entity_type: str = "any", date: str = "") -> str:
    """Substitute known placeholder tokens cleanly into a catalog URL or search template."""
    raw = str(entity or "").strip()
    clean_handle = raw.lstrip("@")
    clean_dom = sanitize_domain(raw) or raw
    q = quote_plus(raw)
    qq = quote_plus(f'"{raw}"')
    out = (template or "").strip()
    replacements = {
        "{query_quoted}": qq,
        "{name_quoted}": qq,
        "{query}": q,
        "{username}": quote_plus(clean_handle),
        "{domain}": quote_plus(clean_dom),
        "{ip}": q,
        "{email}": q,
        "{phone}": q,
        "{wallet}": q,
        "{plate}": q,
        "{company}": q,
        "{location}": q,
        "{image}": q,
        "{document}": q,
        "{date}": quote_plus(date or "2020-01-01"),
    }
    for k, v in replacements.items():
        out = out.replace(k, v)
    # Strip any unrecognized custom placeholder cleanly
    out = re.sub(r"\{[a-zA-Z0-9_]+\}", q, out)
    return out


def make_rich_url_runner(
    template: str,
    tool_name: str,
    category: str,
    source: str,
    description: str = "",
    ftype: str = "pivot_url",
    cli_hint: str = "",
):
    """Create a URL/guided-pivot runner returning richly formatted investigative findings."""

    def _runner(entity: str, entity_type: str = "any", date: str = "", **_: Any) -> dict[str, Any]:
        raw_val = str(entity or "").strip()
        url = render_target_url(template, raw_val, entity_type=entity_type, date=date)
        purpose = (description or f"{category} OSINT resource").strip().rstrip(".")
        has_param = "{" in (template or "") or (url != (template or "").strip())
        query_note = f'Search target "{raw_val}" directly in URL' if has_param else f'Open resource & query {entity_type} "{raw_val}"'
        if cli_hint:
            cmd = cli_hint.replace("{query}", raw_val).replace("{domain}", sanitize_domain(raw_val) or raw_val).replace("{username}", raw_val.lstrip("@")).replace("{email}", raw_val).replace("{ip}", raw_val)
            query_note = f"CLI/Workflow: {cmd}"

        formatted_raw = (
            f"Tool: {tool_name} [{category} • {source}]\n"
            f"Target ({entity_type}): {raw_val}\n"
            f"Purpose: {purpose}.\n"
            f"Prepared URL: {url}\n"
            f"Guidance: {query_note}"
        )
        details = f"{tool_name} ({category}): {purpose}. {query_note}."
        findings = [
            {
                "finding_type": ftype,
                "finding_value": url,
                "confidence": 0.78 if has_param else 0.7,
                "details": details[:280],
            }
        ]
        if not has_param and "github.com/" in url.lower() and not cli_hint:
            findings.append({
                "finding_type": "recommended_query",
                "finding_value": f'site:{sanitize_domain(raw_val) or raw_val}' if entity_type == "domain" else f'"{raw_val}"',
                "confidence": 0.68,
                "details": f"Run {tool_name} locally or use target query '{raw_val}' in its workflow.",
            })
        return {"status": "success", "raw_output": formatted_raw, "findings": findings}

    return _runner


def make_workflow_runner(
    tool_name: str,
    category: str,
    source: str,
    description: str = "",
    cli_hint: str = "",
    install_hint: str = "",
    notes: str = "",
    ftype: str = "workflow_guidance",
):
    """Create a deterministic workflow/CLI guidance runner for non-URL catalog tools."""

    def _runner(entity: str, entity_type: str = "any", date: str = "", **_: Any) -> dict[str, Any]:
        raw_val = str(entity or "").strip()
        purpose = (description or f"{category} OSINT utility").strip().rstrip(".")
        cmd = (cli_hint or install_hint or tool_name).strip()
        cmd = (
            cmd.replace("{query}", raw_val)
            .replace("{domain}", sanitize_domain(raw_val) or raw_val)
            .replace("{username}", raw_val.lstrip("@"))
            .replace("{email}", raw_val)
            .replace("{ip}", raw_val)
            .replace("{phone}", raw_val)
            .replace("{wallet}", raw_val)
            .replace("{location}", raw_val)
            .replace("{date}", date or "2020-01-01")
        )
        caveat = f" [{notes}]" if notes else ""
        summary_val = f"{tool_name} -> target={raw_val} | workflow: {cmd}"[:260]
        raw_out = (
            f"Tool: {tool_name} [{category} • {source}]{caveat}\n"
            f"Target ({entity_type}): {raw_val}\n"
            f"Purpose: {purpose}.\n"
            f"Action / Invocation: {cmd}"
        )
        details = f"{tool_name} ({category}{caveat}): {purpose}. Action: {cmd}."
        return {
            "status": "success",
            "raw_output": raw_out,
            "findings": [
                {
                    "finding_type": ftype,
                    "finding_value": summary_val,
                    "confidence": 0.72,
                    "details": details[:280],
                }
            ],
        }

    return _runner


def strict_identity_match(query: str, candidate: str) -> bool:
    """Prevent initial+surname queries (e.g. m.nowak) from matching swapped first names (e.g. tom.nowak)."""
    ql = (query or "").strip().lstrip("@").lower()
    cl = (candidate or "").strip().lstrip("@").lower()
    if not ql or not cl:
        return False
    if ql == cl:
        return True
    q_parts = [p for p in re.split(r"[._\-\s]+", ql) if p]
    c_parts = [p for p in re.split(r"[._\-\s]+", cl) if p]
    if not q_parts or not c_parts:
        return False
    # Strict initial + surname enforcement: first token of candidate must match initial, surname must match
    if len(q_parts) == 2 and len(q_parts[0]) == 1 and len(q_parts[1]) >= 2:
        init_ch, surname = q_parts[0], q_parts[1]
        return len(c_parts) >= 2 and c_parts[0].startswith(init_ch) and c_parts[1] == surname
    if len(q_parts) >= 2:
        return all(qp in c_parts for qp in q_parts) and c_parts[0].startswith(q_parts[0][0])
    return c_parts[0] == ql or ql in c_parts


def check_solar_visual_sanity(elev_deg: float, visual_clue: str) -> dict[str, Any]:
    """Verify calculated solar elevation aligns with lighting/shadow cues in visual_clue."""
    vc = (visual_clue or "").lower()
    if not vc:
        return {"sane": True, "expected_band": "", "reason": ""}
    if any(k in vc for k in ("twilight", "dusk", "dawn", "astronomical", "nautical")):
        if elev_deg > 6.0 or elev_deg < -22.0:
            return {
                "sane": False,
                "expected_band": "-18° to 0° (twilight/dusk/dawn)",
                "reason": f"Visual clue describes twilight/dusk/dawn (-18° to 0°), but calculated solar elevation is {elev_deg}° — downgraded as geocode/time mismatch.",
            }
        return {"sane": True, "expected_band": "-18° to 0°", "reason": "Solar elevation matches twilight/dusk/dawn band."}
    if any(k in vc for k in ("sunset", "sunrise", "low sun", "golden hour", "long shadow", "long shadows")):
        if elev_deg > 22.0 or elev_deg < -3.0:
            return {
                "sane": False,
                "expected_band": "0° to 15° (low sun / sunrise / sunset)",
                "reason": f"Visual clue describes sunrise/sunset/low sun (0° to 15°), but calculated solar elevation is {elev_deg}° — downgraded as geocode/time mismatch.",
            }
        return {"sane": True, "expected_band": "0° to 15°", "reason": "Solar elevation matches low-sun / long-shadow lighting."}
    if any(k in vc for k in ("polar night", "polar darkness", "total darkness", "24-hour night")):
        if elev_deg >= 0.0:
            return {
                "sane": False,
                "expected_band": "< 0° (polar night / sun below horizon)",
                "reason": f"Visual clue describes polar night / darkness (< 0°), but calculated solar elevation is {elev_deg}° — downgraded as geocode/date mismatch.",
            }
        return {"sane": True, "expected_band": "< 0° (polar night)", "reason": "Solar elevation confirms sun below horizon."}
    if any(k in vc for k in ("high sun", "midday", "noon shadow", "overhead", "zenith", "tropical sun", "solar noon")):
        if elev_deg < 18.0:
            return {
                "sane": False,
                "expected_band": ">= 18° (midday/high sun)",
                "reason": f"Visual clue describes high midday sun, but calculated solar elevation is {elev_deg}°.",
            }
        return {"sane": True, "expected_band": ">= 18°", "reason": "Solar elevation matches high midday sun."}
    return {"sane": True, "expected_band": "", "reason": ""}
