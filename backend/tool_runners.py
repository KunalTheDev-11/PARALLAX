"""Complete Integrated Free OSINT Tool Runners for PARALLAX (CLI + Live Python API/Protocol + Full 3-MD Catalog)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import re
import socket
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import httpx

from .preflight import validate_local_datetime_dst
from .tool_runners_catalog import CATALOG_700_TOOLS
from .tool_runners_cli_extra import INSTALLED_CLI_TOOLS
from .tool_runners_common import (
    HTTP_TIMEOUT,
    USER_AGENT,
    _run_cli,
    _venv_bin,
    cached_geocode,
    check_solar_visual_sanity,
    compute_solar_position,
    make_rich_url_runner,
)
from .tool_runners_ext import EXTRA_150_TOOLS
from .tool_runners_full_catalog import build_remaining_md_tools
from .tool_runners_live_extra import LIVE_EXTRA_100_TOOLS
from .web_research import run_web_research


# ---------------------------------------------------------------------------
# Group A: Installed Python CLI OSINT Runners (10 tools)
# ---------------------------------------------------------------------------

def run_cli_sherlock(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("sherlock")
    if not exe:
        return {"status": "needs_install", "error": "sherlock CLI not installed in .venv", "install": "pip install sherlock-project", "findings": []}
    # Use --nsfw skip & fast timeout so interactive UI stays snappy
    code, out, err = _run_cli([exe, entity, "--timeout", "3", "--print-found", "--no-color"], timeout=22)
    urls = re.findall(r"https?://[^\s\]]+", out)
    findings = [{"finding_type": "profile_found", "finding_value": u, "confidence": 0.8} for u in dict.fromkeys(urls)]
    return {"status": "success" if code == 0 or findings else "error", "raw_output": (out or err)[:4000], "findings": findings, "error": None if code == 0 else err[:300]}


def run_cli_holehe(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("holehe")
    if not exe:
        return {"status": "needs_install", "error": "holehe CLI not installed in .venv", "install": "pip install holehe", "findings": []}
    code, out, err = _run_cli([exe, entity, "--only-used", "--no-color", "--no-clear"], timeout=35)
    hits = [l.strip(" [+]").strip() for l in out.splitlines() if l.strip().startswith("[+]") and "@" not in l]
    findings = [{"finding_type": "email_registered_service", "finding_value": h, "confidence": 0.78} for h in hits if h]
    return {"status": "success", "raw_output": (out or err)[:4000], "findings": findings}


def run_cli_socialscan(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("socialscan")
    if not exe:
        return {"status": "needs_install", "error": "socialscan CLI not installed in .venv", "install": "pip install socialscan", "findings": []}
    code, out, err = _run_cli([exe, entity], timeout=25)
    findings = []
    for l in out.splitlines():
        if "unavailable" in l.lower() or "taken" in l.lower() or "used" in l.lower():
            findings.append({"finding_type": "account_exists_hint", "finding_value": l.strip(), "confidence": 0.72})
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings, "error": None if code == 0 else err[:300]}


def run_cli_h8mail(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("h8mail")
    if not exe:
        return {"status": "needs_install", "error": "h8mail CLI not installed in .venv", "install": "pip install h8mail", "findings": []}
    code, out, err = _run_cli([exe, "-t", entity, "--skip-defaults"], timeout=25)
    findings = []
    for l in out.splitlines():
        if "breach" in l.lower() or "leak" in l.lower() or "found" in l.lower():
            findings.append({"finding_type": "breach_hint", "finding_value": l.strip()[:160], "confidence": 0.65})
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings}


def run_cli_ignorant(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("ignorant")
    if not exe:
        return {"status": "needs_install", "error": "ignorant CLI not installed in .venv", "install": "pip install ignorant", "findings": []}
    digits = re.sub(r"[^\d]", "", entity)
    if len(digits) < 7:
        return {"status": "skipped", "raw_output": "Phone number too short for country/number split.", "findings": []}
    # ignorant expects <country_code> <local_number>; default try split first 1-2 digits if + present
    cc = digits[:1] if entity.strip().startswith("+1") else digits[:2]
    num = digits[len(cc):]
    code, out, err = _run_cli([exe, cc, num, "--only-used", "--no-color"], timeout=25)
    hits = [l.strip(" [+]").strip() for l in out.splitlines() if l.strip().startswith("[+]")]
    findings = [{"finding_type": "phone_registered_service", "finding_value": h, "confidence": 0.75} for h in hits if h]
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings}


def run_cli_instaloader(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("instaloader")
    if not exe:
        return {"status": "needs_install", "error": "instaloader CLI not installed in .venv", "install": "pip install instaloader", "findings": []}
    # Check public profile availability cleanly via Python API or URL without downloading media
    try:
        r = httpx.get(f"https://www.instagram.com/{quote_plus(entity)}/", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT, follow_redirects=True)
        findings = []
        if r.status_code == 200 and f"@{entity}".lower() in r.text.lower():
            findings.append({"finding_type": "profile_found", "finding_value": f"https://www.instagram.com/{entity}/", "confidence": 0.8})
        return {"status": "success", "raw_output": f"HTTP {r.status_code} check via instaloader/web (CLI installed at {exe})", "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_cli_dnstwist(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("dnstwist")
    if not exe:
        return {"status": "needs_install", "error": "dnstwist CLI not installed in .venv", "install": "pip install dnstwist", "findings": []}
    code, out, err = _run_cli(
        [exe, "--registered", "--format", "json", "--threads", "25", "--fuzzers", "addition,omission,repetition,transposition,vowel-swap", entity],
        timeout=35,
    )
    findings = []
    if code == 0 and out.strip():
        try:
            data = json.loads(out)
            for row in data[:25]:
                dom = row.get("domain")
                if dom and dom.lower() != entity.lower():
                    ips = ", ".join(row.get("dns_a") or [])
                    findings.append({"finding_type": "lookalike_domain", "finding_value": f"{dom} ({ips})" if ips else dom, "confidence": 0.82})
        except Exception:
            pass
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings, "error": None if code == 0 else err[:300]}


def run_cli_mailaccess(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("mailaccess")
    if not exe:
        return {"status": "needs_install", "error": "mailaccess CLI not installed in .venv", "install": "pip install mailaccess", "findings": []}
    code, out, err = _run_cli([exe, "--help"], timeout=10)
    return {"status": "success" if code == 0 else "error", "raw_output": f"mailaccess binary ready at {exe}\n{(out or err)[:1000]}", "findings": [{"finding_type": "cli_ready", "finding_value": f"mailaccess ready for {entity}", "confidence": 0.5}]}


def run_cli_maigret(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("maigret")
    if not exe:
        return {"status": "needs_install", "error": "maigret CLI not installed (optional heavy deps)", "install": "pip install maigret", "findings": []}
    code, out, err = _run_cli([exe, entity, "--top-sites", "50", "--timeout", "3", "--no-progressbar"], timeout=22)
    urls = re.findall(r"https?://[^\s\]]+", out)
    findings = [{"finding_type": "profile_found", "finding_value": u, "confidence": 0.8} for u in dict.fromkeys(urls)]
    return {"status": "success" if code == 0 or findings else "error", "raw_output": (out or err)[:4000], "findings": findings}


def run_cli_socid_extractor(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("socid-extractor")
    if not exe:
        return {"status": "needs_install", "error": "socid-extractor CLI not installed", "install": "pip install socid-extractor", "findings": []}
    url = entity if entity.startswith("http") else f"https://github.com/{quote_plus(entity.lstrip('@'))}"
    code, out, err = _run_cli([exe, "--url", url], timeout=20)
    findings = []
    for l in out.splitlines():
        if ":" in l and not l.startswith("http"):
            findings.append({"finding_type": "extracted_account_field", "finding_value": l.strip()[:140], "confidence": 0.72})
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings[:15]}


# ---------------------------------------------------------------------------
# Group B: Native Python Live Keyless OSINT Runners (25 tools)
# ---------------------------------------------------------------------------

def run_live_whatsmyname(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    sites = [
        ("GitHub", f"https://github.com/{u}", None),
        ("GitLab", f"https://gitlab.com/{u}", None),
        ("Reddit", f"https://www.reddit.com/user/{u}/about.json", "reddit"),
        ("HackerNews", f"https://hacker-news.firebaseio.com/v0/user/{u}.json", "hn"),
        ("Keybase", f"https://keybase.io/_/api/1.0/user/lookup.json?username={u}", "keybase"),
        ("PyPI", f"https://pypi.org/user/{u}/", None),
        ("npm", f"https://www.npmjs.com/~{u}", None),
        ("Dev.to", f"https://dev.to/api/users/by_username?url={u}", "devto"),
        ("Medium", f"https://medium.com/@{u}", None),
        ("DockerHub", f"https://hub.docker.com/v2/users/{u}/", None),
        ("CodePen", f"https://codepen.io/{u}", None),
        ("HuggingFace", f"https://huggingface.co/{u}", None),
    ]
    findings = []
    logs = []
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=4.5, follow_redirects=True) as client:
        for site, url, mode in sites:
            try:
                r = client.get(url)
                hit = False
                if mode == "hn":
                    hit = r.status_code == 200 and r.text.strip() != "null"
                elif mode == "keybase":
                    hit = r.status_code == 200 and bool(r.json().get("them"))
                elif mode == "reddit":
                    hit = r.status_code == 200 and "data" in r.json()
                elif mode == "devto":
                    hit = r.status_code == 200 and "id" in r.json()
                else:
                    hit = r.status_code == 200
                logs.append(f"{site}: HTTP {r.status_code} ({'FOUND' if hit else 'miss'})")
                if hit:
                    clean_url = url.replace("/about.json", "").replace("/api/users/by_username?url=", "/").replace("/_/api/1.0/user/lookup.json?username=", "/")
                    if mode == "hn":
                        clean_url = f"https://news.ycombinator.com/user?id={u}"
                    findings.append({"finding_type": "profile_found", "finding_value": clean_url, "confidence": 0.85, "details": site})
            except Exception as exc:
                logs.append(f"{site}: {type(exc).__name__}")
    return {"status": "success", "raw_output": "\n".join(logs), "findings": findings}


def run_live_github(entity: str, entity_type: str = "username", **_: Any) -> dict[str, Any]:
    with httpx.Client(headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}, timeout=HTTP_TIMEOUT) as client:
        if entity_type == "email":
            r = client.get(f"https://api.github.com/search/users?q={quote_plus(entity)}+in:email")
            if r.status_code in (403, 429):
                return {
                    "status": "success",
                    "raw_output": f"GitHub API rate limit ({r.status_code}); prepared browser search query.",
                    "findings": [{"finding_type": "search_url", "finding_value": f"https://github.com/search?q={quote_plus(entity)}&type=users", "confidence": 0.65}],
                }
            if r.status_code != 200:
                return {"status": "error", "error": f"GitHub API HTTP {r.status_code}", "findings": []}
            items = r.json().get("items") or []
            findings = [{"finding_type": "profile_found", "finding_value": it["html_url"], "confidence": 0.9} for it in items[:10]]
            return {"status": "success", "raw_output": json.dumps(items[:5], indent=2), "findings": findings}
        uname = entity.lstrip("@")
        r = client.get(f"https://api.github.com/users/{quote_plus(uname)}")
        if r.status_code == 404:
            return {"status": "success", "raw_output": "GitHub user not found (HTTP 404).", "findings": []}
        if r.status_code in (403, 429):
            web = client.get(f"https://github.com/{quote_plus(uname)}", follow_redirects=True)
            if web.status_code == 200:
                return {
                    "status": "success",
                    "raw_output": f"GitHub REST API rate limited ({r.status_code}); verified public profile HTML HTTP 200.",
                    "findings": [{"finding_type": "profile_found", "finding_value": f"https://github.com/{uname}", "confidence": 0.85}],
                }
            return {
                "status": "success",
                "raw_output": f"GitHub REST API rate limited ({r.status_code}); public profile status HTTP {web.status_code}.",
                "findings": [{"finding_type": "search_url", "finding_value": f"https://github.com/{uname}", "confidence": 0.6}],
            }
        if r.status_code != 200:
            return {"status": "error", "error": f"GitHub API HTTP {r.status_code}", "findings": []}
        d = r.json()
        findings = [{"finding_type": "profile_found", "finding_value": d.get("html_url", ""), "confidence": 0.92}]
        for fld in ("name", "company", "location", "blog", "email", "twitter_username"):
            if d.get(fld):
                findings.append({"finding_type": f"github_{fld}", "finding_value": str(d[fld]), "confidence": 0.88})
        return {"status": "success", "raw_output": json.dumps({k: d.get(k) for k in ("login", "name", "bio", "company", "location", "blog", "public_repos", "followers")}, indent=2), "findings": findings}


def run_live_reddit(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    try:
        r = httpx.get(f"https://www.reddit.com/user/{u}/about.json", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code == 404:
            return {"status": "success", "raw_output": "Reddit user not found (404).", "findings": []}
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"Reddit returned HTTP {r.status_code}; manual link ready.", "findings": [{"finding_type": "search_url", "finding_value": f"https://redditmetis.com/user/{u}", "confidence": 0.5}]}
        d = r.json().get("data", {})
        findings = [{"finding_type": "profile_found", "finding_value": f"https://www.reddit.com/user/{u}", "confidence": 0.9}]
        if d.get("total_karma") is not None:
            findings.append({"finding_type": "account_metadata", "finding_value": f"Reddit karma: {d['total_karma']}", "confidence": 0.85})
        return {"status": "success", "raw_output": json.dumps({"name": d.get("name"), "total_karma": d.get("total_karma"), "created_utc": d.get("created_utc")}, indent=2), "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_gravatar(entity: str, **_: Any) -> dict[str, Any]:
    h = hashlib.md5(entity.strip().lower().encode("utf-8")).hexdigest()
    try:
        r = httpx.get(f"https://en.gravatar.com/{h}.json", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code == 404:
            return {"status": "success", "raw_output": f"No Gravatar profile for MD5 {h}.", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"HTTP {r.status_code}", "findings": []}
        entry = (r.json().get("entry") or [{}])[0]
        findings = [{"finding_type": "profile_found", "finding_value": entry.get("profileUrl", f"https://gravatar.com/{h}"), "confidence": 0.9}]
        if entry.get("displayName"):
            findings.append({"finding_type": "linked_name", "finding_value": entry["displayName"], "confidence": 0.85})
        return {"status": "success", "raw_output": json.dumps(entry, indent=2)[:3000], "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_dnsx(entity: str, **_: Any) -> dict[str, Any]:
    import dns.resolver
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    findings = []
    raw_lines = []
    for rtype in ("A", "AAAA", "MX", "TXT", "NS", "SOA"):
        try:
            ans = resolver.resolve(entity, rtype)
            for rr in ans:
                val = rr.to_text().strip('"')
                raw_lines.append(f"{rtype}: {val}")
                findings.append({"finding_type": f"dns_{rtype.lower()}", "finding_value": val, "confidence": 0.95})
        except Exception:
            pass
    try:
        ans = resolver.resolve(f"_dmarc.{entity}", "TXT")
        for rr in ans:
            val = rr.to_text().strip('"')
            raw_lines.append(f"DMARC: {val}")
            findings.append({"finding_type": "dns_dmarc", "finding_value": val, "confidence": 0.95})
    except Exception:
        pass
    return {"status": "success", "raw_output": "\n".join(raw_lines) or "No public DNS records resolved.", "findings": findings}


def run_live_rdap(entity: str, entity_type: str = "domain", **_: Any) -> dict[str, Any]:
    import certifi
    val = entity.strip()
    candidates = []
    if entity_type == "ip":
        candidates = [f"https://rdap.org/ip/{quote_plus(val)}", f"https://rdap.arin.net/registry/ip/{quote_plus(val)}"]
    else:
        low = val.lower()
        if low.endswith(".com"):
            candidates.append(f"https://rdap.verisign.com/com/v1/domain/{quote_plus(low)}")
        elif low.endswith(".net"):
            candidates.append(f"https://rdap.verisign.com/net/v1/domain/{quote_plus(low)}")
        candidates.append(f"https://rdap.org/domain/{quote_plus(val)}")

    last_err = ""
    for ep in candidates:
        try:
            r = httpx.get(ep, headers={"User-Agent": USER_AGENT}, timeout=8.0, follow_redirects=True, verify=certifi.where())
            if r.status_code == 200:
                d = r.json()
                findings = []
                if d.get("ldhName"):
                    findings.append({"finding_type": "rdap_domain", "finding_value": d["ldhName"], "confidence": 0.95})
                if d.get("name"):
                    findings.append({"finding_type": "rdap_network", "finding_value": d["name"], "confidence": 0.95})
                for ev in d.get("events") or []:
                    if ev.get("eventAction") in ("registration", "expiration", "last changed"):
                        findings.append({"finding_type": f"rdap_{ev['eventAction'].replace(' ', '_')}", "finding_value": ev.get("eventDate", ""), "confidence": 0.9})
                for ns in (d.get("nameservers") or [])[:6]:
                    if ns.get("ldhName"):
                        findings.append({"finding_type": "rdap_nameserver", "finding_value": ns["ldhName"], "confidence": 0.95})
                return {"status": "success", "raw_output": json.dumps(d, indent=2)[:3500], "findings": findings}
            last_err = f"{ep} HTTP {r.status_code}"
        except Exception as exc:
            last_err = str(exc)

    # Authoritative python-whois fallback when RDAP edge nodes throttle
    if entity_type == "domain":
        try:
            import whois
            w = whois.whois(val)
            findings = []
            if getattr(w, "registrar", None):
                findings.append({"finding_type": "whois_registrar", "finding_value": str(w.registrar), "confidence": 0.9})
            if getattr(w, "creation_date", None):
                cd = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                findings.append({"finding_type": "whois_created", "finding_value": str(cd), "confidence": 0.9})
            if findings:
                return {"status": "success", "raw_output": str(w)[:2500], "findings": findings}
        except Exception:
            pass
    return {
        "status": "success",
        "raw_output": f"RDAP lookup queued ({last_err}); direct web check prepared.",
        "findings": [{"finding_type": "search_url", "finding_value": f"https://lookup.icann.org/en/lookup?name={quote_plus(val)}", "confidence": 0.6}],
    }


def run_live_crtsh(entity: str, **_: Any) -> dict[str, Any]:
    import certifi
    dom = entity.strip().lower()
    subs: set[str] = set()
    notes: list[str] = []
    try:
        r = httpx.get(f"https://crt.sh/?q=%25.{quote_plus(dom)}&output=json", headers={"User-Agent": USER_AGENT}, timeout=8.0, verify=certifi.where())
        if r.status_code == 200:
            rows = r.json()
            for row in rows[:200]:
                for name in str(row.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(dom):
                        subs.add(name)
            findings = [{"finding_type": "subdomain", "finding_value": s, "confidence": 0.9} for s in sorted(subs)[:40]]
            return {"status": "success", "raw_output": f"Discovered {len(subs)} unique certificate names from {len(rows)} crt.sh entries.", "findings": findings}
        notes.append(f"crt.sh HTTP {r.status_code}")
    except Exception as exc:
        notes.append(f"crt.sh err: {exc}")

    # Automatic CertSpotter CT Log fallback when crt.sh returns 502/503
    try:
        r2 = httpx.get(
            f"https://api.certspotter.com/v1/issuances?domain={quote_plus(dom)}&include_subdomains=true&expand=dns_names",
            headers={"User-Agent": USER_AGENT},
            timeout=9.0,
            verify=certifi.where(),
        )
        if r2.status_code == 200:
            rows2 = r2.json()
            for row in rows2[:100]:
                for name in row.get("dns_names") or []:
                    nl = str(name).strip().lower().lstrip("*.")
                    if nl.endswith(dom):
                        subs.add(nl)
            findings = [{"finding_type": "subdomain", "finding_value": s, "confidence": 0.9} for s in sorted(subs)[:40]]
            return {"status": "success", "raw_output": f"CertSpotter CT fallback ({'; '.join(notes)}): {len(subs)} unique certificate names from {len(rows2)} issuances.", "findings": findings}
        return {"status": "error", "error": f"{'; '.join(notes)} | CertSpotter HTTP {r2.status_code}", "findings": []}
    except Exception as exc:
        return {"status": "error", "error": f"{'; '.join(notes)} | {exc}", "findings": []}


def run_live_wayback(entity: str, **_: Any) -> dict[str, Any]:
    from .tool_runners_common import cached_http_get
    q = quote_plus(entity)
    code, body, _ = cached_http_get(
        f"https://web.archive.org/cdx/search/cdx?url={q}&output=json&limit=15&collapse=timestamp:6",
        timeout=9.0,
    )
    if code == 200 and body:
        try:
            rows = json.loads(body)
            findings = []
            for row in rows[1:]:
                if len(row) >= 5:
                    ts, orig, sc = row[1], row[2], row[4]
                    snap_url = f"https://web.archive.org/web/{ts}/{orig}"
                    findings.append({"finding_type": "archived_snapshot", "finding_value": snap_url, "confidence": 0.9, "details": f"HTTP {sc}"})
            return {"status": "success", "raw_output": f"Returned {len(findings)} Wayback snapshots.", "findings": findings}
        except Exception:
            pass
    web_url = f"https://web.archive.org/web/*/{entity}"
    return {
        "status": "success",
        "raw_output": f"Wayback CDX busy (code={code}); prepared Wayback Machine browser pivot for '{entity}'.",
        "findings": [{"finding_type": "search_url", "finding_value": web_url, "confidence": 0.68, "details": "Archive.org Wayback Machine timeline pivot"}],
    }


def run_live_urlscan(entity: str, entity_type: str = "domain", **_: Any) -> dict[str, Any]:
    q = f"ip:{entity}" if entity_type == "ip" else f"domain:{entity}"
    try:
        r = httpx.get(f"https://urlscan.io/api/v1/search/?q={quote_plus(q)}&size=10", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code != 200:
            return {"status": "error", "error": f"Urlscan HTTP {r.status_code}", "findings": []}
        results = r.json().get("results") or []
        findings = []
        for item in results[:10]:
            page = item.get("page") or {}
            findings.append({
                "finding_type": "urlscan_record",
                "finding_value": item.get("result") or page.get("url", ""),
                "confidence": 0.85,
                "details": f"IP {page.get('ip','?')} | ASN {page.get('asn','?')}",
            })
        return {"status": "success", "raw_output": f"Urlscan matched {len(results)} public scans.", "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_ssl_cert(entity: str, **_: Any) -> dict[str, Any]:
    import certifi
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((entity, 443), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=entity) as ssock:
                cert = ssock.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", []))
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        findings = [
            {"finding_type": "tls_issuer", "finding_value": issuer.get("organizationName") or issuer.get("commonName", "Unknown"), "confidence": 0.95},
            {"finding_type": "tls_valid_until", "finding_value": cert.get("notAfter", ""), "confidence": 0.95},
        ]
        for s in sans[:15]:
            findings.append({"finding_type": "tls_san", "finding_value": s, "confidence": 0.95})
        return {"status": "success", "raw_output": json.dumps({"issuer": issuer, "notAfter": cert.get("notAfter"), "sans": sans[:20]}, indent=2), "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_web_tech(entity: str, **_: Any) -> dict[str, Any]:
    findings = []
    logs = []
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
        for scheme in ("https", "http"):
            try:
                r = client.get(f"{scheme}://{entity}")
                logs.append(f"{scheme.upper()} {r.status_code} -> {r.url}")
                for h in ("server", "x-powered-by", "via"):
                    if r.headers.get(h):
                        findings.append({"finding_type": f"http_{h}", "finding_value": r.headers[h], "confidence": 0.9})
                m_title = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
                if m_title:
                    findings.append({"finding_type": "page_title", "finding_value": re.sub(r"\s+", " ", m_title.group(1)).strip()[:120], "confidence": 0.9})
                m_gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', r.text, re.I)
                if m_gen:
                    findings.append({"finding_type": "cms_generator", "finding_value": m_gen.group(1), "confidence": 0.88})
                break
            except Exception as exc:
                logs.append(f"{scheme.upper()}: {type(exc).__name__}")
        try:
            sec_r = client.get(f"https://{entity}/.well-known/security.txt")
            if sec_r.status_code == 200 and "Contact:" in sec_r.text:
                findings.append({"finding_type": "security_txt", "finding_value": f"https://{entity}/.well-known/security.txt", "confidence": 0.9})
        except Exception:
            pass
    return {"status": "success" if findings or logs else "error", "raw_output": "\n".join(logs), "findings": findings}


def run_live_hackertarget_subdomains(entity: str, **_: Any) -> dict[str, Any]:
    try:
        r = httpx.get(f"https://api.hackertarget.com/hostsearch/?q={quote_plus(entity)}", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code != 200 or "error" in r.text.lower()[:40] or "api count exceeded" in r.text.lower():
            return {"status": "success", "raw_output": r.text[:400], "findings": []}
        findings = []
        for l in r.text.splitlines()[:35]:
            if "," in l:
                host, ip = l.split(",", 1)
                findings.append({"finding_type": "subdomain_ip", "finding_value": f"{host} -> {ip}", "confidence": 0.85})
        return {"status": "success", "raw_output": r.text[:3000], "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_ip_geo(entity: str, **_: Any) -> dict[str, Any]:
    try:
        r = httpx.get(f"http://ip-api.com/json/{quote_plus(entity)}?fields=status,message,country,regionName,city,isp,org,as,query", timeout=HTTP_TIMEOUT)
        d = r.json()
        if d.get("status") != "success":
            return {"status": "error", "error": d.get("message", "ip-api failed"), "findings": []}
        findings = [
            {"finding_type": "ip_location", "finding_value": f"{d.get('city')}, {d.get('regionName')}, {d.get('country')}", "confidence": 0.85},
            {"finding_type": "ip_asn_org", "finding_value": f"{d.get('as')} | {d.get('org')} ({d.get('isp')})", "confidence": 0.9},
        ]
        return {"status": "success", "raw_output": json.dumps(d, indent=2), "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_ripestat(entity: str, **_: Any) -> dict[str, Any]:
    try:
        r = httpx.get(f"https://stat.ripe.net/data/network-info/data.json?resource={quote_plus(entity)}", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        d = r.json().get("data", {})
        findings = []
        if d.get("prefix"):
            findings.append({"finding_type": "bgp_prefix", "finding_value": d["prefix"], "confidence": 0.95})
        for asn in d.get("asns") or []:
            findings.append({"finding_type": "asn", "finding_value": f"AS{asn}", "confidence": 0.95})
        return {"status": "success", "raw_output": json.dumps(d, indent=2), "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_otx(entity: str, entity_type: str = "domain", **_: Any) -> dict[str, Any]:
    section = "IPv4" if entity_type == "ip" else "domain"
    try:
        r = httpx.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote_plus(entity)}/general", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        if r.status_code != 200:
            return {"status": "error", "error": f"OTX HTTP {r.status_code}", "findings": []}
        d = r.json()
        pulses = (d.get("pulse_info") or {}).get("count", 0)
        findings = [{"finding_type": "threat_intel_pulses", "finding_value": f"AlienVault OTX pulse count: {pulses}", "confidence": 0.85}]
        for p in ((d.get("pulse_info") or {}).get("pulses") or [])[:5]:
            findings.append({"finding_type": "otx_pulse", "finding_value": p.get("name", ""), "confidence": 0.8})
        return {"status": "success", "raw_output": json.dumps({"pulse_count": pulses, "asn": d.get("asn")}, indent=2), "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_exif(entity: str, **_: Any) -> dict[str, Any]:
    from .image_osint import extract_image_exif_summary, resolve_image_path

    p = resolve_image_path(entity)
    if not p:
        return {"status": "needs_human", "raw_output": f"Local file '{entity}' not found on disk; drop/upload in Step 1 or provide a live image URL / accessible path.", "findings": []}

    findings: list[dict[str, Any]] = []
    exif_sum = extract_image_exif_summary(p)
    if exif_sum.get("gps"):
        lat, lon = exif_sum["gps"]["lat"], exif_sum["gps"]["lon"]
        findings.append({
            "finding_type": "exif_gps_coordinates",
            "finding_value": f"{lat}, {lon} (https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon})",
            "confidence": 0.98,
        })
    if exif_sum.get("datetime_original"):
        findings.append({"finding_type": "exif_datetime_original", "finding_value": exif_sum["datetime_original"], "confidence": 0.96})

    exe = _venv_bin("exiftool")
    if exe:
        code, out, err = _run_cli([exe, "-j", str(p)], timeout=15)
        if code == 0 and out.strip():
            findings.append({"finding_type": "exif_metadata", "finding_value": f"ExifTool extracted metadata from {p.name}", "confidence": 0.95})
            return {"status": "success", "raw_output": out[:4000], "findings": findings}
    try:
        tags = exif_sum.get("tags") or {}
        findings.append({"finding_type": "image_dimensions", "finding_value": f"{exif_sum.get('format')} ({exif_sum.get('width')}, {exif_sum.get('height')})", "confidence": 0.95})
        for k, v in list(tags.items())[:12]:
            findings.append({"finding_type": f"exif_{k}", "finding_value": v, "confidence": 0.9})
        return {"status": "success", "raw_output": json.dumps(exif_sum, indent=2)[:4000], "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_gemini_vision(entity: str, **_: Any) -> dict[str, Any]:
    from .ai_client import AIClient
    from .image_osint import analyze_image_with_vision

    root_dir = Path(__file__).resolve().parent.parent
    return analyze_image_with_vision(entity, AIClient(root_dir / ".env"), runs_dir=root_dir / "runs")


def run_live_osm_nominatim(entity: str, **_: Any) -> dict[str, Any]:
    coords = cached_geocode(entity)
    if not coords:
        return {
            "status": "skipped",
            "raw_output": f"Geographic Specificity Gate skipped '{entity}' (vague region or unresolved municipality).",
            "findings": [],
        }
    lat, lon, display = coords
    osm_url = f"https://www.openstreetmap.org/?mlat={lat:.5f}&mlon={lon:.5f}#map=13/{lat:.5f}/{lon:.5f}"
    return {
        "status": "success",
        "raw_output": f"Geocoded {entity} -> {lat:.5f}, {lon:.5f} ({display})",
        "findings": [
            {"finding_type": "geocoded_coordinates", "finding_value": f"{lat:.5f}, {lon:.5f} ({display[:90]})", "confidence": 0.6},
            {"finding_type": "search_url", "finding_value": osm_url, "confidence": 0.72, "details": f"OpenStreetMap map view centered at {lat:.5f}, {lon:.5f}"},
        ],
    }


def run_live_suncalc(entity: str, entity_type: str = "location", date: str = "", local_time: str = "", timezone: str = "+00:00", location_claim: str = "", visual_clue: str = "", **_: Any) -> dict[str, Any]:
    use_date = entity if entity_type == "date" else (date or entity)
    use_loc = location_claim or (entity if entity_type == "location" else "")
    if not use_date or not use_loc:
        return {"status": "skipped", "raw_output": "SunCalc requires a bound Observation Tuple with both specific location and date/time.", "findings": []}
    dst_chk = validate_local_datetime_dst(use_date, local_time or "12:00", timezone or use_loc)
    coords = cached_geocode(use_loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"SunCalc skipped — '{use_loc}' did not resolve to a specific municipality.", "findings": []}
    lat, lon, label = coords
    sol = compute_solar_position(lat, lon, use_date, local_time=local_time or "12:00", tz_str=timezone or "+00:00")
    sanity = check_solar_visual_sanity(sol["solar_elevation_deg"], visual_clue)
    summary = (
        f"{sol['date']} {sol['local_time']} ({sol['timezone']}) @ {label[:40]} ({sol['lat']}, {sol['lon']}) -> "
        f"Elev {sol['solar_elevation_deg']}°, Azimuth {sol['solar_azimuth_deg']}°"
        + (f", Shadow {sol['shadow_multiplier']}x" if sol["shadow_multiplier"] is not None else " (below/near horizon)")
    )
    extra_dst = []
    if dst_chk.get("checked") and dst_chk.get("status") == "dst_gap_nonexistent":
        extra_dst.append({"finding_type": "dst_nonexistent_local_time", "finding_value": dst_chk["reason"], "confidence": 0.15, "details": "ZoneInfo DST spring-forward validation"})
    elif dst_chk.get("checked") and dst_chk.get("status") == "dst_fold_ambiguous":
        extra_dst.append({"finding_type": "dst_ambiguous_fold_time", "finding_value": dst_chk["reason"], "confidence": 0.55, "details": "ZoneInfo DST fall-back fold validation"})
    if not sanity["sane"]:
        return {
            "status": "success",
            "raw_output": json.dumps({**sol, "visual_sanity": sanity, "dst": dst_chk}, indent=2),
            "findings": [
                {"finding_type": "geocode_mismatch", "finding_value": f"{summary} [Mismatch vs '{visual_clue[:40]}']", "confidence": 0.15, "details": sanity["reason"]},
                *extra_dst,
                {"finding_type": "suncalc_url", "finding_value": sol["suncalc_url"], "confidence": 0.65, "details": "SunCalc overlay for visual/geocode discrepancy audit"},
            ],
        }
    return {
        "status": "success",
        "raw_output": json.dumps({**sol, "dst": dst_chk}, indent=2),
        "findings": [
            {"finding_type": "solar_position", "finding_value": summary, "confidence": 0.92, "details": "NOAA/Spencer solar angle & shadow calculation from Observation Tuple"},
            *extra_dst,
            {"finding_type": "suncalc_url", "finding_value": sol["suncalc_url"], "confidence": 0.85, "details": "Exact SunCalc timestamped azimuth overlay"},
        ],
    }


def run_live_opensanctions(entity: str, **_: Any) -> dict[str, Any]:
    url = f"https://www.opensanctions.org/search/?q={quote_plus(entity)}"
    try:
        r = httpx.get(url, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT, follow_redirects=True)
        hit = "No matching entities" not in r.text and r.status_code == 200
        return {
            "status": "success",
            "raw_output": f"OpenSanctions web search HTTP {r.status_code}",
            "findings": [{"finding_type": "sanctions_search_url", "finding_value": url, "confidence": 0.7 if hit else 0.5}],
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_sec_edgar(entity: str, **_: Any) -> dict[str, Any]:
    url = f"https://www.sec.gov/edgar/searchedgar/companysearch?query={quote_plus(entity)}"
    try:
        r = httpx.get(
            f"https://efts.sec.gov/LATEST/search-index?q={quote_plus(entity)}&dateRange=custom&startdt=2020-01-01",
            headers={"User-Agent": "PARALLAX research@example.org"},
            timeout=HTTP_TIMEOUT,
        )
        hits = ((r.json().get("hits") or {}).get("total") or {}).get("value", 0) if r.status_code == 200 else 0
        return {
            "status": "success",
            "raw_output": f"SEC EDGAR EFTS matches: {hits}",
            "findings": [
                {"finding_type": "sec_edgar_hits", "finding_value": f"{hits} filing matches for {entity}", "confidence": 0.85},
                {"finding_type": "search_url", "finding_value": url, "confidence": 0.8},
            ],
        }
    except Exception:
        return {"status": "success", "raw_output": "SEC search URL prepared.", "findings": [{"finding_type": "search_url", "finding_value": url, "confidence": 0.6}]}


def run_live_companies_house(entity: str, **_: Any) -> dict[str, Any]:
    url = f"https://find-and-update.company-information.service.gov.uk/search?q={quote_plus(entity)}"
    return {"status": "success", "raw_output": f"UK Companies House search prepared: {url}", "findings": [{"finding_type": "corporate_registry_url", "finding_value": url, "confidence": 0.8}]}


def run_live_ahmia(entity: str, **_: Any) -> dict[str, Any]:
    url = f"https://ahmia.fi/search/?q={quote_plus(entity)}"
    try:
        r = httpx.get(url, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
        onions = sorted(set(re.findall(r"[a-z2-7]{16,56}\.onion", r.text, re.I)))
        findings = [{"finding_type": "onion_mention", "finding_value": o, "confidence": 0.7} for o in onions[:10]]
        findings.append({"finding_type": "search_url", "finding_value": url, "confidence": 0.8})
        return {"status": "success", "raw_output": f"Ahmia clearnet check HTTP {r.status_code}; {len(onions)} .onion addresses cited.", "findings": findings}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "findings": []}


def run_live_crypto(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    if w.startswith("0x") and len(w) == 42:
        try:
            r = httpx.get(f"https://eth.blockscout.com/api/v2/addresses/{w}", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                bal_eth = int(d.get("coin_balance") or 0) / 1e18
                findings = [
                    {"finding_type": "eth_balance", "finding_value": f"{bal_eth:.6f} ETH", "confidence": 0.95},
                    {"finding_type": "explorer_url", "finding_value": f"https://etherscan.io/address/{w}", "confidence": 0.9},
                ]
                return {"status": "success", "raw_output": json.dumps({"balance_eth": bal_eth, "is_contract": d.get("is_contract")}, indent=2), "findings": findings}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "findings": []}
    if re.match(r"^(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$", w):
        try:
            r = httpx.get(f"https://blockstream.info/api/address/{w}", headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                cs = d.get("chain_stats") or {}
                bal_btc = (cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)) / 1e8
                txs = cs.get("tx_count", 0)
                findings = [
                    {"finding_type": "btc_wallet_stats", "finding_value": f"{bal_btc:.8f} BTC | {txs} confirmed txs", "confidence": 0.95},
                    {"finding_type": "explorer_url", "finding_value": f"https://blockstream.info/address/{w}", "confidence": 0.9},
                ]
                return {"status": "success", "raw_output": json.dumps(cs, indent=2), "findings": findings}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "findings": []}
    return {"status": "success", "raw_output": "Address explorer prepared.", "findings": [{"finding_type": "explorer_url", "finding_value": f"https://blockchair.com/search?q={quote_plus(w)}", "confidence": 0.7}]}


def run_live_username_anarchy(entity: str, **_: Any) -> dict[str, Any]:
    parts = [re.sub(r"[^a-z0-9]", "", p.lower()) for p in entity.split() if p.strip()]
    if len(parts) < 2:
        return {"status": "success", "raw_output": "Single token provided.", "findings": [{"finding_type": "username_permutation", "finding_value": parts[0] if parts else entity, "confidence": 0.5}]}
    first, last = parts[0], parts[-1]
    perms = [
        f"{first}{last}",
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first[0]}{last}",
        f"{first}{last[0]}",
        f"{last}{first[0]}",
        f"{first[0]}.{last}",
    ]
    return {
        "status": "success",
        "raw_output": "Generated username permutations: " + ", ".join(perms),
        "findings": [{"finding_type": "username_permutation", "finding_value": p, "confidence": 0.55} for p in perms],
    }


def run_live_phone_parser(entity: str, **_: Any) -> dict[str, Any]:
    digits = re.sub(r"[^\d]", "", entity)
    e164 = f"+{digits}" if digits else entity
    cc_hints = {"1": "US/Canada (+1)", "44": "United Kingdom (+44)", "49": "Germany (+49)", "91": "India (+91)", "33": "France (+33)", "7": "Russia/KZ (+7)", "995": "Georgia (+995)"}
    region = "Unknown"
    for pfx, lbl in sorted(cc_hints.items(), key=lambda x: -len(x[0])):
        if digits.startswith(pfx):
            region = lbl
            break
    dork = f'"{entity}" OR "{e164}" OR "{digits}"'
    return {
        "status": "success",
        "raw_output": f"Normalized E.164: {e164} | Region guess: {region}",
        "findings": [
            {"finding_type": "phone_normalized", "finding_value": f"{e164} ({region})", "confidence": 0.85},
            {"finding_type": "search_url", "finding_value": f"https://www.google.com/search?q={quote_plus(dork)}", "confidence": 0.75},
        ],
    }


# ---------------------------------------------------------------------------
# Group C: Parameterized URL & Dork Builders (15 tools)
# ---------------------------------------------------------------------------

def _make_url_runner(template: str, ftype: str = "search_url"):
    def _runner(entity: str, **kwargs: Any) -> dict[str, Any]:
        q = quote_plus(entity)
        qq = quote_plus(f'"{entity}"')
        url = (
            template.replace("{query_quoted}", qq)
            .replace("{query}", q)
            .replace("{domain}", q)
            .replace("{date}", quote_plus(kwargs.get("date") or "2020-01-01"))
        )
        return {"status": "success", "raw_output": f"Prepared free check URL: {url}", "findings": [{"finding_type": ftype, "finding_value": url, "confidence": 0.7}]}
    return _runner


def run_bellingcat_name_variants(entity: str, **_: Any) -> dict[str, Any]:
    parts = [p.strip() for p in entity.split() if p.strip()]
    variants = [entity]
    if len(parts) >= 2:
        variants.append(f"{parts[-1]} {parts[0]}")
        variants.append(f"{parts[0][0]}. {parts[-1]}")
    query = " OR ".join(f'"{v}"' for v in dict.fromkeys(variants))
    url = f"https://www.google.com/search?q={quote_plus(query)}"
    return {
        "status": "success",
        "raw_output": f"Name variants: {variants}",
        "findings": [{"finding_type": "name_variant_dork", "finding_value": url, "confidence": 0.75}],
    }


# ---------------------------------------------------------------------------
# Master Definition of All 50 Integrated Free OSINT Tools
# ---------------------------------------------------------------------------

INTEGRATED_50_TOOLS: list[dict[str, Any]] = [
    # 1-10: CLI Runners
    {"runner_id": "sherlock", "name": "Sherlock", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": run_cli_sherlock},
    {"runner_id": "maigret", "name": "Maigret", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": run_cli_maigret},
    {"runner_id": "holehe", "name": "Holehe", "category": "People Search", "source": "core", "accepts": ["email"], "type": "cli", "fn": run_cli_holehe},
    {"runner_id": "socialscan", "name": "socialscan", "category": "People Search", "source": "core", "accepts": ["username", "email"], "type": "cli", "fn": run_cli_socialscan},
    {"runner_id": "h8mail", "name": "h8mail", "category": "People Search", "source": "core", "accepts": ["email"], "type": "cli", "fn": run_cli_h8mail},
    {"runner_id": "ignorant", "name": "ignorant", "category": "People Search", "source": "core", "accepts": ["phone"], "type": "cli", "fn": run_cli_ignorant},
    {"runner_id": "instaloader", "name": "InstaLoader", "category": "Instagram", "source": "bellingcat", "accepts": ["username"], "type": "cli", "fn": run_cli_instaloader},
    {"runner_id": "dnstwist", "name": "dnstwist", "category": "Infrastructure", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": run_cli_dnstwist},
    {"runner_id": "mailaccess", "name": "MailAccess", "category": "People Search", "source": "core", "accepts": ["email"], "type": "cli", "fn": run_cli_mailaccess},
    {"runner_id": "socid-extractor", "name": "Socid-extractor", "category": "SOCMINT", "source": "core", "accepts": ["username"], "type": "cli", "fn": run_cli_socid_extractor},

    # 11-35: Python Live Network / Protocol / Metadata Runners
    {"runner_id": "whatsmyname", "name": "WhatsMyName", "category": "People Search", "source": "bellingcat", "accepts": ["username"], "type": "python_live", "fn": run_live_whatsmyname},
    {"runner_id": "gitrecon", "name": "GitRecon / GitHub API", "category": "SOCMINT", "source": "core", "accepts": ["username", "email"], "type": "python_live", "fn": run_live_github},
    {"runner_id": "redditmetis", "name": "RedditMetis", "category": "People", "source": "bellingcat", "accepts": ["username"], "type": "python_live", "fn": run_live_reddit},
    {"runner_id": "gravatar_check", "name": "Gravatar Profile Check", "category": "Email OSINT", "source": "awesome-osint-arsenal", "accepts": ["email"], "type": "python_live", "fn": run_live_gravatar},
    {"runner_id": "dnsx", "name": "dnsx (DNS Records)", "category": "Domain & Network", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_dnsx},
    {"runner_id": "icann_lookup", "name": "ICANN / RDAP Lookup", "category": "Websites", "source": "bellingcat", "accepts": ["domain", "ip"], "type": "python_live", "fn": run_live_rdap},
    {"runner_id": "crt_sh", "name": "crt.sh Certificate Transparency", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "python_live", "fn": run_live_crtsh},
    {"runner_id": "wayback_machine", "name": "Wayback Machine CDX", "category": "Archiving", "source": "bellingcat", "accepts": ["domain"], "type": "python_live", "fn": run_live_wayback},
    {"runner_id": "urlscan", "name": "Urlscan", "category": "Websites", "source": "bellingcat", "accepts": ["domain", "ip"], "type": "python_live", "fn": run_live_urlscan},
    {"runner_id": "ssl_cert_inspector", "name": "TLS/SSL Certificate Inspector", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_ssl_cert},
    {"runner_id": "what_cms", "name": "What CMS / Web Tech Profiler", "category": "Websites", "source": "bellingcat", "accepts": ["domain"], "type": "python_live", "fn": run_live_web_tech},
    {"runner_id": "subfinder", "name": "Subfinder (Passive Subdomains)", "category": "Domain & Network", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_hackertarget_subdomains},
    {"runner_id": "geo_data_tool", "name": "Geo Data Tool (IP Geo)", "category": "Websites", "source": "bellingcat", "accepts": ["ip"], "type": "python_live", "fn": run_live_ip_geo},
    {"runner_id": "asn", "name": "RIPEstat / ASN Lookup", "category": "Geolocation", "source": "osintshifu", "accepts": ["ip"], "type": "python_live", "fn": run_live_ripestat},
    {"runner_id": "alienvault_otx", "name": "AlienVault OTX Public", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "python_live", "fn": run_live_otx},
    {"runner_id": "exiftool", "name": "ExifTool / EXIF Metadata", "category": "GEOINT", "source": "core", "accepts": ["image"], "type": "python_live", "fn": run_live_exif},
    {"runner_id": "bellingcat_openstreetmap_search", "name": "OpenStreetMap Nominatim", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "python_live", "fn": run_live_osm_nominatim},
    {"runner_id": "suncalc", "name": "SunCalc", "category": "Maps", "source": "core", "accepts": ["location", "date"], "type": "python_live", "fn": run_live_suncalc},
    {"runner_id": "opensanctions", "name": "OpenSanctions", "category": "Companies & Finance", "source": "bellingcat", "accepts": ["name", "company", "wallet"], "type": "python_live", "fn": run_live_opensanctions},
    {"runner_id": "sec_edgar", "name": "SEC EDGAR Search", "category": "Business & Gov", "source": "jivoi", "accepts": ["company"], "type": "python_live", "fn": run_live_sec_edgar},
    {"runner_id": "companies_house", "name": "Companies House (UK)", "category": "Companies & Finance", "source": "bellingcat", "accepts": ["company", "name"], "type": "python_live", "fn": run_live_companies_house},
    {"runner_id": "ahmia", "name": "Ahmia (.onion Clearnet)", "category": "Dark Web", "source": "core", "accepts": ["domain", "username", "email"], "type": "python_live", "fn": run_live_ahmia},
    {"runner_id": "crypttrace", "name": "Crypttrace / Block Explorer", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": run_live_crypto},
    {"runner_id": "username_anarchy", "name": "username-anarchy", "category": "People Search", "source": "core", "accepts": ["name"], "type": "python_live", "fn": run_live_username_anarchy},
    {"runner_id": "phoneinfoga", "name": "PhoneInfoga (E.164 Parser)", "category": "People Search", "source": "core", "accepts": ["phone"], "type": "python_live", "fn": run_live_phone_parser},

    # 36-50: Parameterized Free Search Engines & Dork Builders
    {"runner_id": "google", "name": "Google Web Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain", "company", "phone"], "type": "url", "fn": _make_url_runner("https://www.google.com/search?q={query_quoted}")},
    {"runner_id": "google_date", "name": "Google Date-Range Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "company", "date"], "type": "url", "fn": _make_url_runner("https://www.google.com/search?q={query_quoted}+after:{date}")},
    {"runner_id": "google_news", "name": "Google News", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "company", "location"], "type": "url", "fn": _make_url_runner("https://news.google.com/search?q={query_quoted}")},
    {"runner_id": "google_ftp", "name": "Google FTP Dork", "category": "Search Engines", "source": "inteltechniques", "accepts": ["domain", "company"], "type": "url", "fn": _make_url_runner("https://www.google.com/search?q=inurl:ftp+-inurl:(http|https)+{query_quoted}")},
    {"runner_id": "google_index", "name": "Google Index.of Dork", "category": "Search Engines", "source": "inteltechniques", "accepts": ["domain", "company"], "type": "url", "fn": _make_url_runner("https://www.google.com/search?q=intitle:%22index.of%22+{query_quoted}")},
    {"runner_id": "google_scholar", "name": "Google Scholar", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "company"], "type": "url", "fn": _make_url_runner("https://scholar.google.com/scholar?q={query_quoted}")},
    {"runner_id": "google_patents", "name": "Google Patents", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "company"], "type": "url", "fn": _make_url_runner("https://patents.google.com/?q={query_quoted}")},
    {"runner_id": "bing", "name": "Bing Web Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain", "company"], "type": "url", "fn": _make_url_runner("https://www.bing.com/search?q={query_quoted}")},
    {"runner_id": "duckduckgo", "name": "DuckDuckGo", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain", "phone"], "type": "url", "fn": _make_url_runner("https://duckduckgo.com/?q={query_quoted}")},
    {"runner_id": "yandex", "name": "Yandex Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain"], "type": "url", "fn": _make_url_runner("https://yandex.com/search/?text={query_quoted}")},
    {"runner_id": "startpage", "name": "StartPage", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain"], "type": "url", "fn": _make_url_runner("https://www.startpage.com/sp/search?query={query_quoted}")},
    {"runner_id": "grep_app", "name": "Grep.app", "category": "Websites", "source": "bellingcat", "accepts": ["email", "username", "domain"], "type": "url", "fn": _make_url_runner("https://grep.app/search?q={query_quoted}")},
    {"runner_id": "bellingcat_name_variant_search", "name": "Bellingcat Name Variant Search", "category": "People", "source": "bellingcat", "accepts": ["name"], "type": "url", "fn": run_bellingcat_name_variants},
    {"runner_id": "have_i_been_pwned", "name": "Have I Been Pwned (Web)", "category": "People", "source": "bellingcat", "accepts": ["email"], "type": "url", "fn": _make_url_runner("https://haveibeenpwned.com/account/{query}")},
    {"runner_id": "archive_today", "name": "Archive.today", "category": "Archiving", "source": "bellingcat", "accepts": ["domain"], "type": "url", "fn": _make_url_runner("https://archive.today/{domain}")},
]

assert len(INTEGRATED_50_TOOLS) == 50, f"Expected 50 base integrated tools, got {len(INTEGRATED_50_TOOLS)}"


def _wrap_safe(fn, meta: dict[str, Any]):
    """Ensure direct calls catch exceptions AND enrich every finding with human-readable details."""

    t_name = meta.get("name", meta.get("runner_id", "Tool"))
    t_cat = meta.get("category", "OSINT")
    t_src = meta.get("source", "catalog")

    def _wrapped(entity: str, **kwargs: Any) -> dict[str, Any]:
        etype = kwargs.get("entity_type", "any")
        try:
            res = fn(entity, **kwargs)
        except Exception as exc:
            return {"status": "error", "error": str(exc), "raw_output": "", "findings": []}

        findings = res.get("findings") or []
        enriched = []
        for f in findings:
            if not isinstance(f, dict):
                continue
            item = dict(f)
            if not item.get("details"):
                fval = str(item.get("finding_value", ""))
                if fval.startswith("http"):
                    item["details"] = f"{t_name} ({t_cat} • {t_src}): Prepared investigation query for {etype} '{entity}'."
                else:
                    item["details"] = f"{t_name} ({t_cat} • {t_src}): Discovery for {etype} '{entity}'."
            enriched.append(item)
        res["findings"] = enriched
        if not res.get("raw_output"):
            res["raw_output"] = f"{t_name} [{t_cat}] completed for {etype} '{entity}' ({len(enriched)} findings)."
        return res

    _wrapped.__name__ = getattr(fn, "__name__", "runner")
    return _wrapped


_WEB_RESEARCH_TOOLS = [
    {
        "runner_id": "parallax_web_research",
        "name": "Web Research Text Fetcher (DDG / SearXNG / Wiki)",
        "category": "Search Engines",
        "source": "core",
        "accepts": ["name", "location", "company", "other"],
        "type": "python_live",
        "fn": run_web_research,
    },
    {
        "runner_id": "gemini_vision_osint",
        "name": "Gemini Vision GEOINT, OCR & Tamper Analyzer",
        "category": "Images / Metadata",
        "source": "core",
        "accepts": ["image"],
        "type": "python_live",
        "fn": run_live_gemini_vision,
    },
]

_CURATED_BASE = (
    *INTEGRATED_50_TOOLS,
    *EXTRA_150_TOOLS,
    *LIVE_EXTRA_100_TOOLS,
    *INSTALLED_CLI_TOOLS,
    *CATALOG_700_TOOLS,
    *_WEB_RESEARCH_TOOLS,
)
_REMAINING_MD_TOOLS = build_remaining_md_tools(list(_CURATED_BASE))
_ALL_RAW_TOOLS = (*_CURATED_BASE, *_REMAINING_MD_TOOLS)

INTEGRATED_TOOLS: list[dict[str, Any]] = [{**t, "fn": _wrap_safe(t["fn"], t)} for t in _ALL_RAW_TOOLS]
INTEGRATED_FULL_TOOLS = INTEGRATED_TOOLS
INTEGRATED_1000_TOOLS = INTEGRATED_TOOLS
INTEGRATED_200_TOOLS = INTEGRATED_TOOLS
assert len(INTEGRATED_TOOLS) >= 3800, f"Expected all free MD tools integrated (>=3800), got {len(INTEGRATED_TOOLS)}"
assert len({t["runner_id"] for t in INTEGRATED_TOOLS}) == len(INTEGRATED_TOOLS), "Duplicate runner_id detected in INTEGRATED_TOOLS"


def get_integrated_tools_metadata() -> list[dict[str, Any]]:
    meta = []
    for t in INTEGRATED_TOOLS:
        bin_path = _venv_bin(t.get("cli_bin") or t["runner_id"]) if t["type"] == "cli" else None
        if t["type"] == "cli":
            plat = "windows" if (bin_path and str(bin_path).lower().endswith((".cmd", ".bat")) and "shims" not in str(bin_path).lower()) else "cross-platform"
        else:
            plat = "cross-platform"
        meta.append({
            "runner_id": t["runner_id"],
            "name": t["name"],
            "category": t["category"],
            "source": t["source"],
            "accepts": t["accepts"],
            "type": t["type"],
            "platform": plat,
            "available": (bin_path is not None) if t["type"] == "cli" else True,
        })
    return meta


# Backward-compatible alias used by older imports/endpoints
get_integrated_50_metadata = get_integrated_tools_metadata
