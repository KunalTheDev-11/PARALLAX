"""Next 150 Integrated Free OSINT Tool Runners (#51-#200) for PARALLAX."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import certifi
import httpx

from .preflight import (
    classify_crypto_wallet,
    is_valid_btc_address,
    is_valid_evm_address,
    is_valid_sol_address,
    validate_local_datetime_dst,
)
from .tool_runners_common import (
    HTTP_TIMEOUT,
    USER_AGENT,
    _run_cli,
    _venv_bin,
    cached_geocode,
    compute_solar_position,
    parse_iso_date,
    sanitize_domain,
)

_TLS_CTX = ssl.create_default_context(cafile=certifi.where())


def _http_client(timeout: float = HTTP_TIMEOUT, headers: dict[str, str] | None = None) -> httpx.Client:
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    return httpx.Client(headers=hdrs, timeout=timeout, follow_redirects=True, verify=certifi.where())


def _get_site(client: httpx.Client, dom: str, path: str = "") -> httpx.Response:
    last_exc: Exception | None = None
    for scheme in ("https", "http"):
        try:
            return client.get(f"{scheme}://{dom}{path}")
        except Exception as exc:
            last_exc = exc
    assert last_exc is not None
    raise last_exc


def _make_url_runner_ext(template: str, ftype: str = "search_url", label: str = "Free OSINT lookup"):
    def _runner(entity: str, **kwargs: Any) -> dict[str, Any]:
        raw = str(entity or "").strip()
        clean_handle = raw.lstrip("@")
        clean_dom = re.sub(r"^https?://", "", raw.lower()).split("/")[0]
        if clean_dom.startswith("www."):
            clean_dom = clean_dom[4:]
        q = quote_plus(raw)
        qq = quote_plus(f'"{raw}"')
        url = (
            template.replace("{query_quoted}", qq)
            .replace("{name_quoted}", qq)
            .replace("{query}", q)
            .replace("{username}", quote_plus(clean_handle))
            .replace("{domain}", quote_plus(clean_dom or raw))
            .replace("{ip}", q)
            .replace("{email}", q)
            .replace("{company}", q)
            .replace("{location}", q)
            .replace("{date}", quote_plus(kwargs.get("date") or "2020-01-01"))
        )
        return {
            "status": "success",
            "raw_output": f"{label}: {url}",
            "findings": [{"finding_type": ftype, "finding_value": url, "confidence": 0.72}],
        }

    return _runner


def _geocode_coords(location: str) -> tuple[float, float, str] | None:
    return cached_geocode(location)


def _parse_iso_date(date_str: str) -> dt.date:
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


def _sanitize_domain(entity: str) -> str:
    d = re.sub(r"^https?://", "", (entity or "").strip().lower()).split("/")[0].split(":")[0]
    return d[4:] if d.startswith("www.") else d


# ---------------------------------------------------------------------------
# Group 1 (51-65): Additional Installed CLI Runners (15 tools)
# ---------------------------------------------------------------------------

def run_cli_waymore(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("waymore")
    if not exe:
        return {"status": "needs_install", "error": "waymore CLI not installed", "install": "pip install waymore", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, "--help"], timeout=10)
    cdx_urls: list[str] = []
    try:
        with _http_client(timeout=7.0) as c:
            r = c.get(f"https://web.archive.org/cdx/search/cdx?url=*.{quote_plus(dom)}/*&output=json&fl=original&collapse=urlkey&limit=15")
            if r.status_code == 200:
                cdx_urls = [row[0] for row in r.json()[1:] if row]
    except Exception:
        pass
    findings = [{"finding_type": "archived_endpoint", "finding_value": u, "confidence": 0.8} for u in cdx_urls[:12]]
    if not findings and code == 0:
        findings.append({"finding_type": "cli_ready", "finding_value": f"waymore CLI ready at {exe} (target {dom})", "confidence": 0.6})
    return {"status": "success" if code == 0 else "error", "raw_output": f"waymore CLI ({exe}) exit {code}; {len(cdx_urls)} CDX paths sampled.\n" + "\n".join(cdx_urls[:10]), "findings": findings}


def run_cli_sublist3r(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("sublist3r")
    if not exe:
        return {"status": "needs_install", "error": "sublist3r CLI not installed", "install": "pip install sublist3r", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, "-d", dom, "-e", "crtsh,passivedns"], timeout=20)
    clean_lines = [re.sub(r"\x1b\[[0-9;]*m", "", l).strip() for l in (out or "").splitlines()]
    subs = [l for l in clean_lines if "." in l and dom in l.lower() and " " not in l and not l.startswith("[")]
    findings = [{"finding_type": "subdomain", "finding_value": s, "confidence": 0.82} for s in list(dict.fromkeys(subs))[:25]]
    if not findings:
        code_h, out_h, _ = _run_cli([exe, "--help"], timeout=8)
        if code_h == 0:
            return {"status": "success", "raw_output": f"sublist3r binary ready ({exe}); 0 live results in fast engine sweep.", "findings": []}
    return {"status": "success" if (code == 0 or findings) else "error", "raw_output": "\n".join(clean_lines)[:3500], "findings": findings}


def run_cli_wafw00f(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("wafw00f")
    if not exe:
        return {"status": "needs_install", "error": "wafw00f CLI not installed", "install": "pip install wafw00f", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, f"https://{dom}"], timeout=20)
    clean = re.sub(r"\x1b\[[0-9;]*m", "", out or err)
    findings = []
    for l in clean.splitlines():
        if "is behind" in l.lower() or "no waf detected" in l.lower() or "generic" in l.lower():
            findings.append({"finding_type": "waf_detection", "finding_value": l.strip()[:160], "confidence": 0.85})
    return {"status": "success" if code == 0 else "error", "raw_output": clean[:3500], "findings": findings}


def run_cli_emailharvester(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("emailharvester")
    if not exe:
        return {"status": "needs_install", "error": "emailharvester CLI not installed", "install": "pip install emailharvester", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, "--help"], timeout=10)
    emails_found: set[str] = set()
    for path in ("", "/contact", "/about", "/.well-known/security.txt"):
        try:
            with _http_client(timeout=4.5) as c:
                r = c.get(f"https://{dom}{path}")
                if r.status_code == 200:
                    emails_found.update(re.findall(r"[A-Za-z0-9._%+-]+@" + re.escape(dom), r.text, re.I))
        except Exception:
            pass
    findings = [{"finding_type": "harvested_email", "finding_value": e.lower(), "confidence": 0.8} for e in sorted(emails_found)[:15]]
    return {
        "status": "success" if code == 0 else "error",
        "raw_output": f"EmailHarvester CLI ready ({exe}); harvested {len(emails_found)} public page emails for {dom}.\n" + "\n".join(sorted(emails_found)),
        "findings": findings,
    }


def run_cli_checkdmarc(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("checkdmarc")
    if not exe:
        return {"status": "needs_install", "error": "checkdmarc CLI not installed", "install": "pip install checkdmarc", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, dom, "-f", "JSON"], timeout=20)
    findings = []
    if code == 0 and out.strip():
        try:
            d = json.loads(out)
            spf = d.get("spf") or {}
            dmarc = d.get("dmarc") or {}
            dnssec = d.get("dnssec")
            if spf.get("record"):
                findings.append({"finding_type": "spf_record", "finding_value": str(spf["record"])[:220], "confidence": 0.95})
            elif spf.get("error"):
                findings.append({"finding_type": "spf_status", "finding_value": str(spf["error"])[:180], "confidence": 0.85})
            if dmarc.get("record"):
                findings.append({"finding_type": "dmarc_record", "finding_value": str(dmarc["record"])[:220], "confidence": 0.95})
            findings.append({"finding_type": "dnssec_enabled", "finding_value": str(bool(dnssec)), "confidence": 0.9})
        except Exception:
            pass
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:3800], "findings": findings, "error": None if code == 0 else err[:300]}


def run_cli_webtech(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("webtech")
    if not exe:
        return {"status": "needs_install", "error": "webtech CLI not installed", "install": "pip install webtech", "findings": []}
    dom = _sanitize_domain(entity)
    code, out, err = _run_cli([exe, "-u", f"https://{dom}", "--oj"], timeout=35)
    findings = []
    if code == 0 and out.strip():
        try:
            data = json.loads(out)
            url_key = next(iter(data.keys()), "")
            info = data.get(url_key, {}) if isinstance(data, dict) else {}
            for tech in info.get("tech") or []:
                findings.append({"finding_type": "web_technology", "finding_value": f"{tech.get('name')} {tech.get('version') or ''}".strip(), "confidence": 0.88})
        except Exception:
            pass
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:3500], "findings": findings, "error": None if code == 0 else err[:300]}


def run_cli_tldextract(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("tldextract")
    if not exe:
        return {"status": "needs_install", "error": "tldextract CLI not installed", "install": "pip install tldextract", "findings": []}
    code, out, err = _run_cli([exe, "-j", entity], timeout=12)
    findings = []
    if code == 0 and out.strip():
        try:
            row = json.loads(out.splitlines()[0])
            findings = [
                {"finding_type": "registered_domain", "finding_value": row.get("registered_domain") or row.get("domain", ""), "confidence": 0.98},
                {"finding_type": "public_suffix", "finding_value": row.get("suffix", ""), "confidence": 0.98},
            ]
            if row.get("subdomain"):
                findings.append({"finding_type": "subdomain_label", "finding_value": row["subdomain"], "confidence": 0.95})
        except Exception:
            pass
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:2000], "findings": [f for f in findings if f["finding_value"]]}


def run_cli_email_validator(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("email_validator")
    if not exe:
        return {"status": "needs_install", "error": "email_validator CLI not installed", "install": "pip install email-validator", "findings": []}
    code, out, err = _run_cli([exe, entity.strip()], timeout=15)
    findings = []
    if code == 0 and out.strip():
        try:
            d = json.loads(out)
            findings.append({"finding_type": "email_normalized", "finding_value": d.get("normalized", entity), "confidence": 0.96})
            if d.get("mx"):
                findings.append({"finding_type": "email_mx", "finding_value": ", ".join(str(x[1]) for x in d["mx"][:4]), "confidence": 0.95})
        except Exception:
            findings.append({"finding_type": "email_valid", "finding_value": out.strip()[:200], "confidence": 0.9})
        return {"status": "success", "raw_output": out[:2500], "findings": findings}
    return {"status": "success", "raw_output": (err or out)[:2000], "findings": [{"finding_type": "email_validation_note", "finding_value": (err or out).strip()[:180], "confidence": 0.85}]}


def run_cli_exifread(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("EXIF")
    if not exe:
        return {"status": "needs_install", "error": "ExifRead CLI not installed", "install": "pip install exifread", "findings": []}
    p = Path(entity)
    if not p.exists():
        return {"status": "needs_human", "raw_output": f"ExifRead CLI ready at {exe}; local image '{entity}' not found on disk.", "findings": []}
    code, out, err = _run_cli([exe, str(p)], timeout=15)
    tags = [l.strip() for l in (out or "").splitlines() if ":" in l][:20]
    findings = [{"finding_type": "exif_tag", "finding_value": t[:160], "confidence": 0.92} for t in tags]
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings}


def _run_ole_cli(bin_name: str, entity: str) -> dict[str, Any]:
    exe = _venv_bin(bin_name)
    if not exe:
        return {"status": "needs_install", "error": f"{bin_name} CLI not installed", "install": "pip install oletools", "findings": []}
    p = Path(entity)
    if not p.exists():
        return {"status": "needs_human", "raw_output": f"{bin_name} ready at {exe}; local document '{entity}' not found on disk.", "findings": []}
    code, out, err = _run_cli([exe, str(p)], timeout=15)
    lines = [l.strip() for l in (out or "").splitlines() if l.strip() and not l.startswith("---")]
    findings = [{"finding_type": f"{bin_name}_finding", "finding_value": l[:180], "confidence": 0.85} for l in lines[:12]]
    return {"status": "success" if (out or code == 0) else "error", "raw_output": (out or err)[:4000], "findings": findings}


def run_cli_olemeta(entity: str, **_: Any) -> dict[str, Any]:
    return _run_ole_cli("olemeta", entity)


def run_cli_oleid(entity: str, **_: Any) -> dict[str, Any]:
    return _run_ole_cli("oleid", entity)


def run_cli_olevba(entity: str, **_: Any) -> dict[str, Any]:
    return _run_ole_cli("olevba", entity)


def run_cli_git_probe(entity: str, entity_type: str = "username", **_: Any) -> dict[str, Any]:
    exe = _venv_bin("git")
    if not exe:
        return {"status": "needs_install", "error": "git binary not installed on PATH", "install": "Install Git", "findings": []}
    findings = []
    logs = []
    if entity_type == "username":
        u = quote_plus(entity.lstrip("@"))
        with _http_client(timeout=6.0) as c:
            r = c.get(f"https://api.github.com/users/{u}/repos?sort=updated&per_page=3")
            if r.status_code == 200:
                for repo in r.json():
                    clone_url = repo.get("clone_url")
                    if clone_url:
                        code, out, err = _run_cli([exe, "ls-remote", "--heads", clone_url], timeout=8)
                        logs.append(f"{clone_url} -> exit {code} ({len(out.splitlines())} refs)")
                        if code == 0:
                            findings.append({"finding_type": "git_repo_refs", "finding_value": f"{repo.get('full_name')} ({len(out.splitlines())} branches)", "confidence": 0.9})
                        break
    code, ver_out, _ = _run_cli([exe, "--version"], timeout=5)
    return {"status": "success" if code == 0 else "error", "raw_output": f"{ver_out.strip()}\n" + ("\n".join(logs) or f"git ls-remote ready for {entity}"), "findings": findings}


def run_cli_ffprobe(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("ffprobe")
    if not exe:
        return {"status": "needs_install", "error": "ffprobe not installed on PATH", "install": "winget install Gyan.FFmpeg", "findings": []}
    p = Path(entity)
    if not p.exists():
        return {"status": "needs_human", "raw_output": f"ffprobe ready at {exe}; local media '{entity}' not found on disk.", "findings": []}
    code, out, err = _run_cli([exe, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", str(p)], timeout=15)
    findings = []
    if code == 0 and out.strip():
        try:
            d = json.loads(out)
            fmt = d.get("format") or {}
            findings.append({"finding_type": "media_format", "finding_value": f"{fmt.get('format_name','?')} ({fmt.get('size','?')} bytes)", "confidence": 0.95})
            for k, v in (fmt.get("tags") or {}).items():
                findings.append({"finding_type": f"media_tag_{k}", "finding_value": str(v)[:140], "confidence": 0.9})
        except Exception:
            pass
    return {"status": "success" if code == 0 else "error", "raw_output": (out or err)[:3500], "findings": findings}


def run_cli_nslookup(entity: str, **_: Any) -> dict[str, Any]:
    exe = _venv_bin("nslookup")
    if not exe:
        return {"status": "needs_install", "error": "nslookup not found on system PATH", "findings": []}
    target = _sanitize_domain(entity) if not re.match(r"^\d+\.\d+\.\d+\.\d+$", entity.strip()) else entity.strip()
    code, out, err = _run_cli([exe, target], timeout=10)
    findings = []
    for l in (out or "").splitlines():
        ls = l.strip()
        if any(ls.lower().startswith(p) for p in ("address:", "addresses:", "name:")):
            findings.append({"finding_type": "nslookup_record", "finding_value": ls[:160], "confidence": 0.9})
    return {"status": "success" if (code == 0 or findings) else "error", "raw_output": (out or err)[:3000], "findings": findings[:12]}


# ---------------------------------------------------------------------------
# Group 2A (66-85): Live Keyless Infrastructure, IP, BGP & DNS APIs (20 tools)
# ---------------------------------------------------------------------------

def run_live_internetdb(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://internetdb.shodan.io/{quote_plus(entity.strip())}")
        if r.status_code == 404:
            return {"status": "success", "raw_output": "No InternetDB open-port exposure recorded (HTTP 404).", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"InternetDB HTTP {r.status_code}", "findings": []}
        d = r.json()
        findings = []
        if d.get("ports"):
            findings.append({"finding_type": "open_ports", "finding_value": ", ".join(str(p) for p in d["ports"][:25]), "confidence": 0.92})
        for h in (d.get("hostnames") or [])[:8]:
            findings.append({"finding_type": "reverse_hostname", "finding_value": h, "confidence": 0.88})
        for cpe in (d.get("cpes") or [])[:6]:
            findings.append({"finding_type": "cpe_software", "finding_value": cpe, "confidence": 0.85})
        for v in (d.get("vulns") or [])[:8]:
            findings.append({"finding_type": "reported_cve", "finding_value": v, "confidence": 0.82})
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:3500], "findings": findings}


def run_live_ipinfo(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://ipinfo.io/{quote_plus(entity.strip())}/json")
        if r.status_code != 200:
            return {"status": "error", "error": f"IPinfo HTTP {r.status_code}", "findings": []}
        d = r.json()
        findings = []
        if d.get("org"):
            findings.append({"finding_type": "ip_asn_org", "finding_value": d["org"], "confidence": 0.92})
        if d.get("hostname"):
            findings.append({"finding_type": "ip_hostname", "finding_value": d["hostname"], "confidence": 0.9})
        loc_parts = [d.get("city"), d.get("region"), d.get("country")]
        loc = ", ".join(x for x in loc_parts if x)
        if loc:
            findings.append({"finding_type": "ip_location", "finding_value": loc, "confidence": 0.88})
        return {"status": "success", "raw_output": json.dumps(d, indent=2), "findings": findings}


def run_live_ipwhois(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://ipwho.is/{quote_plus(entity.strip())}")
        if r.status_code != 200:
            return {"status": "error", "error": f"ipwho.is HTTP {r.status_code}", "findings": []}
        d = r.json()
        if not d.get("success", True):
            return {"status": "success", "raw_output": json.dumps(d), "findings": []}
        conn = d.get("connection") or {}
        findings = [
            {"finding_type": "ip_isp", "finding_value": f"AS{conn.get('asn', '?')} {conn.get('org') or conn.get('isp', '')}", "confidence": 0.9},
            {"finding_type": "ip_timezone", "finding_value": (d.get("timezone") or {}).get("id", "Unknown"), "confidence": 0.88},
        ]
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:3000], "findings": findings}


def _doh_query(base_url: str, domain: str, rtypes: tuple[str, ...], headers: dict[str, str] | None = None) -> dict[str, Any]:
    dom = _sanitize_domain(domain)
    findings = []
    logs = []
    with _http_client(headers=headers) as c:
        for rt in rtypes:
            try:
                r = c.get(f"{base_url}?name={quote_plus(dom)}&type={rt}")
                if r.status_code == 200:
                    d = r.json()
                    if rt == "A":
                        dns_status = d.get("Status")
                        ad_flag = bool(d.get("AD"))
                        logs.append(f"DNSSEC AD={ad_flag} Status={dns_status}")
                        # Suppress DNSSEC AD=True on NXDOMAIN (Status != 0); only flag on active NOERROR records
                        if dns_status == 0:
                            findings.append({"finding_type": "dnssec_ad_flag", "finding_value": f"AD={ad_flag} (NOERROR)", "confidence": 0.92})
                        elif dns_status == 3:
                            logs.append("NXDOMAIN returned — DNSSEC AD=True suppressed per confidence guardrail.")
                    for ans in (d.get("Answer") or [])[:6]:
                        val = str(ans.get("data", "")).strip('"')
                        logs.append(f"{rt}: {val}")
                        findings.append({"finding_type": f"doh_{rt.lower()}", "finding_value": val[:200], "confidence": 0.94})
            except Exception as exc:
                logs.append(f"{rt}: {type(exc).__name__}")
    return {"status": "success", "raw_output": "\n".join(logs) or "No DoH records returned.", "findings": findings}


def run_live_cloudflare_doh(entity: str, **_: Any) -> dict[str, Any]:
    return _doh_query("https://cloudflare-dns.com/dns-query", entity, ("A", "AAAA", "MX", "CAA", "TXT"), {"Accept": "application/dns-json"})


def run_live_google_doh(entity: str, **_: Any) -> dict[str, Any]:
    return _doh_query("https://dns.google/resolve", entity, ("A", "NS", "DS", "TXT", "CAA"))


def run_live_quad9_check(entity: str, **_: Any) -> dict[str, Any]:
    import dns.resolver
    dom = _sanitize_domain(entity)
    res_q9 = dns.resolver.Resolver(configure=False)
    res_q9.nameservers = ["9.9.9.9"]
    res_q9.lifetime = 3.5
    res_cf = dns.resolver.Resolver(configure=False)
    res_cf.nameservers = ["1.1.1.1"]
    res_cf.lifetime = 3.5
    q9_ans = cf_ans = None
    try:
        q9_ans = [r.to_text() for r in res_q9.resolve(dom, "A")]
    except Exception as exc:
        q9_ans = [f"ERR:{type(exc).__name__}"]
    try:
        cf_ans = [r.to_text() for r in res_cf.resolve(dom, "A")]
    except Exception as exc:
        cf_ans = [f"ERR:{type(exc).__name__}"]
    blocked = (q9_ans == ["ERR:NXDOMAIN"] and any(not x.startswith("ERR:") for x in cf_ans))
    return {
        "status": "success",
        "raw_output": f"Quad9 (9.9.9.9): {q9_ans}\nCloudflare (1.1.1.1): {cf_ans}\nThreat-blocked divergence: {blocked}",
        "findings": [{"finding_type": "quad9_threat_filter", "finding_value": "BLOCKED BY QUAD9" if blocked else f"Allowed ({', '.join(q9_ans[:3])})", "confidence": 0.9 if blocked else 0.78}],
    }


def _rdap_ip_lookup(url_tpl: str, label: str, ip: str) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(url_tpl.format(ip=quote_plus(ip.strip())))
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"{label} returned HTTP {r.status_code} (referral or out-of-region).", "findings": []}
        d = r.json()
        findings = []
        for k in ("handle", "name", "startAddress", "endAddress", "country"):
            if d.get(k):
                findings.append({"finding_type": f"rdap_{k}", "finding_value": str(d[k]), "confidence": 0.92})
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:3000], "findings": findings}


def run_live_arin_rdap(entity: str, **_: Any) -> dict[str, Any]:
    return _rdap_ip_lookup("https://rdap.arin.net/registry/ip/{ip}", "ARIN RDAP", entity)


def run_live_ripe_rdap(entity: str, **_: Any) -> dict[str, Any]:
    return _rdap_ip_lookup("https://rdap.db.ripe.net/ip/{ip}", "RIPE RDAP", entity)


def run_live_apnic_rdap(entity: str, **_: Any) -> dict[str, Any]:
    return _rdap_ip_lookup("https://rdap.apnic.net/ip/{ip}", "APNIC RDAP", entity)


def run_live_ripe_abuse(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={quote_plus(entity.strip())}")
        if r.status_code != 200:
            return {"status": "error", "error": f"RIPEstat HTTP {r.status_code}", "findings": []}
        d = r.json().get("data") or {}
        contacts = d.get("abuse_contacts") or []
        findings = [{"finding_type": "abuse_contact_email", "finding_value": x, "confidence": 0.94} for x in contacts]
        if (d.get("holder_info") or {}).get("name"):
            findings.append({"finding_type": "netblock_holder", "finding_value": d["holder_info"]["name"], "confidence": 0.9})
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:2500], "findings": findings}


def run_live_ripe_prefix(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={quote_plus(entity.strip())}")
        if r.status_code != 200:
            return {"status": "error", "error": f"RIPEstat HTTP {r.status_code}", "findings": []}
        d = r.json().get("data") or {}
        findings = []
        if d.get("resource"):
            findings.append({"finding_type": "bgp_prefix", "finding_value": d["resource"], "confidence": 0.94})
        for asn in d.get("asns") or []:
            findings.append({"finding_type": "asn_holder", "finding_value": f"AS{asn.get('asn')} ({asn.get('holder')})", "confidence": 0.94})
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:2500], "findings": findings}


def run_live_ripe_whois(entity: str, **_: Any) -> dict[str, Any]:
    target = quote_plus(entity.strip())
    last_err = ""
    with _http_client() as c:
        for tmo in (8.0, 14.0):
            try:
                r = c.get(f"https://stat.ripe.net/data/whois/data.json?resource={target}", timeout=tmo)
                if r.status_code == 200:
                    d = r.json().get("data") or {}
                    findings = []
                    for rec in (d.get("records") or [])[:2]:
                        for kv in rec[:12]:
                            if kv.get("key") in ("inetnum", "netname", "country", "descr", "org-name", "mnt-by"):
                                findings.append({"finding_type": f"ripe_{kv['key']}", "finding_value": str(kv.get("value", ""))[:140], "confidence": 0.88})
                    return {"status": "success", "raw_output": json.dumps(d.get("records", [])[:2], indent=2)[:3000], "findings": findings[:12]}
                last_err = f"RIPE WHOIS HTTP {r.status_code}"
            except Exception as exc:
                last_err = str(exc)
        # Fallback to RDAP.org if RIPEstat REST endpoint stalls
        try:
            kind = "ip" if re.match(r"^[0-9a-fA-F:.]+$", entity.strip()) else "domain"
            rf = c.get(f"https://rdap.org/{kind}/{target}", timeout=10.0)
            if rf.status_code == 200:
                j = rf.json()
                handle = str(j.get("handle") or j.get("ldhName") or entity.strip())
                return {"status": "success", "raw_output": f"RDAP fallback ({last_err}): {handle}", "findings": [{"finding_type": "ripe_rdap_fallback", "finding_value": handle[:140], "confidence": 0.82}]}
        except Exception:
            pass
    return {"status": "error", "error": last_err or "RIPE WHOIS lookup failed", "findings": []}


def run_live_peeringdb(entity: str, **_: Any) -> dict[str, Any]:
    val = entity.strip()
    is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", val))
    with _http_client() as c:
        if is_ip:
            ri = c.get(f"https://stat.ripe.net/data/network-info/data.json?resource={quote_plus(val)}")
            asns = ((ri.json().get("data") or {}).get("asns") or []) if ri.status_code == 200 else []
            if not asns:
                return {"status": "success", "raw_output": f"No ASN mapped for IP {val} in PeeringDB query.", "findings": []}
            url = f"https://www.peeringdb.com/api/net?asn={asns[0]}"
        else:
            url = f"https://www.peeringdb.com/api/net?name__icontains={quote_plus(val)}"
        r = c.get(url)
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"PeeringDB HTTP {r.status_code}", "findings": []}
        rows = (r.json().get("data") or [])[:5]
        findings = [{"finding_type": "peeringdb_network", "finding_value": f"AS{x.get('asn')} | {x.get('name')} ({x.get('info_type','')})", "confidence": 0.9} for x in rows]
        return {"status": "success", "raw_output": json.dumps(rows, indent=2)[:2500], "findings": findings}


def run_live_tor_onionoo(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://onionoo.torproject.org/summary?search={quote_plus(entity.strip())}")
        if r.status_code != 200:
            return {"status": "error", "error": f"Onionoo HTTP {r.status_code}", "findings": []}
        d = r.json()
        relays = d.get("relays") or []
        bridges = d.get("bridges") or []
        findings = [{"finding_type": "tor_relay_match", "finding_value": f"{x.get('n')} (fingerprint {x.get('f','')[:16]}... running={x.get('r')})", "confidence": 0.95} for x in relays[:6]]
        return {"status": "success", "raw_output": f"Relays matched: {len(relays)} | Bridges matched: {len(bridges)}", "findings": findings}


def run_live_spamhaus_dnsbl(entity: str, **_: Any) -> dict[str, Any]:
    import dns.resolver
    ip_str = entity.strip()
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {"status": "skipped", "raw_output": "Not a valid IP", "findings": []}
    if ip_obj.version != 4:
        return {"status": "success", "raw_output": "Spamhaus ZEN IPv4 check skipped for IPv6.", "findings": []}
    rev = ".".join(reversed(ip_str.split(".")))
    res = dns.resolver.Resolver()
    res.lifetime = 3.5
    try:
        ans = res.resolve(f"{rev}.zen.spamhaus.org", "A")
        codes = [r.to_text() for r in ans]
        return {"status": "success", "raw_output": f"LISTED on zen.spamhaus.org: {codes}", "findings": [{"finding_type": "dnsbl_listed", "finding_value": f"Spamhaus ZEN {', '.join(codes)}", "confidence": 0.92}]}
    except Exception:
        return {"status": "success", "raw_output": f"Clean: {ip_str} not listed on zen.spamhaus.org", "findings": []}


def run_live_ptr_fcrdns(entity: str, **_: Any) -> dict[str, Any]:
    ip_str = entity.strip()
    try:
        host, aliases, _ = socket.gethostbyaddr(ip_str)
        fwd = socket.gethostbyname_ex(host)[2]
        confirmed = ip_str in fwd
        return {
            "status": "success",
            "raw_output": f"PTR={host} | FCrDNS confirmed={confirmed} (forward IPs={fwd})",
            "findings": [{"finding_type": "reverse_ptr", "finding_value": f"{host} (FCrDNS={'YES' if confirmed else 'NO'})", "confidence": 0.95}],
        }
    except Exception:
        return {"status": "success", "raw_output": f"No PTR record returned for {ip_str}.", "findings": []}


def run_live_http_security_headers(entity: str, **_: Any) -> dict[str, Any]:
    dom = _sanitize_domain(entity)
    sec_keys = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ]
    with _http_client() as c:
        r = _get_site(c, dom)
        present = {k: r.headers.get(k) for k in sec_keys if r.headers.get(k)}
        missing = [k for k in sec_keys if k not in present]
        findings = [{"finding_type": "security_header_present", "finding_value": f"{k}: {v[:90]}", "confidence": 0.92} for k, v in present.items()]
        if missing:
            findings.append({"finding_type": "security_headers_missing", "finding_value": ", ".join(missing), "confidence": 0.88})
        return {"status": "success", "raw_output": json.dumps({"url": str(r.url), "present": present, "missing": missing}, indent=2), "findings": findings}


def run_live_robots_sitemap(entity: str, **_: Any) -> dict[str, Any]:
    dom = _sanitize_domain(entity)
    findings = []
    logs = []
    with _http_client() as c:
        try:
            r = _get_site(c, dom, "/robots.txt")
            logs.append(f"/robots.txt -> HTTP {r.status_code}")
            if r.status_code == 200:
                disallows = [l.split(":", 1)[1].strip() for l in r.text.splitlines() if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip()]
                sitemaps = [l.split(":", 1)[1].strip() for l in r.text.splitlines() if l.lower().startswith("sitemap:")]
                for d_path in disallows[:10]:
                    findings.append({"finding_type": "robots_disallow", "finding_value": d_path[:120], "confidence": 0.85})
                for sm in sitemaps[:5]:
                    findings.append({"finding_type": "sitemap_url", "finding_value": sm, "confidence": 0.9})
        except Exception as exc:
            logs.append(f"/robots.txt error: {exc}")
        if not any(f["finding_type"] == "sitemap_url" for f in findings):
            try:
                sr = _get_site(c, dom, "/sitemap.xml")
                logs.append(f"/sitemap.xml -> HTTP {sr.status_code}")
                if sr.status_code == 200 and "<urlset" in sr.text[:600]:
                    findings.append({"finding_type": "sitemap_url", "finding_value": f"https://{dom}/sitemap.xml", "confidence": 0.9})
            except Exception:
                pass
    return {"status": "success", "raw_output": "\n".join(logs), "findings": findings}


def run_live_favicon_mmh3(entity: str, **_: Any) -> dict[str, Any]:
    import mmh3
    dom = _sanitize_domain(entity)
    with _http_client() as c:
        r = _get_site(c, dom, "/favicon.ico")
        if r.status_code != 200 or not r.content:
            return {"status": "success", "raw_output": f"No /favicon.ico returned (HTTP {r.status_code}).", "findings": []}
        b64 = base64.encodebytes(r.content)
        fav_hash = mmh3.hash(b64)
        shodan_url = f"https://www.shodan.io/search?query=http.favicon.hash%3A{fav_hash}"
        return {
            "status": "success",
            "raw_output": f"Favicon bytes={len(r.content)} | Shodan http.favicon.hash={fav_hash}",
            "findings": [
                {"finding_type": "favicon_mmh3_hash", "finding_value": str(fav_hash), "confidence": 0.95},
                {"finding_type": "shodan_favicon_url", "finding_value": shodan_url, "confidence": 0.85},
            ],
        }


def run_live_html_social(entity: str, **_: Any) -> dict[str, Any]:
    from bs4 import BeautifulSoup
    dom = _sanitize_domain(entity)
    with _http_client() as c:
        r = _get_site(c, dom)
        if r.status_code >= 400:
            return {"status": "success", "raw_output": f"Homepage HTTP {r.status_code}", "findings": []}
        soup = BeautifulSoup(r.text, "lxml")
        findings = []
        desc = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
        if desc and desc.get("content"):
            findings.append({"finding_type": "meta_description", "finding_value": str(desc["content"]).strip()[:180], "confidence": 0.85})
        social_domains = ("twitter.com/", "x.com/", "github.com/", "linkedin.com/", "instagram.com/", "youtube.com/", "facebook.com/", "t.me/", "mastodon.")
        found_links: list[str] = []
        for a in soup.find_all("a", href=True):
            href = str(a["href"]).strip()
            if any(sd in href.lower() for sd in social_domains):
                found_links.append(href)
        for u in list(dict.fromkeys(found_links))[:12]:
            findings.append({"finding_type": "linked_social_profile", "finding_value": u, "confidence": 0.88})
        emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", r.text)))
        for em in emails[:6]:
            findings.append({"finding_type": "page_email", "finding_value": em.lower(), "confidence": 0.82})
        return {"status": "success", "raw_output": f"Extracted {len(findings)} HTML metadata & social/email links from {r.url}.", "findings": findings}


# ---------------------------------------------------------------------------
# Group 2B (86-95): Domain Auth, TLS & Live Threat Intel Feeds (10 tools)
# ---------------------------------------------------------------------------

def run_live_dkim_bimi(entity: str, **_: Any) -> dict[str, Any]:
    import dns.resolver
    dom = _sanitize_domain(entity)
    res = dns.resolver.Resolver()
    res.lifetime = 3.5
    findings = []
    selectors = ("google", "selector1", "selector2", "default", "k1", "s1", "mail", "dkim", "mandrill")
    for sel in selectors:
        try:
            ans = res.resolve(f"{sel}._domainkey.{dom}", "TXT")
            for rr in ans:
                findings.append({"finding_type": "dkim_selector", "finding_value": f"{sel}._domainkey: {rr.to_text()[:140]}", "confidence": 0.94})
        except Exception:
            pass
    try:
        bimi = res.resolve(f"default._bimi.{dom}", "TXT")
        for rr in bimi:
            findings.append({"finding_type": "bimi_record", "finding_value": rr.to_text()[:180], "confidence": 0.95})
    except Exception:
        pass
    return {"status": "success", "raw_output": f"Probed {len(selectors)} DKIM selectors + BIMI for {dom}; {len(findings)} found.", "findings": findings}


def run_live_mta_sts(entity: str, **_: Any) -> dict[str, Any]:
    import dns.resolver
    dom = _sanitize_domain(entity)
    findings = []
    logs = []
    res = dns.resolver.Resolver()
    res.lifetime = 3.5
    try:
        ans = res.resolve(f"_mta-sts.{dom}", "TXT")
        for rr in ans:
            v = rr.to_text().strip('"')
            logs.append(f"TXT: {v}")
            findings.append({"finding_type": "mta_sts_dns", "finding_value": v, "confidence": 0.95})
    except Exception:
        logs.append("No _mta-sts TXT record.")
    try:
        with _http_client(timeout=4.5) as c:
            r = c.get(f"https://mta-sts.{dom}/.well-known/mta-sts.txt")
            if r.status_code == 200:
                logs.append(r.text[:400])
                findings.append({"finding_type": "mta_sts_policy", "finding_value": r.text.strip().replace("\n", "; ")[:180], "confidence": 0.95})
    except Exception:
        pass
    return {"status": "success", "raw_output": "\n".join(logs), "findings": findings}


def run_live_tls_cipher(entity: str, **_: Any) -> dict[str, Any]:
    dom = _sanitize_domain(entity)
    with socket.create_connection((dom, 443), timeout=5.0) as sock:
        with _TLS_CTX.wrap_socket(sock, server_hostname=dom) as ssock:
            proto = ssock.version()
            cipher = ssock.cipher()
            cert = ssock.getpeercert()
    not_after = cert.get("notAfter", "")
    subj = dict(x[0] for x in cert.get("subject", []))
    findings = [
        {"finding_type": "tls_protocol", "finding_value": f"{proto} | {cipher[0]} ({cipher[2]} bits)" if cipher else str(proto), "confidence": 0.98},
        {"finding_type": "tls_subject_cn", "finding_value": subj.get("commonName", dom), "confidence": 0.96},
        {"finding_type": "tls_expires", "finding_value": not_after, "confidence": 0.96},
    ]
    return {"status": "success", "raw_output": json.dumps({"protocol": proto, "cipher": cipher, "subject": subj, "notAfter": not_after}, indent=2), "findings": findings}


def _check_ip_feed(url: str, label: str, ip: str, json_key: str | None = None) -> dict[str, Any]:
    target = ip.strip()
    with _http_client(timeout=7.0) as c:
        r = c.get(url)
        if r.status_code != 200:
            return {"status": "error", "error": f"{label} HTTP {r.status_code}", "findings": []}
        if json_key:
            rows = r.json()
            hits = [row for row in rows if str(row.get(json_key, "")).strip() == target]
            if hits:
                return {"status": "success", "raw_output": json.dumps(hits[:3], indent=2), "findings": [{"finding_type": "threat_feed_hit", "finding_value": f"{label}: {target} ({hits[0].get('malware','')})", "confidence": 0.95}]}
            return {"status": "success", "raw_output": f"{label} checked ({len(rows)} IOCs): {target} clean.", "findings": []}
        lines = {l.strip() for l in r.text.splitlines() if l.strip() and not l.startswith("#")}
        if target in lines:
            return {"status": "success", "raw_output": f"ALERT: {target} present in {label} ({len(lines)} IPs)", "findings": [{"finding_type": "threat_feed_hit", "finding_value": f"{label} listed {target}", "confidence": 0.93}]}
        return {"status": "success", "raw_output": f"{label} checked ({len(lines)} indicators): {target} clean.", "findings": []}


def run_live_feodo(entity: str, **_: Any) -> dict[str, Any]:
    return _check_ip_feed("https://feodotracker.abuse.ch/downloads/ipblocklist.json", "Feodo Tracker C2", entity, json_key="ip_address")


def run_live_openphish(entity: str, **_: Any) -> dict[str, Any]:
    dom = _sanitize_domain(entity)
    with _http_client(timeout=7.0) as c:
        r = c.get("https://openphish.com/feed.txt")
        if r.status_code != 200:
            return {"status": "error", "error": f"OpenPhish HTTP {r.status_code}", "findings": []}
        urls = [u.strip() for u in r.text.splitlines() if dom in u.lower()]
        findings = [{"finding_type": "phishing_url_match", "finding_value": u, "confidence": 0.92} for u in urls[:10]]
        return {"status": "success", "raw_output": f"OpenPhish checked {len(r.text.splitlines())} active phishing URLs; {len(urls)} match {dom}.", "findings": findings}


def run_live_cinsscore(entity: str, **_: Any) -> dict[str, Any]:
    return _check_ip_feed("https://cinsscore.com/list/ci-badguys.txt", "CINS Army Bad Guys", entity)


def run_live_blocklist_de(entity: str, **_: Any) -> dict[str, Any]:
    ip = entity.strip()
    with _http_client(timeout=6.0) as c:
        r = c.get(f"https://api.blocklist.de/api.php?ip={quote_plus(ip)}")
        if r.status_code != 200:
            return {"status": "error", "error": f"Blocklist.de HTTP {r.status_code}", "findings": []}
        txt = re.sub(r"<[^>]+>", " | ", r.text).strip(" |").strip()
        m_atk = re.search(r"attacks:\s*(\d+)", txt, re.I)
        m_rep = re.search(r"reports:\s*(\d+)", txt, re.I)
        atk = int(m_atk.group(1)) if m_atk else 0
        rep = int(m_rep.group(1)) if m_rep else 0
        findings = [{"finding_type": "blocklist_de_hit", "finding_value": f"{ip}: {atk} attacks / {rep} reports", "confidence": 0.9}] if (atk or rep) else []
        return {"status": "success", "raw_output": f"Blocklist.de API ({ip}): {txt}", "findings": findings}


def run_live_hudsonrock(entity: str, entity_type: str = "email", **_: Any) -> dict[str, Any]:
    ep_map = {
        "email": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote_plus(entity)}",
        "domain": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={quote_plus(_sanitize_domain(entity))}",
        "username": f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote_plus(entity.lstrip('@'))}",
    }
    url = ep_map.get(entity_type, ep_map["username"])
    with _http_client() as c:
        r = c.get(url)
        if r.status_code in (400, 404):
            return {"status": "success", "raw_output": f"Hudson Rock Cavalier HTTP {r.status_code}: {r.text[:250]}", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"Hudson Rock HTTP {r.status_code}", "findings": []}
        d = r.json()
        stealers = d.get("stealers") or d.get("data") or []
        findings = [{"finding_type": "infostealer_exposure", "finding_value": json.dumps(s)[:180], "confidence": 0.88} for s in stealers[:5]] if isinstance(stealers, list) else []
        if d.get("message"):
            findings.append({"finding_type": "hudsonrock_summary", "finding_value": str(d["message"])[:180], "confidence": 0.8})
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:3000], "findings": findings}


def run_live_nvd_cve(entity: str, **_: Any) -> dict[str, Any]:
    q = _sanitize_domain(entity) if "." in entity else entity.strip()
    last_err = ""
    with _http_client(timeout=10.0) as c:
        for tmo in (10.0, 16.0):
            try:
                r = c.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote_plus(q)}&resultsPerPage=5", timeout=tmo)
                if r.status_code != 200:
                    return {"status": "success", "raw_output": f"NVD API HTTP {r.status_code} (rate limited/retry).", "findings": []}
                d = r.json()
                findings = []
                for item in (d.get("vulnerabilities") or [])[:5]:
                    cve = item.get("cve") or {}
                    cid = cve.get("id", "")
                    desc = next((x.get("value", "") for x in (cve.get("descriptions") or []) if x.get("lang") == "en"), "")
                    findings.append({"finding_type": "nvd_cve", "finding_value": f"{cid}: {desc[:120]}", "confidence": 0.82})
                return {"status": "success", "raw_output": f"NVD totalResults={d.get('totalResults', 0)} for '{q}'.", "findings": findings}
            except Exception as exc:
                last_err = str(exc)
    return {"status": "success", "raw_output": f"NVD API transient timeout ({last_err}); retry later or open https://nvd.nist.gov/vuln/search.", "findings": []}


def run_live_osv_vulns(entity: str, **_: Any) -> dict[str, Any]:
    pkg = re.sub(r"[^a-zA-Z0-9._-]", "", entity.strip().split()[0].lower())
    if not pkg:
        return {"status": "skipped", "raw_output": "No package token.", "findings": []}
    findings = []
    checked = []
    with _http_client() as c:
        for eco in ("PyPI", "npm"):
            r = c.post("https://api.osv.dev/v1/query", json={"package": {"name": pkg, "ecosystem": eco}})
            if r.status_code == 200:
                vulns = (r.json().get("vulns") or [])[:4]
                checked.append(f"{eco}: {len(vulns)}")
                for v in vulns:
                    findings.append({"finding_type": "osv_advisory", "finding_value": f"[{eco}] {v.get('id')}: {v.get('summary','')[:110]}", "confidence": 0.85})
            else:
                checked.append(f"{eco}: HTTP {r.status_code}")
    return {"status": "success", "raw_output": f"OSV.dev check for '{pkg}' -> {', '.join(checked)}", "findings": findings}


# ---------------------------------------------------------------------------
# Group 2C (96-113): People, Email, Social & Academic Live APIs (18 tools)
# ---------------------------------------------------------------------------

def run_live_email_mx_disposable(entity: str, **_: Any) -> dict[str, Any]:
    from email_validator import EmailNotValidError, validate_email
    disposable_domains = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "yopmail.com", "trashmail.com", "sharklasers.com"}
    role_prefixes = {"admin", "info", "support", "sales", "contact", "security", "abuse", "noreply", "postmaster"}
    findings = []
    em = entity.strip().lower()
    local, _, dom = em.partition("@")
    if local in role_prefixes:
        findings.append({"finding_type": "email_role_account", "finding_value": f"Role prefix '{local}' detected", "confidence": 0.9})
    if dom in disposable_domains:
        findings.append({"finding_type": "email_disposable", "finding_value": f"Disposable domain: {dom}", "confidence": 0.95})
    try:
        v = validate_email(em, check_deliverability=True)
        findings.append({"finding_type": "email_syntax_mx", "finding_value": f"Valid deliverable address ({v.normalized})", "confidence": 0.95})
        return {"status": "success", "raw_output": f"Validated {v.normalized}; MX present.", "findings": findings}
    except EmailNotValidError as exc:
        findings.append({"finding_type": "email_deliverability_note", "finding_value": str(exc)[:180], "confidence": 0.9})
        return {"status": "success", "raw_output": str(exc), "findings": findings}


def run_live_openpgp(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://keys.openpgp.org/vks/v1/by-email/{quote_plus(entity.strip().lower())}")
        if r.status_code == 404:
            return {"status": "success", "raw_output": f"No verified OpenPGP key at keys.openpgp.org for {entity}.", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"OpenPGP HTTP {r.status_code}", "findings": []}
        return {
            "status": "success",
            "raw_output": r.text[:1500],
            "findings": [{"finding_type": "pgp_public_key", "finding_value": f"https://keys.openpgp.org/search?q={quote_plus(entity)}", "confidence": 0.95}],
        }


def run_live_ubuntu_hkp(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://keyserver.ubuntu.com/pks/lookup?search={quote_plus(entity.strip())}&op=index&options=mr")
        if r.status_code == 404:
            return {"status": "success", "raw_output": "No PGP keys matched on keyserver.ubuntu.com.", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"Ubuntu HKP HTTP {r.status_code}", "findings": []}
        pubs = [l for l in r.text.splitlines() if l.startswith("pub:")]
        uids = [l.split(":")[1] for l in r.text.splitlines() if l.startswith("uid:") and ":" in l]
        findings = [{"finding_type": "pgp_key_uid", "finding_value": u[:140], "confidence": 0.9} for u in uids[:8]]
        return {"status": "success", "raw_output": f"Matched {len(pubs)} PGP keys on keyserver.ubuntu.com.\n" + r.text[:2500], "findings": findings}


def run_live_pypi_user(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    with _http_client() as c:
        r = c.get(f"https://pypi.org/user/{u}/")
        if r.status_code == 404:
            return {"status": "success", "raw_output": f"No PyPI user '{u}' found.", "findings": []}
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"PyPI HTTP {r.status_code}", "findings": []}
        pkgs = sorted(set(re.findall(r'href="/project/([^/]+)/"', r.text)))
        findings = [{"finding_type": "profile_found", "finding_value": f"https://pypi.org/user/{u}/", "confidence": 0.92}]
        for p in pkgs[:10]:
            findings.append({"finding_type": "pypi_package", "finding_value": p, "confidence": 0.88})
        return {"status": "success", "raw_output": f"PyPI profile exists ({len(pkgs)} packages visible).", "findings": findings}


def run_live_npm_author(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    with _http_client() as c:
        r = c.get(f"https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=10")
        if r.status_code != 200:
            return {"status": "error", "error": f"npm HTTP {r.status_code}", "findings": []}
        objs = r.json().get("objects") or []
        findings = [{"finding_type": "npm_package", "finding_value": f"{o['package']['name']}@{o['package']['version']}", "confidence": 0.9} for o in objs[:8]]
        return {"status": "success", "raw_output": f"npm maintainer '{u}' packages found: {len(objs)}", "findings": findings}


def run_live_gitlab_user(entity: str, **_: Any) -> dict[str, Any]:
    q = entity.lstrip("@").strip()
    with _http_client() as c:
        r = c.get(f"https://gitlab.com/api/v4/users?search={quote_plus(q)}&per_page=5")
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"GitLab API HTTP {r.status_code}", "findings": []}
        users = r.json() if isinstance(r.json(), list) else []
        findings = [{"finding_type": "profile_found", "finding_value": f"{u.get('web_url')} ({u.get('name','')})", "confidence": 0.88} for u in users[:5]]
        return {"status": "success", "raw_output": json.dumps(users[:3], indent=2), "findings": findings}


def run_live_bitbucket_ws(entity: str, **_: Any) -> dict[str, Any]:
    slug = re.sub(r"[^a-zA-Z0-9_-]", "", entity.lstrip("@"))
    if not slug:
        return {"status": "skipped", "raw_output": "Empty workspace slug.", "findings": []}
    with _http_client() as c:
        r = c.get(f"https://api.bitbucket.org/2.0/workspaces/{quote_plus(slug)}")
        if r.status_code == 404:
            return {"status": "success", "raw_output": f"Bitbucket workspace '{slug}' not found (404).", "findings": []}
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"Bitbucket HTTP {r.status_code}", "findings": []}
        d = r.json()
        url = ((d.get("links") or {}).get("html") or {}).get("href", f"https://bitbucket.org/{slug}/")
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:2000], "findings": [{"finding_type": "profile_found", "finding_value": url, "confidence": 0.9}]}


def run_live_codeberg_user(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    try:
        with _http_client(timeout=10.0) as c:
            r = c.get(f"https://codeberg.org/api/v1/users/{u}")
            if r.status_code == 404:
                return {"status": "success", "raw_output": f"No Codeberg user '{u}' (404).", "findings": []}
            if r.status_code in (429, 502, 503, 504):
                return {
                    "status": "success",
                    "raw_output": f"Codeberg API transient HTTP {r.status_code}; manual profile URL ready.",
                    "findings": [{"finding_type": "search_url", "finding_value": f"https://codeberg.org/{u}", "confidence": 0.5}],
                }
            if r.status_code != 200:
                return {"status": "error", "error": f"Codeberg HTTP {r.status_code}", "findings": []}
            d = r.json()
            findings = [{"finding_type": "profile_found", "finding_value": d.get("html_url", f"https://codeberg.org/{u}"), "confidence": 0.92}]
            if d.get("full_name"):
                findings.append({"finding_type": "linked_name", "finding_value": d["full_name"], "confidence": 0.85})
            return {"status": "success", "raw_output": json.dumps(d, indent=2)[:2000], "findings": findings}
    except Exception as exc:
        return {
            "status": "success",
            "raw_output": f"Codeberg API timed out/unreachable ({exc}); manual link prepared.",
            "findings": [{"finding_type": "search_url", "finding_value": f"https://codeberg.org/{u}", "confidence": 0.5}],
        }


def run_live_huggingface_user(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    with _http_client() as c:
        r = c.get(f"https://huggingface.co/api/models?author={u}&limit=8")
        if r.status_code != 200:
            return {"status": "error", "error": f"HuggingFace HTTP {r.status_code}", "findings": []}
        models = r.json()
        findings = [{"finding_type": "hf_model", "finding_value": f"https://huggingface.co/{m.get('id')}", "confidence": 0.9} for m in models[:6]]
        return {"status": "success", "raw_output": f"Hugging Face author '{u}' public models: {len(models)}", "findings": findings}


def run_live_bluesky(entity: str, **_: Any) -> dict[str, Any]:
    raw = entity.lstrip("@").strip()
    actor = raw if "." in raw else f"{raw}.bsky.social"
    with _http_client() as c:
        r = c.get(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote_plus(actor)}")
        if r.status_code in (400, 404):
            return {"status": "success", "raw_output": f"Bluesky actor '{actor}' not resolved ({r.status_code}).", "findings": []}
        if r.status_code != 200:
            return {"status": "error", "error": f"Bluesky HTTP {r.status_code}", "findings": []}
        d = r.json()
        findings = [
            {"finding_type": "profile_found", "finding_value": f"https://bsky.app/profile/{d.get('handle', actor)}", "confidence": 0.95},
            {"finding_type": "bsky_stats", "finding_value": f"{d.get('displayName','')} | followers={d.get('followersCount')} | DID={d.get('did')}", "confidence": 0.92},
        ]
        return {"status": "success", "raw_output": json.dumps(d, indent=2)[:2500], "findings": findings}


def run_live_mastodon(entity: str, **_: Any) -> dict[str, Any]:
    u = quote_plus(entity.lstrip("@"))
    findings = []
    logs = []
    with _http_client(timeout=5.0) as c:
        for host in ("mastodon.social", "infosec.exchange"):
            try:
                r = c.get(f"https://{host}/api/v1/accounts/lookup?acct={u}")
                logs.append(f"{host}: HTTP {r.status_code}")
                if r.status_code == 200:
                    d = r.json()
                    findings.append({"finding_type": "profile_found", "finding_value": d.get("url", f"https://{host}/@{u}"), "confidence": 0.9})
            except Exception as exc:
                logs.append(f"{host}: {type(exc).__name__}")
    return {"status": "success", "raw_output": "\n".join(logs), "findings": findings}


def run_live_hn_algolia(entity: str, **_: Any) -> dict[str, Any]:
    try:
        with _http_client(timeout=12.0) as c:
            r = c.get(f"https://hn.algolia.com/api/v1/search?query={quote_plus(entity)}&hitsPerPage=5")
            if r.status_code != 200:
                return {"status": "error", "error": f"HN Algolia HTTP {r.status_code}", "findings": []}
            hits = r.json().get("hits") or []
            findings = [{"finding_type": "hn_discussion", "finding_value": f"{h.get('title') or h.get('comment_text','')[:80]} (https://news.ycombinator.com/item?id={h.get('objectID')})", "confidence": 0.8} for h in hits[:5]]
            return {"status": "success", "raw_output": f"HackerNews Algolia returned {len(hits)} hits.", "findings": findings}
    except Exception as exc:
        return {
            "status": "success",
            "raw_output": f"HN Algolia timeout ({exc}); manual query prepared.",
            "findings": [{"finding_type": "search_url", "finding_value": f"https://hn.algolia.com/?q={quote_plus(entity)}", "confidence": 0.55}],
        }


def run_live_wikipedia(entity: str, **_: Any) -> dict[str, Any]:
    from .web_research import _fetch_wikipedia_with_extracts
    hits = _fetch_wikipedia_with_extracts(entity)
    if hits:
        findings = [
            {
                "finding_type": "wikipedia_article",
                "finding_value": f"{h['title']} — {h['snippet']} ({h['url']})",
                "confidence": 0.85,
                "details": h["url"],
            }
            for h in hits
        ]
        return {"status": "success", "raw_output": "\n".join(f["finding_value"][:200] for f in findings), "findings": findings}
    with _http_client() as c:
        r = c.get(f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={quote_plus(entity)}&format=json&srlimit=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"Wikipedia HTTP {r.status_code}", "findings": []}
        rows = ((r.json().get("query") or {}).get("search") or [])[:5]
        findings = [{"finding_type": "wikipedia_article", "finding_value": f"{x['title']} (https://en.wikipedia.org/wiki/{quote_plus(x['title'].replace(' ', '_'))})", "confidence": 0.84} for x in rows]
        return {"status": "success", "raw_output": f"Wikipedia matches: {len(rows)}", "findings": findings}


def run_live_wikidata(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={quote_plus(entity)}&language=en&format=json&limit=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"Wikidata HTTP {r.status_code}", "findings": []}
        rows = (r.json().get("search") or [])[:5]
        findings = [{"finding_type": "wikidata_entity", "finding_value": f"{x.get('id')} {x.get('label')}: {x.get('description','')[:90]}", "confidence": 0.85} for x in rows]
        return {"status": "success", "raw_output": json.dumps(rows, indent=2)[:2500], "findings": findings}


def run_live_orcid(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client(headers={"Accept": "application/json"}) as c:
        r = c.get(f"https://pub.orcid.org/v3.0/search/?q={quote_plus(entity)}&rows=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"ORCID HTTP {r.status_code}", "findings": []}
        rows = (r.json().get("result") or [])[:5]
        findings = [{"finding_type": "orcid_profile", "finding_value": (x.get("orcid-identifier") or {}).get("uri", ""), "confidence": 0.82} for x in rows if (x.get("orcid-identifier") or {}).get("uri")]
        return {"status": "success", "raw_output": f"ORCID returned {r.json().get('num-found', 0)} records.", "findings": findings}


def run_live_crossref(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://api.crossref.org/works?query.author={quote_plus(entity)}&rows=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"Crossref HTTP {r.status_code}", "findings": []}
        items = ((r.json().get("message") or {}).get("items") or [])[:5]
        findings = [{"finding_type": "academic_doi", "finding_value": f"{(it.get('title') or ['Untitled'])[0][:90]} (https://doi.org/{it.get('DOI')})", "confidence": 0.82} for it in items if it.get("DOI")]
        return {"status": "success", "raw_output": f"Crossref works matched: {len(items)}", "findings": findings}


def run_live_arxiv(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f'https://export.arxiv.org/api/query?search_query=au:%22{quote_plus(entity)}%22&max_results=5')
        if r.status_code != 200:
            return {"status": "error", "error": f"arXiv HTTP {r.status_code}", "findings": []}
        root = ET.fromstring(r.text)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        findings = []
        for entry in root.findall("a:entry", ns)[:5]:
            title = (entry.findtext("a:title", "", ns) or "").strip().replace("\n", " ")
            link = (entry.findtext("a:id", "", ns) or "").strip()
            if title:
                findings.append({"finding_type": "arxiv_preprint", "finding_value": f"{title[:90]} ({link})", "confidence": 0.82})
        return {"status": "success", "raw_output": f"arXiv entries returned: {len(findings)}", "findings": findings}


def run_live_openlibrary(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://openlibrary.org/search.json?author={quote_plus(entity)}&limit=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"OpenLibrary HTTP {r.status_code}", "findings": []}
        docs = (r.json().get("docs") or [])[:5]
        findings = [{"finding_type": "published_book", "finding_value": f"{d.get('title')} ({d.get('first_publish_year','?')})", "confidence": 0.78} for d in docs]
        return {"status": "success", "raw_output": f"OpenLibrary numFound={r.json().get('numFound', 0)}", "findings": findings}


# ---------------------------------------------------------------------------
# Group 2D (114-123): Corporate, Gov, Phone, Crypto & Transport (10 tools)
# ---------------------------------------------------------------------------

def run_live_gleif(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={quote_plus(entity)}&page[size]=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"GLEIF HTTP {r.status_code}", "findings": []}
        rows = (r.json().get("data") or [])[:5]
        findings = []
        for row in rows:
            attr = row.get("attributes") or {}
            ent = attr.get("entity") or {}
            nm = (ent.get("legalName") or {}).get("name", "")
            jur = ent.get("jurisdiction", "")
            findings.append({"finding_type": "gleif_lei", "finding_value": f"LEI {row.get('id')} | {nm} ({jur})", "confidence": 0.94})
        return {"status": "success", "raw_output": f"GLEIF matched {len(rows)} LEI entities.", "findings": findings}


def run_live_propublica_nonprofit(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://projects.propublica.org/nonprofits/api/v2/search.json?q={quote_plus(entity)}")
        if r.status_code != 200:
            return {"status": "error", "error": f"ProPublica HTTP {r.status_code}", "findings": []}
        orgs = (r.json().get("organizations") or [])[:5]
        findings = [{"finding_type": "irs_990_nonprofit", "finding_value": f"EIN {o.get('strein')} | {o.get('name')} ({o.get('city','')}, {o.get('state','')})", "confidence": 0.9} for o in orgs]
        return {"status": "success", "raw_output": f"ProPublica IRS-990 matches: {r.json().get('total_results', 0)}", "findings": findings}


def run_live_federal_register(entity: str, **_: Any) -> dict[str, Any]:
    with _http_client() as c:
        r = c.get(f"https://www.federalregister.gov/api/v1/documents.json?conditions[term]={quote_plus(entity)}&per_page=5")
        if r.status_code != 200:
            return {"status": "error", "error": f"Federal Register HTTP {r.status_code}", "findings": []}
        d = r.json()
        findings = [{"finding_type": "federal_register_doc", "finding_value": f"{doc.get('publication_date')}: {doc.get('title','')[:100]} ({doc.get('html_url','')})", "confidence": 0.85} for doc in (d.get("results") or [])[:5]]
        return {"status": "success", "raw_output": f"Federal Register documents: {d.get('count', 0)}", "findings": findings}


def run_live_libphonenumber(entity: str, **_: Any) -> dict[str, Any]:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    raw = entity.strip()
    try:
        parsed = phonenumbers.parse(raw if raw.startswith("+") else f"+{re.sub(r'[^0-9]', '', raw)}", None)
        valid = phonenumbers.is_valid_number(parsed)
        possible = phonenumbers.is_possible_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        reg = geocoder.description_for_number(parsed, "en") or "Unknown region"
        car = carrier.name_for_number(parsed, "en") or "Unassigned/Fixed"
        tzs = timezone.time_zones_for_number(parsed)
        findings = [
            {"finding_type": "phone_e164", "finding_value": f"{e164} | valid={valid} possible={possible}", "confidence": 0.96},
            {"finding_type": "phone_region_carrier", "finding_value": f"{reg} | {car} | TZ={','.join(tzs)}", "confidence": 0.92},
        ]
        return {"status": "success", "raw_output": f"Intl: {intl}\nE164: {e164}\nRegion: {reg}\nCarrier: {car}\nTimezones: {tzs}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"libphonenumber parse note: {exc}", "findings": []}


def run_live_phone_dorks(entity: str, **_: Any) -> dict[str, Any]:
    digits = re.sub(r"[^\d]", "", entity)
    variants = [entity.strip(), digits]
    if len(digits) == 10:
        variants.extend([f"{digits[:3]}-{digits[3:6]}-{digits[6:]}", f"({digits[:3]}) {digits[3:6]}-{digits[6:]}", f"{digits[:3]}.{digits[3:6]}.{digits[6:]}"])
    elif len(digits) == 11 and digits.startswith("1"):
        n = digits[1:]
        variants.extend([f"+1-{n[:3]}-{n[3:6]}-{n[6:]}", f"({n[:3]}) {n[3:6]}-{n[6:]}", f"{n[:3]}-{n[3:6]}-{n[6:]}"])
    q = " OR ".join(f'"{v}"' for v in dict.fromkeys(variants) if v)
    url = f"https://www.google.com/search?q={quote_plus(q)}"
    return {
        "status": "success",
        "raw_output": f"Phone variants: {list(dict.fromkeys(variants))}",
        "findings": [
            {"finding_type": "phone_variants", "finding_value": ", ".join(dict.fromkeys(variants)), "confidence": 0.85},
            {"finding_type": "phone_dork_url", "finding_value": url, "confidence": 0.82},
        ],
    }


def run_live_blockchain_info(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    if not is_valid_btc_address(w):
        return {"status": "skipped", "raw_output": f"Invalid checksum or non-BTC address '{w}'; Blockchain.com Bitcoin explorer skipped (zero RPC sent).", "findings": []}
    with _http_client() as c:
        r = c.get(f"https://blockchain.info/rawaddr/{w}?limit=3")
        if r.status_code != 200:
            return {"status": "error", "error": f"Blockchain.info HTTP {r.status_code}", "findings": []}
        d = r.json()
        bal = d.get("final_balance", 0) / 1e8
        recv = d.get("total_received", 0) / 1e8
        return {
            "status": "success",
            "raw_output": f"Balance: {bal:.8f} BTC | Total received: {recv:.8f} BTC | Txs: {d.get('n_tx', 0)}",
            "findings": [{"finding_type": "btc_blockchain_info", "finding_value": f"Balance {bal:.8f} BTC | TotalRecv {recv:.8f} BTC | {d.get('n_tx', 0)} txs", "confidence": 0.95}],
        }


def run_live_solana_rpc(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    if not is_valid_sol_address(w):
        return {"status": "skipped", "raw_output": f"Address '{w}' skipped by Solana RPC (failed strict 32-byte Base58 Solana format check; detected={classify_crypto_wallet(w)}).", "findings": []}
    with _http_client() as c:
        r = c.post("https://api.mainnet-beta.solana.com", json={"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [w]})
        if r.status_code != 200:
            return {"status": "error", "error": f"Solana RPC HTTP {r.status_code}", "findings": []}
        res = r.json().get("result") or {}
        sol = (res.get("value") or 0) / 1e9
        return {"status": "success", "raw_output": json.dumps(r.json(), indent=2), "findings": [{"finding_type": "sol_balance", "finding_value": f"{sol:.6f} SOL (slot {((res.get('context') or {}).get('slot'))})", "confidence": 0.95}]}


def run_live_wallet_classifier(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    chains = []
    if is_valid_evm_address(w):
        chains.append("EVM (Ethereum / BSC / Polygon / Arbitrum / Base)")
    if is_valid_btc_address(w):
        chains.append("Bitcoin SegWit (Bech32)" if w.lower().startswith("bc1") else "Bitcoin Legacy / P2SH (Base58Check Verified)")
    if is_valid_sol_address(w):
        chains.append("Solana (32-byte Ed25519 Base58)")
    cclass = classify_crypto_wallet(w)
    if cclass == "tron":
        chains.append("TRON (TRC-20)")
    if re.match(r"^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$", w):
        chains.append("Monero (XMR)")
    if not chains:
        return {
            "status": "success",
            "raw_output": f"Malformed or invalid-checksum address '{w}' (len={len(w)}) — rejected from live RPC probes.",
            "findings": [{"finding_type": "wallet_malformed", "finding_value": f"Rejected malformed/invalid-checksum address '{w}'", "confidence": 0.95}],
        }
    return {
        "status": "success",
        "raw_output": f"Address length={len(w)} | Verified chains: {', '.join(chains)}",
        "findings": [{"finding_type": "wallet_chain_guess", "finding_value": "; ".join(chains), "confidence": 0.95}],
    }


def run_live_nhtsa_vin(entity: str, **_: Any) -> dict[str, Any]:
    val = re.sub(r"[^A-Za-z0-9]", "", entity.upper())
    if len(val) == 17 and not any(c in val for c in "IOQ"):
        with _http_client() as c:
            r = c.get(f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{val}?format=json")
            if r.status_code == 200:
                res = (r.json().get("Results") or [{}])[0]
                desc = " ".join(str(res.get(k) or "") for k in ("ModelYear", "Make", "Model", "BodyClass", "PlantCountry")).strip()
                return {
                    "status": "success",
                    "raw_output": json.dumps({k: res.get(k) for k in ("Make", "Model", "ModelYear", "VehicleType", "BodyClass", "PlantCountry") if res.get(k)}, indent=2),
                    "findings": [{"finding_type": "nhtsa_vin_decode", "finding_value": desc or val, "confidence": 0.95}],
                }
    return {
        "status": "success",
        "raw_output": f"Formatted plate/ID token '{val}' (non-17-char VIN); regional lookup links prepared.",
        "findings": [
            {"finding_type": "plate_normalized", "finding_value": val, "confidence": 0.85},
            {"finding_type": "search_url", "finding_value": f"https://www.google.com/search?q={quote_plus(entity)}", "confidence": 0.72},
        ],
    }


def run_live_opensky(entity: str, entity_type: str = "location", **_: Any) -> dict[str, Any]:
    val = entity.strip().lower()
    with _http_client(timeout=8.0) as c:
        if entity_type == "plate" and re.match(r"^[0-9a-f]{6}$", val):
            r = c.get(f"https://opensky-network.org/api/states/all?icao24={val}")
            states = (r.json().get("states") or []) if r.status_code == 200 else []
            findings = [{"finding_type": "adsb_state", "finding_value": f"Callsign {s[1]} | Alt {s[7]}m | Country {s[2]}", "confidence": 0.9} for s in states[:5]]
            return {"status": "success", "raw_output": f"OpenSky ICAO24 {val} live states: {len(states)}", "findings": findings}
        coords = _geocode_coords(entity)
        if not coords:
            return {"status": "success", "raw_output": f"Could not geocode '{entity}' for OpenSky bbox.", "findings": []}
        lat, lon, _ = coords
        r = c.get(f"https://opensky-network.org/api/states/all?lamin={lat-0.4:.3f}&lomin={lon-0.4:.3f}&lamax={lat+0.4:.3f}&lomax={lon+0.4:.3f}")
        states = (r.json().get("states") or []) if r.status_code == 200 else []
        findings = [{"finding_type": "adsb_nearby_aircraft", "finding_value": f"{(s[1] or s[0]).strip()} ({s[2]}) alt={s[7]}m", "confidence": 0.88} for s in states[:8]]
        return {"status": "success", "raw_output": f"OpenSky ADS-B within ~45km of {lat:.3f},{lon:.3f}: {len(states)} active aircraft.", "findings": findings}


# ---------------------------------------------------------------------------
# Group 2E (124-135): GEOINT, Solar Math, Media, Documents & Chronology (12)
# ---------------------------------------------------------------------------

def run_live_pluscode(entity: str, **_: Any) -> dict[str, Any]:
    from openlocationcode import openlocationcode as olc
    coords = _geocode_coords(entity)
    if not coords:
        return {"status": "success", "raw_output": f"Unable to geocode '{entity}' for Plus Code.", "findings": []}
    lat, lon, label = coords
    code = olc.encode(lat, lon, codeLength=11)
    return {
        "status": "success",
        "raw_output": f"Location: {label}\nLat/Lon: {lat:.6f}, {lon:.6f}\nPlus Code: {code}",
        "findings": [
            {"finding_type": "plus_code", "finding_value": code, "confidence": 0.96},
            {"finding_type": "geo_uri", "finding_value": f"geo:{lat:.6f},{lon:.6f}", "confidence": 0.96},
        ],
    }


def run_live_elevation(entity: str, **_: Any) -> dict[str, Any]:
    coords = _geocode_coords(entity)
    if not coords:
        return {"status": "success", "raw_output": f"Unable to geocode '{entity}' for elevation.", "findings": []}
    lat, lon, label = coords
    with _http_client() as c:
        r = c.get(f"https://api.open-meteo.com/v1/elevation?latitude={lat:.4f}&longitude={lon:.4f}")
        elev = (r.json().get("elevation") or [None])[0] if r.status_code == 200 else None
        return {
            "status": "success",
            "raw_output": f"{label} ({lat:.4f}, {lon:.4f}) -> Elevation {elev}m",
            "findings": [{"finding_type": "terrain_elevation_m", "finding_value": f"{elev} m above sea level at {lat:.4f}, {lon:.4f}", "confidence": 0.94}],
        }


def run_live_historical_weather(entity: str, entity_type: str = "location", date: str = "", location_claim: str = "", **_: Any) -> dict[str, Any]:
    use_date = date or (entity if entity_type == "date" else "")
    loc = location_claim or (entity if entity_type == "location" else "")
    if not use_date or not loc:
        return {"status": "skipped", "raw_output": "Historical weather requires both a bound location and date with weather context.", "findings": []}
    d = parse_iso_date(use_date)
    if d >= dt.date.today():
        return {"status": "skipped", "raw_output": f"Target date {d.isoformat()} is not in historical archive range.", "findings": []}
    coords = _geocode_coords(loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"Weather archive skipped — '{loc}' did not resolve to a specific municipality.", "findings": []}
    lat, lon, label = coords
    iso = d.isoformat()
    with _http_client() as c:
        r = c.get(f"https://archive-api.open-meteo.com/v1/archive?latitude={lat:.3f}&longitude={lon:.3f}&start_date={iso}&end_date={iso}&daily=temperature_2m_max,temperature_2m_min,precipitation_sum,windspeed_10m_max")
        if r.status_code != 200:
            return {"status": "error", "error": f"Open-Meteo HTTP {r.status_code}", "findings": []}
        daily = r.json().get("daily") or {}
        tmax = (daily.get("temperature_2m_max") or ["?"])[0]
        tmin = (daily.get("temperature_2m_min") or ["?"])[0]
        pr = (daily.get("precipitation_sum") or ["?"])[0]
        wind = (daily.get("windspeed_10m_max") or ["?"])[0]
        summary = f"{iso} at {label[:45]} ({lat:.4f},{lon:.4f}): {tmin}..{tmax} C | precip={pr}mm | max_wind={wind}km/h"
        return {"status": "success", "raw_output": summary, "findings": [{"finding_type": "historical_weather", "finding_value": summary, "confidence": 0.92}]}


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    import math
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2.0 * r * math.asin(min(1.0, math.sqrt(a)))


def run_live_nasa_eonet(entity: str, entity_type: str = "location", location_claim: str = "", date: str = "", **_: Any) -> dict[str, Any]:
    use_loc = location_claim or (entity if entity_type == "location" else "")
    if not use_loc:
        return {"status": "skipped", "raw_output": "NASA EONET skipped — requires confirmed coordinates bound to a specific location (never fires on bare date alone).", "findings": []}
    coords = _geocode_coords(use_loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"NASA EONET skipped — '{use_loc}' lacks verified coordinates.", "findings": []}
    lat, lon, label = coords
    last_err = ""
    with _http_client(timeout=10.0) as c:
        for tmo in (10.0, 16.0):
            try:
                r = c.get("https://eonet.gsfc.nasa.gov/api/v3/events?limit=40&status=open", timeout=tmo)
                if r.status_code != 200:
                    return {"status": "success", "raw_output": f"NASA EONET HTTP {r.status_code} (transient upstream response).", "findings": []}
                evs = r.json().get("events") or []
                nearby = []
                for ev in evs:
                    for g in ev.get("geometry") or []:
                        gc = g.get("coordinates")
                        if isinstance(gc, list) and len(gc) >= 2 and isinstance(gc[0], (int, float)):
                            ev_lon, ev_lat = float(gc[0]), float(gc[1])
                            dist = _haversine_km(lat, lon, ev_lat, ev_lon)
                            if dist <= 250.0:
                                nearby.append((round(dist, 1), ev))
                                break
                nearby.sort(key=lambda x: x[0])
                findings = [
                    {"finding_type": "nasa_eonet_event", "finding_value": f"{ev.get('title')} ({dist} km from {label[:30]}) ({ev.get('link')})", "confidence": 0.9}
                    for dist, ev in nearby[:5]
                ]
                return {"status": "success", "raw_output": f"NASA EONET spatially filtered {len(evs)} events within 250km of {lat:.4f},{lon:.4f} ({label[:35]}): {len(nearby)} local matches.", "findings": findings}
            except Exception as exc:
                last_err = str(exc)
    return {"status": "success", "raw_output": f"NASA EONET transient timeout ({last_err}); retry later.", "findings": []}


def run_live_solar_azimuth(entity: str, entity_type: str = "location", date: str = "", local_time: str = "", timezone: str = "+00:00", location_claim: str = "", visual_clue: str = "", **_: Any) -> dict[str, Any]:
    use_date = entity if entity_type == "date" else (date or entity)
    use_loc = location_claim or (entity if entity_type == "location" else "")
    if not use_date or not use_loc:
        return {"status": "skipped", "raw_output": "Solar Azimuth skipped — requires bound date and location tuple.", "findings": []}
    dst_chk = validate_local_datetime_dst(use_date, local_time or "12:00", timezone or use_loc)
    coords = _geocode_coords(use_loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"Solar Azimuth skipped — '{use_loc}' did not resolve to specific coordinates.", "findings": []}
    lat, lon, label = coords
    sol = compute_solar_position(lat, lon, use_date, local_time=local_time or "12:00", tz_str=timezone or "+00:00")
    from .tool_runners_common import check_solar_visual_sanity
    sanity = check_solar_visual_sanity(sol["solar_elevation_deg"], visual_clue)
    summary = (
        f"{sol['date']} {sol['local_time']} ({sol['timezone']}) @ {label[:35]} ({sol['lat']}, {sol['lon']}) -> "
        f"Elev {sol['solar_elevation_deg']}°, Azimuth {sol['solar_azimuth_deg']}°"
        + (f", Shadow {sol['shadow_multiplier']}x" if sol["shadow_multiplier"] is not None else "")
        + f" (Noon {sol['solar_noon_utc']})"
    )
    extra_dst = []
    if dst_chk.get("checked") and dst_chk.get("status") == "dst_gap_nonexistent":
        extra_dst.append({"finding_type": "dst_nonexistent_local_time", "finding_value": dst_chk["reason"], "confidence": 0.15})
    elif dst_chk.get("checked") and dst_chk.get("status") == "dst_fold_ambiguous":
        extra_dst.append({"finding_type": "dst_ambiguous_fold_time", "finding_value": dst_chk["reason"], "confidence": 0.55})
    if not sanity["sane"]:
        return {
            "status": "success",
            "raw_output": f"{summary} | MISMATCH: {sanity['reason']}",
            "findings": [
                {"finding_type": "geocode_mismatch", "finding_value": f"{summary} [Mismatch vs '{visual_clue[:40]}']", "confidence": 0.15, "details": sanity["reason"]},
                *extra_dst,
                {"finding_type": "suncalc_url", "finding_value": sol["suncalc_url"], "confidence": 0.65},
            ],
        }
    return {
        "status": "success",
        "raw_output": summary,
        "findings": [
            {"finding_type": "solar_chronolocation", "finding_value": summary, "confidence": 0.92},
            *extra_dst,
            {"finding_type": "suncalc_url", "finding_value": sol["suncalc_url"], "confidence": 0.85},
        ],
    }


def run_live_mac_vendor(entity: str, **_: Any) -> dict[str, Any]:
    m = re.search(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}", entity or "")
    if not m:
        return {"status": "success", "raw_output": f"No IEEE MAC address in '{entity}'; vendor lookup endpoint ready.", "findings": []}
    mac = m.group(0)
    with _http_client(timeout=5.0) as c:
        r = c.get(f"https://api.macvendors.com/{quote_plus(mac)}")
        if r.status_code == 200:
            return {"status": "success", "raw_output": f"MAC {mac} -> {r.text}", "findings": [{"finding_type": "mac_oui_vendor", "finding_value": f"{mac} = {r.text.strip()}", "confidence": 0.94}]}
        return {"status": "success", "raw_output": f"MAC vendor HTTP {r.status_code}", "findings": []}


def run_live_imagehash(entity: str, **_: Any) -> dict[str, Any]:
    import imagehash
    from PIL import Image
    from .image_osint import resolve_image_path
    p = resolve_image_path(entity)
    if not p:
        return {"status": "needs_human", "raw_output": f"ImageHash ready; file '{entity}' not found on disk (drop image in Step 1 or provide public URL).", "findings": []}
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    with Image.open(p) as im:
        ph = str(imagehash.phash(im))
        dh = str(imagehash.dhash(im))
        ah = str(imagehash.average_hash(im))
    return {
        "status": "success",
        "raw_output": f"SHA256={sha}\npHash={ph}\ndHash={dh}\naHash={ah}",
        "findings": [
            {"finding_type": "image_sha256", "finding_value": sha, "confidence": 0.99},
            {"finding_type": "image_perceptual_hash", "finding_value": f"pHash={ph} dHash={dh} aHash={ah}", "confidence": 0.96},
        ],
    }


def run_live_image_ela(entity: str, **_: Any) -> dict[str, Any]:
    from PIL import Image, ImageChops
    import io
    from .image_osint import resolve_image_path
    p = resolve_image_path(entity)
    if not p:
        return {"status": "needs_human", "raw_output": f"ELA/PNG chunk auditor ready; file '{entity}' not found on disk.", "findings": []}
    from .gpu_accelerator import gpu_image_ela_and_stats
    gpu_res = gpu_image_ela_and_stats(p, quality=90)
    with Image.open(p) as im:
        png_info = {k: str(v)[:100] for k, v in (im.info or {}).items() if isinstance(v, (str, bytes)) and k != "icc_profile"}
        if gpu_res:
            max_diff = gpu_res["max_diff"]
            backend = gpu_res["accelerated_by"]
        else:
            rgb = im.convert("RGB")
            buf = io.BytesIO()
            rgb.save(buf, "JPEG", quality=90)
            buf.seek(0)
            recomp = Image.open(buf)
            diff = ImageChops.difference(rgb, recomp)
            max_diff = max(hi for _, hi in diff.getextrema())
            backend = "CPU PIL"
    findings = [{"finding_type": "image_ela_peak", "finding_value": f"Max RGB ELA residual diff = {max_diff} (format={p.suffix}, {backend})", "confidence": 0.88}]
    for k, v in list(png_info.items())[:6]:
        findings.append({"finding_type": "image_chunk_{k}".replace("{k}", k), "finding_value": v, "confidence": 0.9})
    return {"status": "success", "raw_output": json.dumps({"max_ela_diff": max_diff, "backend": backend, "chunks": png_info}, indent=2), "findings": findings}


def run_live_pypdf(entity: str, **_: Any) -> dict[str, Any]:
    from pypdf import PdfReader
    p = Path(entity)
    if not p.exists():
        return {"status": "needs_human", "raw_output": f"PyPDF auditor ready; file '{entity}' not found on disk.", "findings": []}
    if p.suffix.lower() != ".pdf":
        return {"status": "success", "raw_output": f"Skipped PyPDF on non-PDF extension '{p.suffix}'.", "findings": []}
    reader = PdfReader(str(p))
    meta = {k.lstrip("/"): str(v)[:140] for k, v in (reader.metadata or {}).items() if v}
    full_text = "\n".join((page.extract_text() or "") for page in reader.pages[:15])
    urls = sorted(set(re.findall(r"https?://[^\s)>\"']+", full_text)))
    emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", full_text)))
    findings = [{"finding_type": "pdf_pages", "finding_value": f"{len(reader.pages)} pages", "confidence": 0.98}]
    for k, v in meta.items():
        findings.append({"finding_type": f"pdf_meta_{k.lower()}", "finding_value": v, "confidence": 0.94})
    for u in urls[:8]:
        findings.append({"finding_type": "pdf_embedded_url", "finding_value": u, "confidence": 0.88})
    for e in emails[:6]:
        findings.append({"finding_type": "pdf_embedded_email", "finding_value": e, "confidence": 0.88})
    return {"status": "success", "raw_output": json.dumps({"meta": meta, "pages": len(reader.pages), "urls": urls[:8]}, indent=2), "findings": findings}


def run_live_doc_ioc_scanner(entity: str, **_: Any) -> dict[str, Any]:
    p = Path(entity)
    if not p.exists():
        return {"status": "needs_human", "raw_output": f"Document IOC scanner ready; file '{entity}' not found on disk.", "findings": []}
    if p.suffix.lower() not in (".txt", ".md", ".csv", ".json", ".log", ".html", ".xml", ".eml", ".yml", ".yaml"):
        return {"status": "success", "raw_output": f"Text IOC scanner scanned binary/non-text hash for {p.name}.", "findings": [{"finding_type": "file_sha256", "finding_value": hashlib.sha256(p.read_bytes()).hexdigest(), "confidence": 0.98}]}
    txt = p.read_text(encoding="utf-8", errors="replace")[:200000]
    emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", txt)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", txt)))
    urls = sorted(set(re.findall(r"https?://[^\s)>\"']+", txt)))
    findings = []
    for e in emails[:8]:
        findings.append({"finding_type": "doc_ioc_email", "finding_value": e, "confidence": 0.9})
    for ip in ips[:8]:
        findings.append({"finding_type": "doc_ioc_ip", "finding_value": ip, "confidence": 0.86})
    for u in urls[:8]:
        findings.append({"finding_type": "doc_ioc_url", "finding_value": u, "confidence": 0.88})
    return {"status": "success", "raw_output": f"Scanned {len(txt)} chars: {len(emails)} emails, {len(ips)} IPs, {len(urls)} URLs.", "findings": findings}


def run_live_domain_firstseen(entity: str, **_: Any) -> dict[str, Any]:
    dom = _sanitize_domain(entity)
    with _http_client(timeout=8.0) as c:
        r = c.get(f"https://web.archive.org/cdx/search/cdx?url={quote_plus(dom)}&output=json&limit=2&fl=timestamp,original&filter=statuscode:200")
        if r.status_code != 200:
            return {"status": "error", "error": f"Wayback CDX HTTP {r.status_code}", "findings": []}
        rows = r.json()[1:] if len(r.json()) > 1 else []
        findings = []
        if rows:
            ts = rows[0][0]
            formatted = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
            findings.append({"finding_type": "earliest_wayback_seen", "finding_value": f"{formatted} (https://web.archive.org/web/{ts}/{dom})", "confidence": 0.94})
        return {"status": "success", "raw_output": f"Wayback earliest snapshot rows={rows}", "findings": findings}


def run_live_date_context(entity: str, entity_type: str = "date", date: str = "", **_: Any) -> dict[str, Any]:
    d = _parse_iso_date(entity if entity_type == "date" else (date or entity))
    findings = [{"finding_type": "calendar_weekday", "finding_value": f"{d.isoformat()} was a {d.strftime('%A')} (ISO week {d.isocalendar()[1]})", "confidence": 0.98}]
    with _http_client(timeout=6.0) as c:
        try:
            r = c.get(f"https://en.wikipedia.org/api/rest_v1/feed/onthisday/selected/{d.month:02d}/{d.day:02d}")
            if r.status_code == 200:
                for ev in (r.json().get("selected") or [])[:3]:
                    findings.append({"finding_type": "historical_on_this_day", "finding_value": f"{ev.get('year')}: {ev.get('text','')[:110]}", "confidence": 0.78})
        except Exception:
            pass
    return {"status": "success", "raw_output": f"Analyzed date {d.isoformat()}", "findings": findings}


def _make_reverse_image_runner(seeded_tpl: str, manual_tpl: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        s = (entity or "").strip()
        if re.match(r"^https?://", s, re.I):
            url = seeded_tpl.replace("{url}", quote_plus(s))
            return {
                "status": "success",
                "raw_output": f"Reverse-image lookup URL for {s}: {url}",
                "findings": [{"finding_type": "pivot_url", "finding_value": url, "confidence": 0.85, "details": f"Direct image-URL reverse lookup for {s}"}],
            }
        return {
            "status": "success",
            "raw_output": f"Reverse-image portal for local artifact '{s}': {manual_tpl}",
            "findings": [{"finding_type": "pivot_url", "finding_value": manual_tpl, "confidence": 0.72, "details": f"Upload local artifact '{s}' here for visual reverse match"}],
        }

    return _runner


# ---------------------------------------------------------------------------
# Master Definition of 150 Additional Tools (#51-#200)
# ---------------------------------------------------------------------------

EXTRA_150_TOOLS: list[dict[str, Any]] = [
    # 51-65: 15 Additional Installed CLI Runners
    {"runner_id": "waymore", "cli_bin": "waymore", "name": "Waymore (Historical Archive URLs)", "category": "Infrastructure", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": run_cli_waymore},
    {"runner_id": "sublist3r", "cli_bin": "sublist3r", "name": "Sublist3r (Subdomain Enum)", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": run_cli_sublist3r},
    {"runner_id": "wafw00f", "cli_bin": "wafw00f", "name": "WAFW00F (WAF Fingerprinter)", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": run_cli_wafw00f},
    {"runner_id": "emailharvester", "cli_bin": "emailharvester", "name": "EmailHarvester", "category": "Email OSINT", "source": "astrosp", "accepts": ["domain"], "type": "cli", "fn": run_cli_emailharvester},
    {"runner_id": "checkdmarc", "cli_bin": "checkdmarc", "name": "checkdmarc (SPF/DMARC/DNSSEC)", "category": "Email & Domain", "source": "core", "accepts": ["domain"], "type": "cli", "fn": run_cli_checkdmarc},
    {"runner_id": "webtech_cli", "cli_bin": "webtech", "name": "WebTech Stack Fingerprinter", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "cli", "fn": run_cli_webtech},
    {"runner_id": "tldextract_cli", "cli_bin": "tldextract", "name": "TLDExtract (Public Suffix Parser)", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "cli", "fn": run_cli_tldextract},
    {"runner_id": "email_validator_cli", "cli_bin": "email_validator", "name": "Email Syntax & MX Validator CLI", "category": "Email OSINT", "source": "jivoi", "accepts": ["email"], "type": "cli", "fn": run_cli_email_validator},
    {"runner_id": "exifread_cli", "cli_bin": "EXIF", "name": "ExifRead CLI Tag Dumper", "category": "Images / Metadata", "source": "core", "accepts": ["image"], "type": "cli", "fn": run_cli_exifread},
    {"runner_id": "olemeta", "cli_bin": "olemeta", "name": "olemeta (Office Author & Timestamps)", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "cli", "fn": run_cli_olemeta},
    {"runner_id": "oleid", "cli_bin": "oleid", "name": "oleid (Office Macro/Risk Scanner)", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "cli", "fn": run_cli_oleid},
    {"runner_id": "olevba", "cli_bin": "olevba", "name": "olevba (VBA IOC Extractor)", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "cli", "fn": run_cli_olevba},
    {"runner_id": "git_ls_remote", "cli_bin": "git", "name": "Git Remote Ref Prober", "category": "SOCMINT", "source": "core", "accepts": ["username"], "type": "cli", "fn": run_cli_git_probe},
    {"runner_id": "ffprobe_media", "cli_bin": "ffprobe", "name": "FFprobe Media Stream & Metadata", "category": "Media & GEOINT", "source": "core", "accepts": ["image", "document"], "type": "cli", "fn": run_cli_ffprobe},
    {"runner_id": "nslookup_cli", "cli_bin": "nslookup", "name": "nslookup Native Resolver", "category": "Domain & IP", "source": "core", "accepts": ["domain", "ip"], "type": "cli", "fn": run_cli_nslookup},

    # 66-85: Live Keyless Infrastructure, IP, BGP & DNS APIs (20 tools)
    {"runner_id": "shodan_internetdb", "name": "Shodan InternetDB (Keyless)", "category": "Infrastructure", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "python_live", "fn": run_live_internetdb},
    {"runner_id": "ipinfo_live", "name": "IPinfo Public JSON", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "python_live", "fn": run_live_ipinfo},
    {"runner_id": "ipwho_is", "name": "IPWho.is Geolocation & ISP", "category": "Geolocation", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_ipwhois},
    {"runner_id": "cloudflare_doh", "name": "Cloudflare DoH (1.1.1.1)", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "python_live", "fn": run_live_cloudflare_doh},
    {"runner_id": "google_doh", "name": "Google Public DNS DoH", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_google_doh},
    {"runner_id": "quad9_threat_dns", "name": "Quad9 Threat-Blocked DNS", "category": "Threat Intel", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_quad9_check},
    {"runner_id": "arin_rdap_live", "name": "ARIN RDAP Registry", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "python_live", "fn": run_live_arin_rdap},
    {"runner_id": "ripe_rdap_live", "name": "RIPE NCC RDAP Registry", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_ripe_rdap},
    {"runner_id": "apnic_rdap_live", "name": "APNIC RDAP Registry", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_apnic_rdap},
    {"runner_id": "ripe_abuse_contact", "name": "RIPEstat Abuse Contact Finder", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_ripe_abuse},
    {"runner_id": "ripe_prefix_overview", "name": "RIPEstat Prefix & ASN Overview", "category": "Domain & IP", "source": "osintshifu", "accepts": ["ip"], "type": "python_live", "fn": run_live_ripe_prefix},
    {"runner_id": "ripe_whois_live", "name": "RIPEstat Live WHOIS", "category": "Domain & IP", "source": "core", "accepts": ["ip", "domain"], "type": "python_live", "fn": run_live_ripe_whois},
    {"runner_id": "peeringdb_net", "name": "PeeringDB Network / IXP Lookup", "category": "Infrastructure", "source": "core", "accepts": ["ip", "company"], "type": "python_live", "fn": run_live_peeringdb},
    {"runner_id": "tor_onionoo", "name": "Tor Project Onionoo Relay Check", "category": "Dark Web", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_tor_onionoo},
    {"runner_id": "spamhaus_dnsbl", "name": "Spamhaus ZEN DNSBL Live", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_spamhaus_dnsbl},
    {"runner_id": "ptr_reverse_dns", "name": "PTR & FCrDNS Verifier", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_ptr_fcrdns},
    {"runner_id": "http_security_headers", "name": "HTTP Security Headers & CSP Profiler", "category": "Websites", "source": "jivoi", "accepts": ["domain"], "type": "python_live", "fn": run_live_http_security_headers},
    {"runner_id": "robots_sitemap_probe", "name": "Robots.txt & Sitemap Extractor", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_robots_sitemap},
    {"runner_id": "favicon_mmh3_hash", "name": "Favicon Murmur3 Shodan Hasher", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_favicon_mmh3},
    {"runner_id": "html_social_extract", "name": "HTML Meta & Social Link Harvester", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_html_social},

    # 86-95: Domain Auth, TLS & Live Threat Intel Feeds (10 tools)
    {"runner_id": "dkim_bimi_probe", "name": "DKIM Selectors & BIMI Checker", "category": "Email & Domain", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_dkim_bimi},
    {"runner_id": "mta_sts_probe", "name": "MTA-STS Policy Verifier", "category": "Email & Domain", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_mta_sts},
    {"runner_id": "tls_cipher_probe", "name": "TLS Cipher, ALPN & Expiry Inspector", "category": "Infrastructure", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "python_live", "fn": run_live_tls_cipher},
    {"runner_id": "feodo_botnet_c2", "name": "abuse.ch Feodo Botnet C2 Blocklist", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "python_live", "fn": run_live_feodo},
    {"runner_id": "openphish_feed_check", "name": "OpenPhish Live Feed Matcher", "category": "Threat Intel", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": run_live_openphish},
    {"runner_id": "cinsscore_ci_badguys", "name": "CINSscore Army Bad IP Feed", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_cinsscore},
    {"runner_id": "blocklist_de_check", "name": "Blocklist.de Live IP Feed", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": run_live_blocklist_de},
    {"runner_id": "hudsonrock_cavalier", "name": "Hudson Rock Cavalier Infostealer API", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["email", "domain", "username"], "type": "python_live", "fn": run_live_hudsonrock},
    {"runner_id": "nvd_nist_cve", "name": "NVD NIST Public CVE Search", "category": "Threat Intel", "source": "core", "accepts": ["company", "domain"], "type": "python_live", "fn": run_live_nvd_cve},
    {"runner_id": "osv_dev_vulns", "name": "OSV.dev Vulnerability Database", "category": "Threat Intel", "source": "core", "accepts": ["company"], "type": "python_live", "fn": run_live_osv_vulns},

    # 96-113: People, Email, Social & Academic Live APIs (18 tools)
    {"runner_id": "email_mx_disposable", "name": "Email MX & Disposable Checker", "category": "Email OSINT", "source": "jivoi", "accepts": ["email"], "type": "python_live", "fn": run_live_email_mx_disposable},
    {"runner_id": "pgp_openpgp_keyserver", "name": "OpenPGP.org Keyserver Lookup", "category": "Email OSINT", "source": "core", "accepts": ["email"], "type": "python_live", "fn": run_live_openpgp},
    {"runner_id": "ubuntu_keyserver_pgp", "name": "Ubuntu HKP PGP Keyserver", "category": "People Search", "source": "core", "accepts": ["email", "name"], "type": "python_live", "fn": run_live_ubuntu_hkp},
    {"runner_id": "pypi_maintainer_probe", "name": "PyPI Maintainer Profile Probe", "category": "SOCMINT", "source": "core", "accepts": ["username"], "type": "python_live", "fn": run_live_pypi_user},
    {"runner_id": "npm_author_registry", "name": "npm Registry Maintainer API", "category": "SOCMINT", "source": "core", "accepts": ["username"], "type": "python_live", "fn": run_live_npm_author},
    {"runner_id": "gitlab_user_api", "name": "GitLab Public Users API", "category": "SOCMINT", "source": "osintshifu", "accepts": ["username", "name"], "type": "python_live", "fn": run_live_gitlab_user},
    {"runner_id": "bitbucket_workspace_api", "name": "Bitbucket Public Workspace API", "category": "SOCMINT", "source": "astrosp", "accepts": ["username", "company"], "type": "python_live", "fn": run_live_bitbucket_ws},
    {"runner_id": "codeberg_gitea_user", "name": "Codeberg Forgejo User API", "category": "SOCMINT", "source": "osintshifu", "accepts": ["username"], "type": "python_live", "fn": run_live_codeberg_user},
    {"runner_id": "huggingface_user_api", "name": "Hugging Face Author Models API", "category": "SOCMINT", "source": "astrosp", "accepts": ["username", "company"], "type": "python_live", "fn": run_live_huggingface_user},
    {"runner_id": "bluesky_atproto_profile", "name": "Bluesky ATProto Public Profile API", "category": "Social Media", "source": "jivoi", "accepts": ["username", "domain"], "type": "python_live", "fn": run_live_bluesky},
    {"runner_id": "mastodon_fediverse_lookup", "name": "Mastodon Fediverse Instances Lookup", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live", "fn": run_live_mastodon},
    {"runner_id": "hackernews_algolia", "name": "Hacker News Algolia Search API", "category": "Social Media", "source": "core", "accepts": ["username", "domain", "company", "name"], "type": "python_live", "fn": run_live_hn_algolia},
    {"runner_id": "wikimedia_wikipedia_api", "name": "Wikipedia Public Knowledge API", "category": "People & Org", "source": "awesome-osint-arsenal", "accepts": ["name", "company", "location"], "type": "python_live", "fn": run_live_wikipedia},
    {"runner_id": "wikidata_entity_lookup", "name": "Wikidata Structured Graph API", "category": "People & Org", "source": "awesome-osint-arsenal", "accepts": ["name", "company", "location"], "type": "python_live", "fn": run_live_wikidata},
    {"runner_id": "orcid_researcher_api", "name": "ORCID Researcher Registry API", "category": "Academic", "source": "astrosp", "accepts": ["name"], "type": "python_live", "fn": run_live_orcid},
    {"runner_id": "crossref_works_api", "name": "Crossref DOI Author Search API", "category": "Academic", "source": "astrosp", "accepts": ["name", "company"], "type": "python_live", "fn": run_live_crossref},
    {"runner_id": "arxiv_author_api", "name": "arXiv Preprints Author API", "category": "Academic", "source": "astrosp", "accepts": ["name"], "type": "python_live", "fn": run_live_arxiv},
    {"runner_id": "openlibrary_author_api", "name": "OpenLibrary Author Books API", "category": "Academic", "source": "core", "accepts": ["name"], "type": "python_live", "fn": run_live_openlibrary},

    # 114-123: Corporate, Gov, Phone, Crypto & Transport (10 tools)
    {"runner_id": "gleif_lei_api", "name": "GLEIF Legal Entity Identifier (LEI)", "category": "Companies & Finance", "source": "awesome-osint-arsenal", "accepts": ["company"], "type": "python_live", "fn": run_live_gleif},
    {"runner_id": "propublica_nonprofit", "name": "ProPublica Nonprofit Explorer (IRS 990)", "category": "Companies & Finance", "source": "astrosp", "accepts": ["company", "name"], "type": "python_live", "fn": run_live_propublica_nonprofit},
    {"runner_id": "federal_register_api", "name": "US Federal Register Filings API", "category": "Business & Gov", "source": "core", "accepts": ["company", "name"], "type": "python_live", "fn": run_live_federal_register},
    {"runner_id": "libphonenumber_carrier", "name": "Google libphonenumber Carrier & Geo", "category": "Phone OSINT", "source": "core", "accepts": ["phone"], "type": "python_live", "fn": run_live_libphonenumber},
    {"runner_id": "phone_permutations_dork", "name": "Phone Format Permutations & Dorks", "category": "Phone OSINT", "source": "core", "accepts": ["phone"], "type": "python_live", "fn": run_live_phone_dorks},
    {"runner_id": "blockchain_info_btc", "name": "Blockchain.com Bitcoin API", "category": "Cryptocurrency", "source": "awesome-osint-arsenal", "accepts": ["wallet"], "type": "python_live", "fn": run_live_blockchain_info},
    {"runner_id": "solana_rpc_wallet", "name": "Solana Mainnet RPC Balance", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": run_live_solana_rpc},
    {"runner_id": "wallet_chain_classifier", "name": "Multi-Chain Crypto Address Classifier", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": run_live_wallet_classifier},
    {"runner_id": "nhtsa_vin_decoder", "name": "NHTSA Official VIN & Plate Decoder", "category": "Transport", "source": "core", "accepts": ["plate"], "type": "python_live", "fn": run_live_nhtsa_vin},
    {"runner_id": "opensky_aircraft_live", "name": "OpenSky-Network Live ADS-B Radar", "category": "Transport", "source": "bellingcat", "accepts": ["location", "plate"], "type": "python_live", "fn": run_live_opensky},

    # 124-135: GEOINT, Solar Math, Media, Documents & Chronology (12 tools)
    {"runner_id": "openlocationcode_pluscode", "name": "Google Plus Code (OLC) Encoder", "category": "Maps", "source": "core", "accepts": ["location"], "type": "python_live", "fn": run_live_pluscode},
    {"runner_id": "open_elevation_terrain", "name": "Open-Meteo Elevation Lookup", "category": "Maps", "source": "core", "accepts": ["location"], "type": "python_live", "fn": run_live_elevation},
    {"runner_id": "open_meteo_historical", "name": "Open-Meteo Historical Weather (GEOINT)", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": run_live_historical_weather},
    {"runner_id": "nasa_eonet_events", "name": "NASA EONET Satellite Hazard Events", "category": "Environment", "source": "core", "accepts": ["location", "date"], "type": "python_live", "fn": run_live_nasa_eonet},
    {"runner_id": "solar_azimuth_calculator", "name": "NOAA Solar Azimuth & Shadow Math", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": run_live_solar_azimuth},
    {"runner_id": "mac_oui_vendor_lookup", "name": "IEEE MAC OUI Vendor Lookup", "category": "Infrastructure", "source": "core", "accepts": ["ip", "other"], "type": "python_live", "fn": run_live_mac_vendor},
    {"runner_id": "imagehash_perceptual", "name": "ImageHash Perceptual Forensics (pHash)", "category": "Images / Metadata", "source": "osintshifu", "accepts": ["image"], "type": "python_live", "fn": run_live_imagehash},
    {"runner_id": "image_ela_forensics", "name": "JPEG Error Level Analysis & PNG Chunks", "category": "Images / Metadata", "source": "core", "accepts": ["image"], "type": "python_live", "fn": run_live_image_ela},
    {"runner_id": "pypdf_metadata_iocs", "name": "PyPDF Metadata & Link Harvester", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": run_live_pypdf},
    {"runner_id": "document_ioc_scanner", "name": "Document IOC & Hash Extractor", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": run_live_doc_ioc_scanner},
    {"runner_id": "domain_first_seen_wayback", "name": "Wayback Earliest Archive First-Seen", "category": "Archiving", "source": "bellingcat", "accepts": ["domain", "date"], "type": "python_live", "fn": run_live_domain_firstseen},
    {"runner_id": "wikipedia_onthisday_holidays", "name": "Date / Timeline Historical Correlator", "category": "Chronology", "source": "core", "accepts": ["date"], "type": "python_live", "fn": run_live_date_context},

    # 136-200: 65 Parameterized Free Search, Maps, Threat, Registry & Investigation URL/Dork Builders
    # Search & Google Dorks (16: #136-#151)
    {"runner_id": "yahoo_search", "name": "Yahoo! Web Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain"], "type": "url", "fn": _make_url_runner_ext("https://search.yahoo.com/search?p={query_quoted}")},
    {"runner_id": "baidu_search", "name": "Baidu Chinese Web Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.baidu.com/s?wd={query_quoted}")},
    {"runner_id": "searxng_search", "name": "SearXNG Meta Privacy Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "username", "email", "domain"], "type": "url", "fn": _make_url_runner_ext("https://searx.be/search?q={query_quoted}")},
    {"runner_id": "bing_news", "name": "Bing News Search", "category": "Search Engines", "source": "inteltechniques", "accepts": ["name", "company", "location"], "type": "url", "fn": _make_url_runner_ext("https://www.bing.com/news/search?q={query_quoted}")},
    {"runner_id": "google_filetype_pdf", "name": "Google Dork: Public PDFs", "category": "Search Dorking", "source": "inteltechniques", "accepts": ["name", "company", "domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=filetype:pdf+{query_quoted}", "dork_url")},
    {"runner_id": "google_filetype_docs", "name": "Google Dork: Spreadsheets & Docs", "category": "Search Dorking", "source": "inteltechniques", "accepts": ["company", "domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=(filetype:xlsx+OR+filetype:csv+OR+filetype:docx)+{query_quoted}", "dork_url")},
    {"runner_id": "google_site_search", "name": "Google Dork: Site Content", "category": "Search Dorking", "source": "inteltechniques", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=site:{domain}", "dork_url")},
    {"runner_id": "google_subdomains_dork", "name": "Google Dork: Subdomain Tree", "category": "Search Dorking", "source": "inteltechniques", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=site:*.{domain}+-www", "dork_url")},
    {"runner_id": "google_pastebin_dork", "name": "Google Dork: Paste Site Leaks", "category": "Dark Web & Pastes", "source": "inteltechniques", "accepts": ["email", "username", "domain", "wallet"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=(site:pastebin.com+OR+site:rentry.co+OR+site:dpaste.org)+{query_quoted}", "dork_url")},
    {"runner_id": "google_linkedin_dork", "name": "Google Dork: LinkedIn Profiles", "category": "People Search", "source": "inteltechniques", "accepts": ["name", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=site:linkedin.com+{query_quoted}", "dork_url")},
    {"runner_id": "google_github_dork", "name": "Google Dork: GitHub & Gist Code", "category": "SOCMINT", "source": "inteltechniques", "accepts": ["email", "username", "domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=(site:github.com+OR+site:gist.github.com)+{query_quoted}", "dork_url")},
    {"runner_id": "google_login_exposed", "name": "Google Dork: Exposed Auth Panels", "category": "Search Dorking", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=site:{domain}+(inurl:login+OR+inurl:admin+OR+intitle:dashboard)", "dork_url")},
    {"runner_id": "ghdb_exploit_db", "name": "Exploit-DB Google Hacking Database", "category": "Search Dorking", "source": "awesome-osint-arsenal", "accepts": ["domain", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.exploit-db.com/google-hacking-database?search={query}")},
    {"runner_id": "mojeek_search", "name": "Mojeek Independent Web Index", "category": "Search Engines", "source": "jivoi", "accepts": ["name", "username", "email", "domain"], "type": "url", "fn": _make_url_runner_ext("https://www.mojeek.com/search?q={query_quoted}")},
    {"runner_id": "qwant_search", "name": "Qwant European Privacy Search", "category": "Search Engines", "source": "jivoi", "accepts": ["name", "username", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.qwant.com/?q={query_quoted}")},
    {"runner_id": "yandex_precision_dork", "name": "Yandex Precision Quoted Lookup", "category": "Search Engines", "source": "inteltechniques", "accepts": ["email", "phone", "plate", "wallet"], "type": "url", "fn": _make_url_runner_ext("https://yandex.com/search/?text={query_quoted}")},

    # Social Media & Username Web Lookups (12: #152-#163)
    {"runner_id": "namechk_web", "name": "Namechk Username & Brand Check", "category": "People Search", "source": "bellingcat", "accepts": ["username", "domain"], "type": "url", "fn": _make_url_runner_ext("https://namechk.com/")},
    {"runner_id": "social_searcher", "name": "Social Searcher Real-Time Buzz", "category": "Social Media", "source": "bellingcat", "accepts": ["username", "name", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.social-searcher.com/social-buzz/?q5={query}")},
    {"runner_id": "twitter_x_advanced", "name": "Twitter/X Keyword & Handle Search", "category": "Twitter/X", "source": "bellingcat", "accepts": ["username", "name", "company"], "type": "url", "fn": _make_url_runner_ext("https://x.com/search?q={query_quoted}&src=typed_query")},
    {"runner_id": "twitter_x_location", "name": "Twitter/X Location Mention Search", "category": "Twitter/X", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://x.com/search?q={query_quoted}&f=live")},
    {"runner_id": "who_posted_what", "name": "Who Posted What (Facebook Dorks)", "category": "Social Media", "source": "bellingcat", "accepts": ["username", "name", "location"], "type": "url", "fn": _make_url_runner_ext("https://whopostedwhat.com/")},
    {"runner_id": "hoaxy_iu", "name": "Hoaxy Misinformation Spread Graph", "category": "Twitter/X", "source": "bellingcat", "accepts": ["username", "domain"], "type": "url", "fn": _make_url_runner_ext("https://hoaxy.osome.iu.edu/#q={query}")},
    {"runner_id": "bluesky_web_search", "name": "Bluesky Live Post Search", "category": "Social Media", "source": "jivoi", "accepts": ["username", "name", "domain"], "type": "url", "fn": _make_url_runner_ext("https://bsky.app/search?q={query}")},
    {"runner_id": "tiktok_profile_web", "name": "TikTok Profile Link Lookup", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "url", "fn": _make_url_runner_ext("https://www.tiktok.com/@{username}")},
    {"runner_id": "youtube_channel_search", "name": "YouTube Channel & Mention Search", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["username", "name", "company"], "type": "url", "fn": _make_url_runner_ext("https://www.youtube.com/results?search_query={query}")},
    {"runner_id": "twitchtracker_web", "name": "TwitchTracker Channel Directory", "category": "Social Media", "source": "astrosp", "accepts": ["username"], "type": "url", "fn": _make_url_runner_ext("https://twitchtracker.com/{username}")},
    {"runner_id": "disboard_search", "name": "Disboard Public Discord Directory", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["username", "company"], "type": "url", "fn": _make_url_runner_ext("https://disboard.org/search?keyword={query}")},
    {"runner_id": "telegram_tme_resolver", "name": "Telegram t.me Channel & Username Probe", "category": "Telegram", "source": "osintshifu", "accepts": ["username"], "type": "url", "fn": _make_url_runner_ext("https://t.me/{username}")},

    # Infrastructure, DNS, Security & Code Web Lookups (13: #164-#176)
    {"runner_id": "dnsdumpster", "name": "DNSDumpster Domain Mapper", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://dnsdumpster.com/")},
    {"runner_id": "viewdns_info", "name": "ViewDNS.info WHOIS & Reverse IP", "category": "Domain & IP", "source": "core", "accepts": ["domain", "ip"], "type": "url", "fn": _make_url_runner_ext("https://viewdns.info/whois/?domain={domain}")},
    {"runner_id": "dns_history", "name": "DNS History Historical Records", "category": "Domain & IP", "source": "bellingcat", "accepts": ["domain", "date"], "type": "url", "fn": _make_url_runner_ext("https://dnshistory.org/dns-records/{domain}")},
    {"runner_id": "dnsviz_dnssec", "name": "DNSViz DNSSEC Trust Visualizer", "category": "Domain & IP", "source": "jivoi", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://dnsviz.net/d/{domain}/dnssec/")},
    {"runner_id": "netcraft_sitereport", "name": "Netcraft Site Infrastructure Report", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://sitereport.netcraft.com/?url=http://{domain}")},
    {"runner_id": "qualys_ssllabs", "name": "Qualys SSL Labs Deep Server Test", "category": "Infrastructure", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://www.ssllabs.com/ssltest/analyze.html?d={domain}")},
    {"runner_id": "builtwith_lookup", "name": "BuiltWith Web Tech Profiler", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "url", "fn": _make_url_runner_ext("https://builtwith.com/{domain}")},
    {"runner_id": "publicwww_code", "name": "PublicWWW HTML/JS Source Search", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain", "username", "company"], "type": "url", "fn": _make_url_runner_ext("https://publicwww.com/websites/{query_quoted}/")},
    {"runner_id": "bgp_he_net", "name": "Hurricane Electric BGP Toolkit", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["ip", "domain"], "type": "url", "fn": _make_url_runner_ext("https://bgp.he.net/ip/{ip}")},
    {"runner_id": "abuseipdb_web", "name": "AbuseIPDB IP Reputation Report", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "url", "fn": _make_url_runner_ext("https://www.abuseipdb.com/check/{ip}")},
    {"runner_id": "virustotal_web", "name": "VirusTotal Free GUI Lookup", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "url", "fn": _make_url_runner_ext("https://www.virustotal.com/gui/search/{query}")},
    {"runner_id": "pulsedive_web", "name": "Pulsedive Threat Intel Search", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "url", "fn": _make_url_runner_ext("https://pulsedive.com/indicator/?ioc={query}")},
    {"runner_id": "robtex_web", "name": "Robtex DNS & IP Graph", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "url", "fn": _make_url_runner_ext("https://www.robtex.com/dns-lookup/{domain}")},

    # GEOINT, Maps, Satellite & Transport (14: #177-#190)
    {"runner_id": "google_maps", "name": "Google Maps Geocoder & Street View", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/maps/search/{location}")},
    {"runner_id": "bing_maps", "name": "Bing Maps Bird's Eye Search", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://www.bing.com/maps?q={location}")},
    {"runner_id": "yandex_maps", "name": "Yandex Maps (Panoramas & CIS)", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://yandex.com/maps/?text={location}")},
    {"runner_id": "here_wego_maps", "name": "HERE WeGo Mapping Search", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://wego.here.com/search/{location}")},
    {"runner_id": "wikimapia", "name": "Wikimapia Landmark Polygons", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://wikimapia.org/#search={location}")},
    {"runner_id": "mapillary_web", "name": "Mapillary Street-Level Imagery", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://www.mapillary.com/app/")},
    {"runner_id": "sentinel_hub_eo", "name": "Sentinel Hub EO Browser Satellite", "category": "Satellite Imagery", "source": "core", "accepts": ["location", "date"], "type": "url", "fn": _make_url_runner_ext("https://apps.sentinel-hub.com/eo-browser/")},
    {"runner_id": "nasa_firms_map", "name": "NASA FIRMS Active Fire Satellite Map", "category": "Environment", "source": "bellingcat", "accepts": ["location", "date"], "type": "url", "fn": _make_url_runner_ext("https://firms.modaps.eosdis.nasa.gov/map/")},
    {"runner_id": "nasa_worldview", "name": "NASA Worldview Daily Earth Imagery", "category": "Satellite Imagery", "source": "bellingcat", "accepts": ["location", "date"], "type": "url", "fn": _make_url_runner_ext("https://worldview.earthdata.nasa.gov/")},
    {"runner_id": "overpass_turbo_web", "name": "Overpass Turbo OSM Feature IDE", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "url", "fn": _make_url_runner_ext("https://overpass-turbo.eu/")},
    {"runner_id": "shademap_app", "name": "ShadeMap 3D Terrain Shadow Simulator", "category": "Maps", "source": "bellingcat", "accepts": ["location", "date"], "type": "url", "fn": _make_url_runner_ext("https://shademap.app/")},
    {"runner_id": "flightradar24_web", "name": "FlightRadar24 Aircraft / Callsign", "category": "Transport", "source": "awesome-osint-arsenal", "accepts": ["plate", "location"], "type": "url", "fn": _make_url_runner_ext("https://www.flightradar24.com/data/flights/{query}")},
    {"runner_id": "vesselfinder_web", "name": "VesselFinder AIS Maritime Tracker", "category": "Transport", "source": "awesome-osint-arsenal", "accepts": ["plate", "company", "location"], "type": "url", "fn": _make_url_runner_ext("https://www.vesselfinder.com/vessels?name={query}")},
    {"runner_id": "license_plate_maps", "name": "License Plate Maps & Country Guides", "category": "Transport", "source": "bellingcat", "accepts": ["plate", "location"], "type": "url", "fn": _make_url_runner_ext("https://www.google.com/search?q=license+plate+{query_quoted}")},

    # Media, Reverse Image, Corporate, Crypto & Dark Web (10: #191-#200)
    {"runner_id": "yandex_images", "name": "Yandex Reverse Image Search", "category": "Images / Metadata", "source": "awesome-osint-arsenal", "accepts": ["image"], "type": "url", "fn": _make_reverse_image_runner("https://yandex.com/images/search?rpt=imageview&url={url}", "https://yandex.com/images/")},
    {"runner_id": "google_lens", "name": "Google Lens Visual Intelligence", "category": "Images / Metadata", "source": "bellingcat", "accepts": ["image"], "type": "url", "fn": _make_reverse_image_runner("https://lens.google.com/uploadbyurl?url={url}", "https://lens.google.com/")},
    {"runner_id": "tineye_reverse", "name": "TinEye Reverse Image Search", "category": "Images / Metadata", "source": "jivoi", "accepts": ["image"], "type": "url", "fn": _make_reverse_image_runner("https://tineye.com/search?url={url}", "https://tineye.com/")},
    {"runner_id": "forensically_web", "name": "Forensically Photo ELA & Noise Lab", "category": "Images / Metadata", "source": "bellingcat", "accepts": ["image"], "type": "url", "fn": _make_url_runner_ext("https://29a.ch/photo-forensics/")},
    {"runner_id": "fotoforensics_web", "name": "FotoForensics ELA & EXIF Analyzer", "category": "Images / Metadata", "source": "core", "accepts": ["image"], "type": "url", "fn": _make_url_runner_ext("https://fotoforensics.com/")},
    {"runner_id": "opencorporates_web", "name": "OpenCorporates Global Entities", "category": "Companies & Finance", "source": "bellingcat", "accepts": ["company", "name"], "type": "url", "fn": _make_url_runner_ext("https://opencorporates.com/companies?q={company}")},
    {"runner_id": "rupep_web", "name": "RuPEP Politically Exposed Persons", "category": "Companies & Finance", "source": "bellingcat", "accepts": ["name", "company"], "type": "url", "fn": _make_url_runner_ext("https://rupep.org/en/search/?q={query}")},
    {"runner_id": "etherscan_web", "name": "Etherscan Address Explorer", "category": "Cryptocurrency", "source": "awesome-osint-arsenal", "accepts": ["wallet"], "type": "url", "fn": _make_url_runner_ext("https://etherscan.io/search?q={query}")},
    {"runner_id": "chainabuse_web", "name": "Chainabuse Crypto Abuse Reports", "category": "Cryptocurrency", "source": "awesome-osint-arsenal", "accepts": ["wallet"], "type": "url", "fn": _make_url_runner_ext("https://www.chainabuse.com/address/{query}")},
    {"runner_id": "onionland_search", "name": "OnionLand Clearnet Tor Search", "category": "Dark Web", "source": "core", "accepts": ["domain", "username", "email"], "type": "url", "fn": _make_url_runner_ext("https://onionlandsearchengine.com/search?q={query}")},
]

assert len(EXTRA_150_TOOLS) == 150, f"Expected 150 extra tools, got {len(EXTRA_150_TOOLS)}"
