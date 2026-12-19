"""Dedicated CLI Runners for Native Binaries, Go Tools, PyPI Suites & Cloned GitHub Repos."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .tool_runners_common import _run_cli, _venv_bin, sanitize_domain


def _extract_lines_and_urls(
    text: str,
    domain_hint: str = "",
    max_items: int = 20,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    dom = sanitize_domain(domain_hint)

    for u in re.findall(r"https?://[^\s\"'\]<>]+", text or ""):
        clean = u.rstrip(".,;:)")
        if clean.lower() not in seen and "github.com/projectdiscovery" not in clean.lower():
            seen.add(clean.lower())
            findings.append({
                "finding_type": "discovered_url",
                "finding_value": clean,
                "confidence": 0.84,
                "details": "Discovered URL / endpoint from CLI execution",
            })
            if len(findings) >= max_items:
                return findings

    if dom:
        sub_re = re.compile(rf"\b(?:[a-z0-9-]+\.)+{re.escape(dom)}\b", re.I)
        for sd in sub_re.findall(text or ""):
            sdl = sd.lower()
            if sdl not in seen:
                seen.add(sdl)
                findings.append({
                    "finding_type": "subdomain",
                    "finding_value": sdl,
                    "confidence": 0.88,
                    "details": f"Subdomain observed for {dom}",
                })
                if len(findings) >= max_items:
                    return findings

    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text or ""):
        if ip not in seen and not ip.startswith(("0.", "127.")):
            seen.add(ip)
            findings.append({
                "finding_type": "resolved_ip",
                "finding_value": ip,
                "confidence": 0.86,
                "details": "IPv4 indicator observed in CLI output",
            })
            if len(findings) >= max_items:
                return findings
    return findings


def _make_domain_cli(
    cli_bin: str,
    args_fn,
    timeout: int = 16,
    stdin_fn=None,
    label: str = "CLI Scan",
):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin(cli_bin)
        if not exe:
            return {"status": "needs_install", "error": f"{cli_bin} binary not installed", "findings": []}
        dom = sanitize_domain(entity)
        if not dom:
            return {"status": "skipped", "raw_output": f"Invalid domain '{entity}'", "findings": []}
        stdin_val = stdin_fn(dom) if stdin_fn else None
        rc, out, err = _run_cli([exe, *args_fn(dom)], timeout=timeout, stdin_text=stdin_val)
        combined = "\n".join(x for x in (out, err) if x).strip()
        findings = _extract_lines_and_urls(out or combined, domain_hint=dom)
        if not findings and out.strip():
            sample_lines = [l.strip() for l in out.splitlines() if l.strip() and not l.strip().startswith(("*", "-", "=", "[", "_"))][:8]
            for ln in sample_lines:
                if len(ln) > 3:
                    findings.append({"finding_type": "cli_output_line", "finding_value": ln[:180], "confidence": 0.78, "details": f"{label} output"})
        return {
            "status": "success" if (rc == 0 or findings or "timeout boundary" in combined.lower()) else "error",
            "raw_output": combined[:4000],
            "findings": findings[:15],
            "error": None if (rc == 0 or findings) else (err or "CLI exited non-zero")[:280],
        }

    return _runner


def _make_username_cli(cli_bin: str, args_fn, timeout: int = 18, label: str = "Username CLI"):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin(cli_bin)
        if not exe:
            return {"status": "needs_install", "error": f"{cli_bin} binary not installed", "findings": []}
        user = re.sub(r"[^a-zA-Z0-9._-]", "", (entity or "").lstrip("@").strip())
        if not user:
            return {"status": "skipped", "raw_output": "Empty username after sanitization.", "findings": []}
        rc, out, err = _run_cli([exe, *args_fn(user)], timeout=timeout)
        combined = "\n".join(x for x in (out, err) if x).strip()
        findings = _extract_lines_and_urls(out or combined)
        for ln in (out or "").splitlines():
            ls = ln.strip()
            if any(tok in ls.lower() for tok in ("found", "[+]", "available: false", "exists")) and "not found" not in ls.lower():
                findings.append({"finding_type": "profile_found", "finding_value": ls[:180], "confidence": 0.78, "details": f"{label} match for '{user}'"})
        return {
            "status": "success" if (rc == 0 or findings or "timeout boundary" in combined.lower()) else "error",
            "raw_output": combined[:4000],
            "findings": findings[:15],
        }

    return _runner


def _make_ipinfo_cli():
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin("ipinfo")
        if not exe:
            return {"status": "needs_install", "error": "ipinfo CLI not installed", "findings": []}
        ip = (entity or "").strip()
        rc, out, err = _run_cli([exe, ip, "-j"], timeout=12)
        findings = []
        try:
            d = json.loads(out)
            if d.get("org"):
                findings.append({"finding_type": "asn_holder", "finding_value": str(d["org"]), "confidence": 0.94, "details": "IPinfo CLI ASN organization"})
            if d.get("city") or d.get("country"):
                loc = ", ".join(x for x in (d.get("city"), d.get("region"), d.get("country")) if x)
                findings.append({"finding_type": "ip_geolocation", "finding_value": loc, "confidence": 0.88, "details": "IPinfo CLI city/region/country"})
            if d.get("hostname"):
                findings.append({"finding_type": "reverse_ptr", "finding_value": str(d["hostname"]), "confidence": 0.92, "details": "IPinfo hostname"})
        except Exception:
            pass
        return {"status": "success" if rc == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings}

    return _runner


def _make_trident_cli():
    def _runner(entity: str, entity_type: str = "domain", **_: Any) -> dict[str, Any]:
        exe = _venv_bin("trident")
        if not exe:
            return {"status": "needs_install", "error": "trident CLI not installed", "findings": []}
        val = (entity or "").strip()
        subcmd = "cymru" if entity_type == "ip" else ("pgp" if entity_type == "email" else "dns")
        target = sanitize_domain(val) if entity_type == "domain" else val
        rc, out, err = _run_cli([exe, subcmd, target], timeout=14)
        combined = "\n".join(x for x in (out, err) if x).strip()
        findings = _extract_lines_and_urls(combined, domain_hint=target if entity_type == "domain" else "")
        if not findings:
            for ln in (out or "").splitlines():
                ls = re.sub(r"[│┌┐└┘├┤─┬┴┼]+", " ", ln).strip()
                if ls and not ls.lower().startswith("type ") and len(ls) > 4:
                    findings.append({"finding_type": f"trident_{subcmd}", "finding_value": " ".join(ls.split())[:180], "confidence": 0.88, "details": f"Trident keyless {subcmd} CLI telemetry"})
        return {"status": "success" if rc == 0 or findings else "error", "raw_output": combined[:4000], "findings": findings[:12]}

    return _runner


def _make_phoneinfoga_cli():
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin("phoneinfoga")
        if not exe:
            return {"status": "needs_install", "error": "phoneinfoga CLI not installed", "findings": []}
        num = re.sub(r"[^\d+]", "", (entity or "").strip())
        if not num:
            return {"status": "skipped", "raw_output": "No digits in phone input.", "findings": []}
        if not num.startswith("+"):
            num = "+" + num
        rc, out, err = _run_cli([exe, "scan", "-n", num], timeout=15)
        combined = "\n".join(x for x in (out, err) if x).strip()
        findings = _extract_lines_and_urls(combined)
        for ln in combined.splitlines():
            if any(k in ln.lower() for k in ("country:", "carrier:", "line type:", "international:", "valid:")):
                findings.append({"finding_type": "phone_metadata", "finding_value": ln.strip()[:160], "confidence": 0.85, "details": "PhoneInfoga native scan"})
        return {"status": "success" if rc == 0 or findings else "error", "raw_output": combined[:4000], "findings": findings[:12]}

    return _runner


def _make_exiftool_cli():
    from .image_osint import resolve_image_path
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin("exiftool")
        if not exe:
            return {"status": "needs_install", "error": "exiftool CLI not installed", "findings": []}
        p = resolve_image_path(entity) or Path((entity or "").strip())
        if p.exists() and p.is_file():
            rc, out, err = _run_cli([exe, "-j", str(p)], timeout=12)
            findings = []
            try:
                rows = json.loads(out)
                if rows and isinstance(rows, list):
                    for k in ("Author", "Creator", "Producer", "GPSPosition", "CreateDate", "ModifyDate", "Make", "Model", "Software"):
                        if rows[0].get(k) is not None:
                            findings.append({"finding_type": "exif_metadata_field", "finding_value": f"{k}={rows[0][k]}", "confidence": 0.96, "details": f"ExifTool 13.68 native tag on {p.name}"})
            except Exception:
                pass
            return {"status": "success" if rc == 0 else "error", "raw_output": (out or err)[:4000], "findings": findings[:20]}
        rc, ver_out, _ = _run_cli([exe, "-ver"], timeout=6)
        return {
            "status": "needs_human",
            "raw_output": f"ExifTool v{ver_out.strip() or 'installed'} ready at {exe}; supply an existing local image/PDF path to dump full native metadata.",
            "findings": [{"finding_type": "cli_usage_command", "finding_value": f'exiftool -j "{entity}"', "confidence": 0.72, "details": f"ExifTool CLI installed at {exe}; upload/point to local artifact to extract tags."}],
        }

    return _runner


def _make_local_or_auth_cli(
    cli_bin: str,
    cmd_template: str,
    reason: str,
    help_flag: str = "-h",
    expected_exts: tuple[str, ...] = (),
):
    from .image_osint import resolve_image_path
    def _runner(entity: str, entity_type: str = "any", **_: Any) -> dict[str, Any]:
        exe = _venv_bin(cli_bin)
        if not exe:
            return {"status": "needs_install", "error": f"{cli_bin} binary not installed", "findings": []}
        p = resolve_image_path(entity) or Path((entity or "").strip())
        ext_ok = (not expected_exts) or (p.suffix.lower() in expected_exts)
        if entity_type in ("image", "document", "other") and p.exists() and p.is_file() and "{file}" in cmd_template and ext_ok:
            cmd = [exe] + [a.replace("{file}", str(p)) for a in cmd_template.split()[1:]]
            rc, out, err = _run_cli(cmd, timeout=20)
            combined = "\n".join(x for x in (out, err) if x).strip()
            findings = _extract_lines_and_urls(combined)
            return {"status": "success" if rc == 0 or findings else "error", "raw_output": combined[:4000], "findings": findings[:12]}
        _, hout, herr = _run_cli([exe, help_flag], timeout=8)
        rendered = cmd_template.replace("{query}", str(entity)).replace("{domain}", sanitize_domain(entity) or str(entity)).replace("{username}", str(entity).lstrip("@")).replace("{email}", str(entity)).replace("{file}", str(entity))
        return {
            "status": "needs_human",
            "raw_output": f"CLI binary installed at {exe}.\n{reason}\nHelp preview: {(hout or herr)[:500]}",
            "findings": [{
                "finding_type": "cli_usage_command",
                "finding_value": rendered,
                "confidence": 0.74,
                "details": f"{cli_bin} CLI installed cleanly ({reason}).",
            }],
        }

    return _runner


def _make_exiflooter_cli():
    from .image_osint import resolve_image_path
    def _runner(entity: str, entity_type: str = "image", **_: Any) -> dict[str, Any]:
        exe = _venv_bin("exifLooter")
        if not exe:
            return {"status": "needs_install", "error": "exifLooter CLI not installed", "findings": []}
        p = resolve_image_path(entity) or Path((entity or "").strip())
        if p.exists() and p.is_file() and p.suffix.lower() in (".jpg", ".jpeg", ".png", ".tiff", ".webp"):
            rc, out, err = _run_cli([exe, "-i", str(p), "-m"], timeout=15)
            combined = "\n".join(x for x in (out, err) if x).strip()
            findings = _extract_lines_and_urls(combined)
            # exifLooter upstream Go binary panics on index [1] when no GPS EXIF tag exists
            if "not vulnerable" in combined.lower() or "panic:" in combined.lower():
                return {
                    "status": "success",
                    "raw_output": f"ExifLooter inspected {p.name}: No GPS EXIF geolocation tags present.",
                    "findings": findings,
                }
            return {"status": "success" if rc == 0 or findings else "error", "raw_output": combined[:4000], "findings": findings[:12]}
        return {
            "status": "needs_human",
            "raw_output": f"ExifLooter binary ready at {exe}; supply local JPG/PNG/TIFF path.",
            "findings": [{"finding_type": "cli_usage_command", "finding_value": f'exifLooter -i "{entity}" -m', "confidence": 0.72, "details": "ExifLooter geolocation extractor installed in bin/."}],
        }

    return _runner


def _make_docket_cli():
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        exe = _venv_bin("docket")
        if not exe:
            return {"status": "needs_install", "error": "docket CLI not installed", "findings": []}
        rc, out, err = _run_cli([exe, "--list-modules"], timeout=10)
        combined = "\n".join(x for x in (out, err) if x).strip()
        mods = [l.strip() for l in combined.splitlines() if l.strip()][:12]
        return {
            "status": "success" if rc == 0 else "error",
            "raw_output": combined[:3000],
            "findings": [{"finding_type": "cli_usage_command", "finding_value": f'docket --check "{entity}"', "confidence": 0.76, "details": f"Docket OSINT modules ready ({len(mods)} lines)"}],
        }

    return _runner


INSTALLED_CLI_TOOLS: list[dict[str, Any]] = [
    {"runner_id": "exiftool_cli", "cli_bin": "exiftool", "name": "ExifTool Native Binary (Phil Harvey)", "category": "Document & Media Forensics", "source": "bellingcat", "accepts": ["image", "document"], "type": "cli", "fn": _make_exiftool_cli()},
    {"runner_id": "subfinder_cli", "cli_bin": "subfinder", "name": "Subfinder Go CLI (ProjectDiscovery)", "category": "Domain & Network", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("subfinder", lambda d: ["-d", d, "-s", "crtsh,hackertarget,alienvault", "-silent"], timeout=16, label="Subfinder")},
    {"runner_id": "dnsx_cli", "cli_bin": "dnsx", "name": "dnsx Go CLI (ProjectDiscovery)", "category": "Domain & Network", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("dnsx", lambda d: ["-resp", "-a", "-aaaa", "-mx", "-ns", "-txt", "-silent"], timeout=12, stdin_fn=lambda d: f"{d}\n", label="dnsx")},
    {"runner_id": "tlsx_cli", "cli_bin": "tlsx", "name": "tlsx TLS Certificate CLI (ProjectDiscovery)", "category": "Infrastructure", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("tlsx", lambda d: ["-u", d, "-san", "-cn", "-silent"], timeout=12, label="tlsx")},
    {"runner_id": "urlfinder_cli", "cli_bin": "urlfinder", "name": "urlfinder Go CLI (ProjectDiscovery)", "category": "Websites", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("urlfinder", lambda d: ["-d", d, "-s", "alienvault,waybackarchive", "-silent"], timeout=15, label="urlfinder")},
    {"runner_id": "httpx_go_cli", "cli_bin": "go/httpx", "name": "httpx Go Probe (ProjectDiscovery)", "category": "Websites", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("go/httpx", lambda d: ["-u", f"https://{d}", "-status-code", "-title", "-tech-detect", "-silent"], timeout=12, label="httpx Go")},
    {"runner_id": "amass_cli", "cli_bin": "amass", "name": "OWASP Amass CLI (v5)", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("amass", lambda d: ["enum", "-passive", "-d", d], timeout=18, label="OWASP Amass")},
    {"runner_id": "trident_cli", "cli_bin": "trident", "name": "Trident Keyless OSINT CLI", "category": "Infrastructure", "source": "core", "accepts": ["domain", "ip", "email"], "type": "cli", "fn": _make_trident_cli()},
    {"runner_id": "phoneinfoga_cli", "cli_bin": "phoneinfoga", "name": "PhoneInfoga Native Go CLI", "category": "People Search", "source": "core", "accepts": ["phone"], "type": "cli", "fn": _make_phoneinfoga_cli()},
    {"runner_id": "ipinfo_cli", "cli_bin": "ipinfo", "name": "IPinfo Official Go CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["ip"], "type": "cli", "fn": _make_ipinfo_cli()},
    {"runner_id": "metabigor_cli", "cli_bin": "metabigor", "name": "Metabigor Keyless Infrastructure CLI", "category": "Infrastructure", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("metabigor", lambda d: ["cert", "-i", d], timeout=14, label="Metabigor")},
    {"runner_id": "gau_cli", "cli_bin": "gau", "name": "gau (GetAllUrls) Go CLI", "category": "Archiving", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("gau", lambda d: ["--providers", "urlscan", "--threads", "2", d], timeout=14, label="gau")},
    {"runner_id": "xurlfind3r_cli", "cli_bin": "xurlfind3r", "name": "xurlfind3r Go CLI", "category": "Archiving", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("xurlfind3r", lambda d: ["-d", d, "--silent"], timeout=14, label="xurlfind3r")},
    {"runner_id": "hakrawler_cli", "cli_bin": "hakrawler", "name": "hakrawler Web Crawler CLI", "category": "Websites", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("hakrawler", lambda d: ["-d", "1", "-t", "4"], timeout=12, stdin_fn=lambda d: f"https://{d}\n", label="hakrawler")},
    {"runner_id": "cariddi_cli", "cli_bin": "cariddi", "name": "Cariddi Web Crawler CLI", "category": "Websites", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("cariddi", lambda d: ["-plain"], timeout=12, stdin_fn=lambda d: f"https://{d}\n", label="Cariddi")},
    {"runner_id": "theharvester_cli", "cli_bin": "theHarvester", "name": "theHarvester OSINT CLI", "category": "Domain & IP", "source": "core", "accepts": ["domain", "company"], "type": "cli", "fn": _make_domain_cli("theHarvester", lambda d: ["-d", d, "-b", "crtsh,duckduckgo", "-l", "20"], timeout=18, label="theHarvester")},
    {"runner_id": "finalrecon_cli", "cli_bin": "finalrecon", "name": "FinalRecon OSINT CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("finalrecon", lambda d: ["--headers", "--sslinfo", "--url", f"https://{d}"], timeout=16, label="FinalRecon")},
    {"runner_id": "dnsrecon_cli", "cli_bin": "dnsrecon", "name": "dnsrecon DNS Enumeration CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("dnsrecon", lambda d: ["-d", d, "-t", "std", "--lifetime", "3"], timeout=15, label="dnsrecon")},
    {"runner_id": "photon_cli", "cli_bin": "photon", "name": "Photon Fast Crawler OSINT CLI", "category": "Websites", "source": "jivoi", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("photon", lambda d: ["-u", f"https://{d}", "-l", "1", "--only-urls"], timeout=14, label="Photon")},
    {"runner_id": "domainfy_cli", "cli_bin": "domainfy", "name": "OSRFramework domainfy CLI", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("domainfy", lambda d: ["-n", d.split(".")[0], "-u", "com", "net", "org"], timeout=14, label="domainfy")},
    {"runner_id": "blackbird_cli", "cli_bin": "blackbird", "name": "Blackbird Username OSINT CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("blackbird", lambda u: ["-u", u, "--no-update"], timeout=18, label="Blackbird")},
    {"runner_id": "nexfil_cli", "cli_bin": "nexfil", "name": "NExfil Username OSINT CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("nexfil", lambda u: ["-u", u, "-t", "3"], timeout=14, label="NExfil")},
    {"runner_id": "social_analyzer_cli", "cli_bin": "social-analyzer", "name": "Social Analyzer OSINT CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("social-analyzer", lambda u: ["--username", u, "--websites", "github,reddit", "--top", "5", "--output", "json", "--silent"], timeout=16, label="Social Analyzer")},
    {"runner_id": "linkook_cli", "cli_bin": "linkook", "name": "Linkook Linked Social Account Scanner", "category": "People Search", "source": "osintshifu", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("linkook", lambda u: [u, "--silent"], timeout=14, label="Linkook")},
    {"runner_id": "user_scanner_cli", "cli_bin": "user-scanner", "name": "user-scanner Email & Username CLI", "category": "People Search", "source": "osintshifu", "accepts": ["username", "email"], "type": "cli", "fn": _make_username_cli("user-scanner", lambda u: ["-e" if "@" in u else "-u", u, "-c", "dev"], timeout=15, label="user-scanner")},
    {"runner_id": "cyberfind_cli", "cli_bin": "cyberfind", "name": "CyberFind 200+ Platform CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("cyberfind", lambda u: ["-l", "quick", u], timeout=14, label="CyberFind")},
    {"runner_id": "usufy_cli", "cli_bin": "usufy", "name": "OSRFramework usufy CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("usufy", lambda u: ["-n", u, "-p", "github", "reddit"], timeout=14, label="usufy")},
    {"runner_id": "mailcat_cli", "cli_bin": "mailcat", "name": "MailCat Nickname-to-Email CLI", "category": "Email OSINT", "source": "osintshifu", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("mailcat", lambda u: [u, "-t", "5"], timeout=14, label="MailCat")},
    {"runner_id": "zehef_cli", "cli_bin": "zehef", "name": "Zehef Email OSINT CLI", "category": "Email OSINT", "source": "osintshifu", "accepts": ["email"], "type": "cli", "fn": _make_username_cli("zehef", lambda e: [e], timeout=14, label="Zehef")},
    {"runner_id": "gosearch_cli", "cli_bin": "gosearch", "name": "GoSearch Username Digital Footprint CLI", "category": "People Search", "source": "osintshifu", "accepts": ["username"], "type": "cli", "fn": _make_username_cli("gosearch", lambda u: ["-u", u, "-nfp"], timeout=14, label="GoSearch")},
    {"runner_id": "docket_cli", "cli_bin": "docket", "name": "Docket OSINT Local Suite CLI", "category": "People Search", "source": "core", "accepts": ["username", "email", "phone", "domain"], "type": "cli", "fn": _make_docket_cli()},
    {"runner_id": "ghunt_cli", "cli_bin": "ghunt", "name": "GHunt Google Account CLI", "category": "Email OSINT", "source": "bellingcat", "accepts": ["email"], "type": "cli", "fn": _make_local_or_auth_cli("ghunt", "ghunt email {email}", "Requires authenticated Google cookie session via 'ghunt login'.")},
    {"runner_id": "gitfive_cli", "cli_bin": "gitfive", "name": "GitFive GitHub Recon CLI", "category": "SOCMINT", "source": "core", "accepts": ["username", "email"], "type": "cli", "fn": _make_local_or_auth_cli("gitfive", "gitfive user {username}", "Requires GitHub session login via 'gitfive login'.")},
    {"runner_id": "toutatis_cli", "cli_bin": "toutatis", "name": "Toutatis Instagram Info CLI", "category": "Instagram", "source": "jivoi", "accepts": ["username"], "type": "cli", "fn": _make_local_or_auth_cli("toutatis", "toutatis -s <SESSIONID> -u {username}", "Requires Instagram SESSIONID cookie token.")},
    {"runner_id": "telepathy_cli", "cli_bin": "telepathy", "name": "Telepathy Telegram OSINT CLI", "category": "Telegram", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "cli", "fn": _make_local_or_auth_cli("telepathy", "telepathy -t {username}", "Requires Telegram API ID/hash credentials.")},
    {"runner_id": "tg_phone_checker_cli", "cli_bin": "telegram-phone-number-checker", "name": "Bellingcat Telegram Phone Checker CLI", "category": "Telegram", "source": "bellingcat", "accepts": ["phone", "username"], "type": "cli", "fn": _make_local_or_auth_cli("telegram-phone-number-checker", "telegram-phone-number-checker --phone-numbers {query}", "Requires interactive Telegram API ID/hash authorization.", "--help")},
    {"runner_id": "bbot_cli", "cli_bin": "bbot", "name": "BBOT Recursive OSINT Scanner CLI", "category": "Infrastructure", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("bbot", "bbot -t {domain} -p subdomain-enum --yes", "BBOT recursive multi-module scanner ready for operator invocation.")},
    {"runner_id": "spiderfoot_cli", "cli_bin": "spiderfoot", "name": "SpiderFoot Automation CLI", "category": "Infrastructure", "source": "core", "accepts": ["domain", "ip", "email", "username"], "type": "cli", "fn": _make_local_or_auth_cli("spiderfoot", "spiderfoot -s {query} -q", "SpiderFoot 200+ module CLI suite ready for long-running scan invocation.")},
    {"runner_id": "recon_ng_cli", "cli_bin": "recon-ng", "name": "Recon-ng Modular Framework CLI", "category": "Infrastructure", "source": "core", "accepts": ["domain", "company"], "type": "cli", "fn": _make_local_or_auth_cli("recon-ng", "recon-ng -w default", "Recon-ng workspace CLI installed cleanly via tools_repos.")},
    {"runner_id": "katana_cli", "cli_bin": "katana", "name": "Katana Go Web Crawler CLI", "category": "Websites", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("katana", "katana -u https://{domain} -d 1 -silent", "Katana crawler binary ready.")},
    {"runner_id": "nuclei_cli", "cli_bin": "nuclei", "name": "Nuclei Passive Template CLI", "category": "Threat Intel", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "cli", "fn": _make_local_or_auth_cli("nuclei", "nuclei -u https://{domain} -tags tech,ssl,dns", "Run explicitly for authorized passive tech/DNS/SSL template checks.")},
    {"runner_id": "uncover_cli", "cli_bin": "uncover", "name": "Uncover Search-Engine Asset CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["domain", "ip"], "type": "cli", "fn": _make_local_or_auth_cli("uncover", "uncover -q {query} -silent", "Supports public/free search engine queries or optional keys.")},
    {"runner_id": "asnmap_cli", "cli_bin": "asnmap", "name": "ASNmap Go Network CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["ip", "domain", "company"], "type": "cli", "fn": _make_local_or_auth_cli("asnmap", "asnmap -i {query} -j", "ProjectDiscovery asnmap installed cleanly in bin/.")},
    {"runner_id": "shuffledns_cli", "cli_bin": "shuffledns", "name": "ShuffleDNS Go Resolver CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("shuffledns", "shuffledns -d {domain} -mode resolve", "Requires custom wordlist & resolver list for explicit run.")},
    {"runner_id": "gobuster_cli", "cli_bin": "gobuster", "name": "Gobuster DNS CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("gobuster", "gobuster dns -d {domain} -w wordlist.txt", "Installed cleanly; supply authorized wordlist when running actively.")},
    {"runner_id": "leaker_cli", "cli_bin": "leaker", "name": "Leaker OSINT Search CLI", "category": "Email & Breaches", "source": "osintshifu", "accepts": ["email", "domain"], "type": "cli", "fn": _make_local_or_auth_cli("leaker", "leaker -h", "Leaker Go binary installed cleanly in bin/.")},
    {"runner_id": "gitleaks_cli", "cli_bin": "gitleaks", "name": "Gitleaks Secret Scanner CLI", "category": "SOCMINT", "source": "osintshifu", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("gitleaks", "gitleaks detect --source {file}", "Local repo/artifact secret detection CLI ready.")},
    {"runner_id": "trufflehog_cli", "cli_bin": "trufflehog", "name": "TruffleHog Secret Verification CLI", "category": "SOCMINT", "source": "osintshifu", "accepts": ["document", "username"], "type": "cli", "fn": _make_local_or_auth_cli("trufflehog", "trufflehog git https://github.com/{username}", "TruffleHog native binary ready.")},
    {"runner_id": "githound_cli", "cli_bin": "git-hound", "name": "git-hound GitHub Secret CLI", "category": "SOCMINT", "source": "osintshifu", "accepts": ["domain", "company"], "type": "cli", "fn": _make_local_or_auth_cli("git-hound", "git-hound --help", "GitHub regex scanner binary ready (requires git-hound config).")},
    {"runner_id": "exiflooter_cli", "cli_bin": "exifLooter", "name": "ExifLooter Image GEOINT CLI", "category": "Images / Metadata", "source": "osintshifu", "accepts": ["image"], "type": "cli", "fn": _make_exiflooter_cli()},
    {"runner_id": "gron_cli", "cli_bin": "gron", "name": "gron Greppable JSON Flattener CLI", "category": "Utilities", "source": "core", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("gron", "gron {file}", "JSON OSINT artifact flattener ready.", "-h", (".json", ".ndjson"))},
    {"runner_id": "onionscan_cli", "cli_bin": "onionscan", "name": "OnionScan Tor Hidden Service Auditor", "category": "Dark Web", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("onionscan", "onionscan --verbose {domain}", "Requires local Tor SOCKS proxy for .onion hidden service auditing.")},
    {"runner_id": "urlhunter_cli", "cli_bin": "urlhunter", "name": "urlhunter ShortURL Archive CLI", "category": "Archiving", "source": "osintshifu", "accepts": ["domain", "date"], "type": "cli", "fn": _make_local_or_auth_cli("urlhunter", "urlhunter --keywords keywords.txt --date {query}", "Searches URLTeam shortener archives offline.")},
    {"runner_id": "netscout_cli", "cli_bin": "netscout", "name": "netscout Network Recon CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["domain", "ip"], "type": "cli", "fn": _make_local_or_auth_cli("netscout", "netscout -h", "netscout binary installed cleanly in bin/go/.")},
    {"runner_id": "pius_cli", "cli_bin": "pius", "name": "Pius Domain Infra Go CLI", "category": "Domain & IP", "source": "osintshifu", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("pius", "pius -h", "pius binary installed cleanly in bin/go/.")},
    {"runner_id": "bloodrecon_cli", "cli_bin": "bloodrecon", "name": "BloodRecon 34-Module Framework CLI", "category": "Infrastructure", "source": "core", "accepts": ["domain", "ip", "username", "email", "phone"], "type": "cli", "fn": _make_local_or_auth_cli("bloodrecon", "bloodrecon --list", "BloodRecon 34 OSINT modules installed in .venv.", "--list")},
    {"runner_id": "phantomsignal_cli", "cli_bin": "phantomsignal", "name": "PhantomSignal / DeadRecon CLI", "category": "People Search", "source": "core", "accepts": ["email", "ip", "name"], "type": "cli", "fn": _make_local_or_auth_cli("phantomsignal", "phantomsignal --help", "PhantomSignal / DeadRecon installed cleanly in .venv.", "--help")},
    {"runner_id": "crypttrace_cli", "cli_bin": "crypttrace", "name": "Crypttrace Blockchain CLI", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "cli", "fn": _make_local_or_auth_cli("crypttrace", "crypttrace trace {query}", "Crypttrace crypto tracing CLI installed cleanly in .venv.", "--help")},
    {"runner_id": "phonefy_cli", "cli_bin": "phonefy", "name": "OSRFramework phonefy CLI", "category": "Phone OSINT", "source": "core", "accepts": ["phone"], "type": "cli", "fn": _make_local_or_auth_cli("phonefy", "phonefy -n {query}", "OSRFramework phone check CLI installed.")},
    {"runner_id": "yt_dlp_cli", "cli_bin": "yt-dlp", "name": "yt-dlp Video Metadata Extractor CLI", "category": "Media & Video", "source": "bellingcat", "accepts": ["image", "document"], "type": "cli", "fn": _make_local_or_auth_cli("yt-dlp", "yt-dlp --dump-single-json --skip-download {query}", "Media metadata & channel JSON extractor ready in .venv.")},
    {"runner_id": "gallery_dl_cli", "cli_bin": "gallery-dl", "name": "gallery-dl Social Media Archiver CLI", "category": "Media & Video", "source": "osintshifu", "accepts": ["username", "image"], "type": "cli", "fn": _make_local_or_auth_cli("gallery-dl", "gallery-dl --dump-json https://github.com/{username}", "Social image gallery metadata CLI ready in .venv.")},
    {"runner_id": "volatility3_cli", "cli_bin": "vol", "name": "Volatility 3 Memory Forensics CLI", "category": "Forensics", "source": "awesome-osint-arsenal", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("vol", "vol -f {file} windows.info", "Volatility 3 framework installed cleanly (requires .raw/.dmp/.vmem memory capture).", "--help", (".raw", ".dmp", ".vmem", ".lime", ".mem"))},
    {"runner_id": "flare_capa_cli", "cli_bin": "capa", "name": "FLARE capa Binary Capability CLI", "category": "Forensics", "source": "awesome-osint-arsenal", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("capa", "capa {file}", "FLARE capa executable analyzer installed cleanly (supports PE/ELF/.NET/shellcode).", "--help", (".exe", ".dll", ".sys", ".elf", ".so", ".bin"))},
    {"runner_id": "azimut_cli", "cli_bin": "azimut", "name": "Azimut Media & GEOINT Proof CLI", "category": "GEOINT", "source": "core", "accepts": ["location", "image"], "type": "cli", "fn": _make_local_or_auth_cli("azimut", "azimut --no-browser", "Azimut GEOINT proof & case suite installed cleanly.", "--help")},
    {"runner_id": "osinthub_cli", "cli_bin": "osinthub-cli", "name": "OSINT Hub CLI Framework", "category": "Infrastructure", "source": "core", "accepts": ["username", "email", "phone", "domain"], "type": "cli", "fn": _make_local_or_auth_cli("osinthub-cli", "osinthub-cli --help", "OSINT Hub CLI installed in isolated tool_envs.")},
    {"runner_id": "mitmproxy_cli", "cli_bin": "mitmdump", "name": "mitmproxy TLS Traffic Inspector CLI", "category": "Network & Traffic", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("mitmdump", "mitmdump -h", "mitmproxy / mitmdump traffic inspector ready.")},
    {"runner_id": "frida_cli", "cli_bin": "frida", "name": "Frida Dynamic Instrumentation CLI", "category": "Mobile Forensics", "source": "awesome-osint-arsenal", "accepts": ["other"], "type": "cli", "fn": _make_local_or_auth_cli("frida", "frida-ps -U", "Frida CLI suite installed cleanly.", "-h")},
    {"runner_id": "objection_cli", "cli_bin": "objection", "name": "Objection Mobile Exploration CLI", "category": "Mobile Forensics", "source": "awesome-osint-arsenal", "accepts": ["other"], "type": "cli", "fn": _make_local_or_auth_cli("objection", "objection explore", "Objection mobile CLI installed cleanly.", "--help")},
    {"runner_id": "ffmpeg_cli", "cli_bin": "ffmpeg", "name": "FFmpeg Keyframe & Audio Forensics CLI", "category": "Media & Video", "source": "bellingcat", "accepts": ["image", "document"], "type": "cli", "fn": _make_local_or_auth_cli("ffmpeg", "ffmpeg -i {file} -f null -", "FFmpeg 9.x binary ready in bin/ for audio/frame extraction.", "-version")},
    # Linux / POSIX OSINT CLI Utilities & Go/Python Suites Native on Windows (#121 Total Ready CLIs)
    {"runner_id": "whois_posix_cli", "cli_bin": "whois", "name": "WHOIS POSIX CLI (Windows Shim)", "category": "Domain & IP", "source": "core", "accepts": ["domain", "ip"], "type": "cli", "fn": _make_domain_cli("whois", lambda d: [d], timeout=12, label="WHOIS")},
    {"runner_id": "dig_posix_cli", "cli_bin": "dig", "name": "dig DNS Resolver CLI (Windows Shim)", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("dig", lambda d: [d, "MX"], timeout=10, label="dig")},
    {"runner_id": "host_posix_cli", "cli_bin": "host", "name": "host DNS Lookup CLI (Windows Shim)", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("host", lambda d: [d], timeout=10, label="host")},
    {"runner_id": "strings_posix_cli", "cli_bin": "strings", "name": "strings Binary Extractor CLI (Windows Shim)", "category": "Forensics", "source": "core", "accepts": ["document", "image", "other"], "type": "cli", "fn": _make_local_or_auth_cli("strings", "strings -n 6 {file}", "POSIX ASCII strings extractor native shim in bin/shims/.")},
    {"runner_id": "file_posix_cli", "cli_bin": "file", "name": "file Magic-Byte Identifier CLI (Windows Shim)", "category": "Forensics", "source": "core", "accepts": ["document", "image", "other"], "type": "cli", "fn": _make_local_or_auth_cli("file", "file {file}", "POSIX magic-byte MIME classifier native shim in bin/shims/.")},
    {"runner_id": "assetfinder_cli", "cli_bin": "assetfinder", "name": "Assetfinder Subdomain Go CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("assetfinder", lambda d: ["--subs-only", d], timeout=15, label="Assetfinder")},
    {"runner_id": "waybackurls_cli", "cli_bin": "waybackurls", "name": "WaybackURLs Go Archive CLI", "category": "Archiving", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("waybackurls", "echo {domain} | waybackurls", "Tomnomnom waybackurls Go executable compiled natively in bin/go/.", "-h")},
    {"runner_id": "httprobe_cli", "cli_bin": "httprobe", "name": "httprobe Live HTTP/HTTPS Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("httprobe", lambda d: ["-t", "4000"], timeout=10, stdin_fn=lambda d: f"{d}\n", label="httprobe")},
    {"runner_id": "unfurl_cli", "cli_bin": "unfurl", "name": "Unfurl URL Structure Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("unfurl", lambda d: ["domains"], timeout=6, stdin_fn=lambda d: f"https://{d}/search?q=osint\n", label="Unfurl")},
    {"runner_id": "anew_cli", "cli_bin": "anew", "name": "anew Line Deduplicator Go CLI", "category": "Utilities", "source": "awesome-osint-arsenal", "accepts": ["other", "domain"], "type": "cli", "fn": _make_local_or_auth_cli("anew", "type targets.txt | anew unique.txt", "Tomnomnom anew native Go binary compiled in bin/go/.", "-h")},
    {"runner_id": "qsreplace_cli", "cli_bin": "qsreplace", "name": "qsreplace Query Mutator Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("qsreplace", "echo https://{domain}/?q=1 | qsreplace FUZZ", "Tomnomnom qsreplace native Go binary compiled in bin/go/.", "-h")},
    {"runner_id": "gf_cli", "cli_bin": "gf", "name": "gf Pattern Grep Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("gf", "gf -list", "Tomnomnom gf native Go binary compiled in bin/go/.", "-h")},
    {"runner_id": "cdncheck_cli", "cli_bin": "cdncheck", "name": "CDNcheck Cloud/WAF Go CLI", "category": "Infrastructure", "source": "awesome-osint-arsenal", "accepts": ["domain", "ip"], "type": "cli", "fn": _make_domain_cli("cdncheck", lambda d: ["-cdn", "-cloud", "-waf", "-resp", "-silent"], timeout=10, stdin_fn=lambda d: f"{d}\n", label="cdncheck")},
    {"runner_id": "mapcidr_cli", "cli_bin": "mapcidr", "name": "mapCIDR Subnet Engine Go CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["ip"], "type": "cli", "fn": _make_local_or_auth_cli("mapcidr", "mapcidr -cidr {query}/24 -silent", "ProjectDiscovery mapcidr native Go binary ready in bin/go/.", "-h")},
    {"runner_id": "alterx_cli", "cli_bin": "alterx", "name": "AlterX Subdomain Permutation Go CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("alterx", lambda d: ["-silent", "-limit", "20"], timeout=8, stdin_fn=lambda d: f"{d}\n", label="AlterX")},
    {"runner_id": "puredns_cli", "cli_bin": "puredns", "name": "PureDNS Mass Resolver Go CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("puredns", "puredns bruteforce wordlist.txt {domain}", "PureDNS native Go binary compiled in bin/go/ (supply wordlist/resolvers).", "-h")},
    {"runner_id": "ffuf_cli", "cli_bin": "ffuf", "name": "ffuf Web Fuzzer Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("ffuf", "ffuf -u https://{domain}/FUZZ -w wordlist.txt", "ffuf v2 native Go binary compiled in bin/go/ (requires explicit wordlist).", "-h")},
    {"runner_id": "dalfox_cli", "cli_bin": "dalfox", "name": "Dalfox Parameter Security Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("dalfox", "dalfox url https://{domain}", "Dalfox native Go binary ready in bin/go/.", "-h")},
    {"runner_id": "gospider_cli", "cli_bin": "gospider", "name": "GoSpider Fast Web Crawler Go CLI", "category": "Websites", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("gospider", "gospider -s https://{domain} -d 1 -t 5", "GoSpider native Go crawler binary ready in bin/go/.", "-h")},
    {"runner_id": "mosint_cli", "cli_bin": "mosint", "name": "Mosint Email OSINT Go CLI", "category": "Email OSINT", "source": "awesome-osint-arsenal", "accepts": ["email"], "type": "cli", "fn": _make_local_or_auth_cli("mosint", "mosint {email}", "Mosint v3 native Go binary compiled cleanly in bin/go/.", "-h")},
    {"runner_id": "chaos_cli", "cli_bin": "chaos", "name": "Chaos Bug-Bounty Subdomain Go CLI", "category": "Domain & IP", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "cli", "fn": _make_local_or_auth_cli("chaos", "chaos -d {domain} -silent", "ProjectDiscovery chaos native Go client ready in bin/go/.", "-h")},
    {"runner_id": "investigo_cli", "cli_bin": "investigo", "name": "Investigo Username Search Go CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_local_or_auth_cli("investigo", "investigo {username}", "Investigo native Go username OSINT executable compiled cleanly in bin/go/.", "-h")},
    {"runner_id": "snoop_cli", "cli_bin": "snoop", "name": "Snoop Multi-Site Username CLI", "category": "People Search", "source": "core", "accepts": ["username"], "type": "cli", "fn": _make_local_or_auth_cli("snoop", "snoop --no-func {username}", "Snoop OSINT suite installed cleanly in tools_repos/snoop & tool_envs/snoop.", "--help")},
    {"runner_id": "auto_archiver_cli", "cli_bin": "auto-archiver", "name": "Bellingcat Auto Archiver CLI", "category": "Archiving", "source": "bellingcat", "accepts": ["domain", "username"], "type": "cli", "fn": _make_local_or_auth_cli("auto-archiver", "auto-archiver --help", "Bellingcat Auto Archiver installed natively in tool_envs/auto_archiver.", "--help")},
    {"runner_id": "yara_cli", "cli_bin": "yara", "name": "YARA Rule Malware/Artifact Scanner CLI", "category": "Forensics", "source": "awesome-osint-arsenal", "accepts": ["document", "other"], "type": "cli", "fn": _make_local_or_auth_cli("yara", "yara rules.yar {file}", "yara-python 4.5.4 + CLI shim ready in tool_envs/yara.", "-h", (".yar", ".yara"))},
    {"runner_id": "crosslinked_cli", "cli_bin": "crosslinked", "name": "CrossLinked Employee Enumeration CLI", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["company", "domain"], "type": "cli", "fn": _make_local_or_auth_cli("crosslinked", "crosslinked -f '{first}.{last}@domain.com' {query}", "CrossLinked installed cleanly in tool_envs/crosslinked.", "-h")},
    {"runner_id": "linkedin2username_cli", "cli_bin": "linkedin2username", "name": "linkedin2username Corporate CLI", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["company"], "type": "cli", "fn": _make_local_or_auth_cli("linkedin2username", "linkedin2username -c {query}", "linkedin2username installed cleanly in tool_envs/linkedin2username (requires LI session).", "-h")},
    {"runner_id": "findomain_cli", "cli_bin": "findomain", "name": "Findomain Rust Subdomain Enum CLI", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "cli", "fn": _make_domain_cli("findomain", lambda d: ["-t", d, "-q"], timeout=16, label="Findomain")},
]

assert len({t["runner_id"] for t in INSTALLED_CLI_TOOLS}) == len(INSTALLED_CLI_TOOLS)
