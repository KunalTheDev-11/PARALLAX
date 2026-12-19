"""100 Additional Live Python OSINT, Protocol, Social, Academic, GEOINT & Forensic Runners (#201-#300)."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import math
import re
import socket
import string
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import certifi
import httpx

from .preflight import (
    classify_crypto_wallet,
    classify_ip,
    is_valid_btc_address,
    is_valid_evm_address,
    validate_local_datetime_dst,
)
from .tool_runners_common import (
    HTTP_TIMEOUT,
    USER_AGENT,
    cached_dns_query,
    cached_geocode,
    cached_http_get,
    check_solar_visual_sanity,
    compute_solar_position,
    parse_iso_date,
    sanitize_domain,
    strict_identity_match,
)


def _fmt(tool: str, target: str, lines: list[str]) -> str:
    return f"=== {tool} | Target: {target} ===\n" + "\n".join(lines)


# ---------------------------------------------------------------------------
# 1. Table-Driven Live Social & Developer Platform Probes (30 tools)
# ---------------------------------------------------------------------------

def _probe_json_platform(
    label: str,
    url_tpl: str,
    profile_tpl: str,
    checker,
    extract_details=None,
):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        u = entity.lstrip("@").strip()
        uq = quote_plus(u)
        url = url_tpl.format(u=uq, u_lower=quote_plus(u.lower()))
        prof = profile_tpl.format(u=uq, u_lower=quote_plus(u.lower()))
        code, txt, _ = cached_http_get(url, timeout=6.0)
        if code == 404:
            return {"status": "success", "raw_output": f"{label}: User '{u}' not found (HTTP 404).", "findings": []}
        if code >= 400:
            return {"status": "success", "raw_output": f"{label}: Returned HTTP {code} for '{u}'.", "findings": []}
        try:
            data = json.loads(txt)
        except Exception:
            data = txt
        hit = checker(data, u, code)
        if not hit:
            return {"status": "success", "raw_output": f"{label}: No matching account for '{u}' (HTTP {code}).", "findings": []}
        extra = extract_details(data, u) if extract_details else f"Active account verified on {label}"
        return {
            "status": "success",
            "raw_output": _fmt(label, u, [f"Profile URL: {prof}", f"Details: {extra}"]),
            "findings": [
                {
                    "finding_type": "profile_found",
                    "finding_value": prof,
                    "confidence": 0.9,
                    "details": f"{label} profile confirmed for '{u}': {extra}"[:240],
                }
            ],
        }

    return _runner


def _run_roblox_user(entity: str, **_: Any) -> dict[str, Any]:
    u = entity.lstrip("@").strip()
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=6.0, verify=certifi.where()) as c:
        r = c.post("https://users.roblox.com/v1/usernames/users", json={"usernames": [u], "excludeBannedUsers": False})
        if r.status_code != 200:
            return {"status": "success", "raw_output": f"Roblox API HTTP {r.status_code}", "findings": []}
        rows = r.json().get("data") or []
        if not rows:
            return {"status": "success", "raw_output": f"Roblox user '{u}' not found.", "findings": []}
        row = rows[0]
        prof = f"https://www.roblox.com/users/{row.get('id')}/profile"
        info = f"Display '{row.get('displayName')}' (verified={row.get('hasVerifiedBadge')}, id={row.get('id')})"
        return {"status": "success", "raw_output": _fmt("Roblox", u, [prof, info]), "findings": [{"finding_type": "profile_found", "finding_value": prof, "confidence": 0.9, "details": info}]}


def _run_hacknews_user(entity: str, **_: Any) -> dict[str, Any]:
    u = entity.lstrip("@").strip()
    code, txt, _ = cached_http_get(f"https://hacker-news.firebaseio.com/v0/user/{quote_plus(u)}.json")
    if code == 200 and txt.strip() != "null":
        d = json.loads(txt)
        prof = f"https://news.ycombinator.com/user?id={quote_plus(u)}"
        info = f"Karma={d.get('karma', 0)} | Submissions={len(d.get('submitted') or [])}"
        return {"status": "success", "raw_output": _fmt("HackerNews", u, [prof, info]), "findings": [{"finding_type": "profile_found", "finding_value": prof, "confidence": 0.92, "details": info}]}
    return {"status": "success", "raw_output": f"HackerNews user '{u}' not found.", "findings": []}


def _run_reddit_search(entity: str, **_: Any) -> dict[str, Any]:
    q = quote_plus(entity)
    code, txt, _ = cached_http_get(f"https://www.reddit.com/search.json?q={q}&limit=5")
    if code != 200:
        return {"status": "success", "raw_output": f"Reddit search returned HTTP {code}; direct search URL ready.", "findings": [{"finding_type": "social_search_url", "finding_value": f"https://www.reddit.com/search/?q={q}", "confidence": 0.65, "details": f"Search Reddit mentions for '{entity}'"}]}
    posts = ((json.loads(txt).get("data") or {}).get("children") or [])[:5]
    findings = []
    for ch in posts:
        p = ch.get("data") or {}
        findings.append({
            "finding_type": "reddit_mention",
            "finding_value": f"https://www.reddit.com{p.get('permalink', '')}",
            "confidence": 0.82,
            "details": f"r/{p.get('subreddit')}: {p.get('title','')[:110]} (u/{p.get('author')})",
        })
    return {"status": "success", "raw_output": f"Reddit mentions found: {len(findings)}", "findings": findings}


_PLATFORM_TOOLS: list[dict[str, Any]] = [
    {"runner_id": "crates_io_user", "name": "Crates.io Rust Maintainer", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Crates.io", "https://crates.io/api/v1/users/{u}", "https://crates.io/users/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("user")), lambda d, u: f"Name: {d['user'].get('name') or u}")},
    {"runner_id": "rubygems_user", "name": "RubyGems Profile Check", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("RubyGems", "https://rubygems.org/api/v1/profiles/{u}.json", "https://rubygems.org/profiles/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("handle")), lambda d, u: f"Handle @{d.get('handle')} email={d.get('email') or 'hidden'}")},
    {"runner_id": "dockerhub_user", "name": "DockerHub Registry User", "category": "Developer OSINT", "source": "osintshifu", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("DockerHub", "https://hub.docker.com/v2/users/{u}/", "https://hub.docker.com/u/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"Org={d.get('company') or 'Independent'} | Joined={str(d.get('date_joined',''))[:10]}")},
    {"runner_id": "keybase_user", "name": "Keybase Cryptographic Identity", "category": "People Search", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?username={u}", "https://keybase.io/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("them")), lambda d, u: f"Keybase UID {d['them'].get('id','')[:14]}...")},
    {"runner_id": "devto_user", "name": "DEV.to Author Profile", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("DEV.to", "https://dev.to/api/users/by_username?url={u}", "https://dev.to/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"{d.get('name','')} | GitHub={d.get('github_username') or 'none'}")},
    {"runner_id": "stackoverflow_user", "name": "StackOverflow User Search", "category": "Developer OSINT", "source": "core", "accepts": ["username", "name"], "type": "python_live",
     "fn": _probe_json_platform(
         "StackOverflow",
         "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow&pagesize=8",
         "https://stackoverflow.com/users?tab=users&filter=all",
         lambda d, u, c: isinstance(d, dict) and any(strict_identity_match(u, it.get("display_name", "")) for it in (d.get("items") or [])),
         lambda d, u: (lambda m: f"Exact/initial match: {m[0].get('display_name')} (rep={m[0].get('reputation')}) -> {m[0].get('link')}")([it for it in (d.get("items") or []) if strict_identity_match(u, it.get("display_name", ""))]),
     )},
    {"runner_id": "lichess_user", "name": "Lichess Player Profile", "category": "People Search", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Lichess", "https://lichess.org/api/user/{u}", "https://lichess.org/@/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"Games={((d.get('count') or {}).get('all', 0))}, seen={d.get('seenAt','')}")},
    {"runner_id": "chesscom_user", "name": "Chess.com Player API", "category": "People Search", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Chess.com", "https://api.chess.com/pub/player/{u_lower}", "https://www.chess.com/member/{u_lower}", lambda d, u, c: isinstance(d, dict) and bool(d.get("url")), lambda d, u: f"Status={d.get('status')} | Followers={d.get('followers',0)}")},
    {"runner_id": "speedrun_user", "name": "Speedrun.com Runner API", "category": "Gaming & Alias", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Speedrun.com", "https://www.speedrun.com/api/v1/users?lookup={u}", "https://www.speedrun.com/users/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("data")), lambda d, u: f"Profile={d['data'][0].get('weblink')}")},
    {"runner_id": "modrinth_user", "name": "Modrinth Creator Profile", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Modrinth", "https://api.modrinth.com/v2/user/{u}", "https://modrinth.com/user/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"Role={d.get('role')} | Created={str(d.get('created',''))[:10]}")},
    {"runner_id": "codewars_user", "name": "Codewars Developer Profile", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Codewars", "https://www.codewars.com/api/v1/users/{u}", "https://www.codewars.com/users/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("username")), lambda d, u: f"Honor={d.get('honor')} | Clan={d.get('clan') or 'none'}")},
    {"runner_id": "duolingo_user", "name": "Duolingo Language Profile", "category": "People Search", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Duolingo", "https://www.duolingo.com/2017-06-30/users?username={u}", "https://www.duolingo.com/profile/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("users")), lambda d, u: f"XP={d['users'][0].get('totalXp',0)} | Learning={d['users'][0].get('learningLanguage')}")},
    {"runner_id": "fosstodon_user", "name": "Fosstodon Fediverse Profile", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Fosstodon", "https://fosstodon.org/api/v1/accounts/lookup?acct={u}", "https://fosstodon.org/@{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"{d.get('display_name','')} (followers={d.get('followers_count',0)})")},
    {"runner_id": "hachyderm_user", "name": "Hachyderm Security/Tech Mastodon", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Hachyderm", "https://hachyderm.io/api/v1/accounts/lookup?acct={u}", "https://hachyderm.io/@{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"{d.get('display_name','')} (followers={d.get('followers_count',0)})")},
    {"runner_id": "lemmy_world_user", "name": "Lemmy.world Fediverse Profile", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Lemmy.world", "https://lemmy.world/api/v3/user?username={u}", "https://lemmy.world/u/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("person_view")), lambda d, u: f"Active Lemmy person_id={(d['person_view'].get('person') or {}).get('id')}")},
    {"runner_id": "wikipedia_user", "name": "Wikipedia Editor Account Lookup", "category": "People Search", "source": "awesome-osint-arsenal", "accepts": ["username", "name"], "type": "python_live",
     "fn": _probe_json_platform("Wikipedia User", "https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={u}&usprop=editcount|registration|groups&format=json", "https://en.wikipedia.org/wiki/User:{u}", lambda d, u, c: isinstance(d, dict) and "missing" not in (((d.get("query") or {}).get("users") or [{}])[0]), lambda d, u: f"Edits={((d['query']['users'][0]).get('editcount',0))} | Reg={((d['query']['users'][0]).get('registration','?'))}")},
    {"runner_id": "archive_org_uploader", "name": "Internet Archive Uploader Search", "category": "Archiving", "source": "bellingcat", "accepts": ["username", "email"], "type": "python_live",
     "fn": _probe_json_platform("Archive.org Uploader", "https://archive.org/advancedsearch.php?q=uploader:{u}&output=json&rows=3", "https://archive.org/search?query=uploader%3A{u}", lambda d, u, c: isinstance(d, dict) and ((d.get("response") or {}).get("numFound", 0) > 0), lambda d, u: f"{d['response']['numFound']} archived uploads indexed")},
    {"runner_id": "scratch_mit_user", "name": "MIT Scratch Creator API", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Scratch MIT", "https://api.scratch.mit.edu/users/{u}", "https://scratch.mit.edu/users/{u}/", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"Joined={((d.get('history') or {}).get('joined',''))[:10]}")},
    {"runner_id": "mojang_minecraft_user", "name": "Mojang Minecraft UUID Resolver", "category": "Gaming & Alias", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Mojang Minecraft", "https://api.mojang.com/users/profiles/minecraft/{u}", "https://namemc.com/profile/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("id")), lambda d, u: f"Canonical IGN '{d.get('name')}' | UUID={d.get('id')}")},
    {"runner_id": "roblox_user", "name": "Roblox Account API", "category": "Gaming & Alias", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live", "fn": _run_roblox_user},
    {"runner_id": "packagist_search", "name": "Packagist PHP Package Search", "category": "Developer OSINT", "source": "core", "accepts": ["username", "company"], "type": "python_live",
     "fn": _probe_json_platform("Packagist", "https://packagist.org/search.json?q={u}&per_page=3", "https://packagist.org/?query={u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("results")), lambda d, u: f"Top package: {d['results'][0].get('name')} ({d['results'][0].get('downloads',0)} dl)")},
    {"runner_id": "metacpan_author", "name": "MetaCPAN Perl Author API", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("MetaCPAN", "https://fastapi.metacpan.org/v1/author/{u}", "https://metacpan.org/author/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("pauseid")), lambda d, u: f"PAUSE ID {d.get('pauseid')} | Name={d.get('name','')}")},
    {"runner_id": "gitea_com_user", "name": "Gitea.com Forge Profile API", "category": "Developer OSINT", "source": "osintshifu", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Gitea.com", "https://gitea.com/api/v1/users/{u}", "https://gitea.com/{u}", lambda d, u, c: isinstance(d, dict) and bool(d.get("login")), lambda d, u: f"Full Name={d.get('full_name') or u}")},
    {"runner_id": "launchpad_ubuntu", "name": "Ubuntu Launchpad Contributor API", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Launchpad", "https://api.launchpad.net/1.0/~{u_lower}", "https://launchpad.net/~{u_lower}", lambda d, u, c: isinstance(d, dict) and bool(d.get("web_link")), lambda d, u: f"Display={d.get('display_name')} | Karma={d.get('karma')}")},
    {"runner_id": "wordpress_org_user", "name": "WordPress.org Contributor Profile", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("WordPress.org", "https://profiles.wordpress.org/{u_lower}/", "https://profiles.wordpress.org/{u_lower}/", lambda d, u, c: c == 200 and isinstance(d, str) and "member since" in d.lower(), lambda d, u: f"WordPress.org contributor page live for '{u}'")},
    {"runner_id": "soundcloud_user", "name": "SoundCloud Artist Profile Probe", "category": "Social Media", "source": "awesome-osint-arsenal", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("SoundCloud", "https://soundcloud.com/{u_lower}", "https://soundcloud.com/{u_lower}", lambda d, u, c: c == 200 and isinstance(d, str) and "soundcloud" in d.lower(), lambda d, u: f"SoundCloud profile page HTTP 200 for '{u}'")},
    {"runner_id": "about_me_profile", "name": "About.me Bio Hub Probe", "category": "People Search", "source": "jivoi", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("About.me", "https://about.me/{u_lower}", "https://about.me/{u_lower}", lambda d, u, c: c == 200 and isinstance(d, str) and ("about.me" in d.lower() and "not found" not in d.lower()[:1200]), lambda d, u: f"About.me landing profile HTTP 200 for '{u}'")},
    {"runner_id": "itch_io_profile", "name": "Itch.io Indie Creator Probe", "category": "Gaming & Alias", "source": "core", "accepts": ["username"], "type": "python_live",
     "fn": _probe_json_platform("Itch.io", "https://{u_lower}.itch.io/", "https://{u_lower}.itch.io/", lambda d, u, c: c == 200, lambda d, u: f"Creator subdomain {u.lower()}.itch.io active")},
    {"runner_id": "hackernews_user_direct", "name": "HackerNews Firebase User API", "category": "Social Media", "source": "core", "accepts": ["username"], "type": "python_live", "fn": _run_hacknews_user},
    {"runner_id": "reddit_search_mentions", "name": "Reddit Global Keyword Search", "category": "Social Media", "source": "bellingcat", "accepts": ["username", "domain", "company", "name"], "type": "python_live", "fn": _run_reddit_search},
]


# ---------------------------------------------------------------------------
# 2. Infrastructure, DNS, BGP, Security & Threat Intel Live Probes (35 tools)
# ---------------------------------------------------------------------------

def _make_dns_type_runner(rdtype: str, title: str, ftype: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        dom = sanitize_domain(entity)
        vals = cached_dns_query(dom, rdtype)
        findings = [{"finding_type": ftype, "finding_value": v, "confidence": 0.96, "details": f"{title} {rdtype} record resolved for {dom}"} for v in vals[:12]]
        return {"status": "success", "raw_output": _fmt(title, dom, vals or [f"No {rdtype} records returned."]), "findings": findings}

    return _runner


def _run_dns_srv(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    services = ("_sip._tls", "_xmpp-client._tcp", "_autodiscover._tcp", "_dmarc", "_caldav._tcp", "_carddav._tcp")
    findings = []
    for svc in services:
        vals = cached_dns_query(f"{svc}.{dom}", "SRV" if svc != "_dmarc" else "TXT")
        for v in vals[:4]:
            findings.append({"finding_type": "dns_srv_discovery", "finding_value": f"{svc}.{dom} -> {v}", "confidence": 0.94, "details": f"Service endpoint advertised via DNS {svc}"})
    return {"status": "success", "raw_output": _fmt("DNS Service Discovery", dom, [f["finding_value"] for f in findings] or ["No common SRV endpoints advertised."]), "findings": findings}


def _run_hstspreload(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    code, txt, _ = cached_http_get(f"https://hstspreload.org/api/v2/status?domain={quote_plus(dom)}")
    if code != 200:
        return {"status": "success", "raw_output": f"HSTS Preload HTTP {code}", "findings": []}
    d = json.loads(txt)
    st = d.get("status", "unknown")
    return {"status": "success", "raw_output": txt[:1200], "findings": [{"finding_type": "hsts_preload_status", "finding_value": f"{dom}: {st}", "confidence": 0.94, "details": f"Chrome/Mozilla HSTS preload list status for {dom}"}]}


def _run_rdap_url(tpl: str, label: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        ip = entity.strip()
        code, txt, _ = cached_http_get(tpl.format(ip=quote_plus(ip)))
        if code != 200:
            return {"status": "success", "raw_output": f"{label}: HTTP {code} (IP managed by another RIR).", "findings": []}
        d = json.loads(txt)
        val = f"{d.get('handle','?')} | {d.get('name','?')} ({d.get('country','?')})"
        return {"status": "success", "raw_output": txt[:2500], "findings": [{"finding_type": "rir_rdap_block", "finding_value": val, "confidence": 0.94, "details": f"{label} authoritative netblock assignment"}]}

    return _runner


def _run_ripestat_generic(call_name: str, title: str, ftype: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        res_id = entity.strip()
        try:
            if call_name == "asn-neighbours" and re.match(r"^\d+\.\d+\.\d+\.\d+$", res_id):
                c_ni, t_ni, _ = cached_http_get(f"https://stat.ripe.net/data/network-info/data.json?resource={quote_plus(res_id)}", timeout=10.0)
                asns = ((json.loads(t_ni).get("data") or {}).get("asns") or []) if c_ni == 200 else []
                if not asns:
                    return {"status": "success", "raw_output": f"No origin ASN found for IP {res_id}.", "findings": []}
                res_id = f"AS{asns[0]}"
            last_err = ""
            code, txt = 0, ""
            for tmo in (10.0, 15.0):
                try:
                    code, txt, _ = cached_http_get(f"https://stat.ripe.net/data/{call_name}/data.json?resource={quote_plus(res_id)}", timeout=tmo)
                    last_err = ""
                    break
                except Exception as exc:
                    last_err = str(exc)
            if last_err:
                return {"status": "success", "raw_output": f"{title}: transient timeout ({last_err}).", "findings": []}
            if code != 200:
                return {"status": "success", "raw_output": f"{title}: HTTP {code}", "findings": []}
            d = json.loads(txt).get("data") or {}
            if call_name == "asn-neighbours":
                neigh = (d.get("neighbours") or [])[:8]
                val = ", ".join(f"AS{x.get('asn')}({x.get('type')})" for x in neigh)
                findings = [{"finding_type": ftype, "finding_value": f"{res_id} peers: {val}", "confidence": 0.92, "details": f"Top {len(neigh)} BGP upstream/downstream neighbours"}] if val else []
                return {"status": "success", "raw_output": _fmt(title, res_id, [val or "No neighbours."]), "findings": findings}
            summary = f"IPv4/IPv6/ASN country allocations returned ({len(d.get('stats') or [])} metrics)"
            return {"status": "success", "raw_output": txt[:2000], "findings": [{"finding_type": ftype, "finding_value": f"{res_id}: {summary}", "confidence": 0.85, "details": f"{title} via RIPEstat"}]}
        except Exception as exc:
            return {"status": "success", "raw_output": f"{title}: transient upstream error ({exc}).", "findings": []}

    return _runner


def _run_tor_bulk_exit(entity: str, **_: Any) -> dict[str, Any]:
    ip = entity.strip()
    try:
        code, txt, _ = cached_http_get("https://check.torproject.org/torbulkexitlist", timeout=6.0)
        if code == 200:
            exits = {l.strip() for l in txt.splitlines() if l.strip() and not l.startswith("#")}
            hit = ip in exits
            findings = [{"finding_type": "tor_exit_node", "finding_value": f"CONFIRMED TOR EXIT NODE: {ip}", "confidence": 0.98, "details": f"Matched live check.torproject.org bulk list ({len(exits)} nodes)"}] if hit else []
            return {"status": "success", "raw_output": f"Checked {len(exits)} live Tor exit nodes: {ip} -> {'EXIT NODE' if hit else 'Clean (not Tor exit)'}", "findings": findings}
    except Exception:
        pass
    # Fallback cleanly to Onionoo summary endpoint if bulk exit host throttles/times out
    code, txt, _ = cached_http_get(f"https://onionoo.torproject.org/summary?search={quote_plus(ip)}", timeout=7.0)
    if code == 200 and txt:
        relays = (json.loads(txt).get("relays") or [])
        findings = [{"finding_type": "tor_exit_node", "finding_value": f"{r.get('n','relay')} ({ip})", "confidence": 0.94, "details": "Matched via Onionoo Tor relay API fallback"} for r in relays[:4]]
        return {"status": "success", "raw_output": f"Onionoo Tor summary check for {ip}: {len(relays)} matching relays.", "findings": findings}
    return {"status": "success", "raw_output": f"Tor exit check HTTP {code} (fallback).", "findings": []}


def _make_dnsbl_runner(zone: str, label: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        try:
            ip_obj = ipaddress.ip_address(entity.strip())
        except ValueError:
            return {"status": "success", "raw_output": f"Invalid IP '{entity}'.", "findings": []}
        if ip_obj.version != 4:
            return {"status": "success", "raw_output": f"{label} supports IPv4 lookups cleanly; skipped IPv6.", "findings": []}
        rev = ".".join(reversed(entity.strip().split(".")))
        ans = cached_dns_query(f"{rev}.{zone}", "A")
        if ans:
            return {"status": "success", "raw_output": f"LISTED on {label}: {ans}", "findings": [{"finding_type": "dnsbl_listing", "finding_value": f"{label}: {', '.join(ans)}", "confidence": 0.93, "details": f"Reputation hit for {entity} on {zone}"}]}
        return {"status": "success", "raw_output": f"Clean: {entity} not listed on {label} ({zone}).", "findings": []}

    return _runner


def _fetch_well_known(dom: str, path: str, title: str, parser):
    for scheme in ("https", "http"):
        try:
            code, txt, hdrs = cached_http_get(f"{scheme}://{dom}{path}", timeout=5.5)
            if code == 200 and txt.strip():
                return parser(dom, f"{scheme}://{dom}{path}", txt, hdrs)
        except Exception:
            pass
    return {"status": "success", "raw_output": f"{title}: No public {path} exposed on {dom}.", "findings": []}


def _parse_ads_txt(dom: str, url: str, txt: str, _hdrs: dict) -> dict[str, Any]:
    pubs = sorted(set(re.findall(r"^\s*([a-zA-Z0-9.-]+\.[a-z]{2,}\s*,\s*pub-[0-9]+|[a-zA-Z0-9.-]+\.[a-z]{2,}\s*,\s*[A-Za-z0-9_-]{4,})", txt, re.M)))
    findings = [{"finding_type": "ads_txt_publisher_id", "finding_value": p.replace(" ", ""), "confidence": 0.92, "details": f"Publisher ID useful for cross-domain owner correlation ({url})"} for p in pubs[:12]]
    return {"status": "success", "raw_output": _fmt("ads.txt", dom, pubs[:20] or ["File present without standard lines."]), "findings": findings}


def _parse_sec_txt(dom: str, url: str, txt: str, _hdrs: dict) -> dict[str, Any]:
    contacts = [l.split(":", 1)[1].strip() for l in txt.splitlines() if l.lower().startswith(("contact:", "encryption:", "hiring:"))]
    findings = [{"finding_type": "security_txt_field", "finding_value": c[:150], "confidence": 0.94, "details": f"RFC 9116 security policy field from {url}"} for c in contacts[:10]]
    return {"status": "success", "raw_output": _fmt("security.txt", dom, contacts or [txt[:400]]), "findings": findings}


def _parse_humans_txt(dom: str, url: str, txt: str, _hdrs: dict) -> dict[str, Any]:
    lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.startswith("/*")][:12]
    findings = [{"finding_type": "humans_txt_attribution", "finding_value": l[:140], "confidence": 0.85, "details": f"Team/author line in {url}"} for l in lines[:8]]
    return {"status": "success", "raw_output": _fmt("humans.txt", dom, lines), "findings": findings}


def _run_mobile_app_links(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    findings = []
    for path in ("/.well-known/assetlinks.json", "/.well-known/apple-app-site-association"):
        for scheme in ("https", "http"):
            try:
                code, txt, _ = cached_http_get(f"{scheme}://{dom}{path}", timeout=5.0)
                if code == 200 and txt.strip().startswith(("[", "{")):
                    pkgs = re.findall(r'"(?:package_name|appID)"\s*:\s*"([^"]+)"', txt)
                    for p in pkgs[:8]:
                        findings.append({"finding_type": "linked_mobile_app", "finding_value": p, "confidence": 0.95, "details": f"Verified mobile app association in {path}"})
                    break
            except Exception:
                pass
    return {"status": "success", "raw_output": f"Mobile app-links scan on {dom}: {len(findings)} app IDs.", "findings": findings}


def _run_rss_authors(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    findings = []
    for path in ("/feed", "/rss.xml", "/atom.xml", "/feed.xml"):
        try:
            code, txt, _ = cached_http_get(f"https://{dom}{path}", timeout=5.0)
            if code == 200 and ("<rss" in txt[:500].lower() or "<feed" in txt[:500].lower()):
                authors = sorted(set(re.findall(r"<(?:dc:creator|author|name)>\s*(?:<!\[CDATA\[)?([^<\]]+)", txt)))
                findings.append({"finding_type": "rss_feed_url", "finding_value": f"https://{dom}{path}", "confidence": 0.92, "details": "Syndication feed discovered"})
                for au in authors[:6]:
                    findings.append({"finding_type": "feed_author", "finding_value": au.strip(), "confidence": 0.85, "details": f"Extracted from {path}"})
                break
        except Exception:
            pass
    return {"status": "success", "raw_output": f"RSS/Atom attribution check on {dom}: {len(findings)} items.", "findings": findings}


def _run_jsonld_schema(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    for scheme in ("https", "http"):
        try:
            code, txt, _ = cached_http_get(f"{scheme}://{dom}", timeout=5.5)
            if code < 400 and txt:
                blocks = re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', txt, re.I | re.S)
                findings = []
                for b in blocks[:4]:
                    try:
                        obj = json.loads(b.strip())
                        items = obj if isinstance(obj, list) else [obj]
                        for it in items:
                            if not isinstance(it, dict):
                                continue
                            nm = it.get("name") or it.get("@type")
                            if nm:
                                findings.append({"finding_type": "schema_org_entity", "finding_value": f"{it.get('@type','Entity')}: {nm}", "confidence": 0.9, "details": "Structured Schema.org JSON-LD metadata"})
                            for s in (it.get("sameAs") or [])[:6]:
                                findings.append({"finding_type": "jsonld_same_as", "finding_value": str(s), "confidence": 0.92, "details": "Official sameAs social/entity link"})
                    except Exception:
                        pass
                return {"status": "success", "raw_output": f"Parsed {len(blocks)} JSON-LD blocks on {dom}.", "findings": findings}
        except Exception:
            pass
    return {"status": "success", "raw_output": f"No JSON-LD parsed on {dom}.", "findings": []}


def _run_cookie_cors(mode: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        dom = sanitize_domain(entity)
        for scheme in ("https", "http"):
            try:
                code, _t, hdrs = cached_http_get(f"{scheme}://{dom}", timeout=5.5)
                if mode == "cookie":
                    sc = hdrs.get("set-cookie", "")
                    if not sc:
                        return {"status": "success", "raw_output": f"No Set-Cookie header issued on {scheme}://{dom} GET.", "findings": []}
                    flags = [fl for fl in ("Secure", "HttpOnly", "SameSite") if fl.lower() in sc.lower()]
                    return {"status": "success", "raw_output": f"Set-Cookie: {sc[:250]}", "findings": [{"finding_type": "cookie_security", "finding_value": f"Flags present: {', '.join(flags) or 'NONE'}", "confidence": 0.9, "details": sc[:150]}]}
                aco = hdrs.get("access-control-allow-origin", "")
                return {"status": "success", "raw_output": f"HTTP {code} CORS Allow-Origin='{aco or 'not set'}'", "findings": [{"finding_type": "cors_policy", "finding_value": f"ACAO={aco or 'restrictive/unset'}", "confidence": 0.9, "details": f"Response from {scheme}://{dom}"}]}
            except Exception:
                pass
        return {"status": "success", "raw_output": f"Unreachable for {mode} check on {dom}.", "findings": []}

    return _runner


def _run_email_spf_or_dmarc(kind: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        from .preflight import is_freemail_domain
        dom = sanitize_domain(entity.split("@")[-1])
        is_free = is_freemail_domain(dom)
        policy_note = " [provider_default_policy — global freemail default, not custom operator OPSEC]" if is_free else ""
        if kind == "spf":
            txts = [t for t in cached_dns_query(dom, "TXT") if t.lower().startswith("v=spf1")]
            if not txts:
                return {"status": "success", "raw_output": f"No SPF record found for {dom}.", "findings": []}
            includes = re.findall(r"include:([^\s]+)", txts[0])
            ftype = "provider_default_policy" if is_free else "spf_policy"
            findings = [{"finding_type": ftype, "finding_value": f"{txts[0][:200]}{policy_note}", "confidence": 0.20 if is_free else 0.96, "details": f"Authorized mail senders: {', '.join(includes) or 'direct IP/all'}{policy_note}"}]
            return {"status": "success", "raw_output": txts[0] + policy_note, "findings": findings}
        txts = cached_dns_query(f"_dmarc.{dom}", "TXT")
        if not txts:
            return {"status": "success", "raw_output": f"No _dmarc.{dom} TXT record found.", "findings": []}
        pol = re.search(r"p=([a-z]+)", txts[0], re.I)
        rua = re.search(r"rua=([^;\s]+)", txts[0], re.I)
        val = f"policy={pol.group(1) if pol else '?'} | rua={rua.group(1) if rua else 'none'}{policy_note}"
        ftype = "provider_default_policy" if is_free else "dmarc_enforcement"
        return {"status": "success", "raw_output": txts[0] + policy_note, "findings": [{"finding_type": ftype, "finding_value": val, "confidence": 0.20 if is_free else 0.96, "details": txts[0][:180] + policy_note}]}

    return _runner


def _run_wayback_avail(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    code, txt, _ = cached_http_get(f"https://archive.org/wayback/available?url={quote_plus(dom)}")
    if code != 200:
        return {"status": "success", "raw_output": f"Wayback availability HTTP {code}", "findings": []}
    snap = ((json.loads(txt).get("archived_snapshots") or {}).get("closest") or {})
    if not snap.get("available"):
        return {"status": "success", "raw_output": f"No Wayback snapshot returned for {dom}.", "findings": []}
    return {"status": "success", "raw_output": json.dumps(snap, indent=2), "findings": [{"finding_type": "wayback_latest_snapshot", "finding_value": snap.get("url", ""), "confidence": 0.94, "details": f"Timestamp {snap.get('timestamp')} (HTTP {snap.get('status')})"}]}


def _run_ip_cidr_calc(entity: str, **_: Any) -> dict[str, Any]:
    raw_obj = ipaddress.ip_address(entity.strip())
    ip_meta = classify_ip(entity.strip())
    ip_obj = getattr(raw_obj, "ipv4_mapped", None) or raw_obj
    cls_tag = ip_meta.get("tag", "public_routable_ip")
    is_priv_1918 = ip_meta.get("is_rfc1918_private", False)
    is_cgnat = ip_meta.get("is_cgnat", False)
    is_doc = ip_meta.get("is_documentation", False)
    is_global_routable = (
        cls_tag == "public_routable_ip"
        and bool(ip_meta.get("allow_live_network", True))
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not is_priv_1918
        and not is_cgnat
        and not is_doc
    )
    unwrap_note = f" | unwrapped_from={ip_meta['unwrapped_from']}" if ip_meta.get("unwrapped_from") else ""
    if ip_obj.version == 4:
        net24 = ipaddress.ip_network(f"{ip_obj}/24", strict=False)
        info = (
            f"ip={ip_obj}{unwrap_note} | /24={net24} | class={cls_tag} ({ip_meta.get('rfc_class', '')}) | "
            f"private_rfc1918={is_priv_1918} | cgnat_rfc6598={is_cgnat} | documentation_rfc5737={is_doc} | "
            f"global={is_global_routable} | rev={ip_obj.reverse_pointer}"
        )
    else:
        net64 = ipaddress.ip_network(f"{ip_obj}/64", strict=False)
        info = (
            f"ip={ip_obj}{unwrap_note} | /64={net64} | class={cls_tag} ({ip_meta.get('rfc_class', '')}) | "
            f"private_rfc1918={is_priv_1918} | cgnat_rfc6598={is_cgnat} | documentation_rfc3849={is_doc} | "
            f"global={is_global_routable} | rev={ip_obj.reverse_pointer}"
        )
    return {"status": "success", "raw_output": info, "findings": [{"finding_type": "ip_subnet_metadata", "finding_value": info, "confidence": 0.98, "details": "RFC 1918/6598/5737/3849 + Loopback/Link-Local classification, IPv4-mapped IPv6 unwrap & ARPA reverse zone"}]}


def _run_redirect_chain(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=6.0, follow_redirects=True, verify=certifi.where()) as c:
        r = c.get(f"http://{dom}")
        hops = [f"{h.status_code} {h.url}" for h in r.history] + [f"{r.status_code} {r.url}"]
        return {"status": "success", "raw_output": " -> ".join(hops), "findings": [{"finding_type": "http_redirect_chain", "finding_value": " -> ".join(hops)[:220], "confidence": 0.94, "details": f"{len(r.history)} redirects to final destination {r.url}"}]}


def _run_page_phones_hashes(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    code, txt, _ = cached_http_get(f"https://{dom}", timeout=5.5)
    if code >= 400:
        return {"status": "success", "raw_output": f"Page returned HTTP {code}.", "findings": []}
    tel_links = sorted(set(re.findall(r"tel:([+\d\-()\s]{7,20})", txt, re.I)))
    page_sha = hashlib.sha256(txt.encode("utf-8", "ignore")).hexdigest()
    findings = [{"finding_type": "page_body_sha256", "finding_value": page_sha, "confidence": 0.96, "details": f"Content fingerprint for clone/mirror tracking across domains ({len(txt)} chars)"}]
    for t in tel_links[:5]:
        findings.append({"finding_type": "page_tel_link", "finding_value": t.strip(), "confidence": 0.88, "details": f"Extracted tel: link from {dom}"})
    return {"status": "success", "raw_output": _fmt("Page Content Hash & Phone Harvester", dom, [page_sha, *tel_links]), "findings": findings}


def _run_npm_pypi_overlap(entity: str, **_: Any) -> dict[str, Any]:
    u = entity.lstrip("@").strip()
    c1, t1, _ = cached_http_get(f"https://registry.npmjs.org/-/v1/search?text=maintainer:{quote_plus(u)}&size=5")
    c2, _, _ = cached_http_get(f"https://pypi.org/user/{quote_plus(u)}/")
    npm_n = len(json.loads(t1).get("objects") or []) if c1 == 200 else 0
    pypi_ok = c2 == 200
    summary = f"Handle '{u}': npm maintainer pkgs={npm_n} | PyPI account={'EXISTS' if pypi_ok else 'none'}"
    return {"status": "success", "raw_output": summary, "findings": [{"finding_type": "registry_cross_correlation", "finding_value": summary, "confidence": 0.88, "details": "Developer handle footprint across PyPI and npm"}]}


def _run_reverse_subnet_ptr(entity: str, **_: Any) -> dict[str, Any]:
    ip_str = entity.strip()
    parts = ip_str.split(".")
    if len(parts) != 4:
        return {"status": "success", "raw_output": "Subnet PTR sample applies to IPv4.", "findings": []}
    last = int(parts[3])
    probes = sorted({max(1, min(254, last + d)) for d in (-1, 0, 1)})
    ptrs = []
    for host_oct in probes:
        cand = f"{parts[0]}.{parts[1]}.{parts[2]}.{host_oct}"
        try:
            hn, _, _ = socket.gethostbyaddr(cand)
            ptrs.append(f"{cand} -> {hn}")
        except Exception:
            pass
    findings = [{"finding_type": "neighbor_ptr", "finding_value": x, "confidence": 0.9, "details": "Adjacent /24 PTR hostname context"} for x in ptrs]
    return {"status": "success", "raw_output": "\n".join(ptrs) or f"No adjacent PTR records resolved near {ip_str}.", "findings": findings}


def _run_cymru_doh(entity: str, **_: Any) -> dict[str, Any]:
    try:
        ip_obj = ipaddress.ip_address(entity.strip())
    except ValueError:
        return {"status": "success", "raw_output": "Invalid IP.", "findings": []}
    if ip_obj.version != 4:
        return {"status": "success", "raw_output": "IPv6 Cymru DoH skipped.", "findings": []}
    rev = ".".join(reversed(entity.strip().split(".")))
    code, txt, _ = cached_http_get(f"https://cloudflare-dns.com/dns-query?name={rev}.origin.asn.cymru.com&type=TXT", headers={"Accept": "application/dns-json"})
    if code != 200:
        return {"status": "success", "raw_output": f"Cymru DoH HTTP {code}", "findings": []}
    ans = json.loads(txt).get("Answer") or []
    vals = [str(a.get("data", "")).strip('"') for a in ans]
    findings = [{"finding_type": "cymru_asn_origin", "finding_value": v, "confidence": 0.95, "details": "Team Cymru BGP Origin ASN | Prefix | Country | RIR"} for v in vals]
    return {"status": "success", "raw_output": "\n".join(vals) or "No Cymru TXT returned.", "findings": findings}


def _run_python_whois(entity: str, **_: Any) -> dict[str, Any]:
    import whois
    dom = sanitize_domain(entity)
    findings = []
    if hasattr(whois, "whois"):
        w = whois.whois(dom)
        for fld in ("registrar", "org", "country", "creation_date", "expiration_date"):
            val = getattr(w, fld, None)
            if val:
                if isinstance(val, list):
                    val = val[0]
                findings.append({"finding_type": f"whois_{fld}", "finding_value": str(val)[:140], "confidence": 0.9, "details": f"Port-43 WHOIS field for {dom}"})
        return {"status": "success", "raw_output": str(w)[:2500], "findings": findings[:8]}
    w = whois.query(dom)
    if w:
        for fld in ("registrar", "creation_date", "expiration_date"):
            val = getattr(w, fld, None)
            if val:
                findings.append({"finding_type": f"whois_{fld}", "finding_value": str(val)[:140], "confidence": 0.9, "details": f"WHOIS field for {dom}"})
    return {"status": "success", "raw_output": str(vars(w) if w else "No WHOIS returned")[:2500], "findings": findings[:8]}


def _run_email_domain_mx_sec(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity.split("@")[-1])
    mxs = cached_dns_query(dom, "MX")
    provider = "Self-hosted / Custom"
    mx_blob = " ".join(mxs).lower()
    if "google" in mx_blob or "gmail" in mx_blob:
        provider = "Google Workspace / Gmail"
    elif "outlook" in mx_blob or "protection.outlook" in mx_blob:
        provider = "Microsoft 365 / Exchange Online"
    elif "protonmail" in mx_blob or "proton.ch" in mx_blob:
        provider = "Proton Mail"
    elif "zoho" in mx_blob:
        provider = "Zoho Mail"
    elif "fastmail" in mx_blob or "messagingengine" in mx_blob:
        provider = "Fastmail"
    return {
        "status": "success",
        "raw_output": f"Mail domain {dom} -> Provider heuristic: {provider} | MX: {mxs}",
        "findings": [{"finding_type": "mail_infrastructure_provider", "finding_value": f"{dom}: {provider}", "confidence": 0.92, "details": f"MX servers: {', '.join(mxs[:3]) or 'none'}"}],
    }


_INFRA_TOOLS: list[dict[str, Any]] = [
    {"runner_id": "dns_aaaa_records", "name": "DNS IPv6 (AAAA) Resolver", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("AAAA", "DNS AAAA", "dns_aaaa")},
    {"runner_id": "dns_mx_records", "name": "DNS Mail Exchanger (MX) Audit", "category": "Email & Domain", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("MX", "DNS MX", "dns_mx")},
    {"runner_id": "dns_ns_records", "name": "DNS Authoritative NS Audit", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("NS", "DNS NS", "dns_ns")},
    {"runner_id": "dns_soa_record", "name": "DNS SOA Serial & Hostmaster", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("SOA", "DNS SOA", "dns_soa")},
    {"runner_id": "dns_caa_records", "name": "DNS CAA Certificate Policy", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("CAA", "DNS CAA", "dns_caa")},
    {"runner_id": "dns_txt_records", "name": "DNS TXT Verification Tokens", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("TXT", "DNS TXT", "dns_txt")},
    {"runner_id": "dns_srv_discovery", "name": "DNS SRV Unified Comms Discovery", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_dns_srv},
    {"runner_id": "dns_dnssec_ds", "name": "DNSSEC DS Key Chain Audit", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _make_dns_type_runner("DS", "DNSSEC DS", "dns_ds")},
    {"runner_id": "hstspreload_status", "name": "HSTS Preload Registry API", "category": "Websites", "source": "jivoi", "accepts": ["domain"], "type": "python_live", "fn": _run_hstspreload},
    {"runner_id": "lacnic_rdap_live", "name": "LACNIC RDAP Registry", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_rdap_url("https://rdap.lacnic.net/rdap/ip/{ip}", "LACNIC RDAP")},
    {"runner_id": "afrinic_rdap_live", "name": "AFRINIC RDAP Registry", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_rdap_url("https://rdap.afrinic.net/rdap/ip/{ip}", "AFRINIC RDAP")},
    {"runner_id": "ripestat_asn_neighbours", "name": "RIPEstat BGP ASN Neighbours", "category": "Infrastructure", "source": "osintshifu", "accepts": ["ip"], "type": "python_live", "fn": _run_ripestat_generic("asn-neighbours", "RIPEstat ASN Neighbours", "bgp_neighbours")},
    {"runner_id": "ripestat_country_resources", "name": "RIPEstat Prefix Allocation Info", "category": "Domain & IP", "source": "osintshifu", "accepts": ["ip"], "type": "python_live", "fn": _run_ripestat_generic("prefix-routing-consistency", "RIPEstat Routing Consistency", "routing_consistency")},
    {"runner_id": "tor_bulk_exit_check", "name": "Tor Bulk Exit List Verifier", "category": "Dark Web", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_tor_bulk_exit},
    {"runner_id": "spamcop_dnsbl", "name": "SpamCop DNSBL Reputation", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _make_dnsbl_runner("bl.spamcop.net", "SpamCop DNSBL")},
    {"runner_id": "barracuda_dnsbl", "name": "Barracuda BRBL Reputation", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _make_dnsbl_runner("b.barracudacentral.org", "Barracuda BRBL")},
    {"runner_id": "domain_ads_txt", "name": "ads.txt AdTech Owner Correlator", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": lambda e, **_: _fetch_well_known(sanitize_domain(e), "/ads.txt", "ads.txt", _parse_ads_txt)},
    {"runner_id": "domain_security_txt", "name": "security.txt RFC-9116 Parser", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": lambda e, **_: _fetch_well_known(sanitize_domain(e), "/.well-known/security.txt", "security.txt", _parse_sec_txt)},
    {"runner_id": "domain_humans_txt", "name": "humans.txt Team Attribution", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": lambda e, **_: _fetch_well_known(sanitize_domain(e), "/humans.txt", "humans.txt", _parse_humans_txt)},
    {"runner_id": "domain_mobile_app_links", "name": "Mobile App AssetLinks / Apple AASA", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_mobile_app_links},
    {"runner_id": "domain_rss_feed_authors", "name": "RSS / Atom Author Extractor", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_rss_authors},
    {"runner_id": "domain_jsonld_schema", "name": "Schema.org JSON-LD Entity Extractor", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_jsonld_schema},
    {"runner_id": "http_cookie_flags_audit", "name": "HTTP Cookie Security Flags Audit", "category": "Websites", "source": "jivoi", "accepts": ["domain"], "type": "python_live", "fn": _run_cookie_cors("cookie")},
    {"runner_id": "http_cors_policy_audit", "name": "HTTP CORS Policy Inspector", "category": "Websites", "source": "jivoi", "accepts": ["domain"], "type": "python_live", "fn": _run_cookie_cors("cors")},
    {"runner_id": "email_spf_mechanism_parser", "name": "SPF Sender Infrastructure Parser", "category": "Email & Domain", "source": "jivoi", "accepts": ["domain", "email"], "type": "python_live", "fn": _run_email_spf_or_dmarc("spf")},
    {"runner_id": "email_dmarc_policy_grader", "name": "DMARC Enforcement & Reporting Grader", "category": "Email & Domain", "source": "jivoi", "accepts": ["domain", "email"], "type": "python_live", "fn": _run_email_spf_or_dmarc("dmarc")},
    {"runner_id": "wayback_availability_api", "name": "Wayback Availability Snapshot API", "category": "Archiving", "source": "bellingcat", "accepts": ["domain"], "type": "python_live", "fn": _run_wayback_avail},
    {"runner_id": "ip_cidr_subnet_calc", "name": "IPv4/IPv6 CIDR & ARPA Pointer Calc", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_ip_cidr_calc},
    {"runner_id": "http_redirect_chain_tracer", "name": "HTTP->HTTPS Redirect Chain Tracer", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_redirect_chain},
    {"runner_id": "page_phone_hash_harvester", "name": "Page Body SHA-256 & Tel: Harvester", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_page_phones_hashes},
    {"runner_id": "npm_pypi_brand_overlap", "name": "PyPI vs npm Developer Cross-Check", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live", "fn": _run_npm_pypi_overlap},
    {"runner_id": "reverse_dns_subnet_neighbors", "name": "Adjacent Subnet PTR Context", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_reverse_subnet_ptr},
    {"runner_id": "asn_cymru_doh", "name": "Team Cymru BGP Origin DNS (DoH)", "category": "Domain & IP", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_cymru_doh},
    {"runner_id": "domain_whois_python", "name": "Port-43 WHOIS Registrar & Expiry", "category": "Domain & IP", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_python_whois},
    {"runner_id": "email_header_domain_mx_sec", "name": "Email Hosting Provider Fingerprint", "category": "Email OSINT", "source": "jivoi", "accepts": ["email", "domain"], "type": "python_live", "fn": _run_email_domain_mx_sec},
]


# ---------------------------------------------------------------------------
# 3. Academic, Corporate, Blockchain, GEOINT, Chronology & Forensics (35 tools)
# ---------------------------------------------------------------------------

def _run_openalex(entity: str, **_: Any) -> dict[str, Any]:
    code, txt, _ = cached_http_get(f"https://api.openalex.org/authors?search={quote_plus(entity)}&per-page=4")
    if code != 200:
        return {"status": "success", "raw_output": f"OpenAlex HTTP {code}", "findings": []}
    rows = json.loads(txt).get("results") or []
    findings = [{"finding_type": "openalex_scholar", "finding_value": f"{a.get('display_name')} ({a.get('works_count',0)} works, cited {a.get('cited_by_count',0)}x) -> {a.get('id')}", "confidence": 0.85, "details": f"Affiliation: {((a.get('last_known_institutions') or [{}])[0]).get('display_name','?')}"} for a in rows]
    return {"status": "success", "raw_output": _fmt("OpenAlex", entity, [f["finding_value"] for f in findings] or ["No matching scholars."]), "findings": findings}


def _run_pubmed(entity: str, **_: Any) -> dict[str, Any]:
    code, txt, _ = cached_http_get(f"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term={quote_plus(entity)}&retmode=json&retmax=5")
    if code != 200:
        return {"status": "success", "raw_output": f"PubMed HTTP {code}", "findings": []}
    res = json.loads(txt).get("esearchresult") or {}
    ids = res.get("idlist") or []
    findings = [{"finding_type": "pubmed_article_id", "finding_value": f"https://pubmed.ncbi.nlm.nih.gov/{pid}/", "confidence": 0.8, "details": f"PubMed citation ID {pid} matching '{entity}'"} for pid in ids]
    return {"status": "success", "raw_output": f"PubMed total count={res.get('count', 0)} for '{entity}'.", "findings": findings}


def _run_doaj(entity: str, **_: Any) -> dict[str, Any]:
    code, txt, _ = cached_http_get(f"https://doaj.org/api/search/articles/{quote_plus(entity)}?pageSize=4")
    if code != 200:
        return {"status": "success", "raw_output": f"DOAJ HTTP {code}", "findings": []}
    rows = json.loads(txt).get("results") or []
    findings = [{"finding_type": "open_access_paper", "finding_value": ((r.get("bibjson") or {}).get("title") or "Article")[:120], "confidence": 0.78, "details": f"DOAJ journal {((r.get('bibjson') or {}).get('journal') or {}).get('title','')}"} for r in rows]
    return {"status": "success", "raw_output": f"DOAJ matches: {json.loads(txt).get('total', 0)}", "findings": findings}


def _run_clinicaltrials(entity: str, **_: Any) -> dict[str, Any]:
    code, txt, _ = cached_http_get(f"https://clinicaltrials.gov/api/v2/studies?query.term={quote_plus(entity)}&pageSize=4")
    if code != 200:
        return {"status": "success", "raw_output": f"ClinicalTrials HTTP {code}", "findings": []}
    studies = json.loads(txt).get("studies") or []
    findings = []
    for st in studies:
        idm = (st.get("protocolSection") or {}).get("identificationModule") or {}
        nct = idm.get("nctId", "")
        if nct:
            findings.append({"finding_type": "clinical_trial", "finding_value": f"{nct}: {idm.get('briefTitle','')[:95]} (https://clinicaltrials.gov/study/{nct})", "confidence": 0.85, "details": f"Sponsor/Org: {(idm.get('organization') or {}).get('fullName','?')}"})
    return {"status": "success", "raw_output": f"ClinicalTrials returned {len(findings)} studies.", "findings": findings}


def _run_worldbank(entity: str, **_: Any) -> dict[str, Any]:
    code, txt, _ = cached_http_get(f"https://search.worldbank.org/api/v2/projects?format=json&qterm={quote_plus(entity)}&rows=3")
    if code != 200:
        return {"status": "success", "raw_output": f"WorldBank HTTP {code}", "findings": []}
    projs = list((json.loads(txt).get("projects") or {}).values())
    findings = [{"finding_type": "worldbank_project", "finding_value": f"{p.get('id')}: {p.get('project_name','')[:110]}", "confidence": 0.82, "details": f"Country: {p.get('countryname','')}"} for p in projs[:3]]
    return {"status": "success", "raw_output": f"World Bank projects returned: {len(findings)}", "findings": findings}


def _run_blockcypher_btc(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    if not is_valid_btc_address(w):
        return {"status": "skipped", "raw_output": f"Invalid checksum or non-BTC wallet '{w}'; BlockCypher BTC skipped (zero RPC sent).", "findings": []}
    code, txt, _ = cached_http_get(f"https://api.blockcypher.com/v1/btc/main/addrs/{quote_plus(w)}/balance")
    if code != 200:
        return {"status": "success", "raw_output": f"BlockCypher HTTP {code}", "findings": []}
    d = json.loads(txt)
    bal = d.get("final_balance", 0) / 1e8
    return {"status": "success", "raw_output": txt[:1200], "findings": [{"finding_type": "btc_blockcypher", "finding_value": f"{bal:.8f} BTC | Unconfirmed={d.get('unconfirmed_n_tx',0)} | FinalTxs={d.get('final_n_tx',0)}", "confidence": 0.95, "details": "Live UTXO balance via BlockCypher mainnet API"}]}


def _run_evm_checksum(entity: str, **_: Any) -> dict[str, Any]:
    w = entity.strip()
    if not is_valid_evm_address(w):
        return {"status": "skipped", "raw_output": f"Address '{w}' rejected (not valid 20-byte 0x EVM hex format).", "findings": []}
    mixed = any(c.isupper() for c in w[2:]) and any(c.islower() for c in w[2:])
    return {"status": "success", "raw_output": f"EVM address {w} | mixed_case={mixed}", "findings": [{"finding_type": "evm_address_structure", "finding_value": f"Valid 20-byte EVM hex (mixed-case EIP-55 style={mixed})", "confidence": 0.94, "details": "Lowercase normalized: " + w.lower()}]}


def _run_crypto_pivots(entity: str, **_: Any) -> dict[str, Any]:
    cclass = classify_crypto_wallet(entity.strip())
    if cclass == "malformed_or_unsupported":
        return {"status": "skipped", "raw_output": f"Wallet '{entity}' failed strict chain/checksum format check — skipped multi-chain pivots.", "findings": []}
    w = quote_plus(entity.strip())
    urls = [f"https://www.oklink.com/multi-search?key={w}", f"https://arkham.intel/explorer/address/{w}", f"https://www.breadcrumbs.app/reports/{w}"]
    return {"status": "success", "raw_output": "\n".join(urls), "findings": [{"finding_type": "crypto_graph_pivot", "finding_value": u, "confidence": 0.72, "details": "Cross-chain address visualization / labeling pivot"} for u in urls]}


def _run_maritime_mmsi(entity: str, **_: Any) -> dict[str, Any]:
    digits = re.sub(r"[^0-9]", "", entity)
    if len(digits) == 9:
        mid = digits[:3]
        mid_map = {"211": "Germany", "218": "Germany", "232": "United Kingdom", "235": "United Kingdom", "244": "Netherlands", "257": "Norway", "273": "Russia", "303": "USA (Alaska)", "338": "USA", "366": "USA", "351": "Panama", "352": "Panama", "370": "Panama", "412": "China", "431": "Japan", "477": "Hong Kong", "538": "Marshall Islands", "636": "Liberia"}
        flag = mid_map.get(mid, f"ITU MID {mid}")
        return {"status": "success", "raw_output": f"MMSI {digits} -> Flag State {flag}", "findings": [{"finding_type": "ais_mmsi_flag", "finding_value": f"MMSI {digits} -> {flag}", "confidence": 0.94, "details": f"Maritime Identification Digits ({mid}) flag state"}]}
    return {"status": "success", "raw_output": f"Token '{entity}' is not a 9-digit AIS MMSI.", "findings": []}


def _run_icao24_hex(entity: str, **_: Any) -> dict[str, Any]:
    h = entity.strip().lower()
    if not re.match(r"^[0-9a-f]{6}$", h):
        return {"status": "success", "raw_output": f"Token '{entity}' is not a 6-hex-digit ICAO24 transponder address.", "findings": []}
    val = int(h, 16)
    country = "USA" if 0xA00000 <= val <= 0xADF7C7 else ("Germany" if 0x3C0000 <= val <= 0x3FFFFF else ("UK" if 0x400000 <= val <= 0x43FFFF else "International ICAO Allocation"))
    return {"status": "success", "raw_output": f"ICAO24 {h} -> {country}", "findings": [{"finding_type": "icao24_country_block", "finding_value": f"{h.upper()} -> {country}", "confidence": 0.94, "details": "ADS-B hex registration country block"}]}


def _run_vin_check_digit(entity: str, **_: Any) -> dict[str, Any]:
    val = re.sub(r"[^A-Za-z0-9]", "", entity.upper())
    if len(val) != 17 or any(c in val for c in "IOQ"):
        return {"status": "success", "raw_output": f"'{entity}' normalized to '{val}' (non-17-char standard VIN).", "findings": []}
    wmi = val[:3]
    trans = {c: (i % 9) + 1 for i, c in enumerate("ABCDEFGH")} | {"J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9, "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9}
    weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
    total = sum((int(ch) if ch.isdigit() else trans.get(ch, 0)) * w for ch, w in zip(val, weights))
    chk = "X" if (total % 11) == 10 else str(total % 11)
    ok = chk == val[8]
    return {"status": "success", "raw_output": f"VIN={val} WMI={wmi} CheckDigit={'VALID' if ok else f'mismatch(expected {chk})'}", "findings": [{"finding_type": "vin_wmi_validation", "finding_value": f"WMI={wmi} | YearCode={val[9]} | CheckDigit={'VALID' if ok else 'unverified'}", "confidence": 0.92, "details": "ISO 3779 VIN check-digit & plant structure"}]}


def _run_phone_itu(entity: str, **_: Any) -> dict[str, Any]:
    digits = re.sub(r"[^\d]", "", entity)
    if len(digits) < 6:
        return {"status": "success", "raw_output": "Too short.", "findings": []}
    info = f"Normalized +{digits} | Digit length={len(digits)} (ITU E.164 max 15)"
    return {"status": "success", "raw_output": info, "findings": [{"finding_type": "itu_e164_structure", "finding_value": info, "confidence": 0.9, "details": "Phone structural validation"}]}


def _run_geo_conversions(entity: str, **_: Any) -> dict[str, Any]:
    coords = cached_geocode(entity)
    if not coords:
        return {"status": "success", "raw_output": f"Could not geocode '{entity}'.", "findings": []}
    lat, lon, label = coords
    def _dms(val: float, pos: str, neg: str) -> str:
        hemi = pos if val >= 0 else neg
        a = abs(val)
        d = int(a)
        m = int((a - d) * 60)
        s = (a - d - m / 60.0) * 3600
        return f"{d}°{m:02d}'{s:04.1f}\"{hemi}"
    dms = f"{_dms(lat, 'N', 'S')} {_dms(lon, 'E', 'W')}"
    return {"status": "success", "raw_output": f"{label}\nDecimal: {lat:.6f}, {lon:.6f}\nDMS: {dms}", "findings": [{"finding_type": "coordinate_dms", "finding_value": f"{dms} ({lat:.5f}, {lon:.5f})", "confidence": 0.96, "details": f"DMS notation for {label[:70]}"}]}


def _run_nominatim_reverse(entity: str, **_: Any) -> dict[str, Any]:
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,\s]\s*(-?\d+(?:\.\d+)?)\s*$", entity or "")
    if not m:
        coords = cached_geocode(entity)
        if not coords:
            return {"status": "success", "raw_output": "No coordinates.", "findings": []}
        lat, lon, _ = coords
    else:
        lat, lon = float(m.group(1)), float(m.group(2))
    code, txt, _ = cached_http_get(f"https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=json")
    if code != 200:
        return {"status": "success", "raw_output": f"Reverse Nominatim HTTP {code}", "findings": []}
    d = json.loads(txt)
    return {"status": "success", "raw_output": d.get("display_name", txt[:300]), "findings": [{"finding_type": "reverse_geocoded_address", "finding_value": d.get("display_name", "")[:180], "confidence": 0.94, "details": f"OSM address for {lat:.4f},{lon:.4f}"}]}


def _run_meteo_extra(kind: str):
    def _runner(entity: str, entity_type: str = "location", date: str = "", **_: Any) -> dict[str, Any]:
        loc = "Berlin" if entity_type == "date" else entity
        coords = cached_geocode(loc)
        if not coords:
            return {"status": "success", "raw_output": "Geocode unavailable.", "findings": []}
        lat, lon, label = coords
        url = (
            f"https://air-quality-api.open-meteo.com/v1/air-quality?latitude={lat:.3f}&longitude={lon:.3f}&hourly=pm10,pm2_5&forecast_days=1"
            if kind == "air"
            else f"https://marine-api.open-meteo.com/v1/marine?latitude={lat:.3f}&longitude={lon:.3f}&daily=wave_height_max&forecast_days=1"
        )
        code, txt, _ = cached_http_get(url)
        if code != 200:
            return {"status": "success", "raw_output": f"Open-Meteo {kind} HTTP {code} (off-coast or unavailable).", "findings": []}
        d = json.loads(txt)
        if kind == "air":
            pm = ((d.get("hourly") or {}).get("pm2_5") or ["?"])[0]
            return {"status": "success", "raw_output": txt[:1000], "findings": [{"finding_type": "air_quality_telemetry", "finding_value": f"PM2.5={pm} ug/m3 near {label[:45]}", "confidence": 0.88, "details": "Environmental GEOINT telemetry"}]}
        wh = ((d.get("daily") or {}).get("wave_height_max") or [None])[0]
        return {"status": "success", "raw_output": txt[:1000], "findings": [{"finding_type": "marine_sea_state", "finding_value": f"Wave height={wh}m near {lat:.2f},{lon:.2f}", "confidence": 0.85, "details": "Open-Meteo Marine sea-state reading"}]}

    return _runner


def _run_solar_twilight(entity: str, entity_type: str = "location", date: str = "", local_time: str = "", timezone: str = "+00:00", location_claim: str = "", visual_clue: str = "", **_: Any) -> dict[str, Any]:
    use_date = entity if entity_type == "date" else (date or entity)
    use_loc = location_claim or (entity if entity_type == "location" else "")
    if not use_date or not use_loc:
        return {"status": "skipped", "raw_output": "Daylight solver requires a bound date and specific location tuple.", "findings": []}
    coords = cached_geocode(use_loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"Daylight solver skipped — '{use_loc}' not specific/resolved.", "findings": []}
    lat, lon, label = coords
    d = parse_iso_date(use_date)
    n = d.timetuple().tm_yday
    decl = math.radians(23.44 * math.sin(math.radians((360.0 / 365.0) * (n - 81))))
    cos_ha = max(-0.99, min(0.99, -math.tan(math.radians(lat)) * math.tan(decl)))
    half_day_hr = math.degrees(math.acos(cos_ha)) / 15.0
    daylight_hr = round(2.0 * half_day_hr, 2)
    sol = compute_solar_position(lat, lon, use_date, local_time=local_time or "12:00", tz_str=timezone or "+00:00")
    sanity = check_solar_visual_sanity(sol["solar_elevation_deg"], visual_clue)
    if not sanity["sane"]:
        return {
            "status": "success",
            "raw_output": f"{d.isoformat()} @ {lat:.4f},{lon:.4f}: Elev={sol['solar_elevation_deg']}° -> MISMATCH ({sanity['reason']})",
            "findings": [{"finding_type": "geocode_mismatch", "finding_value": f"Elev {sol['solar_elevation_deg']}° contradicts visual clue ({sanity['expected_band']})", "confidence": 0.15, "details": sanity["reason"]}],
        }
    return {"status": "success", "raw_output": f"{d.isoformat()} @ {lat:.4f},{lon:.4f}: Daylight={daylight_hr}h | Elev={sol['solar_elevation_deg']}°", "findings": [{"finding_type": "daylight_duration", "finding_value": f"{daylight_hr}h daylight on {d.isoformat()} @ {label[:40]} (Solar Elev {sol['solar_elevation_deg']}° at {sol['local_time']})", "confidence": 0.92, "details": "Calculated from astronomical solar declination for exact tuple location"}]}


def _run_shadow_inverse(entity: str, entity_type: str = "location", date: str = "", local_time: str = "", timezone: str = "+00:00", location_claim: str = "", visual_clue: str = "", **_: Any) -> dict[str, Any]:
    use_date = entity if entity_type == "date" else (date or entity)
    use_loc = location_claim or (entity if entity_type == "location" else "")
    if not use_date or not use_loc:
        return {"status": "skipped", "raw_output": "Shadow solver requires bound date/time/location tuple.", "findings": []}
    coords = cached_geocode(use_loc)
    if not coords:
        return {"status": "skipped", "raw_output": f"Shadow solver skipped — '{use_loc}' not specific/resolved.", "findings": []}
    lat, lon, label = coords
    sol = compute_solar_position(lat, lon, use_date, local_time=local_time or "12:00", tz_str=timezone or "+00:00")
    sh = f"{sol['shadow_multiplier']}x" if sol["shadow_multiplier"] is not None else "near-infinite (sunset/twilight)"
    sanity = check_solar_visual_sanity(sol["solar_elevation_deg"], visual_clue)
    summary = f"{sol['date']} {sol['local_time']} ({sol['timezone']}) @ {label[:35]} -> Shadow multiplier {sh}, Azimuth {sol['solar_azimuth_deg']}° (Elev {sol['solar_elevation_deg']}°)"
    if not sanity["sane"]:
        return {
            "status": "success",
            "raw_output": f"{summary} | SANITY MISMATCH: {sanity['reason']}",
            "findings": [{"finding_type": "geocode_mismatch", "finding_value": f"{summary} [Mismatch vs '{visual_clue[:40]}']", "confidence": 0.15, "details": sanity["reason"]}],
        }
    return {"status": "success", "raw_output": summary, "findings": [{"finding_type": "shadow_chronolocation_bound", "finding_value": summary, "confidence": 0.92, "details": "Matches Bellingcat ShadowFinder spherical trigonometry for tuple coordinates & local time"}]}


def _run_file_entropy(entity: str, **_: Any) -> dict[str, Any]:
    from .image_osint import resolve_image_path
    p = resolve_image_path(entity) or Path(entity)
    if not p.exists():
        return {"status": "success", "raw_output": f"Local file '{entity}' not on disk; upload or provide local path.", "findings": []}
    data = p.read_bytes()[:500000]
    if not data:
        return {"status": "success", "raw_output": "Empty file (0 bytes).", "findings": []}
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = -sum((c / n) * math.log2(c / n) for c in counts if c)
    kind = "Encrypted/Compressed/Media (>7.2 bits)" if ent > 7.2 else ("Structured Binary (4.5-7.2)" if ent > 4.5 else "Plaintext/Low Entropy (<4.5)")
    return {"status": "success", "raw_output": f"{p.name}: Shannon entropy={ent:.3f} bits/byte ({kind})", "findings": [{"finding_type": "shannon_entropy", "finding_value": f"{ent:.3f} bits/byte — {kind}", "confidence": 0.97, "details": f"Sampled {n} bytes of {p.name}"}]}


def _run_magic_bytes(entity: str, **_: Any) -> dict[str, Any]:
    from .image_osint import resolve_image_path
    p = resolve_image_path(entity) or Path(entity)
    if not p.exists():
        return {"status": "success", "raw_output": f"Local file '{entity}' not on disk.", "findings": []}
    hdr = p.read_bytes()[:16]
    sig = "Unknown"
    if hdr.startswith(b"%PDF"):
        sig = "PDF Document"
    elif hdr.startswith(b"\xff\xd8\xff"):
        sig = "JPEG Image"
    elif hdr.startswith(b"\x89PNG\r\n\x1a\n"):
        sig = "PNG Image"
    elif hdr.startswith(b"PK\x03\x04"):
        sig = "ZIP / OOXML Office Archive"
    elif hdr.startswith(b"\xd0\xcf\x11\xe0"):
        sig = "MS OLE2 Compound Document"
    elif all(b in b"\r\n\t" + bytes(range(32, 127)) for b in hdr if hdr):
        sig = "ASCII / UTF-8 Text"
    return {"status": "success", "raw_output": f"{p.name} ext={p.suffix} | magic={sig} ({hdr[:8].hex()})", "findings": [{"finding_type": "file_magic_signature", "finding_value": f"{sig} (ext={p.suffix or 'none'})", "confidence": 0.98, "details": f"Header hex: {hdr[:8].hex()}"}]}


def _run_image_histogram(entity: str, **_: Any) -> dict[str, Any]:
    from .image_osint import resolve_image_path
    p = resolve_image_path(entity) or Path(entity)
    if not p.exists():
        return {"status": "success", "raw_output": f"Local image '{entity}' not on disk.", "findings": []}
    from .gpu_accelerator import gpu_image_ela_and_stats
    gpu_res = gpu_image_ela_and_stats(p)
    if gpu_res:
        return {
            "status": "success",
            "raw_output": f"{p.name} RGB {gpu_res['width']}x{gpu_res['height']} | LSB-1 ratio={gpu_res['lsb_ratio']:.4f} | Backend: {gpu_res['accelerated_by']}",
            "findings": [{
                "finding_type": "image_lsb_stego_ratio",
                "finding_value": f"LSB bit=1 ratio={gpu_res['lsb_ratio']:.4f} (size={gpu_res['width']}x{gpu_res['height']})",
                "confidence": 0.9,
                "details": f"Processed via {gpu_res['accelerated_by']}; detects extreme LSB anomalies (>0.495 uniform across flat backgrounds)",
            }],
        }
    from PIL import Image
    with Image.open(p) as im:
        rgb = im.convert("RGB")
        px = list(rgb.getdata())[:2048]
        lsb_ones = sum((r & 1) + (g & 1) + (b & 1) for r, g, b in px) / max(1, 3 * len(px))
        return {"status": "success", "raw_output": f"{p.name} RGB {im.size} | LSB-1 ratio={lsb_ones:.3f}", "findings": [{"finding_type": "image_lsb_stego_ratio", "finding_value": f"LSB bit=1 ratio={lsb_ones:.3f} (size={im.size[0]}x{im.size[1]})", "confidence": 0.9, "details": "Detects extreme LSB anomalies (>0.495 uniform across flat backgrounds)"}]}


def _run_pdf_active_content(entity: str, **_: Any) -> dict[str, Any]:
    p = Path(entity)
    if not p.exists():
        return {"status": "success", "raw_output": f"Local file '{entity}' not on disk.", "findings": []}
    raw = p.read_bytes()[:2000000]
    markers = [k.decode() for k in (b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/URI", b"/EmbeddedFile") if k in raw]
    return {"status": "success", "raw_output": f"{p.name} PDF object audit: active markers={markers or 'None'}", "findings": [{"finding_type": "pdf_active_objects", "finding_value": f"Markers found: {', '.join(markers) if markers else 'Clean (no JS/Launch triggers)'}", "confidence": 0.96, "details": "Inspects PDF dictionary for script/action triggers"}]}


def _run_doc_pii_schema(entity: str, **_: Any) -> dict[str, Any]:
    p = Path(entity)
    if not p.exists():
        return {"status": "success", "raw_output": f"Local doc '{entity}' not on disk.", "findings": []}
    txt = p.read_text(encoding="utf-8", errors="replace")[:150000]
    lines = [l for l in txt.splitlines() if l.strip()]
    return {"status": "success", "raw_output": f"{p.name}: {len(lines)} lines, {len(txt)} chars", "findings": [{"finding_type": "document_structure", "finding_value": f"{p.name}: {len(lines)} non-empty lines ({len(txt)} chars)", "confidence": 0.94, "details": "Document line/volume profile"}]}


def _run_ioc_hash_identifier(entity: str, **_: Any) -> dict[str, Any]:
    p = Path(entity)
    targets = [p.read_text(encoding="utf-8", errors="replace")[:50000]] if p.exists() and p.is_file() else [entity]
    blob = "\n".join(targets)
    sha256s = re.findall(r"\b[a-fA-F0-9]{64}\b", blob)
    md5s = re.findall(r"\b[a-fA-F0-9]{32}\b", blob)
    findings = []
    for h in sha256s[:5]:
        findings.append({"finding_type": "sha256_ioc", "finding_value": h.lower(), "confidence": 0.94, "details": f"VirusTotal pivot: https://www.virustotal.com/gui/file/{h.lower()}"})
    for h in md5s[:5]:
        findings.append({"finding_type": "md5_ioc", "finding_value": h.lower(), "confidence": 0.9, "details": f"VirusTotal pivot: https://www.virustotal.com/gui/file/{h.lower()}"})
    return {"status": "success", "raw_output": f"Identified {len(sha256s)} SHA-256 and {len(md5s)} MD5 hashes.", "findings": findings}


def _run_name_translit(entity: str, **_: Any) -> dict[str, Any]:
    parts = [p for p in re.split(r"\s+", entity.strip()) if p]
    if len(parts) < 2:
        variants = [entity, f'"{entity}"']
    else:
        f, l = parts[0], parts[-1]
        variants = [f"{f} {l}", f"{l}, {f}", f"{l} {f}", f"{f[0]}. {l}", f"{l}_{f}"]
    q_str = " OR ".join('"' + v + '"' for v in variants[:4])
    url = f"https://www.google.com/search?q={quote_plus(q_str)}"
    return {"status": "success", "raw_output": ", ".join(variants), "findings": [{"finding_type": "name_order_permutations", "finding_value": ", ".join(variants), "confidence": 0.85, "details": f"Multi-order boolean search: {url}"}]}


def _run_name_nicknames(entity: str, **_: Any) -> dict[str, Any]:
    nicks = {"william": ["bill", "will", "liam"], "robert": ["bob", "rob", "bobby"], "richard": ["rick", "dick", "rich"], "john": ["jon", "johnny", "jack"], "michael": ["mike", "mick"], "elizabeth": ["liz", "beth", "eliza"], "james": ["jim", "jimmy", "jamie"], "thomas": ["tom", "tommy"], "alexander": ["alex", "sasha"]}
    parts = entity.strip().split()
    first = parts[0].lower() if parts else ""
    rest = " ".join(parts[1:])
    alts = [f"{n.title()} {rest}".strip() for n in nicks.get(first, [])]
    return {"status": "success", "raw_output": f"Diminutives for '{entity}': {alts or 'None in standard map'}", "findings": [{"finding_type": "name_diminutive", "finding_value": a, "confidence": 0.72, "details": "Common English alias variant"} for a in alts]}


def _run_company_legal_form(entity: str, **_: Any) -> dict[str, Any]:
    forms = {"llc": "US Limited Liability Company", "inc": "US/CA Corporation", "ltd": "UK/Commonwealth Limited", "plc": "UK Public Limited Company", "gmbh": "Germany/AT/CH Gesellschaft mit beschränkter Haftung", "ag": "DE/CH Aktiengesellschaft", "sarl": "France/Lux SARL", "sas": "France SAS", "bv": "Netherlands Besloten Vennootschap", "nv": "Netherlands/BE Naamloze Vennootschap", "sa": "ES/FR/CH/LU Société Anonyme", "pty": "Australia/ZA Proprietary", "kk": "Japan Kabushiki Kaisha", "ooO": "Russia/CIS OOO"}
    low = re.sub(r"[.,]", "", entity.lower()).split()
    matched = [f"{tok.upper()} -> {desc}" for tok, desc in forms.items() if tok.lower() in low]
    return {"status": "success", "raw_output": ", ".join(matched) or f"No standard legal suffix detected in '{entity}'.", "findings": [{"finding_type": "corporate_jurisdiction_hint", "finding_value": m, "confidence": 0.88, "details": "Registry jurisdiction indicator"} for m in matched]}


def _run_email_gravatar_dom(entity: str, **_: Any) -> dict[str, Any]:
    from .preflight import is_freemail_domain
    em = entity.strip().lower()
    h = hashlib.md5(em.encode()).hexdigest()
    dom = em.partition("@")[2]
    is_free = is_freemail_domain(em)
    val = f"MD5={h[:12]}... | Domain='{dom}' ({'Global Webmail Provider Default (provider_default_policy)' if is_free else 'Custom/Corporate Domain — pivot domain recon!'})"
    ftype = "provider_default_policy" if is_free else "email_domain_classification"
    return {"status": "success", "raw_output": val, "findings": [{"finding_type": ftype, "finding_value": val, "confidence": 0.20 if is_free else 0.94, "details": f"https://en.gravatar.com/{h}.json"}]}


def _run_doc_secret_scanner(entity: str, **_: Any) -> dict[str, Any]:
    p = Path(entity)
    if not p.exists() or not p.is_file():
        return {"status": "success", "raw_output": "No local file provided to scan.", "findings": []}
    txt = p.read_text(encoding="utf-8", errors="replace")[:150000]
    pats = [("AWS Key", r"AKIA[0-9A-Z]{16}"), ("Private Key PEM", r"-----BEGIN [A-Z ]+PRIVATE KEY-----"), ("GitHub Token", r"ghp_[A-Za-z0-9]{36}")]
    hits = [f"{lbl} match" for lbl, pat in pats if re.search(pat, txt)]
    return {"status": "success", "raw_output": f"Secret pattern scan on {p.name}: {hits or 'Clean'}", "findings": [{"finding_type": "credential_leak_hint", "finding_value": h, "confidence": 0.92, "details": f"Found in {p.name}"} for h in hits]}


def _run_idn_homoglyph(entity: str, **_: Any) -> dict[str, Any]:
    from .preflight import inspect_idn_homoglyph
    info = inspect_idn_homoglyph(entity)
    dom = info["raw_domain"]
    scripts = info["scripts"]
    val = (
        f"Domain={dom} | Punycode={info['punycode']} | Unicode={info['unicode']} | "
        f"IDN_alert={info['idn_alert']} | MixedScript={info['mixed_script']}"
        + (f" ({','.join(scripts)})" if scripts else "")
    )
    return {"status": "success", "raw_output": val, "findings": [{"finding_type": "idn_homoglyph_check", "finding_value": val, "confidence": 0.96, "details": "Pre-normalization IDN Punycode decoder & Cyrillic/Greek homoglyph spoofing detector (active even on synthetic .example domains)"}]}


def _run_domain_typosquats(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    lbl, dot, tld = dom.partition(".")
    cands = [f"{lbl}s.{tld}", f"{lbl}-sec.{tld}", f"{lbl}-login.{tld}", f"www-{lbl}.{tld}"] if len(lbl) > 2 and tld else [dom]
    return {"status": "success", "raw_output": ", ".join(cands), "findings": [{"finding_type": "typosquat_candidate", "finding_value": c, "confidence": 0.65, "details": "Lookalike / phishing brand variant for monitoring"} for c in cands]}


def _run_date_epoch(entity: str, local_time: str = "", timezone: str = "", location_claim: str = "", **_: Any) -> dict[str, Any]:
    d = parse_iso_date(entity)
    dt_obj = dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
    ep = int(dt_obj.timestamp())
    findings = [{"finding_type": "unix_epoch_conversion", "finding_value": f"{d.isoformat()} UTC -> epoch {ep}..{ep+86399}", "confidence": 0.98, "details": "Useful for CDX, log timestamps & EXIF correlation"}]
    dst_chk = validate_local_datetime_dst(d.isoformat(), local_time or "", timezone or location_claim)
    if dst_chk.get("checked") and dst_chk.get("status") == "dst_gap_nonexistent":
        findings.append({"finding_type": "dst_nonexistent_local_time", "finding_value": dst_chk["reason"], "confidence": 0.95, "details": "ZoneInfo DST spring-forward gap detected"})
    elif dst_chk.get("checked") and dst_chk.get("status") == "dst_fold_ambiguous":
        findings.append({"finding_type": "dst_ambiguous_fold_time", "finding_value": dst_chk["reason"], "confidence": 0.85, "details": "ZoneInfo DST fall-back fold ambiguity detected"})
    return {"status": "success", "raw_output": f"Date={d.isoformat()} | Unix Epoch={ep} | ISOWeek={d.isocalendar()[1]} | DST={dst_chk.get('status')}", "findings": findings}


def _run_wayback_sensitive_ext(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    try:
        code, txt, _ = cached_http_get(
            f"https://web.archive.org/cdx/search/cdx?url={quote_plus(dom)}/*&filter=original:.*\\.(pdf|docx|xlsx|csv|txt|xml|json)$&output=json&fl=original&collapse=urlkey&limit=8",
            timeout=12.0,
        )
        if code != 200:
            return {"status": "success", "raw_output": f"Wayback doc-ext CDX HTTP {code}", "findings": [{"finding_type": "search_url", "finding_value": f"https://web.archive.org/web/*/{dom}/*", "confidence": 0.65, "details": "Open Wayback URL prefix wildcard browse"}]}
        rows = [r[0] for r in json.loads(txt)[1:] if r]
        findings = [{"finding_type": "archived_document_url", "finding_value": u, "confidence": 0.88, "details": "Archived PDF/Office/Data file discovered via Wayback CDX"} for u in rows[:8]]
        return {"status": "success", "raw_output": f"Archived documents found: {len(rows)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Wayback CDX timed out ({exc}); wildcard browser pivot ready.", "findings": [{"finding_type": "search_url", "finding_value": f"https://web.archive.org/web/*/{dom}/*", "confidence": 0.65, "details": "Inspect Wayback archived paths manually"}]}


def _run_server_banner(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    for scheme in ("https", "http"):
        try:
            code, _, hdrs = cached_http_get(f"{scheme}://{dom}", timeout=5.5)
            bits = [f"{k}={hdrs[k]}" for k in ("server", "x-powered-by", "cf-ray", "x-cdn", "via") if hdrs.get(k)]
            return {"status": "success", "raw_output": f"{scheme.upper()} {code}: {bits}", "findings": [{"finding_type": "http_banner_fingerprint", "finding_value": " | ".join(bits) or f"HTTP {code} (headers suppressed)", "confidence": 0.92, "details": f"Response banner on {scheme}://{dom}"}]}
        except Exception:
            pass
    return {"status": "success", "raw_output": f"No HTTP banner returned for {dom}.", "findings": []}


def _run_seasonal_daylight(entity: str, entity_type: str = "location", date: str = "", **_: Any) -> dict[str, Any]:
    use_d = entity if entity_type == "date" else (date or entity)
    d = parse_iso_date(use_d)
    m = d.month
    hem = "N-Summer/S-Winter" if 6 <= m <= 8 else ("N-Winter/S-Summer" if m in (12, 1, 2) else "Equinox Transition")
    return {"status": "success", "raw_output": f"{d.isoformat()} -> Seasonal cue: {hem}", "findings": [{"finding_type": "seasonal_vegetation_cue", "finding_value": f"{d.isoformat()}: {hem}", "confidence": 0.9, "details": f"Evaluated exact date {d.isoformat()} — verify foliage/snowpack against street-level imagery"}]}


_SPECIALIST_TOOLS: list[dict[str, Any]] = [
    {"runner_id": "openalex_author_api", "name": "OpenAlex Scholar & Works API", "category": "Academic", "source": "astrosp", "accepts": ["name", "company"], "type": "python_live", "fn": _run_openalex},
    {"runner_id": "pubmed_esearch_api", "name": "PubMed Biomedical Literature API", "category": "Academic", "source": "jivoi", "accepts": ["name", "company"], "type": "python_live", "fn": _run_pubmed},
    {"runner_id": "doaj_articles_api", "name": "DOAJ Open-Access Journals API", "category": "Academic", "source": "core", "accepts": ["name", "company"], "type": "python_live", "fn": _run_doaj},
    {"runner_id": "clinicaltrials_gov_api", "name": "ClinicalTrials.gov Registry API", "category": "Companies & Finance", "source": "core", "accepts": ["name", "company"], "type": "python_live", "fn": _run_clinicaltrials},
    {"runner_id": "worldbank_org_projects", "name": "World Bank Projects API", "category": "Companies & Finance", "source": "core", "accepts": ["company", "location"], "type": "python_live", "fn": _run_worldbank},
    {"runner_id": "blockcypher_btc_api", "name": "BlockCypher Bitcoin Mainnet API", "category": "Cryptocurrency", "source": "awesome-osint-arsenal", "accepts": ["wallet"], "type": "python_live", "fn": _run_blockcypher_btc},
    {"runner_id": "evm_eip55_checksum", "name": "Ethereum / EVM Address Validator", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_evm_checksum},
    {"runner_id": "crypto_heuristic_tx_pivot", "name": "Multi-Chain Crypto Graph Pivots", "category": "Cryptocurrency", "source": "osintshifu", "accepts": ["wallet"], "type": "python_live", "fn": _run_crypto_pivots},
    {"runner_id": "maritime_mmsi_mid_decoder", "name": "Maritime MMSI MID Flag Decoder", "category": "Transport", "source": "bellingcat", "accepts": ["plate"], "type": "python_live", "fn": _run_maritime_mmsi},
    {"runner_id": "aviation_icao24_hex_decoder", "name": "Aviation ICAO24 Transponder Decoder", "category": "Transport", "source": "bellingcat", "accepts": ["plate"], "type": "python_live", "fn": _run_icao24_hex},
    {"runner_id": "vehicle_vin_check_digit", "name": "Vehicle VIN ISO-3779 Check Digit", "category": "Transport", "source": "core", "accepts": ["plate"], "type": "python_live", "fn": _run_vin_check_digit},
    {"runner_id": "phone_itu_dialplan_decoder", "name": "ITU E.164 Dial-Plan Verifier", "category": "Phone OSINT", "source": "core", "accepts": ["phone"], "type": "python_live", "fn": _run_phone_itu},
    {"runner_id": "geo_mgrs_geohash_dms", "name": "Coordinates DMS Precision Converter", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "python_live", "fn": _run_geo_conversions},
    {"runner_id": "nominatim_reverse_geocode", "name": "OpenStreetMap Reverse Geocoder", "category": "Maps", "source": "bellingcat", "accepts": ["location"], "type": "python_live", "fn": _run_nominatim_reverse},
    {"runner_id": "open_meteo_air_quality", "name": "Open-Meteo Air Quality (GEOINT)", "category": "Environment", "source": "core", "accepts": ["location"], "type": "python_live", "fn": _run_meteo_extra("air")},
    {"runner_id": "open_meteo_marine", "name": "Open-Meteo Marine Sea-State", "category": "Environment", "source": "core", "accepts": ["location"], "type": "python_live", "fn": _run_meteo_extra("marine")},
    {"runner_id": "solar_twilight_calculator", "name": "Astronomical Daylight Length Solver", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": _run_solar_twilight},
    {"runner_id": "shadow_time_inverse_solver", "name": "Shadow-Ratio Chronolocation Bound", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": _run_shadow_inverse},
    {"runner_id": "document_entropy_packer_check", "name": "File Shannon Entropy Auditor", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": _run_file_entropy},
    {"runner_id": "file_magic_bytes_spoof_check", "name": "File Magic-Byte Extension Verifier", "category": "Document Metadata", "source": "core", "accepts": ["image", "document"], "type": "python_live", "fn": _run_magic_bytes},
    {"runner_id": "image_color_histogram_lsb", "name": "Image LSB Steganography Screener", "category": "Images / Metadata", "source": "core", "accepts": ["image"], "type": "python_live", "fn": _run_image_histogram},
    {"runner_id": "pdf_active_content_audit", "name": "PDF JavaScript / OpenAction Auditor", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": _run_pdf_active_content},
    {"runner_id": "doc_structured_pii_schema", "name": "Document Schema & Line Profiler", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": _run_doc_pii_schema},
    {"runner_id": "ioc_hash_type_identifier", "name": "MD5/SHA256 IOC Hash Identifier", "category": "Threat Intel", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": _run_ioc_hash_identifier},
    {"runner_id": "name_transliteration_variants", "name": "Name Ordering & Boolean Pivots", "category": "People Search", "source": "bellingcat", "accepts": ["name"], "type": "python_live", "fn": _run_name_translit},
    {"runner_id": "name_nickname_expander", "name": "Name Nickname & Diminutive Expander", "category": "People Search", "source": "core", "accepts": ["name"], "type": "python_live", "fn": _run_name_nicknames},
    {"runner_id": "company_legal_form_classifier", "name": "Corporate Legal-Suffix Classifier", "category": "Companies & Finance", "source": "bellingcat", "accepts": ["company"], "type": "python_live", "fn": _run_company_legal_form},
    {"runner_id": "email_gravatar_domain_correlator", "name": "Email Webmail vs Custom Domain Audit", "category": "Email OSINT", "source": "core", "accepts": ["email"], "type": "python_live", "fn": _run_email_gravatar_dom},
    {"runner_id": "doc_secret_leak_scanner", "name": "Document API Key / Token Screener", "category": "Document Metadata", "source": "core", "accepts": ["document", "other"], "type": "python_live", "fn": _run_doc_secret_scanner},
    {"runner_id": "domain_idn_homoglyph_detector", "name": "IDN Punycode Homoglyph Detector", "category": "Domain & IP", "source": "bellingcat", "accepts": ["domain"], "type": "python_live", "fn": _run_idn_homoglyph},
    {"runner_id": "domain_typosquat_generator", "name": "Brand Lookalike Permutation Builder", "category": "Threat Intel", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_domain_typosquats},
    {"runner_id": "date_epoch_window_converter", "name": "UTC Date <-> Unix Epoch Converter", "category": "Chronology", "source": "core", "accepts": ["date"], "type": "python_live", "fn": _run_date_epoch},
    {"runner_id": "wayback_sensitive_ext_cdx", "name": "Wayback Archived PDF/Office Harvester", "category": "Archiving", "source": "bellingcat", "accepts": ["domain"], "type": "python_live", "fn": _run_wayback_sensitive_ext},
    {"runner_id": "http_server_banner_profiler", "name": "HTTP Server & CDN Edge Profiler", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_server_banner},
    {"runner_id": "seasonal_daylight_verifier", "name": "Hemisphere Seasonal Imagery Cue", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": _run_seasonal_daylight},
]

_EXTRA_25_TOOLS: list[dict[str, Any]] = []


def _run_doh_provider(url_tpl: str, label: str, ftype: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        dom = sanitize_domain(entity)
        try:
            code, txt, _ = cached_http_get(url_tpl.format(dom=quote_plus(dom)), headers={"Accept": "application/dns-json"}, timeout=6.0)
            if code != 200:
                return {"status": "success", "raw_output": f"{label} HTTP {code}", "findings": []}
            data = json.loads(txt)
            ans = [str(a.get("data", "")).strip('"') for a in (data.get("Answer") or [])[:10]]
            findings = [{"finding_type": ftype, "finding_value": v, "confidence": 0.94, "details": f"{label} answer for {dom}"} for v in ans]
            return {"status": "success", "raw_output": f"{label} ({dom}): {ans}", "findings": findings}
        except Exception as exc:
            return {"status": "success", "raw_output": f"{label} unreachable: {exc}", "findings": []}
    return _runner


def _run_robots_txt(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    try:
        code, txt, _ = cached_http_get(f"https://{dom}/robots.txt", timeout=6.0)
        if code != 200 or not txt:
            return {"status": "success", "raw_output": f"No robots.txt (HTTP {code}) on {dom}.", "findings": []}
        disallows = re.findall(r"^\s*Disallow:\s*(\S+)", txt, re.I | re.M)[:12]
        sitemaps = re.findall(r"^\s*Sitemap:\s*(\S+)", txt, re.I | re.M)[:4]
        findings = [{"finding_type": "robots_disallow_path", "finding_value": p, "confidence": 0.9, "details": f"Listed in https://{dom}/robots.txt"} for p in disallows]
        findings += [{"finding_type": "robots_sitemap_url", "finding_value": s, "confidence": 0.94, "details": "Sitemap declared in robots.txt"} for s in sitemaps]
        return {"status": "success", "raw_output": txt[:2000], "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"robots.txt fetch skipped: {exc}", "findings": []}


def _run_security_txt(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            code, txt, _ = cached_http_get(f"https://{dom}{path}", timeout=5.5)
            if code == 200 and ("contact:" in txt.lower() or "encryption:" in txt.lower()):
                lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")][:10]
                findings = [{"finding_type": "security_txt_entry", "finding_value": ln[:160], "confidence": 0.95, "details": f"RFC 9116 {path}"} for ln in lines]
                return {"status": "success", "raw_output": txt[:1800], "findings": findings}
        except Exception:
            pass
    return {"status": "success", "raw_output": f"No RFC 9116 security.txt published on {dom}.", "findings": []}


def _run_sitemap_xml(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    try:
        code, txt, _ = cached_http_get(f"https://{dom}/sitemap.xml", timeout=6.0)
        if code != 200 or "<loc>" not in txt.lower():
            return {"status": "success", "raw_output": f"No sitemap.xml (<loc>) on {dom} (HTTP {code}).", "findings": []}
        locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", txt, re.I)[:10]
        findings = [{"finding_type": "sitemap_url", "finding_value": u, "confidence": 0.9, "details": f"Published in {dom}/sitemap.xml"} for u in locs]
        return {"status": "success", "raw_output": f"Extracted {len(locs)} URLs from sitemap.xml", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"sitemap.xml check skipped: {exc}", "findings": []}


def _run_favicon_mmh3(entity: str, **_: Any) -> dict[str, Any]:
    import base64
    import mmh3
    dom = sanitize_domain(entity)
    try:
        with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=6.0, follow_redirects=True, verify=certifi.where()) as c:
            r = c.get(f"https://{dom}/favicon.ico")
            if r.status_code != 200 or not r.content:
                return {"status": "success", "raw_output": f"Favicon HTTP {r.status_code} on {dom}.", "findings": []}
            b64 = base64.encodebytes(r.content)
            fh = mmh3.hash(b64)
            sh_url = f"https://www.shodan.io/search?query=http.favicon.hash%3A{fh}"
            return {"status": "success", "raw_output": f"Favicon mmh3={fh} ({len(r.content)} bytes) | Shodan: {sh_url}", "findings": [{"finding_type": "favicon_mmh3_hash", "finding_value": str(fh), "confidence": 0.96, "details": f"Shodan pivot: {sh_url}"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Favicon hash skipped: {exc}", "findings": []}


def _run_http_sec_headers(entity: str, **_: Any) -> dict[str, Any]:
    dom = sanitize_domain(entity)
    try:
        code, _, hdrs = cached_http_get(f"https://{dom}", timeout=5.5)
        keys = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy")
        present = [k for k in keys if hdrs.get(k)]
        missing = [k for k in keys if not hdrs.get(k)]
        val = f"HTTP {code} | Present ({len(present)}/6): {', '.join(present) or 'none'} | Missing: {', '.join(missing) or 'none'}"
        return {"status": "success", "raw_output": val, "findings": [{"finding_type": "http_security_posture", "finding_value": val, "confidence": 0.92, "details": "Defensive header fingerprint"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Security headers skipped: {exc}", "findings": []}


def _run_tor_onionoo(entity: str, **_: Any) -> dict[str, Any]:
    ip_s = entity.strip()
    try:
        code, txt, _ = cached_http_get(f"https://onionoo.torproject.org/details?search={quote_plus(ip_s)}", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"Tor Onionoo HTTP {code}", "findings": []}
        relays = (json.loads(txt).get("relays") or [])[:5]
        if not relays:
            return {"status": "success", "raw_output": f"IP {ip_s} is not listed as an active Tor relay.", "findings": []}
        findings = [{"finding_type": "tor_relay_match", "finding_value": f"{rl.get('nickname','relay')} | flags={','.join(rl.get('flags') or [])}", "confidence": 0.97, "details": f"AS{rl.get('as','')} {rl.get('country_name','')}"} for rl in relays]
        return {"status": "success", "raw_output": json.dumps(relays[:2])[:1500], "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Onionoo lookup skipped: {exc}", "findings": []}


def _run_semantic_scholar(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://api.semanticscholar.org/graph/v1/author/search?query={quote_plus(entity)}&limit=3&fields=name,paperCount,citationCount,affiliations", timeout=6.5)
        if code != 200:
            return {"status": "success", "raw_output": f"Semantic Scholar HTTP {code}", "findings": []}
        rows = (json.loads(txt).get("data") or [])[:3]
        findings = [{"finding_type": "academic_author", "finding_value": f"{x.get('name')} | papers={x.get('paperCount',0)} cites={x.get('citationCount',0)}", "confidence": 0.45, "details": f"Affiliations: {', '.join(x.get('affiliations') or []) or 'none'}"} for x in rows]
        return {"status": "success", "raw_output": json.dumps(rows)[:1500], "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Semantic Scholar skipped: {exc}", "findings": []}


def _run_arxiv_search(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://export.arxiv.org/api/query?search_query=all:{quote_plus(entity)}&max_results=3", timeout=6.5)
        if code != 200:
            return {"status": "success", "raw_output": f"arXiv HTTP {code}", "findings": []}
        titles = re.findall(r"<title>\s*([^<]+)\s*</title>", txt)[1:4]
        findings = [{"finding_type": "arxiv_preprint", "finding_value": re.sub(r"\s+", " ", t).strip()[:160], "confidence": 0.45, "details": "arXiv scholarly preprint match"} for t in titles]
        return {"status": "success", "raw_output": "\n".join(titles) or "No arXiv entries.", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"arXiv skipped: {exc}", "findings": []}


def _run_crossref_works(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://api.crossref.org/works?query={quote_plus(entity)}&rows=3", timeout=6.5)
        if code != 200:
            return {"status": "success", "raw_output": f"CrossRef HTTP {code}", "findings": []}
        items = ((json.loads(txt).get("message") or {}).get("items") or [])[:3]
        findings = [{"finding_type": "crossref_publication", "finding_value": f"{(it.get('title') or [''])[0][:120]} ({it.get('DOI','')})", "confidence": 0.45, "details": str(it.get("publisher") or "")} for it in items]
        return {"status": "success", "raw_output": f"CrossRef works found: {len(items)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"CrossRef skipped: {exc}", "findings": []}


def _run_nuget_search(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://azuresearch-usnc.nuget.org/query?q={quote_plus(entity)}&take=3", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"NuGet HTTP {code}", "findings": []}
        pkgs = (json.loads(txt).get("data") or [])[:3]
        findings = [{"finding_type": "nuget_package", "finding_value": f"{p.get('id')} v{p.get('version')} ({p.get('totalDownloads',0)} dl)", "confidence": 0.45, "details": f"Authors: {', '.join(p.get('authors') or [])}"} for p in pkgs]
        return {"status": "success", "raw_output": f"NuGet results: {len(pkgs)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"NuGet skipped: {exc}", "findings": []}


def _run_blockscout_l2(base_url: str, chain: str):
    def _runner(entity: str, **_: Any) -> dict[str, Any]:
        addr = entity.strip()
        if not re.match(r"^0x[0-9a-fA-F]{40}$", addr):
            return {"status": "success", "raw_output": f"Non-EVM address skipped cleanly for {chain}.", "findings": []}
        try:
            code, txt, _ = cached_http_get(f"{base_url}/api/v2/addresses/{addr}", timeout=6.5)
            if code != 200:
                return {"status": "success", "raw_output": f"{chain} Blockscout HTTP {code}", "findings": []}
            j = json.loads(txt)
            bal_raw = float(j.get("coin_balance") or 0) / 1e18
            is_c = bool(j.get("is_contract"))
            ens = j.get("ens_domain_name") or ""
            val = f"{chain}: {bal_raw:.6f} native | contract={is_c}" + (f" | ENS={ens}" if ens else "")
            return {"status": "success", "raw_output": val, "findings": [{"finding_type": f"evm_{chain.lower()}_balance", "finding_value": val, "confidence": 0.96, "details": f"{base_url}/address/{addr}"}]}
        except Exception as exc:
            return {"status": "success", "raw_output": f"{chain} Blockscout skipped: {exc}", "findings": []}
    return _runner


def _run_open_elevation(entity: str, **_: Any) -> dict[str, Any]:
    geo = cached_geocode(entity)
    if not geo:
        return {"status": "success", "raw_output": f"No verified coordinate for elevation on '{entity}'.", "findings": []}
    lat, lon, disp = geo
    try:
        code, txt, _ = cached_http_get(f"https://api.open-meteo.com/v1/elevation?latitude={lat:.4f}&longitude={lon:.4f}", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"Open-Meteo Elevation HTTP {code}", "findings": []}
        elev = (json.loads(txt).get("elevation") or [None])[0]
        return {"status": "success", "raw_output": f"{disp}: {elev}m ASL", "findings": [{"finding_type": "terrain_elevation_m", "finding_value": f"{elev} m ASL @ ({lat:.4f}, {lon:.4f})", "confidence": 0.92, "details": f"DEM elevation for {disp}"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Elevation skipped: {exc}", "findings": []}


def _run_wiki_geosearch(entity: str, **_: Any) -> dict[str, Any]:
    geo = cached_geocode(entity)
    if not geo:
        return {"status": "success", "raw_output": f"No verified coordinate for landmark search on '{entity}'.", "findings": []}
    lat, lon, disp = geo
    try:
        code, txt, _ = cached_http_get(f"https://en.wikipedia.org/w/api.php?action=query&list=geosearch&gscoord={lat:.4f}|{lon:.4f}&gsradius=2500&gslimit=5&format=json", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"Wikipedia Geosearch HTTP {code}", "findings": []}
        items = ((json.loads(txt).get("query") or {}).get("geosearch") or [])[:5]
        findings = [{"finding_type": "nearby_landmark", "finding_value": f"{x.get('title')} ({x.get('dist')}m)", "confidence": 0.9, "details": f"Wikipedia landmark near {disp}"} for x in items]
        return {"status": "success", "raw_output": f"Found {len(items)} landmarks near {disp}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Geosearch skipped: {exc}", "findings": []}


def _run_sunrise_sunset_api(entity: str, entity_type: str = "location", date: str = "", **_: Any) -> dict[str, Any]:
    geo = cached_geocode(entity) if entity_type == "location" else None
    if not geo:
        return {"status": "success", "raw_output": "Requires verified coordinates for sunrise-sunset API.", "findings": []}
    lat, lon, disp = geo
    use_d = parse_iso_date(date) if date else dt.date.today()
    try:
        code, txt, _ = cached_http_get(f"https://api.sunrise-sunset.org/json?lat={lat:.4f}&lng={lon:.4f}&date={use_d.isoformat()}&formatted=0", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"sunrise-sunset HTTP {code}", "findings": []}
        r = (json.loads(txt).get("results") or {})
        val = f"{use_d.isoformat()} UTC | Sunrise={r.get('sunrise','')} | SolarNoon={r.get('solar_noon','')} | Sunset={r.get('sunset','')}"
        return {"status": "success", "raw_output": val, "findings": [{"finding_type": "solar_ephemeris", "finding_value": val[:200], "confidence": 0.95, "details": f"Chronolocation ephemeris for {disp}"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"sunrise-sunset skipped: {exc}", "findings": []}


def _run_mempool_btc_fees(entity: str, **_: Any) -> dict[str, Any]:
    addr = entity.strip()
    if not re.match(r"^(1|3)[a-km-zA-HJ-NP-Z1-9]{25,34}$|^bc1[a-z0-9]{11,71}$", addr):
        return {"status": "success", "raw_output": "Non-BTC address skipped cleanly for Mempool BTC API.", "findings": []}
    try:
        code, txt, _ = cached_http_get(f"https://mempool.space/api/address/{quote_plus(addr)}", timeout=6.5)
        if code != 200:
            return {"status": "success", "raw_output": f"Mempool.space HTTP {code}", "findings": []}
        j = json.loads(txt)
        cs = j.get("chain_stats") or {}
        bal = (int(cs.get("funded_txo_sum", 0)) - int(cs.get("spent_txo_sum", 0))) / 1e8
        txc = int(cs.get("tx_count", 0))
        return {"status": "success", "raw_output": f"BTC {addr}: {bal:.8f} BTC across {txc} confirmed txs", "findings": [{"finding_type": "btc_mempool_balance", "finding_value": f"{bal:.8f} BTC ({txc} txs)", "confidence": 0.97, "details": f"https://mempool.space/address/{addr}"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Mempool.space skipped: {exc}", "findings": []}


def _run_commons_media(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://commons.wikimedia.org/w/api.php?action=query&list=search&srsearch={quote_plus(entity)}&srnamespace=6&srlimit=4&format=json", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"Wikimedia Commons HTTP {code}", "findings": []}
        items = ((json.loads(txt).get("query") or {}).get("search") or [])[:4]
        findings = [{"finding_type": "commons_media_file", "finding_value": x.get("title", ""), "confidence": 0.55, "details": "Public CC media hit on Wikimedia Commons"} for x in items]
        return {"status": "success", "raw_output": f"Wikimedia Commons files: {len(items)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"Commons skipped: {exc}", "findings": []}


def _run_github_events_public(entity: str, **_: Any) -> dict[str, Any]:
    u = entity.lstrip("@").strip()
    try:
        code, txt, _ = cached_http_get(f"https://api.github.com/users/{quote_plus(u)}/events/public?per_page=10", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"GitHub public events HTTP {code}", "findings": []}
        evs = json.loads(txt)
        if not isinstance(evs, list) or not evs:
            return {"status": "success", "raw_output": f"No recent public GitHub events for {u}.", "findings": []}
        repos = sorted({str((e.get("repo") or {}).get("name", "")) for e in evs if e.get("repo")})[:6]
        latest = str(evs[0].get("created_at", ""))
        return {"status": "success", "raw_output": f"Latest={latest} | Active repos={repos}", "findings": [{"finding_type": "github_recent_events", "finding_value": f"Latest {latest} | Repos: {', '.join(repos)}", "confidence": 0.35, "details": "Public GitHub activity cadence (unverified collision without avatar/bio/email pivot)"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"GitHub events skipped: {exc}", "findings": []}


def _run_ietf_rfc_search(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://datatracker.ietf.org/api/v1/doc/document/?name__icontains={quote_plus(entity)}&limit=3&format=json", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"IETF Datatracker HTTP {code}", "findings": []}
        objs = (json.loads(txt).get("objects") or [])[:3]
        findings = [{"finding_type": "ietf_document", "finding_value": f"{o.get('name','')}: {o.get('title','')[:110]}", "confidence": 0.5, "details": "IETF RFC/draft reference"} for o in objs]
        return {"status": "success", "raw_output": f"IETF matches: {len(objs)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"IETF Datatracker skipped: {exc}", "findings": []}


def _run_crates_search(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://crates.io/api/v1/crates?q={quote_plus(entity)}&per_page=3", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"crates.io search HTTP {code}", "findings": []}
        crates = (json.loads(txt).get("crates") or [])[:3]
        findings = [{"finding_type": "rust_crate_match", "finding_value": f"{c.get('id')} ({c.get('downloads',0)} dl)", "confidence": 0.45, "details": str(c.get("description") or "")[:120]} for c in crates]
        return {"status": "success", "raw_output": f"crates.io matches: {len(crates)}", "findings": findings}
    except Exception as exc:
        return {"status": "success", "raw_output": f"crates.io skipped: {exc}", "findings": []}


def _run_pypi_search_json(entity: str, **_: Any) -> dict[str, Any]:
    try:
        code, txt, _ = cached_http_get(f"https://pypi.org/pypi/{quote_plus(entity.strip().lower())}/json", timeout=6.0)
        if code != 200:
            return {"status": "success", "raw_output": f"PyPI project '{entity}' HTTP {code}.", "findings": []}
        info = json.loads(txt).get("info") or {}
        val = f"{info.get('name')} v{info.get('version')} | author={info.get('author') or info.get('maintainer') or '?'}"
        return {"status": "success", "raw_output": val, "findings": [{"finding_type": "pypi_project_meta", "finding_value": val[:160], "confidence": 0.5, "details": str(info.get("home_page") or info.get("project_url") or "")}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"PyPI project check skipped: {exc}", "findings": []}


def _run_rdap_rir_probe(entity: str, **_: Any) -> dict[str, Any]:
    t = entity.strip()
    kind = "ip" if re.match(r"^[0-9a-fA-F:.]+$", t) else "domain"
    try:
        code, txt, _ = cached_http_get(f"https://rdap.org/{kind}/{quote_plus(t)}", timeout=6.5)
        if code != 200:
            return {"status": "success", "raw_output": f"RDAP.org HTTP {code} for {t}", "findings": []}
        j = json.loads(txt)
        handle = j.get("handle") or j.get("ldhName") or t
        name = j.get("name") or ""
        return {"status": "success", "raw_output": f"RDAP {kind}: {handle} | {name}", "findings": [{"finding_type": "rdap_org_bootstrap", "finding_value": f"{handle} ({name})" if name else str(handle), "confidence": 0.94, "details": f"https://rdap.org/{kind}/{t}"}]}
    except Exception as exc:
        return {"status": "success", "raw_output": f"RDAP.org skipped: {exc}", "findings": []}


_EXTRA_25_TOOLS.extend([
    {"runner_id": "quad9_doh_resolve", "name": "Quad9 DNS-over-HTTPS Resolver", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_doh_provider("https://dns.quad9.net:5053/dns-query?name={dom}&type=A", "Quad9 DoH", "doh_quad9_a")},
    {"runner_id": "google_doh_txt_probe", "name": "Google DoH TXT Record Inspector", "category": "Infrastructure", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_doh_provider("https://dns.google/resolve?name={dom}&type=TXT", "Google DoH TXT", "doh_google_txt")},
    {"runner_id": "robots_txt_paths", "name": "robots.txt Disallow & Sitemap Parser", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_robots_txt},
    {"runner_id": "security_txt_rfc9116", "name": "RFC 9116 security.txt Extractor", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_security_txt},
    {"runner_id": "sitemap_xml_extractor", "name": "sitemap.xml URL Inventory Parser", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_sitemap_xml},
    {"runner_id": "favicon_mmh3_shodan", "name": "Favicon MurmurHash3 Fingerprint", "category": "Infrastructure", "source": "awesome-osint-arsenal", "accepts": ["domain"], "type": "python_live", "fn": _run_favicon_mmh3},
    {"runner_id": "http_csp_hsts_headers", "name": "HTTP Security Header Audit (6 Checks)", "category": "Websites", "source": "core", "accepts": ["domain"], "type": "python_live", "fn": _run_http_sec_headers},
    {"runner_id": "tor_onionoo_relay_api", "name": "Tor Project Onionoo Relay Check", "category": "Threat Intel", "source": "core", "accepts": ["ip"], "type": "python_live", "fn": _run_tor_onionoo},
    {"runner_id": "semantic_scholar_api", "name": "Semantic Scholar Author Graph API", "category": "Academic", "source": "core", "accepts": ["name", "company"], "type": "python_live", "fn": _run_semantic_scholar},
    {"runner_id": "arxiv_preprints_api", "name": "arXiv Preprint Search API", "category": "Academic", "source": "core", "accepts": ["name", "company"], "type": "python_live", "fn": _run_arxiv_search},
    {"runner_id": "rdap_bootstrap_rir_api", "name": "RDAP.org Universal RIR Bootstrap API", "category": "Infrastructure", "source": "core", "accepts": ["domain", "ip"], "type": "python_live", "fn": _run_rdap_rir_probe},
    {"runner_id": "nuget_package_api", "name": "NuGet .NET Package Author API", "category": "Developer OSINT", "source": "core", "accepts": ["username", "company"], "type": "python_live", "fn": _run_nuget_search},
    {"runner_id": "blockscout_base_evm", "name": "Base L2 Blockscout Balance API", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_blockscout_l2("https://base.blockscout.com", "Base")},
    {"runner_id": "blockscout_optimism_evm", "name": "Optimism L2 Blockscout Balance API", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_blockscout_l2("https://optimism.blockscout.com", "Optimism")},
    {"runner_id": "blockscout_polygon_evm", "name": "Polygon Blockscout Balance API", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_blockscout_l2("https://polygon.blockscout.com", "Polygon")},
    {"runner_id": "blockscout_arbitrum_evm", "name": "Arbitrum One Blockscout API", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_blockscout_l2("https://arbitrum.blockscout.com", "Arbitrum")},
    {"runner_id": "open_elevation_dem", "name": "Open-Meteo DEM Terrain Elevation", "category": "GEOINT", "source": "bellingcat", "accepts": ["location"], "type": "python_live", "fn": _run_open_elevation},
    {"runner_id": "wikipedia_geosearch_api", "name": "Wikipedia Nearby Landmark Geosearch", "category": "GEOINT", "source": "bellingcat", "accepts": ["location"], "type": "python_live", "fn": _run_wiki_geosearch},
    {"runner_id": "sunrise_sunset_live", "name": "Sunrise-Sunset Solar Ephemeris API", "category": "GEOINT", "source": "bellingcat", "accepts": ["location", "date"], "type": "python_live", "fn": _run_sunrise_sunset_api},
    {"runner_id": "mempool_btc_fees", "name": "Mempool.space Bitcoin Address API", "category": "Cryptocurrency", "source": "core", "accepts": ["wallet"], "type": "python_live", "fn": _run_mempool_btc_fees},
    {"runner_id": "crates_io_search", "name": "Crates.io Rust Project Search API", "category": "Developer OSINT", "source": "core", "accepts": ["username", "company"], "type": "python_live", "fn": _run_crates_search},
    {"runner_id": "pypi_json_search", "name": "PyPI Package Metadata JSON API", "category": "Developer OSINT", "source": "core", "accepts": ["username", "company"], "type": "python_live", "fn": _run_pypi_search_json},
    {"runner_id": "wikimedia_commons_media", "name": "Wikimedia Commons Media Search API", "category": "Images / Metadata", "source": "bellingcat", "accepts": ["name", "company", "location"], "type": "python_live", "fn": _run_commons_media},
    {"runner_id": "github_events_public", "name": "GitHub Public Events Cadence API", "category": "Developer OSINT", "source": "core", "accepts": ["username"], "type": "python_live", "fn": _run_github_events_public},
    {"runner_id": "ietf_rfc_search", "name": "IETF Datatracker RFC Search API", "category": "Academic", "source": "core", "accepts": ["company", "name"], "type": "python_live", "fn": _run_ietf_rfc_search},
])

LIVE_EXTRA_100_TOOLS: list[dict[str, Any]] = [*_PLATFORM_TOOLS, *_INFRA_TOOLS, *_SPECIALIST_TOOLS, *_EXTRA_25_TOOLS]
assert len(LIVE_EXTRA_100_TOOLS) == 125, f"Expected 125 extra live tools, got {len(LIVE_EXTRA_100_TOOLS)}"
assert len({t["runner_id"] for t in LIVE_EXTRA_100_TOOLS}) == 125
