"""Read-only parser and registry builder for the 3 existing PARALLAX Markdown tool lists."""

from __future__ import annotations

import hashlib
import pathlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _norm_url(u: str) -> str:
    u = (u or "").strip().lower().rstrip("/")
    u = re.sub(r"^https?://(www\.)?", "", u)
    u = re.sub(r"\.git$", "", u)
    return u


def _slug(s: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")
    return base[:52] or "tool"


# Curated URL & CLI templates for well-known free tools (no new tools added — strictly enriches existing entries)
URL_TEMPLATES: dict[str, tuple[str, list[str]]] = {
    "google": ("https://www.google.com/search?q={query_quoted}", ["any", "name", "username", "email", "phone", "domain", "company", "location"]),
    "googledate": ("https://www.google.com/search?q={query_quoted}+after:{date}", ["date", "any", "name", "company"]),
    "googlenews": ("https://news.google.com/search?q={query_quoted}", ["name", "company", "location", "any"]),
    "googleftp": ("https://www.google.com/search?q=inurl:ftp+-inurl:(http|https)+{query_quoted}", ["domain", "name", "company"]),
    "googleindex": ("https://www.google.com/search?q=intitle:%22index.of%22+{query_quoted}", ["domain", "name", "company"]),
    "googlescholar": ("https://scholar.google.com/scholar?q={query_quoted}", ["name", "company"]),
    "googlepatents": ("https://patents.google.com/?q={query_quoted}", ["name", "company"]),
    "bing": ("https://www.bing.com/search?q={query_quoted}", ["any", "name", "username", "email", "domain", "company"]),
    "bingnews": ("https://www.bing.com/news/search?q={query_quoted}", ["name", "company", "location"]),
    "yahoo": ("https://search.yahoo.com/search?p={query_quoted}", ["any", "name", "username", "email", "domain"]),
    "yandex": ("https://yandex.com/search/?text={query_quoted}", ["any", "name", "username", "email", "domain"]),
    "baidu": ("https://www.baidu.com/s?wd={query_quoted}", ["any", "name", "username", "company"]),
    "searx": ("https://searx.be/search?q={query_quoted}", ["any", "name", "username", "email", "domain"]),
    "duckduckgo": ("https://duckduckgo.com/?q={query_quoted}", ["any", "name", "username", "email", "domain", "phone"]),
    "startpage": ("https://www.startpage.com/sp/search?query={query_quoted}", ["any", "name", "username", "email", "domain"]),
    "whatsmynameapp": ("https://whatsmyname.app/?q={username}", ["username"]),
    "whatsmyname": ("https://whatsmyname.app/?q={username}", ["username"]),
    "namechk": ("https://namechk.com/", ["username", "domain"]),
    "dnsdumpster": ("https://dnsdumpster.com/", ["domain"]),
    "viewdns": ("https://viewdns.info/whois/?domain={domain}", ["domain", "ip"]),
    "whoislookupicann": ("https://lookup.icann.org/en/lookup?name={domain}", ["domain", "ip"]),
    "icannlookup": ("https://lookup.icann.org/en/lookup?name={domain}", ["domain", "ip"]),
    "suncalc": ("https://www.suncalc.org/", ["location", "date"]),
    "sentinelhubeobrowser": ("https://apps.sentinel-hub.com/eo-browser/", ["location", "date"]),
    "mapillary": ("https://www.mapillary.com/app/", ["location"]),
    "ahmia": ("https://ahmia.fi/search/?q={query}", ["domain", "username", "email", "any"]),
    "onionland": ("https://onionlandsearchengine.com/search?q={query}", ["any", "domain", "username"]),
    "urlscan": ("https://urlscan.io/search/#{domain}", ["domain", "ip"]),
    "waybackmachine": ("https://web.archive.org/web/*/{domain}", ["domain"]),
    "grepapp": ("https://grep.app/search?q={query}", ["email", "username", "domain"]),
    "redditmetis": ("https://redditmetis.com/user/{username}", ["username"]),
    "haveibeenpwned": ("https://haveibeenpwned.com/", ["email"]),
    "opensanctions": ("https://www.opensanctions.org/search/?q={query}", ["name", "company", "wallet"]),
    "opencorporates": ("https://opencorporates.com/companies?q={company}", ["company", "name"]),
    "companieshouse": ("https://find-and-update.company-information.service.gov.uk/search?q={company}", ["company", "name"]),
    "googlemaps": ("https://www.google.com/maps/search/{location}", ["location"]),
    "bingmaps": ("https://www.bing.com/maps?q={location}", ["location"]),
    "yandexmaps": ("https://yandex.com/maps/?text={location}", ["location"]),
    "herewego": ("https://wego.here.com/search/{location}", ["location"]),
    "overpassturbo": ("https://overpass-turbo.eu/", ["location"]),
    "crtsh": ("https://crt.sh/?q={domain}", ["domain"]),
    "abuseipdb": ("https://www.abuseipdb.com/check/{ip}", ["ip"]),
    "geodatatool": ("https://www.geodatatool.com/en/?ip={ip}", ["ip", "domain"]),
    "twitterxadvancedsearch": ("https://x.com/search?q={query}&src=typed_query", ["username", "name", "any"]),
    "twitterxlocationsearch": ("https://x.com/search?q={query}&src=typed_query", ["location", "any"]),
    "bellingcatnamevariantsearch": ("https://www.google.com/search?q={name_quoted}", ["name"]),
    "nasafirms": ("https://firms.modaps.eosdis.nasa.gov/map/", ["location", "date"]),
    "nasaworldview": ("https://worldview.earthdata.nasa.gov/", ["location", "date"]),
    "archiveToday": ("https://archive.today/{domain}", ["domain"]),
    "archivetoday": ("https://archive.today/{domain}", ["domain"]),
    "sanctionsexplorer": ("https://sanctionsexplorer.org/", ["name", "company"]),
    "rupep": ("https://rupep.org/en/search/?q={query}", ["name", "company"]),
    "shademap": ("https://shademap.app/", ["location", "date"]),
    "youtubedatavieweramnesty": ("https://citizenevidence.amnestyusa.org/", ["any"]),
}

CLI_TEMPLATES: dict[str, tuple[str, list[str], str]] = {
    "sherlock": ("sherlock {username} --print-found --json {output_file}", ["username"], "pip install sherlock-project"),
    "maigret": ("maigret {username} --json simple --folderoutput {output_dir}", ["username"], "pip install maigret"),
    "holehe": ("holehe {email} --only-used --no-color", ["email"], "pip install holehe"),
    "ghunt": ("ghunt email {email}", ["email"], "pip install ghunt (requires cookie auth)"),
    "phoneinfoga": ("phoneinfoga scan -n {phone}", ["phone"], "GitHub sundowndev/phoneinfoga"),
    "h8mail": ("h8mail -t {email}", ["email"], "pip install h8mail"),
    "socialscan": ("socialscan {username} {email} --json {output_file}", ["username", "email"], "pip install socialscan"),
    "blackbird": ("python blackbird.py -u {username}", ["username", "email"], "GitHub p1ngul1n0/blackbird"),
    "socialanalyzer": ("social-analyzer --username {username} --output json", ["username", "name"], "pip install social-analyzer"),
    "nexfil": ("nexfil -u {username}", ["username"], "pip install nexfil"),
    "gitfive": ("gitfive user {username}", ["username", "email"], "pip install gitfive"),
    "ignorant": ("ignorant {phone}", ["phone"], "pip install ignorant"),
    "amass": ("amass enum -passive -d {domain}", ["domain", "company"], "go install owasp-amass/amass"),
    "subfinder": ("subfinder -d {domain} -silent", ["domain"], "go install projectdiscovery/subfinder"),
    "theharvester": ("theHarvester -d {domain} -b all", ["domain", "company"], "GitHub laramies/theHarvester"),
    "dnsx": ("dnsx -d {domain} -resp", ["domain", "ip"], "go install projectdiscovery/dnsx"),
    "trident": ("trident all {domain}", ["domain", "ip", "email"], "go install tbckr/trident"),
    "exiftool": ("exiftool -j {image}", ["image"], "exiftool.org"),
    "instaloader": ("instaloader --no-pictures --no-videos {username}", ["username"], "pip install instaloader"),
    "crypttrace": ("crypttrace trace {wallet}", ["wallet"], "pip install crypttrace"),
    "bitcraft": ("bitcraft trace {wallet}", ["wallet", "ip"], "pip install bitcraft"),
    "mailaccess": ("mailaccess check {email}", ["email", "domain"], "pip install mailaccess"),
    "dnstwist": ("dnstwist --registered {domain}", ["domain"], "pip install dnstwist"),
    "bbot": ("bbot -t {domain} -f subdomain-enum", ["domain", "ip"], "pip install bbot"),
    "finalrecon": ("finalrecon --full https://{domain}", ["domain"], "GitHub thewhiteh4t/FinalRecon"),
    "waymore": ("waymore -i {domain} -mode U", ["domain"], "pip install waymore"),
    "nuclei": ("nuclei -u https://{domain}", ["domain", "ip"], "go install projectdiscovery/nuclei"),
}


@dataclass
class ToolEntry:
    tool_id: str
    name: str
    category: str
    description: str
    cost: str
    policy_status: str  # active_free | free_caveat | excluded_paid | blocked_malware | blocked_policy | hardware | reference | ui_helper
    accepts: list[str]
    mode: str  # cli | url | manual | mcp_agent | skill_reference | reference | ui_helper | excluded_paid | blocked_policy | blocked | hardware
    url: str = ""
    url_template: str = ""
    cli_template: str = ""
    install: str = ""
    source_lists: list[str] = field(default_factory=list)
    overlaps: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _infer_accepts(text: str, explicit: str = "") -> list[str]:
    if explicit:
        ti_map = {
            "url": "domain",
            "username": "username",
            "document": "document",
            "domain": "domain",
            "ip address": "ip",
            "image": "image",
            "onion service": "domain",
            "repository url": "username",
            "name": "name",
            "organization name": "company",
            "location": "location",
            "video": "image",
            "email": "email",
            "crypto address": "wallet",
            "phone number": "phone",
            "audio": "other",
            "coordinates": "location",
            "keyword": "any",
        }
        out: list[str] = []
        for p in [x.strip().lower() for x in explicit.split(";") if x.strip()]:
            mapped = ti_map.get(p, "other")
            if mapped not in out:
                out.append(mapped)
        if out:
            return out

    s = (text or "").lower()
    tags: list[str] = []
    if any(w in s for w in ["username", "handle", "social", "twitter", "instagram", "facebook", "tiktok", "reddit", "linkedin", "telegram", "steam", "discord", "snapchat", "github"]):
        tags.append("username")
    if any(w in s for w in ["email", "breach", "leak", "paste", "smtp", "pgp", "gmail", "google account"]):
        tags.append("email")
    if any(w in s for w in ["phone", "telephone", "caller", "whatsapp", "sms"]):
        tags.append("phone")
    if any(w in s for w in ["domain", "dns", "subdomain", "whois", "rdap", "ssl", "tls", "cert", "url", "wayback", "website", "cms"]):
        tags.append("domain")
    if any(w in s for w in ["ip ", "ips", "asn", "cidr", "network", "bgp", "abuseipdb", "geoip", "threat", "malware", "iot", "webcam"]):
        tags.append("ip")
    if any(w in s for w in ["geo", "map", "satellite", "street view", "coordinate", "location", "weather", "sun", "shadow", "address", "rail", "flight", "vessel", "maritime"]):
        tags.append("location")
    if any(w in s for w in ["image", "photo", "exif", "face", "facial", "video", "youtube", "reverse image", "forensically"]):
        tags.append("image")
    if any(w in s for w in ["people", "person", "name", "identity", "genealogy", "court", "police", "public record"]):
        tags.append("name")
    if any(w in s for w in ["company", "corporate", "business", "finance", "sanction", "registry", "trade", "pep"]):
        tags.append("company")
    if any(w in s for w in ["crypto", "bitcoin", "ethereum", "blockchain", "wallet", "solana", "token"]):
        tags.append("wallet")
    if any(w in s for w in ["plate", "license plate", "vin", "vehicle"]):
        tags.append("plate")
    if any(w in s for w in ["date", "timeline", "timestamp", "historical"]):
        tags.append("date")
    if any(w in s for w in ["document", "pdf", "metadata"]):
        tags.append("document")
    if not tags:
        tags.append("any")
    return tags[:4]


def _classify_cost_policy(name: str, cat: str, desc: str, cost_hint: str, url: str) -> tuple[str, str]:
    nl = name.lower()
    cl = cat.lower()
    dl = desc.lower()
    hl = (cost_hint or "").lower()
    ul = (url or "").lower()

    if "zeeeepa/spyder-osint2" in (dl + " " + ul + " " + hl) or nl == "spyder osint":
        return "blocked", "blocked_malware"
    if "`paid / commercial`" in hl or "paid / commercial" in hl or "💰" in hl:
        return "paid", "excluded_paid"
    if "`out-of-scope" in hl or "out-of-scope" in hl:
        return "restricted_policy", "blocked_policy"
    if "`hardware`" in hl or hl == "hardware":
        return "hardware", "hardware"
    if "`reference" in hl or "reference / learning" in hl:
        return "free", "reference"
    if "controlled-access" in dl or "approved researchers" in dl:
        return "free_controlled", "free_caveat"
    if "`freemium" in hl or "freemium" in hl or "🟡" in hl or any(k in dl for k in ["free tier", "partially free", "with limits", "paid api", "pay-as-you-go", "safari listing is paid", "paid storage"]):
        return "free_caveat", "free_caveat"
    if nl == "amazon rekognition":
        return "free_caveat", "free_caveat"
    if nl in ("have i been pwned", "tineye"):
        return "free_caveat", "free_caveat"
    return "free", "active_free"


def _infer_mode(name: str, cat: str, desc: str, url: str, install: str, policy_status: str) -> str:
    if policy_status == "blocked_malware":
        return "blocked"
    if policy_status == "excluded_paid":
        return "excluded_paid"
    if policy_status == "blocked_policy":
        return "blocked_policy"
    if policy_status == "hardware":
        return "hardware"
    if policy_status == "reference":
        return "reference"

    k = _norm(name)
    if k in CLI_TEMPLATES:
        return "cli"
    if k in URL_TEMPLATES:
        return "url"

    dl = desc.lower()
    cl = cat.lower()
    il = install.lower()
    ul = url.lower()

    if any(w in dl or w in name.lower() for w in ["mcp server", "mcp ", "ai agent", "claude code"]):
        return "mcp_agent"
    if any(w in cl for w in ["skill", "learning", "methodology", "master repositories", "curated lists"]) or "agent skill" in dl:
        return "skill_reference" if "skill" in (cl + dl) else "reference"
    if any(w in dl for w in ["extension", "desktop", "gui", "upload", "controlled-access", "login", "captcha", "manual", "telegram bot", "mobile"]):
        return "manual"
    if "account" in dl and not (ul.startswith("http") and "{" in ul):
        return "manual"
    if any(p in il for p in ["pip ", "pip3 ", "pipx ", "go install", "git clone", "apt install", "pypi:"]) or any(h in ul for h in ["github.com/", "gitlab.com/", "codeberg.org/"]):
        return "cli"
    if ul.startswith("http"):
        return "url"
    return "manual"


def load_tool_registry(tool_lists_dir: pathlib.Path) -> dict[str, Any]:
    files = {
        "TOOL_LIST.md": tool_lists_dir / "TOOL_LIST.md",
        "TOOL_LIST_BELLINGCAT.md": tool_lists_dir / "TOOL_LIST_BELLINGCAT.md",
        "TOOL_LIST_INTEL_TECHNIQUES.md": tool_lists_dir / "TOOL_LIST_INTEL_TECHNIQUES.md",
    }

    file_stats: dict[str, Any] = {}
    raw_rows_parsed = 0
    registry: dict[str, ToolEntry] = {}
    url_index: dict[str, str] = {}
    duplicates_merged = 0
    errors: list[str] = []

    def upsert(
        name: str,
        category: str,
        description: str,
        source_list: str,
        url: str = "",
        install: str = "",
        cost_hint: str = "",
        explicit_accepts: str = "",
        force_mode: str = "",
        force_policy: str = "",
    ) -> None:
        nonlocal raw_rows_parsed, duplicates_merged
        raw_rows_parsed += 1
        clean_name = re.sub(r"\\([&#*_])", r"\1", name).strip("* ").strip()
        category = re.sub(r"\\([&#*_])", r"\1", category or "General").strip()
        description = re.sub(r"\\([&#*_])", r"\1", description or "").strip()
        if not clean_name:
            errors.append(f"Empty tool name in {source_list}")
            return

        kn = _norm(clean_name)
        ku = _norm_url(url)

        # Normalize a few cross-list name variations
        alias_map = {
            "whoislookupicann": "icannlookup",
            "whatsmynameapp": "whatsmyname",
            "tookieosint": "tookie",
            "bellingcatautoarchiver": "autoarchiver",
            "bellingcatosmsearch": "bellingcatopenstreetmapsearch",
        }
        kn_canon = alias_map.get(kn, kn)

        existing_key = None
        if kn_canon in registry:
            existing_key = kn_canon
        elif ku and ku in url_index:
            existing_key = url_index[ku]

        cost, pol = _classify_cost_policy(clean_name, category, description, cost_hint, url)
        if force_policy:
            pol = force_policy

        mode = force_mode or _infer_mode(clean_name, category, description, url, install, pol)
        accepts = _infer_accepts(f"{category} {clean_name} {description}", explicit_accepts)

        url_tpl = ""
        cli_tpl = ""
        if kn in URL_TEMPLATES:
            url_tpl, tpl_acc = URL_TEMPLATES[kn]
            accepts = tpl_acc
        elif kn_canon in URL_TEMPLATES:
            url_tpl, tpl_acc = URL_TEMPLATES[kn_canon]
            accepts = tpl_acc
        elif mode == "url" and url.startswith("http"):
            url_tpl = url

        if kn in CLI_TEMPLATES:
            cli_tpl, cli_acc, cli_inst = CLI_TEMPLATES[kn]
            accepts = cli_acc
            if not install:
                install = cli_inst
        elif kn_canon in CLI_TEMPLATES:
            cli_tpl, cli_acc, cli_inst = CLI_TEMPLATES[kn_canon]
            accepts = cli_acc
            if not install:
                install = cli_inst

        if existing_key:
            duplicates_merged += 1
            entry = registry[existing_key]
            if source_list not in entry.source_lists:
                entry.source_lists.append(source_list)
            entry.overlaps.append(f"{source_list}: {clean_name}")
            if not entry.url and url:
                entry.url = url
            if not entry.url_template and url_tpl:
                entry.url_template = url_tpl
            if not entry.cli_template and cli_tpl:
                entry.cli_template = cli_tpl
            if len(description) > len(entry.description) and "Overlap:" not in description:
                entry.description = description
            return

        tid = f"{_slug(clean_name)}_{len(registry) + 1}"
        entry = ToolEntry(
            tool_id=tid,
            name=clean_name,
            category=category or "General",
            description=re.sub(r"\s*\*\(Overlap:[^)]+\)\*", "", description).strip(),
            cost=cost,
            policy_status=pol,
            accepts=accepts,
            mode=mode,
            url=url,
            url_template=url_tpl,
            cli_template=cli_tpl,
            install=install,
            source_lists=[source_list],
            notes=cost_hint if cost_hint and cost_hint not in ("`free-oss`", "`free-web`") else "",
        )
        registry[kn_canon] = entry
        if ku:
            url_index[ku] = kn_canon

    # 1. Parse TOOL_LIST.md
    tl_path = files["TOOL_LIST.md"]
    if tl_path.exists():
        raw_bytes = tl_path.read_bytes()
        lines = raw_bytes.decode("utf-8").splitlines()
        file_stats["TOOL_LIST.md"] = {
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "lines": len(lines),
            "bytes": len(raw_bytes),
        }
        cur_sec = "Core"
        cur_sub = ""
        for idx, l in enumerate(lines, 1):
            if l.startswith("## "):
                cur_sec = l[3:].strip()
                cur_sub = ""
                continue
            if l.startswith("### "):
                cur_sub = l[4:].strip()
                continue
            if not (l.startswith("|") and not l.startswith("|-")):
                continue
            cols = [c.strip() for c in l.strip("|").split("|")]
            if not cols or cols[0] in ("Tool", "Tool / Repository", "Extension / Tool", "Resource", ""):
                continue

            # Determine source sub-list label
            src_label = "core"
            if "osintshifu/awesome-osint-repos" in cur_sec:
                src_label = "osintshifu"
            elif "rawfilejson/awesome-osint-arsenal" in cur_sec:
                src_label = "awesome-osint-arsenal"
            elif "jivoi/awesome-osint" in cur_sec:
                src_label = "jivoi"
            elif "awelist/awesome-osint" in cur_sec:
                src_label = "awelist"
            elif "HuffmanMainNode/Curated-Modern-OSINT-Tools" in cur_sec:
                src_label = "curated-modern"
            elif "Astrosp/Awesome-OSINT-List" in cur_sec:
                src_label = "astrosp"
            elif "OSINT Framework (MIT)" in cur_sec:
                src_label = "osint-framework"
            elif "Cipher387" in cur_sec:
                src_label = "cipher387"
            elif "WhatsMyName" in cur_sec:
                src_label = "whatsmyname-maigret"
            elif "IANA Authoritative" in cur_sec:
                src_label = "iana-rdap"
            elif "OpenSanctions" in cur_sec:
                src_label = "opensanctions"
            elif "Global Open Government" in cur_sec:
                src_label = "dataportals-apis"
            elif "DFIR, Forensics" in cur_sec:
                src_label = "awesome-forensics"
            elif "GEOINT, GIS" in cur_sec:
                src_label = "awesome-geospatial"
            elif "MISP Threat Intelligence" in cur_sec:
                src_label = "misp-feeds"
            elif "Web Archiving & Network Analysis" in cur_sec:
                src_label = "awesome-web-arch"
            elif "Blue Team, Threat Detection" in cur_sec:
                src_label = "awesome-cti-dfir"
            elif "Blockchain, DeFi" in cur_sec:
                src_label = "awesome-blockchain"
            elif "Public Open Datasets" in cur_sec:
                src_label = "awesome-public-datasets"
            elif "Free CLI Utilities" in cur_sec:
                src_label = "awesome-cli-selfhosted"
            elif "Local Repo Account" in cur_sec:
                src_label = "local-repo-sites"

            name = cols[0]
            if name.strip("* ").strip() == "Sherlock / Maigret":
                duplicates_merged += 1
                raw_rows_parsed += 1
                continue

            if src_label == "core":
                desc = cols[1] if len(cols) > 1 else ""
                link_raw = cols[2] if len(cols) > 2 else ""
                um = re.search(r"(https?://[^\s)>]+)", link_raw)
                url = um.group(1) if um else ""
                if not url and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/.*)?$", link_raw.strip(), re.I):
                    url = "https://" + link_raw.strip()
                fpol = ""
                fmode = ""
                if "Master Repositories" in cur_sec or "Learning & Methodology" in cur_sec or name.strip("* ") == "OSINT Framework" or "GeoINT" in name:
                    fpol = "reference"
                    fmode = "reference"
                upsert(name, cur_sec, desc, src_label, url=url, install=link_raw, force_mode=fmode, force_policy=fpol)
            elif src_label == "osintshifu":
                # |Tool|What It Does|Target Input|Type / License|Install / Link|
                desc = cols[1] if len(cols) > 1 else ""
                ti = cols[2] if len(cols) > 2 else ""
                typ_lic = cols[3] if len(cols) > 3 else ""
                link_raw = cols[4] if len(cols) > 4 else ""
                um = re.search(r"\((https?://[^)]+)\)", link_raw)
                url = um.group(1) if um else ""
                cat = cur_sub.split("(")[0].strip() if cur_sub else "osintshifu"
                upsert(name, cat, desc, src_label, url=url, install=typ_lic, explicit_accepts=ti if ti != "General / Multi-Target" else "")
            else:
                # |Tool|Category|What It Does|Cost / Policy|Install / Link|
                cat = cols[1] if len(cols) > 1 else cur_sec
                desc = cols[2] if len(cols) > 2 else ""
                cost_pol = cols[3] if len(cols) > 3 else ""
                link_raw = cols[4] if len(cols) > 4 else ""
                um = re.search(r"\((https?://[^)]+)\)", link_raw)
                url = um.group(1) if um else ""
                _EXPANDED_URL_SOURCES = {
                    "osint-framework", "cipher387", "whatsmyname-maigret", "iana-rdap",
                    "opensanctions", "dataportals-apis", "awesome-forensics",
                    "awesome-geospatial", "misp-feeds", "awesome-web-arch",
                    "awesome-cti-dfir", "awesome-blockchain", "awesome-public-datasets",
                    "awesome-cli-selfhosted", "local-repo-sites",
                }
                extra_kw = {"force_mode": "url"} if src_label in _EXPANDED_URL_SOURCES and url.startswith("http") else {}
                upsert(name, cat, desc, src_label, url=url, install=link_raw, cost_hint=cost_pol, **extra_kw)

    # 2. Parse TOOL_LIST_BELLINGCAT.md
    bc_path = files["TOOL_LIST_BELLINGCAT.md"]
    if bc_path.exists():
        raw_bytes = bc_path.read_bytes()
        lines = raw_bytes.decode("utf-8").splitlines()
        file_stats["TOOL_LIST_BELLINGCAT.md"] = {
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "lines": len(lines),
            "bytes": len(raw_bytes),
        }
        for l in lines:
            if not (l.startswith("|") and not l.startswith("|-")):
                continue
            cols = [c.strip() for c in l.strip("|").split("|")]
            if not cols or cols[0] in ("Tool", ""):
                continue
            name = cols[0]
            cat = cols[1] if len(cols) > 1 else "Bellingcat"
            desc = cols[2] if len(cols) > 2 else ""
            fpol = "reference" if "Wikipedia list of company registers" in name else ""
            upsert(name, cat, desc, "bellingcat", force_policy=fpol)

    # 3. Parse TOOL_LIST_INTEL_TECHNIQUES.md
    it_path = files["TOOL_LIST_INTEL_TECHNIQUES.md"]
    it_categories: list[dict[str, str]] = []
    if it_path.exists():
        raw_bytes = it_path.read_bytes()
        lines = raw_bytes.decode("utf-8").splitlines()
        file_stats["TOOL_LIST_INTEL_TECHNIQUES.md"] = {
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "lines": len(lines),
            "bytes": len(raw_bytes),
        }
        in_buttons = False
        for l in lines:
            if not (l.startswith("|") and not l.startswith("|-")):
                continue
            cols = [c.strip() for c in l.strip("|").split("|")]
            if not cols:
                continue
            if cols[0] == "#":
                in_buttons = False
                continue
            if cols[0] == "Tool Button":
                in_buttons = True
                continue
            if not in_buttons and len(cols) >= 4:
                it_categories.append({
                    "index": cols[0],
                    "category": cols[1],
                    "fully_free": cols[2],
                    "notes": cols[3],
                })
            elif in_buttons and len(cols) >= 3:
                btn = cols[0]
                svc = cols[1]
                cost_str = cols[2]
                btn_url = ""
                if len(cols) >= 4:
                    um_btn = re.search(r"https?://[^\s)>]+", cols[3])
                    if um_btn:
                        btn_url = um_btn.group(0)
                if btn == "Populate All":
                    upsert(btn, "IntelTechniques UI", svc, "inteltechniques", cost_hint=cost_str, force_mode="ui_helper", force_policy="ui_helper")
                else:
                    it_cat = f"IntelTechniques {cur_sec}" if (len(cols) >= 4 and cur_sec) else "IntelTechniques Search Engines"
                    upsert(btn, it_cat, svc, "inteltechniques", url=btn_url, cost_hint=cost_str, force_mode="url")

    tools_list = [e.to_dict() for e in registry.values()]
    return {
        "tools": tools_list,
        "total_unique": len(tools_list),
        "raw_rows_parsed": raw_rows_parsed,
        "duplicates_merged": duplicates_merged,
        "file_stats": file_stats,
        "inteltechniques_categories": it_categories,
        "errors": errors,
    }
