"""Pre-Flight Entity Guardrails — RFC 2606/5737/1918 filters & Geographic Specificity Gate."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

SYNTHETIC_DOMAIN_TLDS = (".example", ".test", ".invalid", ".localhost", ".local", ".internal")
DOCUMENTATION_EXACT_DOMAINS = {"example.com", "example.org", "example.net"}

BASELINE_CONTROL_USERNAMES = {"octocat", "torvalds", "github"}
BASELINE_CONTROL_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"}
PUBLIC_FREEMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "gmx.com", "gmx.de", "gmx.net",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "proton.me", "protonmail.com", "pm.me", "icloud.com", "me.com", "mac.com",
    "aol.com", "mail.com", "yandex.com", "yandex.ru", "zoho.com",
    "tutanota.com", "tuta.com", "fastmail.com", "gmx.at", "gmx.ch",
}


def is_baseline_control(entity_type: str, value: str) -> bool:
    et = (entity_type or "").strip().lower()
    val = (value or "").strip().lower()
    if et in ("username", "social_handle"):
        return val.lstrip("@") in BASELINE_CONTROL_USERNAMES
    if et == "ip":
        return val in BASELINE_CONTROL_IPS
    if et in ("other", "any", "lead", "unknown", ""):
        return (val.lstrip("@") in BASELINE_CONTROL_USERNAMES) or (val in BASELINE_CONTROL_IPS)
    return False


def is_freemail_domain(domain_or_email: str) -> bool:
    s = (domain_or_email or "").strip().lower()
    dom = s.split("@", 1)[-1] if "@" in s else s
    dom = re.sub(r"^https?://", "", dom).split("/")[0].split(":")[0]
    if dom.startswith("www."):
        dom = dom[4:]
    return dom in PUBLIC_FREEMAIL_PROVIDERS

DOCUMENTATION_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.ip_network("2001:db8::/32"),    # RFC 3849 IPv6 Documentation
]

RFC_6598_CGNAT_NETS = [
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 CGNAT Shared Address Space
]

PRIVATE_OR_LOCAL_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("169.254.0.0/16"),   # Link-Local
    ipaddress.ip_network("::1/128"),          # IPv6 Loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),        # IPv6 Link-Local
]

_RFC1918_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

# Known canonical centroid fixes for composite/ambiguous names that otherwise fail Nominatim or hit wrong region
KNOWN_CITY_CENTROIDS: dict[str, tuple[float, float, str]] = {
    "gdansk": (54.3520, 18.6466, "Gdańsk, Pomeranian Voivodeship, Poland"),
    "gdańsk": (54.3520, 18.6466, "Gdańsk, Pomeranian Voivodeship, Poland"),
    "tri-city": (54.4416, 18.5601, "Tri-City (Gdańsk–Sopot–Gdynia), Poland"),
    "gdansk / tri-city": (54.3520, 18.6466, "Gdańsk / Tri-City, Pomeranian Voivodeship, Poland"),
    "gdańsk / tri-city": (54.3520, 18.6466, "Gdańsk / Tri-City, Pomeranian Voivodeship, Poland"),
    "warsaw": (52.2297, 21.0122, "Warsaw, Poland"),
    "warsaw, poland": (52.2297, 21.0122, "Warsaw, Poland"),
    "sydney": (-33.8688, 151.2093, "Sydney, Australia"),
    "sydney, australia": (-33.8688, 151.2093, "Sydney, Australia"),
    "tromsø": (69.6492, 18.9553, "Tromsø, Norway"),
    "tromso": (69.6492, 18.9553, "Tromsø, Norway"),
    "tromsø, norway": (69.6492, 18.9553, "Tromsø, Norway"),
    "tromso, norway": (69.6492, 18.9553, "Tromsø, Norway"),
    "zug": (47.1662, 8.5155, "Zug, Switzerland"),
    "zug, switzerland": (47.1662, 8.5155, "Zug, Switzerland"),
}

_VAGUE_REGION_PATTERNS = [
    re.compile(r"^(?:(?:the\s+)?(?:northern|southern|eastern|western|central|northeastern|northwestern|southeastern|southwestern|coastal|inland|rural|remote)\s+(?:part|parts|half|side|area|region|coast|edge)\s+of\s+[a-z\s]{3,}|(?:somewhere\s+in|near\s+the\s+border\s+of|around)\s+[a-z\s]{3,})$", re.I),
    re.compile(r"^(?:northern|southern|eastern|western|central|northeastern|northwestern|southeastern|southwestern|coastal|inland|rural|remote|upstate|near|tropical|polar)\s+(?:poland|europe|germany|france|italy|spain|uk|england|russia|ukraine|america|canada|china|india|asia|africa|region|area|coast|coastline|border|baltic|hemisphere|continent|zone|part)\b", re.I),
    re.compile(r"^(?:coastal city|port city|border town|europe|eastern europe|western europe|central europe|northern europe|western hemisphere|eastern hemisphere|northern hemisphere|southern hemisphere|northern coast|southern coast|eastern coast|western coast|baltic coast|unknown|unspecified)\s*$", re.I),
    # Unqualified generic terrain/scene nouns & vague scene descriptions (prevent e.g. 'harbor' -> 'Harbor, Oregon')
    re.compile(r"^(?:(?:the|a|an|this|that|some|local|nearby|small|large|big|old|new|rocky|sandy|busy|quiet|main|north|south|east|west|coastal|city|town|train|industrial|downtown|suburban)\s+){0,2}(?:harbor|harbour|port|bridge|beach|coast|shore|shoreline|park|city|town|village|station|airport|mountain|mountains|hill|hills|river|lake|bay|sea|ocean|forest|woods|valley|road|street|highway|dock|pier|shipyard|marina|terminal|square|plaza|downtown|waterfront|dockyard|harborfront|countryside|outskirts|seaside|lakeside|riverside)(?:\s+(?:area|district|zone|side|vicinity|front|center|centre))?\s*$", re.I),
]


def inspect_idn_homoglyph(raw_domain: str) -> dict[str, Any]:
    """Run mixed-script, Cyrillic/Greek confusable, and Punycode checks on the raw domain BEFORE ASCII folding."""
    import unicodedata

    raw = re.sub(r"^https?://", "", (raw_domain or "").strip()).split("/")[0].split(":")[0]
    dom = raw.lower()
    if dom.startswith("www."):
        dom = dom[4:]
    if not dom:
        return {"idn_alert": False, "mixed_script": False, "scripts": [], "punycode": "", "unicode": "", "raw_domain": raw_domain}

    non_ascii = [c for c in dom if ord(c) > 127]
    try:
        puny = dom.encode("idna").decode("ascii")
    except Exception:
        puny = dom
    try:
        decoded_uni = dom.encode("ascii", "ignore").decode("idna") if "xn--" in dom else dom
    except Exception:
        decoded_uni = dom
    all_chars = set(dom) | set(decoded_uni)
    scripts = sorted({unicodedata.name(c, "").split()[0] for c in all_chars if ord(c) > 127})
    has_ascii_alpha = any(("a" <= c <= "z") or ("A" <= c <= "Z") for c in decoded_uni)
    mixed_script = bool(scripts) and has_ascii_alpha
    idn_alert = bool(non_ascii) or ("xn--" in dom) or (puny != decoded_uni)
    return {
        "idn_alert": idn_alert,
        "mixed_script": mixed_script,
        "scripts": scripts,
        "punycode": puny,
        "unicode": decoded_uni,
        "raw_domain": dom,
    }


def classify_domain(domain: str) -> dict[str, Any]:
    idn = inspect_idn_homoglyph(domain)
    d = idn["raw_domain"]
    if not d:
        return {"tag": "empty", "allow_live_network": False, "idn_alert": False, "reason": "Empty domain"}
    idn_suffix = (
        f" | IDN_alert=True (MixedScript={idn['mixed_script']}, Scripts={','.join(idn['scripts']) or 'Punycode'}, "
        f"Unicode='{idn['unicode']}', Punycode='{idn['punycode']}')"
        if idn["idn_alert"]
        else ""
    )
    if d == "localhost" or any(d.endswith(sfx) for sfx in SYNTHETIC_DOMAIN_TLDS):
        return {
            "tag": "synthetic_domain",
            "allow_live_network": False,
            "normalized": d,
            "idn_alert": idn["idn_alert"],
            "mixed_script": idn["mixed_script"],
            "scripts": idn["scripts"],
            "punycode": idn["punycode"],
            "unicode": idn["unicode"],
            "reason": f"RFC 2606/6761 synthetic/reserved domain '{d}' — skipped live DNS/WHOIS/Spamhaus/HTTP probes.{idn_suffix}",
        }
    if d in DOCUMENTATION_EXACT_DOMAINS:
        return {
            "tag": "rfc2606_documentation_host",
            "allow_live_network": True,
            "normalized": d,
            "idn_alert": idn["idn_alert"],
            "mixed_script": idn["mixed_script"],
            "scripts": idn["scripts"],
            "punycode": idn["punycode"],
            "unicode": idn["unicode"],
            "reason": f"IANA RFC 2606 documentation domain '{d}'.{idn_suffix}",
        }
    return {
        "tag": "public_domain",
        "allow_live_network": True,
        "normalized": d,
        "idn_alert": idn["idn_alert"],
        "mixed_script": idn["mixed_script"],
        "scripts": idn["scripts"],
        "punycode": idn["punycode"],
        "unicode": idn["unicode"],
        "reason": idn_suffix.lstrip(" | "),
    }


def classify_email(email: str) -> dict[str, Any]:
    em = (email or "").strip().lower()
    dom = em.partition("@")[2]
    dinfo = classify_domain(dom) if dom else {"tag": "malformed", "allow_live_network": False, "reason": "Missing domain"}
    if dinfo["tag"] == "synthetic_domain":
        return {
            "tag": "synthetic_email",
            "allow_live_network": False,
            "normalized": em,
            "reason": f"Email domain '{dom}' is RFC 2606 synthetic_domain — skipped external breach/PGP/registration lookups.",
        }
    if is_freemail_domain(dom):
        return {
            "tag": "provider_default_policy",
            "policy_tag": "provider_default_policy",
            "provider_domain": dom,
            "allow_live_network": True,
            "advisory_only": True,
            "normalized": em,
            "reason": f"Free-mail domain '{dom}' enforces global provider SPF/DMARC defaults (provider_default_policy) — reflects provider infrastructure, not custom operator OPSEC.",
        }
    return {"tag": "public_email", "allow_live_network": True, "normalized": em, "reason": ""}


def classify_ip(ip_str: str) -> dict[str, Any]:
    raw = (ip_str or "").strip()
    try:
        parsed_obj = ipaddress.ip_address(raw)
    except ValueError:
        return {"tag": "invalid_ip", "allow_live_network": False, "normalized": raw, "reason": f"Invalid IP syntax '{raw}'"}

    unwrapped_from = None
    ip_obj = parsed_obj
    if isinstance(parsed_obj, ipaddress.IPv6Address) and parsed_obj.ipv4_mapped is not None:
        ip_obj = parsed_obj.ipv4_mapped
        unwrapped_from = str(parsed_obj)

    unwrap_note = f" (unwrapped IPv4-mapped IPv6 {unwrapped_from} -> {ip_obj})" if unwrapped_from else ""

    for net in DOCUMENTATION_NETS:
        if ip_obj in net:
            return {
                "tag": "documentation_ip",
                "rfc_class": "RFC 5737/3849 Documentation",
                "is_rfc1918_private": False,
                "is_cgnat": False,
                "is_documentation": True,
                "unwrapped_from": unwrapped_from,
                "allow_live_network": False,
                "block_dnsbl": True,
                "block_ptr": True,
                "normalized": str(ip_obj),
                "reason": f"RFC 5737/3849 documentation IP block ({net}){unwrap_note} — blocked live DNSBL/RDAP/PTR queries to prevent false hits.",
            }
    for net in RFC_6598_CGNAT_NETS:
        if ip_obj in net:
            return {
                "tag": "cgnat_ip",
                "rfc_class": "RFC 6598 Shared Address Space (CGNAT)",
                "is_rfc1918_private": False,
                "is_cgnat": True,
                "is_documentation": False,
                "unwrapped_from": unwrapped_from,
                "allow_live_network": False,
                "block_dnsbl": True,
                "block_ptr": True,
                "normalized": str(ip_obj),
                "reason": f"RFC 6598 Carrier-Grade NAT ({net}){unwrap_note} — separated from RFC 1918 private; blocked external attribution/DNSBL probes.",
            }
    for net in PRIVATE_OR_LOCAL_NETS:
        if ip_obj in net:
            is_1918 = any(ip_obj in pnet for pnet in _RFC1918_NETS)
            return {
                "tag": "local_resolver_or_private_ip",
                "rfc_class": "RFC 1918 Private" if is_1918 else "Local / Loopback / Link-Local / ULA",
                "is_rfc1918_private": is_1918,
                "is_cgnat": False,
                "is_documentation": False,
                "unwrapped_from": unwrapped_from,
                "allow_live_network": False,
                "block_dnsbl": True,
                "block_ptr": True,
                "normalized": str(ip_obj),
                "reason": f"{'RFC 1918 private' if is_1918 else 'Local/link-local/ULA'} range ({net}){unwrap_note} — blocked external DNSBL & local sinkhole PTR probes.",
            }
    return {
        "tag": "public_routable_ip",
        "rfc_class": "Public Global Unicast",
        "is_rfc1918_private": False,
        "is_cgnat": False,
        "is_documentation": False,
        "unwrapped_from": unwrapped_from,
        "allow_live_network": True,
        "block_dnsbl": False,
        "block_ptr": False,
        "normalized": str(ip_obj),
        "reason": "",
    }


def classify_location(loc: str) -> dict[str, Any]:
    raw = (loc or "").strip()
    if not raw:
        return {"tag": "empty_location", "allow_geoint": False, "reason": "Empty location"}

    if re.match(r"^\s*-?\d+(?:\.\d+)?\s*[,\s]\s*-?\d+(?:\.\d+)?\s*$", raw):
        return {"tag": "explicit_coordinates", "allow_geoint": True, "normalized": raw, "canonical_centroid": None, "reason": ""}

    m_emb = re.search(r"\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)", raw)
    if m_emb:
        lat, lon = float(m_emb.group(1)), float(m_emb.group(2))
        if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
            clean_lbl = re.sub(r"\s*\([^)]+\)", "", raw).strip() or raw
            return {"tag": "explicit_coordinates", "allow_geoint": True, "normalized": clean_lbl, "canonical_centroid": (lat, lon, clean_lbl), "reason": ""}

    for pat in _VAGUE_REGION_PATTERNS:
        if pat.search(raw):
            return {
                "tag": "vague_region",
                "allow_geoint": False,
                "normalized": raw,
                "canonical_centroid": None,
                "reason": f"Vague directional/regional descriptor '{raw}' rejected from Nominatim/weather/elevation/solar modules.",
            }

    low = raw.lower()
    if low in KNOWN_CITY_CENTROIDS:
        lat, lon, disp = KNOWN_CITY_CENTROIDS[low]
        return {
            "tag": "named_municipality",
            "allow_geoint": True,
            "normalized": disp,
            "canonical_centroid": (lat, lon, disp),
            "reason": "",
        }

    # Normalize slash/pipe composite strings e.g. "City / Metro" -> primary city
    primary = raw.split("/")[0].strip() if "/" in raw else raw
    if primary.lower() in KNOWN_CITY_CENTROIDS:
        lat, lon, disp = KNOWN_CITY_CENTROIDS[primary.lower()]
        return {
            "tag": "named_municipality",
            "allow_geoint": True,
            "normalized": disp,
            "canonical_centroid": (lat, lon, disp),
            "reason": "",
        }

    return {"tag": "named_municipality", "allow_geoint": True, "normalized": primary, "canonical_centroid": None, "reason": ""}


_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_KNOWN_IANA_TZ: dict[str, str] = {
    "gdansk": "Europe/Warsaw",
    "gdańsk": "Europe/Warsaw",
    "tri-city": "Europe/Warsaw",
    "gdansk / tri-city": "Europe/Warsaw",
    "warsaw": "Europe/Warsaw",
    "krakow": "Europe/Warsaw",
    "poland": "Europe/Warsaw",
    "berlin": "Europe/Berlin",
    "germany": "Europe/Berlin",
    "london": "Europe/London",
    "paris": "Europe/Paris",
    "new york": "America/New_York",
    "los angeles": "America/Los_Angeles",
    "tokyo": "Asia/Tokyo",
    "sydney": "Australia/Sydney",
    "sydney, australia": "Australia/Sydney",
    "tromso": "Europe/Oslo",
    "tromsø": "Europe/Oslo",
    "tromsø, norway": "Europe/Oslo",
    "tromso, norway": "Europe/Oslo",
    "oslo": "Europe/Oslo",
    "norway": "Europe/Oslo",
    "zug": "Europe/Zurich",
    "zurich": "Europe/Zurich",
    "switzerland": "Europe/Zurich",
}


def _decode_base58(s: str) -> bytes | None:
    if not s or any(c not in _BASE58_ALPHABET for c in s):
        return None
    n = 0
    for c in s:
        n = n * 58 + _BASE58_ALPHABET.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    pad = len(s) - len(s.lstrip("1"))
    return (b"\x00" * pad) + raw


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def is_valid_btc_address(addr: str) -> bool:
    """Validate Bitcoin P2PKH/P2SH (Base58Check SHA256d) or SegWit Bech32/Bech32m (BIP173/BIP350)."""
    w = (addr or "").strip()
    if w.startswith(("1", "3")):
        raw = _decode_base58(w)
        if not raw or len(raw) != 25 or raw[0] not in (0x00, 0x05):
            return False
        chk = hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4]
        return raw[-4:] == chk
    wl = w.lower()
    if wl.startswith("bc1") and 42 <= len(wl) <= 62 and "1" in wl:
        hrp, _, data_part = wl.partition("1")
        if hrp != "bc" or len(data_part) < 7 or any(c not in _BECH32_CHARSET for c in data_part):
            return False
        vals = [_BECH32_CHARSET.index(c) for c in data_part]
        hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
        pm = _bech32_polymod(hrp_exp + vals)
        ver = vals[0]
        if ver == 0 and pm == 1 and len(data_part) in (39, 59):
            return True
        if ver == 1 and pm == 0x2BC830A3 and len(data_part) == 59:
            return True
    return False


def is_valid_evm_address(addr: str) -> bool:
    return bool(re.match(r"^0x[a-fA-F0-9]{40}$", (addr or "").strip()))


def is_valid_sol_address(addr: str) -> bool:
    """Validate Solana Base58 pubkeys (32-44 chars, including System Program '1'*32) while excluding BTC/EVM/Tron."""
    w = (addr or "").strip()
    if not re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", w):
        return False
    if w.startswith(("0x", "bc1")) or is_valid_btc_address(w) or is_valid_evm_address(w):
        return False
    raw = _decode_base58(w)
    if raw is None:
        return False
    if w.startswith("T") and len(raw) == 25:
        return False
    if len(raw) == 32 or w == ("1" * 32):
        return True
    return (36 <= len(w) <= 44) or (32 <= len(w) <= 44 and not w.startswith(("1", "3")))


def classify_crypto_wallet(addr: str) -> str:
    w = (addr or "").strip()
    if is_valid_btc_address(w):
        return "btc"
    if is_valid_evm_address(w):
        return "evm"
    if is_valid_sol_address(w):
        return "sol"
    if re.match(r"^T[1-9A-HJ-NP-Za-km-z]{33}$", w) and _decode_base58(w) and len(_decode_base58(w) or b"") == 25:
        return "tron"
    return "malformed_or_unsupported"


def resolve_iana_timezone(tz_or_loc: str) -> str | None:
    s = (tz_or_loc or "").strip()
    if not s:
        return None
    if "/" in s and " " not in s:
        try:
            ZoneInfo(s)
            return s
        except Exception:
            pass
    low = s.lower()
    if low in _KNOWN_IANA_TZ:
        return _KNOWN_IANA_TZ[low]
    for k, iana in _KNOWN_IANA_TZ.items():
        if k in low:
            return iana
    return None


def validate_local_datetime_dst(date_str: str, time_str: str, tz_or_loc: str) -> dict[str, Any]:
    """Validate whether a local date+time in an IANA timezone hits a spring-forward gap or fall-back fold."""
    iana = resolve_iana_timezone(tz_or_loc)
    m_d = re.match(r"^\s*(\d{4})-(\d{1,2})-(\d{1,2})\s*$", (date_str or "").strip())
    m_t = re.match(r"^\s*(\d{1,2}):(\d{2})(?::(\d{2}))?\s*$", (time_str or "").strip())
    if not iana or not m_d or not m_t:
        return {"checked": False, "status": "unchecked", "valid": True, "ambiguous": False, "iana": iana or "", "reason": ""}
    try:
        zi = ZoneInfo(iana)
        naive = datetime(int(m_d.group(1)), int(m_d.group(2)), int(m_d.group(3)), int(m_t.group(1)), int(m_t.group(2)), int(m_t.group(3) or 0))
    except Exception:
        return {"checked": False, "status": "invalid_calendar", "valid": False, "ambiguous": False, "iana": iana, "reason": "Calendar date/time out of range."}

    dt0 = naive.replace(tzinfo=zi, fold=0)
    dt1 = naive.replace(tzinfo=zi, fold=1)
    u0 = dt0.astimezone(timezone.utc)
    u1 = dt1.astimezone(timezone.utc)
    back0 = u0.astimezone(zi)
    # Non-existent local time (spring-forward gap): round-trip fails to reproduce wall clock time
    if (back0.year, back0.month, back0.day, back0.hour, back0.minute) != (naive.year, naive.month, naive.day, naive.hour, naive.minute):
        return {
            "checked": True,
            "status": "dst_gap_nonexistent",
            "valid": False,
            "ambiguous": False,
            "iana": iana,
            "reason": f"Non-existent spring-forward DST gap: {naive:%Y-%m-%d %H:%M} does not exist in {iana} (clocks skipped forward).",
        }
    # Ambiguous local time (fall-back fold): fold=0 and fold=1 map to different UTC instants
    if u0 != u1:
        return {
            "checked": True,
            "status": "dst_fold_ambiguous",
            "valid": True,
            "ambiguous": True,
            "iana": iana,
            "reason": f"Ambiguous fall-back DST fold: {naive:%Y-%m-%d %H:%M} occurred twice in {iana} (1-hour ambiguity).",
        }
    return {"checked": True, "status": "valid", "valid": True, "ambiguous": False, "iana": iana, "utc": u0.isoformat(), "reason": ""}


def evaluate_preflight(known_information: dict[str, Any], observation_tuples: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Classify all extracted entities prior to planning/execution and produce audit tags."""
    ki = known_information.get("known_information") if isinstance(known_information.get("known_information"), dict) else (known_information or {})
    entity_tags: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {
        "synthetic_domain": 0,
        "synthetic_email": 0,
        "documentation_ip": 0,
        "cgnat_ip": 0,
        "local_resolver_or_private_ip": 0,
        "vague_region": 0,
        "idn_homoglyph_alert": 0,
        "provider_default_policy": 0,
        "baseline_control": 0,
        "dst_anomaly": 0,
        "allow_live": 0,
        "suppressed_live": 0,
    }
    flagged_items: list[dict[str, Any]] = []
    idn_alerts: list[dict[str, Any]] = []
    baseline_controls: list[dict[str, str]] = []

    def _rec(etype: str, val: str, info: dict[str, Any], item_dict: dict[str, Any] | None = None) -> None:
        key = f"{etype}:{val.strip().lower()}"
        entity_tags[key] = info
        tag = info.get("tag", "")
        if tag in counts:
            counts[tag] += 1
        allowed = info.get("allow_live_network", info.get("allow_geoint", True))
        if allowed:
            counts["allow_live"] += 1
            if info.get("advisory_only") and tag:
                if item_dict is not None and tag == "provider_default_policy":
                    item_dict["policy_tag"] = "provider_default_policy"
                flagged_items.append({"entity_type": etype, "value": val, "tag": tag, "advisory_only": True, "reason": info.get("reason", "")})
        else:
            counts["suppressed_live"] += 1
            entry: dict[str, Any] = {"entity_type": etype, "value": val, "tag": tag, "reason": info.get("reason", "")}
            if etype == "domain" and info.get("idn_alert"):
                entry["idn_alert"] = True
                entry["idn_tag"] = "idn_homoglyph_alert"
                entry["unicode"] = info.get("unicode", val)
                entry["punycode"] = info.get("punycode", val)
            flagged_items.append(entry)

        if etype == "domain" and info.get("idn_alert"):
            counts["idn_homoglyph_alert"] += 1
            if item_dict is not None:
                item_dict["idn_alert"] = True
                if info.get("unicode"):
                    item_dict["unicode_decoded"] = info["unicode"]
            idn_rec = {
                "entity_type": "domain",
                "value": val,
                "tag": "idn_homoglyph_alert",
                "idn_alert": True,
                "advisory_only": True,
                "unicode": info.get("unicode", val),
                "punycode": info.get("punycode", val),
                "reason": (
                    f"IDN_alert=True | MixedScript={info.get('mixed_script', False)} | "
                    f"Scripts={','.join(info.get('scripts') or ['Punycode'])} | "
                    f"Unicode={info.get('unicode', val)} | Punycode={info.get('punycode', val)}"
                ),
            }
            idn_alerts.append(idn_rec)
            if allowed:
                flagged_items.append(idn_rec)

        if is_baseline_control(etype, val):
            if item_dict is not None:
                item_dict["role"] = "baseline_control"
            counts["baseline_control"] += 1
            b_rec = {
                "entity_type": etype,
                "value": val,
                "role": "baseline_control",
                "tag": "baseline_control",
                "reason": "Well-known test handle / public resolver baseline control — connectivity verifiable; excluded from target attribution, stealer-log pivoting & risk scoring.",
            }
            baseline_controls.append(b_rec)
            flagged_items.append(b_rec)

    for it in ki.get("domains") or []:
        _rec("domain", str(it.get("value", "")), classify_domain(str(it.get("value", ""))), it)
    for it in ki.get("emails") or []:
        _rec("email", str(it.get("value", "")), classify_email(str(it.get("value", ""))), it)
    for it in ki.get("ips") or []:
        _rec("ip", str(it.get("value", "")), classify_ip(str(it.get("value", ""))), it)
    for it in ki.get("usernames") or []:
        _rec("username", str(it.get("value", "")), {"tag": "username", "allow_live_network": True, "reason": ""}, it)
    for it in ki.get("social_handles") or []:
        _rec("social_handle", str(it.get("value", "")), {"tag": "social_handle", "allow_live_network": True, "reason": ""}, it)
    for it in ki.get("locations") or []:
        _rec("location", str(it.get("value", "")), classify_location(str(it.get("value", ""))), it)
    for it in ki.get("wallets") or []:
        wv = str(it.get("value", ""))
        chain = classify_crypto_wallet(wv)
        if chain == "malformed_or_unsupported":
            _rec("wallet", wv, {"tag": "malformed_wallet", "allow_live_network": False, "reason": f"Malformed or unsupported wallet format '{wv}' — blocked RPC calls."}, it)

    for ot in observation_tuples or []:
        loc = str(ot.get("location_claim") or "").strip()
        if loc and f"location:{loc.lower()}" not in entity_tags:
            _rec("location", loc, classify_location(loc))
        tz_hint = str(ot.get("iana_timezone") or ot.get("timezone") or ot.get("location_claim") or "").strip()
        dst_chk = validate_local_datetime_dst(str(ot.get("date") or ""), str(ot.get("local_time") or ""), tz_hint)
        if dst_chk.get("checked") and dst_chk.get("status") in ("dst_gap_nonexistent", "dst_fold_ambiguous"):
            ot["dst_status"] = dst_chk["status"]
            ot["dst_reason"] = dst_chk["reason"]
            counts["dst_anomaly"] += 1
            flagged_items.append({
                "entity_type": "observation_tuple",
                "value": f"{ot.get('date')} {ot.get('local_time')} ({dst_chk.get('iana')})",
                "tag": dst_chk["status"],
                "reason": dst_chk["reason"],
            })

    return {
        "entity_tags": entity_tags,
        "counts": counts,
        "flagged": flagged_items,
        "idn_alerts": idn_alerts,
        "baseline_controls": baseline_controls,
    }


_BASELINE_SKIPPED_TOOLS = {
    "hudsonrock_cavalier", "h8mail", "holehe", "zehef", "zehef_cli", "ghunt", "ghunt_cli",
    "socialscan", "tor_onionoo", "tor_bulk_exit_check", "feodo_botnet_c2",
    "cinsscore_ci_badguys", "blocklist_de_check", "spamhaus_dnsbl",
}


def check_tool_entity_preflight(tool_id: str, tool_type: str, entity_type: str, entity_value: str) -> tuple[bool, str, str]:
    """Return (allowed, guardrail_tag, skip_reason) before dispatching a tool against an entity."""
    if tool_type == "url":
        return True, "", ""

    if is_baseline_control(entity_type, entity_value) and tool_id in _BASELINE_SKIPPED_TOOLS:
        return False, "baseline_control", f"'{entity_value}' has role=baseline_control — skipped stealer-log/risk/blocklist pivoting."

    # Crypto strict address format & checksum gating (rejects malformed addresses with zero RPCs)
    if entity_type == "wallet":
        chain = classify_crypto_wallet(entity_value)
        if chain == "malformed_or_unsupported" and tool_id != "wallet_chain_classifier":
            return False, "malformed_wallet", f"Malformed or invalid checksum crypto address '{entity_value}' — rejected before RPC dispatch."
        if tool_id == "solana_rpc_wallet" and chain != "sol":
            return False, "chain_format_mismatch", f"Skipped Solana RPC on non-Solana address '{entity_value}' (detected={chain})."
        if tool_id in ("blockchain_info_btc", "blockcypher_btc_api") and chain != "btc":
            return False, "chain_format_mismatch", f"Skipped Bitcoin explorer API on non-BTC address '{entity_value}' (detected={chain})."
        if tool_id == "evm_eip55_checksum" and chain != "evm":
            return False, "chain_format_mismatch", f"Skipped EVM validator on non-EVM address '{entity_value}' (detected={chain})."

    # Purely offline math runs cleanly on documentation/private IPs too (explicitly tagged RFC 5737 vs RFC 1918)
    if tool_id in ("ip_cidr_subnet_calc", "wallet_chain_classifier", "evm_eip55_checksum", "name_transliteration_variants", "name_nickname_expander", "company_legal_form_classifier", "phone_itu_dialplan_decoder", "phone_permutations_dork", "libphonenumber_carrier", "phoneinfoga", "username_anarchy", "date_epoch_window_converter", "domain_idn_homoglyph_detector", "domain_typosquat_generator", "seasonal_daylight_verifier"):
        return True, "", ""

    if entity_type == "domain":
        info = classify_domain(entity_value)
        if not info["allow_live_network"]:
            return False, info["tag"], info["reason"]
    elif entity_type == "email":
        info = classify_email(entity_value)
        if not info["allow_live_network"]:
            return False, info["tag"], info["reason"]
    elif entity_type == "ip":
        info = classify_ip(entity_value)
        if not info["allow_live_network"]:
            return False, info["tag"], info["reason"]
    elif entity_type == "location":
        info = classify_location(entity_value)
        if not info["allow_geoint"]:
            return False, info["tag"], info["reason"]

    return True, "", ""


_LOOKUP_ACTION_KWS = (
    "wayback", "web.archive.org", "cdx", "common crawl", "commoncrawl",
    "whois", "rdap", "live dns", "dns lookup", "dns query", "dnsx",
    "zone file", "zone-file", "zonefile", "axfr", "subfinder", "amass",
    "certificate transparency", "ct log", "crt.sh",
)
_SYNTHETIC_HOST_RE = re.compile(r"\b[a-z0-9._-]+\.(?:example|test|invalid|localhost)\b", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_MAPPED_RE = re.compile(r"::ffff:[0-9a-f.:]+", re.I)


def text_contains_blocked_synthetic_lookup(text: str, extra_blocked_vals: set[str] | None = None) -> bool:
    """Return True if a recommended next step proposes Wayback/CDX/zone-file/WHOIS/DNS/CT on a synthetic/doc/private/CGNAT target."""
    low = (text or "").lower()
    if not any(kw in low for kw in _LOOKUP_ACTION_KWS):
        return False
    if extra_blocked_vals and any(bv and bv in low for bv in extra_blocked_vals):
        return True
    if _SYNTHETIC_HOST_RE.search(low):
        return True
    for ip_str in _IPV4_RE.findall(low) + _IPV6_MAPPED_RE.findall(low):
        if classify_ip(ip_str).get("tag") in ("documentation_ip", "local_resolver_or_private_ip", "cgnat_ip"):
            return True
    return False
