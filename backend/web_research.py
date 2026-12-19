"""Lightweight zero-key Web Research Fetcher (DuckDuckGo HTML / Instant / SearXNG / Wikipedia / Wikidata + page text extraction)."""

from __future__ import annotations

import concurrent.futures
import html
import json
import re
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

from bs4 import BeautifulSoup

from .preflight import classify_domain, classify_location
from .tool_runners_common import cached_http_get


def _clean_text(s: str, limit: int = 380) -> str:
    txt = re.sub(r"\s+", " ", html.unescape(s or "")).strip()
    return txt[:limit] + ("..." if len(txt) > limit else "")


def _unwrap_ddg_href(href: str) -> str:
    if not href:
        return ""
    if href.startswith("//"):
        href = "https:" + href
    parsed = urlparse(href)
    if "duckduckgo.com" in parsed.netloc and "/l/" in parsed.path:
        qs = parse_qs(parsed.query)
        uddg = qs.get("uddg")
        if uddg:
            return unquote(uddg[0])
    return href


def _fetch_ddg_html(query: str) -> list[dict[str, str]]:
    url = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"
    code, body, _ = cached_http_get(
        url,
        timeout=7.0,
        headers={"Accept": "text/html", "Accept-Language": "en-US,en;q=0.9"},
    )
    if code != 200 or not body:
        return []
    soup = BeautifulSoup(body, "html.parser")
    results: list[dict[str, str]] = []
    for box in soup.select(".result, .web-result"):
        a = box.select_one("a.result__a") or box.select_one("h2 a")
        if not a:
            continue
        href = _unwrap_ddg_href(a.get("href", ""))
        title = _clean_text(a.get_text(" ", strip=True), 160)
        snip_el = box.select_one(".result__snippet") or box.select_one(".result__extras")
        snippet = _clean_text(snip_el.get_text(" ", strip=True) if snip_el else "", 320)
        if title and href.startswith("http"):
            results.append({"source": "DuckDuckGo", "title": title, "url": href, "snippet": snippet})
        if len(results) >= 5:
            break
    return results


def _fetch_ddg_instant(query: str) -> list[dict[str, str]]:
    url = f"https://api.duckduckgo.com/?q={quote_plus(query)}&format=json&no_html=1&skip_disambig=1"
    code, body, _ = cached_http_get(url, timeout=6.0)
    if code != 200 or not body:
        return []
    try:
        data = json.loads(body)
    except Exception:
        return []
    out: list[dict[str, str]] = []
    abs_txt = _clean_text(str(data.get("AbstractText") or ""), 380)
    abs_url = str(data.get("AbstractURL") or "").strip()
    if abs_txt:
        out.append({
            "source": f"DuckDuckGo ({data.get('AbstractSource') or 'Instant'})",
            "title": str(data.get("Heading") or query),
            "url": abs_url or "https://duckduckgo.com/",
            "snippet": abs_txt,
        })
    for rel in (data.get("RelatedTopics") or [])[:3]:
        if isinstance(rel, dict) and rel.get("Text"):
            out.append({
                "source": "DuckDuckGo Related",
                "title": _clean_text(str(rel["Text"]), 100),
                "url": str(rel.get("FirstURL") or ""),
                "snippet": _clean_text(str(rel["Text"]), 260),
            })
    return out


def _fetch_searxng(query: str) -> list[dict[str, str]]:
    for base in ("https://searx.be/search", "https://search.ononoki.org/search"):
        url = f"{base}?q={quote_plus(query)}&format=json&categories=general"
        code, body, _ = cached_http_get(url, timeout=5.0, headers={"Accept": "application/json"})
        if code != 200 or not body:
            continue
        try:
            data = json.loads(body)
        except Exception:
            continue
        rows = data.get("results") or []
        out = []
        for r in rows[:4]:
            if r.get("url") and r.get("title"):
                out.append({
                    "source": "SearXNG",
                    "title": _clean_text(str(r["title"]), 160),
                    "url": str(r["url"]),
                    "snippet": _clean_text(str(r.get("content") or ""), 320),
                })
        if out:
            return out
    return []


def _fetch_wikipedia_with_extracts(query: str) -> list[dict[str, str]]:
    s_url = f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={quote_plus(query)}&format=json&srlimit=3"
    code, body, _ = cached_http_get(s_url, timeout=6.0)
    if code != 200 or not body:
        return []
    try:
        rows = ((json.loads(body).get("query") or {}).get("search") or [])[:3]
    except Exception:
        return []
    if not rows:
        return []
    titles = "|".join(r["title"] for r in rows if r.get("title"))
    ex_url = f"https://en.wikipedia.org/w/api.php?action=query&prop=extracts&exintro=1&explaintext=1&titles={quote_plus(titles)}&format=json"
    ex_map: dict[str, str] = {}
    ex_code, ex_body, _ = cached_http_get(ex_url, timeout=6.0)
    if ex_code == 200 and ex_body:
        try:
            pages = (json.loads(ex_body).get("query") or {}).get("pages") or {}
            for pg in pages.values():
                if pg.get("title") and pg.get("extract"):
                    ex_map[pg["title"]] = _clean_text(pg["extract"], 420)
        except Exception:
            pass

    out: list[dict[str, str]] = []
    for r in rows:
        title = str(r.get("title") or "")
        snip = ex_map.get(title) or _clean_text(re.sub(r"<[^>]+>", "", str(r.get("snippet") or "")), 320)
        out.append({
            "source": "Wikipedia",
            "title": title,
            "url": f"https://en.wikipedia.org/wiki/{quote_plus(title.replace(' ', '_'))}",
            "snippet": snip,
        })
    return out


def _fetch_wikidata_entities(query: str) -> list[dict[str, str]]:
    url = f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={quote_plus(query)}&language=en&format=json&limit=4"
    code, body, _ = cached_http_get(url, timeout=6.0)
    if code != 200 or not body:
        return []
    try:
        rows = (json.loads(body).get("search") or [])[:4]
    except Exception:
        return []
    return [
        {
            "source": "Wikidata",
            "title": f"{x.get('id')} — {x.get('label', '')}",
            "url": str(x.get("concepturi") or f"https://www.wikidata.org/wiki/{x.get('id')}"),
            "snippet": _clean_text(str(x.get("description") or ""), 240),
        }
        for x in rows
        if x.get("id")
    ]


def _extract_page_excerpt(url: str) -> str:
    """Fetch readable body text from a high-signal public page (skipping synthetic hosts & heavy scripts)."""
    try:
        parsed = urlparse(url)
        host = parsed.netloc.lower().split(":")[0]
        if not host or not classify_domain(host).get("allow_live_network"):
            return ""
        if any(blk in host for blk in ("facebook.com", "instagram.com", "linkedin.com", "tiktok.com", "x.com", "twitter.com")):
            return ""
    except Exception:
        return ""
    code, body, hdrs = cached_http_get(url, timeout=5.5, headers={"Accept": "text/html"})
    if code != 200 or not body:
        return ""
    ctype = (hdrs.get("content-type") or "").lower()
    if ctype and "html" not in ctype and "text" not in ctype:
        return ""
    soup = BeautifulSoup(body[:250000], "html.parser")
    for tag in soup(["script", "style", "noscript", "nav", "footer", "header", "aside", "svg"]):
        tag.decompose()
    paras = [
        _clean_text(p.get_text(" ", strip=True), 260)
        for p in soup.select("article p, main p, p")
    ]
    good = [p for p in paras if len(p) >= 60]
    if good:
        return _clean_text(" ".join(good[:2]), 420)
    return _clean_text(soup.get_text(" ", strip=True), 360)


def run_web_research(query: str, entity_type: str = "other", **_: Any) -> dict[str, Any]:
    """Fetch free public search results + text extracts across DDG, SearXNG, Wikipedia, and Wikidata."""
    q = (query or "").strip()
    if not q or len(q) < 2:
        return {"status": "skipped", "raw_output": "Empty web research query.", "findings": []}

    # Enforce Geographic Specificity Gate on locations so vague nouns ('Port', 'Harbor') never pollute results
    if entity_type == "location":
        loc_info = classify_location(q)
        if not loc_info.get("allow_geoint"):
            return {"status": "skipped", "raw_output": f"Blocked vague location '{q}': {loc_info.get('reason')}", "findings": []}
        q = str(loc_info.get("normalized") or q)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_ddg = pool.submit(_fetch_ddg_html, q)
        f_inst = pool.submit(_fetch_ddg_instant, q)
        f_wiki = pool.submit(_fetch_wikipedia_with_extracts, q)
        f_wd = pool.submit(_fetch_wikidata_entities, q)
        ddg_hits = f_ddg.result()
        inst_hits = f_inst.result()
        wiki_hits = f_wiki.result()
        wd_hits = f_wd.result()

    searx_hits = _fetch_searxng(q) if not ddg_hits else []

    combined: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for item in [*inst_hits, *wiki_hits, *ddg_hits, *searx_hits, *wd_hits]:
        u = item.get("url", "").strip()
        uk = u.lower()
        if uk and uk in seen_urls:
            continue
        if uk:
            seen_urls.add(uk)
        combined.append(item)

    if not combined:
        return {
            "status": "success",
            "raw_output": f"No live public web-research results returned for '{q}'.",
            "findings": [],
        }

    # Fetch concise page excerpt for top 2 non-encyclopedia organic hits to directly answer research prompts
    page_targets = [x for x in [*ddg_hits, *searx_hits] if "wikipedia.org" not in x.get("url", "")][:2]
    if page_targets:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            excerpts = list(pool.map(lambda x: _extract_page_excerpt(x["url"]), page_targets))
        for item, exc_txt in zip(page_targets, excerpts):
            if exc_txt and len(exc_txt) > len(item.get("snippet", "")):
                item["page_excerpt"] = exc_txt

    findings: list[dict[str, Any]] = []
    summary_parts: list[str] = []
    for idx, hit in enumerate(combined[:7]):
        src = hit["source"]
        title = hit["title"]
        url = hit["url"]
        body_txt = hit.get("page_excerpt") or hit.get("snippet") or title
        ftype = "wikipedia_article" if src == "Wikipedia" else ("wikidata_entity" if src == "Wikidata" else ("web_page_excerpt" if hit.get("page_excerpt") else "web_research_answer"))
        val = f"[{src}] {title} — {body_txt}" + (f" ({url})" if url else "")
        findings.append({
            "finding_type": ftype,
            "finding_value": val[:420],
            "confidence": 0.86 if idx == 0 else 0.78,
            "details": url or src,
        })
        summary_parts.append(val[:220])

    return {
        "status": "success",
        "raw_output": "\n".join(summary_parts),
        "findings": findings,
    }
