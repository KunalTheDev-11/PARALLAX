# Changelog

All notable changes to **PARALLAX** are documented in this file.

## [2.0.0] — 2026-12-19

### Added
- **20,416 Unique Free Markdown Tools (`23,329` raw rows, `20,454` integrated runners, `PASS=20454 | FAIL=0`):**
  - Wave 1 expansion: `OSINT Framework (MIT)`, `Cipher387`, non-NSFW `WhatsMyName`/`Sherlock`/`Maigret` sites, `IANA RDAP`, `OpenSanctions`, `DataPortals.org`, and OSINT no-key `public-apis`.
  - Wave 2 expansion: `awesome-forensics`, `awesome-pcaptools`, `stego-toolkit`, `awesome-malware-analysis`, `reverse-engineering`, `android-security-awesome`, `awesome-ctf`, `Awesome-Geospatial`, `awesome-gis`, `MISP` default OSINT feeds, `awesome-web-archiving`, `awesome-network-analysis`, `awesome-cybersecurity-blueteam`, `awesome-threat-detection`, `awesome-incident-response`, `awesome-security`, `awesome-bugbounty-tools`, `awesome-web-security`, `awesome-pentest`, `Awesome-Hacking-Resources`, `awesome-cloud-security`, `awesome-devsecops`, `awesome-appsec`, `awesome-blockchain`, `DeFi-Developer-Road-Map`, `awesome-cryptography`, `awesome-public-datasets`, `awesome-cli-apps`, `the-book-of-secret-knowledge`, filtered `awesome-selfhosted`, plus local `Investigo`, `Blackbird` email, and `Linkook` datasets.
  - Completed IntelTechniques Categories `#1–#25` inside `TOOL_LIST_INTEL_TECHNIQUES.md`.
- **25 New Live Keyless Python Probes (`222` total `python_live`):** DoH (`Cloudflare`/`Google`/`Quad9`), `robots.txt`, RFC 9116 `security.txt`, `sitemap.xml`, favicon `mmh3` hash, 6-check HTTP security headers, Tor Onionoo, Semantic Scholar, arXiv, RDAP bootstrap, NuGet/Crates/PyPI search, Blockscout Base/Optimism/Polygon/Arbitrum, Mempool.space BTC, Open-Meteo DEM elevation, Wikipedia Geosearch, Sunrise-Sunset, Wikimedia Commons, GitHub public events, and IETF Datatracker.
- **PARALLAX v2.0 UI Redesign (`Obsidian Dark` & `Archival Daylight`):**
  - SVG icon rail, top telemetry deck (`AI Ready`, `20,454 Ready`, `OpenCL ON`, `Search Ctrl+K`), calm `"Connecting..."` bootstrap state, and `/` global search shortcut.
  - Step 1 split grid with live client-side Pre-Intake Signal Radar (fixed `@email` exclusion), `Meridian Benchmark` preset, Image Forensics Deck, and lock/unlock Authorization Gate.
  - Step 3 high-speed 100-row paginated Tool Matrix (`O(1)` Map lookup, debounced search, `×` clear, direct Page Jump).
  - Step 4 4-stage Audit Funnel flow + dual `ATTR`/`EXEC` confidence bars.
  - Step 5 Split Report Studio with **embedded `Live Entity Graph` iframe**, Markdown tables/fences, side-by-side **Chat with Gemini** (`Copy`, `Enter` to send, auto-scroll, clean hash/path wrapping).
  - Live data-driven `Tool Vault` distribution bar + `Grid`/`Table` toggle, `Query Forge` sample fill, searchable `Case Dossiers`, and `Core & AI` **24-source breakdown bars**.
- **Publish & Open-Core Readiness:** `pyproject.toml`, `docker-compose.yml`, `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `ETHICS.md`, `MONETIZATION.md`, GitHub Actions CI + secret-leak guard, and issue/PR templates.

### Fixed
- Removed hardcoded Gemini API key string from `tests/test_parallax_ui_api.py` (now reads dynamically from active config).
- Fixed `HOME`/`XDG_DATA_HOME` fallback inside `backend/tool_runners_common.py` so CLI sandboxes never create stray `None/` directories.
- Fixed `toutatis>=1.31` constraint to `toutatis>=1.24` in `requirements.txt` and added `tzdata`, `psutil`, `numpy`, `scipy`, `pandas`, `networkx`, `cryptography`, `openpyxl`, and `requests`.
- Made standalone `graph.html` headers wrap responsively inside narrow split-view iframes.
- Hardened `run_live_ripe_whois` with retries and RDAP.org fallback.
- Fixed `#btn-show-all-tools` reference bug, Light Mode checkmark contrast, and long hash wrapping inside Chat bubbles.
