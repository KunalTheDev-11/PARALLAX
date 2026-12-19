# PARALLAX v2.0

**Zero-cost, local-first, AI-assisted OSINT investigation workbench & tactical command center.**

> *"Give it what you know in plain English (plus evidence images). PARALLAX structures your leads, checks them against 20,454 verified free tools & runners across 3 Markdown catalogues, enforces physical/network/IDN guardrails, scores confidence two ways, exports an interactive graph + report, and lets you interrogate the case side-by-side in Chat with Gemini."*

---

## What's New in v2.0

- **20,416 Unique Free Markdown Tools (`23,329` raw rows, `2,909` duplicates merged, `0` loader errors):** Unified across 24 open sources (`whatsmyname-maigret`, `local-repo-sites` from Investigo/Blackbird/Linkook, `osint-framework`, `cipher387`, `awesome-cti-dfir`, `awesome-geospatial`, `awesome-forensics`, `awesome-blockchain`, `awesome-web-arch`, `awesome-public-datasets`, `awesome-cli-selfhosted`, `misp-feeds`, `iana-rdap`, `opensanctions`, `dataportals-apis`, `osintshifu`, `awesome-osint-arsenal`, `jivoi`, `awelist`, `curated-modern`, `astrosp`, `bellingcat`, `inteltechniques` Categories `#1–#25`, and `core`).
- **20,454 Integrated Runners (`PASS=20454 | FAIL=0`):**
  - **`222` live keyless Python APIs/protocols** (including DoH via Cloudflare/Google/Quad9, `robots.txt`, RFC 9116 `security.txt`, `sitemap.xml`, favicon `mmh3` hash, 6-check HTTP security headers, Tor Onionoo, Semantic Scholar, arXiv, CrossRef, OpenAlex, RDAP bootstrap, NuGet/Crates/PyPI/npm, Blockscout Base/Optimism/Polygon/Arbitrum, Mempool.space BTC, Open-Meteo DEM elevation, Wikipedia Geosearch, Sunrise-Sunset, Wikimedia Commons, GitHub events, IETF Datatracker).
  - **`122` installed CLI runners** (`129 / 129` doctor binaries verified across `.venv/Scripts`, `bin/`, `bin/go/`, `bin/shims/`, `tool_envs/`, and `tools_repos/`).
  - **`20,110` free URL/dork/registry pivots**.
- **PARALLAX v2.0 Obsidian Command Deck & Archival Daylight UI:**
  - Glowing SVG icon rail, live top telemetry (`AI Ready`, `20,454 Ready`, `OpenCL ON`, `Search Ctrl+K`, Light/Dark toggle), and calm `"Connecting..."` bootstrap state.
  - **Step 1 Split Intake:** Live client-side **Pre-Intake Signal Radar** (accurate `@email`-excluded handle counter), `Meridian Benchmark` preset, drag-and-drop/paste **Image Forensics Deck**, Scan Profile selector, and lock/unlock Authorized-Use Gate.
  - **Step 2 Entity Board:** Color-coded bento grid, isolated **Baseline Controls Vault**, Observation Tuple timeline cards, and Pre-Flight Guardrails.
  - **Step 3 Tool Matrix:** High-speed **100-row paginated runner** (`O(1)` Map lookup, `205` pages), debounced search with `×` clear, `/` shortcut, and direct **Page Jump**.
  - **Step 4 Audit & Triage:** Visual 4-stage conversion funnel (`Registry → Eligible → Executed → Distinct Signals`), cross-entity cluster cards, and dual `ATTR` / `EXEC` confidence micro-bars.
  - **Step 5 Split Report Studio:** Side-by-side (or stacked) **Rendered Dossier** / **Embedded `Live Entity Graph` iframe** / Raw Markdown / JSON alongside **Chat with Gemini** (with `Copy`, `Enter` to send, auto-scroll, and clean wrapping for SHA-256 hashes/paths).
  - **02 Tool Vault:** Live data-driven **6-segment Source Distribution Bar** from `/api/tools/summary`, all 25 source filter options, `Grid` / `Table` toggle, `Reset Filters`, and direct **Page Jump**.
  - **03 Query Forge, 04 Case Dossiers & 05 Core & AI:** Quick Launchpad sample fill, searchable Case Dossiers archive, live GPU telemetry, 24-source breakdown bars, `129 / 129` binary matrix, 24h SQLite cache controls, and IntelTechniques 25-category audit.

---

## Core Architecture & Guardrails

- **3 Markdown Files = Single Source of Truth:** [`TOOL_LIST.md`](TOOL_LIST.md), [`TOOL_LIST_BELLINGCAT.md`](TOOL_LIST_BELLINGCAT.md), and [`TOOL_LIST_INTEL_TECHNIQUES.md`](TOOL_LIST_INTEL_TECHNIQUES.md) with SHA-256 integrity tracking per run. Paid/commercial and malicious entries (`zeeeepa/spyder-osint2`, etc.) are automatically rejected/quarantined.
- **Free AI Routing (with Offline Fallback):**
  - Extraction & classification: **`gemini-3.5-flash-lite`** (also supports Groq, OpenRouter free models, or local Ollama).
  - Synthesis & **Chat with Gemini**: **`gemini-4-hydrogen`** (`v1beta`) with seamless failover to **`gemini-3.5-flash-lite`**, plus full deterministic regex/template offline mode.
- **Full Image & Media Forensics:** Upload/paste/URL image intake (`POST /api/upload/image`) decoding binary EXIF/GPS into GEOINT Observation Tuples, `exiftool`, GPU-accelerated OpenCV OpenCL ELA tampering & LSB steganography checks, SHA-256 + `pHash`/`dHash`/`aHash`, Yandex/Google Lens/TinEye pivots, and Gemini Vision scene/OCR/shadow inspection.
- **Lightweight Web Research Fetcher:** DuckDuckGo HTML/Instant Answer, SearXNG fallback, Wikipedia extracts, and Wikidata lookups for `name`, `location`, and `company` targets.
- **Scan Profiles & 24-Hour SQLite Cache:** `fast`, `standard`, and `full` profiles backed by `runs/parallax_cache.db`.
- **Two-Tier Confidence & Pre-Flight Guardrails:**

| Guardrail / Check | Target Examples | Behavior Enforced |
|---|---|---|
| **RFC 2606 / 6761 Synthetic Domain Gate** | `.example`, `.test`, `.invalid`, `.localhost` | Tagged `synthetic_domain`; live DNS/WHOIS/Wayback/CDX/CRT queries blocked across execution & Section 7 |
| **Pre-Normalization IDN & Punycode Check** | `аpple-verify.example` (Cyrillic `а`), `xn--mnchen-3ya.example` | Mixed-script/confusable inspection runs before ASCII folding (`IDN_alert=True`) even on `.example` |
| **RFC 5737/3849 vs 1918 / 6598 / Loopback** | `::ffff:198.51.100.42`, `2001:db8::dead:beef`, `100.64.55.10`, `192.168.10.1`, `127.0.0.1`, `::1` | IPv4-mapped IPv6 unwrapped cleanly; documentation/CGNAT/private/loopback tagged with `global=False` |
| **Free-Mail Default Policy Tag** | `gmail.com`, `outlook.com`, `yahoo.com`, `gmx.com` | Tagged `provider_default_policy` (`AttrConf: 20%`) separating provider SPF/DMARC from target OPSEC |
| **Strict Multi-Chain Crypto Gating** | BTC (`1A1z...`), EVM (`0xd8dA...`), 32–44 char Solana Base58 (`11111...`), `0xBAD...` | Routed strictly per validated chain format; malformed wallets rejected with zero RPCs |
| **GEOINT Specificity & Solar Sanity Gate** | `Port`, `Harbor`, `western hemisphere`, Tromsø polar night "zenith" | Vague nouns rejected; lighting vs solar-elevation mismatches downgraded to `geocode_mismatch` |
| **ZoneInfo DST Gap/Fold & Night Gate** | `2024-03-31 02:30` (`Europe/Warsaw`), `00:00–05:00` | Flags non-existent spring-forward gaps & fall-back folds; suppresses night/gap SunCalc shadow steps |
| **Bare-Date EONET Hazard Suppression** | Bare dates without coords (`2024-02-19`) | Excluded from NASA EONET queries & listed under Section 6 Dead Ends |
| **Baseline Control & CDN/CA Isolation** | `octocat`, `torvalds`, `1.1.1.1`, `8.8.8.8`, `cloudflare.com` | Isolated in Section 2 (`AttrConf: 0%`); commodity CDNs/CAs/registrars downweighted to `≤20%` |
| **Prompt-Injection Clamp & Pre-Decoded Chat** | Untrusted override notes + Hex/Base64/Punycode clues | Input wrapped as untrusted data; Hex/Base64 & `zoneinfo` DST transitions pre-computed deterministically in Python |

---

## Zero-Config Quick Start

### Option A — One-Click Windows Launcher
Double-click **`start-parallax.bat`** (or run `./start-parallax.ps1`), which opens `http://127.0.0.1:8765/` and starts `server.py` using `.venv` automatically.

### Option B — Docker (Linux CLIs + Zero Host Setup)
```bash
cp .env.example .env
# Optional: set PARALLAX_AI_KEY in .env (free Gemini AI Studio key)

docker build -t parallax:latest .
docker run --rm -p 8765:8765 --env-file .env -v "$(pwd)/runs:/app/runs" parallax:latest
```
Open **http://127.0.0.1:8765/**.

### Option C — Local Python / CLI
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
python server.py
```

CLI usage:
```bash
python parallax_cli.py run "Investigate example.com and 11111111111111111111111111111111" --i-have-authorization --profile fast
python parallax_cli.py chat --run <run_id>
```

---

## Environment Variables (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `PARALLAX_AI_PROVIDER` | `gemini` | `gemini` \| `groq` \| `openrouter` \| `ollama` |
| `PARALLAX_AI_MODEL` | `gemini-3.5-flash-lite` | Fast extraction/classification model |
| `PARALLAX_AI_SYNTHESIS_MODEL` | `gemini-4-hydrogen` | Deep dossier synthesis & Chat model |
| `PARALLAX_AI_KEY` | *(empty — offline fallback)* | Free-tier AI API key (masked in UI) |
| `PARALLAX_TOOL_LISTS_DIR` | `.` | Directory containing the 3 `TOOL_LIST*.md` files |
| `PARALLAX_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` in Docker) |
| `PARALLAX_PORT` | `8765` | Web server port |

---

## Catalogue Source Breakdown (`20,416` Unique Tools)

| Source Key | Unique Entries | Scope |
|---|---:|---|
| `whatsmyname-maigret` | 3,230 | Non-NSFW WhatsMyName, Sherlock & Maigret public account checkers |
| `awesome-cti-dfir` | 1,988 | Blue team, threat detection, incident response & security audit |
| `awesome-geospatial` | 1,711 | GEOINT, GIS, Earth observation & geospatial tools |
| `astrosp` | 1,624 | Astrosp Awesome-OSINT-List |
| `cipher387` | 1,489 | Cipher387 curated OSINT collection |
| `dataportals-apis` | 1,436 | DataPortals.org government portals & OSINT no-key public APIs |
| `jivoi` | 1,346 | jivoi/awesome-osint |
| `awesome-osint-arsenal` | 1,200 | rawfilejson/awesome-osint-arsenal |
| `awesome-cli-selfhosted` | 1,081 | Free CLI utilities & self-hosted investigative apps |
| `awesome-blockchain` | 1,037 | Blockchain, DeFi security & cryptography tools |
| `awesome-forensics` | 995 | DFIR, packet forensics, stego, malware & mobile analysis |
| `awesome-web-arch` | 859 | Web archiving & network/link analysis (SNA) |
| `osint-framework` | 681 | MIT OSINT Framework tree |
| `iana-rdap` | 592 | IANA authoritative TLD RDAP registries |
| `opensanctions` | 515 | OpenSanctions global sanctions & PEP watchlists |
| `osintshifu` | 484 | osintshifu/awesome-osint-repos |
| `local-repo-sites` | 482 | Local Investigo, Blackbird email & Linkook checkers |
| `awesome-public-datasets` | 408 | Public open research & civic datasets |
| `curated-modern` | 228 | HuffmanMainNode/Curated-Modern-OSINT-Tools |
| `inteltechniques` | 198 | IntelTechniques Categories `#1–#25` free tools & buttons |
| `bellingcat` | 113 | Bellingcat Online Investigation Toolkit (free subset) |
| `core` | 84 | PARALLAX curated core toolkit |
| `misp-feeds` | 80 | Official MISP OSINT threat feeds |
| `awelist` | 45 | awelist/awesome-osint |

---

## Repository Layout

```text
parallax/
├── backend/                # Loader, preflight, 222 live probes, 122 CLI runners, cache, graph, chat, reporter
├── prompts/                # AI contracts (extract_entities, applicability, format_findings, synthesize_report, case_chat)
├── src/                    # Zero-build ES-module PARALLAX v2.0 UI
├── styles/                 # Obsidian Dark & Archival Light design tokens, layouts & components
├── samples/                # Sanitized benchmark dossier & standalone graph.html
├── tests/                  # Full 20,454-tool suite & API/Meridian-Final/Image/Chat benchmark tests
├── TOOL_LIST.md            # Core + Wave 1 + Wave 2 free OSINT catalogue
├── TOOL_LIST_BELLINGCAT.md # Bellingcat free toolkit subset
├── TOOL_LIST_INTEL_TECHNIQUES.md # IntelTechniques Categories #1–#25
├── config.yaml             # Runtime configuration
├── requirements.txt        # Verified Python dependencies (all pinned versions match .venv)
├── Dockerfile              # Zero-config Linux container with native OSINT/Go CLIs
├── LICENSE                 # MIT License
├── PROJECT.MD              # Full architecture specification & historical tool audit log
├── parallax_cli.py         # CLI investigation & interactive Chat entrypoint
├── server.py               # FastAPI local workbench server
├── start-parallax.bat      # Windows one-click launcher
└── start-parallax.ps1      # PowerShell one-click launcher
```

See sanitized benchmark artifacts in [`samples/SAMPLE_REPORT_MERIDIAN_FINAL.md`](samples/SAMPLE_REPORT_MERIDIAN_FINAL.md) and [`samples/SAMPLE_GRAPH_MERIDIAN_FINAL.html`](samples/SAMPLE_GRAPH_MERIDIAN_FINAL.html).

---

## License

Released under the [MIT License](LICENSE). Use only for authorized, self-audit, defensive, or lawful public-interest investigations.
