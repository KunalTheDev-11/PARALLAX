# PARALLAX v2.0 — Complete Architecture, Implementation Status & Tool Audit

> **Status:** **v2.0 Implemented & Verified (`20,416` unique Markdown tools / `20,454` integrated runners — `PASS=20454 | FAIL=0`, `129 / 129` binaries ready).**  
> **Active Root:** `.` (project root, mirrored cleanly to workspace `parallax/`)  
> **Tool-List Source Files (Single Source of Truth):**  
> - `TOOL_LIST.md` (Core + `osintshifu` + 5 awesome lists + Wave 1 + Wave 2 free open-source catalogues)  
> - `TOOL_LIST_BELLINGCAT.md` (120 lines, 113 data rows)  
> - `TOOL_LIST_INTEL_TECHNIQUES.md` (25 categories expanded with free buttons & parameterized URLs)  
> **Current Implementation:** FastAPI (`server.py`), CLI (`parallax_cli.py`), Obsidian Dark / Archival Light v2.0 ES-module UI (`index.html`, `styles/*.css`, `src/**/*.js`), `backend/` (222 live keyless Python APIs + 122 installed CLI runners + 20,110 URL pivots, Pre-Flight guardrails, two-tier confidence, 24h SQLite cache, image EXIF/GPS/ELA/Vision forensics, interactive `graph.html`, Chat with Gemini), and `Dockerfile`.  
> **Historical Pre-Build Snapshot Preserved Below:** Sections 1–end retain the original design discovery and tool-by-tool audit notes for traceability.

---

## 1. Core Understanding: What PARALLAX Is

**PARALLAX** is a **100% free, local-first, open-source, AI-assisted OSINT investigation orchestrator**.

Its core premise is radical simplicity for the user:
1. **Plain-language input:** The investigator pastes *anything* they currently know—a paragraph of notes, a name, username, email, phone number, domain, IP, image path, crypto wallet, license plate, location, or date.
2. **Structured "What Is Known" extraction:** A **free-tier AI API** (Google Gemini free tier, Groq free tier, OpenRouter free models, or offline local Ollama—with a **deterministic regex fallback** when no AI is configured) extracts, normalizes, confidence-scores, and groups every entity into a structured board (`known_information.json` -> `known_sorted.json`), while flagging ambiguities and useful missing leads.
3. **Markdown-driven tool truth:** PARALLAX treats the **three existing Markdown tool-list files** (`TOOL_LIST.md`, `TOOL_LIST_BELLINGCAT.md`, `TOOL_LIST_INTEL_TECHNIQUES.md`) as the **single source of truth** for what free tools exist. Adding a tool to the system requires updating the Markdown catalog—not rewriting orchestrator logic.
4. **Check every tool, drop nothing silently:** For **every single tool** across the three `.md` files, PARALLAX's applicability engine determines whether it is `APPLICABLE`, `NOT_APPLICABLE`, or `NEEDS_HUMAN` (auth/CAPTCHA/GUI/extension), recording an explicit decision for 100% of the registry in `execution_plan.json`.
5. **Execute or generate invocations:**
   - **`cli` mode:** Executes installed local CLI tools inside a sandboxed run folder with shell-escaped inputs and timeouts; marks missing tools as `needs_install` (with install guidance).
   - **`url` mode:** Renders parameterized web search URLs / dorks / portal links as clickable findings.
   - **`manual` mode:** Outputs step-by-step human instructions for interactive web tools, browser extensions, or restricted-access resources.
6. **Aggregate, deduplicate & return the whole investigation list/description:** Merges all `tool_results/*.json`, deduplicates `(entity_type, entity_value, finding_type, finding_value)`, boosts confidence when 2+ independent tools corroborate a finding, and synthesizes one complete human- and machine-readable investigation package (`INVESTIGATION_REPORT.md` + `report.json`) detailing **What Is Known**, **What Was Checked (every tool)**, **What Was Found**, **What Could Not Be Checked**, **Next Steps**, and an explicit **Disclaimer**.

### Hard Non-Negotiables & Guardrails
- **Zero Paid Services:** No paid OSINT APIs (no Shodan paid, no Dehashed paid, no IntelX paid, no PimEyes, no HIBP paid API key). The loader defensively rejects any non-free entry.
- **Authorization Gate (`security_gate.py`):** Mandatory explicit confirmation (`--i-have-authorization` or interactive typed confirmation) before any run executes, logged to `run_metadata.json`, plus prominent warnings for sensitive targets (minors, private non-public individuals).
- **Safe Execution & Supply-Chain Hygiene:** Never pass raw user strings unescaped to shell commands; template-only invocation; **block/quarantine any flagged malicious repositories** (see critical finding on `Spyder OSINT` below); rate-limit outbound tool requests; zero external telemetry.
- **Reproducibility:** Record SHA-256 hashes of all three `.md` tool lists + AI provider/model + timestamp in `run_metadata.json`.

---

## 2. End-to-End Architecture & Module Blueprint

### 2.1 Pipeline Stages

```text
[1] Raw Input (CLI arg / --file / stdin / --interactive)
       │
       ▼
[2] ingest.py ──────────────────► runs/<run_id>/raw_input.txt (verbatim audit trail)
       │
       ▼  (Security Gate: security_gate.py -> run_metadata.json)
[3] entity_extractor.py ◄─────── ai_client.py (Gemini / Groq / OpenRouter / Ollama | Regex fallback)
       │                          prompts/extract_entities.txt
       ▼                          runs/<run_id>/known_information.json
[4] known_sorter.py ────────────► runs/<run_id>/known_sorted.json + Console "WHAT IS KNOWN" / "WHAT IS MISSING"
       │
       ▼
[5] tool_loader.py ◄──────────── TOOL_LIST*.md (3 Markdown files)
       │                          runs/<run_id>/tool_registry.json (+ tool_registry_errors.log)
       ▼
[6] applicability.py ◄────────── Deterministic entity-type match + optional batched AI judge (prompts/applicability.txt)
       │                          runs/<run_id>/execution_plan.json (applicable / not_applicable / needs_human / non_tool)
       ▼
[7] executor.py ────────────────► CLI subprocess (sandboxed) | URL renderer | Manual instruction generator
       │                          runs/<run_id>/tool_results/<tool_id>__<entity_type>__<hash>.json
       ▼
[8] aggregator.py ──────────────► Deduplicate, correlate across tools, score confidence
       │                          runs/<run_id>/aggregated_findings.json
       ▼
[9] reporter.py ◄─────────────── ai_client.py (prompts/synthesize_report.txt | deterministic template fallback)
       │                          runs/<run_id>/INVESTIGATION_REPORT.md + report.json
       ▼
[10] Output ────────────────────► Console summary, Markdown report, JSON report (+ optional local web UI)
```

### 2.2 Module Responsibilities & Data Contracts

| Module | Responsibility | Key Inputs | Key Outputs |
|---|---|---|---|
| `main.py` | Typer/Click CLI entrypoint (`run`, `tools list`, `tools validate`, `tools check`, `report`, `doctor`) | CLI flags, `config.yaml`, `.env` | Orchestrates pipeline & subcommands |
| `security_gate.py` | Enforces `--i-have-authorization` or interactive confirmation; checks sensitive target flags; records `.md` SHA-256 hashes | Raw input, entities, `.md` files | `run_metadata.json` |
| `ingest.py` | Saves verbatim raw text; produces whitespace-normalized text for extraction | Text / file / stdin | `raw_input.txt` |
| `ai_client.py` | Unified free-tier LLM wrapper (`gemini`, `groq`, `openrouter`, `ollama`) with JSON mode, retries, exponential backoff, and availability detection | `.env` keys, `config.yaml` | Structured JSON or fallback signal |
| `entity_extractor.py` | Extracts typed entities (`names`, `usernames`, `emails`, `phones`, `domains`, `ips`, `images`, `social_handles`, `wallets`, `plates`, `locations`, `dates`, `companies`, `other`); applies post-AI normalization (lowercase emails/domains, strip `www.` & `@`, E.164 phones, ISO dates, IP validation); regex fallback at `0.4` confidence | `raw_input.txt`, `prompts/extract_entities.txt` | `known_information.json` |
| `known_sorter.py` | Groups entities by type sorted by confidence; formats console tables (`WHAT IS KNOWN`, `WHAT IS MISSING`) | `known_information.json` | `known_sorted.json` |
| `tool_loader.py` | Parses the 3 `.md` files, enforces `cost == free`, deduplicates cross-list overlaps while tracking all `source_list` values, logs malformed/caveated entries | 3 `.md` files | `tool_registry.json`, `tool_registry_errors.log` |
| `applicability.py` | Covers **100% of registry** via deterministic intersection + optional AI pass; classifies every tool as `applicable`, `not_applicable`, `needs_human` (or `reference`/`blocked`) | `known_sorted.json`, `tool_registry.json` | `execution_plan.json` |
| `executor.py` | Runs `cli` tools (if installed; else `needs_install`), builds safe URLs for `url` tools, writes `manual` instructions for `needs_human`; respects timeouts & rate limits; shell-escapes arguments | `execution_plan.json` | `tool_results/*.json` (one per applicable/human task) |
| `aggregator.py` | Merges all `tool_results/*.json`; normalizes into findings; deduplicates by `(entity_type, entity_value, finding_type, finding_value)`; boosts confidence for multi-tool agreement (+0.2 if 2+ tools, +0.1 if core, -0.2 on error) | `tool_results/*.json` | `aggregated_findings.json` |
| `reporter.py` | Synthesizes complete narrative & structured investigation report via AI (`prompts/synthesize_report.txt`) or deterministic template fallback | `known_sorted.json`, `execution_plan.json`, `aggregated_findings.json` | `INVESTIGATION_REPORT.md`, `report.json` |
| `utils.py` | Hashing, path sanitization, shell-escaping, rate limiting, logging helpers | — | Shared helpers |

### 2.3 Local Machine Readiness Observed Today (Pre-Build Check)

Checked directly on this Windows host (`2026-12-15`):
- **Available Runtimes & Libraries:**
  - `python` **3.11.9**, `pip` **26.3**, `node` / `npm`, `git`, `curl`
  - AI & Core Python deps already installed: `google-genai` (2.18.1), `google-generativeai` (0.8.6), `groq` (1.5.0), `httpx` (0.28.1), `requests` (2.34.2), `PyYAML` (6.0.3), `rich` (14.3.3), `typer` (0.24.1), `python-dotenv` (1.2.3), `pydantic` (2.13.4), `tenacity` (9.1.4), `beautifulsoup4` (4.12.3), `lxml` (6.1.3), `playwright` (1.64.1), `fastapi` (0.142.2), `uvicorn` (0.54.0), `spacy` (3.8.16)
- **Not Installed on PATH Right Now:**
  - Toolchains: `pipx`, `go`, `docker`, `ollama`
  - External OSINT binaries/packages: `exiftool`, `sherlock`, `maigret`, `holehe`, `ghunt`, `phoneinfoga`, `h8mail`, `socialscan`, `theHarvester`, `amass`, `subfinder`, `dnsx`, `trident`, `spiderfoot`, `recon-ng`, `blackbird`, `social-analyzer`, `nexfil`, `instaloader`, `azimut`, `qgis`, `gephi`, `blender`, `tor`, `zotero`
- **Implication for `doctor` & `executor.py`:** On initial run without external CLI installs, PARALLAX will gracefully mark CLI tools as `needs_install` (with verified install instructions) while still generating all URL queries, search dorks, and manual investigator instructions, and using Gemini/Groq (via installed SDKs) or OpenRouter (`httpx`) or regex fallback!

---

## 3. Critical Audit Findings on the 3 Existing Markdown Files

Before writing any code, inspecting the actual 3 files in `<PARALLAX_ROOT>\` and verifying each tool live revealed **6 major structural, security, and packaging discrepancies** between the §6.4 specification and the files currently on disk:

### Finding 1 — Schema Format Mismatch (§6.4 Blocks vs. Existing Markdown Tables)
- **Spec §6.4** expects `### TOOL: <tool_id>` blocks with explicit fields (`name`, `category`, `description`, `cost: free`, `accepts`, `input_type`, `cli`, `url`, `requires_install`, `install`, `notes`, `source_list`).
- **Reality on disk:**
  - `TOOL_LIST.md` uses **10 section headings (`## ...`) + Markdown tables** (`|Tool|What It Does|Install / Link|`). No `tool_id`, no `cost`, no `accepts`, no `input_type`, no `{placeholder}` CLI/URL templates.
  - `TOOL_LIST_BELLINGCAT.md` has an empty `### ` header + **1 Markdown table** (`|Tool|Category|Description|`) with **no URLs, no install instructions, no CLI flags, no `accepts`, and no `cost` column**.
  - `TOOL_LIST_INTEL_TECHNIQUES.md` has **2 Markdown tables**: (1) a 25-row category-level free/mixed assessment table (`✅ Yes` / `⚠️ Mixed`), and (2) a 16-row button list (`|Tool Button|External Service|Cost|`).
- **Required Design Decision before implementation:** Either (a) migrate/convert the 3 `.md` files into valid §6.4 `### TOOL:` blocks (while keeping all original rows), OR (b) build `tool_loader.py` to parse Markdown tables + pair them with an enrichment/mapping layer (e.g., `tool_metadata.yaml` or enriched `.md` rows) so every tool gets deterministic `accepts`, `input_type`, `url_template`/`cli_template`, and verified `cost`.

### Finding 2 — `TOOL_LIST_INTEL_TECHNIQUES.md` Is Incomplete (Truncated After Category #1)
- Table 1 evaluates all **25 categories** (`11` marked `✅ Yes`, `14` marked `⚠️ Mixed`).
- Table 2 **only lists the 16 buttons for Category #1 (Search Engines)**—and button #1 (`Populate All`) is just a UI form helper, not an external OSINT query.
- **Categories #2 through #25 have zero individual tool buttons exported into the `.md` file yet.** Unless populated, PARALLAX only knows 15 concrete Search Engine buttons from IntelTechniques plus 25 category placeholders.

### Finding 3 — Critical Security Risk: Malicious / Suspect Repository in `TOOL_LIST.md`
- **`Spyder OSINT` (`Zeeeepa/spyder-osint2`, `TOOL_LIST.md` L28):** Live threat-intelligence search shows `Zeeeepa/spyder-osint2` flagged by security researchers (Morphisec) in **PyStoreRAT** malware/info-stealer campaigns targeting OSINT practitioners via fake GitHub OSINT repositories.
- **Action:** **DO NOT CLONE, DO NOT INSTALL, DO NOT EXECUTE.** Remove from `TOOL_LIST.md` or permanently mark `status: blocked_security_risk` in `tool_loader.py`.

### Finding 4 — Broken, Colliding, Renamed & Stub PyPI Install Strings in `TOOL_LIST.md`
Every `pip install` / `PyPI:` reference in `TOOL_LIST.md` was checked live against `https://pypi.org/pypi/<pkg>/json`:
- **Package Name Collisions (Installing the WRONG Software!):**
  - `pip install snoop` (`TOOL_LIST.md` L98) -> PyPI `snoop 0.6.1` is **`alexmojaki/snoop` (a Python print-debugging library)**, NOT `snooppr/snoop` (the Russian username OSINT tool on GitHub)!
  - `marple` (`TOOL_LIST.md` L54) -> PyPI `marple 0.1.dev1` is an unrelated *Linux profiling multi-tool*; the OSINT tool `soxoj/marple` must be installed from GitHub!
- **PyPI 404 (Package Does Not Exist on PyPI Despite `pip install ...` in `TOOL_LIST.md`):**
  - `spiderfoot` (`TOOL_LIST.md` L16) -> HTTP 404 on PyPI (must install via GitHub/Docker/OS package).
  - `recon-ng` (`TOOL_LIST.md` L17) -> HTTP 404 on PyPI (must install via GitHub clone + `pip install -r REQUIREMENTS`).
  - `blackbird-osint` (`TOOL_LIST.md` L44, L92) -> HTTP 404 on PyPI (must install via GitHub `p1ngul1n0/blackbird`).
  - `gitrecon` (`TOOL_LIST.md` L95) -> HTTP 404 on PyPI (must install via GitHub).
- **PyPI Placeholder / Stub:**
  - `theHarvester` (`TOOL_LIST.md` L18, L62) -> PyPI hosts only `0.0.1` stub; real `laramies/theHarvester` installs from GitHub/Kali.
- **Renamed Package:**
  - `phantomsignal` (`TOOL_LIST.md` L110) -> PyPI `1.30.0` explicitly notices *"PhantomSignal is now DeadRecon"* (`deadrecon 1.31.2`).
- **Verified Real on PyPI (`HTTP 200`):**
  `openosint` (2.41.0), `cyber-find` (0.3.5), `osinthub` (1.0.3), `docket-osint` (2.0.1), `bloodrecon` (2.2.0), `sherlock-project` (0.16.2), `maigret` (0.6.7), `holehe` (1.61), `h8mail` (2.5.6), `socialscan` (2.0.1), `mailaccess` (0.19.3), `social-analyzer` (0.45), `nexfil` (1.0.6), `osrframework` (0.20.5), `socid-extractor` (0.1.2), `deadrecon` (1.31.2), `crypttrace` (0.38.0), `bitcraft` (0.1.4), `dexscraper` (1.1.0), `ghunt` (2.3.4), `instaloader` (4.16.1), `azimut` (0.3.4), `clearfront` (2.7.3), `ignorant` (1.2), `gitfive` (1.1.9). *(Note: third-party PyPI packages like `osinthub`, `cyber-find`, `bloodrecon`, `docket-osint` should still be code-reviewed / run in isolated virtualenvs before automated installation.)*

### Finding 5 — Non-Free / Restricted / Auth-Gated Caveats Inside "Free" Lists
- **In `TOOL_LIST_BELLINGCAT.md`:**
  - **Amazon Rekognition** (L7): Requires an AWS account + credentials; only a limited 12-month/monthly AWS Free Tier (not anonymous zero-cost).
  - **Have I Been Pwned** (L39): Web lookup is free (`haveibeenpwned.com`), **automated API requires a paid HIBP API key** (except the anonymous k-anonymity Pwned Passwords hash API). Must run in `url`/`manual` mode, never paid API mode.
  - **Meta Content Library** (L55): **Controlled access** requiring approved researcher application -> `NEEDS_HUMAN` / restricted.
  - **Explicitly noted Partial/Limited/Tiered in Descriptions:** `Bing Maps` (L16), `North Data` (L61), `Nullschool Earth Map` (L62), `Social Searcher` (L88), `TinEye` (L95: non-commercial w/ limits), `UN Comtrade Database` (L99: free tier), `Web Archives` (L104: Safari paid, Chrome/Firefox/Opera free), `What CMS` (L105: limited free tier), `Zotero` (L117: optional paid storage).
- **In `TOOL_LIST.md`:**
  - **Xquik (`Xquik-dev/x-twitter-scraper`, L100):** The scraper/MCP codebase is MIT-licensed, while `xquik.com` operates a pay-as-you-go hosted API. Must only use free/local open-source functionality or `manual` mode—never paid API endpoints.
  - **Telegram tools (`Telegram Phone Number Checker`, `Telegram Group Joiner`) / `GHunt` / `InstaLoader`:** Free and open-source, but require user-owned account/session cookies/API IDs (`NEEDS_HUMAN` setup or secondary research account warning).
  - **`pwnedOrNot` / `WhatBreach` / `SearchPhone`:** Partially rely on external APIs (e.g., HIBP key or Numverify key) or legacy breach scrapers—some submodules require free-tier keys or are degraded/archived.

### Finding 6 — Duplicates & Non-Tool Reference Entries
- **Intra-file duplicates in `TOOL_LIST.md` (5 rows):**
  - `theHarvester` appears twice (L18 & L62).
  - `Social Analyzer` appears twice (L45 & L91).
  - `Blackbird` appears twice (L44 & L92).
  - `OSRFramework` appears twice (L47 & L93).
  - `Sherlock / Maigret` (L90) is a combined duplicate cross-reference to `Sherlock` (L34) and `Maigret` (L35).
- **Cross-file overlaps (`TOOL_LIST.md` ↔ `TOOL_LIST_BELLINGCAT.md` = 11 tools):**
  1. `Blackbird`
  2. `ExifTool`
  3. `GHunt` / `Ghunt`
  4. `WHOIS Lookup (ICANN)` / `ICANN Lookup`
  5. `Maigret`
  6. `Mapillary`
  7. `Namechk`
  8. `Sherlock`
  9. `SunCalc`
  10. `TinEye`
  11. `Whatsmyname.app` / `WhatsMyName`
- **Non-Runnable Reference Entries & UI Helpers (12 entries):**
  - 6 GitHub curated repositories (`TOOL_LIST.md` L5–L10)
  - 4 Learning & Methodology resources (`TOOL_LIST.md` L136–L139)
  - 1 Web directory (`OSINT Framework`, `TOOL_LIST.md` L19)
  - 1 UI helper button (`Populate All`, `TOOL_LIST_INTEL_TECHNIQUES.md` L34)
  - PARALLAX should tag these `kind: reference` or `kind: ui_helper` so `applicability.py` doesn't falsely execute a methodology guide as an investigation check.

---


### Finding 7 — Verification of `osintshifu/awesome-osint-repos` (All 485 Repositories Checked)
Cloned and verified all 485 entries directly from `osintshifu/awesome-osint-repos/osint-repositories.csv` (upstream verified date `2026-12-14`) and expanded all 485 into `<PARALLAX_ROOT>\TOOL_LIST.md`:
- **Repository Health:** All `485` entries are `active` (`Archived: false`), hosted on GitHub (`480`), GitLab (`3`), and Codeberg (`2`). Zero occurrences of the PyStoreRAT-flagged `Zeeeepa/spyder-osint2` repository exist inside the 485 rows.
- **Deduplication Against Existing Lists:** Exactly **`46`** of the `485` entries overlap with existing entries (`37` match Core `TOOL_LIST.md` [5 of which are also in Bellingcat], and `9` match `TOOL_LIST_BELLINGCAT.md` only), leaving **`439` brand-new unique repositories**.
- **License Metadata:** `427` have explicit OSS licenses (`MIT`: 245, `GPL-3.0`: 69, `Apache-2.0`: 47, `AGPL-3.0`: 40, `BSD-3-Clause`: 7, `GPL-2.0`: 6, `MPL-2.0`: 3, `BSD-2-Clause`: 3, `Unlicense`: 2, `EUPL-1.2`: 2, `LGPL-3.0`: 2, `CC-BY-SA-4.0`: 1); `58` have an empty `License` cell in the upstream CSV (verify repo `LICENSE` before commercial/redistribution use).
- **Agentic / MCP / Skill Entries:** `131` of the `485` carry an `AI Agent` tag (`MCP server`, `Skill`, `Skill pack`, `Research agent`, etc.). Pure prompt/skill packs (`skill_reference`) are non-target reference/workflow assets rather than direct target-executing CLIs, while MCP servers/agents require an MCP host or agent runtime.
- **External API / Paid-Quota / Session Caveats:**
  - *Paid/Freemium Third-Party APIs:* `TikSpyder` & `TokIntel` (Apify/SerpAPI), `Apify MCP Server` (Apify), `CVE MCP Server`, `Shodan MCP by Vorota`, `OSINT MCP Gateway`, `Malwoverview` (Shodan/VirusTotal keys), `Arcmira` (hosted API).
  - *Session / Account / Cookie Required:* `twscrape`, `Toutatis`, `SoIG`, `SnapIntel`, `WhatsOSINT`, `odnoklassniki-checker`, `Telegram Phone Number Checker`, `GHunt`, `GitFive`, `Instaloader` (partial).
  - *General Frameworks with Empty Target Input (`14` rows):* `sn0int`, `OpenOSINT`, `Claude Skills`, `CTF Skills`, `deep-recon`, `OSINT Agent Skills`, `Bellingcat OSINT Toolkit Skills`, `Anthropic Cybersecurity Skills`, `Hackingtool Plugin`, `OSINT Skills`, `osiris`, `The Big Brother`, `Claudii Exploratores`, `Claude OSINT Deploy`.

---


### Finding 8 — Verification of All 5 Remaining Master Repositories (`4,636` Entries Checked)
Cloned and audited all 5 remaining repositories listed in `TOOL_LIST.md` (`rawfilejson/awesome-osint-arsenal`, `jivoi/awesome-osint`, `awelist/awesome-osint`, `HuffmanMainNode/Curated-Modern-OSINT-Tools`, `Astrosp/Awesome-OSINT-List`) and expanded every tool into `<PARALLAX_ROOT>\TOOL_LIST.md`:
- **Total Entries Extracted (`4,636`):**
  - `rawfilejson/awesome-osint-arsenal`: **`1,270`** unique entries (union of `tools.json` [`753` rows / `751` unique] + `README.md`-only sections [`519` additional entries including Georgian OSINT & Extra Tools]; all `.sh` installer URLs verified covered).
  - `jivoi/awesome-osint`: **`1,400`** bullet entries (every external link in `README.md`; only empty placeholder `L1600` skipped).
  - `awelist/awesome-osint`: **`45`** entries across 13 categories.
  - `HuffmanMainNode/Curated-Modern-OSINT-Tools`: **`228`** unique repositories (`232` submodule entries in `.gitmodules`, including `4` `.gitmodules`-only repos missing from `README.md`).
  - `Astrosp/Awesome-OSINT-List`: **`1,693`** entries (`Zapply` job-autofill sponsor banner and `Buy Me A Coffee` excluded).
- **Cross-List Deduplication:** Out of `4,636` entries across the 5 repositories, **`1,147`** overlap with existing lists or earlier repos and **`3,489`** are **brand-new unique entries**, bringing the entire ecosystem from `642` to **`4,131` deduplicated unique tools/resources**.
- **Critical Cost, Policy & Safety Filtering Needed for PARALLAX:**
  - **`paid / commercial` (`29` new unique):** e.g., `Pipl`, `BeenVerified`, `DeHashed`, `Snusbase`, `Intelligence X`, `Chainalysis`, `Elliptic`, `BrandWatch`, `Talkwalker`, `FaceCheck.ID`, `Maxar`, `Cobalt Strike`, `Brute Ratel C4` -> **MUST be rejected** by `tool_loader.py`'s `cost == free` enforcement!
  - **`out-of-scope (offensive/exploitation)` (`101` new unique):** e.g., `AhMyth Android RAT`, `AdvPhishing`, `SocialFish`, `nexphisher`, `PhoneSploit`, `Metasploit`, `Mimikatz`, `BloodHound`, `LaZagne`, `Hashcat`, `Hydra` -> **MUST be blocked** per §12 passive public-OSINT-only guardrails!
  - **`hardware` (`16` new unique):** physical devices (`HackRF One`, `Flipper Zero`, `Bus Pirate`, `Alfa Network Adapters`, `Attify Badge`) -> not software-executable.
  - **`freemium / free-tier` (`28` new unique):** limited free search / registration-gated services (`Apollo.io`, `LeakCheck`, `LeakPeek`, `Hudson Rock Cavalier`, `TrueCaller`, `192`, `411`, `Joe Sandbox`).
  - **Zero `Zeeeepa/spyder-osint2` hits** across all 5 repositories.

---

## 4. Complete Tool-by-Tool Audit & Master List ("The Whole List Returned")

Every single row across all three files is checked individually below.

> **Legend for Mode & Status:**  
> - **Modes:** `cli` (automatable terminal execution), `url` (parameterized web lookup/dork), `manual` (human browser/GUI/extension/auth required), `reference` (curated list/guide/directory), `ui_helper` (non-query UI control), `blocked` (quarantined security risk)  
> - **Local Status:** `Not installed` (confirmed via `shutil.which` & `pip list` on `2026-12-15`)  
> - **Cost Tags:** `free-oss` (free & open source), `free-web` (free public web service), `free-tier` (free tier / registration / limits), `free-with-caveat` (free core with paid options/API limits), `restricted` (researcher approval required), `blocked` (security warning)

---

### Part A — `<PARALLAX_ROOT>\TOOL_LIST.md` (All 90 Rows Checked)

#### Section 1: Master Repositories & Curated Lists (Rows 1–6)
| # | Line | Tool / Repository | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 1 | L5 | **osintshifu/awesome-osint-repos** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `osintshifu/awesome-osint-repos` *(Expanded in full in Part E & `TOOL_LIST.md`)* | `free-oss` — reference directory of 485 OSINT repos; all 485 individual repos are now expanded and checked |
| 2 | L6 | **rawfilejson/awesome-osint-arsenal** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `rawfilejson/awesome-osint-arsenal` *(Expanded in full in Part F & `TOOL_LIST.md`)* | `free-oss` — 753+ (`1,270` unique tools across `tools.json` + `README.md`) expanded in Part F & `TOOL_LIST.md` |
| 3 | L7 | **jivoi/awesome-osint** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `jivoi/awesome-osint` *(Expanded in full in Part G & `TOOL_LIST.md`)* | `free-oss` — `1,400` entries expanded in Part G & `TOOL_LIST.md` |
| 4 | L8 | **awelist/awesome-osint** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `awelist/awesome-osint` *(Expanded in full in Part H & `TOOL_LIST.md`)* | `free-oss` — `45` entries expanded in Part H & `TOOL_LIST.md` |
| 5 | L9 | **HuffmanMainNode/Curated-Modern-OSINT-Tools** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `HuffmanMainNode/Curated-Modern-OSINT-Tools` *(Expanded in full in Part I & `TOOL_LIST.md`)* | `free-oss` — `228` unique submodules expanded in Part I & `TOOL_LIST.md` |
| 6 | L10 | **Astrosp/Awesome-OSINT-List** | Curated Repo List | `none (meta-catalog)` | `reference` | GitHub `Astrosp/Awesome-OSINT-List` *(Expanded in full in Part J & `TOOL_LIST.md`)* | `free-oss` — `1,693` entries expanded in Part J & `TOOL_LIST.md` |

#### Section 2: All-in-One OSINT Frameworks (Rows 7–19)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 7 | L16 | **SpiderFoot** | Modular Framework (CLI + Web UI) | `domain`, `ip`, `email`, `username`, `name`, `phone` | `cli` / `manual` | **PyPI `spiderfoot` = HTTP 404** (listed `pip install spiderfoot` is broken); install from GitHub `smicallef/spiderfoot` / Docker. Not installed locally | `free-oss` (MIT; some optional modules take API keys, core runs keyless) |
| 8 | L17 | **Recon-ng** | Modular CLI Framework | `domain`, `ip`, `company`, `email`, `username` | `cli` | **PyPI `recon-ng` = HTTP 404** (listed `pip install recon-ng` is broken); install via GitHub `lanmaster53/recon-ng`. Not installed locally | `free-oss` (some marketplace modules require keys; core DNS/WHOIS modules free) |
| 9 | L18 | **theHarvester** | Passive Recon CLI | `domain`, `company` | `cli` | **PyPI `theHarvester` = `0.0.1` stub**; install real repo from GitHub `laramies/theHarvester`. Not installed locally | `free-oss` (free sources work keyless; optional paid API modules must be disabled) |
| 10 | L19 | **OSINT Framework** | Web Directory Tree | `none (meta-directory)` | `reference` | Web `https://osintframework.com` | `free-web` — interactive directory of 1,170+ tools; reference only (includes links to mixed/paid third-party sites) |
| 11 | L20 | **OpenOSINT** | AI OSINT Agent (CLI + MCP + Web) | `email`, `username`, `domain`, `ip`, `phone`, `name` | `cli` | **PyPI `openosint` = OK (`2.41.0`)**. Not installed locally | `free-oss` (MIT; uses passive keyless modules + optional AI key; note it is itself an agent orchestrator) |
| 12 | L21 | **CyberFind** | Multi-Platform CLI/GUI/API | `username`, `email`, `phone` | `cli` | **PyPI `cyber-find` = OK (`0.3.5`)**. Not installed locally | `free-oss` (verify third-party PyPI code in sandbox before install) |
| 13 | L22 | **OSINT Hub** | Self-Hosted GUI Framework | `username`, `domain`, `ip`, `email`, `phone`, `name` | `manual` / `cli` | **PyPI `osinthub` = OK (`1.0.3`)**. Not installed locally | `free-oss` (GUI dashboard; verify code in sandbox) |
| 14 | L23 | **Docket OSINT** | Local Dashboard + MCP Server | `domain`, `ip`, `email`, `phone`, `username` | `cli` / `manual` | **PyPI `docket-osint` = OK (`2.0.1`)**. Not installed locally | `free-oss` (local-first, no mandatory keys) |
| 15 | L24 | **GhostIntel** | Python Recon Framework | `username`, `email`, `domain`, `ip`, `phone` | `cli` | GitHub `ruyynn/GhostIntel` (no PyPI package). Not installed locally | `free-oss` |
| 16 | L25 | **BloodRecon** | Interactive Recon CLI (34 modules) | `domain`, `ip`, `email`, `image` | `cli` | **PyPI `bloodrecon` = OK (`2.2.0`)**. Not installed locally | `free-oss` (skip optional Shodan paid-key module) |
| 17 | L26 | **Clearfront** | AI OSINT Agent + CLI + MCP | `email`, `username`, `domain`, `ip`, `name` | `cli` | **PyPI `clearfront` = OK (`2.7.3`)**, GitHub `scottmartinanderson/clearfront`. Not installed locally | `free-oss` |
| 18 | L27 | **Prism Platform** | Containerized Web Platform | `domain`, `ip`, `email`, `username` | `manual` | GitHub `novacode37/prism-platform` (Docker + FastAPI/Next.js; Docker not installed locally) | `free-oss` (needs Docker / multi-service setup) |
| 19 | L28 | **Spyder OSINT** | **FLAGGED MALWARE RISK** | — | `blocked` | GitHub `Zeeeepa/spyder-osint2` | **`blocked`** — **CRITICAL SECURITY ALERT:** Flagged by threat intel (Morphisec) in **PyStoreRAT** malware campaign targeting OSINT researchers. **MUST EXCLUDE / NEVER INSTALL** |

#### Section 3: People Search: Username, Email & Phone (Rows 20–40)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 20 | L34 | **Sherlock** *(also in Bellingcat L87)* | Username CLI | `username` | `cli` | **PyPI `sherlock-project` = OK (`0.16.2`)**. Not installed locally | `free-oss` (MIT; high automation value; JSON output) |
| 21 | L35 | **Maigret** *(also in Bellingcat L51)* | Username CLI | `username` | `cli` | **PyPI `maigret` = OK (`0.6.7`)**. Not installed locally | `free-oss` (keyless; JSON/HTML/PDF reports; rate-limit carefully) |
| 22 | L36 | **Holehe** | Email Registration CLI | `email` | `cli` | **PyPI `holehe` = OK (`1.61`)**. Not installed locally | `free-oss` (checks 120+ sites keyless) |
| 23 | L37 | **GHunt** *(also in Bellingcat L31)* | Google Account CLI | `email` (Gmail/Google ID) | `cli` / `manual` | **PyPI `ghunt` = OK (`2.3.4`)**, GitHub `mxrch/GHunt`. Not installed locally | `free-oss` — **Auth caveat:** requires user Google session cookies (`ghunt login`) |
| 24 | L38 | **PhoneInfoga** | Phone Recon CLI/Web | `phone` | `cli` | GitHub `sundowndev/phoneinfoga` (Go binary / Docker; Go/Docker not installed). Not installed locally | `free-oss` (core local number parsing + Google dork links free; optional Numverify/Google CSE modules use keys) |
| 25 | L39 | **h8mail** | Email Breach CLI | `email` | `cli` | **PyPI `h8mail` = OK (`2.5.6`)**. Not installed locally | `free-oss` — **Caveat:** offline/local breach dumps & free endpoints work free; HIBP/Dehashed/IntelX integrations require paid keys and must stay off |
| 26 | L40 | **socialscan** | Username/Email Availability CLI | `username`, `email` | `cli` | **PyPI `socialscan` = OK (`2.0.1`)**. Not installed locally | `free-oss` |
| 27 | L41 | **pwnedOrNot** | Email Breach CLI | `email` | `cli` / `manual` | GitHub `thewhiteh4t/pwnedOrNot`. Not installed locally | `free-oss` — **Caveat:** HIBP v3 API lookup requires a paid HIBP API key; legacy pastebin scraping only works partially |
| 28 | L42 | **WhatBreach** | Email/Domain Breach CLI | `email`, `domain` | `cli` / `manual` | GitHub `Ekultek/WhatBreach`. Not installed locally | `free-oss` — **Caveat:** older project; several breach integrations require API keys or are offline |
| 29 | L43 | **MailAccess** | Email Intelligence CLI | `email`, `domain` | `cli` | **PyPI `mailaccess` = OK (`0.19.3`)**. Not installed locally | `free-oss` (keyless core + DNS/social checks) |
| 30 | L44 | **Blackbird** *(also L92 & Bellingcat L17)* | Username/Email CLI | `username`, `email` | `cli` | **PyPI `blackbird-osint` = HTTP 404** (listed `pip install blackbird-osint` is broken); install from GitHub `p1ngul1n0/blackbird`. Not installed locally | `free-oss` (keyless; JSON output) |
| 31 | L45 | **Social Analyzer** *(also L91)* | Username Profiler (CLI/API/Web) | `username`, `name` | `cli` | **PyPI `social-analyzer` = OK (`0.45`)**. Not installed locally | `free-oss` |
| 32 | L46 | **NExfil** | Username Finder CLI | `username` | `cli` | **PyPI `nexfil` = OK (`1.0.6`)**. Not installed locally | `free-oss` |
| 33 | L47 | **OSRFramework** *(also L93)* | Multi-tool Python Suite | `username`, `email`, `domain`, `phone` | `cli` | **PyPI `osrframework` = OK (`0.20.5`)**. Not installed locally | `free-oss` (AGPLv3+; older dependencies—test in isolated venv on Python 3.11) |
| 34 | L48 | **GitFive** | GitHub Account OSINT CLI | `email`, `username` | `cli` | **PyPI `gitfive` = OK (`1.1.9`)**, GitHub `mxrch/GitFive`. Not installed locally | `free-oss` — **Auth caveat:** requires a free GitHub account/token for full modules |
| 35 | L49 | **username-anarchy** | Username Permutation CLI | `name` | `cli` | GitHub `urbanadventurer/username-anarchy` (Ruby script; Ruby not checked/installed). Not installed locally | `free-oss` (offline permutation generator; feeds Sherlock/Maigret) |
| 36 | L50 | **SearchPhone** | Phone OSINT CLI | `phone` | `cli` | GitHub `HackUnderway/SearchPhone`. Not installed locally | `free-oss` — **Caveat:** some carrier lookups use free-tier API keys (e.g., Numverify); search dorks are keyless |
| 37 | L51 | **ignorant** | Phone Registration CLI | `phone` | `cli` | **PyPI `ignorant` = OK (`1.2`)**. Not installed locally | `free-oss` (checks Snapchat/Instagram registration keyless; rate-limit sensitive) |
| 38 | L52 | **Whatsmyname.app** *(also Bellingcat L107)* | Web App / JSON Dataset | `username` | `url` / `cli` | Web `https://whatsmyname.app` + open `wmn-data.json` on GitHub (`WebBreacher/WhatsMyName`) | `free-web` & `free-oss` (web UI is manual/URL; `wmn-data.json` can even be queried locally) |
| 39 | L53 | **Namechk** *(also Bellingcat L60)* | Web Lookup Tool | `username`, `domain` | `url` / `manual` | Web `https://namechk.com` | `free-web` (ad-supported/CAPTCHA-protected web UI; usually `manual` or URL link) |
| 40 | L54 | **Marple** | Search-Engine Username CLI | `username` | `cli` | **PyPI `marple` = `0.1.dev1` WRONG PACKAGE** (Linux profiler); real tool is GitHub `soxoj/marple`. Not installed locally | `free-oss` (must clone `soxoj/marple`, NEVER `pip install marple`) |

#### Section 4: Domain, IP & Network Reconnaissance (Rows 41–49)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 41 | L60 | **Amass** | Subdomain / ASN CLI (Go) | `domain`, `ip`, `company` | `cli` | Go install (`owasp-amass/amass`); **Go not installed locally** | `free-oss` (Apache-2.0; passive mode runs keyless) |
| 42 | L61 | **Subfinder** | Passive Subdomain CLI (Go) | `domain` | `cli` | Go install / GitHub release binary (`projectdiscovery/subfinder`); **Go not installed locally** | `free-oss` (MIT; passive sources work keyless) |
| 43 | L62 | **theHarvester** *(DUPLICATE of Row 9 / L18)* | Passive Recon CLI | `domain`, `company` | `cli` | Duplicate row of L18 | `free-oss` — deduplicate into single `theharvester` entry |
| 44 | L63 | **dnsx** | DNS Resolver CLI (Go) | `domain`, `ip` | `cli` | Go install / GitHub release binary (`projectdiscovery/dnsx`); **Go not installed locally** | `free-oss` (MIT) |
| 45 | L64 | **Trident** | Keyless Network OSINT CLI (Go) | `domain`, `ip`, `email` (PGP) | `cli` | Go install (`tbckr/trident`); **Go not installed locally** | `free-oss` (explicitly keyless/no-registration) |
| 46 | L65 | **Metagoofil** | Public Document Metadata CLI | `domain` | `cli` | GitHub `laramies/metagoofil`. Not installed locally | `free-oss` (often rate-limited by Google search scraping) |
| 47 | L66 | **DNSDumpster** | Web Recon Portal | `domain` | `url` / `manual` | Web `https://dnsdumpster.com` | `free-web` (CSRF/CAPTCHA on form; best as `url`/`manual` link) |
| 48 | L67 | **ViewDNS** | Web Network Toolkit | `domain`, `ip`, `email` | `url` | Web `https://viewdns.info` | `free-web` (free web endpoints; paid API tier ignored) |
| 49 | L68 | **WHOIS Lookup (ICANN)** *(also Bellingcat L43)* | Official RDAP/WHOIS Web Portal | `domain`, `ip` | `url` | Web `https://lookup.icann.org` (+ free official RDAP JSON endpoints!) | `free-web` |

#### Section 5: Image, Video & Geolocation (GEOINT) (Rows 50–60)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 50 | L74 | **ExifTool** *(also Bellingcat L25)* | File Metadata CLI | `image`, `video`, `document` (file path) | `cli` | `exiftool.org` Windows binary. **Not installed on PATH locally** | `free-oss` (Perl/GPL; 100% offline/safe) |
| 51 | L75 | **Azimut** | Local GEOINT Workbench | `image`, `video`, `location`, `coordinates`, `date` | `manual` / `cli` | **PyPI `azimut` = OK (`0.3.4`)**, `pipx` not installed. Not installed locally | `free-oss` (offline sun/moon/coord conversion + GUI workbench) |
| 52 | L76 | **GeoINT (marouane53)** | AI Agent Skill / Prompt Repo | `image`, `video` | `reference` / `manual` | GitHub `marouane53/GeoINT` | `free-oss` — AI agent skill workflow, not a standalone binary |
| 53 | L77 | **Refloow-Geo-Forensics** | Local Desktop/Batch Forensics Tool | `image`, `video` | `manual` / `cli` | GitHub `Refloow/Refloow-Geo-Forensics` | `free-oss` (local batch EXIF/GPS timeline visualizer) |
| 54 | L78 | **FotoForensics** | Web ELA/Metadata Analyzer | `image` | `manual` / `url` | Web `https://fotoforensics.com` | `free-web` (requires image upload or public image URL) |
| 55 | L79 | **InVID Toolkit** | Browser Extension | `image`, `video` | `manual` | `https://www.invid-project.eu` (Chrome/Firefox WeVerify extension) | `free-web` (`needs_human` browser extension) |
| 56 | L80 | **TinEye** *(also Bellingcat L95)* | Reverse Image Search Web | `image` | `manual` / `url` | Web `https://tineye.com` | `free-with-caveat` (free web reverse search for non-commercial use with query limits; API is paid) |
| 57 | L81 | **SunCalc** *(also Bellingcat L90)* | Web Sun/Shadow Simulator | `location`, `coordinates`, `date` | `url` | Web `https://www.suncalc.org` (accepts `#/lat,lon,zoom/date/time` URL params!) | `free-web` |
| 58 | L82 | **Sentinel Hub EO Browser** | Web Satellite Imagery Portal | `location`, `coordinates`, `date` | `url` / `manual` | Web `https://apps.sentinel-hub.com/eo-browser/` | `free-web` (browsing & standard imagery free; advanced Copernicus features optional signup) |
| 59 | L83 | **Mapillary** *(also Bellingcat L53)* | Street-Level Imagery Web/API | `location`, `coordinates` | `url` | Web `https://www.mapillary.com/app/` | `free-web` (free browsing; API needs free client token) |
| 60 | L84 | **YouTube DataViewer (Amnesty)** | Web Video Metadata Checker | `video` (YouTube URL) | `url` / `manual` | Web `https://citizenevidence.amnestyusa.org` | `free-web` (note: tool availability has occasionally fluctuated; verify live or use `yt-dlp`/YouTube metadata) |

#### Section 6: Social Media Intelligence (SOCMINT) (Rows 61–72)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 61 | L90 | **Sherlock / Maigret** *(DUPLICATE ref of Rows 20–21)* | Combined Cross-Reference | `username` | `cli` | Points to L34 & L35 | `free-oss` — omit as separate registry entry; already covered by `sherlock` and `maigret` |
| 62 | L91 | **Social Analyzer** *(DUPLICATE of Row 31 / L45)* | Username Profiler | `username`, `name` | `cli` | Duplicate of L45 | `free-oss` — merge into single entry |
| 63 | L92 | **Blackbird** *(DUPLICATE of Row 30 / L44)* | Username/Email CLI | `username`, `email` | `cli` | Duplicate of L44 (`blackbird-osint` 404) | `free-oss` — merge into single entry |
| 64 | L93 | **OSRFramework** *(DUPLICATE of Row 33 / L47)* | Python OSINT Suite | `username`, `email`, `domain`, `phone` | `cli` | Duplicate of L47 | `free-oss` — merge into single entry |
| 65 | L94 | **Socid-extractor** | Profile Metadata Extractor CLI | `username` / profile URL | `cli` | **PyPI `socid-extractor` = OK (`0.1.2`)**. Not installed locally | `free-oss` |
| 66 | L95 | **Gitrecon** | GitHub OSINT CLI | `username`, `email` | `cli` | **PyPI `gitrecon` = HTTP 404** (listed `pip install gitrecon` is broken); install from GitHub. Not installed locally | `free-oss` |
| 67 | L96 | **Investigo** | Username Checker CLI (Go) | `username` | `cli` | Go install (`tdh8316/investigo`); **Go not installed locally** | `free-oss` |
| 68 | L97 | **Tookie-OSINT** | Username Recon CLI/Web | `username` | `cli` | GitHub `Alfredredbird/tookie-osint`. Not installed locally | `free-oss` |
| 69 | L98 | **Snoop** | Russian-Focused Username CLI | `username` | `cli` | **PyPI `snoop` = `0.6.1` WRONG PACKAGE (Python debugger!)**; real OSINT tool is GitHub `snooppr/snoop`. Not installed locally | `free-oss` (CRITICAL: never `pip install snoop`; clone `snooppr/snoop` or skip) |
| 70 | L99 | **UserRecon** | Bash Username Script | `username` | `cli` | GitHub `wishihab/userrecon` (Bash script; unmaintained/many false positives on Windows without Git Bash/WSL) | `free-oss` (low reliability compared to Sherlock/Maigret) |
| 71 | L100 | **Xquik** | X/Twitter Scraper / MCP / API | `username`, `query` | `manual` / `cli` | GitHub `Xquik-dev/x-twitter-scraper` | `free-with-caveat` — scraper repo is MIT, **hosted `xquik.com` API is pay-as-you-go!** Enforce local/free-only or exclude hosted API |
| 72 | L101 | **OWASP SocialOSINTAgent** | AI Social Activity Agent | `username`, `name` | `cli` | OWASP / GitHub (`OWASP` SocialOSINTAgent). Not installed locally | `free-oss` (requires LLM key / scraping setup) |

#### Section 7: Dark Web & Paste Site OSINT (Rows 73–79)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 73 | L107 | **AIL Framework** | Heavy Server Platform | `domain`, `email`, `ip`, `username`, `any` | `manual` | GitHub `CIRCL/AIL-framework` (full Redis/Flask/Tor infrastructure) | `free-oss` — server deployment, not lightweight per-run CLI |
| 74 | L108 | **Prying Deep** | Dark Web Crawler CLI | `query`, `domain` (.onion) | `cli` / `manual` | GitHub `iudicium/pryingdeep`. Not installed locally | `free-oss` (requires Tor/Docker setup) |
| 75 | L109 | **Darkdump** | Dark Web Search Aggregator CLI | `query`, `email`, `username`, `domain` | `cli` | GitHub `josh0xA/darkdump`. Not installed locally | `free-oss` (queries clearnet Ahmia + Tor engines) |
| 76 | L110 | **PhantomSignal** | OPSEC OSINT Framework CLI | `domain`, `ip`, `username`, `email`, `phone` | `cli` | **PyPI `phantomsignal` (`1.30.0`) -> RENAMED to `deadrecon` (`1.31.2`)**. Not installed locally | `free-oss` |
| 77 | L111 | **Ahmia** | Clearnet Tor Search Engine | `query`, `email`, `username`, `domain` | `url` | Web `https://ahmia.fi/search/?q={query}` | `free-web` (safe clearnet index of `.onion` sites) |
| 78 | L112 | **OnionLand** | Clearnet `.onion` Search Engine | `query` | `url` | Web `https://onionlandsearchengine.com` | `free-web` |
| 79 | L113 | **Tor Project** | Anonymity Browser / Daemon | `none (transport)` | `manual` | `https://www.torproject.org`; **Tor not installed locally** | `free-oss` — infrastructure/transport dependency for `.onion` inspection |

#### Section 8: Cryptocurrency & Blockchain OSINT (Rows 80–82)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 80 | L119 | **Crypttrace** | Multi-Chain Crypto CLI | `wallet` (ETH, BTC, TRX, SOL, TON) | `cli` | **PyPI `crypttrace` = OK (`0.38.0`)**. Not installed locally | `free-oss` (uses public blockchain explorers/RPCs) |
| 81 | L120 | **BitCraft** | Bitcoin Transaction Intelligence CLI | `wallet` (BTC), `ip` | `cli` | **PyPI `bitcraft` = OK (`0.1.4`)**, GitHub `RohanOnKeys/bitcraft`. Not installed locally | `free-oss` (distinct from Clockwork Labs' BitCraft MMORPG) |
| 82 | L121 | **DexScraper** | DEX Token Scraper CLI/SDK | `wallet` / token contract | `cli` | **PyPI `dexscraper` = OK (`1.1.0`)**, GitHub `vincentkoc/dexscraper`. Not installed locally | `free-oss` |

#### Section 9: Browser Extensions & Local Utilities (Rows 83–86)
| # | Line | Tool | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 83 | L127 | **IntelHub** | Chrome/Firefox Browser Extension | `any` (active webpage / text / image) | `manual` | GitHub `tomsec8/IntelHub` | `free-oss` (`needs_human` browser extension) |
| 84 | L128 | **Stalker Search** | Rust Scanner + Firefox Extension | `name`, `email`, `phone` | `cli` / `manual` | GitHub `Venky7514/Stalker-Search` | `free-oss` (zero telemetry) |
| 85 | L129 | **SingleFile** | Browser Ext / CLI Archiver | `url` / webpage | `manual` / `cli` | GitHub `gildas-lormeau/SingleFile` (also `single-file-cli` via npm; Node/npm installed, CLI not installed) | `free-oss` (evidence preservation) |
| 86 | L130 | **Whoogle** | Self-Hosted Meta-Search | `query`, `any` | `url` / `manual` | GitHub `benbusby/whoogle-search` (self-hosted Docker/Python) | `free-oss` |

#### Section 10: Learning & Methodology Resources (Rows 87–90)
| # | Line | Resource | Type | Accepts | Mode | Install / Source Check | Cost / Safety Status |
|---|---|---|---|---|---|---|---|
| 87 | L136 | **Bellingcat's Online Investigation Toolkit** | Methodology Portal / Toolkit | `none (guide)` | `reference` | `https://www.bellingcat.com` / GitBook | `free-web` (parent of `TOOL_LIST_BELLINGCAT.md`) |
| 88 | L137 | **IntelTechniques** | Methodology Portal / Tools | `none (guide)` | `reference` | `https://inteltechniques.com` | `free-web` (parent of `TOOL_LIST_INTEL_TECHNIQUES.md`) |
| 89 | L138 | **OSINT Techniques** | Methodology Guide | `none (guide)` | `reference` | `https://inteltechniques.com` | `free-web` (reference methodology; books are commercial, site tools are mixed free) |
| 90 | L139 | **The Hitchhiker's Guide to OSINT** | Learning Guide | `none (guide)` | `reference` | GitHub / Web | `free-web` (educational resource; not target-executable) |

---

### Part B — `<PARALLAX_ROOT>\TOOL_LIST_BELLINGCAT.md` (All 113 Rows Checked)

> Note: Every entry in `TOOL_LIST_BELLINGCAT.md` currently lacks `url`, `cli`, and `accepts` columns in the source Markdown. The table below maps every row's real tool type, accepted entity inputs, recommended PARALLAX execution mode, cross-list overlap, and cost/access verification.

| # | Line | Tool | Bellingcat Category | Overlap w/ `TOOL_LIST.md`? | Real Tool Type | Accepts Entity Types | Mode | Cost / Access Verification |
|---|---|---|---|---|---|---|---|---|
| 1 | L5 | **4CAT** | Multiple Platforms | No | Self-hosted Web/Docker Toolkit | `query`, `username`, social datasets | `manual` | `free-oss` (MIT; local server setup) |
| 2 | L6 | **Airframes** | Transport | No | Web Aviation Database | `other` (ICAO24, tail number, callsign) | `url` | `free-web` (`airframes.org`) |
| 3 | L7 | **Amazon Rekognition** | Facial Recognition | No | Cloud AWS API / Console | `image` (face comparison) | `manual` | `free-with-caveat` — **Requires AWS account; limited 12-mo/monthly free tier, NOT anonymous zero-cost** |
| 4 | L8 | **Am I Real?** | Misc | No | Web Alignment Overlay Tool | `image` (face portrait) | `manual` | `free-web` (`seintpl.github.io/AmIReal/` — manual upload) |
| 5 | L9 | **Archive.today** | Archiving | No | Web Archiver | `url`, `domain` | `url` | `free-web` (`archive.today` — CAPTCHA may trigger automated hits) |
| 6 | L10 | **Auto Archiver** | Archiving | No | Python CLI / Sheet Tool | `url` (social media post/video) | `cli` / `manual` | `free-oss` (PyPI `auto-archiver`; not installed locally) |
| 7 | L11 | **AutoStitch** | Misc | No | Desktop GUI Software | `image` (overlapping photos) | `manual` | `free-web` (free desktop demo/app for stitching) |
| 8 | L12 | **Aviation Safety Network** | Transport | No | Web Incident Database | `other` (aircraft reg/date/location) | `url` | `free-web` (`asn.flightsafety.org`) |
| 9 | L13 | **Baidu Maps** | Maps / Street View | No | Web Map Service | `location`, `coordinates` | `url` | `free-web` (`map.baidu.com`) |
| 10 | L14 | **Bellingcat Name Variant Search** | People | No | Web Dork Generator | `name` | `url` | `free-oss` (generates Google/DDG/FB permutations) |
| 11 | L15 | **Bellingcat OpenStreetMap Search** | Maps | No | Web OSM Feature Finder | `location`, `coordinates` | `url` / `manual` | `free-oss` (`osm-search.bellingcat.com`) |
| 12 | L16 | **Bing Maps** | Maps / Satellite Imagery | No | Web Map Service | `location`, `coordinates` | `url` | `free-with-caveat` (core web mapping free; developer API is tiered) |
| 13 | L17 | **Blackbird** | Multiple Platforms | **Yes** (`TOOL_LIST.md` L44, L92) | CLI Tool | `username`, `email` | `cli` | `free-oss` (GitHub `p1ngul1n0/blackbird`; PyPI `blackbird-osint` 404) |
| 14 | L18 | **Blender** | Data Organization & Analysis | No | 3D Desktop GUI | `image`, `other` (3D/shadow reconstruction) | `manual` | `free-oss` (not on PATH locally) |
| 15 | L19 | **Chronotrains** | Transport | No | Interactive Rail Reach Map | `location`, `coordinates` | `url` | `free-web` (`chronotrains.com`) |
| 16 | L20 | **Companies House** | Companies & Finance | No | Official UK Corporate Registry | `company`, `name` (officers) | `url` | `free-web` (`find-and-update.company-information.service.gov.uk`) |
| 17 | L21 | **Deep Sea Mining Watch** | Environment & Wildlife | No | Web Vessel Map Portal | `location`, `other` (vessel name/MMSI) | `url` / `manual` | `free-web` (`deepseaminingwatch.org`) |
| 18 | L22 | **DNS History** | Websites | No | Web Passive DNS Lookup | `domain`, `ip` | `url` / `manual` | `free-web` (historically `dnshistory.org` / passive DNS category) |
| 19 | L23 | **Equasis** | Transport | No | Maritime Registry Portal | `company`, `other` (IMO/vessel name) | `manual` | `free-web` (`equasis.org` — requires free account registration) |
| 20 | L24 | **EU consolidated corporate registers (BRIS)** | Companies & Finance | No | Official EU Business Portal | `company` | `url` / `manual` | `free-web` (EU e-Justice BRIS portal) |
| 21 | L25 | **ExifTool** | Images / Metadata | **Yes** (`TOOL_LIST.md` L74) | CLI Tool | `image`, `video`, `document` | `cli` | `free-oss` (not on PATH locally) |
| 22 | L26 | **Face Comparison by ToolPie** | Facial Recognition | No | Web Image Upload Tool | `image` | `manual` | `free-web` (requires uploading 2 images manually) |
| 23 | L27 | **Federal Aviation Administration** | Transport | No | Official US Aircraft Registry | `other` (N-number), `name`, `company` | `url` | `free-web` (`registry.faa.gov`) |
| 24 | L28 | **Forensically** | Misc | No | Web Image Forensics Suite | `image` | `manual` | `free-web` (`29a.ch/photo-forensics/` — local browser canvas) |
| 25 | L29 | **Gephi** | Data Organization & Analysis | No | Desktop Network Graph GUI | `other` (graph CSV/JSON exports) | `manual` | `free-oss` (not installed locally) |
| 26 | L30 | **Geo Data Tool** | Websites | No | Web IP/Domain Geolocation | `ip`, `domain` | `url` | `free-web` (`geodatatool.com`) |
| 27 | L31 | **Ghunt** | Youtube / People | **Yes** (`TOOL_LIST.md` L37) | CLI Tool | `email` | `cli` / `manual` | `free-oss` (PyPI `ghunt 2.3.4`; needs Google cookie auth) |
| 28 | L32 | **Global Fishing Watch** | Transport | No | Web Maritime AIS Map | `location`, `other` (vessel/MMSI) | `url` / `manual` | `free-web` (free registration for full map portal) |
| 29 | L33 | **Google Earth Pro** | Maps / Satellite Imagery | No | Desktop Geospatial GUI | `location`, `coordinates`, `date` | `manual` | `free-web` (free desktop client) |
| 30 | L34 | **Google Flood Hub** | Environment | No | Web Environmental Map | `location`, `coordinates` | `url` | `free-web` (`sites.research.google/floods/`) |
| 31 | L35 | **Google Lens** | Reverse Image Search | No | Web / Browser Visual Search | `image` | `manual` | `free-web` (requires image upload/right-click) |
| 32 | L36 | **Google Maps** | Maps / Street View | No | Web Map Service | `location`, `coordinates` | `url` | `free-web` (`maps.google.com/?q={query}`) |
| 33 | L37 | **GPSJam** | Transport | No | Web GNSS Interference Map | `location`, `date` | `url` | `free-web` (`gpsjam.org`) |
| 34 | L38 | **Grep.app** | Websites | No | Web Code Search Engine | `email`, `username`, `domain`, `query` | `url` | `free-web` (`grep.app/search?q={query}`) |
| 35 | L39 | **Have I Been Pwned** | People | No | Web Breach Checker / Paid API | `email` | `url` / `manual` | `free-with-caveat` — **Web lookup free; automated API PAID!** Must NOT call paid API |
| 36 | L40 | **HERE WeGo** | Maps / Satellite Imagery | No | Web Map Service | `location`, `coordinates` | `url` | `free-web` (`wego.here.com`) |
| 37 | L41 | **Hitta.se** | People | No | Swedish Directory Web Search | `name`, `phone`, `location`, `company` | `url` | `free-web` (`hitta.se` — Sweden-scoped) |
| 38 | L42 | **Hoaxy** | Twitter/X | No | Web Misinformation Graph | `query`, `username`, `domain` | `url` / `manual` | `free-web` (`hoaxy.osome.iu.edu`) |
| 39 | L43 | **ICANN Lookup** | Websites | **Yes** (`TOOL_LIST.md` L68) | Official RDAP Web Lookup | `domain`, `ip` | `url` | `free-web` (`lookup.icann.org`) |
| 40 | L44 | **IDN Checker** | Websites | No | Web Homograph Detector | `domain` | `manual` / `url` | `free-web` |
| 41 | L45 | **Illegal, Unreported, Unregulated Fishing Vessels List** | Transport | No | Searchable Vessel Dataset | `other` (vessel name/IMO), `company` | `url` / `manual` | `free-web` (`iuu-vessels.org`) |
| 42 | L46 | **IMO Registry** | Transport | No | Maritime GISIS Portal | `other` (IMO/vessel), `company` | `manual` | `free-web` (free IMO GISIS guest/public account) |
| 43 | L47 | **Instagram Location Search** | Instagram | No | CLI / Script | `coordinates`, `location` | `cli` / `manual` | `free-oss` (requires Instagram session/login; high rate-limit/ban risk) |
| 44 | L48 | **InstaLoader** | Instagram | No | Python CLI | `username` (Instagram handle) | `cli` | `free-oss` (PyPI `instaloader 4.16.1`; public profiles work without login though Instagram frequently rate-limits anonymous IPs) |
| 45 | L49 | **License Plate Maps** | Transport | No | Reference / Regional Plate Guides | `plate`, `location` | `manual` / `reference` | `free-web` |
| 46 | L50 | **Live ATC** | Transport | No | Web Radio Streams | `location`, `other` (airport ICAO) | `url` / `manual` | `free-web` (`liveatc.net`) |
| 47 | L51 | **Maigret** | People | **Yes** (`TOOL_LIST.md` L35) | CLI Tool | `username` | `cli` | `free-oss` (PyPI `maigret 0.6.7`) |
| 48 | L52 | **MapChecking** | Maps | No | Web Crowd Estimator | `location`, `coordinates` | `manual` | `free-web` (`mapchecking.com` — interactive polygon drawing) |
| 49 | L53 | **Mapillary** | Maps / Street View | **Yes** (`TOOL_LIST.md` L83) | Web Street Imagery | `location`, `coordinates` | `url` | `free-web` |
| 50 | L54 | **MapSwitcher** | Maps | No | Chrome Browser Extension | `coordinates`, `location` | `manual` | `free-oss` (`needs_human` Chrome extension) |
| 51 | L55 | **Meta Content Library** | Facebook | No | Gated Researcher Portal | `query`, `username`, `name` | `manual` | **`restricted`** — explicitly controlled access for approved researchers only |
| 52 | L56 | **Moz Link Explorer** | Websites | No | Web SEO/Backlink Analyzer | `domain` | `manual` | `free-with-caveat` (free account limited to a few queries/month; paid beyond) |
| 53 | L57 | **MW Geofind** | Youtube | No | Web Geo-Video Map Search | `coordinates`, `location`, `query` | `url` / `manual` | `free-web` (`mattw.io/youtube-geofind/`) |
| 54 | L58 | **NASA FIRMS** | Environment | No | Web Thermal/Fire Satellite Map | `location`, `coordinates`, `date` | `url` | `free-web` (`firms.modaps.eosdis.nasa.gov/map/`) |
| 55 | L59 | **NASA Worldview** | Environment | No | Web Satellite Imagery Portal | `location`, `coordinates`, `date` | `url` | `free-web` (`worldview.earthdata.nasa.gov`) |
| 56 | L60 | **Namechk** | Multiple Platforms | **Yes** (`TOOL_LIST.md` L53) | Web Lookup | `username`, `domain` | `url` / `manual` | `free-web` |
| 57 | L61 | **North Data** | Companies & Finance | No | Web EU Corporate Registry | `company`, `name` | `url` / `manual` | `free-with-caveat` (basic profiles free; advanced graph/exports paid) |
| 58 | L62 | **Nullschool Earth Map** | Environment | No | Interactive Weather/Ocean Map | `location`, `coordinates`, `date` | `url` | `free-with-caveat` (core web map free; API/commercial tiers paid) |
| 59 | L63 | **Open Ownership** | Companies & Finance | No | Beneficial Ownership Portal | `company`, `name` | `url` | `free-web` (`register.openownership.org`) |
| 60 | L64 | **OpenAerialMap** | Satellite Imagery | No | Web Aerial/UAV Imagery Portal | `location`, `coordinates` | `url` | `free-web` (`map.openaerialmap.org`) |
| 61 | L65 | **OpenCorporates** | Companies & Finance | No | Global Company Registry | `company`, `name` | `url` | `free-web` (web search free w/ registration/rate limits; API paid) |
| 62 | L66 | **OpenSanctions** | Companies & Finance | No | Sanctions & PEP Database | `name`, `company`, `wallet`, `other` | `url` | `free-oss` (`opensanctions.org/search/?q={query}`) |
| 63 | L67 | **OpenRailwayMap** | Transport | No | Web Rail Infrastructure Map | `location`, `coordinates` | `url` | `free-web` (`openrailwaymap.org`) |
| 64 | L68 | **OpenSky-Network** | Transport | No | Open Flight Tracking Map/API | `location`, `coordinates`, `other` (ICAO24/callsign) | `url` | `free-web` (`opensky-network.org`) |
| 65 | L69 | **OrbTrack** | Maps | No | Web Satellite Orbit Tracker | `date`, `location`, `coordinates` | `url` / `manual` | `free-web` |
| 66 | L70 | **OSINT Tools Map** | Companies & Finance / Maps | No | Interactive Country Directory | `location` (country) | `manual` / `reference` | `free-web` (country-by-country OSINT link map) |
| 67 | L71 | **Overpass Turbo** | Maps | No | Web Overpass QL Query IDE | `location`, `coordinates`, `query` | `url` / `manual` | `free-oss` (`overpass-turbo.eu` — Overpass QL) |
| 68 | L72 | **Police Records Access Project** | People | No | California Law Enforcement DB | `name`, `location` (California) | `url` / `manual` | `free-web` (scope-limited to California) |
| 69 | L73 | **QGIS** | Data Organization & Analysis | No | Desktop GIS Software | `coordinates`, `location`, geo files | `manual` | `free-oss` (not installed locally) |
| 70 | L74 | **Quick geolocation search** | Maps | No | Multi-Map Launcher Web Tool | `coordinates`, `location` | `url` / `manual` | `free-web` |
| 71 | L75 | **RadiTube** | Youtube | No | Radical YT Subtitle Search | `query` | `url` | `free-web` (niche dataset of ~380 channels) |
| 72 | L76 | **RAMMB SLIDER** | Environment | No | Real-time Weather Satellite Web | `location`, `date` | `url` | `free-web` (`rammb-slider.cira.colostate.edu`) |
| 73 | L77 | **RAWGraphs** | Data Organization & Analysis | No | Web Visualization App | `other` (investigation CSV/JSON) | `manual` | `free-oss` (`app.rawgraphs.io`) |
| 74 | L78 | **RedditMetis** | People | No | Web Reddit User Analyzer | `username` (Reddit) | `url` | `free-web` (`redditmetis.com/user/{username}`) |
| 75 | L79 | **RootAbout** | Reverse Image Search | No | Internet Archive Image Search | `image`, `query` | `manual` / `url` | `free-web` |
| 76 | L80 | **RuPEP** | Companies & Finance | No | Regional PEP Database | `name`, `company` | `url` | `free-web` (`rupep.org` — RU/BY/KG/KZ/GE/MD scope) |
| 77 | L81 | **SanctionsExplorer** | Companies & Finance | No | C4ADS Sanctions Portal | `name`, `company`, `other` | `url` | `free-web` (`sanctionsexplorer.org`) |
| 78 | L82 | **Satellites.pro** | Maps / Satellite Imagery | No | Multi-Provider Satellite Map | `location`, `coordinates` | `url` | `free-web` (`satellites.pro`) |
| 79 | L83 | **Search by Image** | Reverse Image Search | No | Browser Extension | `image` | `manual` | `free-oss` (`needs_human` browser extension) |
| 80 | L84 | **Search4Faces** | Facial Recognition | No | Web Face Search (VK/OK/TikTok/CH) | `image` (face) | `manual` | `free-web` (`search4faces.com` — requires manual face upload) |
| 81 | L85 | **ShadeMap** | Maps | No | Web Terrain/Building Shadow Sim | `location`, `coordinates`, `date` | `url` | `free-web` (`shademap.app`) |
| 82 | L86 | **Shadow Finder** | Maps | No | Web Shadow-Length Geolocator | `date`, `other` (shadow ratio) | `manual` | `free-oss` (Bellingcat Shadow Finder) |
| 83 | L87 | **Sherlock** | People | **Yes** (`TOOL_LIST.md` L34) | CLI Tool | `username` | `cli` | `free-oss` (PyPI `sherlock-project 0.16.2`) |
| 84 | L88 | **Social Searcher** | Multiple Platforms / FB / IG / X | No | Web Social Search Engine | `username`, `query` | `url` / `manual` | `free-with-caveat` (free web search w/ daily caps; monitoring/API paid) |
| 85 | L89 | **Species+** | Environment | No | CITES Wildlife Database | `query` (species/country) | `url` | `free-web` (`speciesplus.net`) |
| 86 | L90 | **SunCalc** | Maps | **Yes** (`TOOL_LIST.md` L81) | Web Sun Simulator | `location`, `coordinates`, `date` | `url` | `free-web` (`suncalc.org`) |
| 87 | L91 | **Telegram Group Joiner** | Telegram | No | Open-Source Web/Client Tool | `other` (Telegram group links) | `manual` | `free-oss` (MIT; **requires user Telegram account** — use research account only) |
| 88 | L92 | **Telegram Phone Number Checker** | Telegram | No | Python CLI | `phone` | `cli` / `manual` | `free-oss` (**requires Telegram API credentials & user account**) |
| 89 | L93 | **Tencent Maps** | Maps / Street View | No | Web/Desktop Map Service | `location`, `coordinates` | `url` | `free-web` (`map.qq.com`) |
| 90 | L94 | **The Information Laundromat** | Websites | No | Web Disinformation/Infra Analyzer | `domain`, `url` | `url` / `manual` | `free-web` |
| 91 | L95 | **TinEye** | Reverse Image Search | **Yes** (`TOOL_LIST.md` L80) | Web Reverse Image Search | `image` | `manual` / `url` | `free-with-caveat` (non-commercial limits; API paid) |
| 92 | L96 | **Twitter Video Downloader** | Twitter/X | No | Web Media Downloader | `url` (X/Twitter status) | `manual` / `url` | `free-web` |
| 93 | L97 | **Twitter/X Location Search** | Twitter/X | No | X Search Query Technique | `coordinates`, `location`, `query` | `url` | `free-web` (`x.com/search?q=geocode:...` — viewing results on X often requires login) |
| 94 | L98 | **Twitter/X Advanced Search** | Twitter/X | No | Native X Search UI | `username`, `query`, `date` | `url` / `manual` | `free-web` (`x.com/search-advanced` — X login often required) |
| 95 | L99 | **UN Comtrade Database** | Companies & Finance | No | UN Trade Portal | `company`, `location` (country), `query` | `url` / `manual` | `free-with-caveat` (public free tier available) |
| 96 | L100 | **Urlscan** | Websites | No | Web URL/Domain Scanner | `domain`, `ip`, `url` | `url` | `free-web` (`urlscan.io/search/#...` — free public search & scans) |
| 97 | L101 | **USA court case databases** | People | No | Web Legal Portals | `name`, `company` | `manual` / `url` | `free-with-caveat` (free portals like CourtListener/RECAP; PACER itself charges per page beyond threshold) |
| 98 | L102 | **Uwazi** | Data Organization & Analysis | No | Open-Source Evidence Platform | `other` (case docs/evidence) | `manual` | `free-oss` (self-hosted HURIDOCS database) |
| 99 | L103 | **Wayback Machine** | Archiving | No | Web Archive + CDX API | `domain`, `url` | `url` | `free-web` (`web.archive.org/web/*/{target}`) |
| 100 | L104 | **Web Archives** | Archiving | No | Browser Extension | `url`, `domain` | `manual` | `free-with-caveat` (free on Chrome/Firefox/Opera; Safari app is paid) |
| 101 | L105 | **What CMS** | Websites | No | Web Tech Stack Detector | `domain` | `url` / `manual` | `free-with-caveat` (`whatcms.org` — free web lookup w/ limits; API tiered) |
| 102 | L106 | **what3words** | Maps | No | Geocoding Web/App | `location`, `coordinates`, `other` (3-word address) | `url` / `manual` | `free-web` (`what3words.com`) |
| 103 | L107 | **WhatsMyName** | Multiple Platforms | **Yes** (`TOOL_LIST.md` L52) | Web Tool / Open Dataset | `username` | `url` / `cli` | `free-oss` & `free-web` |
| 104 | L108 | **Who posted what?** | Facebook | No | Web Facebook Search Helper | `query`, `date`, `username` | `manual` | `free-web` (`whopostedwhat.com` — requires logged-in Facebook session) |
| 105 | L109 | **Wikimapia** | Maps | No | Collaborative Map Portal | `location`, `coordinates` | `url` | `free-web` (`wikimapia.org`) |
| 106 | L110 | **Wikipedia list of company registers** | Companies & Finance | No | Reference Directory | `location` (country), `company` | `reference` / `url` | `free-web` |
| 107 | L111 | **WildEye** | Environment | No | Wildlife Trade Database | `name`, `company`, `location`, `query` | `url` | `free-web` |
| 108 | L112 | **Wildlife Trade Portal** | Environment | No | TRAFFIC Wildlife Portal | `location`, `query` | `url` | `free-web` (`wildlifetradeportal.org`) |
| 109 | L113 | **World Database on Protected and Conserved Areas** | Environment | No | ProtectedPlanet Map/DB | `location`, `coordinates` | `url` | `free-web` (`protectedplanet.net`) |
| 110 | L114 | **xIFr** | Images / Metadata | No | Firefox Browser Extension | `image` | `manual` | `free-oss` (`needs_human` Firefox extension for EXIF/IPTC/XMP) |
| 111 | L115 | **Yandex Maps** | Maps / Street View | No | Web Map Service | `location`, `coordinates` | `url` | `free-web` (`yandex.com/maps`) |
| 112 | L116 | **Zeeschuimer** | Data Organization & Analysis | No | Browser Extension (w/ 4CAT) | `username`, `query` (live browsing capture) | `manual` | `free-oss` (`needs_human` Firefox extension) |
| 113 | L117 | **Zotero** | Data Organization & Analysis | No | Desktop Reference Manager | `other` (citations/PDFs/web snapshots) | `manual` | `free-with-caveat` (free open-source desktop app; optional paid cloud storage) |

---

### Part C — `<PARALLAX_ROOT>\TOOL_LIST_INTEL_TECHNIQUES.md` (All 25 Categories + All 16 Buttons Checked)

#### Table 1: All 25 Category Assessments (Lines 5–29)
> **Critical Completeness Note:** Only **Category #1 (Search Engines)** has its individual tool buttons listed in `TOOL_LIST_INTEL_TECHNIQUES.md`. Categories #2–#25 are assessed here at the category level only and still need their free-only individual tool buttons populated if PARALLAX is to execute them natively.

| Cat # | Line | Category (Tool Page) | File Rating | Accepts Entity Types | Tool Buttons Expanded in File? | Policy & Handling in PARALLAX |
|---|---|---|---|---|---|---|
| 1 | L5 | **Search Engines** | `✅ Yes` (Fully Free) | `any`, `name`, `username`, `email`, `phone`, `domain`, `company`, `location` | **Yes (16 rows below)** | Ready for `url` query generation (excluding `Populate All` UI helper) |
| 2 | L6 | **Facebook** | `⚠️ Mixed` | `name`, `username`, `social_handles`, `location` | **No (Missing)** | Must add only free FB/Google dork buttons; exclude freemium profile aggregators |
| 3 | L7 | **X (Twitter)** | `⚠️ Mixed` | `username`, `social_handles`, `query`, `date`, `coordinates` | **No (Missing)** | Must add only native X search URLs & free dorks; exclude freemium scrapers |
| 4 | L8 | **Instagram** | `⚠️ Mixed` | `username`, `social_handles`, `location` | **No (Missing)** | Must add only free IG dorks/queries; mark login-gated buttons `needs_human` |
| 5 | L9 | **LinkedIn** | `⚠️ Mixed` | `name`, `company`, `username`, `domain` | **No (Missing)** | Must add only free Google/Bing LinkedIn dorks (`site:linkedin.com/...`) |
| 6 | L10 | **Communities** | `⚠️ Mixed` | `username`, `query`, `email` | **No (Missing)** | Must add only free Reddit/forum/GitHub/HN search URLs |
| 7 | L11 | **Email Addresses** | `⚠️ Mixed` | `email` | **No (Missing)** | Keep free dorks, Gravatar/PGP/HIBP web; **exclude Dehashed, IntelX, paid lookups** |
| 8 | L12 | **Usernames** | `✅ Yes` (Fully Free) | `username` | **No (Missing)** | Ready to populate free URL templates (`whatsmyname`, GitHub, Reddit, dorks) |
| 9 | L13 | **Names** | `✅ Yes` (Fully Free) | `name`, `location` | **No (Missing)** | Ready to populate exact-phrase & permutation dorks |
| 10 | L14 | **Addresses** | `⚠️ Mixed` | `location`, `coordinates` | **No (Missing)** | Keep free maps/search dorks; exclude freemium people-search brokers |
| 11 | L15 | **Telephone Numbers** | `⚠️ Mixed` | `phone` | **No (Missing)** | Keep format-permutation dorks (`555-0100`, `5550100`); exclude paid carrier/broker lookups |
| 12 | L16 | **Maps** | `✅ Yes` (Fully Free) | `location`, `coordinates` | **No (Missing)** | Ready to populate free map/satellite URL templates |
| 13 | L17 | **Documents** | `⚠️ Mixed` | `domain`, `name`, `company`, `query` | **No (Missing)** | Keep `filetype:pdf/docx/xlsx` search dorks; exclude paid document stores |
| 14 | L18 | **Pastes** | `⚠️ Mixed` | `email`, `username`, `domain`, `phone`, `query` | **No (Missing)** | Keep `site:pastebin.com`, `site:gist.github.com` dorks; exclude paid paste aggregators |
| 15 | L19 | **Images** | `✅ Yes` (Fully Free) | `image` | **No (Missing)** | Ready to populate free reverse-image/EXIF web links |
| 16 | L20 | **Videos** | `✅ Yes` (Fully Free) | `video`, `query` | **No (Missing)** | Ready to populate YouTube/Vimeo/TikTok/archive search URLs |
| 17 | L21 | **Domains** | `⚠️ Mixed` | `domain` | **No (Missing)** | Keep free RDAP/WHOIS/crt.sh/DNS/Wayback URLs; exclude paid historical DNS |
| 18 | L22 | **IP Addresses** | `✅ Yes` (Fully Free) | `ip` | **No (Missing)** | Ready to populate BGP/ASN/RDAP/GeoIP/abuseipdb web URLs |
| 19 | L23 | **Business & Government** | `⚠️ Mixed` | `company`, `name` | **No (Missing)** | Keep SEC/OpenCorporates/gov dorks; exclude paid business credit DBs |
| 20 | L24 | **Vehicles** | `⚠️ Mixed` | `plate`, `other` (VIN) | **No (Missing)** | Keep free NHTSA VIN decoder & public plate dorks; exclude paid Carfax/vehicle history |
| 21 | L25 | **Virtual Currencies** | `✅ Yes` (Fully Free) | `wallet` | **No (Missing)** | Ready to populate free block explorers (Etherscan/Blockchain.com/Mempool/Solscan) |
| 22 | L26 | **Breaches & Leaks** | `⚠️ Mixed` | `email`, `username`, `domain` | **No (Missing)** | Keep free HIBP web link & public leak dorks; **exclude Dehashed, IntelX** |
| 23 | L27 | **Live Audio Streams** | `✅ Yes` (Fully Free) | `location`, `query` | **No (Missing)** | Ready to populate Broadcastify/WebSDR/LiveATC links |
| 24 | L28 | **Live Video Streams** | `✅ Yes` (Fully Free) | `location`, `query` | **No (Missing)** | Ready to populate Insecam/EarthCam/public webcam search links |
| 25 | L29 | **APIs** | `✅ Yes` (Fully Free) | `domain`, `ip`, `wallet`, `email` | **No (Missing)** | Ready to populate free keyless JSON endpoints (RDAP, crt.sh, ip-api/ipinfo free, Wayback CDX) |

#### Table 2: Individual Tool Buttons Listed in `TOOL_LIST_INTEL_TECHNIQUES.md` (All 16 Rows Checked, Lines 34–49 — Category #1 Only)
| # | Line | Tool Button | External Service | Cost in File | Real Type | Accepts | Mode | Notes / URL Template Behavior |
|---|---|---|---|---|---|---|---|---|
| 1 | L34 | **Populate All** | `(Fills all fields; no external query)` | Free | Local JS Form Helper | `none` | `ui_helper` | **NOT an OSINT query** — skip during execution (already handled automatically by PARALLAX) |
| 2 | L35 | **Google** | Google Web Search | Free | Search Engine | `any` | `url` | `https://www.google.com/search?q={query}` |
| 3 | L36 | **Google Date** | Google Date-Range Search | Free | Search Engine | `any`, `date` | `url` | Google search with `before:` / `after:` or `tbs=cdr:1` date filters |
| 4 | L37 | **Google News** | Google News | Free | News Search | `name`, `company`, `location`, `query` | `url` | `https://news.google.com/search?q={query}` |
| 5 | L38 | **Google FTP** | Google FTP Search Dork | Free | Search Dork | `domain`, `name`, `company`, `query` | `url` | Google dork `inurl:ftp -inurl:(http|https) {query}` |
| 6 | L39 | **Google Index** | Google Index.of Dork | Free | Search Dork | `domain`, `name`, `company`, `query` | `url` | Google dork `intitle:"index.of" {query}` |
| 7 | L40 | **Google Scholar** | Google Scholar | Free | Academic Search | `name`, `company`, `query` | `url` | `https://scholar.google.com/scholar?q={query}` |
| 8 | L41 | **Google Patents** | Google Patents | Free | Patent Search | `name`, `company`, `query` | `url` | `https://patents.google.com/?q={query}` |
| 9 | L42 | **Bing** | Bing Web Search | Free | Search Engine | `any` | `url` | `https://www.bing.com/search?q={query}` |
| 10 | L43 | **Bing News** | Bing News | Free | News Search | `name`, `company`, `location`, `query` | `url` | `https://www.bing.com/news/search?q={query}` |
| 11 | L44 | **Yahoo** | Yahoo Search | Free | Search Engine | `any` | `url` | `https://search.yahoo.com/search?p={query}` |
| 12 | L45 | **Yandex** | Yandex Search | Free | Search Engine | `any` | `url` | `https://yandex.com/search/?text={query}` |
| 13 | L46 | **Baidu** | Baidu Search | Free | Search Engine | `any` | `url` | `https://www.baidu.com/s?wd={query}` |
| 14 | L47 | **Searx** | Searx Meta-Search | Free | Meta-Search | `any` | `url` | Needs configurable public/local SearXNG instance URL (`{searx_base}/search?q={query}`) |
| 15 | L48 | **DuckDuckGo** | DuckDuckGo | Free | Search Engine | `any` | `url` | `https://duckduckgo.com/?q={query}` |
| 16 | L49 | **StartPage** | StartPage | Free | Search Engine | `any` | `url` | `https://www.startpage.com/sp/search?query={query}` |

---

### Part D — Unified Reconciliation Summary Across All 3 Files

| Metric | Count | Breakdown / Notes |
|---|---:|---|
| **Total rows in `TOOL_LIST.md`** | **5,211** | 90 original Core + 485 `osintshifu` + 1,270 `arsenal` + 1,400 `jivoi` + 45 `awelist` + 228 `Curated-Modern` + 1,693 `Astrosp` |
| **Total rows in `TOOL_LIST_BELLINGCAT.md`** | **113** | All 113 rows unique within the file |
| **Total rows in `TOOL_LIST_INTEL_TECHNIQUES.md`** | **41** | 25 Category assessment rows (`11` `✅ Yes`, `14` `⚠️ Mixed`) + 16 Search Engine button rows |
| **Raw tool/resource rows across all 3 files** | **5,340** | `5,211 + 113 + 16` (excluding the 25 category-assessment summary rows) |
| **Duplicates removed across all sources** | **1,209** | `62` from original + `osintshifu` + `1,147` overlaps across the 5 master awesome-lists |
| **Deduplicated unique entries across entire ecosystem** | **4,131** | `642` prior unique + `3,489` brand-new unique entries from the 5 expanded master repositories |
| **Actionable CLI tools (`cli`)** | **780** | `365` prior + `415` new CLI / source-repo tools |
| **Actionable Web/Dork/Portal lookups (`url`)** | **2565** | `90` prior + `2475` new free web search portals & databases |
| **Human/GUI/Extension/Bot/Freemium tools (`manual`)** | **366** | `60` prior + `306` new (`freemium`, GUI, extensions, Telegram bots, login-gated) |
| **AI-Agent / MCP Server tools (`mcp_agent`)** | **88** | `62` prior + `26` new |
| **Agent Skill Packs & Workflow Libraries (`skill_reference`)** | **68** | `50` prior + `18` new |
| **Reference Guides, Communities & Awesome Lists (`reference`)** | **116** | `13` prior + `103` new (`training`, `books`, `blogs`, `communities`, `lists`) |
| **Non-query UI helper (`ui_helper`)** | **1** | `Populate All` (IntelTechniques) |
| **Rejected Paid/Commercial entries (`excluded_paid`)** | **29** | Commercial/paid tools (`Pipl`, `BeenVerified`, `DeHashed`, `Snusbase`, `Chainalysis`, etc.) — rejected by `cost == free` gate |
| **Blocked Offensive/Exploitation entries (`blocked_policy`)** | **101** | RATs, phishing kits, exploit frameworks, password crackers — blocked by §12 passive-OSINT-only guardrail |
| **Security-blocked Malware Risk (`blocked`)** | **1** | `Spyder OSINT` (`Zeeeepa/spyder-osint2` — PyStoreRAT threat alert) |
| **Physical Hardware devices (`hardware`)** | **16** | RF/hardware devices (`HackRF One`, `Flipper Zero`, `Bus Pirate`, etc.) — non-software |
| **Missing IntelTechniques tool buttons** | **24 categories** | Categories #2–#25 are assessed in `TOOL_LIST_INTEL_TECHNIQUES.md` but have not yet had their free individual buttons expanded |

---

### Part E — `osintshifu/awesome-osint-repos` Expanded Catalogue (All 485 Repositories Checked)

> Every single one of the **485** unique repositories from `osintshifu/awesome-osint-repos` (now appended in full to `<PARALLAX_ROOT>\TOOL_LIST.md`) checked individually below.

| # | Project | Category | Target Input | PARALLAX Accepts | Type / Runtime | License | Mode | Overlap w/ Existing Core/Bellingcat | Cost / API / Safety Check |
|---|---|---|---|---|---|---|---|---|---|
| 1 | [**GHunt**](https://github.com/mxrch/GHunt) | Identity | Name | `name` | Python | Unspecified | `cli` | Bellingcat: Ghunt, Core: GHunt | free-oss (account/session/API auth caveat — use dedicated research account) |
| 2 | [**username-anarchy**](https://github.com/urbanadventurer/username-anarchy) | Identity | Username | `username` | Ruby | MIT | `cli` | Core: username-anarchy | free-oss |
| 3 | [**vesper**](https://github.com/krishpranav/vesper) | Identity | Username | `username` | Rust | MIT | `cli` | No (New) | free-oss |
| 4 | [**Holehe**](https://github.com/megadose/holehe) | Identity | Email | `email` | Python | GPL-3.0 | `cli` | Core: Holehe | free-oss |
| 5 | [**h8mail**](https://github.com/khast3x/h8mail) | Identity | Email | `email` | Python | Unspecified | `cli` | Core: h8mail | free-oss (local/free sources keyless; paid breach APIs optional) |
| 6 | [**pwnedOrNot**](https://github.com/thewhiteh4t/pwnedOrNot) | Identity | Email | `email` | Python | MIT | `cli` | Core: pwnedOrNot | free-oss (HIBP v3 API requires paid key) |
| 7 | [**Zehef**](https://github.com/N0rz3/Zehef) | Identity | Email | `email` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 8 | [**iKy**](https://github.com/kennbroorg/iKy) | Identity | Email | `email` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 9 | [**mailcat**](https://github.com/sharsil/mailcat) | Identity | Email | `email` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 10 | [**glit**](https://github.com/shadawck/glit) | Identity | Email | `email` | Rust | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 11 | [**PhoneInfoga**](https://github.com/sundowndev/phoneinfoga) | Identity | Phone Number | `phone` | Go | GPL-3.0 | `cli` | Core: PhoneInfoga | free-oss |
| 12 | [**Phunter**](https://github.com/N0rz3/Phunter) | Identity | Phone Number | `phone` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 13 | [**odnoklassniki-checker**](https://github.com/OSINT-mindset/odnoklassniki-checker) | Identity | Phone Number | `phone` | Python | MIT | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 14 | [**theHarvester**](https://github.com/laramies/theHarvester) | Infrastructure | Domain | `domain` | Python | GPL-2.0 | `cli` | Core: theHarvester | free-oss (install from GitHub; PyPI is 0.0.1 stub) |
| 15 | [**Amass**](https://github.com/owasp-amass/amass) | Infrastructure | Domain | `domain` | Go | Unspecified | `cli` | Core: Amass | free-repo (license field empty in CSV; verify repo LICENSE) |
| 16 | [**Subfinder**](https://github.com/projectdiscovery/subfinder) | Infrastructure | Domain | `domain` | Go | MIT | `cli` | Core: Subfinder | free-oss |
| 17 | [**BBOT**](https://github.com/blacklanternsecurity/bbot) | Infrastructure | Domain | `domain` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 18 | [**OneForAll**](https://github.com/shmilylty/OneForAll) | Infrastructure | Domain | `domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 19 | [**reconFTW**](https://github.com/six2dez/reconftw) | Infrastructure | Domain | `domain` | Shell | MIT | `cli` | No (New) | free-oss |
| 20 | [**dnstwist**](https://github.com/elceef/dnstwist) | Infrastructure | Domain | `domain` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 21 | [**Knockpy**](https://github.com/guelfoweb/knockpy) | Infrastructure | Domain | `domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 22 | [**Findomain**](https://github.com/Findomain/Findomain) | Infrastructure | Domain | `domain` | Rust | GPL-3.0 | `cli` | No (New) | free-oss |
| 23 | [**FinalRecon**](https://github.com/thewhiteh4t/FinalRecon) | Infrastructure | Domain | `domain` | Python | MIT | `cli` | No (New) | free-oss |
| 24 | [**dnsx**](https://github.com/projectdiscovery/dnsx) | Infrastructure | Domain | `domain` | Go | MIT | `cli` | Core: dnsx | free-oss |
| 25 | [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) | Infrastructure | Domain | `domain` | Python | MIT | `cli` | No (New) | free-oss |
| 26 | [**domain-digger**](https://github.com/wotschofsky/domain-digger) | Infrastructure | Domain | `domain` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 27 | [**dnsgen**](https://github.com/AlephNullSK/dnsgen) | Infrastructure | Domain | `domain` | Python | MIT | `cli` | No (New) | free-oss |
| 28 | [**openSquat**](https://github.com/atenreiro/opensquat) | Infrastructure | Domain | `domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 29 | [**subscraper**](https://github.com/m8sec/subscraper) | Infrastructure | Domain | `domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 30 | [**Subdominator**](https://github.com/RevoltSecurities/Subdominator) | Infrastructure | Domain | `domain` | Python | MIT | `cli` | No (New) | free-oss |
| 31 | [**IVRE**](https://github.com/ivre/ivre) | Infrastructure | IP Address | `ip` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 32 | [**Uncover**](https://github.com/projectdiscovery/uncover) | Infrastructure | IP Address | `ip` | Go | MIT | `cli` | No (New) | free-oss |
| 33 | [**IPinfo CLI**](https://github.com/ipinfo/cli) | Geolocation | IP Address; ASN | `ip, other (asn)` | Go | Apache-2.0 | `cli` | No (New) | free-oss |
| 34 | [**asn**](https://github.com/nitefood/asn) | Geolocation | IP Address; ASN | `ip, other (asn)` | Shell | MIT | `cli` | No (New) | free-oss |
| 35 | [**Metabigor**](https://github.com/j3ssie/metabigor) | Infrastructure | IP Address; ASN | `ip, other (asn)` | Go | MIT | `cli` | No (New) | free-oss |
| 36 | [**Harpoon**](https://github.com/Te-k/harpoon) | Threat Intelligence | IP Address | `ip` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 37 | [**HostHunter**](https://github.com/SpiderLabs/HostHunter) | Infrastructure | IP Address | `ip` | Python | MIT | `cli` | No (New) | free-oss |
| 38 | [**asnmap**](https://github.com/projectdiscovery/asnmap) | Infrastructure | IP Address; CIDR; ASN | `ip, other (cidr), other (asn)` | Go | MIT | `cli` | No (New) | free-oss |
| 39 | [**pygreynoise**](https://github.com/GreyNoise-Intelligence/pygreynoise) | Infrastructure | IP Address | `ip` | Python | MIT | `cli` | No (New) | free-oss |
| 40 | [**Web-Check**](https://github.com/lissy93/web-check) | Web | URL | `url` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 41 | [**changedetection.io**](https://github.com/dgtlmoon/changedetection.io) | Web | URL | `url` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 42 | [**SingleFile**](https://github.com/gildas-lormeau/SingleFile) | Web | URL | `url` | JavaScript | AGPL-3.0 | `manual / cli` | Core: SingleFile | free-oss |
| 43 | [**Photon**](https://github.com/s0md3v/Photon) | Web | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 44 | [**hakrawler**](https://github.com/hakluke/hakrawler) | Web | URL | `url` | Go | GPL-3.0 | `cli` | No (New) | free-oss |
| 45 | [**gau**](https://github.com/lc/gau) | Threat Intelligence | URL | `url` | Go | MIT | `cli` | No (New) | free-oss |
| 46 | [**TorBot**](https://github.com/DedSecInside/TorBot) | Dark Web | URL; Onion Service | `url, domain (.onion)` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 47 | [**Cariddi**](https://github.com/edoardottt/cariddi) | Web | URL | `url` | Go | GPL-3.0 | `cli` | No (New) | free-oss |
| 48 | [**waybackpack**](https://github.com/jsvine/waybackpack) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 49 | [**ParamSpider**](https://github.com/devanshbatham/ParamSpider) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 50 | [**waymore**](https://github.com/xnl-h4ck3r/waymore) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 51 | [**Mitaka**](https://github.com/ninoseki/mitaka) | Web | URL | `url` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 52 | [**BlackWidow**](https://github.com/1N3/BlackWidow) | Web | URL | `url` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 53 | [**urlhunter**](https://github.com/utkusen/urlhunter) | Web | URL | `url` | Go | MIT | `cli` | No (New) | free-oss |
| 54 | [**darkdump**](https://github.com/josh0xA/darkdump) | Dark Web | Onion Service | `domain (.onion)` | Python | MIT | `cli` | Core: Darkdump | free-oss |
| 55 | [**GooFuzz**](https://github.com/m3n0sd0n4ld/GooFuzz) | Web | URL | `url` | Shell | GPL-3.0 | `cli` | No (New) | free-oss |
| 56 | [**FavFreak**](https://github.com/devanshbatham/FavFreak) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 57 | [**xurlfind3r**](https://github.com/hueristiq/xurlfind3r) | Web | URL | `url` | Go | MIT | `cli` | No (New) | free-oss |
| 58 | [**waybackpy**](https://github.com/akamhy/waybackpy) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 59 | [**ExifTool**](https://github.com/exiftool/exiftool) | Media | Image | `image` | Perl | GPL-3.0 | `cli` | Bellingcat: ExifTool, Core: ExifTool | free-oss |
| 60 | [**ExifLooter**](https://github.com/aydinnyunus/exifLooter) | Geolocation | Image | `image` | Go | Apache-2.0 | `cli` | No (New) | free-oss |
| 61 | [**GVision**](https://github.com/GONZOsint/gvision) | Media | Image | `image` | Python | Unlicense | `cli` | No (New) | free-oss |
| 62 | [**lingolens**](https://github.com/OSINT-mindset/lingolens) | Media | Image | `image` | HTML | MIT | `manual (web_ui)` | No (New) | free-oss |
| 63 | [**PhotOSINT**](https://github.com/Haris87/photosint) | Media | Image | `image` | JavaScript | GPL-3.0 | `cli` | No (New) | free-oss |
| 64 | [**GeoWiFi**](https://github.com/GONZOsint/geowifi) | Geolocation | Location; BSSID / SSID | `location, location / other (wifi)` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 65 | [**ShadowFinder**](https://github.com/bellingcat/ShadowFinder) | Geolocation | Location | `location` | Python | MIT | `url / cli` | Bellingcat: Shadow Finder | free-oss |
| 66 | [**Aleph**](https://github.com/alephdata/aleph) | Documents & Records | Organization Name | `company` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 67 | [**cloud_enum**](https://github.com/initstring/cloud_enum) | Documents & Records | Organization Name | `company` | Python | MIT | `cli` | No (New) | free-oss |
| 68 | [**emploleaks**](https://github.com/infobyte/emploleaks) | Documents & Records | Organization Name | `company` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 69 | [**OpenSanctions**](https://github.com/opensanctions/opensanctions) | Documents & Records | Organization Name | `company` | Python | MIT | `url / cli` | Bellingcat: OpenSanctions | free-oss |
| 70 | [**Bitcoin ETL**](https://github.com/blockchain-etl/bitcoin-etl) | Cryptocurrency | Crypto Address | `wallet` | Python | MIT | `cli` | No (New) | free-oss |
| 71 | [**all-in-one-bot**](https://github.com/uerax/all-in-one-bot) | Cryptocurrency | Crypto Address | `wallet` | Go | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 72 | [**GraphSense Dashboard**](https://github.com/graphsense/graphsense-dashboard) | Cryptocurrency | Crypto Address | `wallet` | Elm | MIT | `cli` | No (New) | free-oss |
| 73 | [**GraphSense Library**](https://github.com/graphsense/graphsense-lib) | Cryptocurrency | Crypto Address | `wallet` | Python | MIT | `cli` | No (New) | free-oss |
| 74 | [**SpiderFoot**](https://github.com/smicallef/spiderfoot) | Infrastructure | Email; Domain; IP Address | `email, domain, ip` | Python | MIT | `cli` | Core: SpiderFoot | free-oss (install from GitHub; PyPI 404) |
| 75 | [**OpenCTI**](https://github.com/OpenCTI-Platform/opencti) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | TypeScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 76 | [**Recon-ng**](https://github.com/lanmaster53/recon-ng) | Infrastructure | Name; Organization Name; Domain | `name, company, domain` | Python | GPL-3.0 | `cli` | Core: Recon-ng | free-oss (install from GitHub; PyPI 404) |
| 77 | [**IntelOwl**](https://github.com/intelowlproject/IntelOwl) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 78 | [**Mr.Holmes**](https://github.com/Lucksi/Mr.Holmes) | Investigation | Name; Username; Phone Number; Domain | `name, username, phone, domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 79 | [**X-osint**](https://github.com/TermuxHackz/X-osint) | Infrastructure | Name; Email; Phone Number; Domain | `name, email, phone, domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 80 | [**sn0int**](https://github.com/kpcyrd/sn0int) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Rust | GPL-3.0 | `cli` | No (New) | free-oss |
| 81 | [**Watcher**](https://github.com/thalesgroup-cert/Watcher) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | JavaScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 82 | [**Open Semantic Search**](https://github.com/opensemanticsearch/open-semantic-search) | Documents & Records | Document | `document` | Shell | GPL-3.0 | `cli` | No (New) | free-oss |
| 83 | [**Taranis AI**](https://github.com/taranis-ai/taranis-ai) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | EUPL-1.2 | `cli` | No (New) | free-oss |
| 84 | [**Mihari**](https://github.com/ninoseki/mihari) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Ruby | MIT | `cli` | No (New) | free-oss |
| 85 | [**ThreatIngestor**](https://github.com/pedramamini/ThreatIngestor) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | GPL-2.0 | `cli` | No (New) | free-oss |
| 86 | [**Seekr**](https://github.com/seekr-osint/seekr) | Investigation | Keyword | `query` | Go | GPL-3.0 | `manual (web_ui)` | No (New) | free-oss |
| 87 | [**LinkScope Client**](https://github.com/AccentuSoft/LinkScope_Client) | Investigation | Name; Organization Name | `name, company` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 88 | [**Ronin Recon**](https://github.com/ronin-rb/ronin-recon) | Infrastructure | Domain; URL | `domain, url` | Ruby | LGPL-3.0 | `cli` | No (New) | free-oss |
| 89 | [**Sherlock**](https://github.com/sherlock-project/sherlock) | Social Media | Username | `username` | Python | MIT | `cli` | Bellingcat: Sherlock, Core: Sherlock | free-oss |
| 90 | [**Maigret**](https://github.com/soxoj/maigret) | Social Media | Username | `username` | Python | MIT | `cli` | Bellingcat: Maigret, Core: Maigret | free-oss |
| 91 | [**Social Analyzer**](https://github.com/qeeqbox/social-analyzer) | Social Media | Name; Username | `name, username` | JavaScript | AGPL-3.0 | `cli` | Core: Social Analyzer | free-oss |
| 92 | [**Blackbird**](https://github.com/antoniaci/blackbird) | Social Media | Username | `username` | Python | Unspecified | `cli` | Bellingcat: Blackbird, Core: Blackbird | free-oss (clone from GitHub; PyPI blackbird-osint 404) |
| 93 | [**Snoop**](https://github.com/snooppr/snoop) | Social Media | Username | `username` | Python | Unspecified | `cli` | Core: Snoop | free-oss (clone snooppr/snoop; PyPI "snoop" is unrelated debugger!) |
| 94 | [**gosearch**](https://github.com/ibnaleem/gosearch) | Social Media | Username | `username` | Go | GPL-3.0 | `cli` | No (New) | free-oss |
| 95 | [**user-scanner**](https://github.com/kaifcodec/user-scanner) | Social Media | Username; Email | `username, email` | Python | MIT | `cli` | No (New) | free-oss |
| 96 | [**Tookie**](https://github.com/Alfredredbird/tookie-osint) | Social Media | Username | `username` | Python | MIT | `cli` | Core: Tookie-OSINT | free-oss |
| 97 | [**Aliens Eye**](https://github.com/arxhr007/Aliens_eye) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 98 | [**socid-extractor**](https://github.com/soxoj/socid-extractor) | Social Media | Username | `username` | Python | MIT | `cli` | Core: Socid-extractor | free-oss |
| 99 | [**Linkook**](https://github.com/JackJuly/linkook) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 100 | [**Marple**](https://github.com/soxoj/marple) | Social Media | Username | `username` | Python | MIT | `cli` | Core: Marple | free-oss (clone soxoj/marple; PyPI "marple" is unrelated Linux profiler!) |
| 101 | [**X Tweet Fetcher**](https://github.com/ythx-101/x-tweet-fetcher) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 102 | [**xint**](https://github.com/0xNyk/xint) | Social Media | Username | `username` | CLI + skill + MCP | MIT | `cli / mcp_agent` | No (New) | free-oss |
| 103 | [**Osintgram**](https://github.com/Datalux/Osintgram) | Social Media | Name; Username; Image | `name, username, image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 104 | [**Instaloader**](https://github.com/instaloader/instaloader) | Social Media | Name; Username; Image | `name, username, image` | Python | MIT | `cli` | Bellingcat: InstaLoader | free-oss (account/session/API auth caveat — use dedicated research account) |
| 105 | [**Instagram Monitor**](https://github.com/misiektoja/instagram_monitor) | Social Media | Username; Image | `username, image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 106 | [**Osintgraph**](https://github.com/XD-MHLOO/Osintgraph) | Social Media | Username; Image | `username, image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 107 | [**SoIG**](https://github.com/yezz123/SoIG) | Social Media | Username; Image | `username, image` | Python | MIT | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 108 | [**insto**](https://github.com/subzeroid/insto) | Social Media | Username; Image | `username, image` | Python | MIT | `cli` | No (New) | free-oss |
| 109 | [**linkedin2username**](https://github.com/initstring/linkedin2username) | Social Media | Name; Organization Name | `name, company` | Python | MIT | `cli` | No (New) | free-oss |
| 110 | [**CrossLinked**](https://github.com/m8sec/CrossLinked) | Social Media | Name; Organization Name | `name, company` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 111 | [**LinkedInDumper**](https://github.com/l4rm4nd/LinkedInDumper) | Social Media | Name; Organization Name | `name, company` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 112 | [**LinkedIn OSINT Toolkit**](https://github.com/michaelelizarov/linkedin-osint-toolkit) | Social Media | Name; Organization Name | `name, company` | Python | MIT | `cli` | No (New) | free-oss |
| 113 | [**LinkedIn Recon Skill**](https://github.com/Kewanvk/linkedin-recon-skill) | Social Media | Name; Organization Name | `name, company` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 114 | [**Arctic Shift**](https://github.com/ArthurHeitmann/arctic_shift) | Social Media | Username | `username` | TypeScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 115 | [**Universal Reddit Scraper**](https://github.com/JosephLai241/URS) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 116 | [**Reddit Research MCP**](https://github.com/dialog-tools/reddit-research-mcp) | Social Media | Username; URL | `username, url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 117 | [**Telegram Phone Number Checker**](https://github.com/bellingcat/telegram-phone-number-checker) | Social Media | Username | `username` | Python | MIT | `cli` | Bellingcat: Telegram Phone Number Checker | free-oss (account/session/API auth caveat — use dedicated research account) |
| 118 | [**Informer**](https://github.com/paulpierre/informer) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 119 | [**Telerecon**](https://github.com/sockysec/Telerecon) | Social Media | Username | `username` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 120 | [**Telepathy Community**](https://github.com/prose-intelligence-ltd/Telepathy-Community) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 121 | [**Tosint**](https://github.com/drego85/tosint) | Social Media | Username | `username` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 122 | [**TeleTracker**](https://github.com/tsale/TeleTracker) | Social Media | Username | `username` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 123 | [**Maltego Telegram**](https://github.com/vognik/maltego-telegram) | Social Media | Username | `username` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 124 | [**telegram-tracker**](https://github.com/estebanpdl/telegram-tracker) | Social Media | Username | `username` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 125 | [**TeleGraphite**](https://github.com/hamodywe/telegram-scraper-TeleGraphite) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 126 | [**Telegram Similar Channels**](https://github.com/SocialLinks-IO/telegram-similar-channels) | Social Media | Username | `username` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 127 | [**Telegram OSINT Polo**](https://github.com/Ironship/TelegramOSINTPolo) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 128 | [**yt-dlp**](https://github.com/yt-dlp/yt-dlp) | Social Media | Username; Video | `username, video` | Python | Unlicense | `cli` | No (New) | free-oss |
| 129 | [**Yark**](https://github.com/Owez/yark) | Social Media | Name; Username; Video | `name, username, video` | Python | MIT | `cli` | No (New) | free-oss |
| 130 | [**tubeup**](https://github.com/bibanon/tubeup) | Social Media | Username; Video | `username, video` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 131 | [**SnapIntel**](https://github.com/Kr0wZ/SnapIntel) | Social Media | Username | `username` | Python | AGPL-3.0 | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 132 | [**WhatsOSINT**](https://github.com/HackUnderway/WhatsOSINT) | Social Media | Username; Phone Number | `username, phone` | Python | MIT | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 133 | [**steam-osint**](https://github.com/matiash26/steam-osint) | Social Media | Username | `username` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 134 | [**Steam Monitor**](https://github.com/misiektoja/steam_monitor) | Social Media | Username | `username` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 135 | [**SteamReveal**](https://github.com/Berchez/SteamReveal) | Social Media | Username | `username` | TypeScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 136 | [**github-dorks**](https://github.com/techgaun/github-dorks) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 137 | [**gitGraber**](https://github.com/hisxo/gitGraber) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 138 | [**GitGot**](https://github.com/BishopFox/GitGot) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | LGPL-3.0 | `cli` | No (New) | free-oss |
| 139 | [**git-hound**](https://github.com/tillson/git-hound) | Code Repositories | Username; Repository URL | `username, url (repo)` | Go | MIT | `cli` | No (New) | free-oss |
| 140 | [**GitFive**](https://github.com/mxrch/GitFive) | Code Repositories | Name; Username; Repository URL | `name, username, url (repo)` | Python | MPL-2.0 | `cli` | Core: GitFive | free-oss (account/session/API auth caveat — use dedicated research account) |
| 141 | [**GitSint**](https://github.com/N0rz3/GitSint) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 142 | [**Gitxray**](https://github.com/kulkansecurity/gitxray) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 143 | [**Shotstars**](https://github.com/snooppr/shotstars) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 144 | [**GitRecon**](https://github.com/atiilla/gitrecon) | Code Repositories | Username; Repository URL | `username, url (repo)` | JavaScript | Unspecified | `cli` | Core: Gitrecon | free-oss (install from GitHub; PyPI 404) |
| 145 | [**GitHub Monitor**](https://github.com/misiektoja/github_monitor) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 146 | [**World Monitor**](https://github.com/koala73/worldmonitor) | Geolocation | Location | `location` | TypeScript | AGPL-3.0 | `manual (web_ui)` | No (New) | free-oss |
| 147 | [**Crucix**](https://github.com/calesthio/Crucix) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | JavaScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 148 | [**Shadowbroker**](https://github.com/BigBodyCobain/Shadowbroker) | Geolocation | Location | `location` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 149 | [**Flowsint**](https://github.com/flowsint/flowsint) | Investigation | Name; Organization Name | `name, company` | TypeScript | Apache-2.0 | `cli` | No (New) | free-oss |
| 150 | [**Robin**](https://github.com/apurvsinghgautam/robin) | Dark Web | Onion Service | `domain (.onion)` | Python | MIT | `cli` | No (New) | free-oss |
| 151 | [**Argus**](https://github.com/divinelabio/Argus) | Investigation | Keyword | `query` | Python | MIT | `cli` | No (New) | free-oss |
| 152 | [**Global Threat Map**](https://github.com/unicodeveloper/globalthreatmap) | Geolocation | Location | `location` | TypeScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 153 | [**ScopeSentry**](https://github.com/Autumn-27/ScopeSentry) | Infrastructure | Domain; IP Address | `domain, ip` | Go | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 154 | [**GeoIntel**](https://github.com/atiilla/GeoIntel) | Geolocation | Location; Image | `location, image` | HTML | MIT | `manual (web_ui)` | No (New) | free-oss |
| 155 | [**OpenOSINT**](https://github.com/OpenOSINT/OpenOSINT) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Agent + CLI + MCP | MIT | `cli / mcp_agent` | Core: OpenOSINT | free-oss |
| 156 | [**SearchPhone**](https://github.com/HackUnderway/SearchPhone) | Identity | Phone Number | `phone` | Python | MIT | `cli` | Core: SearchPhone | free-oss (optional Numverify key; dorks keyless) |
| 157 | [**urlfinder**](https://github.com/projectdiscovery/urlfinder) | Web | URL | `url` | Go | MIT | `cli` | No (New) | free-oss |
| 158 | [**Emora**](https://github.com/idefasoft/Emora-Project) | Identity | Username | `username` | C# | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 159 | [**Manuscript**](https://github.com/chainbase-labs/manuscript-core) | Cryptocurrency | Crypto Address | `wallet` | Rust | Apache-2.0 | `cli` | No (New) | free-oss |
| 160 | [**Cyberbro**](https://github.com/stanfrbd/cyberbro) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Python | MIT | `cli` | No (New) | free-oss |
| 161 | [**GHOST OSINT CRM**](https://github.com/elm1nst3r/GHOST-osint-crm) | Identity | Name | `name` | JavaScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 162 | [**CloudRip**](https://github.com/moscovium-mc/CloudRip) | Infrastructure | Domain; IP Address | `domain, ip` | Python | MIT | `cli` | No (New) | free-oss |
| 163 | [**Leaker**](https://github.com/vflame6/leaker) | Identity | Username; Email | `username, email` | Go | MIT | `cli` | No (New) | free-oss |
| 164 | [**Horus**](https://github.com/6abd/horus) | Media | Image | `image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 165 | [**Sightline**](https://github.com/ni5arga/sightline) | Geolocation | Location | `location` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 166 | [**OSINT Mapping Tool**](https://github.com/anonymousRAID/OSINT-Mapping-Tool) | Geolocation | Location | `location` | JavaScript | GPL-3.0 | `cli` | No (New) | free-oss |
| 167 | [**PANO**](https://github.com/ALW1EZ/PANO) | Investigation | Name; Organization Name; Event Data | `name, company, date / query` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 168 | [**ArkhamMirror**](https://github.com/mantisfury/ArkhamMirror) | Documents & Records | Document | `document` | Python | MIT | `cli` | No (New) | free-oss |
| 169 | [**FindME**](https://github.com/0xSaikat/findme) | Identity | Username | `username` | HTML | MIT | `manual (web_ui)` | No (New) | free-oss |
| 170 | [**Deanonymizer**](https://github.com/ni5arga/deanonymizer) | Identity | Name | `name` | TypeScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 171 | [**eye_of_web**](https://github.com/MehmetYukselSekeroglu/eye_of_web) | Media | Image | `image` | Python | MIT | `cli` | No (New) | free-oss |
| 172 | [**VoidAccess**](https://github.com/KatrielMoses/voidaccess) | Dark Web | Onion Service | `domain (.onion)` | Python | MIT | `cli` | No (New) | free-oss |
| 173 | [**Nox Framework**](https://github.com/nox-project/nox-framework) | Identity | Name; Email | `name, email` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 174 | [**OGI**](https://github.com/khashashin/ogi) | Investigation | Name; Organization Name | `name, company` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 175 | [**MailAccess**](https://github.com/KatrielMoses/MailAccess) | Identity | Name; Email | `name, email` | Python | MIT | `cli` | Core: MailAccess | free-oss |
| 176 | [**urx**](https://github.com/hahwul/urx) | Web | URL | `url` | Rust | MIT | `cli` | No (New) | free-oss |
| 177 | [**netscout**](https://github.com/caio-ishikawa/netscout) | Infrastructure | Domain; URL | `domain, url` | Go | MIT | `cli` | No (New) | free-oss |
| 178 | [**Refloow Geo Forensics**](https://github.com/Refloow/Refloow-Geo-Forensics) | Geolocation | Location; Coordinates; Image | `location, coordinates, image` | JavaScript | AGPL-3.0 | `cli` | Core: Refloow-Geo-Forensics | free-oss |
| 179 | [**ExifTool Web**](https://github.com/lucasgelfond/exiftool-web) | Media | Image | `image` | Svelte | Unspecified | `manual (web_ui)` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 180 | [**IntelHub**](https://github.com/tomsec8/IntelHub) | Media | URL; Image | `url, image` | JavaScript | MIT | `manual (extension)` | Core: IntelHub | free-oss |
| 181 | [**OWASP Social OSINT Agent**](https://github.com/bm-github/owasp-social-osint-agent) | Social Media | Username | `username` | Python | MIT | `cli` | Core: OWASP SocialOSINTAgent | free-oss |
| 182 | [**IntellyWeave**](https://github.com/vericle/intellyweave) | Geolocation | URL; Location; Document | `url, location, document` | Python | BSD-3-Clause | `cli` | No (New) | free-oss |
| 183 | [**Locus**](https://github.com/alpkeskin/locus) | Geolocation | Location; Coordinates; Image | `location, coordinates, image` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 184 | [**AtDork**](https://github.com/amnottdevv/AtDork) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 185 | [**Wayback Archive**](https://github.com/GeiserX/Wayback-Archive) | Web | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 186 | [**Vantage**](https://github.com/thometnanni/vantage) | Geolocation | Location; Image | `location, image` | Elixir | MIT | `cli` | No (New) | free-oss |
| 187 | [**Abster Intelligence**](https://github.com/frangelbarrera/Abster-Intelligence) | Investigation | Name; Organization Name; Event Data | `name, company, date / query` | TypeScript | Apache-2.0 | `cli` | No (New) | free-oss |
| 188 | [**NEXUS**](https://github.com/Kit4Some/NEXUsint) | Geolocation | Domain; IP Address; URL; Location; File Hash | `domain, ip, url, location, other (file_hash)` | Python | MIT | `cli` | No (New) | free-oss |
| 189 | [**PolyShadow**](https://github.com/Ha1o/PolyShadow) | Cryptocurrency | Crypto Address | `wallet` | Python | MIT | `cli` | No (New) | free-oss |
| 190 | [**Wash Trade Scanner**](https://github.com/Yog-Sotho/Wash-Trade-Scanner) | Cryptocurrency | Crypto Address | `wallet` | Python | MIT | `cli` | No (New) | free-oss |
| 191 | [**BitSleuth Analyzer**](https://github.com/jamespepper81/Analyzer) | Cryptocurrency | Crypto Address | `wallet` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 192 | [**Wayback Diff**](https://github.com/GeiserX/Wayback-Diff) | Web | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 193 | [**last30days**](https://github.com/mvanhorn/last30days-skill) | Social Media | Username; URL | `username, url` | Skill + plugin | MIT | `cli` | No (New) | free-oss |
| 194 | [**Scientific Agent Skills**](https://github.com/K-Dense-AI/scientific-agent-skills) | Documents & Records | Document; Dataset | `document, other (dataset)` | Skill library | MIT | `skill_reference` | No (New) | free-oss |
| 195 | [**Claude Skills**](https://github.com/alirezarezvani/claude-skills) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skills + plugins | MIT | `skill_reference` | No (New) | free-oss |
| 196 | [**notebooklm-py**](https://github.com/teng-lin/notebooklm-py) | Documents & Records | Document | `document` | Library + skill + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 197 | [**ARIS**](https://github.com/wanshuiyin/Auto-claude-code-research-in-sleep) | Documents & Records | Document | `document` | Research skill system | MIT | `skill_reference` | No (New) | free-oss |
| 198 | [**NotebookLM CLI and MCP**](https://github.com/jacob-bd/gemini-notebook-mcp-cli) | Documents & Records | Document | `document` | CLI + skill + MCP | MIT | `cli / mcp_agent` | No (New) | free-oss |
| 199 | [**CTF Skills**](https://github.com/ljagiello/ctf-skills) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 200 | [**Claude OSINT**](https://github.com/elementalsouls/Claude-OSINT) | Infrastructure | Domain; URL | `domain, url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 201 | [**Claude Skills for Journalism**](https://github.com/jamditis/claude-skills-journalism) | Documents & Records | URL; Document | `url, document` | Skills + plugins | MIT | `skill_reference` | No (New) | free-oss |
| 202 | [**MCP Maigret**](https://github.com/w0h1v/mcp-maigret) | Social Media | Username | `username` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 203 | [**CTI Expert**](https://github.com/7onez/cti-expert) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 204 | [**OSINT Skill**](https://github.com/smixs/osint-skill) | Identity | Name | `name` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 205 | [**OnionClaw**](https://github.com/JacobJandon/OnionClaw) | Dark Web | Onion Service | `domain (.onion)` | Skill + CLI | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 206 | [**MCP dnstwist**](https://github.com/w0h1v/mcp-dnstwist) | Infrastructure | Domain | `domain` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 207 | [**OSINT AI**](https://github.com/dkyazzentwatwa/osint-ai) | Infrastructure | Name; Organization Name; Domain | `name, company, domain` | Skill pack | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 208 | [**deep-recon**](https://github.com/kvarnelis/deep-recon) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 209 | [**OSINT Agent Skills**](https://github.com/frangelbarrera/osint-agent-skills) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skills + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 210 | [**OSINT AI Agent**](https://github.com/sumba101/OSINT-AI-Agent) | Identity | Name; Username; Email | `name, username, email` | Agent + skills | MIT | `mcp_agent` | No (New) | free-oss |
| 211 | [**Newsroom Extension**](https://github.com/ehurrn/newsroom-extension) | Documents & Records | Organization Name; Document | `company, document` | Skill pack | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 212 | [**Hermes OSINT Skill**](https://github.com/mtjikuzu/hermes-osint-skill) | Documents & Records | Name; Organization Name | `name, company` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 213 | [**OSINT Investigation**](https://github.com/reichaves/osint-investigation) | Investigation | Name; Username; Location; Image | `name, username, location, image` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 214 | [**Recon**](https://github.com/g-baskin/recon) | Infrastructure | Organization Name; Domain; URL | `company, domain, url` | Skill | GPL-3.0 | `skill_reference` | No (New) | free-oss |
| 215 | [**Outrider Recon**](https://github.com/Ap6pack/outrider-recon) | Infrastructure | Domain; URL | `domain, url` | Skills + MCP | Unspecified | `mcp_agent` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 216 | [**Deep Research Ladder**](https://github.com/hint-shu/deep-research) | Identity | Name; URL | `name, url` | Skills + plugin | MIT | `skill_reference` | No (New) | free-oss |
| 217 | [**Geo Trajectory Analysis**](https://github.com/eyal-weiss/geo-trajectory-analysis) | Geolocation | Location; Video | `location, video` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 218 | [**Infringement Information Collector**](https://github.com/11murmur/infringement-information-collector) | Documents & Records | Organization Name; URL | `company, url` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 219 | [**OSINT Investigator**](https://github.com/TNeagle/osint-investigator) | Investigation | Name; Organization Name; Location; Coordinates | `name, company, location, coordinates` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 220 | [**OpenProbe**](https://github.com/hxd0818/openprobe) | Documents & Records | Name; Organization Name | `name, company` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 221 | [**Email Finder Batch**](https://github.com/yoitsyoung/email-finder-batch) | Identity | Email | `email` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 222 | [**Company Recon Skill**](https://github.com/zoharbabin/company-recon-skill) | Documents & Records | Organization Name; URL | `company, url` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 223 | [**Agent Toolkit**](https://github.com/000001000000/agent-toolkit) | Web | URL | `url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 224 | [**OSINT Investigator for OpenClaw**](https://github.com/Elyasuuuuu/osint-investigator) | Investigation | Name; Username; Email; Organization Name; Domain; IP Address | `name, username, email, company, domain, ip` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 225 | [**OSINT Social**](https://github.com/guleguleguru/osint-social) | Social Media | Username | `username` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 226 | [**Scout**](https://github.com/indigokarasu/scout) | Documents & Records | Name; Organization Name | `name, company` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 227 | [**Bellingcat OSINT Toolkit Skills**](https://github.com/CasualSecurityInc/Bellingcat-OSINT-Toolkit) | Geolocation | *(empty — general)* | `any (framework / skill pack)` | Skill pack | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 228 | [**Claude OSINT Plugin**](https://github.com/lawriec/claude-osint-plugin) | Investigation | URL; Image | `url, image` | Plugin + skills + MCP | Unspecified | `mcp_agent` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 229 | [**Norteia Lead Recon**](https://github.com/Luispitik/norteia-lead-recon) | Geolocation | Name; Organization Name; Location | `name, company, location` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 230 | [**Chinese OSINT Skills**](https://github.com/zomin/chinese-osint-skills) | Social Media | Username | `username` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 231 | [**Geolocation Skill**](https://github.com/zuocharles/geolocation-skill) | Geolocation | Location; Image | `location, image` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 232 | [**Anthropic Cybersecurity Skills**](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skill library | Apache-2.0 | `skill_reference` | No (New) | free-oss |
| 233 | [**HexStrike AI**](https://github.com/0x4m4/hexstrike-ai) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 234 | [**Claude Bug Bounty**](https://github.com/awarexone/Agentic-Bug-Hunter) | Infrastructure | Domain; URL | `domain, url` | Skills + agents | MIT | `skill_reference` | No (New) | free-oss |
| 235 | [**Claude BugHunter**](https://github.com/elementalsouls/Claude-BugHunter) | Infrastructure | Domain; URL | `domain, url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 236 | [**Claude Red**](https://github.com/SnailSploit/Claude-Red) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 237 | [**VulnClaw**](https://github.com/Netw0rkNoob/VulnClaw) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Agent + skills + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 238 | [**Pentest AI Agents**](https://github.com/0xSteph/pentest-ai-agents) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Agent pack | MIT | `skill_reference` | No (New) | free-oss |
| 239 | [**Hack Skills**](https://github.com/yaklang/hack-skills) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skill library | MIT | `skill_reference` | No (New) | free-oss |
| 240 | [**Pentest AI**](https://github.com/0xSteph/pentest-ai) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | CLI + MCP | MIT | `cli / mcp_agent` | No (New) | free-oss |
| 241 | [**CyberStrike**](https://github.com/CyberStrikeus/CyberStrike) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Agent + MCP | AGPL-3.0 | `mcp_agent` | No (New) | free-oss |
| 242 | [**CVE MCP Server**](https://github.com/mukul975/cve-mcp-server) | Threat Intelligence | CVE ID | `other (cve)` | MCP server | Apache-2.0 | `mcp_agent` | No (New) | free-with-caveat (integrates Shodan/VirusTotal — API key required; free tier limits apply) |
| 243 | [**Hackingtool Plugin**](https://github.com/AKCodez/hackingtool-plugin) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Plugin + skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 244 | [**Recon Skills**](https://github.com/uphiago/recon-skills) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 245 | [**Transilience Community Tools**](https://github.com/transilienceai/communitytools) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skills + agents | MIT | `skill_reference` | No (New) | free-oss |
| 246 | [**Reversecore MCP**](https://github.com/sjkim1127/Reversecore_MCP) | Threat Intelligence | File; File Hash | `other (file), other (file_hash)` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 247 | [**Shodan MCP**](https://github.com/w0h1v/mcp-shodan) | Threat Intelligence | Domain; IP Address | `domain, ip` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 248 | [**VirusTotal MCP**](https://github.com/w0h1v/mcp-virustotal) | Threat Intelligence | Domain; IP Address; URL; File; File Hash | `domain, ip, url, other (file), other (file_hash)` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 249 | [**ThreatSwarm**](https://github.com/mukul975/Threatswarm) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Plugin + agents | MIT | `skill_reference` | No (New) | free-oss |
| 250 | [**ZettelForge**](https://github.com/ThreatRecall/zettelforge) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | CTI system + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 251 | [**Shodan MCP by Vorota**](https://github.com/Vorota-ai/shodan-mcp) | Infrastructure | Domain; IP Address | `domain, ip` | MCP server | Apache-2.0 | `mcp_agent` | No (New) | free-with-caveat (integrates Shodan/VirusTotal — API key required; free tier limits apply) |
| 252 | [**Claude Code Pentest**](https://github.com/Orizon-eu/claude-code-pentest) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skill pack | MIT | `skill_reference` | No (New) | free-oss |
| 253 | [**Malware Sandbox MCP**](https://github.com/mukul975/Malware-Sandbox-mcp) | Threat Intelligence | File; File Hash | `other (file), other (file_hash)` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 254 | [**MISP MCP**](https://github.com/MISP/misp-mcp) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | MCP server | Unspecified | `mcp_agent` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 255 | [**Offensive Recon**](https://github.com/mahuttha/offensive-recon) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Plugin + skills | MIT | `skill_reference` | No (New) | free-oss |
| 256 | [**OSINT MCP Gateway**](https://github.com/bonetrees/osint-mcp-gateway) | Threat Intelligence | Domain; IP Address; URL | `domain, ip, url` | MCP server | MIT | `mcp_agent` | No (New) | free-with-caveat (integrates Shodan/VirusTotal — API key required; free tier limits apply) |
| 257 | [**Bounty Recon Pro**](https://github.com/synicalkid/bounty-recon-pro) | Infrastructure | Domain; URL | `domain, url` | Skill | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 258 | [**Firecrawl MCP Server**](https://github.com/firecrawl/firecrawl-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 259 | [**Exa MCP Server**](https://github.com/exa-labs/exa-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 260 | [**Deep Research**](https://github.com/u14app/deep-research) | Web | URL | `url` | Research system + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 261 | [**Bright Data MCP**](https://github.com/brightdata/brightdata-mcp) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 262 | [**Tavily MCP**](https://github.com/tavily-ai/tavily-mcp) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 263 | [**Apify MCP Server**](https://github.com/apify/apify-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-with-caveat (uses SerpAPI/Apify — freemium/paid API quotas) |
| 264 | [**Brave Search MCP Server**](https://github.com/brave/brave-search-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 265 | [**De-Anthropocentric Research Engine**](https://github.com/yogsoth-ai/de-anthropocentric-research-engine) | Web | URL | `url` | Research skill system | Apache-2.0 | `skill_reference` | No (New) | free-oss |
| 266 | [**Kindly Web Search MCP**](https://github.com/Shelpuk-AI-Technology-Consulting/kindly-web-search-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 267 | [**NotebookLM Skill**](https://github.com/claude-world/notebooklm-skill) | Web | URL | `url` | Skill + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 268 | [**MCP Omnisearch**](https://github.com/spences10/mcp-omnisearch) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 269 | [**Google Research MCP**](https://github.com/mixelpixx/Nimrod) | Web | URL | `url` | MCP server | Unspecified | `mcp_agent` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 270 | [**Octagon MCP Server**](https://github.com/OctagonAI/octagon-mcp-server) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 271 | [**RivalSearch MCP**](https://github.com/damionrashford/RivalSearchMCP) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 272 | [**Deep Research MCP**](https://github.com/pminervini/deep-research-mcp) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 273 | [**Deep Web Research MCP**](https://github.com/qpd-v/mcp-DEEPwebresearch) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 274 | [**Agent Search**](https://github.com/brcrusoe72/agent-search) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 275 | [**OpenRouter Deep Research MCP**](https://github.com/wheattoast11/openrouter-deep-research-mcp) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 276 | [**Web Researcher MCP**](https://github.com/zoharbabin/web-researcher-mcp) | Web | URL | `url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 277 | [**GiaSip Skills**](https://github.com/GiaSip/giasip-skills) | Web | URL | `url` | Skills + plugin | MIT | `skill_reference` | No (New) | free-oss |
| 278 | [**Web Multi Search**](https://github.com/soxoj/web-multi-search-skill) | Web | URL | `url` | Skill + script | Unspecified | `skill_reference` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 279 | [**Digital Research Skills**](https://github.com/smarks26/digital-research-skills) | Web | URL | `url` | Research skill system | GPL-3.0 | `skill_reference` | No (New) | free-oss |
| 280 | [**Simple PubMed MCP**](https://github.com/andybrandt/mcp-simple-pubmed) | Documents & Records | Document | `document` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 281 | [**mcp.science**](https://github.com/pathintegral-institute/mcp.science) | Documents & Records | Document; Dataset | `document, other (dataset)` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 282 | [**Academia MCP**](https://github.com/IlyaGusev/academia_mcp) | Documents & Records | Document | `document` | MCP server | Apache-2.0 | `mcp_agent` | No (New) | free-oss |
| 283 | [**ZotPilot**](https://github.com/xunhe730/ZotPilot) | Documents & Records | Document | `document` | Skill + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 284 | [**OpenAlex Research MCP**](https://github.com/oksure/openalex-research-mcp) | Documents & Records | Document | `document` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 285 | [**Semantic Scholar Skills**](https://github.com/zongmin-yu/semantic-scholar-skills) | Documents & Records | Document | `document` | Skills + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 286 | [**SearXNG**](https://github.com/searxng/searxng) | Web | URL | `url` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 287 | [**ImageHash**](https://github.com/JohannesBuchner/imagehash) | Media | Image | `image` | Python | BSD-2-Clause | `cli` | No (New) | free-oss |
| 288 | [**RetinaFace**](https://github.com/serengil/retinaface) | Media | Image | `image` | Python | MIT | `cli` | No (New) | free-oss |
| 289 | [**DeepFace**](https://github.com/serengil/deepface) | Media | Name; Image | `name, image` | Python | MIT | `cli` | No (New) | free-oss |
| 290 | [**httpx**](https://github.com/projectdiscovery/httpx) | Web | URL | `url` | Go | MIT | `cli` | No (New) | free-oss |
| 291 | [**Gitleaks**](https://github.com/gitleaks/gitleaks) | Code Repositories | Username; Repository URL | `username, url (repo)` | Go | MIT | `cli` | No (New) | free-oss |
| 292 | [**TruffleHog**](https://github.com/trufflesecurity/trufflehog) | Code Repositories | Username; Repository URL | `username, url (repo)` | Go | AGPL-3.0 | `cli` | No (New) | free-oss |
| 293 | [**Betterleaks**](https://github.com/betterleaks/betterleaks) | Code Repositories | Username; Repository URL | `username, url (repo)` | Go | MIT | `cli` | No (New) | free-oss |
| 294 | [**TheScrapper**](https://github.com/champmq/TheScrapper) | Web | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 295 | [**TikSpyder**](https://github.com/estebanpdl/tik-spyder) | Social Media | Username; Video | `username, video` | Python | Unspecified | `cli` | No (New) | free-with-caveat (uses SerpAPI/Apify — freemium/paid API quotas) |
| 296 | [**OSINT-NEXUS**](https://github.com/Muhib-Mehdi/OSINT-NEXUS) | Investigation | Name; Organization Name | `name, company` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 297 | [**Social OSINT**](https://github.com/krishpranav/socialosint) | Social Media | Username; Email | `username, email` | Rust | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 298 | [**gallery-dl**](https://codeberg.org/mikf/gallery-dl) | Media | Image | `image` | Python | GPL-2.0 | `cli` | No (New) | free-oss |
| 299 | [**x-scraper**](https://github.com/proxidize/x-scraper) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 300 | [**Wiwok**](https://github.com/Kirozaku/Wiwok) | Identity | Username; Email; Phone Number | `username, email, phone` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 301 | [**Telespot**](https://github.com/thumpersecure/Telespot) | Identity | Phone Number | `phone` | Python | MIT | `cli` | No (New) | free-oss |
| 302 | [**Telespotter**](https://github.com/thumpersecure/Telespotter) | Identity | Phone Number | `phone` | Rust | MIT | `cli` | No (New) | free-oss |
| 303 | [**DiscordChatExporter**](https://github.com/Tyrrrz/DiscordChatExporter) | Social Media | Username | `username` | C# | MIT | `cli` | No (New) | free-oss |
| 304 | [**Discord History Tracker**](https://github.com/chylex/Discord-History-Tracker) | Social Media | Username | `username` | C# | MIT | `cli` | No (New) | free-oss |
| 305 | [**discord-urls-extractor**](https://github.com/TheTechRobo/discord-urls-extractor) | Social Media | Username; URL | `username, url` | Rust | Apache-2.0 | `cli` | No (New) | free-oss |
| 306 | [**Human**](https://github.com/vladmandic/human) | Media | Name; Image | `name, image` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 307 | [**Photonix**](https://github.com/photonixapp/photonix) | Media | Image | `image` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 308 | [**Viseron**](https://github.com/roflcoopter/viseron) | Media | Image; Video | `image, video` | Python | MIT | `cli` | No (New) | free-oss |
| 309 | [**DeepCamera**](https://github.com/SharpAI/DeepCamera) | Media | Image; Video | `image, video` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 310 | [**camera.ui**](https://github.com/cameraui/camera.ui) | Media | Image; Video | `image, video` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 311 | [**Search by Image**](https://github.com/dessant/search-by-image) | Media | Image | `image` | JavaScript | GPL-3.0 | `manual (extension)` | Bellingcat: Search by Image | free-oss |
| 312 | [**goris**](https://github.com/tanaikech/goris) | Media | Image | `image` | Go | MIT | `cli` | No (New) | free-oss |
| 313 | [**EfficientIR**](https://github.com/Sg4Dylan/EfficientIR) | Media | Image | `image` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 314 | [**HomeGallery**](https://github.com/xemle/home-gallery) | Media | Image | `image` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 315 | [**face_recognition**](https://github.com/ageitgey/face_recognition) | Media | Name; Image | `name, image` | Python | MIT | `cli` | No (New) | free-oss |
| 316 | [**CompreFace**](https://github.com/exadel-inc/CompreFace) | Media | Name; Image | `name, image` | Java | Apache-2.0 | `cli` | No (New) | free-oss |
| 317 | [**Torchreid**](https://github.com/KaiyangZhou/deep-person-reid) | Media | Name; Video | `name, video` | Python | MIT | `cli` | No (New) | free-oss |
| 318 | [**Frigate**](https://github.com/blakeblackshear/frigate) | Media | Image; Video | `image, video` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 319 | [**ZoneMinder**](https://github.com/ZoneMinder/zoneminder) | Media | Image; Video | `image, video` | PHP | GPL-2.0 | `cli` | No (New) | free-oss |
| 320 | [**motionEye**](https://github.com/motioneye-project/motioneye) | Media | Image; Video | `image, video` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 321 | [**Kerberos Agent**](https://github.com/kerberos-io/agent) | Media | Image; Video | `image, video` | Go | MIT | `cli` | No (New) | free-oss |
| 322 | [**SentryShot**](https://github.com/SentryShot/sentryshot) | Media | Image; Video | `image, video` | Rust | GPL-2.0 | `cli` | No (New) | free-oss |
| 323 | [**clearcam**](https://github.com/roryclear/clearcam) | Media | Image; Video | `image, video` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 324 | [**unblink**](https://github.com/zapdos-labs/unblink) | Media | Image; Video | `image, video` | Go | AGPL-3.0 | `cli` | No (New) | free-oss |
| 325 | [**VibeNVR**](https://github.com/spupuz/VibeNVR) | Media | Image; Video | `image, video` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 326 | [**Project Eyes On**](https://github.com/Y0oshi/Project-Eyes-On) | Media | Video | `video` | Python | MIT | `cli` | No (New) | free-oss |
| 327 | [**InsightFace**](https://github.com/deepinsight/insightface) | Media | Name; Image | `name, image` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 328 | [**Sicry**](https://github.com/JacobJandon/Sicry) | Dark Web | Onion Service | `domain (.onion)` | Python + MCP | Unspecified | `cli / mcp_agent` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 329 | [**AIL Framework**](https://github.com/ail-project/ail-framework) | Dark Web | Onion Service | `domain (.onion)` | Python | AGPL-3.0 | `manual (server)` | Core: AIL Framework | free-oss |
| 330 | [**Darkus**](https://github.com/Lucksi/Darkus) | Dark Web | Onion Service | `domain (.onion)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 331 | [**darc**](https://github.com/JarryShaw/darc) | Dark Web | Onion Service | `domain (.onion)` | Python | BSD-3-Clause | `cli` | No (New) | free-oss |
| 332 | [**onion-lookup**](https://github.com/ail-project/onion-lookup) | Dark Web | Onion Service | `domain (.onion)` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 333 | [**DarkSpider**](https://github.com/PROxZIMA/DarkSpider) | Dark Web | Onion Service | `domain (.onion)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 334 | [**LeakRecon**](https://github.com/egnake/LeakRecon) | Dark Web | Onion Service | `domain (.onion)` | Python | MIT | `cli` | No (New) | free-oss |
| 335 | [**Ahmia**](https://github.com/ahmia/ahmia-site) | Dark Web | Onion Service | `domain (.onion)` | Python | BSD-3-Clause | `url / cli` | Core: Ahmia | free-oss |
| 336 | [**Scrapling**](https://github.com/D4Vinci/Scrapling) | Web | URL | `url` | Python | BSD-3-Clause | `cli` | No (New) | free-oss |
| 337 | [**Crawl4AI**](https://github.com/unclecode/crawl4ai) | Web | URL | `url` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 338 | [**Firecrawl**](https://github.com/firecrawl/firecrawl) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 339 | [**Maxun**](https://github.com/getmaxun/maxun) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 340 | [**EasySpider**](https://github.com/NaiboWang/EasySpider) | Web | URL | `url` | JavaScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 341 | [**Crawlee**](https://github.com/apify/crawlee) | Web | URL | `url` | TypeScript | Apache-2.0 | `cli` | No (New) | free-oss |
| 342 | [**Scrapy**](https://github.com/scrapy/scrapy) | Web | URL | `url` | Python | BSD-3-Clause | `cli` | No (New) | free-oss |
| 343 | [**Browser Use**](https://github.com/browser-use/browser-use) | Web | URL | `url` | Agent framework | MIT | `mcp_agent` | No (New) | free-oss |
| 344 | [**Stagehand**](https://github.com/browserbase/stagehand) | Web | URL | `url` | Agent SDK | MIT | `mcp_agent` | No (New) | free-oss |
| 345 | [**Steel Browser**](https://github.com/steel-dev/steel-browser) | Web | URL | `url` | TypeScript | Apache-2.0 | `cli` | No (New) | free-oss |
| 346 | [**ScrapeGraphAI**](https://github.com/ScrapeGraphAI/Scrapegraph-ai) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 347 | [**Trafilatura**](https://github.com/adbar/trafilatura) | Web | URL | `url` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 348 | [**Google Maps Scraper by gosom**](https://github.com/gosom/google-maps-scraper) | Geolocation | Organization Name; Location | `company, location` | Go | MIT | `cli` | No (New) | free-oss |
| 349 | [**Google Maps Scraper by omkarcloud**](https://github.com/omkarcloud/google-maps-scraper) | Geolocation | Organization Name; Location | `company, location` | Python | MIT | `cli` | No (New) | free-oss |
| 350 | [**ArchiveBox**](https://github.com/ArchiveBox/ArchiveBox) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 351 | [**Browsertrix Crawler**](https://github.com/webrecorder/browsertrix-crawler) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 352 | [**Browsertrix**](https://github.com/webrecorder/browsertrix) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 353 | [**ArchiveWeb.page**](https://github.com/webrecorder/archiveweb.page) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 354 | [**Bellingcat Auto Archiver**](https://github.com/bellingcat/auto-archiver) | Web | URL | `url` | Python | MIT | `cli` | Bellingcat: Auto Archiver | free-oss |
| 355 | [**Linkwarden**](https://github.com/linkwarden/linkwarden) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 356 | [**pywb**](https://github.com/webrecorder/pywb) | Web | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 357 | [**ReplayWeb.page**](https://github.com/webrecorder/replayweb.page) | Web | URL | `url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 358 | [**OpenArchive Save**](https://github.com/OpenArchive/Save-app-ios) | Media | File | `other (file)` | Swift | GPL-3.0 | `manual (mobile_app)` | No (New) | free-oss |
| 359 | [**ProofMode**](https://gitlab.com/guardianproject/proofmode/proofmode-android) | Media | File | `other (file)` | Kotlin | GPL-3.0 | `manual (mobile_app)` | No (New) | free-oss |
| 360 | [**openParlData.ch Web Archive**](https://gitlab.com/opendata.ch/openparldatach/web-archive) | Documents & Records | URL | `url` | Web archive pipeline | AGPL-3.0 | `manual / cli` | No (New) | free-oss |
| 361 | [**Docling**](https://github.com/docling-project/docling) | Documents & Records | Document | `document` | Python | MIT | `cli` | No (New) | free-oss |
| 362 | [**MarkItDown**](https://github.com/microsoft/markitdown) | Documents & Records | Document | `document` | Python | MIT | `cli` | No (New) | free-oss |
| 363 | [**PaddleOCR**](https://github.com/PaddlePaddle/PaddleOCR) | Media | Image; Document | `image, document` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 364 | [**Marker**](https://github.com/datalab-to/marker) | Documents & Records | Document | `document` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 365 | [**OCRmyPDF**](https://github.com/ocrmypdf/OCRmyPDF) | Documents & Records | Document | `document` | Python | MPL-2.0 | `cli` | No (New) | free-oss |
| 366 | [**Tesseract**](https://github.com/tesseract-ocr/tesseract) | Media | Image; Document | `image, document` | C++ | Apache-2.0 | `cli` | No (New) | free-oss |
| 367 | [**docTR**](https://github.com/mindee/doctr) | Media | Image; Document | `image, document` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 368 | [**OpenOCR**](https://github.com/Topdu/OpenOCR) | Media | Image; Document | `image, document` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 369 | [**Unstructured**](https://github.com/Unstructured-IO/unstructured) | Documents & Records | Document | `document` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 370 | [**OpenDataLoader PDF**](https://github.com/opendataloader-project/opendataloader-pdf) | Documents & Records | Document | `document` | Java | Apache-2.0 | `cli` | No (New) | free-oss |
| 371 | [**Apache Tika**](https://github.com/apache/tika) | Documents & Records | Document | `document` | Java | Apache-2.0 | `cli` | No (New) | free-oss |
| 372 | [**ICIJ Extract**](https://github.com/ICIJ/extract) | Documents & Records | Document | `document` | Python | MIT | `cli` | No (New) | free-oss |
| 373 | [**ICIJ Datashare**](https://github.com/ICIJ/datashare) | Documents & Records | Document | `document` | Java | AGPL-3.0 | `cli` | No (New) | free-oss |
| 374 | [**DocumentCloud**](https://github.com/MuckRock/documentcloud) | Documents & Records | Document | `document` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 375 | [**Amanu**](https://gitlab.com/varg.alejandro25/amanu) | Media | Audio | `audio` | Python | MIT | `cli` | No (New) | free-oss |
| 376 | [**Splink**](https://github.com/moj-analytical-services/splink) | Documents & Records | Name; Organization Name; Dataset | `name, company, other (dataset)` | Python | MIT | `cli` | No (New) | free-oss |
| 377 | [**OpenRefine**](https://github.com/OpenRefine/OpenRefine) | Documents & Records | Dataset | `other (dataset)` | Java | BSD-3-Clause | `cli` | No (New) | free-oss |
| 378 | [**FollowTheMoney**](https://github.com/alephdata/followthemoney) | Investigation | Name; Organization Name; Dataset | `name, company, other (dataset)` | Python | MIT | `cli` | No (New) | free-oss |
| 379 | [**Timesketch**](https://github.com/google/timesketch) | Investigation | Event Data | `date / query` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 380 | [**MISP**](https://github.com/MISP/MISP) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | PHP | AGPL-3.0 | `cli` | No (New) | free-oss |
| 381 | [**Sherloq**](https://github.com/GuidoBartoli/sherloq) | Media | Image | `image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 382 | [**WhisperX**](https://github.com/m-bain/whisperX) | Media | Audio | `audio` | Python | BSD-2-Clause | `cli` | No (New) | free-oss |
| 383 | [**Whisper**](https://github.com/openai/whisper) | Media | Audio | `audio` | Python | MIT | `cli` | No (New) | free-oss |
| 384 | [**whisper.cpp**](https://github.com/ggml-org/whisper.cpp) | Media | Audio | `audio` | C++ | MIT | `cli` | No (New) | free-oss |
| 385 | [**MediaInfo**](https://github.com/MediaArea/MediaInfo) | Media | Video; Audio | `video, audio` | C++ | BSD-2-Clause | `cli` | No (New) | free-oss |
| 386 | [**Bellingcat Sugartrail**](https://github.com/bellingcat/sugartrail) | Documents & Records | Organization Name | `company` | Python | MIT | `cli` | No (New) | free-oss |
| 387 | [**Bellingcat Octosuite**](https://github.com/bellingcat/octosuite) | Code Repositories | Username; Repository URL | `username, url (repo)` | Python | MIT | `cli` | No (New) | free-oss |
| 388 | [**GLiNER**](https://github.com/urchade/GLiNER) | Documents & Records | Text | `text` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 389 | [**Bellingcat OSM Search**](https://github.com/bellingcat/osm-search) | Geolocation | Location | `location` | TypeScript | MIT | `url / cli` | Bellingcat: Bellingcat OpenStreetMap Search | free-oss |
| 390 | [**Bellingcat Geoclustering**](https://github.com/bellingcat/geoclustering) | Geolocation | Location | `location` | Python | MIT | `cli` | No (New) | free-oss |
| 391 | [**Bellingcat ADS-B History**](https://github.com/bellingcat/adsb-history) | Geolocation | Location; Aircraft ID | `location, other (aircraft_id)` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 392 | [**Copernicus Browser**](https://github.com/eu-cdse/copernicus-browser) | Geolocation | Location; Image | `location, image` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 393 | [**GeoAI**](https://github.com/opengeos/geoai) | Geolocation | Location; Image | `location, image` | Python | MIT | `cli` | No (New) | free-oss |
| 394 | [**GeoLibre**](https://github.com/opengeos/GeoLibre) | Geolocation | Location; Image | `location, image` | Python | MIT | `cli` | No (New) | free-oss |
| 395 | [**QGIS**](https://github.com/qgis/QGIS) | Geolocation | Location | `location` | C++ | GPL-2.0 | `manual (desktop_gui)` | Bellingcat: QGIS | free-oss |
| 396 | [**OSMnx**](https://github.com/gboeing/osmnx) | Geolocation | Location | `location` | Python | MIT | `cli` | No (New) | free-oss |
| 397 | [**Satpy**](https://github.com/pytroll/satpy) | Geolocation | Location; Image | `location, image` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 398 | [**EODAG**](https://github.com/CS-SI/eodag) | Geolocation | Location; Image | `location, image` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 399 | [**CoastSat**](https://github.com/kvos/CoastSat) | Geolocation | Location; Image | `location, image` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 400 | [**Bellingcat CouncilSearcher**](https://github.com/bellingcat/CouncilSearcher) | Geolocation | Location | `location` | Python | MIT | `cli` | No (New) | free-oss |
| 401 | [**twscrape**](https://github.com/vladkens/twscrape) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 402 | [**twikit**](https://github.com/d60/twikit) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-oss |
| 403 | [**Bellingcat Name Variant Search**](https://github.com/bellingcat/name-variant-search) | Identity | Name | `name` | Python | MIT | `url / cli` | Bellingcat: Bellingcat Name Variant Search | free-oss |
| 404 | [**PyAhmia**](https://github.com/ritchiemwewa/pyahmia) | Dark Web | Onion Service | `domain (.onion)` | Python | MIT | `cli` | No (New) | free-oss |
| 405 | [**MalwareDB**](https://github.com/malwaredb/malwaredb-rs) | Threat Intelligence | File; File Hash | `other (file), other (file_hash)` | Rust | Apache-2.0 | `cli` | No (New) | free-oss |
| 406 | [**ConsentTheater Playbill**](https://codeberg.org/ConsentTheater/playbill) | Documents & Records | Organization Name; URL | `company, url` | TypeScript | AGPL-3.0 | `cli` | No (New) | free-oss |
| 407 | [**GPT Researcher**](https://github.com/assafelovic/gpt-researcher) | Web | URL | `url` | Research agent | Apache-2.0 | `mcp_agent` | No (New) | free-oss |
| 408 | [**Agent Reach**](https://github.com/Panniantong/Agent-Reach) | Social Media | Username; URL | `username, url` | CLI + skill | MIT | `cli` | No (New) | free-oss |
| 409 | [**TrendRadar**](https://github.com/sansan0/TrendRadar) | Web | URL | `url` | Monitoring platform + MCP | GPL-3.0 | `mcp_agent` | No (New) | free-oss |
| 410 | [**Agentset**](https://github.com/agentset-ai/agentset) | Documents & Records | Document | `document` | Research system + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 411 | [**Docling MCP**](https://github.com/docling-project/docling-mcp) | Documents & Records | Document | `document` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 412 | [**PDF Reader MCP**](https://github.com/SylphxAI/anymd) | Documents & Records | Document | `document` | MCP server + CLI | MIT | `cli / mcp_agent` | No (New) | free-oss |
| 413 | [**Huntkit**](https://github.com/assafkip/investigators-copilot) | Investigation | Name; Organization Name; Event Data | `name, company, date / query` | Skills + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 414 | [**LeakIX MCP**](https://github.com/LeakIX/leakix-mcp) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 415 | [**deep-research**](https://github.com/dzhng/deep-research) | Web | URL | `url` | Research agent | MIT | `mcp_agent` | No (New) | free-oss |
| 416 | [**Vane**](https://github.com/ItzCrazyKns/Vane) | Web | URL | `url` | Research agent | MIT | `mcp_agent` | No (New) | free-oss |
| 417 | [**YouTube Research MCP**](https://github.com/coyaSONG/youtube-mcp-server) | Social Media | Username; Video | `username, video` | MCP server | MIT | `mcp_agent` | No (New) | free-oss |
| 418 | [**Internet Archive MCP**](https://github.com/cyanheads/internet-archive-mcp-server) | Web | URL | `url` | MCP server | Apache-2.0 | `mcp_agent` | No (New) | free-oss |
| 419 | [**Telegram MCP TDLib**](https://github.com/tolboy/telegram-mcp-tdlib) | Social Media | Username | `username` | MCP server | Apache-2.0 | `mcp_agent` | No (New) | free-oss |
| 420 | [**Telegram Archive**](https://github.com/GeiserX/Telegram-Archive) | Social Media | Username | `username` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 421 | [**Memorious4**](https://github.com/dataresearchcenter/memorious) | Web | URL | `url` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 422 | [**monster-search**](https://github.com/scaso01/monster-search) | Web | Keyword; URL; Domain; IP Address; CVE ID | `query, url, domain, ip, other (cve)` | Python | MIT | `cli` | No (New) | free-oss |
| 423 | [**OSINT Skills**](https://github.com/UseOSINT/Skills) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skills + plugin | MIT | `skill_reference` | No (New) | free-oss |
| 424 | [**redamon**](https://github.com/samugit83/redamon) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Agentic security framework | MIT | `cli` | No (New) | free-oss |
| 425 | [**sharetrace**](https://github.com/soxoj/sharetrace) | Identity | URL | `url` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 426 | [**agent-pulse**](https://github.com/barretlee/agent-pulse) | Web | URL; Document | `url, document` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 427 | [**osiris**](https://github.com/simplifaisoul/osiris) | Investigation | *(empty — general)* | `any (framework / skill pack)` | TypeScript | MIT | `manual (web_ui)` | No (New) | free-oss |
| 428 | [**TORCH**](https://github.com/Encod3d-Sec/TORCH) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Skill library + MCP | MIT | `mcp_agent` | No (New) | free-oss |
| 429 | [**The Big Brother**](https://github.com/chadi0x/TheBigBrother) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Python + web console | MIT | `manual / cli` | No (New) | free-oss |
| 430 | [**OpenJarvis**](https://github.com/open-jarvis/OpenJarvis) | Web | URL; Document | `url, document` | Research agent | Apache-2.0 | `mcp_agent` | No (New) | free-oss |
| 431 | [**DeerFlow**](https://github.com/bytedance/deer-flow) | Web | URL | `url` | Research agent | MIT | `mcp_agent` | No (New) | free-oss |
| 432 | [**OpenHuman**](https://github.com/tinyhumansai/openhuman) | Web | URL; Document | `url, document` | Research agent | GPL-3.0 | `mcp_agent` | No (New) | free-oss |
| 433 | [**World Intel MCP**](https://github.com/marc-shade/world-intel-mcp) | Investigation | Keyword; Location; Event Data | `query, location, date / query` | Python | MIT | `cli` | No (New) | free-oss |
| 434 | [**CommiPiste**](https://github.com/soxoj/CommiPiste) | Infrastructure | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 435 | [**TokIntel**](https://github.com/HackUnderway/TokIntel) | Social Media | Username | `username` | Python | MIT | `cli` | No (New) | free-with-caveat (uses SerpAPI/Apify — freemium/paid API quotas) |
| 436 | [**Taranis NG**](https://github.com/SK-CERT/Taranis-NG) | Threat Intelligence | URL; Keyword; Document | `url, query, document` | Vue | EUPL-1.2 | `manual (web_ui)` | No (New) | free-oss |
| 437 | [**Pius**](https://github.com/praetorian-inc/pius) | Infrastructure | Organization Name; Domain; ASN; CIDR | `company, domain, other (asn), other (cidr)` | Go | Apache-2.0 | `cli` | No (New) | free-oss |
| 438 | [**Pulpit**](https://github.com/giovabal/pulpit) | Social Media | Username; Keyword | `username, query` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 439 | [**OpenTrace**](https://github.com/Gacut/OpenTrace) | Investigation | Name; URL; Document; Image | `name, url, document, image` | Python | MIT | `cli` | No (New) | free-oss |
| 440 | [**AH-OSINT**](https://github.com/ArunHax/AH-OSINT) | Infrastructure | Domain; IP Address; URL | `domain, ip, url` | Python | MIT | `cli` | No (New) | free-oss |
| 441 | [**Vidit**](https://github.com/vidithq/vidit) | Geolocation | Coordinates; Location; Image; Video; URL | `coordinates, location, image, video, url` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 442 | [**WhatBreach**](https://github.com/Ekultek/WhatBreach) | Identity | Email | `email` | Python | Unspecified | `cli` | Core: WhatBreach | free-oss (some breach integrations require keys) |
| 443 | [**ignorant**](https://github.com/megadose/ignorant) | Identity | Phone Number | `phone` | Python | GPL-3.0 | `cli` | Core: ignorant | free-oss |
| 444 | [**socialscan**](https://github.com/iojw/socialscan) | Identity | Username; Email | `username, email` | Python | MPL-2.0 | `cli` | Core: socialscan | free-oss |
| 445 | [**Clearfront**](https://github.com/scottmartinanderson/clearfront) | Identity | Name; Username; Email | `name, username, email` | Python | MIT | `cli` | Core: Clearfront | free-oss |
| 446 | [**Toutatis**](https://github.com/megadose/toutatis) | Social Media | Username | `username` | Python | GPL-3.0 | `cli` | No (New) | free-oss (account/session/API auth caveat — use dedicated research account) |
| 447 | [**yesitsme**](https://github.com/0x0be/yesitsme) | Social Media | Name; Email; Phone Number | `name, email, phone` | Python | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 448 | [**MassDNS**](https://github.com/blechschmidt/massdns) | Infrastructure | Domain | `domain` | C | GPL-3.0 | `cli` | No (New) | free-oss |
| 449 | [**reNgine**](https://github.com/yogeshojha/rengine) | Infrastructure | Domain | `domain` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 450 | [**CloakQuest3r**](https://github.com/spyboy-productions/CloakQuest3r) | Infrastructure | Domain | `domain` | Python | MIT | `cli` | No (New) | free-oss |
| 451 | [**Katana**](https://github.com/projectdiscovery/katana) | Web | Domain; URL | `domain, url` | Go | MIT | `cli` | No (New) | free-oss |
| 452 | [**Robofinder**](https://github.com/Spix0r/robofinder) | Web | Domain; URL | `domain, url` | Python | MIT | `cli` | No (New) | free-oss |
| 453 | [**Bellingcat Wayback Google Analytics**](https://github.com/bellingcat/wayback-google-analytics) | Web | Domain; URL | `domain, url` | Python | MIT | `cli` | No (New) | free-oss |
| 454 | [**Malwoverview**](https://github.com/alexandreborges/malwoverview) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | GPL-3.0 | `cli` | No (New) | free-with-caveat (integrates Shodan/VirusTotal — API key required; free tier limits apply) |
| 455 | [**Yeti**](https://github.com/yeti-platform/yeti) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 456 | [**Cortex**](https://github.com/TheHive-Project/Cortex) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Scala | AGPL-3.0 | `cli` | No (New) | free-oss |
| 457 | [**IPED**](https://github.com/sepinf-inc/IPED) | Documents & Records | File; Document | `other (file), document` | Java | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 458 | [**pyannote.audio**](https://github.com/pyannote/pyannote-audio) | Media | Audio | `audio` | Python | MIT | `cli` | No (New) | free-oss |
| 459 | [**Vosk**](https://github.com/alphacep/vosk-api) | Media | Audio | `audio` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 460 | [**dump1090**](https://github.com/antirez/dump1090) | Geolocation | Aircraft ID | `other (aircraft_id)` | C | BSD-3-Clause | `cli` | No (New) | free-oss |
| 461 | [**readsb**](https://github.com/wiedehopf/readsb) | Geolocation | Aircraft ID | `other (aircraft_id)` | C | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 462 | [**pyModeS**](https://github.com/junzis/pyModeS) | Geolocation | Aircraft ID | `other (aircraft_id)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 463 | [**OpenSky API**](https://github.com/openskynetwork/opensky-api) | Geolocation | Aircraft ID | `other (aircraft_id)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 464 | [**God's Eye View**](https://github.com/bilawalsidhu/gods-eye-view) | Geolocation | Coordinates; Location | `coordinates, location` | JavaScript | Unspecified | `cli` | No (New) | free-repo (license field empty in CSV; verify repo LICENSE) |
| 465 | [**Aircraft Research Skill**](https://github.com/WPTK/aircraft-research-claude-skill) | Geolocation | Aircraft ID | `other (aircraft_id)` | Skill | CC-BY-SA-4.0 | `skill_reference` | No (New) | free-oss |
| 466 | [**OnionSearch**](https://github.com/megadose/OnionSearch) | Dark Web | Onion Service | `domain (.onion)` | Python | GPL-3.0 | `cli` | No (New) | free-oss |
| 467 | [**Ethereum ETL**](https://github.com/blockchain-etl/ethereum-etl) | Cryptocurrency | Crypto Address | `wallet` | Python | MIT | `cli` | No (New) | free-oss |
| 468 | [**Claudii Exploratores**](https://github.com/SOsintOps/claudii-exploratores) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skill + MCP | AGPL-3.0 | `mcp_agent` | No (New) | free-oss |
| 469 | [**Claude OSINT Deploy**](https://github.com/soxoj/claude-osint-deploy) | Investigation | *(empty — general)* | `any (framework / skill pack)` | Skill | MIT | `skill_reference` | No (New) | free-oss |
| 470 | [**MCP Scanner**](https://github.com/cisco-ai-defense/mcp-scanner) | Threat Intelligence | URL; File | `url, other (file)` | Python | Apache-2.0 | `cli` | No (New) | free-oss |
| 471 | [**KeyLeak Detector**](https://github.com/Amal-David/keyleak-detector) | Web | Domain; URL; File | `domain, url, other (file)` | Python | MIT | `cli` | No (New) | free-oss |
| 472 | [**Gitcolombo**](https://github.com/soxoj/gitcolombo) | Code Repositories | Repository URL; Username | `url (repo), username` | Python | MIT | `cli` | No (New) | free-oss |
| 473 | [**kronikier**](https://github.com/soxoj/kronikier) | Web | Domain; URL | `domain, url` | Python | MIT | `cli` | No (New) | free-oss |
| 474 | [**Dark Light Viewer**](https://github.com/bendobrown/Dark-Light-Viewer) | Geolocation | Location; Coordinates | `location, coordinates` | JavaScript | MIT | `cli` | No (New) | free-oss |
| 475 | [**Puncia**](https://github.com/ARPSyndicate/puncia) | Infrastructure | Domain; Organization Name; CVE ID | `domain, company, other (cve)` | Python | MIT | `cli` | No (New) | free-oss |
| 476 | [**MISP Modules**](https://github.com/MISP/misp-modules) | Threat Intelligence | Domain; IP Address; URL; File Hash | `domain, ip, url, other (file_hash)` | Python | AGPL-3.0 | `cli` | No (New) | free-oss |
| 477 | [**abx-dl**](https://github.com/ArchiveBox/abx-dl) | Web | URL | `url` | Python | MIT | `cli` | No (New) | free-oss |
| 478 | [**socai**](https://github.com/socai-io/socai) | Social Media | Keyword; URL | `query, url` | Rust CLI + desktop | Apache-2.0 | `manual / cli` | No (New) | free-oss |
| 479 | [**Jev Social**](https://github.com/socai-io/jev-social) | Social Media | Keyword; URL | `query, url` | JavaScript CLI + web UI | MIT | `cli` | No (New) | free-oss |
| 480 | [**MetaScout**](https://github.com/gorkemguler/MetaScout) | Documents & Records | Domain; URL | `domain, url` | Python | MIT | `cli` | No (New) | free-oss |
| 481 | [**MBOX Viewer**](https://github.com/RishvinReddy/mbox-viewer) | Documents & Records | File | `other (file)` | TypeScript | MIT | `cli` | No (New) | free-oss |
| 482 | [**JSHarvest**](https://github.com/abdulhalimaltuntas/JSHarvest) | Web | URL | `url` | JavaScript browser extension | MIT | `manual (extension)` | No (New) | free-oss |
| 483 | [**FileGrail**](https://github.com/osintshifu/filegrail) | Investigation | File | `other (file)` | Python CLI + MCP server | Apache-2.0 | `cli / mcp_agent` | No (New) | free-oss |
| 484 | [**Consensus OSINT**](https://github.com/OSINT-Experts-Society/Consensus-OSINT) | Identity | Username; Email; Phone Number | `username, email, phone` | Python CLI | GPL-3.0 | `cli` | No (New) | free-oss |
| 485 | [**Arcmira**](https://github.com/arcmira/arcmira) | Social Media | Keyword; Name; Organization Name; Video | `query, name, company, video` | TypeScript SDK / CLI | Apache-2.0 | `cli` | No (New) | free-with-caveat (queries hosted Arcmira API) |

---

---

### Part F — `rawfilejson/awesome-osint-arsenal` (All 1,270 Entries (union of `tools.json` + `README.md`))

| # | Tool | Category | PARALLAX Accepts | Mode | Overlap | Cost / Policy Status |
|---|---|---|---|---|---|---|
| 1 | [**0xdf hacks stuff**](https://0xdf.gitlab.io) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 2 | [**abuse.ch Hunting**](https://hunting.abuse.ch) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 3 | [**AbuseIPDB**](https://www.abuseipdb.com/) | domain-ip-network | `domain, ip, location` | `url` | No (New) | `free-web` |
| 4 | [**AD Attack & Defense**](https://github.com/infosecn1nja/AD-Attack-Defense) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 5 | **ADS-B Exchange** | vehicle-aviation-maritime | `other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 6 | [**AdvPhishing**](https://github.com/Ignitetch/AdvPhishing) | people-identity | `name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 7 | [**Ahmia**](https://ahmia.fi/) | dark-web | `domain, domain (.onion)` | `url` | Core:Ahmia | `free-web` |
| 8 | [**AhMyth Android RAT**](https://github.com/AhMyth/AhMyth-Android-RAT) | iot-devices | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 9 | [**AI or Not**](https://aiornot.com/) | image-facial | `image` | `url` | No (New) | `free-web` |
| 10 | **Aircrack-ng** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 11 | [**Aleph (OCCRP)**](https://aleph.occrp.org/) | company-business | `name, company` | `url` | No (New) | `free-web` |
| 12 | [**Aleph Open Search**](https://open-search.aleph-networks.eu) | dark-web | `domain, ip` | `url` | No (New) | `free-web` |
| 13 | [**Aletheia (image forensics)**](https://www.aletheia.ai) | image-facial | `image, document` | `url` | No (New) | `free-web` |
| 14 | [**Alfa Network Adapters**](https://www.alfa.com.tw) | hardware-hacking | `ip` | `hardware` | No (New) | `hardware` |
| 15 | [**Algo VPN**](https://github.com/trailofbits/algo) | vpn-privacy | `ip, company` | `cli` | No (New) | `free-oss` |
| 16 | **AlienVault OTX** | malware-threat-intel | `ip` | `manual` | No (New) | `free-oss / verify` |
| 17 | [**altdns**](https://github.com/infosec-au/altdns) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 18 | **Amass** | domain-ip-network | `domain, ip, location` | `cli` | Core:Amass | `free-oss` |
| 19 | [**anew**](https://github.com/tomnomnom/anew) | domain-ip-network | `domain, ip, document` | `cli` | No (New) | `free-oss` |
| 20 | [**Anomali ThreatStream**](https://www.anomali.com) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 21 | [**Anon-SMS**](https://github.com/HACK3RY2J/Anon-SMS.git) | vpn-privacy | `phone` | `cli` | No (New) | `free-oss` |
| 22 | [**Anonsurf**](https://github.com/Und3rf10w/kali-anonsurf) | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 23 | [**ANY.RUN**](https://any.run) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 24 | **Apktool** | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 25 | [**Apollo.io**](https://www.apollo.io) | people-identity | `email, phone, name` | `url` | No (New) | `free-web` |
| 26 | [**APT Groups and Operations**](https://docs.google.com/spreadsheets/u/0/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 27 | [**Aquatone**](https://github.com/michenriksen/aquatone) | domain-ip-network | `domain, ip, image` | `cli` | No (New) | `free-oss` |
| 28 | [**Archive.today**](https://archive.ph) | document-metadata | `domain, document` | `manual` | Bellingcat:Archive.today | `free-web` |
| 29 | [**Arctic Shift**](https://github.com/ArthurHeitmann/arctic_shift) | username-social | `username, domain, name` | `cli` | osintshifu:Arctic Shift | `free-oss` |
| 30 | [**ARIN WHOIS**](https://whois.arin.net/) | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-web` |
| 31 | [**Arjun**](https://github.com/s0md3v/Arjun) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 32 | [**Arkham Intelligence**](https://www.arkhamintelligence.com) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 33 | [**assetfinder**](https://github.com/tomnomnom/assetfinder) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 34 | [**Atomic Red Team**](https://github.com/redcanaryco/atomic-red-team) | blue-team-defensive | `location` | `cli` | No (New) | `free-oss` |
| 35 | [**Attify Badge**](https://www.attify-store.com) | hardware-hacking | `ip` | `hardware` | No (New) | `hardware` |
| 36 | [**AutoCheck**](https://autocheck.com/) | vehicle-aviation-maritime | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 37 | [**Autopsy**](https://autopsy.com/) | document-metadata | `document` | `cli` | No (New) | `free-oss` |
| 38 | [**AutoRecon**](https://github.com/Tib3rius/AutoRecon) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 39 | [**awesome-hacking-resources**](https://github.com/vitalysim/Awesome-Hacking-Resources) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 40 | [**awesome-incident-response**](https://github.com/meirwah/awesome-incident-response) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 41 | [**awesome-malware-analysis**](https://github.com/rshipp/awesome-malware-analysis) | learning-resources | `ip` | `reference` | No (New) | `reference / learning` |
| 42 | [**awesome-pentest**](https://github.com/enaqx/awesome-pentest) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 43 | [**Axiom**](https://github.com/pry0cc/axiom) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 44 | [**BackgroundChecks.com**](https://www.backgroundchecks.com) | people-identity | `name, domain (.onion)` | `url` | No (New) | `free-web` |
| 45 | [**Baidu**](https://www.baidu.com) | search-dorking | `query / any` | `url` | IntelTechniques:Baidu | `free-web` |
| 46 | [**Public Bug Bounty Programs (chaos)**](https://chaos.projectdiscovery.io) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 47 | **BBOT** | domain-ip-network | `domain, ip, image` | `cli` | osintshifu:BBOT | `free-oss` |
| 48 | [**BeenVerified**](https://beenverified.com/) | image-facial | `image, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 49 | **Bettercap** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 50 | [**BeVigil**](https://bevigil.com/search) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 51 | [**BGP Toolkit**](https://bgp.he.net/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 52 | [**BGP.tools**](https://bgp.tools) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 53 | [**Binary Ninja**](https://binary.ninja) | digital-forensics | `document` | `url` | No (New) | `free-web` |
| 54 | [**BinaryEdge**](https://www.binaryedge.io) | iot-devices | `ip, image` | `url` | No (New) | `free-web` |
| 55 | [**BinCheck**](https://bincheck.io/) | company-business | `company` | `url` | No (New) | `free-web` |
| 56 | **Binwalk** | document-metadata | `document` | `cli` | No (New) | `free-oss` |
| 57 | [**Bitquery**](https://bitquery.io) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 58 | **Blackbird** | username-social | `username, domain, name` | `cli` | Core:Blackbird | `free-oss` |
| 59 | [**Black Book Online**](https://www.blackbookonline.info) | people-identity | `name` | `url` | No (New) | `free-web` |
| 60 | [**BlackEye**](https://github.com/An0nUD4Y/blackeye) | people-identity | `name, other (transport)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 61 | [**BleachBit**](https://bleachbit.org/) | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 62 | [**Blockchain.com**](https://blockchain.com/explorer) | company-business | `company, wallet` | `url` | No (New) | `free-web` |
| 63 | **Blockchain.com Explorer** | crypto-blockchain | `wallet` | `manual` | No (New) | `free-oss / verify` |
| 64 | **Blockchair** | crypto-blockchain | `wallet` | `manual` | No (New) | `free-oss / verify` |
| 65 | [**BloodHound**](https://github.com/BloodHoundAD/BloodHound) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 66 | [**BloodHound CE**](https://github.com/SpecterOps/BloodHound) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 67 | [**BrandWatch**](https://www.brandwatch.com/) | username-social | `username, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 68 | [**Brave Browser**](https://brave.com) | vpn-privacy | `ip` | `url` | No (New) | `free-web` |
| 69 | [**Brave Search**](https://search.brave.com) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 70 | [**BreachDirectory**](https://breachdirectory.org) | data-breach | `email` | `url` | No (New) | `free-web` |
| 71 | [**BreachForums Status**](https://www.breachforums.cx) | data-breach | `email` | `url` | No (New) | `free-web` |
| 72 | [**Breadcrumbs**](https://breadcrumbs.app) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 73 | [**BrightCloud URL/IP Lookup**](https://brightcloud.com/tools/url-ip-lookup.php) | malware-threat-intel | `domain, ip` | `url` | No (New) | `free-web` |
| 74 | [**BrightCloud Threat Intelligence**](https://brightcloud.com) | search-dorking | `domain, ip` | `url` | No (New) | `free-web` |
| 75 | [**Brute Ratel C4**](https://bruteratel.com) | red-team-offensive | `query / any` | `excluded_paid` | No (New) | `paid / commercial` |
| 76 | [**BscScan**](https://bscscan.com) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 77 | [**BTFM: Blue Team Field Manual**](https://www.amazon.com/dp/154101636X) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 78 | [**Bugbase**](https://bugbase.ai) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 79 | [**BugBountyHunter**](https://www.bugbountyhunter.com) | training-ctf | `domain` | `reference` | No (New) | `reference / learning` |
| 80 | [**Bugcrowd**](https://bugcrowd.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 81 | **BuiltWith** | domain-ip-network | `domain, ip, document` | `manual` | No (New) | `free-oss / verify` |
| 82 | **Bulk Extractor** | document-metadata | `image, domain (.onion), document` | `cli` | No (New) | `free-oss` |
| 83 | [**Burp Suite**](https://portswigger.net/burp) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 84 | [**Bus Pirate**](http://dangerousprototypes.com/docs/Bus_Pirate) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 85 | [**CachedView**](https://cachedview.com) | document-metadata | `document` | `url` | No (New) | `free-web` |
| 86 | [**MITRE CALDERA**](https://github.com/mitre/caldera) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 87 | [**CallerIDTest**](https://calleridtest.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 88 | **CalyxVPN** | vpn-privacy | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 89 | [**Canary Tokens**](https://canarytokens.org/) | geolocation | `email, domain, location, wallet` | `url` | No (New) | `free-web` |
| 90 | [**Castrick**](https://castrickclues.com) | people-identity | `username, email, phone, image` | `url` | No (New) | `free-web` |
| 91 | [**Censys**](https://censys.io/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 92 | [**Censys CLI**](https://github.com/censys/censys-python) | search-dorking | `query / any` | `cli` | No (New) | `free-oss` |
| 93 | [**Certipy**](https://github.com/ly4k/Certipy) | red-team-offensive | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 94 | [**CertKit Certificate Search**](https://www.certkit.io/tools/ct-logs/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 95 | **CeWL** | data-breach | `email, domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 96 | [**Chainabuse**](https://www.chainabuse.com) | crypto-blockchain | `ip, wallet` | `url` | No (New) | `free-web` |
| 97 | **Chainalysis** | crypto-blockchain | `wallet` | `excluded_paid` | No (New) | `paid / commercial` |
| 98 | [**Chainalysis Reactor**](https://www.chainalysis.com/product/reactor/) | crypto-blockchain | `wallet, domain (.onion)` | `excluded_paid` | No (New) | `paid / commercial` |
| 99 | [**Chainsaw**](https://github.com/WithSecureLabs/chainsaw) | blue-team-defensive | `ip, document` | `cli` | No (New) | `free-oss` |
| 100 | **ChatGPT** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 101 | [**CheckLeaked**](https://checkleaked.cc) | data-breach | `email` | `excluded_paid` | No (New) | `paid / commercial` |
| 102 | [**CheckUser**](https://checkuser.vercel.app) | username-social | `username, ip, name` | `url` | No (New) | `free-web` |
| 103 | [**CheckUserNames**](https://checkusernames.com/) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 104 | [**Cisco Talos Intelligence**](https://talosintelligence.com/reputation_center) | malware-threat-intel | `domain, ip` | `url` | No (New) | `free-web` |
| 105 | **Claude** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 106 | [**Clearbit Connect**](https://connect.clearbit.com) | people-identity | `email, name, company` | `manual` | No (New) | `free-web` |
| 107 | [**Cloudflare Radar**](https://radar.cloudflare.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 108 | [**Clustrmaps**](https://clustrmaps.com) | people-identity | `location, name` | `url` | No (New) | `free-web` |
| 109 | [**Cobalt Strike**](https://www.cobaltstrike.com) | red-team-offensive | `query / any` | `excluded_paid` | No (New) | `paid / commercial` |
| 110 | [**Commander Search**](https://www.commandersearch.com) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 111 | [**Telemetr**](https://telemetr.io) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 112 | [**Commix**](https://github.com/commixproject/commix) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 113 | [**Companies House (UK)**](https://beta.companieshouse.gov.uk/) | company-business | `company` | `url` | No (New) | `free-web` |
| 114 | [**Constella Intelligence**](https://constellaintelligence.com) | people-identity | `email, domain, ip, name` | `url` | No (New) | `free-web` |
| 115 | [**ContactOut**](https://contactout.com) | people-identity | `email, phone, name` | `url` | No (New) | `free-web` |
| 116 | [**Cortex (TheHive)**](https://github.com/TheHive-Project/Cortex) | blue-team-defensive | `query / any` | `cli` | osintshifu:Cortex | `free-oss` |
| 117 | [**Court Listener**](https://courtlistener.com/) | vehicle-aviation-maritime | `name, other (transport)` | `url` | No (New) | `free-web` |
| 118 | [**CrackMapExec**](https://github.com/byt3bl33d3r/CrackMapExec) | red-team-offensive | `ip, location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 119 | [**CredenShow**](https://credenshow.com) | data-breach | `email` | `url` | No (New) | `free-web` |
| 120 | [**Criminal IP**](https://www.criminalip.io/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 121 | [**CRLFuzz**](https://github.com/dwisiswant0/crlfuzz) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 122 | [**CrossLinked**](https://github.com/m8sec/CrossLinked) | people-identity | `username, domain, name, document` | `cli` | osintshifu:CrossLinked | `free-oss` |
| 123 | [**CrowdStrike Falcon Intelligence**](https://www.crowdstrike.com/products/threat-intelligence/) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 124 | [**crt.sh**](https://crt.sh/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 125 | **Crunch** | data-breach | `email` | `cli` | No (New) | `free-oss` |
| 126 | [**Crunchbase**](https://crunchbase.com/) | company-business | `company` | `url` | No (New) | `free-web` |
| 127 | [**CTFtime**](https://ctftime.org) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 128 | [**Cupp**](https://github.com/Mebus/cupp) | data-breach | `email, document` | `cli` | No (New) | `free-oss` |
| 129 | [**Cutter**](https://cutter.re) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 130 | [**CyberChef**](https://gchq.github.io/CyberChef) | document-metadata | `document` | `url` | No (New) | `free-web` |
| 131 | [**Cybrary**](https://www.cybrary.it) | training-ctf | `query / any` | `manual` | No (New) | `freemium / free-tier` |
| 132 | [**Dalfox**](https://github.com/hahwul/dalfox) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 133 | [**DaProfiler**](https://github.com/daprofiler/DaProfiler) | people-identity | `ip, name, document` | `cli` | No (New) | `free-oss` |
| 134 | [**Dark.fail**](https://dark.fail/) | dark-web | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 135 | [**DarkScrape**](https://github.com/itsmehacker/DarkScrape) | dark-web | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 136 | [**DarkSearch**](https://darksearch.io/) | dark-web | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 137 | **DataBreach.com** | data-breach | `email` | `manual` | No (New) | `free-oss / verify` |
| 138 | [**DB-IP**](https://db-ip.com/) | domain-ip-network | `domain, ip, location` | `url` | No (New) | `free-web` |
| 139 | [**DBpedia**](https://www.dbpedia.org) | people-identity | `name` | `url` | No (New) | `free-web` |
| 140 | **DeepFace** | image-facial | `image` | `cli` | osintshifu:DeepFace | `free-oss` |
| 141 | **DeepSeek** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 142 | [**DeHashed**](https://dehashed.com) | data-breach | `email` | `excluded_paid` | No (New) | `paid / commercial` |
| 143 | [**Depix**](https://github.com/beurtschipper/Depix) | image-facial | `image` | `cli` | No (New) | `free-oss` |
| 144 | [**Digital Footprint Check**](https://www.digitalfootprintcheck.com/free-checker.html) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 145 | [**Digital Shadows SearchLight**](https://www.reliaquest.com) | threat-intel-platforms | `domain, ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 146 | **Dirb** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 147 | [**dirsearch**](https://github.com/maurosoria/dirsearch) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 148 | **Disboard** | misc | `username` | `manual` | No (New) | `free-oss / verify` |
| 149 | [**Disclose.io**](https://disclose.io) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 150 | [**DiscordHistory**](https://disboard.org) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 151 | **Discord History Tracker** | misc | `username` | `manual` | osintshifu:Discord History Tracker | `free-oss / verify` |
| 152 | [**Discord Lookup**](https://discordlookup.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 153 | **DiscordBee** | misc | `username` | `manual` | No (New) | `free-oss / verify` |
| 154 | **DiscordHub** | misc | `username` | `manual` | No (New) | `free-oss / verify` |
| 155 | [**Dissect**](https://docs.dissect.tools) | digital-forensics | `image, document` | `cli` | No (New) | `free-oss` |
| 156 | [**DNSDumpster**](https://dnsdumpster.com/) | domain-ip-network | `domain, ip, location` | `url` | Core:DNSDumpster | `free-web` |
| 157 | [**DNS History**](https://dnshistory.org) | domain-ip-network | `domain, ip` | `url` | Bellingcat:DNS History | `free-web` |
| 158 | **dnsrecon** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 159 | **dnstwist** | domain-ip-network | `domain, ip, name` | `blocked_policy` | osintshifu:dnstwist | `out-of-scope (offensive/exploitation)` |
| 160 | [**DocumentCloud**](https://www.documentcloud.org) | document-metadata | `document` | `url` | osintshifu:DocumentCloud | `free-web` |
| 161 | [**dork-cli**](https://github.com/jgor/dork-cli) | search-dorking | `query / any` | `cli` | No (New) | `free-oss` |
| 162 | [**DorkGenius**](https://dorkgenius.com) | search-dorking | `domain (.onion)` | `url` | No (New) | `free-web` |
| 163 | **DorkGPT** | search-dorking | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 164 | **DorkSearch** | search-dorking | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 165 | [**Dorky**](https://dorky.io) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 166 | **DuckDuckGo Onion** | dark-web | `domain, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 167 | [**Dune Analytics**](https://dune.com) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 168 | [**DVWA**](https://github.com/digininja/DVWA) | training-ctf | `domain, company` | `reference` | No (New) | `reference / learning` |
| 169 | [**EclecticIQ Intelligence Center**](https://www.eclecticiq.com) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 170 | [**Elastic Stack (ELK)**](https://www.elastic.co/elastic-stack) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 171 | [**Elliptic**](https://www.elliptic.co) | crypto-blockchain | `wallet` | `excluded_paid` | No (New) | `paid / commercial` |
| 172 | [**Email-Checker**](https://email-checker.net/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 173 | [**EmailAnalyzer**](https://github.com/keraattin/EmailAnalyzer) | email-phone | `email, phone, document` | `cli` | No (New) | `free-oss` |
| 174 | [**EmailHeader-Analyzer**](https://github.com/Giritharram/EmailHeader-Analyzer-CLI-Python) | email-phone | `email, phone` | `cli` | No (New) | `free-oss` |
| 175 | [**EmailRep**](https://emailrep.io/) | email-phone | `email, phone, location` | `url` | No (New) | `free-web` |
| 176 | [**EmailRep.io**](https://emailrep.io) | email-phone | `email, phone` | `url` | rawfilejson/awesome-osint-arsenal:EmailRep | `free-web` |
| 177 | [**PowerShell Empire**](https://github.com/BC-SECURITY/Empire) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 178 | [**Epieos**](https://epieos.com/) | email-phone | `email, phone, location` | `url` | No (New) | `free-web` |
| 179 | [**Epieos Tools**](https://tools.epieos.com) | people-identity | `email, phone, name, document` | `url` | No (New) | `free-web` |
| 180 | [**Epstein Exposed**](https://epsteinexposed.com) | document-metadata | `ip, document` | `url` | No (New) | `free-web` |
| 181 | [**Eric Zimmerman's Tools**](https://ericzimmerman.github.io) | digital-forensics | `document` | `url` | No (New) | `free-web` |
| 182 | [**ETDA APT Groups**](https://apt.etda.or.th/cgi-bin/listgroups.cgi) | malware-threat-intel | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 183 | [**Etherscan**](https://etherscan.io/) | company-business | `company, wallet` | `url` | No (New) | `free-web` |
| 184 | [**etherscan-py**](https://github.com/pcko1/etherscan-python) | crypto-blockchain | `wallet` | `cli` | No (New) | `free-oss` |
| 185 | **Ettercap** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 186 | [**Evil-WinRM**](https://github.com/Hackplayers/evil-winrm) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 187 | **Evilginx2** | people-identity | `name` | `cli` | No (New) | `free-oss` |
| 188 | **ExifTool** | image-facial | `image, document` | `cli` | Core:ExifTool | `free-oss` |
| 189 | [**ExploitDB**](https://www.exploit-db.com/) | domain-ip-network | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 190 | [**ExportData**](https://www.exportdata.io) | username-social | `username, ip, name` | `url` | No (New) | `free-web` |
| 191 | [**EyeWitness**](https://github.com/RedSiege/EyeWitness) | misc | `domain` | `cli` | No (New) | `free-oss` |
| 192 | [**F4map**](https://demo.f4map.com/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 193 | [**FaceCheck.ID**](https://facecheck.id/) | image-facial | `image` | `excluded_paid` | No (New) | `paid / commercial` |
| 194 | **facerecognition** | image-facial | `image` | `cli` | osintshifu:face_recognition | `free-oss` |
| 195 | [**FaceSeek**](https://faceseek.online/) | image-facial | `image` | `url` | No (New) | `free-web` |
| 196 | [**Fake Image Detector**](https://www.fakeimagedetector.com/) | image-facial | `image, domain (.onion)` | `url` | No (New) | `free-web` |
| 197 | [**Falco**](https://falco.org) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 198 | [**FamilyTreeNow**](https://familytreenow.com) | people-identity | `email, phone, location, name` | `url` | No (New) | `free-web` |
| 199 | [**FastPeopleSearch**](https://fastpeoplesearch.com/) | image-facial | `image, name` | `url` | No (New) | `free-web` |
| 200 | [**FAXVIN**](https://faxvin.com/) | vehicle-aviation-maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 201 | **Fern Wifi Cracker** | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 202 | **Feroxbuster** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 203 | [**ffuf**](https://github.com/ffuf/ffuf) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 204 | [**Filesec.io**](https://filesec.io) | malware-threat-intel | `ip, document` | `manual` | No (New) | `free-web` |
| 205 | [**FinalRecon**](https://github.com/thewhiteh4t/FinalRecon) | frameworks | `domain` | `cli` | osintshifu:FinalRecon | `free-oss` |
| 206 | [**Findomain**](https://github.com/Findomain/Findomain) | domain-ip-network | `domain, ip, domain (.onion)` | `cli` | osintshifu:Findomain | `free-oss` |
| 207 | [**Firmadyne**](https://github.com/firmadyne/firmadyne) | hardware-hacking | `query / any` | `cli` | No (New) | `free-oss` |
| 208 | [**FIRMS**](https://firms.modaps.eosdis.nasa.gov/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 209 | [**firmwalker**](https://github.com/craigz28/firmwalker) | hardware-hacking | `document` | `cli` | No (New) | `free-oss` |
| 210 | [**Flashpoint**](https://flashpoint.io) | threat-intel-platforms | `domain, ip, company, domain (.onion)` | `url` | No (New) | `free-web` |
| 211 | [**flashrom**](https://www.flashrom.org) | hardware-hacking | `ip` | `cli` | No (New) | `free-oss` |
| 212 | [**Flickr**](https://www.flickr.com) | image-facial | `ip, location, image` | `url` | No (New) | `free-web` |
| 213 | **FlightAware** | vehicle-aviation-maritime | `other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 214 | **FlightRadar24** | vehicle-aviation-maritime | `other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 215 | [**Flipper Zero**](https://flipperzero.one) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 216 | [**Fluxion**](https://github.com/FluxionNetwork/fluxion) | domain-ip-network | `username, domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 217 | [**FOCA**](https://github.com/ElevenPaths/FOCA) | image-facial | `image, document` | `cli` | No (New) | `free-oss` |
| 218 | **FOFA** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 219 | [**FOIA.gov**](https://foia.gov/) | vehicle-aviation-maritime | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 220 | [**Foller.me**](https://foller.me) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 221 | **Foremost** | document-metadata | `other (transport), document` | `cli` | No (New) | `free-oss` |
| 222 | [**Forensically**](https://29a.ch/photo-forensics) | image-facial | `image, document` | `url` | Bellingcat:Forensically | `free-web` |
| 223 | [**Forensically Beta**](https://29a.ch/photo-forensics) | image-facial | `image, document` | `url` | No (New) | `free-web` |
| 224 | [**FotoForensics**](https://fotoforensics.com/) | image-facial | `image, document` | `url` | Core:FotoForensics | `free-web` |
| 225 | **Frida** | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 226 | [**fsociety**](https://github.com/Manisso/fsociety) | frameworks | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 227 | [**FTK Imager**](https://www.exterro.com/ftk-imager) | digital-forensics | `image, document` | `url` | No (New) | `free-web` |
| 228 | [**FullContact**](https://www.fullcontact.com) | people-identity | `name` | `url` | No (New) | `free-web` |
| 229 | **FullHunt** | domain-ip-network | `domain, ip, image` | `manual` | No (New) | `free-oss / verify` |
| 230 | [**gau (getallurls)**](https://github.com/lc/gau) | domain-ip-network | `domain, ip` | `cli` | osintshifu:gau | `free-oss` |
| 231 | [**Geocreepy**](http://www.geocreepy.com) | geolocation | `ip, location, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 232 | [**GeoGuessr**](https://geoguessr.com/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 233 | [**GeoHints**](https://geohints.com) | geolocation | `location` | `url` | No (New) | `free-web` |
| 234 | [**GeoSpy**](https://geospy.ai/) | geolocation | `location, image` | `url` | No (New) | `free-web` |
| 235 | [**GeoSpy Pro**](https://geospy.ai/pro) | geolocation | `location, image` | `url` | No (New) | `free-web` |
| 236 | [**Get-Metadata.com**](https://www.get-metadata.com) | document-metadata | `image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 237 | [**GetContact**](https://getcontact.com/) | email-phone | `email, phone` | `manual` | No (New) | `freemium / free-tier` |
| 238 | [**GetNotify**](https://getnotify.com/) | email-phone | `email, phone, location` | `url` | No (New) | `free-web` |
| 239 | [**gf**](https://github.com/tomnomnom/gf) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 240 | [**Ghauri**](https://github.com/r0oth3x49/ghauri) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 241 | [**Google Hacking Database (GHDB)**](https://www.exploit-db.com/google-hacking-database) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 242 | [**Ghidra**](https://ghidra-sre.org) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 243 | [**Ghiro**](https://www.getghiro.org) | image-facial | `image, document` | `url` | No (New) | `free-web` |
| 244 | **GHunt** | email-phone | `email, phone, document` | `cli` | Core:GHunt | `free-oss` |
| 245 | [**git-hound**](https://github.com/tillson/git-hound) | document-metadata | `username, document` | `cli` | osintshifu:git-hound | `free-oss` |
| 246 | [**github_monitor**](https://github.com/misiektoja/github_monitor) | username-social | `username, name, domain (.onion)` | `cli` | osintshifu:GitHub Monitor | `free-oss` |
| 247 | [**gitleaks**](https://github.com/gitleaks/gitleaks) | document-metadata | `email, document` | `cli` | osintshifu:Gitleaks | `free-oss` |
| 248 | **Gitrecon** | username-social | `username, name` | `cli` | Core:Gitrecon | `free-oss` |
| 249 | [**GNU Radio**](https://www.gnuradio.org) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 250 | **Gobuster** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 251 | [**GoldenEye**](https://github.com/jseidl/GoldenEye) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 252 | [**GooFuzz**](https://github.com/m3n0sd0n4ld/GooFuzz) | search-dorking | `query / any` | `cli` | osintshifu:GooFuzz | `free-oss` |
| 253 | **Google Alerts** | username-social | `username, domain, name` | `manual` | No (New) | `free-oss / verify` |
| 254 | [**Google Earth Pro**](https://earth.google.com/) | geolocation | `location, image` | `url` | Bellingcat:Google Earth Pro | `free-web` |
| 255 | **Google Gemini** | misc | `domain` | `manual` | No (New) | `free-oss / verify` |
| 256 | **Google Hacking DB** | search-dorking | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 257 | [**Google Reverse Image**](https://images.google.com/) | image-facial | `image` | `url` | No (New) | `free-web` |
| 258 | [**Google Guide Advanced Operators**](http://www.googleguide.com/advanced_operators_reference.html) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 259 | [**Gophish**](https://getgophish.com/) | people-identity | `name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 260 | **GoSearch** | username-social | `username, name` | `cli` | osintshifu:gosearch | `free-oss` |
| 261 | [**GoSpider**](https://github.com/jaeles-project/gospider) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 262 | [**gowitness**](https://github.com/sensepost/gowitness) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 263 | [**Gqrx SDR**](https://gqrx.dk) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 264 | [**Grabify**](https://grabify.link/) | geolocation | `domain, ip, location` | `url` | No (New) | `free-web` |
| 265 | [**GrayhatWarfare**](https://grayhatwarfare.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 266 | [**Graylog**](https://www.graylog.org) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 267 | **Grep.app** | search-dorking | `username` | `manual` | Bellingcat:Grep.app | `free-oss / verify` |
| 268 | **GreyNoise** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 269 | [**GreyNoise CLI**](https://github.com/GreyNoise-Intelligence/pygreynoise) | iot-devices | `ip` | `cli` | osintshifu:pygreynoise | `free-oss` |
| 270 | [**GreyNoise Visualizer**](https://viz.greynoise.io) | iot-devices | `ip` | `url` | No (New) | `free-web` |
| 271 | **Grok** | misc | `username` | `manual` | No (New) | `free-oss / verify` |
| 272 | [**Gxss**](https://github.com/KathanP19/Gxss) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 273 | [**h8mail**](https://github.com/khast3x/h8mail) | email-phone | `email, phone` | `cli` | Core:h8mail; osintshifu:h8mail | `free-oss` |
| 274 | [**Hacker101**](https://www.hacker101.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 275 | [**HackerOne**](https://hackerone.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 276 | [**Hacking: The Art of Exploitation (book)**](https://nostarch.com/hacking2.htm) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 277 | [**Hackingtool**](https://github.com/Z4nzu/hackingtool) | frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 278 | [**HackRF One**](https://greatscottgadgets.com/hackrf/) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 279 | [**Hack The Box**](https://www.hackthebox.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 280 | [**HackTricks**](https://book.hacktricks.xyz) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 281 | [**HackTrophy**](https://hacktrophy.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 282 | [**Hak5 Tools (Bash Bunny, Rubber Ducky, Wi-Fi Pineapple)**](https://shop.hak5.org) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 283 | [**hakrawler**](https://github.com/hakluke/hakrawler) | domain-ip-network | `domain, ip` | `cli` | osintshifu:hakrawler | `free-oss` |
| 284 | [**HARPA AI**](https://harpa.ai/) | misc | `query / any` | `url` | No (New) | `free-web` |
| 285 | **Harpoon** | frameworks | `query / any` | `cli` | osintshifu:Harpoon | `free-oss` |
| 286 | **Hashcat** | data-breach | `email` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 287 | [**CIRCL Hashlookup**](https://www.circl.lu/services/hashlookup) | malware-threat-intel | `ip, document` | `url` | No (New) | `free-web` |
| 288 | [**Have I Been Pwned**](https://haveibeenpwned.com) | data-breach | `email, phone` | `url` | Bellingcat:Have I Been Pwned | `free-web` |
| 289 | [**HIB Ransomed**](https://haveibeenransom.com) | data-breach | `email` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 290 | [**haveibeenzuckered**](https://haveibeenzuckered.com) | data-breach | `username, email, phone, image` | `url` | No (New) | `free-web` |
| 291 | [**Havoc**](https://github.com/HavocFramework/Havoc) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 292 | [**Hayabusa**](https://github.com/Yamato-Security/hayabusa) | blue-team-defensive | `document` | `cli` | No (New) | `free-oss` |
| 293 | **Haystak** | dark-web | `domain, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 294 | **hcxtools** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 295 | [**The Hidden Wiki**](https://thehiddenwiki.org) | dark-web | `domain` | `url` | No (New) | `free-web` |
| 296 | [**Hive Moderation**](https://hivemoderation.com/) | image-facial | `image` | `url` | No (New) | `free-web` |
| 297 | [**Hlr-Lookups**](https://www.hlr-lookups.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 298 | [**Holehe**](https://github.com/megadose/holehe) | username-social | `username, email, name` | `cli` | Core:Holehe; osintshifu:Holehe | `free-oss` |
| 299 | **Hootsuite** | username-social | `username, image, name` | `manual` | No (New) | `freemium / free-tier` |
| 300 | [**httprobe**](https://github.com/tomnomnom/httprobe) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 301 | **HTTPx** | domain-ip-network | `domain, ip` | `cli` | osintshifu:httpx | `free-oss` |
| 302 | [**Hudson Rock**](https://www.hudsonrock.com/free-tools) | people-identity | `email, domain, name` | `url` | No (New) | `free-web` |
| 303 | [**Hudson Rock Cavalier**](https://cavalier.hudsonrock.com) | data-breach | `email` | `manual` | No (New) | `freemium / free-tier` |
| 304 | **HuggingChat** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 305 | **Hunter.how** | iot-devices | `ip` | `manual` | No (New) | `free-oss / verify` |
| 306 | [**Hunter.io**](https://hunter.io/) | email-phone | `email, phone, domain, location` | `url` | No (New) | `free-web` |
| 307 | [**Hybrid Analysis**](https://www.hybrid-analysis.com) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 308 | **Hydra** | data-breach | `email, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 309 | [**ICIJ Offshore Leaks**](https://offshoreleaks.icij.org/) | company-business | `email, company` | `url` | No (New) | `free-web` |
| 310 | [**IDA Free**](https://hex-rays.com/ida-free/) | digital-forensics | `document` | `url` | No (New) | `free-web` |
| 311 | [**IDCrawl**](https://www.idcrawl.com/) | image-facial | `image, name` | `url` | No (New) | `free-web` |
| 312 | **Ignorant** | email-phone | `email, phone` | `cli` | Core:ignorant | `free-oss` |
| 313 | [**IKnowYour.Dad**](https://iknowyour.dad) | data-breach | `email` | `url` | No (New) | `free-web` |
| 314 | [**Illuminarty**](https://illuminarty.ai/) | image-facial | `image` | `url` | No (New) | `free-web` |
| 315 | [**Imgur**](https://imgur.com) | image-facial | `image` | `url` | No (New) | `free-web` |
| 316 | [**Immersive Labs**](https://www.immersivelabs.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 317 | [**Immunefi**](https://immunefi.com) | bug-bounty | `domain, wallet` | `url` | No (New) | `free-web` |
| 318 | [**Impacket**](https://github.com/fortra/impacket) | red-team-offensive | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 319 | [**Infoga**](https://github.com/m4ll0k/Infoga) | email-phone | `email, phone` | `cli` | No (New) | `free-oss` |
| 320 | **Insecam** | iot-devices | `ip` | `manual` | No (New) | `free-oss / verify` |
| 321 | [**insta-dl**](https://github.com/subzeroid/insta-dl) | username-social | `username, name, document` | `cli` | No (New) | `free-oss` |
| 322 | [**instagram_monitor**](https://github.com/misiektoja/instagram_monitor) | username-social | `username, email, name, domain (.onion)` | `cli` | osintshifu:Instagram Monitor | `free-oss` |
| 323 | [**Instaloader**](https://github.com/instaloader/instaloader) | username-social | `username, name` | `cli` | Bellingcat:InstaLoader; osintshifu:Instaloader | `free-oss` |
| 324 | [**Instant Username Search**](https://instantusername.com/) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 325 | [**insto**](https://github.com/subzeroid/insto) | username-social | `username, ip, name` | `cli` | osintshifu:insto | `free-oss` |
| 326 | [**Intel 471**](https://intel471.com) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 327 | **Intelligence X** | data-breach | `email` | `excluded_paid` | No (New) | `paid / commercial` |
| 328 | [**Intelligence X (intelx.io)**](https://intelx.io) | search-dorking | `email, domain` | `excluded_paid` | No (New) | `paid / commercial` |
| 329 | [**Interlace**](https://github.com/codingo/Interlace) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 330 | [**Intigriti**](https://www.intigriti.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 331 | [**IntSights**](https://intsights.com) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 332 | **Investigo** | username-social | `username, name` | `cli` | Core:Investigo | `free-oss` |
| 333 | [**InVID**](https://www.invid-project.eu/) | image-facial | `image` | `manual` | No (New) | `free-web` |
| 334 | [**IP-API**](http://ip-api.com/) | geolocation | `ip, location` | `url` | No (New) | `free-web` |
| 335 | [**IPGeoLocation**](https://github.com/maldevel/IPGeoLocation) | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 336 | [**IPinfo**](https://ipinfo.io/) | domain-ip-network | `domain, ip, location` | `url` | No (New) | `free-web` |
| 337 | [**IPLogger**](https://iplogger.org/) | geolocation | `domain, ip, location` | `url` | No (New) | `free-web` |
| 338 | [**IppSec.rocks**](https://ippsec.rocks) | learning-resources | `image` | `reference` | No (New) | `reference / learning` |
| 339 | **IVPN** | vpn-privacy | `email` | `manual` | No (New) | `free-oss / verify` |
| 340 | **jadx** | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 341 | [**Joe Sandbox**](https://www.joesandbox.com) | malware-threat-intel | `ip` | `manual` | No (New) | `freemium / free-tier` |
| 342 | [**John Hammond**](https://www.youtube.com/@_JohnHammond) | learning-resources | `ip, image` | `reference` | No (New) | `reference / learning` |
| 343 | **John the Ripper** | data-breach | `email` | `cli` | No (New) | `free-oss` |
| 344 | [**JSFinder**](https://github.com/Threezh1/JSFinder) | domain-ip-network | `domain, ip, document` | `cli` | No (New) | `free-oss` |
| 345 | [**OWASP Juice Shop**](https://github.com/juice-shop/juice-shop) | training-ctf | `domain` | `reference` | No (New) | `reference / learning` |
| 346 | [**Kagi Search**](https://kagi.com) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 347 | [**KAPE**](https://www.kroll.com/kape) | digital-forensics | `domain (.onion), document` | `url` | No (New) | `free-web` |
| 348 | [**KartaView**](https://kartaview.org/) | geolocation | `location, image` | `url` | No (New) | `free-web` |
| 349 | **Katana** | domain-ip-network | `domain, ip` | `cli` | osintshifu:Katana | `free-oss` |
| 350 | [**KeePassXC**](https://keepassxc.org/) | vpn-privacy | `query / any` | `url` | No (New) | `free-web` |
| 351 | [**KELA**](https://kelacyber.com) | threat-intel-platforms | `domain, ip` | `url` | No (New) | `free-web` |
| 352 | [**Kerbrute**](https://github.com/ropnop/kerbrute) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 353 | [**King Phisher**](https://github.com/rsmusllp/king-phisher) | people-identity | `name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 354 | **Kismet** | domain-ip-network | `domain, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 355 | [**kiterunner**](https://github.com/assetnote/kiterunner) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 356 | [**knock**](https://github.com/guelfoweb/knock) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 357 | [**Knockpy**](https://github.com/guelfoweb/knock) | domain-ip-network | `domain, ip` | `cli` | osintshifu:Knockpy; rawfilejson/awesome-osint-arsenal:knock | `free-oss` |
| 358 | [**KnowEm**](https://knowem.com/) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 359 | **Lantern** | vpn-privacy | `ip, other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 360 | [**LaZagne**](https://github.com/AlessandroZ/LaZagne) | data-breach | `email` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 361 | [**LeakCheck**](https://leakcheck.io) | data-breach | `username, email, phone, name` | `manual` | No (New) | `freemium / free-tier` |
| 362 | **LeakPeek** | data-breach | `email` | `manual` | No (New) | `freemium / free-tier` |
| 363 | [**LEI Search**](https://search.gleif.org/) | company-business | `company` | `url` | No (New) | `free-web` |
| 364 | **Lenso.ai** | image-facial | `image` | `manual` | No (New) | `free-oss / verify` |
| 365 | [**linkedin2username**](https://github.com/initstring/linkedin2username) | people-identity | `username, name` | `cli` | osintshifu:linkedin2username | `free-oss` |
| 366 | [**LinkedInDumper**](https://github.com/l4rm4nd/LinkedInDumper) | username-social | `username, name, company` | `cli` | osintshifu:LinkedInDumper | `free-oss` |
| 367 | [**LinkFinder**](https://github.com/GerbenJavado/LinkFinder) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 368 | [**Linux for OSINT (cipher387)**](https://github.com/cipher387/linux-for-OSINT-21-days) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 369 | [**LiveOverflow**](https://www.youtube.com/@LiveOverflow) | learning-resources | `image` | `reference` | No (New) | `reference / learning` |
| 370 | [**Loki**](https://github.com/Neo23x0/Loki) | blue-team-defensive | `ip` | `cli` | No (New) | `free-oss` |
| 371 | **MAC Changer** | vpn-privacy | `location` | `cli` | No (New) | `free-oss` |
| 372 | [**Maigret**](https://github.com/soxoj/maigret) | username-social | `username, ip, name` | `cli` | Core:Maigret; osintshifu:Maigret | `free-oss` |
| 373 | [**MailHeaderDetective**](https://github.com/akajhon/MailHeaderDetective) | email-phone | `email, phone, document` | `cli` | No (New) | `free-oss` |
| 374 | **mailtoanalyzer** | email-phone | `email, phone` | `cli` | No (New) | `free-oss` |
| 375 | [**Malpedia**](https://malpedia.caad.fkie.fraunhofer.de) | malware-threat-intel | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 376 | [**MalShare**](https://malshare.com) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 377 | **Maltego** | frameworks | `query / any` | `excluded_paid` | No (New) | `paid / commercial` |
| 378 | **MalwareBazaar** | malware-threat-intel | `ip` | `manual` | No (New) | `free-oss / verify` |
| 379 | [**Mandiant Advantage**](https://www.mandiant.com/advantage) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 380 | [**Mapillary**](https://mapillary.com/) | geolocation | `location, image` | `url` | Core:Mapillary | `free-web` |
| 381 | **MarineTraffic** | vehicle-aviation-maritime | `ip, other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 382 | **Masscan** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 383 | [**massdns**](https://github.com/blechschmidt/massdns) | domain-ip-network | `domain, ip` | `cli` | osintshifu:MassDNS | `free-oss` |
| 384 | [**Maxar**](https://maxar.com/) | geolocation | `location, image` | `excluded_paid` | No (New) | `paid / commercial` |
| 385 | [**MaxMind GeoIP**](https://maxmind.com/) | geolocation | `ip, location` | `url` | No (New) | `free-web` |
| 386 | **Medusa** | data-breach | `email` | `cli` | No (New) | `free-oss` |
| 387 | [**meg**](https://github.com/tomnomnom/meg) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 388 | [**Memento Time Travel**](https://timetravel.mementoweb.org) | document-metadata | `domain, document` | `url` | No (New) | `free-web` |
| 389 | [**Mention**](https://mention.com/) | username-social | `username, image, name` | `manual` | No (New) | `freemium / free-tier` |
| 390 | [**Merlin**](https://github.com/Ne0nd0g/merlin) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 391 | [**Metadata2Go**](https://www.metadata2go.com) | document-metadata | `domain (.onion), document` | `url` | No (New) | `free-web` |
| 392 | [**MetaDefender Cloud**](https://metadefender.com) | malware-threat-intel | `domain, ip, document` | `url` | No (New) | `free-web` |
| 393 | **Metagoofil** | document-metadata | `document` | `cli` | Core:Metagoofil | `free-oss` |
| 394 | [**MetaSleuth**](https://metasleuth.io) | crypto-blockchain | `wallet` | `manual` | No (New) | `freemium / free-tier` |
| 395 | **Metasploit** | domain-ip-network | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 396 | [**Metasploit Framework**](https://github.com/rapid7/metasploit-framework) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 397 | [**Metasploitable**](https://docs.rapid7.com/metasploit/metasploitable-2/) | training-ctf | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 398 | **Microsoft Copilot** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 399 | [**Mimikatz**](https://github.com/gentilkiwi/mimikatz) | data-breach | `email` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 400 | [**MISP**](https://github.com/MISP/MISP) | malware-threat-intel | `ip` | `cli` | osintshifu:MISP | `free-oss` |
| 401 | [**MISP Galaxy**](https://www.misp-galaxy.org) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 402 | [**Mitaka**](https://github.com/ninoseki/mitaka) | frameworks | `ip` | `cli` | osintshifu:Mitaka | `free-oss` |
| 403 | [**MITRE ATT&CK**](https://attack.mitre.org) | blue-team-defensive | `query / any` | `url` | No (New) | `free-web` |
| 404 | [**MITRE D3FEND**](https://d3fend.mitre.org) | blue-team-defensive | `query / any` | `url` | No (New) | `free-web` |
| 405 | [**MobSF**](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 406 | **Modlishka** | people-identity | `name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 407 | [**Mojeek**](https://www.mojeek.com) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 408 | [**Mr.Holmes**](https://github.com/Lucksi/Mr.Holmes) | people-identity | `name` | `cli` | osintshifu:Mr.Holmes | `free-oss` |
| 409 | [**MSFPC**](https://github.com/g0tmi1k/msfpc) | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 410 | [**Mullvad VPN**](https://mullvad.net/) | vpn-privacy | `email` | `cli` | No (New) | `free-oss` |
| 411 | [**MXToolbox**](https://mxtoolbox.com/) | email-phone | `email, phone, domain` | `url` | No (New) | `free-web` |
| 412 | [**Mylnikov Geolocation**](https://www.mylnikov.org) | geolocation | `location` | `url` | No (New) | `free-web` |
| 413 | [**Mythic**](https://github.com/its-a-feature/Mythic) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 414 | [**Naabu**](https://github.com/projectdiscovery/naabu) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 415 | [**NahamSec**](https://www.youtube.com/@nahamsec) | learning-resources | `image, company` | `reference` | No (New) | `reference / learning` |
| 416 | [**Name Checkr**](https://www.namecheckr.com) | username-social | `username, domain, name` | `url` | No (New) | `free-web` |
| 417 | [**Name Checkup**](https://namecheckup.com) | username-social | `username, image, name` | `url` | No (New) | `free-web` |
| 418 | [**Namechk**](https://namechk.com/) | username-social | `username, domain, name` | `url` | Core:Namechk | `free-web` |
| 419 | [**NameKetchup**](https://nameketchup.com) | username-social | `username, domain, image, name` | `url` | No (New) | `free-web` |
| 420 | [**National Cellular Directory**](https://www.nationalcellulardirectory.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 421 | [**Naver**](https://www.naver.com) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 422 | [**NerdyData**](https://nerdydata.com) | search-dorking | `domain` | `url` | No (New) | `free-web` |
| 423 | **Netcat** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 424 | [**Netcraft Site Report**](https://sitereport.netcraft.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 425 | [**NetExec (nxc)**](https://github.com/Pennyw0rth/NetExec) | red-team-offensive | `ip, location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 426 | [**Netlas Cookbook**](https://academy.netlas.io) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 427 | **Netlas.io** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 428 | **NExfil** | username-social | `username, name, document` | `cli` | Core:NExfil | `free-oss` |
| 429 | [**NexPhisher**](https://github.com/htr-tech/nexphisher) | people-identity | `name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 430 | [**NICB VINCheck**](https://www.nicb.org/vincheck) | vehicle-aviation-maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 431 | [**Nighthawk**](https://www.mdsec.co.uk/nighthawk/) | red-team-offensive | `company` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 432 | **Nikto** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 433 | **Nmap** | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 434 | [**NoSQLMap**](https://github.com/codingo/NoSQLMap) | red-team-offensive | `location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 435 | **NotebookLM** | misc | `document` | `manual` | No (New) | `free-oss / verify` |
| 436 | **Nuclei** | domain-ip-network | `domain, ip, other (transport)` | `cli` | No (New) | `free-oss` |
| 437 | [**Nuclei Templates**](https://github.com/projectdiscovery/nuclei-templates) | red-team-offensive | `other (transport)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 438 | [**NumLookup**](https://www.numlookup.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 439 | [**NumVerify**](https://numverify.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 440 | **Objection** | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 441 | [**Oblivion**](https://github.com/loseys/Oblivion) | frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 442 | [**ODIN**](https://search.odin.io) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 443 | [**OffSec Proving Grounds**](https://www.offsec.com/labs/individual/) | training-ctf | `company, other (transport)` | `reference` | No (New) | `reference / learning` |
| 444 | [**Offshore Leaks Database**](https://offshoreleaks.icij.org) | document-metadata | `email, document` | `url` | rawfilejson/awesome-osint-arsenal:ICIJ Offshore Leaks | `free-web` |
| 445 | [**OnionLand Search**](https://onionlandsearchengine.com) | dark-web | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 446 | **OnionScan** | dark-web | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 447 | **OnionSearch** | dark-web | `domain, domain (.onion)` | `cli` | osintshifu:OnionSearch | `free-oss` |
| 448 | [**OnionShare**](https://onionshare.org/) | vpn-privacy | `domain (.onion), document` | `url` | No (New) | `free-web` |
| 449 | **ONYPHE** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 450 | [**Open-Source Intelligence (Reverse Image)**](https://oosint.com) | image-facial | `image` | `url` | No (New) | `free-web` |
| 451 | [**Open Bug Bounty**](https://www.openbugbounty.org) | bug-bounty | `location` | `url` | No (New) | `free-web` |
| 452 | [**OpenCellID**](https://opencellid.org) | geolocation | `location` | `url` | No (New) | `free-web` |
| 453 | [**OpenCorporates**](https://opencorporates.com/) | company-business | `company` | `url` | Bellingcat:OpenCorporates | `free-web` |
| 454 | [**opencorporates-cli**](https://github.com/octohedron/opencorporates) | company-business | `company` | `cli` | No (New) | `free-oss` |
| 455 | [**OpenCTI**](https://www.opencti.io) | threat-intel-platforms | `ip` | `cli` | osintshifu:OpenCTI | `free-oss` |
| 456 | **OpenCV** | misc | `query / any` | `cli` | No (New) | `free-oss` |
| 457 | [**OpenOCD**](https://openocd.org) | hardware-hacking | `ip, image` | `cli` | No (New) | `free-oss` |
| 458 | [**OpenPhish**](https://openphish.com) | malware-threat-intel | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 459 | [**OpenRailwayMap**](https://www.openrailwaymap.org) | vehicle-aviation-maritime | `ip, location, other (transport)` | `url` | Bellingcat:OpenRailwayMap | `free-web` |
| 460 | [**OpenSanctions**](https://opensanctions.org) | company-business | `company` | `url` | Bellingcat:OpenSanctions | `free-web` |
| 461 | [**OpenStreetMap**](https://openstreetmap.org/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 462 | **OpenVAS** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 463 | **OpenVPN** | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 464 | [**Ophcrack**](https://ophcrack.sourceforge.io/) | data-breach | `email` | `url` | No (New) | `free-web` |
| 465 | [**Orbit**](https://github.com/s0md3v/Orbit) | company-business | `location, company, wallet` | `cli` | No (New) | `free-oss` |
| 466 | [**OSINT Curious**](https://osintcurio.us) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 467 | [**OSINT Framework**](https://osintframework.com/) | username-social | `username, location, name` | `url` | Core:OSINT Framework | `free-web` |
| 468 | **OSINT Framework (Web)** | frameworks | `domain, location` | `manual` | No (New) | `free-oss / verify` |
| 469 | [**OSINT Industries**](https://www.osint.industries/) | image-facial | `username, image, name` | `url` | No (New) | `free-web` |
| 470 | [**OSINT-SAN**](https://github.com/Bafomet666/OSINT-SAN) | frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 471 | [**OSINT-SPY**](https://github.com/SharadKumar97/OSINT-SPY) | dark-web | `domain, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 472 | [**OSINT Techniques**](https://inteltechniques.com) | learning-resources | `query / any` | `reference` | Core:OSINT Techniques | `reference / learning` |
| 473 | [**Bellingcat's Online Investigations Toolkit**](https://www.bellingcat.com/resources/) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 474 | [**Osintgram**](https://github.com/Datalux/Osintgram) | username-social | `username, name` | `cli` | osintshifu:Osintgram | `free-oss` |
| 475 | [**osmedeus**](https://github.com/j3ssie/osmedeus) | frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 476 | [**osquery**](https://osquery.io) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 477 | **OSRFramework** | username-social | `username, name` | `cli` | Core:OSRFramework | `free-oss` |
| 478 | **Outline VPN** | vpn-privacy | `ip, other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 479 | [**Overpass Turbo**](https://overpass-turbo.eu/) | geolocation | `location` | `url` | Bellingcat:Overpass Turbo | `free-web` |
| 480 | [**OverTheWire Wargames**](https://overthewire.org) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 481 | [**OWASP ZAP**](https://zaproxy.org/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 482 | [**OXT (OpenXt)**](https://oxt.me) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 483 | **OXT.me** | crypto-blockchain | `wallet` | `manual` | No (New) | `free-oss / verify` |
| 484 | [**PACER**](https://pacer.uscourts.gov/) | vehicle-aviation-maritime | `name, other (transport)` | `url` | No (New) | `free-web` |
| 485 | [**Pagodo**](https://github.com/opsdisk/pagodo) | search-dorking | `query / any` | `cli` | No (New) | `free-oss` |
| 486 | [**ParamMiner (Burp ext)**](https://github.com/PortSwigger/param-miner) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 487 | **ParamSpider** | domain-ip-network | `domain, ip` | `cli` | osintshifu:ParamSpider | `free-oss` |
| 488 | [**Mnemonic Passive DNS**](https://passivedns.mnemonic.no) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 489 | [**PassiveTotal (RiskIQ)**](https://community.riskiq.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 490 | [**PayloadsAllTheThings**](https://github.com/swisskyrepo/PayloadsAllTheThings) | red-team-offensive | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 491 | [**Peekalink**](https://www.peekalink.io) | document-metadata | `domain, document` | `url` | No (New) | `free-web` |
| 492 | **Pentest-Tools Scanner** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 493 | [**PentesterLab**](https://pentesterlab.com) | training-ctf | `domain` | `reference` | No (New) | `reference / learning` |
| 494 | **Perplexity AI** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 495 | [**PetitPotam**](https://github.com/topotam/PetitPotam) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 496 | **Phind** | misc | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 497 | [**PhishStats**](https://phishstats.info) | malware-threat-intel | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 498 | [**PhishTank**](https://phishtank.org) | malware-threat-intel | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 499 | **Phobos** | dark-web | `domain, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 500 | [**Phonebook.cz**](https://phonebook.cz/) | email-phone | `email, phone, domain` | `url` | No (New) | `free-web` |
| 501 | **PhoneInfoga** | email-phone | `email, phone` | `cli` | Core:PhoneInfoga | `free-oss` |
| 502 | [**PhoneSploit**](https://github.com/aerosol-can/PhoneSploit) | email-phone | `email, phone` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 503 | [**Photon**](https://github.com/s0md3v/Photon) | domain-ip-network | `domain, ip, image` | `cli` | osintshifu:Photon | `free-oss` |
| 504 | [**PhotoRec**](https://www.cgsecurity.org/wiki/PhotoRec) | digital-forensics | `image, document` | `cli` | No (New) | `free-oss` |
| 505 | [**Picarta.ai**](https://picarta.ai) | geolocation | `location, image` | `url` | No (New) | `free-web` |
| 506 | [**picoCTF**](https://picoctf.org) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 507 | [**PimEyes**](https://pimeyes.com/) | image-facial | `image` | `excluded_paid` | No (New) | `paid / commercial` |
| 508 | [**Pinterest**](https://www.pinterest.com) | image-facial | `username, image` | `url` | No (New) | `free-web` |
| 509 | [**Pipl**](https://pipl.com/) | image-facial | `image, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 510 | [**Plaso (log2timeline)**](https://github.com/log2timeline/plaso) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 511 | [**PolygonScan**](https://polygonscan.com) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 512 | [**PortSwigger Web Security Academy**](https://portswigger.net/web-security) | training-ctf | `domain, ip` | `reference` | No (New) | `reference / learning` |
| 513 | [**Predicta Search**](https://predictasearch.com) | people-identity | `username, email, phone, name` | `url` | No (New) | `free-web` |
| 514 | **PrivadoVPN Free** | vpn-privacy | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 515 | **Proton VPN Free** | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 516 | [**ProtonMail**](https://proton.me/) | vpn-privacy | `email` | `url` | No (New) | `free-web` |
| 517 | [**ProtonVPN**](https://protonvpn.com/) | vpn-privacy | `query / any` | `url` | No (New) | `free-web` |
| 518 | [**Prowl**](https://github.com/nettitude/Prowl) | email-phone | `email, phone, domain` | `cli` | No (New) | `free-oss` |
| 519 | [**Proxmark3**](https://github.com/RfidResearchGroup/proxmark3) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 520 | [**Public Transport Maps**](https://cipher387.github.io/public_transport_maps/) | vehicle-aviation-maritime | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 521 | [**PublicWWW**](https://publicwww.com) | search-dorking | `domain` | `url` | No (New) | `free-web` |
| 522 | [**PullPush**](https://pullpush.io) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 523 | **Pulsedive** | malware-threat-intel | `ip` | `manual` | No (New) | `free-oss / verify` |
| 524 | [**Pushshift API**](https://pushshift.io) | username-social | `username, name, document` | `url` | No (New) | `free-web` |
| 525 | [**pwn.college**](https://pwn.college) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 526 | **Pwndb** | data-breach | `email, domain, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 527 | [**PwnedHub**](https://github.com/practisec/pwnedhub) | training-ctf | `domain, company` | `reference` | No (New) | `reference / learning` |
| 528 | [**Python for OSINT (cipher387)**](https://github.com/cipher387/python-for-OSINT-21-days) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 529 | [**Quake (360.cn)**](https://quake.360.net) | iot-devices | `ip` | `url` | No (New) | `free-web` |
| 530 | **Quttera** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 531 | [**radare2**](https://www.radare.org) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 532 | [**RainbowCrack**](https://project-rainbowcrack.com/) | data-breach | `email` | `url` | No (New) | `free-web` |
| 533 | [**Real-World Bug Hunting (book)**](https://nostarch.com/bughunting) | learning-resources | `ip` | `reference` | No (New) | `reference / learning` |
| 534 | **Reaver** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 535 | [**RECAP Archive**](https://www.courtlistener.com/recap/) | document-metadata | `domain, name, document` | `url` | No (New) | `free-web` |
| 536 | **Recon-ng** | frameworks | `domain` | `cli` | Core:Recon-ng | `free-oss` |
| 537 | [**ReconAIzer**](https://github.com/hisxo/ReconAIzer) | misc | `query / any` | `cli` | No (New) | `free-oss` |
| 538 | [**reconFTW**](https://github.com/six2dez/reconftw) | domain-ip-network | `domain, ip` | `cli` | osintshifu:reconFTW | `free-oss` |
| 539 | **Recorded Future** | malware-threat-intel | `ip` | `excluded_paid` | No (New) | `paid / commercial` |
| 540 | [**Reddit Investigator**](https://reddit-user-analyser.netlify.app/) | username-social | `username, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 541 | [**RedditMetis**](https://redditmetis.com) | username-social | `username, name` | `url` | Bellingcat:RedditMetis | `free-web` |
| 542 | [**RedditSearch.io**](https://redditsearch.io) | username-social | `username, domain, name` | `url` | No (New) | `free-web` |
| 543 | [**RegRipper**](https://github.com/keydet89/RegRipper3.0) | digital-forensics | `company, document` | `cli` | No (New) | `free-oss` |
| 544 | [**Rekall**](https://github.com/google/rekall) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 545 | [**Responder**](https://github.com/lgandx/Responder) | data-breach | `email, domain` | `cli` | No (New) | `free-oss` |
| 546 | [**Revealer.cc**](https://revealer.cc) | data-breach | `username, email` | `url` | No (New) | `free-web` |
| 547 | [**DomainEye Reverse WHOIS**](https://domaineye.com/reverse-whois) | people-identity | `domain, name` | `url` | No (New) | `free-web` |
| 548 | **RiseupVPN** | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 549 | [**RITA**](https://github.com/activecm/rita) | blue-team-defensive | `ip` | `cli` | No (New) | `free-oss` |
| 550 | [**rizin**](https://rizin.re) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 551 | [**Robtex**](https://robtex.com/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 552 | [**RocketReach**](https://rocketreach.co) | people-identity | `email, phone, name, document` | `url` | No (New) | `free-web` |
| 553 | **RockYou** | data-breach | `email` | `manual` | No (New) | `free-oss / verify` |
| 554 | [**Root-Me**](https://www.root-me.org) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 555 | [**RTFM: Red Team Field Manual**](https://www.amazon.com/dp/B07RJG62SJ) | learning-resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 556 | [**RTL-SDR**](https://www.rtl-sdr.com) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 557 | [**Rubeus**](https://github.com/GhostPack/Rubeus) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 558 | [**RustScan**](https://github.com/RustScan/RustScan) | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 559 | **Scalpel** | document-metadata | `other (transport), document` | `cli` | No (New) | `free-oss` |
| 560 | [**ScamAdviser**](https://www.scamadviser.com) | malware-threat-intel | `domain, ip` | `url` | No (New) | `free-web` |
| 561 | **ScatteredSecrets** | data-breach | `email` | `manual` | No (New) | `freemium / free-tier` |
| 562 | [**Scribd**](https://www.scribd.com) | document-metadata | `document` | `url` | No (New) | `free-web` |
| 563 | **Search by Image** | image-facial | `image` | `manual` | Bellingcat:Search by Image | `free-oss / verify` |
| 564 | [**Search4faces**](https://search4faces.com/) | image-facial | `username, ip, image` | `manual` | Bellingcat:Search4Faces | `freemium / free-tier` |
| 565 | [**searchcode**](https://searchcode.com) | search-dorking | `username` | `url` | No (New) | `free-web` |
| 566 | **SearXNG** | search-dorking | `query / any` | `manual` | osintshifu:SearXNG | `free-oss / verify` |
| 567 | [**SEC EDGAR**](https://sec.gov/edgar) | company-business | `company` | `url` | No (New) | `free-web` |
| 568 | [**SecLists**](https://github.com/danielmiessler/SecLists) | data-breach | `email` | `cli` | No (New) | `free-oss` |
| 569 | [**Security Onion**](https://securityonionsolutions.com) | blue-team-defensive | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 570 | [**SecurityTrails**](https://securitytrails.com/) | domain-ip-network | `domain, ip, other (transport)` | `url` | No (New) | `free-web` |
| 571 | [**Seeker**](https://github.com/thewhiteh4t/seeker) | people-identity | `domain, location, name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 572 | [**Seekr**](https://github.com/seekr-osint/seekr) | username-social | `username, domain, image, name` | `cli` | osintshifu:Seekr | `free-oss` |
| 573 | [**Sentinel Hub**](https://sentinel-hub.com/) | geolocation | `location, image` | `url` | No (New) | `free-web` |
| 574 | **SET** | frameworks | `username` | `manual` | No (New) | `free-oss / verify` |
| 575 | **SET (Social Engineering Toolkit)** | people-identity | `username, name` | `cli` | No (New) | `free-oss` |
| 576 | [**ShadowMap**](https://shadowmap.org/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 577 | [**Shadowserver Dashboard**](https://dashboard.shadowserver.org/) | malware-threat-intel | `ip, location` | `url` | No (New) | `free-web` |
| 578 | [**SharpHound**](https://github.com/BloodHoundAD/SharpHound) | red-team-offensive | `domain (.onion)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 579 | [**Sherlock**](https://github.com/sherlock-project/sherlock) | username-social | `username, image, name` | `cli` | Core:Sherlock; osintshifu:Sherlock | `free-oss` |
| 580 | **SherlockEye** | username-social | `username, name` | `manual` | No (New) | `free-oss / verify` |
| 581 | [**Sherloq**](https://github.com/GuidoBartoli/sherloq) | image-facial | `image, document` | `cli` | osintshifu:Sherloq | `free-oss` |
| 582 | [**Shodan**](https://shodan.io/) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 583 | [**Shodan CLI**](https://github.com/achillean/shodan-python) | search-dorking | `ip` | `cli` | No (New) | `free-oss` |
| 584 | **Shodan (IoT)** | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 585 | [**ShodanSpider**](https://github.com/shubhamrooter/ShodanSpider) | iot-devices | `ip` | `cli` | No (New) | `free-oss` |
| 586 | [**Sigma**](https://github.com/SigmaHQ/sigma) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 587 | [**sigma-cli**](https://github.com/SigmaHQ/sigma-cli) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 588 | [**Signal**](https://signal.org/) | vpn-privacy | `query / any` | `url` | No (New) | `free-web` |
| 589 | [**SimpleLogin**](https://simplelogin.io/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 590 | [**The Sleuth Kit**](https://www.sleuthkit.org) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 591 | [**SlideShare**](https://www.slideshare.net) | document-metadata | `document` | `url` | No (New) | `free-web` |
| 592 | [**Sliver**](https://github.com/BishopFox/sliver) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 593 | [**smap**](https://github.com/s0md3v/Smap) | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 594 | **sn0int** | frameworks | `query / any` | `cli` | osintshifu:sn0int | `free-oss` |
| 595 | [**Sn1per**](https://github.com/1N3/Sn1per.git) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 596 | **Snoop** | username-social | `username, name` | `cli` | Core:Snoop | `free-oss` |
| 597 | [**Snort**](https://www.snort.org) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 598 | [**Snov.io**](https://snov.io/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 599 | **snscrape** | username-social | `username, image, name` | `cli` | No (New) | `free-oss` |
| 600 | [**Snusbase**](https://snusbase.com) | data-breach | `email` | `excluded_paid` | No (New) | `paid / commercial` |
| 601 | [**Snusbase API**](https://snusbase.com/api) | data-breach | `email` | `url` | No (New) | `free-web` |
| 602 | **Social Analyzer** | username-social | `username, image, name, document` | `cli` | Core:Social Analyzer | `free-oss` |
| 603 | **Social Mention** | username-social | `username, image, name` | `manual` | No (New) | `free-oss / verify` |
| 604 | [**Social Searcher**](https://www.social-searcher.com/) | username-social | `username, image, name` | `url` | Bellingcat:Social Searcher | `free-web` |
| 605 | [**SocialBlade**](https://socialblade.com/) | username-social | `username, image, name` | `url` | No (New) | `free-web` |
| 606 | [**SocialFish**](https://github.com/UndeadSec/SocialFish) | people-identity | `username, image, name` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 607 | **socialscan** | username-social | `username, email, name` | `cli` | Core:socialscan | `free-oss` |
| 608 | **Socid-extractor** | username-social | `username, domain, name, domain (.onion)` | `cli` | Core:Socid-extractor | `free-oss` |
| 609 | [**SOCRadar**](https://socradar.io) | threat-intel-platforms | `domain, ip, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 610 | [**SourceGraph**](https://sourcegraph.com/search) | search-dorking | `query / any` | `url` | No (New) | `free-web` |
| 611 | **SpiderFoot** | frameworks | `query / any` | `cli` | Core:SpiderFoot | `free-oss` |
| 612 | [**Spokeo**](https://spokeo.com/) | image-facial | `image, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 613 | [**SpyCloud**](https://spycloud.com) | people-identity | `name` | `url` | No (New) | `free-web` |
| 614 | [**SpyDialer**](https://spydialer.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 615 | **SQLMap** | domain-ip-network | `domain, ip, location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 616 | **SSL Labs** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 617 | [**SSRFmap**](https://github.com/swisskyrepo/SSRFmap) | red-team-offensive | `location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 618 | [**Startpage**](https://www.startpage.com) | search-dorking | `query / any` | `url` | IntelTechniques:StartPage | `free-web` |
| 619 | [**StealSeek**](https://stealseek.io) | data-breach | `email` | `url` | No (New) | `free-web` |
| 620 | [**Storm-Breaker**](https://github.com/ultrasecurity/Storm-Breaker) | people-identity | `domain, ip, location, name` | `cli` | No (New) | `free-oss` |
| 621 | **Subfinder** | domain-ip-network | `domain, ip` | `cli` | Core:Subfinder | `free-oss` |
| 622 | **Sublist3r** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 623 | [**SubredditStats**](https://subredditstats.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 624 | **Sucuri SiteCheck** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 625 | [**SunCalc**](https://suncalc.org/) | geolocation | `location, image, domain (.onion)` | `url` | Core:SunCalc | `free-web` |
| 626 | [**Suricata**](https://suricata.io) | blue-team-defensive | `ip` | `cli` | No (New) | `free-oss` |
| 627 | [**Synack**](https://www.synack.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 628 | [**Sync.me**](https://sync.me/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 629 | [**Tails OS**](https://tails.boum.org/) | vpn-privacy | `query / any` | `url` | No (New) | `free-web` |
| 630 | **Talkwalker** | username-social | `username, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 631 | **tcpdump** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 632 | [**Telegago**](https://cse.google.com/cse?cx=006368593537057042503:efxu7xprihg) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 633 | [**Telegram Nearby Map**](https://github.com/tejado/telegram-nearby-map) | username-social | `username, location, name` | `cli` | No (New) | `free-oss` |
| 634 | [**TeleGram-OSINTer**](https://github.com/Alb-310/TeleGram-OSINTer) | username-social | `username, name, document` | `cli` | No (New) | `free-oss` |
| 635 | **TelegramDB** | misc | `username` | `manual` | No (New) | `free-oss / verify` |
| 636 | **Telepathy** | username-social | `username, name` | `cli` | No (New) | `free-oss` |
| 637 | [**Telerecon**](https://github.com/sockysec/Telerecon) | username-social | `username, name` | `cli` | osintshifu:Telerecon | `free-oss` |
| 638 | [**Teleteg**](https://teleteg.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 639 | **Telethon** | username-social | `username, name` | `cli` | No (New) | `free-oss` |
| 640 | [**TelPoisk**](https://telpoisk.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 641 | [**Telegram Search (lyzem.com)**](https://lyzem.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 642 | [**TGStat**](https://tgstat.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 643 | [**ThatsThem**](https://thatsthem.com/) | image-facial | `email, phone, image, name` | `url` | No (New) | `free-web` |
| 644 | [**the-endorser**](https://github.com/eth0izzle/the-endorser) | username-social | `username, ip, location, name` | `cli` | No (New) | `free-oss` |
| 645 | **The OSINT Rack** | data-breach | `email` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 646 | [**The Web Application Hacker's Handbook (book)**](https://www.amazon.com/dp/1118026470) | learning-resources | `domain, company` | `reference` | No (New) | `reference / learning` |
| 647 | **theHarvester** | email-phone | `email, phone, domain, ip` | `cli` | Core:theHarvester | `free-oss` |
| 648 | [**TheHive**](https://thehive-project.org) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 649 | [**ThreatConnect**](https://threatconnect.com) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 650 | [**ThreatQ**](https://www.threatq.com) | threat-intel-platforms | `ip` | `url` | No (New) | `free-web` |
| 651 | [**TikTok Finder Country**](https://tiktokfindercountry.xyz) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 652 | [**TikTok Scraper**](https://github.com/drawrowfly/tiktok-scraper) | username-social | `username, name` | `cli` | No (New) | `free-oss` |
| 653 | [**TinEye**](https://tineye.com/) | image-facial | `image` | `url` | Core:TinEye | `free-web` |
| 654 | [**Tor Browser**](https://torproject.org/) | vpn-privacy | `domain, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 655 | **Torch** | dark-web | `domain, domain (.onion)` | `manual` | osintshifu:TORCH | `free-oss / verify` |
| 656 | [**TorghostNG**](https://github.com/githacktools/TorghostNG) | dark-web | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 657 | [**TOsint**](https://github.com/drego85/tosint) | username-social | `username, name` | `cli` | osintshifu:Tosint | `free-oss` |
| 658 | **Toutatis** | username-social | `username, email, phone, name` | `cli` | osintshifu:Toutatis | `free-oss` |
| 659 | [**Trace**](https://trace.manus.space) | username-social | `username, email, phone, name` | `url` | No (New) | `free-web` |
| 660 | [**Tracee**](https://github.com/aquasecurity/tracee) | blue-team-defensive | `document` | `cli` | No (New) | `free-oss` |
| 661 | [**Transit Visualisation Client**](https://tracker.geops.ch) | vehicle-aviation-maritime | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 662 | [**Trends24**](https://trends24.in) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 663 | [**Hatching Triage**](https://tria.ge) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 664 | [**TRM Labs**](https://www.trmlabs.com) | crypto-blockchain | `wallet` | `url` | No (New) | `free-web` |
| 665 | [**Truecaller**](https://truecaller.com/) | email-phone | `email, phone` | `manual` | No (New) | `freemium / free-tier` |
| 666 | **trufflehog** | misc | `query / any` | `cli` | osintshifu:TruffleHog | `free-oss` |
| 667 | [**TryHackMe**](https://tryhackme.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 668 | **Twayback** | username-social | `username, domain, name` | `cli` | No (New) | `free-oss` |
| 669 | [**TweetBinder**](https://www.tweetbinder.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 670 | [**Twint**](https://github.com/twintproject/twint) | username-social | `username, name` | `cli` | No (New) | `free-oss` |
| 671 | [**Twitch Search**](https://www.twitch.tv/directory) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 672 | [**Twiteur**](https://twiteur.com) | username-social | `username, location, name` | `url` | No (New) | `free-web` |
| 673 | [**U-Find**](https://u-find.com) | username-social | `username, name` | `url` | No (New) | `free-web` |
| 674 | [**Ubertooth One**](https://greatscottgadgets.com/ubertoothone/) | hardware-hacking | `query / any` | `hardware` | No (New) | `hardware` |
| 675 | [**uncover**](https://github.com/projectdiscovery/uncover) | search-dorking | `ip` | `cli` | osintshifu:Uncover | `free-oss` |
| 676 | **Unfurl** | misc | `domain` | `manual` | No (New) | `free-oss / verify` |
| 677 | [**URLCADIZ**](https://github.com/PerezMascato/URLCADIZ) | people-identity | `domain, name` | `cli` | No (New) | `free-oss` |
| 678 | [**URLCrazy**](https://github.com/urbanadventurer/urlcrazy) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 679 | [**URLhaus (abuse.ch)**](https://urlhaus.abuse.ch) | malware-threat-intel | `domain, ip` | `url` | No (New) | `free-web` |
| 680 | [**urlscan.io**](https://urlscan.io/) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 681 | [**user-scanner**](https://github.com/kaifcodec/user-scanner.git) | username-social | `username, name` | `cli` | osintshifu:user-scanner | `free-oss` |
| 682 | [**User-Searcher**](https://www.user-searcher.com) | username-social | `username, domain, name` | `url` | No (New) | `free-web` |
| 683 | [**UserRecon**](https://github.com/wishihab/userrecon.git) | username-social | `username, name` | `cli` | Core:UserRecon | `free-oss` |
| 684 | [**Usersearch.org**](https://usersearch.org/) | username-social | `username, ip, name` | `url` | No (New) | `free-web` |
| 685 | [**Vehicle Number Search Toolbox**](https://cipher387.github.io/venicle_number_search_toolbox/) | vehicle-aviation-maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 686 | [**Velociraptor**](https://github.com/Velocidex/velociraptor) | blue-team-defensive | `domain (.onion), document` | `cli` | No (New) | `free-oss` |
| 687 | [**Velociraptor Server**](https://docs.velociraptor.app) | blue-team-defensive | `domain (.onion)` | `url` | No (New) | `free-web` |
| 688 | [**Venacus**](https://venacus.com) | data-breach | `email` | `url` | No (New) | `free-web` |
| 689 | [**VeraCrypt**](https://veracrypt.fr/) | vpn-privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 690 | **VesselFinder** | vehicle-aviation-maritime | `other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 691 | [**ViewDNS**](https://viewdns.info/) | domain-ip-network | `domain, ip` | `url` | Core:ViewDNS | `free-web` |
| 692 | [**Vigilante.pw**](https://vigilante.pw) | data-breach | `email` | `url` | No (New) | `free-web` |
| 693 | [**Villain**](https://github.com/t3l3machus/Villain) | red-team-offensive | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 694 | [**VirusTotal**](https://virustotal.com/) | domain-ip-network | `domain, ip, document` | `url` | No (New) | `free-web` |
| 695 | **VirusTotal (Threat)** | malware-threat-intel | `domain, ip, document` | `manual` | No (New) | `free-oss / verify` |
| 696 | [**VMRay Analyzer**](https://www.vmray.com) | malware-threat-intel | `ip` | `url` | No (New) | `free-web` |
| 697 | [**Voila Norbert**](https://voilanorbert.com/) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 698 | **Volatility** | document-metadata | `document` | `cli` | No (New) | `free-oss` |
| 699 | [**Volatility 3**](https://github.com/volatilityfoundation/volatility3) | digital-forensics | `document` | `cli` | No (New) | `free-oss` |
| 700 | [**VulnHub**](https://www.vulnhub.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 701 | [**VulnYX**](https://vulnyx.com) | training-ctf | `query / any` | `reference` | No (New) | `reference / learning` |
| 702 | [**WalletExplorer**](https://walletexplorer.com) | crypto-blockchain | `location, wallet` | `url` | No (New) | `free-web` |
| 703 | **Wappalyzer** | domain-ip-network | `domain, ip, document` | `manual` | No (New) | `free-oss / verify` |
| 704 | [**Wayback Machine**](https://web.archive.org/) | misc | `domain` | `url` | Bellingcat:Wayback Machine | `free-web` |
| 705 | [**waybackurls**](https://github.com/tomnomnom/waybackurls) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 706 | [**Wazuh**](https://wazuh.com) | blue-team-defensive | `query / any` | `cli` | No (New) | `free-oss` |
| 707 | [**Weakpass**](https://weakpass.com/) | data-breach | `email` | `url` | No (New) | `free-web` |
| 708 | [**Web-Check**](https://web-check.xyz/) | domain-ip-network | `domain, ip` | `url` | osintshifu:Web-Check | `free-web` |
| 709 | [**OWASP WebGoat**](https://github.com/WebGoat/WebGoat) | training-ctf | `domain` | `reference` | No (New) | `reference / learning` |
| 710 | [**WebHack**](https://github.com/yan4ikyt/webhack) | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 711 | [**WebMii**](https://webmii.com/) | image-facial | `domain, image, name` | `url` | No (New) | `free-web` |
| 712 | **Wfuzz** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 713 | [**WhatMail**](https://github.com/z0m31en7/WhatMail) | email-phone | `email, phone` | `cli` | No (New) | `free-oss` |
| 714 | [**WhatsMyName**](https://whatsmyname.app/) | username-social | `username, domain, name` | `url` | Bellingcat:WhatsMyName | `free-web` |
| 715 | **Whatweb** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 716 | [**Who Owns What**](https://whoownswhat.justfix.org/en/) | vehicle-aviation-maritime | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 717 | [**Who Posted What**](https://whopostedwhat.com) | username-social | `username, image, name` | `url` | Bellingcat:Who posted what? | `free-web` |
| 718 | [**WHOIS.com**](https://www.whois.com/) | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-web` |
| 719 | [**Whoisology**](https://whoisology.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 720 | [**Whonix**](https://whonix.org/) | vpn-privacy | `domain (.onion)` | `url` | No (New) | `free-web` |
| 721 | [**Whoxy**](https://www.whoxy.com) | domain-ip-network | `domain, ip` | `url` | No (New) | `free-web` |
| 722 | [**Wi-Fi Pineapple**](https://shop.hak5.org/products/wifi-pineapple) | hardware-hacking | `query / any` | `url` | No (New) | `free-web` |
| 723 | **Wifite** | domain-ip-network | `domain, ip, location` | `cli` | No (New) | `free-oss` |
| 724 | **WiGLE** | iot-devices | `ip, location` | `manual` | No (New) | `free-oss / verify` |
| 725 | [**Wikidata**](https://www.wikidata.org) | people-identity | `name` | `url` | No (New) | `free-web` |
| 726 | [**Wikimapia**](https://wikimapia.org/) | geolocation | `location` | `url` | Bellingcat:Wikimapia | `free-web` |
| 727 | [**Wikipedia**](https://en.wikipedia.org) | people-identity | `name` | `url` | No (New) | `free-web` |
| 728 | **Windscribe Free** | vpn-privacy | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 729 | **WireGuard** | vpn-privacy | `image` | `cli` | No (New) | `free-oss` |
| 730 | **Wireshark** | domain-ip-network | `domain, ip` | `cli` | No (New) | `free-oss` |
| 731 | [**WorldLicensePlates**](http://www.worldlicenseplates.com) | vehicle-aviation-maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 732 | **WPScan** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 733 | [**XeuleDoc**](https://github.com/Malfrats/xeuledoc) | document-metadata | `document` | `cli` | No (New) | `free-oss` |
| 734 | **XposedOrNot** | data-breach | `email` | `manual` | No (New) | `free-oss / verify` |
| 735 | [**XSStrike**](https://github.com/s0md3v/XSStrike) | red-team-offensive | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 736 | [**Yandex Images**](https://yandex.com/images) | image-facial | `image` | `url` | No (New) | `free-web` |
| 737 | [**Yandex**](https://www.yandex.com) | search-dorking | `ip, image` | `url` | IntelTechniques:Yandex | `free-web` |
| 738 | **YARA** | malware-threat-intel | `ip` | `cli` | No (New) | `free-oss` |
| 739 | [**YARAify**](https://yaraify.abuse.ch/scan/) | malware-threat-intel | `ip, document` | `url` | No (New) | `free-web` |
| 740 | [**YesWeHack**](https://www.yeswehack.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 741 | [**Yeti**](https://yeti-platform.io) | threat-intel-platforms | `ip` | `cli` | osintshifu:Yeti | `free-oss` |
| 742 | [**Yumpu**](https://www.yumpu.com) | document-metadata | `email, document` | `url` | No (New) | `free-web` |
| 743 | [**Zeek (Bro)**](https://zeek.org) | blue-team-defensive | `ip` | `cli` | No (New) | `free-oss` |
| 744 | **Zehef** | people-identity | `email, phone, name` | `cli` | osintshifu:Zehef | `free-oss` |
| 745 | [**ZeroBounce**](https://www.zerobounce.net) | email-phone | `email, phone` | `url` | No (New) | `free-web` |
| 746 | [**Zerodium**](https://zerodium.com) | bug-bounty | `query / any` | `url` | No (New) | `free-web` |
| 747 | [**Zillow**](https://zillow.com/) | vehicle-aviation-maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 748 | [**Zoom Earth**](https://zoom.earth/) | geolocation | `location` | `url` | No (New) | `free-web` |
| 749 | **ZoomEye** | domain-ip-network | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 750 | [**ZoomEye CLI**](https://github.com/knownsec/ZoomEye) | iot-devices | `ip, image` | `cli` | No (New) | `free-oss` |
| 751 | [**Zphisher**](https://github.com/htr-tech/zphisher) | people-identity | `name, other (transport)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 752 | [**Lullar**](https://com.lullar.com/) | 1. Username & Social Media OSINT | `username, email, image, name` | `url` | No (New) | `free-web` |
| 753 | [**tookie-osint**](https://github.com/Alfredredbird/tookie-osint) | 1. Username & Social Media OSINT | `username, image, name` | `cli` | Core:Tookie-OSINT; osintshifu:Tookie | `free-oss` |
| 754 | [**GitFive**](https://github.com/mxrch/GitFive) | 1. Username & Social Media OSINT | `username, email, image, name` | `cli` | Core:GitFive; osintshifu:GitFive | `free-oss` |
| 755 | [**Marple**](https://github.com/soxoj/marple) | 1. Username & Social Media OSINT | `username, image, name` | `cli` | Core:Marple; osintshifu:Marple | `free-oss` |
| 756 | [**yesitsme**](https://github.com/0x0be/yesitsme) | 1. Username & Social Media OSINT | `username, email, phone, image` | `cli` | osintshifu:yesitsme | `free-oss` |
| 757 | [**Mosint**](https://github.com/alpkeskin/mosint) | 2. Email OSINT Tools | `username, email, domain` | `cli` | No (New) | `free-oss` |
| 758 | [**pwnedOrNot**](https://github.com/thewhiteh4t/pwnedOrNot) | 2. Email OSINT Tools | `email` | `cli` | Core:pwnedOrNot; osintshifu:pwnedOrNot | `free-oss` |
| 759 | [**Mailcat**](https://github.com/sharsil/mailcat) | 2. Email OSINT Tools | `email, location` | `cli` | osintshifu:mailcat | `free-oss` |
| 760 | [**check-if-email-exists**](https://github.com/reacherhq/check-if-email-exists) | 2. Email OSINT Tools | `email` | `cli` | No (New) | `free-oss` |
| 761 | [**EXPERTE Email Finder**](https://www.experte.com/email-finder) | 2. Email OSINT Tools | `email, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 762 | [**email2phonenumber**](https://github.com/martinvigo/email2phonenumber) | 3. Phone Number OSINT | `email, phone` | `cli` | No (New) | `free-oss` |
| 763 | [**LeakIX**](https://leakix.net/) | 4. Domain & IP OSINT | `email, domain, ip` | `url` | No (New) | `free-web` |
| 764 | **dnsx** | 4. Domain & IP OSINT | `domain, ip` | `cli` | Core:dnsx | `free-oss` |
| 765 | **tlsx** | 4. Domain & IP OSINT | `domain, ip` | `cli` | No (New) | `free-oss` |
| 766 | **shuffledns** | 4. Domain & IP OSINT | `domain, ip` | `cli` | No (New) | `free-oss` |
| 767 | [**puredns**](https://github.com/d3mondev/puredns) | 4. Domain & IP OSINT | `domain, ip, other (transport)` | `cli` | No (New) | `free-oss` |
| 768 | [**cloud_enum**](https://github.com/initstring/cloud_enum) | 4. Domain & IP OSINT | `domain, ip` | `cli` | osintshifu:cloud_enum | `free-oss` |
| 769 | [**Crime Brasil**](https://crimebrasil.com.br) | 5. Geolocation & Maps OSINT | `location` | `url` | No (New) | `free-web` |
| 770 | **yt-dlp** | 6. Image & Video OSINT | `image` | `cli` | osintshifu:yt-dlp | `free-oss` |
| 771 | [**Xquik**](https://github.com/Xquik-dev/x-twitter-scraper) | 8. Social Media Monitoring | `username, image` | `mcp_agent` | Core:Xquik | `free-oss` |
| 772 | **OsintCat** | 9. Data Breach & Leak Search Engines | `username, email, phone, name` | `manual` | No (New) | `freemium / free-tier` |
| 773 | [**WikiLeaks**](https://wikileaks.org/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email, company, document` | `url` | No (New) | `free-web` |
| 774 | [**DDoSecrets**](https://ddosecrets.com/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email` | `url` | No (New) | `free-web` |
| 775 | [**Cryptome**](https://cryptome.org/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email, domain, wallet, document` | `url` | No (New) | `free-web` |
| 776 | [**The Intercept**](https://theintercept.com/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email` | `url` | No (New) | `free-web` |
| 777 | [**SecureDrop**](https://securedrop.org/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email` | `url` | No (New) | `free-web` |
| 778 | [**FBI Vault**](https://vault.fbi.gov/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email` | `url` | No (New) | `free-web` |
| 779 | [**CIA Reading Room**](https://www.cia.gov/readingroom) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email, document` | `url` | No (New) | `free-web` |
| 780 | [**NSA Declassified**](https://nsa.gov/) | 10. WikiLeaks, DDoSecrets & Whistleblower Platforms | `email` | `url` | No (New) | `free-web` |
| 781 | [**Cryptomator**](https://cryptomator.org/) | 13. Anonymous & Privacy Tools | `wallet, domain (.onion), document` | `url` | No (New) | `free-web` |
| 782 | **Vaultwarden** | 13. Anonymous & Privacy Tools | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 783 | [**Syncthing**](https://syncthing.net/) | 13. Anonymous & Privacy Tools | `document` | `url` | No (New) | `free-web` |
| 784 | [**Qualys SSL Labs**](https://www.ssllabs.com/ssltest/) | 14. Web Application OSINT & Scanning | `domain` | `url` | No (New) | `free-web` |
| 785 | [**ImmuniWeb Security Test**](https://www.immuniweb.com/websec/) | 14. Web Application OSINT & Scanning | `domain` | `url` | No (New) | `free-web` |
| 786 | [**Pentest-Tools.com**](https://pentest-tools.com/) | 14. Web Application OSINT & Scanning | `domain` | `url` | No (New) | `free-web` |
| 787 | [**Darkmoon**](https://github.com/ASCIT31/Dark-Moon) | 16. Vulnerability Scanning & Exploitation | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 788 | **mitmproxy** | 17. Network & Wireless Tools | `ip` | `cli` | No (New) | `free-oss` |
| 789 | **Tool/Service** | 21. Vehicle, Property & Public Records | `name, other (transport)` | `manual` | No (New) | `free-oss / verify` |
| 790 | **Search Query** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 791 | **`screenshot.label:webcam`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 792 | **`port:554 has_screenshot:true`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 793 | **`Server: yawcam`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 794 | **`webcamXP`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 795 | **`port:8080 title:"Blue Iris"`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 796 | **`port:37777 "DVR"`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 797 | **`port:80 title:"DVR"`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 798 | **Google Dork** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 799 | **`inurl:"viewerframe?mode="`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 800 | **`intitle:"webcamXP 5"`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 801 | **`inurl:"videostream.cgi"`** | 23. IP Camera & Webcam OSINT | `domain, ip, image` | `manual` | No (New) | `free-oss / verify` |
| 802 | **`intitle:"Live View / - AXIS"`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 803 | **`inurl:/view/view.shtml`** | 23. IP Camera & Webcam OSINT | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 804 | **Eye of God (Glaz Boga)** | 27. Telegram OSINT Bots & Channels | `username, email, phone, image` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 805 | **@No_BlackMail_bot** | 27. Telegram OSINT Bots & Channels | `username, email, phone` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 806 | **@OverSerchBot** | 27. Telegram OSINT Bots & Channels | `username` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 807 | **GetContact Bot** | 27. Telegram OSINT Bots & Channels | `username, phone` | `manual` | No (New) | `freemium / free-tier` |
| 808 | **Quick OSINT** | 27. Telegram OSINT Bots & Channels | `username, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 809 | **@CreationDateBot** | 27. Telegram OSINT Bots & Channels | `username` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 810 | **@SangMataBot** | 27. Telegram OSINT Bots & Channels | `username, name` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 811 | **Channel** | 27. Telegram OSINT Bots & Channels | `username` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 812 | [**@overbafer1**](https://t.me/overbafer1) | 27. Telegram OSINT Bots & Channels | `username` | `url` | No (New) | `free-web` |
| 813 | [**@Social_engineering**](https://t.me/Social_engineering) | 27. Telegram OSINT Bots & Channels | `username` | `url` | No (New) | `free-web` |
| 814 | [**@cyberbezopasno**](https://t.me/cyberbezopasno) | 27. Telegram OSINT Bots & Channels | `username, ip` | `url` | No (New) | `free-web` |
| 815 | [**@OSINT_group**](https://t.me/OSINT_group) | 27. Telegram OSINT Bots & Channels | `username` | `url` | No (New) | `free-web` |
| 816 | **:-:** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 817 | **1** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 818 | **2** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 819 | **3** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 820 | **4** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 821 | **5** | 28. Russian OSINT & Person Lookup Services | `image, name` | `manual` | No (New) | `free-oss / verify` |
| 822 | **6** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 823 | **7** | 28. Russian OSINT & Person Lookup Services | `name` | `manual` | No (New) | `free-oss / verify` |
| 824 | [**Registration data**](https://regvk.com/) | 28. Russian OSINT & Person Lookup Services | `username, name` | `url` | No (New) | `free-web` |
| 825 | [**FOAF data**](https://vk.com/foaf.php?id=USER_ID) | 28. Russian OSINT & Person Lookup Services | `username, name` | `url` | No (New) | `free-web` |
| 826 | [**VK page archive**](https://vk.watch/ID/profile) | 28. Russian OSINT & Person Lookup Services | `username, domain, name, document` | `url` | No (New) | `free-web` |
| 827 | [**Activity tracking**](https://nebaz.ru/) | 28. Russian OSINT & Person Lookup Services | `name` | `url` | No (New) | `free-web` |
| 828 | [**VK tools**](https://220vk.com/) | 28. Russian OSINT & Person Lookup Services | `username, name` | `url` | No (New) | `free-web` |
| 829 | **8** | 30. Termux Hacking Toolkit (Complete) | `location` | `manual` | No (New) | `free-oss / verify` |
| 830 | **9** | 30. Termux Hacking Toolkit (Complete) | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 831 | **10** | 30. Termux Hacking Toolkit (Complete) | `location` | `manual` | No (New) | `free-oss / verify` |
| 832 | **11** | 30. Termux Hacking Toolkit (Complete) | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 833 | **12** | 30. Termux Hacking Toolkit (Complete) | `phone` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 834 | **13** | 30. Termux Hacking Toolkit (Complete) | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 835 | **Framework** | 32. All-in-One Hacking Frameworks | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 836 | [**Lazy Script**](https://github.com/arismelachroinos/lscript) | 32. All-in-One Hacking Frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 837 | **Device** | 34. Hardware Hacking Tools | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 838 | **USB Rubber Ducky** | 34. Hardware Hacking Tools | `query / any` | `hardware` | No (New) | `hardware` |
| 839 | **Bash Bunny** | 34. Hardware Hacking Tools | `query / any` | `hardware` | No (New) | `hardware` |
| 840 | **LAN Turtle** | 34. Hardware Hacking Tools | `ip` | `hardware` | No (New) | `hardware` |
| 841 | **Alfa AWUS036ACH** | 34. Hardware Hacking Tools | `query / any` | `hardware` | No (New) | `hardware` |
| 842 | **O.MG Cable** | 34. Hardware Hacking Tools | `query / any` | `hardware` | No (New) | `hardware` |
| 843 | **OS** | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 844 | [**Kali Linux**](https://kali.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 845 | [**Parrot OS**](https://parrotsec.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 846 | [**Tails**](https://tails.boum.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:Tails OS | `reference / learning` |
| 847 | [**CSI Linux**](https://csilinux.com/) | 35. OSINT Operating Systems | `document` | `reference` | No (New) | `reference / learning` |
| 848 | [**Trace Labs OSINT VM**](https://tracelabs.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 849 | [**BlackArch**](https://blackarch.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 850 | [**SIFT Workstation**](https://digital-forensics.sans.org/) | 35. OSINT Operating Systems | `document` | `reference` | No (New) | `reference / learning` |
| 851 | [**REMnux**](https://remnux.org/) | 35. OSINT Operating Systems | `ip` | `reference` | No (New) | `reference / learning` |
| 852 | [**Qubes OS**](https://qubes-os.org/) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 853 | [**CommandoVM**](https://github.com/mandiant/commando-vm) | 35. OSINT Operating Systems | `query / any` | `reference` | No (New) | `reference / learning` |
| 854 | **API** | 36. OSINT APIs & Developer Tools | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 855 | [**Shodan API**](https://developer.shodan.io/) | 36. OSINT APIs & Developer Tools | `ip` | `url` | No (New) | `free-web` |
| 856 | [**VirusTotal API**](https://developers.virustotal.com/) | 36. OSINT APIs & Developer Tools | `domain, document` | `url` | No (New) | `free-web` |
| 857 | [**Hunter.io API**](https://hunter.io/api) | 36. OSINT APIs & Developer Tools | `email` | `url` | No (New) | `free-web` |
| 858 | [**Have I Been Pwned API**](https://haveibeenpwned.com/API) | 36. OSINT APIs & Developer Tools | `email` | `url` | No (New) | `free-web` |
| 859 | [**IPinfo API**](https://ipinfo.io/developers) | 36. OSINT APIs & Developer Tools | `ip, location` | `url` | No (New) | `free-web` |
| 860 | [**Censys API**](https://search.censys.io/api) | 36. OSINT APIs & Developer Tools | `query / any` | `url` | No (New) | `free-web` |
| 861 | [**GitHub API**](https://api.github.com/) | 36. OSINT APIs & Developer Tools | `username` | `cli` | No (New) | `free-oss` |
| 862 | [**Dehashed API**](https://dehashed.com/docs) | 36. OSINT APIs & Developer Tools | `email` | `url` | No (New) | `free-web` |
| 863 | [**urlscan.io API**](https://urlscan.io/docs/api/) | 36. OSINT APIs & Developer Tools | `domain` | `url` | No (New) | `free-web` |
| 864 | [**AbuseIPDB API**](https://www.abuseipdb.com/api) | 36. OSINT APIs & Developer Tools | `ip` | `url` | No (New) | `free-web` |
| 865 | [**Google Custom Search API**](https://developers.google.com/custom-search) | 36. OSINT APIs & Developer Tools | `query / any` | `url` | No (New) | `free-web` |
| 866 | [**WhoisXML API**](https://whoisxmlapi.com/) | 36. OSINT APIs & Developer Tools | `domain` | `url` | No (New) | `free-web` |
| 867 | [**Criminal IP API**](https://www.criminalip.io/developer) | 36. OSINT APIs & Developer Tools | `ip` | `url` | No (New) | `free-web` |
| 868 | [**Claude-OSINT**](https://github.com/elementalsouls/Claude-OSINT) | 36. OSINT APIs & Developer Tools | `query / any` | `cli` | osintshifu:Claude OSINT | `free-oss` |
| 869 | **Extension** | 37. Browser Extensions for OSINT | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 870 | **EXIF Viewer** | 37. Browser Extensions for OSINT | `image, document` | `manual` | No (New) | `free-oss / verify` |
| 871 | **User-Agent Switcher** | 37. Browser Extensions for OSINT | `name` | `manual` | No (New) | `free-oss / verify` |
| 872 | **FoxyProxy** | 37. Browser Extensions for OSINT | `query / any` | `manual` | No (New) | `free-oss / verify` |
| 873 | **Hunchly** | 37. Browser Extensions for OSINT | `domain` | `manual` | No (New) | `free-oss / verify` |
| 874 | **InVID/WeVerify** | 37. Browser Extensions for OSINT | `image` | `manual` | No (New) | `free-oss / verify` |
| 875 | **SingleFile** | 37. Browser Extensions for OSINT | `domain, document` | `manual` | Core:SingleFile | `free-oss / verify` |
| 876 | [**IntelTechniques**](https://inteltechniques.com/) | 38. OSINT Learning Resources | `query / any` | `reference` | Core:IntelTechniques | `reference / learning` |
| 877 | [**Bellingcat**](https://bellingcat.com/) | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 878 | [**Trace Labs**](https://tracelabs.org/) | 38. OSINT Learning Resources | `name` | `reference` | rawfilejson/awesome-osint-arsenal:Trace Labs OSINT VM | `reference / learning` |
| 879 | [**OSINT Curious Project**](https://osintcurio.us/) | 38. OSINT Learning Resources | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:OSINT Curious | `reference / learning` |
| 880 | [**Sector035 Week in OSINT**](https://sector035.nl/) | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 881 | [**OSINT Dojo**](https://osintdojo.com/) | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 882 | [**GIJN**](https://gijn.org/) | 38. OSINT Learning Resources | `ip` | `reference` | No (New) | `reference / learning` |
| 883 | [**SANS OSINT**](https://sans.org/) | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 884 | **The Cyber Mentor** | 38. OSINT Learning Resources | `domain (.onion)` | `reference` | No (New) | `reference / learning` |
| 885 | **David Bombal** | 38. OSINT Learning Resources | `ip` | `reference` | No (New) | `reference / learning` |
| 886 | **NetworkChuck** | 38. OSINT Learning Resources | `ip` | `reference` | No (New) | `reference / learning` |
| 887 | **HackerSploit** | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 888 | **Null Byte** | 38. OSINT Learning Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 889 | **13Cubed** | 38. OSINT Learning Resources | `document` | `reference` | No (New) | `reference / learning` |
| 890 | [**jivoi/awesome-osint**](https://github.com/jivoi/awesome-osint) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | Core:jivoi/awesome-osint | `reference / learning` |
| 891 | [**danielmiessler/SecLists**](https://github.com/danielmiessler/SecLists) | 39. Awesome OSINT GitHub Repos | `username, domain` | `reference` | rawfilejson/awesome-osint-arsenal:SecLists | `reference / learning` |
| 892 | [**Z4nzu/hackingtool**](https://github.com/Z4nzu/hackingtool) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | rawfilejson/awesome-osint-arsenal:Hackingtool | `reference / learning` |
| 893 | [**cipher387/osint_stuff_tool_collection**](https://github.com/cipher387/osint_stuff_tool_collection) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | No (New) | `reference / learning` |
| 894 | [**Manisso/fsociety**](https://github.com/Manisso/fsociety) | 39. Awesome OSINT GitHub Repos | `username` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:fsociety | `out-of-scope (offensive/exploitation)` |
| 895 | [**sinwindie/OSINT**](https://github.com/sinwindie/OSINT) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | No (New) | `reference / learning` |
| 896 | [**Astrosp/Awesome-OSINT-For-Everything**](https://github.com/Astrosp/Awesome-OSINT-For-Everything) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | No (New) | `reference / learning` |
| 897 | [**tracelabs/awesome-osint**](https://github.com/tracelabs/awesome-osint) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | No (New) | `reference / learning` |
| 898 | [**apurvsinghgautam/dark-web-osint-tools**](https://github.com/apurvsinghgautam/dark-web-osint-tools) | 39. Awesome OSINT GitHub Repos | `username, domain` | `reference` | No (New) | `reference / learning` |
| 899 | [**DFW1N/DFW1N-OSINT**](https://github.com/DFW1N/DFW1N-OSINT) | 39. Awesome OSINT GitHub Repos | `username` | `reference` | No (New) | `reference / learning` |
| 900 | [**ThreatFox**](https://threatfox.abuse.ch) | 44. 🛰️ Threat Intel Platforms | `ip` | `url` | No (New) | `free-web` |
| 901 | [**Validin**](https://validin.com) | 44. 🛰️ Threat Intel Platforms | `domain, ip` | `url` | No (New) | `free-web` |
| 902 | [**Maltiverse**](https://maltiverse.com) | 44. 🛰️ Threat Intel Platforms | `ip` | `url` | No (New) | `free-web` |
| 903 | [**x64dbg**](https://github.com/x64dbg/x64dbg) | 45. 🔬 Digital Forensics & Reverse Engineering | `document` | `cli` | No (New) | `free-oss` |
| 904 | [**dnSpy (dnSpyEx)**](https://github.com/dnSpyEx/dnSpy) | 45. 🔬 Digital Forensics & Reverse Engineering | `domain, document` | `cli` | No (New) | `free-oss` |
| 905 | [**Detect It Easy**](https://github.com/horsicq/Detect-It-Easy) | 45. 🔬 Digital Forensics & Reverse Engineering | `document` | `cli` | No (New) | `free-oss` |
| 906 | **capa** | 45. 🔬 Digital Forensics & Reverse Engineering | `document` | `cli` | No (New) | `free-oss` |
| 907 | **gron** | 49. ✨ Extra Tools (curated additions) | `query / any` | `cli` | No (New) | `free-oss` |
| 908 | **jq** | 49. ✨ Extra Tools (curated additions) | `query / any` | `cli` | No (New) | `free-oss` |
| 909 | **Portainer** | 49. ✨ Extra Tools (curated additions) | `domain, ip` | `manual` | No (New) | `free-oss / verify` |
| 910 | [**redteam.to**](https://redteam.to) | 49. ✨ Extra Tools (curated additions) | `query / any` | `url` | No (New) | `free-web` |
| 911 | **ripgrep** | 49. ✨ Extra Tools (curated additions) | `query / any` | `cli` | No (New) | `free-oss` |
| 912 | [**my.gov.ge**](https://my.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, ip, location, company` | `url` | No (New) | `free-web` |
| 913 | [**Government of Georgia**](https://gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, document` | `url` | No (New) | `free-web` |
| 914 | [**Parliament of Georgia**](https://parliament.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `url` | No (New) | `free-web` |
| 915 | [**President of Georgia**](https://president.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 916 | [**Ministry of Justice**](https://justice.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 917 | [**Ministry of Internal Affairs (MIA)**](https://police.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, name` | `url` | No (New) | `free-web` |
| 918 | [**Ministry of Finance**](https://mof.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, company` | `url` | No (New) | `free-web` |
| 919 | [**Ministry of Foreign Affairs**](https://mfa.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 920 | [**Ministry of Economy**](https://economy.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 921 | [**Ministry of Regional Development**](https://mrdi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 922 | [**National Agency of Public Registry (NAPR)**](https://napr.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 923 | [**Entrepreneur Registry**](https://enreg.reestri.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, company` | `manual` | No (New) | `free-web` |
| 924 | [**Property Registry**](https://napr.gov.ge/en/service/registers) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 925 | [**Civil Registry**](https://napr.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | rawfilejson/awesome-osint-arsenal:National Agency of Public Registry (NAPR) | `free-web` |
| 926 | [**Revenue Service (RS)**](https://rs.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, company` | `url` | No (New) | `free-web` |
| 927 | [**RS Taxpayer Search**](https://rs.ge/TaxPayer-en) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 928 | [**RS E-Services**](https://rs.ge/Eservices-en) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 929 | [**Legislative Herald (Matsne)**](https://matsne.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 930 | [**National Archives**](https://archive.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, document` | `url` | No (New) | `free-web` |
| 931 | [**Service Development Agency (SDA)**](https://sda.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, name, other (transport)` | `url` | No (New) | `free-web` |
| 932 | [**Civil Service Bureau**](https://csb.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 933 | [**State Inspector**](https://dis.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 934 | [**NSDI Geoportal**](https://nsdi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 935 | [**Data Exchange Agency (DEA)**](https://dea.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `url` | No (New) | `free-web` |
| 936 | [**National Food Agency**](https://nfa.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 937 | [**National Environmental Agency**](https://nea.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 938 | [**Competition Agency**](https://competition.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 939 | [**Insurance State Supervision**](https://insurance.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 940 | [**National Wine Agency**](https://wine.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, company` | `url` | No (New) | `free-web` |
| 941 | **Service** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 942 | **Property Registry Search** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 943 | **Entrepreneur/Legal Entity Search** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 944 | **Birth/Death Certificates** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `manual` | No (New) | `free-oss / verify` |
| 945 | **Correspondence with Agencies** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 946 | **Tax Debt Information** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 947 | **Enforcement Cases** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 948 | **Notary Registry** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 949 | [**NumBuster**](https://numbuster.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location` | `url` | No (New) | `free-web` |
| 950 | [**Nomrebi (Phone Book)**](https://phonebookoftheworld.com/tbilisi/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location` | `url` | No (New) | `free-web` |
| 951 | **114 Directory** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location` | `manual` | No (New) | `free-oss / verify` |
| 952 | **Eye of God (Глаз Бога)** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location, name, other (transport)` | `excluded_paid` | No (New) | `paid / commercial` |
| 953 | **USSearcher** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 954 | **Method** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 955 | **Facebook (Georgian users)** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location, image` | `manual` | No (New) | `free-oss / verify` |
| 956 | **VK.com** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 957 | **OK.ru (Odnoklassniki)** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 958 | **Instagram** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 959 | **LinkedIn** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 960 | **Google Search** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 961 | [**Entrepreneur Registry (NAPR)**](https://enreg.reestri.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, company` | `url` | rawfilejson/awesome-osint-arsenal:Entrepreneur Registry | `free-web` |
| 962 | [**RS Taxpayer Portal**](https://rs.ge/TaxPayer-en) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, company` | `url` | rawfilejson/awesome-osint-arsenal:RS Taxpayer Search | `free-web` |
| 963 | [**OpenCorporates (Georgia)**](https://opencorporates.com/companies/ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 964 | [**OpenSanctions (Georgian Registry)**](https://opensanctions.org/datasets/ext_ge_company_registry/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 965 | [**National Bank of Georgia (NBG)**](https://nbg.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company, wallet` | `url` | No (New) | `free-web` |
| 966 | [**NBG AML/CFT Sanctions**](https://nbg.gov.ge/en/supervision/aml-cft) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company, wallet` | `url` | No (New) | `free-web` |
| 967 | [**Financial Monitoring Service (FMS)**](https://fms.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 968 | [**Georgian Stock Exchange**](https://gse.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 969 | [**GITA (Innovation & Tech Agency)**](https://gita.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 970 | **Data Point** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 971 | **Company Name & ID** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, company` | `manual` | No (New) | `free-oss / verify` |
| 972 | **Directors & Founders** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 973 | **Tax Status** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 974 | **Property Owned** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 975 | **Procurement Contracts** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 976 | **Court Cases** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `manual` | No (New) | `free-oss / verify` |
| 977 | **Sanctions** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 978 | **International Connections** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 979 | [**Unified Court Decisions Database**](https://ecd.court.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 980 | [**Court Decisions Search**](https://ecd.court.ge/Decision) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 981 | [**Court Acts / Final Documents**](https://ecd.court.ge/FinalDocument) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, document` | `url` | No (New) | `free-web` |
| 982 | [**Public Notifications**](https://ecd.court.ge/PublicNotification) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 983 | [**Current Cases & Hearings**](https://ecd.court.ge/CurrentCase) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 984 | [**E-Court Portal**](https://ecourt.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, name` | `manual` | No (New) | `free-web` |
| 985 | [**Supreme Court of Georgia**](https://supremecourt.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 986 | [**Constitutional Court**](https://constcourt.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 987 | [**CourtWatch.ge**](https://courtwatch.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 988 | [**Matsne (Legislative Herald)**](https://matsne.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Legislative Herald (Matsne) | `free-web` |
| 989 | [**Criminal Code of Georgia**](https://matsne.gov.ge/en/document/view/16426) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 990 | [**Civil Code of Georgia**](https://matsne.gov.ge/en/document/view/31702) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 991 | [**Georgian Bar Association**](https://gba.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 992 | [**GYLA (Georgian Young Lawyers)**](https://gyla.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 993 | [**Prosecutor's Office**](https://pog.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `url` | No (New) | `free-web` |
| 994 | [**Probation Bureau**](https://probation.moj.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 995 | [**Ombudsman (Public Defender)**](https://ombudsman.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 996 | [**NAPR Property Registry**](https://napr.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:National Agency of Public Registry (NAPR) | `free-web` |
| 997 | [**NAPR Extract Service**](https://napr.gov.ge/en/service/information-services/extract-public-register) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 998 | [**my.gov.ge Property Search**](https://my.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | rawfilejson/awesome-osint-arsenal:my.gov.ge | `free-web` |
| 999 | **Portal** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-oss / verify` |
| 1000 | [**SS.GE (Home)**](https://home.ss.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `excluded_paid` | No (New) | `paid / commercial` |
| 1001 | [**MyHome.ge**](https://myhome.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1002 | [**Livo.ge**](https://livo.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1003 | [**Home.ge**](https://home.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1004 | [**Korter.ge**](https://korter.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1005 | [**TbilisiHome.ge**](https://tbilisihome.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1006 | [**HomeSearch.ge**](https://homesearch.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1007 | [**Gavel.ge**](https://gavel.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1008 | [**RS Auto/Moto Levy Calculator**](https://rs.ge/Eservices-en) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport), domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:RS E-Services | `free-web` |
| 1009 | [**MyAuto.ge**](https://myauto.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1010 | [**MyAuto VIN Check**](https://myauto.ge/en/vin) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | No (New) | `free-web` |
| 1011 | [**AutoPapa.ge**](https://autopapa.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, image, other (transport)` | `url` | No (New) | `free-web` |
| 1012 | [**Myparts.ge**](https://myparts.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | No (New) | `free-web` |
| 1013 | [**SS.GE (Auto)**](https://auto.ss.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | No (New) | `free-web` |
| 1014 | [**EverCar.ge**](https://evercar.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1015 | [**Tbilisi City Hall Transport**](https://tbilisi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1016 | [**Georgian Railway**](https://railway.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1017 | [**Georgian Airports**](https://tbilisiairport.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1018 | [**MIA Traffic Police**](https://patrol.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1019 | [**NBG Exchange Rates**](https://nbg.gov.ge/en/monetary-policy/currency) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1020 | [**NBG Banking Supervision**](https://nbg.gov.ge/en/supervision) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1021 | [**NBG AML Sanctions**](https://nbg.gov.ge/en/supervision/aml-cft) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, company, wallet` | `url` | rawfilejson/awesome-osint-arsenal:NBG AML/CFT Sanctions | `free-web` |
| 1022 | [**Financial Monitoring Service**](https://fms.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Financial Monitoring Service (FMS) | `free-web` |
| 1023 | [**Competition & Consumer Protection**](https://competition.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Competition Agency | `free-web` |
| 1024 | **Institution** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1025 | [**Bank of Georgia**](https://bankofgeorgia.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1026 | [**TBC Bank**](https://tbcbank.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1027 | [**Liberty Bank**](https://libertybank.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1028 | [**Basis Bank**](https://basisbank.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1029 | [**Credo Bank**](https://credobank.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1030 | [**ProCredit Bank**](https://procreditbank.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1031 | [**Finca Bank**](https://finca.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1032 | [**Crystal**](https://crystal.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1033 | **Query** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1034 | **Company name + rs.ge** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name, company` | `manual` | No (New) | `free-oss / verify` |
| 1035 | **Person name + nbg.gov.ge** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `manual` | No (New) | `free-oss / verify` |
| 1036 | **Company + opensanctions.org** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1037 | **Company + offshore leaks** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location, company` | `manual` | No (New) | `free-oss / verify` |
| 1038 | **Company + tenders.procurement.gov.ge** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1039 | [**CEC of Georgia (CESKO)**](https://cesko.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1040 | [**CEC Election Results**](https://cesko.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:CEC of Georgia (CESKO) | `free-web` |
| 1041 | [**CEC Voter Information**](https://cesko.ge/en/amomrchevlebi) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-web` |
| 1042 | [**CEC Annual Reports**](https://cesko.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:CEC of Georgia (CESKO) | `free-web` |
| 1043 | [**Political Party Registry**](https://cesko.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:CEC of Georgia (CESKO) | `free-web` |
| 1044 | [**ISFED (Election Monitoring)**](https://isfed.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1045 | [**Transparency International Georgia**](https://transparency.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1046 | [**Civil Georgia**](https://civil.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1047 | [**CRRC Georgia**](https://crrc.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1048 | [**IPU Georgia**](https://data.ipu.org/parliament/GE) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1049 | [**NDI Georgia**](https://ndi.org/georgia) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1050 | **Official Results** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1051 | **Analysis & Claims** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1052 | **ISFED Reports** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-oss / verify` |
| 1053 | **International Observers** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1054 | **Wikipedia Overview** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1055 | [**Google Maps (Georgia)**](https://maps.google.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image, company` | `url` | No (New) | `free-web` |
| 1056 | [**Yandex Maps (Georgia)**](https://yandex.com/maps/?ll=44.78,41.69) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1057 | [**OpenStreetMap Georgia**](https://www.openstreetmap.org/#map=8/42.0/43.5) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1058 | [**Sentinel Hub (Copernicus)**](https://scihub.copernicus.eu) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1059 | [**Google Earth**](https://earth.google.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1060 | [**NAPR GIS**](https://nsdi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | rawfilejson/awesome-osint-arsenal:NSDI Geoportal | `free-web` |
| 1061 | [**NEA (Environmental Agency)**](https://nea.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:National Environmental Agency | `free-web` |
| 1062 | [**Geostat GIS Data**](https://geostat.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1063 | [**Tbilisi Municipality GIS**](https://tbilisi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Tbilisi City Hall Transport | `free-web` |
| 1064 | [**Interpressnews**](https://interpressnews.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1065 | [**Agenda.ge**](https://agenda.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1066 | [**Georgia Today**](https://georgiatoday.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1067 | [**OC Media**](https://oc-media.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1068 | [**JAM News**](https://jam-news.net) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1069 | [**Netgazeti**](https://netgazeti.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1070 | [**Publika**](https://publika.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1071 | [**Tabula**](https://tabula.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1072 | [**Liberali**](https://liberali.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1073 | [**BMG (Business Media Georgia)**](https://bm.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image, company` | `url` | No (New) | `free-web` |
| 1074 | [**Forbes Georgia**](https://forbes.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1075 | [**Commersant.ge**](https://commersant.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1076 | [**Georgian Public Broadcaster (GPB)**](https://1tv.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1077 | [**Rustavi 2**](https://rustavi2.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1078 | [**Imedi TV**](https://imedinews.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1079 | [**Mtavari Arkhi**](https://mtavari.tv) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1080 | [**TV Pirveli**](https://tvpirveli.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1081 | [**Formula TV**](https://formulanews.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1082 | [**Kavkasia TV**](https://kavkasia.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `url` | No (New) | `free-web` |
| 1083 | [**Radio Tavisupleba (RFE/RL)**](https://radiotavisupleba.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1084 | [**Voice of America Georgian**](https://amerikiskhma.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1085 | **Organization** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1086 | [**IDFI**](https://idfi.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1087 | [**Studio Monitor**](https://studiomonitori.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1088 | [**Batumelebi**](https://batumelebi.netgazeti.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1089 | [**CATAGI**](https://catagi.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1090 | [**Who Owned Georgia (TI)**](https://transparency.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image, company, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:Transparency International Georgia | `free-web` |
| 1091 | **Incident** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1092 | **4.9 Million Citizens Leak** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location` | `manual` | No (New) | `free-oss / verify` |
| 1093 | **Ghost Database (Cybernews)** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1094 | **CEC Voter Database** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1095 | [**IntelX**](https://intelx.io) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Intelligence X (intelx.io) | `paid / commercial` |
| 1096 | [**Leak-Lookup**](https://leak-lookup.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location` | `excluded_paid` | No (New) | `paid / commercial` |
| 1097 | [**MagtiCom**](https://magticom.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1098 | [**Silknet (formerly Geocell)**](https://silknet.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1099 | [**Cellfie (formerly Beeline)**](https://cellfie.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1100 | **Technique** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1101 | **Caller ID Lookup** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location, name` | `manual` | No (New) | `free-oss / verify` |
| 1102 | **WhatsApp Check** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location, image, document` | `manual` | No (New) | `free-oss / verify` |
| 1103 | **Telegram Check** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, phone, location, image` | `manual` | No (New) | `free-oss / verify` |
| 1104 | **Viber Check** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `manual` | No (New) | `free-oss / verify` |
| 1105 | **Facebook Reverse** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, phone, location, image` | `manual` | No (New) | `free-oss / verify` |
| 1106 | **HIBP / LeakCheck** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, phone, location` | `manual` | No (New) | `free-oss / verify` |
| 1107 | **Facebook** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location, image` | `manual` | No (New) | `free-oss / verify` |
| 1108 | **TikTok** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 1109 | **YouTube** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `manual` | No (New) | `free-oss / verify` |
| 1110 | **Telegram** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 1111 | **Twitter/X** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 1112 | **OK.ru** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1113 | **Reddit r/Sakartvelo** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `manual` | No (New) | `free-oss / verify` |
| 1114 | [**Facebook Search**](https://facebook.com/search) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location, image` | `url` | No (New) | `free-web` |
| 1115 | [**GeoStat (National Statistics Office)**](https://geostat.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | rawfilejson/awesome-osint-arsenal:Geostat GIS Data | `free-web` |
| 1116 | [**GeoStat Database**](https://geostat.ge/ka/modules/categories/858/monatsemta-baza) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1117 | [**Census 2024**](https://census2024.geostat.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1118 | [**Census 2014 Results**](https://geostat.ge/en/modules/categories/735/population-census) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1119 | [**data.gov.ge**](https://data.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1120 | [**OpenData SPA**](https://opendata.spa.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1121 | [**OGP Georgia**](https://ogpgeorgia.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1122 | [**IDFI Public Information Database**](https://idfi.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:IDFI | `free-web` |
| 1123 | [**World Bank Georgia**](https://data.worldbank.org/country/georgia) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1124 | [**UN Data Georgia**](https://data.un.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1125 | [**OECD Georgia**](https://data.oecd.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `url` | No (New) | `free-web` |
| 1126 | [**IMF Georgia**](https://imf.org/en/Countries/GEO) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1127 | **Dataset** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1128 | **Population by Region** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1129 | **Crime Statistics** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1130 | **Economic Data** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1131 | **Education Statistics** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1132 | **Health Statistics** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1133 | **Tourism Statistics** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 1134 | [**State Procurement Agency (SPA)**](https://procurement.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1135 | [**Tenders Portal**](https://tenders.procurement.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1136 | [**OpenData SPA (OCDS)**](https://opendata.spa.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:OpenData SPA | `free-web` |
| 1137 | [**OCDS API**](https://odapi.spa.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1138 | [**Global Public Procurement (Georgia)**](https://globalpublicprocurementdata.org/gppd/country_profile/GE) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `url` | No (New) | `free-web` |
| 1139 | [**Ministry of Finance Budget**](https://mof.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, company, document` | `url` | rawfilejson/awesome-osint-arsenal:Ministry of Finance | `free-web` |
| 1140 | [**Budget.ge**](https://budget.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1141 | [**BOOST Georgia (World Bank)**](https://boost.worldbank.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1142 | [**State Audit Office**](https://sao.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1143 | [**NIC.GE (Registry)**](https://nic.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, company` | `url` | No (New) | `free-web` |
| 1144 | [**NIC.GE WHOIS**](https://nic.ge/en/domains/whois) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | No (New) | `free-web` |
| 1145 | [**DomainTools .GE**](https://research.domaintools.com/statistics/tldpedia/ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | No (New) | `free-web` |
| 1146 | [**BGP.he.net Georgia**](https://bgp.he.net/country/GE) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1147 | [**IPinfo.io Georgia**](https://ipinfo.io/countries/ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1148 | [**NirSoft Georgia IPs**](https://nirsoft.net/countryip/ge_total.html) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1149 | [**IPIP.NET Georgia**](https://whois.ipip.net/iso/GE) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1150 | **ISP** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1151 | **Silknet** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1152 | **Caucasus Online** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1153 | **GRENA** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-oss / verify` |
| 1154 | **SIACOM** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1155 | **Delta Net** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1156 | **Akhali Kselebi** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1157 | **Caucasus Digital Network** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-oss / verify` |
| 1158 | [**Ministry of Education**](https://mes.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1159 | [**EMIS (Education Management)**](https://emis.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1160 | [**Schools Portal**](https://skolebi.emis.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, name` | `url` | No (New) | `free-web` |
| 1161 | [**Student Portal**](https://students.emis.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `manual` | No (New) | `free-web` |
| 1162 | [**E-Library (MES)**](https://elibrary.emis.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1163 | [**EQE (Quality Enhancement)**](https://eqe.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1164 | [**National Exam Center**](https://naec.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1165 | **University** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1166 | [**Tbilisi State University (TSU)**](https://tsu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1167 | [**Georgian Technical University (GTU)**](https://gtu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1168 | [**Ilia State University**](https://iliauni.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1169 | [**Free University of Tbilisi**](https://freeuni.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1170 | [**Caucasus University**](https://cu.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1171 | [**University of Georgia (UG)**](https://ug.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1172 | [**Business and Technology University (BTU)**](https://btu.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1173 | [**Agricultural University**](https://agruni.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1174 | [**National Library of Georgia**](https://nplg.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, document` | `url` | No (New) | `free-web` |
| 1175 | [**OpenLibrary.ge**](https://openlibrary.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1176 | [**Ilia University Library**](https://library.iliauni.edu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1177 | [**TSU Digital Library**](https://digitallibrary.tsu.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1178 | [**NCDC (Disease Control)**](https://ncdc.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1179 | [**Ministry of Health**](https://moh.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1180 | [**Health Regulation Agency**](https://hra.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1181 | [**Social Service Agency**](https://ssa.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `url` | No (New) | `free-web` |
| 1182 | **ncdc.ge/statistics** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1183 | **Hospital Registry** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1184 | **Pharmacy Registry** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `manual` | No (New) | `free-oss / verify` |
| 1185 | **Doctor Licensing** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, domain (.onion)` | `manual` | No (New) | `free-oss / verify` |
| 1186 | [**GeoStat Health Data**](https://geostat.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Geostat GIS Data | `free-web` |
| 1187 | [**GYLA**](https://gyla.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:GYLA (Georgian Young Lawyers) | `free-web` |
| 1188 | [**ISFED**](https://isfed.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:ISFED (Election Monitoring) | `free-web` |
| 1189 | [**TI Georgia - Who Owns Georgia**](https://transparency.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:Transparency International Georgia | `free-web` |
| 1190 | [**Social Justice Center**](https://socialjustice.org.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `url` | No (New) | `free-web` |
| 1191 | [**Media Development Foundation**](https://mdfgeorgia.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1192 | [**Partnership for Human Rights**](https://phr.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1193 | [**Democracy Research Institute**](https://democracyresearch.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1194 | [**Myth Detector**](https://mythdetector.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 1195 | [**FactCheck.ge**](https://factcheck.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1196 | [**GeoFacts**](https://geofacts.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1197 | [**MythDetector Database**](https://mythdetector.com/en/factchecker-db/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1198 | [**ISFED Social Media Monitoring**](https://isfed.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location, image` | `url` | rawfilejson/awesome-osint-arsenal:ISFED (Election Monitoring) | `free-web` |
| 1199 | [**MDF Annual Reports**](https://mdfgeorgia.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location, image` | `url` | rawfilejson/awesome-osint-arsenal:Media Development Foundation | `free-web` |
| 1200 | [**DFRLab (Atlantic Council)**](https://atlanticcouncil.org/programs/digital-forensic-research-lab/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, document` | `url` | No (New) | `free-web` |
| 1201 | [**EU vs Disinfo**](https://euvsdisinfo.eu) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1202 | [**Hamilton 2.0 (Alliance for Securing Democracy)**](https://securingdemocracy.gmfus.org/hamilton-dashboard/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, image` | `url` | No (New) | `free-web` |
| 1203 | [**National Archives of Georgia**](https://archive.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, document` | `url` | rawfilejson/awesome-osint-arsenal:National Archives | `free-web` |
| 1204 | [**National Archives Electronic Catalogues**](https://archive.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location, document` | `url` | rawfilejson/awesome-osint-arsenal:National Archives | `free-web` |
| 1205 | [**National Parliamentary Library**](https://nplg.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | rawfilejson/awesome-osint-arsenal:National Library of Georgia | `free-web` |
| 1206 | [**Internet Archive (Georgia)**](https://archive.org/details/1989-tbilisi-1_202408) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | No (New) | `free-web` |
| 1207 | [**Wayback Machine (.ge sites)**](https://web.archive.org/web/*/*.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | No (New) | `free-web` |
| 1208 | [**Georgian National Museum**](https://museum.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1209 | [**National Agency for Cultural Heritage**](https://heritage.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1210 | [**Georgian Cinema Database**](https://georgiancinema.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1211 | [**eAuction.ge**](https://eauction.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | No (New) | `free-web` |
| 1212 | [**Livo Auctions**](https://livo.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Livo.ge | `free-web` |
| 1213 | [**Tbilisi Municipality Auctions**](https://tbilisi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Tbilisi City Hall Transport | `free-web` |
| 1214 | [**LEPL National Bureau of Enforcement**](https://nbe.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1215 | [**Jobs.ge**](https://jobs.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | No (New) | `free-web` |
| 1216 | [**HR.ge**](https://hr.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1217 | [**LinkedIn (Georgia)**](https://linkedin.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, ip, location, company` | `url` | No (New) | `free-web` |
| 1218 | [**Myjobs.ge**](https://myjobs.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1219 | [**CV.ge**](https://cv.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1220 | [**SS.GE**](https://ss.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | No (New) | `free-web` |
| 1221 | [**MyMarket.ge**](https://mymarket.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location, document` | `url` | No (New) | `free-web` |
| 1222 | [**Extra.ge**](https://extra.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1223 | [**Makler.ge**](https://makler.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1224 | [**Civil Service Bureau Declarations**](https://csb.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Civil Service Bureau | `free-web` |
| 1225 | [**Anti-Corruption Bureau**](https://acb.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1226 | [**OpenSanctions (Georgia Declarations)**](https://opensanctions.org/datasets/ge_declarations/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | No (New) | `free-web` |
| 1227 | **Georgian Wordlist (geowordlist.txt)** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1228 | **make_wordlist.py** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1229 | **Georgian Keyboard Layout Patterns** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1230 | **Georgian Name Combinations** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `manual` | No (New) | `free-oss / verify` |
| 1231 | **Formula News** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 1232 | **Radio Tavisupleba** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 1233 | **Various Political Groups** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1234 | **Phone Number Search** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `phone, location` | `manual` | No (New) | `freemium / free-tier` |
| 1235 | **Email Search** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location` | `manual` | No (New) | `freemium / free-tier` |
| 1236 | **Leak OSINT** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `email, location` | `excluded_paid` | No (New) | `paid / commercial` |
| 1237 | **overlamer1** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-with-caveat (telegram bot)` |
| 1238 | [**Bellingcat OSINT Toolkit**](https://docs.google.com/spreadsheets/d/18rtqh8EG2q1xBo2cLNyhIDuK9jrPGwYr9DI2UncoqJQ) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1239 | [**UNISHKA Georgia OSINT Guide**](https://unishka.substack.com/p/osint-of-georgia) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-web` |
| 1240 | [**Start.me OSINT Pages**](https://start.me) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1241 | [**Awesome OSINT (GitHub)**](https://github.com/jivoi/awesome-osint) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `username, location` | `cli` | No (New) | `free-oss` |
| 1242 | **Community** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1243 | [**OCCRP**](https://occrp.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | No (New) | `free-web` |
| 1244 | [**ICIJ**](https://icij.org) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | No (New) | `free-web` |
| 1245 | **Database** | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `manual` | No (New) | `free-oss / verify` |
| 1246 | [**ICIJ Data**](https://icij.org/investigations/) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | No (New) | `free-web` |
| 1247 | [**E-Government Portal**](https://my.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:my.gov.ge | `free-web` |
| 1248 | [**Business Registry**](https://enreg.reestri.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, company` | `url` | rawfilejson/awesome-osint-arsenal:Entrepreneur Registry | `free-web` |
| 1249 | [**Tax Authority**](https://rs.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Revenue Service (RS) | `free-web` |
| 1250 | [**Court Decisions**](https://ecd.court.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, name` | `url` | rawfilejson/awesome-osint-arsenal:Unified Court Decisions Database | `free-web` |
| 1251 | [**Legislation**](https://matsne.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Legislative Herald (Matsne) | `free-web` |
| 1252 | [**Elections**](https://cesko.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:CEC of Georgia (CESKO) | `free-web` |
| 1253 | [**Statistics**](https://geostat.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Geostat GIS Data | `free-web` |
| 1254 | [**Procurement**](https://tenders.procurement.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Tenders Portal | `free-web` |
| 1255 | [**Open Data**](https://data.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:data.gov.ge | `free-web` |
| 1256 | [**Domain WHOIS**](https://nic.ge/en/domains/whois) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `domain, location` | `url` | rawfilejson/awesome-osint-arsenal:NIC.GE WHOIS | `free-web` |
| 1257 | [**Geoportal**](https://nsdi.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:NSDI Geoportal | `free-web` |
| 1258 | [**Education**](https://emis.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:EMIS (Education Management) | `free-web` |
| 1259 | [**Health**](https://ncdc.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:NCDC (Disease Control) | `free-web` |
| 1260 | [**National Library**](https://nplg.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:National Library of Georgia | `free-web` |
| 1261 | [**Classifieds**](https://ss.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:SS.GE | `free-web` |
| 1262 | [**Vehicles**](https://myauto.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:MyAuto.ge | `free-web` |
| 1263 | [**Real Estate**](https://myhome.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:MyHome.ge | `free-web` |
| 1264 | [**Auctions**](https://eauction.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:eAuction.ge | `free-web` |
| 1265 | [**Jobs**](https://jobs.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Jobs.ge | `free-web` |
| 1266 | [**Asset Declarations**](https://csb.gov.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Civil Service Bureau | `free-web` |
| 1267 | [**Fact-Checking**](https://factcheck.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:FactCheck.ge | `free-web` |
| 1268 | [**Anti-Disinfo**](https://mythdetector.com) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Myth Detector | `free-web` |
| 1269 | [**Investigative**](https://transparency.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:Transparency International Georgia | `free-web` |
| 1270 | [**Open Data Procurement**](https://opendata.spa.ge) | 50. 🇬🇪 Georgian OSINT Arsenal (500+ resources) | `location` | `url` | rawfilejson/awesome-osint-arsenal:OpenData SPA | `free-web` |

### Part G — `jivoi/awesome-osint` (All 1,400 Entries)

| # | Tool | Category | PARALLAX Accepts | Mode | Overlap | Cost / Policy Status |
|---|---|---|---|---|---|---|
| 1 | [**Aol**](https://search.aol.com) | General Search | `domain` | `url` | No (New) | `free-web` |
| 2 | [**Bing**](https://www.bing.com) | General Search | `query / any` | `url` | IntelTechniques:Bing | `free-web` |
| 3 | [**Brave**](https://search.brave.com) | General Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Brave Search | `free-web` |
| 4 | [**Goodsearch**](https://www.goodsearch.com) | General Search | `query / any` | `url` | No (New) | `free-web` |
| 5 | [**Google Search**](https://www.google.com) | General Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Google Search | `free-web` |
| 6 | [**Instya**](https://www.instya.com) | General Search | `image` | `url` | No (New) | `free-web` |
| 7 | [**Lycos**](https://www.lycos.com) | General Search | `image` | `url` | No (New) | `free-web` |
| 8 | [**Mojeek**](https://www.mojeek.com/) | General Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Mojeek | `free-web` |
| 9 | [**Perplexity**](https://www.perplexity.ai) | General Search | `query / any` | `url` | No (New) | `free-web` |
| 10 | [**Phind**](https://phindai.org/) | General Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Phind | `free-web` |
| 11 | [**Search.com**](https://www.search.com) | General Search | `domain` | `url` | No (New) | `free-web` |
| 12 | [**Wolfram Alpha**](https://www.wolframalpha.com) | General Search | `name` | `url` | No (New) | `free-web` |
| 13 | [**Yahoo! Search**](https://www.yahoo.com) | General Search | `query / any` | `url` | No (New) | `free-web` |
| 14 | [**YOU**](https://you.com) | General Search | `query / any` | `url` | No (New) | `free-web` |
| 15 | [**AtDork**](https://github.com/amnottdevv/atdork) | Google Dorks Tools | `ip` | `cli` | osintshifu:AtDork | `free-oss` |
| 16 | [**DorkCraft**](https://github.com/juandresrodca/DorkCraft) | Google Dorks Tools | `domain (.onion)` | `cli` | No (New) | `free-oss` |
| 17 | [**DorkEye**](https://github.com/xPloits3c/DorkEye) | Google Dorks Tools | `document` | `cli` | No (New) | `free-oss` |
| 18 | [**DorkGenius**](https://dorkgenius.com/) | Google Dorks Tools | `domain` | `url` | rawfilejson/awesome-osint-arsenal:DorkGenius | `free-web` |
| 19 | [**DorkGPT**](https://www.dorkgpt.com/) | Google Dorks Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:DorkGPT | `free-web` |
| 20 | [**Google Hacking Database (GHDB)**](https://www.exploit-db.com/google-hacking-database) | Google Dorks Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Google Hacking Database (GHDB) | `free-web` |
| 21 | [**SearchDorks**](https://kriztalz.sh/search-dorks/) | Google Dorks Tools | `ip` | `url` | No (New) | `free-web` |
| 22 | [**Alleba (Philippines)**](https://www.alleba.com) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 23 | [**Baidu (China)**](https://www.baidu.com) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 24 | [**Daum (South Korea)**](https://www.daum.net/) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 25 | [**Eniro (Sweden)**](https://www.eniro.se) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 26 | [**Gerdoo (Iran)**](https://gerdoo.me) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 27 | [**Najdi (Slovenia)**](https://www.najdi.si) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 28 | [**Naver (South Korea)**](https://www.naver.com) | Main National Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Naver | `free-web` |
| 29 | [**Onet.pl (Poland)**](https://www.onet.pl) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 30 | [**Orange (France)**](https://www.orange.fr) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 31 | [**Parseek (Iran)**](https://www.parseek.com) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 32 | [**SAPO (Portugal)**](https://www.sapo.pt) | Main National Search Engines | `ip` | `url` | No (New) | `free-web` |
| 33 | [**Search.ch (Switzerland)**](https://www.search.ch) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 34 | [**Seznam(Czech Republic)**](https://seznam.cz) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 35 | [**SoGou (China)**](https://www.sogou.com/) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 36 | [**Walla (Israel)**](https://www.walla.co.il) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 37 | [**Yandex (Russia)**](https://www.yandex.com) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 38 | [**Zarebin (Iran)**](https://zarebin.ir) | Main National Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 39 | [**All-in-One**](https://all-io.net) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 40 | [**AllTheInternet**](https://www.alltheinternet.com) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 41 | [**Etools**](https://www.etools.ch) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 42 | [**FaganFinder**](https://www.faganfinder.com/engines) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 43 | [**iZito**](https://www.izito.com) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 44 | [**Myallsearch**](https://www.myallsearch.com) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 45 | [**Qwant**](https://www.qwant.com) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 46 | [**SearXNG**](https://searxng.org/) | Meta Search | `query / any` | `url` | osintshifu:SearXNG | `free-web` |
| 47 | [**Swisscows**](https://swisscows.com/) | Meta Search | `query / any` | `url` | No (New) | `free-web` |
| 48 | [**DuckDuckGo**](https://duckduckgo.com) | Privacy Focused Search Engines | `query / any` | `url` | IntelTechniques:DuckDuckGo | `free-web` |
| 49 | [**Disconnect Search**](https://search.disconnect.me/) | Privacy Focused Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 50 | [**Gibiru**](https://gibiru.com/) | Privacy Focused Search Engines | `ip, location, name` | `url` | No (New) | `free-web` |
| 51 | [**Kagi Search**](https://kagi.com/) | Privacy Focused Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Kagi Search | `free-web` |
| 52 | [**Mojeek**](https://www.mojeek.com/) | Privacy Focused Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Mojeek | `free-web` |
| 53 | [**Qwant**](https://www.qwant.com/) | Privacy Focused Search Engines | `query / any` | `url` | jivoi/awesome-osint:Qwant | `free-web` |
| 54 | [**Startpage**](https://www.startpage.com/) | Privacy Focused Search Engines | `query / any` | `url` | IntelTechniques:StartPage | `free-web` |
| 55 | [**SearXNG**](https://searxng.org/) | Privacy Focused Search Engines | `query / any` | `url` | osintshifu:SearXNG | `free-web` |
| 56 | [**swisscows**](https://swisscows.com/en) | Privacy Focused Search Engines | `query / any` | `url` | jivoi/awesome-osint:Swisscows | `free-web` |
| 57 | [**CheckLeaked**](https://checkleaked.cc/) | Data Breach Search Engines | `username, email, phone, name` | `manual` | rawfilejson/awesome-osint-arsenal:CheckLeaked | `free-web` |
| 58 | [**CredenShow**](https://credenshow.com/) | Data Breach Search Engines | `email` | `url` | rawfilejson/awesome-osint-arsenal:CredenShow | `free-web` |
| 59 | [**HIB Ransomed**](https://haveibeenransom.com/) | Data Breach Search Engines | `email, name` | `url` | rawfilejson/awesome-osint-arsenal:HIB Ransomed | `free-web` |
| 60 | [**HEROIC.NOW**](https://heroic.com/) | Data Breach Search Engines | `email, domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 61 | [**IKnowYour.Dad**](https://iknowyour.dad/) | Data Breach Search Engines | `email` | `url` | rawfilejson/awesome-osint-arsenal:IKnowYour.Dad | `free-web` |
| 62 | [**Leaker**](https://github.com/vflame6/leaker) | Data Breach Search Engines | `email` | `cli` | osintshifu:Leaker | `free-oss` |
| 63 | [**NOX**](https://github.com/nox-project/nox-framework) | Data Breach Search Engines | `email, name` | `cli` | osintshifu:Nox Framework | `free-oss` |
| 64 | [**OsintCat**](https://www.osintcat.net/) | Data Breach Search Engines | `email, location` | `url` | rawfilejson/awesome-osint-arsenal:OsintCat | `free-web` |
| 65 | [**StealSeek**](https://stealseek.io/) | Data Breach Search Engines | `email` | `url` | rawfilejson/awesome-osint-arsenal:StealSeek | `free-web` |
| 66 | [**Vendor History**](https://vendorhistory.com/) | Data Breach Search Engines | `email, company` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 67 | [**2lingual Search**](https://www.2lingual.com) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 68 | [**Abusech**](https://hunting.abuse.ch) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:abuse.ch Hunting | `free-web` |
| 69 | [**Abuseipdb**](https://www.abuseipdb.com/) | Speciality Search Engines | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:AbuseIPDB | `free-web` |
| 70 | [**BeVigil**](https://bevigil.com/search) | Speciality Search Engines | `domain` | `url` | rawfilejson/awesome-osint-arsenal:BeVigil | `free-web` |
| 71 | [**BGP.tools**](https://bgp.tools) | Speciality Search Engines | `ip` | `url` | rawfilejson/awesome-osint-arsenal:BGP.tools | `free-web` |
| 72 | [**BGP.he.net**](https://bgp.he.net) | Speciality Search Engines | `ip` | `url` | rawfilejson/awesome-osint-arsenal:BGP Toolkit | `free-web` |
| 73 | [**bgpmap.net**](https://bgpmap.net) | Speciality Search Engines | `ip, location` | `url` | No (New) | `free-web` |
| 74 | [**BrightCloud**](https://brightcloud.com/tools/url-ip-lookup.php) | Speciality Search Engines | `domain, ip, location` | `url` | rawfilejson/awesome-osint-arsenal:BrightCloud URL/IP Lookup | `free-web` |
| 75 | [**Browserleaks**](https://browserleaks.com/) | Speciality Search Engines | `email` | `url` | No (New) | `free-web` |
| 76 | [**Censys**](https://search.censys.io/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Censys | `free-web` |
| 77 | [**CertKit Certificate Search**](https://www.certkit.io/tools/ct-logs/) | Speciality Search Engines | `domain` | `url` | rawfilejson/awesome-osint-arsenal:CertKit Certificate Search | `free-web` |
| 78 | [**Cisco Talos Intelligence**](https://talosintelligence.com/reputation_center) | Speciality Search Engines | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Cisco Talos Intelligence | `free-web` |
| 79 | [**Cloudflare Radar**](https://radar.cloudflare.com) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Cloudflare Radar | `free-web` |
| 80 | [**Criminal IP**](https://www.criminalip.io/) | Speciality Search Engines | `ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Criminal IP | `free-web` |
| 81 | [**CRT Certificate Search**](https://crt.sh) | Speciality Search Engines | `domain` | `url` | rawfilejson/awesome-osint-arsenal:crt.sh | `free-web` |
| 82 | [**FOFA**](https://en.fofa.info/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:FOFA | `free-web` |
| 83 | [**FullHunt**](https://fullhunt.io/) | Speciality Search Engines | `image` | `url` | rawfilejson/awesome-osint-arsenal:FullHunt | `free-web` |
| 84 | [**Google Custom Search**](https://www.google.com/cse) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 85 | [**GrayhatWarfare**](https://grayhatwarfare.com/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:GrayhatWarfare | `free-web` |
| 86 | [**GreyNoise**](https://viz.greynoise.io/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:GreyNoise; rawfilejson/awesome-osint-arsenal:GreyNoise Visualizer | `free-web` |
| 87 | [**Harmari (Unified Listings Search)**](https://www.harmari.com/search/unified) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 88 | [**Hunter Search Engine**](https://hunter.how/) | Speciality Search Engines | `domain` | `url` | No (New) | `free-web` |
| 89 | [**Intelligence X**](https://intelx.io/tools) | Speciality Search Engines | `email, domain, domain (.onion)` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Intelligence X | `paid / commercial` |
| 90 | [**Internet Archive**](https://archive.org/) | Speciality Search Engines | `domain` | `url` | No (New) | `free-web` |
| 91 | [**Islegitsite**](https://www.islegitsite.com/) | Speciality Search Engines | `domain` | `url` | No (New) | `free-web` |
| 92 | [**MalwareBazaar**](https://bazaar.abuse.ch/browse/) | Speciality Search Engines | `ip` | `url` | rawfilejson/awesome-osint-arsenal:MalwareBazaar | `free-web` |
| 93 | [**Mamont**](https://www.mmnt.ru/) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 94 | [**Million Short**](https://millionshort.com) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 95 | [**Netlas.io**](https://app.netlas.io/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Netlas.io | `free-web` |
| 96 | [**ODIN**](https://search.odin.io/) | Speciality Search Engines | `domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:ODIN | `free-web` |
| 97 | [**OCCRP Aleph**](https://aleph.occrp.org/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Aleph (OCCRP) | `free-web` |
| 98 | [**ONYPHE**](https://search.onyphe.io/) | Speciality Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:ONYPHE | `free-web` |
| 99 | [**packet.guru**](https://packet.guru/) | Speciality Search Engines | `email, domain, ip` | `url` | No (New) | `free-web` |
| 100 | [**Shadowserver**](https://dashboard.shadowserver.org/) | Speciality Search Engines | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:Shadowserver Dashboard | `free-web` |
| 101 | [**Shodan**](https://www.shodan.io/) | Speciality Search Engines | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Shodan | `free-web` |
| 102 | [**Vulmon Recon**](https://recon.vulmon.com/) | Speciality Search Engines | `domain, ip, location, image` | `url` | No (New) | `free-web` |
| 103 | [**WIPO**](https://www3.wipo.int/branddb/en/) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 104 | [**Wpscan**](https://wpscan.com) | Speciality Search Engines | `ip` | `url` | rawfilejson/awesome-osint-arsenal:WPScan | `free-web` |
| 105 | [**YARAif**](https://yaraify.abuse.ch/scan/) | Speciality Search Engines | `ip, document` | `url` | rawfilejson/awesome-osint-arsenal:YARAify | `free-web` |
| 106 | [**Zanran**](https://zanran.com) | Speciality Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 107 | [**ZoomEye**](https://www.zoomeye.ai/) | Speciality Search Engines | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:ZoomEye | `free-web` |
| 108 | [**Ahmia**](https://ahmia.fi) | Dark Web Search Engines | `domain, domain (.onion)` | `url` | Core:Ahmia | `free-web` |
| 109 | [**Aleph Open Search**](https://open-search.aleph-networks.eu) | Dark Web Search Engines | `domain, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Aleph Open Search | `free-web` |
| 110 | [**Carrot2**](https://search.carrot2.org) | Visual Search and Clustering Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 111 | [**Zapmeta**](https://www.zapmeta.com) | Visual Search and Clustering Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 112 | [**SimilarSites**](https://www.similarsites.com) | Similar Sites Search | `domain` | `url` | No (New) | `free-web` |
| 113 | [**SitesLike**](https://www.siteslike.com) | Similar Sites Search | `domain` | `url` | No (New) | `free-web` |
| 114 | [**DocumentCloud**](https://www.documentcloud.org) | Document and Slides Search | `document` | `url` | osintshifu:DocumentCloud | `free-web` |
| 115 | [**Epstein Exposed**](https://epsteinexposed.com) | Document and Slides Search | `email, ip, name, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:Epstein Exposed | `free-web` |
| 116 | [**Free Full PDF**](https://www.freefullpdf.com) | Document and Slides Search | `document` | `url` | No (New) | `free-web` |
| 117 | [**Offshore Leak Database**](https://offshoreleaks.icij.org) | Document and Slides Search | `email, document` | `url` | rawfilejson/awesome-osint-arsenal:ICIJ Offshore Leaks | `free-web` |
| 118 | [**RECAP Archive**](https://www.courtlistener.com/recap/) | Document and Slides Search | `domain, name, document` | `url` | rawfilejson/awesome-osint-arsenal:RECAP Archive | `free-web` |
| 119 | [**Scribd**](https://www.scribd.com) | Document and Slides Search | `document` | `url` | rawfilejson/awesome-osint-arsenal:Scribd | `free-web` |
| 120 | [**SlideShare**](https://www.slideshare.net) | Document and Slides Search | `document` | `url` | rawfilejson/awesome-osint-arsenal:SlideShare | `free-web` |
| 121 | [**APT Groups and Operations**](https://docs.google.com/spreadsheets/u/0/d/1H9_xaxQHpWaa4O_Son4Gx0YOIzlcBWMsdvePFX68EKU/pubhtml?pli=1#) | Threat Actor Search | `ip, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:APT Groups and Operations | `free-web` |
| 122 | [**Bi.Zone**](https://gti.bi.zone/) | Threat Actor Search | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 123 | [**BreachHQ**](https://breach-hq.com/threat-actors) | Threat Actor Search | `email, ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 124 | [**Dark Web Informer**](https://darkwebinformer.com/threat-actor-database/) | Threat Actor Search | `domain, ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 125 | [**ETDA**](https://apt.etda.or.th/cgi-bin/listgroups.cgi) | Threat Actor Search | `ip, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:ETDA APT Groups | `free-web` |
| 126 | [**FortiGuard Labs**](https://www.fortiguard.com/threat-actor) | Threat Actor Search | `ip, wallet, domain (.onion)` | `url` | No (New) | `free-web` |
| 127 | [**KNOWLEDGENOW**](https://know.netenrich.com/content/track/threat-actor) | Threat Actor Search | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 128 | [**lazarusholic**](https://lazarus.day/actors/) | Threat Actor Search | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 129 | [**Malpedia**](https://malpedia.caad.fkie.fraunhofer.de/actors) | Threat Actor Search | `ip, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Malpedia | `free-web` |
| 130 | [**MISP Galaxy**](https://www.misp-galaxy.org/360net/) | Threat Actor Search | `ip, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:MISP Galaxy | `free-web` |
| 131 | [**OPENHUNTING.IO**](https://openhunting.io/threat-library) | Threat Actor Search | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 132 | [**SOCRadar LABS**](https://socradar.io/labs/threat-actor/) | Threat Actor Search | `ip, image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 133 | [**Thales**](https://cds.thalesgroup.com/en/cyberthreat/attacks-page) | Threat Actor Search | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 134 | [**Threat Actor Usernames Scrape**](https://github.com/spmedia/Threat-Actor-Usernames-Scrape) | Threat Actor Search | `username, ip, name, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 135 | [**Bitdefender Threat Map**](https://threatmap.bitdefender.com/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 136 | [**BunkerWeb Live Cyber Attack Threat Map**](https://threatmap.bunkerweb.io/) | Live Cyber Threat Maps | `domain, ip, location` | `url` | No (New) | `free-web` |
| 137 | [**Check Point Live Cyber Threat Map**](https://threatmap.checkpoint.com/) | Live Cyber Threat Maps | `ip, location` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 138 | [**Cisco Talos Intelligence**](https://talosintelligence.com/ebc_spam) | Live Cyber Threat Maps | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:Cisco Talos Intelligence | `free-web` |
| 139 | [**Fortiguard Labs**](https://fortiguard.fortinet.com/threat-map) | Live Cyber Threat Maps | `ip, location` | `url` | jivoi/awesome-osint:FortiGuard Labs | `free-web` |
| 140 | [**HCL Threat Map**](https://www.hcltech.com/hcl-threat-map) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 141 | [**IBM X-Force Exchange Current Malicious Activity**](https://exchange.xforce.ibmcloud.com/activity/map) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 142 | [**Imperva Live Threat Map**](https://www.imperva.com/cyber-threat-attack-map/) | Live Cyber Threat Maps | `ip, location` | `manual` | No (New) | `free-web` |
| 143 | [**Kaspersky Cyberthreat live Map**](https://cybermap.kaspersky.com/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 144 | [**LIONIC Cyber Threat Map**](https://www.lionic.com/monitoring/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 145 | [**NETSCOUT Cyber Threat Map**](https://horizon.netscout.com/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 146 | [**Radware Live Cyber Threat Map**](https://livethreatmap.radware.com/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 147 | [**Secure Gateway Live Cyber Threat Map**](https://securegateway.com/map/v5/) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 148 | [**Thale's Cyberthreat Map**](https://cds.thalesgroup.com/en/cyberthreat/hitmap) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 149 | [**ThreatsEye / Live Cyber Threat Map**](https://threatseye.io/threats-map) | Live Cyber Threat Maps | `ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 150 | [**World Monitor Tech**](https://tech.worldmonitor.app) | Live Cyber Threat Maps | `ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 151 | [**Zscaler Global Threat Map Dashboard**](https://threatlabz.zscaler.com/cloud-insights/threat-map-dashboard) | Live Cyber Threat Maps | `ip, location` | `url` | No (New) | `free-web` |
| 152 | [**eyedex**](https://www.eyedex.org/) | File Search | `document` | `url` | No (New) | `free-web` |
| 153 | [**de digger**](https://www.dedigger.com/) | File Search | `domain, document` | `url` | No (New) | `free-web` |
| 154 | [**Find Security Contacts**](https://findsecuritycontacts.com) | File Search | `email, domain, document` | `url` | No (New) | `free-web` |
| 155 | [**Meawfy**](https://meawfy.com/) | File Search | `domain, document` | `url` | No (New) | `free-web` |
| 156 | [**ODCrawler**](https://odcrawler.xyz/) | File Search | `domain, document` | `url` | No (New) | `free-web` |
| 157 | [**SearchFiles.de**](https://searchfiles.de/) | File Search | `document` | `url` | No (New) | `free-web` |
| 158 | [**BeanPaste**](https://beanpaste.fun/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 159 | [**bpaste**](https://bpa.st/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 160 | [**CentOS Pastebin Service**](https://paste.centos.org/) | Pastebins | `email, image` | `url` | No (New) | `free-web` |
| 161 | [**cl1p**](https://Cl1p.net) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 162 | [**commie**](https://commie.io/) | Pastebins | `email, ip` | `url` | No (New) | `free-web` |
| 163 | [**Context**](https://ctxt.io/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 164 | [**ControlC Pastebin**](https://Controlc.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 165 | [**Cutapaste**](https://cutapaste.net/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 166 | [**Defuse**](https://defuse.ca/pastebin.htm) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 167 | [**dpaste**](https://Dpaste.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 168 | [**Etusivu**](https://pastebin.fi/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 169 | [**GitHub gist**](https://gist.github.com) | Pastebins | `username, email` | `cli` | No (New) | `free-oss` |
| 170 | [**HashBin**](https://hashb.in/#Q===) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 171 | [**hastebin**](https://www.toptal.com/developers/hastebin/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 172 | [**ideone**](https://Ideone.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 173 | [**ivpaste**](https://Ivpaste.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 174 | [**jsbin**](https://Jsbin.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 175 | [**justpaste**](https://Justpaste.it) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 176 | [**Katbin**](https://katb.in) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 177 | [**Linkode(alpha)**](https://linkode.org/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 178 | [**Logpasta**](https://logpasta.com/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 179 | [**lesma.eu**](https://lesma.eu/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 180 | [**Nachricht**](https://nachricht.co/) | Pastebins | `username, email, ip` | `url` | No (New) | `free-web` |
| 181 | [**NoPaste**](https://nopaste.boris.sh/) | Pastebins | `email, domain` | `url` | No (New) | `free-web` |
| 182 | [**nopaste.net**](https://nopaste.net/) | Pastebins | `email, document` | `url` | No (New) | `free-web` |
| 183 | [**Notes**](https://notes.io/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 184 | [**nekobin**](https://nekobin.com/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 185 | [**New Paste**](https://paste1.com/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 186 | [**n0paste**](https://n0paste.eu/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 187 | [**paaster**](https://paaster.io/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 188 | [**Pastebin.cz**](https://www.pastebin.cz/en/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 189 | [**Paste.Cash**](https://www.paste.cash/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 190 | [**paste.centos**](https://paste.centos.org) | Pastebins | `email` | `url` | jivoi/awesome-osint:CentOS Pastebin Service | `free-web` |
| 191 | [**paste.debian**](https://Paste.debian.net) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 192 | [**paste.in.ua**](https://paste.in.ua/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 193 | [**paste.kde**](https://Paste.kde.org) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 194 | [**Paste.Monster**](https://paste.monster/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 195 | [**paste.ubuntu**](https://paste.ubuntu.com) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 196 | [**Paste.Quest**](https://pastequest.com/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 197 | [**Pastery**](https://www.pastery.net/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 198 | [**PasteSite.Net**](https://pastesite.net/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 199 | [**paste.sh**](https://paste.sh/) | Pastebins | `email, domain, other (transport)` | `url` | No (New) | `free-web` |
| 200 | [**PasteShr**](https://www.pasteshr.com/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 201 | [**Rentry**](https://rentry.co/) | Pastebins | `email, domain` | `url` | No (New) | `free-web` |
| 202 | [**SafeNote**](https://safenote.co/) | Pastebins | `email, domain, document` | `url` | No (New) | `free-web` |
| 203 | [**scrt.link**](https://scrt.link/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 204 | [**snippet.host**](https://snippet.host/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 205 | [**Spacebin**](https://spaceb.in/) | Pastebins | `email, other (transport)` | `url` | No (New) | `free-web` |
| 206 | [**TutPaste**](https://tutpaste.com/) | Pastebins | `email` | `manual` | No (New) | `free-web` |
| 207 | [**vaultbin**](https://vaultb.in/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 208 | [**Verybin**](https://www.verybin.com/) | Pastebins | `email, ip, location` | `url` | No (New) | `free-web` |
| 209 | [**Write.as**](https://write.as/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 210 | [**ZBin**](https://zbin.dev/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 211 | [**ZeroBin**](https://sebsauvage.net/paste/) | Pastebins | `email` | `url` | No (New) | `free-web` |
| 212 | [**AnalyzeID**](https://analyzeid.com/) | Code Search | `domain, name` | `url` | No (New) | `free-web` |
| 213 | [**Code Finder**](https://codefinder.dev/) | Code Search | `username` | `url` | No (New) | `free-web` |
| 214 | [**GitHub Code Search**](https://github.com/search?type=code) | Code Search | `username` | `cli` | No (New) | `free-oss` |
| 215 | [**grep.app**](https://grep.app/) | Code Search | `username` | `url` | Bellingcat:Grep.app | `free-web` |
| 216 | [**NerdyData**](https://nerdydata.com) | Code Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:NerdyData | `free-web` |
| 217 | [**PublicWWW**](https://publicwww.com/) | Code Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:PublicWWW | `free-web` |
| 218 | [**SearchCode**](https://searchcode.com) | Code Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:searchcode | `free-web` |
| 219 | [**Sourcebot**](https://www.sourcebot.dev/) | Code Search | `domain, image` | `url` | No (New) | `free-web` |
| 220 | [**SourceGraph**](https://sourcegraph.com/search) | Code Search | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:SourceGraph | `free-web` |
| 221 | [**Bluesky**](https://bsky.app) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 222 | [**Draugiem (Latvia)**](https://www.draugiem.lv) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 223 | [**Facebook**](https://www.facebook.com) | Major Social Networks | `username, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Facebook | `free-web` |
| 224 | [**Instagram**](https://www.instagram.com) | Major Social Networks | `username, ip` | `url` | rawfilejson/awesome-osint-arsenal:Instagram | `free-web` |
| 225 | [**Linkedin**](https://www.linkedin.com) | Major Social Networks | `username, ip` | `url` | rawfilejson/awesome-osint-arsenal:LinkedIn; rawfilejson/awesome-osint-arsenal:LinkedIn (Georgia) | `free-web` |
| 226 | [**Mixi (Japan)**](https://mixi.jp) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 227 | [**Odnoklassniki (Russia)**](https://ok.ru) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 228 | [**Pinterest**](https://www.pinterest.com) | Major Social Networks | `username, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Pinterest | `free-web` |
| 229 | [**Qzone (China)**](https://qzone.qq.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 230 | [**Reddit**](https://www.reddit.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 231 | [**Threads**](https://www.threads.net) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 232 | [**Tinder**](https://www.gotinder.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 233 | [**Tumblr**](https://www.tumblr.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 234 | [**Twitter**](https://twitter.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 235 | [**Weibo (China)**](https://weibo.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 236 | [**VKontakte**](https://vk.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 237 | [**Xing**](https://www.xing.com) | Major Social Networks | `username, ip` | `url` | No (New) | `free-web` |
| 238 | [**Audiense**](https://www.audiense.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image, company` | `url` | No (New) | `free-web` |
| 239 | [**Brandwatch**](https://www.brandwatch.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:BrandWatch | `paid / commercial` |
| 240 | [**Buffer**](https://buffer.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 241 | [**Buzz sumo**](https://buzzsumo.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 242 | [**Epieos**](https://epieos.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, phone, image` | `url` | rawfilejson/awesome-osint-arsenal:Epieos | `free-web` |
| 243 | [**Geocreepy**](https://www.geocreepy.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, location, image` | `url` | rawfilejson/awesome-osint-arsenal:Geocreepy | `free-web` |
| 244 | [**Hootsuite**](https://hootsuite.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Hootsuite | `free-web` |
| 245 | [**IDCrawl**](https://www.idcrawl.com/) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, ip, image, name` | `url` | rawfilejson/awesome-osint-arsenal:IDCrawl | `free-web` |
| 246 | [**Klear**](https://klear.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 247 | [**Mail.Ru Social Network Search**](https://go.mail.ru/search_social) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, ip, image` | `url` | No (New) | `free-web` |
| 248 | [**MustBePresent**](https://mustbepresent.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 249 | [**Oblivion**](https://github.com/loseys/Oblivion) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `cli` | rawfilejson/awesome-osint-arsenal:Oblivion | `free-oss` |
| 250 | [**OpinionCrawl**](https://www.opinioncrawl.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 251 | [**OSINTNova**](https://app.osintnova.com/) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 252 | [**Predicta Search**](https://predictasearch.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, phone, image` | `url` | rawfilejson/awesome-osint-arsenal:Predicta Search | `free-web` |
| 253 | [**Rival IQ**](https://www.rivaliq.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 254 | [**Social Searcher**](https://www.social-searcher.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | Bellingcat:Social Searcher | `free-web` |
| 255 | [**SocialBakers**](https://www.socialbakers.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 256 | [**SocialBlade**](https://socialblade.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:SocialBlade | `free-web` |
| 257 | [**Tagboard**](https://tagboard.com) | Real-Time Search, Social Media Search, and General Social Media Tools | `username, image` | `url` | No (New) | `free-web` |
| 258 | [**ExportData**](https://www.exportdata.io/) | Social Media Tools > Twitter | `username, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:ExportData | `free-web` |
| 259 | [**Foller.me**](https://foller.me) | Social Media Tools > Twitter | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Foller.me | `free-web` |
| 260 | [**MyTweetAlerts**](https://www.mytweetalerts.com/) | Social Media Tools > Twitter | `username, email, image` | `url` | No (New) | `free-web` |
| 261 | [**RiteTag**](https://ritetag.com) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 262 | [**Tagdef**](https://tagdef.com) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 263 | [**Trends24**](https://trends24.in) | Social Media Tools > Twitter | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Trends24 | `free-web` |
| 264 | [**TweetAPI Twitter ID Finder**](https://tweetapi.com/tools/twitter-id-finder) | Social Media Tools > Twitter | `username, image, name, document` | `url` | No (New) | `free-web` |
| 265 | [**TweetMap**](https://github.com/cga-harvard/Data_Science_Big_Data_Projects/tree/master/scripts/Geotweets) | Social Media Tools > Twitter | `username, location, image` | `cli` | No (New) | `free-oss` |
| 266 | [**TwexAPI Twitter Viewer**](https://twexapi.io/twitter-viewer) | Social Media Tools > Twitter | `username, image, document` | `url` | No (New) | `free-web` |
| 267 | [**Twitter Advanced Search**](https://twitter.com/search-advanced?lang=en) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 268 | [**Twitter Audit**](https://www.twitteraudit.com) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 269 | [**Twitter Chat Schedule**](https://tweetreports.com/twitter-chat-schedule) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 270 | [**Twitter Search**](https://search.twitter.com) | Social Media Tools > Twitter | `username, image` | `url` | No (New) | `free-web` |
| 271 | [**Xquik**](https://xquik.com) | Social Media Tools > Twitter | `username, image` | `url` | Core:Xquik | `free-web` |
| 272 | [**Facebook Friend List Scraper**](https://github.com/narkopolo/fb_friend_list_scraper) | Social Media Tools > Facebook | `username, image` | `cli` | No (New) | `free-oss` |
| 273 | [**Facebook GraphQL Scraper**](https://github.com/XD-MHLOO/facebook-gql-scraper) | Social Media Tools > Facebook | `username, image, document` | `cli` | No (New) | `free-oss` |
| 274 | [**Facebook Search**](https://search.fb.com/) | Social Media Tools > Facebook | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Facebook Search | `free-web` |
| 275 | [**Fanpage Karma**](https://www.fanpagekarma.com) | Social Media Tools > Facebook | `username, image` | `url` | No (New) | `free-web` |
| 276 | [**Fb-sleep-stats**](https://github.com/sqren/fb-sleep-stats) | Social Media Tools > Facebook | `username, image` | `cli` | No (New) | `free-oss` |
| 277 | [**Find my Facebook ID**](https://randomtools.io) | Social Media Tools > Facebook | `username, image, name` | `url` | No (New) | `free-web` |
| 278 | [**haveibeenzuckered**](https://haveibeenzuckered.com/) | Social Media Tools > Facebook | `username, email, phone, image` | `url` | rawfilejson/awesome-osint-arsenal:haveibeenzuckered | `free-web` |
| 279 | [**Lookup-ID.com**](https://lookup-id.com) | Social Media Tools > Facebook | `username, image, document` | `url` | No (New) | `free-web` |
| 280 | [**SearchIsBack**](https://searchisback.com) | Social Media Tools > Facebook | `username, image` | `url` | No (New) | `free-web` |
| 281 | [**Wolfram Alpha Facebook Report**](https://www.wolframalpha.com/input/?i=facebook+report) | Social Media Tools > Facebook | `username, ip, image` | `url` | No (New) | `free-web` |
| 282 | [**Dolphin Radar**](https://www.dolphinradar.com/web-viewer-for-instagram) | Social Media Tools > Instagram | `username, image, document` | `url` | No (New) | `free-web` |
| 283 | [**Iconosquare**](https://iconosquare.com) | Social Media Tools > Instagram | `username, image` | `url` | No (New) | `free-web` |
| 284 | [**IGDetective**](https://www.igdetective.com) | Social Media Tools > Instagram | `username, domain, image, document` | `manual` | No (New) | `free-web` |
| 285 | [**instagram_monitor**](https://github.com/misiektoja/instagram_monitor) | Social Media Tools > Instagram | `username, email, ip, image` | `cli` | osintshifu:Instagram Monitor | `free-oss` |
| 286 | [**InstagramPrivSniffer**](https://github.com/obitouka/InstagramPrivSniffer) | Social Media Tools > Instagram | `username, image` | `cli` | No (New) | `free-oss` |
| 287 | [**insto**](https://github.com/subzeroid/insto) | Social Media Tools > Instagram | `username, domain, ip, location` | `cli` | osintshifu:insto | `free-oss` |
| 288 | [**Osintgram**](https://github.com/Datalux/Osintgram) | Social Media Tools > Instagram | `username, image, name` | `cli` | osintshifu:Osintgram | `free-oss` |
| 289 | [**Osintgraph**](https://github.com/XD-MHLOO/Osintgraph) | Social Media Tools > Instagram | `username, ip, location, image` | `cli` | osintshifu:Osintgraph | `free-oss` |
| 290 | [**Toutatis**](https://github.com/megadose/toutatis) | Social Media Tools > Instagram | `username, phone, image` | `cli` | osintshifu:Toutatis | `free-oss` |
| 291 | [**GetTikVideo**](https://gettikvideo.com/tiktok-profile-picture-downloader) | Social Media Tools > TikTok | `username, image, document` | `url` | No (New) | `free-web` |
| 292 | [**TikTokStalker**](https://tiktok.einzzcookie.org) | Social Media Tools > TikTok | `username, image` | `url` | No (New) | `free-web` |
| 293 | [**Tikvoya**](https://tikvoya.com/) | Social Media Tools > TikTok | `username, image, document` | `manual` | No (New) | `free-web` |
| 294 | [**Pingroupie**](https://pingroupie.com) | Social Media Tools > Pinterest | `username, image` | `url` | No (New) | `free-web` |
| 295 | [**Pinterest Pin Stats**](https://chromewebstore.google.com/detail/pinterest-pin-stats-sort/mcmkeopcpbfgjlakblglpcccpodbjkel) | Social Media Tools > Pinterest | `username, image` | `url` | No (New) | `free-web` |
| 296 | [**Arctic Shift**](https://github.com/ArthurHeitmann/arctic_shift) | Social Media Tools > Reddit | `username, domain, image` | `cli` | osintshifu:Arctic Shift | `free-oss` |
| 297 | [**Imgur**](https://imgur.com/search?q=) | Social Media Tools > Reddit | `username, domain, image` | `url` | rawfilejson/awesome-osint-arsenal:Imgur | `free-web` |
| 298 | [**Mostly Harmless**](https://kerrick.github.io/Mostly-Harmless/#features) | Social Media Tools > Reddit | `username, image` | `url` | No (New) | `free-web` |
| 299 | [**Pushshift API**](https://pushshift.io/) | Social Media Tools > Reddit | `username, image, document` | `url` | rawfilejson/awesome-osint-arsenal:Pushshift API | `free-web` |
| 300 | [**Pullpush**](https://pullpush.io/) | Social Media Tools > Reddit | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:PullPush | `free-web` |
| 301 | [**REDARCS**](https://the-eye.eu/redarcs/) | Social Media Tools > Reddit | `username, domain, image` | `url` | No (New) | `free-web` |
| 302 | [**Reddit Suite**](https://chrome.google.com/webstore/detail/reddit-enhancement-suite/kbmfpngjjgdllneeigpgjifpgocmfgmb) | Social Media Tools > Reddit | `username, image` | `url` | No (New) | `free-web` |
| 303 | [**Reddit User Analyser**](https://atomiks.github.io/reddit-user-analyser/) | Social Media Tools > Reddit | `username, image` | `url` | No (New) | `free-web` |
| 304 | [**RedditMetis**](https://redditmetis.com/) | Social Media Tools > Reddit | `username, image` | `url` | Bellingcat:RedditMetis | `free-web` |
| 305 | [**Subreddits**](https://subreddits.org) | Social Media Tools > Reddit | `username, image` | `url` | No (New) | `free-web` |
| 306 | [**Reddit Comment Search**](https://redditcommentsearch.com/) | Social Media Tools > Reddit | `username, image` | `url` | No (New) | `free-web` |
| 307 | [**Universal Scammer List**](https://universalscammerlist.com/) | Social Media Tools > Reddit | `username, domain, ip, image` | `manual` | No (New) | `free-web` |
| 308 | [**Reddit Comment Lookup**](https://randomtools.io/reddit-comment-search/) | Social Media Tools > Reddit | `username, image, name` | `url` | No (New) | `free-web` |
| 309 | [**Дезертир**](https://vk.com/app3046467) | Social Media Tools > VKontakte | `username, image` | `url` | rawfilejson/awesome-osint-arsenal::-: | `free-web` |
| 310 | [**Barkov.net**](https://vk.barkov.net) | Social Media Tools > VKontakte | `username, image` | `url` | No (New) | `free-web` |
| 311 | [**VK5**](https://vk5.city4me.com) | Social Media Tools > VKontakte | `username, image` | `url` | No (New) | `free-web` |
| 312 | [**VK Community Search**](https://vk.com/communities) | Social Media Tools > VKontakte | `username, image` | `url` | No (New) | `free-web` |
| 313 | [**VK People Search**](https://vk.com/people) | Social Media Tools > VKontakte | `username, image, name` | `url` | No (New) | `free-web` |
| 314 | [**VK.watch**](https://vk.watch/) | Social Media Tools > VKontakte | `username, image` | `url` | No (New) | `free-web` |
| 315 | [**2Chat**](https://2chat.co/tools/whatsapp-checker) | Social Media Tools > WhatsApp | `username, phone, image` | `url` | No (New) | `free-web` |
| 316 | [**Groupio**](https://en.groupio.app/) | Social Media Tools > WhatsApp | `username, phone, image` | `url` | No (New) | `free-web` |
| 317 | [**Whatsapp CheckLeaked**](https://whatsapp.checkleaked.cc/) | Social Media Tools > WhatsApp | `username, email, phone, image` | `url` | No (New) | `free-web` |
| 318 | [**Tumblr Search**](https://www.tumblr.com/search) | Social Media Tools > Tumblr | `username, image` | `url` | No (New) | `free-web` |
| 319 | [**the-endorser**](https://github.com/eth0izzle/the-endorser) | Social Media Tools > LinkedIn | `username, ip, image, name` | `cli` | rawfilejson/awesome-osint-arsenal:the-endorser | `free-oss` |
| 320 | [**LinkedInDumper**](https://github.com/l4rm4nd/LinkedInDumper) | Social Media Tools > LinkedIn | `username, image, company` | `cli` | osintshifu:LinkedInDumper | `free-oss` |
| 321 | [**CCTV**](https://github.com/IvanGlinkin/CCTV) | Social Media Tools > Telegram | `username, location, image, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 322 | [**GroupDa**](https://groupda.com/telegram/group/search) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 323 | [**Maltego Telegram**](https://github.com/vognik/maltego-telegram) | Social Media Tools > Telegram | `username, image` | `cli` | osintshifu:Maltego Telegram | `free-oss` |
| 324 | [**Telegram Finder**](https://www.telegram-finder.io/) | Social Media Tools > Telegram | `username, email, phone, domain` | `url` | No (New) | `free-web` |
| 325 | [**Telerecon**](https://github.com/sockysec/Telerecon) | Social Media Tools > Telegram | `username, image` | `cli` | osintshifu:Telerecon | `free-oss` |
| 326 | [**TgramSearch**](https://tgramsearch.com/) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 327 | [**Telegram Channel Joiner**](https://github.com/spmedia/Telegram-Channel-Joiner) | Social Media Tools > Telegram | `username, image` | `cli` | No (New) | `free-oss` |
| 328 | [**Telepahty**](https://github.com/proseltd/Telepathy-Community) | Social Media Tools > Telegram | `username, domain, ip, image` | `cli` | No (New) | `free-oss` |
| 329 | [**Teleteg**](https://teleteg.com/) | Social Media Tools > Telegram | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Teleteg | `free-web` |
| 330 | [**Telegago**](https://cse.google.com/cse?q=+&cx=006368593537057042503:efxu7xprihg#gsc.tab=0&gsc.q=%20&gsc.page=1) | Social Media Tools > Telegram | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:Telegago | `free-web` |
| 331 | [**Telegram-Archive**](https://github.com/GeiserX/Telegram-Archive) | Social Media Tools > Telegram | `username, domain, image` | `cli` | osintshifu:Telegram Archive | `free-oss` |
| 332 | [**Telegram Nearby Map**](https://github.com/tejado/telegram-nearby-map) | Social Media Tools > Telegram | `username, domain, location, image` | `cli` | rawfilejson/awesome-osint-arsenal:Telegram Nearby Map | `free-oss` |
| 333 | [**Telegram channels scraper TeleGraphite**](https://github.com/hamodywe/telegram-scraper-TeleGraphite) | Social Media Tools > Telegram | `username, ip, image` | `cli` | osintshifu:TeleGraphite | `free-oss` |
| 334 | [**TeleSearch**](https://telesearch.me/) | Social Media Tools > Telegram | `username, image` | `manual` | No (New) | `free-web` |
| 335 | [**TeleTracker**](https://github.com/tsale/TeleTracker) | Social Media Tools > Telegram | `username, image` | `cli` | osintshifu:TeleTracker | `free-oss` |
| 336 | [**tg-chat-dump**](https://github.com/renkagod/tg-chat-dump) | Social Media Tools > Telegram | `username, domain, ip, image` | `cli` | No (New) | `free-oss` |
| 337 | [**TGScope**](https://tgscope.io/) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 338 | [**TGScope Channel Creation Date**](https://tgscope.io/tools/telegram-channel-creation-date) | Social Media Tools > Telegram | `username, domain, image, name` | `url` | No (New) | `free-web` |
| 339 | [**TGStat**](https://tgstat.com/) | Social Media Tools > Telegram | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:TGStat | `free-web` |
| 340 | [**Tme-s**](https://github.com/axmaier/tme-s) | Social Media Tools > Telegram | `username, phone, domain, image` | `cli` | No (New) | `free-oss` |
| 341 | [**TOsint**](https://github.com/drego85/tosint) | Social Media Tools > Telegram | `username, image` | `cli` | osintshifu:Tosint | `free-oss` |
| 342 | [**AgentFNS_Bot**](https://t.me/AgentFNS_bot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 343 | [**AVinfoBot**](https://t.me/AVskp_Bot) | Social Media Tools > Telegram | `username, phone, image, other (transport)` | `url` | No (New) | `free-web` |
| 344 | [**AvtoNomer**](https://t.me/avtonomerbot) | Social Media Tools > Telegram | `username, image, other (transport)` | `url` | No (New) | `free-web` |
| 345 | [**avtogram_bot**](https://telegram.me/ABTOGRAMBOT) | Social Media Tools > Telegram | `username, ip, image, other (transport)` | `url` | No (New) | `free-web` |
| 346 | [**avtocodbot**](https://t.me/avtocodbot) | Social Media Tools > Telegram | `username, image, other (transport)` | `url` | No (New) | `free-web` |
| 347 | [**bmi_np_bot**](https://t.me/MNProbot) | Social Media Tools > Telegram | `username, phone, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 348 | [**ChatSearchRobot**](https://t.me/ChatSearchRobot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 349 | [**ClerkBot**](https://t.me/clerksecretbot) | Social Media Tools > Telegram | `username, phone, image, name` | `url` | No (New) | `free-web` |
| 350 | [**creationdatebot**](https://t.me/creationdatebot) | Social Media Tools > Telegram | `username, image` | `url` | rawfilejson/awesome-osint-arsenal:@CreationDateBot | `free-web` |
| 351 | [**CryptoBot**](https://t.me/CryptoBot) | Social Media Tools > Telegram | `username, image, wallet` | `url` | No (New) | `free-web` |
| 352 | [**datXpert**](https://telegram.me/datxpertbot) | Social Media Tools > Telegram | `username, email, image` | `url` | No (New) | `free-web` |
| 353 | [**Detectiva**](https://detectiva.link/rezervBot) | Social Media Tools > Telegram | `username, email, phone, image` | `url` | No (New) | `free-web` |
| 354 | [**Discord Sensor**](https://telegram.me/discordsensorbot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 355 | [**dCallsBot**](https://t.me/dCallsBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 356 | [**EasyVIN**](https://t.me/EasyVINbot) | Social Media Tools > Telegram | `username, image, other (transport)` | `url` | No (New) | `free-web` |
| 357 | [**egrul_bot**](https://t.me/egrul_bot) | Social Media Tools > Telegram | `username, image` | `manual` | No (New) | `free-web` |
| 358 | [**EyeTON**](https://telegram.me/istoneyebot) | Social Media Tools > Telegram | `username, image, wallet, document` | `url` | No (New) | `free-web` |
| 359 | [**FindStickerCreator**](https://t.me/SPOwnerBot) | Social Media Tools > Telegram | `username, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 360 | [**Фари**](https://telegram.me/faribybot) | Social Media Tools > Telegram | `username, image, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal::-: | `free-web` |
| 361 | [**GeoMacFinder**](https://t.me/geomacbot) | Social Media Tools > Telegram | `username, location, image` | `url` | No (New) | `free-web` |
| 362 | [**getChatList**](https://telegram.me/getchatlistbot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 363 | [**Getairplane**](https://telegram.me/getairplane_bot) | Social Media Tools > Telegram | `username, phone, image, other (transport)` | `url` | No (New) | `free-web` |
| 364 | [**GetSendGifts**](https://telegram.me/GetSendGiftsProBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 365 | [**HimeraSearch**](https://t.me/HimeraNeGBL8Pro1dp_Search_bot) | Social Media Tools > Telegram | `username, email, phone, image` | `url` | No (New) | `free-web` |
| 366 | [**Insight**](https://t.me/ibhld_bot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 367 | [**InstaAnonym**](https://t.me/instaanonymbot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 368 | [**InstaBot**](https://telegram.me/InstaBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 369 | [**ITP Infotrack**](https://infotrackpeople.org/) | Social Media Tools > Telegram | `username, image, name, other (transport)` | `url` | No (New) | `free-web` |
| 370 | [**Leak OSINT**](https://telegram.me/Leak_SSINTbot) | Social Media Tools > Telegram | `username, email, phone, image` | `url` | rawfilejson/awesome-osint-arsenal:Leak OSINT | `free-web` |
| 371 | [**Maigret OSINT bot**](https://t.me/osint_maigret_bot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 372 | [**mnp_bot**](https://t.me/mnp_bot) | Social Media Tools > Telegram | `username, phone, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 373 | [**MotherSearchBot**](https://t.me/MotherSearchBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 374 | [**NEUROAUTOSEARCH**](https://t.me/noblackAuto_bot) | Social Media Tools > Telegram | `username, ip, image` | `url` | No (New) | `free-web` |
| 375 | [**OkSearch**](https://telegram.me/OkSearchBot) | Social Media Tools > Telegram | `username, image` | `manual` | No (New) | `free-web` |
| 376 | [**OpenDataUABot**](https://t.me/OpenDataUABot) | Social Media Tools > Telegram | `username, image` | `manual` | No (New) | `free-web` |
| 377 | [**OPENLOAD Bot**](https://t.me/OPENLOADTOPBOT) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 378 | [**Osintkit**](https://t.me/osintkit_check_bot) | Social Media Tools > Telegram | `username, email, phone, ip` | `url` | No (New) | `free-web` |
| 379 | [**PasswordSearch**](https://telegram.me/PasswordSearchBot) | Social Media Tools > Telegram | `username, email, image` | `url` | No (New) | `free-web` |
| 380 | [**PimEyes**](https://telegram.me/pimeyesbot) | Social Media Tools > Telegram | `username, ip, image` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:PimEyes | `paid / commercial` |
| 381 | [**RegDateBot**](https://t.me/regdate_clone_bot) | Social Media Tools > Telegram | `username, image` | `manual` | No (New) | `free-web` |
| 382 | [**SangMata (beta)**](https://t.me/SangMata_beta_bot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 383 | [**SangMataInfo_bot**](https://t.me/SangMataInfo_bot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 384 | [**SaveYoutubeBot**](https://t.me/SaveYoutubeBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 385 | [**Search_firm_bot**](https://t.me/Search_firm_bot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 386 | [**Searchforchats**](https://telegram.me/searchforchatsbot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 387 | [**Sherlock**](https://t.me/Getcontact123qwerty_bot?start=_ref_jGW8Sa_iEmG9V) | Social Media Tools > Telegram | `username, email, phone, image` | `url` | Core:Sherlock | `free-web` |
| 388 | [**ShtrafKZBot**](https://t.me/ShtrafKZBot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 389 | [**SMS Activate**](https://t.me/PrivatePhoneBot) | Social Media Tools > Telegram | `username, phone, image` | `url` | No (New) | `free-web` |
| 390 | [**SpyGGbot**](https://telegram.me/SpyGGbot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 391 | [**Surftg_bot**](https://t.me/surftg_bot) | Social Media Tools > Telegram | `username, image` | `url` | No (New) | `free-web` |
| 392 | [**TuriBot**](https://t.me/TuriBot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 393 | [**Unamer**](https://telegram.me/unamer_bot) | Social Media Tools > Telegram | `username, ip, image, name` | `url` | No (New) | `free-web` |
| 394 | [**username_to_id_bot**](https://t.me/username_to_id_bot) | Social Media Tools > Telegram | `username, image, name` | `manual` | No (New) | `free-web` |
| 395 | [**UsInfoBot**](https://t.me/usinfobot) | Social Media Tools > Telegram | `username, image, name` | `url` | No (New) | `free-web` |
| 396 | [**WhoisDomBot**](https://t.me/WhoisDomBot) | Social Media Tools > Telegram | `username, domain, ip, image` | `url` | No (New) | `free-web` |
| 397 | [**OSINT-Steam**](https://osint-steam.vercel.app/en) | Social Media Tools > Steam | `username, location, image, document` | `url` | No (New) | `free-web` |
| 398 | [**Steam-OSINT**](https://github.com/matiash26/steam-osint) | Social Media Tools > Steam | `username, ip, image` | `cli` | osintshifu:steam-osint | `free-oss` |
| 399 | [**GHNames**](https://ghnames.com/) | Social Media Tools > GitHub | `username, email, image, name` | `url` | No (New) | `free-web` |
| 400 | [**github_monitor**](https://github.com/misiektoja/github_monitor) | Social Media Tools > GitHub | `username, email, ip, image` | `cli` | osintshifu:GitHub Monitor | `free-oss` |
| 401 | [**GithubRecon**](https://kriztalz.sh/github-recon/) | Social Media Tools > GitHub | `username, email, image, name` | `url` | No (New) | `free-web` |
| 402 | [**GitLeak**](https://gitleak.io) | Social Media Tools > GitHub | `username, email, location, image` | `url` | No (New) | `free-web` |
| 403 | [**Related Repos**](https://relatedrepos.com/) | Social Media Tools > GitHub | `username, image` | `url` | No (New) | `free-web` |
| 404 | [**Shotstars**](https://github.com/snooppr/shotstars) | Social Media Tools > GitHub | `username, image` | `cli` | osintshifu:Shotstars | `free-oss` |
| 405 | [**Notey**](https://www.notey.com) | Blog Search | `query / any` | `url` | No (New) | `free-web` |
| 406 | [**Twingly**](https://www.twingly.com) | Blog Search | `query / any` | `url` | No (New) | `free-web` |
| 407 | [**4chan Search**](https://4chansearch.com/) | Forums and Discussion Boards Search | `query / any` | `url` | No (New) | `free-web` |
| 408 | [**Boardreader**](https://boardreader.com) | Forums and Discussion Boards Search | `query / any` | `url` | No (New) | `free-web` |
| 409 | [**Facebook Groups**](https://www.facebook.com) | Forums and Discussion Boards Search | `username, image` | `url` | No (New) | `free-web` |
| 410 | [**Google Groups**](https://groups.google.com) | Forums and Discussion Boards Search | `query / any` | `url` | No (New) | `free-web` |
| 411 | [**Linkedin Groups**](https://www.linkedin.com) | Forums and Discussion Boards Search | `username` | `url` | rawfilejson/awesome-osint-arsenal:LinkedIn (Georgia) | `free-web` |
| 412 | [**Ning**](https://www.ning.com) | Forums and Discussion Boards Search | `query / any` | `url` | No (New) | `free-web` |
| 413 | [**Yahoo Groups**](https://groups.yahoo.com) | Forums and Discussion Boards Search | `query / any` | `url` | No (New) | `free-web` |
| 414 | [**Blackbird**](https://github.com/p1ngul1n0/blackbird) | Username Check | `username, domain, name` | `cli` | Core:Blackbird | `free-oss` |
| 415 | [**Cupidcr4wl**](https://github.com/OSINTI4L/cupidcr4wl) | Username Check | `username, phone, name` | `cli` | No (New) | `free-oss` |
| 416 | [**Digital Footprint Check**](https://www.digitalfootprintcheck.com/free-checker.html) | Username Check | `username, name` | `url` | rawfilejson/awesome-osint-arsenal:Digital Footprint Check | `free-web` |
| 417 | [**Helix**](https://github.com/thalha-a9/helix) | Username Check | `username, name` | `cli` | No (New) | `free-oss` |
| 418 | [**IDCrawl**](https://www.idcrawl.com/username) | Username Check | `username, ip, name` | `url` | rawfilejson/awesome-osint-arsenal:IDCrawl | `free-web` |
| 419 | [**Maigret**](https://github.com/soxoj/maigret) | Username Check | `username, name` | `cli` | Core:Maigret; osintshifu:Maigret | `free-oss` |
| 420 | [**Name Chk**](https://www.namechk.com) | Username Check | `username, domain, image, name` | `url` | Core:Namechk | `free-web` |
| 421 | [**Name Checkup**](https://namecheckup.com) | Username Check | `username, domain, image, name` | `url` | rawfilejson/awesome-osint-arsenal:Name Checkup | `free-web` |
| 422 | [**NexFil**](https://github.com/thewhiteh4t/nexfil) | Username Check | `username, ip, name` | `cli` | Core:NExfil | `free-oss` |
| 423 | [**Seekr**](https://github.com/seekr-osint/seekr) | Username Check | `username, domain, image, name` | `cli` | osintshifu:Seekr | `free-oss` |
| 424 | [**Sherlock**](https://github.com/sherlock-project/sherlock) | Username Check | `username, domain, name` | `cli` | Core:Sherlock; osintshifu:Sherlock | `free-oss` |
| 425 | [**SherlockEye**](https://sherlockeye.io/) | Username Check | `username, domain, name, document` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 426 | [**Trace**](https://trace.manus.space) | Username Check | `username, email, phone, name` | `url` | rawfilejson/awesome-osint-arsenal:Trace | `free-web` |
| 427 | [**TraceFind**](https://tracefind.info) | Username Check | `username, name` | `url` | No (New) | `free-web` |
| 428 | [**Snoop**](https://github.com/snooppr/snoop/blob/master/README.en.md) | Username Check | `username, domain, name` | `cli` | Core:Snoop | `free-oss` |
| 429 | [**Social Analyzer**](https://github.com/qeeqbox/social-analyzer) | Username Check | `username, domain, image, name` | `cli` | Core:Social Analyzer; osintshifu:Social Analyzer | `free-oss` |
| 430 | [**Threat Actor Username Search**](https://threatactorusernames.com) | Username Check | `username, ip, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 431 | [**user-scanner**](https://github.com/kaifcodec/user-scanner.git) | Username Check | `username, name, domain (.onion)` | `cli` | osintshifu:user-scanner | `free-oss` |
| 432 | [**User Search**](https://www.usersearch.org) | Username Check | `username, email, phone, ip` | `url` | rawfilejson/awesome-osint-arsenal:Usersearch.org | `free-web` |
| 433 | [**User Searcher**](https://www.user-searcher.com) | Username Check | `username, domain, name` | `url` | rawfilejson/awesome-osint-arsenal:User-Searcher | `free-web` |
| 434 | [**WhatsMyName**](https://whatsmyname.app/) | Username Check | `username, name` | `url` | Bellingcat:WhatsMyName | `free-web` |
| 435 | [**192 (UK)**](https://www.192.com) | People Investigations | `location, name, company` | `url` | No (New) | `free-web` |
| 436 | [**411 (US)**](https://www.411.com) | People Investigations | `phone, location, name, company` | `url` | No (New) | `free-web` |
| 437 | [**Ancestry**](https://www.ancestry.com) | People Investigations | `name` | `manual` | No (New) | `freemium / free-tier` |
| 438 | [**Apollo.io**](https://www.apollo.io/) | People Investigations | `email, phone, name` | `url` | rawfilejson/awesome-osint-arsenal:Apollo.io | `free-web` |
| 439 | [**BeenVerified**](https://www.backgroundchecks.com/solutions/beenverified) | People Investigations | `name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:BeenVerified | `paid / commercial` |
| 440 | [**Black Book Online**](https://www.blackbookonline.info) | People Investigations | `name` | `url` | rawfilejson/awesome-osint-arsenal:Black Book Online | `free-web` |
| 441 | [**BuscaPaginasBlancas**](https://github.com/GeiserX/BuscaPaginasBlancas) | People Investigations | `name` | `cli` | No (New) | `free-oss` |
| 442 | [**California Justice Watch**](https://cajusticewatch.com) | People Investigations | `domain, name, document` | `mcp_agent` | No (New) | `free-web` |
| 443 | [**Canada411**](https://www.canada411.ca) | People Investigations | `phone, name, company` | `url` | No (New) | `free-web` |
| 444 | [**Classmates**](https://www.classmates.com) | People Investigations | `name, document` | `url` | No (New) | `free-web` |
| 445 | [**ContactOut**](https://contactout.com/) | People Investigations | `email, phone, name` | `url` | rawfilejson/awesome-osint-arsenal:ContactOut | `free-web` |
| 446 | [**CrunchBase**](https://www.crunchbase.com) | People Investigations | `name, company` | `url` | rawfilejson/awesome-osint-arsenal:Crunchbase | `free-web` |
| 447 | [**FaceCheck.ID**](https://facecheck.id) | People Investigations | `image, name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:FaceCheck.ID | `paid / commercial` |
| 448 | [**Family Search**](https://familysearch.org) | People Investigations | `name` | `manual` | No (New) | `free-web` |
| 449 | [**FamilyTreeNow**](https://familytreenow.com) | People Investigations | `email, phone, location, name` | `manual` | rawfilejson/awesome-osint-arsenal:FamilyTreeNow | `free-web` |
| 450 | [**FinalNotes Obituary Research Guide**](https://www.finalnotes.page/obituary-research-guide/) | People Investigations | `name, other (transport)` | `manual` | No (New) | `free-web` |
| 451 | [**Federal Bureau of Prisons - Inmate Locator (US)**](https://www.bop.gov/inmateloc) | People Investigations | `name, domain (.onion)` | `url` | No (New) | `free-web` |
| 452 | [**Fold3 (US Military Records)**](https://www.fold3.com) | People Investigations | `name` | `manual` | No (New) | `freemium / free-tier` |
| 453 | [**Genealogy Bank**](https://www.genealogybank.com) | People Investigations | `name` | `manual` | No (New) | `freemium / free-tier` |
| 454 | [**Genealogy Links**](https://www.genealogylinks.net) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 455 | [**InfoTracer**](https://infotracer.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 456 | [**Judyrecords**](https://www.judyrecords.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 457 | [**Kompass**](https://www.kompass.com) | People Investigations | `name, company` | `url` | No (New) | `free-web` |
| 458 | [**LERS Portal Directory (Ministry of Cyber Affairs)**](https://ministryofcyberaffairs.com/lers) | People Investigations | `username, phone, ip, name` | `url` | No (New) | `free-web` |
| 459 | [**Mugshots**](https://mugshots.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 460 | [**Offendersearch**](https://offendersearch.app) | People Investigations | `name, company` | `mcp_agent` | No (New) | `free-web` |
| 461 | [**OpenSanctions**](https://www.opensanctions.org/search/) | People Investigations | `name, company` | `url` | Bellingcat:OpenSanctions | `free-web` |
| 462 | [**PeekYou**](https://peekyou.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 463 | [**recap-cli**](https://github.com/NPCmillionaire/recap-cli) | People Investigations | `domain, name, wallet, document` | `cli` | No (New) | `free-oss` |
| 464 | [**Reunion**](https://reunion.com) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 465 | [**Socialcatfish**](https://socialcatfish.com/) | People Investigations | `username, name` | `url` | No (New) | `free-web` |
| 466 | [**SearchBug**](https://www.searchbug.com) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 467 | [**Spokeo**](https://www.spokeo.com) | People Investigations | `name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Spokeo | `paid / commercial` |
| 468 | [**Surfface**](https://surfface.com) | People Investigations | `username, image, name, document` | `url` | No (New) | `free-web` |
| 469 | [**The National Archives (UK)**](https://www.nationalarchives.gov.uk) | People Investigations | `domain, name` | `url` | No (New) | `free-web` |
| 470 | [**UniCourt**](https://unicourt.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 471 | [**UK Phone Book**](https://www.ukphonebook.com/) | People Investigations | `phone, name` | `url` | No (New) | `free-web` |
| 472 | [**VerifiedHer**](https://verifiedher.com) | People Investigations | `name, company, document` | `url` | No (New) | `free-web` |
| 473 | [**VineLink**](https://www.vinelink.com/#state-selection) | People Investigations | `name, other (transport)` | `url` | No (New) | `free-web` |
| 474 | [**Voter Records**](https://voterrecords.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 475 | [**White Pages (US)**](https://www.whitepages.com) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 476 | [**ZabaSearch**](https://www.zabasearch.com/) | People Investigations | `name` | `url` | No (New) | `free-web` |
| 477 | [**Blackbird**](https://github.com/p1ngul1n0/blackbird) | Email Search / Email Check | `email` | `cli` | Core:Blackbird | `free-oss` |
| 478 | [**Blacklist Checker**](https://blacklistchecker.com/) | Email Search / Email Check | `email, domain (.onion)` | `url` | No (New) | `free-web` |
| 479 | [**DeHashed**](https://dehashed.com/) | Email Search / Email Check | `email` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:DeHashed | `paid / commercial` |
| 480 | [**Email Address Validator**](https://www.email-validator.net) | Email Search / Email Check | `email, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 481 | [**Email Extractor**](https://99tools.net/email-extractor/) | Email Search / Email Check | `email, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 482 | [**Email Format**](https://email-format.com) | Email Search / Email Check | `email, domain, location` | `url` | No (New) | `free-web` |
| 483 | [**Email Permutator**](https://www.polished.app/email-permutator/) | Email Search / Email Check | `email, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 484 | [**EmailHippo**](https://tools.verifyemailaddress.io) | Email Search / Email Check | `email, location` | `url` | No (New) | `free-web` |
| 485 | [**EmailRep**](https://emailrep.io) | Email Search / Email Check | `email, location` | `url` | rawfilejson/awesome-osint-arsenal:EmailRep | `free-web` |
| 486 | [**Epieos Tools**](https://tools.epieos.com) | Email Search / Email Check | `email` | `url` | rawfilejson/awesome-osint-arsenal:Epieos Tools | `free-web` |
| 487 | [**FindWorkEmails**](https://findworkemails.com/tools/mx-spf-checker) | Email Search / Email Check | `email, domain, company` | `url` | No (New) | `free-web` |
| 488 | [**Ghunt**](https://github.com/mxrch/GHunt) | Email Search / Email Check | `email, document` | `cli` | Core:GHunt; osintshifu:GHunt | `free-oss` |
| 489 | [**Gitrecon**](https://github.com/atiilla/gitrecon) | Email Search / Email Check | `username, email, location, name` | `cli` | Core:Gitrecon; osintshifu:GitRecon | `free-oss` |
| 490 | [**h8mail**](https://github.com/khast3x/h8mail) | Email Search / Email Check | `email, ip` | `cli` | Core:h8mail; osintshifu:h8mail | `free-oss` |
| 491 | [**Have I Been Pwned**](https://haveibeenpwned.com) | Email Search / Email Check | `email, location` | `url` | Bellingcat:Have I Been Pwned | `free-web` |
| 492 | [**Holehe**](https://github.com/megadose/holehe) | Email Search / Email Check | `username, email` | `cli` | Core:Holehe; osintshifu:Holehe | `free-oss` |
| 493 | [**Hunter**](https://hunter.io) | Email Search / Email Check | `email, location, name, company` | `url` | rawfilejson/awesome-osint-arsenal:Hunter.io | `free-web` |
| 494 | [**InfoStealers**](https://infostealers.info/en/info) | Email Search / Email Check | `email, document` | `url` | No (New) | `free-web` |
| 495 | [**IntelBase**](https://intelbase.is/) | Email Search / Email Check | `email, document` | `url` | No (New) | `free-web` |
| 496 | [**LeakCheck**](https://leakcheck.io/) | Email Search / Email Check | `username, email, domain, name` | `url` | rawfilejson/awesome-osint-arsenal:LeakCheck | `free-web` |
| 497 | [**LeakRadar**](https://leakradar.io/) | Email Search / Email Check | `email, domain` | `url` | No (New) | `free-web` |
| 498 | [**MailAccess**](https://github.com/KatrielMoses/MailAccess) | Email Search / Email Check | `email, ip, name` | `cli` | Core:MailAccess; osintshifu:MailAccess | `free-oss` |
| 499 | [**MailTester**](https://mailtester.com) | Email Search / Email Check | `email` | `url` | No (New) | `free-web` |
| 500 | [**Minerva OSINT**](https://minervaosint.com) | Email Search / Email Check | `email, domain` | `url` | No (New) | `free-web` |
| 501 | [**Multirbl**](https://multirbl.valli.org/dnsbl-lookup) | Email Search / Email Check | `email, domain, ip` | `url` | No (New) | `free-web` |
| 502 | [**mxtoolbox**](https://mxtoolbox.com/) | Email Search / Email Check | `email` | `url` | rawfilejson/awesome-osint-arsenal:MXToolbox | `free-web` |
| 503 | [**OpenLeads**](https://github.com/Samyrrrrrr990/openleads) | Email Search / Email Check | `username, email, location, name` | `cli` | No (New) | `free-oss` |
| 504 | [**OSINTEye**](https://github.com/atiilla/OsintEye) | Email Search / Email Check | `username, email, domain, image` | `cli` | No (New) | `free-oss` |
| 505 | [**Pipl**](https://pipl.com) | Email Search / Email Check | `email, name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Pipl | `paid / commercial` |
| 506 | [**Reacher**](https://reacher.email) | Email Search / Email Check | `email` | `url` | No (New) | `free-web` |
| 507 | [**SherlockEye**](https://sherlockeye.io/) | Email Search / Email Check | `email, location` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 508 | [**Snov.io**](https://snov.io/email-finder) | Email Search / Email Check | `email, domain, location` | `url` | rawfilejson/awesome-osint-arsenal:Snov.io | `free-web` |
| 509 | [**Spamhaus**](https://check.spamhaus.org/) | Email Search / Email Check | `email` | `url` | No (New) | `free-web` |
| 510 | [**SpoofCheck**](https://spoofchecker.online/) | Email Search / Email Check | `email, domain, name` | `url` | No (New) | `free-web` |
| 511 | [**ThatsThem**](https://thatsthem.com/reverse-email-lookup) | Email Search / Email Check | `email` | `url` | rawfilejson/awesome-osint-arsenal:ThatsThem | `free-web` |
| 512 | [**Toofr**](https://www.toofr.com) | Email Search / Email Check | `email, location` | `url` | No (New) | `free-web` |
| 513 | [**TraceFind**](https://tracefind.info) | Email Search / Email Check | `email` | `url` | jivoi/awesome-osint:TraceFind | `free-web` |
| 514 | [**user-scanner**](https://github.com/kaifcodec/user-scanner) | Email Search / Email Check | `email` | `cli` | osintshifu:user-scanner | `free-oss` |
| 515 | [**Verify Email**](https://verify-email.org) | Email Search / Email Check | `email` | `url` | No (New) | `free-web` |
| 516 | [**VoilaNorbert**](https://www.voilanorbert.com) | Email Search / Email Check | `email` | `url` | rawfilejson/awesome-osint-arsenal:Voila Norbert | `free-web` |
| 517 | [**EmobileTracker.com**](https://www.emobiletracker.com/) | Phone Number Research | `phone, location, name` | `url` | No (New) | `free-web` |
| 518 | [**FreeCarrierLookup**](https://freecarrierlookup.com/) | Phone Number Research | `email, phone, location, name` | `url` | No (New) | `free-web` |
| 519 | [**Infobel**](https://www.infobel.com/) | Phone Number Research | `phone` | `url` | No (New) | `free-web` |
| 520 | [**InMobPrefix**](https://github.com/hstsethi/in-mob-prefix) | Phone Number Research | `phone` | `cli` | No (New) | `free-oss` |
| 521 | [**Phone Validator**](https://www.phonevalidator.com/index.aspx) | Phone Number Research | `phone, domain (.onion)` | `url` | No (New) | `free-web` |
| 522 | [**PhoneInfoga**](https://github.com/sundowndev/PhoneInfoga) | Phone Number Research | `phone` | `cli` | Core:PhoneInfoga; osintshifu:PhoneInfoga | `free-oss` |
| 523 | [**Reverse Phone Lookup**](https://www.reversephonelookup.com/) | Phone Number Research | `phone` | `url` | No (New) | `free-web` |
| 524 | [**SearchPeopleFREE**](https://www.searchpeoplefree.com/phone-lookup) | Phone Number Research | `email, phone, location, name` | `url` | No (New) | `free-web` |
| 525 | [**Spy Dialer**](https://spydialer.com/) | Phone Number Research | `email, phone, name` | `url` | rawfilejson/awesome-osint-arsenal:SpyDialer | `free-web` |
| 526 | [**Sync.ME**](https://sync.me/) | Phone Number Research | `phone` | `url` | rawfilejson/awesome-osint-arsenal:Sync.me | `free-web` |
| 527 | [**TraceFind**](https://tracefind.info) | Phone Number Research | `email, phone` | `url` | jivoi/awesome-osint:TraceFind | `free-web` |
| 528 | [**Truecaller**](https://truecaller.com) | Phone Number Research | `phone` | `url` | rawfilejson/awesome-osint-arsenal:Truecaller | `free-web` |
| 529 | [**Twilio**](https://www.twilio.com/docs/lookup/v2-api) | Phone Number Research | `phone, location` | `url` | No (New) | `free-web` |
| 530 | [**USPhoneBook**](https://www.usphonebook.com/) | Phone Number Research | `phone, location` | `url` | No (New) | `free-web` |
| 531 | [**FaxVIN**](https://www.faxvin.com/) | Vehicle / Automobile Research | `ip, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:FAXVIN | `free-web` |
| 532 | [**EpicVIN**](https://epicvin.com/) | Vehicle / Automobile Research | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 533 | [**Academia**](https://academia.edu) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 534 | [**ExpertiseFinder**](https://www.expertisefinder.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 535 | [**ExpertPages**](https://expertpages.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 536 | [**Experts.com**](https://www.experts.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 537 | [**HARO**](https://www.helpareporter.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 538 | [**Idealist**](https://www.idealist.org) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 539 | [**Innocentive**](https://www.innocentive.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 540 | [**Library of Congress: Ask a Librarian**](https://www.loc.gov/rr/askalib) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 541 | [**Maven**](https://www.maven.co) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 542 | [**MuckRack**](https://muckrack.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 543 | [**National Speakers Association**](https://www.nsaspeaker.org) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 544 | [**Newswise**](https://www.newswise.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 545 | [**Patent Attorneys/Agent Search**](https://oedci.uspto.gov/OEDCI/) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 546 | [**PRNewswire**](https://prnmedia.prnewswire.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 547 | [**ResearcherID**](https://www.researcherid.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 548 | [**SheSource**](https://www.shesource.org) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 549 | [**Sources**](https://www.sources.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 550 | [**TRExpertWitness**](https://trexpertwitness.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 551 | [**Zintro**](https://www.zintro.com) | Expert Search | `name` | `url` | No (New) | `free-web` |
| 552 | [**AllStocksLinks**](https://www.allstocks.com/links) | Company Research | `company` | `url` | No (New) | `free-web` |
| 553 | [**Better Business Bureau**](https://www.bbb.org) | Company Research | `company` | `url` | No (New) | `free-web` |
| 554 | [**Bloomberg**](https://www.bloomberg.com/research/company/overview/overview.asp) | Company Research | `company` | `url` | No (New) | `free-web` |
| 555 | [**BrownBook**](https://www.brownbook.net/) | Company Research | `company` | `url` | No (New) | `free-web` |
| 556 | [**Bureau Van Dijk**](https://www.bvdinfo.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 557 | [**Business Source**](https://www.ebscohost.com/academic/business-source-complete) | Company Research | `company` | `url` | No (New) | `free-web` |
| 558 | [**Canadian Business Research**](https://www.canada.ca/en/services/business/research.html) | Company Research | `company` | `url` | No (New) | `free-web` |
| 559 | [**capitol-cli**](https://github.com/NPCmillionaire/capitol-cli) | Company Research | `company` | `cli` | No (New) | `free-oss` |
| 560 | [**Caselaw Access Project**](https://case.law/) | Company Research | `name, company` | `url` | No (New) | `free-web` |
| 561 | [**Company Registration Round the World**](https://www.commercial-register.sg.ch/home/worldwide.html) | Company Research | `company` | `url` | No (New) | `free-web` |
| 562 | [**Company Research Resources by Country Comparably**](https://www.comparably.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 563 | [**CompeteShark**](https://competeshark.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 564 | [**Corporate Information**](https://www.corporateinformation.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 565 | [**CorporationWiki**](https://www.corporationwiki.com/) | Company Research | `company` | `url` | No (New) | `free-web` |
| 566 | [**CrunchBase**](https://www.crunchbase.com) | Company Research | `company` | `url` | rawfilejson/awesome-osint-arsenal:Crunchbase | `free-web` |
| 567 | [**Data.com Connect**](https://connect.data.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 568 | [**EDGAR U.S. Securities and Exchange Commission Filings**](https://www.edgar-online.com) | Company Research | `ip, company` | `url` | No (New) | `free-web` |
| 569 | [**Europages**](https://www.europages.co.uk) | Company Research | `company` | `url` | No (New) | `free-web` |
| 570 | [**Ezilon**](https://www.ezilon.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 571 | [**Factiva**](https://global.factiva.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 572 | [**Forbes Global 2000**](https://www.forbes.com/global2000/) | Company Research | `company` | `url` | No (New) | `free-web` |
| 573 | [**Fylings**](https://www.fylings.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 574 | [**Glassdoor**](https://www.glassdoor.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 575 | [**globalEdge**](https://globaledge.msu.edu) | Company Research | `company` | `url` | No (New) | `free-web` |
| 576 | [**GoodFirms**](https://www.goodfirms.co/) | Company Research | `company` | `url` | No (New) | `free-web` |
| 577 | [**govint**](https://github.com/NPCmillionaire/govint) | Company Research | `name, company, other (transport)` | `cli` | No (New) | `free-oss` |
| 578 | [**GuideStar**](https://www.guidestar.org) | Company Research | `company` | `url` | No (New) | `free-web` |
| 579 | [**Hong Kong Corporate Search (86hc.com)**](https://www.86hc.com/en/) | Company Research | `name, company` | `manual` | No (New) | `free-web` |
| 580 | [**Hoovers**](https://www.hoovers.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 581 | [**Inc. 5000**](https://www.inc.com/inc5000) | Company Research | `company` | `url` | No (New) | `free-web` |
| 582 | [**Judyrecords**](https://www.judyrecords.com/) | Company Research | `name, company` | `url` | jivoi/awesome-osint:Judyrecords | `free-web` |
| 583 | [**Knowledge guide to international company registration**](https://www.icaew.com/en/library/subject-gateways/business-management/company-administration/knowledge-guide-international-company-registration) | Company Research | `company` | `url` | No (New) | `free-web` |
| 584 | [**Lacis**](https://c4seus.github.io/lacis/) | Company Research | `location, image, company` | `manual` | No (New) | `free-web` |
| 585 | [**Linkedin**](https://www.linkedin.com) | Company Research | `username, image, company, document` | `url` | rawfilejson/awesome-osint-arsenal:LinkedIn; rawfilejson/awesome-osint-arsenal:LinkedIn (Georgia) | `free-web` |
| 586 | [**Mergent Intellect**](https://www.mergentintellect.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 587 | [**Mergent Online**](https://www.mergentonline.com/login.php) | Company Research | `company` | `url` | No (New) | `free-web` |
| 588 | [**National Company Registers**](https://en.wikipedia.org/wiki/List_of_company_registers) | Company Research | `company` | `url` | No (New) | `free-web` |
| 589 | [**OpenCorporates**](https://opencorporates.com) | Company Research | `company` | `url` | Bellingcat:OpenCorporates | `free-web` |
| 590 | [**OpenOwnership Register**](https://register.openownership.org/) | Company Research | `ip, company, other (transport)` | `url` | No (New) | `free-web` |
| 591 | [**Overseas Company Registers**](https://www.gov.uk/government/publications/overseas-registries/overseas-registries) | Company Research | `company` | `url` | No (New) | `free-web` |
| 592 | [**Plunkett Research**](https://www.plunkettresearchonline.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 593 | [**Scoot**](https://www.scoot.co.uk) | Company Research | `company` | `url` | No (New) | `free-web` |
| 594 | [**Section 16 Deadline Calculator**](https://github.com/Turner-Levey/section-16-deadline-calculator) | Company Research | `ip, company, other (transport), domain (.onion)` | `cli` | No (New) | `free-oss` |
| 595 | [**SEMrush**](https://www.semrush.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 596 | [**Serpstat**](https://serpstat.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 597 | [**SpyFu**](https://www.spyfu.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 598 | [**Tracxn**](https://tracxn.com) | Company Research | `name, company` | `url` | No (New) | `free-web` |
| 599 | [**UniCourt**](https://unicourt.com/) | Company Research | `name, company` | `url` | jivoi/awesome-osint:UniCourt | `free-web` |
| 600 | [**Vault**](https://www.vault.com) | Company Research | `company` | `url` | No (New) | `free-web` |
| 601 | [**WhiteIntel**](https://whiteintel.dev) | Company Research | `email, ip, company, other (transport)` | `mcp_agent` | No (New) | `free-web` |
| 602 | [**Xing**](https://www.xing.com) | Company Research | `company` | `url` | jivoi/awesome-osint:Xing | `free-web` |
| 603 | [**YouControl**](https://youcontrol.com.ua/en/) | Company Research | `company` | `url` | No (New) | `free-web` |
| 604 | [**Beyond**](https://www.beyond.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 605 | [**CampusCareerCenter**](https://www.campuscareercenter.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 606 | [**CareerBuilder**](https://www.careerbuilder.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 607 | [**College Recruiter**](https://www.collegerecruiter.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 608 | [**Craiglist**](https://losangeles.craigslist.org) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 609 | [**Dice**](https://www.dice.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 610 | [**Eluta (Canada)**](https://www.eluta.ca) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 611 | [**Eurojobs**](https://www.eurojobs.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 612 | [**Fish4Jobs**](https://www.fish4.co.uk) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 613 | [**Glassdoor**](https://www.glassdoor.com) | Job Search Resources | `query / any` | `url` | jivoi/awesome-osint:Glassdoor | `free-web` |
| 614 | [**Indeed**](https://www.indeed.com) | Job Search Resources | `domain` | `url` | No (New) | `free-web` |
| 615 | [**Jobs (Poland)**](https://www.jobs.pl) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 616 | [**Jobsite (UK)**](https://www.jobsite.co.uk) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 617 | [**Linkedin**](https://www.linkedin.com) | Job Search Resources | `username` | `url` | rawfilejson/awesome-osint-arsenal:LinkedIn; rawfilejson/awesome-osint-arsenal:LinkedIn (Georgia) | `free-web` |
| 618 | [**Monster**](https://www.monster.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 619 | [**Naukri (India)**](https://www.naukri.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 620 | [**RecruitEm**](https://recruitin.net/) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 621 | [**Reed (UK)**](https://www.reed.co.uk) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 622 | [**Seek (Australia)**](https://www.seek.com.au) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 623 | [**SimplyHired**](https://www.simplyhired.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 624 | [**Xing**](https://www.xing.com) | Job Search Resources | `query / any` | `url` | jivoi/awesome-osint:Xing | `free-web` |
| 625 | [**ZipRecruiter**](https://www.ziprecruiter.com) | Job Search Resources | `query / any` | `url` | No (New) | `free-web` |
| 626 | [**Answers.com**](https://www.answers.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 627 | [**Ask**](https://www.ask.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 628 | [**eHow**](https://www.ehow.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 629 | [**Quora**](https://www.quora.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 630 | [**StackExchange**](https://stackexchange.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 631 | [**Yahoo Answers**](https://answers.yahoo.com) | Q&A Sites | `query / any` | `url` | No (New) | `free-web` |
| 632 | [**Ответы**](https://otvet.mail.ru/) | Q&A Sites | `query / any` | `url` | rawfilejson/awesome-osint-arsenal::-: | `free-web` |
| 633 | [**aa419 Fake Sites Database**](https://db.aa419.org/fakebankslist.php) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 634 | [**Accuranker**](https://www.accuranker.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 635 | [**ActiveDNS**](https://activedns.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 636 | [**ahrefs**](https://ahrefs.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 637 | [**Azure Tenant Resolution by PingCastle**](https://tenantresolution.pingcastle.com) | Domain and IP Research | `domain, ip, name` | `url` | No (New) | `free-web` |
| 638 | [**Bgpview.io**](https://bgpview.io) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 639 | [**Bing Webmaster Tools**](https://www.bing.com/toolbox/webmaster) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 640 | [**Browserling**](https://www.browserling.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 641 | [**BuiltWith**](https://builtwith.com) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:BuiltWith | `free-web` |
| 642 | [**Central Ops**](https://centralops.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 643 | [**Cerast Intelligence**](https://search.cerast-intelligence.com/) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 644 | [**CC.LA**](https://cc.la) | Domain and IP Research | `domain, ip, name` | `url` | No (New) | `free-web` |
| 645 | [**CrawlGraph**](https://crawlgraph.com) | Domain and IP Research | `domain, ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 646 | [**Crypto Scam & Crypto Phishing URL Threat Intel Feed**](https://github.com/spmedia/Crypto-Scam-and-Crypto-Phishing-Threat-Intel-Feed) | Domain and IP Research | `domain, ip, wallet` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 647 | [**Dedicated or Not**](https://dedicatedornot.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 648 | [**digga**](https://digga.dev) | Domain and IP Research | `email, domain, ip` | `url` | No (New) | `free-web` |
| 649 | [**DNS History**](https://completedns.com/dns-history/) | Domain and IP Research | `domain, ip` | `url` | Bellingcat:DNS History | `free-web` |
| 650 | [**DNSai**](https://dnsai.com/dns-tools/) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 651 | [**DNSDumpster**](https://dnsdumpster.com) | Domain and IP Research | `domain, ip` | `url` | Core:DNSDumpster | `free-web` |
| 652 | [**DNSStuff**](https://www.dnsstuff.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 653 | [**DNSViz**](https://dnsviz.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 654 | [**Domain Crawler**](https://www.domaincrawler.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 655 | [**Domain Dossier**](https://centralops.net/co/DomainDossier.aspx) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 656 | [**Domain Hunter**](https://github.com/WhiteBite/Domain-Hunter) | Domain and IP Research | `username, domain, ip, name` | `cli` | No (New) | `free-oss` |
| 657 | [**Domain Intelligence**](https://oti-labs.com/domain-intelligence-api) | Domain and IP Research | `domain, ip` | `manual` | No (New) | `freemium / free-tier` |
| 658 | [**DomainRecon**](https://kriztalz.sh/domain-recon/) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 659 | [**Domain Tools**](https://whois.domaintools.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 660 | [**Easy whois**](https://www.easywhois.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 661 | [**Exonera Tor**](https://exonerator.torproject.org) | Domain and IP Research | `domain, ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 662 | [**Focsec**](https://focsec.com) | Domain and IP Research | `domain, ip, location, company` | `manual` | No (New) | `free-web` |
| 663 | [**Follow.net**](https://follow.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 664 | [**Fullhunt**](https://fullhunt.io/) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:FullHunt | `free-web` |
| 665 | [**GraphyStories**](https://app.graphystories.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 666 | [**HoneyLabs**](https://honeylabs.net) | Domain and IP Research | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 667 | [**Hudson Rock**](https://www.hudsonrock.com/threat-intelligence-cybercrime-tools) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Hudson Rock | `free-web` |
| 668 | [**Hybrid Analysis**](https://www.hybrid-analysis.com) | Domain and IP Research | `domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:Hybrid Analysis | `free-web` |
| 669 | [**HypeStat**](https://www.hypestat.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 670 | [**IP.THC.ORG**](https://ip.thc.org/) | Domain and IP Research | `domain, ip, name` | `url` | No (New) | `free-web` |
| 671 | [**Icann Lookup**](https://lookup.icann.org/en/lookup) | Domain and IP Research | `domain, ip` | `manual` | Bellingcat:ICANN Lookup | `free-web` |
| 672 | [**Infosniper**](https://www.infosniper.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 673 | [**isMalicious**](https://ismalicious.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 674 | [**IntoDNS.ai**](https://intodns.ai) | Domain and IP Research | `email, domain, ip, company` | `url` | No (New) | `free-web` |
| 675 | [**IP 2 Geolocation**](https://ip2geolocation.com) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 676 | [**IP2Location**](https://www.ip2location.com/demo) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 677 | [**IP Geolocation API DB-IP**](https://db-ip.com) | Domain and IP Research | `domain, ip, location` | `url` | rawfilejson/awesome-osint-arsenal:DB-IP | `free-web` |
| 678 | [**ip2geo.dev**](https://ip2geo.dev) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 679 | [**IP Location**](https://www.iplocation.net) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 680 | [**IP Location.io**](https://iplocation.io) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 681 | [**IPFingerprints**](https://www.ipfingerprints.com) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 682 | [**IPOK**](https://ipok.io) | Domain and IP Research | `domain, ip, document` | `manual` | No (New) | `free-web` |
| 683 | [**IPVoid**](https://www.ipvoid.com) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 684 | [**ISP.Tools**](https://www.isp.tools) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 685 | [**Kloth**](https://www.kloth.net/services) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 686 | [**Majestic**](https://majestic.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 687 | [**Mark Monitor WHOIS**](https://whois-webform.markmonitor.com/whois/) | Domain and IP Research | `domain, ip, domain (.onion)` | `manual` | No (New) | `free-web` |
| 688 | [**MaxMind**](https://www.maxmind.com) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:MaxMind GeoIP | `free-web` |
| 689 | [**MetaDefender**](https://metadefender.com) | Domain and IP Research | `domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:MetaDefender Cloud | `free-web` |
| 690 | [**Netcraft Site Report**](https://toolbar.netcraft.com/site_report?url=example.com) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Netcraft Site Report | `free-web` |
| 691 | [**OpenLinkProfiler**](https://www.openlinkprofiler.org/) | Domain and IP Research | `domain, ip, document` | `url` | No (New) | `free-web` |
| 692 | [**openSquat**](https://github.com/atenreiro/opensquat) | Domain and IP Research | `domain, ip, name` | `cli` | osintshifu:openSquat | `free-oss` |
| 693 | [**osint-recon**](https://github.com/JMarchiori13/osint-recon) | Domain and IP Research | `username, email, domain, ip` | `cli` | No (New) | `free-oss` |
| 694 | [**Pentest-Tools.com**](https://pentest-tools.com/information-gathering/google-hacking) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Pentest-Tools.com | `free-web` |
| 695 | [**PhishStats**](https://phishstats.info/) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:PhishStats | `free-web` |
| 696 | [**Pulsedive**](https://pulsedive.com) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Pulsedive | `free-web` |
| 697 | [**Qualys SSL Check**](https://www.ssllabs.com/ssltest/) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Qualys SSL Labs | `free-web` |
| 698 | [**Quantcast**](https://www.quantcast.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 699 | [**Quick Sprout**](https://www.quicksprout.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 700 | [**RedirectDetective**](https://redirectdetective.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 701 | [**Remote DNS Lookup**](https://remote.12dt.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 702 | [**Robtex**](https://www.robtex.com) | Domain and IP Research | `domain, ip, location, name` | `url` | rawfilejson/awesome-osint-arsenal:Robtex | `free-web` |
| 703 | [**SameID**](https://sameid.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 704 | [**ScanMalware**](https://scanmalware.com) | Domain and IP Research | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 705 | [**SecurityTrails**](https://securitytrails.com/dns-trails) | Domain and IP Research | `email, phone, domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:SecurityTrails | `free-web` |
| 706 | [**SubDomainRadar.io**](https://subdomainradar.io) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 707 | [**SEMrush**](https://www.semrush.com) | Domain and IP Research | `domain, ip` | `url` | jivoi/awesome-osint:SEMrush | `free-web` |
| 708 | [**SEOTools for Excel**](https://seotoolsforexcel.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 709 | [**Similar Web**](https://www.similarweb.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 710 | [**SmallSEOTools**](https://smallseotools.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 711 | [**Squatm3gator**](https://github.com/david3107/squatm3gator) | Domain and IP Research | `domain, ip, name, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 712 | [**StatsCrop**](https://www.statscrop.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 713 | [**TinyScan**](https://www.tiny-scan.com) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 714 | [**TracerouteVisualizer**](https://kriztalz.sh/traceroute-visualizer/) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 715 | [**urlDNA**](https://urldna.io/) | Domain and IP Research | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 716 | [**URLhaus**](https://urlhaus.abuse.ch) | Domain and IP Research | `domain, ip` | `manual` | rawfilejson/awesome-osint-arsenal:URLhaus (abuse.ch) | `free-web` |
| 717 | [**urlQuery**](https://urlquery.net) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 718 | [**urlscan**](https://urlscan.io/) | Domain and IP Research | `domain, ip` | `url` | Bellingcat:Urlscan; rawfilejson/awesome-osint-arsenal:urlscan.io | `free-web` |
| 719 | [**URLVoid**](https://www.urlvoid.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 720 | [**Vacato**](https://vacato.io) | Domain and IP Research | `username, email, domain, ip` | `manual` | No (New) | `freemium / free-tier` |
| 721 | [**Validin**](https://app.validin.com/) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Validin | `free-web` |
| 722 | [**Verisign**](https://dnssec-debugger.verisignlabs.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 723 | [**ViewDNS.info**](https://viewdns.info) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 724 | [**Virus Total**](https://www.virustotal.com/) | Domain and IP Research | `email, domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:VirusTotal | `free-web` |
| 725 | [**VPNDetection**](https://vpndetection.io) | Domain and IP Research | `domain, ip, location, domain (.onion)` | `manual` | No (New) | `free-web` |
| 726 | [**w3snoop**](https://webboar.com.w3snoop.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 727 | [**Web-Check**](https://web-check.as93.net/) | Domain and IP Research | `domain, ip` | `url` | osintshifu:Web-Check | `free-web` |
| 728 | [**WebMeUp**](https://webmeup.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 729 | [**Webscore**](https://garvit835.github.io/WebScore/) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 730 | [**Webscout**](https://webscout.io/) | Domain and IP Research | `domain, ip, location, document` | `url` | No (New) | `free-web` |
| 731 | [**Website Informer**](https://website.informer.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 732 | [**WebsiteTechMiner.py**](https://github.com/cybersader/WebsiteTechMiner-py) | Domain and IP Research | `domain, ip` | `cli` | No (New) | `free-oss` |
| 733 | [**WhatIsMyIPAddress**](https://whatismyipaddress.com) | Domain and IP Research | `domain, ip, location` | `url` | No (New) | `free-web` |
| 734 | [**Who.is**](https://who.is/) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 735 | [**Whois Arin Online**](https://whois.arin.net) | Domain and IP Research | `domain, ip` | `manual` | rawfilejson/awesome-osint-arsenal:ARIN WHOIS | `free-web` |
| 736 | [**WhoIsHostingThis**](https://www.whoishostingthis.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 737 | [**WhoisMind**](https://www.whoismind.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 738 | [**Whoisology**](https://whoisology.com) | Domain and IP Research | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Whoisology | `free-web` |
| 739 | [**WhoIsRequest**](https://whoisrequest.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 740 | [**WhosBuilt**](https://whosbuilt.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 741 | [**WiGLE**](https://wigle.net/) | Domain and IP Research | `domain, ip, location, name` | `url` | rawfilejson/awesome-osint-arsenal:WiGLE | `free-web` |
| 742 | [**You Get Signal**](https://www.yougetsignal.com) | Domain and IP Research | `domain, ip` | `url` | No (New) | `free-web` |
| 743 | [**Google Adwords**](https://adwords.google.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 744 | [**Google Trends**](https://www.google.com/trends) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 745 | [**Keyword Discovery**](https://www.keyworddiscovery.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 746 | [**Keyword Spy**](https://www.keywordspy.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 747 | [**KeywordTool**](https://keywordtool.io) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 748 | [**One Look Reverse Dictionary**](https://www.onelook.com/reverse-dictionary.shtml) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 749 | [**Soovle**](https://www.soovle.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 750 | [**Ubersuggest**](https://ubersuggest.org) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 751 | [**Word Tracker**](https://www.wordtracker.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 752 | [**Yandex Wordstat**](https://wordstat.yandex.com) | Keywords Discovery and Research | `query / any` | `url` | No (New) | `free-web` |
| 753 | [**Archive.is**](https://archive.is) | Web History and Website Capture | `domain` | `url` | No (New) | `free-web` |
| 754 | [**BlackWidow**](https://softbytelabs.com/wp/blackwidow/) | Web History and Website Capture | `domain` | `url` | osintshifu:BlackWidow | `free-web` |
| 755 | [**CachedView**](https://cachedview.com) | Web History and Website Capture | `domain` | `url` | rawfilejson/awesome-osint-arsenal:CachedView | `free-web` |
| 756 | [**stored.website**](https://stored.website) | Web History and Website Capture | `domain` | `url` | No (New) | `free-web` |
| 757 | [**Wayback Machine**](https://web.archive.org/) | Web History and Website Capture | `domain` | `url` | Bellingcat:Wayback Machine | `free-web` |
| 758 | [**Wayback Machine Archiver**](https://github.com/jsvine/waybackpack) | Web History and Website Capture | `domain` | `cli` | osintshifu:waybackpack | `free-oss` |
| 759 | [**Wayback-Archive**](https://github.com/GeiserX/Wayback-Archive) | Web History and Website Capture | `domain` | `cli` | osintshifu:Wayback Archive | `free-oss` |
| 760 | [**waybackpy**](https://github.com/akamhy/waybackpy) | Web History and Website Capture | `domain, image` | `cli` | osintshifu:waybackpy | `free-oss` |
| 761 | [**WayTrace**](https://waytrace.org/) | Web History and Website Capture | `email, domain, name` | `url` | No (New) | `free-web` |
| 762 | [**Web Resource Ledger**](https://webresourceledger.com) | Web History and Website Capture | `domain` | `mcp_agent` | No (New) | `freemium / free-tier` |
| 763 | [**Awesome Translations list**](https://github.com/mbiesiad/awesome-translations#tools) | Language Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 764 | [**Baidu Images**](https://image.baidu.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 765 | [**Bing Images**](https://www.bing.com/images) | Image Search | `image` | `url` | No (New) | `free-web` |
| 766 | [**Clarify**](https://clarify.io) | Image Search | `image` | `url` | No (New) | `free-web` |
| 767 | [**Dupli Checker**](https://www.duplichecker.com/reverse-image-search.php) | Image Search | `domain, image` | `url` | No (New) | `free-web` |
| 768 | [**FaceCheck.ID**](https://facecheck.id) | Image Search | `image` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:FaceCheck.ID | `paid / commercial` |
| 769 | [**Faceagle**](https://faceagle.com/) | Image Search | `image` | `url` | No (New) | `free-web` |
| 770 | [**Flickr**](https://flickr.com/search/) | Image Search | `image` | `url` | rawfilejson/awesome-osint-arsenal:Flickr | `free-web` |
| 771 | [**GeoSpyer**](https://github.com/atiilla/geospy) | Image Search | `location, image` | `cli` | No (New) | `free-oss` |
| 772 | [**Google Image**](https://images.google.com) | Image Search | `image` | `url` | rawfilejson/awesome-osint-arsenal:Google Reverse Image | `free-web` |
| 773 | [**Google Lens**](https://lens.google.com/) | Image Search | `image` | `url` | Bellingcat:Google Lens | `free-web` |
| 774 | [**Image Identification Project**](https://www.imageidentify.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 775 | [**KartaVision**](https://kartavision.com/) | Image Search | `ip, image` | `url` | No (New) | `free-web` |
| 776 | [**Lenso.ai**](https://lenso.ai) | Image Search | `image, name` | `url` | rawfilejson/awesome-osint-arsenal:Lenso.ai | `free-web` |
| 777 | [**Lycos Image Search**](https://search.lycos.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 778 | [**PhotoBucket**](https://photobucket.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 779 | [**PicTriev**](https://www.pictriev.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 780 | [**PimEyes**](https://pimeyes.com) | Image Search | `image` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:PimEyes | `paid / commercial` |
| 781 | [**Pixsy**](https://www.pixsy.com/) | Image Search | `image` | `url` | No (New) | `free-web` |
| 782 | [**Reverse Image Search Anywhere**](https://reverseimage.app/) | Image Search | `domain, image` | `manual` | No (New) | `free-web` |
| 783 | [**Search4faces**](https://search4faces.com/) | Image Search | `image, name` | `url` | Bellingcat:Search4Faces | `free-web` |
| 784 | [**Surfface**](https://surfface.com) | Image Search | `username, domain, image, name` | `url` | jivoi/awesome-osint:Surfface | `free-web` |
| 785 | [**TinEye**](https://tineye.com) | Image Search | `image` | `url` | Core:TinEye | `free-web` |
| 786 | [**Yahoo Image Search**](https://images.search.yahoo.com) | Image Search | `image` | `url` | No (New) | `free-web` |
| 787 | [**Yandex Images**](https://www.yandex.com/images) | Image Search | `image` | `url` | rawfilejson/awesome-osint-arsenal:Yandex Images | `free-web` |
| 788 | [**ChronoVerify**](https://chronoverify.com) | Image Analysis | `domain, image, document` | `url` | No (New) | `free-web` |
| 789 | [**DiffChecker**](https://www.diffchecker.com/image-diff/) | Image Analysis | `image` | `url` | No (New) | `free-web` |
| 790 | [**EXIFEditor.io**](https://exifeditor.io) | Image Analysis | `image, document` | `url` | No (New) | `free-web` |
| 791 | [**ExifLooter**](https://github.com/aydinnyunus/exiflooter) | Image Analysis | `image` | `cli` | osintshifu:ExifLooter | `free-oss` |
| 792 | [**ExifTool**](https://www.sno.phy.queensu.ca/~phil/exiftool) | Image Analysis | `image` | `url` | Core:ExifTool | `free-web` |
| 793 | [**Forensically**](https://29a.ch/photo-forensics/) | Image Analysis | `image, document` | `url` | Bellingcat:Forensically; rawfilejson/awesome-osint-arsenal:Forensically Beta | `free-web` |
| 794 | [**forensics.media**](https://forensics.media/tools/) | Image Analysis | `image, document` | `url` | No (New) | `free-web` |
| 795 | [**FotoForensics**](https://www.fotoforensics.com) | Image Analysis | `image, document` | `url` | Core:FotoForensics | `free-web` |
| 796 | [**GeoSpy**](https://geospy.web.app/) | Image Analysis | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:GeoSpy | `free-web` |
| 797 | [**ImgOps**](https://imgops.com/) | Image Analysis | `image` | `url` | No (New) | `free-web` |
| 798 | [**ImpulseAdventure**](https://www.impulseadventure.com/photo/jpeg-snoop.html) | Image Analysis | `image` | `url` | No (New) | `free-web` |
| 799 | [**JIMPL**](https://jimpl.com/) | Image Analysis | `image` | `url` | No (New) | `free-web` |
| 800 | [**JPEG Audit**](https://jpegaudit.com) | Image Analysis | `ip, location, image, document` | `url` | No (New) | `free-web` |
| 801 | [**JPEGsnoop**](https://sourceforge.net/projects/jpegsnoop) | Image Analysis | `image` | `url` | No (New) | `free-web` |
| 802 | [**Metadata Viewer**](https://kriztalz.sh/metadata-viewer/) | Image Analysis | `image, document` | `url` | No (New) | `free-web` |
| 803 | [**ProfileImageIntel**](https://profileimageintel.com/) | Image Analysis | `username, phone, image, document` | `url` | No (New) | `free-web` |
| 804 | [**TracePoint**](https://kluter.github.io/TracePoint/) | Image Analysis | `location, image` | `url` | No (New) | `free-web` |
| 805 | [**TrueScreen C2PA Viewer**](https://truescreen.io/c2pa-viewer/) | Image Analysis | `image, document` | `url` | No (New) | `free-web` |
| 806 | [**WhatsInMyFile**](https://whatsinmyfile.com/) | Image Analysis | `image, document` | `url` | No (New) | `free-web` |
| 807 | [**Archivarix Tube Search**](https://tube.archivarix.net/) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 808 | [**AudienceCue**](https://audiencecue.com/en/tools/youtube-comment-downloader) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 809 | [**Bing Videos**](https://www.bing.com/?scope=video) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 810 | [**Clarify**](https://clarify.io) | Video Search and Other Video Tools | `image` | `url` | jivoi/awesome-osint:Clarify | `free-web` |
| 811 | [**DailyMotion**](https://www.dailymotion.com) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 812 | [**Deturl**](https://deturl.com) | Video Search and Other Video Tools | `domain, image` | `url` | No (New) | `free-web` |
| 813 | [**DownloadHelper**](https://www.downloadhelper.net) | Video Search and Other Video Tools | `domain, image` | `url` | No (New) | `free-web` |
| 814 | [**Earthcam**](https://www.earthcam.com) | Video Search and Other Video Tools | `domain, ip, image` | `url` | No (New) | `free-web` |
| 815 | [**Filmot**](https://filmot.com/) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 816 | [**Find YouTube Video**](https://findyoutubevideo.thetechrobo.ca/) | Video Search and Other Video Tools | `domain, image` | `url` | No (New) | `free-web` |
| 817 | [**Frame by Frame**](https://chrome.google.com/webstore/detail/frame-by-frame/cclnaabdfgnehogonpeddbgejclcjneh/) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 818 | [**Geosearch**](https://www.geosearchtool.com) | Video Search and Other Video Tools | `location, image` | `url` | No (New) | `free-web` |
| 819 | [**Insecam**](https://insecam.org/) | Video Search and Other Video Tools | `ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Insecam | `free-web` |
| 820 | [**Internet Archive: Open Source Videos**](https://archive.org/details/opensource_movies) | Video Search and Other Video Tools | `domain, image` | `url` | No (New) | `free-web` |
| 821 | [**Metatube**](https://www.metatube.com) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 822 | [**Tubuep**](https://github.com/bibanon/tubeup) | Video Search and Other Video Tools | `domain, image` | `cli` | osintshifu:tubeup | `free-oss` |
| 823 | [**Veoh**](https://www.veoh.com) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 824 | [**Video Stabilization Methods**](https://github.com/yaochih/awesome-video-stabilization) | Video Search and Other Video Tools | `image` | `cli` | No (New) | `free-oss` |
| 825 | [**Vimeo**](https://vimeo.com) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 826 | [**Yahoo Video Search**](https://video.search.yahoo.com) | Video Search and Other Video Tools | `image` | `url` | No (New) | `free-web` |
| 827 | [**YouTube Geofind**](https://mattw.io/youtube-geofind/) | Video Search and Other Video Tools | `location, image` | `url` | No (New) | `free-web` |
| 828 | [**YouTube Metadata**](https://mattw.io/youtube-metadata/) | Video Search and Other Video Tools | `image, document` | `url` | No (New) | `free-web` |
| 829 | [**YouTube**](https://www.youtube.com) | Video Search and Other Video Tools | `image` | `url` | rawfilejson/awesome-osint-arsenal:YouTube | `free-web` |
| 830 | [**yt-dlp**](https://github.com/yt-dlp/yt-dlp/) | Video Search and Other Video Tools | `ip, image, document` | `cli` | osintshifu:yt-dlp | `free-oss` |
| 831 | [**Academia**](https://www.academia.edu) | Academic Resources and Grey Literature | `query / any` | `url` | jivoi/awesome-osint:Academia | `free-web` |
| 832 | [**Academic Journals**](https://www.academicjournals.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 833 | [**African Journal Online**](https://www.ajol.info) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 834 | [**American Society of Civil Engineers**](https://ascelibrary.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 835 | [**Base**](https://www.base-search.net) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 836 | [**Bibsonomy**](https://www.bibsonomy.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 837 | [**Core**](https://core.ac.uk/search) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 838 | [**Elsevier**](https://www.elsevier.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 839 | [**Google Scholar**](https://scholar.google.com) | Academic Resources and Grey Literature | `query / any` | `url` | IntelTechniques:Google Scholar | `free-web` |
| 840 | [**Grey Guide**](https://greyguide.isti.cnr.it) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 841 | [**Grey Literature – List of Gateways**](https://csulb.libguides.com/graylit) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 842 | [**GreyNet International**](https://www.greynet.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 843 | [**HighWire: Free Online Full-text Articles**](https://highwire.stanford.edu/lists/freeart.dtl) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 844 | [**Journal Guide**](https://www.journalguide.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 845 | [**Journal Seek**](https://journalseek.net) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 846 | [**JSTOR**](https://www.jstor.org) | Academic Resources and Grey Literature | `domain (.onion)` | `url` | No (New) | `free-web` |
| 847 | [**Leibniz Information Centre For Science and Technology University Library**](https://www.tib.eu/en/search-discover/) | Academic Resources and Grey Literature | `ip` | `url` | No (New) | `free-web` |
| 848 | [**Microsoft Academic**](https://academic.research.microsoft.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 849 | [**NRC Research Press**](https://www.nrcresearchpress.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 850 | [**OA.mg**](https://oa.mg) | Academic Resources and Grey Literature | `document` | `url` | No (New) | `free-web` |
| 851 | [**Open Access Scientific Journals**](https://www.pagepress.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 852 | [**Open Grey**](https://www.opengrey.eu) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 853 | [**Oxford Journals**](https://www.oxfordjournals.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 854 | [**PubMed**](https://www.ncbi.nlm.nih.gov/pubmed) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 855 | [**Quetzal Search**](https://www.quetzal-search.info) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 856 | [**Research Gate**](https://www.researchgate.net) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 857 | [**SAGE Journals**](https://online.sagepub.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 858 | [**Science Publications**](https://www.thescipub.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 859 | [**ScienceDirect**](https://www.sciencedirect.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 860 | [**ScienceDomain**](https://www.sciencedomain.org) | Academic Resources and Grey Literature | `domain` | `url` | No (New) | `free-web` |
| 861 | [**SCIRP**](https://www.scirp.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 862 | [**Springer**](https://link.springer.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 863 | [**Taylor & Francis Online**](https://www.tandfonline.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 864 | [**The Open Syllabus Project**](https://opensyllabusproject.org/) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 865 | [**Wiley**](https://www.wiley.com) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 866 | [**World Digital Library**](https://www.wdl.org) | Academic Resources and Grey Literature | `query / any` | `url` | No (New) | `free-web` |
| 867 | [**Aleph**](https://github.com/Belluxx/Aleph) | Geospatial Research and Mapping Tools | `location, image` | `cli` | osintshifu:Aleph | `free-oss` |
| 868 | [**Apify's Google Maps Scraper**](https://apify.com/compass/crawler-google-places) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 869 | [**ArcGIS**](https://livingatlas.arcgis.com/en/browse/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 870 | [**Atlas**](https://atlas.co) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 871 | [**Baidu Maps**](https://map.baidu.com/) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Baidu Maps | `free-web` |
| 872 | [**Batchgeo**](https://batchgeo.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 873 | [**Bing Maps**](https://www.bing.com/maps) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Bing Maps | `free-web` |
| 874 | [**CartoDB**](https://cartodb.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 875 | [**Colorbrewer**](https://colorbrewer2.org) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 876 | [**digiKam**](https://www.digikam.org/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 877 | [**Dominoc925**](https://dominoc925-pages.appspot.com/mapplets/cs_mgrs.html) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 878 | [**DualMaps**](https://www.mapchannels.com/dualmaps7/map.htm) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 879 | [**Esri**](https://www.esri.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 880 | [**Flash Earth**](https://www.flashearth.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 881 | [**GeoGig**](https://geogig.org) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 882 | [**GeoInfer**](https://geoinfer.com) | Geospatial Research and Mapping Tools | `location, image` | `url` | No (New) | `free-web` |
| 883 | [**ReverseImageLocation**](https://reverseimagelocation.com) | Geospatial Research and Mapping Tools | `location, image` | `url` | No (New) | `free-web` |
| 884 | [**GeoNames**](https://www.geonames.org) | Geospatial Research and Mapping Tools | `location, name` | `url` | No (New) | `free-web` |
| 885 | [**Google Earth Pro**](https://www.google.com/intl/en/earth/versions/#earth-pro) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Google Earth Pro | `free-web` |
| 886 | [**Google Earth**](https://www.google.com/earth) | Geospatial Research and Mapping Tools | `location` | `url` | rawfilejson/awesome-osint-arsenal:Google Earth | `free-web` |
| 887 | [**Google Maps**](https://www.google.com/maps) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Google Maps | `free-web` |
| 888 | [**Google My Maps**](https://www.google.com/maps/about/mymaps) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 889 | [**GPSVisualizer**](https://www.gpsvisualizer.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 890 | [**GrassGIS**](https://grass.osgeo.org) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 891 | [**Here**](https://here.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 892 | [**Hyperlapse**](https://github.com/TeehanLax/Hyperlapse.js) | Geospatial Research and Mapping Tools | `location` | `cli` | No (New) | `free-oss` |
| 893 | [**Inspire Geoportal**](https://inspire-geoportal.ec.europa.eu) | Geospatial Research and Mapping Tools | `ip, location` | `url` | No (New) | `free-web` |
| 894 | [**Instant Google Street View**](https://www.instantstreetview.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 895 | [**InstantAtlas**](https://www.instantatlas.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 896 | [**KartaView**](https://kartaview.org/map/) | Geospatial Research and Mapping Tools | `location` | `url` | rawfilejson/awesome-osint-arsenal:KartaView | `free-web` |
| 897 | [**Leaflet**](https://leafletjs.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 898 | [**Liveuamap**](https://liveuamap.com/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 899 | [**Map Maker**](https://maps.co) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 900 | [**MapAList**](https://mapalist.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 901 | [**MapBox**](https://www.mapbox.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 902 | [**Mapchart.net**](https://mapchart.net) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 903 | [**MapChecking**](https://www.mapchecking.com/) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:MapChecking | `free-web` |
| 904 | [**MapHub**](https://maphub.net) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 905 | [**Mapillary**](https://www.mapillary.com/app/) | Geospatial Research and Mapping Tools | `location` | `url` | Core:Mapillary | `free-web` |
| 906 | [**MapJam**](https://mapjam.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 907 | [**Mapline**](https://mapline.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 908 | [**Mapquest**](https://www.mapquest.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 909 | [**Modest Maps**](https://modestmaps.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 910 | [**NGA GEOINT**](https://github.com/ngageoint) | Geospatial Research and Mapping Tools | `location` | `cli` | No (New) | `free-oss` |
| 911 | [**Open Street Map**](https://www.openstreetmap.org) | Geospatial Research and Mapping Tools | `location` | `url` | rawfilejson/awesome-osint-arsenal:OpenStreetMap | `free-web` |
| 912 | [**OpenLayers**](https://openlayers.org) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 913 | [**Overhead24**](https://overhead24.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 914 | [**Perry Castaneda Library**](https://www.lib.utexas.edu/maps) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 915 | [**Pic2Map**](https://www.pic2map.com/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 916 | [**Polymaps**](https://polymaps.org) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 917 | [**QGIS**](https://qgis.org) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:QGIS | `free-web` |
| 918 | [**QuickMaps**](https://chrome.google.com/webstore/detail/quick-maps/bgbojmobaekecckmomemopckmeipecij) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 919 | [**SAS Planet**](https://www.sasgis.org/sasplaneta/) | Geospatial Research and Mapping Tools | `location, image` | `url` | No (New) | `free-web` |
| 920 | [**Satellites Pro**](https://satellites.pro/) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Satellites.pro | `free-web` |
| 921 | [**SatIntel**](https://github.com/ANG13T/SatIntel) | Geospatial Research and Mapping Tools | `location` | `cli` | No (New) | `free-oss` |
| 922 | [**Scribble Maps**](https://scribblemaps.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 923 | [**Sentinel Hub**](https://www.sentinel-hub.com/explore/sentinelplayground/) | Geospatial Research and Mapping Tools | `location` | `url` | rawfilejson/awesome-osint-arsenal:Sentinel Hub | `free-web` |
| 924 | [**ShadowFinder-Web**](https://kluter.github.io/ShadowFinder-Web) | Geospatial Research and Mapping Tools | `domain, ip, location, image` | `url` | No (New) | `free-web` |
| 925 | [**SOAR**](https://soar.earth/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 926 | [**StoryMaps**](https://storymaps.arcgis.com/en) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 927 | [**Street Crime Map**](https://streetcrimemap.co.uk/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 928 | [**SunCalc**](https://www.suncalc.org/) | Geospatial Research and Mapping Tools | `location` | `url` | Core:SunCalc | `free-web` |
| 929 | [**Tableau**](https://www.tableausoftware.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 930 | [**USGS (EarthExplorer)**](https://earthexplorer.usgs.gov/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 931 | [**ViaMichelin**](https://www.viamichelin.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 932 | [**View in Google Earth**](https://www.mgmaps.com/kml/#view) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 933 | [**Wikimapia**](https://wikimapia.org) | Geospatial Research and Mapping Tools | `location` | `url` | Bellingcat:Wikimapia | `free-web` |
| 934 | [**Windy**](https://www.windy.com/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 935 | [**World Monitor**](https://www.worldmonitor.app) | Geospatial Research and Mapping Tools | `location, image, other (transport), domain (.onion)` | `url` | osintshifu:World Monitor | `free-web` |
| 936 | [**WorldMap Harvard**](https://worldmap.harvard.edu) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 937 | [**Worldwide OSINT Tools Map**](https://cipher387.github.io/osintmap/) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 938 | [**Yahoo Maps**](https://maps.yahoo.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 939 | [**Zeemaps**](https://www.zeemaps.com) | Geospatial Research and Mapping Tools | `location` | `url` | No (New) | `free-web` |
| 940 | [**Zoom Earth**](https://zoom.earth/) | Geospatial Research and Mapping Tools | `location` | `url` | rawfilejson/awesome-osint-arsenal:Zoom Earth | `free-web` |
| 941 | [**1st Headlines**](https://www.1stheadlines.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 942 | [**ABYZNewsLinks**](https://www.abyznewslinks.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 943 | [**Agence France-Presse (AFP)**](https://www.afp.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 944 | [**AllYouCanRead**](https://www.allyoucanread.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 945 | [**APITube**](https://apitube.io) | News | `query / any` | `manual` | No (New) | `freemium / free-tier` |
| 946 | [**BBC News**](https://www.bbc.co.uk/news) | News | `query / any` | `url` | No (New) | `free-web` |
| 947 | [**Bing News**](https://www.bing.com/news) | News | `query / any` | `url` | IntelTechniques:Bing News | `free-web` |
| 948 | [**CNN**](https://edition.cnn.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 949 | [**DailyEarth**](https://dailyearth.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 950 | [**DPA International**](https://www.dpa-international.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 951 | [**Euronews**](https://www.euronews.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 952 | [**Factiva**](https://www.dowjones.com/factiva) | News | `query / any` | `url` | jivoi/awesome-osint:Factiva | `free-web` |
| 953 | [**France24**](https://www.france24.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 954 | [**Google News**](https://news.google.com) | News | `query / any` | `url` | IntelTechniques:Google News | `free-web` |
| 955 | [**Google News Print Archive**](https://news.google.com/newspapers) | News | `domain` | `url` | No (New) | `free-web` |
| 956 | [**News Now**](https://www.newsnow.co.uk) | News | `query / any` | `url` | No (New) | `free-web` |
| 957 | [**Newseum - Today Front Pages**](https://www.newseum.org/todaysfrontpages) | News | `query / any` | `url` | No (New) | `free-web` |
| 958 | [**Newspaper Map**](https://newspapermap.com) | News | `location` | `url` | No (New) | `free-web` |
| 959 | [**Newspapers.com**](https://www.newspapers.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 960 | [**NewsWhip**](https://www.newswhip.com) | News | `ip` | `url` | No (New) | `free-web` |
| 961 | [**OnlineNewspapers**](https://www.onlinenewspapers.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 962 | [**Paperboy**](https://www.thepaperboy.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 963 | [**PR Newswire**](https://www.prnewswire.com) | News | `query / any` | `url` | jivoi/awesome-osint:PRNewswire | `free-web` |
| 964 | [**Press Reader**](https://www.pressreader.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 965 | [**Reuters**](https://www.reuters.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 966 | [**Silobreaker**](https://www.silobreaker.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 967 | [**WorldNews**](https://wn.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 968 | [**World-Newspapers**](https://www.world-newspapers.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 969 | [**Yahoo News**](https://news.yahoo.com) | News | `query / any` | `url` | No (New) | `free-web` |
| 970 | [**Flipboard**](https://flipboard.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 971 | [**Inshorts**](https://www.inshorts.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 972 | [**Newsinshorts**](https://newsinshorts.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 973 | [**Nod**](https://get-nod.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 974 | [**Reeder**](https://reederapp.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 975 | [**Spike**](https://www.newswhip.com) | News Digest and Discovery Tools | `query / any` | `url` | jivoi/awesome-osint:NewsWhip | `free-web` |
| 976 | [**Storyful**](https://storyful.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 977 | [**Superdesk**](https://www.superdesk.org) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 978 | [**Trooclick**](https://trooclick.com) | News Digest and Discovery Tools | `query / any` | `url` | No (New) | `free-web` |
| 979 | [**Captin Fact**](https://captainfact.io/) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 980 | [**Check**](https://meedan.com/check) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 981 | [**Emergent**](https://www.emergent.info) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 982 | [**Fact Check**](https://www.factcheck.org) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 983 | [**Full Fact**](https://fullfact.org) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 984 | [**SlopTotal**](https://sloptotal.com) | Fact Checking | `domain, document` | `url` | No (New) | `free-web` |
| 985 | [**Snopes**](https://www.snopes.com) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 986 | [**Verification Handbook**](https://verificationhandbook.com) | Fact Checking | `query / any` | `url` | No (New) | `free-web` |
| 987 | [**AGOA Data Center**](https://agoa.info) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 988 | [**AidData**](https://aiddata.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 989 | [**AWS Public Datasets**](https://aws.amazon.com/datasets) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 990 | [**Bank for International Settlements Statistics**](https://www.bis.org/statistics/index.htm) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 991 | [**BP Statistical Review of World Energy**](https://www.bp.com/en/global/corporate/energy-economics/statistical-review-of-world-energy.html) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 992 | [**CEPII**](https://www.cepii.fr/CEPII/en/welcome.asp) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 993 | [**CIA World Factbook**](https://www.cia.gov/the-world-factbook/) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 994 | [**Crime Brasil**](https://crimebrasil.com.br) | Data and Statistics | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Crime Brasil | `free-web` |
| 995 | [**DataInt Databook**](https://databook.dataint.net) | Data and Statistics | `domain, location` | `url` | No (New) | `free-web` |
| 996 | [**Data.gov.uk**](https://data.gov.uk) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 997 | [**DBPedia**](https://wiki.dbpedia.org) | Data and Statistics | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:DBpedia | `free-web` |
| 998 | [**European Union Open Data Portal**](https://open-data.europa.eu/en/data) | Data and Statistics | `ip` | `url` | No (New) | `free-web` |
| 999 | [**Eurostat**](https://ec.europa.eu/eurostat) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1000 | [**Freebase**](https://developers.google.com/freebase) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1001 | [**Gapminder World**](https://www.gapminder.org/data) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1002 | [**globalEDGE Database of International Business Statistics**](https://globaledge.msu.edu/tools-and-data/dibs) | Data and Statistics | `company` | `url` | No (New) | `free-web` |
| 1003 | [**Google Finance**](https://www.google.com/finance) | Data and Statistics | `company` | `url` | No (New) | `free-web` |
| 1004 | [**Google Public Data Explorer**](https://www.google.com/publicdata/directory) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1005 | [**Government of Canada Open Data**](https://open.canada.ca/en) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1006 | [**HIS Piers**](https://www.ihs.com/products/piers.html) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1007 | [**Human Development Reports**](https://hdr.undp.org/en/global-reports) | Data and Statistics | `ip` | `url` | No (New) | `free-web` |
| 1008 | [**ILO World Employment and Social Outlook Trends**](https://www.ilo.org/publications/world-employment-and-social-outlook-trends-2015) | Data and Statistics | `username` | `url` | No (New) | `free-web` |
| 1009 | [**ILOSTAT**](https://www.ilo.org/ilostat/faces/oracle/webcenter/portalapp/pagehierarchy/Page137.jspx?_afrLoop=443508925711569&clean=true#%40%3F_afrLoop%3D443508925711569%26clean%3Dtrue%26_adf.ctrl-state%3Dl4dwldaf3_9) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1010 | [**IMF World Economic Outlook Database**](https://www.imf.org/external/ns/cs.aspx?id=28) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1011 | [**Index Mundi**](https://www.indexmundi.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1012 | [**International Energy Agency Statistics**](https://www.iea.org/statistics) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1013 | [**International Labour Comparisons**](https://www.bls.gov/fls/chartbook.htm) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1014 | [**International Trade Center**](https://www.intracen.org/ByCountry.aspx) | Data and Statistics | `company` | `url` | No (New) | `free-web` |
| 1015 | [**Junar**](https://junar.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1016 | [**LandMatrix**](https://landmatrix.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1017 | [**Latinobarometro**](https://www.latinobarometro.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1018 | [**Library, University of Michigan: Statistics and Datasets**](https://www.lib.umich.edu/browse/Statistics%20and%20Data%20Sets) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1019 | [**NarcoScope**](https://narcoscope.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1020 | [**Nation Master**](https://www.nationmaster.com/statistics) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1021 | [**OECD Aid Database**](https://www.oecd.org/dac/stats/data.htm) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1022 | [**OECD Data**](https://data.oecd.org) | Data and Statistics | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:OECD Georgia | `free-web` |
| 1023 | [**OECD Factbook**](https://www.oecd-ilibrary.org/economics/oecd-factbook_18147364) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1024 | [**Palimpsest**](https://www.palimpsest.info) | Data and Statistics | `ip, company, other (transport)` | `url` | No (New) | `free-web` |
| 1025 | [**Paul Hensel’s General Informational Data Page**](https://www.paulhensel.org/dataintl.html) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1026 | [**Penn World Table**](https://www.rug.nl/research/ggdc/data/pwt/pwt-8.1) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1027 | [**Pew Research Center**](https://www.pewinternet.org/datasets) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1028 | [**Population Reference Bureau Data Finder**](https://www.prb.org/data/) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1029 | [**PRS Risk Indicators**](https://www.prsgroup.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1030 | [**SESRIC Basic Social and Economic Indicators**](https://www.sesric.org/baseind.php) | Data and Statistics | `username` | `url` | No (New) | `free-web` |
| 1031 | [**SESRIC Databases**](https://www.sesric.org/databases-index.php) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1032 | [**Statista**](https://www.statista.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1033 | [**The Atlas of Economic Complexity**](https://atlas.cid.harvard.edu) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1034 | [**The Data and Story Library**](https://lib.stat.cmu.edu/DASL) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1035 | [**Trading Economics**](https://www.tradingeconomics.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1036 | [**Transparency.org Corruption Perception Index**](https://www.transparency.org/cpi2015) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1037 | [**UAV Radar**](https://uavradar.live/) | Data and Statistics | `query / any` | `manual` | No (New) | `free-web` |
| 1038 | [**UN COMTRADE Database**](https://comtrade.un.org) | Data and Statistics | `company` | `url` | Bellingcat:UN Comtrade Database | `free-web` |
| 1039 | [**UN Data**](https://data.un.org) | Data and Statistics | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:UN Data Georgia | `free-web` |
| 1040 | [**UNCTAD Country Fact Sheets**](https://unctad.org/en/Pages/DIAE/World%20Investment%20Report/Country-Fact-Sheets.aspx) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1041 | [**UNCTAD Investment Country Profiles**](https://unctad.org/en/Pages/Publications/Investment-country-profiles.aspx) | Data and Statistics | `document` | `url` | No (New) | `free-web` |
| 1042 | [**UNCTAD STAT**](https://unctadstat.unctad.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1043 | [**UNDPs Human Development Index**](https://hdr.undp.org/en/data) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1044 | [**UNECE**](https://w3.unece.org/PXWeb/en) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1045 | [**UNESCO Institute for Statistics**](https://uis.unesco.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1046 | [**UNIDO Statistical Databases**](https://www.unido.org/resources/statistics/statistical-databases.html) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1047 | [**UNStats Social Indicators**](https://unstats.un.org/unsd/demographic/products/socind) | Data and Statistics | `username` | `url` | No (New) | `free-web` |
| 1048 | [**Upsala Conflict Data Program**](https://www.pcr.uu.se/research/UCDP) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1049 | [**US Data and Statistics**](https://www.usa.gov/statistics) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1050 | [**Vizala**](https://vizala.com) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1051 | [**WHO Data**](https://www.who.int/gho/en) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1052 | [**World Bank Data**](https://data.worldbank.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1053 | [**World Bank Data**](https://datatopics.worldbank.org/consumption/home) | Data and Statistics | `query / any` | `url` | jivoi/awesome-osint:World Bank Data | `free-web` |
| 1054 | [**World Bank Doing Business**](https://www.doingbusiness.org) | Data and Statistics | `company` | `url` | No (New) | `free-web` |
| 1055 | [**World Bank Enterprise Surveys**](https://www.enterprisesurveys.org) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1056 | [**World Integrated Trade Solution**](https://wits.worldbank.org) | Data and Statistics | `company` | `url` | No (New) | `free-web` |
| 1057 | [**WTO Statistics**](https://www.wto.org/english/res_e/statis_e/statis_e.htm) | Data and Statistics | `query / any` | `url` | No (New) | `free-web` |
| 1058 | [**Zanran**](https://zanran.com) | Data and Statistics | `query / any` | `url` | jivoi/awesome-osint:Zanran | `free-web` |
| 1059 | [**Alltop**](https://alltop.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1060 | [**Awasu**](https://www.awasu.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1061 | [**Bridge.Suumitsu**](https://bridge.suumitsu.eu) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1062 | [**ChangeDetection.io**](https://changedetection.io) | Web Monitoring | `domain` | `url` | osintshifu:changedetection.io | `free-web` |
| 1063 | [**ChangeDetection.io Open Source**](https://github.com/dgtlmoon/changedetection.io) | Web Monitoring | `domain` | `cli` | osintshifu:changedetection.io | `free-oss` |
| 1064 | [**ChangeDetection**](https://www.changedetection.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1065 | [**Deltafeed**](https://bitreading.com/deltafeed) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1066 | [**DiggReader**](https://digg.com/login?next=%2Freader) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1067 | [**FeedBooster**](https://www.qsensei.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1068 | [**Feed Filter Maker**](https://feed.janicek.co) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1069 | [**Feedly**](https://www.feedly.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1070 | [**FeedReader**](https://www.feedreader.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1071 | [**FetchRSS**](https://fetchrss.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1072 | [**Flipboard**](https://flipboard.com) | Web Monitoring | `domain` | `url` | jivoi/awesome-osint:Flipboard | `free-web` |
| 1073 | [**FollowThatPage**](https://www.followthatpage.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1074 | [**Google Alerts**](https://www.google.com/alerts) | Web Monitoring | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Google Alerts | `free-web` |
| 1075 | [**InfoMinder**](https://www.infominder.com/webminder) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1076 | [**Mention**](https://en.mention.com) | Web Monitoring | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Mention | `free-web` |
| 1077 | [**Netvibes**](https://www.netvibes.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1078 | [**Newsblur**](https://newsblur.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1079 | [**OmeaReader**](https://www.jetbrains.com/omea/reader) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1080 | [**OnWebChange**](https://onwebchange.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1081 | [**Reeder**](https://reederapp.com) | Web Monitoring | `domain` | `url` | jivoi/awesome-osint:Reeder | `free-web` |
| 1082 | [**RSS Bridge**](https://bridge.suumitsu.eu) | Web Monitoring | `domain` | `url` | jivoi/awesome-osint:Bridge.Suumitsu | `free-web` |
| 1083 | [**RSS Feed Reader**](https://chrome.google.com/webstore/detail/rss-feed-reader/pnjaodmkngahhkoihejjehlcdlnohgmp) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1084 | [**RSS Search Engine**](https://ctrlq.org/rss) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1085 | [**RSSOwl**](https://www.rssowl.org) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1086 | [**Selfoss**](https://selfoss.aditu.de) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1087 | [**Silobreaker**](https://www.silobreaker.com) | Web Monitoring | `domain` | `url` | jivoi/awesome-osint:Silobreaker | `free-web` |
| 1088 | [**Talkwalker**](https://www.talkwalker.com) | Web Monitoring | `domain` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Talkwalker | `paid / commercial` |
| 1089 | [**Topic Watch**](https://github.com/0xzerolight/topic_watch) | Web Monitoring | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1090 | [**The Old Reader**](https://theoldreader.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1091 | [**versionista**](https://versionista.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1092 | [**visualping**](https://visualping.io) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1093 | [**Wayback-Diff**](https://github.com/GeiserX/Wayback-Diff) | Web Monitoring | `domain` | `cli` | osintshifu:Wayback Diff | `free-oss` |
| 1094 | [**WebReader**](https://www.getwebreader.com) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1095 | [**WebSite Watcher**](https://www.aignes.com/index.htm) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1096 | [**Winds**](https://winds.getstream.io) | Web Monitoring | `domain` | `url` | No (New) | `free-web` |
| 1097 | [**Atom**](https://browser.ru/) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1098 | [**Brave**](https://brave.com) | Browsers | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Brave Browser | `free-web` |
| 1099 | [**Bromite**](https://www.bromite.org/) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1100 | [**CentBrowser**](https://www.centbrowser.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1101 | [**Chrome**](https://www.google.com/chrome) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1102 | [**Comodo Dragon**](https://www.comodo.com/home/browsers-toolbars/browser.php) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1103 | [**Coowon**](https://coowon.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1104 | [**Edge**](https://www.microsoft.com/en-us/windows/microsoft-edge/microsoft-edge) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1105 | [**Firefox**](https://www.mozilla.org) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1106 | [**LibreWolf**](https://librewolf.net) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1107 | [**Maxthon**](https://www.maxthon.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1108 | [**Mullvad Browser**](https://mullvad.net/en/browser) | Browsers | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1109 | [**Opera**](https://www.opera.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1110 | [**Safari**](https://www.apple.com/safari) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1111 | [**Sleipnir**](https://www.fenrir-inc.com/jp/sleipnir) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1112 | [**Slimjet**](https://www.slimjet.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1113 | [**SRWare Iron**](https://www.srware.net/en/software_srware_iron.php) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1114 | [**Tor Browser**](https://www.torproject.org/download/) | Browsers | `location, name, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Tor Browser | `free-web` |
| 1115 | [**Torch**](https://www.torchbrowser.com) | Browsers | `query / any` | `url` | osintshifu:TORCH | `free-web` |
| 1116 | [**UCBrowser**](https://www.ucweb.com) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1117 | [**Vivaldi**](https://vivaldi.com) | Browsers | `domain, name` | `url` | No (New) | `free-web` |
| 1118 | [**Waterfox**](https://www.waterfox.net/) | Browsers | `domain` | `url` | No (New) | `free-web` |
| 1119 | [**Yandex Browser**](https://browser.yandex.com/desktop/main) | Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1120 | [**A1 Website Download**](https://www.microsystools.com/products/website-download) | Offline Browsing | `domain` | `url` | No (New) | `free-web` |
| 1121 | [**Cyotek WebCopy**](https://www.cyotek.com/cyotek-webcopy) | Offline Browsing | `domain` | `url` | No (New) | `free-web` |
| 1122 | [**gmapcatcher**](https://github.com/heldersepu/gmapcatcher) | Offline Browsing | `location` | `cli` | No (New) | `free-oss` |
| 1123 | [**HTTrack**](https://www.httrack.com) | Offline Browsing | `domain, image, document` | `url` | No (New) | `free-web` |
| 1124 | [**Resolver**](https://metaproductsrevolver.com) | Offline Browsing | `query / any` | `url` | No (New) | `free-web` |
| 1125 | [**SiteSucker**](https://ricks-apps.com/osx/sitesucker/index.html) | Offline Browsing | `query / any` | `url` | No (New) | `free-web` |
| 1126 | [**WebAssistant**](https://www.proxy-offline-browser.com/download.html) | Offline Browsing | `domain` | `url` | No (New) | `free-web` |
| 1127 | [**Website Ripper Copier**](https://www.tensons.com/products/websiterippercopier) | Offline Browsing | `domain` | `url` | No (New) | `free-web` |
| 1128 | [**OffShore.cat**](https://offshore.cat/?page=vpn) | VPN Services | `query / any` | `url` | No (New) | `free-web` |
| 1129 | [**TorrentFreak List of VPNs**](https://torrentfreak.com/vpn-services-anonymous-review-2017-170304/) | VPN Services | `query / any` | `url` | No (New) | `free-web` |
| 1130 | [**VPN Comparison by That One Privacy Guy**](https://thatoneprivacysite.net/) | VPN Services | `query / any` | `url` | No (New) | `free-web` |
| 1131 | [**Aeon**](https://www.aeontimeline.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1132 | [**Arbor.js**](https://arborjs.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1133 | [**Befunky**](https://www.befunky.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1134 | [**Bizint**](https://www.bizint.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1135 | [**Cacoo**](https://cacoo.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1136 | [**Canva**](https://www.canva.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1137 | [**Chart.js**](https://www.chartjs.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1138 | [**chartblocks**](https://www.chartblocks.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1139 | [**creately**](https://creately.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1140 | [**Crossfilter**](https://square.github.io/crossfilter) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1141 | [**csvkit**](https://github.com/wireservice/csvkit) | Infographics and Data Visualization | `username` | `cli` | No (New) | `free-oss` |
| 1142 | [**D3js**](https://d3js.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1143 | [**Data Visualization Catalogue**](https://datavizcatalogue.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1144 | [**Datawrapper**](https://datawrapper.de) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1145 | [**Dropmark**](https://www.dropmark.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1146 | [**dygraphs**](https://dygraphs.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1147 | [**easely**](https://www.easel.ly) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1148 | [**Exhibit**](https://www.simile-widgets.org/exhibit) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1149 | [**Flot**](https://www.flotcharts.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1150 | [**FusionCharts**](https://www.fusioncharts.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1151 | [**Google Developers: Charts**](https://developers.google.com/chart) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1152 | [**GraphX**](https://spark.apache.org/graphx) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1153 | [**Highcharts**](https://www.highcharts.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1154 | [**Hohli**](https://charts.hohli.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1155 | [**Infogr.am**](https://infogr.am) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1156 | [**Inkscape**](https://inkscape.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1157 | [**Java Infovis Toolkit**](https://philogb.github.io/jit) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1158 | [**JpGraph**](https://jpgraph.net) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1159 | [**jqPlot**](https://www.jqplot.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1160 | [**Knoema**](https://knoema.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1161 | [**Leaflet**](https://leafletjs.com) | Infographics and Data Visualization | `location` | `url` | jivoi/awesome-osint:Leaflet | `free-web` |
| 1162 | [**Linkuroius**](https://linkurio.us) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1163 | [**Listify**](https://listify.okfnlabs.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1164 | [**LocalFocus**](https://www.localfocus.nl) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1165 | [**Lucidchart**](https://www.lucidchart.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1166 | [**Mapline**](https://mapline.com) | Infographics and Data Visualization | `location` | `url` | jivoi/awesome-osint:Mapline | `free-web` |
| 1167 | [**Nodebox**](https://www.nodebox.net) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1168 | [**Observable**](https://observablehq.com/) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1169 | [**OpenLayers**](https://openlayers.org) | Infographics and Data Visualization | `location` | `url` | jivoi/awesome-osint:OpenLayers | `free-web` |
| 1170 | [**Palladio**](https://hdlab.stanford.edu/palladio) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1171 | [**Perspective**](https://github.com/finos/perspective) | Infographics and Data Visualization | `query / any` | `cli` | No (New) | `free-oss` |
| 1172 | [**Piktochart**](https://piktochart.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1173 | [**Pixxa**](https://www.pixxa.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1174 | [**Plotly**](https://plot.ly) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1175 | [**Preceden**](https://www.preceden.com/) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1176 | [**QlikView**](https://www.visualintelligence.co.nz/qlikview) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1177 | [**Quadrigram**](https://www.quadrigram.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1178 | [**Raphael**](https://dmitrybaranovskiy.github.io/raphael) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1179 | [**RAW**](https://raw.densitydesign.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1180 | [**Snappa**](https://snappa.io) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1181 | [**StoryMap**](https://storymap.knightlab.com) | Infographics and Data Visualization | `location` | `url` | No (New) | `free-web` |
| 1182 | [**Tableau Public**](https://public.tableau.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1183 | [**Tableau**](https://www.tableau.com) | Infographics and Data Visualization | `query / any` | `url` | jivoi/awesome-osint:Tableau | `free-web` |
| 1184 | [**Textures.js**](https://riccardoscalco.github.io/textures) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1185 | [**Tik-tok**](https://datanews.github.io/tik-tok) | Infographics and Data Visualization | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:TikTok | `free-web` |
| 1186 | [**Tiki-toki**](https://www.tiki-toki.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1187 | [**Timeflow**](https://github.com/FlowingMedia/TimeFlow/wiki) | Infographics and Data Visualization | `query / any` | `cli` | No (New) | `free-oss` |
| 1188 | [**Timeline**](https://timeline.knightlab.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1189 | [**Timeline**](https://www.simile-widgets.org/timeline) | Infographics and Data Visualization | `query / any` | `url` | jivoi/awesome-osint:Timeline | `free-web` |
| 1190 | [**Timetoast**](https://www.timetoast.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1191 | [**Venngage**](https://venngage.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1192 | [**Vis.js**](https://visjs.org) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1193 | [**Visme**](https://www.visme.co) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1194 | [**Visualize Free**](https://visualizefree.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1195 | [**visually**](https://create.visual.ly) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1196 | [**Vortex**](https://www.dotmatics.com/products/vortex) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1197 | [**ZingChart**](https://www.zingchart.com) | Infographics and Data Visualization | `query / any` | `url` | No (New) | `free-web` |
| 1198 | [**Gephi**](https://gephi.org) | Social Network Analysis | `username, ip` | `url` | Bellingcat:Gephi | `free-web` |
| 1199 | [**ORA-LITE**](https://www.cmu.edu/casos-center/research/tools/) | Social Network Analysis | `username, ip` | `url` | No (New) | `free-web` |
| 1200 | [**Sentinel Visualizer**](https://www.fmsasg.com) | Social Network Analysis | `username, ip` | `url` | No (New) | `free-web` |
| 1201 | [**Visual Investigative Scenarios**](https://vis.occrp.org) | Social Network Analysis | `username, ip` | `url` | No (New) | `free-web` |
| 1202 | [**Wynyard Group**](https://wynyardgroup.com) | Social Network Analysis | `username, ip` | `url` | No (New) | `free-web` |
| 1203 | [**Abine**](https://www.abine.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1204 | [**Adium**](https://adium.im) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1205 | [**Bitwarden**](https://bitwarden.com) | Privacy and Encryption Tools | `ip` | `url` | No (New) | `free-web` |
| 1206 | [**CCleaner**](https://www.piriform.com/ccleaner) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1207 | [**Chatsecure**](https://chatsecure.org) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1208 | [**Disconnect**](https://disconnect.me) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1209 | [**Duck Duck Go Search Engine**](https://duckduckgo.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1210 | [**EncSF MP**](https://encfsmp.sourceforge.net) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1211 | [**Epic Privacy Browser**](https://www.epicbrowser.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1212 | [**Eraser**](https://eraser.heidi.ie) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1213 | [**FileVault**](https://support.apple.com/en-us/HT204837) | Privacy and Encryption Tools | `document` | `url` | No (New) | `free-web` |
| 1214 | [**Free Proxy List**](https://github.com/proxifly/free-proxy-list) | Privacy and Encryption Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 1215 | [**Ghostery**](https://www.ghostery.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1216 | [**GNU PG**](https://www.gnupg.org/download/index.html) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1217 | [**GPG Tools**](https://gpgtools.org) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1218 | [**Guardian Project**](https://guardianproject.info) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1219 | [**Guerrilla Mail**](https://www.guerrillamail.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1220 | [**Hotspot Shield**](https://www.hotspotshield.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1221 | [**HTTPs Everywhere**](https://www.eff.org/https-everywhere/) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1222 | [**I2P**](https://geti2p.net) | Privacy and Encryption Tools | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1223 | [**justdeleteme**](https://justdelete.me) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1224 | [**KeePass Password Safe**](https://keepass.info) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1225 | [**Lastpass**](https://lastpass.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1226 | [**Lockbin**](https://lockbin.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1227 | [**Mailbox**](https://mailbox.org) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1228 | [**Mailvelope**](https://www.mailvelope.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1229 | [**Master Password**](https://masterpasswordapp.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1230 | [**MetaClean**](https://github.com/Moresyl/metaclean) | Privacy and Encryption Tools | `other (transport), document` | `cli` | No (New) | `free-oss` |
| 1231 | [**Nixory**](https://nixory.sourceforge.net) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1232 | [**NoScript**](https://noscript.net) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1233 | [**Open DNS**](https://www.opendns.com/home-internet-security) | Privacy and Encryption Tools | `domain` | `url` | No (New) | `free-web` |
| 1234 | [**Open PGP**](https://www.enigmail.net/index.php/en) | Privacy and Encryption Tools | `email` | `url` | No (New) | `free-web` |
| 1235 | [**Oscobo Search Engine**](https://oscobo.co.uk) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1236 | [**OSSEC**](https://ossec.github.io) | Privacy and Encryption Tools | `company` | `url` | No (New) | `free-web` |
| 1237 | [**Panopticlick**](https://panopticlick.eff.org) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1238 | [**Peerblock**](https://forums.peerblock.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1239 | [**Pidgin**](https://www.pidgin.im) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1240 | [**Pixel Block**](https://chrome.google.com/webstore/detail/pixelblock/jmpmfcjnflbcoidlgapblgpgbilinlem) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1241 | [**Privacy.com**](https://privacy.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1242 | [**Privacy Badger**](https://www.eff.org/privacybadger) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1243 | [**Privazer**](https://privazer.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1244 | [**Proton Mail**](https://protonmail.com) | Privacy and Encryption Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:ProtonMail | `free-web` |
| 1245 | [**Qubes**](https://www.qubes-os.org) | Privacy and Encryption Tools | `query / any` | `manual` | rawfilejson/awesome-osint-arsenal:Qubes OS | `free-web` |
| 1246 | [**Securesha**](https://securesha.re) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1247 | [**Silent circle**](https://www.silentcircle.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1248 | [**Signal**](https://signal.org) | Privacy and Encryption Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Signal | `free-web` |
| 1249 | [**Snort**](https://www.snort.org) | Privacy and Encryption Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Snort | `free-web` |
| 1250 | [**Spideroak**](https://spideroak.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1251 | [**Spoof Me**](https://spoof-me.com/) | Privacy and Encryption Tools | `name` | `manual` | No (New) | `free-web` |
| 1252 | [**Steganography Online Codec**](https://www.pelock.com/products/steganography-online-codec) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1253 | [**Surveilliance Self Defense**](https://ssd.eff.org) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1254 | [**Tails**](https://tails.boum.org) | Privacy and Encryption Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Tails OS | `free-web` |
| 1255 | [**Thunderbird**](https://www.thunderbird.net/en-US/) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1256 | [**Tor Project**](https://www.torproject.org) | Privacy and Encryption Tools | `domain (.onion)` | `url` | Core:Tor Project; rawfilejson/awesome-osint-arsenal:Tor Browser | `free-web` |
| 1257 | [**uBlock Origin**](https://github.com/gorhill/uBlock) | Privacy and Encryption Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 1258 | [**Wickr**](https://wickr.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1259 | [**WOT**](https://www.mywot.com) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1260 | [**ZMail**](https://zmail.sourceforge.net) | Privacy and Encryption Tools | `query / any` | `url` | No (New) | `free-web` |
| 1261 | [**Amass**](https://github.com/owasp-amass/amass) | DNS | `domain, location, name` | `cli` | Core:Amass; osintshifu:Amass | `free-oss` |
| 1262 | [**Columbus Project**](https://github.com/elmasy-com/columbus) | DNS | `domain` | `cli` | No (New) | `free-oss` |
| 1263 | [**dnsx**](https://github.com/projectdiscovery/dnsx) | DNS | `domain, other (transport)` | `cli` | Core:dnsx; osintshifu:dnsx | `free-oss` |
| 1264 | [**Merklemap**](https://www.merklemap.com/) | DNS | `domain, location` | `url` | No (New) | `free-web` |
| 1265 | [**Subhunt**](https://github.com/ahmadouniass/Subdomains-finder-subhunt) | DNS | `domain, ip` | `cli` | No (New) | `free-oss` |
| 1266 | [**Logibook**](https://logibook.dataint.net) | Maritime | `domain, ip, company, other (transport)` | `url` | No (New) | `free-web` |
| 1267 | [**Phantom Tide**](https://github.com/tg12/phantomtide) | Maritime | `domain, location, other (transport)` | `cli` | No (New) | `free-oss` |
| 1268 | [**PortInsight.io**](https://portinsight.io/ports) | Maritime | `email, ip, other (transport)` | `url` | No (New) | `free-web` |
| 1269 | [**VesselFinder**](https://www.vesselfinder.com) | Maritime | `domain, ip, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:VesselFinder | `free-web` |
| 1270 | [**aadinternals**](https://aadinternals.com/osint) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1271 | [**ArkhamMirror**](https://github.com/mantisfury/ArkhamMirror) | Other Tools | `document` | `cli` | osintshifu:ArkhamMirror | `free-oss` |
| 1272 | [**Barcode Reader**](https://online-barcode-reader.inliteresearch.com) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1273 | [**BasedRecon**](https://github.com/iblamemateus/basedrecon) | Other Tools | `ip, company, document` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1274 | [**BeVigil-CLI**](https://github.com/Bevigil/BeVigil-OSINT-CLI) | Other Tools | `domain, image` | `cli` | No (New) | `free-oss` |
| 1275 | [**btc-toolkit**](https://github.com/devdavidejesus/btc-toolkit) | Other Tools | `location, wallet` | `cli` | No (New) | `free-oss` |
| 1276 | [**Cyberbro**](https://github.com/stanfrbd/cyberbro) | Other Tools | `ip` | `cli` | osintshifu:Cyberbro | `free-oss` |
| 1277 | [**CyberGordon**](https://cybergordon.com) | Other Tools | `ip` | `url` | No (New) | `free-web` |
| 1278 | [**CrowdSec**](https://github.com/crowdsecurity/crowdsec) | Other Tools | `ip, company, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1279 | [**Datasploit**](https://github.com/DataSploit/datasploit) | Other Tools | `username, email, domain, location` | `cli` | No (New) | `free-oss` |
| 1280 | [**Dehashed CLI**](https://github.com/hmaverickadams/DeHashed-API-Tool) | Other Tools | `email` | `cli` | No (New) | `free-oss` |
| 1281 | [**Dorkgpt**](https://www.dorkgpt.com) | Other Tools | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:DorkGPT | `free-web` |
| 1282 | [**DuckDuckGo URL scraper**](https://github.com/its0x08/duckduckgo) | Other Tools | `domain` | `cli` | No (New) | `free-oss` |
| 1283 | [**FaviconHash**](https://kriztalz.sh/favicon-hash/) | Other Tools | `domain, ip` | `url` | No (New) | `free-web` |
| 1284 | [**FOCA**](https://github.com/ElevenPaths/FOCA) | Other Tools | `document` | `cli` | rawfilejson/awesome-osint-arsenal:FOCA | `free-oss` |
| 1285 | [**Glit**](https://github.com/shadawck/glit) | Other Tools | `query / any` | `cli` | osintshifu:glit | `free-oss` |
| 1286 | [**Greynoise**](https://greynoise.io/) | Other Tools | `ip` | `url` | rawfilejson/awesome-osint-arsenal:GreyNoise | `free-web` |
| 1287 | [**IntelHub**](https://github.com/tomsec8/IntelHub) | Other Tools | `username, domain, image, wallet` | `cli` | Core:IntelHub; osintshifu:IntelHub | `free-oss` |
| 1288 | [**Hunchly**](https://www.hunch.ly/) | Other Tools | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Hunchly | `free-web` |
| 1289 | [**IntellyWeave**](https://github.com/vericle/intellyweave) | Other Tools | `domain, location` | `cli` | osintshifu:IntellyWeave | `free-oss` |
| 1290 | [**keyFinder**](https://github.com/momenbasel/keyFinder) | Other Tools | `email, domain, ip, wallet` | `cli` | No (New) | `free-oss` |
| 1291 | [**LinkScope Client**](https://github.com/AccentuSoft/LinkScope_Client) | Other Tools | `username` | `cli` | osintshifu:LinkScope Client | `free-oss` |
| 1292 | [**LinkScope**](https://accentusoft.com/) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1293 | [**Maltego**](https://www.maltego.com/) | Other Tools | `query / any` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Maltego | `paid / commercial` |
| 1294 | [**Mozilla HTTP Observatory**](https://developer.mozilla.org/en-US/observatory) | Other Tools | `domain` | `url` | No (New) | `free-web` |
| 1295 | [**Obsidian**](https://obsidian.md) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1296 | [**OpenGraph Intel (OGI)**](https://github.com/khashashin/ogi) | Other Tools | `query / any` | `cli` | osintshifu:OGI | `free-oss` |
| 1297 | [**OpenRefine**](https://github.com/OpenRefine) | Other Tools | `other (transport)` | `cli` | osintshifu:OpenRefine | `free-oss` |
| 1298 | [**Orbit**](https://github.com/s0md3v/Orbit) | Other Tools | `ip, wallet, other (transport)` | `cli` | rawfilejson/awesome-osint-arsenal:Orbit | `free-oss` |
| 1299 | [**OSINT Framework**](https://osintframework.com/) | Other Tools | `domain` | `url` | Core:OSINT Framework | `free-web` |
| 1300 | [**OSINT-Tool**](https://www.osint-tool.com/) | Other Tools | `domain, image` | `manual` | No (New) | `free-web` |
| 1301 | [**OSINT Toolkit**](https://github.com/ayxkaddd/Osint-ToolKit) | Other Tools | `username, email, phone, domain` | `cli` | No (New) | `free-oss` |
| 1302 | [**OSINT.SH**](https://osint.sh/) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1303 | [**OsintStalker**](https://github.com/milo2012/osintstalker) | Other Tools | `username, location, image` | `cli` | No (New) | `free-oss` |
| 1304 | [**Outwit**](https://www.outwit.com) | Other Tools | `image` | `url` | No (New) | `free-web` |
| 1305 | [**PGPKeyAnalyser**](https://kriztalz.sh/pgp-key-analyser/) | Other Tools | `email, other (transport), document` | `url` | No (New) | `free-web` |
| 1306 | [**Parse Everything**](https://github.com/zenkdom/parse-everything-global) | Other Tools | `domain` | `cli` | No (New) | `free-oss` |
| 1307 | [**Photon**](https://github.com/s0md3v/Photon) | Other Tools | `domain, image` | `cli` | osintshifu:Photon | `free-oss` |
| 1308 | [**Pyba**](https://github.com/fauvidoTechnologies/PyBrowserAutomation/) | Other Tools | `domain` | `cli` | No (New) | `free-oss` |
| 1309 | [**pygreynoise**](https://github.com/GreyNoise-Intelligence/pygreynoise) | Other Tools | `query / any` | `cli` | osintshifu:pygreynoise | `free-oss` |
| 1310 | [**QuickCode**](https://quickcode.io/) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1311 | [**ReconFTW**](https://github.com/six2dez/reconftw) | Other Tools | `query / any` | `cli` | osintshifu:reconFTW | `free-oss` |
| 1312 | [**Router Passwords**](https://www.routerpasswords.com) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1313 | [**SerpApi**](https://serpapi.com/) | Other Tools | `ip` | `url` | No (New) | `free-web` |
| 1314 | [**SerpScan**](https://github.com/Alaa-abdulridha/SerpScan) | Other Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 1315 | [**Sintelix**](https://sintelix.com/) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1316 | [**sn0int**](https://github.com/kpcyrd/sn0int) | Other Tools | `query / any` | `cli` | osintshifu:sn0int | `free-oss` |
| 1317 | [**SpiderFoot**](https://github.com/smicallef/spiderfoot) | Other Tools | `username` | `cli` | Core:SpiderFoot; osintshifu:SpiderFoot | `free-oss` |
| 1318 | [**SpiderFoot**](https://www.spiderfoot.net) | Other Tools | `ip, image` | `url` | Core:SpiderFoot | `free-web` |
| 1319 | [**SpiderSuite**](https://github.com/3nock/SpiderSuite) | Other Tools | `domain` | `cli` | No (New) | `free-oss` |
| 1320 | [**Sub3 Suite**](https://github.com/3nock/sub3suite) | Other Tools | `location` | `cli` | No (New) | `free-oss` |
| 1321 | [**Text Machine**](https://textmachine.org/en/text-tools/cipher-identifier) | Other Tools | `query / any` | `url` | No (New) | `free-web` |
| 1322 | [**The Harvester**](https://github.com/laramies/theHarvester) | Other Tools | `email, domain, ip, name` | `cli` | Core:theHarvester; osintshifu:theHarvester | `free-oss` |
| 1323 | [**Unfurl**](https://dfir.blog/unfurl/) | Other Tools | `domain, document` | `url` | rawfilejson/awesome-osint-arsenal:Unfurl | `free-web` |
| 1324 | [**Waybackurls**](https://github.com/tomnomnom/waybackurls) | Other Tools | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:waybackurls | `free-oss` |
| 1325 | [**Zen**](https://github.com/s0md3v/Zen) | Other Tools | `username, email, domain, location` | `cli` | No (New) | `free-oss` |
| 1326 | [**Threat Actor Usernames**](https://threatactorusernames.com/) | Threat Intelligence | `username, ip, name, domain (.onion)` | `url` | jivoi/awesome-osint:Threat Actor Username Search | `free-web` |
| 1327 | [**defend.network**](https://defend.network) | Threat Intelligence | `ip, image` | `manual` | No (New) | `free-web` |
| 1328 | [**DFIR Platform**](https://platform.dfir-lab.ch) | Threat Intelligence | `email, domain, ip` | `manual` | No (New) | `freemium / free-tier` |
| 1329 | [**Dread Scraper**](https://github.com/NPCmillionaire/dread-scraper) | Threat Intelligence | `domain, ip` | `cli` | No (New) | `free-oss` |
| 1330 | [**GitGuardian - Public GitHub Monitoring**](https://www.gitguardian.com/monitor-public-github-for-secrets) | Threat Intelligence | `username, ip, company, domain (.onion)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1331 | [**onion-lookup**](https://onion.ail-project.org/) | Threat Intelligence | `ip, location, other (transport), domain (.onion)` | `url` | osintshifu:onion-lookup | `free-web` |
| 1332 | [**OnionScan**](https://github.com/s-rah/onionscan) | Threat Intelligence | `domain, ip, domain (.onion)` | `cli` | rawfilejson/awesome-osint-arsenal:OnionScan | `free-oss` |
| 1333 | [**MalwareIntel**](https://malwareintel.es) | Threat Intelligence | `ip` | `url` | No (New) | `free-web` |
| 1334 | [**Malwagon**](https://malwagon.com) | Threat Intelligence | `domain, ip, company, document` | `manual` | No (New) | `freemium / free-tier` |
| 1335 | [**OTX AlienVault**](https://otx.alienvault.com/) | Threat Intelligence | `ip` | `url` | No (New) | `free-web` |
| 1336 | [**Pharos AI**](https://conflicts.app) | Threat Intelligence | `ip, location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1337 | [**PhishingSecLists**](https://github.com/spmedia/PhishingSecLists) | Threat Intelligence | `domain, ip, wallet` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1338 | [**STIX Viewer**](https://stix-viewer.threatlandscape.io/) | Threat Intelligence | `ip` | `url` | No (New) | `free-web` |
| 1339 | [**Taranis AI**](https://github.com/taranis-ai/taranis-ai) | Threat Intelligence | `email, domain, ip` | `cli` | osintshifu:Taranis AI | `free-oss` |
| 1340 | [**Threat Actor Usernames Scrape**](https://github.com/spmedia/Threat-Actor-Usernames-Scrape) | Threat Intelligence | `username, ip, name, domain (.onion)` | `cli` | jivoi/awesome-osint:Threat Actor Usernames Scrape | `free-oss` |
| 1341 | [**ThreatLens**](https://github.com/AbdaullahAG/Threat_Intel_Project) | Threat Intelligence | `domain, ip` | `cli` | No (New) | `free-oss` |
| 1342 | [**VoidAccess**](https://github.com/KatrielMoses/voidaccess) | Threat Intelligence | `domain, ip, wallet, other (transport)` | `cli` | osintshifu:VoidAccess | `free-oss` |
| 1343 | [**Voidly Censorship Index**](https://voidly.ai/censorship-index) | Threat Intelligence | `domain, ip, other (transport)` | `mcp_agent` | No (New) | `free-web` |
| 1344 | [**lol_monitor**](https://github.com/misiektoja/lol_monitor) | Gaming Platforms | `email, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1345 | [**psn_monitor**](https://github.com/misiektoja/psn_monitor) | Gaming Platforms | `email, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1346 | [**steam_monitor**](https://github.com/misiektoja/steam_monitor) | Gaming Platforms | `username, email, ip, domain (.onion)` | `cli` | osintshifu:Steam Monitor | `free-oss` |
| 1347 | [**xbox_monitor**](https://github.com/misiektoja/xbox_monitor) | Gaming Platforms | `email, ip, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1348 | [**lastfm_monitor**](https://github.com/misiektoja/lastfm_monitor) | Music Streaming Services | `email, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1349 | [**spotify_profile_monitor**](https://github.com/misiektoja/spotify_profile_monitor) | Music Streaming Services | `email, ip, image, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1350 | [**spotify_monitor**](https://github.com/misiektoja/spotify_monitor) | Music Streaming Services | `email, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 1351 | [**Amazing mind reader reveals his ‘gift’**](https://www.youtube.com/watch?v=F7pYHN9iC9I) | OSINT Videos | `image` | `url` | No (New) | `free-web` |
| 1352 | [**Bendobrown**](https://www.youtube.com/c/Bendobrown) | OSINT Videos | `image` | `url` | No (New) | `free-web` |
| 1353 | [**Data to Go**](https://www.youtube.com/watch?v=_YRs28yBYuI) | OSINT Videos | `image` | `url` | No (New) | `free-web` |
| 1354 | [**SANS OSINT Summit 2021 (Playlist)**](https://www.youtube.com/playlist?list=PLs4eo9Tja8bj3jJvv42LxOkhc2_ylpS9y) | OSINT Videos | `image` | `url` | No (New) | `free-web` |
| 1355 | [**See how easily freaks can take over your life**](https://www.youtube.com/watch?v=Rn4Rupla11M) | OSINT Videos | `image` | `url` | No (New) | `free-web` |
| 1356 | [**Bellingcat**](https://www.bellingcat.com/) | OSINT Blogs | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:Bellingcat | `reference / learning` |
| 1357 | [**eInvestigator**](https://www.einvestigator.com/) | OSINT Blogs | `domain (.onion)` | `reference` | No (New) | `reference / learning` |
| 1358 | [**IntelTechniques**](https://inteltechniques.com/) | OSINT Blogs | `query / any` | `reference` | Core:IntelTechniques | `reference / learning` |
| 1359 | [**NixIntel**](https://nixintel.info/) | OSINT Blogs | `query / any` | `reference` | No (New) | `reference / learning` |
| 1360 | [**OSINT Techniques**](https://www.osinttechniques.com/blog) | OSINT Blogs | `query / any` | `reference` | Core:OSINT Techniques | `reference / learning` |
| 1361 | [**OSINT Ambition Publication**](https://publication.osintambition.org/) | OSINT Blogs | `query / any` | `reference` | No (New) | `reference / learning` |
| 1362 | [**OSINT Team**](https://www.osintteam.com/) | OSINT Blogs | `query / any` | `reference` | No (New) | `reference / learning` |
| 1363 | [**OSINTCurious**](https://osintcurio.us/) | OSINT Blogs | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:OSINT Curious | `reference / learning` |
| 1364 | [**Sector035**](https://sector035.nl/) | OSINT Blogs | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:Sector035 Week in OSINT | `reference / learning` |
| 1365 | [**Skopenow**](https://www.skopenow.com/news) | OSINT Blogs | `query / any` | `reference` | No (New) | `reference / learning` |
| 1366 | [**Social Links**](https://blog.sociallinks.io/) | OSINT Blogs | `username` | `reference` | No (New) | `reference / learning` |
| 1367 | [**EUvsDisinfo**](https://euvsdisinfo.eu/category/blog/feed/) | OSINT RSS Feeds | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:EU vs Disinfo | `free-web` |
| 1368 | [**Fake News – Inforrm's Blog**](https://inforrm.org/tag/fake-news/feed/) | OSINT RSS Feeds | `image` | `url` | No (New) | `free-web` |
| 1369 | [**Krebs on Security**](https://krebsonsecurity.com/feed/) | OSINT RSS Feeds | `email, ip` | `url` | No (New) | `free-web` |
| 1370 | [**OSINT Combine Blog**](https://www.osintcombine.com/blog) | OSINT RSS Feeds | `company` | `url` | No (New) | `free-web` |
| 1371 | [**SANS Internet Storm Center Diary (Full Text)**](https://isc.sans.edu/rssfeed_full.xml) | OSINT RSS Feeds | `ip` | `url` | No (New) | `free-web` |
| 1372 | [**The Citizen Lab**](https://citizenlab.ca/feed/) | OSINT RSS Feeds | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1373 | [**Trace Labs Blog**](https://www.tracelabs.org/blog/rss.xml) | OSINT RSS Feeds | `ip, name` | `url` | No (New) | `free-web` |
| 1374 | [**appsec.fyi OSINT Resources**](https://appsec.fyi/osint.html) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1375 | [**Aware-online.com**](https://www.aware-online.com/en/osint-tools) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1376 | [**Bellingcat's Online Investigation Toolkit**](https://bit.ly/bcattools) | Other Resources | `query / any` | `url` | Core:Bellingcat's Online Investigation Toolkit | `free-web` |
| 1377 | [**Bellingcat Online Researcher Survey: Tool Wishes**](https://docs.google.com/spreadsheets/d/1vNJRMrlwI7i06diBJtRJWrvt4YuPOqlbUV5o00P_YmE/edit#gid=1378107220) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1378 | [**Cipherstick**](https://cipherstick.tech) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1379 | [**OSINT Dojo**](https://www.osintdojo.com/resources/) | Other Resources | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:OSINT Dojo | `free-web` |
| 1380 | [**OSINT Belarus**](https://t.me/s/osintby) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1381 | [**These Are the Tools Open Source Researchers Say They Need**](https://www.bellingcat.com/resources/2022/08/12/these-are-the-tools-open-source-researchers-say-they-need/) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1382 | [**OSINT Updates - a free weekly newsletter for OSINTers**](https://osintupdates.com/) | Other Resources | `query / any` | `url` | No (New) | `free-web` |
| 1383 | [**awesome-anti-forensic**](https://github.com/remiflavien1/awesome-anti-forensic) | Related Awesome Lists | `document` | `reference` | No (New) | `reference / learning` |
| 1384 | [**awesome-ctf**](https://github.com/apsdehal/awesome-ctf) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1385 | [**awesome-forensics**](https://github.com/Cugu/awesome-forensics) | Related Awesome Lists | `document` | `reference` | No (New) | `reference / learning` |
| 1386 | [**awesome-hacking**](https://github.com/carpedm20/awesome-hacking) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1387 | [**awesome-honeypots**](https://github.com/paralax/awesome-honeypots) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1388 | [**awesome-incident-response**](https://github.com/meirwah/awesome-incident-response) | Related Awesome Lists | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:awesome-incident-response | `reference / learning` |
| 1389 | [**awesome-lockpicking**](https://github.com/fabacab/awesome-lockpicking) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1390 | [**awesome-malware-analysis**](https://github.com/rshipp/awesome-malware-analysis) | Related Awesome Lists | `ip, other (transport)` | `reference` | rawfilejson/awesome-osint-arsenal:awesome-malware-analysis | `reference / learning` |
| 1391 | [**awesome-pentest**](https://github.com/enaqx/awesome-pentest) | Related Awesome Lists | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:awesome-pentest | `reference / learning` |
| 1392 | [**awesome-privacy**](https://github.com/Lissy93/awesome-privacy/) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1393 | [**awesome-sec-talks**](https://github.com/PaulSec/awesome-sec-talks) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1394 | [**awesome-security**](https://github.com/sbilly/awesome-security) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1395 | [**awesome-threat-intelligence**](https://github.com/hslatman/awesome-threat-intelligence) | Related Awesome Lists | `ip` | `reference` | No (New) | `reference / learning` |
| 1396 | [**infosec reference**](https://github.com/rmusser01/Infosec_Reference) | Related Awesome Lists | `company` | `reference` | No (New) | `reference / learning` |
| 1397 | [**OSINT-BIBLE**](https://github.com/frangelbarrera/OSINT-BIBLE) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 1398 | [**personal-security-checklist**](https://github.com/Lissy93/personal-security-checklist) | Related Awesome Lists | `name` | `reference` | No (New) | `reference / learning` |
| 1399 | [**SecLists**](https://github.com/danielmiessler/SecLists) | Related Awesome Lists | `domain` | `reference` | rawfilejson/awesome-osint-arsenal:SecLists | `reference / learning` |
| 1400 | [**security-list**](https://github.com/zbetcheckin/Security_list) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |

### Part H — `awelist/awesome-osint` (All 45 Entries)

| # | Tool | Category | PARALLAX Accepts | Mode | Overlap | Cost / Policy Status |
|---|---|---|---|---|---|---|
| 1 | [**OSINT Framework**](https://osintframework.com/) | General OSINT Resources | `username, email, ip` | `url` | Core:OSINT Framework | `free-web` |
| 2 | [**Bellingcat’s OSINT Tools**](https://www.bellingcat.com/resources/) | General OSINT Resources | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Bellingcat's Online Investigations Toolkit | `free-web` |
| 3 | [**IntelTechniques**](https://inteltechniques.com/) | General OSINT Resources | `query / any` | `url` | Core:IntelTechniques | `free-web` |
| 4 | [**Maltego**](https://www.maltego.com/) | General OSINT Resources | `document` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Maltego | `paid / commercial` |
| 5 | [**Google Dorking Database**](https://www.exploit-db.com/google-hacking-database) | Search Engines & Indexes | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Google Hacking Database (GHDB) | `free-web` |
| 6 | [**Shodan**](https://www.shodan.io/) | Search Engines & Indexes | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Shodan | `free-web` |
| 7 | [**Censys**](https://censys.io/) | Search Engines & Indexes | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Censys | `free-web` |
| 8 | [**Pipl**](https://pipl.com/) | People Search | `domain, name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Pipl | `paid / commercial` |
| 9 | [**BeenVerified**](https://www.beenverified.com/) | People Search | `username, name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:BeenVerified | `paid / commercial` |
| 10 | [**Whoogle**](https://github.com/benbusby/whoogle-search) | People Search | `name` | `cli` | Core:Whoogle | `free-oss` |
| 11 | [**Social Searcher**](https://www.social-searcher.com/) | Social Media Investigation | `username, ip, image` | `url` | Bellingcat:Social Searcher | `free-web` |
| 12 | [**Spoonbill**](https://spoonbill.io/) | Social Media Investigation | `username, image, document` | `url` | No (New) | `free-web` |
| 13 | [**Xquik**](https://github.com/Xquik-dev/x-twitter-scraper) | Social Media Investigation | `username, ip, location, image` | `cli` | Core:Xquik | `free-oss` |
| 14 | [**Smihub / Dumpor (Instagram)**](https://dumpor.com/) | Social Media Investigation | `username, image` | `url` | No (New) | `free-web` |
| 15 | [**Google Earth**](https://earth.google.com/) | Geolocation & Maps | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:Google Earth | `free-web` |
| 16 | [**Sentinel Hub EO Browser**](https://apps.sentinel-hub.com/eo-browser) | Geolocation & Maps | `location, image` | `url` | Core:Sentinel Hub EO Browser | `free-web` |
| 17 | [**Mapillary**](https://www.mapillary.com/) | Geolocation & Maps | `location, image` | `url` | Core:Mapillary | `free-web` |
| 18 | [**SunCalc**](https://www.suncalc.org/) | Geolocation & Maps | `location` | `url` | Core:SunCalc | `free-web` |
| 19 | [**FotoForensics**](https://fotoforensics.com/) | Image & Video Analysis | `image, document` | `url` | Core:FotoForensics | `free-web` |
| 20 | [**YouTube DataViewer (Amnesty)**](https://citizenevidence.amnestyusa.org/) | Image & Video Analysis | `image` | `url` | Core:YouTube DataViewer (Amnesty) | `free-web` |
| 21 | [**InVID Toolkit**](https://www.invid-project.eu/tools-and-services/invid-verification-plugin/) | Image & Video Analysis | `image` | `manual` | Core:InVID Toolkit | `free-web` |
| 22 | [**TinEye**](https://tineye.com/) | Image & Video Analysis | `image` | `url` | Core:TinEye | `free-web` |
| 23 | [**WHOIS Lookup (ICANN)**](https://lookup.icann.org/) | Domain & DNS Tools | `domain` | `url` | Core:WHOIS Lookup (ICANN) | `free-web` |
| 24 | [**ViewDNS**](https://viewdns.info/) | Domain & DNS Tools | `domain, ip` | `url` | Core:ViewDNS; jivoi/awesome-osint:ViewDNS.info | `free-web` |
| 25 | [**DNSDumpster**](https://dnsdumpster.com/) | Domain & DNS Tools | `domain` | `url` | Core:DNSDumpster | `free-web` |
| 26 | [**IPinfo**](https://ipinfo.io/) | IP & Network Intelligence | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:IPinfo | `free-web` |
| 27 | [**SecurityTrails**](https://securitytrails.com/) | IP & Network Intelligence | `domain, ip, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:SecurityTrails | `free-web` |
| 28 | [**AbuseIPDB**](https://www.abuseipdb.com/) | IP & Network Intelligence | `ip` | `url` | rawfilejson/awesome-osint-arsenal:AbuseIPDB | `free-web` |
| 29 | [**Ahmia**](https://ahmia.fi/) | Dark Web OSINT | `domain, domain (.onion)` | `url` | Core:Ahmia | `free-web` |
| 30 | [**OnionLand**](https://onionlandsearchengine.com/) | Dark Web OSINT | `domain, domain (.onion)` | `url` | Core:OnionLand; rawfilejson/awesome-osint-arsenal:OnionLand Search | `free-web` |
| 31 | [**Tor Project**](https://www.torproject.org/) | Dark Web OSINT | `domain, ip, domain (.onion)` | `url` | Core:Tor Project; rawfilejson/awesome-osint-arsenal:Tor Browser | `free-web` |
| 32 | [**SpiderFoot**](https://www.spiderfoot.net/) | OSINT Automation | `query / any` | `url` | Core:SpiderFoot | `free-web` |
| 33 | [**Recon-ng**](https://github.com/lanmaster53/recon-ng) | OSINT Automation | `domain` | `cli` | Core:Recon-ng; osintshifu:Recon-ng | `free-oss` |
| 34 | [**Metagoofil**](https://github.com/laramies/metagoofil) | OSINT Automation | `document` | `cli` | Core:Metagoofil | `free-oss` |
| 35 | [**GHunt**](https://github.com/mxrch/GHunt) | OSINT Automation | `query / any` | `cli` | Core:GHunt; osintshifu:GHunt | `free-oss` |
| 36 | [**The Hitchhiker’s Guide to OSINT**](https://osint.guide/) | Training & Guides | `query / any` | `reference` | Core:The Hitchhiker's Guide to OSINT | `reference / learning` |
| 37 | [**OSINT Techniques by Michael Bazzell**](https://inteltechniques.com/book1.html) | Training & Guides | `query / any` | `reference` | No (New) | `reference / learning` |
| 38 | [**Bellingcat’s Guide to OSINT**](https://www.bellingcat.com/resources/how-tos/) | Training & Guides | `query / any` | `reference` | No (New) | `reference / learning` |
| 39 | [**r/OSINT (Reddit)**](https://www.reddit.com/r/OSINT/) | Communities & Directories | `username` | `reference` | No (New) | `reference / learning` |
| 40 | [**Trace Labs**](https://www.tracelabs.org/) | Communities & Directories | `name` | `reference` | rawfilejson/awesome-osint-arsenal:Trace Labs OSINT VM | `reference / learning` |
| 41 | [**OSINTCurio.us**](https://osintcurio.us/) | Communities & Directories | `name` | `reference` | rawfilejson/awesome-osint-arsenal:OSINT Curious | `reference / learning` |
| 42 | [**Awesome Privacy**](https://github.com/brandonhimpfen/awesome-privacy) | Related Awesome Lists | `query / any` | `reference` | jivoi/awesome-osint:awesome-privacy | `reference / learning` |
| 43 | [**Awesome Journalism**](https://github.com/brandonhimpfen/awesome-journalism) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 44 | [**Awesome Surveillance**](https://github.com/brandonhimpfen/awesome-surveillance) | Related Awesome Lists | `query / any` | `reference` | No (New) | `reference / learning` |
| 45 | [**Awesome Threat Intelligence**](https://github.com/brandonhimpfen/awesome-threat-intelligence) | Related Awesome Lists | `ip` | `reference` | jivoi/awesome-osint:awesome-threat-intelligence | `reference / learning` |

### Part I — `HuffmanMainNode/Curated-Modern-OSINT-Tools` (All 228 Repositories (`232` submodule refs))

| # | Tool | Category | PARALLAX Accepts | Mode | Overlap | Cost / Policy Status |
|---|---|---|---|---|---|---|
| 1 | [**sherlock-project/sherlock**](https://github.com/sherlock-project/sherlock) | Popular OSINT Tools | `username, ip, image, name` | `cli` | osintshifu:Sherlock | `free-oss` |
| 2 | [**koala73/worldmonitor**](https://github.com/koala73/worldmonitor) | Popular OSINT Tools | `location, image, domain (.onion)` | `cli` | osintshifu:World Monitor | `free-oss` |
| 3 | [**lissy93/web-check**](https://github.com/lissy93/web-check) | Popular OSINT Tools | `domain` | `cli` | osintshifu:Web-Check | `free-oss` |
| 4 | [**soxoj/maigret**](https://github.com/soxoj/maigret) | Popular OSINT Tools | `username, name` | `cli` | osintshifu:Maigret | `free-oss` |
| 5 | [**jivoi/awesome-osint**](https://github.com/jivoi/awesome-osint) | Popular OSINT Tools | `query / any` | `cli` | Core:jivoi/awesome-osint; rawfilejson/awesome-osint-arsenal:Awesome OSINT (GitHub) | `free-oss` |
| 6 | [**qeeqbox/social-analyzer**](https://github.com/qeeqbox/social-analyzer) | Popular OSINT Tools | `username, domain, image, name` | `cli` | osintshifu:Social Analyzer | `free-oss` |
| 7 | [**gildas-lormeau/SingleFile**](https://github.com/gildas-lormeau/SingleFile) | Popular OSINT Tools | `domain, other (transport), document` | `cli` | osintshifu:SingleFile | `free-oss` |
| 8 | [**mxrch/GHunt**](https://github.com/mxrch/GHunt) | Popular OSINT Tools | `query / any` | `cli` | osintshifu:GHunt | `free-oss` |
| 9 | [**smicallef/spiderfoot**](https://github.com/smicallef/spiderfoot) | Popular OSINT Tools | `ip, location, image` | `cli` | osintshifu:SpiderFoot | `free-oss` |
| 10 | [**sundowndev/phoneinfoga**](https://github.com/sundowndev/phoneinfoga) | Popular OSINT Tools | `phone, location` | `cli` | osintshifu:PhoneInfoga | `free-oss` |
| 11 | [**laramies/theHarvester**](https://github.com/laramies/theHarvester) | Popular OSINT Tools | `domain, name` | `cli` | osintshifu:theHarvester | `free-oss` |
| 12 | [**twintproject/twint**](https://github.com/twintproject/twint) | Popular OSINT Tools | `username` | `cli` | rawfilejson/awesome-osint-arsenal:Twint | `free-oss` |
| 13 | [**mukul975/Anthropic-Cybersecurity-Skills**](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | Popular OSINT Tools | `username, domain, location` | `mcp_agent` | osintshifu:Anthropic Cybersecurity Skills | `free-oss` |
| 14 | [**owasp-amass/amass**](https://github.com/owasp-amass/amass) | Popular OSINT Tools | `location, image` | `cli` | osintshifu:Amass | `free-oss` |
| 15 | [**HunxByts/GhostTrack**](https://github.com/HunxByts/GhostTrack) | Popular OSINT Tools | `location` | `cli` | No (New) | `free-oss` |
| 16 | [**jp-220738/OsintInteractive**](https://github.com/jp-220738/OsintInteractive) | Hidden Gems / Niche Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 17 | [**Chintan2604/forensic**](https://github.com/Chintan2604/forensic) | Hidden Gems / Niche Tools | `ip, document` | `cli` | No (New) | `free-oss` |
| 18 | [**simplefastfunnels254/tg-cybersec**](https://github.com/simplefastfunnels254/tg-cybersec) | Hidden Gems / Niche Tools | `username, company` | `cli` | No (New) | `free-oss` |
| 19 | [**TriggerMinds/antigravity-lobby-belangen-mapping-team**](https://github.com/TriggerMinds/antigravity-lobby-belangen-mapping-team) | Hidden Gems / Niche Tools | `location` | `cli` | No (New) | `free-oss` |
| 20 | [**elliotwutingfeng/EstonianInternetFoundationDomains**](https://github.com/elliotwutingfeng/EstonianInternetFoundationDomains) | Hidden Gems / Niche Tools | `domain, ip, document` | `cli` | No (New) | `free-oss` |
| 21 | [**elliotwutingfeng/InternetstiftelsenDomains**](https://github.com/elliotwutingfeng/InternetstiftelsenDomains) | Hidden Gems / Niche Tools | `domain, ip, document` | `cli` | No (New) | `free-oss` |
| 22 | [**milos106/icovazby**](https://github.com/milos106/icovazby) | Hidden Gems / Niche Tools | `domain, company` | `cli` | No (New) | `free-oss` |
| 23 | [**vidithq/vidit**](https://github.com/vidithq/vidit) | Hidden Gems / Niche Tools | `domain, location` | `cli` | osintshifu:Vidit | `free-oss` |
| 24 | [**alaskaintel/alaskaintel-json**](https://github.com/alaskaintel/alaskaintel-json) | Hidden Gems / Niche Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 25 | [**EvezArt/evez-engine**](https://github.com/EvezArt/evez-engine) | Hidden Gems / Niche Tools | `ip` | `cli` | No (New) | `free-oss` |
| 26 | [**giovabal/pulpit**](https://github.com/giovabal/pulpit) | Hidden Gems / Niche Tools | `username, ip, location` | `cli` | osintshifu:Pulpit | `free-oss` |
| 27 | [**SobralCybersec/APIKeyScanner**](https://github.com/SobralCybersec/APIKeyScanner) | Hidden Gems / Niche Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 28 | [**badjoke-lab/historical-exchange-index**](https://github.com/badjoke-lab/historical-exchange-index) | Hidden Gems / Niche Tools | `company, wallet` | `cli` | No (New) | `free-oss` |
| 29 | [**gabrielcoghi-rgb/spectre-graph**](https://github.com/gabrielcoghi-rgb/spectre-graph) | Hidden Gems / Niche Tools | `query / any` | `cli` | No (New) | `free-oss` |
| 30 | [**arabasta75/infowitz-cib-tiktok**](https://github.com/arabasta75/infowitz-cib-tiktok) | Hidden Gems / Niche Tools | `username, ip` | `cli` | No (New) | `free-oss` |
| 31 | [**calesthio/Crucix**](https://github.com/calesthio/Crucix) | AI-Powered OSINT Agents | `name` | `cli` | osintshifu:Crucix | `free-oss` |
| 32 | [**BigBodyCobain/Shadowbroker**](https://github.com/BigBodyCobain/Shadowbroker) | AI-Powered OSINT Agents | `location, image, company` | `mcp_agent` | osintshifu:Shadowbroker | `free-oss` |
| 33 | [**samugit83/redamon**](https://github.com/samugit83/redamon) | AI-Powered OSINT Agents | `query / any` | `cli` | osintshifu:redamon | `free-oss` |
| 34 | [**ythx-101/x-tweet-fetcher**](https://github.com/ythx-101/x-tweet-fetcher) | AI-Powered OSINT Agents | `username` | `mcp_agent` | osintshifu:X Tweet Fetcher | `free-oss` |
| 35 | [**0xSteph/pentest-ai**](https://github.com/0xSteph/pentest-ai) | AI-Powered OSINT Agents | `query / any` | `mcp_agent` | osintshifu:Pentest AI | `free-oss` |
| 36 | [**OpenOSINT/OpenOSINT**](https://github.com/OpenOSINT/OpenOSINT) | AI-Powered OSINT Agents | `query / any` | `mcp_agent` | osintshifu:OpenOSINT | `free-oss` |
| 37 | [**christinminor459/OnionClaw**](https://github.com/christinminor459/OnionClaw) | AI-Powered OSINT Agents | `domain, ip, domain (.onion)` | `mcp_agent` | No (New) | `free-oss` |
| 38 | [**0xNyk/xint**](https://github.com/0xNyk/xint) | AI-Powered OSINT Agents | `username` | `mcp_agent` | osintshifu:xint | `free-oss` |
| 39 | [**7WaySecurity/ai_osint**](https://github.com/7WaySecurity/ai_osint) | AI-Powered OSINT Agents | `username, email, ip, domain (.onion)` | `mcp_agent` | No (New) | `free-oss` |
| 40 | [**projectdiscovery/subfinder**](https://github.com/projectdiscovery/subfinder) | Expanded OSINT Toolkit | `domain` | `cli` | osintshifu:Subfinder | `free-oss` |
| 41 | [**lockfale/OSINT-Framework**](https://github.com/lockfale/OSINT-Framework) | Expanded OSINT Toolkit | `query / any` | `cli` | No (New) | `free-oss` |
| 42 | [**yogeshojha/rengine**](https://github.com/yogeshojha/rengine) | Expanded OSINT Toolkit | `domain, image, wallet` | `cli` | osintshifu:reNgine | `free-oss` |
| 43 | [**six2dez/reconftw**](https://github.com/six2dez/reconftw) | Expanded OSINT Toolkit | `domain` | `cli` | osintshifu:reconFTW | `free-oss` |
| 44 | [**j3ssie/osmedeus**](https://github.com/j3ssie/osmedeus) | Expanded OSINT Toolkit | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:osmedeus | `free-oss` |
| 45 | [**arn-c0de/Crawllama**](https://github.com/arn-c0de/Crawllama) | Next-Era & Innovative AI OSINT Tools | `domain` | `mcp_agent` | No (New) | `free-oss` |
| 46 | [**bm-github/owasp-social-osint-agent**](https://github.com/bm-github/owasp-social-osint-agent) | Next-Era & Innovative AI OSINT Tools | `username, domain, ip, location` | `cli` | osintshifu:OWASP Social OSINT Agent | `free-oss` |
| 47 | [**smixs/osint-skill**](https://github.com/smixs/osint-skill) | Next-Era & Innovative AI OSINT Tools | `location, name, document` | `mcp_agent` | osintshifu:OSINT Skill | `free-oss` |
| 48 | [**pete731/sati**](https://github.com/pete731/sati) | Next-Era & Innovative AI OSINT Tools | `wallet` | `mcp_agent` | No (New) | `free-oss` |
| 49 | [**winless-boozing857/agent-lens**](https://github.com/winless-boozing857/agent-lens) | Next-Era & Innovative AI OSINT Tools | `document` | `cli` | No (New) | `free-oss` |
| 50 | [**dublen5269/Sicry**](https://github.com/dublen5269/Sicry) | Next-Era & Innovative AI OSINT Tools | `ip, domain (.onion)` | `mcp_agent` | No (New) | `free-oss` |
| 51 | [**doniboyd/IOC-Checker-Pro**](https://github.com/doniboyd/IOC-Checker-Pro) | Next-Era & Innovative AI OSINT Tools | `ip` | `cli` | No (New) | `free-oss` |
| 52 | [**luoyinhu/MetaViewer**](https://github.com/luoyinhu/MetaViewer) | Next-Era & Innovative AI OSINT Tools | `domain, image, document` | `cli` | No (New) | `free-oss` |
| 53 | [**elliotwutingfeng/ThreatFox-IOC-IPs**](https://github.com/elliotwutingfeng/ThreatFox-IOC-IPs) | Next-Era & Innovative AI OSINT Tools | `ip` | `cli` | No (New) | `free-oss` |
| 54 | [**AXRoux/OSINT-Assistant**](https://github.com/AXRoux/OSINT-Assistant) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 55 | [**ExploitCraft/ReconNinja**](https://github.com/ExploitCraft/ReconNinja) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `username, domain, ip` | `cli` | No (New) | `free-oss` |
| 56 | [**forensic-toolkit/recops**](https://github.com/forensic-toolkit/recops) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `image, document` | `cli` | No (New) | `free-oss` |
| 57 | [**usr2r00t/OASC**](https://github.com/usr2r00t/OASC) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `query / any` | `cli` | No (New) | `free-oss` |
| 58 | [**MohakTech/Cloak**](https://github.com/MohakTech/Cloak) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `wallet` | `cli` | No (New) | `free-oss` |
| 59 | [**ManuYT-dev/PeerCord**](https://github.com/ManuYT-dev/PeerCord) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `username, image` | `cli` | No (New) | `free-oss` |
| 60 | [**gungwang/gungchat**](https://github.com/gungwang/gungchat) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `image` | `cli` | No (New) | `free-oss` |
| 61 | [**graniet/operative-framework**](https://github.com/graniet/operative-framework) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `ip, document` | `cli` | No (New) | `free-oss` |
| 62 | [**techenthusiast167/D4rk_Intel-OSINT-Investigative-Toolkit**](https://github.com/techenthusiast167/D4rk_Intel-OSINT-Investigative-Toolkit) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `document` | `cli` | No (New) | `free-oss` |
| 63 | [**AnonCatalyst/Coeus-OSINT-ToolBox**](https://github.com/AnonCatalyst/Coeus-OSINT-ToolBox) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `username, image, wallet` | `cli` | No (New) | `free-oss` |
| 64 | [**JambaAcademy/OSINT**](https://github.com/JambaAcademy/OSINT) | Expansive AI Platforms, Secure Comms & OSINT Frameworks | `username, ip, image, wallet` | `cli` | No (New) | `free-oss` |
| 65 | [**ninoseki/mihari**](https://github.com/ninoseki/mihari) | Massive Domain Expansion | `domain, ip, domain (.onion)` | `cli` | osintshifu:Mihari | `free-oss` |
| 66 | [**stanfrbd/cyberbro**](https://github.com/stanfrbd/cyberbro) | Massive Domain Expansion | `domain, ip` | `cli` | osintshifu:Cyberbro | `free-oss` |
| 67 | [**matamorphosis/Scrummage**](https://github.com/matamorphosis/Scrummage) | Massive Domain Expansion | `domain, ip` | `cli` | No (New) | `free-oss` |
| 68 | [**KatrielMoses/voidaccess**](https://github.com/KatrielMoses/voidaccess) | Massive Domain Expansion | `domain, ip, domain (.onion)` | `cli` | osintshifu:VoidAccess | `free-oss` |
| 69 | [**aryanguenthner/darkfox**](https://github.com/aryanguenthner/darkfox) | Massive Domain Expansion | `domain, ip, domain (.onion)` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 70 | [**reconurge/flowsint**](https://github.com/reconurge/flowsint) | Massive Domain Expansion | `domain` | `cli` | No (New) | `free-oss` |
| 71 | [**kpcyrd/sn0int**](https://github.com/kpcyrd/sn0int) | Massive Domain Expansion | `domain` | `cli` | osintshifu:sn0int | `free-oss` |
| 72 | [**Ph055a/OSINT_Collection**](https://github.com/Ph055a/OSINT_Collection) | Massive Domain Expansion | `domain` | `cli` | No (New) | `free-oss` |
| 73 | [**kaifcodec/user-scanner**](https://github.com/kaifcodec/user-scanner) | Massive Domain Expansion | `username, email, domain, name` | `cli` | osintshifu:user-scanner | `free-oss` |
| 74 | [**OffcierCia/On-Chain-Investigations-Tools-List**](https://github.com/OffcierCia/On-Chain-Investigations-Tools-List) | Massive Domain Expansion | `domain, wallet` | `cli` | No (New) | `free-oss` |
| 75 | [**Datalux/Osintgram**](https://github.com/Datalux/Osintgram) | Massive Domain Expansion | `username, domain, name` | `cli` | osintshifu:Osintgram | `free-oss` |
| 76 | [**s0md3v/Photon**](https://github.com/s0md3v/Photon) | Massive Domain Expansion | `domain, image` | `cli` | osintshifu:Photon | `free-oss` |
| 77 | [**instaloader/instaloader**](https://github.com/instaloader/instaloader) | Massive Domain Expansion | `username, domain, image, document` | `cli` | osintshifu:Instaloader | `free-oss` |
| 78 | [**megadose/holehe**](https://github.com/megadose/holehe) | Massive Domain Expansion | `username, domain` | `cli` | osintshifu:Holehe | `free-oss` |
| 79 | [**edoardottt/awesome-hacker-search-engines**](https://github.com/edoardottt/awesome-hacker-search-engines) | Massive Domain Expansion | `domain` | `cli` | No (New) | `free-oss` |
| 80 | [**techenthusiast167/DeepWebHarvester**](https://github.com/techenthusiast167/DeepWebHarvester) | Massive Domain Expansion | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 81 | [**chiasmod0n/chiasmodon**](https://github.com/chiasmod0n/chiasmodon) | Massive Domain Expansion | `email, domain, ip` | `cli` | No (New) | `free-oss` |
| 82 | [**estebanpdl/osintgpt**](https://github.com/estebanpdl/osintgpt) | Massive Domain Expansion | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 83 | [**ni5arga/sightline**](https://github.com/ni5arga/sightline) | Massive Domain Expansion | `domain, location` | `cli` | osintshifu:Sightline | `free-oss` |
| 84 | [**The-Osint-Toolbox/People-Search-OSINT**](https://github.com/The-Osint-Toolbox/People-Search-OSINT) | Massive Domain Expansion | `domain, name` | `cli` | No (New) | `free-oss` |
| 85 | [**NexvisionLab/Darkweb-search-engine**](https://github.com/NexvisionLab/Darkweb-search-engine) | Massive Domain Expansion | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 86 | [**ydavidcm9-wq/vigil**](https://github.com/ydavidcm9-wq/vigil) | 🏦 The AI Agents Vault | `query / any` | `cli` | No (New) | `free-oss` |
| 87 | [**subsaharan-metallic807/hexstrike_augment**](https://github.com/subsaharan-metallic807/hexstrike_augment) | 🏦 The AI Agents Vault | `query / any` | `mcp_agent` | No (New) | `free-oss` |
| 88 | [**Doble-2/osint-d2**](https://github.com/Doble-2/osint-d2) | 🏦 The AI Agents Vault | `email, name` | `cli` | No (New) | `free-oss` |
| 89 | [**GeorgianaAI/vanguard-agent**](https://github.com/GeorgianaAI/vanguard-agent) | 🏦 The AI Agents Vault | `location, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 90 | [**petterobam/intelhub**](https://github.com/petterobam/intelhub) | 🏦 The AI Agents Vault | `query / any` | `cli` | No (New) | `free-oss` |
| 91 | [**armmammothermography417/ContextOS**](https://github.com/armmammothermography417/ContextOS) | 🏦 The AI Agents Vault | `wallet` | `mcp_agent` | No (New) | `free-oss` |
| 92 | [**maged23ww/Cyber-Lobster-Soul**](https://github.com/maged23ww/Cyber-Lobster-Soul) | 🏦 The AI Agents Vault | `name` | `mcp_agent` | No (New) | `free-oss` |
| 93 | [**Judaca73/ghost-os**](https://github.com/Judaca73/ghost-os) | 🏦 The AI Agents Vault | `email, domain, wallet` | `mcp_agent` | No (New) | `free-oss` |
| 94 | [**Aurionlol/the-trading-floor-v2**](https://github.com/Aurionlol/the-trading-floor-v2) | 🏦 The AI Agents Vault | `query / any` | `mcp_agent` | No (New) | `free-oss` |
| 95 | [**Lifka/hacking-resources**](https://github.com/Lifka/hacking-resources) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 96 | [**Jieyab89/OSINT-Cheat-sheet**](https://github.com/Jieyab89/OSINT-Cheat-sheet) | 📚 Instructionals, Blueprints & Active Campaigns | `ip` | `skill_reference` | No (New) | `free-oss` |
| 97 | [**cipher387/OSINT-Github-profiles**](https://github.com/cipher387/OSINT-Github-profiles) | 📚 Instructionals, Blueprints & Active Campaigns | `username, document` | `skill_reference` | No (New) | `free-oss` |
| 98 | [**The-Osint-Toolbox/OSINT-Communities-Practitioners**](https://github.com/The-Osint-Toolbox/OSINT-Communities-Practitioners) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 99 | [**0xSojalSec/read-dark-web**](https://github.com/0xSojalSec/read-dark-web) | 📚 Instructionals, Blueprints & Active Campaigns | `domain, domain (.onion), document` | `skill_reference` | No (New) | `free-oss` |
| 100 | [**paulveillard/cybersecurity-osint**](https://github.com/paulveillard/cybersecurity-osint) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 101 | [**simplerhacking/Evilginx-Course**](https://github.com/simplerhacking/Evilginx-Course) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 102 | [**anthophilee/SpiderFoot-**](https://github.com/anthophilee/SpiderFoot-) | 📚 Instructionals, Blueprints & Active Campaigns | `username, domain, ip, location` | `skill_reference` | No (New) | `free-oss` |
| 103 | [**WebBreacher/WhatsMyName**](https://github.com/WebBreacher/WhatsMyName) | 📚 Instructionals, Blueprints & Active Campaigns | `username, email, domain, name` | `skill_reference` | No (New) | `free-oss` |
| 104 | [**Cgboal/SonarSearch**](https://github.com/Cgboal/SonarSearch) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 105 | [**sa7mon/venmo-data**](https://github.com/sa7mon/venmo-data) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 106 | [**goldenowlosint/Islamic-Republic-Influence-Networks**](https://github.com/goldenowlosint/Islamic-Republic-Influence-Networks) | 📚 Instructionals, Blueprints & Active Campaigns | `username, ip, document` | `skill_reference` | No (New) | `free-oss` |
| 107 | [**soxoj/bellingcat-hackathon-watchcats**](https://github.com/soxoj/bellingcat-hackathon-watchcats) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 108 | [**3xp0rt/Naminter**](https://github.com/3xp0rt/Naminter) | 📚 Instructionals, Blueprints & Active Campaigns | `username, image, name` | `skill_reference` | No (New) | `free-oss` |
| 109 | [**SagarBiswas-MultiHAT/Phoneint-OSINT-Toolkit**](https://github.com/SagarBiswas-MultiHAT/Phoneint-OSINT-Toolkit) | 📚 Instructionals, Blueprints & Active Campaigns | `phone, ip, document` | `skill_reference` | No (New) | `free-oss` |
| 110 | [**OpenCTI-Platform/opencti**](https://github.com/OpenCTI-Platform/opencti) | 📚 Instructionals, Blueprints & Active Campaigns | `ip` | `skill_reference` | osintshifu:OpenCTI | `free-oss` |
| 111 | [**intelowlproject/IntelOwl**](https://github.com/intelowlproject/IntelOwl) | 📚 Instructionals, Blueprints & Active Campaigns | `ip` | `skill_reference` | osintshifu:IntelOwl | `free-oss` |
| 112 | [**ivre/ivre**](https://github.com/ivre/ivre) | 📚 Instructionals, Blueprints & Active Campaigns | `domain, ip, location` | `skill_reference` | osintshifu:IVRE | `free-oss` |
| 113 | [**bhavsec/reconspider**](https://github.com/bhavsec/reconspider) | 📚 Instructionals, Blueprints & Active Campaigns | `email, domain, ip, location` | `skill_reference` | No (New) | `free-oss` |
| 114 | [**ARPSyndicate/awesome-intelligence**](https://github.com/ARPSyndicate/awesome-intelligence) | 📚 Instructionals, Blueprints & Active Campaigns | `query / any` | `skill_reference` | No (New) | `free-oss` |
| 115 | [**evilsocket/xray**](https://github.com/evilsocket/xray) | 📚 Instructionals, Blueprints & Active Campaigns | `ip, location` | `skill_reference` | No (New) | `free-oss` |
| 116 | [**vaguileradiaz/tinfoleak**](https://github.com/vaguileradiaz/tinfoleak) | 📚 Instructionals, Blueprints & Active Campaigns | `username, email` | `skill_reference` | No (New) | `free-oss` |
| 117 | [**utkusen/urlhunter**](https://github.com/utkusen/urlhunter) | 📚 Instructionals, Blueprints & Active Campaigns | `domain` | `skill_reference` | osintshifu:urlhunter | `free-oss` |
| 118 | [**Armaan29-09-2005/AI-OSINT-Security-Analyzer**](https://github.com/Armaan29-09-2005/AI-OSINT-Security-Analyzer) | 🕵️ Automated Hunt Additions | `ip` | `cli` | No (New) | `free-oss` |
| 119 | [**perchfuruncle656/huntkit**](https://github.com/perchfuruncle656/huntkit) | 🕵️ Automated Hunt Additions | `ip` | `mcp_agent` | No (New) | `free-oss` |
| 120 | [**tryhackmeacct-netizen/Advanced-Threat-Intelligence-Platform-Dynamic-Policy-Enforcer**](https://github.com/tryhackmeacct-netizen/Advanced-Threat-Intelligence-Platform-Dynamic-Policy-Enforcer) | 🕵️ Automated Hunt Additions | `ip, company` | `cli` | No (New) | `free-oss` |
| 121 | [**affaan-m/JARVIS**](https://github.com/affaan-m/JARVIS) | 🕵️ Automated Hunt Additions | `domain` | `cli` | No (New) | `free-oss` |
| 122 | [**flaviomilan/fackel**](https://github.com/flaviomilan/fackel) | 🕵️ Automated Hunt Additions | `query / any` | `mcp_agent` | No (New) | `free-oss` |
| 123 | [**ianlucas/cs2-lib**](https://github.com/ianlucas/cs2-lib) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `query / any` | `cli` | No (New) | `free-oss` |
| 124 | [**vikiboss/major-winner**](https://github.com/vikiboss/major-winner) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `query / any` | `cli` | No (New) | `free-oss` |
| 125 | [**MasiaVittorio/counterspell**](https://github.com/MasiaVittorio/counterspell) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `query / any` | `cli` | No (New) | `free-oss` |
| 126 | [**LukeX404/cs2-prices-tracker**](https://github.com/LukeX404/cs2-prices-tracker) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `query / any` | `cli` | No (New) | `free-oss` |
| 127 | [**GACWR/OpenUBA**](https://github.com/GACWR/OpenUBA) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `query / any` | `cli` | No (New) | `free-oss` |
| 128 | [**dev-lu/osint_toolkit**](https://github.com/dev-lu/osint_toolkit) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `ip` | `cli` | No (New) | `free-oss` |
| 129 | [**cybnity/foundation**](https://github.com/cybnity/foundation) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `phone, ip` | `cli` | No (New) | `free-oss` |
| 130 | [**crowdsecurity/cs-wordpress-bouncer**](https://github.com/crowdsecurity/cs-wordpress-bouncer) | 🛡️ Counter Intelligence & Open Source Cybersecurity | `company` | `cli` | No (New) | `free-oss` |
| 131 | [**soxoj/socid-extractor**](https://github.com/soxoj/socid-extractor) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion), document` | `cli` | osintshifu:socid-extractor | `free-oss` |
| 132 | [**chadi0x/TheBigBrother**](https://github.com/chadi0x/TheBigBrother) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `username, domain, ip, image` | `cli` | osintshifu:The Big Brother | `free-oss` |
| 133 | [**techenthusiast167/Master-OSINT-Toolkit-**](https://github.com/techenthusiast167/Master-OSINT-Toolkit-) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `username, email, domain, ip` | `cli` | No (New) | `free-oss` |
| 134 | [**techenthusiast167/WebRecon**](https://github.com/techenthusiast167/WebRecon) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 135 | [**apurvsinghgautam/robin**](https://github.com/apurvsinghgautam/robin) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | osintshifu:Robin | `free-oss` |
| 136 | [**DedSecInside/TorBot**](https://github.com/DedSecInside/TorBot) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | osintshifu:TorBot | `free-oss` |
| 137 | [**apurvsinghgautam/dark-web-osint-tools**](https://github.com/apurvsinghgautam/dark-web-osint-tools) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | rawfilejson/awesome-osint-arsenal:apurvsinghgautam/dark-web-osint-tools | `free-oss` |
| 138 | [**iudicium/pryingdeep**](https://github.com/iudicium/pryingdeep) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 139 | [**ibnaleem/gosearch**](https://github.com/ibnaleem/gosearch) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | osintshifu:gosearch | `free-oss` |
| 140 | [**0xInfection/TIDoS-Framework**](https://github.com/0xInfection/TIDoS-Framework) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 141 | [**3nock/OTE**](https://github.com/3nock/OTE) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, company, other (transport), domain (.onion)` | `cli` | No (New) | `free-oss` |
| 142 | [**jofpin/trape**](https://github.com/jofpin/trape) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `domain, name, company, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 143 | [**misiektoja/instagram_monitor**](https://github.com/misiektoja/instagram_monitor) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `username, domain, company, domain (.onion)` | `cli` | osintshifu:Instagram Monitor | `free-oss` |
| 144 | [**N0rz3/Zehef**](https://github.com/N0rz3/Zehef) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `email, domain, company, domain (.onion)` | `cli` | osintshifu:Zehef | `free-oss` |
| 145 | [**mxrch/GitFive**](https://github.com/mxrch/GitFive) | 🕸️ Data Scrapers, Dark Web, & Corporate Recon | `username, domain, company, domain (.onion)` | `cli` | osintshifu:GitFive | `free-oss` |
| 146 | [**Hack23/cia**](https://github.com/Hack23/cia) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `document` | `cli` | No (New) | `free-oss` |
| 147 | [**Ringmast4r/FLOCK**](https://github.com/Ringmast4r/FLOCK) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `ip, location, document` | `cli` | No (New) | `free-oss` |
| 148 | [**Nate0634034090/bug-free-memory**](https://github.com/Nate0634034090/bug-free-memory) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, email, phone, domain` | `excluded_paid` | No (New) | `paid / commercial` |
| 149 | [**sobri3195/Pegasus-OSINT-High**](https://github.com/sobri3195/Pegasus-OSINT-High) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, document` | `cli` | No (New) | `free-oss` |
| 150 | [**Hack23/riksdagsmonitor**](https://github.com/Hack23/riksdagsmonitor) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `domain (.onion), document` | `cli` | No (New) | `free-oss` |
| 151 | [**atiilla/GeoIntel**](https://github.com/atiilla/GeoIntel) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `location, image, document` | `cli` | osintshifu:GeoIntel | `free-oss` |
| 152 | [**aydinnyunus/exifLooter**](https://github.com/aydinnyunus/exifLooter) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `domain, location, image, document` | `cli` | osintshifu:ExifLooter | `free-oss` |
| 153 | [**The-Osint-Toolbox/Image-Research-OSINT**](https://github.com/The-Osint-Toolbox/Image-Research-OSINT) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `image, company, document` | `cli` | No (New) | `free-oss` |
| 154 | [**tnt-wolve/ch3r0**](https://github.com/tnt-wolve/ch3r0) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, email, phone, domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 155 | [**hippiiee/Hippie-OSINT-Toolkit**](https://github.com/hippiiee/Hippie-OSINT-Toolkit) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `domain, document` | `cli` | No (New) | `free-oss` |
| 156 | [**unicodeveloper/globalthreatmap**](https://github.com/unicodeveloper/globalthreatmap) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `ip, location, document` | `cli` | osintshifu:Global Threat Map | `free-oss` |
| 157 | [**josh0xA/darkdump**](https://github.com/josh0xA/darkdump) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `domain, image, document` | `cli` | osintshifu:darkdump | `free-oss` |
| 158 | [**sc1341/InstagramOSINT**](https://github.com/sc1341/InstagramOSINT) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, domain, document` | `cli` | No (New) | `free-oss` |
| 159 | [**Clats97/ClatScope**](https://github.com/Clats97/ClatScope) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `email, phone, domain, location` | `cli` | No (New) | `free-oss` |
| 160 | [**h9zdev/WireTapper**](https://github.com/h9zdev/WireTapper) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `phone, ip, location, other (transport)` | `cli` | No (New) | `free-oss` |
| 161 | [**mikeroyal/Digital-Forensics-Guide**](https://github.com/mikeroyal/Digital-Forensics-Guide) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `ip, document` | `cli` | No (New) | `free-oss` |
| 162 | [**danieldurnea/FBI-tools**](https://github.com/danieldurnea/FBI-tools) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `document` | `cli` | No (New) | `free-oss` |
| 163 | [**ljagiello/ctf-skills**](https://github.com/ljagiello/ctf-skills) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `domain, wallet, other (transport), document` | `skill_reference` | osintshifu:CTF Skills | `free-oss` |
| 164 | [**UCYBERS/Awesome-Blackhat-Tools**](https://github.com/UCYBERS/Awesome-Blackhat-Tools) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `document` | `cli` | No (New) | `free-oss` |
| 165 | [**CScorza/OSINT-FORENSICS-MOBILE**](https://github.com/CScorza/OSINT-FORENSICS-MOBILE) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `document` | `cli` | No (New) | `free-oss` |
| 166 | [**Findomain/Findomain**](https://github.com/Findomain/Findomain) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, domain, ip, document` | `cli` | osintshifu:Findomain | `free-oss` |
| 167 | [**ItIsMeCall911/Awesome-Telegram-OSINT**](https://github.com/ItIsMeCall911/Awesome-Telegram-OSINT) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, document` | `cli` | No (New) | `free-oss` |
| 168 | [**The-Osint-Toolbox/Telegram-OSINT**](https://github.com/The-Osint-Toolbox/Telegram-OSINT) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, company, document` | `cli` | No (New) | `free-oss` |
| 169 | [**prose-intelligence-ltd/Telepathy-Community**](https://github.com/prose-intelligence-ltd/Telepathy-Community) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, document` | `cli` | osintshifu:Telepathy Community | `free-oss` |
| 170 | [**0x6rss/matkap**](https://github.com/0x6rss/matkap) | 🏛️ Government OSINT, Forensics, & Financial Tracking | `username, document` | `cli` | No (New) | `free-oss` |
| 171 | [**joestanding/osint-analyser**](https://github.com/joestanding/osint-analyser) | 🧠 Massive AI & LLM Expansion | `query / any` | `cli` | No (New) | `free-oss` |
| 172 | [**SWE-agent/SWE-agent**](https://github.com/SWE-agent/SWE-agent) | 🧠 Massive AI & LLM Expansion | `username, ip` | `cli` | No (New) | `free-oss` |
| 173 | [**0x4m4/hexstrike-ai**](https://github.com/0x4m4/hexstrike-ai) | 🧠 Massive AI & LLM Expansion | `domain, wallet` | `mcp_agent` | osintshifu:HexStrike AI | `free-oss` |
| 174 | [**PurpleAILAB/Decepticon**](https://github.com/PurpleAILAB/Decepticon) | 🧠 Massive AI & LLM Expansion | `query / any` | `cli` | No (New) | `free-oss` |
| 175 | [**SanMuzZzZz/LuaN1aoAgent**](https://github.com/SanMuzZzZz/LuaN1aoAgent) | 🧠 Massive AI & LLM Expansion | `query / any` | `cli` | No (New) | `free-oss` |
| 176 | [**FunnyWolf/agentic-soc-platform**](https://github.com/FunnyWolf/agentic-soc-platform) | 🧠 Massive AI & LLM Expansion | `query / any` | `cli` | No (New) | `free-oss` |
| 177 | [**maveryn/cti-bench**](https://github.com/maveryn/cti-bench) | 🧠 Massive AI & LLM Expansion | `ip` | `cli` | No (New) | `free-oss` |
| 178 | [**peng-gao-lab/ctinexus**](https://github.com/peng-gao-lab/ctinexus) | 🧠 Massive AI & LLM Expansion | `ip` | `cli` | No (New) | `free-oss` |
| 179 | [**infosecn1nja/TTPMapper**](https://github.com/infosecn1nja/TTPMapper) | 🧠 Massive AI & LLM Expansion | `domain, ip, location, document` | `cli` | No (New) | `free-oss` |
| 180 | [**Var5h1l/KQLIntel**](https://github.com/Var5h1l/KQLIntel) | 🧠 Massive AI & LLM Expansion | `domain, ip` | `cli` | No (New) | `free-oss` |
| 181 | [**iamshafayat/JSpider**](https://github.com/iamshafayat/JSpider) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain, document` | `cli` | No (New) | `free-oss` |
| 182 | [**teal33t/poopak**](https://github.com/teal33t/poopak) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain, domain (.onion)` | `cli` | No (New) | `free-oss` |
| 183 | [**zebbern/dezcrwl**](https://github.com/zebbern/dezcrwl) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain` | `cli` | No (New) | `free-oss` |
| 184 | [**soxoj/awesome-osint-mcp-servers**](https://github.com/soxoj/awesome-osint-mcp-servers) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `query / any` | `mcp_agent` | No (New) | `free-oss` |
| 185 | [**Hack23/European-Parliament-MCP-Server**](https://github.com/Hack23/European-Parliament-MCP-Server) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `query / any` | `mcp_agent` | No (New) | `free-oss` |
| 186 | [**0xDanielLopez/TweetFeed**](https://github.com/0xDanielLopez/TweetFeed) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `username, domain, ip, company` | `cli` | No (New) | `free-oss` |
| 187 | [**Arman171/WebForensic**](https://github.com/Arman171/WebForensic) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain, ip, location, document` | `cli` | No (New) | `free-oss` |
| 188 | [**egnake/LeakRecon**](https://github.com/egnake/LeakRecon) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `email, domain, ip, company` | `cli` | osintshifu:LeakRecon | `free-oss` |
| 189 | [**UfaqTech/UHT-Framework**](https://github.com/UfaqTech/UHT-Framework) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `query / any` | `cli` | No (New) | `free-oss` |
| 190 | [**nox-project/nox-framework**](https://github.com/nox-project/nox-framework) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `name` | `cli` | osintshifu:Nox Framework | `free-oss` |
| 191 | [**belohilly/xssrecon**](https://github.com/belohilly/xssrecon) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain` | `cli` | No (New) | `free-oss` |
| 192 | [**onemorpheuss/kiro-cybersecurity-skills**](https://github.com/onemorpheuss/kiro-cybersecurity-skills) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain, ip, name, wallet` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 193 | [**D3v4nshPat3l/ReconTitan**](https://github.com/D3v4nshPat3l/ReconTitan) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain` | `cli` | No (New) | `free-oss` |
| 194 | [**zohanabbasi427-beep/Predator-Recon**](https://github.com/zohanabbasi427-beep/Predator-Recon) | 🌐 All-Layer Internet OSINT & Whitehat Operations | `domain, location, image` | `cli` | No (New) | `free-oss` |
| 195 | [**C3n7ral051nt4g3ncy/HandleHawk**](https://github.com/C3n7ral051nt4g3ncy/HandleHawk) | 🔄 Ongoing Tool Discovery & Integration | `username, ip, name` | `cli` | No (New) | `free-oss` |
| 196 | [**NullArray/Mimir**](https://github.com/NullArray/Mimir) | 🔄 Ongoing Tool Discovery & Integration | `ip, image` | `cli` | No (New) | `free-oss` |
| 197 | [**ninedter/pcap-hunter**](https://github.com/ninedter/pcap-hunter) | 🔄 Ongoing Tool Discovery & Integration | `ip, location, document` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 198 | [**projectdiscovery/httpx**](https://github.com/projectdiscovery/httpx) | 🔄 Ongoing Tool Discovery & Integration | `query / any` | `cli` | osintshifu:httpx | `free-oss` |
| 199 | [**shmilylty/OneForAll**](https://github.com/shmilylty/OneForAll) | 🔄 Ongoing Tool Discovery & Integration | `query / any` | `cli` | osintshifu:OneForAll | `free-oss` |
| 200 | [**ChenYilong/iOSInterviewQuestions**](https://github.com/ChenYilong/iOSInterviewQuestions) | 🔄 Ongoing Tool Discovery & Integration | `query / any` | `cli` | No (New) | `free-oss` |
| 201 | [**Nix4444/Pimeyes-scraper**](https://github.com/Nix4444/Pimeyes-scraper) | 🔄 Ongoing Tool Discovery & Integration | `image, wallet` | `cli` | No (New) | `free-oss` |
| 202 | [**bitsofinfo/comms-analyzer-toolbox**](https://github.com/bitsofinfo/comms-analyzer-toolbox) | 🔄 Ongoing Tool Discovery & Integration | `email, document` | `cli` | No (New) | `free-oss` |
| 203 | [**RocketGod-git/email-osint-discord-bot**](https://github.com/RocketGod-git/email-osint-discord-bot) | 🔄 Ongoing Tool Discovery & Integration | `username, email, location` | `cli` | No (New) | `free-oss` |
| 204 | [**ni5arga/deanonymizer**](https://github.com/ni5arga/deanonymizer) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain` | `cli` | osintshifu:Deanonymizer | `free-oss` |
| 205 | [**vognik/maltego-telegram**](https://github.com/vognik/maltego-telegram) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `username, domain` | `cli` | osintshifu:Maltego Telegram | `free-oss` |
| 206 | [**WPF0Ff/Instagram-probiv-osint**](https://github.com/WPF0Ff/Instagram-probiv-osint) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `username, domain` | `cli` | No (New) | `free-oss` |
| 207 | [**mazzz3r/ip_logger**](https://github.com/mazzz3r/ip_logger) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `username, domain, ip` | `cli` | No (New) | `free-oss` |
| 208 | [**0xhav0c/ARGUS**](https://github.com/0xhav0c/ARGUS) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, ip, location, other (transport)` | `cli` | No (New) | `free-oss` |
| 209 | [**bad-antics/n01d-overwatch**](https://github.com/bad-antics/n01d-overwatch) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location, other (transport)` | `cli` | No (New) | `free-oss` |
| 210 | [**FNBIP/aegis-osint-map**](https://github.com/FNBIP/aegis-osint-map) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, ip, location, other (transport)` | `cli` | No (New) | `free-oss` |
| 211 | [**shallvhack/Flight-Tracker**](https://github.com/shallvhack/Flight-Tracker) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location, wallet, other (transport)` | `cli` | No (New) | `free-oss` |
| 212 | [**johan-martensson/Shadowbroker-archived**](https://github.com/johan-martensson/Shadowbroker-archived) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location` | `cli` | No (New) | `free-oss` |
| 213 | [**chrishorton/SpaceRecon**](https://github.com/chrishorton/SpaceRecon) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location` | `cli` | No (New) | `free-oss` |
| 214 | [**stellaryx-labs/starlink-finder**](https://github.com/stellaryx-labs/starlink-finder) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location` | `cli` | No (New) | `free-oss` |
| 215 | [**ommengman-prog/god-eye**](https://github.com/ommengman-prog/god-eye) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, ip` | `cli` | No (New) | `free-oss` |
| 216 | [**projectdiscovery/asnmap**](https://github.com/projectdiscovery/asnmap) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, ip, location` | `cli` | osintshifu:asnmap | `free-oss` |
| 217 | [**bradleybond512/crystal-ball**](https://github.com/bradleybond512/crystal-ball) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, location` | `mcp_agent` | No (New) | `free-oss` |
| 218 | [**Laylanabil66/equasis-cli**](https://github.com/Laylanabil66/equasis-cli) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain, other (transport)` | `cli` | No (New) | `free-oss` |
| 219 | [**MLSpyShop/marielandryspyshop**](https://github.com/MLSpyShop/marielandryspyshop) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain` | `cli` | No (New) | `free-oss` |
| 220 | [**lofai12/osintax-lofi1**](https://github.com/lofai12/osintax-lofi1) | 🌍 Omni-Domain Intelligence: Space, Elite Assets & AI Swarms | `domain` | `cli` | No (New) | `free-oss` |
| 221 | [**whitakerunsaturated400/osint-feed**](https://github.com/whitakerunsaturated400/osint-feed) | 🚀 Next-Era OSINT: Deep Web, Autonomous Triage & Vibe-Coded Systems | `domain` | `cli` | No (New) | `free-oss` |
| 222 | [**skyplon/Prospect-IQ**](https://github.com/skyplon/Prospect-IQ) | 🚀 Next-Era OSINT: Deep Web, Autonomous Triage & Vibe-Coded Systems | `username, email, domain, ip` | `cli` | No (New) | `free-oss` |
| 223 | [**iamAgbaCoder/GitSage**](https://github.com/iamAgbaCoder/GitSage) | 🚀 Next-Era OSINT: Deep Web, Autonomous Triage & Vibe-Coded Systems | `domain` | `cli` | No (New) | `free-oss` |
| 224 | [**zorenhelal2-maker/DIGNITY_AI**](https://github.com/zorenhelal2-maker/DIGNITY_AI) | 🚀 Next-Era OSINT: Deep Web, Autonomous Triage & Vibe-Coded Systems | `domain, other (transport)` | `cli` | No (New) | `free-oss` |
| 225 | [**rix4uni/medium-writeups**](https://github.com/rix4uni/medium-writeups) | adversarial-hacker-tools | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 226 | [**rix4uni/wordpress-plugins**](https://github.com/rix4uni/wordpress-plugins) | adversarial-hacker-tools | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 227 | [**spydisec/spydithreatintel**](https://github.com/spydisec/spydithreatintel) | autonomous-triage | `ip` | `cli` | No (New) | `free-oss` |
| 228 | [**Hack23/euparliamentmonitor**](https://github.com/Hack23/euparliamentmonitor) | autonomous-triage | `domain (.onion)` | `cli` | No (New) | `free-oss` |

### Part J — `Astrosp/Awesome-OSINT-List` (All 1,693 Entries (`Zapply` sponsor excluded))

| # | Tool | Category | PARALLAX Accepts | Mode | Overlap | Cost / Policy Status |
|---|---|---|---|---|---|---|
| 1 | [**greynoise**](https://viz.greynoise.io/) | Breaches and Leaks | `email, domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:GreyNoise; rawfilejson/awesome-osint-arsenal:GreyNoise Visualizer | `free-web` |
| 2 | [**Dehashed**](https://www.dehashed.com/) | Breaches and Leaks | `email` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:DeHashed | `paid / commercial` |
| 3 | [**HaveIbeenPwned?**](https://haveibeenpwned.com/) | Breaches and Leaks | `email, location` | `url` | Bellingcat:Have I Been Pwned | `free-web` |
| 4 | [**ScamSearch**](https://scamsearch.io/) | Breaches and Leaks | `email, phone, ip, document` | `url` | No (New) | `free-web` |
| 5 | [**Intelligence X**](https://intelx.io/) | Breaches and Leaks | `email, domain, ip, location` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Intelligence X; rawfilejson/awesome-osint-arsenal:Intelligence X (intelx.io) | `paid / commercial` |
| 6 | [**spycloud**](https://spycloud.com/) | Breaches and Leaks | `email` | `url` | rawfilejson/awesome-osint-arsenal:SpyCloud | `free-web` |
| 7 | [**weleakinfo**](https://weleakinfo.io/) | Breaches and Leaks | `email` | `url` | No (New) | `free-web` |
| 8 | [**breachdirectory**](https://breachdirectory.org/) | Breaches and Leaks | `username, email, name` | `url` | rawfilejson/awesome-osint-arsenal:BreachDirectory | `free-web` |
| 9 | [**leakcheck**](https://leakcheck.io/) | Breaches and Leaks | `email` | `url` | rawfilejson/awesome-osint-arsenal:LeakCheck | `free-web` |
| 10 | [**Leaker**](https://github.com/vflame6/leaker) | Breaches and Leaks | `email` | `cli` | osintshifu:Leaker | `free-oss` |
| 11 | [**No2Bounce**](https://no2bounce.com) | Breaches and Leaks | `email, domain, location` | `url` | No (New) | `free-web` |
| 12 | [**LibraryOfLeaks**](https://search.libraryofleaks.org) | Breaches and Leaks | `email, name, document` | `url` | No (New) | `free-web` |
| 13 | [**LeakRadar**](https://leakradar.io/) | Breaches and Leaks | `email, domain, document` | `url` | jivoi/awesome-osint:LeakRadar | `free-web` |
| 14 | [**InfoStealers**](https://infostealers.info/en/info) | Breaches and Leaks | `email, document` | `url` | jivoi/awesome-osint:InfoStealers | `free-web` |
| 15 | [**Leak-Lookup**](https://leak-lookup.com/) | Breaches and Leaks | `email` | `url` | rawfilejson/awesome-osint-arsenal:Leak-Lookup | `free-web` |
| 16 | [**Leaked.domains**](https://leaked.domains/) | Breaches and Leaks | `email, domain` | `url` | No (New) | `free-web` |
| 17 | [**WhiteIntel**](https://whiteintel.io/) | Breaches and Leaks | `email, domain, ip, domain (.onion)` | `url` | jivoi/awesome-osint:WhiteIntel | `free-web` |
| 18 | [**OsintCat**](https://www.osintcat.net/) | Breaches and Leaks | `email, domain, location, image` | `manual` | rawfilejson/awesome-osint-arsenal:OsintCat | `free-web` |
| 19 | [**CheckLeaked**](https://checkleaked.cc/) | Breaches and Leaks | `username, email, phone, name` | `manual` | rawfilejson/awesome-osint-arsenal:CheckLeaked | `free-web` |
| 20 | [**Lunar Cyber**](https://lunarcyber.com/) | Breaches and Leaks | `email, domain (.onion)` | `url` | No (New) | `free-web` |
| 21 | [**Have I Been Ransomed?**](https://haveibeenransom.com/) | Breaches and Leaks | `email, phone, company` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:HIB Ransomed | `out-of-scope (offensive/exploitation)` |
| 22 | [**Breach House**](https://breach.house/) | Breaches and Leaks | `email, domain, company` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 23 | [**OffSeq Breach**](https://breach.offseq.com/) | Breaches and Leaks | `username, email, domain, location` | `url` | No (New) | `free-web` |
| 24 | [**Lampyre**](https://lampyre.io/) | Basic OSINT | `query / any` | `url` | No (New) | `free-web` |
| 25 | [**OffshoreLeaks**](https://offshoreleaks.icij.org/) | Basic OSINT | `email` | `url` | rawfilejson/awesome-osint-arsenal:ICIJ Offshore Leaks | `free-web` |
| 26 | [**WorldWide OSINT Map**](http://cybdetective.com/osintmap/) | Basic OSINT | `location` | `url` | No (New) | `free-web` |
| 27 | [**WhatsMyName**](https://whatsmyname.app/) | Basic OSINT | `username, domain, name` | `url` | Bellingcat:WhatsMyName | `free-web` |
| 28 | [**Chiasmodon**](https://github.com/chiasmod0n/chiasmodon) | Basic OSINT | `email, domain, ip` | `cli` | HuffmanMainNode/Curated-Modern-OSINT-Tools:chiasmod0n/chiasmodon | `free-oss` |
| 29 | [**Tookie-osint**](https://github.com/alfredredbird/tookie-osint) | Basic OSINT | `username, image` | `cli` | Core:Tookie-OSINT; osintshifu:Tookie | `free-oss` |
| 30 | [**dangerzone**](https://github.com/freedomofpress/dangerzone) | Basic OSINT | `image, document` | `cli` | No (New) | `free-oss` |
| 31 | [**COMB**](https://www.proxynova.com/tools/comb/) | Basic OSINT | `username, email, name` | `url` | No (New) | `free-web` |
| 32 | [**Prospeo**](https://prospeo.io/) | Basic OSINT | `email, domain, location, company` | `url` | No (New) | `free-web` |
| 33 | [**RepoAnalyzer**](https://repoanalyzer.site/) | Basic OSINT | `username, wallet` | `url` | No (New) | `free-web` |
| 34 | [**Reverse Contact**](https://www.reversecontact.com/) | Basic OSINT | `email, location, company` | `url` | No (New) | `free-web` |
| 35 | [**Claude**](https://claude.ai/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Claude | `free-web` |
| 36 | [**Gemini**](https://gemini.google.com/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | No (New) | `free-web` |
| 37 | [**Copilot**](https://copilot.microsoft.com/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | No (New) | `free-web` |
| 38 | [**Poe**](https://poe.com/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | No (New) | `free-web` |
| 39 | [**anonchatgpt**](https://anonchatgpt.com) | AI > AI Assistants & Chat Platforms | `name` | `manual` | No (New) | `free-web` |
| 40 | [**Monica**](https://monica.im/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | No (New) | `free-web` |
| 41 | [**Groq**](https://groq.com/) | AI > AI Assistants & Chat Platforms | `query / any` | `url` | No (New) | `free-web` |
| 42 | [**AgentGPT**](https://agentgpt.reworkd.ai/) | AI > AI Assistants & Chat Platforms | `domain` | `url` | No (New) | `free-web` |
| 43 | [**Perplexity AI**](https://www.perplexity.ai/) | AI > AI Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Perplexity AI; jivoi/awesome-osint:Perplexity | `free-web` |
| 44 | [**You.com**](https://you.com/) | AI > AI Search Engines | `query / any` | `url` | jivoi/awesome-osint:YOU | `free-web` |
| 45 | [**Phind**](https://www.phind.com/) | AI > AI Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Phind | `free-web` |
| 46 | [**Exa.ai**](https://exa.ai) | AI > AI Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 47 | [**Keenable**](https://keenable.ai) | AI > AI Search Engines | `domain` | `mcp_agent` | No (New) | `free-web` |
| 48 | [**Otio**](https://otio.ai/?ref=osint-tools) | AI > AI Research & Academic Tools | `domain, image, document` | `manual` | No (New) | `free-web` |
| 49 | [**NotebookLM**](https://notebooklm.google/) | AI > AI Research & Academic Tools | `document` | `url` | rawfilejson/awesome-osint-arsenal:NotebookLM | `free-web` |
| 50 | [**Consensus**](https://consensus.app/) | AI > AI Research & Academic Tools | `query / any` | `url` | No (New) | `free-web` |
| 51 | [**Elicit**](https://elicit.com/) | AI > AI Research & Academic Tools | `query / any` | `url` | No (New) | `free-web` |
| 52 | [**Scite.ai**](https://scite.ai/) | AI > AI Research & Academic Tools | `query / any` | `url` | No (New) | `free-web` |
| 53 | [**ChatPDF**](https://www.chatpdf.com/) | AI > AI Research & Academic Tools | `document` | `url` | No (New) | `free-web` |
| 54 | [**YouLearn**](https://www.youlearn.ai/) | AI > AI Research & Academic Tools | `image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 55 | [**OSINT LLM**](https://huggingface.co/spaces/tomvaillant/osint-llm) | AI > AI for OSINT & Threat Intelligence | `ip, image` | `url` | No (New) | `free-web` |
| 56 | [**Threat Intelligence AI**](https://threatlandscape.ai/) | AI > AI for OSINT & Threat Intelligence | `ip` | `url` | No (New) | `free-web` |
| 57 | [**ai-toolkit**](https://huggingface.co/spaces/JournalistsonHF/ai-toolkit) | AI > AI for OSINT & Threat Intelligence | `ip` | `url` | No (New) | `free-web` |
| 58 | [**StockimgAI**](https://stockimg.ai/) | AI > AI Image & Video Generation | `image` | `url` | No (New) | `free-web` |
| 59 | [**LeonardoAI**](https://leonardo.ai/) | AI > AI Image & Video Generation | `domain, image, company` | `url` | No (New) | `free-web` |
| 60 | [**Adobe FireFly**](https://firefly.adobe.com/) | AI > AI Image & Video Generation | `image` | `url` | No (New) | `free-web` |
| 61 | [**SheetplusAI**](https://sheetplus.ai/) | AI > AI Productivity Tools | `query / any` | `url` | No (New) | `free-web` |
| 62 | [**Decktopus**](https://www.decktopus.com/) | AI > AI Productivity Tools | `query / any` | `url` | No (New) | `free-web` |
| 63 | [**Poised**](https://www.poised.com/) | AI > AI Productivity Tools | `name` | `url` | No (New) | `free-web` |
| 64 | [**10web**](https://10web.io/) | AI > AI Productivity Tools | `domain, company` | `url` | No (New) | `free-web` |
| 65 | [**Anything**](https://anything.com) | AI > AI Productivity Tools | `query / any` | `url` | No (New) | `free-web` |
| 66 | [**r/RealOrAI**](https://www.reddit.com/r/RealOrAI/) | AI > AI Detection & Verification | `username` | `url` | No (New) | `free-web` |
| 67 | [**SlopTotal**](https://sloptotal.com/) | AI > AI Detection & Verification | `email, domain, domain (.onion), document` | `url` | jivoi/awesome-osint:SlopTotal | `free-web` |
| 68 | [**Hugging Face**](https://huggingface.co/) | AI > AI Model Repository & Tools | `image` | `url` | No (New) | `free-web` |
| 69 | [**iAsk.ai**](https://iask.ai/) | AI > AI Utilities | `query / any` | `url` | No (New) | `free-web` |
| 70 | [**CanIRun.ai**](https://www.canirun.ai/) | AI > AI Utilities | `query / any` | `url` | No (New) | `free-web` |
| 71 | [**InstaPV.ai**](https://www.instapv.ai/) | AI > AI Utilities | `username, document` | `url` | No (New) | `free-web` |
| 72 | [**Garak**](https://github.com/leondz/garak) | AI > LLM Vulnerability Testing | `query / any` | `cli` | No (New) | `free-oss` |
| 73 | [**PromptFoo**](https://promptfoo.dev/) | AI > LLM Vulnerability Testing | `query / any` | `url` | No (New) | `free-web` |
| 74 | [**PyRIT**](https://github.com/Azure/PyRIT) | AI > LLM Vulnerability Testing | `query / any` | `cli` | No (New) | `free-oss` |
| 75 | [**LLM Fuzzer**](https://github.com/mnns/LLMFuzzer) | AI > LLM Vulnerability Testing | `query / any` | `cli` | No (New) | `free-oss` |
| 76 | [**AI Exploits**](https://github.com/protectai/ai-exploits) | AI > LLM Vulnerability Testing | `query / any` | `cli` | No (New) | `free-oss` |
| 77 | [**Rebuff**](https://github.com/protectai/rebuff) | AI > LLM Vulnerability Testing | `domain (.onion)` | `cli` | No (New) | `free-oss` |
| 78 | [**LLM Guard**](https://llm-guard.com/) | AI > LLM Vulnerability Testing | `query / any` | `url` | No (New) | `free-web` |
| 79 | [**NeMo Guardrails**](https://github.com/NVIDIA/NeMo-Guardrails) | AI > LLM Vulnerability Testing | `other (transport)` | `cli` | No (New) | `free-oss` |
| 80 | [**LangChain Security**](https://python.langchain.com/docs/security) | AI > LLM Vulnerability Testing | `query / any` | `url` | No (New) | `free-web` |
| 81 | [**Gandalf by Lakera**](https://gandalf.lakera.ai/) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 82 | [**Prompt Injection Playground**](https://greshake.github.io/) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 83 | [**AI Incident Database**](https://incidentdatabase.ai/) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 84 | [**Adversarial Robustness Toolbox**](https://github.com/Trusted-AI/adversarial-robustness-toolbox) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 85 | [**CleverHans**](https://github.com/cleverhans-lab/cleverhans) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 86 | [**Foolbox**](https://github.com/bethgelab/foolbox) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 87 | [**TextAttack**](https://github.com/QData/TextAttack) | AI > AI Red Teaming & Adversarial Testing | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 88 | [**Counterfit**](https://github.com/Azure/counterfit) | AI > AI Model Security & Privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 89 | [**PrivacyRaven**](https://github.com/trailofbits/PrivacyRaven) | AI > AI Model Security & Privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 90 | [**ML Privacy Meter**](https://github.com/privacytrustlab/ml_privacy_meter) | AI > AI Model Security & Privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 91 | [**TensorFlow Privacy**](https://github.com/tensorflow/privacy) | AI > AI Model Security & Privacy | `query / any` | `cli` | No (New) | `free-oss` |
| 92 | [**Opacus**](https://opacus.ai/) | AI > AI Model Security & Privacy | `query / any` | `url` | No (New) | `free-web` |
| 93 | [**Netron**](https://github.com/lutzroeder/netron) | AI > AI/ML Model Analysis | `ip` | `cli` | No (New) | `free-oss` |
| 94 | [**TensorBoard**](https://www.tensorflow.org/tensorboard) | AI > AI/ML Model Analysis | `query / any` | `url` | No (New) | `free-web` |
| 95 | [**Manifold**](https://github.com/uber/manifold) | AI > AI/ML Model Analysis | `query / any` | `cli` | No (New) | `free-oss` |
| 96 | [**What-If Tool**](https://pair-code.github.io/what-if-tool/) | AI > AI/ML Model Analysis | `image` | `url` | No (New) | `free-web` |
| 97 | [**Protect AI**](https://protectai.com/) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 98 | [**Robust Intelligence**](https://www.robustintelligence.com/) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 99 | [**HiddenLayer**](https://hiddenlayer.com/) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 100 | [**Lakera Guard**](https://www.lakera.ai/lakera-guard) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 101 | [**Arthur AI**](https://www.arthur.ai/) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 102 | [**Fiddler AI**](https://www.fiddler.ai/) | AI > AI Security Platforms & Tools | `query / any` | `url` | No (New) | `free-web` |
| 103 | [**Jailbreak Chat**](https://www.jailbreakchat.com/) | AI > Jailbreak & Prompt Injection Resources | `query / any` | `url` | No (New) | `free-web` |
| 104 | [**LLM Security**](https://llmsecurity.net/) | AI > Jailbreak & Prompt Injection Resources | `query / any` | `url` | No (New) | `free-web` |
| 105 | [**OWASP Top 10 for LLM**](https://owasp.org/www-project-top-10-for-large-language-model-applications/) | AI > Jailbreak & Prompt Injection Resources | `query / any` | `url` | No (New) | `free-web` |
| 106 | [**Model Signing**](https://github.com/sigstore/model-transparency) | AI > AI/ML Dataset Security | `query / any` | `cli` | No (New) | `free-oss` |
| 107 | [**Hugging Face Security**](https://huggingface.co/docs/hub/security) | AI > AI/ML Dataset Security | `image` | `url` | No (New) | `free-web` |
| 108 | [**Model Card Toolkit**](https://github.com/tensorflow/model-card-toolkit) | AI > AI/ML Dataset Security | `wallet, document` | `cli` | No (New) | `free-oss` |
| 109 | [**AI BOM**](https://aibom.org/) | AI > AI/ML Dataset Security | `query / any` | `url` | No (New) | `free-web` |
| 110 | [**AI Safety Papers**](https://www.alignmentforum.org/) | AI > Research & Education | `query / any` | `url` | No (New) | `free-web` |
| 111 | [**AI Security Conference Papers**](https://www.papersdigest.org/tag/ai-security/) | AI > Research & Education | `query / any` | `url` | No (New) | `free-web` |
| 112 | [**Awesome ML for Cybersecurity**](https://github.com/jivoi/awesome-ml-for-cybersecurity) | AI > Research & Education | `query / any` | `cli` | No (New) | `free-oss` |
| 113 | [**MITRE ATLAS**](https://atlas.mitre.org/) | AI > Research & Education | `query / any` | `url` | No (New) | `free-web` |
| 114 | [**FaceCheck**](https://facecheck.id/) | Recon | `username, domain, image, name` | `url` | rawfilejson/awesome-osint-arsenal:FaceCheck.ID | `free-web` |
| 115 | [**Osmedeus**](https://github.com/j3ssie/osmedeus) | Recon | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:osmedeus | `free-oss` |
| 116 | [**log4j-scan**](https://github.com/fullhunt/log4j-scan) | Recon | `ip` | `cli` | No (New) | `free-oss` |
| 117 | [**Odin**](https://search.odin.io/) | Recon | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:ODIN | `free-web` |
| 118 | [**cyscan.io**](https://cyscan.io/) | Recon | `domain, ip` | `url` | No (New) | `free-web` |
| 119 | [**SpiderFoot**](https://github.com/smicallef/spiderfoot) | Recon | `query / any` | `cli` | Core:SpiderFoot; osintshifu:SpiderFoot | `free-oss` |
| 120 | [**Maltego CE**](https://www.maltego.com/maltego-community/) | Recon | `query / any` | `url` | No (New) | `free-web` |
| 121 | [**Recon-ng**](https://github.com/lanmaster53/recon-ng) | Recon | `domain` | `cli` | Core:Recon-ng; osintshifu:Recon-ng | `free-oss` |
| 122 | [**Darkmoon**](https://github.com/ASCIT31/Dark-Moon) | Recon | `domain, ip` | `mcp_agent` | rawfilejson/awesome-osint-arsenal:Darkmoon | `free-oss` |
| 123 | [**Amass**](https://github.com/owasp-amass/amass) | Recon | `location, image` | `cli` | Core:Amass; osintshifu:Amass | `free-oss` |
| 124 | [**Subfinder**](https://github.com/projectdiscovery/subfinder) | Recon | `domain` | `cli` | Core:Subfinder; osintshifu:Subfinder | `free-oss` |
| 125 | [**httpx**](https://github.com/projectdiscovery/httpx) | Recon | `domain` | `cli` | osintshifu:httpx | `free-oss` |
| 126 | [**Nuclei**](https://github.com/projectdiscovery/nuclei) | Recon | `wallet, other (transport)` | `cli` | rawfilejson/awesome-osint-arsenal:Nuclei | `free-oss` |
| 127 | [**Katana**](https://github.com/projectdiscovery/katana) | Recon | `query / any` | `cli` | osintshifu:Katana | `free-oss` |
| 128 | [**Reconftw**](https://github.com/six2dez/reconftw) | Recon | `query / any` | `cli` | osintshifu:reconFTW | `free-oss` |
| 129 | [**Photon**](https://github.com/s0md3v/Photon) | Recon | `domain, image` | `cli` | osintshifu:Photon | `free-oss` |
| 130 | [**waybackurls**](https://github.com/tomnomnom/waybackurls) | Recon | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:waybackurls | `free-oss` |
| 131 | [**gau**](https://github.com/lc/gau) | Recon | `domain` | `cli` | osintshifu:gau | `free-oss` |
| 132 | [**Arjun**](https://github.com/s0md3v/Arjun) | Recon | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:Arjun | `free-oss` |
| 133 | [**ParamSpider**](https://github.com/devanshbatham/ParamSpider) | Recon | `domain` | `cli` | osintshifu:ParamSpider | `free-oss` |
| 134 | [**Gobuster**](https://github.com/OJ/gobuster) | Recon | `domain, document` | `cli` | rawfilejson/awesome-osint-arsenal:Gobuster | `free-oss` |
| 135 | [**ffuf**](https://github.com/ffuf/ffuf) | Recon | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:ffuf | `free-oss` |
| 136 | [**Feroxbuster**](https://github.com/epi052/feroxbuster) | Recon | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:Feroxbuster | `free-oss` |
| 137 | [**WebSift**](https://github.com/s-r-e-e-r-a-j/WebSift) | Recon | `domain` | `cli` | No (New) | `free-oss` |
| 138 | [**web-check**](https://github.com/Lissy93/web-check) | Recon | `domain` | `cli` | osintshifu:Web-Check | `free-oss` |
| 139 | [**Raccoon**](https://github.com/evyatarmeged/Raccoon) | Recon | `query / any` | `cli` | No (New) | `free-oss` |
| 140 | [**ivre**](https://github.com/ivre/ivre) | Recon | `ip` | `cli` | osintshifu:IVRE | `free-oss` |
| 141 | [**Findomain**](https://github.com/Findomain/Findomain) | Recon | `domain, ip` | `cli` | osintshifu:Findomain | `free-oss` |
| 142 | [**pureip.app**](https://pureip.app/) | Recon | `domain, ip, location` | `url` | No (New) | `free-web` |
| 143 | [**RedAmon**](https://github.com/samugit83/redamon) | Recon | `domain, ip, location, image` | `cli` | osintshifu:redamon | `free-oss` |
| 144 | [**it-tools**](https://it-tools.tech/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 145 | [**unfurl**](https://dfir.blog/unfurl/) | Productivity | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Unfurl | `free-web` |
| 146 | [**Wolfram/Alpha**](https://www.wolframalpha.com/) | Productivity | `query / any` | `url` | jivoi/awesome-osint:Wolfram Alpha | `free-web` |
| 147 | [**Cryptpad.fr**](https://cryptpad.fr/) | Productivity | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 148 | [**MindMup 2**](https://app.mindmup.com/map/new) | Productivity | `location` | `url` | No (New) | `free-web` |
| 149 | [**Dotspotter**](https://www.forensicdots.de/) | Productivity | `image, document` | `url` | No (New) | `free-web` |
| 150 | [**Encrypted Pastebin**](https://defuse.ca/pastebin.htm) | Productivity | `email` | `url` | jivoi/awesome-osint:Defuse | `free-web` |
| 151 | [**PrivateBin**](https://privatebin.net/) | Productivity | `email` | `url` | No (New) | `free-web` |
| 152 | [**Bin.disroot.org**](https://bin.disroot.org/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 153 | [**Pad.riseup.net**](https://pad.riseup.net/) | Productivity | `domain, ip, location, document` | `url` | No (New) | `free-web` |
| 154 | [**EtherCalc**](https://ethercalc.net/) | Productivity | `domain` | `url` | No (New) | `free-web` |
| 155 | [**Proofread Bot**](https://proofreadbot.com/) | Productivity | `query / any` | `manual` | No (New) | `free-web` |
| 156 | [**Write.as**](https://write.as/) | Productivity | `domain` | `url` | jivoi/awesome-osint:Write.as | `free-web` |
| 157 | [**Cryptee**](https://crypt.ee/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 158 | [**dudle**](https://dudle.inf.tu-dresden.de/anonymous/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 159 | [**Airborn.io**](https://www.airborn.io/) | Productivity | `document` | `url` | No (New) | `free-web` |
| 160 | [**ZOOM URL Generator**](https://skyzh.github.io/zoom-url-generator/) | Productivity | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 161 | [**archive.is**](https://archive.is/) | Productivity | `domain` | `url` | jivoi/awesome-osint:Archive.is | `free-web` |
| 162 | [**Wayback Machine**](https://web.archive.org/) | Productivity | `domain` | `url` | Bellingcat:Wayback Machine | `free-web` |
| 163 | [**WayBien**](https://waybien.com/) | Productivity | `domain, image` | `url` | No (New) | `free-web` |
| 164 | [**Meawfy**](https://meawfy.com/) | Productivity | `domain, other (transport)` | `url` | jivoi/awesome-osint:Meawfy | `free-web` |
| 165 | [**waybackpy**](https://pypi.org/project/waybackpy/) | Productivity | `domain, image` | `url` | osintshifu:waybackpy | `free-web` |
| 166 | [**CachedPages**](http://www.cachedpages.com/) | Productivity | `domain` | `url` | No (New) | `free-web` |
| 167 | [**Google Cached Pages of Any Website**](https://cachedview.com/) | Productivity | `domain` | `url` | rawfilejson/awesome-osint-arsenal:CachedView | `free-web` |
| 168 | [**CurlShot**](https://curlshot.com) | Productivity | `domain, document` | `url` | No (New) | `free-web` |
| 169 | [**Oldweb.today**](http://oldweb.today/) | Productivity | `domain` | `url` | No (New) | `free-web` |
| 170 | [**Unpaywall**](https://unpaywall.org/products/extension) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 171 | [**DeepL**](https://www.deepl.com/translator) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 172 | [**Project CSV**](https://projectcsv.github.io/) | Productivity | `document` | `url` | No (New) | `free-web` |
| 173 | [**CSV to HTML**](https://codepen.io/RYJASM/pen/LVEWgV) | Productivity | `document` | `url` | No (New) | `free-web` |
| 174 | [**Monaco Editor**](https://microsoft.github.io/monaco-editor/playground.html) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 175 | [**Online FlowChart Editor**](https://mermaid-js.github.io/mermaid-live-editor/) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 176 | [**Markdown Editor**](https://markdown-editor.github.io/) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 177 | [**SQL Editor**](https://www.mycompiler.io/new/sql) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 178 | [**SQLite Viewer**](https://inloop.github.io/sqlite-viewer/) | Productivity | `document` | `url` | No (New) | `free-web` |
| 179 | [**SQLable**](https://sqlable.com/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 180 | [**OCR Text Extractor**](https://osint.sh/ocr/) | Productivity | `domain, image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 181 | [**Wetranscriber**](https://www.wetranscriber.com/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 182 | [**Tophonetics.com**](https://tophonetics.com/) | Productivity | `phone` | `url` | No (New) | `free-web` |
| 183 | [**IPA Translator**](https://ipatranslator.com/) | Productivity | `ip, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 184 | [**Google Translate**](https://translate.google.com/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 185 | [**Multi Translate**](https://translate.mix.pink/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 186 | [**Yandex.Translate**](https://translate.yandex.com/) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 187 | [**Bing Microsoft Translator**](https://www.bing.com/translator) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 188 | [**Reverso**](https://www.reverso.net/text_translation.aspx?lang=EN) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 189 | [**Translate**](https://www.translatedict.com/) | Productivity | `ip` | `url` | No (New) | `free-web` |
| 190 | [**text to speech online**](https://www.naturalreaders.com/online/) | Productivity | `domain (.onion)` | `url` | No (New) | `free-web` |
| 191 | [**TTSReader**](https://ttsreader.com/) | Productivity | `domain, document` | `url` | No (New) | `free-web` |
| 192 | [**Online Sequencer**](https://onlinesequencer.net/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 193 | [**FetchRSS**](https://fetchrss.com/) | Productivity | `query / any` | `url` | jivoi/awesome-osint:FetchRSS | `free-web` |
| 194 | [**Z-lib.org**](https://zlibrary24tuxziyiyfr7zd46ytefdqbqd2axkmxm4o5374ptpc52fad.onion.pet/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 195 | [**arXiv.org**](https://arxiv.org/) | Productivity | `domain, company` | `url` | No (New) | `free-web` |
| 196 | [**bioRxiv.org**](https://www.biorxiv.org/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 197 | [**Editor.typely.com**](https://editor.typely.com/) | Productivity | `query / any` | `url` | No (New) | `free-web` |
| 198 | [**annas-archive**](https://annas-archive.li) | Productivity | `domain` | `url` | No (New) | `free-web` |
| 199 | [**Upload / Disroot**](https://upload.disroot.org/) | File Upload | `document` | `url` | No (New) | `free-web` |
| 200 | [**MEGA**](https://mega.io/) | File Upload | `document` | `url` | No (New) | `free-web` |
| 201 | [**transfer.sh**](https://transfer.sh/) | File Upload | `domain, document` | `url` | No (New) | `free-web` |
| 202 | [**Chibisafe.moe**](https://chibisafe.moe/) | File Upload | `document` | `url` | No (New) | `free-web` |
| 203 | [**Upload files to IPFS from Browser**](https://anarkrypto.github.io/upload-files-to-ipfs-from-browser-panel/public/) | File Upload | `document` | `url` | No (New) | `free-web` |
| 204 | [**BlackHole**](https://blackhole.run/) | File Upload | `wallet, document` | `url` | No (New) | `free-web` |
| 205 | [**NullSec Linux**](https://github.com/bad-antics/nullsec-linux) | Toolset | `company` | `cli` | No (New) | `free-oss` |
| 206 | [**bgp.tools**](https://bgp.tools/) | Toolset | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:BGP.tools | `free-web` |
| 207 | [**Seekr**](https://github.com/seekr-osint/seekr) | Toolset | `domain, image` | `cli` | osintshifu:Seekr | `free-oss` |
| 208 | [**CyberChef**](https://gchq.github.io/CyberChef/) | Toolset | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:CyberChef | `free-web` |
| 209 | [**Argos OSINT**](https://argos-osint.com) | Toolset | `username, email, phone, domain` | `manual` | No (New) | `free-web` |
| 210 | [**Dencode.com**](https://dencode.com/) | Toolset | `domain` | `url` | No (New) | `free-web` |
| 211 | [**mitaka**](https://github.com/ninoseki/mitaka) | Toolset | `query / any` | `cli` | osintshifu:Mitaka | `free-oss` |
| 212 | [**pywhat**](https://pypi.org/project/pywhat/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 213 | [**theHarvester**](https://pypi.org/project/theHarvester/) | Toolset | `email, domain, ip, name` | `url` | Core:theHarvester | `free-web` |
| 214 | [**Online Tools**](https://emn178.github.io/online-tools/) | Toolset | `document` | `url` | No (New) | `free-web` |
| 215 | [**Graphviz Online**](https://dreampuf.github.io/GraphvizOnline/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 216 | [**CodePen**](https://codepen.io/) | Toolset | `username, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 217 | [**Diceware Generator**](https://www.rempe.us/diceware/#eff) | Toolset | `wallet, domain (.onion)` | `url` | No (New) | `free-web` |
| 218 | [**Checkphish.ai**](https://checkphish.ai/) | Toolset | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 219 | [**x86 and x64 Intel Assembler**](https://defuse.ca/online-x86-assembler.htm) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 220 | [**Big Number Calculator**](https://defuse.ca/big-number-calculator.htm) | Toolset | `domain (.onion)` | `url` | No (New) | `free-web` |
| 221 | [**Text and File Hash Calculator**](https://defuse.ca/checksums.htm) | Toolset | `domain (.onion), document` | `url` | No (New) | `free-web` |
| 222 | [**HTML Sanitizer Tool**](https://defuse.ca/html-sanitize.htm) | Toolset | `email, domain` | `url` | No (New) | `free-web` |
| 223 | [**URL Decoder/Encoder**](https://meyerweb.com/eric/tools/dencoder/) | Toolset | `domain` | `url` | No (New) | `free-web` |
| 224 | [**Disasm.pro**](https://disasm.pro/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 225 | [**Fotor**](https://www.fotor.com/photo-editor-app/editor/basic) | Toolset | `image, domain (.onion)` | `url` | No (New) | `free-web` |
| 226 | [**Decompiler.com**](http://www.decompiler.com/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 227 | [**Google Colaboratory**](https://colab.research.google.com/notebooks/intro.ipynb) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 228 | [**Compiler Explorer**](https://godbolt.org/) | Toolset | `domain` | `url` | No (New) | `free-web` |
| 229 | [**HTML editor**](https://onlinehtmleditor.dev/) | Toolset | `domain (.onion)` | `url` | No (New) | `free-web` |
| 230 | [**Online Color Picker**](https://colorpicker.me/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 231 | [**Convert text to image file**](https://text2image.com/en/) | Toolset | `image, document` | `url` | No (New) | `free-web` |
| 232 | [**Data Structure : Infix Postfix Prefix - Converter & Evaluator**](https://raj457036.github.io/Simple-Tools/prefixAndPostfixConvertor.html) | Toolset | `domain (.onion)` | `url` | No (New) | `free-web` |
| 233 | [**RSA encryption, decryption and prime calculator**](https://canihavesomecoffee.github.io/js-rsa-tool/) | Toolset | `domain (.onion)` | `url` | No (New) | `free-web` |
| 234 | [**Tools.digitalmethods.net**](https://tools.digitalmethods.net/beta/searchEngineScraper/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 235 | [**Steganography Online**](https://stylesuxx.github.io/steganography/) | Toolset | `image` | `url` | No (New) | `free-web` |
| 236 | [**Torrent to Magnet**](https://nutbread.github.io/t2m/) | Toolset | `document` | `url` | No (New) | `free-web` |
| 237 | [**Anonymous YouTube Playlists**](https://neverducky.github.io/anonymous-youtube-playlists/) | Toolset | `image` | `url` | No (New) | `free-web` |
| 238 | [**Quite a Playlist**](https://quiteaplaylist.com) | Toolset | `image` | `url` | No (New) | `free-web` |
| 239 | [**Vega Editor**](https://vega.github.io/editor/#/) | Toolset | `domain (.onion)` | `url` | No (New) | `free-web` |
| 240 | [**DISA Code Template Generator**](https://duncanford.github.io/disa-code-generator) | Toolset | `name, other (transport), domain (.onion), document` | `url` | No (New) | `free-web` |
| 241 | [**Canary Tokens**](http://canarytokens.org/generate) | Toolset | `email, domain, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Canary Tokens | `free-web` |
| 242 | [**explainshell.com**](https://explainshell.com/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 243 | [**osint-cli-tool-skeleton**](https://pypi.org/project/osint-cli-tool-skeleton/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 244 | [**BOSINT**](https://app.bosint.gg/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 245 | [**SkyOSINT**](https://skyosint.io) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 246 | [**DeadDrop**](https://deaddrop.theosintconsultants.com/dashboard) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 247 | [**30Tools**](https://30tools.com/) | Toolset | `query / any` | `url` | No (New) | `free-web` |
| 248 | [**10minutemail.com**](https://10minutemail.com/) | Throwaway Contact | `email` | `url` | No (New) | `free-web` |
| 249 | [**anon.li Alias**](https://anon.li/alias) | Throwaway Contact | `email, ip` | `url` | No (New) | `free-web` |
| 250 | [**AnonAddy**](https://anonaddy.com/) | Throwaway Contact | `email` | `url` | No (New) | `free-web` |
| 251 | [**SimpleLogin**](https://simplelogin.io/) | Throwaway Contact | `email` | `url` | rawfilejson/awesome-osint-arsenal:SimpleLogin | `free-web` |
| 252 | [**MailDrop**](https://maildrop.cc/) | Throwaway Contact | `email, location` | `url` | No (New) | `free-web` |
| 253 | [**Send text free**](https://globfone.com/send-text/) | Throwaway Contact | `phone` | `url` | No (New) | `free-web` |
| 254 | [**Free Fax**](https://faxzero.com/) | Throwaway Contact | `query / any` | `url` | No (New) | `free-web` |
| 255 | [**Receive-sms-now.com**](http://receive-sms-now.com/) | Throwaway Contact | `phone` | `url` | No (New) | `free-web` |
| 256 | [**Receive SMS Online**](https://hs3x.com/) | Throwaway Contact | `phone` | `url` | No (New) | `free-web` |
| 257 | [**Receive SMS Live**](https://receive-smss.live/) | Throwaway Contact | `phone, other (transport)` | `url` | No (New) | `free-web` |
| 258 | [**Smstome.com**](https://smstome.com/) | Throwaway Contact | `phone` | `url` | No (New) | `free-web` |
| 259 | [**Amazon SNS**](https://aws.amazon.com/sns/) | Throwaway Contact | `email, phone` | `url` | No (New) | `free-web` |
| 260 | [**Twilio**](https://www.twilio.com/) | Throwaway Contact | `phone` | `url` | jivoi/awesome-osint:Twilio | `free-web` |
| 261 | [**Username Generator**](https://www.lastpass.com/features/username-generator) | ID Generator | `username, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 262 | [**Fake Name Generator**](https://www.fakenamegenerator.com/) | ID Generator | `name, domain (.onion)` | `url` | No (New) | `free-web` |
| 263 | [**Resume Generator**](https://thisresumedoesnotexist.com/) | ID Generator | `domain (.onion)` | `manual` | No (New) | `free-web` |
| 264 | [**International Name Generator**](https://www.behindthename.com/random/) | ID Generator | `name, domain (.onion)` | `url` | No (New) | `free-web` |
| 265 | [**Windows Phone IMEI Generator**](https://wpimeigenerator.github.io/) | ID Generator | `phone, domain (.onion)` | `url` | No (New) | `free-web` |
| 266 | [**IMEI Number Generator**](https://dyrk.org/tools/imei/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 267 | [**US SSN / Driver License / State ID / Passport / Tax ID Generator**](https://www.elfqrin.com/usssndriverlicenseidgen.php) | ID Generator | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 268 | [**Washington State Driver’s License Generator**](https://mmarvick.github.io/wa-drivers-license/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 269 | [**Fake Drivers License Generator**](https://fakeinfo.net/drivers-license-generator) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 270 | [**This Rental Does Not Exist**](https://thisrentaldoesnotexist.com/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 271 | [**Face Photo Generator**](https://thispersondoesnotexist.com/) | ID Generator | `image, domain (.onion)` | `url` | No (New) | `free-web` |
| 272 | [**Random Face Generator**](https://fakeinfo.net/random-face-generator) | ID Generator | `image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 273 | [**Credit Card Generator**](https://www.fakenamegenerator.com/credit-card-validator.php) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 274 | [**PIC/CIC Code Database**](https://www.allredtech.com/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 275 | [**SIN Generator**](https://www.fakenamegenerator.com/social-insurance-number.php) | ID Generator | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 276 | [**ABA Generator**](https://www.fakenamegenerator.com/aba-validator.php) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 277 | [**VIN Generator**](https://www.fakenamegenerator.com/vehicle-identification-number.php) | ID Generator | `other (transport), domain (.onion)` | `url` | No (New) | `free-web` |
| 278 | [**NINO Generator**](https://www.fakenamegenerator.com/national-insurance-number.php) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 279 | [**SSN Generator**](https://www.fakenamegenerator.com/social-security-number.php) | ID Generator | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 280 | [**IID Generator by Georgy Bunin**](https://georgybu.github.io/IID_Generator/) | ID Generator | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 281 | [**GUID/UUID and short GUID generator**](https://richardkundl.github.io/shortguid/) | ID Generator | `domain (.onion)` | `manual` | No (New) | `free-web` |
| 282 | [**Nano ID CC**](https://zelark.github.io/nano-id-cc/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 283 | [**Generate SA ID Numbers**](https://chris927.github.io/generate-sa-idnumbers/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 284 | [**Decoding Social Security Numbers**](https://stevemorse.org/ssn/ssn.html) | ID Generator | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 285 | [**Encoding and Decoding Driver’s License Numbers**](https://stevemorse.org/dl/dl.html) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 286 | [**Dating Profile Generator**](https://www.dating-profile-generator.org.uk/) | ID Generator | `ip, name, domain (.onion), document` | `manual` | No (New) | `free-web` |
| 287 | [**Fake Identity ID Random Name Generator**](https://www.elfqrin.com/fakeid.php) | ID Generator | `name, domain (.onion)` | `url` | No (New) | `free-web` |
| 288 | [**Fake Company Name Generator**](https://fakeinfo.net/company-name-generator) | ID Generator | `name, company, domain (.onion)` | `url` | No (New) | `free-web` |
| 289 | [**Twitter Profile Generator**](https://fakeinfo.net/fake-twitter-profile-generator) | ID Generator | `username, domain (.onion), document` | `url` | No (New) | `free-web` |
| 290 | [**Fake Tiktok Profile Generator**](https://fakeinfo.net/fake-tiktok-profile-generator) | ID Generator | `username, image, domain (.onion), document` | `url` | No (New) | `free-web` |
| 291 | [**Fake Youtube Channel Generator**](https://fakeinfo.net/fake-youtube-channel-generator) | ID Generator | `image, name, domain (.onion)` | `url` | No (New) | `free-web` |
| 292 | [**Resume Builder**](https://vinaysomawat.github.io/Resume-Builder/) | ID Generator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 293 | [**Fake Generator Tools**](https://fauxid.com/tools) | ID Generator | `email, company, domain (.onion)` | `url` | No (New) | `free-web` |
| 294 | [**Kasm**](https://kasmweb.com/) | Emulator | `domain, domain (.onion)` | `manual` | No (New) | `free-web` |
| 295 | [**Bluestacks**](https://www.bluestacks.com/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 296 | [**Genymotion**](https://www.genymotion.com/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 297 | [**PrimeOS**](https://www.primeos.in/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 298 | [**BigNox**](https://www.bignox.com/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 299 | [**Memuplay.com**](https://www.memuplay.com/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 300 | [**Ldplayer.net**](https://www.ldplayer.net/) | Emulator | `domain (.onion)` | `url` | No (New) | `free-web` |
| 301 | [**CrackStation**](https://crackstation.net/) | Hash Recovery | `location` | `url` | No (New) | `free-web` |
| 302 | [**Hashmob Community**](https://hashmob.net/search) | Hash Recovery | `wallet` | `manual` | No (New) | `free-web` |
| 303 | [**Hashes.com**](https://hashes.com/en/decrypt/hash) | Hash Recovery | `query / any` | `url` | No (New) | `free-web` |
| 304 | [**Online Password Hash Crack**](https://www.onlinehashcrack.com/) | Hash Recovery | `domain, document` | `url` | No (New) | `free-web` |
| 305 | [**Md5 Decrypt & Encrypt**](https://md5decrypt.net/en/) | Hash Recovery | `query / any` | `url` | No (New) | `free-web` |
| 306 | [**MD5 reverse lookup**](https://md5.gromweb.com/) | Hash Recovery | `query / any` | `url` | No (New) | `free-web` |
| 307 | [**Ultimate Hashing**](https://md5hashing.net/) | Hash Recovery | `query / any` | `url` | No (New) | `free-web` |
| 308 | [**yt-dlp**](https://github.com/yt-dlp/yt-dlp) | Downloader | `image` | `cli` | osintshifu:yt-dlp | `free-oss` |
| 309 | [**SaveTheVideo**](https://savethevideo.com/) | Downloader | `image` | `url` | No (New) | `free-web` |
| 310 | [**Imgur Album Downloader**](https://dschep.github.io/imgur-album-downloader/#/) | Downloader | `domain` | `url` | No (New) | `free-web` |
| 311 | [**Export Comments**](https://exportcomments.com/) | Downloader | `username, ip, image, document` | `url` | No (New) | `free-web` |
| 312 | [**Image Extractor**](https://extract.pics/) | Downloader | `domain, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 313 | [**Loader.to**](https://loader.to/) | Downloader | `image` | `url` | No (New) | `free-web` |
| 314 | [**Commentexporter.com**](https://www.commentexporter.com/) | Downloader | `username, ip, image` | `url` | No (New) | `free-web` |
| 315 | [**Link Gopher**](https://sites.google.com/site/linkgopher/) | Downloader | `email, domain` | `manual` | No (New) | `free-web` |
| 316 | [**Page Links Extractor Tool**](https://shadowcrypt.net/tools/pagelinks) | Downloader | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 317 | [**Online Tool to Extract Links from any Web Page**](https://hackertarget.com/extract-links/) | Downloader | `domain` | `url` | No (New) | `free-web` |
| 318 | [**The Hitchhiker’s Guide to Online Anonymity**](https://anonymousplanet.net/) | Privacy / Security | `query / any` | `manual` | No (New) | `free-web` |
| 319 | [**Privacy Guides**](https://privacyguides.org/) | Privacy / Security | `query / any` | `manual` | No (New) | `free-web` |
| 320 | [**Surveillance Self-Defense**](https://ssd.eff.org/) | Privacy / Security | `ip` | `url` | jivoi/awesome-osint:Surveilliance Self Defense | `free-web` |
| 321 | [**Consumer Reports Security Planner**](https://securityplanner.consumerreports.org/) | Privacy / Security | `ip, name` | `url` | No (New) | `free-web` |
| 322 | [**Security in a Box**](https://securityinabox.org/en/) | Privacy / Security | `query / any` | `url` | No (New) | `free-web` |
| 323 | [**PRISM Break**](https://prism-break.org/en/) | Privacy / Security | `query / any` | `url` | No (New) | `free-web` |
| 324 | [**Security First - Umbrella**](https://secfirst.org/umbrella/) | Privacy / Security | `query / any` | `url` | No (New) | `free-web` |
| 325 | [**Matweb.info**](https://matweb.info/) | Privacy / Security | `domain, ip, document` | `url` | No (New) | `free-web` |
| 326 | [**Metacleaner.com**](https://metacleaner.com/) | Privacy / Security | `document` | `url` | No (New) | `free-web` |
| 327 | [**Image Scrubber**](https://everestpipkin.github.io/image-scrubber/) | Privacy / Security | `image, document` | `url` | No (New) | `free-web` |
| 328 | [**View Exif data online, remove Exif online**](http://www.verexif.com/en/) | Privacy / Security | `image` | `url` | No (New) | `free-web` |
| 329 | [**Bitcoinprivacy.guide**](https://bitcoinprivacy.guide/) | Privacy / Security | `wallet` | `manual` | No (New) | `free-web` |
| 330 | [**Speech Jammer**](https://mynoise.net/NoiseMachines/audioJammerNoiseGenerator.php) | Privacy / Security | `phone, image` | `url` | No (New) | `free-web` |
| 331 | [**StegOnline**](https://stegonline.georgeom.net/upload) | Privacy / Security | `domain, ip, image, document` | `url` | No (New) | `free-web` |
| 332 | [**Tor2web**](https://www.tor2web.org/) | Privacy / Security | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 333 | [**TrickyBird**](https://trickybird.com/) | Privacy / Security | `domain` | `url` | No (New) | `free-web` |
| 334 | [**Signal**](https://signal.org/) | Secure Communication | `phone` | `url` | rawfilejson/awesome-osint-arsenal:Signal | `free-web` |
| 335 | [**Element**](https://element.io/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 336 | [**Briar**](https://briarproject.org/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 337 | [**Jami.net**](https://jami.net/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 338 | [**Jitsi Meet**](https://meet.jit.si/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 339 | [**Rocket.Chat**](https://rocket.chat/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 340 | [**Wire**](https://wire.com/en/) | Secure Communication | `document` | `url` | No (New) | `free-web` |
| 341 | [**Telegram**](https://www.telegram.org/) | Secure Communication | `username` | `manual` | rawfilejson/awesome-osint-arsenal:Telegram | `free-web` |
| 342 | [**Brave Talk**](https://talk.brave.com/) | Secure Communication | `image` | `url` | No (New) | `free-web` |
| 343 | [**The Tor Project**](https://www.torproject.org/download/) | Secure Communication | `other (transport), domain (.onion)` | `url` | No (New) | `free-web` |
| 344 | [**Brave Browser**](https://brave.com/) | Secure Communication | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Brave Browser | `free-web` |
| 345 | [**Psiphon**](https://www.psiphon.ca/) | Secure Communication | `name` | `url` | No (New) | `free-web` |
| 346 | [**ProtonVPN**](https://protonvpn.com/) | Secure Communication | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:ProtonVPN | `free-web` |
| 347 | [**hide.me VPN**](https://hide.me/en/) | Secure Communication | `query / any` | `url` | No (New) | `free-web` |
| 348 | [**AdGuard VPN**](https://adguard-vpn.com/en/welcome.html) | Secure Communication | `ip` | `url` | No (New) | `free-web` |
| 349 | [**I2P**](https://geti2p.net/en/download) | Secure Communication | `ip, location, name, other (transport)` | `url` | jivoi/awesome-osint:I2P | `free-web` |
| 350 | [**VPN Services**](https://privacyguides.org/providers/vpn/) | Secure Communication | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 351 | [**Browser Recommendations**](https://privacyguides.org/browsers/) | Secure Communication | `domain, domain (.onion)` | `manual` | No (New) | `free-web` |
| 352 | [**Technisette OSINT Tools**](https://start.me/p/wMdQMQ/tools) | Resources | `username, ip, name` | `url` | No (New) | `free-web` |
| 353 | [**The Ultimate OSINT Collection**](https://start.me/p/DPYPMz/the-ultimate-osint-collection) | Resources | `name` | `url` | No (New) | `free-web` |
| 354 | [**OSINT Resources in Canada**](https://start.me/p/aLe0vp/osint-resources-in-canada) | Resources | `other (transport)` | `url` | No (New) | `free-web` |
| 355 | [**FAROS OSINT Resources**](https://start.me/p/1kvvxN/faros-osint-resources) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 356 | [**TI**](https://start.me/p/rxRbpo/ti) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 357 | [**TOOLKIT**](https://start.me/p/W1AXYo/toolkit) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 358 | [**Trouble Fake**](https://start.me/p/QRQb0O/trouble-fake) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 359 | [**OSINT Is A State Of Mind**](https://medium.com/secjuice/osint-as-a-mindset-7d42ad72113d) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 360 | [**sinwindie/OSINT**](https://github.com/sinwindie/OSINT) | Resources | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:sinwindie/OSINT | `free-oss` |
| 361 | [**New Online Investigation (OSINT) Resources – IntelTechniques Blog**](https://inteltechniques.com/blog/2019/04/09/new-online-investigation-osint-resources/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 362 | [**OSINT Framework**](https://osintframework.com/) | Resources | `ip, name` | `manual` | Core:OSINT Framework | `free-web` |
| 363 | [**jivoi/awesome-osint**](https://github.com/jivoi/awesome-osint) | Resources | `query / any` | `cli` | Core:jivoi/awesome-osint; rawfilejson/awesome-osint-arsenal:Awesome OSINT (GitHub) | `free-oss` |
| 364 | [**START CARING STOP SHARING**](https://medium.com/@Dutchosintguy/start-caring-stop-sharing-9c108d957b2c) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 365 | [**OSINT Tools**](https://www.osinttechniques.com/osint-tools.html) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 366 | [**OSINT tools for investigating websites**](https://www.aware-online.com/en/osint-tools/website-tools/) | Resources | `domain` | `manual` | No (New) | `free-web` |
| 367 | [**Shodan Cheat Sheet**](https://thedarksource.com/shodan-cheat-sheet/) | Resources | `ip` | `manual` | No (New) | `free-web` |
| 368 | [**Week in OSINT**](https://sector035.nl/articles/category:week-in-osint) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 369 | [**Osint.team**](https://osint.team/) | Resources | `query / any` | `url` | jivoi/awesome-osint:OSINT Team | `free-web` |
| 370 | [**The OSINT Vault**](https://theosintvault.io/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 371 | [**OSINT Network Events**](https://osintnetwork.com/osint-events.html) | Resources | `domain, ip` | `url` | No (New) | `free-web` |
| 372 | [**GIJN Deep Internet Research**](https://gijn.org/resource/introduction-investigative-journalism-deep-internet-research/) | Resources | `query / any` | `manual` | No (New) | `free-web` |
| 373 | [**Tracking Digital Footprints**](https://web.archive.org/web/20260109005651/https://spotlight.ebu.ch/p/tracking-digital-footprints-with) | Resources | `query / any` | `manual` | No (New) | `free-web` |
| 374 | [**QueryTool**](https://github.com/oryon-osint/querytool) | Resources | `email, location, name, document` | `cli` | No (New) | `free-oss` |
| 375 | [**Investigating the source code of a website**](https://www.aware-online.com/en/osint-tutorials/investigating-the-source-code-of-a-website/) | Resources | `domain` | `url` | No (New) | `free-web` |
| 376 | [**Find open FTP Servers**](https://www.aware-online.com/en/osint-tutorials/find-open-ftp-servers/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 377 | [**Boolean Strings / Tools**](https://booleanstrings.com/tools/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 378 | [**osintme.com**](https://www.osintme.com/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 379 | [**Bellingcat’s Online Investigation Toolkit**](https://docs.google.com/spreadsheets/d/18rtqh8EG2q1xBo2cLNyhIDuK9jrPGwYr9DI2UncoqJQ/edit#gid=930747607) | Resources | `domain, location, image` | `url` | Core:Bellingcat's Online Investigation Toolkit | `free-web` |
| 380 | [**@Ivan30394639 OSINT tools collection**](https://cipher387.github.io/osint_stuff_tool_collection/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 381 | [**The Top 132 Osint Open Source Projects**](https://awesomeopensource.com/projects/osint) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 382 | [**30 best OSINT extensions for Google Chrome – osintme.com**](https://www.osintme.com/index.php/2021/06/30/30-best-osint-extensions-for-google-chrome/) | Resources | `query / any` | `manual` | No (New) | `free-web` |
| 383 | [**Awesome Deblurring**](https://github.com/subeeshvasu/Awesome-Deblurring) | Resources | `image` | `cli` | No (New) | `free-oss` |
| 384 | [**OSINT.SH**](https://osint.sh/) | Resources | `query / any` | `url` | jivoi/awesome-osint:OSINT.SH | `free-web` |
| 385 | [**OSINT Techniques**](https://www.osinttechniques.com/) | Resources | `username, image` | `url` | Core:OSINT Techniques | `free-web` |
| 386 | [**CTI & OSINT Online Resources**](https://docs.google.com/spreadsheets/d/1klugQqw6POlBtuzon8S0b18-gpsDwX-5OYRrB7TyNEw/edit#gid=0) | Resources | `ip` | `url` | No (New) | `free-web` |
| 387 | [**Emsisoft Decryptor for Avaddon**](https://www.emsisoft.com/ransomware-decryption-tools/avaddon) | Resources | `wallet, domain (.onion), document` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 388 | [**hwosint (@harrywald80)**](https://twitter.com/harrywald80) | Resources | `username` | `url` | No (New) | `free-web` |
| 389 | [**Awesomelists.top**](http://awesomelists.top/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 390 | [**GitHub Awesome Search**](https://github.motakasoft.com/awesome/) | Resources | `username` | `url` | No (New) | `free-web` |
| 391 | [**Ph055a OSINT_Collection**](https://github.com/Ph055a/OSINT_Collection) | Resources | `query / any` | `cli` | HuffmanMainNode/Curated-Modern-OSINT-Tools:Ph055a/OSINT_Collection | `free-oss` |
| 392 | [**MetaOSINT**](https://metaosint.github.io/) | Resources | `other (transport)` | `url` | No (New) | `free-web` |
| 393 | [**Osint.support**](https://osint.support/) | Resources | `ip, company` | `url` | No (New) | `free-web` |
| 394 | [**How to find anyone with an advanced LinkedIn People Search**](https://nubela.co/blog/how-to-find-anyone-with-an-advanced-linkedin-people-search/) | Resources | `username, name` | `url` | No (New) | `free-web` |
| 395 | [**Calls Node Status**](https://www.broadcastify.com/calls/status/) | Resources | `query / any` | `url` | No (New) | `free-web` |
| 396 | [**OpenWeatherMap**](https://openweathermap.org/) | Weather | `location` | `url` | No (New) | `free-web` |
| 397 | [**Weather History & Data Archive**](https://www.wunderground.com/history) | Weather | `domain, ip, location` | `url` | No (New) | `free-web` |
| 398 | [**World Temperatures — Weather Around The World**](https://www.timeanddate.com/weather/) | Weather | `location` | `url` | No (New) | `free-web` |
| 399 | [**AccuWeather**](https://www.accuweather.com/) | Weather | `location` | `url` | No (New) | `free-web` |
| 400 | [**DarkTracer**](https://darktracer.in/) | Threat Intel | `email, ip, location, name` | `url` | No (New) | `free-web` |
| 401 | [**defend.network**](https://defend.network) | Threat Intel | `ip` | `manual` | jivoi/awesome-osint:defend.network | `free-web` |
| 402 | [**ICHI**](https://ichi.global) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 403 | [**ThreatCluster**](https://threatcluster.io/) | Threat Intel | `email, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 404 | [**Cyberthreat Real-Time Map**](https://cybermap.kaspersky.com/) | Threat Intel | `ip, location` | `url` | jivoi/awesome-osint:Kaspersky Cyberthreat live Map | `free-web` |
| 405 | [**Live Cyber Attack Threat Map**](https://www.checkpoint.com/ThreatPortal/livemap.html) | Threat Intel | `ip, location` | `url` | No (New) | `free-web` |
| 406 | [**Digital Attack Map**](https://www.digitalattackmap.com/) | Threat Intel | `ip, location` | `url` | No (New) | `free-web` |
| 407 | [**Check Point ThreatMap**](https://threatmap.checkpoint.com/) | Threat Intel | `ip, location` | `url` | jivoi/awesome-osint:Check Point Live Cyber Threat Map | `free-web` |
| 408 | [**Bitdefender Threat Map**](https://threatmap.bitdefender.com/) | Threat Intel | `ip, location` | `url` | jivoi/awesome-osint:Bitdefender Threat Map | `free-web` |
| 409 | [**Cyber Threat Intelligence**](https://pulsedive.com/) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 410 | [**Threat Landscape**](https://threatlandscape.io/) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 411 | [**Cisco Talos Intelligence Group**](https://talosintelligence.com/) | Threat Intel | `domain, ip, document` | `url` | No (New) | `free-web` |
| 412 | [**Fortinet Threat Map**](https://threatmap.fortiguard.com/) | Threat Intel | `ip, location` | `url` | No (New) | `free-web` |
| 413 | [**FortiGuard**](http://www.fortiguard.com/) | Threat Intel | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 414 | [**Hunt**](https://www.hunt.io/) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 415 | [**ThreatMiner**](https://www.threatminer.org/) | Threat Intel | `ip, image` | `url` | No (New) | `free-web` |
| 416 | [**intelowlproject/IntelOwl**](https://github.com/intelowlproject/IntelOwl) | Threat Intel | `ip` | `cli` | osintshifu:IntelOwl | `free-oss` |
| 417 | [**THREAT MAP by LookingGlass**](https://map.lookingglasscyber.com/) | Threat Intel | `ip, location` | `manual` | No (New) | `free-web` |
| 418 | [**NETSCOUT Cyber Threat Horizon**](https://horizon.netscout.com/) | Threat Intel | `ip` | `url` | jivoi/awesome-osint:NETSCOUT Cyber Threat Map | `free-web` |
| 419 | [**APTnotes**](https://github.com/aptnotes/data) | Threat Intel | `ip` | `cli` | No (New) | `free-oss` |
| 420 | [**Hudson Rock Free Cybercrime Intelligence Tools**](https://www.hudsonrock.com/threat-intelligence-cybercrime-tools) | Threat Intel | `email, domain, ip, location` | `url` | No (New) | `free-web` |
| 421 | [**Intelligence Security**](https://intelligencesecurity.io/) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 422 | [**MITRE ATT&CK**](https://attack.mitre.org/) | Threat Intel | `ip` | `url` | rawfilejson/awesome-osint-arsenal:MITRE ATT&CK | `free-web` |
| 423 | [**ContrastAPI**](https://api.contrastcyber.com) | Threat Intel | `domain, ip` | `mcp_agent` | No (New) | `free-web` |
| 424 | [**Abuse.ch**](https://abuse.ch/) | Threat Intel | `ip` | `manual` | No (New) | `free-web` |
| 425 | [**URLhaus**](https://urlhaus.abuse.ch/) | Threat Intel | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:URLhaus (abuse.ch) | `free-web` |
| 426 | [**MalwareBazaar**](https://bazaar.abuse.ch/) | Threat Intel | `ip` | `url` | rawfilejson/awesome-osint-arsenal:MalwareBazaar | `free-web` |
| 427 | [**Threatfox**](https://threatfox.abuse.ch/) | Threat Intel | `ip` | `url` | rawfilejson/awesome-osint-arsenal:ThreatFox | `free-web` |
| 428 | [**FeodoTracker**](https://feodotracker.abuse.ch/) | Threat Intel | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 429 | [**C2IntelFeeds**](https://github.com/drb-ra/C2IntelFeeds) | Threat Intel | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 430 | [**PhishTank**](https://phishtank.org/) | Threat Intel | `ip` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:PhishTank | `out-of-scope (offensive/exploitation)` |
| 431 | [**Shodan Monitor**](https://monitor.shodan.io/) | Threat Intel | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 432 | [**Spamhaus**](https://www.spamhaus.org/) | Threat Intel | `ip` | `url` | jivoi/awesome-osint:Spamhaus | `free-web` |
| 433 | [**AbuseIPDB**](https://www.abuseipdb.com/) | Threat Intel | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:AbuseIPDB | `free-web` |
| 434 | [**IBM X-Force Exchange**](https://exchange.xforce.ibmcloud.com/) | Threat Intel | `ip` | `url` | No (New) | `free-web` |
| 435 | [**OpenCTI**](https://github.com/OpenCTI-Platform/opencti) | Threat Intel | `ip` | `cli` | osintshifu:OpenCTI | `free-oss` |
| 436 | [**YETI**](https://github.com/yeti-platform/yeti) | Threat Intel | `ip` | `cli` | osintshifu:Yeti | `free-oss` |
| 437 | [**MISP**](https://www.misp-project.org/) | Threat Intel | `ip` | `url` | osintshifu:MISP | `free-web` |
| 438 | [**Sigma Rules**](https://github.com/SigmaHQ/sigma) | Threat Intel | `ip` | `cli` | rawfilejson/awesome-osint-arsenal:Sigma | `free-oss` |
| 439 | [**Global Threat Map**](https://globalthreatmap.up.railway.app/) | Threat Intel | `ip, location` | `url` | osintshifu:Global Threat Map | `free-web` |
| 440 | [**STIX Viewer**](https://stix-viewer.threatlandscape.io/) | Threat Intel | `ip` | `url` | jivoi/awesome-osint:STIX Viewer | `free-web` |
| 441 | [**OffSeq Mirage Feed**](https://feeds.offseq.com/) | Threat Intel | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 442 | [**Clearbit**](https://dashboard.clearbit.com/lookup) | Identity Resolution | `name` | `url` | No (New) | `free-web` |
| 443 | [**FullContact API**](https://dashboard.fullcontact.com/login) | Identity Resolution | `name` | `url` | No (New) | `free-web` |
| 444 | [**Aeroleads.com**](https://aeroleads.com/) | Identity Resolution | `email, phone, name, company` | `url` | No (New) | `free-web` |
| 445 | [**SynapsInt**](https://synapsint.com/) | Unified Search | `domain, ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 446 | [**InfoTracer**](https://infotracer.com/) | Unified Search | `username, name, document` | `url` | jivoi/awesome-osint:InfoTracer | `free-web` |
| 447 | [**MetaDefender**](https://metadefender.opswat.com/) | Unified Search | `domain, ip, document` | `url` | No (New) | `free-web` |
| 448 | [**SpyTox**](https://www.spytox.com/) | Unified Search | `phone, name` | `url` | No (New) | `free-web` |
| 449 | [**Effect Group**](https://effectgroup.io/) | Unified Search | `domain, name` | `url` | No (New) | `free-web` |
| 450 | [**osrframework**](https://pypi.org/project/osrframework/) | Unified Search | `query / any` | `url` | Core:OSRFramework | `free-web` |
| 451 | [**Google Custom Search**](https://cse.google.com/cse?cx=017648920863780530960:lddgpbzqgoi) | Unified Search | `query / any` | `url` | jivoi/awesome-osint:Google Custom Search | `free-web` |
| 452 | [**OSINT Search Engine**](https://cse.google.com/cse/publicurl?cx=006290531980334157382:qcaf4enph7i) | Unified Search | `query / any` | `url` | No (New) | `free-web` |
| 453 | [**LinkScope**](https://github.com/AccentuSoft/LinkScope_Client) | Unified Search | `query / any` | `cli` | jivoi/awesome-osint:LinkScope; osintshifu:LinkScope Client | `free-oss` |
| 454 | [**IOA**](https://www.io-archive.org/) | Unified Search | `username, domain, image` | `url` | No (New) | `free-web` |
| 455 | [**ApifyForge**](https://apifyforge.com) | Unified Search | `image, company, wallet, other (transport)` | `mcp_agent` | No (New) | `free-web` |
| 456 | [**Crime Brasil**](https://crimebrasil.com.br/) | Unified Search | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:Crime Brasil | `free-web` |
| 457 | [**IDCrawl**](https://www.idcrawl.com/) | People | `name` | `url` | rawfilejson/awesome-osint-arsenal:IDCrawl | `free-web` |
| 458 | [**WebMii**](https://webmii.com/) | People | `domain, name` | `url` | rawfilejson/awesome-osint-arsenal:WebMii | `free-web` |
| 459 | [**Free People Search**](https://www.peoplefinder.com/) | People | `username, image, name` | `url` | No (New) | `free-web` |
| 460 | [**fastpeoplesearch**](https://fastpeoplesearch.com/) | People | `phone, location, name` | `url` | rawfilejson/awesome-osint-arsenal:FastPeopleSearch | `free-web` |
| 461 | [**People Search**](http://itools.com/search/people-search) | People | `email, phone, location, name` | `url` | No (New) | `free-web` |
| 462 | [**People Search Engine**](https://cse.google.com/cse?cx=14db36e158cd791c0) | People | `name` | `url` | No (New) | `free-web` |
| 463 | [**Dating Sites Search Engine**](https://cse.google.com/cse?cx=c7b340447e1e12653) | People | `name` | `url` | No (New) | `free-web` |
| 464 | [**192**](https://www.192.com/) | People | `name, company` | `url` | jivoi/awesome-osint:192 (UK) | `free-web` |
| 465 | [**International**](https://www.infobel.com/) | People | `name, company` | `url` | jivoi/awesome-osint:Infobel | `free-web` |
| 466 | [**People search Tool**](https://www.aware-online.com/en/osint-tools/people-search-tool/) | People | `name` | `url` | No (New) | `free-web` |
| 467 | [**PeekYou**](https://www.peekyou.com/) | People | `ip, name` | `url` | jivoi/awesome-osint:PeekYou | `free-web` |
| 468 | [**White Pages**](https://www.whitepages.com/) | People | `name` | `url` | jivoi/awesome-osint:White Pages (US) | `free-web` |
| 469 | [**New Canada 411**](https://www.canada411.ca/) | People | `name` | `url` | jivoi/awesome-osint:Canada411 | `free-web` |
| 470 | [**411**](http://411.com/) | People | `name` | `url` | jivoi/awesome-osint:411 (US) | `free-web` |
| 471 | [**TruthFinder**](https://www.truthfinder.com/) | People | `username, image, name` | `excluded_paid` | No (New) | `paid / commercial` |
| 472 | [**zaba search**](https://www.zabasearch.com/) | People | `name` | `url` | jivoi/awesome-osint:ZabaSearch | `free-web` |
| 473 | [**Thats them**](https://thatsthem.com/) | People | `email, phone, location, name` | `url` | rawfilejson/awesome-osint-arsenal:ThatsThem | `free-web` |
| 474 | [**People search**](https://radaris.com/) | People | `name` | `url` | Astrosp/Awesome-OSINT-List:People Search | `free-web` |
| 475 | [**Free People Search**](http://www.yasni.com/) | People | `username, name` | `url` | Astrosp/Awesome-OSINT-List:Free People Search | `free-web` |
| 476 | [**xlek**](https://xlek.com/) | People | `name` | `url` | No (New) | `free-web` |
| 477 | [**Ufind.name**](https://ufind.name/) | People | `name` | `url` | No (New) | `free-web` |
| 478 | [**Profil3r**](https://github.com/Greyjedix/Profil3r) | Username | `username, name, document` | `cli` | No (New) | `free-oss` |
| 479 | [**namechk**](https://namechk.com/) | Username | `username, domain, name` | `url` | Core:Namechk | `free-web` |
| 480 | [**Phantom Finder (iOS)**](https://apps.apple.com/gb/app/phantom-finder-username-search/id6736408372) | Username | `username, name, document` | `url` | No (New) | `free-web` |
| 481 | [**WhatsMyName Web**](https://whatsmyname.app/) | Username | `username, domain, name` | `url` | No (New) | `free-web` |
| 482 | [**Username Checker**](https://analyzeid.com/username/) | Username | `username, image, name` | `url` | No (New) | `free-web` |
| 483 | [**Username Search**](https://www.idcrawl.com/username) | Username | `username, image, name, document` | `url` | No (New) | `free-web` |
| 484 | [**maigret**](https://pypi.org/project/maigret/) | Username | `username, domain, name` | `url` | Core:Maigret | `free-web` |
| 485 | [**sherlock**](https://github.com/sherlock-project/sherlock) | Username | `username, ip, image, name` | `cli` | Core:Sherlock; osintshifu:Sherlock | `free-oss` |
| 486 | [**sherlockeye**](https://www.sherlockeye.io) | Username | `username, name` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 487 | [**socialscan**](https://pypi.org/project/socialscan/) | Username | `username, email, location, name` | `url` | Core:socialscan | `free-web` |
| 488 | [**socid-extractor**](https://pypi.org/project/socid-extractor/) | Username | `username, domain, name, domain (.onion)` | `url` | Core:Socid-extractor | `free-web` |
| 489 | [**social-analyzer**](https://pypi.org/project/social-analyzer/) | Username | `username, domain, image, name` | `url` | Core:Social Analyzer | `free-web` |
| 490 | [**KnowEm**](https://knowem.com/) | Username | `username, domain, image, name` | `url` | rawfilejson/awesome-osint-arsenal:KnowEm | `free-web` |
| 491 | [**Check Usernames**](https://checkusernames.com/) | Username | `username, ip, name` | `url` | rawfilejson/awesome-osint-arsenal:CheckUserNames | `free-web` |
| 492 | [**Username Checker**](https://checkuser.org/) | Username | `username, ip, name` | `url` | Astrosp/Awesome-OSINT-List:Username Checker | `free-web` |
| 493 | [**user-scanner**](https://github.com/kaifcodec/user-scanner) | Username | `username, name, domain (.onion)` | `cli` | osintshifu:user-scanner | `free-oss` |
| 494 | [**Lullar Com**](https://com.lullar.com/) | Username | `username, email, name, document` | `url` | rawfilejson/awesome-osint-arsenal:Lullar | `free-web` |
| 495 | [**Username search tool**](https://www.aware-online.com/en/osint-tools/username-search-tool/) | Username | `username, name` | `url` | No (New) | `free-web` |
| 496 | [**snoop**](https://github.com/snooppr/snoop) | Username | `username, name` | `cli` | Core:Snoop; osintshifu:Snoop | `free-oss` |
| 497 | [**Blackbird**](https://github.com/p1ngul1n0/blackbird) | Username | `username, ip, name` | `cli` | Core:Blackbird | `free-oss` |
| 498 | [**Nexfil**](https://github.com/thewhiteh4t/nexfil) | Username | `username, name, document` | `cli` | Core:NExfil | `free-oss` |
| 499 | [**Search4Faces**](https://search4faces.com/) | Username | `username, ip, image, name` | `url` | Bellingcat:Search4Faces | `free-web` |
| 500 | [**UserSearch.com**](https://usersearch.com/) | Username | `username, email, phone, name` | `url` | No (New) | `free-web` |
| 501 | [**Instant Username Search**](https://instantusername.com/) | Username | `username, name` | `url` | rawfilejson/awesome-osint-arsenal:Instant Username Search | `free-web` |
| 502 | [**Namecheckr**](https://www.namecheckr.com/) | Username | `username, domain, name` | `url` | rawfilejson/awesome-osint-arsenal:Name Checkr | `free-web` |
| 503 | [**ContactOut**](https://contactout.com/) | Email | `email, phone, name` | `manual` | rawfilejson/awesome-osint-arsenal:ContactOut | `free-web` |
| 504 | [**Voila Norbert**](https://www.voilanorbert.com/) | Email | `email, domain, location, name` | `url` | rawfilejson/awesome-osint-arsenal:Voila Norbert | `free-web` |
| 505 | [**Email Lookup**](https://epieos.com/) | Email | `email, phone` | `url` | rawfilejson/awesome-osint-arsenal:Epieos | `free-web` |
| 506 | [**EmailFinder**](https://snov.io/email-finder) | Email | `email, company` | `url` | No (New) | `free-web` |
| 507 | [**holehe**](https://pypi.org/project/holehe/) | Email | `username, email` | `url` | Core:Holehe | `free-web` |
| 508 | [**user-scanner**](https://github.com/kaifcodec/user-scanner.git) | Email | `email` | `cli` | osintshifu:user-scanner | `free-oss` |
| 509 | [**MailAccess**](https://github.com/KatrielMoses/MailAccess) | Email | `email, name` | `cli` | Core:MailAccess; osintshifu:MailAccess | `free-oss` |
| 510 | [**Email Verifier**](https://hunter.io/email-verifier) | Email | `email, location` | `url` | No (New) | `free-web` |
| 511 | [**Reverse Whois**](https://osint.sh/reversewhois/) | Email | `email, domain, location, name` | `url` | No (New) | `free-web` |
| 512 | [**Email Dossier**](https://centralops.net/co/emaildossier.aspx) | Email | `email, location` | `url` | No (New) | `free-web` |
| 513 | [**Email Format**](https://www.email-format.com/) | Email | `email, location` | `url` | jivoi/awesome-osint:Email Format | `free-web` |
| 514 | [**Email Header Analyzer**](https://mxtoolbox.com/EmailHeaders.aspx) | Email | `email` | `url` | rawfilejson/awesome-osint-arsenal:EmailHeader-Analyzer | `free-web` |
| 515 | [**E-mail search tool**](https://www.aware-online.com/osint-tools/e-mail-search-tool/) | Email | `email, location` | `url` | No (New) | `free-web` |
| 516 | [**Proofy**](https://proofy.io/) | Email | `email, location` | `url` | No (New) | `free-web` |
| 517 | [**Email Permutator**](http://metricsparrow.com/toolkit/email-permutator/) | Email | `email, location, domain (.onion)` | `url` | jivoi/awesome-osint:Email Permutator | `free-web` |
| 518 | [**Phonebook.cz**](https://phonebook.cz/) | Email | `email, phone, domain, location` | `url` | rawfilejson/awesome-osint-arsenal:Phonebook.cz | `free-web` |
| 519 | [**Email Breach Analysis**](https://www.hotsheet.com/inoitsu/) | Email | `email, location, image, name` | `url` | No (New) | `free-web` |
| 520 | [**Emailrep.io**](https://emailrep.io/) | Email | `email` | `url` | rawfilejson/awesome-osint-arsenal:EmailRep | `free-web` |
| 521 | [**EmailHarvester**](https://pypi.org/project/EmailHarvester/) | Email | `email, domain, location` | `url` | No (New) | `free-web` |
| 522 | [**h8mail**](https://pypi.org/project/h8mail/) | Email | `email` | `url` | Core:h8mail | `free-web` |
| 523 | [**WhatBreach**](https://github.com/Ekultek/WhatBreach) | Email | `email` | `cli` | Core:WhatBreach; osintshifu:WhatBreach | `free-oss` |
| 524 | [**email2phonenumber**](https://github.com/martinvigo/email2phonenumber) | Email | `email, phone, location, other (transport)` | `cli` | rawfilejson/awesome-osint-arsenal:email2phonenumber | `free-oss` |
| 525 | [**buster**](https://github.com/sham00n/buster) | Email | `email` | `cli` | No (New) | `free-oss` |
| 526 | [**Anymailfinder.com**](https://anymailfinder.com/) | Email | `email, domain, location, name` | `url` | No (New) | `free-web` |
| 527 | [**SimpleMail**](https://www.simplemail.dev/) | Email | `email, other (transport)` | `url` | No (New) | `free-web` |
| 528 | [**Protonmail**](https://proton.me/mail) | Email | `email` | `url` | rawfilejson/awesome-osint-arsenal:ProtonMail | `free-web` |
| 529 | [**Tuta**](https://tuta.com/) | Email | `email` | `url` | No (New) | `free-web` |
| 530 | [**Predicta Search**](https://predictasearch.com) | Email | `email, phone` | `url` | rawfilejson/awesome-osint-arsenal:Predicta Search | `free-web` |
| 531 | [**Mailcat**](https://github.com/sharsil/mailcat) | Email | `username, email, location, name` | `cli` | osintshifu:mailcat | `free-oss` |
| 532 | [**Crosslinked**](https://github.com/m8sec/CrossLinked) | Email | `username, email, domain, name` | `cli` | osintshifu:CrossLinked | `free-oss` |
| 533 | [**Skymem**](http://www.skymem.info/) | Email | `email, location` | `url` | No (New) | `free-web` |
| 534 | [**Snov.io**](https://snov.io/) | Email | `email, location` | `url` | rawfilejson/awesome-osint-arsenal:Snov.io | `free-web` |
| 535 | [**Clearout**](https://clearout.io/) | Email | `email` | `url` | No (New) | `free-web` |
| 536 | [**NeverBounce**](https://neverbounce.com/) | Email | `email` | `url` | No (New) | `free-web` |
| 537 | [**MailTester**](https://mailtester.com/) | Email | `email, location` | `url` | jivoi/awesome-osint:MailTester | `free-web` |
| 538 | [**Verify-Email**](https://verify-email.org/) | Email | `email, location` | `url` | jivoi/awesome-osint:Verify Email | `free-web` |
| 539 | [**Google Alerts for Emails**](https://www.google.com/alerts) | Email | `email, domain (.onion)` | `url` | No (New) | `free-web` |
| 540 | [**mosint**](https://github.com/alpkeskin/mosint) | Email | `email, location` | `cli` | rawfilejson/awesome-osint-arsenal:Mosint | `free-oss` |
| 541 | [**Apollo.io**](https://www.apollo.io/) | Email | `email, location, company` | `url` | rawfilejson/awesome-osint-arsenal:Apollo.io | `free-web` |
| 542 | [**Clearbit Connect**](https://clearbit.com/resources/tools/connect) | Email | `email, location` | `manual` | rawfilejson/awesome-osint-arsenal:Clearbit Connect | `free-web` |
| 543 | [**Email Permutator+**](https://www.polished.app/email-permutator/) | Email | `email, location, name` | `url` | jivoi/awesome-osint:Email Permutator | `free-web` |
| 544 | [**RocketReach**](https://rocketreach.co/) | Email | `email, phone, location` | `url` | rawfilejson/awesome-osint-arsenal:RocketReach | `free-web` |
| 545 | [**sherlockeye**](https://www.sherlockeye.io) | Email | `email` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 546 | [**TraceFind**](https://tracefind.info) | Email | `email` | `url` | jivoi/awesome-osint:TraceFind | `free-web` |
| 547 | [**Findemail.io**](https://findemail.io/) | Email | `email, location, company` | `url` | No (New) | `free-web` |
| 548 | [**PhoneInfoga**](https://sundowndev.github.io/phoneinfoga/) | Phone | `phone` | `url` | Core:PhoneInfoga | `free-web` |
| 549 | [**1Lookup**](https://www.1lookup.io/tools/reverse-phone-lookup) | Phone | `email, phone` | `url` | No (New) | `free-web` |
| 550 | [**CallSpy**](https://callspy.profiler.me/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 551 | [**Phonerator**](https://www.martinvigo.com/tools/phonerator/) | Phone | `phone, domain (.onion)` | `url` | No (New) | `free-web` |
| 552 | [**Reverse Phone Lookup**](https://www.idcrawl.com/phone) | Phone | `phone` | `url` | jivoi/awesome-osint:Reverse Phone Lookup | `free-web` |
| 553 | [**Nuwber**](https://nuwber.com/) | Phone | `username, phone, location, document` | `url` | No (New) | `free-web` |
| 554 | [**ignorant**](https://pypi.org/project/ignorant/) | Phone | `username, phone` | `url` | Core:ignorant | `free-web` |
| 555 | [**Validnumber.com**](https://validnumber.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 556 | [**NumLookup**](https://www.numlookup.com/) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:NumLookup | `free-web` |
| 557 | [**Reverse Phone Lookup**](https://www.reversephonecheck.com/) | Phone | `email, phone, location, name` | `url` | jivoi/awesome-osint:Reverse Phone Lookup | `free-web` |
| 558 | [**Phone Number Lookup Tool**](https://shadowcrypt.net/tools/phone) | Phone | `phone` | `url` | No (New) | `free-web` |
| 559 | [**SYNC.me**](https://sync.me/) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:Sync.me | `free-web` |
| 560 | [**OpenCelliD**](https://opencellid.org/) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:OpenCellID | `free-web` |
| 561 | [**Moriarty-Project**](https://github.com/AzizKpln/Moriarty-Project) | Phone | `phone, domain` | `cli` | No (New) | `free-oss` |
| 562 | [**Phone Scoop**](https://www.phonescoop.com/phones/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 563 | [**GSM Arena**](https://www.gsmarena.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 564 | [**Oldphonebook.com**](http://www.oldphonebook.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 565 | [**carrier lookup**](https://www.carrierlookup.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 566 | [**Free Reverse Phone Lookup**](https://spydialer.com/default.aspx) | Phone | `phone` | `url` | No (New) | `free-web` |
| 567 | [**ZLOOKUP**](https://www.zlookup.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 568 | [**WhitePages**](https://www.whitepages.com/) | Phone | `phone, location, name` | `excluded_paid` | jivoi/awesome-osint:White Pages (US) | `paid / commercial` |
| 569 | [**USPhonebook**](https://www.usphonebook.com/) | Phone | `phone` | `url` | jivoi/awesome-osint:USPhoneBook | `free-web` |
| 570 | [**CallerID Test**](https://calleridtest.com/) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:CallerIDTest | `free-web` |
| 571 | [**ThatsThem Phone Lookup**](https://thatsthem.com/reverse-phone-lookup) | Phone | `phone` | `url` | No (New) | `free-web` |
| 572 | [**International Phone Number Validator**](https://phonevalidator.com/) | Phone | `phone, domain (.onion)` | `url` | No (New) | `free-web` |
| 573 | [**TrueCaller Web**](https://www.truecaller.com/) | Phone | `phone, domain` | `url` | rawfilejson/awesome-osint-arsenal:Truecaller | `free-web` |
| 574 | [**Emobiletracker**](https://www.emobiletracker.com/) | Phone | `phone, location` | `url` | jivoi/awesome-osint:EmobileTracker.com | `free-web` |
| 575 | [**Phone Number Geo**](https://www.phonenumber-geo.com/) | Phone | `phone, location` | `url` | No (New) | `free-web` |
| 576 | [**GhostTrack**](https://github.com/HunxByts/GhostTrack) | Phone | `phone, location` | `cli` | HuffmanMainNode/Curated-Modern-OSINT-Tools:HunxByts/GhostTrack | `free-oss` |
| 577 | [**GetContact**](https://www.getcontact.com/) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:GetContact | `free-web` |
| 578 | [**411.com**](https://www.411.com/) | Phone | `phone, location` | `url` | jivoi/awesome-osint:411 (US) | `free-web` |
| 579 | [**Infobel**](https://www.infobel.com/) | Phone | `phone` | `url` | jivoi/awesome-osint:Infobel | `free-web` |
| 580 | [**NumberGuru**](https://www.numberguru.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 581 | [**Reverse Australia**](https://www.reverseaustralia.com/) | Phone | `phone` | `url` | No (New) | `free-web` |
| 582 | [**Canada411**](https://www.canada411.ca/) | Phone | `phone, location` | `url` | jivoi/awesome-osint:Canada411 | `free-web` |
| 583 | [**sherlockeye**](https://www.sherlockeye.io) | Phone | `phone` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 584 | [**TraceFind**](https://tracefind.info) | Phone | `phone` | `url` | jivoi/awesome-osint:TraceFind | `free-web` |
| 585 | [**Who posted what?**](https://whopostedwhat.com/) | Social Media | `username, image, name` | `url` | Bellingcat:Who posted what? | `free-web` |
| 586 | [**SOCMINT**](https://start.me/p/Wp1kpe/socmint) | Social Media | `username, image` | `url` | No (New) | `free-web` |
| 587 | [**SocialMap**](https://vincos.it/world-map-of-social-networks/) | Social Media | `username, location, image` | `url` | No (New) | `free-web` |
| 588 | [**Vimeo search tool**](https://www.aware-online.com/en/osint-tools/vimeo-search-tool/) | Social Media | `username, image, name` | `url` | No (New) | `free-web` |
| 589 | [**Kribrum.io**](https://kribrum.io/) | Social Media | `username, image` | `url` | No (New) | `free-web` |
| 590 | [**Social Search Engine**](https://www.socialsearchengine.org/) | Social Media | `username, ip, image` | `url` | No (New) | `free-web` |
| 591 | [**Instagram, Reddit & Snapchat**](https://one-plus.github.io/Instagram) | Social Media | `username, image, name` | `url` | No (New) | `free-web` |
| 592 | [**Google to search profiles on Dribbble**](https://recruitin.net/dribbble.php) | Social Media | `username, image, document` | `url` | No (New) | `free-web` |
| 593 | [**trape**](https://github.com/jofpin/trape) | Social Media | `username, image, name` | `cli` | HuffmanMainNode/Curated-Modern-OSINT-Tools:jofpin/trape | `free-oss` |
| 594 | [**last30days**](https://github.com/mvanhorn/last30days-skill) | Social Media | `username, image` | `skill_reference` | osintshifu:last30days | `free-oss` |
| 595 | [**sowsearch**](https://www.sowsearch.info/) | Facebook | `username, image` | `url` | No (New) | `free-web` |
| 596 | [**Facebook Photo Search Engine**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:jyvyp2ppxma) | Facebook | `username, image` | `url` | No (New) | `free-web` |
| 597 | [**Facebook Video Downloader**](https://fbdown.github.io/) | Facebook | `username, image` | `url` | No (New) | `free-web` |
| 598 | [**Have I Been Zucked?**](https://haveibeenzuckered.com/) | Facebook | `username, email, phone, image` | `url` | rawfilejson/awesome-osint-arsenal:haveibeenzuckered | `free-web` |
| 599 | [**Find My Facebook ID**](https://commentpicker.com/find-facebook-id.php) | Facebook | `username, image, document` | `url` | jivoi/awesome-osint:Find my Facebook ID | `free-web` |
| 600 | [**Facebook ID Finder**](https://lookup-id.com/) | Facebook | `username, domain, image, document` | `url` | jivoi/awesome-osint:Lookup-ID.com | `free-web` |
| 601 | [**Facebook Live Map**](https://www.facebook.com/livemap) | Facebook | `username, location, image` | `url` | No (New) | `free-web` |
| 602 | [**Facebook Directory**](https://www.facebook.com/directory/people/) | Facebook | `username, image, document` | `url` | No (New) | `free-web` |
| 603 | [**Fedica (formerly Followerwonk)**](https://fedica.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 604 | [**GetXAPI**](https://www.getxapi.com/) | Twitter | `username, wallet, document` | `url` | No (New) | `free-web` |
| 605 | [**xdataapi.io**](https://xdataapi.io/) | Twitter | `username, document` | `url` | No (New) | `free-web` |
| 606 | [**BirdHunt**](https://birdhunt.co/) | Twitter | `username, location` | `url` | No (New) | `free-web` |
| 607 | [**Nitter**](https://github.com/zedeus/nitter/) | Twitter | `username` | `cli` | No (New) | `free-oss` |
| 608 | [**Twitter Search Engine**](https://cse.google.com/cse?cx=5857bab69c8b8e37e) | Twitter | `username` | `url` | No (New) | `free-web` |
| 609 | [**Twitter Photo Search**](https://cse.google.com/cse/publicurl?cx=006290531980334157382:_ltcjq0robu) | Twitter | `username, image` | `url` | No (New) | `free-web` |
| 610 | [**twint**](https://pypi.org/project/twint/) | Twitter | `username, document` | `url` | rawfilejson/awesome-osint-arsenal:Twint | `free-web` |
| 611 | [**Tweet Archive Search**](https://cse.google.com/cse/publicurl?cx=005797772976587943970:kffjgylvzwu) | Twitter | `username, domain` | `url` | No (New) | `free-web` |
| 612 | [**Twitter Advanced Search**](https://twitter.com/search-advanced) | Twitter | `username` | `url` | jivoi/awesome-osint:Twitter Advanced Search | `free-web` |
| 613 | [**Twitter search tool**](https://www.aware-online.com/en/osint-tools/twitter-search-tool/) | Twitter | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 614 | [**Google to search profiles on Twitter**](https://recruitin.net/twitter.php) | Twitter | `username, document` | `url` | No (New) | `free-web` |
| 615 | [**Tweet Binder**](https://www.tweetbinder.com/) | Twitter | `username` | `url` | rawfilejson/awesome-osint-arsenal:TweetBinder | `free-web` |
| 616 | [**Thread Reader**](https://threadreaderapp.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 617 | [**Getdewey.co**](https://getdewey.co/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 618 | [**geosocial footprint**](http://geosocialfootprint.com/) | Twitter | `username, location, image, document` | `url` | No (New) | `free-web` |
| 619 | [**Twitter Analytics**](https://foller.me/) | Twitter | `username, image, name, document` | `url` | rawfilejson/awesome-osint-arsenal:Foller.me | `free-web` |
| 620 | [**getdaytrends**](https://getdaytrends.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 621 | [**Socialbearing**](https://socialbearing.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 622 | [**SocialData API**](https://socialdata.tools/) | Twitter | `username, document` | `url` | No (New) | `free-web` |
| 623 | [**TwitterAPI.io**](https://twitterapi.io/?utm_source=awesome-osint-for-everything&utm_medium=awesome-list&utm_campaign=backlink-2026q2) | Twitter | `username, domain, document` | `url` | No (New) | `free-web` |
| 624 | [**TweetAPI**](https://tweetapi.com/) | Twitter | `username, document` | `url` | No (New) | `free-web` |
| 625 | [**Twitonomy**](https://www.twitonomy.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 626 | [**TweeterID**](https://tweeterid.com/) | Twitter | `username, name` | `url` | No (New) | `free-web` |
| 627 | [**TweetDeck**](https://tweetdeck.twitter.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 628 | [**Xquik**](https://xquik.com/) | Twitter | `username` | `url` | Core:Xquik | `free-web` |
| 629 | [**Nitter Instances**](https://github.com/zedeus/nitter/wiki/Instances) | Twitter | `username` | `cli` | No (New) | `free-oss` |
| 630 | [**FollowerWonk**](https://followerwonk.com/) | Twitter | `username` | `url` | No (New) | `free-web` |
| 631 | [**Filmot**](https://filmot.com/) | YouTube | `image` | `url` | jivoi/awesome-osint:Filmot | `free-web` |
| 632 | [**yt-dlp**](https://pypi.org/project/yt-dlp/) | YouTube | `image` | `url` | osintshifu:yt-dlp | `free-web` |
| 633 | [**Location Search**](https://mattw.io/youtube-geofind/location) | YouTube | `location, image` | `url` | No (New) | `free-web` |
| 634 | [**YouTube Metadata Bulk**](https://mattw.io/youtube-metadata/bulk) | YouTube | `image, document` | `url` | No (New) | `free-web` |
| 635 | [**Hadzy.com**](https://hadzy.com/) | YouTube | `image` | `url` | No (New) | `free-web` |
| 636 | [**AudienceCue**](https://audiencecue.com/en/tools/youtube-comment-downloader) | YouTube | `image` | `url` | jivoi/awesome-osint:AudienceCue | `free-web` |
| 637 | [**Youtube channel ID**](https://commentpicker.com/youtube-channel-id.php) | YouTube | `image` | `url` | No (New) | `free-web` |
| 638 | [**Yout**](https://yout.com/) | YouTube | `image` | `url` | No (New) | `free-web` |
| 639 | [**Youtube, Periscope, Twitch & Dailymotion**](https://one-plus.github.io/Youtube) | YouTube | `image` | `url` | No (New) | `free-web` |
| 640 | [**Unlistedvideos.com**](https://unlistedvideos.com/) | YouTube | `domain, image` | `url` | No (New) | `free-web` |
| 641 | [**Youtube Comments Downloader**](https://youtubecommentsdownloader.com/) | YouTube | `username, domain, ip, image` | `url` | No (New) | `free-web` |
| 642 | [**ActiveTK**](https://www.activetk.jp/tools/yt-not-well-known) | YouTube | `image` | `url` | No (New) | `free-web` |
| 643 | [**youtubetranscript**](https://youtubetranscript.com/) | YouTube | `image` | `url` | No (New) | `free-web` |
| 644 | [**Voqusa**](https://www.voqusa.com/) | YouTube | `username, domain, image, other (transport)` | `manual` | No (New) | `free-web` |
| 645 | [**Vapor**](https://vapor.selva.ee/) | Reddit | `username, name, document` | `url` | No (New) | `free-web` |
| 646 | [**Reveddit.com**](https://www.reveddit.com/) | Reddit | `username, name` | `url` | No (New) | `free-web` |
| 647 | [**redditsfinder**](https://pypi.org/project/redditsfinder/) | Reddit | `username, domain, document` | `url` | No (New) | `free-web` |
| 648 | [**SocialGrep**](https://www.socialgrep.com/search) | Reddit | `username, domain, ip` | `url` | No (New) | `free-web` |
| 649 | [**Reddit_Persona**](https://github.com/n2itn/reddit_persona) | Reddit | `username, name` | `cli` | No (New) | `free-oss` |
| 650 | [**Reddit Downloader**](https://redditdownloader.github.io/) | Reddit | `username, image` | `url` | No (New) | `free-web` |
| 651 | [**Reddit User Analyser**](https://reddit-user-analyser.netlify.app/) | Reddit | `username, name` | `url` | jivoi/awesome-osint:Reddit User Analyser; rawfilejson/awesome-osint-arsenal:Reddit Investigator | `free-web` |
| 652 | [**RedditMetis**](https://redditmetis.com/) | Reddit | `username` | `url` | Bellingcat:RedditMetis | `free-web` |
| 653 | [**Search Reddit Comments by User**](https://www.redditcommentsearch.com/) | Reddit | `username, name` | `url` | jivoi/awesome-osint:Reddit Comment Search | `free-web` |
| 654 | [**Pushshift API Guide**](https://github.com/pushshift/api) | Reddit | `username` | `cli` | No (New) | `free-oss` |
| 655 | [**LinkedIn Search**](https://recruitin.net/) | LinkedIn | `username, document` | `url` | jivoi/awesome-osint:RecruitEm | `free-web` |
| 656 | [**LinkedIn Search Engine**](https://cse.google.com/cse?cx=daaf18e804f81bed0) | LinkedIn | `username` | `url` | No (New) | `free-web` |
| 657 | [**LinkedIn Email Reverse Lookup**](https://osint.support/chrome-extensions/2019/09/03/linkedin-email-reverse-lookup.html) | LinkedIn | `username, email, location, image` | `url` | No (New) | `free-web` |
| 658 | [**Proxycurl**](https://nubela.co/proxycurl/) | LinkedIn | `username, domain, name` | `url` | No (New) | `free-web` |
| 659 | [**OutX LinkedIn Profile Viewer**](https://www.outx.ai/all-tools/linkedin-profile-viewer) | LinkedIn | `username, document` | `url` | No (New) | `free-web` |
| 660 | [**Google Finder**](https://tools.epieos.com/google-account.php) | Google | `email, name` | `url` | No (New) | `free-web` |
| 661 | [**Google Social Search**](https://www.social-searcher.com/google-social-search/) | Google | `username, ip` | `url` | No (New) | `free-web` |
| 662 | [**Google+ & LinkedIn**](https://one-plus.github.io/G+Link) | Google | `username` | `url` | No (New) | `free-web` |
| 663 | [**GHunt**](https://github.com/mxrch/GHunt) | Google | `query / any` | `cli` | Core:GHunt; osintshifu:GHunt | `free-oss` |
| 664 | [**Google+ Photo Custom Search**](https://cse.google.com/cse/publicurl?cx=006205189065513216365:uo99tr1fxjq) | Google | `image` | `url` | No (New) | `free-web` |
| 665 | [**Dorkgpt**](https://www.dorkgpt.com/) | Dork | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:DorkGPT | `free-web` |
| 666 | [**DorkSearch**](https://dorksearch.com/) | Dork | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:DorkSearch | `free-web` |
| 667 | [**Google Dork Cheatsheet**](https://github.com/robyfirnandoyusuf/Google-Dork-Cheatsheet) | Dork | `query / any` | `cli` | No (New) | `free-oss` |
| 668 | [**GitDorker**](https://github.com/obheda12/GitDorker) | Dork | `username` | `cli` | No (New) | `free-oss` |
| 669 | [**Discord Me**](https://discord.me/) | Discord | `username` | `manual` | No (New) | `free-web` |
| 670 | [**Discord History Tracker**](https://dht.chylex.com/) | Discord | `username` | `url` | osintshifu:Discord History Tracker | `free-web` |
| 671 | [**DiscordOSINT**](https://github.com/atoncehussein/DiscordOSINT) | Discord | `username` | `cli` | No (New) | `free-oss` |
| 672 | [**DiscordServers**](https://discordservers.com/) | Discord | `username` | `url` | No (New) | `free-web` |
| 673 | [**DISBOARD**](https://disboard.org/) | Discord | `username` | `url` | rawfilejson/awesome-osint-arsenal:Disboard; rawfilejson/awesome-osint-arsenal:DiscordHistory | `free-web` |
| 674 | [**Discord ID Lookup**](https://discord.id/) | Discord | `username` | `url` | No (New) | `free-web` |
| 675 | [**DiscordLookup**](https://discordlookup.org/) | Discord | `username, wallet` | `manual` | rawfilejson/awesome-osint-arsenal:Discord Lookup | `free-web` |
| 676 | [**Discord Bots**](https://discordbotlist.com/) | Discord | `username` | `manual` | No (New) | `free-web` |
| 677 | [**Discord Bots**](https://top.gg/) | Discord | `username` | `manual` | Astrosp/Awesome-OSINT-List:Discord Bots | `free-web` |
| 678 | [**Discord Bots**](https://discord.bots.gg/) | Discord | `username, company` | `manual` | Astrosp/Awesome-OSINT-List:Discord Bots | `free-web` |
| 679 | [**DiscordGate Tools**](https://discordgate.com/tools) | Discord | `username` | `url` | No (New) | `free-web` |
| 680 | [**TwitchTracker**](https://twitchtracker.com/) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 681 | [**Twitch Payout Search**](https://sizeof.cat/project/twitch-payout-search/) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 682 | [**Search for a Twitch channel**](https://sullygnome.com/channelsearch) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 683 | [**Searchstream.live**](https://searchstream.live/) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 684 | [**Username Availability**](https://cactus.tools/twitch/username) | Twitch | `username, name` | `url` | No (New) | `free-web` |
| 685 | [**Check channel badges**](https://cactus.tools/twitch/badges) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 686 | [**Twitch Following**](https://cactus.tools/twitch/following) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 687 | [**Twitch Tools**](https://twitch-tools.rootonline.de/followerlist_viewer.php) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 688 | [**All Twitch Streamers Search**](https://twitchstats.net/allstreamers) | Twitch | `query / any` | `url` | No (New) | `free-web` |
| 689 | [**Twitchmetrics.net**](https://www.twitchmetrics.net/) | Twitch | `domain` | `url` | No (New) | `free-web` |
| 690 | [**InstaHunt**](https://instahunt.co/) | Instagram | `username, location` | `url` | No (New) | `free-web` |
| 691 | [**Instagram Deep Photo Search Engine**](https://cse.google.com/cse?cx=017261104271573007538:ffk_jpt64gy) | Instagram | `username, image` | `url` | No (New) | `free-web` |
| 692 | [**Find Instagram User ID**](https://codeofaninja.com/tools/find-instagram-user-id/) | Instagram | `username` | `url` | No (New) | `free-web` |
| 693 | [**Instagram User ID**](https://commentpicker.com/instagram-user-id.php) | Instagram | `username, name` | `url` | No (New) | `free-web` |
| 694 | [**instalooter**](https://pypi.org/project/instalooter/) | Instagram | `username, image, document` | `url` | No (New) | `free-web` |
| 695 | [**instaloader**](https://pypi.org/project/instaloader/) | Instagram | `username, image, document` | `url` | Bellingcat:InstaLoader | `free-web` |
| 696 | [**insta-dl**](https://github.com/subzeroid/insta-dl) | Instagram | `username, document` | `cli` | rawfilejson/awesome-osint-arsenal:insta-dl | `free-oss` |
| 697 | [**insto**](https://github.com/subzeroid/insto) | Instagram | `username, ip` | `cli` | osintshifu:insto | `free-oss` |
| 698 | [**osi.ig**](https://github.com/th3unkn0n/osi.ig) | Instagram | `username` | `cli` | No (New) | `free-oss` |
| 699 | [**Osintgram**](https://github.com/Datalux/Osintgram) | Instagram | `username, name` | `cli` | osintshifu:Osintgram | `free-oss` |
| 700 | [**SoIG**](https://github.com/yezz123/SoIG) | Instagram | `username` | `cli` | osintshifu:SoIG | `free-oss` |
| 701 | [**yesitsme**](https://github.com/blackeko/yesitsme) | Instagram | `username, phone, name, document` | `cli` | osintshifu:yesitsme | `free-oss` |
| 702 | [**Toolzu Instagram Search**](https://toolzu.com/search-instagram-profiles) | Instagram | `username, name, document` | `url` | No (New) | `free-web` |
| 703 | [**toutatis**](https://github.com/megadose/toutatis) | Instagram | `username, phone` | `cli` | osintshifu:Toutatis | `free-oss` |
| 704 | [**Instagram Lookup by LurkAPI**](https://lurkapi.com/free-tools/instagram-lookup) | Instagram | `username, ip, document` | `url` | No (New) | `free-web` |
| 705 | [**iFollowTracker**](https://www.ifollowtracker.com/) | Instagram | `username, name` | `url` | No (New) | `free-web` |
| 706 | [**Telegago**](https://cse.google.com/cse?&cx=006368593537057042503:efxu7xprihg#gsc.tab=0) | Telegram | `username` | `url` | rawfilejson/awesome-osint-arsenal:Telegago | `free-web` |
| 707 | [**Telegram Search**](https://cse.google.com/cse?cx=004805129374225513871:p8lhfo0g3hg) | Telegram | `username` | `url` | No (New) | `free-web` |
| 708 | [**Telegram Search. Search for posts**](https://tgstat.com/search) | Telegram | `username` | `url` | No (New) | `free-web` |
| 709 | [**Lyzem Blog**](https://lyzem.com/) | Telegram | `username` | `url` | rawfilejson/awesome-osint-arsenal:Telegram Search (lyzem.com) | `free-web` |
| 710 | [**maltego-telegram**](https://github.com/vognik/maltego-telegram/) | Telegram | `username` | `cli` | osintshifu:Maltego Telegram | `free-oss` |
| 711 | [**Telegram Channels List**](https://tlgrm.eu/channels) | Telegram | `username` | `url` | No (New) | `free-web` |
| 712 | [**TOPTL**](https://toptl.net/) | Telegram | `username` | `manual` | No (New) | `free-web` |
| 713 | [**TG Market**](https://tgmarket.io/) | Telegram | `username` | `url` | No (New) | `free-web` |
| 714 | [**Readergram.com**](https://readergram.com/) | Telegram | `username` | `url` | No (New) | `free-web` |
| 715 | [**Find Telegram Channels/Bots/Groups**](https://xtea.io/ts_en.html) | Telegram | `username` | `manual` | No (New) | `free-web` |
| 716 | [**Telegram Group: Find Telegram Channels, Bots & Groups**](https://www.telegram-group.com/en/) | Telegram | `username` | `manual` | No (New) | `free-web` |
| 717 | [**TelegramDB.org**](https://telegramdb.org/) | Telegram | `username` | `url` | No (New) | `free-web` |
| 718 | [**Global Telegram Database**](https://t.me/s/privatelinks) | Telegram | `username` | `url` | No (New) | `free-web` |
| 719 | [**Snap Map**](https://map.snapchat.com/) | Snapchat | `username, location` | `url` | No (New) | `free-web` |
| 720 | [**SnapScraper**](https://rhematt.github.io/Snap-Scraper/) | Snapchat | `username, location, image` | `url` | No (New) | `free-web` |
| 721 | [**snapmap-archiver**](https://pypi.org/project/snapmap-archiver/) | Snapchat | `username, domain, location` | `url` | No (New) | `free-web` |
| 722 | [**Snapchat Story Viewer by LurkAPI**](https://lurkapi.com/free-tools/snapchat-story-viewer) | Snapchat | `username, image, document` | `url` | No (New) | `free-web` |
| 723 | [**TIKTOK Search Engine**](https://cse.google.com/cse?cx=011444696387487602669:aqf7d9w73om) | TikTok | `username` | `url` | No (New) | `free-web` |
| 724 | [**Hashtags for Likes**](https://hashtagsforlikes.co/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 725 | [**HypeAuditor**](https://hypeauditor.com/) | TikTok | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 726 | [**Influence Grid**](https://www.influencegrid.com/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 727 | [**InstaFollowers**](https://www.instafollowers.co/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 728 | [**Mavekite.com**](https://mavekite.com/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 729 | [**OSINT Combine TikTok Quick Search**](https://osintcombine.com/) | TikTok | `username, document` | `url` | No (New) | `free-web` |
| 730 | [**Savefrom.net**](https://savefrom.net/) | TikTok | `username, image` | `url` | No (New) | `free-web` |
| 731 | [**Snaptik.app**](https://snaptik.app/) | TikTok | `username, image` | `url` | No (New) | `free-web` |
| 732 | [**Socid_extractor**](https://github.com/soxoj/socid-extractor) | TikTok | `username, image, domain (.onion)` | `cli` | Core:Socid-extractor; osintshifu:socid-extractor | `free-oss` |
| 733 | [**Tikbuddy**](https://tikbuddy.com/) | TikTok | `username, document` | `url` | No (New) | `free-web` |
| 734 | [**TikTok API**](https://developers.tiktok.com/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 735 | [**TikTok Creative Center Statistics**](https://www.tiktok.com/business/creativecenter) | TikTok | `username` | `url` | No (New) | `free-web` |
| 736 | [**TikTok Hashtags**](https://www.tiktok.com/hashtag/) | TikTok | `username` | `url` | No (New) | `free-web` |
| 737 | [**TikTok Transcript by LurkAPI**](https://lurkapi.com/free-tools/tiktok-transcript) | TikTok | `username, image, document` | `url` | No (New) | `free-web` |
| 738 | [**Tokvid**](https://tokvid.com/) | TikTok | `username, image` | `url` | No (New) | `free-web` |
| 739 | [**TubeHi**](https://www.tubehi.com/) | TikTok | `username, image` | `url` | No (New) | `free-web` |
| 740 | [**Steam Community :: Search**](https://steamcommunity.com/search/users/) | Steam | `username` | `url` | No (New) | `free-web` |
| 741 | [**Steam ID Finder**](https://steamidfinder.com/lookup/) | Steam | `username, domain` | `url` | No (New) | `free-web` |
| 742 | [**steamdb.info/calculator**](https://steamdb.info/calculator/) | Steam | `username, domain (.onion)` | `url` | No (New) | `free-web` |
| 743 | [**Clubhouse Database**](https://clubhousedb.com/) | Clubhouse | `query / any` | `url` | No (New) | `free-web` |
| 744 | [**Rooms of Clubhouse**](https://roomsofclubhouse.com/) | Clubhouse | `query / any` | `url` | No (New) | `free-web` |
| 745 | [**CheckLeaked WhatsApp**](https://whatsapp.checkleaked.cc) | Messaging Apps & Communication > WhatsApp | `email, phone, other (transport), document` | `manual` | jivoi/awesome-osint:Whatsapp CheckLeaked | `free-web` |
| 746 | [**WACheck**](https://wacheck.online/) | Messaging Apps & Communication > WhatsApp | `phone` | `url` | No (New) | `free-web` |
| 747 | [**WATools**](https://watools.io/) | Messaging Apps & Communication > WhatsApp | `phone` | `url` | No (New) | `free-web` |
| 748 | [**WhatsApp Reverse Phone Lookup**](https://www.reversephonecheck.com/) | Messaging Apps & Communication > WhatsApp | `phone` | `url` | No (New) | `free-web` |
| 749 | [**WhatsApp Link Generator**](https://create.wa.link/) | Messaging Apps & Communication > WhatsApp | `phone, other (transport), domain (.onion)` | `url` | No (New) | `free-web` |
| 750 | [**Signal**](https://signal.org/) | Messaging Apps & Communication > Signal | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Signal | `free-web` |
| 751 | [**Signal Safety Numbers**](https://support.signal.org/hc/en-us/articles/360007060632-What-is-a-safety-number-and-why-do-I-see-that-it-changed-) | Messaging Apps & Communication > Signal | `query / any` | `url` | No (New) | `free-web` |
| 752 | [**WeChat**](https://www.wechat.com/) | Messaging Apps & Communication > WeChat | `username, image` | `url` | No (New) | `free-web` |
| 753 | [**WeChat Search**](https://weixin.sogou.com/) | Messaging Apps & Communication > WeChat | `query / any` | `url` | No (New) | `free-web` |
| 754 | [**Viber**](https://www.viber.com/) | Messaging Apps & Communication > Viber | `ip` | `url` | No (New) | `free-web` |
| 755 | [**Viber Public Chats**](https://www.viber.com/en/public-chats/) | Messaging Apps & Communication > Viber | `query / any` | `url` | No (New) | `free-web` |
| 756 | [**LINE**](https://line.me/) | Messaging Apps & Communication > LINE | `query / any` | `url` | No (New) | `free-web` |
| 757 | [**LINE Official Account Search**](https://line.me/en/search) | Messaging Apps & Communication > LINE | `query / any` | `url` | No (New) | `free-web` |
| 758 | [**KakaoTalk**](https://www.kakaocorp.com/page/service/service/KakaoTalk) | Messaging Apps & Communication > KakaoTalk | `query / any` | `url` | No (New) | `free-web` |
| 759 | [**KakaoTalk Plus Friends**](https://pf.kakao.com/) | Messaging Apps & Communication > KakaoTalk | `query / any` | `url` | No (New) | `free-web` |
| 760 | [**Discord Server Search**](https://discord.me/) | Messaging Apps & Communication > Other Messaging Platforms | `username` | `url` | Astrosp/Awesome-OSINT-List:Discord Me | `free-web` |
| 761 | [**Disboard**](https://disboard.org/) | Messaging Apps & Communication > Other Messaging Platforms | `username` | `url` | rawfilejson/awesome-osint-arsenal:Disboard; rawfilejson/awesome-osint-arsenal:DiscordHistory | `free-web` |
| 762 | [**Slack Workspaces**](https://slackarchive.io/) | Messaging Apps & Communication > Other Messaging Platforms | `domain` | `url` | No (New) | `free-web` |
| 763 | [**Element (Matrix)**](https://element.io/) | Messaging Apps & Communication > Other Messaging Platforms | `query / any` | `url` | Astrosp/Awesome-OSINT-List:Element | `free-web` |
| 764 | [**Bot Sentinel Dashboard ‹ Bot Sentinel**](https://botsentinel.com/) | Bot | `username` | `manual` | No (New) | `free-web` |
| 765 | [**Botometer by OSoMe**](https://botometer.osome.iu.edu/) | Bot | `username` | `manual` | No (New) | `free-web` |
| 766 | [**FollowerAudit**](https://www.followeraudit.com/) | Bot | `username` | `url` | No (New) | `free-web` |
| 767 | [**Twitter Bot Checker**](https://circleboom.com/twitter-management-tool/twitter-circle-tool/twitter-bot-checker) | Bot | `username` | `manual` | No (New) | `free-web` |
| 768 | [**Sci-Bot**](https://sci-bot.ru/) | Bot | `query / any` | `manual` | No (New) | `free-web` |
| 769 | [**SEO Resources Search Engine**](https://cse.google.com/cse/publicurl?cx=005797772976587943970:i7q6z1kjm1w) | Analytics | `query / any` | `url` | No (New) | `free-web` |
| 770 | [**Social Trends**](https://www.social-searcher.com/social-trends/) | Analytics | `username, image` | `url` | No (New) | `free-web` |
| 771 | [**Semrush**](https://www.semrush.com/) | Analytics | `username, image, domain (.onion)` | `url` | jivoi/awesome-osint:SEMrush | `free-web` |
| 772 | [**Network Tool**](https://osome.iu.edu/tools/networks/#/) | Analytics | `username, domain, ip` | `url` | No (New) | `free-web` |
| 773 | [**Trends Tool**](https://osome.iu.edu/tools/trends/#/) | Analytics | `domain` | `url` | No (New) | `free-web` |
| 774 | [**The OSINT Newsletter (Jake Creps)**](https://osintnewsletter.com/) | Blog | `query / any` | `url` | No (New) | `free-web` |
| 775 | [**Blogs Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:8c1g6f0frp8#gsc.tab=0) | Blog | `query / any` | `url` | No (New) | `free-web` |
| 776 | [**WordPress Content Snatcher**](https://cse.google.com/cse/publicurl?cx=011081986282915606282:w8bndhohpi0) | Blog | `query / any` | `url` | No (New) | `free-web` |
| 777 | [**WordPress Custom Search**](https://cse.google.com/cse?cx=011081986282915606282:w8bndhohpi0) | Blog | `query / any` | `url` | No (New) | `free-web` |
| 778 | [**OSINT Blogs Search Engine**](https://cse.google.com/cse?cx=fd4729049350a76d0) | Blog | `query / any` | `url` | No (New) | `free-web` |
| 779 | [**News Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:fvmtax6anhd) | News | `query / any` | `url` | No (New) | `free-web` |
| 780 | [**Mailing List Archives Search Engine**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:sipriovnbxq) | News | `domain` | `url` | No (New) | `free-web` |
| 781 | [**Google News**](https://news.google.com/) | News | `query / any` | `url` | IntelTechniques:Google News | `free-web` |
| 782 | [**News Search**](https://upstract.com/search) | News | `query / any` | `url` | No (New) | `free-web` |
| 783 | [**Welcome to Dealstrap!**](http://correctsearch.com/) | News | `query / any` | `url` | No (New) | `free-web` |
| 784 | [**Beautiful News**](https://informationisbeautiful.net/beautifulnews/) | News | `query / any` | `url` | No (New) | `free-web` |
| 785 | [**GoodGopher.com**](https://goodgopher.com/) | News | `company` | `url` | No (New) | `free-web` |
| 786 | [**Newsnow**](https://www.newsnow.co.uk/) | News | `query / any` | `url` | jivoi/awesome-osint:News Now | `free-web` |
| 787 | [**Newspapers.com**](https://www.newspapers.com/) | News | `username, domain, ip, name` | `url` | jivoi/awesome-osint:Newspapers.com | `free-web` |
| 788 | [**Talkwalker**](https://www.talkwalker.com/alerts) | News | `username, domain` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Talkwalker | `paid / commercial` |
| 789 | [**Google Alerts**](https://www.google.com/alerts) | News | `email, domain, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Google Alerts; Astrosp/Awesome-OSINT-List:Google Alerts for Emails | `free-web` |
| 790 | [**Hoaxy: How claims spread online**](https://hoaxy.osome.iu.edu/) | News | `username` | `url` | No (New) | `free-web` |
| 791 | [**Snopes**](https://www.snopes.com/?s=) | News | `query / any` | `url` | jivoi/awesome-osint:Snopes | `free-web` |
| 792 | [**ReviewMeta**](https://reviewmeta.com/) | News | `query / any` | `url` | No (New) | `free-web` |
| 793 | [**Verification Handbook**](https://datajournalism.com/read/handbook/verification-1) | News | `query / any` | `url` | jivoi/awesome-osint:Verification Handbook | `free-web` |
| 794 | [**Truth or Fiction**](https://www.truthorfiction.com/) | News | `query / any` | `url` | No (New) | `free-web` |
| 795 | [**Debunking False Stories Archives**](https://www.factcheck.org/fake-news/) | News | `username, domain, ip, image` | `url` | No (New) | `free-web` |
| 796 | [**Fact-Checking**](https://reporterslab.org/fact-checking/) | News | `ip, image` | `url` | No (New) | `free-web` |
| 797 | [**Situation**](https://situation.dividendsolo.com/) | News | `location` | `url` | No (New) | `free-web` |
| 798 | [**Google Advanced Search**](https://www.google.com/advanced_search) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 799 | [**Bing**](https://www.bing.com/) | Search Engines | `query / any` | `url` | IntelTechniques:Bing | `free-web` |
| 800 | [**Yandex**](https://yandex.com/) | Search Engines | `query / any` | `url` | IntelTechniques:Yandex; jivoi/awesome-osint:Yandex (Russia) | `free-web` |
| 801 | [**MetaGer: Privacy Protected Search**](https://metager.org/) | Search Engines | `domain` | `url` | No (New) | `free-web` |
| 802 | [**Duck Duck Go**](https://duckduckgo.com/) | Search Engines | `query / any` | `url` | IntelTechniques:DuckDuckGo; jivoi/awesome-osint:Duck Duck Go Search Engine | `free-web` |
| 803 | [**carrot2**](https://search.carrot2.org/#/search/web) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:Carrot2 | `free-web` |
| 804 | [**Qwant**](https://www.qwant.com/) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:Qwant | `free-web` |
| 805 | [**Startpage**](https://startpage.com/) | Search Engines | `name` | `url` | IntelTechniques:StartPage | `free-web` |
| 806 | [**Mailing List Search**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:sipriovnbxq) | Search Engines | `query / any` | `url` | Astrosp/Awesome-OSINT-List:Mailing List Archives Search Engine | `free-web` |
| 807 | [**swisscows**](https://swisscows.com/) | Search Engines | `document` | `url` | jivoi/awesome-osint:Swisscows | `free-web` |
| 808 | [**Crossref**](https://search.crossref.org/) | Search Engines | `document` | `url` | No (New) | `free-web` |
| 809 | [**Brave**](https://search.brave.com/) | Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Brave Search | `free-web` |
| 810 | [**Mojeek**](https://www.mojeek.com/) | Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Mojeek | `free-web` |
| 811 | [**Yahoo Search**](https://search.yahoo.com/) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:Yahoo! Search | `free-web` |
| 812 | [**Baidu**](https://www.baidu.com/) | Search Engines | `query / any` | `url` | IntelTechniques:Baidu; jivoi/awesome-osint:Baidu (China) | `free-web` |
| 813 | [**Ecosia**](https://www.ecosia.org/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 814 | [**Dogpile**](https://www.dogpile.com/) | Search Engines | `domain, image` | `url` | No (New) | `free-web` |
| 815 | [**Zoo Search**](https://www.metacrawler.com/) | Search Engines | `domain` | `url` | No (New) | `free-web` |
| 816 | [**App Store and iTunes search engine**](https://fnd.io/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 817 | [**Ask**](https://www.search.ask.com/) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:Ask | `free-web` |
| 818 | [**ZorexEye**](http://zorexeye.com/) | Search Engines | `document` | `url` | No (New) | `free-web` |
| 819 | [**keys.openpgp.org**](https://keys.openpgp.org/) | Search Engines | `email` | `url` | No (New) | `free-web` |
| 820 | [**MIT PGP Key Server**](https://pgp.mit.edu/) | Search Engines | `email` | `url` | No (New) | `free-web` |
| 821 | [**Debate.cards**](http://debate.cards/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 822 | [**Argumentsearch.com**](http://argumentsearch.com/) | Search Engines | `ip, document` | `url` | No (New) | `free-web` |
| 823 | [**Meganzsearch.com**](https://www.meganzsearch.com/) | Search Engines | `document` | `url` | No (New) | `free-web` |
| 824 | [**Engine.presearch.org**](https://engine.presearch.org/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 825 | [**Blockscan.com**](https://blockscan.com/) | Search Engines | `domain` | `url` | No (New) | `free-web` |
| 826 | [**Publc.com**](https://publc.com/) | Search Engines | `domain, name` | `url` | No (New) | `free-web` |
| 827 | [**MAC Address Lookup**](https://maclookup.app/) | Search Engines | `location, name` | `url` | No (New) | `free-web` |
| 828 | [**sploitus**](https://sploitus.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 829 | [**Vulmon**](https://vulmon.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 830 | [**Vulnerability & Exploit Database**](https://www.rapid7.com/db/) | Search Engines | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 831 | [**Google Hacking Database**](https://www.exploit-db.com/google-hacking-database) | Search Engines | `domain, ip` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:Google Hacking Database (GHDB) | `out-of-scope (offensive/exploitation)` |
| 832 | [**Vulert-DB**](https://vulert.com/vuln-db) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 833 | [**Google & Bing**](https://one-plus.github.io/GoogleBing) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 834 | [**Boardreader - Forum Search**](https://boardreader.com/) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:Boardreader | `free-web` |
| 835 | [**Libgen.rs**](http://libgen.rs/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 836 | [**SearchTempest**](https://www.searchtempest.com/) | Search Engines | `username, image` | `url` | No (New) | `free-web` |
| 837 | [**2lingual**](https://2lingual.com/) | Search Engines | `query / any` | `url` | jivoi/awesome-osint:2lingual Search | `free-web` |
| 838 | [**Milled**](https://milled.com/search) | Search Engines | `email` | `url` | No (New) | `free-web` |
| 839 | [**btdig**](https://btdig.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 840 | [**Osint Open Source Projects**](https://awesomeopensource.com/projects/osint) | Search Engines | `query / any` | `url` | Astrosp/Awesome-OSINT-List:The Top 132 Osint Open Source Projects | `free-web` |
| 841 | [**Arabo.com**](http://arabo.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 842 | [**Million Short**](https://millionshort.com/) | Search Engines | `domain` | `url` | jivoi/awesome-osint:Million Short | `free-web` |
| 843 | [**BeVigil**](https://bevigil.com/) | Search Engines | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:BeVigil | `free-web` |
| 844 | [**WordPress.com**](https://en.search.wordpress.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 845 | [**Octosearch.dootech.com**](https://octosearch.dootech.com/) | Search Engines | `username, name` | `url` | No (New) | `free-web` |
| 846 | [**Search craigslist**](http://searchcraigslist.org/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 847 | [**Public AWS S3 & Azure Search**](https://buckets.grayhatwarfare.com/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 848 | [**Public Buckets**](https://osint.sh/buckets/) | Search Engines | `query / any` | `url` | No (New) | `free-web` |
| 849 | [**Search Atlas**](https://searchatlas.org/) | Search Engines | `location` | `url` | No (New) | `free-web` |
| 850 | [**Hackxy**](https://hackxy.io/) | Search Engines | `ip` | `url` | No (New) | `free-web` |
| 851 | [**sherlockeye**](https://www.sherlockeye.io) | Search Engines | `name, company` | `url` | rawfilejson/awesome-osint-arsenal:SherlockEye | `free-web` |
| 852 | [**Homepage Search Engine**](https://cse.google.com/cse?cx=005797772976587943970:3tu7im1-rdg#gsc.tab=0) | Google CSE | `domain` | `url` | No (New) | `free-web` |
| 853 | [**Amazon Cloud Search Engine**](https://cse.google.com/cse?cx=005797772976587943970:g-6ohngosio#gsc.tab=0) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 854 | [**Google CSE instances Search Engine**](https://cse.google.com/cse?cx=009462381166450434430:vggeu3dhhgg#gsc.tab=0) | Google CSE | `domain` | `url` | No (New) | `free-web` |
| 855 | [**Robots.txt Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:zu7epjqvunu) | Google CSE | `document` | `manual` | No (New) | `free-web` |
| 856 | [**Short URL Search Engine**](https://cse.google.com/cse?cx=017261104271573007538:magh-vr6t6g#gsc.tab=0) | Google CSE | `domain, other (transport)` | `url` | No (New) | `free-web` |
| 857 | [**Wikispaces Search Engine**](https://cse.google.com/cse/publicurl?cx=005797772976587943970:afbre9pr2ly) | Google CSE | `domain` | `url` | No (New) | `free-web` |
| 858 | [**Dog Bites Search Engine**](https://cse.google.com/cse?cx=partner-pub-8216357153102971:3267723418) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 859 | [**Google Domain Hacker**](https://cse.google.com/cse/publicurl?cx=005797772976587943970:ca2hiy6hmri) | Google CSE | `domain` | `url` | No (New) | `free-web` |
| 860 | [**Google Drive Folder Search Engine**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:nwzqlcysx_w) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 861 | [**Chrome Extension Archive Search Engine**](https://cse.google.com/cse/publicurl?cx=000501358716561852263:h-5uyshsclq) | Google CSE | `domain` | `manual` | No (New) | `free-web` |
| 862 | [**Github with Awesome-List Search Engine**](https://cse.google.com/cse/publicurl?cx=017261104271573007538:fqn_jyftcdq) | Google CSE | `username` | `url` | No (New) | `free-web` |
| 863 | [**Better Chrome Web Store Search Engine**](https://cse.google.com/cse/publicurl?cx=006205189065513216365:pn3lumi80ne) | Google CSE | `domain` | `manual` | No (New) | `free-web` |
| 864 | [**App Store Custom Search Engine**](https://cse.google.com/cse/publicurl?cx=006205189065513216365:aqogom-kfne) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 865 | [**Google Hack Attack**](https://cse.google.com/cse/publicurl?cx=017648920863780530960:lddgpbzqgoi) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 866 | [**Search by FileType**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:mu-oio3a980) | Google CSE | `domain, document` | `manual` | No (New) | `free-web` |
| 867 | [**Search Engine Finder**](https://cse.google.com/cse?cx=016621447308871563343:nyvaorurd5l) | Google CSE | `query / any` | `url` | No (New) | `free-web` |
| 868 | [**Mindmap Search Engine**](http://cse.google.com/cse?cx=013991603413798772546:gj6rx9spox8#gsc.tab=0) | Google CSE | `location` | `url` | No (New) | `free-web` |
| 869 | [**Image verification assisant**](https://mever.gr/forensics/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 870 | [**Google Images**](https://images.google.com/) | Images and Audio > Image | `image` | `url` | rawfilejson/awesome-osint-arsenal:Google Reverse Image | `free-web` |
| 871 | [**Yandex Images**](https://yandex.com/images/) | Images and Audio > Image | `image` | `url` | rawfilejson/awesome-osint-arsenal:Yandex Images | `free-web` |
| 872 | [**Bing Images**](https://www.bing.com/images) | Images and Audio > Image | `image` | `url` | jivoi/awesome-osint:Bing Images | `free-web` |
| 873 | [**See it, search it**](https://www.bing.com/visualsearch) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 874 | [**Images Search Engine**](https://cse.google.com/cse?cx=281566d4e61dcc05d) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 875 | [**miniPaint**](https://viliusle.github.io/miniPaint/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 876 | [**PimEyes**](https://pimeyes.com/en/) | Images and Audio > Image | `image` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:PimEyes | `paid / commercial` |
| 877 | [**TinEye**](https://tineye.com/) | Images and Audio > Image | `image` | `url` | Core:TinEye | `free-web` |
| 878 | [**Findclone**](https://findclone.ru/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 879 | [**Image Raider**](https://infringement.report/api/raider-reverse-image-search/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 880 | [**same.energy**](https://same.energy/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 881 | [**Baidu**](https://image.baidu.com/) | Images and Audio > Image | `image` | `url` | IntelTechniques:Baidu; jivoi/awesome-osint:Baidu Images | `free-web` |
| 882 | [**Yahoo Image Search**](https://images.search.yahoo.com/images) | Images and Audio > Image | `image` | `url` | jivoi/awesome-osint:Yahoo Image Search | `free-web` |
| 883 | [**Photo Album Finder**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:bldnx392j6u) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 884 | [**MyHeritage Photo Enhancer**](https://www.myheritage.com/photo-enhancer) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 885 | [**SVG Editor**](https://svg-edit.github.io/svgedit/) | Images and Audio > Image | `domain, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 886 | [**Neural network image super-resolution and enhancement**](https://letsenhance.io/) | Images and Audio > Image | `domain, ip, image` | `url` | No (New) | `free-web` |
| 887 | [**Pixsy**](https://www.pixsy.com/) | Images and Audio > Image | `image` | `url` | jivoi/awesome-osint:Pixsy | `free-web` |
| 888 | [**FotoForensics**](https://fotoforensics.com/) | Images and Audio > Image | `image, document` | `url` | Core:FotoForensics | `free-web` |
| 889 | [**image identify**](https://www.imageidentify.com/) | Images and Audio > Image | `image` | `url` | jivoi/awesome-osint:Image Identification Project | `free-web` |
| 890 | [**EXIF Data Viewer**](http://exifdata.com/) | Images and Audio > Image | `ip, image, document` | `url` | No (New) | `free-web` |
| 891 | [**Background Removal Tool**](https://photoscissors.com/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 892 | [**Museo**](https://museo.app/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 893 | [**Diff Checker**](https://diffchecker.dev/image/) | Images and Audio > Image | `image` | `url` | jivoi/awesome-osint:DiffChecker | `free-web` |
| 894 | [**Forensically**](https://29a.ch/photo-forensics/#forensic-magnifier) | Images and Audio > Image | `image, document` | `url` | Bellingcat:Forensically | `free-web` |
| 895 | [**Pictriev**](http://pictriev.com/) | Images and Audio > Image | `domain, image` | `url` | jivoi/awesome-osint:PicTriev | `free-web` |
| 896 | [**WhatTheFont**](https://www.myfonts.com/WhatTheFont/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 897 | [**Sogou**](https://pic.sogou.com/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 898 | [**Pic2Map**](https://www.pic2map.com/) | Images and Audio > Image | `location, image` | `url` | jivoi/awesome-osint:Pic2Map | `free-web` |
| 899 | [**4n6img**](https://4n6img.com/) | Images and Audio > Image | `image, document` | `url` | No (New) | `free-web` |
| 900 | [**PicDetective**](https://picdetective.com/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 901 | [**SurfFace**](https://surfface.com) | Images and Audio > Image | `domain, image` | `url` | jivoi/awesome-osint:Surfface | `free-web` |
| 902 | [**FaceSeek**](https://faceseek.online) | Images and Audio > Image | `image` | `url` | rawfilejson/awesome-osint-arsenal:FaceSeek | `free-web` |
| 903 | [**FaceOnLive**](https://faceonlive.com) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 904 | [**Lenso.ai**](https://lenso.ai) | Images and Audio > Image | `image` | `url` | rawfilejson/awesome-osint-arsenal:Lenso.ai | `free-web` |
| 905 | [**Pixnoy**](https://www.pixnoy.com/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 906 | [**MotionElements**](https://www.motionelements.com/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 907 | [**Pixabay**](https://pixabay.com/images/search/) | Images and Audio > Image | `image` | `url` | No (New) | `free-web` |
| 908 | [**picarta.ai**](https://www.picarta.ai/) | Images and Audio > Image | `image` | `url` | rawfilejson/awesome-osint-arsenal:Picarta.ai | `free-web` |
| 909 | [**Oceanir**](https://oceanir.ai/) | Images and Audio > Image | `location, image, document` | `manual` | No (New) | `freemium / free-tier` |
| 910 | [**Free Music Search**](http://musgle.com/) | Images and Audio > Music | `image, name` | `manual` | No (New) | `free-web` |
| 911 | [**Search for Music Using Your Voice**](https://www.midomi.com/) | Images and Audio > Music | `image` | `url` | No (New) | `free-web` |
| 912 | [**Listen Notes**](https://www.listennotes.com/) | Images and Audio > Music | `image` | `url` | No (New) | `free-web` |
| 913 | [**Discover Podcasts Here!**](https://podsearch.com/) | Images and Audio > Music | `image` | `url` | No (New) | `free-web` |
| 914 | [**SongFromLink**](https://songfromlink.com/) | Images and Audio > Music | `username, image` | `url` | No (New) | `free-web` |
| 915 | [**Face Detection and Comparison**](https://6mzld2.csb.app/) | Images and Audio > Music | `image` | `url` | No (New) | `free-web` |
| 916 | [**InVID/WeVerify**](https://www.invid-project.eu/tools-and-services/invid-verification-plugin/) | Video OSINT & Verification | `image` | `url` | rawfilejson/awesome-osint-arsenal:InVID/WeVerify | `free-web` |
| 917 | [**YouTube DataViewer**](https://citizenevidence.amnestyusa.org/) | Video OSINT & Verification | `image, document` | `url` | No (New) | `free-web` |
| 918 | [**TubeArchivist**](https://www.tubearchivist.com/) | Video OSINT & Verification | `domain, image` | `url` | No (New) | `free-web` |
| 919 | [**YouTube Comment Finder**](https://ytcomment.kmcat.uk/) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 920 | [**YouTube Geo Search Tool**](https://youtube.github.io/geo-search-tool/search.html) | Video OSINT & Verification | `location, image` | `url` | No (New) | `free-web` |
| 921 | [**Frame by Frame Video Analysis**](https://www.watchframebyframe.com/) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 922 | [**YouTube Thumbnail Grabber**](https://www.youtube-thumbnail.com/) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 923 | [**Vimeo**](https://vimeo.com/) | Video OSINT & Verification | `image` | `url` | jivoi/awesome-osint:Vimeo | `free-web` |
| 924 | [**Dailymotion**](https://www.dailymotion.com/) | Video OSINT & Verification | `image` | `url` | jivoi/awesome-osint:DailyMotion | `free-web` |
| 925 | [**Bilibili**](https://www.bilibili.com/) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 926 | [**Deepfake Detection**](https://deepware.ai/) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 927 | [**Sealed Rose**](https://sealedrose.com/verify-video) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 928 | [**Sensity**](https://sensity.ai/) | Video OSINT & Verification | `ip, image` | `url` | No (New) | `free-web` |
| 929 | [**Video Verification Tools**](https://toolbox.google.com/factcheck/explorer) | Video OSINT & Verification | `image` | `url` | No (New) | `free-web` |
| 930 | [**ExifTool**](https://exiftool.org/) | Metadata & File Analysis | `image, document` | `url` | Core:ExifTool | `free-web` |
| 931 | [**Metadata2Go**](https://www.metadata2go.com/) | Metadata & File Analysis | `domain (.onion), document` | `url` | rawfilejson/awesome-osint-arsenal:Metadata2Go | `free-web` |
| 932 | [**MetadataRemover.ai**](https://metadataremover.ai/) | Metadata & File Analysis | `ip, image, document` | `url` | No (New) | `free-web` |
| 933 | [**Narqo**](https://narqo.com/tools/photo-metadata) | Metadata & File Analysis | `ip, image, document` | `url` | No (New) | `free-web` |
| 934 | [**WhatsInMyFile**](https://whatsinmyfile.com/) | Metadata & File Analysis | `image, document` | `url` | jivoi/awesome-osint:WhatsInMyFile | `free-web` |
| 935 | [**Get-Metadata**](https://www.get-metadata.com/) | Metadata & File Analysis | `image, document` | `url` | rawfilejson/awesome-osint-arsenal:Get-Metadata.com | `free-web` |
| 936 | [**FOCA**](https://github.com/ElevenPaths/FOCA) | Metadata & File Analysis | `document` | `cli` | rawfilejson/awesome-osint-arsenal:FOCA | `free-oss` |
| 937 | [**Metagoofil**](https://github.com/laramies/metagoofil) | Metadata & File Analysis | `document` | `cli` | Core:Metagoofil | `free-oss` |
| 938 | [**Mat2**](https://0xacab.org/jvoisin/mat2) | Metadata & File Analysis | `document` | `url` | No (New) | `free-web` |
| 939 | [**MetaClean**](https://github.com/Moresyl/metaclean) | Metadata & File Analysis | `image, other (transport), document` | `cli` | jivoi/awesome-osint:MetaClean | `free-oss` |
| 940 | [**PDF Parser**](https://blog.didierstevens.com/programs/pdf-tools/) | Metadata & File Analysis | `document` | `url` | No (New) | `free-web` |
| 941 | [**Binwalk**](https://github.com/ReFirmLabs/binwalk) | Metadata & File Analysis | `document` | `cli` | rawfilejson/awesome-osint-arsenal:Binwalk | `free-oss` |
| 942 | [**TrID**](https://mark0.net/soft-trid-e.html) | Metadata & File Analysis | `document` | `url` | No (New) | `free-web` |
| 943 | [**File Signature Database**](https://www.filesignatures.net/) | Metadata & File Analysis | `document` | `url` | No (New) | `free-web` |
| 944 | [**Filesec.io**](https://filesec.io/) | Metadata & File Analysis | `ip, document` | `manual` | rawfilejson/awesome-osint-arsenal:Filesec.io | `free-web` |
| 945 | [**Flightera**](https://www.flightera.net/) | Flight Tracker | `domain, other (transport)` | `url` | No (New) | `free-web` |
| 946 | [**FlightAirMap**](https://www.flightairmap.com/) | Flight Tracker | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 947 | [**ADS-B Exchange**](https://globe.adsbexchange.com/) | Flight Tracker | `other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:ADS-B Exchange | `free-web` |
| 948 | [**Icarus.flights**](https://icarus.flights/) | Flight Tracker | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 949 | [**FlightAware**](https://flightaware.com/) | Flight Tracker | `other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:FlightAware | `free-web` |
| 950 | [**Flightradar24**](https://www.flightradar24.com/) | Flight Tracker | `location, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:FlightRadar24 | `free-web` |
| 951 | [**Live Air Traffic Control**](https://www.liveatc.net/) | Flight Tracker | `other (transport)` | `url` | No (New) | `free-web` |
| 952 | [**Planespotters.net**](https://www.planespotters.net/) | Flight Tracker | `image, other (transport)` | `url` | No (New) | `free-web` |
| 953 | [**Skyscanner**](https://www.skyscanner.com/) | Flight Tracker | `other (transport)` | `url` | No (New) | `free-web` |
| 954 | [**RadarBox**](https://www.radarbox.com/) | Flight Tracker | `location, company, other (transport)` | `url` | No (New) | `free-web` |
| 955 | [**EUROCONTROL ATC Database**](https://learningzone.eurocontrol.int/ilp/customs/ATCPFDB/default.aspx) | Flight Tracker | `other (transport), document` | `url` | No (New) | `free-web` |
| 956 | [**Airloom**](https://objectiveunclear.com/airloom) | Flight Tracker | `other (transport)` | `url` | No (New) | `free-web` |
| 957 | [**SOAR Atlas**](https://soaratlas.com/) | Flight Tracker | `other (transport)` | `url` | No (New) | `free-web` |
| 958 | [**AIR Online India**](https://www.aironline.in/) | Flight Tracker | `other (transport)` | `url` | No (New) | `free-web` |
| 959 | [**Velocity**](https://github.com/AndrewCTF/velocity) | Flight Tracker | `ip, other (transport)` | `cli` | No (New) | `free-oss` |
| 960 | [**WhatFliesWhere**](https://whatflieswhere.com/airports) | Flight Tracker | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 961 | [**ArcNautical**](https://arcnautical.com/check) | Maritime | `company, other (transport)` | `url` | No (New) | `free-web` |
| 962 | [**HullCipher**](https://hullcipher.com) | Maritime | `ip, location, name, company` | `url` | No (New) | `free-web` |
| 963 | [**Marine Traffic**](https://www.marinetraffic.com/) | Maritime | `location, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:MarineTraffic | `free-web` |
| 964 | [**VesselFinder**](https://www.vesselfinder.com/) | Maritime | `ip, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:VesselFinder | `free-web` |
| 965 | [**OSINT on the Ocean**](https://wondersmithrae.medium.com/osint-on-the-ocean-maritime-intelligence-gathering-techniques-2ee39e554fe1) | Maritime | `other (transport)` | `url` | No (New) | `free-web` |
| 966 | [**Open Directory Finder**](https://odfinder.github.io/) | Open Directory | `domain, image, document` | `url` | No (New) | `free-web` |
| 967 | [**Opendirsearch.abifog.com**](https://opendirsearch.abifog.com/) | Open Directory | `query / any` | `url` | No (New) | `free-web` |
| 968 | [**Archive-it.org**](https://archive-it.org/) | Open Directory | `domain, name` | `url` | No (New) | `free-web` |
| 969 | [**Odcrawler.xyz**](https://odcrawler.xyz/) | Open Directory | `domain, document` | `url` | jivoi/awesome-osint:ODCrawler | `free-web` |
| 970 | [**Google Docs CSE**](https://cse.google.com/cse/publicurl?cx=013991603413798772546:rse-4irjrn8#gsc.tab=0) | Open Directory | `document` | `url` | No (New) | `free-web` |
| 971 | [**Documents Search Engine**](https://cse.google.com/cse?cx=e6756edc507bcfa91) | Open Directory | `document` | `url` | No (New) | `free-web` |
| 972 | [**Cybersec Documents Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:ekjmizm8vus#gsc.tab=0) | Open Directory | `company, document` | `url` | No (New) | `free-web` |
| 973 | [**GoogleDrive Search Engine**](https://cse.google.com/cse?cx=c64ba311eb8c31896) | Open Directory | `query / any` | `url` | No (New) | `free-web` |
| 974 | [**SlideShare Search Engine**](https://cse.google.com/cse?cx=465eeeb114c7f523f) | Open Directory | `document` | `url` | No (New) | `free-web` |
| 975 | [**Document Search**](https://one-plus.github.io/DocumentSearch) | Open Directory | `name, company, document` | `url` | No (New) | `free-web` |
| 976 | [**Pdfsearch.io**](https://www.pdfsearch.io/) | Open Directory | `document` | `url` | No (New) | `free-web` |
| 977 | [**awesome-public-datasets**](https://github.com/awesomedata/awesome-public-datasets) | Open Directory | `query / any` | `cli` | No (New) | `free-oss` |
| 978 | [**Drivesearch.kwebpia.net**](http://drivesearch.kwebpia.net/) | Open Directory | `domain, ip, image, document` | `url` | No (New) | `free-web` |
| 979 | [**Filepursuit.com**](https://filepursuit.com/) | Open Directory | `domain, image, document` | `url` | No (New) | `free-web` |
| 980 | [**LENDX**](http://lendx.org/) | Open Directory | `domain, image, name, document` | `url` | No (New) | `free-web` |
| 981 | [**Direct Download Almost Anything**](https://ewasion.github.io/opendirectory-finder/) | Open Directory | `query / any` | `url` | No (New) | `free-web` |
| 982 | [**Datasetsearch.research.google.com**](https://datasetsearch.research.google.com/) | Dataset | `domain` | `url` | No (New) | `free-web` |
| 983 | [**Data.gov**](https://www.data.gov/) | Dataset | `domain` | `url` | No (New) | `free-web` |
| 984 | [**data.world**](https://data.world/) | Dataset | `query / any` | `url` | No (New) | `free-web` |
| 985 | [**BigQuery public datasets**](https://cloud.google.com/bigquery/public-data/) | Dataset | `query / any` | `url` | No (New) | `free-web` |
| 986 | [**DSC Data Science Search Engine**](https://www.datasciencecentral.com/page/search) | Dataset | `username, ip` | `url` | No (New) | `free-web` |
| 987 | [**Datasetlist.com**](https://www.datasetlist.com/) | Dataset | `domain` | `url` | No (New) | `free-web` |
| 988 | [**Opensanctions.org**](https://opensanctions.org/) | Dataset | `company` | `url` | No (New) | `free-web` |
| 989 | [**Kaggle**](https://www.kaggle.com/search?q=) | Dataset | `query / any` | `url` | No (New) | `free-web` |
| 990 | [**Nextstrain**](https://nextstrain.org/) | Dataset | `query / any` | `url` | No (New) | `free-web` |
| 991 | [**Pastes Search Engine**](https://cse.google.com/cse?cx=661713d0371832a02) | Source Codes | `email` | `url` | No (New) | `free-web` |
| 992 | [**Pastes Search Engine 2**](https://cse.google.com/cse?cx=006896442834264595052:fawrl1rug9e) | Source Codes | `email` | `url` | No (New) | `free-web` |
| 993 | [**GitHub Search Engine**](https://cse.google.com/cse?cx=1b053c8ec746d6611) | Source Codes | `username` | `url` | No (New) | `free-web` |
| 994 | [**Source Code Search Engine**](https://publicwww.com/) | Source Codes | `domain` | `url` | rawfilejson/awesome-osint-arsenal:PublicWWW | `free-web` |
| 995 | [**SearchWebCode**](https://www.searchwebcode.com/) | Source Codes | `domain, ip` | `url` | No (New) | `free-web` |
| 996 | [**PageSourceSearch**](https://www.pagesourcesearch.com/) | Source Codes | `domain, document` | `url` | No (New) | `free-web` |
| 997 | [**Google to search profiles on GitHub**](https://recruitin.net/github.php) | Source Codes | `username, document` | `url` | No (New) | `free-web` |
| 998 | [**Grep.app**](https://grep.app/) | Source Codes | `username` | `url` | Bellingcat:Grep.app | `free-web` |
| 999 | [**NerdyData**](https://www.nerdydata.com/) | Source Codes | `domain` | `url` | rawfilejson/awesome-osint-arsenal:NerdyData | `free-web` |
| 1000 | [**GitHub Code Search**](https://github.com/search) | Source Codes | `username` | `cli` | jivoi/awesome-osint:GitHub Code Search | `free-oss` |
| 1001 | [**Bitbucket Repo Search**](https://bitbucket.org/repo/all/) | Source Codes | `query / any` | `url` | No (New) | `free-web` |
| 1002 | [**Shhgit**](https://github.com/eth0izzle/shhgit) | Source Codes | `username` | `cli` | No (New) | `free-oss` |
| 1003 | [**git-hound**](https://github.com/tillson/git-hound) | Source Codes | `username` | `cli` | osintshifu:git-hound | `free-oss` |
| 1004 | [**GitDB**](https://gitdb.net/) | Source Codes | `query / any` | `url` | No (New) | `free-web` |
| 1005 | [**Espacenet**](https://worldwide.espacenet.com/) | Source Codes | `query / any` | `url` | No (New) | `free-web` |
| 1006 | [**Webfinery / Source Code Search**](https://webfinery.com/search) | Source Codes | `domain` | `url` | No (New) | `free-web` |
| 1007 | [**Online IDE and Paste Search Engine**](https://redhuntlabs.com/online-ide-search) | Source Codes | `email` | `url` | No (New) | `free-web` |
| 1008 | [**searchcode**](https://searchcode.com/) | Source Codes | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:searchcode | `free-web` |
| 1009 | [**Sourcegraph**](https://about.sourcegraph.com/) | Source Codes | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:SourceGraph | `free-web` |
| 1010 | [**Awesome Open Source**](https://awesomeopensource.com/) | Source Codes | `query / any` | `url` | No (New) | `free-web` |
| 1011 | [**Zen**](https://github.com/s0md3v/Zen) | Source Codes | `username, email` | `cli` | jivoi/awesome-osint:Zen | `free-oss` |
| 1012 | [**VersionDB**](https://versiondb.io/) | Source Codes | `domain, ip, document` | `url` | No (New) | `free-web` |
| 1013 | [**WHOIS Service**](https://whoismind.com/) | Whois | `domain, ip, location` | `url` | jivoi/awesome-osint:WhoisMind | `free-web` |
| 1014 | [**Whois Search**](https://webwhois.verisign.com/webwhois-ui/index.jsp?language=en_US) | Whois | `domain, name, company` | `url` | No (New) | `free-web` |
| 1015 | [**Who.is**](https://who.is/) | Whois | `domain, ip, name` | `url` | jivoi/awesome-osint:Who.is | `free-web` |
| 1016 | [**Whoxy**](https://www.whoxy.com/) | Whois | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Whoxy | `free-web` |
| 1017 | [**Whois History**](https://osint.sh/whoishistory/) | Whois | `domain, name` | `url` | No (New) | `free-web` |
| 1018 | [**Karma.Domains WHOIS Lookup**](https://karma.domains/en/whois-lookup/) | Whois | `domain` | `manual` | No (New) | `free-web` |
| 1019 | [**Focsec**](https://focsec.com) | Domain / IP / DNS > URL's | `domain, ip, company, domain (.onion)` | `url` | jivoi/awesome-osint:Focsec | `free-web` |
| 1020 | [**favihash**](https://www.favihash.com/) | Domain / IP / DNS > URL's | `domain, ip, domain (.onion)` | `manual` | No (New) | `free-web` |
| 1021 | [**FaviconDL**](https://favicondl.com/) | Domain / IP / DNS > URL's | `domain, ip, document` | `url` | No (New) | `free-web` |
| 1022 | [**domain digger**](https://digger.tools/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | osintshifu:domain-digger | `free-web` |
| 1023 | [**dnslytics**](https://dnslytics.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1024 | [**dnstwist**](https://dnstwist.it) | Domain / IP / DNS > URL's | `domain, ip` | `blocked_policy` | osintshifu:dnstwist | `out-of-scope (offensive/exploitation)` |
| 1025 | [**SecurityTrails**](https://securitytrails.com/) | Domain / IP / DNS > URL's | `domain, ip, name, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:SecurityTrails | `free-web` |
| 1026 | [**Shodan**](https://shodan.io/) | Domain / IP / DNS > URL's | `domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:Shodan | `free-web` |
| 1027 | [**GreyNoise Intelligence**](https://www.greynoise.io/viz/) | Domain / IP / DNS > URL's | `domain, ip, company` | `url` | No (New) | `free-web` |
| 1028 | [**FOFA**](https://fofa.so/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | rawfilejson/awesome-osint-arsenal:FOFA | `free-web` |
| 1029 | [**zoomeye**](https://www.zoomeye.org/) | Domain / IP / DNS > URL's | `domain, ip` | `manual` | rawfilejson/awesome-osint-arsenal:ZoomEye | `freemium / free-tier` |
| 1030 | [**Censys**](https://censys.io/domain) | Domain / IP / DNS > URL's | `domain, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Censys | `free-web` |
| 1031 | [**ViewDNS.info**](https://viewdns.info/) | Domain / IP / DNS > URL's | `domain, ip, name, company` | `url` | jivoi/awesome-osint:ViewDNS.info | `free-web` |
| 1032 | [**Internet Census 2012**](http://census2012.sourceforge.net/paper.html) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1033 | [**ONYPHE**](https://www.onyphe.io/) | Domain / IP / DNS > URL's | `domain, ip, image, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:ONYPHE | `free-web` |
| 1034 | [**IPLeak**](https://ipleak.net/) | Domain / IP / DNS > URL's | `email, domain, ip, location` | `url` | No (New) | `free-web` |
| 1035 | [**Robtex**](https://www.robtex.com) | Domain / IP / DNS > URL's | `domain, ip, name` | `url` | rawfilejson/awesome-osint-arsenal:Robtex | `free-web` |
| 1036 | [**Wappalyzer**](https://www.wappalyzer.com/lookup/) | Domain / IP / DNS > URL's | `domain, ip, company` | `url` | rawfilejson/awesome-osint-arsenal:Wappalyzer | `free-web` |
| 1037 | [**photon**](https://pypi.org/project/photon/) | Domain / IP / DNS > URL's | `domain, ip, image` | `url` | osintshifu:Photon | `free-web` |
| 1038 | [**Technology Lookup**](https://osint.sh/stack/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1039 | [**BuiltWith Technology Lookup**](https://builtwith.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1040 | [**OSINT.SH**](https://osint.sh/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | jivoi/awesome-osint:OSINT.SH | `free-web` |
| 1041 | [**Nmap Checker Tool**](https://shadowcrypt.net/tools/nmap) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1042 | [**Free online network tools**](https://centralops.net/co/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1043 | [**Google Transparencyy Report**](https://transparencyreport.google.com/https/certificates) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1044 | [**Certificate Search**](https://osint.sh/crt/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1045 | [**CRT**](https://crt.sh/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:crt.sh | `free-web` |
| 1046 | [**CertKit**](https://www.certkit.io/tools/ct-logs/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:CertKit Certificate Search | `free-web` |
| 1047 | [**CertObserver CT Search**](https://certobserver.com/ct-search) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1048 | [**LeakIX**](https://leakix.net/) | Domain / IP / DNS > URL's | `email, domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:LeakIX | `free-web` |
| 1049 | [**URL and website scanner**](https://urlscan.io/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:urlscan.io | `free-web` |
| 1050 | [**ScanMalware**](https://scanmalware.com/) | Domain / IP / DNS > URL's | `domain, ip` | `blocked_policy` | jivoi/awesome-osint:ScanMalware | `out-of-scope (offensive/exploitation)` |
| 1051 | [**dnsdumpster**](https://dnsdumpster.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | Core:DNSDumpster | `free-web` |
| 1052 | [**IPVoid**](https://www.ipvoid.com/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | jivoi/awesome-osint:IPVoid | `free-web` |
| 1053 | [**BOGON IP Score**](https://bogon.com/tools/ip-score) | Domain / IP / DNS > URL's | `domain, ip, location` | `manual` | No (New) | `free-web` |
| 1054 | [**Domain Codex**](https://www.domaincodex.com/search.php) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1055 | [**SimilarWeb**](https://www.similarweb.com/) | Domain / IP / DNS > URL's | `username, domain, ip` | `url` | jivoi/awesome-osint:Similar Web | `free-web` |
| 1056 | [**IP search - Network Entity Reputation Database**](https://nerd.cesnet.cz/nerd/ips/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1057 | [**Reverse Domain**](https://osint.sh/domain/) | Domain / IP / DNS > URL's | `domain, ip, name` | `url` | No (New) | `free-web` |
| 1058 | [**IANA — Root Zone Database**](https://www.iana.org/domains/root/db) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1059 | [**Punkspider**](https://punkspider.org/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1060 | [**metabigor**](https://github.com/j3ssie/metabigor) | Domain / IP / DNS > URL's | `domain, ip` | `cli` | osintshifu:Metabigor | `free-oss` |
| 1061 | [**DomainIntel**](https://domainintel.onrender.com) | Domain / IP / DNS > URL's | `domain, ip` | `manual` | No (New) | `freemium / free-tier` |
| 1062 | [**urldna**](https://urldna.io) | Domain / IP / DNS > URL's | `domain, ip` | `url` | jivoi/awesome-osint:urlDNA | `free-web` |
| 1063 | [**Check-The-Sum**](https://check-the-sum.fr/) | Domain / IP / DNS > URL's | `domain, ip, location, document` | `url` | No (New) | `free-web` |
| 1064 | [**SubDomainRadar.io**](https://subdomainradar.io/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | jivoi/awesome-osint:SubDomainRadar.io | `free-web` |
| 1065 | [**Nmmapper**](https://www.nmmapper.com/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1066 | [**PulseDive**](https://pulsedive.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Pulsedive; Astrosp/Awesome-OSINT-List:Cyber Threat Intelligence | `free-web` |
| 1067 | [**WhoisXMLAPI**](https://www.whoisxmlapi.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:WhoisXML API | `free-web` |
| 1068 | [**IPinfo**](https://ipinfo.io/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | rawfilejson/awesome-osint-arsenal:IPinfo | `free-web` |
| 1069 | [**IP2Location.io**](https://www.ip2location.io/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1070 | [**IPQualityScore**](https://www.ipqualityscore.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1071 | [**IPASIS**](https://ipasis.com) | Domain / IP / DNS > URL's | `email, domain, ip, domain (.onion)` | `manual` | No (New) | `free-web` |
| 1072 | [**IPok**](https://ipok.io/) | Domain / IP / DNS > URL's | `domain, ip, document` | `manual` | jivoi/awesome-osint:IPOK | `free-web` |
| 1073 | [**IPScanner**](https://ipscanner.io/) | Domain / IP / DNS > URL's | `domain, ip` | `manual` | No (New) | `free-web` |
| 1074 | [**Frostbyte GeoIP API**](https://api-catalog-three.vercel.app/services/ip-geolocation-api) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1075 | [**Frostbyte DNS API**](https://api-catalog-three.vercel.app) | Domain / IP / DNS > URL's | `domain, ip, name` | `url` | No (New) | `free-web` |
| 1076 | [**Netlas.io**](https://netlas.io/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Netlas.io | `free-web` |
| 1077 | [**FullHunt**](https://fullhunt.io/) | Domain / IP / DNS > URL's | `domain, ip, image` | `url` | rawfilejson/awesome-osint-arsenal:FullHunt | `free-web` |
| 1078 | [**Passive Total**](https://community.riskiq.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:PassiveTotal (RiskIQ) | `free-web` |
| 1079 | [**Hybrid Analysis**](https://www.hybrid-analysis.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Hybrid Analysis | `free-web` |
| 1080 | [**Criminal IP**](https://www.criminalip.io/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Criminal IP | `free-web` |
| 1081 | [**FOFA**](https://en.fofa.info/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:FOFA | `free-web` |
| 1082 | [**Quake**](https://quake.360.net/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Quake (360.cn) | `free-web` |
| 1083 | [**Hunter.how**](https://hunter.how/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:Hunter.how; jivoi/awesome-osint:Hunter Search Engine | `free-web` |
| 1084 | [**Cloudflare Radar Scan**](https://radar.cloudflare.com/scan) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1085 | [**IP THC**](https://ip.thc.org/) | Domain / IP / DNS > URL's | `domain, ip, location` | `url` | jivoi/awesome-osint:IP.THC.ORG | `free-web` |
| 1086 | [**CertGrep**](https://certgrep.sh/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1087 | [**TriNetLayer**](https://trinetlayer.com/) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1088 | [**IPLoop**](https://iploop.io) | Domain / IP / DNS > URL's | `domain, ip` | `url` | No (New) | `free-web` |
| 1089 | [**PendingDelete.net**](https://pendingdelete.net/) | Domain / IP / DNS > URL's | `domain, ip, company` | `url` | No (New) | `free-web` |
| 1090 | [**Malpedia**](https://malpedia.caad.fkie.fraunhofer.de/) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Malpedia | `free-web` |
| 1091 | [**Interactive Online Malware Analysis Sandbox**](https://app.any.run/) | Malware | `domain, ip, document` | `url` | No (New) | `free-web` |
| 1092 | [**Free Automated Malware Analysis Service**](https://hybrid-analysis.com/) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Hybrid Analysis | `free-web` |
| 1093 | [**Malwagon**](https://malwagon.com) | Malware | `domain, ip, location, document` | `manual` | jivoi/awesome-osint:Malwagon | `freemium / free-tier` |
| 1094 | [**VirusTotal**](https://www.virustotal.com/gui/) | Malware | `email, domain, ip, document` | `url` | rawfilejson/awesome-osint-arsenal:VirusTotal | `free-web` |
| 1095 | [**Maltiverse**](https://maltiverse.com/search) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Maltiverse | `free-web` |
| 1096 | [**Malware News Search**](https://cse.google.com/cse?cx=003248445720253387346:turlh5vi4xc) | Malware | `ip` | `url` | No (New) | `free-web` |
| 1097 | [**AlienVault Open Threat Exchange**](https://otx.alienvault.com/) | Malware | `ip` | `url` | jivoi/awesome-osint:OTX AlienVault | `free-web` |
| 1098 | [**Jotti’s malware scan**](https://virusscan.jotti.org/) | Malware | `ip, document` | `url` | No (New) | `free-web` |
| 1099 | [**IObit Cloud**](https://cloud.iobit.com/index.php) | Malware | `ip` | `manual` | No (New) | `free-web` |
| 1100 | [**theZoo**](https://github.com/ytisf/theZoo) | Malware | `ip` | `cli` | No (New) | `free-oss` |
| 1101 | [**Vx-underground.org**](https://vx-underground.org/) | Malware | `domain, ip` | `url` | No (New) | `free-web` |
| 1102 | [**aptnotes/data**](https://github.com/aptnotes/data) | Malware | `ip` | `cli` | Astrosp/Awesome-OSINT-List:APTnotes | `free-oss` |
| 1103 | [**exploit-database-papers**](https://github.com/offensive-security/exploitdb-papers) | Malware | `ip` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1104 | [**Joe Sandbox**](https://www.joesandbox.com/) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Joe Sandbox | `free-web` |
| 1105 | [**Malware Bazaar**](https://bazaar.abuse.ch/) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:MalwareBazaar | `free-web` |
| 1106 | [**URLhaus**](https://urlhaus.abuse.ch/) | Malware | `domain, ip` | `url` | rawfilejson/awesome-osint-arsenal:URLhaus (abuse.ch) | `free-web` |
| 1107 | [**ThreatMiner**](https://www.threatminer.org/) | Malware | `ip` | `url` | Astrosp/Awesome-OSINT-List:ThreatMiner | `free-web` |
| 1108 | [**Polyswarm**](https://polyswarm.network/) | Malware | `ip` | `url` | No (New) | `free-web` |
| 1109 | [**Cuckoo Sandbox**](https://cuckoosandbox.org/) | Malware | `ip` | `url` | No (New) | `free-web` |
| 1110 | [**Hatching Triage**](https://tria.ge/) | Malware | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Hatching Triage | `free-web` |
| 1111 | [**Webcam Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:gjcdtyiytey#gsc.tab=0) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1112 | [**Insecam**](http://www.insecam.org/) | IoT | `ip` | `url` | rawfilejson/awesome-osint-arsenal:Insecam | `free-web` |
| 1113 | [**Camhacker.com**](https://www.camhacker.com/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1114 | [**EarthCam**](https://www.earthcam.com/) | IoT | `domain, ip` | `url` | jivoi/awesome-osint:Earthcam | `free-web` |
| 1115 | [**Airport Webcams**](https://airportwebcams.net/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1116 | [**The Webcam Network**](http://www.the-webcam-network.com/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1117 | [**Webcams Abroad live images**](https://www.webcamsabroad.com/) | IoT | `domain, ip, image` | `url` | No (New) | `free-web` |
| 1118 | [**WEBCAM LIVE**](https://www.whatsupcams.com/en/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1119 | [**city-webcams.com**](https://city-webcams.com/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1120 | [**thingful**](http://www.thingful.net/) | IoT | `ip, location, other (transport)` | `url` | No (New) | `free-web` |
| 1121 | [**Webcamtaxi**](https://www.webcamtaxi.com/en/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1122 | [**Explorecams.com**](https://explorecams.com/) | IoT | `ip, image, name` | `url` | No (New) | `free-web` |
| 1123 | [**Opentopia**](http://www.opentopia.com/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1124 | [**WorldCam**](https://worldcam.eu/) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1125 | [**Hawaii Traffic Cameras**](http://goakamai.org/home) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1126 | [**Toronto area Live Traffic Cams**](https://gtaupdate.com/traffic/) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1127 | [**Lake County Fire Cameras**](https://www.arcgis.com/apps/webappviewer/index.html?id=0f7aa08cc4b74fc6a0c4308d4eace6b3) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1128 | [**VDOT Traffic Cams**](https://www.arcgis.com/apps/dashboards/a0d3fb34cda44f5b8b10be1b245f24a3) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1129 | [**Lubbock Live Traffic Cameras**](https://www.arcgis.com/apps/webappviewer/index.html?id=affe50ac55824c7a8c757d3980787e31) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1130 | [**Hong Kong Traffic Data & Cams**](https://www.arcgis.com/apps/dashboards/47be6372a0434beaba99ae9c9f1d598d) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1131 | [**Baton Rouge Traffic Cams**](https://www.arcgis.com/apps/webappviewer/index.html?id=0ec05ffb0d2d4735a969e8f31f820a7b) | IoT | `ip` | `url` | No (New) | `free-web` |
| 1132 | [**Wigle.net**](https://wigle.net/) | IoT | `ip, location` | `url` | No (New) | `free-web` |
| 1133 | [**Thingful**](https://www.thingful.net/) | IoT | `ip` | `url` | Astrosp/Awesome-OSINT-List:thingful | `free-web` |
| 1134 | [**Shodan Webcam Search**](https://www.shodan.io/search?query=has_screenshot%3Atrue+webcam) | IoT | `domain, ip` | `url` | No (New) | `free-web` |
| 1135 | [**Wifispc.com**](https://wifispc.com/) | IoT | `ip, location` | `url` | No (New) | `free-web` |
| 1136 | [**Wiman**](https://www.wiman.me/) | IoT | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 1137 | [**Instabridge**](https://instabridge.com/) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1138 | [**CellMapper**](https://www.cellmapper.net/) | Radio | `ip, location` | `url` | No (New) | `free-web` |
| 1139 | [**Broadcastify**](https://www.broadcastify.com/listen/) | Radio | `image, other (transport)` | `url` | No (New) | `free-web` |
| 1140 | [**RadioReference**](https://www.radioreference.com/apps/db/) | Radio | `name` | `url` | No (New) | `free-web` |
| 1141 | [**Feeds.talonvoice.com**](https://feeds.talonvoice.com/) | Radio | `domain` | `url` | No (New) | `free-web` |
| 1142 | [**Automated transcription for radio stations**](https://sonix.ai/radio-stations) | Radio | `image` | `url` | No (New) | `free-web` |
| 1143 | [**WiGLE: Wireless Network Mapping**](https://wigle.net/) | Radio | `ip, location` | `url` | Astrosp/Awesome-OSINT-List:Wigle.net | `free-web` |
| 1144 | [**Ham Radio QRZ Callsign Database Search**](https://www.qrz.com/lookup) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1145 | [**Radio-Locator**](https://radio-locator.com/) | Radio | `domain, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 1146 | [**RadioID Database**](https://database.radioid.net/database/search#!) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1147 | [**Radio-Sherlock**](http://dxmaps.com/search.html) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1148 | [**@murph_live**](https://twitter.com/murph_live) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1149 | [**Radio Garden**](http://radio.garden/search) | Radio | `query / any` | `url` | No (New) | `free-web` |
| 1150 | [**SkyDial**](https://skydialradio.com/) | Radio | `phone, domain` | `url` | No (New) | `free-web` |
| 1151 | [**Cloudflare Resolver**](http://www.skypeipresolver.net/cloudflare.php) | Resolvers | `ip, location` | `url` | No (New) | `free-web` |
| 1152 | [**Cloudflare Resolver Tool**](https://shadowcrypt.net/tools/cloudflare) | Resolvers | `domain, ip, location` | `url` | No (New) | `free-web` |
| 1153 | [**Discord Resolver**](https://www.leaked.site/index.php?resolver/discord.0/) | Resolvers | `username, ip` | `url` | No (New) | `free-web` |
| 1154 | [**Xboxresolver.com**](https://xboxresolver.com/) | Resolvers | `ip` | `url` | No (New) | `free-web` |
| 1155 | [**PrimeLocation**](https://www.primelocation.com/) | Real Estate | `location` | `url` | No (New) | `free-web` |
| 1156 | [**Realtor**](https://www.realtor.com/) | Real Estate | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1157 | [**rehold**](https://rehold.com/) | Real Estate | `location` | `url` | No (New) | `free-web` |
| 1158 | [**Zillow**](https://www.zillow.com/) | Real Estate | `location` | `url` | rawfilejson/awesome-osint-arsenal:Zillow | `free-web` |
| 1159 | [**Zoopla**](https://www.zoopla.co.uk/) | Real Estate | `query / any` | `url` | No (New) | `free-web` |
| 1160 | [**homemetry**](https://homemetry.com/) | Real Estate | `query / any` | `url` | No (New) | `free-web` |
| 1161 | [**Explore Canada’s Real Estate Market**](https://www.remax.ca/find-real-estate) | Real Estate | `query / any` | `url` | No (New) | `free-web` |
| 1162 | [**RJSC Connect**](https://rjsc.novascotia.ca/) | [CAN] Corporation | `company` | `url` | No (New) | `free-web` |
| 1163 | [**FederalCorporation**](https://federalcorporation.ca/) | [CAN] Corporation | `query / any` | `url` | No (New) | `free-web` |
| 1164 | [**Corporate Affairs Registry Database**](https://www.pxw2.snb.ca/card_online/cardsearch.aspx) | [CAN] Corporation | `company` | `url` | No (New) | `free-web` |
| 1165 | [**MRAS Business Registry Search**](https://beta.canadasbusinessregistries.ca/search) | [CAN] Corporation | `company` | `url` | No (New) | `free-web` |
| 1166 | [**Alberta Business Search**](https://albertacorporations.com/) | [CAN] Corporation | `name, company` | `url` | No (New) | `free-web` |
| 1167 | [**LeoList**](https://www.leolist.cc/) | [CAN] Corporation | `name, company` | `url` | No (New) | `free-web` |
| 1168 | [**Rental in Canada**](https://www.n49.com/search/rental/1/canada/) | [CAN] Corporation | `query / any` | `url` | No (New) | `free-web` |
| 1169 | [**Business Directory / OCC**](https://occ.ca/business-directory/) | [CAN] Corporation | `company, other (transport)` | `url` | No (New) | `free-web` |
| 1170 | [**Rechercher par entreprise**](https://www.pes.rbq.gouv.qc.ca/RegistreLicences/Recherche?mode=Entreprise) | [CAN] Corporation | `query / any` | `url` | No (New) | `free-web` |
| 1171 | [**Services en ligne**](https://www.pes.ctq.gouv.qc.ca/pes/faces/dossierclient/recherche.jsp) | [CAN] Corporation | `query / any` | `url` | No (New) | `free-web` |
| 1172 | [**Online Services PEI Business / Corporate Registry**](https://www.princeedwardisland.ca/en/feature/pei-business-corporate-registry-original#/service/LegacyBusiness/LegacyBusinessSearch) | [CAN] Corporation | `company` | `url` | No (New) | `free-web` |
| 1173 | [**XBRL Voluntary Filing Program**](https://www.sedar.com/issuers/issuers_en.htm) | [CAN] Corporation | `document` | `url` | No (New) | `free-web` |
| 1174 | [**Maxar Open Data & Discovery**](https://www.maxar.com/) | Maps | `domain, location, image` | `url` | rawfilejson/awesome-osint-arsenal:Maxar | `free-web` |
| 1175 | [**UK Onshore Oil and Gas Activity**](https://www.arcgis.com/home/item.html?id=95d06cab0d1f48e4b6dae8aa90bdc224) | Maps | `location` | `url` | No (New) | `free-web` |
| 1176 | [**Google Maps**](https://www.google.com/maps) | Maps | `location` | `url` | Bellingcat:Google Maps | `free-web` |
| 1177 | [**Bing Maps**](https://www.bing.com/maps) | Maps | `location` | `url` | Bellingcat:Bing Maps | `free-web` |
| 1178 | [**Yandex.Maps**](https://yandex.com/maps/) | Maps | `location` | `url` | Bellingcat:Yandex Maps | `free-web` |
| 1179 | [**Mapillary**](https://www.mapillary.com/app/) | Maps | `location, image` | `url` | Core:Mapillary | `free-web` |
| 1180 | [**Geonarrative.com**](https://geonarrative.usgs.gov/landsat-collection/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1181 | [**Waze**](https://www.waze.com/live-map) | Maps | `location` | `url` | No (New) | `free-web` |
| 1182 | [**百度地图**](https://map.baidu.com/) | Maps | `location` | `url` | rawfilejson/awesome-osint-arsenal::-: | `free-web` |
| 1183 | [**MapQuest**](https://www.mapquest.com/) | Maps | `location, company, other (transport)` | `url` | jivoi/awesome-osint:Mapquest | `free-web` |
| 1184 | [**OpenStreetMap**](https://www.openstreetmap.org/) | Maps | `ip, location, image` | `url` | rawfilejson/awesome-osint-arsenal:OpenStreetMap | `free-web` |
| 1185 | [**ArcGIS Wildfire Map**](https://www.arcgis.com/home/webmap/viewer.html?webmap=df8bcc10430f48878b01c96e907a1fc3#!) | Maps | `location` | `url` | No (New) | `free-web` |
| 1186 | [**Living Atlas of the World / ArcGIS**](https://livingatlas.arcgis.com/en/browse/) | Maps | `location, other (transport)` | `url` | jivoi/awesome-osint:ArcGIS | `free-web` |
| 1187 | [**FIRMS**](https://firms.modaps.eosdis.nasa.gov/map/) | Maps | `location` | `url` | rawfilejson/awesome-osint-arsenal:FIRMS | `free-web` |
| 1188 | [**COVID-19 Map**](https://coronavirus.jhu.edu/map.html) | Maps | `location` | `url` | No (New) | `free-web` |
| 1189 | [**Ukraine Interactive map**](https://liveuamap.com/) | Maps | `location, domain (.onion)` | `url` | jivoi/awesome-osint:Liveuamap | `free-web` |
| 1190 | [**Israel-Palestine**](https://israelpalestine.liveuamap.com/) | Maps | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1191 | [**Satellites.pro**](https://satellites.pro/) | Maps | `location` | `url` | Bellingcat:Satellites.pro | `free-web` |
| 1192 | [**Military bases around the world. - uMap**](https://umap.openstreetmap.fr/en/map/military-bases-around-the-world_510207) | Maps | `location` | `url` | No (New) | `free-web` |
| 1193 | [**Wikimapia**](http://wikimapia.org/) | Maps | `location` | `url` | Bellingcat:Wikimapia | `free-web` |
| 1194 | [**Map of Syrian Civil War**](https://syria.liveuamap.com/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1195 | [**Windy**](https://www.windy.com/-Webcams/webcams) | Maps | `location` | `url` | jivoi/awesome-osint:Windy | `free-web` |
| 1196 | [**Gpx File Editor**](https://gpx.studio/) | Maps | `location, domain (.onion), document` | `url` | No (New) | `free-web` |
| 1197 | [**fgdc_gp_demos’s public fiddles**](https://jsfiddle.net/user/fgdc_gp_demos/fiddles/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1198 | [**KartaView**](https://kartaview.org/map/) | Maps | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:KartaView | `free-web` |
| 1199 | [**Google Map Search Engine**](https://cse.google.com/cse?cx=013991603413798772546:mofb1uoaebi) | Maps | `location` | `url` | No (New) | `free-web` |
| 1200 | [**Power Plants in the United States**](https://www.arcgis.com/apps/dashboards/201fc98c0d74482d8b3acb0c4cc47f16) | Maps | `location` | `url` | No (New) | `free-web` |
| 1201 | [**Walmart Store Status**](https://www.arcgis.com/apps/dashboards/4e573c79e1224081805165d25b4f33c7) | Maps | `location` | `url` | No (New) | `free-web` |
| 1202 | [**MODIS Wildfire**](https://www.arcgis.com/apps/dashboards/bf5df3a49a624521844a2e5e1ec7df05) | Maps | `location` | `url` | No (New) | `free-web` |
| 1203 | [**Earthquake Watch**](https://www.arcgis.com/apps/dashboards/c8af9c5411814584b460cc87cb7c3780) | Maps | `location` | `url` | No (New) | `free-web` |
| 1204 | [**Earth**](https://earth.nullschool.net/#current) | Maps | `location` | `url` | No (New) | `free-web` |
| 1205 | [**US Labor Strike Map**](https://www.google.com/maps/d/viewer?mid=1hE1nDR-Ff_sVgOS67IteJSxGZlvqIP3k) | Maps | `location` | `url` | No (New) | `free-web` |
| 1206 | [**Active Agency Map**](https://www.google.com/maps/d/viewer?mid=1eYVDPh5itXq5acDT9b0BVeQwmESBa4cB) | Maps | `location` | `url` | No (New) | `free-web` |
| 1207 | [**Ukraine Live Cams**](https://nagix.github.io/ukraine-livecams) | Maps | `location` | `url` | No (New) | `free-web` |
| 1208 | [**Live map of London Underground trains**](https://traintimes.org.uk/map/tube/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1209 | [**TfL JamCams**](https://www.tfljamcams.net/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1210 | [**atlas.co**](https://app.atlas.co) | Maps | `location` | `url` | No (New) | `free-web` |
| 1211 | [**felt**](https://felt.com) | Maps | `location` | `url` | No (New) | `free-web` |
| 1212 | [**TradeMap**](https://www.trademap.org/Index.aspx) | Maps | `ip, location, company` | `url` | No (New) | `free-web` |
| 1213 | [**OpenGridWorks**](https://opengridworks.com/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1214 | [**Apple Maps**](https://www.apple.com/maps/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1215 | [**HERE WeGo**](https://wego.here.com/) | Maps | `location` | `url` | Bellingcat:HERE WeGo | `free-web` |
| 1216 | [**OldMapsOnline**](https://www.oldmapsonline.org/) | Maps | `location` | `url` | No (New) | `free-web` |
| 1217 | [**Historic Aerial View**](https://historicaerialview.com/) | Maps | `location, image` | `url` | No (New) | `free-web` |
| 1218 | [**Soar Earth**](https://soar.earth/) | Maps | `location` | `url` | jivoi/awesome-osint:SOAR | `free-web` |
| 1219 | [**GeoSpy**](https://geospy.web.app/) | Geo | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:GeoSpy | `free-web` |
| 1220 | [**GeoInfer**](https://geoinfer.com/en) | Geo | `location, image` | `url` | jivoi/awesome-osint:GeoInfer | `free-web` |
| 1221 | [**geo-sleuth**](https://github.com/Oldcircle/geo-sleuth) | Geo | `ip, location, image` | `mcp_agent` | No (New) | `free-oss` |
| 1222 | [**GEOINT**](https://start.me/p/W1kDAj/geoint) | Geo | `location` | `url` | No (New) | `free-web` |
| 1223 | [**GeoNames**](https://www.geonames.org/) | Geo | `location, name` | `url` | jivoi/awesome-osint:GeoNames | `free-web` |
| 1224 | [**Geoseer.net**](https://www.geoseer.net/) | Geo | `location` | `url` | No (New) | `free-web` |
| 1225 | [**GeoINT Search**](https://cse.google.com/cse?cx=015328649639895072395:sbv3zyxzmji#gsc.tab=0) | Geo | `location` | `url` | No (New) | `free-web` |
| 1226 | [**GeoIP Tracker tool**](https://shadowcrypt.net/tools/geoip) | Geo | `ip, location, name` | `url` | No (New) | `free-web` |
| 1227 | [**Earth Engine Dataset**](https://developers.google.com/earth-engine/datasets/) | Geo | `domain, location, image` | `url` | No (New) | `free-web` |
| 1228 | [**GeoPlatform Portal**](https://www.geoplatform.gov/) | Geo | `ip, location` | `url` | No (New) | `free-web` |
| 1229 | [**FAO Map Catalog**](https://data.apps.fao.org/map/catalog/srv/eng/catalog.search#/home) | Geo | `location` | `url` | No (New) | `free-web` |
| 1230 | [**US Crisis Monitor**](https://acleddata.com/special-projects/us-crisis-monitor/) | Geo | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1231 | [**Toronto Live**](https://apps.esri.ca/torontolive/) | Geo | `location` | `url` | No (New) | `free-web` |
| 1232 | [**Residential Fire Fatalities in Indiana**](https://www.arcgis.com/apps/dashboards/4d1289ab105145a1b1f80c1ad3cf19fb) | Geo | `location` | `url` | No (New) | `free-web` |
| 1233 | [**geoprotests API**](https://rapidapi.com/gisfromscratch/api/geoprotests/) | Geo | `location` | `url` | No (New) | `free-web` |
| 1234 | [**geoint-py**](https://github.com/gisfromscratch/geoint-py) | Geo | `location` | `cli` | No (New) | `free-oss` |
| 1235 | [**Georeferencer.ai**](https://georeferencer.ai/) | Geo | `location` | `url` | No (New) | `free-web` |
| 1236 | [**Pano Date**](https://pano-date.emily.bz/) | Geo | `location` | `url` | No (New) | `free-web` |
| 1237 | [**Sentinel Hub**](https://www.sentinel-hub.com/) | Geo | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:Sentinel Hub | `free-web` |
| 1238 | [**EO Browser**](https://apps.sentinel-hub.com/eo-browser/) | Geo | `location, image` | `url` | No (New) | `free-web` |
| 1239 | [**Copernicus Open Access Hub**](https://scihub.copernicus.eu/) | Geo | `location` | `url` | rawfilejson/awesome-osint-arsenal:Sentinel Hub (Copernicus) | `free-web` |
| 1240 | [**USGS EarthExplorer**](https://earthexplorer.usgs.gov/) | Geo | `location, image` | `url` | jivoi/awesome-osint:USGS (EarthExplorer) | `free-web` |
| 1241 | [**NASA Worldview**](https://worldview.earthdata.nasa.gov/) | Geo | `location, image` | `url` | Bellingcat:NASA Worldview | `free-web` |
| 1242 | [**Zoom.earth**](https://zoom.earth/) | Geo | `location, image` | `url` | rawfilejson/awesome-osint-arsenal:Zoom Earth | `free-web` |
| 1243 | [**SunCalc**](https://www.suncalc.org/) | Geo | `location` | `url` | Core:SunCalc | `free-web` |
| 1244 | [**ShadowCalculator**](https://app.shadowmap.org/) | Geo | `location, domain (.onion)` | `url` | No (New) | `free-web` |
| 1245 | [**TracePoint**](https://kluter.github.io/TracePoint/) | Geo | `location, image` | `url` | jivoi/awesome-osint:TracePoint | `free-web` |
| 1246 | [**Choose your wallet**](https://bitcoin.org/en/choose-your-wallet) | Cryptocurrency | `wallet, domain (.onion)` | `url` | No (New) | `free-web` |
| 1247 | [**Cryptocurrency Alerting**](https://cryptocurrencyalerting.com/) | Cryptocurrency | `username, email, wallet` | `url` | No (New) | `free-web` |
| 1248 | [**Bitcoin Explorer**](https://blockchair.com/bitcoin) | Cryptocurrency | `ip, wallet` | `url` | No (New) | `free-web` |
| 1249 | [**Ethereum Block Explorer**](https://etherscan.io/) | Cryptocurrency | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:Etherscan | `free-web` |
| 1250 | [**Bitcoin Forums Search Engine**](https://cse.google.com/cse?cx=f49f9d5e679b15787) | Cryptocurrency | `wallet` | `url` | No (New) | `free-web` |
| 1251 | [**Blockchain Explorer**](https://www.blockchain.com/explorer) | Cryptocurrency | `company, wallet` | `url` | rawfilejson/awesome-osint-arsenal:Blockchain.com | `free-web` |
| 1252 | [**Blockcypher**](https://live.blockcypher.com/) | Cryptocurrency | `wallet` | `url` | No (New) | `free-web` |
| 1253 | [**SoChain**](https://sochain.com/) | Cryptocurrency | `location, wallet` | `url` | No (New) | `free-web` |
| 1254 | [**Coinwink.com**](https://coinwink.com/) | Cryptocurrency | `ip, wallet` | `url` | No (New) | `free-web` |
| 1255 | [**OSINT Intelligence On Chain**](https://osint.intelligenceonchain.com/) | Cryptocurrency | `wallet` | `url` | No (New) | `free-web` |
| 1256 | [**LocalBitcoins**](https://localbitcoins.com/) | Cryptocurrency | `wallet` | `url` | No (New) | `free-web` |
| 1257 | [**Localmonero.co**](https://localmonero.co/) | Cryptocurrency | `wallet` | `url` | No (New) | `free-web` |
| 1258 | [**Paxful**](https://paxful.com/) | Cryptocurrency | `company, wallet` | `url` | No (New) | `free-web` |
| 1259 | [**TorBot**](https://github.com/DedSecInside/TorBot) | Darknet | `domain, ip, domain (.onion)` | `cli` | osintshifu:TorBot | `free-oss` |
| 1260 | [**robin**](https://github.com/apurvsinghgautam/robin) | Darknet | `domain, domain (.onion)` | `cli` | osintshifu:Robin | `free-oss` |
| 1261 | [**onionland**](https://onionland.io/) | Darknet | `domain (.onion)` | `url` | Core:OnionLand | `free-web` |
| 1262 | [**Danex.io**](http://danex.io/) | Darknet | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 1263 | [**ransomwatch 👀 🦅**](https://ransomwatch.telemetry.ltd/#/INDEX) | Darknet | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1264 | [**Ransomware Darknet websites**](https://sizeof.cat/post/ransomware-darknet-websites/) | Darknet | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1265 | [**Ahmia — Search Tor Hidden Services**](https://ahmia.fi/) | Darknet | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 1266 | [**Onion search engine**](https://onionsearchengine.com/) | Darknet | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1267 | [**onionsearch**](https://pypi.org/project/onionsearch/) | Darknet | `domain, domain (.onion)` | `url` | osintshifu:OnionSearch | `free-web` |
| 1268 | [**Tor2Web: Tor Hidden Services Gateway**](https://tor2web.onionsearchengine.com/) | Darknet | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 1269 | [**Blockpath.com**](https://blockpath.com/) | Darknet | `wallet` | `url` | No (New) | `free-web` |
| 1270 | [**Onions - Darknetlive**](https://darknetlive.com/onions/) | Darknet | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1271 | [**Darkweb Forums**](https://darknetlive.com/forums/) | Darknet | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 1272 | [**Onion.pet**](http://onion.pet) | Darknet | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1273 | [**Tool / path**](https://learnmeabitcoin.com/tools/path/) | Darknet | `location, wallet` | `url` | No (New) | `free-web` |
| 1274 | [**ProPublica**](https://p53lf57qovyuvwsc6xnrppyply3vtqm7l6pcobkmyqsiofyeznfu5uqd.onion/) | Darknet | `query / any` | `url` | No (New) | `free-web` |
| 1275 | [**Sci-Hub**](http://scihub22266oqcxt.onion/) | Darknet | `document` | `url` | No (New) | `free-web` |
| 1276 | [**Hidden Answers**](http://answerszuvs3gg2l64e6hmnryudl5zgrmwm3vh65hzszdghblddvfiqd.onion/) | Darknet | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 1277 | [**tor2web**](https://tor2web.activetk.jp/) | Darknet | `domain, domain (.onion)` | `url` | Astrosp/Awesome-OSINT-List:Tor2web | `free-web` |
| 1278 | [**browserling**](https://www.browserling.com/) | Darknet | `query / any` | `url` | jivoi/awesome-osint:Browserling | `free-web` |
| 1279 | [**4everproxy**](https://www.4everproxy.com/tor-proxy) | Darknet | `query / any` | `url` | No (New) | `free-web` |
| 1280 | [**Dark.fail**](https://dark.fail/) | Darknet | `domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Dark.fail | `free-web` |
| 1281 | [**OnionScan**](https://github.com/s-rah/onionscan) | Darknet | `ip, domain (.onion)` | `cli` | rawfilejson/awesome-osint-arsenal:OnionScan | `free-oss` |
| 1282 | [**Tor Metrics**](https://metrics.torproject.org/) | Darknet | `ip, domain (.onion)` | `url` | No (New) | `free-web` |
| 1283 | [**Darknet Market Archives**](https://www.gwern.net/DNM-archives) | Darknet | `domain` | `url` | No (New) | `free-web` |
| 1284 | [**Personal Data Leak Checker**](https://cybernews.com/personal-data-leak-check/) | Data Dump | `email, phone, name` | `url` | No (New) | `free-web` |
| 1285 | [**DDoSecrets**](https://ddosecrets.com/wiki/Special:AllPages) | Data Dump | `email, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:DDoSecrets | `free-web` |
| 1286 | [**Leakedpassword.com**](https://leakedpassword.com/) | Data Dump | `email` | `url` | No (New) | `free-web` |
| 1287 | [**Snusbase**](https://www.snusbase.com/) | Data Dump | `name` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Snusbase | `paid / commercial` |
| 1288 | [**Ashley Madison hacked email checker**](https://ashley.cynic.al/) | Data Dump | `email, document` | `url` | No (New) | `free-web` |
| 1289 | [**Sony Archives**](https://wikileaks.org/sony/emails/) | Data Dump | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 1290 | [**Ghostbin**](https://ghostbin.com/) | Data Dump | `email` | `url` | No (New) | `free-web` |
| 1291 | [**JustPaste.it**](https://justpaste.it/) | Data Dump | `email` | `url` | jivoi/awesome-osint:justpaste | `free-web` |
| 1292 | [**Paste.ee**](https://paste.ee/) | Data Dump | `email` | `url` | No (New) | `free-web` |
| 1293 | [**Pastebin.com**](https://pastebin.com/) | Data Dump | `email` | `url` | No (New) | `free-web` |
| 1294 | [**Unicorn Riot: Discord Leaks**](https://discordleaks.unicornriot.ninja/discord/) | Extremist / Far-Right | `username, email, ip` | `url` | No (New) | `free-web` |
| 1295 | [**Data / DDoSecrets Search**](https://search.ddosecrets.com/data/) | Extremist / Far-Right | `email, other (transport), document` | `url` | No (New) | `free-web` |
| 1296 | [**Adatascientist**](https://adatascienti.st) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1297 | [**Parler Capitol Videos**](https://projects.propublica.org/parler-capitol-videos/) | Extremist / Far-Right | `image` | `url` | No (New) | `free-web` |
| 1298 | [**Project Whispers**](https://whispers.ddosecrets.com/) | Extremist / Far-Right | `email` | `url` | No (New) | `free-web` |
| 1299 | [**4chansearch.org**](https://4chansearch.org/) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1300 | [**archived.moe**](https://archived.moe/) | Extremist / Far-Right | `domain` | `url` | No (New) | `free-web` |
| 1301 | [**Extremist Profiles**](https://www.splcenter.org/fighting-hate/extremist-files/individual) | Extremist / Far-Right | `document` | `url` | No (New) | `free-web` |
| 1302 | [**Database of suspected terrorists**](https://www.nsatt.org/) | Extremist / Far-Right | `phone, company` | `url` | No (New) | `free-web` |
| 1303 | [**TSA No-Fly List**](https://www.no-fly-list.com/) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1304 | [**RAND**](http://rand.org) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1305 | [**Global Terrorism Database**](https://www.start.umd.edu/gtd/) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1306 | [**Sanctions List Search**](https://sanctionssearch.ofac.treas.gov/) | Extremist / Far-Right | `company` | `url` | No (New) | `free-web` |
| 1307 | [**Trump Twitter Archive**](https://www.thetrumparchive.com/) | Extremist / Far-Right | `username, domain` | `url` | No (New) | `free-web` |
| 1308 | [**OFAC Sanctioned Search Engine**](https://cse.google.com/cse?cx=e96467889fb82b9b0) | Extremist / Far-Right | `company` | `url` | No (New) | `free-web` |
| 1309 | [**INFORMNAPALM**](https://informnapalm.org/db/russian-aggression/#lang=en&page=m_unit) | Extremist / Far-Right | `location` | `url` | No (New) | `free-web` |
| 1310 | [**gogettr**](https://pypi.org/project/gogettr/) | Extremist / Far-Right | `username, ip` | `url` | No (New) | `free-web` |
| 1311 | [**FBI Most Wanted Search Engine**](https://cse.google.com/cse?cx=1ee952e6584aa91f9) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1312 | [**Interpol Most Wanted Search Engine**](https://cse.google.com/cse?cx=b1746754c83012613) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1313 | [**Europol Most Wanted Search Engine**](https://cse.google.com/cse?cx=f08e8dc2172da1ba8) | Extremist / Far-Right | `query / any` | `url` | No (New) | `free-web` |
| 1314 | [**Bellingcat**](https://www.bellingcat.com) | War / Military Conflict | `document` | `manual` | rawfilejson/awesome-osint-arsenal:Bellingcat | `free-web` |
| 1315 | [**Liveuamap**](https://liveuamap.com) | War / Military Conflict | `location` | `url` | jivoi/awesome-osint:Liveuamap | `free-web` |
| 1316 | [**Oryx**](https://www.oryxspioenkop.com) | War / Military Conflict | `image, other (transport), document` | `url` | No (New) | `free-web` |
| 1317 | [**ACLED**](https://acleddata.com) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1318 | [**GeoConfirmed**](https://geoconfirmed.org) | War / Military Conflict | `location, image, document` | `url` | No (New) | `free-web` |
| 1319 | [**ISW**](https://www.understandingwar.org) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1320 | [**Conflict Observatory**](https://hub.conflictobservatory.org) | War / Military Conflict | `location, image, document` | `url` | No (New) | `free-web` |
| 1321 | [**Eyes on Russia Map**](https://eyesonrussia.org) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1322 | [**Military Land**](https://militaryland.net) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1323 | [**Mnemonic**](https://mnemonic.org) | War / Military Conflict | `other (transport), document` | `url` | No (New) | `free-web` |
| 1324 | [**CITEAM**](https://citeam.org) | War / Military Conflict | `document` | `url` | No (New) | `free-web` |
| 1325 | [**UNOSAT**](https://unosat.org) | War / Military Conflict | `location, image` | `url` | No (New) | `free-web` |
| 1326 | [**C4ADS**](https://c4ads.org) | War / Military Conflict | `ip` | `url` | No (New) | `free-web` |
| 1327 | [**InformNapalm**](https://informnapalm.org/db/russian-aggression/#lang=en&page=m_unit) | War / Military Conflict | `location` | `url` | Astrosp/Awesome-OSINT-List:INFORMNAPALM | `free-web` |
| 1328 | [**IRWatch**](https://irwatch.org) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1329 | [**Sightline**](https://github.com/ni5arga/sightline) | War / Military Conflict | `ip, location` | `cli` | osintshifu:Sightline | `free-oss` |
| 1330 | [**Monitor The Situation**](https://monitor-the-situation.com/) | War / Military Conflict | `username, location, image, domain (.onion)` | `url` | No (New) | `free-web` |
| 1331 | [**DeepStateMap**](https://deepstatemap.live) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1332 | [**WarMapper**](https://warmapper.com) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1333 | [**Janes**](https://www.janes.com) | War / Military Conflict | `ip` | `url` | No (New) | `free-web` |
| 1334 | [**WarWire**](https://warwire.net) | War / Military Conflict | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1335 | [**Flightradar24**](https://www.flightradar24.com) | War / Military Conflict | `ip, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:FlightRadar24 | `free-web` |
| 1336 | [**Pharos AI**](https://conflicts.app) | War / Military Conflict | `location` | `url` | jivoi/awesome-osint:Pharos AI | `free-web` |
| 1337 | [**Lanes**](https://lanes.news/) | War / Military Conflict | `ip` | `url` | No (New) | `free-web` |
| 1338 | [**WARNPOINT**](https://warnpoint.com/) | War / Military Conflict | `location` | `url` | No (New) | `free-web` |
| 1339 | [**Greylist Trace**](https://greylisttrace.com/) | Finance | `company` | `url` | No (New) | `free-web` |
| 1340 | [**Tradint Research Tool**](https://tradint.io/) | Finance | `company` | `url` | No (New) | `free-web` |
| 1341 | [**analytics-engine**](https://github.com/mashiox/analytics-engine) | Finance | `company` | `cli` | No (New) | `free-oss` |
| 1342 | [**Ppp.adatascienti.st**](https://ppp.adatascienti.st/) | Finance | `company` | `url` | No (New) | `free-web` |
| 1343 | [**CoVi Analytics**](https://www.covianalytics.com/) | Finance | `company, wallet` | `url` | No (New) | `free-web` |
| 1344 | [**Search Our PPP Loan Database**](https://ppp.directory/search) | Finance | `company` | `url` | No (New) | `free-web` |
| 1345 | [**Search for Investment Fund Documents**](https://www.sedar.com/search/search_form_mf_en.htm) | Finance | `company, document` | `url` | No (New) | `free-web` |
| 1346 | [**Companies & Orgs Search Engine**](https://cse.google.com/cse?cx=72ea9d8cfefc142d3) | Business | `company` | `url` | No (New) | `free-web` |
| 1347 | [**companyresearcher**](https://companyresearcher.exa.ai/) | Business | `domain, company` | `url` | No (New) | `free-web` |
| 1348 | [**AllPeople**](https://allpeople.com/) | Business | `email, phone, location, name` | `url` | No (New) | `free-web` |
| 1349 | [**Corporation Wiki**](https://www.corporationwiki.com/) | Business | `company` | `url` | jivoi/awesome-osint:CorporationWiki | `free-web` |
| 1350 | [**PA PPP Database**](https://public.flourish.studio/visualisation/3105919/) | Business | `company` | `url` | No (New) | `free-web` |
| 1351 | [**Companies House**](https://www.gov.uk/government/organisations/companies-house) | Business | `company` | `url` | Bellingcat:Companies House | `free-web` |
| 1352 | [**Global Brownbook**](https://www.brownbook.net/) | Business | `company` | `url` | jivoi/awesome-osint:BrownBook | `free-web` |
| 1353 | [**list-org**](https://www.list-org.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1354 | [**OpenCorporates**](https://opencorporates.com/) | Business | `name, company` | `url` | Bellingcat:OpenCorporates | `free-web` |
| 1355 | [**Fylings**](https://www.fylings.com/) | Business | `company, other (transport)` | `mcp_agent` | jivoi/awesome-osint:Fylings | `free-web` |
| 1356 | [**Auregistre**](https://auregistre.fr/) | Business | `name, company, document` | `mcp_agent` | No (New) | `free-web` |
| 1357 | [**Company Records**](https://records.knowyourcustomer.com/) | Business | `ip, company` | `url` | No (New) | `free-web` |
| 1358 | [**SONAR Company Lookups**](https://getsonar.report/tools?utm_source=awesome-osint-list&utm_medium=directory&utm_campaign=directories-2026q4) | Business | `company` | `url` | No (New) | `free-web` |
| 1359 | [**Barcodepedia**](https://barcodepedia.com/) | Business | `company` | `manual` | No (New) | `free-web` |
| 1360 | [**ICIJ Offshore Leaks Database**](https://offshoreleaks.icij.org/) | Business | `email, company` | `url` | rawfilejson/awesome-osint-arsenal:ICIJ Offshore Leaks | `free-web` |
| 1361 | [**Crunchbase**](https://www.crunchbase.com/) | Business | `name, company` | `url` | rawfilejson/awesome-osint-arsenal:Crunchbase | `free-web` |
| 1362 | [**PitchBook**](https://pitchbook.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1363 | [**ZoomInfo**](https://www.zoominfo.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1364 | [**D&B Hoovers**](https://www.dnb.com/products/marketing-sales/dnb-hoovers.html) | Business | `company` | `url` | No (New) | `free-web` |
| 1365 | [**Manta**](https://www.manta.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1366 | [**craft.co**](https://craft.co/) | Business | `company` | `url` | No (New) | `free-web` |
| 1367 | [**Drevon**](https://drevon.dev/) | Business | `username, company` | `mcp_agent` | No (New) | `free-web` |
| 1368 | [**Owler**](https://www.owler.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1369 | [**XRefer**](https://www.xrefer.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1370 | [**Startup Tracker**](https://startuptracker.io/home) | Business | `company` | `url` | No (New) | `free-web` |
| 1371 | [**Shopsearchengine.com**](http://shopsearchengine.com/) | Business | `company` | `url` | No (New) | `free-web` |
| 1372 | [**RageCheck**](https://www.ragecheck.com/) | Business | `company, domain (.onion)` | `url` | No (New) | `free-web` |
| 1373 | [**LA County CA Restaurant Health Violations**](https://b2.caspio.com/dp.asp?AppKey=22341000af0b9c98ebf047f1b9f2) | Business | `company` | `url` | No (New) | `free-web` |
| 1374 | [**Kansas Restaurant Inspections**](https://b2.caspio.com/dp/a1a31000af3bac4c5e434987a857) | Business | `company` | `url` | No (New) | `free-web` |
| 1375 | [**Lexington-Fayette County KY Health Department Restaurant Inspections**](https://b2.caspio.com/dp.asp?AppKey=c8521000c641ab80b6d2448e89d9) | Business | `company` | `url` | No (New) | `free-web` |
| 1376 | [**FL Energy Money in Politics**](https://b2.caspio.com/dp.asp?AppKey=c73210001174b8c2a8d444768f5c) | Business | `company` | `url` | No (New) | `free-web` |
| 1377 | [**ValidFleetList (unknown Sail Boat database)**](https://c0eru285.caspio.com/dp/0dc330002829dcc1ad864b5bb094) | Business | `company` | `url` | No (New) | `free-web` |
| 1378 | [**Viking Rifle Series Shooter Live Results**](https://vikingrifleseries.caspio.com/dp/c8ac5000f29041f935cf42b6a641) | Business | `company` | `url` | No (New) | `free-web` |
| 1379 | [**Dato Capital**](https://en.datocapital.com/) | Business | `company, domain (.onion)` | `url` | No (New) | `free-web` |
| 1380 | [**NYPD Misconduct Complaint Database**](https://www.nyclu.org/en/campaigns/nypd-misconduct-database) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1381 | [**Openoversight**](https://openoversight.com/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1382 | [**The Philadelphia Police Misconduct Database**](https://datawrapper.dwcdn.net/3GbVI/1/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1383 | [**Maine County Law Enforcement Discipline Chart**](https://public.flourish.studio/visualisation/4443849/?utm_source=showcase&utm_campaign=visualisation/4443849) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1384 | [**Arizona LE Database - ABC15**](https://datawrapper.dwcdn.net/kkg90/6/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1385 | [**Police Complaint Lookup**](http://complaints.cuapb.org/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1386 | [**Boston Police Internal Affairs Cases, 2010-2020**](https://apps.bostonglobe.com/graphics/2020/law-enforcement/index.html?initialWidth=1029&childId=police-embed&parentTitle=Database%3A%20Search%2010%20years%27%20worth%20of%20Boston%20Police%20Department%20disciplinary%20action&parentUrl=https%3A%2F%2Fwww.bostonglobe.com%2F2020%2F11%2F24%2Fmetro%2Fheres-searchable-database-boston-police-department-internal-investigations-disciplinary-actions-more%2F) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1387 | [**Police Decertifcations Search and Report**](https://c0acu882.caspio.com/dp/07da6000e467ebc2a444430c9c1d) | Police / LE / Fed | `domain, ip` | `url` | No (New) | `free-web` |
| 1388 | [**EFF Atlas of Surveillance**](https://atlasofsurveillance.org/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1389 | [**Clearview AI US taxpayer-funded entities**](https://datawrapper.dwcdn.net/VOOIE/16/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1390 | [**Oregon DPSST Professional Standards Cases Database**](https://www.oregon.gov/dpsst/CJ/Pages/Cases.aspx) | Police / LE / Fed | `domain` | `url` | No (New) | `free-web` |
| 1391 | [**Plain View Project**](https://www.plainviewproject.org/data) | Police / LE / Fed | `username, image` | `url` | No (New) | `free-web` |
| 1392 | [**wikileaks**](https://wikileaks.org) | Police / LE / Fed | `email, other (transport)` | `url` | rawfilejson/awesome-osint-arsenal:WikiLeaks | `free-web` |
| 1393 | [**RCMP Death Search**](https://c0cqk108.caspio.com/dp/9156100036f195cdf0934662917c) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1394 | [**Policecrime.bgsu.edu**](https://policecrime.bgsu.edu/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1395 | [**Citizens Police Data Project**](https://beta.cpdp.co/) | Police / LE / Fed | `name` | `url` | No (New) | `free-web` |
| 1396 | [**Fatal Encounters**](https://fatalencounters.org/people-search/) | Police / LE / Fed | `name` | `url` | No (New) | `free-web` |
| 1397 | [**The NYPD Files**](https://projects.propublica.org/nypd-ccrb/) | Police / LE / Fed | `document` | `url` | No (New) | `free-web` |
| 1398 | [**Open Data Policing**](https://opendatapolicing.com/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1399 | [**Police Surveillance in Chicago**](https://redshiftzero.github.io/policesurveillance/) | Police / LE / Fed | `ip, location` | `url` | No (New) | `free-web` |
| 1400 | [**Mappingpoliceviolence.org**](https://mappingpoliceviolence.org/) | Police / LE / Fed | `location` | `url` | No (New) | `free-web` |
| 1401 | [**Police Protest Videos**](https://projects.propublica.org/protest-police-videos/) | Police / LE / Fed | `image` | `url` | No (New) | `free-web` |
| 1402 | [**GeorgeFloyd Protest police brutality videos**](https://docs.google.com/spreadsheets/u/1/d/1YmZeSxpz52qT-10tkCjWOwOGkQqle7Wd1P7ZM1wMW0E/htmlview?pru=AAABcql6DI8*mIHYeMnoj9XWUp3Svb_KZA#) | Police / LE / Fed | `username, location, image` | `url` | No (New) | `free-web` |
| 1403 | [**Police Body-Worn Camera Footage Access Map**](https://www.rcfp.org/resources/bodycams/) | Police / LE / Fed | `ip, location, image` | `url` | No (New) | `free-web` |
| 1404 | [**Civilian Office of Police Accountability**](https://www.chicagocopa.org/data-cases/case-portal/) | Police / LE / Fed | `ip` | `url` | No (New) | `free-web` |
| 1405 | [**Project Comport - IMPD/BPD/WPD [Datasets]**](https://www.projectcomport.org/) | Police / LE / Fed | `ip` | `url` | No (New) | `free-web` |
| 1406 | [**How many untested r@pe kits does your city police department or county sheriff’s office have?**](https://datawrapper.dwcdn.net/uOdaT/4/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1407 | [**Gun Dealer Inspections / The Trace**](https://projects.thetrace.org/inspections/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1408 | [**Secret Surveillance Catalogue**](https://theintercept.com/surveillance-catalogue/) | Police / LE / Fed | `phone` | `url` | No (New) | `free-web` |
| 1409 | [**Chicago Police Department Demographics**](https://public.flourish.studio/visualisation/1089756/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1410 | [**George Floyd - Where black people are most disproportionately killed by police**](https://public.flourish.studio/visualisation/2646234/) | Police / LE / Fed | `ip, location, name` | `url` | No (New) | `free-web` |
| 1411 | [**Iowa Cities police budgets**](https://public.flourish.studio/visualisation/3168834/) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1412 | [**TGCG Members Page**](https://c2ffn114.caspio.com/dp/e6a74000833e44e23c324a10987c) | Police / LE / Fed | `query / any` | `url` | No (New) | `free-web` |
| 1413 | [**LELU**](https://github.com/the-legal-aid-society/LELU) | Police / LE / Fed | `query / any` | `cli` | No (New) | `free-oss` |
| 1414 | [**WhosaRat.com**](https://whosarat.com/) | Informant | `query / any` | `url` | No (New) | `free-web` |
| 1415 | [**Snitch List**](https://web.archive.org/web/20200115091633/http://sniitch.com/all/) | Informant | `domain` | `url` | No (New) | `free-web` |
| 1416 | [**Michigan Resident Database**](https://www.michiganresidentdatabase.com/) | Resident Database | `name` | `url` | No (New) | `free-web` |
| 1417 | [**Ohio Resident Database**](https://www.ohioresidentdatabase.com/) | Resident Database | `name` | `url` | No (New) | `free-web` |
| 1418 | [**Florida Residents Directory**](https://www.floridaresidentsdirectory.com/) | Resident Database | `name` | `url` | No (New) | `free-web` |
| 1419 | [**North Carolina Resident Database**](https://northcarolinaresidentdatabase.com/) | Resident Database | `name` | `url` | No (New) | `free-web` |
| 1420 | [**NY Rent Regulated Building Search**](https://apps.hcr.ny.gov/BuildingSearch/) | Resident Database | `query / any` | `url` | No (New) | `free-web` |
| 1421 | [**JudyRecords**](https://www.judyrecords.com/) | Public Records | `name` | `url` | jivoi/awesome-osint:Judyrecords | `free-web` |
| 1422 | [**CourtListener**](https://www.courtlistener.com/) | Public Records | `name` | `url` | rawfilejson/awesome-osint-arsenal:Court Listener | `free-web` |
| 1423 | [**Justia**](https://www.justia.com/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1424 | [**Case.law**](https://case.law/) | Public Records | `name` | `url` | jivoi/awesome-osint:Caselaw Access Project | `free-web` |
| 1425 | [**UniCourt**](https://unicourt.com/) | Public Records | `name` | `url` | jivoi/awesome-osint:UniCourt | `free-web` |
| 1426 | [**RECAP Archive**](https://www.courtlistener.com/recap/) | Public Records | `domain, name, document` | `url` | rawfilejson/awesome-osint-arsenal:RECAP Archive | `free-web` |
| 1427 | [**Public Access to Court Electronic Records**](https://pacer.uscourts.gov/) | Public Records | `name` | `url` | rawfilejson/awesome-osint-arsenal:PACER | `free-web` |
| 1428 | [**Canadian Legal Information Institute**](https://www.canlii.org/en/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1429 | [**Supreme Court of Canada - Cases**](https://www.scc-csc.ca/case-dossier/index-eng.aspx) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1430 | [**Offender Tracking Information System (OTIS)**](https://mdocweb.state.mi.us/OTIS2/otis2.aspx) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1431 | [**New York State Prison Records**](https://stevemorse.org/prison/prison.html) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1432 | [**Texas Public Records Search**](https://publicrecords.searchsystems.net/United_States_Free_Public_Records_by_State/Texas_Public_Records/) | Public Records | `name, document` | `url` | No (New) | `free-web` |
| 1433 | [**Arrest Bookings Search and Report**](https://b2.caspio.com/dp/a1a3100009b7083c53a9405f8c6b) | Public Records | `ip, name` | `url` | No (New) | `free-web` |
| 1434 | [**Credibly Accused**](https://projects.propublica.org/credibly-accused/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1435 | [**NJParcels.com**](http://njparcels.com/property/) | Public Records | `location, name` | `url` | No (New) | `free-web` |
| 1436 | [**Social Security Death Master File**](https://ssdmf.info/) | Public Records | `username, name, document` | `url` | No (New) | `free-web` |
| 1437 | [**SortedByName.com**](https://sortedbyname.com/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1438 | [**FinalNotes Obituary Research Guide**](https://www.finalnotes.page/obituary-research-guide/) | Public Records | `name, other (transport)` | `manual` | jivoi/awesome-osint:FinalNotes Obituary Research Guide | `free-web` |
| 1439 | [**Social Security Death Index**](https://stevemorse.org/ssdi/ssdi.html) | Public Records | `username, name` | `url` | No (New) | `free-web` |
| 1440 | [**FamilySearch’s United States Record Collections**](https://stevemorse.org/fhl/websitesunitedstates.html) | Public Records | `domain, name` | `url` | No (New) | `free-web` |
| 1441 | [**Chicago Cook County Genealogy**](https://stevemorse.org/vital/cook.html) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1442 | [**BoatInfoWorld**](https://www.boatinfoworld.com/) | Public Records | `name, other (transport), document` | `manual` | No (New) | `free-web` |
| 1443 | [**Street Name Changes**](https://stevemorse.org/census/changes.html) | Public Records | `location, name` | `manual` | No (New) | `free-web` |
| 1444 | [**Brooklyn Genealogy**](http://bklyn-genealogy-info.stevemorse.org/index.html) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1445 | [**Little Rock AR Crime Search**](https://b2.caspio.com/dp.asp?AppKey=88321000961d92fc4ed343f38a0e) | Public Records | `ip, name` | `url` | No (New) | `free-web` |
| 1446 | [**New England Facts**](https://newenglandfacts.com/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1447 | [**Michigan State Records**](https://michigan.staterecords.org/) | Public Records | `name, document` | `url` | No (New) | `free-web` |
| 1448 | [**Cancelthesefunerals.com**](http://cancelthesefunerals.com/) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1449 | [**Independent fundamental Baptist sexual misconduct database**](https://datawrapper.dwcdn.net/UyECh/20/) | Public Records | `name, document` | `url` | No (New) | `free-web` |
| 1450 | [**York County PA 2017 Write in Report**](https://b2.caspio.com/dp/0a9210000bece9f2f50642ff9cac) | Public Records | `ip, name` | `url` | No (New) | `free-web` |
| 1451 | [**PA teacher salary average**](https://b2.caspio.com/dp/0a921000a059622d4771466aab79) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1452 | [**High schools that received NRA grants 2010-2016**](https://b4.caspio.com/dp/55073000c492127ebd8d4a03a06a) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1453 | [**Corrections Books Approval Search**](https://b2.caspio.com/dp/0a921000cae47f9702f44d2bb94b) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1454 | [**Wisconsin Fox River Veterans’ Grave Registration Database**](https://c3cqk813.caspio.com/dp/b201500011643c5f4c7f4bfba7d1) | Public Records | `location, name` | `url` | No (New) | `free-web` |
| 1455 | [**OH marijuana docs**](https://c0eru132.caspio.com/dp/95d310003d6c2e38182a48ef9bb2) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1456 | [**FAFSA Search and Report**](https://c0dcb948.caspio.com/dp/726780004ccd83a96316450caead) | Public Records | `ip, name` | `url` | No (New) | `free-web` |
| 1457 | [**AL Local Surety Association Directory**](https://c0gaf106.caspio.com/dp/2d4e1000c7506b7686a540d3b10f) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1458 | [**Ohio obituaries, death & marriage Search**](https://c0abe732.caspio.com/dp/679e5000cbc8c6a587bb42efa9ef) | Public Records | `domain, name` | `url` | No (New) | `free-web` |
| 1459 | [**SECO Verification of Course Attendance 2018**](https://c0esh132.caspio.com/dp/9040200005c29c35a74342e2b357) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1460 | [**IUS The Horizon Search and Report**](https://c0acy802.caspio.com/dp/cf3b6000f61f1e0724984cb28f5c) | Public Records | `domain, ip, name` | `url` | No (New) | `free-web` |
| 1461 | [**Katrina Spending Search**](https://b2.caspio.com/dp/a4321000cb4905373d1946e5b33f) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1462 | [**AR College University 2017 Salaries**](https://b2.caspio.com/dp.asp?AppKey=883210005c5e51279b424364aab2) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1463 | [**The Weapons ID Database**](http://www.smallarmssurvey.org/weapons-and-markets/tools/weapons-id-database.html) | Public Records | `name` | `url` | No (New) | `free-web` |
| 1464 | [**data.occrp.org**](https://data.occrp.org/) | Government | `email, domain` | `url` | No (New) | `free-web` |
| 1465 | [**The Pegasus Project / OCCRP**](https://cdn.occrp.org/projects/project-p/#/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1466 | [**COP26 registered attendees**](https://datawrapper.dwcdn.net/UCUWs/3/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1467 | [**MuckRock**](https://www.muckrock.com/) | Government | `document` | `url` | No (New) | `free-web` |
| 1468 | [**GovSalaries**](https://govsalaries.com/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1469 | [**Openpayrolls.com**](https://openpayrolls.com/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1470 | [**SeeThroughNY :: Pensions**](https://www.seethroughny.net/pensions) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1471 | [**Scotussearch.com**](https://www.scotussearch.com/) | Government | `name` | `url` | No (New) | `free-web` |
| 1472 | [**Nonprofit Explorer**](https://projects.propublica.org/nonprofits/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1473 | [**Coronavirus Bailouts**](https://projects.propublica.org/coronavirus/bailouts/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1474 | [**Nursing Home Inspect**](https://projects.propublica.org/nursing-homes/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1475 | [**Macron Campaign Emails**](https://wikileaks.org/macron-emails/) | Government | `email, domain` | `url` | No (New) | `free-web` |
| 1476 | [**DNC email database**](https://wikileaks.org/dnc-emails/) | Government | `email, domain, image` | `url` | No (New) | `free-web` |
| 1477 | [**GI Files**](https://search.wikileaks.org/gifiles/) | Government | `email, domain, company, document` | `url` | No (New) | `free-web` |
| 1478 | [**AKP email database/**](https://wikileaks.org/akp-emails/) | Government | `email, domain` | `url` | No (New) | `free-web` |
| 1479 | [**LittleSis**](https://littlesis.org/) | Government | `ip, location, company` | `url` | No (New) | `free-web` |
| 1480 | [**FederalRegister.gov**](https://www.federalregister.gov/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1481 | [**USAspending.gov**](https://www.usaspending.gov/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1482 | [**CapitolBids**](https://capitolbids.com/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1483 | [**GovInfo.gov**](https://www.govinfo.gov/) | Government | `other (transport)` | `url` | No (New) | `free-web` |
| 1484 | [**SEC EDGAR**](https://www.sec.gov/edgar/searchedgar/companysearch.html) | Government | `company` | `url` | rawfilejson/awesome-osint-arsenal:SEC EDGAR | `free-web` |
| 1485 | [**OpenSecrets**](https://www.opensecrets.org/) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1486 | [**FollowTheMoney**](https://www.followthemoney.org/) | Government | `query / any` | `url` | osintshifu:FollowTheMoney | `free-web` |
| 1487 | [**OppIntell**](https://oppintell.com/) | Government | `document` | `manual` | No (New) | `freemium / free-tier` |
| 1488 | [**Regulations.gov**](https://www.regulations.gov/) | Government | `document` | `url` | No (New) | `free-web` |
| 1489 | [**Lexington KY Employee Salaries 2021**](https://c0ect130.caspio.com/dp/c852100055664d756c6e441aa963) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1490 | [**Greater Sacramento Area Public Salaries**](https://b2.caspio.com/dp/c48210000605c38aa22f4080a1be) | Government | `domain (.onion)` | `url` | No (New) | `free-web` |
| 1491 | [**Illinois Public Salaries**](https://c0ctb111.caspio.com/dp/1a7210001e4dbabdb7204962bc03) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1492 | [**St. Louis County salaries fiscal 2020**](https://c0bkr141.caspio.com/dp/936b1000d0c132c8cbbb4f0c8c1f) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1493 | [**Milwaukee Wisconsin City Employee Salaries 2019**](https://c0ebl104.caspio.com/dp/eab010008ed5ca97d7404269bf89) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1494 | [**Texas Local Superintendent Salaries Search and Report**](https://b3.caspio.com/dp/5a5b1000b41b35162a3844b4b7ec) | Government | `ip` | `url` | No (New) | `free-web` |
| 1495 | [**Baytown TX Employee Directory**](https://c0ctb134.caspio.com/dp/c5f5200097e7aef4edb54e09bd5e) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1496 | [**MA Middlesex County City employee salary 2019**](https://c0eib112.caspio.com/dp/6ee01000497ba7e2d63b46229a99) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1497 | [**KY State Salary 2019**](https://c0ect130.caspio.com/dp/c8521000065e102da08c40e696ad) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1498 | [**UKY Salaries 2019**](https://c0ect130.caspio.com/dp/c8521000eca729c2125e46c487fd) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1499 | [**Mobile AL Salaries Search and Report**](https://b2.caspio.com/dp/362210004ae292fb5cf34f0fb079) | Government | `ip` | `url` | No (New) | `free-web` |
| 1500 | [**NC State Government Salaries Search and Report**](https://b2.caspio.com/dp/96073000345d59bc5b1744109afe) | Government | `ip` | `url` | No (New) | `free-web` |
| 1501 | [**NC State Employee Overtime 2018 Search and Report**](https://c0eib112.caspio.com/dp/6ee01000325ae85bbfe24ade9bea) | Government | `ip` | `url` | No (New) | `free-web` |
| 1502 | [**PA 2017 Certificate Actions (Education)**](https://b2.caspio.com/dp/0a9210006dbe656876084f9b9f59) | Government | `domain, domain (.onion)` | `url` | No (New) | `free-web` |
| 1503 | [**First Philadelphia Preparatory Charter School Staff Public Release 2017**](https://b2.caspio.com/dp/0a921000842668d3d3e644d2bd8f) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1504 | [**PA School Districts Deeds user-facing web search**](https://b2.caspio.com/dp/0a92100000938817df46468fa2a0) | Government | `domain` | `url` | No (New) | `free-web` |
| 1505 | [**PA Perry County 2017 Compensation Search and Report**](https://b2.caspio.com/dp/0a921000e05cf4b592b245aeae20) | Government | `ip` | `url` | No (New) | `free-web` |
| 1506 | [**Gettysburg PA Adams County 2017 Payroll Search and Report**](https://b2.caspio.com/dp/0a9210006f0ddf22afd8417f9711) | Government | `ip` | `url` | No (New) | `free-web` |
| 1507 | [**Lebanon County PA 2017 Search and Report**](https://b2.caspio.com/dp/0a9210001cc98f2f21004ce4a3d4) | Government | `ip` | `url` | No (New) | `free-web` |
| 1508 | [**Dauphin County PA 2017 Compensation**](https://b2.caspio.com/dp/0a921000a2f20d556db84221a92c) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1509 | [**York City PA Compensation**](https://b2.caspio.com/dp/0a92100001903125816c4d34a37a) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1510 | [**York County VA 2017 Public Salaries**](https://b2.caspio.com/dp/0a921000b12e238357df42e7affc) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1511 | [**OH Court Costs**](https://b2.caspio.com/dp/95d31000da9841d5980644c98761) | Government | `name` | `url` | No (New) | `free-web` |
| 1512 | [**German Gov Employee Database (Unknown)**](https://c0acz339.caspio.com/dp/E171600054612b9f79fb4ddf8f2b) | Government | `name` | `url` | No (New) | `free-web` |
| 1513 | [**Brazilian Address CEP Search and Report**](https://c2abn462.caspio.com/dp/6c2d80006c6adb825b3b45079cb8) | Government | `ip, location` | `url` | No (New) | `free-web` |
| 1514 | [**Darpan NGO Search**](https://c7ect427.caspio.com/dp/c45e900062d54a7f263942979465) | Government | `ip` | `url` | No (New) | `free-web` |
| 1515 | [**UNC System employees with the biggest paychecks**](https://c0dzk127.caspio.com/dp/b95b1000e0821c125a8a43cd9cc1) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1516 | [**HEALTHCARE EDUCATION PROVIDERS**](https://c3dug085.caspio.com/dp/1fec4000740ace75fdb94ec5bca5) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1517 | [**Cal Poly Email Search**](https://c0acw966.caspio.com/dp/5dbe60009c7190a3b0bb407eaea0) | Government | `email` | `url` | No (New) | `free-web` |
| 1518 | [**Dutchess and Ulster bridge safety ratings 2015**](https://b2.caspio.com/dp.asp?AppKey=996f1000109b0cd3b24b408daf60) | Government | `ip` | `url` | No (New) | `free-web` |
| 1519 | [**Lou Barletta 2017 Donors**](https://b2.caspio.com/dp/0a9210001cdd2eaac90941488478) | Government | `company` | `url` | No (New) | `free-web` |
| 1520 | [**Worcester MA Employee Gross Pay**](https://c0acu481.caspio.com/dp/e0536000108787410ed749fdb240) | Government | `query / any` | `url` | No (New) | `free-web` |
| 1521 | [**Insider Express (Canada)**](https://insiderexpress.ca/) | Government | `name, company, domain (.onion)` | `url` | No (New) | `free-web` |
| 1522 | [**Cryptome / WikiLeaks**](https://cryptome.org/) | Government | `email, domain, wallet, document` | `url` | rawfilejson/awesome-osint-arsenal:Cryptome | `free-web` |
| 1523 | [**CarVertical**](https://www.carvertical.com/) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1524 | [**EpicVIN**](https://epicvin.com/) | Vehicle / Transportation | `ip, other (transport)` | `url` | jivoi/awesome-osint:EpicVIN | `free-web` |
| 1525 | [**VINCheck.info**](https://vincheck.info/) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1526 | [**iSeeCars**](https://www.iseecars.com/vin) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1527 | [**CARFAX**](https://www.carfax.com/) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1528 | [**Bumper**](https://www.bumper.com/) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1529 | [**VehicleHistory.com**](https://www.vehiclehistory.com/) | Vehicle / Transportation | `ip, other (transport)` | `url` | No (New) | `free-web` |
| 1530 | [**On-Chain-Investigations-Tools-List**](https://github.com/OffcierCia/On-Chain-Investigations-Tools-List) | Blockchain / Crypto Investigation | `wallet` | `cli` | HuffmanMainNode/Curated-Modern-OSINT-Tools:OffcierCia/On-Chain-Investigations-Tools-List | `free-oss` |
| 1531 | [**Chainalysis**](https://www.chainalysis.com/) | Blockchain / Crypto Investigation | `wallet` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Chainalysis | `paid / commercial` |
| 1532 | [**Elliptic**](https://www.elliptic.co/) | Blockchain / Crypto Investigation | `wallet` | `excluded_paid` | rawfilejson/awesome-osint-arsenal:Elliptic | `paid / commercial` |
| 1533 | [**Crystal Blockchain**](https://crystalblockchain.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1534 | [**CryptoAML**](https://cryptoaml.ai) | Blockchain / Crypto Investigation | `username, domain, company, wallet` | `manual` | No (New) | `free-web` |
| 1535 | [**OXT.me**](https://oxt.me/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:OXT.me; rawfilejson/awesome-osint-arsenal:OXT (OpenXt) | `free-web` |
| 1536 | [**WalletExplorer**](https://www.walletexplorer.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:WalletExplorer | `free-web` |
| 1537 | [**BTC Parser**](https://btcparser.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1538 | [**Breadcrumbs**](https://www.breadcrumbs.app/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:Breadcrumbs | `free-web` |
| 1539 | [**Fenrir**](https://www.usefenrir.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1540 | [**Nansen**](https://www.nansen.ai/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1541 | [**Arkham Intelligence**](https://www.arkhamintelligence.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:Arkham Intelligence | `free-web` |
| 1542 | [**Chainabuse**](https://www.chainabuse.com/) | Blockchain / Crypto Investigation | `ip, location, wallet` | `url` | rawfilejson/awesome-osint-arsenal:Chainabuse | `free-web` |
| 1543 | [**ScamAlert**](https://scam-alert.io/) | Blockchain / Crypto Investigation | `location, wallet` | `url` | No (New) | `free-web` |
| 1544 | [**BitRef**](https://bitref.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1545 | [**Ethplorer**](https://ethplorer.io/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1546 | [**Solscan**](https://solscan.io/) | Blockchain / Crypto Investigation | `wallet` | `url` | No (New) | `free-web` |
| 1547 | [**Polygonscan**](https://polygonscan.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:PolygonScan | `free-web` |
| 1548 | [**BSCScan**](https://bscscan.com/) | Blockchain / Crypto Investigation | `wallet` | `url` | rawfilejson/awesome-osint-arsenal:BscScan | `free-web` |
| 1549 | [**Gotanda**](https://github.com/hash1da1/gotanda) | OSINT Frameworks & Browser Tools | `ip` | `cli` | No (New) | `free-oss` |
| 1550 | [**OSINT Framework**](https://osintframework.com/) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | Core:OSINT Framework | `free-web` |
| 1551 | [**IntelTechniques Tools**](https://inteltechniques.com/tools/) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | No (New) | `free-web` |
| 1552 | [**OSINT.link**](https://osint.link/) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | No (New) | `free-web` |
| 1553 | [**Aware-Online**](https://www.aware-online.com/en/osint-tools/) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | jivoi/awesome-osint:Aware-online.com | `free-web` |
| 1554 | [**Bellingcat's Online Investigation Toolkit**](https://docs.google.com/spreadsheets/d/18rtqh8EG2q1xBo2cLNyhIDuK9jrPGwYr9DI2UncoqJQ/) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | Core:Bellingcat's Online Investigation Toolkit; rawfilejson/awesome-osint-arsenal:Bellingcat OSINT Toolkit | `free-web` |
| 1555 | [**OSINT Combine**](https://www.osintcombine.com/tools) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | No (New) | `free-web` |
| 1556 | [**Start.me OSINT**](https://start.me/p/DPYPMz/the-ultimate-osint-collection) | OSINT Frameworks & Browser Tools > OSINT Frameworks | `query / any` | `url` | Astrosp/Awesome-OSINT-List:The Ultimate OSINT Collection | `free-web` |
| 1557 | [**Mitaka**](https://github.com/ninoseki/mitaka) | OSINT Frameworks & Browser Tools > Browser Extensions | `query / any` | `cli` | osintshifu:Mitaka | `free-oss` |
| 1558 | [**OSINT-SPY**](https://github.com/SharadKumar97/OSINT-SPY) | OSINT Frameworks & Browser Tools > Browser Extensions | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:OSINT-SPY | `free-oss` |
| 1559 | [**Hunchly**](https://www.hunch.ly/) | OSINT Frameworks & Browser Tools > Browser Extensions | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Hunchly | `free-web` |
| 1560 | [**User-Agent Switcher**](https://add0n.com/useragent-switcher.html) | OSINT Frameworks & Browser Tools > Browser Extensions | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:User-Agent Switcher | `free-web` |
| 1561 | [**Shodan Extension**](https://chrome.google.com/webstore/detail/shodan/jjalcfnidlmpjhdfepjhjbhnhkbgleap) | OSINT Frameworks & Browser Tools > Browser Extensions | `ip` | `manual` | No (New) | `free-web` |
| 1562 | [**Clearbit Connect**](https://clearbit.com/resources/tools/connect) | OSINT Frameworks & Browser Tools > Browser Extensions | `email` | `manual` | rawfilejson/awesome-osint-arsenal:Clearbit Connect | `free-web` |
| 1563 | [**Tor Browser**](https://www.torproject.org/download/) | OSINT Frameworks & Browser Tools > Privacy Browsers | `ip, domain (.onion)` | `url` | rawfilejson/awesome-osint-arsenal:Tor Browser; Astrosp/Awesome-OSINT-List:The Tor Project | `free-web` |
| 1564 | [**Brave Browser**](https://brave.com/) | OSINT Frameworks & Browser Tools > Privacy Browsers | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Brave Browser | `free-web` |
| 1565 | [**Mullvad Browser**](https://mullvad.net/en/browser) | OSINT Frameworks & Browser Tools > Privacy Browsers | `domain (.onion)` | `url` | jivoi/awesome-osint:Mullvad Browser | `free-web` |
| 1566 | [**Firefox Focus**](https://www.mozilla.org/en-US/firefox/browsers/mobile/focus/) | OSINT Frameworks & Browser Tools > Privacy Browsers | `query / any` | `url` | No (New) | `free-web` |
| 1567 | [**Donut Browser**](https://donutbrowser.com/) | OSINT Frameworks & Browser Tools > Privacy Browsers | `name, document` | `manual` | No (New) | `free-web` |
| 1568 | [**Google Scholar**](https://scholar.google.com/) | Academic & Research Databases | `query / any` | `url` | IntelTechniques:Google Scholar | `free-web` |
| 1569 | [**Semantic Scholar**](https://www.semanticscholar.org/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1570 | [**ResearchGate**](https://www.researchgate.net/) | Academic & Research Databases | `username, ip` | `url` | jivoi/awesome-osint:Research Gate | `free-web` |
| 1571 | [**Academia.edu**](https://www.academia.edu/) | Academic & Research Databases | `query / any` | `url` | jivoi/awesome-osint:Academia | `free-web` |
| 1572 | [**JSTOR**](https://www.jstor.org/) | Academic & Research Databases | `domain (.onion)` | `url` | jivoi/awesome-osint:JSTOR | `free-web` |
| 1573 | [**PubMed**](https://pubmed.ncbi.nlm.nih.gov/) | Academic & Research Databases | `query / any` | `url` | jivoi/awesome-osint:PubMed | `free-web` |
| 1574 | [**SSRN**](https://www.ssrn.com/) | Academic & Research Databases | `username, ip` | `url` | No (New) | `free-web` |
| 1575 | [**CiteSeerX**](https://citeseerx.ist.psu.edu/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1576 | [**CORE**](https://core.ac.uk/) | Academic & Research Databases | `query / any` | `url` | jivoi/awesome-osint:Core | `free-web` |
| 1577 | [**BASE**](https://www.base-search.net/) | Academic & Research Databases | `query / any` | `url` | jivoi/awesome-osint:Base | `free-web` |
| 1578 | [**WorldCat**](https://www.worldcat.org/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1579 | [**ORCID**](https://orcid.org/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1580 | [**Crossref**](https://www.crossref.org/) | Academic & Research Databases | `document` | `manual` | Astrosp/Awesome-OSINT-List:Crossref | `free-web` |
| 1581 | [**Dimensions**](https://www.dimensions.ai/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1582 | [**IEEE Xplore**](https://ieeexplore.ieee.org/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1583 | [**arXiv.org**](https://arxiv.org/) | Academic & Research Databases | `domain` | `url` | Astrosp/Awesome-OSINT-List:arXiv.org | `free-web` |
| 1584 | [**Sci-Hub**](https://sci-hub.st/) | Academic & Research Databases | `query / any` | `url` | Astrosp/Awesome-OSINT-List:Sci-Hub | `free-web` |
| 1585 | [**Libgen.fun**](https://libgen.fun/) | Academic & Research Databases | `query / any` | `url` | No (New) | `free-web` |
| 1586 | [**PDF Drive**](https://www.pdfdrive.com/) | Academic & Research Databases | `document` | `url` | No (New) | `free-web` |
| 1587 | [**Project Gutenberg**](https://www.gutenberg.org/) | Academic & Research Databases | `domain` | `url` | No (New) | `free-web` |
| 1588 | [**Shadowlibraries.github.io**](https://shadowlibraries.github.io/) | Academic & Research Databases | `username, location` | `manual` | No (New) | `free-web` |
| 1589 | [**Anna's Archive**](https://annas-archive.li) | Academic & Research Databases | `domain, location` | `url` | Astrosp/Awesome-OSINT-List:annas-archive | `free-web` |
| 1590 | [**DFIR Diva**](https://dfirdiva.com/) | OSINT Training / Learning | `domain` | `reference` | No (New) | `reference / learning` |
| 1591 | [**OSINT Curious 10 Minute Tips**](https://www.youtube.com/@OSINTCurious) | OSINT Training / Learning | `domain, ip, image` | `reference` | No (New) | `reference / learning` |
| 1592 | [**SANS OSINT**](https://www.sans.org/cyber-security-courses/open-source-intelligence-gathering/) | OSINT Training / Learning | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:SANS OSINT | `reference / learning` |
| 1593 | [**TCM Security OSINT**](https://academy.tcm-sec.com/p/osint-fundamentals) | OSINT Training / Learning | `query / any` | `reference` | No (New) | `reference / learning` |
| 1594 | [**OSINT Dojo**](https://www.osintdojo.com/) | OSINT Training / Learning | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:OSINT Dojo | `reference / learning` |
| 1595 | [**Trace Labs**](https://www.tracelabs.org/) | OSINT Training / Learning | `name` | `reference` | rawfilejson/awesome-osint-arsenal:Trace Labs OSINT VM | `reference / learning` |
| 1596 | [**Sector035 OSINT Quiz**](https://quiz.sector035.nl/) | OSINT Training / Learning | `query / any` | `reference` | No (New) | `reference / learning` |
| 1597 | [**Geoguessr**](https://www.geoguessr.com/) | OSINT Training / Learning | `location` | `reference` | rawfilejson/awesome-osint-arsenal:GeoGuessr | `reference / learning` |
| 1598 | [**Sourcing Games**](https://sourcing.games/) | OSINT Training / Learning | `query / any` | `reference` | No (New) | `reference / learning` |
| 1599 | [**HackTheBox OSINT**](https://www.hackthebox.com/) | OSINT Training / Learning | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:Hack The Box | `reference / learning` |
| 1600 | [**TryHackMe OSINT**](https://tryhackme.com/) | OSINT Training / Learning | `query / any` | `reference` | rawfilejson/awesome-osint-arsenal:TryHackMe | `reference / learning` |
| 1601 | [**CyberDefenders**](https://cyberdefenders.org/) | OSINT Training / Learning | `query / any` | `reference` | No (New) | `reference / learning` |
| 1602 | [**Sofia Santos OSINT Exercises**](https://gralhix.com/list-of-osint-exercises/) | OSINT Training / Learning | `query / any` | `reference` | No (New) | `reference / learning` |
| 1603 | [**Bellingcat Challenges**](https://challenge.bellingcat.com/) | OSINT Training / Learning | `location` | `reference` | No (New) | `reference / learning` |
| 1604 | [**FMHY**](https://fmhy.net/) | Free Media & Software Directories | `image` | `url` | No (New) | `free-web` |
| 1605 | [**Piracy Megathread**](https://rentry.org/megathread) | Free Media & Software Directories | `image` | `manual` | No (New) | `free-web` |
| 1606 | [**Awesome Piracy**](https://shakil-shahadat.github.io/awesome-piracy/) | Free Media & Software Directories | `domain, image` | `url` | No (New) | `free-web` |
| 1607 | [**Champagne Piracy Wiki**](https://champagne.pages.dev/) | Free Media & Software Directories | `image` | `url` | No (New) | `free-web` |
| 1608 | [**MediaSavvy**](https://mediasavvy.pages.dev/) | Free Media & Software Directories | `image` | `url` | No (New) | `free-web` |
| 1609 | [**Ripped**](https://ripped.guide/) | Free Media & Software Directories | `domain, image` | `url` | No (New) | `free-web` |
| 1610 | [**Wiki Index**](https://wiki-index.pages.dev/) | Free Media & Software Directories | `image` | `url` | No (New) | `free-web` |
| 1611 | [**HackerOne**](https://www.hackerone.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:HackerOne | `free-web` |
| 1612 | [**Bugcrowd**](https://www.bugcrowd.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Bugcrowd | `free-web` |
| 1613 | [**Intigriti**](https://www.intigriti.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Intigriti | `free-web` |
| 1614 | [**YesWeHack**](https://www.yeswehack.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:YesWeHack | `free-web` |
| 1615 | [**Synack**](https://www.synack.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Synack | `free-web` |
| 1616 | [**Cobalt**](https://www.cobalt.io/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | No (New) | `free-web` |
| 1617 | [**HackenProof**](https://hackenproof.com/) | Bug Bounty / Security Research > Bug Bounty Platforms | `wallet` | `url` | No (New) | `free-web` |
| 1618 | [**BugBase**](https://bugbase.in/) | Bug Bounty / Security Research > Bug Bounty Platforms | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Bugbase | `free-web` |
| 1619 | [**Burp Suite**](https://portswigger.net/burp) | Bug Bounty / Security Research > Web Security Testing | `domain` | `url` | rawfilejson/awesome-osint-arsenal:Burp Suite | `free-web` |
| 1620 | [**OWASP ZAP**](https://www.zaproxy.org/) | Bug Bounty / Security Research > Web Security Testing | `domain` | `url` | rawfilejson/awesome-osint-arsenal:OWASP ZAP | `free-web` |
| 1621 | [**Caido**](https://caido.io/) | Bug Bounty / Security Research > Web Security Testing | `domain` | `url` | No (New) | `free-web` |
| 1622 | [**Mitmproxy**](https://mitmproxy.org/) | Bug Bounty / Security Research > Web Security Testing | `domain` | `url` | rawfilejson/awesome-osint-arsenal:mitmproxy | `free-web` |
| 1623 | [**w3af**](https://github.com/andresriancho/w3af) | Bug Bounty / Security Research > Web Security Testing | `domain` | `cli` | No (New) | `free-oss` |
| 1624 | [**Wapiti**](https://wapiti-scanner.github.io/) | Bug Bounty / Security Research > Web Security Testing | `domain` | `url` | No (New) | `free-web` |
| 1625 | [**XSStrike**](https://github.com/s0md3v/XSStrike) | Bug Bounty / Security Research > Web Security Testing | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:XSStrike | `free-oss` |
| 1626 | [**SQLMap**](https://sqlmap.org/) | Bug Bounty / Security Research > Web Security Testing | `domain, location` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:SQLMap | `out-of-scope (offensive/exploitation)` |
| 1627 | [**Commix**](https://github.com/commixproject/commix) | Bug Bounty / Security Research > Web Security Testing | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:Commix | `free-oss` |
| 1628 | [**NoSQLMap**](https://github.com/codingo/NoSQLMap) | Bug Bounty / Security Research > Web Security Testing | `domain, location` | `cli` | rawfilejson/awesome-osint-arsenal:NoSQLMap | `free-oss` |
| 1629 | [**Shodan**](https://www.shodan.io/) | Bug Bounty / Security Research > Attack Surface Discovery | `ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Shodan | `free-web` |
| 1630 | [**Censys**](https://censys.io/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | rawfilejson/awesome-osint-arsenal:Censys | `free-web` |
| 1631 | [**FOFA**](https://fofa.info/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | rawfilejson/awesome-osint-arsenal:FOFA | `free-web` |
| 1632 | [**ZoomEye**](https://www.zoomeye.org/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | rawfilejson/awesome-osint-arsenal:ZoomEye | `free-web` |
| 1633 | [**Hunter.how**](https://hunter.how/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | rawfilejson/awesome-osint-arsenal:Hunter.how; jivoi/awesome-osint:Hunter Search Engine | `free-web` |
| 1634 | [**Quake**](https://quake.360.net/) | Bug Bounty / Security Research > Attack Surface Discovery | `ip, location, image` | `url` | rawfilejson/awesome-osint-arsenal:Quake (360.cn) | `free-web` |
| 1635 | [**Criminal IP**](https://www.criminalip.io/) | Bug Bounty / Security Research > Attack Surface Discovery | `ip, image` | `url` | rawfilejson/awesome-osint-arsenal:Criminal IP | `free-web` |
| 1636 | [**FullHunt**](https://fullhunt.io/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | rawfilejson/awesome-osint-arsenal:FullHunt | `free-web` |
| 1637 | [**Netlas**](https://netlas.io/) | Bug Bounty / Security Research > Attack Surface Discovery | `image` | `url` | No (New) | `free-web` |
| 1638 | [**Cerast Intelligence**](https://search.cerast-intelligence.com/) | Bug Bounty / Security Research > Attack Surface Discovery | `domain, image` | `url` | jivoi/awesome-osint:Cerast Intelligence | `free-web` |
| 1639 | [**Amass**](https://github.com/owasp-amass/amass) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `location, image` | `cli` | Core:Amass; osintshifu:Amass | `free-oss` |
| 1640 | [**Subfinder**](https://github.com/projectdiscovery/subfinder) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | Core:Subfinder; osintshifu:Subfinder | `free-oss` |
| 1641 | [**Assetfinder**](https://github.com/tomnomnom/assetfinder) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:assetfinder | `free-oss` |
| 1642 | [**Sublist3r**](https://github.com/aboul3la/Sublist3r) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:Sublist3r | `free-oss` |
| 1643 | [**Knock**](https://github.com/guelfoweb/knock) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:knock | `free-oss` |
| 1644 | [**Shuffledns**](https://github.com/projectdiscovery/shuffledns) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:shuffledns | `free-oss` |
| 1645 | [**DNSRecon**](https://github.com/darkoperator/dnsrecon) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:dnsrecon | `free-oss` |
| 1646 | [**MassDNS**](https://github.com/blechschmidt/massdns) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain` | `cli` | osintshifu:MassDNS | `free-oss` |
| 1647 | [**Fierce**](https://github.com/mschwager/fierce) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `domain, ip` | `cli` | No (New) | `free-oss` |
| 1648 | [**Chaos**](https://chaos.projectdiscovery.io/) | Bug Bounty / Security Research > Reconnaissance & Enumeration | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Public Bug Bounty Programs (chaos) | `free-web` |
| 1649 | [**Nuclei**](https://github.com/projectdiscovery/nuclei) | Bug Bounty / Security Research > Vulnerability Scanning | `wallet, other (transport)` | `cli` | rawfilejson/awesome-osint-arsenal:Nuclei | `free-oss` |
| 1650 | [**OpenVAS**](https://www.openvas.org/) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:OpenVAS | `free-web` |
| 1651 | [**Nikto**](https://github.com/sullo/nikto) | Bug Bounty / Security Research > Vulnerability Scanning | `domain, document` | `cli` | rawfilejson/awesome-osint-arsenal:Nikto | `free-oss` |
| 1652 | [**Nessus**](https://www.tenable.com/products/nessus) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | No (New) | `free-web` |
| 1653 | [**Acunetix**](https://www.acunetix.com/) | Bug Bounty / Security Research > Vulnerability Scanning | `domain` | `url` | No (New) | `free-web` |
| 1654 | [**Qualys**](https://www.qualys.com/) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | No (New) | `free-web` |
| 1655 | [**Nmap**](https://nmap.org/) | Bug Bounty / Security Research > Vulnerability Scanning | `ip, location` | `url` | rawfilejson/awesome-osint-arsenal:Nmap | `free-web` |
| 1656 | [**WPScan**](https://wpscan.com/) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:WPScan | `free-web` |
| 1657 | [**Retire.js**](https://retirejs.github.io/retire.js/) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | No (New) | `free-web` |
| 1658 | [**Snyk**](https://snyk.io/) | Bug Bounty / Security Research > Vulnerability Scanning | `query / any` | `url` | No (New) | `free-web` |
| 1659 | [**CVE Integrate**](https://cve.integrate.com.mo/) | Bug Bounty / Security Research > Vulnerability Scanning | `ip` | `url` | No (New) | `free-web` |
| 1660 | [**CVE PoC Search**](https://labs.jamessawyer.co.uk/cves/) | Bug Bounty / Security Research > Vulnerability Scanning | `username, ip` | `url` | No (New) | `free-web` |
| 1661 | [**GRIMZ**](https://grimz.no-do.dev/) | Bug Bounty / Security Research > Vulnerability Scanning | `ip, location` | `manual` | No (New) | `freemium / free-tier` |
| 1662 | [**ffuf**](https://github.com/ffuf/ffuf) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:ffuf | `free-oss` |
| 1663 | [**Gobuster**](https://github.com/OJ/gobuster) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `domain, document` | `cli` | rawfilejson/awesome-osint-arsenal:Gobuster | `free-oss` |
| 1664 | [**Feroxbuster**](https://github.com/epi052/feroxbuster) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:Feroxbuster | `free-oss` |
| 1665 | [**Dirsearch**](https://github.com/maurosoria/dirsearch) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:dirsearch | `free-oss` |
| 1666 | [**DirBuster**](https://www.owasp.org/index.php/Category:OWASP_DirBuster_Project) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `document` | `url` | No (New) | `free-web` |
| 1667 | [**Wfuzz**](https://github.com/xmendez/wfuzz) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `domain` | `cli` | rawfilejson/awesome-osint-arsenal:Wfuzz | `free-oss` |
| 1668 | [**SecLists**](https://github.com/danielmiessler/SecLists) | Bug Bounty / Security Research > Content Discovery & Fuzzing | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:SecLists | `free-oss` |
| 1669 | [**Postman**](https://www.postman.com/) | Bug Bounty / Security Research > API Security Testing | `query / any` | `url` | No (New) | `free-web` |
| 1670 | [**Insomnia**](https://insomnia.rest/) | Bug Bounty / Security Research > API Security Testing | `query / any` | `url` | No (New) | `free-web` |
| 1671 | [**Arjun**](https://github.com/s0md3v/Arjun) | Bug Bounty / Security Research > API Security Testing | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:Arjun | `free-oss` |
| 1672 | [**ParamSpider**](https://github.com/devanshbatham/ParamSpider) | Bug Bounty / Security Research > API Security Testing | `domain` | `cli` | osintshifu:ParamSpider | `free-oss` |
| 1673 | [**Kiterunner**](https://github.com/assetnote/kiterunner) | Bug Bounty / Security Research > API Security Testing | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:kiterunner | `free-oss` |
| 1674 | [**OWASP API Security Top 10**](https://owasp.org/www-project-api-security/) | Bug Bounty / Security Research > API Security Testing | `document` | `manual` | No (New) | `free-web` |
| 1675 | [**Metasploit**](https://www.metasploit.com/) | Bug Bounty / Security Research > Exploitation Frameworks | `query / any` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:Metasploit | `out-of-scope (offensive/exploitation)` |
| 1676 | [**ExploitDB**](https://www.exploit-db.com/) | Bug Bounty / Security Research > Exploitation Frameworks | `query / any` | `blocked_policy` | rawfilejson/awesome-osint-arsenal:ExploitDB | `out-of-scope (offensive/exploitation)` |
| 1677 | [**Searchsploit**](https://www.exploit-db.com/searchsploit) | Bug Bounty / Security Research > Exploitation Frameworks | `query / any` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1678 | [**BeEF**](https://beefproject.com/) | Bug Bounty / Security Research > Exploitation Frameworks | `domain` | `blocked_policy` | No (New) | `out-of-scope (offensive/exploitation)` |
| 1679 | [**MobSF**](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Bug Bounty / Security Research > Mobile Security | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:MobSF | `free-oss` |
| 1680 | [**Frida**](https://frida.re/) | Bug Bounty / Security Research > Mobile Security | `query / any` | `url` | rawfilejson/awesome-osint-arsenal:Frida | `free-web` |
| 1681 | [**Objection**](https://github.com/sensepost/objection) | Bug Bounty / Security Research > Mobile Security | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:Objection | `free-oss` |
| 1682 | [**APKTool**](https://ibotpeaches.github.io/Apktool/) | Bug Bounty / Security Research > Mobile Security | `document` | `url` | rawfilejson/awesome-osint-arsenal:Apktool | `free-web` |
| 1683 | [**Jadx**](https://github.com/skylot/jadx) | Bug Bounty / Security Research > Mobile Security | `query / any` | `cli` | rawfilejson/awesome-osint-arsenal:jadx | `free-oss` |
| 1684 | [**PlexTrac**](https://plextrac.com/) | Bug Bounty / Security Research > Reporting & Collaboration | `ip` | `excluded_paid` | No (New) | `paid / commercial` |
| 1685 | [**Dradis**](https://dradisframework.com/) | Bug Bounty / Security Research > Reporting & Collaboration | `ip` | `url` | No (New) | `free-web` |
| 1686 | [**Faraday**](https://github.com/infobyte/faraday) | Bug Bounty / Security Research > Reporting & Collaboration | `ip` | `cli` | No (New) | `free-oss` |
| 1687 | [**Reconness**](https://github.com/reconness/reconness) | Bug Bounty / Security Research > Reporting & Collaboration | `domain, ip` | `cli` | No (New) | `free-oss` |
| 1688 | [**HackerOne Hacktivity**](https://hackerone.com/hacktivity) | Bug Bounty / Security Research > Bug Bounty Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 1689 | [**PentesterLand Bug Bounty Writeups**](https://pentester.land/list-of-bug-bounty-writeups.html) | Bug Bounty / Security Research > Bug Bounty Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 1690 | [**Awesome Bug Bounty**](https://github.com/djadmin/awesome-bug-bounty) | Bug Bounty / Security Research > Bug Bounty Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 1691 | [**Bug Bounty Forum**](https://bugbountyforum.com/) | Bug Bounty / Security Research > Bug Bounty Resources | `query / any` | `reference` | No (New) | `reference / learning` |
| 1692 | [**PortSwigger Research**](https://portswigger.net/research) | Bug Bounty / Security Research > Bug Bounty Resources | `domain, ip` | `reference` | No (New) | `reference / learning` |
| 1693 | [**Hacker101**](https://www.hacker101.com/) | Bug Bounty / Security Research > Bug Bounty Resources | `domain` | `reference` | rawfilejson/awesome-osint-arsenal:Hacker101 | `reference / learning` |

---

## 5. Recommended Pre-Implementation Decisions (Before Building)

1. **Standardize or Adapt the 3 `.md` Files:** Decide whether to convert the 3 files in `<PARALLAX_ROOT>\` into §6.4 `### TOOL: <tool_id>` blocks (preserving every tool & adding exact `url`, `cli`, `accepts`, `input_type`, `cost`) OR support Markdown-table parsing + a companion metadata schema in `tool_loader.py`.
2. **Quarantine `Spyder OSINT`:** Remove `Zeeeepa/spyder-osint2` from `TOOL_LIST.md` immediately and maintain a security blocklist check in `tool_loader.py`.
3. **Fix Broken/Colliding `pip install` Targets in `TOOL_LIST.md`:** Fix `snoop` (use `snooppr/snoop` GitHub, never PyPI `snoop`), `marple` (use `soxoj/marple` GitHub), `spiderfoot`, `recon-ng`, `theHarvester`, `blackbird-osint`, `gitrecon`, and update `PhantomSignal` -> `deadrecon`.
4. **Expand IntelTechniques Categories #2–#25:** Populate the free-only buttons for categories #2–#25 (excluding paid/freemium buttons like Dehashed, IntelX, paid phone/vehicle/people brokers).
5. **Enforce Strict Cost Filtering on Caveated Tools:** Ensure `Have I Been Pwned`, `TinEye`, `Bing Maps`, `What CMS`, `Moz Link Explorer`, `Xquik`, `Amazon Rekognition`, and `Meta Content Library` never attempt paid API keys or bypass gated access—routing them cleanly to `url` or `manual` (`NEEDS_HUMAN`) mode.
6. **Confirm Project Root Location:** Keep the Python codebase cleanly self-contained inside the repository root (`.`) alongside the 3 existing `.md` files.
