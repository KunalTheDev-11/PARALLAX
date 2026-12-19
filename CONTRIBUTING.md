# Contributing to PARALLAX

Thank you for helping grow the free, open-source OSINT toolkit.

## Adding a Free Tool to the Markdown Catalogues

PARALLAX treats [`TOOL_LIST.md`](TOOL_LIST.md), [`TOOL_LIST_BELLINGCAT.md`](TOOL_LIST_BELLINGCAT.md), and [`TOOL_LIST_INTEL_TECHNIQUES.md`](TOOL_LIST_INTEL_TECHNIQUES.md) as the **single source of truth**:

1. **Free / Open-Source Only:** Paid APIs, paywalled data brokers, or credit-based SaaS services are rejected by `backend/tool_loader.py`.
2. **Safety Policy:** Do **not** submit malware/RAT/info-stealer repositories, exploit frameworks, credential-stuffing tools, or NSFW/non-consensual datasets.
3. **Valid URL Placeholders:** Only use supported tokens: `{username}`, `{domain}`, `{query}`, `{email}`, `{ip}`, `{phone}`, `{wallet}`.
4. **Row Format:**
   ```markdown
   |**Tool Name**|Category|One-line description|`free-web`|[query](https://example.org/search?q={query})|
   ```

## Local Development & Verification

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 1. Verify JS modules
node --check src/main.js

# 2. Validate full tool suite & API / Meridian-Final benchmarks
python tests/test_all_1000_tools.py
python tests/test_parallax_ui_api.py
```

## Pull Request Checklist
- No API keys, `.env` files, personal OS paths, or `runs/` outputs included.
- All new tools are free, public, non-NSFW, and pass `test_all_1000_tools.py`.
- Any UI edits pass `node --check` and keep Dark + Light theme parity.
