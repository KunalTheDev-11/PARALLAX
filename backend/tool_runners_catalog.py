"""700 Curated Free Catalog URL & Workflow Runners (#301-#1000) built from catalog_tools_700.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .tool_runners_common import make_rich_url_runner

_CATALOG_PATH = Path(__file__).resolve().parent / "catalog_tools_700.json"


def _load_catalog_700() -> list[dict[str, Any]]:
    raw_items = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    tools: list[dict[str, Any]] = []
    for row in raw_items:
        url = str(row["url"]).strip()
        name = str(row["name"]).strip()
        cat = str(row["category"]).strip()
        src = str(row["source"]).strip()
        desc = str(row.get("description") or "").strip()
        cli_hint = str(row.get("cli_hint") or "").strip()
        tools.append({
            "runner_id": row["runner_id"],
            "name": name,
            "category": cat,
            "source": src,
            "accepts": row.get("accepts") or ["name", "domain"],
            "type": "url",
            "fn": make_rich_url_runner(
                template=url,
                tool_name=name,
                category=cat,
                source=src,
                description=desc,
                ftype="catalog_lookup_url",
                cli_hint=cli_hint,
            ),
        })
    return tools


CATALOG_700_TOOLS: list[dict[str, Any]] = _load_catalog_700()
assert len(CATALOG_700_TOOLS) == 700, f"Expected 700 catalog tools, got {len(CATALOG_700_TOOLS)}"
