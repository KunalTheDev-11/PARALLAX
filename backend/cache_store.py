"""24-hour thread-safe local SQLite cache for PARALLAX tool results."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_TTL_SECONDS = 86400  # 24 hours
_DB_LOCK = threading.Lock()


def default_cache_db_path(runs_dir: Path | None = None) -> Path:
    base = runs_dir if runs_dir is not None else (Path(__file__).resolve().parent.parent / "runs")
    base.mkdir(parents=True, exist_ok=True)
    return base / "parallax_cache.db"


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tool_cache (
            cache_key TEXT PRIMARY KEY,
            tool_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_value TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tool_cache_created ON tool_cache(created_at)")
    return conn


def make_cache_key(tool_id: str, pair: dict[str, Any]) -> str:
    raw = "|".join([
        str(tool_id or ""),
        str(pair.get("entity_type") or ""),
        str(pair.get("value") or "").strip().lower(),
        str(pair.get("date") or ""),
        str(pair.get("local_time") or ""),
        str(pair.get("timezone") or ""),
        str(pair.get("location_claim") or ""),
        str(pair.get("visual_clue") or ""),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_cached_result(
    cache_key: str,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    p = db_path or default_cache_db_path()
    now = time.time()
    with _DB_LOCK:
        try:
            conn = _connect(p)
            row = conn.execute(
                "SELECT result_json, created_at FROM tool_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                conn.close()
                return None
            payload_str, created_at = row
            if (now - float(created_at)) > ttl_seconds:
                conn.execute("DELETE FROM tool_cache WHERE cache_key = ?", (cache_key,))
                conn.commit()
                conn.close()
                return None
            conn.close()
            data = json.loads(payload_str)
            data["_cached_at"] = float(created_at)
            return data
        except Exception:
            return None


def set_cached_result(
    cache_key: str,
    tool_id: str,
    entity_type: str,
    entity_value: str,
    result_dict: dict[str, Any],
    db_path: Path | None = None,
) -> None:
    status = str(result_dict.get("status") or "")
    if status not in ("success", "skipped"):
        return
    # Avoid poisoning cache on transient HTTP timeout placeholders inside findings/raw_output
    raw_blob = str(result_dict.get("raw_output") or "")
    if "Transient upstream network/timeout" in raw_blob or "HTTP 599" in raw_blob:
        return
    p = db_path or default_cache_db_path()
    payload = {
        "status": status,
        "raw_output": result_dict.get("raw_output", ""),
        "findings": result_dict.get("findings", []),
        "error": result_dict.get("error"),
        "install": result_dict.get("install"),
    }
    with _DB_LOCK:
        try:
            conn = _connect(p)
            conn.execute(
                """
                INSERT OR REPLACE INTO tool_cache (cache_key, tool_id, entity_type, entity_value, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (cache_key, tool_id, entity_type, entity_value, json.dumps(payload), time.time()),
            )
            conn.commit()
            conn.close()
        except Exception:
            pass


def get_cache_stats(db_path: Path | None = None, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> dict[str, Any]:
    p = db_path or default_cache_db_path()
    cutoff = time.time() - ttl_seconds
    with _DB_LOCK:
        try:
            conn = _connect(p)
            total = conn.execute("SELECT COUNT(*) FROM tool_cache").fetchone()[0]
            fresh = conn.execute("SELECT COUNT(*) FROM tool_cache WHERE created_at >= ?", (cutoff,)).fetchone()[0]
            conn.close()
            size_bytes = p.stat().st_size if p.exists() else 0
            return {
                "enabled": True,
                "entries": int(total),
                "active_24h": int(fresh),
                "db_size_bytes": int(size_bytes),
                "ttl_hours": round(ttl_seconds / 3600, 1),
                "db_name": f"runs/{p.name}",
            }
        except Exception as exc:
            return {"enabled": False, "entries": 0, "active_24h": 0, "db_size_bytes": 0, "ttl_hours": 24, "error": str(exc)}


def clear_cache(db_path: Path | None = None) -> dict[str, Any]:
    p = db_path or default_cache_db_path()
    with _DB_LOCK:
        try:
            conn = _connect(p)
            before = conn.execute("SELECT COUNT(*) FROM tool_cache").fetchone()[0]
            conn.execute("DELETE FROM tool_cache")
            conn.commit()
            conn.close()
            return {"ok": True, "cleared_entries": int(before)}
        except Exception as exc:
            return {"ok": False, "cleared_entries": 0, "error": str(exc)}
