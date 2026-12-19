"""PARALLAX FastAPI server — serves Frontend UI, read-only 3-MD tool catalogue, and Gemini API orchestration."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.aggregator import aggregate_results, format_findings_with_ai
from backend.ai_client import AIClient
from backend.cache_store import clear_cache, default_cache_db_path, get_cache_stats
from backend.case_chat import chat_about_case, reset_case_chat
from backend.entity_extractor import extract_entities
from backend.executor import execute_integrated_tools
from backend.gpu_accelerator import get_gpu_status
from backend.graph_exporter import render_standalone_graph_html
from backend.image_osint import analyze_image_with_vision, default_uploads_dir, save_uploaded_image_base64
from backend.planner import ai_refine_applicability, build_execution_plan
from backend.reporter import list_saved_runs, load_saved_run, synthesize_and_save_run
from backend.tool_loader import load_tool_registry
from backend.tool_runners import _venv_bin, get_integrated_tools_metadata

ROOT_DIR = Path(__file__).resolve().parent
ENV_PATH = ROOT_DIR / ".env"
load_dotenv(ENV_PATH, override=False)

_raw_tl_dir = (os.getenv("PARALLAX_TOOL_LISTS_DIR") or ".").strip() or "."
_tl_candidate = Path(_raw_tl_dir)
TOOL_LISTS_DIR = _tl_candidate if _tl_candidate.is_absolute() else (ROOT_DIR / _tl_candidate).resolve()
if not (TOOL_LISTS_DIR / "TOOL_LIST.md").exists():
    TOOL_LISTS_DIR = ROOT_DIR
PROMPTS_DIR = ROOT_DIR / "prompts"
RUNS_DIR = ROOT_DIR / "runs"
RUNS_DIR.mkdir(exist_ok=True)
PUBLIC_TOOL_LISTS_LABEL = "." if TOOL_LISTS_DIR == ROOT_DIR else TOOL_LISTS_DIR.name

app = FastAPI(title="PARALLAX UI & API", version="1.0.0")

ai_client = AIClient(ENV_PATH)
registry_cache: dict[str, Any] = load_tool_registry(TOOL_LISTS_DIR)


# --------------- Pydantic Request Models ---------------

class ExtractRequest(BaseModel):
    raw_input: str = ""
    authorization_confirmed: bool = False
    use_ai: bool = True
    uploaded_images: list[dict[str, Any]] = []


class ImageUploadRequest(BaseModel):
    filename: str = "evidence.jpg"
    data_base64: str


class ImageInspectRequest(BaseModel):
    image: str
    authorization_confirmed: bool = False


class PlanRequest(BaseModel):
    known_information: dict[str, Any]


class AIJudgeRequest(BaseModel):
    candidates: list[dict[str, Any]]
    entity_pairs: list[dict[str, str]]


class ReportRequest(BaseModel):
    raw_input: str
    authorization_confirmed: bool = False
    known_information: dict[str, Any]
    plan_counts: dict[str, Any]
    triage_notes: list[dict[str, Any]] = []
    use_ai: bool = True
    run_id: str | None = None
    aggregated: dict[str, Any] | None = None


class ExecuteRequest(BaseModel):
    authorization_confirmed: bool = False
    known_information: dict[str, Any]
    raw_input: str = ""
    run_id: str | None = None
    selected_runner_ids: list[str] | None = None
    include_cli: bool = True
    use_ai: bool = True
    profile: str = "standard"
    use_cache: bool = True


class FormatFindingsRequest(BaseModel):
    authorization_confirmed: bool = False
    known_information: dict[str, Any]
    aggregated: dict[str, Any]
    raw_input: str = ""
    executed_count: int = 0
    run_id: str | None = None
    use_ai: bool = True


class AIConfigRequest(BaseModel):
    provider: str | None = None
    model: str | None = None
    synthesis_model: str | None = None
    api_key: str | None = None
    offline_only: bool | None = None


class ChatRequest(BaseModel):
    run_id: str
    message: str
    session_id: str = "web_default"
    reset: bool = False
    authorization_confirmed: bool = True
    report_context: dict[str, Any] | None = None


class ChatResetRequest(BaseModel):
    run_id: str | None = None
    session_id: str = "web_default"


# --------------- API Endpoints ---------------

@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "project": "PARALLAX",
        "tool_lists_dir": PUBLIC_TOOL_LISTS_LABEL,
        "total_unique_tools": registry_cache["total_unique"],
        "raw_rows_parsed": registry_cache["raw_rows_parsed"],
        "ai": ai_client.status(),
        "gpu": get_gpu_status(),
        "cache": get_cache_stats(default_cache_db_path(RUNS_DIR)),
    }


@app.get("/api/ai/status")
def ai_status() -> dict[str, Any]:
    return ai_client.status()


@app.post("/api/ai/config")
def ai_config(req: AIConfigRequest) -> dict[str, Any]:
    return ai_client.update_config(
        provider=req.provider,
        model=req.model,
        synthesis_model=req.synthesis_model,
        api_key=req.api_key,
        offline_only=req.offline_only,
    )


@app.post("/api/ai/test")
def ai_test() -> dict[str, Any]:
    return ai_client.test_connection()


@app.get("/api/tools/summary")
def tools_summary() -> dict[str, Any]:
    tools = registry_cache["tools"]
    by_mode: dict[str, int] = {}
    by_policy: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_accepts: dict[str, int] = {}

    for t in tools:
        by_mode[t["mode"]] = by_mode.get(t["mode"], 0) + 1
        by_policy[t["policy_status"]] = by_policy.get(t["policy_status"], 0) + 1
        for s in t.get("source_lists", []):
            by_source[s] = by_source.get(s, 0) + 1
        for a in t.get("accepts", []):
            by_accepts[a] = by_accepts.get(a, 0) + 1

    return {
        "total_unique": registry_cache["total_unique"],
        "raw_rows_parsed": registry_cache["raw_rows_parsed"],
        "duplicates_merged": registry_cache["duplicates_merged"],
        "file_stats": registry_cache["file_stats"],
        "inteltechniques_categories": registry_cache["inteltechniques_categories"],
        "by_mode": by_mode,
        "by_policy": by_policy,
        "by_source": by_source,
        "by_accepts": by_accepts,
        "errors": registry_cache["errors"],
    }


@app.get("/api/tools")
def query_tools(
    q: str = Query("", description="Search query"),
    source: str = Query("all"),
    mode: str = Query("all"),
    policy: str = Query("all"),
    accepts: str = Query("all"),
    offset: int = Query(0, ge=0),
    limit: int = Query(60, ge=1, le=250),
) -> dict[str, Any]:
    items = registry_cache["tools"]
    ql = q.strip().lower()
    if ql:
        items = [
            t for t in items
            if ql in t["name"].lower() or ql in t["description"].lower() or ql in t["category"].lower() or ql in t["url"].lower()
        ]
    if source != "all":
        items = [t for t in items if source in t.get("source_lists", [])]
    if mode != "all":
        items = [t for t in items if t["mode"] == mode]
    if policy == "free_usable":
        items = [t for t in items if t["policy_status"] in ("active_free", "free_caveat")]
    elif policy != "all":
        items = [t for t in items if t["policy_status"] == policy]
    if accepts != "all":
        items = [t for t in items if accepts in t.get("accepts", [])]

    total = len(items)
    page = items[offset : offset + limit]
    return {"total": total, "offset": offset, "limit": limit, "items": page}


@app.post("/api/tools/reload")
def reload_tools() -> dict[str, Any]:
    global registry_cache
    registry_cache = load_tool_registry(TOOL_LISTS_DIR)
    return tools_summary()


@app.get("/api/doctor")
def doctor() -> dict[str, Any]:
    binaries = [
        "python", "pip", "uv", "go", "node", "npm", "git", "curl",
        "exiftool", "ffmpeg", "ffprobe", "nslookup",
        "sherlock", "maigret", "holehe", "ghunt", "phoneinfoga", "h8mail",
        "socialscan", "theHarvester", "amass", "subfinder", "dnsx", "tlsx",
        "urlfinder", "go/httpx", "katana", "nuclei", "uncover", "asnmap", "shuffledns",
        "trident", "ipinfo", "metabigor", "gau", "xurlfind3r", "hakrawler", "cariddi",
        "leaker", "gosearch", "gitleaks", "trufflehog", "gobuster", "exifLooter",
        "git-hound", "gron", "onionscan", "urlhunter", "netscout", "pius",
        "ignorant", "instaloader", "dnstwist", "mailaccess", "socid-extractor",
        "waymore", "sublist3r", "wafw00f", "emailharvester", "checkdmarc",
        "webtech", "tldextract", "email_validator", "EXIF", "olemeta", "oleid", "olevba",
        "blackbird", "finalrecon", "zehef", "mailcat", "photon", "linkook",
        "spiderfoot", "recon-ng", "telegram-phone-number-checker",
        "gitfive", "user-scanner", "bbot", "social-analyzer", "nexfil",
        "cyberfind", "docket", "bloodrecon", "dnsrecon", "phantomsignal", "crypttrace",
        "usufy", "domainfy", "phonefy", "yt-dlp", "gallery-dl", "vol", "capa",
        "toutatis", "telepathy", "azimut", "osinthub-cli", "mitmdump", "frida", "objection",
        "whois", "dig", "host", "strings", "file",
        "assetfinder", "waybackurls", "httprobe", "unfurl", "anew", "qsreplace", "gf",
        "cdncheck", "mapcidr", "alterx", "puredns", "ffuf", "dalfox", "gospider",
        "mosint", "chaos", "investigo", "snoop", "auto-archiver", "yara",
        "crosslinked", "linkedin2username", "findomain",
    ]
    bin_status = {b: (_venv_bin(b) is not None) for b in binaries}
    meta = get_integrated_tools_metadata()
    return {
        "python_version": sys.version.split()[0],
        "ai": ai_client.status(),
        "gpu": get_gpu_status(),
        "cache": get_cache_stats(default_cache_db_path(RUNS_DIR)),
        "tool_lists_dir": PUBLIC_TOOL_LISTS_LABEL,
        "file_stats": registry_cache["file_stats"],
        "binaries": bin_status,
        "integrated_50": meta,
        "integrated_tools": meta,
    }


@app.get("/api/cache/stats")
def api_cache_stats() -> dict[str, Any]:
    return get_cache_stats(default_cache_db_path(RUNS_DIR))


@app.post("/api/cache/clear")
def api_cache_clear() -> dict[str, Any]:
    res = clear_cache(default_cache_db_path(RUNS_DIR))
    return {**res, "stats": get_cache_stats(default_cache_db_path(RUNS_DIR))}


@app.get("/api/integrated-tools")
def integrated_tools() -> dict[str, Any]:
    items = get_integrated_tools_metadata()
    return {
        "total": len(items),
        "ready_count": sum(1 for x in items if x["available"]),
        "items": items,
    }


@app.post("/api/investigate/execute")
def api_execute(req: ExecuteRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required before executing tools.")
    exec_out = execute_integrated_tools(
        req.known_information,
        RUNS_DIR,
        run_id=req.run_id,
        selected_runner_ids=req.selected_runner_ids,
        include_cli=req.include_cli,
        profile=req.profile,
        use_cache=req.use_cache,
    )
    agg_path = RUNS_DIR / exec_out["run_id"] / "aggregated_findings.json"
    funnel = {
        "total_registry": registry_cache["total_unique"],
        "executed_count": exec_out["executed_count"],
        "preflight_skipped_count": exec_out.get("preflight_skipped_count", 0),
    }
    aggregated = aggregate_results(
        exec_out["results"],
        out_path=agg_path,
        known_information=req.known_information,
        funnel_stats=funnel,
    )
    ai_formatted = format_findings_with_ai(
        aggregated,
        req.known_information,
        ai_client,
        PROMPTS_DIR / "format_findings.txt",
        executed_count=exec_out["executed_count"],
        use_ai=req.use_ai,
        out_path=agg_path,
        raw_input=req.raw_input,
    )
    return {**exec_out, "aggregated": aggregated, "ai_formatted": ai_formatted}


@app.post("/api/investigate/format-findings")
def api_format_findings(req: FormatFindingsRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required.")
    out_path = (RUNS_DIR / req.run_id / "aggregated_findings.json") if req.run_id else None
    ai_formatted = format_findings_with_ai(
        req.aggregated,
        req.known_information,
        ai_client,
        PROMPTS_DIR / "format_findings.txt",
        executed_count=req.executed_count,
        use_ai=req.use_ai,
        out_path=out_path,
        raw_input=req.raw_input,
    )
    return {"ai_formatted": ai_formatted, "aggregated": req.aggregated}


@app.post("/api/upload/image")
def api_upload_image(req: ImageUploadRequest) -> dict[str, Any]:
    try:
        return save_uploaded_image_base64(req.filename, req.data_base64, runs_dir=RUNS_DIR)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid image upload: {exc}")


@app.get("/api/uploads/{filename}")
def api_get_uploaded_image(filename: str) -> FileResponse:
    import re as _re
    if not _re.match(r"^[a-zA-Z0-9._-]+$", filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    p = default_uploads_dir(RUNS_DIR) / filename
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="Uploaded image not found")
    return FileResponse(str(p))


@app.post("/api/investigate/inspect-image")
def api_inspect_image(req: ImageInspectRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required.")
    from backend.tool_runners_ext import run_live_image_ela, run_live_imagehash
    vis = analyze_image_with_vision(req.image, ai_client, runs_dir=RUNS_DIR)
    hashes = run_live_imagehash(req.image)
    ela = run_live_image_ela(req.image)
    return {
        "ok": True,
        "image": req.image,
        "exif": vis.get("exif", {}),
        "vision_and_exif": vis,
        "hashes": hashes,
        "ela": ela,
    }


@app.post("/api/investigate/extract")
def api_extract(req: ExtractRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required before investigating.")
    if not req.raw_input.strip() and not req.uploaded_images:
        raise HTTPException(status_code=400, detail="Provide case notes or upload an image to investigate.")
    return extract_entities(
        req.raw_input,
        ai_client,
        PROMPTS_DIR / "extract_entities.txt",
        use_ai=req.use_ai,
        uploaded_images=req.uploaded_images,
    )


@app.post("/api/investigate/plan")
def api_plan(req: PlanRequest) -> dict[str, Any]:
    return build_execution_plan(registry_cache["tools"], req.known_information)


@app.post("/api/investigate/ai-judge")
def api_ai_judge(req: AIJudgeRequest) -> dict[str, Any]:
    try:
        return ai_refine_applicability(
            req.candidates, req.entity_pairs, ai_client, PROMPTS_DIR / "applicability.txt"
        )
    except Exception as exc:
        return JSONResponse(status_code=503, content={"error": str(exc)})


@app.post("/api/investigate/report")
def api_report(req: ReportRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required.")
    return synthesize_and_save_run(
        RUNS_DIR,
        req.raw_input,
        req.authorization_confirmed,
        req.known_information,
        req.plan_counts,
        req.triage_notes,
        registry_cache["file_stats"],
        ai_client,
        PROMPTS_DIR / "synthesize_report.txt",
        use_ai=req.use_ai,
        run_id=req.run_id,
        aggregated=req.aggregated,
    )


@app.post("/api/investigate/chat")
def api_investigate_chat(req: ChatRequest) -> dict[str, Any]:
    if not req.authorization_confirmed:
        raise HTTPException(status_code=403, detail="Authorization confirmation gate is required.")
    return chat_about_case(
        runs_dir=RUNS_DIR,
        run_id=req.run_id,
        session_id=req.session_id,
        message=req.message,
        ai_client=ai_client,
        prompt_path=PROMPTS_DIR / "case_chat.txt",
        reset=req.reset,
        report_context=req.report_context,
    )


@app.post("/api/investigate/chat/reset")
def api_investigate_chat_reset(req: ChatResetRequest) -> dict[str, Any]:
    return reset_case_chat(session_id=req.session_id, run_id=req.run_id)


@app.get("/api/runs")
def api_runs() -> dict[str, Any]:
    return {"runs": list_saved_runs(RUNS_DIR)}


@app.get("/api/runs/{run_id}")
def api_run_detail(run_id: str) -> dict[str, Any]:
    try:
        return load_saved_run(RUNS_DIR, run_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Run not found")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid run ID")


@app.get("/api/runs/{run_id}/graph.html", response_class=HTMLResponse)
def api_run_graph_html(run_id: str) -> HTMLResponse:
    try:
        data = load_saved_run(RUNS_DIR, run_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Run not found")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid run ID")
    gp = RUNS_DIR / run_id / "graph.html"
    if gp.exists():
        return HTMLResponse(content=gp.read_text(encoding="utf-8"))
    html_doc = render_standalone_graph_html(
        data.get("known_information") or {},
        aggregated=(data.get("report") or {}).get("aggregated"),
        report_obj=data.get("report") or {},
    )
    gp.write_text(html_doc, encoding="utf-8")
    return HTMLResponse(content=html_doc)


@app.get("/api/launchpad")
def api_launchpad(
    username: str = "",
    email: str = "",
    domain: str = "",
    ip: str = "",
    name: str = "",
    phone: str = "",
    location: str = "",
    company: str = "",
    wallet: str = "",
) -> dict[str, Any]:
    synthetic_known = {
        "usernames": [{"value": username}] if username.strip() else [],
        "emails": [{"value": email}] if email.strip() else [],
        "domains": [{"value": domain}] if domain.strip() else [],
        "ips": [{"value": ip}] if ip.strip() else [],
        "names": [{"value": name}] if name.strip() else [],
        "phones": [{"value": phone}] if phone.strip() else [],
        "locations": [{"value": location}] if location.strip() else [],
        "companies": [{"value": company}] if company.strip() else [],
        "wallets": [{"value": wallet}] if wallet.strip() else [],
    }
    plan = build_execution_plan(registry_cache["tools"], synthetic_known)
    return {
        "counts": plan["counts"],
        "url_checks": plan["applicable_url"],
        "cli_previews": plan["applicable_cli"][:40],
        "manual_checks": plan["needs_human"][:40],
    }


# --------------- Static SPA Mount ---------------


@app.middleware("http")
async def _no_cache_dev_static(request, call_next):
    resp = await call_next(request)
    p = request.url.path
    if p == "/" or p.startswith("/src/") or p.startswith("/styles/"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        resp.headers["Pragma"] = "no-cache"
        if "etag" in resp.headers:
            del resp.headers["etag"]
        if "last-modified" in resp.headers:
            del resp.headers["last-modified"]
    return resp


app.mount("/styles", StaticFiles(directory=str(ROOT_DIR / "styles")), name="styles")
app.mount("/src", StaticFiles(directory=str(ROOT_DIR / "src")), name="src")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(str(ROOT_DIR / "index.html"))


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("PARALLAX_HOST", "127.0.0.1")
    port = int(os.getenv("PARALLAX_PORT", "8765"))
    uvicorn.run("server:app", host=host, port=port, reload=False)
