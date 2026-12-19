"""PARALLAX CLI — Run end-to-end OSINT investigations from the terminal (--profile fast|standard|full)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent
load_dotenv(ROOT_DIR / ".env", override=False)

from backend.aggregator import aggregate_results, format_findings_with_ai  # noqa: E402
from backend.ai_client import AIClient  # noqa: E402
from backend.case_chat import run_terminal_chat_loop  # noqa: E402
from backend.entity_extractor import extract_entities  # noqa: E402
from backend.executor import execute_integrated_tools  # noqa: E402
from backend.image_osint import extract_image_exif_summary  # noqa: E402
from backend.planner import build_execution_plan  # noqa: E402
from backend.reporter import synthesize_and_save_run  # noqa: E402
from backend.tool_loader import load_tool_registry  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="parallax", description="PARALLAX Zero-Cost AI-Assisted OSINT Orchestrator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run investigation pipeline and generate Markdown + JSON + graph.html")
    p_run.add_argument("text", nargs="?", default="", help="Plain-language case description or identifiers")
    p_run.add_argument("--file", type=str, default="", help="Read raw case notes from a file")
    p_run.add_argument("--image", action="append", default=[], help="Attach local image path(s) for EXIF/GPS, pHash, ELA & Gemini Vision")
    p_run.add_argument("--profile", choices=("fast", "standard", "full"), default="standard", help="Execution profile (default: standard)")
    p_run.add_argument("--no-cache", action="store_true", help="Bypass 24-hour SQLite cache")
    p_run.add_argument("--no-ai", action="store_true", help="Use offline regex extraction & template fallback only")
    p_run.add_argument("--i-have-authorization", action="store_true", help="Confirm lawful authorization to investigate")
    p_run.add_argument("--chat", action="store_true", help="Launch interactive Chat with Gemini session after report finishes")

    p_chat = sub.add_parser("chat", help="Open Chat with Gemini on an existing run_id")
    p_chat.add_argument("--run", required=True, help="Existing run ID inside runs/")

    args = parser.parse_args(argv)
    ai = AIClient(ROOT_DIR / ".env")
    runs_dir = ROOT_DIR / "runs"
    prompts_dir = ROOT_DIR / "prompts"

    if args.cmd == "chat":
        return run_terminal_chat_loop(runs_dir, args.run, ai, prompts_dir / "case_chat.txt")

    if not args.i_have_authorization:
        print("ERROR: Authorization gate requires --i-have-authorization.", file=sys.stderr)
        return 2

    raw_text = args.text
    if args.file:
        raw_text = Path(args.file).read_text(encoding="utf-8", errors="replace")

    uploaded_imgs = []
    for img_p in args.image:
        p = Path(img_p)
        if p.exists() and p.is_file():
            meta = extract_image_exif_summary(p)
            uploaded_imgs.append({"stored_path": str(p), "filename": p.name, **meta})
        else:
            raw_text = f"{raw_text}\n{img_p}".strip()

    if not raw_text.strip() and not uploaded_imgs:
        print("ERROR: Provide input text, --file, or --image.", file=sys.stderr)
        return 2

    use_ai = not args.no_ai
    reg = load_tool_registry(ROOT_DIR)
    extracted = extract_entities(raw_text, ai, prompts_dir / "extract_entities.txt", use_ai=use_ai, uploaded_images=uploaded_imgs)
    plan = build_execution_plan(reg["tools"], extracted["known_information"])
    exec_out = execute_integrated_tools(
        extracted,
        runs_dir,
        profile=args.profile,
        use_cache=not args.no_cache,
    )
    agg_path = runs_dir / exec_out["run_id"] / "aggregated_findings.json"
    agg = aggregate_results(
        exec_out["results"],
        out_path=agg_path,
        known_information=extracted,
        funnel_stats={
            "total_registry": reg["total_unique"],
            "executed_count": exec_out["executed_count"],
            "preflight_skipped_count": exec_out.get("preflight_skipped_count", 0),
        },
    )
    format_findings_with_ai(
        agg,
        extracted,
        ai,
        prompts_dir / "format_findings.txt",
        executed_count=exec_out["executed_count"],
        use_ai=use_ai,
        out_path=agg_path,
        raw_input=raw_text,
    )
    rep = synthesize_and_save_run(
        runs_dir=runs_dir,
        raw_input=raw_text,
        authorization_confirmed=True,
        known_info=extracted,
        plan_counts=plan["counts"],
        triage_notes=[],
        file_stats=reg["file_stats"],
        ai_client=ai,
        prompt_path=prompts_dir / "synthesize_report.txt",
        use_ai=use_ai,
        run_id=exec_out["run_id"],
        aggregated=agg,
    )
    out_summary = {
        "run_id": rep["run_id"],
        "profile": args.profile,
        "report_md": f"runs/{rep['run_id']}/INVESTIGATION_REPORT.md",
        "report_json": f"runs/{rep['run_id']}/report.json",
        "graph_html": rep.get("graph_file", f"runs/{rep['run_id']}/graph.html"),
    }
    print(json.dumps(out_summary, indent=2))
    if args.chat:
        return run_terminal_chat_loop(runs_dir, rep["run_id"], ai, prompts_dir / "case_chat.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
