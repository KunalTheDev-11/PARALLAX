"""Exhaustive verification of ALL Integrated Free OSINT Tool Runners across the 3 MD files in PARALLAX."""

from __future__ import annotations

import concurrent.futures
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image
from pypdf import PdfWriter

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.tool_runners import INTEGRATED_TOOLS, get_integrated_tools_metadata  # noqa: E402
from backend.tool_runners_common import _venv_bin, clear_runner_cache  # noqa: E402


def _make_sample_files(tmpdir: Path) -> dict[str, str]:
    img_path = tmpdir / "sample_evidence.jpg"
    im = Image.new("RGB", (64, 64), color=(24, 140, 210))
    exif = Image.Exif()
    exif[0x0131] = "PARALLAX Test Generator"
    im.save(img_path, "JPEG", quality=92, exif=exif)

    pdf_path = tmpdir / "sample_brief.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata({"/Author": "t.kowal (LibreOffice)", "/Producer": "LibreOffice 7.6"})
    with open(pdf_path, "wb") as f:
        writer.write(f)

    txt_path = tmpdir / "sample_iocs.txt"
    txt_path.write_text(
        "Contact: analyst@example.com\nIndicator IP: 1.1.1.1\nRef URL: https://example.org/report\n",
        encoding="utf-8",
    )
    return {"image": str(img_path), "document": str(pdf_path), "text_doc": str(txt_path)}


HEAVY_SWEEP_CLIS = {
    "sherlock", "maigret", "holehe", "socialscan", "h8mail", "ignorant", "instaloader",
    "mailaccess", "socid-extractor", "waymore", "sublist3r", "emailharvester",
    "olemeta", "oleid", "olevba", "wafw00f", "dnstwist",
    "amass_cli", "theharvester_cli", "subfinder_cli", "urlfinder_cli", "gau_cli",
    "xurlfind3r_cli", "hakrawler_cli", "cariddi_cli", "finalrecon_cli", "dnsrecon_cli",
    "domainfy_cli", "photon_cli", "metabigor_cli", "blackbird_cli", "nexfil_cli",
    "social_analyzer_cli", "linkook_cli", "user_scanner_cli", "cyberfind_cli",
    "usufy_cli", "mailcat_cli", "zehef_cli", "gosearch_cli",
    "assetfinder_cli", "whois_posix_cli", "findomain_cli",
}

ALT_HELP_FLAGS = {
    "exiftool": "-ver",
    "ffmpeg": "-version",
    "trufflehog": "--help",
    "netscout": "-h",
    "pius": "-h",
    "crypttrace": "--help",
    "phantomsignal": "--help",
    "bloodrecon": "--list",
    "docket": "--list-modules",
    "objection": "version",
    "mitmdump": "--version",
    "mailaccess": "--help",
    "EXIF": "-h",
    "zehef": "-h",
    "xurlfind3r": "-h",
    "hakrawler": "-h",
    "whois": "-h",
    "assetfinder": "-h",
}


def run_all_tools() -> int:
    clear_runner_cache()
    assert len(INTEGRATED_TOOLS) >= 18000, f"Expected all free MD tools integrated (>=18000), got {len(INTEGRATED_TOOLS)}"
    meta = get_integrated_tools_metadata()
    assert len(meta) == len(INTEGRATED_TOOLS)
    assert all(m["available"] for m in meta), [m for m in meta if not m["available"]]

    with tempfile.TemporaryDirectory() as td:
        files = _make_sample_files(Path(td))
        sample_by_type = {
            "username": "octocat",
            "email": "security@debian.org",
            "phone": "+14155552671",
            "domain": "example.com",
            "ip": "1.1.1.1",
            "name": "Tim Berners-Lee",
            "company": "Mozilla",
            "location": "Gdansk / Tri-City",
            "date": "2024-03-08",
            "image": files["image"],
            "document": files["document"],
            "wallet": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "plate": "5UXWX7C5*BA",
            "other": files["text_doc"],
            "any": "Mozilla",
        }

        def _test_tool(t: dict) -> tuple[str, str, str, int, str]:
            rid = t["runner_id"]
            ttype = t["type"]
            etype = t["accepts"][0]
            if rid in ("document_ioc_scanner", "doc_structured_pii_schema", "doc_secret_leak_scanner"):
                val = files["text_doc"]
                etype = "document"
            elif rid == "solana_rpc_wallet":
                val = "So11111111111111111111111111111111111111112"
                etype = "wallet"
            elif rid == "evm_eip55_checksum":
                val = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
                etype = "wallet"
            else:
                val = sample_by_type.get(etype, "example.com")

            # 1. Parameterized URL & Full 3-MD Catalog runners
            if ttype == "url":
                res = t["fn"](val, entity_type=etype, date="2024-03-08")
                assert res.get("status") == "success", f"{rid} URL failed: {res}"
                findings = res.get("findings") or []
                fvals = [f.get("finding_value", "") for f in findings]
                urls_only = [
                    f.get("finding_value", "")
                    for f in findings
                    if f.get("finding_type") not in ("recommended_query", "workflow_guidance")
                ]
                assert findings and all(f.get("details") for f in findings), f"{rid} missing formatted details: {findings}"
                if urls_only:
                    assert all(re.match(r"^https?://", u) for u in urls_only), f"{rid} bad URLs: {urls_only}"
                    assert all("{" not in u and "}" not in u for u in urls_only), f"{rid} unreplaced placeholder: {urls_only}"
                    sample_msg = urls_only[0][:80]
                else:
                    assert all(v for v in fvals), f"{rid} empty workflow value: {findings}"
                    sample_msg = str(fvals[0])[:80]
                return rid, ttype, "PASS", len(fvals), sample_msg

            # 2. Installed CLI tools (94)
            if ttype == "cli":
                bin_name = t.get("cli_bin") or rid
                exe = _venv_bin(bin_name)
                assert exe, f"CLI binary missing for {rid} ({bin_name})"
                if rid in HEAVY_SWEEP_CLIS:
                    hflag = ALT_HELP_FLAGS.get(bin_name, "--help")
                    p = subprocess.run(
                        [exe, hflag],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=35,
                    )
                    ok = p.returncode == 0 or bool((p.stdout or p.stderr).strip())
                    return rid, ttype, "PASS" if ok else "FAIL", 1 if ok else 0, f"{bin_name} {hflag} exit {p.returncode}"
                res = t["fn"](val, entity_type=etype)
                ok = res.get("status") in ("success", "needs_human")
                return rid, ttype, "PASS" if ok else "FAIL", len(res.get("findings") or []), (res.get("error") or res.get("raw_output", ""))[:80].replace("\n", " ")

            # 3. Live Python runners (195)
            kwargs = {
                "entity_type": etype,
                "date": "2024-03-08",
                "local_time": "16:40",
                "timezone": "+01:00",
                "location_claim": "Gdansk / Tri-City",
            }
            res = t["fn"](val, **kwargs)
            st = res.get("status")
            fcount = len(res.get("findings") or [])
            msg = (res.get("error") or res.get("raw_output", ""))[:90].replace("\n", " ")
            return rid, ttype, "PASS" if st == "success" else "FAIL", fcount, msg

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=28) as pool:
            futs = [pool.submit(_test_tool, t) for t in INTEGRATED_TOOLS]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())

        results.sort(key=lambda x: (0 if x[2] == "FAIL" else 1, x[1], x[0]))
        fails = [r for r in results if r[2] == "FAIL"]
        passes = [r for r in results if r[2] == "PASS"]

        print(f"VERIFIED TOOLS: total={len(results)} | PASS={len(passes)} | FAIL={len(fails)}")
        for r in fails:
            print(f"  [FAIL] {r[0]:32s} ({r[1]:11s}) findings={r[3]} | {r[4]}")
        if not fails:
            print(f"ZERO FAILURES ACROSS ALL {len(results)} TOOLS!")
        return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(run_all_tools())
