"""Full Image OSINT Support: safe upload storage, URL resolution, EXIF/GPS decoding, and reverse-image pivots."""

from __future__ import annotations

import base64
import hashlib
import mimetypes
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlparse

from .preflight import classify_domain
from .tool_runners_common import USER_AGENT

ALLOWED_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff"}
MAX_IMAGE_BYTES = 20 * 1024 * 1024  # 20 MB cap
_SAFE_IMG_URL_RE = re.compile(r"^https?://[^\s]+\.(?:jpg|jpeg|png|webp|gif|bmp|tif|tiff)(?:\?[^\s]*)?$", re.I)


def default_uploads_dir(runs_dir: Path | None = None) -> Path:
    base = runs_dir if runs_dir is not None else (Path(__file__).resolve().parent.parent / "runs")
    up = base / "uploads"
    up.mkdir(parents=True, exist_ok=True)
    return up


def _ratio_to_float(v: Any) -> float | None:
    try:
        if hasattr(v, "numerator") and hasattr(v, "denominator"):
            return float(v.numerator) / float(v.denominator) if v.denominator else 0.0
        if isinstance(v, (tuple, list)) and len(v) == 2:
            return float(v[0]) / float(v[1]) if v[1] else 0.0
        return float(v)
    except Exception:
        return None


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    if not isinstance(dms, (tuple, list)) or len(dms) != 3:
        return None
    d = _ratio_to_float(dms[0])
    m = _ratio_to_float(dms[1])
    s = _ratio_to_float(dms[2])
    if d is None or m is None or s is None:
        return None
    val = d + (m / 60.0) + (s / 3600.0)
    if str(ref or "").strip().upper() in ("S", "W"):
        val = -abs(val)
    return round(val, 6)


def extract_image_exif_summary(image_path: Path) -> dict[str, Any]:
    """Read dimensions, EXIF camera/software tags, DateTimeOriginal, and decimal GPS coordinates safely via PIL."""
    out: dict[str, Any] = {
        "exists": False,
        "format": "",
        "width": 0,
        "height": 0,
        "sha256": "",
        "gps": None,
        "datetime_original": "",
        "camera": "",
        "software": "",
        "tags": {},
    }
    if not image_path.exists() or not image_path.is_file():
        return out
    try:
        raw_bytes = image_path.read_bytes()
        out["exists"] = True
        out["sha256"] = hashlib.sha256(raw_bytes).hexdigest()
        from PIL import ExifTags, Image

        with Image.open(image_path) as im:
            out["format"] = str(im.format or image_path.suffix.lstrip(".").upper())
            out["width"], out["height"] = im.size
            tags: dict[str, str] = {}
            exif = im.getexif()
            if exif:
                for k, v in exif.items():
                    name = str(ExifTags.TAGS.get(k, k))
                    if name in ("MakerNote", "UserComment") or isinstance(v, bytes) and len(v) > 80:
                        continue
                    tags[name] = str(v)[:140]
                try:
                    exif_ifd = exif.get_ifd(0x8769)
                    for k, v in exif_ifd.items():
                        name = str(ExifTags.TAGS.get(k, k))
                        if name == "MakerNote" or isinstance(v, bytes) and len(v) > 80:
                            continue
                        tags[name] = str(v)[:140]
                except Exception:
                    pass
                try:
                    gps_ifd = exif.get_ifd(0x8825)
                    if gps_ifd:
                        gps_named = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
                        lat = _dms_to_decimal(gps_named.get("GPSLatitude"), str(gps_named.get("GPSLatitudeRef", "N")))
                        lon = _dms_to_decimal(gps_named.get("GPSLongitude"), str(gps_named.get("GPSLongitudeRef", "E")))
                        if lat is not None and lon is not None and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
                            out["gps"] = {"lat": lat, "lon": lon}
                            tags["GPSCoordinates"] = f"{lat}, {lon}"
                except Exception:
                    pass

            dt_orig = tags.get("DateTimeOriginal") or tags.get("DateTimeDigitized") or tags.get("DateTime") or ""
            if dt_orig and re.match(r"^\d{4}:\d{2}:\d{2}", dt_orig):
                dt_orig = dt_orig[:10].replace(":", "-") + dt_orig[10:]
            out["datetime_original"] = dt_orig
            make = tags.get("Make", "").strip()
            model = tags.get("Model", "").strip()
            out["camera"] = f"{make} {model}".strip()
            out["software"] = tags.get("Software", "").strip()
            out["tags"] = tags
    except Exception:
        pass
    return out


def save_uploaded_image_base64(
    filename: str,
    data_base64: str,
    runs_dir: Path | None = None,
) -> dict[str, Any]:
    """Validate and save a browser-uploaded image (base64 or data: URL) safely inside runs/uploads/."""
    raw_b64 = (data_base64 or "").strip()
    if raw_b64.startswith("data:") and "," in raw_b64:
        raw_b64 = raw_b64.split(",", 1)[1]
    raw_bytes = base64.b64decode(raw_b64, validate=False)
    if not raw_bytes or len(raw_bytes) > MAX_IMAGE_BYTES:
        raise ValueError(f"Image must be between 1 byte and {MAX_IMAGE_BYTES // (1024 * 1024)} MB.")

    # Verify authentic image bytes via Pillow before writing to disk
    import io
    from PIL import Image

    with Image.open(io.BytesIO(raw_bytes)) as im:
        fmt = (im.format or "PNG").lower()
        im.verify()

    ext = "." + ("jpg" if fmt == "jpeg" else fmt)
    if ext not in ALLOWED_IMAGE_EXTS:
        raise ValueError(f"Unsupported image format '{fmt}'. Allowed: JPEG, PNG, WEBP, GIF, BMP, TIFF.")

    stem = re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(filename or "upload").stem).strip("._") or "evidence"
    sha12 = hashlib.sha256(raw_bytes).hexdigest()[:12]
    safe_name = f"{sha12}_{stem[:48]}{ext}"
    up_dir = default_uploads_dir(runs_dir)
    dest = up_dir / safe_name
    dest.write_bytes(raw_bytes)

    meta = extract_image_exif_summary(dest)
    return {
        "ok": True,
        "filename": safe_name,
        "stored_path": f"runs/uploads/{safe_name}",
        "preview_url": f"/api/uploads/{safe_name}",
        "size_bytes": len(raw_bytes),
        **meta,
    }


def resolve_image_path(entity: str, runs_dir: Path | None = None) -> Path | None:
    """Resolve a local path, relative runs/uploads path, or live non-synthetic http(s) image URL safely to disk."""
    raw = (entity or "").strip()
    if not raw:
        return None
    root_dir = Path(__file__).resolve().parent.parent
    up_dir = default_uploads_dir(runs_dir)

    if re.match(r"^https?://", raw, re.I):
        try:
            host = urlparse(raw).netloc.lower().split(":")[0]
            if not host or not classify_domain(host).get("allow_live_network"):
                return None
            uhash = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
            existing = list(up_dir.glob(f"url_{uhash}.*"))
            if existing:
                return existing[0]
            import httpx
            import certifi
            with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=8.0, follow_redirects=True, verify=certifi.where()) as c:
                r = c.get(raw)
                if r.status_code != 200 or not r.content or len(r.content) > MAX_IMAGE_BYTES:
                    return None
                ctype = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
                ext = mimetypes.guess_extension(ctype) or Path(urlparse(raw).path).suffix.lower() or ".jpg"
                if ext == ".jpe":
                    ext = ".jpg"
                if ext not in ALLOWED_IMAGE_EXTS:
                    return None
                dest = up_dir / f"url_{uhash}{ext}"
                dest.write_bytes(r.content)
                return dest
        except Exception:
            return None

    # Allow /api/uploads/<name>, runs/uploads/<name>, or direct file path
    cand_rel = raw[len("/api/uploads/"):] if raw.startswith("/api/uploads/") else raw
    for cand in (Path(raw), root_dir / cand_rel, up_dir / Path(cand_rel).name):
        try:
            if cand.exists() and cand.is_file():
                return cand
        except Exception:
            pass
    return None


def analyze_image_with_vision(entity: str, ai_client: Any, runs_dir: Path | None = None) -> dict[str, Any]:
    """Run deterministic EXIF extraction + optional Gemini Vision GEOINT/OCR inspection on any resolved image."""
    p = resolve_image_path(entity, runs_dir=runs_dir)
    if not p:
        if re.match(r"^https?://", (entity or "").strip(), re.I):
            return {
                "status": "needs_human",
                "raw_output": f"Could not fetch image URL '{entity}' automatically; inspect via reverse-image URLs.",
                "findings": build_reverse_image_urls(entity),
            }
        return {
            "status": "needs_human",
            "raw_output": f"Image '{entity}' is only a filename note (not uploaded or present on disk). Drop or upload the image in Step 1 to run EXIF GPS, ELA, pHash, and Gemini Vision OCR.",
            "findings": [],
        }

    exif = extract_image_exif_summary(p)
    findings: list[dict[str, Any]] = [
        {"finding_type": "image_dimensions", "finding_value": f"{exif.get('format')} {exif.get('width')}x{exif.get('height')} (SHA256={exif.get('sha256', '')[:16]}...)", "confidence": 0.98},
    ]
    if exif.get("gps"):
        lat, lon = exif["gps"]["lat"], exif["gps"]["lon"]
        findings.append({
            "finding_type": "exif_gps_coordinates",
            "finding_value": f"{lat}, {lon} (https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon})",
            "confidence": 0.97,
            "details": "Embedded EXIF GPS coordinates extracted cleanly — ready for Reverse Geocode & SunCalc",
        })
    if exif.get("datetime_original"):
        findings.append({"finding_type": "exif_datetime_original", "finding_value": exif["datetime_original"], "confidence": 0.96})
    if exif.get("camera") or exif.get("software"):
        findings.append({"finding_type": "exif_device_software", "finding_value": f"Camera='{exif.get('camera') or '?'}' | Software='{exif.get('software') or '?'}'", "confidence": 0.95})

    if ai_client and not getattr(ai_client, "offline_only", False) and getattr(ai_client, "api_key", ""):
        try:
            vision_prompt = (
                "You are PARALLAX's Visual OSINT & GEOINT Analyst. Inspect the provided image strictly for investigative facts "
                "(no speculation presented as fact). Return STRICT JSON with keys: "
                '{"scene_summary": "...", "visible_text_ocr": ["..."], "location_clues": ["architecture, signage, road markings, alphabet, vegetation..."], '
                '"identifiers_or_plates": ["..."], "lighting_and_shadows": "sun angle/shadow direction/time-of-day clue", '
                '"authenticity_or_tamper_notes": "..."}'
            )
            vis, meta = ai_client.analyze_image(p, vision_prompt)
            if vis.get("scene_summary"):
                findings.append({"finding_type": "vision_scene_summary", "finding_value": str(vis["scene_summary"])[:380], "confidence": 0.86, "details": f"Model: {meta.get('model')}"})
            for txt in (vis.get("visible_text_ocr") or [])[:5]:
                if str(txt).strip():
                    findings.append({"finding_type": "vision_ocr_text", "finding_value": str(txt)[:220], "confidence": 0.84})
            for loc_c in (vis.get("location_clues") or [])[:4]:
                if str(loc_c).strip():
                    findings.append({"finding_type": "vision_location_clue", "finding_value": str(loc_c)[:220], "confidence": 0.72})
            for ident in (vis.get("identifiers_or_plates") or [])[:4]:
                if str(ident).strip():
                    findings.append({"finding_type": "vision_identifier_ocr", "finding_value": str(ident)[:180], "confidence": 0.80})
            if vis.get("lighting_and_shadows"):
                findings.append({"finding_type": "vision_shadow_lighting", "finding_value": str(vis["lighting_and_shadows"])[:240], "confidence": 0.78})
            if vis.get("authenticity_or_tamper_notes"):
                findings.append({"finding_type": "vision_tamper_cues", "finding_value": str(vis["authenticity_or_tamper_notes"])[:240], "confidence": 0.74})
        except Exception as exc:
            findings.append({"finding_type": "vision_error_note", "finding_value": f"Vision AI skipped cleanly: {str(exc)[:140]}", "confidence": 0.5})

    if re.match(r"^https?://", (entity or "").strip(), re.I):
        findings.extend(build_reverse_image_urls(entity))

    return {
        "status": "success",
        "raw_output": "\n".join(f"{f['finding_type']}: {f['finding_value']}" for f in findings),
        "exif": exif,
        "findings": findings,
    }


def build_reverse_image_urls(entity: str) -> list[dict[str, Any]]:
    """Build URL-seeded reverse-image pivots for http(s) images or hash-based lookup pivots for local images."""
    s = (entity or "").strip()
    if re.match(r"^https?://", s, re.I):
        q = quote_plus(s)
        return [
            {"finding_type": "pivot_url", "finding_value": f"https://lens.google.com/uploadbyurl?url={q}", "confidence": 0.8},
            {"finding_type": "pivot_url", "finding_value": f"https://yandex.com/images/search?rpt=imageview&url={q}", "confidence": 0.8},
            {"finding_type": "pivot_url", "finding_value": f"https://tineye.com/search?url={q}", "confidence": 0.8},
        ]
    return []
