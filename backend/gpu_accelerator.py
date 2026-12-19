"""GPU Hardware Acceleration & Telemetry Helper (OpenCV OpenCL RTX 3050 A / Local Inference)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

_GPU_CACHE: dict[str, Any] | None = None


def init_opencl_gpu() -> bool:
    """Enable OpenCV OpenCL GPU acceleration when a discrete/integrated GPU is available."""
    try:
        import cv2
        if cv2.ocl.haveOpenCL():
            cv2.ocl.setUseOpenCL(True)
            return bool(cv2.ocl.useOpenCL())
    except Exception:
        pass
    return False


def get_gpu_status() -> dict[str, Any]:
    """Detect GPU accelerators (NVIDIA CUDA/nvidia-smi + OpenCV OpenCL UMat + Ollama GPU readiness)."""
    global _GPU_CACHE
    if _GPU_CACHE is not None:
        return _GPU_CACHE

    gpus: list[dict[str, Any]] = []
    nvsmi = shutil.which("nvidia-smi")
    if nvsmi:
        try:
            r = subprocess.run(
                [nvsmi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 2:
                        gpus.append({
                            "name": parts[0],
                            "vram_mb": int(parts[1]) if parts[1].isdigit() else 0,
                            "driver": parts[2] if len(parts) > 2 else "",
                            "backend": "NVIDIA CUDA / OpenCL",
                        })
        except Exception:
            pass

    ocl_active = init_opencl_gpu()
    ocl_device = ""
    if ocl_active:
        try:
            import cv2
            ocl_device = cv2.ocl.Device.getDefault().name()
            if not gpus and ocl_device:
                gpus.append({"name": ocl_device, "vram_mb": 0, "driver": "", "backend": "OpenCL"})
        except Exception:
            pass

    cpu_count = os.cpu_count() or 8
    worker_pool = min(48, max(24, cpu_count * 2))
    info = {
        "available": bool(gpus or ocl_active),
        "gpus": gpus,
        "primary_gpu": gpus[0]["name"] if gpus else (ocl_device or "CPU Only"),
        "opencl_active": ocl_active,
        "opencl_device": ocl_device,
        "recommended_workers": worker_pool,
        "accelerated_tasks": [
            "OpenCV OpenCL UMat Image ELA & Forensics" if ocl_active else "CPU Image Forensics",
            "Parallel Multi-Tool Probe Dispatch",
            "Ollama Local GPU Offload Ready" if gpus else "Cloud Gemini Free-Tier Inference",
        ],
    }
    _GPU_CACHE = info
    return info


def gpu_image_ela_and_stats(image_path: Path, quality: int = 90) -> dict[str, Any] | None:
    """Compute JPEG Error Level Analysis & RGB channel histogram using OpenCV UMat (GPU OpenCL when active)."""
    try:
        import cv2
        import numpy as np

        img_np = cv2.imdecode(np.fromfile(str(image_path), dtype=np.uint8), cv2.IMREAD_COLOR)
        if img_np is None:
            return None
        use_ocl = init_opencl_gpu()
        ok, enc = cv2.imencode(".jpg", img_np, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
        if not ok:
            return None
        recomp_np = cv2.imdecode(enc, cv2.IMREAD_COLOR)
        if recomp_np is None:
            return None

        if use_ocl:
            u_orig = cv2.UMat(img_np)
            u_recomp = cv2.UMat(recomp_np)
            u_diff = cv2.absdiff(u_orig, u_recomp)
            diff_np = u_diff.get()
        else:
            diff_np = cv2.absdiff(img_np, recomp_np)

        max_diff = int(diff_np.max()) if diff_np.size else 0
        mean_diff = round(float(diff_np.mean()), 3) if diff_np.size else 0.0
        lsb_ratio = round(float((img_np & 1).mean()), 4) if img_np.size else 0.0
        h, w = img_np.shape[:2]
        return {
            "max_diff": max_diff,
            "mean_diff": mean_diff,
            "lsb_ratio": lsb_ratio,
            "width": int(w),
            "height": int(h),
            "accelerated_by": f"GPU OpenCL ({get_gpu_status().get('opencl_device')})" if use_ocl else "CPU OpenCV",
        }
    except Exception:
        return None
