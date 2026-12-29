#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Offline JSONL adapter for mlx_vlm (image & video-keyframe scene/action enrichment)."""

from __future__ import annotations

import os

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"

import argparse
import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

IMAGE_PROMPTS: dict[str, str] = {
    "describe": (
        "Describe what is visible in this image in 1-2 concise factual sentences: "
        "subjects, setting, objects, and overall scene."
    ),
    "action": (
        "In one concise sentence, state what action, activity, or event is taking place "
        "in this image (or 'No specific action' if static)."
    ),
}

VIDEO_PROMPTS: dict[str, str] = {
    "describe": (
        "These evenly spaced keyframes come from a single video clip. "
        "Describe the setting, subjects, and visual scene in 1-2 concise factual sentences."
    ),
    "action": (
        "These evenly spaced keyframes show a sequence from a single video clip. "
        "In 1-2 concise sentences, describe what happens or changes across the frames."
    ),
}


def emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def prepare_image_path(
    src_path: str | Path,
    tmp_dir: str | Path,
    max_side: int = 1024,
) -> tuple[str, list[int], list[int]]:
    """Apply EXIF transpose, convert to RGB, downscale to max_side, and save JPEG q=92."""
    from PIL import Image, ImageOps

    src = Path(src_path)
    out_dir = Path(tmp_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with Image.open(src) as im:
        img = ImageOps.exif_transpose(im).convert("RGB")
        orig_w, orig_h = img.size
        if max_side > 0 and max(orig_w, orig_h) > max_side:
            img.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
        new_w, new_h = img.size
        out_path = out_dir / f"{src.stem}_prep.jpg"
        counter = 1
        while out_path.exists():
            out_path = out_dir / f"{src.stem}_prep_{counter}.jpg"
            counter += 1
        img.save(out_path, format="JPEG", quality=92)
    return str(out_path), [orig_w, orig_h], [new_w, new_h]


def _probe_video_duration(src_path: Path) -> float | None:
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        return None
    proc = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(src_path),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        return None
    try:
        dur = float(proc.stdout.strip())
    except ValueError:
        return None
    return round(dur, 3) if dur > 0 else None


def extract_video_keyframes(
    src_path: str | Path,
    tmp_dir: str | Path,
    num_frames: int = 4,
    max_side: int = 1024,
) -> tuple[list[str], float | None]:
    """Extract 3..5 evenly spaced video keyframes and normalize each via prepare_image_path."""
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        raise RuntimeError("ffmpeg not found")

    n = max(3, min(int(num_frames), 5))
    src = Path(src_path)
    out_dir = Path(tmp_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    duration_s = _probe_video_duration(src)

    raw_frames: list[Path] = []
    if duration_s is not None and duration_s > 0:
        for idx in range(n):
            ts = duration_s * (idx + 0.5) / n
            raw_path = out_dir / f"raw_{idx:02d}.jpg"
            subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-ss",
                    f"{ts:.3f}",
                    "-i",
                    str(src),
                    "-frames:v",
                    "1",
                    "-q:v",
                    "2",
                    str(raw_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if raw_path.is_file() and raw_path.stat().st_size > 0:
                raw_frames.append(raw_path)

    if not raw_frames:
        pattern = out_dir / "raw_%02d.jpg"
        subprocess.run(
            [
                ffmpeg_bin,
                "-y",
                "-i",
                str(src),
                "-frames:v",
                str(n),
                "-q:v",
                "2",
                str(pattern),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        raw_frames = sorted(p for p in out_dir.glob("raw_*.jpg") if p.is_file() and p.stat().st_size > 0)

    if not raw_frames:
        raise RuntimeError(f"Failed to extract keyframes from video: {src}")

    prepared: list[str] = []
    for rf in raw_frames:
        prep_path, _, _ = prepare_image_path(rf, out_dir, max_side=max_side)
        prepared.append(prep_path)
    return prepared, duration_s


def _get_apply_chat_template() -> Any:
    try:
        from mlx_vlm.prompt_utils import apply_chat_template

        return apply_chat_template
    except ImportError:
        from mlx_vlm import apply_chat_template

        return apply_chat_template


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline MLX VLM JSONL adapter.")
    parser.add_argument("--engine-id", default="qwen2.5-vl-3b-1024")
    parser.add_argument("--model-path", required=True)
    parser.add_argument("--max-side", type=int, default=1024)
    parser.add_argument("--video-frames", type=int, default=4)
    parser.add_argument("--max-tokens", type=int, default=180)
    args = parser.parse_args()

    loaded: tuple[Any, Any, Any] | None = None

    def _ensure_loaded() -> tuple[Any, Any, Any]:
        nonlocal loaded
        if loaded is not None:
            return loaded
        with contextlib.redirect_stdout(sys.stderr):
            import mlx_vlm
            from mlx_vlm.utils import load_config

            model, processor = mlx_vlm.load(args.model_path)
            config = load_config(args.model_path)
        loaded = (model, processor, config)
        return loaded

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            sha = str(req["sha256"])
            path = str(req["path"])
            mime = str(req.get("mime") or "")
            raw_tasks = req.get("tasks") or ["describe", "action"]
            req_tasks = [str(t) for t in raw_tasks] if isinstance(raw_tasks, list) else ["describe", "action"]
        except Exception as exc:
            emit({"engine": args.engine_id, "error": f"Invalid JSONL request: {exc}"})
            continue

        is_video = mime.lower().startswith("video/")
        with tempfile.TemporaryDirectory() as tmp_dir:
            try:
                if is_video:
                    images, duration_s = extract_video_keyframes(
                        path,
                        tmp_dir,
                        num_frames=args.video_frames,
                        max_side=args.max_side,
                    )
                    base_data: dict[str, Any] = {
                        "max_side": args.max_side,
                        "frames": len(images),
                        "duration_s": duration_s,
                    }
                else:
                    prep_path, orig_size, new_size = prepare_image_path(
                        path,
                        tmp_dir,
                        max_side=args.max_side,
                    )
                    images = [prep_path]
                    base_data = {
                        "max_side": args.max_side,
                        "frames": 1,
                        "orig_size": orig_size,
                        "resized_size": new_size,
                    }
            except Exception as exc:
                for task in req_tasks:
                    emit({"sha256": sha, "task": task, "engine": args.engine_id, "error": str(exc)})
                continue

            prompts = VIDEO_PROMPTS if is_video else IMAGE_PROMPTS
            for task in req_tasks:
                if task not in prompts:
                    emit(
                        {
                            "sha256": sha,
                            "task": task,
                            "engine": args.engine_id,
                            "error": f"Unsupported task: {task}",
                        }
                    )
                    continue

                t0 = time.monotonic()
                try:
                    model, processor, config = _ensure_loaded()
                    with contextlib.redirect_stdout(sys.stderr):
                        import mlx_vlm

                        apply_chat_template = _get_apply_chat_template()
                        formatted_prompt = apply_chat_template(
                            processor,
                            config,
                            prompts[task],
                            num_images=len(images),
                        )
                        res = mlx_vlm.generate(
                            model,
                            processor,
                            formatted_prompt,
                            image=images,
                            max_tokens=args.max_tokens,
                            temperature=0.0,
                            verbose=False,
                        )
                    raw_text = getattr(res, "text", None)
                    text = (raw_text if raw_text is not None else str(res)).strip()
                    elapsed_ms = int((time.monotonic() - t0) * 1000)
                    emit(
                        {
                            "sha256": sha,
                            "task": task,
                            "engine": args.engine_id,
                            "lang": "en",
                            "text": text,
                            "data_json": dict(base_data),
                            "elapsed_ms": elapsed_ms,
                        }
                    )
                except Exception as exc:
                    emit(
                        {
                            "sha256": sha,
                            "task": task,
                            "engine": args.engine_id,
                            "error": str(exc),
                        }
                    )


if __name__ == "__main__":
    main()
