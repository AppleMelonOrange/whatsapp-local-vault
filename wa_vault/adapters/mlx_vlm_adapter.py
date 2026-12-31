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


_FACE_MARKER_COLORS: tuple[tuple[int, int, int], ...] = (
    (0, 220, 255),   # cyan
    (255, 225, 0),   # yellow
    (60, 240, 80),   # lime
    (255, 70, 210),  # magenta
    (255, 145, 0),   # orange
    (255, 255, 255), # white
)


def _pos_label(face: dict[str, Any]) -> str:
    cx = float(face.get("x") or 0.0) + float(face.get("w") or 0.0) / 2.0
    if cx < 0.36:
        return "left"
    if cx > 0.64:
        return "right"
    return "center"


def draw_face_markers(img: Any, faces: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Draw Set-of-Mark face boxes and P-tag pills onto an in-memory PIL RGB image copy."""
    from PIL import ImageDraw, ImageFont

    draw = ImageDraw.Draw(img)
    width, height = img.size
    if width <= 0 or height <= 0:
        return []
    line_w = max(2, round(min(width, height) * 0.004))
    font_size = max(14, min(28, round(min(width, height) * 0.028)))
    try:
        font = ImageFont.load_default(size=font_size)
    except TypeError:
        font = ImageFont.load_default()

    meta: list[tuple[str, str]] = []
    for idx, face in enumerate(faces):
        tag = str(face.get("tag") or f"P{idx + 1}")
        color = _FACE_MARKER_COLORS[idx % len(_FACE_MARKER_COLORS)]
        fx = float(face.get("x") or 0.0)
        fy = float(face.get("y") or 0.0)
        fw = float(face.get("w") or 0.0)
        fh = float(face.get("h") or 0.0)
        x1 = max(0, min(width - 1, int(round(fx * width))))
        y1 = max(0, min(height - 1, int(round(fy * height))))
        x2 = max(x1 + 1, min(width - 1, int(round((fx + fw) * width))))
        y2 = max(y1 + 1, min(height - 1, int(round((fy + fh) * height))))

        # Thin dark outer stroke keeps bright markers legible on light backgrounds.
        outer = (max(0, x1 - 1), max(0, y1 - 1), min(width - 1, x2 + 1), min(height - 1, y2 + 1))
        draw.rectangle(outer, outline=(0, 0, 0), width=line_w + 2)
        draw.rectangle((x1, y1, x2, y2), outline=color, width=line_w)

        pad_x = 5
        pad_y = 2
        bbox = draw.textbbox((0, 0), tag, font=font)
        tw = max(1, bbox[2] - bbox[0])
        th = max(1, bbox[3] - bbox[1])
        pill_w = tw + pad_x * 2
        pill_h = th + pad_y * 2
        px1 = max(0, min(max(0, width - pill_w), x1))
        if y1 >= pill_h + 2:
            py1 = y1 - pill_h - 1
        else:
            py1 = min(max(0, height - pill_h), y1 + 2)
        px2 = min(width - 1, px1 + pill_w)
        py2 = min(height - 1, py1 + pill_h)
        draw.rectangle((px1, py1, px2, py2), fill=color, outline=(0, 0, 0), width=1)
        draw.text((px1 + pad_x - bbox[0], py1 + pad_y - bbox[1]), tag, fill=(0, 0, 0), font=font)
        meta.append((tag, _pos_label(face)))
    return meta


def build_image_prompts(
    faces: list[dict[str, Any]] | None,
    total_faces: int = 0,
) -> dict[str, str]:
    """Return image prompts for default, single-face text-only, or multi-face SoM modes."""
    if not faces:
        return dict(IMAGE_PROMPTS)
    eff_total = max(int(total_faces or 0), len(faces))
    if len(faces) == 1 and eff_total <= 1:
        tag = str(faces[0].get("tag") or "P1")
        return {
            "describe": (
                f"The person in this image is [{tag}]. Describe what is visible in 1-2 concise "
                f"factual sentences, referring to them as [{tag}], including their activity, "
                "setting, and key objects."
            ),
            "action": (
                f"The person in this image is [{tag}]. In one concise sentence, state what "
                f"action, activity, or event [{tag}] is doing (refer to them as [{tag}], "
                "or reply 'No specific action' if static)."
            ),
        }
    hints = ", ".join(f"[{f.get('tag') or f'P{i + 1}'}] ({_pos_label(f)})" for i, f in enumerate(faces))
    return {
        "describe": (
            f"Labeled people in this photo: {hints}. Each label sits on that person's face. "
            "Describe what is visible in 1-2 concise factual sentences, referring to each "
            "labeled person by their tag (e.g. [P1]) and stating what each is doing, the "
            "setting, and key objects. Do not mention boxes, borders, colors, or labels."
        ),
        "action": (
            f"Labeled people in this photo: {hints}. Each label sits on that person's face. "
            "In one concise sentence, state what action or activity each labeled person is "
            "doing using their tag (e.g. [P1]), or reply 'No specific action' if static. "
            "Do not mention boxes, borders, colors, or labels."
        ),
    }


def prepare_image_path(
    src_path: str | Path,
    tmp_dir: str | Path,
    max_side: int = 1024,
    *,
    faces: list[dict[str, Any]] | None = None,
    total_faces: int = 0,
) -> tuple[str, list[int], list[int]]:
    """Apply EXIF transpose, convert to RGB, downscale to max_side, and save JPEG q=92."""
    from PIL import Image, ImageFile, ImageOps

    ImageFile.LOAD_TRUNCATED_IMAGES = True
    src = Path(src_path)
    out_dir = Path(tmp_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with Image.open(src) as im:
        img = ImageOps.exif_transpose(im).convert("RGB")
        orig_w, orig_h = img.size
        if max_side > 0 and max(orig_w, orig_h) > max_side:
            img.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
        new_w, new_h = img.size
        if faces and (int(total_faces or 0) > 1 or len(faces) > 1):
            draw_face_markers(img, faces)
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
            raw_faces = req.get("faces")
            req_faces = (
                [f for f in raw_faces if isinstance(f, dict)]
                if isinstance(raw_faces, list)
                else []
            )
            total_faces = int(req.get("total_faces") or len(req_faces))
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
                        faces=req_faces,
                        total_faces=total_faces,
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

            prompts = VIDEO_PROMPTS if is_video else build_image_prompts(req_faces, total_faces=total_faces)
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
