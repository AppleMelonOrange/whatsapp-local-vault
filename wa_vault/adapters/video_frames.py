# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Shared ffmpeg/ffprobe resolution and deterministic video keyframe extraction."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

DEFAULT_VIDEO_KEYFRAMES = 4
MIN_VIDEO_KEYFRAMES = 3
MAX_VIDEO_KEYFRAMES = 5

_FALLBACK_BIN_DIRS: tuple[str, ...] = (
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
)


def find_ffmpeg_binary(name: str = "ffmpeg") -> str | None:
    """Resolve an ffmpeg-family binary via env override, PATH, or standard macOS/Unix dirs."""
    env_val = os.environ.get(f"WA_VAULT_{name.upper()}", "").strip()
    if env_val:
        cand = Path(env_val).expanduser()
        if cand.is_file():
            return str(cand)
        which_env = shutil.which(env_val)
        if which_env:
            return which_env

    which_name = shutil.which(name)
    if which_name:
        return which_name

    for prefix in _FALLBACK_BIN_DIRS:
        cand = Path(prefix) / name
        if cand.is_file():
            return str(cand)
    return None


def probe_video_duration(src_path: str | Path) -> float | None:
    """Return video duration in seconds via ffprobe, or None if unavailable/unreadable."""
    ffprobe_bin = find_ffmpeg_binary("ffprobe")
    if not ffprobe_bin:
        return None
    try:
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
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        dur = float(proc.stdout.strip())
    except ValueError:
        return None
    return round(dur, 3) if dur > 0 else None


def compute_keyframe_timestamps(
    duration_s: float | None,
    num_frames: int = DEFAULT_VIDEO_KEYFRAMES,
) -> list[float]:
    """Compute evenly spaced seek timestamps (clamped to 3..5 frames) when duration > 0.2s."""
    n = max(MIN_VIDEO_KEYFRAMES, min(int(num_frames), MAX_VIDEO_KEYFRAMES))
    if duration_s and duration_s > 0.2:
        return [duration_s * (idx + 0.5) / n for idx in range(n)]
    return []


def extract_raw_video_keyframes(
    src_path: str | Path,
    out_dir: str | Path,
    *,
    num_frames: int = DEFAULT_VIDEO_KEYFRAMES,
) -> tuple[list[str], float | None]:
    """Extract 3..5 deterministic raw JPEG keyframes into out_dir and return (sorted_paths, duration_s)."""
    ffmpeg_bin = find_ffmpeg_binary("ffmpeg")
    if not ffmpeg_bin:
        raise FileNotFoundError("ffmpeg not found")

    n = max(MIN_VIDEO_KEYFRAMES, min(int(num_frames), MAX_VIDEO_KEYFRAMES))
    src = Path(src_path)
    dest_dir = Path(out_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    duration_s = probe_video_duration(src)

    raw_frames: list[Path] = []
    for idx, ts in enumerate(compute_keyframe_timestamps(duration_s, n)):
        raw_path = dest_dir / f"raw_{idx:02d}.jpg"
        try:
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
        except (OSError, subprocess.TimeoutExpired):
            continue
        if raw_path.is_file() and raw_path.stat().st_size > 0:
            raw_frames.append(raw_path)

    if not raw_frames:
        pattern = dest_dir / "raw_%02d.jpg"
        try:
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
        except (OSError, subprocess.TimeoutExpired):
            pass
        raw_frames = sorted(
            p for p in dest_dir.glob("raw_*.jpg") if p.is_file() and p.stat().st_size > 0
        )

    return [str(p) for p in sorted(raw_frames)], duration_s
