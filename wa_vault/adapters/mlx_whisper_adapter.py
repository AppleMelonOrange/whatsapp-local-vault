#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Offline JSONL adapter for mlx_whisper (whisper-large-v3-turbo)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"


def emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline MLX Whisper JSONL adapter.")
    parser.add_argument("--engine-id", default="whisper-v3-turbo:auto")
    parser.add_argument("--model-path", required=True)
    args = parser.parse_args()

    import mlx_whisper

    forced_lang = None
    if args.engine_id.endswith(":yue"):
        forced_lang = "yue"

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            sha = str(req["sha256"])
            path = str(req["path"])
        except Exception as exc:
            emit({"engine": args.engine_id, "error": f"Invalid JSONL request: {exc}"})
            continue

        t0 = time.monotonic()
        try:
            kwargs: dict = {
                "path_or_hf_repo": args.model_path,
                "temperature": 0.0,
            }
            if forced_lang:
                kwargs["language"] = forced_lang
            res = mlx_whisper.transcribe(path, **kwargs)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            emit(
                {
                    "sha256": sha,
                    "task": "transcript",
                    "engine": args.engine_id,
                    "lang": str(res.get("language") or forced_lang or "auto"),
                    "text": (res.get("text") or "").strip(),
                    "elapsed_ms": elapsed_ms,
                }
            )
        except Exception as exc:
            emit(
                {
                    "sha256": sha,
                    "task": "transcript",
                    "engine": args.engine_id,
                    "error": str(exc),
                }
            )


if __name__ == "__main__":
    main()
