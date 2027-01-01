# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local Apple Photos-seeded face scanning, seed outlier filtering, and vectorized matching."""

from __future__ import annotations

import argparse
import array
import base64
import json
import math
import os
import shlex
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from collections import deque
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

try:
    import numpy as np
except ImportError:  # Frozen .app omits numpy; use stdlib + face-python scorer.
    np = None  # type: ignore[assignment]

from wa_vault.adapters.video_frames import DEFAULT_VIDEO_KEYFRAMES
from wa_vault.crypto import chmod_private
from wa_vault.enrich import (
    _adapter_file,
    _invoke_adapter,
    _mlx_python_candidates,
    _now_iso,
    _probe_python_imports,
    _terminate_adapter_proc,
    collect_merged_blobs,
    connect_enrich,
    enrich_db_path,
    ensure_enrich_migrated,
    has_enrich_db,
    init_enrich_db,
    run_jsonl_adapter,
    vault_active_cutoff_ts,
)
from wa_vault.settings import (
    _validate_face_library_path,
    _validate_face_source_mode,
    _validate_face_ssh_host,
)

DEFAULT_FACE_ENGINE = "arcface-r50-v1"
DET_MODEL_NAME = "det_10g.onnx"
REC_MODEL_NAME = "w600k_r50.onnx"
BUFFALO_L_URL = "https://github.com/deepinsight/insightface/releases/download/v0.7/buffalo_l.zip"

EMBEDDING_DIM = 512
EMBEDDING_BYTES = EMBEDDING_DIM * 2
FACE_SCAN_IMAGE_MIMES: frozenset[str] = frozenset(
    {
        "image/jpeg",
        "image/jpg",
        "image/png",
        "image/heic",
        "image/heif",
        "image/tiff",
        "image/bmp",
        "image/gif",
    }
)
FACE_SCAN_VIDEO_MIMES: frozenset[str] = frozenset(
    {
        "video/mp4",
        "video/quicktime",
        "video/x-m4v",
        "video/webm",
        "video/3gpp",
        "video/x-matroska",
    }
)
FACE_SCAN_MIMES: frozenset[str] = FACE_SCAN_IMAGE_MIMES | FACE_SCAN_VIDEO_MIMES


def default_face_model_dir() -> Path:
    """Return local directory holding face ONNX weights (never inside the .app bundle)."""
    override = os.environ.get("WA_VAULT_FACE_MODEL_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WhatsAppVault" / "models" / "face"
    return Path.home() / ".cache" / "wa-vault" / "models" / "face"


def face_models_ready(model_dir: Path | None = None) -> bool:
    """Return True iff both det_10g.onnx and w600k_r50.onnx exist and are non-empty."""
    target = (model_dir or default_face_model_dir()).expanduser()
    det = target / DET_MODEL_NAME
    rec = target / REC_MODEL_NAME
    try:
        return det.is_file() and det.stat().st_size > 0 and rec.is_file() and rec.stat().st_size > 0
    except OSError:
        return False


def find_face_python() -> str | None:
    """Locate a Python executable with onnxruntime, numpy, and PIL installed."""
    return _probe_python_imports(
        _mlx_python_candidates("WA_VAULT_FACE_PYTHON"),
        "import onnxruntime, numpy, PIL",
    )


def _face_adapter_script() -> Path:
    return _adapter_file("face_onnx_adapter.py")


def download_face_models(
    model_dir: Path | None = None,
    *,
    url: str = BUFFALO_L_URL,
    timeout: int = 300,
    force: bool = False,
) -> Path:
    """Explicitly download buffalo_l.zip and atomically extract det_10g.onnx + w600k_r50.onnx."""
    target = (model_dir or default_face_model_dir()).expanduser()
    target.mkdir(parents=True, exist_ok=True)
    chmod_private(target, is_dir=True)
    if not force and face_models_ready(target):
        return target

    wanted = {DET_MODEL_NAME, REC_MODEL_NAME}
    tmp_zip_path: Path | None = None
    tmp_extracted: list[Path] = []
    try:
        with tempfile.NamedTemporaryFile(
            dir=target, prefix=".buffalo_l_", suffix=".zip.tmp", delete=False
        ) as tmp_zip:
            tmp_zip_path = Path(tmp_zip.name)
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    tmp_zip.write(chunk)
        chmod_private(tmp_zip_path)

        found_members: dict[str, str] = {}
        with zipfile.ZipFile(tmp_zip_path, "r") as zf:
            for member in zf.namelist():
                base = Path(member).name
                if base in wanted and not member.endswith("/"):
                    found_members[base] = member

            missing = sorted(wanted - set(found_members.keys()))
            if missing:
                raise RuntimeError(f"Archive missing expected ONNX weights: {missing}")

            staged: dict[str, Path] = {}
            for model_name, member in found_members.items():
                fd, tmp_name = tempfile.mkstemp(dir=target, prefix=f".{model_name}.", suffix=".tmp")
                tmp_file = Path(tmp_name)
                tmp_extracted.append(tmp_file)
                with os.fdopen(fd, "wb") as dst, zf.open(member, "r") as src:
                    while True:
                        buf = src.read(1024 * 1024)
                        if not buf:
                            break
                        dst.write(buf)
                chmod_private(tmp_file)
                staged[model_name] = tmp_file

        for model_name, tmp_file in staged.items():
            os.replace(tmp_file, target / model_name)
            chmod_private(target / model_name)
    finally:
        if tmp_zip_path is not None:
            tmp_zip_path.unlink(missing_ok=True)
        for p in tmp_extracted:
            if p.exists():
                p.unlink(missing_ok=True)

    if not face_models_ready(target):
        raise RuntimeError(f"Face model extraction incomplete in {target}")
    return target


def _normalize_vec_list(vec: Sequence[Any]) -> list[float]:
    vals = [float(x) for x in vec]
    norm = math.sqrt(sum(v * v for v in vals))
    if norm > 0.0:
        return [v / norm for v in vals]
    return vals


def _coerce_vec_lists(embeddings: Any) -> list[list[float]]:
    if hasattr(embeddings, "tolist"):
        embeddings = embeddings.tolist()
    seq = list(embeddings)
    if not seq:
        return []
    if isinstance(seq[0], (int, float)):
        return [[float(x) for x in seq]]
    return [[float(x) for x in row] for row in seq]


def encode_embedding_f16(vec: Any) -> bytes:
    """L2-normalize a 512-dim vector and pack as 1024-byte little-endian float16."""
    if np is not None:
        arr = np.asarray(vec, dtype=np.float32).reshape(-1)
        if arr.size != EMBEDDING_DIM:
            raise ValueError(f"Expected {EMBEDDING_DIM}-dim embedding, got {arr.size}")
        norm = float(np.linalg.norm(arr))
        if norm > 0.0:
            arr = arr / norm
        return arr.astype("<f2").tobytes()

    raw_vec = vec.tolist() if hasattr(vec, "tolist") else vec
    vals = [float(x) for x in raw_vec]
    if len(vals) != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM}-dim embedding, got {len(vals)}")
    norm = math.sqrt(sum(v * v for v in vals))
    if norm > 0.0:
        vals = [v / norm for v in vals]
    return struct.pack(f"<{EMBEDDING_DIM}e", *vals)


def decode_embedding_f16(blob: bytes | memoryview) -> Any:
    """Unpack a 1024-byte little-endian float16 blob into L2-normalized float32 (512,)."""
    raw = bytes(blob)
    if np is not None:
        arr = np.frombuffer(raw, dtype="<f2").astype(np.float32)
        if arr.size != EMBEDDING_DIM:
            raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {arr.size}")
        norm = float(np.linalg.norm(arr))
        if norm > 0.0:
            arr = arr / norm
        return arr

    if len(raw) != EMBEDDING_BYTES:
        raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {len(raw) // 2}")
    return _normalize_vec_list(struct.unpack(f"<{EMBEDDING_DIM}e", raw))


def _normalize_rows(mat: Any) -> Any:
    arr = np.asarray(mat, dtype=np.float32)
    if arr.size == 0:
        return arr.reshape((0, EMBEDDING_DIM))
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    return np.where(norms > 0.0, arr / np.maximum(norms, 1e-12), arr)


def filter_seed_outlier_indices(
    embeddings: Any,
    *,
    min_median_sim: float = 0.35,
) -> list[int]:
    """Return kept seed indices after dropping outliers whose median pairwise cosine < threshold."""
    if np is not None:
        arr = np.asarray(embeddings, dtype=np.float32)
        if arr.size == 0:
            return []
        if arr.ndim == 1:
            arr = arr.reshape((1, -1))
        n = arr.shape[0]
        if n < 3:
            return list(range(n))

        normed = _normalize_rows(arr)
        sim = normed @ normed.T
        kept: list[int] = []
        for i in range(n):
            others = np.delete(sim[i], i)
            if float(np.median(others)) >= float(min_median_sim):
                kept.append(i)
        return kept

    rows = _coerce_vec_lists(embeddings)
    n = len(rows)
    if n == 0:
        return []
    if n < 3:
        return list(range(n))
    normed_rows = [_normalize_vec_list(r) for r in rows]
    kept = []
    thresh = float(min_median_sim)
    for i in range(n):
        vi = normed_rows[i]
        others = [
            sum(a * b for a, b in zip(vi, normed_rows[j]))
            for j in range(n)
            if j != i
        ]
        if float(statistics.median(others)) >= thresh:
            kept.append(i)
    return kept


def filter_seed_outliers(
    embeddings: Any,
    *,
    min_median_sim: float = 0.35,
) -> Any:
    """Drop seed embeddings with median similarity to other seeds < min_median_sim (when N >= 3)."""
    if np is not None:
        arr = np.asarray(embeddings, dtype=np.float32)
        if arr.size == 0:
            return np.zeros((0, EMBEDDING_DIM), dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape((1, -1))
        kept = filter_seed_outlier_indices(arr, min_median_sim=min_median_sim)
        if not kept:
            return np.zeros((0, arr.shape[1]), dtype=np.float32)
        return _normalize_rows(arr[kept])

    rows = _coerce_vec_lists(embeddings)
    if not rows:
        return []
    kept = filter_seed_outlier_indices(rows, min_median_sim=min_median_sim)
    return [_normalize_vec_list(rows[i]) for i in kept]


def compute_centroid(embeddings: Any) -> Any:
    """Compute the L2-normalized mean centroid of seed embeddings."""
    if np is not None:
        arr = np.asarray(embeddings, dtype=np.float32)
        if arr.size == 0:
            raise ValueError("Cannot compute centroid of empty embeddings")
        if arr.ndim == 1:
            arr = arr.reshape((1, -1))
        normed = _normalize_rows(arr)
        mean_vec = np.mean(normed, axis=0, dtype=np.float32)
        norm = float(np.linalg.norm(mean_vec))
        if norm <= 0.0:
            raise ValueError("Centroid has zero norm")
        return mean_vec / norm

    rows = _coerce_vec_lists(embeddings)
    if not rows:
        raise ValueError("Cannot compute centroid of empty embeddings")
    normed_rows = [_normalize_vec_list(r) for r in rows]
    dim = len(normed_rows[0])
    inv_n = 1.0 / float(len(normed_rows))
    mean_list = [sum(r[d] for r in normed_rows) * inv_n for d in range(dim)]
    norm = math.sqrt(sum(v * v for v in mean_list))
    if norm <= 0.0:
        raise ValueError("Centroid has zero norm")
    return [v / norm for v in mean_list]


def pending_face_scan_blobs(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    scope_days: int = 0,
    limit: int | None = None,
    overlay_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Derive pending vault photos/videos via LEFT JOIN against media_face_scans(sha256, engine), newest-first."""
    merged = collect_merged_blobs(
        vault_dir,
        mime_prefixes=("image/", "video/"),
        overlay_dir=overlay_dir,
    )
    if not merged:
        return []

    min_ts: float | None = None
    if scope_days and int(scope_days) > 0:
        min_ts = vault_active_cutoff_ts(
            vault_dir,
            overlay_dir=overlay_dir,
            active_days=int(scope_days),
        )

    scanned_shas: set[str] = set()
    if has_enrich_db(vault_dir):
        ensure_enrich_migrated(vault_dir)
        econn = connect_enrich(vault_dir, readonly=True)
        try:
            for r in econn.execute(
                "SELECT sha256 FROM media_face_scans WHERE engine = ?",
                (engine,),
            ).fetchall():
                scanned_shas.add(str(r["sha256"]))
        finally:
            econn.close()

    items: list[dict[str, Any]] = []
    for sha, info in merged.items():
        mime = str(info.get("mime") or "").strip().lower()
        if mime not in FACE_SCAN_MIMES:
            continue
        if sha in scanned_shas:
            continue
        if min_ts is not None and (info["latest_ts"] or 0.0) < min_ts:
            continue
        items.append(dict(info))

    items.sort(key=lambda x: (x["latest_ts"], x["sha256"]), reverse=True)
    if limit is not None and limit >= 0:
        items = items[:limit]
    return items


def _delete_matches_for_shas(
    conn: sqlite3.Connection,
    engine: str,
    shas: Sequence[str],
) -> None:
    batch_size = 500
    for i in range(0, len(shas), batch_size):
        chunk = shas[i : i + batch_size]
        placeholders = ",".join("?" for _ in chunk)
        conn.execute(
            f"DELETE FROM media_face_matches WHERE engine = ? AND sha256 IN ({placeholders})",
            (engine, *chunk),
        )


def _top2_for_cols(row: Any, cols: Sequence[int]) -> tuple[int, float, float]:
    """Return (best_col, best_score, runner_up_score) over the given column indices."""
    best_col = cols[0]
    best_val = float(row[best_col])
    second_val = float("-inf")
    for col in cols[1:]:
        val = float(row[col])
        if val > best_val:
            second_val = best_val
            best_val = val
            best_col = col
        elif val > second_val:
            second_val = val
    return best_col, best_val, (0.0 if len(cols) == 1 else second_val)


def _match_photo_faces(
    photo_sha: str,
    face_indices: list[int],
    photo_scores: Any,
    person_uuids: list[str],
    *,
    engine: str,
    threshold: float,
    margin: float,
    matched_at: str,
) -> list[tuple[str, str, int, str, float, float, str]]:
    """Assign at most one face per person in a photo with threshold + margin gating."""
    num_faces = len(face_indices)
    num_people = len(person_uuids)
    if num_faces == 0 or num_people == 0:
        return []

    all_cols = list(range(num_people))
    if num_faces == 1:
        row = photo_scores[0]
        if num_people == 1:
            s1 = float(row[0])
            if s1 >= threshold:
                return [(photo_sha, engine, face_indices[0], person_uuids[0], s1, s1, matched_at)]
            return []
        best_p, s1, s2 = _top2_for_cols(row, all_cols)
        if s1 < threshold:
            return []
        m = s1 - s2
        if m >= margin:
            return [(photo_sha, engine, face_indices[0], person_uuids[best_p], s1, m, matched_at)]
        return []

    # Greedy assignment enforcing same-photo uniqueness: highest-scoring face wins each person,
    # and runner-up faces re-evaluate against remaining untaken people.
    unassigned = list(range(num_faces))
    taken_people: set[int] = set()
    matches: list[tuple[str, str, int, str, float, float, str]] = []

    while unassigned and len(taken_people) < num_people:
        avail_cols = [p for p in all_cols if p not in taken_people]
        best_cand: tuple[float, int, int, int, float] | None = None
        for fi in unassigned:
            row = photo_scores[fi]
            if len(avail_cols) == 1:
                best_p = avail_cols[0]
                s1 = float(row[best_p])
                m = s1
                ok = s1 >= threshold
            else:
                best_p, s1, s2 = _top2_for_cols(row, avail_cols)
                m = s1 - s2
                ok = s1 >= threshold and m >= margin
            if not ok:
                continue
            cand = (s1, -face_indices[fi], fi, best_p, m)
            if best_cand is None or cand > best_cand:
                best_cand = cand

        if best_cand is None:
            break
        s1, _, fi, best_p, m = best_cand
        matches.append((photo_sha, engine, face_indices[fi], person_uuids[best_p], s1, m, matched_at))
        unassigned.remove(fi)
        taken_people.add(best_p)

    return matches


def _read_exact_stream(stream: Any, n: int) -> bytes:
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError(f"Unexpected EOF from face scorer after {n - remaining}/{n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _score_chunk_pure_python(
    face_blobs: list[bytes],
    centroids: list[list[float]],
    seeds_by_person: list[list[list[float]]],
) -> list[list[float]]:
    """Pure-Python cosine + top-3 seed scoring fallback when neither numpy nor face-python is present."""
    num_people = len(centroids)
    out: list[list[float]] = []
    for raw in face_blobs:
        fvec = decode_embedding_f16(raw)
        row_scores: list[float] = []
        for p_idx in range(num_people):
            c_sim = sum(a * b for a, b in zip(fvec, centroids[p_idx]))
            p_seeds = seeds_by_person[p_idx]
            if not p_seeds:
                top3 = c_sim
            else:
                sims = [sum(a * b for a, b in zip(fvec, sv)) for sv in p_seeds]
                if len(sims) < 3:
                    top3 = max(sims)
                else:
                    sims.sort()
                    top3 = (sims[-1] + sims[-2] + sims[-3]) / 3.0
            row_scores.append(0.5 * c_sim + 0.5 * top3)
        out.append(row_scores)
    return out


def rematch_faces(
    conn: sqlite3.Connection,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    threshold: float = 0.42,
    margin: float = 0.05,
    shas: Sequence[str] | None = None,
    chunk_size: int = 10000,
) -> dict[str, int]:
    """Vectorized cosine matching from media_faces against photos_people + photos_person_seeds."""
    target_shas: list[str] | None = None
    if shas is not None:
        target_shas = list(dict.fromkeys(str(s) for s in shas if s))
        if not target_shas:
            return {"faces_evaluated": 0, "matched_faces": 0}
        _delete_matches_for_shas(conn, engine, target_shas)
    else:
        conn.execute("DELETE FROM media_face_matches WHERE engine = ?", (engine,))

    people_rows = conn.execute(
        "SELECT person_uuid, centroid_f16 FROM photos_people WHERE engine = ? ORDER BY person_uuid",
        (engine,),
    ).fetchall()
    if not people_rows:
        return {"faces_evaluated": 0, "matched_faces": 0}

    person_uuids: list[str] = [str(r["person_uuid"]) for r in people_rows]
    num_people = len(person_uuids)
    uuid_to_idx = {puuid: idx for idx, puuid in enumerate(person_uuids)}

    seed_rows = conn.execute(
        "SELECT person_uuid, embedding_f16 FROM photos_person_seeds ORDER BY person_uuid, seed_idx"
    ).fetchall()

    eff_chunk = max(1, int(chunk_size))
    matched_at = _now_iso()
    faces_evaluated = 0
    matched_faces = 0

    def _emit_chunk_matches(buf: list[sqlite3.Row], scores_rows: Any) -> None:
        nonlocal matched_faces
        m = len(buf)
        out_rows: list[tuple[str, str, int, str, float, float, str]] = []
        span_start = 0
        while span_start < m:
            cur_sha = str(buf[span_start]["sha256"])
            cur_frame = buf[span_start]["frame_idx"]
            span_end = span_start + 1
            while (
                span_end < m
                and str(buf[span_end]["sha256"]) == cur_sha
                and buf[span_end]["frame_idx"] == cur_frame
            ):
                span_end += 1
            face_indices = [int(buf[k]["face_idx"]) for k in range(span_start, span_end)]
            out_rows.extend(
                _match_photo_faces(
                    cur_sha,
                    face_indices,
                    scores_rows[span_start:span_end],
                    person_uuids,
                    engine=engine,
                    threshold=float(threshold),
                    margin=float(margin),
                    matched_at=matched_at,
                )
            )
            span_start = span_end

        if out_rows:
            conn.executemany(
                """
                INSERT INTO media_face_matches
                    (sha256, engine, face_idx, person_uuid, score, margin, matched_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                out_rows,
            )
            matched_faces += len(out_rows)

    def _stream_query(sql: str, params: tuple[Any, ...], flush_fn: Callable[[list[sqlite3.Row]], None]) -> None:
        buf: list[sqlite3.Row] = []
        cur_sha: str | None = None
        cursor = conn.execute(sql, params)
        for row in cursor:
            row_sha = str(row["sha256"])
            # Never split faces from the same sha256 across chunks so uniqueness holds.
            if len(buf) >= eff_chunk and row_sha != cur_sha:
                flush_fn(buf)
                buf.clear()
            buf.append(row)
            cur_sha = row_sha
        if buf:
            flush_fn(buf)

    def _run_all_queries(flush_fn: Callable[[list[sqlite3.Row]], None]) -> None:
        if target_shas is None:
            _stream_query(
                "SELECT sha256, face_idx, frame_idx, embedding_f16 FROM media_faces WHERE engine = ? ORDER BY sha256, frame_idx, face_idx",
                (engine,),
                flush_fn,
            )
        else:
            for i in range(0, len(target_shas), 500):
                batch = target_shas[i : i + 500]
                placeholders = ",".join("?" for _ in batch)
                _stream_query(
                    f"""
                    SELECT sha256, face_idx, frame_idx, embedding_f16
                    FROM media_faces
                    WHERE engine = ? AND sha256 IN ({placeholders})
                    ORDER BY sha256, frame_idx, face_idx
                    """,
                    (engine, *batch),
                    flush_fn,
                )

    if np is not None:
        centroids = np.vstack([decode_embedding_f16(r["centroid_f16"]) for r in people_rows]).astype(np.float32)
        seeds_by_person: list[list[np.ndarray]] = [[] for _ in person_uuids]
        for sr in seed_rows:
            pidx = uuid_to_idx.get(str(sr["person_uuid"]))
            if pidx is not None:
                seeds_by_person[pidx].append(decode_embedding_f16(sr["embedding_f16"]))

        seed_blocks: list[np.ndarray] = []
        person_seed_slices: list[tuple[int, int]] = []
        offset = 0
        for plist in seeds_by_person:
            if plist:
                block = np.vstack(plist).astype(np.float32)
                seed_blocks.append(block)
                person_seed_slices.append((offset, offset + block.shape[0]))
                offset += block.shape[0]
            else:
                person_seed_slices.append((offset, offset))
        seed_vecs = (
            np.vstack(seed_blocks).astype(np.float32)
            if seed_blocks
            else np.zeros((0, EMBEDDING_DIM), dtype=np.float32)
        )

        def _flush_numpy(buf: list[sqlite3.Row]) -> None:
            nonlocal faces_evaluated
            if not buf:
                return
            m = len(buf)
            faces_evaluated += m
            raw_bytes = b"".join(bytes(r["embedding_f16"]) for r in buf)
            face_vecs = np.frombuffer(raw_bytes, dtype="<f2").reshape((m, EMBEDDING_DIM)).astype(np.float32)
            face_vecs = _normalize_rows(face_vecs)

            centroid_sims = face_vecs @ centroids.T
            seed_sims = (face_vecs @ seed_vecs.T) if seed_vecs.shape[0] > 0 else None

            scores = np.empty((m, num_people), dtype=np.float32)
            for p_idx, (s_start, s_end) in enumerate(person_seed_slices):
                n_seeds = s_end - s_start
                if n_seeds == 0 or seed_sims is None:
                    top3 = centroid_sims[:, p_idx]
                elif n_seeds < 3:
                    top3 = seed_sims[:, s_start:s_end].max(axis=1)
                else:
                    top3 = np.partition(seed_sims[:, s_start:s_end], -3, axis=1)[:, -3:].mean(axis=1)
                scores[:, p_idx] = 0.5 * centroid_sims[:, p_idx] + 0.5 * top3

            _emit_chunk_matches(buf, scores)

        _run_all_queries(_flush_numpy)
        return {"faces_evaluated": faces_evaluated, "matched_faces": matched_faces}

    # Frozen .app path (no numpy in bundle): delegate vectorized scoring to face-python subprocess,
    # falling back to pure Python if no face-python interpreter is available.
    centroid_blobs: list[bytes] = []
    for r in people_rows:
        raw_c = bytes(r["centroid_f16"])
        if len(raw_c) != EMBEDDING_BYTES:
            raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {len(raw_c) // 2}")
        centroid_blobs.append(raw_c)

    seed_blobs_by_person: list[list[bytes]] = [[] for _ in person_uuids]
    for sr in seed_rows:
        pidx = uuid_to_idx.get(str(sr["person_uuid"]))
        if pidx is not None:
            raw_s = bytes(sr["embedding_f16"])
            if len(raw_s) != EMBEDDING_BYTES:
                raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {len(raw_s) // 2}")
            seed_blobs_by_person[pidx].append(raw_s)

    py_bin = find_face_python()
    adapter_script = _face_adapter_script()
    if py_bin and adapter_script.is_file():
        all_seed_blobs: list[bytes] = []
        person_seed_slices = []
        offset = 0
        for blist in seed_blobs_by_person:
            all_seed_blobs.extend(blist)
            person_seed_slices.append((offset, offset + len(blist)))
            offset += len(blist)

        proc = subprocess.Popen(
            [py_bin, str(adapter_script), "--score-f16"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            header = struct.pack("<III", num_people, offset, EMBEDDING_DIM)
            slices_bytes = b"".join(struct.pack("<II", s_start, s_end) for s_start, s_end in person_seed_slices)
            proc.stdin.write(header)
            proc.stdin.write(b"".join(centroid_blobs))
            if all_seed_blobs:
                proc.stdin.write(b"".join(all_seed_blobs))
            proc.stdin.write(slices_bytes)
            proc.stdin.flush()

            def _flush_subprocess(buf: list[sqlite3.Row]) -> None:
                nonlocal faces_evaluated
                if not buf:
                    return
                m = len(buf)
                faces_evaluated += m
                raw_bytes = b"".join(bytes(r["embedding_f16"]) for r in buf)
                proc.stdin.write(struct.pack("<I", m))  # type: ignore[union-attr]
                proc.stdin.write(raw_bytes)  # type: ignore[union-attr]
                proc.stdin.flush()  # type: ignore[union-attr]
                raw_scores = _read_exact_stream(proc.stdout, m * num_people * 4)
                scores_arr = array.array("f")
                scores_arr.frombytes(raw_scores)
                if sys.byteorder != "little":
                    scores_arr.byteswap()
                score_rows = [scores_arr[i * num_people : (i + 1) * num_people] for i in range(m)]
                _emit_chunk_matches(buf, score_rows)

            _run_all_queries(_flush_subprocess)
        finally:
            try:
                if proc.stdin is not None and not proc.stdin.closed:
                    try:
                        proc.stdin.write(struct.pack("<I", 0))
                        proc.stdin.flush()
                    except (BrokenPipeError, OSError):
                        pass
                    proc.stdin.close()
            except OSError:
                pass
            if proc.stdout is not None and not proc.stdout.closed:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stderr is not None and not proc.stderr.closed:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                _terminate_adapter_proc(proc)
        return {"faces_evaluated": faces_evaluated, "matched_faces": matched_faces}

    # Pure-Python fallback when neither numpy nor find_face_python() is available.
    py_centroids = [decode_embedding_f16(b) for b in centroid_blobs]
    py_seeds = [[decode_embedding_f16(b) for b in blist] for blist in seed_blobs_by_person]

    def _flush_python(buf: list[sqlite3.Row]) -> None:
        nonlocal faces_evaluated
        if not buf:
            return
        faces_evaluated += len(buf)
        face_blobs = [bytes(r["embedding_f16"]) for r in buf]
        score_rows = _score_chunk_pure_python(face_blobs, py_centroids, py_seeds)
        _emit_chunk_matches(buf, score_rows)

    _run_all_queries(_flush_python)
    return {"faces_evaluated": faces_evaluated, "matched_faces": matched_faces}


def rematch_all_faces(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    threshold: float = 0.42,
    margin: float = 0.05,
    chunk_size: int = 10000,
) -> dict[str, int]:
    """Run full vectorized rematch inside an atomic BEGIN IMMEDIATE transaction."""
    if not has_enrich_db(vault_dir):
        return {"faces_evaluated": 0, "matched_faces": 0}
    ensure_enrich_migrated(vault_dir)
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        stats = rematch_faces(
            conn,
            engine=engine,
            threshold=threshold,
            margin=margin,
            chunk_size=chunk_size,
        )
        conn.commit()
    finally:
        conn.close()
    chmod_private(enrich_db_path(vault_dir))
    return stats


def _coerce_seed_record(seed: Any) -> tuple[Any, float, str]:
    if isinstance(seed, dict):
        if "embedding" in seed and seed["embedding"] is not None:
            if np is not None:
                vec: Any = np.asarray(seed["embedding"], dtype=np.float32).reshape(-1)
                norm = float(np.linalg.norm(vec))
                if norm > 0.0:
                    vec = vec / norm
            else:
                raw_v = seed["embedding"].tolist() if hasattr(seed["embedding"], "tolist") else seed["embedding"]
                vec = _normalize_vec_list(raw_v)
        elif "emb_f16_b64" in seed and seed["emb_f16_b64"]:
            vec = decode_embedding_f16(base64.b64decode(str(seed["emb_f16_b64"])))
        elif "embedding_f16" in seed and seed["embedding_f16"]:
            vec = decode_embedding_f16(seed["embedding_f16"])
        else:
            raise ValueError("Seed dict must contain embedding, emb_f16_b64, or embedding_f16")
        quality = float(seed.get("quality") or 0.0)
        source_kind = str(seed.get("source_kind") or "asset_crop")
        return vec, quality, source_kind

    if np is not None:
        vec = np.asarray(seed, dtype=np.float32).reshape(-1)
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec = vec / norm
    else:
        raw_v = seed.tolist() if hasattr(seed, "tolist") else seed
        vec = _normalize_vec_list(raw_v)
    return vec, 0.0, "asset_crop"


def replace_photos_people_and_rematch(
    vault_dir: Path,
    people_records: Sequence[dict[str, Any]],
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    threshold: float = 0.42,
    margin: float = 0.05,
    min_median_sim: float = 0.35,
) -> dict[str, Any]:
    """Atomically replace photos_people + photos_person_seeds and rebuild media_face_matches."""
    init_enrich_db(vault_dir)
    synced_at = _now_iso()

    people_rows: list[tuple[str, str, str, str, int, bytes, str, str]] = []
    seed_rows: list[tuple[str, int, bytes, float, str]] = []

    for rec in people_records:
        person_uuid = str(rec.get("person_uuid") or "").strip()
        display_name = str(rec.get("display_name") or "").strip()
        if not person_uuid or not display_name:
            continue
        full_name = str(rec.get("full_name") or "").strip()
        person_uri = str(rec.get("person_uri") or "").strip()

        raw_seeds = list(rec.get("seeds") or [])
        if raw_seeds:
            coerced = [_coerce_seed_record(s) for s in raw_seeds]
            if np is not None:
                embs: Any = np.vstack([c[0] for c in coerced]).astype(np.float32)
            else:
                embs = [c[0] for c in coerced]
            kept_idx = filter_seed_outlier_indices(embs, min_median_sim=min_median_sim)
            if not kept_idx:
                continue
            kept_embs = embs[kept_idx] if np is not None else [embs[i] for i in kept_idx]
            centroid_blob = encode_embedding_f16(compute_centroid(kept_embs))
            sample_count = len(kept_idx)
            for new_seed_idx, orig_idx in enumerate(kept_idx):
                vec, quality, source_kind = coerced[orig_idx]
                seed_rows.append(
                    (person_uuid, new_seed_idx, encode_embedding_f16(vec), quality, source_kind)
                )
        elif rec.get("centroid") is not None or rec.get("centroid_f16") is not None:
            if rec.get("centroid") is not None:
                c_val = np.asarray(rec["centroid"], dtype=np.float32) if np is not None else rec["centroid"]
                centroid_blob = encode_embedding_f16(c_val)
            else:
                centroid_blob = encode_embedding_f16(decode_embedding_f16(rec["centroid_f16"]))
            sample_count = int(rec.get("sample_count") or 0)
        else:
            continue

        people_rows.append(
            (
                person_uuid,
                display_name,
                full_name,
                person_uri,
                sample_count,
                centroid_blob,
                engine,
                synced_at,
            )
        )

    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        existing_priority = {
            str(r[0])
            for r in conn.execute("SELECT person_uuid FROM photos_people WHERE is_priority = 1").fetchall()
        }
        conn.execute("DELETE FROM photos_people")
        if people_rows:
            conn.executemany(
                """
                INSERT INTO photos_people
                    (person_uuid, display_name, full_name, person_uri, sample_count, centroid_f16, engine, synced_at, is_priority)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [(*row, 1 if row[0] in existing_priority else 0) for row in people_rows],
            )
        if seed_rows:
            conn.executemany(
                """
                INSERT INTO photos_person_seeds
                    (person_uuid, seed_idx, embedding_f16, quality, source_kind)
                VALUES (?, ?, ?, ?, ?)
                """,
                seed_rows,
            )
        match_stats = rematch_faces(
            conn,
            engine=engine,
            threshold=threshold,
            margin=margin,
        )
        conn.commit()
    finally:
        conn.close()
    chmod_private(enrich_db_path(vault_dir))

    return {
        "people_count": len(people_rows),
        "seed_count": len(seed_rows),
        "faces_evaluated": match_stats["faces_evaluated"],
        "matched_faces": match_stats["matched_faces"],
        "synced_at": synced_at,
    }


def scan_vault_faces(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    scope_days: int = 0,
    limit: int | None = None,
    overlay_dir: Path | None = None,
    batch_commit: int = 25,
    min_det_score: float = 0.50,
    min_face_px: int = 28,
    threshold: float = 0.42,
    margin: float = 0.05,
    model_dir: Path | None = None,
    should_stop: Callable[[], bool] | None = None,
    adapter_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    adapter_cmd: Sequence[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Scan pending vault photos for faces and incrementally match against synced Photos people."""
    t0 = time.monotonic()
    init_enrich_db(vault_dir)
    todo = pending_face_scan_blobs(
        vault_dir,
        engine=engine,
        scope_days=scope_days,
        limit=limit,
        overlay_dir=overlay_dir,
    )
    if not todo:
        return {
            "vault_dir": str(vault_dir),
            "engine": engine,
            "pending": 0,
            "scanned": 0,
            "faces_detected": 0,
            "matched_faces": 0,
            "errors": 0,
            "sample_errors": [],
            "stopped_early": False,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }

    runner = adapter_runner or run_jsonl_adapter
    if adapter_cmd is not None:
        cmd = [str(c) for c in adapter_cmd]
    elif adapter_runner is None:
        eff_model_dir = (model_dir or default_face_model_dir()).expanduser()
        if not face_models_ready(eff_model_dir):
            raise RuntimeError(
                f"Face models not ready in {eff_model_dir}. Run: python3 -m wa_vault.face_sync --download-models"
            )
        py_bin = find_face_python()
        if not py_bin:
            raise RuntimeError("No Python interpreter with onnxruntime, numpy, and Pillow found.")
        cmd = [py_bin, str(_face_adapter_script()), "--model-dir", str(eff_model_dir)]
    else:
        cmd = ["fake-face-adapter"]

    reqs: list[dict[str, Any]] = []
    for item in todo:
        mime = str(item.get("mime") or "").strip().lower()
        if mime.startswith("video/"):
            reqs.append(
                {
                    "op": "scan_video",
                    "id": item["sha256"],
                    "path": item["path"],
                    "num_frames": DEFAULT_VIDEO_KEYFRAMES,
                    "min_det_score": float(min_det_score),
                    "min_face_px": int(min_face_px),
                }
            )
        else:
            reqs.append(
                {
                    "op": "scan_image",
                    "id": item["sha256"],
                    "path": item["path"],
                    "min_det_score": float(min_det_score),
                    "min_face_px": int(min_face_px),
                }
            )

    scanned = 0
    faces_detected = 0
    matched_faces = 0
    eff_batch = max(1, int(batch_commit))
    batch_shas: list[str] = []

    econn = connect_enrich(vault_dir, readonly=False)
    try:
        econn.execute("PRAGMA foreign_keys = ON")

        def _flush_batch() -> None:
            nonlocal matched_faces
            if not batch_shas:
                return
            res = rematch_faces(
                econn,
                engine=engine,
                threshold=threshold,
                margin=margin,
                shas=batch_shas,
            )
            matched_faces += res["matched_faces"]
            econn.commit()
            batch_shas.clear()
            if progress_cb:
                progress_cb(
                    f"[faces] scanned={scanned}/{len(todo)} faces={faces_detected} matched={matched_faces}"
                )

        def _save(obj: dict[str, Any]) -> None:
            nonlocal scanned, faces_detected
            sha = str(obj.get("id") or "").strip()
            if not sha:
                return
            faces = list(obj.get("faces") or [])
            elapsed_ms = int(obj.get("elapsed_ms") or 0)
            now = _now_iso()

            face_rows: list[
                tuple[str, str, int, int | None, float, float, float, float, float, bytes, str]
            ] = []
            for face_idx, f in enumerate(faces):
                emb_raw = base64.b64decode(str(f["emb_f16_b64"]))
                if len(emb_raw) != EMBEDDING_BYTES:
                    raise ValueError(f"Invalid embedding length for {sha}#{face_idx}: {len(emb_raw)}")
                raw_frame_idx = f.get("frame_idx")
                frame_idx_val = int(raw_frame_idx) if raw_frame_idx is not None else None
                face_rows.append(
                    (
                        sha,
                        engine,
                        face_idx,
                        frame_idx_val,
                        float(f["x"]),
                        float(f["y"]),
                        float(f["w"]),
                        float(f["h"]),
                        float(f["det_score"]),
                        emb_raw,
                        now,
                    )
                )

            econn.execute(
                """
                INSERT INTO media_face_scans (sha256, engine, face_count, elapsed_ms, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(sha256, engine) DO UPDATE SET
                    face_count = excluded.face_count,
                    elapsed_ms = excluded.elapsed_ms,
                    created_at = excluded.created_at
                """,
                (sha, engine, len(face_rows), elapsed_ms, now),
            )
            econn.execute(
                "DELETE FROM media_faces WHERE sha256 = ? AND engine = ?",
                (sha, engine),
            )
            if face_rows:
                econn.executemany(
                    """
                    INSERT INTO media_faces
                        (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    face_rows,
                )

            scanned += 1
            faces_detected += len(face_rows)
            batch_shas.append(sha)
            if len(batch_shas) >= eff_batch:
                _flush_batch()

        _, errs = _invoke_adapter(
            runner,
            cmd,
            reqs,
            on_result=_save,
            should_stop=should_stop,
        )
        _flush_batch()
    finally:
        econn.close()
    chmod_private(enrich_db_path(vault_dir))

    stopped_early = bool(should_stop is not None and should_stop())
    return {
        "vault_dir": str(vault_dir),
        "engine": engine,
        "pending": len(todo),
        "scanned": scanned,
        "faces_detected": faces_detected,
        "matched_faces": matched_faces,
        "errors": len(errs),
        "sample_errors": errs[:3] if errs else [],
        "stopped_early": stopped_early,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def get_face_stats(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    scope_days: int = 0,
    overlay_dir: Path | None = None,
    model_dir: Path | None = None,
) -> dict[str, Any]:
    """Return current face indexing and Apple Photos seed sync stats."""
    pending = len(
        pending_face_scan_blobs(
            vault_dir,
            engine=engine,
            scope_days=scope_days,
            overlay_dir=overlay_dir,
        )
    )
    stats: dict[str, Any] = {
        "model_ready": face_models_ready(model_dir),
        "engine": engine,
        "people_count": 0,
        "seed_count": 0,
        "last_synced_at": None,
        "scanned_photos": 0,
        "pending_photos": pending,
        "detected_faces": 0,
        "matched_faces": 0,
        "matched_photos": 0,
    }
    if not has_enrich_db(vault_dir):
        return stats

    ensure_enrich_migrated(vault_dir)
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        p_row = conn.execute(
            "SELECT COUNT(*) AS cnt, MAX(synced_at) AS last_sync FROM photos_people WHERE engine = ?",
            (engine,),
        ).fetchone()
        if p_row is not None:
            stats["people_count"] = int(p_row["cnt"] or 0)
            stats["last_synced_at"] = p_row["last_sync"]

        stats["seed_count"] = int(
            conn.execute(
                """
                SELECT COUNT(*)
                FROM photos_person_seeds s
                JOIN photos_people p ON p.person_uuid = s.person_uuid
                WHERE p.engine = ?
                """,
                (engine,),
            ).fetchone()[0]
        )
        stats["scanned_photos"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM media_face_scans WHERE engine = ?",
                (engine,),
            ).fetchone()[0]
        )
        stats["detected_faces"] = int(
            conn.execute(
                "SELECT COUNT(*) FROM media_faces WHERE engine = ?",
                (engine,),
            ).fetchone()[0]
        )
        m_row = conn.execute(
            "SELECT COUNT(*) AS faces, COUNT(DISTINCT sha256) AS photos FROM media_face_matches WHERE engine = ?",
            (engine,),
        ).fetchone()
        if m_row is not None:
            stats["matched_faces"] = int(m_row["faces"] or 0)
            stats["matched_photos"] = int(m_row["photos"] or 0)
    finally:
        conn.close()
    return stats


def _open_face_enrich_ro(vault_dir: Path) -> sqlite3.Connection | None:
    """Open enrich.sqlite read-only if it exists and has the face tables."""
    if not has_enrich_db(vault_dir):
        return None
    try:
        ensure_enrich_migrated(vault_dir)
    except sqlite3.OperationalError:
        pass
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
            "AND name IN ('photos_people', 'media_faces', 'media_face_matches')"
        ).fetchone()[0]
        if int(cnt or 0) < 3:
            conn.close()
            return None
    except sqlite3.Error:
        conn.close()
        return None
    return conn


def _person_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "person_uuid": str(row["person_uuid"]),
        "display_name": str(row["display_name"]),
        "full_name": str(row["full_name"] or ""),
        "person_uri": str(row["person_uri"] or ""),
        "sample_count": int(row["sample_count"] or 0),
        "matched_photo_count": int(row["matched_photo_count"] or 0),
        "matched_image_count": int(row["matched_image_count"] or 0),
        "matched_video_count": int(row["matched_video_count"] or 0),
        "synced_at": str(row["synced_at"] or ""),
        "is_priority": bool(row["is_priority"]),
    }


def list_synced_people(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> list[dict[str, Any]]:
    """List synced Apple Photos people with matched photo & video counts from photos_people (SSOT)."""
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return []
    try:
        rows = conn.execute(
            """
            SELECT
                p.person_uuid,
                p.display_name,
                p.full_name,
                p.person_uri,
                p.sample_count,
                COUNT(DISTINCT m.sha256) AS matched_photo_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NULL THEN m.sha256 END) AS matched_image_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NOT NULL THEN m.sha256 END) AS matched_video_count,
                p.synced_at,
                p.is_priority
            FROM photos_people p
            LEFT JOIN media_face_matches m
                ON m.person_uuid = p.person_uuid AND m.engine = p.engine
            LEFT JOIN media_faces f
                ON f.sha256 = m.sha256 AND f.engine = m.engine AND f.face_idx = m.face_idx
            WHERE p.engine = ?
            GROUP BY p.person_uuid
            ORDER BY p.is_priority DESC, matched_photo_count DESC, LOWER(p.display_name) ASC, p.person_uuid ASC
            """,
            (engine,),
        ).fetchall()
        return [_person_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def get_synced_person(
    vault_dir: Path,
    person_uuid: str,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, Any] | None:
    """Return a single synced Apple Photos person record by UUID, or None if not found."""
    puuid = str(person_uuid or "").strip()
    if not puuid:
        return None
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return None
    try:
        row = conn.execute(
            """
            SELECT
                p.person_uuid,
                p.display_name,
                p.full_name,
                p.person_uri,
                p.sample_count,
                COUNT(DISTINCT m.sha256) AS matched_photo_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NULL THEN m.sha256 END) AS matched_image_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NOT NULL THEN m.sha256 END) AS matched_video_count,
                p.synced_at,
                p.is_priority
            FROM photos_people p
            LEFT JOIN media_face_matches m
                ON m.person_uuid = p.person_uuid AND m.engine = p.engine
            LEFT JOIN media_faces f
                ON f.sha256 = m.sha256 AND f.engine = m.engine AND f.face_idx = m.face_idx
            WHERE p.engine = ? AND p.person_uuid = ?
            GROUP BY p.person_uuid
            """,
            (engine, puuid),
        ).fetchone()
        return _person_row_to_dict(row) if row is not None else None
    finally:
        conn.close()


def set_person_priority(
    vault_dir: Path,
    person_uuid: str,
    is_priority: bool,
) -> dict[str, Any] | None:
    """Toggle priority status for a synced Apple Photos person; returns None if not found."""
    puuid = str(person_uuid or "").strip()
    if not puuid or not has_enrich_db(vault_dir):
        return None
    ensure_enrich_migrated(vault_dir)
    flag = bool(is_priority)
    conn = connect_enrich(vault_dir, readonly=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE photos_people SET is_priority = ? WHERE person_uuid = ?",
            (1 if flag else 0, puuid),
        )
        if cur.rowcount == 0:
            conn.rollback()
            return None
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "person_uuid": puuid, "is_priority": flag}


def get_priority_person_uuids(vault_dir: Path) -> set[str]:
    """Read-only lookup returning person_uuid set where is_priority = 1."""
    if not has_enrich_db(vault_dir):
        return set()
    conn = connect_enrich(vault_dir, readonly=True)
    try:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(photos_people)").fetchall()}
        if "is_priority" not in cols:
            return set()
        rows = conn.execute("SELECT person_uuid FROM photos_people WHERE is_priority = 1").fetchall()
        return {str(r[0]) for r in rows if r[0]}
    finally:
        conn.close()


def get_faces_for_shas(
    vault_dir: Path,
    shas: Sequence[str],
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, list[dict[str, Any]]]:
    """Return detected faces joined directly to photos_people for the given media SHA-256s."""
    uniq = list(dict.fromkeys(str(s).strip() for s in shas if str(s or "").strip()))
    if not uniq:
        return {}
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return {}
    out: dict[str, list[dict[str, Any]]] = {}
    try:
        for idx in range(0, len(uniq), 500):
            chunk = uniq[idx : idx + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT
                    f.sha256,
                    f.face_idx,
                    f.frame_idx,
                    f.x,
                    f.y,
                    f.w,
                    f.h,
                    f.det_score,
                    m.person_uuid,
                    p.display_name,
                    m.score,
                    m.margin
                FROM media_faces f
                LEFT JOIN media_face_matches m
                    ON m.sha256 = f.sha256 AND m.engine = f.engine AND m.face_idx = f.face_idx
                LEFT JOIN photos_people p
                    ON p.person_uuid = m.person_uuid AND p.engine = f.engine
                WHERE f.engine = ? AND f.sha256 IN ({placeholders})
                ORDER BY f.sha256, f.face_idx
                """,
                (engine, *chunk),
            ).fetchall()
            for r in rows:
                sha = str(r["sha256"])
                puuid = str(r["person_uuid"]) if r["person_uuid"] is not None else None
                dname = str(r["display_name"]) if (puuid and r["display_name"] is not None) else None
                out.setdefault(sha, []).append(
                    {
                        "face_idx": int(r["face_idx"]),
                        "frame_idx": int(r["frame_idx"]) if r["frame_idx"] is not None else None,
                        "x": float(r["x"]),
                        "y": float(r["y"]),
                        "w": float(r["w"]),
                        "h": float(r["h"]),
                        "det_score": float(r["det_score"]),
                        "person_uuid": puuid if dname is not None else None,
                        "display_name": dname,
                        "score": float(r["score"]) if (dname is not None and r["score"] is not None) else None,
                        "margin": float(r["margin"]) if (dname is not None and r["margin"] is not None) else None,
                    }
                )
        return out
    finally:
        conn.close()


def get_synced_people_by_uuids(
    vault_dir: Path,
    person_uuids: Sequence[str],
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> list[dict[str, Any]]:
    """Return synced Apple Photos person records in requested UUID order (omitting missing UUIDs)."""
    uniq = list(dict.fromkeys(str(u or "").strip() for u in person_uuids if str(u or "").strip()))
    if not uniq:
        return []
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return []
    try:
        placeholders = ",".join("?" for _ in uniq)
        rows = conn.execute(
            f"""
            SELECT
                p.person_uuid,
                p.display_name,
                p.full_name,
                p.person_uri,
                p.sample_count,
                COUNT(DISTINCT m.sha256) AS matched_photo_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NULL THEN m.sha256 END) AS matched_image_count,
                COUNT(DISTINCT CASE WHEN m.sha256 IS NOT NULL AND f.frame_idx IS NOT NULL THEN m.sha256 END) AS matched_video_count,
                p.synced_at,
                p.is_priority
            FROM photos_people p
            LEFT JOIN media_face_matches m
                ON m.person_uuid = p.person_uuid AND m.engine = p.engine
            LEFT JOIN media_faces f
                ON f.sha256 = m.sha256 AND f.engine = m.engine AND f.face_idx = m.face_idx
            WHERE p.engine = ? AND p.person_uuid IN ({placeholders})
            GROUP BY p.person_uuid
            """,
            (engine, *uniq),
        ).fetchall()
        by_uuid = {str(r["person_uuid"]): _person_row_to_dict(r) for r in rows}
        return [by_uuid[u] for u in uniq if u in by_uuid]
    finally:
        conn.close()


def get_people_matched_shas(
    vault_dir: Path,
    person_uuids: Sequence[str],
    *,
    match_mode: str = "all",
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, dict[str, Any]]:
    """Return {sha256: {face_idx, score, margin, box}} for one or more synced people.

    match_mode="all" (AND): photos containing every requested person_uuid.
    match_mode="any" (OR): photos containing at least one requested person_uuid.
    """
    uniq = list(dict.fromkeys(str(u or "").strip() for u in person_uuids if str(u or "").strip()))
    if not uniq:
        return {}
    mode = "any" if str(match_mode or "").strip().lower() in ("any", "or") else "all"
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return {}
    try:
        placeholders = ",".join("?" for _ in uniq)
        if mode == "all" and len(uniq) > 1:
            rows = conn.execute(
                f"""
                SELECT
                    m.sha256,
                    m.face_idx,
                    m.score,
                    m.margin,
                    f.x,
                    f.y,
                    f.w,
                    f.h
                FROM media_face_matches m
                JOIN photos_people p
                    ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                LEFT JOIN media_faces f
                    ON f.sha256 = m.sha256 AND f.engine = m.engine AND f.face_idx = m.face_idx
                WHERE m.engine = ?
                  AND m.person_uuid IN ({placeholders})
                  AND m.sha256 IN (
                      SELECT m2.sha256
                      FROM media_face_matches m2
                      JOIN photos_people p2
                          ON p2.person_uuid = m2.person_uuid AND p2.engine = m2.engine
                      WHERE m2.engine = ? AND m2.person_uuid IN ({placeholders})
                      GROUP BY m2.sha256
                      HAVING COUNT(DISTINCT m2.person_uuid) = ?
                  )
                ORDER BY m.score DESC, m.face_idx ASC
                """,
                (engine, *uniq, engine, *uniq, len(uniq)),
            ).fetchall()
        else:
            rows = conn.execute(
                f"""
                SELECT
                    m.sha256,
                    m.face_idx,
                    m.score,
                    m.margin,
                    f.x,
                    f.y,
                    f.w,
                    f.h
                FROM media_face_matches m
                JOIN photos_people p
                    ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                LEFT JOIN media_faces f
                    ON f.sha256 = m.sha256 AND f.engine = m.engine AND f.face_idx = m.face_idx
                WHERE m.engine = ? AND m.person_uuid IN ({placeholders})
                ORDER BY m.score DESC, m.face_idx ASC
                """,
                (engine, *uniq),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            sha = str(r["sha256"])
            if sha in out:
                continue
            box = (
                {
                    "x": float(r["x"]),
                    "y": float(r["y"]),
                    "w": float(r["w"]),
                    "h": float(r["h"]),
                }
                if r["x"] is not None
                else None
            )
            out[sha] = {
                "face_idx": int(r["face_idx"]),
                "score": float(r["score"]),
                "margin": float(r["margin"]),
                "box": box,
            }
        return out
    finally:
        conn.close()


def get_person_matched_shas(
    vault_dir: Path,
    person_uuid: str,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, dict[str, Any]]:
    """Return {sha256: {face_idx, score, margin, box}} for a synced person."""
    return get_people_matched_shas(vault_dir, [person_uuid], match_mode="all", engine=engine)


def find_shas_by_person_query(
    vault_dir: Path,
    query: str,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, list[str]]:
    """Match photos_people.display_name/full_name case-insensitively and return {sha256: [names]}."""
    needle = str(query or "").strip().casefold()
    if not needle:
        return {}
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return {}
    try:
        people_rows = conn.execute(
            "SELECT person_uuid, display_name, full_name FROM photos_people WHERE engine = ?",
            (engine,),
        ).fetchall()
        matched_uuids: list[str] = []
        for pr in people_rows:
            dname = str(pr["display_name"] or "")
            fname = str(pr["full_name"] or "")
            if needle in dname.casefold() or (fname and needle in fname.casefold()):
                matched_uuids.append(str(pr["person_uuid"]))
        if not matched_uuids:
            return {}

        out: dict[str, set[str]] = {}
        for idx in range(0, len(matched_uuids), 500):
            chunk = matched_uuids[idx : idx + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT DISTINCT m.sha256, p.display_name
                FROM media_face_matches m
                JOIN photos_people p
                    ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                WHERE m.engine = ? AND m.person_uuid IN ({placeholders})
                """,
                (engine, *chunk),
            ).fetchall()
            for r in rows:
                dname = str(r["display_name"] or "").strip()
                if dname:
                    out.setdefault(str(r["sha256"]), set()).add(dname)
        return {sha: sorted(names) for sha, names in out.items()}
    finally:
        conn.close()


def split_person_and_text_query(
    vault_dir: Path,
    raw_query: str,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> tuple[list[set[str]], str]:
    """Split a search query into matched person UUID slots and remaining text tokens."""
    tokens = [t for t in str(raw_query or "").split() if t.strip()]
    if not tokens:
        return [], ""
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return [], " ".join(tokens)
    try:
        people_rows = conn.execute(
            "SELECT person_uuid, display_name, full_name FROM photos_people WHERE engine = ?",
            (engine,),
        ).fetchall()
    finally:
        conn.close()
    if not people_rows:
        return [], " ".join(tokens)

    phrase_map: dict[tuple[str, ...], set[str]] = {}
    word_map: dict[str, set[str]] = {}
    max_phrase_len = 1
    for pr in people_rows:
        uuid = str(pr["person_uuid"])
        for raw_name in (pr["display_name"], pr["full_name"]):
            parts = tuple(p.casefold() for p in str(raw_name or "").split() if p.strip())
            if not parts:
                continue
            if len(parts) >= 2:
                phrase_map.setdefault(parts, set()).add(uuid)
                if len(parts) > max_phrase_len:
                    max_phrase_len = len(parts)
            for word in parts:
                if len(word) >= 2 or (len(word) == 1 and ord(word) > 127):
                    word_map.setdefault(word, set()).add(uuid)

    lower_tokens = [t.casefold() for t in tokens]
    person_slots: list[set[str]] = []
    remaining: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        matched_len = 0
        matched_uuids: set[str] | None = None
        for plen in range(min(max_phrase_len, n - i), 1, -1):
            cand = tuple(lower_tokens[i : i + plen])
            if cand in phrase_map:
                matched_len = plen
                matched_uuids = set(phrase_map[cand])
                break
        if matched_uuids is None:
            word = lower_tokens[i]
            if word in word_map:
                matched_len = 1
                matched_uuids = set(word_map[word])
        if matched_uuids is not None:
            person_slots.append(matched_uuids)
            i += matched_len
        else:
            remaining.append(tokens[i])
            i += 1
    return person_slots, " ".join(remaining)


def get_slot_matched_shas(
    vault_dir: Path,
    person_slots: Sequence[set[str]],
    *,
    engine: str = DEFAULT_FACE_ENGINE,
) -> dict[str, list[str]]:
    """Intersect SHAs across person slots (OR within a slot, AND across slots)."""
    clean_slots = [sorted({str(u) for u in slot if u}) for slot in person_slots if slot]
    if not clean_slots:
        return {}
    conn = _open_face_enrich_ro(vault_dir)
    if conn is None:
        return {}
    try:
        common_shas: set[str] | None = None
        for slot_uuids in clean_slots:
            slot_shas: set[str] = set()
            for idx in range(0, len(slot_uuids), 500):
                chunk = slot_uuids[idx : idx + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT DISTINCT m.sha256
                    FROM media_face_matches m
                    JOIN photos_people p
                        ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                    WHERE m.engine = ? AND m.person_uuid IN ({placeholders})
                    """,
                    (engine, *chunk),
                ).fetchall()
                slot_shas.update(str(r["sha256"]) for r in rows)
            if not slot_shas:
                return {}
            common_shas = slot_shas if common_shas is None else (common_shas & slot_shas)
            if not common_shas:
                return {}

        sorted_shas = sorted(common_shas)
        out: dict[str, set[str]] = {}
        for idx in range(0, len(sorted_shas), 500):
            chunk = sorted_shas[idx : idx + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT DISTINCT m.sha256, p.display_name
                FROM media_face_matches m
                JOIN photos_people p
                    ON p.person_uuid = m.person_uuid AND p.engine = m.engine
                WHERE m.engine = ? AND m.sha256 IN ({placeholders})
                """,
                (engine, *chunk),
            ).fetchall()
            for r in rows:
                dname = str(r["display_name"] or "").strip()
                if dname:
                    out.setdefault(str(r["sha256"]), set()).add(dname)
        return {sha: sorted(names) for sha, names in out.items()}
    finally:
        conn.close()


def _photos_extract_script_text() -> str:
    return _adapter_file("photos_seed_extract.sh").read_text(encoding="utf-8")


def _build_photos_extract_cmd(
    action: str,
    source_mode: str,
    ssh_host: str,
    library_path: str,
    *,
    max_per_person: int | None = None,
) -> list[str]:
    if source_mode == "local":
        cmd = ["/bin/sh", "-s", action, library_path]
        if max_per_person is not None:
            cmd.append(str(int(max_per_person)))
        return cmd
    if source_mode == "ssh":
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "--",
            ssh_host,
            "/bin/sh",
            "-s",
            action,
            shlex.quote(library_path),
        ]
        if max_per_person is not None:
            cmd.append(str(int(max_per_person)))
        return cmd
    raise ValueError(f"Unsupported source_mode: {source_mode!r}")


def _default_extract_runner(
    cmd: list[str],
    script_text: str,
    *,
    on_line: Callable[[str], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> tuple[int, str, str]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    err_chunks: list[str] = []
    done_evt = threading.Event()

    def _feed_stdin() -> None:
        try:
            proc.stdin.write(script_text)
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                pass

    def _drain_stderr() -> None:
        try:
            for chunk in proc.stderr:
                err_chunks.append(chunk)
        except OSError:
            pass

    def _watchdog() -> None:
        while not done_evt.wait(timeout=0.1):
            if should_stop is not None and should_stop():
                _terminate_adapter_proc(proc, grace_s=2.0)
                return

    stdin_thread = threading.Thread(target=_feed_stdin, daemon=True)
    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    watchdog_thread: threading.Thread | None = None
    stdin_thread.start()
    stderr_thread.start()
    if should_stop is not None:
        watchdog_thread = threading.Thread(target=_watchdog, daemon=True)
        watchdog_thread.start()

    collected_lines: list[str] = []
    try:
        for raw in proc.stdout:
            if should_stop is not None and should_stop():
                _terminate_adapter_proc(proc, grace_s=2.0)
                break
            if on_line is not None:
                on_line(raw)
            else:
                collected_lines.append(raw)
        rc = proc.wait()
    finally:
        done_evt.set()
        stdin_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        if watchdog_thread is not None:
            watchdog_thread.join(timeout=2.0)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    return int(rc), "".join(collected_lines), "".join(err_chunks)


def _error_hint_for_code(code: str, source_mode: str, ssh_host: str, library_path: str, detail: str = "") -> str:
    if code == "host_unreachable":
        target = ssh_host or "remote Mac"
        return (
            f"Cannot reach {target}. Make sure the remote Mac is awake on the same LAN "
            "and System Settings -> General -> Sharing -> Remote Login (SSH) is enabled."
        )
    if code == "ssh_auth_failed":
        target = ssh_host or "<user>@<remote-mac>.local"
        return (
            f"SSH key authentication failed for {target}. Run `ssh-copy-id {target}` "
            "from this Mac so BatchMode SSH succeeds without a password prompt."
        )
    if code == "permission_denied":
        if source_mode == "ssh":
            return (
                "Permission denied reading Photos.sqlite on the remote Mac. Grant Full Disk Access "
                "(and Removable Volumes if on an external drive) to /usr/libexec/sshd-keygen-wrapper."
            )
        return (
            "Permission denied reading Photos.sqlite. Grant Full Disk Access to WhatsApp Vault "
            "(or your terminal/Python runner) in System Settings -> Privacy & Security."
        )
    if code == "missing_path":
        return f"Photos.sqlite was not found at {library_path}/database/Photos.sqlite. Check the .photoslibrary path."
    if code == "invalid_config":
        return detail or "Check Photos source mode, SSH host, and library path settings."
    suffix = f" ({detail.strip()[:160]})" if detail and detail.strip() else ""
    return f"Failed to read Apple Photos database.{suffix}"


def _classify_extract_error(
    source_mode: str,
    ssh_host: str,
    library_path: str,
    returncode: int,
    stderr: str,
    parsed: dict[str, Any] | None = None,
) -> tuple[str, bool, str]:
    if parsed and parsed.get("error_code"):
        code = str(parsed["error_code"])
        reachable = bool(parsed.get("reachable", True))
        raw_hint = str(parsed.get("error_hint") or "")
        hint = _error_hint_for_code(code, source_mode, ssh_host, library_path, raw_hint)
        return code, reachable, hint

    low = (stderr or "").lower()
    if any(
        tok in low
        for tok in (
            "permission denied (publickey",
            "publickey",
            "authentication failed",
            "host key verification failed",
            "passphrase",
        )
    ):
        return "ssh_auth_failed", True, _error_hint_for_code("ssh_auth_failed", source_mode, ssh_host, library_path, stderr)

    if any(
        tok in low
        for tok in (
            "could not resolve hostname",
            "connection timed out",
            "operation timed out",
            "no route to host",
            "connection refused",
            "network is unreachable",
            "connection reset",
            "connection closed by",
        )
    ):
        return "host_unreachable", False, _error_hint_for_code("host_unreachable", source_mode, ssh_host, library_path, stderr)

    if any(
        tok in low
        for tok in (
            "operation not permitted",
            "permission denied",
            "authorization denied",
            "eperm",
            "eacces",
        )
    ):
        return "permission_denied", True, _error_hint_for_code("permission_denied", source_mode, ssh_host, library_path, stderr)

    if "missing_path" in low or "no such file or directory" in low:
        return "missing_path", True, _error_hint_for_code("missing_path", source_mode, ssh_host, library_path, stderr)

    if source_mode == "ssh" and returncode == 255:
        return "host_unreachable", False, _error_hint_for_code("host_unreachable", source_mode, ssh_host, library_path, stderr)

    return "sqlite_error", returncode != 255, _error_hint_for_code("sqlite_error", source_mode, ssh_host, library_path, stderr)


def _validate_photos_source_config(
    source_mode: str,
    ssh_host: str,
    library_path: str,
) -> tuple[str, str, str]:
    mode = _validate_face_source_mode(source_mode)
    host = _validate_face_ssh_host(ssh_host)
    lib = _validate_face_library_path(library_path)
    if not lib:
        raise ValueError("Photos library path is required.")
    if mode == "ssh" and not host:
        raise ValueError("SSH host is required when source mode is 'ssh'.")
    return mode, host, lib


class FaceSyncManager:
    """Coordinates Apple Photos face seed syncing (SSH/local) and Vault face scanning."""

    def __init__(
        self,
        vault_dir: Path,
        *,
        engine: str = DEFAULT_FACE_ENGINE,
        extract_runner: Callable[..., tuple[int, str, str]] | None = None,
        adapter_cmd: Sequence[str] | None = None,
        adapter_runner: Callable[..., tuple[list[dict[str, Any]], list[dict[str, Any]]]] | None = None,
        overlay_dir: Path | None = None,
        model_dir: Path | None = None,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.engine = str(engine or DEFAULT_FACE_ENGINE)
        self._extract_runner = extract_runner
        self._adapter_cmd = [str(c) for c in adapter_cmd] if adapter_cmd is not None else None
        self._adapter_runner = adapter_runner
        self.overlay_dir = overlay_dir
        self.model_dir = model_dir

        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._sync_running: bool = False
        self._sync_stage: str = "idle"
        self._sync_error: str | None = None
        self._sync_people_total: int = 0
        self._sync_crops_seen: int = 0
        self._sync_crops_embedded: int = 0
        self._last_sync_result: dict[str, Any] | None = None

        self._scan_running: bool = False
        self._scan_error: str | None = None
        self._scan_progress: str = ""
        self._last_scan_result: dict[str, Any] | None = None
        self._worker: threading.Thread | None = None

    def _invoke_extract(
        self,
        cmd: list[str],
        script_text: str,
        *,
        on_line: Callable[[str], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> tuple[int, str, str]:
        runner = self._extract_runner or _default_extract_runner
        if runner is _default_extract_runner:
            return _default_extract_runner(
                cmd,
                script_text,
                on_line=on_line,
                should_stop=should_stop,
            )
        try:
            return runner(cmd, script_text, on_line=on_line, should_stop=should_stop)
        except TypeError:
            return runner(cmd, script_text)

    def _resolve_adapter_cmd(self) -> list[str]:
        if self._adapter_cmd is not None:
            return list(self._adapter_cmd)
        eff_model_dir = (self.model_dir or default_face_model_dir()).expanduser()
        if not face_models_ready(eff_model_dir):
            raise RuntimeError(
                f"Face models not ready in {eff_model_dir}. Run: python3 -m wa_vault.face_sync --download-models"
            )
        py_bin = find_face_python()
        if not py_bin:
            raise RuntimeError("No Python interpreter with onnxruntime, numpy, and Pillow found.")
        return [py_bin, str(_face_adapter_script()), "--model-dir", str(eff_model_dir)]

    def test_connection(
        self,
        source_mode: str,
        ssh_host: str,
        library_path: str,
    ) -> dict[str, Any]:
        try:
            mode, host, lib = _validate_photos_source_config(source_mode, ssh_host, library_path)
        except ValueError as exc:
            return {
                "ok": False,
                "reachable": False,
                "readable": False,
                "named_people_count": 0,
                "has_sips": False,
                "error_code": "invalid_config",
                "error_hint": str(exc),
            }

        cmd = _build_photos_extract_cmd("test", mode, host, lib)
        script_text = _photos_extract_script_text()
        try:
            rc, stdout, stderr = self._invoke_extract(cmd, script_text)
        except Exception as exc:
            return {
                "ok": False,
                "reachable": False,
                "readable": False,
                "named_people_count": 0,
                "has_sips": False,
                "error_code": "host_unreachable" if mode == "ssh" else "sqlite_error",
                "error_hint": str(exc),
            }

        parsed: dict[str, Any] | None = None
        for line in reversed((stdout or "").splitlines()):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                parsed = obj
                break

        if parsed is not None and parsed.get("ok") is True and rc == 0:
            with self._lock:
                if not self._sync_running:
                    self._sync_error = None
                    if self._sync_stage == "error":
                        self._sync_stage = "idle"
            return {
                "ok": True,
                "reachable": bool(parsed.get("reachable", True)),
                "readable": bool(parsed.get("readable", True)),
                "named_people_count": int(parsed.get("named_people_count") or 0),
                "has_sips": bool(parsed.get("has_sips", False)),
                "error_code": None,
                "error_hint": "",
            }

        code, reachable, hint = _classify_extract_error(mode, host, lib, rc, stderr, parsed)
        return {
            "ok": False,
            "reachable": reachable,
            "readable": False,
            "named_people_count": int(parsed.get("named_people_count") or 0) if parsed else 0,
            "has_sips": bool(parsed.get("has_sips", False)) if parsed else False,
            "error_code": code,
            "error_hint": hint,
        }

    def start_sync(self, settings: Any, *, max_per_person: int = 20) -> tuple[bool, str]:
        try:
            mode, host, lib = _validate_photos_source_config(
                getattr(settings, "face_photos_source_mode", "ssh"),
                getattr(settings, "face_photos_ssh_host", ""),
                getattr(settings, "face_photos_library_path", ""),
            )
            adapter_cmd = self._resolve_adapter_cmd()
        except (ValueError, RuntimeError) as exc:
            with self._lock:
                if self._sync_running or self._scan_running:
                    return False, "already_running"
                self._sync_stage = "error"
                self._sync_error = str(exc)
                self._scan_error = None
            return False, str(exc)

        threshold = float(getattr(settings, "face_match_threshold", 0.42))
        margin = float(getattr(settings, "face_match_margin", 0.05))

        with self._lock:
            if self._sync_running or self._scan_running:
                return False, "already_running"
            self._cancel_event.clear()
            self._sync_running = True
            self._sync_stage = "connecting"
            self._sync_error = None
            self._scan_error = None
            self._sync_people_total = 0
            self._sync_crops_seen = 0
            self._sync_crops_embedded = 0
            worker = threading.Thread(
                target=self._run_sync_worker,
                args=(mode, host, lib, adapter_cmd, int(max_per_person), threshold, margin),
                name="wa-vault-face-sync",
                daemon=True,
            )
            self._worker = worker
            worker.start()
        return True, "started"

    def _run_sync_worker(
        self,
        mode: str,
        host: str,
        lib: str,
        adapter_cmd: list[str],
        max_per_person: int,
        threshold: float,
        margin: float,
    ) -> None:
        adapter_proc: subprocess.Popen[str] | None = None
        adapter_stderr_tail: deque[str] = deque(maxlen=25)
        adapter_stderr_thread: threading.Thread | None = None
        people_by_uuid: dict[str, dict[str, Any]] = {}
        streamed_any = False

        def _ensure_adapter() -> subprocess.Popen[str]:
            nonlocal adapter_proc, adapter_stderr_thread
            if adapter_proc is not None:
                return adapter_proc
            adapter_proc = subprocess.Popen(
                adapter_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            assert adapter_proc.stderr is not None

            def _drain() -> None:
                assert adapter_proc is not None and adapter_proc.stderr is not None
                try:
                    for err_ln in adapter_proc.stderr:
                        adapter_stderr_tail.append(err_ln)
                except OSError:
                    pass

            adapter_stderr_thread = threading.Thread(target=_drain, daemon=True)
            adapter_stderr_thread.start()
            return adapter_proc

        def _embed_crop_in_ram(person_uuid: str, crop_idx: int, jpeg_b64: str) -> str | None:
            proc = _ensure_adapter()
            assert proc.stdin is not None and proc.stdout is not None
            req = {
                "op": "embed_crop_b64",
                "id": f"{person_uuid}#{crop_idx}",
                "jpeg_b64": jpeg_b64,
            }
            proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            while True:
                resp_line = proc.stdout.readline()
                if not resp_line:
                    err_txt = "".join(adapter_stderr_tail).strip()
                    raise RuntimeError(f"Face ONNX adapter exited unexpectedly{': ' + err_txt if err_txt else ''}")
                cleaned = resp_line.strip()
                if not cleaned:
                    continue
                resp = json.loads(cleaned)
                if resp.get("error"):
                    raise RuntimeError(f"Face ONNX adapter error: {resp['error']}")
                emb = resp.get("emb_f16_b64")
                return str(emb) if emb else None

        def _on_line(raw_line: str) -> None:
            nonlocal streamed_any
            streamed_any = True
            if self._cancel_event.is_set():
                return
            cleaned = raw_line.strip()
            if not cleaned:
                return
            obj = json.loads(cleaned)
            if not isinstance(obj, dict):
                return
            msg_type = obj.get("type")
            if msg_type == "meta":
                with self._lock:
                    self._sync_stage = "extracting"
                    self._sync_people_total = int(obj.get("named_people") or 0)
            elif msg_type == "person":
                puuid = str(obj.get("person_uuid") or "").strip()
                dname = str(obj.get("display_name") or "").strip()
                if puuid and dname:
                    people_by_uuid[puuid] = {
                        "person_uuid": puuid,
                        "display_name": dname,
                        "full_name": str(obj.get("full_name") or "").strip(),
                        "person_uri": str(obj.get("person_uri") or "").strip(),
                        "seeds": [],
                    }
                with self._lock:
                    if self._sync_stage == "connecting":
                        self._sync_stage = "extracting"
            elif msg_type == "crop":
                puuid = str(obj.get("person_uuid") or "").strip()
                jpeg_b64 = str(obj.get("jpeg_b64") or "").strip()
                if not puuid or not jpeg_b64 or puuid not in people_by_uuid:
                    return
                with self._lock:
                    self._sync_stage = "embedding"
                    self._sync_crops_seen += 1
                    seen_idx = self._sync_crops_seen
                emb_b64 = _embed_crop_in_ram(puuid, seen_idx, jpeg_b64)
                if emb_b64:
                    people_by_uuid[puuid]["seeds"].append(
                        {
                            "emb_f16_b64": emb_b64,
                            "quality": float(obj.get("quality") or 0.0),
                            "source_kind": str(obj.get("source_kind") or "asset_crop"),
                        }
                    )
                    with self._lock:
                        self._sync_crops_embedded += 1

        try:
            cmd = _build_photos_extract_cmd("extract", mode, host, lib, max_per_person=max_per_person)
            script_text = _photos_extract_script_text()
            rc, stdout, stderr = self._invoke_extract(
                cmd,
                script_text,
                on_line=_on_line,
                should_stop=self._cancel_event.is_set,
            )
            if not streamed_any and stdout:
                for line in stdout.splitlines():
                    if self._cancel_event.is_set():
                        break
                    _on_line(line)

            if self._cancel_event.is_set():
                with self._lock:
                    self._sync_stage = "cancelled"
                    self._sync_error = "Cancelled"
                return

            if rc != 0:
                _, _, hint = _classify_extract_error(mode, host, lib, rc, stderr)
                with self._lock:
                    self._sync_stage = "error"
                    self._sync_error = hint
                return

            with self._lock:
                self._sync_stage = "matching"

            people_records = [rec for rec in people_by_uuid.values() if rec["seeds"]]
            res = replace_photos_people_and_rematch(
                self.vault_dir,
                people_records,
                engine=self.engine,
                threshold=threshold,
                margin=margin,
            )
            with self._lock:
                self._sync_stage = "done"
                self._sync_error = None
                self._last_sync_result = res
        except Exception as exc:
            with self._lock:
                self._sync_stage = "error"
                self._sync_error = str(exc)
        finally:
            if adapter_proc is not None:
                try:
                    if adapter_proc.stdin is not None:
                        adapter_proc.stdin.close()
                except (OSError, ValueError):
                    pass
                if self._cancel_event.is_set():
                    _terminate_adapter_proc(adapter_proc, grace_s=1.0)
                else:
                    try:
                        adapter_proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        _terminate_adapter_proc(adapter_proc, grace_s=1.0)
                if adapter_stderr_thread is not None:
                    adapter_stderr_thread.join(timeout=1.0)
                for stream in (adapter_proc.stdout, adapter_proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except (OSError, ValueError):
                            pass
            with self._lock:
                self._sync_running = False

    def start_scan(self, settings: Any) -> tuple[bool, str]:
        if self._adapter_runner is None and self._adapter_cmd is None:
            try:
                self._resolve_adapter_cmd()
            except RuntimeError as exc:
                with self._lock:
                    if self._sync_running or self._scan_running:
                        return False, "already_running"
                    self._scan_error = str(exc)
                    # Clear stale sync errors so offline Vault scan failures aren't masked by SSH errors.
                    self._sync_error = None
                    if self._sync_stage in ("error", "cancelled"):
                        self._sync_stage = "idle"
                return False, str(exc)

        scope_days = int(getattr(settings, "face_scan_scope_days", 0))
        threshold = float(getattr(settings, "face_match_threshold", 0.42))
        margin = float(getattr(settings, "face_match_margin", 0.05))

        with self._lock:
            if self._sync_running or self._scan_running:
                return False, "already_running"
            self._cancel_event.clear()
            self._scan_running = True
            self._scan_error = None
            self._sync_error = None
            if self._sync_stage in ("error", "cancelled"):
                self._sync_stage = "idle"
            self._scan_progress = "Starting Vault face scan…"
            worker = threading.Thread(
                target=self._run_scan_worker,
                args=(scope_days, threshold, margin),
                name="wa-vault-face-scan",
                daemon=True,
            )
            self._worker = worker
            worker.start()
        return True, "started"

    def run_scan_if_idle(
        self,
        settings: Any,
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Synchronously scan pending Vault photos when idle, sharing lock/status with UI scans."""
        scope_days = int(getattr(settings, "face_scan_scope_days", 0))
        threshold = float(getattr(settings, "face_match_threshold", 0.42))
        margin = float(getattr(settings, "face_match_margin", 0.05))

        if not self.vault_dir.exists():
            return {"skipped": True, "reason": "no_pending", "pending": 0, "scanned": 0}
        pending = pending_face_scan_blobs(
            self.vault_dir,
            engine=self.engine,
            scope_days=scope_days,
            limit=1,
            overlay_dir=self.overlay_dir,
        )
        if not pending:
            return {"skipped": True, "reason": "no_pending", "pending": 0, "scanned": 0}

        if self._adapter_runner is None and self._adapter_cmd is None:
            try:
                self._resolve_adapter_cmd()
            except RuntimeError:
                return {"skipped": True, "reason": "models_not_ready"}

        with self._lock:
            if self._sync_running or self._scan_running:
                return {"skipped": True, "reason": "already_running"}
            self._cancel_event.clear()
            self._scan_running = True
            self._scan_error = None
            self._sync_error = None
            if self._sync_stage in ("error", "cancelled"):
                self._sync_stage = "idle"
            self._scan_progress = "Auto-scanning new Vault photos…"

        def _progress(msg: str) -> None:
            with self._lock:
                self._scan_progress = msg

        def _combined_stop() -> bool:
            return self._cancel_event.is_set() or (should_stop is not None and bool(should_stop()))

        try:
            res = scan_vault_faces(
                self.vault_dir,
                engine=self.engine,
                scope_days=scope_days,
                overlay_dir=self.overlay_dir,
                threshold=threshold,
                margin=margin,
                model_dir=self.model_dir,
                should_stop=_combined_stop,
                adapter_runner=self._adapter_runner,
                adapter_cmd=self._adapter_cmd,
                progress_cb=_progress,
            )
            with self._lock:
                self._last_scan_result = res
                self._scan_progress = ""
                if res.get("errors"):
                    errs = res.get("sample_errors") or []
                    first = errs[0].get("error") if isinstance(errs[0], dict) else str(errs[0]) if errs else "Face scan error"
                    self._scan_error = str(first)
                else:
                    self._scan_error = None
            return res
        except Exception as exc:
            with self._lock:
                self._scan_error = str(exc)
                self._scan_progress = ""
            raise
        finally:
            with self._lock:
                self._scan_running = False

    def _run_scan_worker(self, scope_days: int, threshold: float, margin: float) -> None:
        def _progress(msg: str) -> None:
            with self._lock:
                self._scan_progress = msg

        try:
            res = scan_vault_faces(
                self.vault_dir,
                engine=self.engine,
                scope_days=scope_days,
                overlay_dir=self.overlay_dir,
                threshold=threshold,
                margin=margin,
                model_dir=self.model_dir,
                should_stop=self._cancel_event.is_set,
                adapter_runner=self._adapter_runner,
                adapter_cmd=self._adapter_cmd,
                progress_cb=_progress,
            )
            with self._lock:
                self._last_scan_result = res
                self._scan_progress = ""
                if res.get("errors"):
                    errs = res.get("sample_errors") or []
                    first = errs[0].get("error") if isinstance(errs[0], dict) else str(errs[0]) if errs else "Face scan error"
                    self._scan_error = str(first)
                else:
                    self._scan_error = None
        except Exception as exc:
            with self._lock:
                self._scan_error = str(exc)
                self._scan_progress = ""
        finally:
            with self._lock:
                self._scan_running = False

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            active = self._sync_running or self._scan_running
            self._cancel_event.set()
        return {"ok": True, "cancelling": active}

    def rematch_now(self, settings: Any) -> dict[str, int]:
        threshold = float(getattr(settings, "face_match_threshold", 0.42))
        margin = float(getattr(settings, "face_match_margin", 0.05))
        return rematch_all_faces(
            self.vault_dir,
            engine=self.engine,
            threshold=threshold,
            margin=margin,
        )

    def status(self, settings: Any | None = None) -> dict[str, Any]:
        scope_days = int(getattr(settings, "face_scan_scope_days", 0)) if settings is not None else 0
        stats = get_face_stats(
            self.vault_dir,
            engine=self.engine,
            scope_days=scope_days,
            overlay_dir=self.overlay_dir,
            model_dir=self.model_dir,
        )
        with self._lock:
            stats.update(
                {
                    "sync_running": self._sync_running,
                    "sync_stage": self._sync_stage,
                    "sync_error": self._sync_error,
                    "sync_people_total": self._sync_people_total,
                    "sync_crops_seen": self._sync_crops_seen,
                    "sync_crops_embedded": self._sync_crops_embedded,
                    "scan_running": self._scan_running,
                    "scan_error": self._scan_error,
                    "scan_progress": self._scan_progress,
                    "last_sync_result": self._last_sync_result,
                    "last_scan_result": self._last_scan_result,
                }
            )
        return stats


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WhatsApp Vault local face recognition CLI.")
    parser.add_argument("--vault", type=Path, default=None, help="Path to vault directory")
    parser.add_argument("--download-models", action="store_true", help="Download SCRFD + ArcFace ONNX models")
    parser.add_argument("--scan", action="store_true", help="Scan pending vault photos for faces")
    parser.add_argument("--rematch", action="store_true", help="Re-run vectorized matching across scanned faces")
    parser.add_argument("--status", action="store_true", help="Print JSON face sync & scan status")
    parser.add_argument("--limit", type=int, default=None, help="Max photos to scan")
    parser.add_argument("--scope-days", type=int, default=0, help="Only scan photos from recent N days (0 = all)")
    parser.add_argument("--threshold", type=float, default=0.42, help="Match similarity threshold")
    parser.add_argument("--margin", type=float, default=0.05, help="Top-2 margin threshold")
    parser.add_argument("--engine", default=DEFAULT_FACE_ENGINE, help="Face engine identifier")
    args = parser.parse_args(argv)

    if not any([args.download_models, args.scan, args.rematch, args.status]):
        parser.print_help()
        return 2

    out: dict[str, Any] = {}
    if args.download_models:
        model_dir = download_face_models()
        out["models_dir"] = str(model_dir)
        out["model_ready"] = face_models_ready(model_dir)

    if args.scan or args.rematch or args.status:
        if args.vault is None:
            parser.error("--vault is required with --scan, --rematch, or --status")
        vault_dir = args.vault.expanduser()
        if args.scan:
            out["scan"] = scan_vault_faces(
                vault_dir,
                engine=args.engine,
                scope_days=args.scope_days,
                limit=args.limit,
                threshold=args.threshold,
                margin=args.margin,
            )
        if args.rematch:
            out["rematch"] = rematch_all_faces(
                vault_dir,
                engine=args.engine,
                threshold=args.threshold,
                margin=args.margin,
            )
        if args.status:
            out["status"] = get_face_stats(
                vault_dir,
                engine=args.engine,
                scope_days=args.scope_days,
            )

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
