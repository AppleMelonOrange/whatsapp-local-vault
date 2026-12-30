# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local Apple Photos-seeded face scanning, seed outlier filtering, and vectorized matching."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sqlite3
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from wa_vault.crypto import chmod_private
from wa_vault.enrich import (
    _adapter_file,
    _invoke_adapter,
    _mlx_python_candidates,
    _now_iso,
    _probe_python_imports,
    collect_merged_blobs,
    connect_enrich,
    enrich_db_path,
    ensure_enrich_migrated,
    has_enrich_db,
    init_enrich_db,
    run_jsonl_adapter,
    vault_active_cutoff_ts,
)

DEFAULT_FACE_ENGINE = "arcface-r50-v1"
DET_MODEL_NAME = "det_10g.onnx"
REC_MODEL_NAME = "w600k_r50.onnx"
BUFFALO_L_URL = "https://github.com/deepinsight/insightface/releases/download/v0.7/buffalo_l.zip"

EMBEDDING_DIM = 512
EMBEDDING_BYTES = EMBEDDING_DIM * 2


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


def encode_embedding_f16(vec: np.ndarray) -> bytes:
    """L2-normalize a 512-dim vector and pack as 1024-byte little-endian float16."""
    arr = np.asarray(vec, dtype=np.float32).reshape(-1)
    if arr.size != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM}-dim embedding, got {arr.size}")
    norm = float(np.linalg.norm(arr))
    if norm > 0.0:
        arr = arr / norm
    return arr.astype("<f2").tobytes()


def decode_embedding_f16(blob: bytes | memoryview) -> np.ndarray:
    """Unpack a 1024-byte little-endian float16 blob into L2-normalized float32 (512,)."""
    arr = np.frombuffer(bytes(blob), dtype="<f2").astype(np.float32)
    if arr.size != EMBEDDING_DIM:
        raise ValueError(f"Expected {EMBEDDING_DIM} float16 values, got {arr.size}")
    norm = float(np.linalg.norm(arr))
    if norm > 0.0:
        arr = arr / norm
    return arr


def _normalize_rows(mat: np.ndarray) -> np.ndarray:
    arr = np.asarray(mat, dtype=np.float32)
    if arr.size == 0:
        return arr.reshape((0, EMBEDDING_DIM))
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    return np.where(norms > 0.0, arr / np.maximum(norms, 1e-12), arr)


def filter_seed_outlier_indices(
    embeddings: np.ndarray | Sequence[np.ndarray],
    *,
    min_median_sim: float = 0.35,
) -> list[int]:
    """Return kept seed indices after dropping outliers whose median pairwise cosine < threshold."""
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


def filter_seed_outliers(
    embeddings: np.ndarray | Sequence[np.ndarray],
    *,
    min_median_sim: float = 0.35,
) -> np.ndarray:
    """Drop seed embeddings with median similarity to other seeds < min_median_sim (when N >= 3)."""
    arr = np.asarray(embeddings, dtype=np.float32)
    if arr.size == 0:
        return np.zeros((0, EMBEDDING_DIM), dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape((1, -1))
    kept = filter_seed_outlier_indices(arr, min_median_sim=min_median_sim)
    if not kept:
        return np.zeros((0, arr.shape[1]), dtype=np.float32)
    return _normalize_rows(arr[kept])


def compute_centroid(embeddings: np.ndarray | Sequence[np.ndarray]) -> np.ndarray:
    """Compute the L2-normalized mean centroid of seed embeddings."""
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


def pending_face_scan_blobs(
    vault_dir: Path,
    *,
    engine: str = DEFAULT_FACE_ENGINE,
    scope_days: int = 0,
    limit: int | None = None,
    overlay_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Derive pending vault photos via LEFT JOIN against media_face_scans(sha256, engine), newest-first."""
    merged = collect_merged_blobs(
        vault_dir,
        mime_prefixes=("image/",),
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
        if str(info.get("mime") or "").lower() == "image/webp":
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


def _match_photo_faces(
    photo_sha: str,
    face_indices: list[int],
    photo_scores: np.ndarray,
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

    if num_faces == 1:
        row = photo_scores[0]
        if num_people == 1:
            s1 = float(row[0])
            if s1 >= threshold:
                return [(photo_sha, engine, face_indices[0], person_uuids[0], s1, s1, matched_at)]
            return []
        best_p = int(np.argmax(row))
        s1 = float(row[best_p])
        if s1 < threshold:
            return []
        top2 = np.partition(row, -2)[-2:]
        s2 = float(top2[0])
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
        avail_cols = [p for p in range(num_people) if p not in taken_people]
        best_cand: tuple[float, int, int, int, float] | None = None
        for fi in unassigned:
            row_avail = photo_scores[fi, avail_cols]
            if len(avail_cols) == 1:
                best_p = avail_cols[0]
                s1 = float(row_avail[0])
                m = s1
                ok = s1 >= threshold
            else:
                pos = int(np.argmax(row_avail))
                best_p = avail_cols[pos]
                s1 = float(row_avail[pos])
                top2 = np.partition(row_avail, -2)[-2:]
                s2 = float(top2[0])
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
    uuid_to_idx = {puuid: idx for idx, puuid in enumerate(person_uuids)}
    centroids = np.vstack([decode_embedding_f16(r["centroid_f16"]) for r in people_rows]).astype(np.float32)

    seeds_by_person: list[list[np.ndarray]] = [[] for _ in person_uuids]
    seed_rows = conn.execute(
        "SELECT person_uuid, embedding_f16 FROM photos_person_seeds ORDER BY person_uuid, seed_idx"
    ).fetchall()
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
    seed_vecs = np.vstack(seed_blocks).astype(np.float32) if seed_blocks else np.zeros((0, EMBEDDING_DIM), dtype=np.float32)

    eff_chunk = max(1, int(chunk_size))
    matched_at = _now_iso()
    faces_evaluated = 0
    matched_faces = 0

    def _flush_chunk(buf: list[sqlite3.Row]) -> None:
        nonlocal faces_evaluated, matched_faces
        if not buf:
            return
        m = len(buf)
        faces_evaluated += m
        raw_bytes = b"".join(bytes(r["embedding_f16"]) for r in buf)
        face_vecs = np.frombuffer(raw_bytes, dtype="<f2").reshape((m, EMBEDDING_DIM)).astype(np.float32)
        face_vecs = _normalize_rows(face_vecs)

        centroid_sims = face_vecs @ centroids.T
        seed_sims = (face_vecs @ seed_vecs.T) if seed_vecs.shape[0] > 0 else None

        scores = np.empty((m, len(person_uuids)), dtype=np.float32)
        for p_idx, (s_start, s_end) in enumerate(person_seed_slices):
            n_seeds = s_end - s_start
            if n_seeds == 0 or seed_sims is None:
                top3 = centroid_sims[:, p_idx]
            elif n_seeds < 3:
                top3 = seed_sims[:, s_start:s_end].max(axis=1)
            else:
                top3 = np.partition(seed_sims[:, s_start:s_end], -3, axis=1)[:, -3:].mean(axis=1)
            scores[:, p_idx] = 0.5 * centroid_sims[:, p_idx] + 0.5 * top3

        out_rows: list[tuple[str, str, int, str, float, float, str]] = []
        span_start = 0
        while span_start < m:
            cur_sha = str(buf[span_start]["sha256"])
            span_end = span_start + 1
            while span_end < m and str(buf[span_end]["sha256"]) == cur_sha:
                span_end += 1
            face_indices = [int(buf[k]["face_idx"]) for k in range(span_start, span_end)]
            out_rows.extend(
                _match_photo_faces(
                    cur_sha,
                    face_indices,
                    scores[span_start:span_end],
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

    def _stream_query(sql: str, params: tuple[Any, ...]) -> None:
        buf: list[sqlite3.Row] = []
        cur_sha: str | None = None
        cursor = conn.execute(sql, params)
        for row in cursor:
            row_sha = str(row["sha256"])
            # Never split faces from the same sha256 across chunks so uniqueness holds.
            if len(buf) >= eff_chunk and row_sha != cur_sha:
                _flush_chunk(buf)
                buf.clear()
            buf.append(row)
            cur_sha = row_sha
        if buf:
            _flush_chunk(buf)

    if target_shas is None:
        _stream_query(
            "SELECT sha256, face_idx, embedding_f16 FROM media_faces WHERE engine = ? ORDER BY sha256, face_idx",
            (engine,),
        )
    else:
        for i in range(0, len(target_shas), 500):
            batch = target_shas[i : i + 500]
            placeholders = ",".join("?" for _ in batch)
            _stream_query(
                f"""
                SELECT sha256, face_idx, embedding_f16
                FROM media_faces
                WHERE engine = ? AND sha256 IN ({placeholders})
                ORDER BY sha256, face_idx
                """,
                (engine, *batch),
            )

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


def _coerce_seed_record(seed: Any) -> tuple[np.ndarray, float, str]:
    if isinstance(seed, dict):
        if "embedding" in seed and seed["embedding"] is not None:
            vec = np.asarray(seed["embedding"], dtype=np.float32).reshape(-1)
            norm = float(np.linalg.norm(vec))
            if norm > 0.0:
                vec = vec / norm
        elif "emb_f16_b64" in seed and seed["emb_f16_b64"]:
            vec = decode_embedding_f16(base64.b64decode(str(seed["emb_f16_b64"])))
        elif "embedding_f16" in seed and seed["embedding_f16"]:
            vec = decode_embedding_f16(seed["embedding_f16"])
        else:
            raise ValueError("Seed dict must contain embedding, emb_f16_b64, or embedding_f16")
        quality = float(seed.get("quality") or 0.0)
        source_kind = str(seed.get("source_kind") or "asset_crop")
        return vec, quality, source_kind

    vec = np.asarray(seed, dtype=np.float32).reshape(-1)
    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec = vec / norm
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
            embs = np.vstack([c[0] for c in coerced]).astype(np.float32)
            kept_idx = filter_seed_outlier_indices(embs, min_median_sim=min_median_sim)
            if not kept_idx:
                continue
            kept_embs = embs[kept_idx]
            centroid_blob = encode_embedding_f16(compute_centroid(kept_embs))
            sample_count = len(kept_idx)
            for new_seed_idx, orig_idx in enumerate(kept_idx):
                vec, quality, source_kind = coerced[orig_idx]
                seed_rows.append(
                    (person_uuid, new_seed_idx, encode_embedding_f16(vec), quality, source_kind)
                )
        elif rec.get("centroid") is not None or rec.get("centroid_f16") is not None:
            if rec.get("centroid") is not None:
                centroid_blob = encode_embedding_f16(np.asarray(rec["centroid"], dtype=np.float32))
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
        conn.execute("DELETE FROM photos_people")
        if people_rows:
            conn.executemany(
                """
                INSERT INTO photos_people
                    (person_uuid, display_name, full_name, person_uri, sample_count, centroid_f16, engine, synced_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                people_rows,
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
    if adapter_runner is None:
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

    reqs = [
        {
            "op": "scan_image",
            "id": item["sha256"],
            "path": item["path"],
            "min_det_score": float(min_det_score),
            "min_face_px": int(min_face_px),
        }
        for item in todo
    ]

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

            face_rows: list[tuple[str, str, int, float, float, float, float, float, bytes, str]] = []
            for face_idx, f in enumerate(faces):
                emb_raw = base64.b64decode(str(f["emb_f16_b64"]))
                if len(emb_raw) != EMBEDDING_BYTES:
                    raise ValueError(f"Invalid embedding length for {sha}#{face_idx}: {len(emb_raw)}")
                face_rows.append(
                    (
                        sha,
                        engine,
                        face_idx,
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
                        (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
