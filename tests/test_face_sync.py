# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 1 of Apple Photos-seeded local face matching."""

from __future__ import annotations

import base64
import json
import math
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import numpy as np
from PIL import Image

from wa_vault.adapters.face_onnx_adapter import (
    ARCFACE_DST_112,
    _handle_request,
    _pick_primary_crop_face,
    align_face_112,
    decode_emb_f16_b64,
    decode_scrfd_outputs,
    encode_emb_f16_b64,
    estimate_similarity_transform,
    nms_boxes,
)
from wa_vault.enrich import (
    ENRICH_SCHEMA_SQL,
    _now_iso,
    connect_enrich,
    ensure_enrich_migrated,
    init_enrich_db,
    upsert_enrichment,
)
from wa_vault.face_sync import (
    DEFAULT_FACE_ENGINE,
    DET_MODEL_NAME,
    REC_MODEL_NAME,
    compute_centroid,
    decode_embedding_f16,
    download_face_models,
    encode_embedding_f16,
    face_models_ready,
    filter_seed_outlier_indices,
    filter_seed_outliers,
    get_face_stats,
    pending_face_scan_blobs,
    rematch_all_faces,
    rematch_faces,
    replace_photos_people_and_rematch,
    scan_vault_faces,
)
from wa_vault.schema import connect_vault, init_vault_db


def _unit_vec(seed: int, *, base: np.ndarray | None = None, noise: float = 0.0) -> np.ndarray:
    rng = np.random.default_rng(seed)
    v = rng.standard_normal(512).astype(np.float32)
    if base is not None:
        v = np.asarray(base, dtype=np.float32) + float(noise) * v
    return v / np.linalg.norm(v)


def _basis_vec(idx: int) -> np.ndarray:
    v = np.zeros(512, dtype=np.float32)
    v[idx] = 1.0
    return v


def _make_face_vault(root: Path) -> tuple[Path, dict[str, str]]:
    vault_dir = root / "vault"
    init_vault_db(vault_dir)
    (vault_dir / "media" / "aa").mkdir(parents=True, exist_ok=True)
    (vault_dir / "media" / "bb").mkdir(parents=True, exist_ok=True)

    sha_jpg = "a" * 64
    sha_png = "b" * 64
    sha_webp = "c" * 64
    sha_missing = "d" * 64

    rel_jpg = f"aa/{sha_jpg}.jpg"
    rel_png = f"bb/{sha_png}.png"
    rel_webp = f"aa/{sha_webp}.webp"
    rel_missing = f"bb/{sha_missing}.jpg"

    Image.new("RGB", (120, 120), (200, 180, 160)).save(vault_dir / "media" / rel_jpg, format="JPEG")
    Image.new("RGB", (120, 120), (140, 160, 190)).save(vault_dir / "media" / rel_png, format="PNG")
    (vault_dir / "media" / rel_webp).write_bytes(b"RIFFxxxxWEBPVP8 ")

    conn = connect_vault(vault_dir)
    try:
        chat_jid = "10000001@s.whatsapp.net"
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES (?, 'Test Chat', 'dm')",
            (chat_jid,),
        )
        blobs = [
            (sha_jpg, ".jpg", "image/jpeg", 500, rel_jpg, 1737000200.0, "STZ-1"),
            (sha_png, ".png", "image/png", 450, rel_png, 1737000100.0, "STZ-2"),
            (sha_webp, ".webp", "image/webp", 200, rel_webp, 1737000300.0, "STZ-3"),
            (sha_missing, ".jpg", "image/jpeg", 300, rel_missing, 1737000400.0, "STZ-4"),
        ]
        for sha, ext, mime, sz, rel, ts, stz in blobs:
            conn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                (sha, ext, mime, sz, rel),
            )
            conn.execute(
                """
                INSERT INTO messages
                    (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                VALUES (?, ?, ?, 0, 1, ?, ?, ?)
                """,
                (chat_jid, stz, ts, sha, mime, rel),
            )
        conn.commit()
    finally:
        conn.close()

    return vault_dir, {
        "jpg": sha_jpg,
        "png": sha_png,
        "webp": sha_webp,
        "missing": sha_missing,
    }


class TestFaceSchemaMigration(unittest.TestCase):
    def test_legacy_enrich_auto_migration_preserves_data_and_0600_perms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            vault_dir.mkdir(parents=True, exist_ok=True)
            db_path = vault_dir / "enrich.sqlite"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(ENRICH_SCHEMA_SQL)
                upsert_enrichment(
                    conn,
                    {
                        "sha256": "f" * 64,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "lang": "en",
                        "text": "sample text",
                        "data_json": {"line_count": 1},
                        "elapsed_ms": 12,
                    },
                )
                conn.commit()
            finally:
                conn.close()
            os.chmod(db_path, 0o600)

            self.assertTrue(ensure_enrich_migrated(vault_dir))
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
            # Second call hits read-only fast path and returns False.
            self.assertFalse(ensure_enrich_migrated(vault_dir))

            ro = connect_enrich(vault_dir, readonly=True)
            try:
                tables = {
                    str(r[0])
                    for r in ro.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                for tbl in (
                    "media_face_scans",
                    "media_faces",
                    "photos_people",
                    "photos_person_seeds",
                    "media_face_matches",
                ):
                    self.assertIn(tbl, tables)
                indexes = {
                    str(r[0])
                    for r in ro.execute(
                        "SELECT name FROM sqlite_master WHERE type='index'"
                    ).fetchall()
                }
                for idx in (
                    "idx_media_faces_engine",
                    "idx_face_matches_person",
                    "idx_face_matches_sha",
                ):
                    self.assertIn(idx, indexes)
                row = ro.execute("SELECT text FROM media_enrichments").fetchone()
                self.assertEqual(row["text"], "sample text")
            finally:
                ro.close()

    def test_init_enrich_db_foreign_keys_cascade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            db_path = init_enrich_db(vault_dir)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            conn = connect_enrich(vault_dir)
            try:
                conn.execute("PRAGMA foreign_keys = ON")
                sha = "1" * 64
                now = _now_iso()
                emb = encode_embedding_f16(_basis_vec(0))
                conn.execute(
                    "INSERT INTO media_face_scans VALUES (?, ?, 1, 10, ?)",
                    (sha, DEFAULT_FACE_ENGINE, now),
                )
                conn.execute(
                    "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.1, 0.1, 0.2, 0.2, 0.99, ?, ?)",
                    (sha, DEFAULT_FACE_ENGINE, emb, now),
                )
                conn.execute(
                    "INSERT INTO photos_people (person_uuid, display_name, full_name, person_uri, sample_count, centroid_f16, engine, synced_at) VALUES ('p-1', 'Person One', '', '', 1, ?, ?, ?)",
                    (emb, DEFAULT_FACE_ENGINE, now),
                )
                conn.execute(
                    "INSERT INTO photos_person_seeds VALUES ('p-1', 0, ?, 0.9, 'asset_crop')",
                    (emb,),
                )
                conn.execute(
                    "INSERT INTO media_face_matches VALUES (?, ?, 0, 'p-1', 0.95, 0.95, ?)",
                    (sha, DEFAULT_FACE_ENGINE, now),
                )
                conn.execute("DELETE FROM media_face_scans WHERE sha256 = ?", (sha,))
                conn.commit()
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM media_faces").fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM media_face_matches").fetchone()[0], 0)
            finally:
                conn.close()


class TestFaceOnnxPureHelpers(unittest.TestCase):
    def test_f16_base64_roundtrip_and_precision(self) -> None:
        v = _unit_vec(42)
        b64 = encode_emb_f16_b64(v * 3.5)
        raw = base64.b64decode(b64)
        self.assertEqual(len(raw), 1024)
        v_back = decode_emb_f16_b64(b64)
        cos = float(np.dot(v, v_back))
        self.assertGreater(cos, 0.9995)

    def test_umeyama_similarity_transform_and_align_face_112(self) -> None:
        theta = math.radians(22.0)
        scale = 2.4
        rot = np.array(
            [[math.cos(theta), -math.sin(theta)], [math.sin(theta), math.cos(theta)]],
            dtype=np.float64,
        )
        shift = np.array([180.0, 95.0], dtype=np.float64)
        # Inverse mapping from canonical 112 -> large source image
        src_pts = ((ARCFACE_DST_112 @ rot.T) * scale) + shift

        mat = estimate_similarity_transform(src_pts, ARCFACE_DST_112)
        self.assertEqual(mat.shape, (2, 3))
        ones = np.ones((5, 1), dtype=np.float64)
        mapped = (np.hstack([src_pts, ones]) @ mat.T)
        np.testing.assert_allclose(mapped, ARCFACE_DST_112, atol=1e-5)

        img = Image.new("RGB", (600, 600), (0, 0, 0))
        for px, py in src_pts:
            ix, iy = int(round(px)), int(round(py))
            for dx in range(-2, 3):
                for dy in range(-2, 3):
                    img.putpixel((ix + dx, iy + dy), (255, 255, 255))

        aligned = align_face_112(img, src_pts)
        self.assertEqual(aligned.size, (112, 112))
        arr = np.asarray(aligned)
        for tx, ty in ARCFACE_DST_112:
            patch = arr[int(round(ty)) - 2 : int(round(ty)) + 3, int(round(tx)) - 2 : int(round(tx)) + 3]
            self.assertGreater(int(patch.max()), 180)

    def test_nms_boxes_and_scrfd_decode(self) -> None:
        boxes = np.array(
            [
                [10.0, 10.0, 50.0, 50.0],
                [12.0, 12.0, 52.0, 52.0],  # high IoU with box 0
                [200.0, 200.0, 260.0, 260.0],
            ],
            dtype=np.float32,
        )
        scores = np.array([0.9, 0.85, 0.8], dtype=np.float32)
        self.assertEqual(nms_boxes(boxes, scores, iou_thresh=0.4), [0, 2])

        # Build synthetic 9 SCRFD outputs for 640x640 strides [8, 16, 32], num_anchors=2
        strides = (8, 16, 32)
        num_anchors = 2
        score_tensors: list[np.ndarray] = []
        bbox_tensors: list[np.ndarray] = []
        kps_tensors: list[np.ndarray] = []
        for s in strides:
            n = num_anchors * (640 // s) * (640 // s)
            score_tensors.append(np.zeros((n, 1), dtype=np.float32))
            bbox_tensors.append(np.zeros((n, 4), dtype=np.float32))
            kps_tensors.append(np.zeros((n, 10), dtype=np.float32))

        # Place one detection at stride=16 (index 1), cell (y=10, x=15) -> center (240, 160), anchor 0
        grid_w_16 = 640 // 16
        cell_idx = (10 * grid_w_16 + 15) * num_anchors
        score_tensors[1][cell_idx, 0] = 0.92
        bbox_tensors[1][cell_idx] = np.array([2.0, 3.0, 2.0, 3.0], dtype=np.float32)  # *16 => 32, 48
        kps_tensors[1][cell_idx] = np.array(
            [-1.0, -1.0, 1.0, -1.0, 0.0, 0.0, -0.5, 1.0, 0.5, 1.0],
            dtype=np.float32,
        )
        # Duplicate lower-score anchor right next to it -> suppressed by NMS
        score_tensors[1][cell_idx + 1, 0] = 0.70
        bbox_tensors[1][cell_idx + 1] = np.array([2.0, 3.0, 2.0, 3.0], dtype=np.float32)

        out_boxes, out_scores, out_kps = decode_scrfd_outputs(
            score_tensors + bbox_tensors + kps_tensors,
            score_thresh=0.50,
            iou_thresh=0.40,
        )
        self.assertEqual(len(out_scores), 1)
        self.assertAlmostEqual(float(out_scores[0]), 0.92, places=5)
        np.testing.assert_allclose(out_boxes[0], [240.0 - 32.0, 160.0 - 48.0, 240.0 + 32.0, 160.0 + 48.0])
        np.testing.assert_allclose(out_kps[0, 0], [240.0 - 16.0, 160.0 - 16.0])
        np.testing.assert_allclose(out_kps[0, 2], [240.0, 160.0])

    def test_pick_primary_crop_face_prefers_centered_face(self) -> None:
        bystander = (np.array([5.0, 5.0, 55.0, 55.0], dtype=np.float32), 0.95, np.zeros((5, 2)))
        primary = (np.array([100.0, 90.0, 220.0, 210.0], dtype=np.float32), 0.85, np.zeros((5, 2)))
        chosen = _pick_primary_crop_face([bystander, primary], 320, 320)
        self.assertAlmostEqual(chosen[1], 0.85, places=5)

    def test_handle_request_ping_scan_and_embed_crop(self) -> None:
        import io
        from wa_vault.adapters.face_onnx_adapter import _handle_request

        v_b64 = encode_emb_f16_b64(_basis_vec(0))

        class _FakeDet:
            def detect_rgb(self, rgb_img, *, min_det_score=0.5, min_face_px=28):
                w, h = rgb_img.size
                if w < 50:
                    return []
                kps = ARCFACE_DST_112.astype(np.float32)
                return [(np.array([20.0, 40.0, 120.0, 140.0], dtype=np.float32), 0.93, kps)]

        class _FakeRec:
            def embed_aligned_b64(self, aligned_img):
                self.last_size = aligned_img.size
                return v_b64

        det, rec = _FakeDet(), _FakeRec()
        self.assertEqual(_handle_request({"op": "ping", "id": "p1"}, det, rec), {"id": "p1", "ok": True})

        with tempfile.TemporaryDirectory() as td:
            img_path = Path(td) / "sample.jpg"
            Image.new("RGB", (200, 400), (100, 120, 140)).save(img_path, format="JPEG")
            res = _handle_request({"op": "scan_image", "id": "sha1", "path": str(img_path)}, det, rec)
            self.assertEqual(res["id"], "sha1")
            self.assertEqual(len(res["faces"]), 1)
            f0 = res["faces"][0]
            self.assertAlmostEqual(f0["x"], 20.0 / 200.0, places=5)
            self.assertAlmostEqual(f0["y"], 40.0 / 400.0, places=5)
            self.assertAlmostEqual(f0["w"], 100.0 / 200.0, places=5)
            self.assertAlmostEqual(f0["h"], 100.0 / 400.0, places=5)
            self.assertEqual(f0["emb_f16_b64"], v_b64)
            self.assertEqual(rec.last_size, (112, 112))

            buf = io.BytesIO()
            Image.new("RGB", (200, 200), (50, 60, 70)).save(buf, format="JPEG")
            crop_res = _handle_request(
                {"op": "embed_crop_b64", "id": "u1#0", "jpeg_b64": base64.b64encode(buf.getvalue()).decode("ascii")},
                det,
                rec,
            )
            self.assertEqual(crop_res["emb_f16_b64"], v_b64)

            buf_small = io.BytesIO()
            Image.new("RGB", (32, 32), (50, 60, 70)).save(buf_small, format="JPEG")
            empty_crop_res = _handle_request(
                {"op": "embed_crop_b64", "id": "u1#1", "jpeg_b64": base64.b64encode(buf_small.getvalue()).decode("ascii")},
                det,
                rec,
            )
            self.assertIsNone(empty_crop_res["emb_f16_b64"])


class TestMatchingAndSync(unittest.TestCase):
    def test_filter_seed_outliers_and_centroid(self) -> None:
        base = _basis_vec(0)
        seeds = [
            _unit_vec(1, base=base, noise=0.01),
            _unit_vec(2, base=base, noise=0.01),
            _unit_vec(3, base=base, noise=0.01),
            _unit_vec(4, base=base, noise=0.01),
            _basis_vec(10),  # orthogonal outlier
        ]
        kept = filter_seed_outliers(seeds, min_median_sim=0.35)
        self.assertEqual(kept.shape, (4, 512))
        centroid = compute_centroid(kept)
        self.assertAlmostEqual(float(np.linalg.norm(centroid)), 1.0, places=5)
        self.assertGreater(float(np.dot(centroid, base)), 0.95)

        # Fewer than 3 seeds: keep all
        two = filter_seed_outliers([_basis_vec(0), _basis_vec(1)], min_median_sim=0.35)
        self.assertEqual(two.shape, (2, 512))

    def test_threshold_margin_and_same_photo_uniqueness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_enrich_db(vault_dir)

            v_a = _basis_vec(0)
            v_b = _basis_vec(1)
            v_c = _basis_vec(2)

            # Seed 3 people cleanly
            replace_photos_people_and_rematch(
                vault_dir,
                [
                    {
                        "person_uuid": "uuid-a",
                        "display_name": "Person Alpha",
                        "seeds": [{"embedding": v_a}, {"embedding": v_a}, {"embedding": v_a}],
                    },
                    {
                        "person_uuid": "uuid-b",
                        "display_name": "Person Beta",
                        "seeds": [{"embedding": v_b}, {"embedding": v_b}, {"embedding": v_b}],
                    },
                    {
                        "person_uuid": "uuid-c",
                        "display_name": "Person Gamma",
                        "seeds": [{"embedding": v_c}, {"embedding": v_c}, {"embedding": v_c}],
                    },
                ],
            )

            now = _now_iso()
            sha_multi = "1" * 64
            sha_ambig = "2" * 64
            sha_low = "3" * 64

            # Multi-face photo:
            # face 0 strongly matches Alpha (0.95)
            # face 1 prefers Alpha (0.75) > Beta (0.60) > Gamma (0.0), so runner-up falls back to Beta!
            # face 2 prefers Alpha (0.70) > Gamma (0.10), cannot take Alpha, fails threshold on Gamma -> unmatched
            f0 = (0.95 * v_a + 0.05 * _basis_vec(50))
            f1 = (0.75 * v_a + 0.60 * v_b)
            f2 = (0.70 * v_a + 0.10 * v_c)
            # Ambiguous photo: Alpha ~ 0.71, Beta ~ 0.69 -> margin < 0.05 -> unmatched
            f_ambig = (0.71 * v_a + 0.69 * v_b)
            # Low score photo: max sim 0.25 < 0.42 -> unmatched
            f_low = (0.25 * v_a + 0.90 * _basis_vec(99))

            conn = connect_enrich(vault_dir)
            try:
                conn.execute("PRAGMA foreign_keys = ON")
                for sha, faces in (
                    (sha_multi, [f0, f1, f2]),
                    (sha_ambig, [f_ambig]),
                    (sha_low, [f_low]),
                ):
                    conn.execute(
                        "INSERT INTO media_face_scans VALUES (?, ?, ?, 10, ?)",
                        (sha, DEFAULT_FACE_ENGINE, len(faces), now),
                    )
                    for idx, vec in enumerate(faces):
                        conn.execute(
                            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, ?, 0.1, 0.1, 0.2, 0.2, 0.99, ?, ?)",
                            (sha, DEFAULT_FACE_ENGINE, idx, encode_embedding_f16(vec), now),
                        )
                # Use chunk_size=1 to verify multi-face photos are never split across chunks.
                stats = rematch_faces(conn, threshold=0.42, margin=0.05, chunk_size=1)
                conn.commit()
                self.assertEqual(stats["faces_evaluated"], 5)
                self.assertEqual(stats["matched_faces"], 2)

                rows = conn.execute(
                    "SELECT sha256, face_idx, person_uuid FROM media_face_matches ORDER BY sha256, face_idx"
                ).fetchall()
                self.assertEqual(
                    [(r["sha256"], r["face_idx"], r["person_uuid"]) for r in rows],
                    [(sha_multi, 0, "uuid-a"), (sha_multi, 1, "uuid-b")],
                )
            finally:
                conn.close()

    def test_ssot_rename_merge_delete_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            db_path = init_enrich_db(vault_dir)
            v_a = _basis_vec(0)
            v_b = _basis_vec(1)
            now = _now_iso()
            sha_1 = "a" * 64
            sha_2 = "b" * 64

            conn = connect_enrich(vault_dir)
            try:
                for sha, vec in ((sha_1, v_a), (sha_2, v_b)):
                    conn.execute(
                        "INSERT INTO media_face_scans VALUES (?, ?, 1, 5, ?)",
                        (sha, DEFAULT_FACE_ENGINE, now),
                    )
                    conn.execute(
                        "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.2, 0.2, 0.3, 0.3, 0.98, ?, ?)",
                        (sha, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec), now),
                    )
                conn.commit()
            finally:
                conn.close()

            replace_photos_people_and_rematch(
                vault_dir,
                [
                    {"person_uuid": "uuid-a", "display_name": "Person Alpha", "seeds": [{"embedding": v_a}]},
                    {"person_uuid": "uuid-b", "display_name": "Person Beta", "seeds": [{"embedding": v_b}]},
                ],
            )
            ro = connect_enrich(vault_dir, readonly=True)
            try:
                hits = ro.execute(
                    """
                    SELECT m.sha256, p.display_name
                    FROM media_face_matches m
                    JOIN photos_people p ON p.person_uuid = m.person_uuid
                    ORDER BY m.sha256
                    """
                ).fetchall()
                self.assertEqual([(r["sha256"], r["display_name"]) for r in hits], [(sha_1, "Person Alpha"), (sha_2, "Person Beta")])
            finally:
                ro.close()

            # Rename uuid-a and delete/merge uuid-b
            res = replace_photos_people_and_rematch(
                vault_dir,
                [
                    {"person_uuid": "uuid-a", "display_name": "Person Alpha Updated", "seeds": [{"embedding": v_a}]},
                ],
            )
            self.assertEqual(res["people_count"], 1)
            self.assertEqual(res["matched_faces"], 1)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            ro = connect_enrich(vault_dir, readonly=True)
            try:
                hits = ro.execute(
                    """
                    SELECT m.sha256, p.display_name
                    FROM media_face_matches m
                    JOIN photos_people p ON p.person_uuid = m.person_uuid
                    """
                ).fetchall()
                self.assertEqual([(r["sha256"], r["display_name"]) for r in hits], [(sha_1, "Person Alpha Updated")])
                self.assertEqual(ro.execute("SELECT COUNT(*) FROM photos_person_seeds").fetchone()[0], 1)
            finally:
                ro.close()

    def test_scan_vault_faces_end_to_end_and_should_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir, shas = _make_face_vault(Path(td))
            pending = pending_face_scan_blobs(vault_dir)
            # webp sticker and missing file excluded; newest first (jpg > png)
            self.assertEqual([item["sha256"] for item in pending], [shas["jpg"], shas["png"]])

            v_a = _basis_vec(0)
            replace_photos_people_and_rematch(
                vault_dir,
                [{"person_uuid": "uuid-a", "display_name": "Person Alpha", "seeds": [{"embedding": v_a}]}],
            )

            emb_b64 = encode_emb_f16_b64(v_a)

            def fake_adapter(_cmd, reqs, extra_env=None, on_result=None):
                out = []
                for req in reqs:
                    self.assertEqual(req["op"], "scan_image")
                    if req["id"] == shas["jpg"]:
                        obj = {
                            "id": req["id"],
                            "faces": [
                                {"x": 0.2, "y": 0.2, "w": 0.3, "h": 0.3, "det_score": 0.96, "emb_f16_b64": emb_b64}
                            ],
                            "elapsed_ms": 18,
                        }
                    else:
                        obj = {"id": req["id"], "faces": [], "elapsed_ms": 7}
                    out.append(obj)
                    if on_result:
                        on_result(obj)
                return out, []

            summary = scan_vault_faces(
                vault_dir,
                batch_commit=1,
                adapter_runner=fake_adapter,
            )
            self.assertEqual(summary["pending"], 2)
            self.assertEqual(summary["scanned"], 2)
            self.assertEqual(summary["faces_detected"], 1)
            self.assertEqual(summary["matched_faces"], 1)
            self.assertEqual(summary["errors"], 0)

            # Second pass: both 1-face and 0-face photos are marked scanned -> 0 pending.
            self.assertEqual(pending_face_scan_blobs(vault_dir), [])
            stats = get_face_stats(vault_dir, model_dir=Path(td) / "no-models")
            self.assertFalse(stats["model_ready"])
            self.assertEqual(stats["scanned_photos"], 2)
            self.assertEqual(stats["pending_photos"], 0)
            self.assertEqual(stats["detected_faces"], 1)
            self.assertEqual(stats["matched_faces"], 1)
            self.assertEqual(stats["matched_photos"], 1)
            self.assertEqual(stats["people_count"], 1)
            self.assertEqual(stats["seed_count"], 1)

            # Verify should_stop stops before spawning on another vault
            vault2, _ = _make_face_vault(Path(td) / "sub")
            stop_summary = scan_vault_faces(
                vault2,
                should_stop=lambda: True,
                adapter_runner=lambda *_a, **_kw: ([], []),
            )
            self.assertTrue(stop_summary["stopped_early"])
            self.assertEqual(stop_summary["scanned"], 0)

            # Verify rematch_all_faces works standalone
            rm = rematch_all_faces(vault_dir, threshold=0.99)
            self.assertEqual(rm["matched_faces"], 1)

    def test_scope_days_overlay_and_top3_seed_blend(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir, shas = _make_face_vault(root)
            # Add an older photo in live_desktop overlay (10 days before newest)
            overlay_dir = vault_dir / "live_desktop"
            init_vault_db(overlay_dir)
            sha_old = "e" * 64
            rel_old = f"ee/{sha_old}.jpg"
            (overlay_dir / "media" / "ee").mkdir(parents=True, exist_ok=True)
            Image.new("RGB", (100, 100), (10, 20, 30)).save(overlay_dir / "media" / rel_old, format="JPEG")
            oconn = connect_vault(overlay_dir)
            try:
                oconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('10000001@s.whatsapp.net', 'Test Chat', 'dm')"
                )
                oconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 250, ?)",
                    (sha_old, rel_old),
                )
                oconn.execute(
                    """
                    INSERT INTO messages
                        (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                    VALUES ('10000001@s.whatsapp.net', 'STZ-OLD', ?, 0, 1, ?, 'image/jpeg', ?)
                    """,
                    (1737000200.0 - 10 * 86400.0, sha_old, rel_old),
                )
                oconn.commit()
            finally:
                oconn.close()

            all_pending = pending_face_scan_blobs(vault_dir, scope_days=0)
            self.assertEqual([x["sha256"] for x in all_pending], [shas["jpg"], shas["png"], sha_old])
            recent_pending = pending_face_scan_blobs(vault_dir, scope_days=2)
            self.assertEqual([x["sha256"] for x in recent_pending], [shas["jpg"], shas["png"]])

            # Test blended score = 0.5 * centroid_sim + 0.5 * mean(top3_seed_sim)
            b0 = _basis_vec(0)
            b1 = _basis_vec(1)
            b2 = _basis_vec(2)
            # 4 seeds: 3 aligned mostly with b0 + slight b1, 1 pure b0; query = b0
            s_hi = (0.9 * b0 + 0.1 * b1)
            s_hi = s_hi / np.linalg.norm(s_hi)
            s_lo = (0.5 * b0 + 0.5 * b2)
            s_lo = s_lo / np.linalg.norm(s_lo)
            replace_photos_people_and_rematch(
                vault_dir,
                [
                    {
                        "person_uuid": "uuid-blend",
                        "display_name": "Blend Person",
                        "seeds": [
                            {"embedding": b0},
                            {"embedding": s_hi},
                            {"embedding": s_hi},
                            {"embedding": s_lo},
                        ],
                    }
                ],
                min_median_sim=0.1,
            )
            init_enrich_db(vault_dir)
            econn = connect_enrich(vault_dir)
            try:
                now = _now_iso()
                econn.execute(
                    "INSERT INTO media_face_scans VALUES (?, ?, 1, 5, ?)",
                    (shas["jpg"], DEFAULT_FACE_ENGINE, now),
                )
                econn.execute(
                    "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.1, 0.1, 0.2, 0.2, 0.99, ?, ?)",
                    (shas["jpg"], DEFAULT_FACE_ENGINE, encode_embedding_f16(b0), now),
                )
                res = rematch_faces(econn, threshold=0.42, margin=0.05)
                econn.commit()
                self.assertEqual(res["matched_faces"], 1)
                score = float(econn.execute("SELECT score FROM media_face_matches").fetchone()[0])
                centroid_vec = compute_centroid([b0, s_hi, s_hi, s_lo])
                expected_top3 = (float(np.dot(b0, b0)) + 2 * float(np.dot(b0, s_hi))) / 3.0
                expected_score = 0.5 * float(np.dot(b0, centroid_vec)) + 0.5 * expected_top3
                self.assertAlmostEqual(score, expected_score, places=2)
            finally:
                econn.close()

    def test_download_face_models_extracts_only_onnx_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zip_path = root / "buffalo_l.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr(f"buffalo_l/{DET_MODEL_NAME}", b"det-bytes")
                zf.writestr(f"buffalo_l/{REC_MODEL_NAME}", b"rec-bytes")
                zf.writestr("buffalo_l/ignored.onnx", b"unused")

            model_dir = root / "models" / "face"
            self.assertFalse(face_models_ready(model_dir))
            out_dir = download_face_models(model_dir, url=zip_path.as_uri())
            self.assertEqual(out_dir, model_dir)
            self.assertTrue(face_models_ready(model_dir))
            self.assertTrue((model_dir / DET_MODEL_NAME).is_file())
            self.assertTrue((model_dir / REC_MODEL_NAME).is_file())
            self.assertFalse((model_dir / "ignored.onnx").exists())
            self.assertEqual(stat.S_IMODE(model_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((model_dir / DET_MODEL_NAME).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((model_dir / REC_MODEL_NAME).stat().st_mode), 0o600)

    def test_pending_face_scan_blobs_allowlists_raster_mimes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir, shas = _make_face_vault(Path(td))
            (vault_dir / "media" / "ee").mkdir(parents=True, exist_ok=True)
            sha_dwg = "e" * 64
            sha_svg = "f" * 64
            rel_dwg = f"ee/{sha_dwg}.dwg"
            rel_svg = f"ee/{sha_svg}.svg"
            (vault_dir / "media" / rel_dwg).write_bytes(b"AC1032dummy-dwg")
            (vault_dir / "media" / rel_svg).write_bytes(b"<svg xmlns='http://www.w3.org/2000/svg'/>")

            conn = connect_vault(vault_dir)
            try:
                for sha, ext, mime, rel, ts, stz in (
                    (sha_dwg, ".dwg", "image/vnd.dwg", rel_dwg, 1737000500.0, "STZ-5"),
                    (sha_svg, ".svg", "image/svg+xml", rel_svg, 1737000600.0, "STZ-6"),
                ):
                    conn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, 32, ?)",
                        (sha, ext, mime, rel),
                    )
                    conn.execute(
                        """
                        INSERT INTO messages
                            (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                        VALUES ('10000001@s.whatsapp.net', ?, ?, 0, 1, ?, ?, ?)
                        """,
                        (stz, ts, sha, mime, rel),
                    )
                conn.commit()
            finally:
                conn.close()

            pending = pending_face_scan_blobs(vault_dir)
            self.assertEqual([item["sha256"] for item in pending], [shas["jpg"], shas["png"]])

    def test_scan_image_handles_truncated_jpeg_and_unreadable_bytes(self) -> None:
        import io

        class _FakeDetector:
            def __init__(self) -> None:
                self.calls = 0

            def detect_rgb(self, rgb_img, *, min_det_score=0.5, min_face_px=28):
                self.calls += 1
                return []

        class _FakeEmbedder:
            def embed_aligned_b64(self, aligned_img):
                raise AssertionError("No face should be embedded")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Truncated JPEG (strip trailing FF D9 EOI marker) decodes cleanly.
            buf = io.BytesIO()
            Image.new("RGB", (64, 64), (120, 160, 200)).save(buf, format="JPEG", quality=90)
            raw_jpg = buf.getvalue()
            if raw_jpg.endswith(b"\xff\xd9"):
                raw_jpg = raw_jpg[:-2]
            trunc_path = root / "truncated.jpg"
            trunc_path.write_bytes(raw_jpg)

            det = _FakeDetector()
            resp_trunc = _handle_request(
                {"op": "scan_image", "id": "trunc-1", "path": str(trunc_path)},
                det,
                _FakeEmbedder(),
            )
            self.assertEqual(det.calls, 1)
            self.assertEqual(resp_trunc["faces"], [])
            self.assertNotIn("error", resp_trunc)
            self.assertNotIn("skipped_unreadable", resp_trunc)

            # 2. Permanently corrupt non-image bytes return faces=[] + skipped_unreadable=True.
            corrupt_path = root / "corrupt.jpg"
            corrupt_path.write_bytes(b"not-a-valid-image-at-all")
            resp_corrupt = _handle_request(
                {"op": "scan_image", "id": "corrupt-1", "path": str(corrupt_path)},
                det,
                _FakeEmbedder(),
            )
            self.assertEqual(resp_corrupt["faces"], [])
            self.assertTrue(resp_corrupt.get("skipped_unreadable"))
            self.assertNotIn("error", resp_corrupt)

            # 3. Missing path still raises FileNotFoundError (transient I/O not watermarked).
            with self.assertRaises(FileNotFoundError):
                _handle_request(
                    {"op": "scan_image", "id": "missing-1", "path": str(root / "missing.jpg")},
                    det,
                    _FakeEmbedder(),
                )

    def test_frozen_imports_without_numpy(self) -> None:
        import subprocess

        code = (
            "import sys\n"
            "sys.modules['numpy'] = None\n"
            "import wa_vault.app_entry\n"
            "import wa_vault.server\n"
            "import wa_vault.contextual_ai\n"
            "import wa_vault.face_sync as fs\n"
            "assert fs.np is None, 'expected fs.np to be None'\n"
            "print('NO_NUMPY_IMPORTS_OK')\n"
        )
        repo_root = str(Path(__file__).resolve().parent.parent)
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("NO_NUMPY_IMPORTS_OK", res.stdout)

    def test_no_numpy_helpers_and_rematch_parity(self) -> None:
        from unittest import mock
        import wa_vault.face_sync as fs

        rng = np.random.default_rng(123)

        def _basis(dim: int, idx: int) -> np.ndarray:
            v = np.zeros(dim, dtype=np.float32)
            v[idx] = 1.0
            return v

        def _near(base: np.ndarray, noise: float = 0.05) -> np.ndarray:
            v = base + rng.normal(0.0, noise, size=base.shape).astype(np.float32)
            return v / np.linalg.norm(v)

        b_a = _basis(512, 0)
        b_b = _basis(512, 1)
        b_c = _basis(512, 2)
        b_out = _basis(512, 3)

        people_records = [
            {
                "person_uuid": "uuid-a",
                "display_name": "Alice",
                "seeds": [
                    {"embedding": _near(b_a), "quality": 0.9, "source_kind": "asset_crop"},
                    {"embedding": _near(b_a), "quality": 0.85, "source_kind": "asset_crop"},
                    {"embedding": _near(b_a), "quality": 0.8, "source_kind": "asset_crop"},
                    {"embedding": b_out, "quality": 0.2, "source_kind": "face_crop"},
                ],
            },
            {
                "person_uuid": "uuid-b",
                "display_name": "Bob",
                "seeds": [
                    {"embedding": _near(b_b), "quality": 0.9, "source_kind": "asset_crop"},
                    {"embedding": _near(b_b), "quality": 0.85, "source_kind": "asset_crop"},
                ],
            },
            {
                "person_uuid": "uuid-c",
                "display_name": "Carol",
                "centroid": _near(b_c, 0.02),
                "sample_count": 1,
            },
        ]

        # Build 4 synthetic photos: single match (A), multi-face uniqueness conflict (2x A + 1x C),
        # ambiguous A/B tie (below margin), and unmatched noise face.
        tie_vec = (b_a + b_b) / math.sqrt(2.0)
        photo_faces = {
            "sha-1": [_near(b_a, 0.03)],
            "sha-2": [_near(b_a, 0.02), _near(b_a, 0.09), _near(b_c, 0.03)],
            "sha-3": [tie_vec],
            "sha-4": [_basis(512, 4)],
        }

        def _fetch_matches(vdir: Path) -> list[tuple[str, int, str, float, float]]:
            conn = connect_enrich(vdir, readonly=True)
            try:
                rows = conn.execute(
                    """
                    SELECT sha256, face_idx, person_uuid, score, margin
                    FROM media_face_matches
                    WHERE engine = ?
                    ORDER BY sha256, face_idx
                    """,
                    (DEFAULT_FACE_ENGINE,),
                ).fetchall()
                return [
                    (str(r["sha256"]), int(r["face_idx"]), str(r["person_uuid"]), float(r["score"]), float(r["margin"]))
                    for r in rows
                ]
            finally:
                conn.close()

        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td)
            init_enrich_db(vault_dir)
            conn = connect_enrich(vault_dir, readonly=False)
            try:
                now = _now_iso()
                for sha, vecs in photo_faces.items():
                    conn.execute(
                        "INSERT INTO media_face_scans (sha256, engine, face_count, elapsed_ms, created_at) VALUES (?, ?, ?, 1, ?)",
                        (sha, DEFAULT_FACE_ENGINE, len(vecs), now),
                    )
                    for idx, vec in enumerate(vecs):
                        conn.execute(
                            """
                            INSERT INTO media_faces
                                (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at)
                            VALUES (?, ?, ?, 0.1, 0.1, 0.2, 0.2, 0.9, ?, ?)
                            """,
                            (sha, DEFAULT_FACE_ENGINE, idx, encode_embedding_f16(vec), now),
                        )
                conn.commit()
            finally:
                conn.close()

            # Baseline with NumPy enabled.
            base_res = replace_photos_people_and_rematch(
                vault_dir, people_records, threshold=0.42, margin=0.05
            )
            base_matches = _fetch_matches(vault_dir)
            base_kept = filter_seed_outlier_indices([s["embedding"] for s in people_records[0]["seeds"]])
            base_centroid = compute_centroid([people_records[0]["seeds"][i]["embedding"] for i in base_kept])
            self.assertEqual(base_kept, [0, 1, 2])
            self.assertGreater(len(base_matches), 0)

            # Helper & rematch parity with fs.np = None via --score-f16 subprocess.
            with mock.patch.object(fs, "np", None), mock.patch.object(
                fs, "find_face_python", return_value=sys.executable
            ):
                no_np_kept = filter_seed_outlier_indices([s["embedding"].tolist() for s in people_records[0]["seeds"]])
                self.assertEqual(no_np_kept, base_kept)
                no_np_outliers = filter_seed_outliers([s["embedding"].tolist() for s in people_records[0]["seeds"]])
                self.assertEqual(len(no_np_outliers), len(base_kept))
                no_np_centroid = compute_centroid([people_records[0]["seeds"][i]["embedding"].tolist() for i in no_np_kept])
                self.assertLess(
                    max(abs(float(a) - float(b)) for a, b in zip(no_np_centroid, base_centroid)),
                    1e-5,
                )
                enc_np = encode_embedding_f16(b_a)
                self.assertEqual(encode_embedding_f16(b_a.tolist()), enc_np)
                dec_no_np = decode_embedding_f16(enc_np)
                self.assertEqual(len(dec_no_np), 512)
                self.assertAlmostEqual(dec_no_np[0], 1.0, places=5)

                # Convert inputs to plain Python lists to guarantee zero numpy dependency.
                list_people = [
                    {
                        "person_uuid": p["person_uuid"],
                        "display_name": p["display_name"],
                        **(
                            {
                                "seeds": [
                                    {
                                        "embedding": s["embedding"].tolist(),
                                        "quality": s["quality"],
                                        "source_kind": s["source_kind"],
                                    }
                                    for s in p["seeds"]
                                ]
                            }
                            if "seeds" in p
                            else {"centroid": p["centroid"].tolist(), "sample_count": p["sample_count"]}
                        ),
                    }
                    for p in people_records
                ]
                sub_res = replace_photos_people_and_rematch(
                    vault_dir, list_people, threshold=0.42, margin=0.05
                )
                self.assertEqual(sub_res["people_count"], base_res["people_count"])
                self.assertEqual(sub_res["seed_count"], base_res["seed_count"])
                self.assertEqual(sub_res["matched_faces"], base_res["matched_faces"])

                # Also exercise chunked streaming via --score-f16 (chunk_size=2).
                conn = connect_enrich(vault_dir, readonly=False)
                try:
                    rematch_faces(conn, threshold=0.42, margin=0.05, chunk_size=2)
                    conn.commit()
                finally:
                    conn.close()
                sub_matches = _fetch_matches(vault_dir)
                self.assertEqual(len(sub_matches), len(base_matches))
                for (s1, i1, u1, sc1, m1), (s2, i2, u2, sc2, m2) in zip(sub_matches, base_matches):
                    self.assertEqual((s1, i1, u1), (s2, i2, u2))
                    self.assertAlmostEqual(sc1, sc2, delta=1e-4)
                    self.assertAlmostEqual(m1, m2, delta=1e-4)

            # Pure-Python fallback parity (neither numpy nor find_face_python()).
            with mock.patch.object(fs, "np", None), mock.patch.object(
                fs, "find_face_python", return_value=None
            ):
                conn = connect_enrich(vault_dir, readonly=False)
                try:
                    py_res = rematch_faces(conn, threshold=0.42, margin=0.05, chunk_size=2)
                    conn.commit()
                finally:
                    conn.close()
                self.assertEqual(py_res["faces_evaluated"], base_res["faces_evaluated"])
                self.assertEqual(py_res["matched_faces"], base_res["matched_faces"])
                py_matches = _fetch_matches(vault_dir)
                self.assertEqual(len(py_matches), len(base_matches))
                for (s1, i1, u1, sc1, m1), (s2, i2, u2, sc2, m2) in zip(py_matches, base_matches):
                    self.assertEqual((s1, i1, u1), (s2, i2, u2))
                    self.assertAlmostEqual(sc1, sc2, delta=1e-4)
                    self.assertAlmostEqual(m1, m2, delta=1e-4)


if __name__ == "__main__":
    unittest.main()
