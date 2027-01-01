# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for video people enrichment (Steps 1-5: video_frames, schema migration, face_sync, VLM, contextual_ai)."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import numpy as np
from PIL import Image

from wa_vault.adapters import face_onnx_adapter, mlx_vlm_adapter, video_frames
from wa_vault.adapters.face_onnx_adapter import encode_emb_f16_b64
from wa_vault.contextual_ai import resolve_target_context
from wa_vault.enrich import (
    FACE_TOKEN_ENGINE,
    VIDEO_MIMES,
    connect_enrich,
    ensure_enrich_migrated,
    init_enrich_db,
    pending_blobs,
    run_enrich,
    select_vlm_faces_by_sha,
    upsert_enrichment,
)
from wa_vault.face_sync import (
    DEFAULT_FACE_ENGINE,
    FACE_SCAN_MIMES,
    FACE_SCAN_VIDEO_MIMES,
    encode_embedding_f16,
    get_face_stats,
    get_faces_for_shas,
    pending_face_scan_blobs,
    replace_photos_people_and_rematch,
    scan_vault_faces,
)
from wa_vault.layered import LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db


def _basis(idx: int) -> np.ndarray:
    vec = np.zeros(512, dtype=np.float32)
    vec[idx % 512] = 1.0
    return vec


def _insert_person(econn: sqlite3.Connection, uuid: str, name: str, dim: int) -> None:
    econn.execute(
        """
        INSERT INTO photos_people
            (person_uuid, display_name, full_name, person_uri, sample_count, centroid_f16, engine, synced_at)
        VALUES (?, ?, ?, '', 1, ?, ?, '2026-12-31T00:00:00Z')
        """,
        (uuid, name, name, encode_embedding_f16(_basis(dim)), DEFAULT_FACE_ENGINE),
    )


def _insert_video_face(
    econn: sqlite3.Connection,
    sha: str,
    face_idx: int,
    frame_idx: int | None,
    box: tuple[float, float, float, float],
    *,
    person_uuid: str | None = None,
    score: float = 0.85,
    dim: int = 0,
) -> None:
    x, y, w, h = box
    econn.execute(
        """
        INSERT INTO media_faces
            (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0.99, ?, '2026-12-31T00:00:00Z')
        """,
        (sha, DEFAULT_FACE_ENGINE, face_idx, frame_idx, x, y, w, h, encode_embedding_f16(_basis(dim))),
    )
    if person_uuid is not None:
        econn.execute(
            """
            INSERT INTO media_face_matches
                (sha256, engine, face_idx, person_uuid, score, margin, matched_at)
            VALUES (?, ?, ?, ?, ?, 0.25, '2026-12-31T00:00:00Z')
            """,
            (sha, DEFAULT_FACE_ENGINE, face_idx, person_uuid, score),
        )


class TestVideoFramesStep1(unittest.TestCase):
    def test_timestamps_and_env_override(self) -> None:
        self.assertEqual(video_frames.compute_keyframe_timestamps(None, 4), [])
        self.assertEqual(video_frames.compute_keyframe_timestamps(0.2, 4), [])
        self.assertEqual(len(video_frames.compute_keyframe_timestamps(10.0, 1)), 3)
        self.assertEqual(len(video_frames.compute_keyframe_timestamps(10.0, 9)), 5)
        ts4 = video_frames.compute_keyframe_timestamps(8.0, 4)
        self.assertEqual(ts4, [1.0, 3.0, 5.0, 7.0])

        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "my_ffmpeg"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            with patch.dict(os.environ, {"WA_VAULT_FFMPEG": str(fake_bin)}):
                self.assertEqual(video_frames.find_ffmpeg_binary("ffmpeg"), str(fake_bin))

    def test_missing_ffmpeg_and_fallback_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vid = tmp / "clip.mp4"
            vid.write_bytes(b"fake-mp4")
            with patch.object(video_frames, "find_ffmpeg_binary", return_value=None):
                with self.assertRaises(FileNotFoundError):
                    video_frames.extract_raw_video_keyframes(vid, tmp / "out")

            class _Proc:
                def __init__(self, rc: int = 0, stdout: str = "") -> None:
                    self.returncode = rc
                    self.stdout = stdout

            def fake_run(cmd, **_kwargs):
                if cmd[0] == "/usr/bin/ffprobe":
                    return _Proc(1, "")
                out_dir = Path(cmd[-1]).parent
                for i in range(3):
                    Image.new("RGB", (64, 64), (10 * i, 20, 30)).save(
                        out_dir / f"raw_{i:02d}.jpg", format="JPEG"
                    )
                return _Proc(0, "")

            def fake_find(name: str = "ffmpeg") -> str | None:
                return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

            with (
                patch.object(video_frames, "find_ffmpeg_binary", side_effect=fake_find),
                patch.object(video_frames.subprocess, "run", side_effect=fake_run),
            ):
                paths, dur = video_frames.extract_raw_video_keyframes(vid, tmp / "raw", num_frames=4)
                self.assertIsNone(dur)
                self.assertEqual(len(paths), 3)


class TestSchemaMigrationStep2(unittest.TestCase):
    def test_ensure_enrich_migrated_adds_frame_idx_preserving_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td)
            db_path = vdir / "enrich.sqlite"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE media_enrichments (
                        sha256 TEXT NOT NULL, task TEXT NOT NULL, engine TEXT NOT NULL,
                        lang TEXT, text TEXT NOT NULL, data_json TEXT,
                        elapsed_ms INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                        PRIMARY KEY (sha256, task, engine)
                    );
                    CREATE TABLE media_face_scans (
                        sha256 TEXT NOT NULL, engine TEXT NOT NULL,
                        face_count INTEGER NOT NULL DEFAULT 0, elapsed_ms INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL, PRIMARY KEY (sha256, engine)
                    );
                    CREATE TABLE media_faces (
                        sha256 TEXT NOT NULL, engine TEXT NOT NULL, face_idx INTEGER NOT NULL,
                        x REAL NOT NULL, y REAL NOT NULL, w REAL NOT NULL, h REAL NOT NULL,
                        det_score REAL NOT NULL, embedding_f16 BLOB NOT NULL, created_at TEXT NOT NULL,
                        PRIMARY KEY (sha256, engine, face_idx)
                    );
                    INSERT INTO media_face_scans VALUES ('a', 'arcface-r50-v1', 1, 5, '2026-01-01T00:00:00Z');
                    INSERT INTO media_faces VALUES ('a', 'arcface-r50-v1', 0, 0.1, 0.2, 0.3, 0.4, 0.99, X'00', '2026-01-01T00:00:00Z');
                    """
                )
                conn.commit()
            finally:
                conn.close()

            self.assertTrue(ensure_enrich_migrated(vdir))
            self.assertFalse(ensure_enrich_migrated(vdir))

            ro = connect_enrich(vdir, readonly=True)
            try:
                cols = {str(r[1]) for r in ro.execute("PRAGMA table_info(media_faces)").fetchall()}
                self.assertIn("frame_idx", cols)
                row = ro.execute("SELECT sha256, face_idx, frame_idx FROM media_faces").fetchone()
                self.assertEqual(row["sha256"], "a")
                self.assertEqual(row["face_idx"], 0)
                self.assertIsNone(row["frame_idx"])
            finally:
                ro.close()


class TestVideoFaceScanStep3(unittest.TestCase):
    def test_scan_video_adapter_ops(self) -> None:
        class _FakeDetector:
            def detect_rgb(self, _rgb_img, *, min_det_score=0.5, min_face_px=28):
                return [(np.array([10.0, 20.0, 50.0, 60.0]), 0.95, np.zeros((5, 2), dtype=np.float32))]

        class _FakeEmbedder:
            def embed_aligned_b64(self, _aligned):
                return encode_emb_f16_b64(_basis(0))

        with patch.object(face_onnx_adapter, "find_ffmpeg_binary", return_value=None):
            res = face_onnx_adapter._handle_request(
                {"op": "scan_video", "id": "vid1", "path": "/tmp/x.mp4"},
                _FakeDetector(),
                _FakeEmbedder(),
            )
            self.assertEqual(res["error"], "ffmpeg not found")

        with (
            patch.object(face_onnx_adapter, "find_ffmpeg_binary", return_value="/usr/bin/ffmpeg"),
            patch.object(face_onnx_adapter, "extract_raw_video_keyframes", return_value=([], None)),
        ):
            res = face_onnx_adapter._handle_request(
                {"op": "scan_video", "id": "vid1", "path": "/tmp/x.mp4"},
                _FakeDetector(),
                _FakeEmbedder(),
            )
            self.assertEqual(res["faces"], [])
            self.assertTrue(res["skipped_unreadable"])

        with tempfile.TemporaryDirectory() as td:
            f0 = Path(td) / "raw_00.jpg"
            f1 = Path(td) / "raw_01.jpg"
            Image.new("RGB", (100, 100), (10, 10, 10)).save(f0, format="JPEG")
            Image.new("RGB", (100, 100), (20, 20, 20)).save(f1, format="JPEG")
            with (
                patch.object(face_onnx_adapter, "find_ffmpeg_binary", return_value="/usr/bin/ffmpeg"),
                patch.object(
                    face_onnx_adapter,
                    "extract_raw_video_keyframes",
                    return_value=([str(f0), str(f1)], 4.0),
                ),
                patch.object(face_onnx_adapter, "align_face_112", side_effect=lambda im, _k: im.resize((112, 112))),
            ):
                res = face_onnx_adapter._handle_request(
                    {"op": "scan_video", "id": "vid1", "path": "/tmp/x.mp4", "num_frames": 2},
                    _FakeDetector(),
                    _FakeEmbedder(),
                )
                self.assertEqual(res["frame_count"], 2)
                self.assertEqual([f["frame_idx"] for f in res["faces"]], [0, 1])

    def test_face_sync_video_pending_scan_and_stats(self) -> None:
        self.assertIn("video/mp4", FACE_SCAN_VIDEO_MIMES)
        self.assertIn("video/quicktime", FACE_SCAN_MIMES)
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td) / "vault"
            init_vault_db(vdir)
            sha_vid = "v" * 64
            rel_vid = f"{sha_vid[:2]}/{sha_vid}.mp4"
            p = vdir / "media" / rel_vid
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"fake-video")

            conn = connect_vault(vdir)
            try:
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', 10, ?)",
                    (sha_vid, rel_vid),
                )
                conn.execute(
                    """
                    INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                    VALUES ('1@s.whatsapp.net', 'S1', 1737000100.0, 0, 2, ?, 'video/mp4', ?)
                    """,
                    (sha_vid, rel_vid),
                )
                conn.commit()
            finally:
                conn.close()

            pending = pending_face_scan_blobs(vdir)
            self.assertEqual([it["sha256"] for it in pending], [sha_vid])
            stats_before = get_face_stats(vdir, model_dir=Path(td) / "nomodels")
            self.assertEqual(stats_before["pending_photos"], 1)

            replace_photos_people_and_rematch(
                vdir,
                [{"person_uuid": "u1", "display_name": "Alice", "seeds": [{"embedding": _basis(0)}]}],
            )
            emb_b64 = encode_emb_f16_b64(_basis(0))

            seen_reqs: list[dict[str, Any]] = []

            def fake_adapter(_cmd, reqs, extra_env=None, on_result=None):
                seen_reqs.extend(reqs)
                obj = {
                    "id": sha_vid,
                    "faces": [
                        {"frame_idx": 0, "x": 0.1, "y": 0.1, "w": 0.2, "h": 0.2, "det_score": 0.96, "emb_f16_b64": emb_b64},
                        {"frame_idx": 2, "x": 0.3, "y": 0.1, "w": 0.2, "h": 0.2, "det_score": 0.94, "emb_f16_b64": emb_b64},
                    ],
                    "elapsed_ms": 25,
                }
                if on_result:
                    on_result(obj)
                return [obj], []

            summary = scan_vault_faces(vdir, adapter_runner=fake_adapter)
            self.assertEqual(seen_reqs[0]["op"], "scan_video")
            self.assertEqual(summary["scanned"], 1)
            self.assertEqual(summary["faces_detected"], 2)
            self.assertEqual(summary["matched_faces"], 2)

            faces = get_faces_for_shas(vdir, [sha_vid])[sha_vid]
            self.assertEqual([f["frame_idx"] for f in faces], [0, 2])
            self.assertEqual(get_face_stats(vdir, model_dir=Path(td) / "nomodels")["pending_photos"], 0)


class TestVideoPeopleVlmAndContextualSteps4And5(unittest.TestCase):
    def test_video_mimes_and_select_vlm_faces_multiframe(self) -> None:
        self.assertIn("video/quicktime", VIDEO_MIMES)
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td) / "vault"
            init_enrich_db(vdir)
            econn = connect_enrich(vdir)
            try:
                for i in range(7):
                    _insert_person(econn, f"u{i}", f"Person{i}", dim=i)

                # Solo video with small face across 2 frames -> kept with total_faces=1
                sha_solo = "1" * 64
                _insert_video_face(econn, sha_solo, 0, 0, (0.4, 0.4, 0.02, 0.02), person_uuid="u0", score=0.70, dim=0)
                _insert_video_face(econn, sha_solo, 1, 2, (0.45, 0.4, 0.025, 0.025), person_uuid="u0", score=0.90, dim=0)

                # Multi-person video: u1 in frame 1 & 2 (deduped in frame 1), u2 in frame 0, plus unmatched in frame 1
                sha_multi = "2" * 64
                _insert_video_face(econn, sha_multi, 0, 1, (0.6, 0.2, 0.12, 0.12), person_uuid="u1", score=0.75, dim=1)
                _insert_video_face(econn, sha_multi, 1, 1, (0.62, 0.2, 0.12, 0.12), person_uuid="u1", score=0.92, dim=1)
                _insert_video_face(econn, sha_multi, 2, 1, (0.1, 0.2, 0.12, 0.12), person_uuid=None, score=0.90, dim=99)
                _insert_video_face(econn, sha_multi, 3, 2, (0.55, 0.2, 0.14, 0.14), person_uuid="u1", score=0.88, dim=1)
                _insert_video_face(econn, sha_multi, 4, 0, (0.2, 0.2, 0.15, 0.15), person_uuid="u2", score=0.85, dim=2)
                econn.commit()

                sel = select_vlm_faces_by_sha(econn, [sha_solo, sha_multi])
                self.assertEqual(sel[sha_solo]["total_faces"], 1)
                self.assertEqual(sel[sha_solo]["face_indices"], [1])
                self.assertEqual([b["frame_idx"] for b in sel[sha_solo]["faces"][0]["frame_boxes"]], [0, 2])

                multi = sel[sha_multi]
                self.assertEqual(multi["total_faces"], 3)
                # u2 has min_frame_idx=0 so P1, u1 has min_frame_idx=1 so P2
                self.assertEqual([f["tag"] for f in multi["faces"]], ["P1", "P2"])
                self.assertEqual([f["face_idx"] for f in multi["faces"]], [4, 1])
                self.assertEqual(
                    [b["frame_idx"] for b in multi["faces"][1]["frame_boxes"]],
                    [1, 2],
                )
                dumped = json.dumps(sel)
                self.assertNotIn("display_name", dumped)
                self.assertNotIn("person_uuid", dumped)
            finally:
                econn.close()

    def test_video_prompts_and_frame_targeted_som_drawing(self) -> None:
        import inspect

        self.assertEqual(mlx_vlm_adapter.DEFAULT_VIDEO_MAX_SIDE, 512)
        sig = inspect.signature(mlx_vlm_adapter.extract_video_keyframes)
        self.assertEqual(sig.parameters["max_side"].default, 512)
        self.assertEqual(mlx_vlm_adapter.build_video_prompts(None), mlx_vlm_adapter.VIDEO_PROMPTS)
        solo_p = mlx_vlm_adapter.build_video_prompts(
            [{"tag": "P1", "face_idx": 0, "x": 0.4, "y": 0.3, "w": 0.2, "h": 0.2}],
            total_faces=1,
        )
        self.assertIn("[P1]", solo_p["describe"])
        self.assertIn("Always refer to them as [P1]", solo_p["describe"])
        self.assertIn("never invent real names", solo_p["action"])

        multi_p = mlx_vlm_adapter.build_video_prompts(
            [
                {"tag": "P1", "face_idx": 0, "x": 0.1, "y": 0.2, "w": 0.2, "h": 0.2},
                {"tag": "P2", "face_idx": 1, "x": 0.6, "y": 0.2, "w": 0.2, "h": 0.2},
            ],
            total_faces=2,
        )
        self.assertIn("Labeled people in this video: [P1] (left), [P2] (right)", multi_p["describe"])
        self.assertIn("using only [P1], [P2]", multi_p["describe"])
        self.assertIn("using only [P1], [P2]", multi_p["action"])
        self.assertIn("Do not mention boxes, borders, colors, or labels.", multi_p["describe"])
        self.assertIn("[P2]", multi_p["action"])

        # Verify CLI exposes --video-max-side defaulting to 512.
        adapter_src = Path(mlx_vlm_adapter.__file__).read_text(encoding="utf-8")
        self.assertIn('parser.add_argument("--video-max-side", type=int, default=DEFAULT_VIDEO_MAX_SIDE)', adapter_src)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            raw_dir = tmp / "raw"
            raw_dir.mkdir()
            f0 = raw_dir / "raw_00.jpg"
            f1 = raw_dir / "raw_01.jpg"
            Image.new("RGB", (200, 200), (80, 80, 80)).save(f0, format="JPEG")
            Image.new("RGB", (200, 200), (80, 80, 80)).save(f1, format="JPEG")

            faces = [
                {
                    "tag": "P1",
                    "face_idx": 0,
                    "x": 0.1,
                    "y": 0.1,
                    "w": 0.3,
                    "h": 0.3,
                    "frame_boxes": [{"frame_idx": 0, "x": 0.1, "y": 0.1, "w": 0.3, "h": 0.3}],
                },
                {
                    "tag": "P2",
                    "face_idx": 1,
                    "x": 0.5,
                    "y": 0.1,
                    "w": 0.3,
                    "h": 0.3,
                    "frame_boxes": [],
                },
            ]
            with patch.object(
                mlx_vlm_adapter,
                "extract_raw_video_keyframes",
                return_value=([str(f0), str(f1)], 2.0),
            ):
                prep, dur = mlx_vlm_adapter.extract_video_keyframes(
                    tmp / "clip.mp4",
                    tmp / "out",
                    num_frames=3,
                    max_side=1024,
                    faces=faces,
                    total_faces=2,
                )
            self.assertEqual(dur, 2.0)
            self.assertEqual(len(prep), 2)
            # Frame 0 has P1 drawn; Frame 1 has no boxes drawn (remains uniform ~80,80,80).
            with Image.open(prep[0]) as im0, Image.open(prep[1]) as im1:
                arr0 = np.asarray(im0)
                arr1 = np.asarray(im1)
                self.assertGreater(int(arr0.max() - arr0.min()), 40)
                self.assertLess(int(arr1.max() - arr1.min()), 15)

    def test_video_pending_run_enrich_layered_and_contextual_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            sha_vid = "a" * 64
            rel_vid = f"{sha_vid[:2]}/{sha_vid}.mp4"
            vid_path = vdir / "media" / rel_vid
            vid_path.parent.mkdir(parents=True, exist_ok=True)
            vid_path.write_bytes(b"fake-video-bytes")

            conn = connect_vault(vdir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES ('c1@s.whatsapp.net', 'Family', 'dm', 1737000100.0)"
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', 16, ?)",
                    (sha_vid, rel_vid),
                )
                conn.execute(
                    """
                    INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path, caption)
                    VALUES ('c1@s.whatsapp.net', 'STZ-VID', 1737000100.0, 0, 2, ?, 'video/mp4', ?, 'Park clip')
                    """,
                    (sha_vid, rel_vid),
                )
                conn.commit()
            finally:
                conn.close()

            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-alice", "Alice", dim=0)
                econn.execute(
                    "INSERT INTO media_face_scans VALUES (?, ?, 4, 15, '2026-12-31T00:00:00Z')",
                    (sha_vid, DEFAULT_FACE_ENGINE),
                )
                for fi in range(4):
                    _insert_video_face(
                        econn,
                        sha_vid,
                        fi,
                        fi,
                        (0.3, 0.2, 0.2, 0.2),
                        person_uuid="u-alice",
                        score=0.90 + fi * 0.01,
                        dim=0,
                    )
                # Pre-existing VLM rows without face_indices -> pending_blobs should re-queue video!
                for t in ("describe", "action"):
                    upsert_enrichment(
                        econn,
                        {
                            "sha256": sha_vid,
                            "task": t,
                            "engine": "qwen2.5-vl-3b-1024",
                            "text": "Old description",
                            "data_json": {"frames": 4},
                        },
                    )
                econn.commit()
            finally:
                econn.close()

            todo = pending_blobs(
                vdir,
                tasks=("describe", "action"),
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=("image/", "video/"),
            )
            self.assertEqual(len(todo), 1)
            self.assertEqual(todo[0]["sha256"], sha_vid)

            seen_reqs: list[dict[str, Any]] = []

            def fake_vlm_adapter(_cmd, reqs, extra_env=None, on_result=None):
                seen_reqs.extend(reqs)
                out = []
                for req in reqs:
                    for t in req["tasks"]:
                        obj = {
                            "sha256": req["sha256"],
                            "task": t,
                            "engine": "qwen2.5-vl-3b-1024",
                            "lang": "en",
                            "text": "[P1] walks in the park.",
                            "data_json": {"frames": 4},
                            "elapsed_ms": 50,
                        }
                        out.append(obj)
                        if on_result:
                            on_result(obj)
                return out, []

            with patch(
                "wa_vault.enrich.resolve_adapter_command",
                return_value=(["fake-vlm"], {}, ("image/", "video/")),
            ):
                res = run_enrich(
                    vdir,
                    engines=["qwen2.5-vl-3b-1024"],
                    adapter_runner=fake_vlm_adapter,
                )
            self.assertEqual(res["total_written"], 2)
            self.assertEqual(seen_reqs[0]["faces"][0]["tag"], "P1")

            ro = connect_enrich(vdir, readonly=True)
            try:
                row = ro.execute(
                    "SELECT text, data_json FROM media_enrichments WHERE sha256 = ? AND task = 'describe'",
                    (sha_vid,),
                ).fetchone()
                self.assertEqual(row["text"], "[[face:3]] walks in the park.")
                djson = json.loads(row["data_json"])
                self.assertEqual(djson["face_engine"], FACE_TOKEN_ENGINE)
                self.assertEqual(djson["face_indices"], [3])
            finally:
                ro.close()

            # Step 5: LayeredVaultReader.get_people_media includes msg_type; contextual_ai deduplicates people & faces.
            with LayeredVaultReader(vdir) as reader:
                pm = reader.get_people_media(["u-alice"])
                self.assertIsNotNone(pm)
                assert pm is not None
                self.assertEqual(pm["items"][0]["msg_type"], 2)

                ctx = resolve_target_context(reader, vdir, target_type="media", target_key=sha_vid)
                self.assertEqual(ctx["structured_item"]["people"], ["Alice"])
                self.assertEqual(len(ctx["structured_item"]["faces"]), 1)
                self.assertEqual(ctx["structured_item"]["faces"][0]["face_idx"], 3)
                people_lines = [ln for ln in ctx["context_text"].splitlines() if "PEOPLE:" in ln]
                self.assertTrue(people_lines)
                for ln in people_lines:
                    people_tail = ln.split("PEOPLE:", 1)[1].split(" | ", 1)[0].strip()
                    self.assertEqual(people_tail, "Alice")


class TestPeopleMediaTypeFilter(unittest.TestCase):
    def test_counts_layered_filter_http_and_ui_contract(self) -> None:
        import threading
        import urllib.error
        import urllib.request
        from wa_vault.face_sync import (
            get_synced_people_by_uuids,
            get_synced_person,
            list_synced_people,
        )
        from wa_vault.server import create_server
        from wa_vault.settings import AppSettings

        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td) / "vault"
            odir = vdir / "live_desktop"
            init_vault_db(vdir)
            init_vault_db(odir)
            init_enrich_db(vdir)

            sha_img = "1" * 64
            sha_vid = "2" * 64
            sha_gif = "3" * 64
            sha_live_vid = "4" * 64

            # Main archive: 1 photo + 1 mp4 video + 1 GIF (msg_type=11)
            conn = connect_vault(vdir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES ('c1@s.whatsapp.net', 'Family', 'dm', 1737000300.0)"
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 10, '11/1.jpg')",
                    (sha_img,),
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', 20, '22/2.mp4')",
                    (sha_vid,),
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', 30, '33/3.mp4')",
                    (sha_gif,),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) "
                    "VALUES ('c1@s.whatsapp.net', 'S-IMG', 1737000100.0, 0, 1, ?, 'image/jpeg', '11/1.jpg')",
                    (sha_img,),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) "
                    "VALUES ('c1@s.whatsapp.net', 'S-VID', 1737000200.0, 0, 2, ?, 'video/mp4', '22/2.mp4')",
                    (sha_vid,),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) "
                    "VALUES ('c1@s.whatsapp.net', 'S-GIF', 1737000300.0, 0, 11, ?, 'video/mp4', '33/3.mp4')",
                    (sha_gif,),
                )
                conn.commit()
            finally:
                conn.close()

            # Live overlay: 1 video
            lconn = connect_vault(odir)
            try:
                lconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES ('c1@s.whatsapp.net', 'Family', 'dm', 1737000400.0)"
                )
                lconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', 40, '44/4.mp4')",
                    (sha_live_vid,),
                )
                lconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) "
                    "VALUES ('c1@s.whatsapp.net', 'S-LVID', 1737000400.0, 0, 2, ?, 'video/mp4', '44/4.mp4')",
                    (sha_live_vid,),
                )
                lconn.commit()
            finally:
                lconn.close()

            # Enrich DB: Alice matches photo + mp4 + GIF + live video; Bob matches only photo.
            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-alice", "Alice", dim=0)
                _insert_person(econn, "u-bob", "Bob", dim=1)
                for sha, fidx in ((sha_img, None), (sha_vid, 0), (sha_gif, 0), (sha_live_vid, 1)):
                    econn.execute(
                        "INSERT INTO media_face_scans VALUES (?, ?, 1, 10, '2026-12-31T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE),
                    )
                    _insert_video_face(
                        econn, sha, 0, fidx, (0.2, 0.2, 0.2, 0.2), person_uuid="u-alice", score=0.9, dim=0
                    )
                _insert_video_face(
                    econn, sha_img, 1, None, (0.6, 0.2, 0.2, 0.2), person_uuid="u-bob", score=0.88, dim=1
                )
                econn.commit()
            finally:
                econn.close()

            # 1. Per-person photo & video counts
            ppl = list_synced_people(vdir)
            alice = ppl[0]
            bob = ppl[1]
            self.assertEqual(alice["person_uuid"], "u-alice")
            self.assertEqual(alice["matched_photo_count"], 4)
            self.assertEqual(alice["matched_image_count"], 1)
            self.assertEqual(alice["matched_video_count"], 3)
            self.assertEqual(bob["person_uuid"], "u-bob")
            self.assertEqual(bob["matched_photo_count"], 1)
            self.assertEqual(bob["matched_image_count"], 1)
            self.assertEqual(bob["matched_video_count"], 0)
            self.assertEqual(get_synced_person(vdir, "u-alice")["matched_video_count"], 3)
            self.assertEqual(
                [p["matched_video_count"] for p in get_synced_people_by_uuids(vdir, ["u-bob", "u-alice"])],
                [0, 3],
            )

            # 2. LayeredVaultReader SQL media_type filtering + pagination
            with LayeredVaultReader(vdir, odir) as reader:
                p_all = reader.get_person_media("u-alice", media_type="all")
                p_photo = reader.get_person_media("u-alice", media_type="photo")
                p_video = reader.get_person_media("u-alice", media_type="video", offset=0, limit=2)
                p_video_p2 = reader.get_person_media("u-alice", media_type="video", offset=2, limit=2)
                self.assertEqual(p_all["total"], 4)
                self.assertEqual(p_photo["total"], 1)
                self.assertEqual([it["sha256"] for it in p_photo["items"]], [sha_img])
                self.assertEqual(p_video["total"], 3)
                self.assertEqual(
                    [it["sha256"] for it in p_video["items"]] + [it["sha256"] for it in p_video_p2["items"]],
                    [sha_live_vid, sha_gif, sha_vid],
                )
                self.assertEqual(reader.get_people_media(["u-alice", "u-bob"], match_mode="all", media_type="video")["total"], 0)
                self.assertEqual(reader.get_people_media(["u-alice", "u-bob"], match_mode="any", media_type="video")["total"], 3)
                with self.assertRaises(ValueError):
                    reader.get_person_media("u-alice", media_type="audio")

            # 3. HTTP endpoints
            srv = create_server(
                vault_dir=vdir,
                host="127.0.0.1",
                port=0,
                registry_path=Path(td) / "locations.json",
                settings=AppSettings(Path(td) / "settings.json"),
                overlay_dir=odir,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def _get(path: str):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                st, data = _get("/api/people")
                self.assertEqual(st, 200)
                self.assertEqual(data["people"][0]["matched_video_count"], 3)
                self.assertEqual(data["people"][0]["matched_image_count"], 1)

                st, data = _get("/api/people/u-alice/media?media_type=video")
                self.assertEqual(st, 200)
                self.assertEqual(data["total"], 3)
                self.assertEqual(data["media_type"], "video")

                st, data = _get("/api/people/media?person_uuid=u-alice&person_uuid=u-bob&match=any&media_type=photo")
                self.assertEqual(st, 200)
                self.assertEqual(data["total"], 1)
                self.assertEqual(data["media_type"], "photo")

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/people/u-alice/media?media_type=invalid", timeout=5)
                self.assertEqual(ctx.exception.code, 400)
            finally:
                srv.shutdown()
                srv.server_close()

            # 4. Frontend DOM & JS contract
            root = Path(__file__).resolve().parent.parent
            html = (root / "wa_vault/web/index.html").read_text(encoding="utf-8")
            js = (root / "wa_vault/web/app.js").read_text(encoding="utf-8")
            for token in ('id="people-media-all"', 'id="people-media-photo"', 'id="people-media-video"'):
                self.assertIn(token, html)
            for token in ("peopleMediaType", "personCountForMediaType", "people-video-badge", 'params.set("media_type"'):
                self.assertIn(token, js)


if __name__ == "__main__":
    unittest.main()
