# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Synthetic tests for Part B Slice 1 enrichment store, FTS5 search, and layered reader."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from wa_vault.adapters import mlx_vlm_adapter
from wa_vault.enrich import (
    DEFAULT_THREAD_MAX_CHARS,
    DEFAULT_THREAD_MAX_TOKENS,
    _estimate_prompt_tokens,
    connect_enrich,
    enrich_db_path,
    enrich_status,
    group_enrichments_by_sha,
    init_enrich_db,
    pending_blobs,
    pending_thread_windows,
    run_enrich,
    run_thread_enrich,
    should_run_vlm_on_blob,
    upsert_enrichment,
    upsert_thread_enrichment,
    window_key_for_ts,
)
from wa_vault.layered import LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import _fts_escape_query, create_server, visible_message_sql


def _make_synthetic_vault(tmp: Path) -> tuple[Path, str, str]:
    vault_dir = tmp / "vault"
    init_vault_db(vault_dir)
    img_sha = "a" * 64
    aud_sha = "b" * 64
    img_rel = f"aa/{img_sha}.jpg"
    aud_rel = f"bb/{aud_sha}.opus"
    (vault_dir / "media" / "aa").mkdir(parents=True, exist_ok=True)
    (vault_dir / "media" / "bb").mkdir(parents=True, exist_ok=True)
    (vault_dir / "media" / img_rel).write_bytes(b"\xff\xd8\xfffake-jpeg")
    (vault_dir / "media" / aud_rel).write_bytes(b"OggSfake-opus")

    conn = connect_vault(vault_dir)
    try:
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            ("12345@s.whatsapp.net", "Alice Test", "dm", 1700000200.0),
        )
        conn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (img_sha, ".jpg", "image/jpeg", 100, img_rel),
        )
        conn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (aud_sha, ".opus", "audio/ogg", 200, aud_rel),
        )
        conn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 1, ?, 'image/jpeg', ?)
            """,
            ("12345@s.whatsapp.net", "STZ-IMG-1", 1700000100.0, img_sha, img_rel),
        )
        # Forwarded duplicate in a second chat referencing the same audio sha256.
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            ("67890@g.us", "Project Group", "group", 1700000300.0),
        )
        conn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 3, ?, 'audio/ogg', ?)
            """,
            ("12345@s.whatsapp.net", "STZ-AUD-1", 1700000200.0, aud_sha, aud_rel),
        )
        conn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 3, ?, 'audio/ogg', ?)
            """,
            ("67890@g.us", "STZ-AUD-2", 1700000300.0, aud_sha, aud_rel),
        )
        conn.commit()
    finally:
        conn.close()
    return vault_dir, img_sha, aud_sha


class TestEnrichSlice1(unittest.TestCase):
    def test_init_permissions_and_multi_engine_coexistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir, img_sha, aud_sha = _make_synthetic_vault(Path(td))
            db_path = init_enrich_db(vault_dir)
            self.assertEqual(db_path, enrich_db_path(vault_dir))
            mode = os.stat(db_path).st_mode & 0o777
            self.assertEqual(mode, 0o600)

            conn = connect_enrich(vault_dir)
            try:
                self.assertTrue(
                    upsert_enrichment(
                        conn,
                        {
                            "sha256": img_sha,
                            "task": "ocr",
                            "engine": "apple-vision-26",
                            "lang": "en",
                            "text": "Invoice INV-4242 Total $99.50",
                            "data_json": {"tables_count": 1},
                            "elapsed_ms": 150,
                        },
                    )
                )
                self.assertTrue(
                    upsert_enrichment(
                        conn,
                        {
                            "sha256": aud_sha,
                            "task": "transcript",
                            "engine": "apple-dictation:zh_HK",
                            "lang": "zh_HK",
                            "text": "明日開會講項目進度",
                            "elapsed_ms": 400,
                        },
                    )
                )
                self.assertTrue(
                    upsert_enrichment(
                        conn,
                        {
                            "sha256": aud_sha,
                            "task": "transcript",
                            "engine": "whisper-v3-turbo:auto",
                            "lang": "zh",
                            "text": "明天開會講 Archicad Collaborate 報價",
                            "elapsed_ms": 650,
                        },
                    )
                )
                # Error rows must not create poison entries.
                self.assertFalse(
                    upsert_enrichment(
                        conn,
                        {
                            "sha256": aud_sha,
                            "task": "transcript",
                            "engine": "broken-engine",
                            "error": "boom",
                        },
                    )
                )
                conn.commit()
            finally:
                conn.close()

            # Pending is derived structurally by LEFT JOIN.
            p_img = pending_blobs(
                vault_dir,
                tasks=("ocr", "labels"),
                engine="apple-vision-26",
                mime_prefixes=("image/",),
            )
            self.assertEqual(len(p_img), 1)
            self.assertEqual(p_img[0]["tasks"], ["labels"])

            # Forwarded audio dedupes to 1 pending blob for a new engine.
            p_aud_new = pending_blobs(
                vault_dir,
                tasks=("transcript",),
                engine="apple-speech:zh_HK",
                mime_prefixes=("audio/",),
            )
            self.assertEqual(len(p_aud_new), 1)
            self.assertEqual(p_aud_new[0]["sha256"], aud_sha)

            # Preferred engine ordering resolved at read time.
            with LayeredVaultReader(vault_dir) as reader:
                grouped = reader.get_enrichments_for_shas(
                    [aud_sha],
                    preferred={"transcript": ["whisper-v3-turbo:auto", "apple-dictation:zh_HK"]},
                )
                self.assertEqual(
                    [e["engine"] for e in grouped[aud_sha]["transcript"]],
                    ["whisper-v3-turbo:auto", "apple-dictation:zh_HK"],
                )

                # FTS5 search finds OCR text and both transcript engines.
                hits_ocr = reader.search(_fts_escape_query("INV-4242"), 10, visible_message_sql)
                self.assertEqual(len(hits_ocr), 1)
                self.assertEqual(hits_ocr[0]["stanza_id"], "STZ-IMG-1")
                self.assertEqual(hits_ocr[0]["match_source"], "ocr")

                hits_wh = reader.search(_fts_escape_query("Archicad"), 10, visible_message_sql)
                self.assertEqual(len(hits_wh), 2)
                self.assertTrue(all(h["match_source"] == "transcript" for h in hits_wh))

                # Trigram FTS5 finds unspaced CJK substrings in transcripts.
                hits_cjk = reader.search(_fts_escape_query("項目進度"), 10, visible_message_sql)
                self.assertEqual(len(hits_cjk), 2)
                self.assertTrue(all(h["match_source"] == "transcript" for h in hits_cjk))

            st = enrich_status(vault_dir)
            self.assertTrue(st["enrich_db_exists"])
            self.assertEqual(st["total_image_blobs"], 1)
            self.assertEqual(st["total_audio_blobs"], 1)
            self.assertEqual(len(st["enrichments"]), 3)

    def test_run_enrich_with_mock_adapter_and_overlay_blob(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir, img_sha, aud_sha = _make_synthetic_vault(Path(td))
            # Add a live_desktop overlay blob to ensure one enrich.sqlite covers both layers.
            overlay_dir = vault_dir / "live_desktop"
            init_vault_db(overlay_dir)
            live_sha = "c" * 64
            live_rel = f"cc/{live_sha}.jpg"
            (overlay_dir / "media" / "cc").mkdir(parents=True, exist_ok=True)
            (overlay_dir / "media" / live_rel).write_bytes(b"\xff\xd8\xfflive-jpeg")
            oconn = connect_vault(overlay_dir)
            try:
                oconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                    ("99999@s.whatsapp.net", "Live Contact", "dm", 1700000900.0),
                )
                oconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                    (live_sha, ".jpg", "image/jpeg", 120, live_rel),
                )
                oconn.execute(
                    """
                    INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                    VALUES (?, ?, ?, 0, 1, ?, 'image/jpeg', ?)
                    """,
                    ("99999@s.whatsapp.net", "STZ-LIVE-1", 1700000900.0, live_sha, live_rel),
                )
                oconn.commit()
            finally:
                oconn.close()

            def fake_runner(_cmd, reqs, extra_env=None, on_result=None):
                out = []
                for req in reqs:
                    for t in req["tasks"]:
                        obj = {
                            "sha256": req["sha256"],
                            "task": t,
                            "engine": "apple-vision-26",
                            "lang": "en",
                            "text": f"synthetic-{t}-{req['sha256'][:4]}",
                            "elapsed_ms": 10,
                        }
                        out.append(obj)
                        if on_result:
                            on_result(obj)
                return out, []

            from unittest.mock import patch

            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["fake"], {}, ("image/",))):
                res = run_enrich(
                    vault_dir,
                    engines=["apple-vision-26"],
                    tasks=["ocr", "labels"],
                    adapter_runner=fake_runner,
                )
            self.assertEqual(res["total_written"], 4)
            self.assertEqual(res["total_errors"], 0)

            # Second run should find zero pending blobs (resumable / idempotent).
            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["fake"], {}, ("image/",))):
                res2 = run_enrich(
                    vault_dir,
                    engines=["apple-vision-26"],
                    tasks=["ocr", "labels"],
                    adapter_runner=fake_runner,
                )
            self.assertEqual(res2["total_written"], 0)

            # Live overlay hit is searchable via LayeredVaultReader.
            with LayeredVaultReader(vault_dir) as reader:
                hits = reader.search(_fts_escape_query("cccc"), 10, visible_message_sql)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["stanza_id"], "STZ-LIVE-1")
                self.assertEqual(hits[0]["chat_jid"], "99999@s.whatsapp.net")

            # Verify no duplicate enrich DB inside live_desktop.
            self.assertFalse((overlay_dir / "enrich.sqlite").exists())
            self.assertTrue((vault_dir / "enrich.sqlite").is_file())


class TestEnrichSlice2(unittest.TestCase):
    def test_vlm_adapter_offline_env_and_prepare_image_exif(self) -> None:
        self.assertEqual(os.environ.get("HF_HUB_OFFLINE"), "1")
        self.assertEqual(os.environ.get("TRANSFORMERS_OFFLINE"), "1")
        self.assertEqual(os.environ.get("KMP_DUPLICATE_LIB_OK"), "TRUE")

        from PIL import Image

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "rotated.png"
            # Landscape 2000x1000 RGBA with EXIF Orientation=6 (rotate 90 CW -> 1000x2000 portrait).
            img = Image.new("RGBA", (2000, 1000), (20, 120, 220, 255))
            exif = img.getexif()
            exif[274] = 6  # Orientation tag
            img.save(src, format="PNG", exif=exif)

            prep_dir = tmp / "prep"
            out_path, orig_size, new_size = mlx_vlm_adapter.prepare_image_path(src, prep_dir, max_side=1024)
            self.assertTrue(Path(out_path).is_file())
            self.assertEqual(orig_size, [1000, 2000])
            self.assertEqual(new_size, [512, 1024])
            self.assertLessEqual(max(new_size), 1024)
            with Image.open(out_path) as out_img:
                self.assertEqual(out_img.mode, "RGB")
                self.assertEqual(out_img.size, (512, 1024))

    def test_extract_video_keyframes_missing_ffmpeg_and_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vid = tmp / "clip.mp4"
            vid.write_bytes(b"fake-mp4")

            with patch.object(shutil, "which", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "ffmpeg not found"):
                    mlx_vlm_adapter.extract_video_keyframes(vid, tmp / "out")

            from PIL import Image

            def fake_which(name: str) -> str | None:
                if name == "ffmpeg":
                    return "/usr/bin/ffmpeg"
                if name == "ffprobe":
                    return "/usr/bin/ffprobe"
                return None

            seek_times: list[str] = []

            class _Proc:
                def __init__(self, rc: int = 0, stdout: str = "") -> None:
                    self.returncode = rc
                    self.stdout = stdout
                    self.stderr = ""

            def fake_run(cmd, **_kwargs):
                if cmd[0] == "/usr/bin/ffprobe":
                    return _Proc(0, "12.0\n")
                if "-ss" in cmd:
                    ss_idx = cmd.index("-ss")
                    seek_times.append(cmd[ss_idx + 1])
                    out_file = Path(cmd[-1])
                    Image.new("RGB", (1600, 900), (10, 20, 30)).save(out_file, format="JPEG")
                else:
                    out_dir = Path(cmd[-1]).parent
                    for idx in range(3):
                        Image.new("RGB", (800, 600), (40, 50, 60)).save(out_dir / f"raw_{idx:02d}.jpg", format="JPEG")
                return _Proc(0, "")

            with (
                patch.object(shutil, "which", side_effect=fake_which),
                patch.object(mlx_vlm_adapter.subprocess, "run", side_effect=fake_run),
            ):
                frames, dur = mlx_vlm_adapter.extract_video_keyframes(vid, tmp / "frames_low", num_frames=1, max_side=1024)
                self.assertEqual(dur, 12.0)
                self.assertEqual(len(frames), 3)
                self.assertEqual(seek_times, ["2.000", "6.000", "10.000"])
                for fp in frames:
                    with Image.open(fp) as im:
                        self.assertLessEqual(max(im.size), 1024)

                seek_times.clear()
                frames_hi, _ = mlx_vlm_adapter.extract_video_keyframes(vid, tmp / "frames_hi", num_frames=9, max_side=1024)
                self.assertEqual(len(frames_hi), 5)

    def test_should_run_vlm_on_blob_gating_rules(self) -> None:
        # Screenshot with text -> skip
        self.assertEqual(
            should_run_vlm_on_blob(
                "image/png",
                {"text": "screenshot", "data": {"labels": [{"label": "screenshot"}]}},
                {"text": "Settings Wi-Fi Bluetooth Notifications Display Battery", "data": {"line_count": 2}},
            ),
            (False, "screenshot_text"),
        )
        # Document with text -> skip
        self.assertEqual(
            should_run_vlm_on_blob(
                "image/jpeg",
                {"text": "document, receipt", "data": {"labels": [{"label": "document"}, {"label": "receipt"}]}},
                {"text": "Total $19.99", "data": {"line_count": 1, "tables_count": 1}},
            ),
            (False, "document_text"),
        )
        # Dense text with doc label -> skip
        dense_text = " ".join(["word"] * 60)
        dense_lines = "\n".join(f"Line {i} content words here" for i in range(13))
        self.assertEqual(
            should_run_vlm_on_blob(
                "image/jpeg",
                {"text": "document, people", "data": {"labels": [{"label": "document"}, {"label": "people"}]}},
                {"text": dense_lines, "data": {"line_count": 13, "tables_count": 0}},
            ),
            (False, "dense_text"),
        )
        # Low-text photo with people + document -> run
        self.assertEqual(
            should_run_vlm_on_blob(
                "image/jpeg",
                {"text": "people, document", "data": {"labels": [{"label": "people"}, {"label": "document"}]}},
                {"text": "Badge 12", "data": {"line_count": 1, "tables_count": 0}},
            ),
            (True, "eligible"),
        )
        # Zero-text photo -> run
        self.assertEqual(
            should_run_vlm_on_blob(
                "image/jpeg",
                {"text": "outdoor, sky", "data": {"labels": [{"label": "outdoor"}, {"label": "sky"}]}},
                {"text": "", "data": {"line_count": 0}},
            ),
            (True, "eligible"),
        )
        # Missing Tier 0 rows -> skip
        self.assertEqual(
            should_run_vlm_on_blob("image/jpeg", None, None),
            (False, "missing_tier0"),
        )
        # --include-screenshots override -> run even when Tier 0 missing or screenshot
        self.assertEqual(
            should_run_vlm_on_blob("image/png", None, None, include_screenshots=True),
            (True, "override"),
        )
        # Video -> run regardless of Tier 0
        self.assertEqual(
            should_run_vlm_on_blob("video/mp4", None, None),
            (True, "video"),
        )

    def test_run_enrich_vlm_gating_limit_and_deterministic_search(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir, img_photo_sha, _ = _make_synthetic_vault(Path(td))
            ss_sha = "d" * 64
            vid_sha = "e" * 64
            ss_rel = f"dd/{ss_sha}.png"
            vid_rel = f"ee/{vid_sha}.mp4"
            (vault_dir / "media" / "dd").mkdir(parents=True, exist_ok=True)
            (vault_dir / "media" / "ee").mkdir(parents=True, exist_ok=True)
            (vault_dir / "media" / ss_rel).write_bytes(b"\x89PNGfake")
            (vault_dir / "media" / vid_rel).write_bytes(b"ftypmp42fake")

            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                    (ss_sha, ".png", "image/png", 150, ss_rel),
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                    (vid_sha, ".mp4", "video/mp4", 500, vid_rel),
                )
                # Make screenshot the newest message so limit=1 tests gating BEFORE limit.
                conn.execute(
                    """
                    INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                    VALUES (?, ?, ?, 0, 1, ?, 'image/png', ?)
                    """,
                    ("12345@s.whatsapp.net", "STZ-SS-1", 1700001000.0, ss_sha, ss_rel),
                )
                conn.execute(
                    """
                    INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                    VALUES (?, ?, ?, 0, 2, ?, 'video/mp4', ?)
                    """,
                    ("12345@s.whatsapp.net", "STZ-VID-1", 1700000500.0, vid_sha, vid_rel),
                )
                conn.commit()
            finally:
                conn.close()

            init_enrich_db(vault_dir)
            econn = connect_enrich(vault_dir)
            try:
                # Tier 0 rows for screenshot (skip) and photo (keep).
                upsert_enrichment(
                    econn,
                    {
                        "sha256": ss_sha,
                        "task": "labels",
                        "engine": "apple-vision-26",
                        "text": "screenshot",
                        "data_json": {"labels": [{"label": "screenshot"}]},
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": ss_sha,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "Account Settings Privacy Security Storage Notifications Help",
                        "data_json": {"line_count": 5, "tables_count": 0},
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": img_photo_sha,
                        "task": "labels",
                        "engine": "apple-vision-26",
                        "text": "outdoor, park, bench",
                        "data_json": {"labels": [{"label": "outdoor"}, {"label": "park"}]},
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": img_photo_sha,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "",
                        "data_json": {"line_count": 0, "tables_count": 0},
                    },
                )
                econn.commit()
            finally:
                econn.close()

            st = enrich_status(vault_dir)
            self.assertEqual(st["total_video_blobs"], 1)

            def fake_vlm_runner(_cmd, reqs, extra_env=None, on_result=None):
                out = []
                for req in reqs:
                    for t in req["tasks"]:
                        txt = (
                            f"sunlit meadow scene {req['sha256'][:4]}"
                            if t == "describe"
                            else f"walking along trail {req['sha256'][:4]}"
                        )
                        obj = {
                            "sha256": req["sha256"],
                            "task": t,
                            "engine": "qwen2.5-vl-3b-1024",
                            "lang": "en",
                            "text": txt,
                            "data_json": {"max_side": 1024, "frames": 4 if req["mime"].startswith("video/") else 1},
                            "elapsed_ms": 25,
                        }
                        out.append(obj)
                        if on_result:
                            on_result(obj)
                return out, []

            with patch(
                "wa_vault.enrich.resolve_adapter_command",
                return_value=(["fake-vlm"], {}, ("image/", "video/mp4")),
            ):
                # limit=1 after gating skips screenshot first and processes 1 eligible item (video).
                res1 = run_enrich(
                    vault_dir,
                    engines=["qwen2.5-vl-3b-1024"],
                    limit=1,
                    adapter_runner=fake_vlm_runner,
                )
                eng1 = res1["engines"]["qwen2.5-vl-3b-1024"]
                self.assertEqual(eng1["skipped"], 1)
                self.assertEqual(eng1["skip_reasons"], {"screenshot_text": 1})
                self.assertEqual(eng1["pending"], 1)
                self.assertEqual(eng1["written"], 2)

                # Second run processes remaining eligible photo.
                res2 = run_enrich(
                    vault_dir,
                    engines=["qwen2.5-vl-3b-1024"],
                    adapter_runner=fake_vlm_runner,
                )
                eng2 = res2["engines"]["qwen2.5-vl-3b-1024"]
                self.assertEqual(eng2["skipped"], 1)
                self.assertEqual(eng2["pending"], 1)
                self.assertEqual(eng2["written"], 2)

                # Override processes skipped screenshot.
                res3 = run_enrich(
                    vault_dir,
                    engines=["qwen2.5-vl-3b-1024"],
                    include_screenshots=True,
                    adapter_runner=fake_vlm_runner,
                )
                eng3 = res3["engines"]["qwen2.5-vl-3b-1024"]
                self.assertEqual(eng3["skipped"], 0)
                self.assertEqual(eng3["pending"], 1)
                self.assertEqual(eng3["written"], 2)

            # Verify deterministic search preference across tasks and engines.
            econn = connect_enrich(vault_dir)
            try:
                # Add competing rows for the photo with the same search keyword "meadow".
                upsert_enrichment(
                    econn,
                    {
                        "sha256": img_photo_sha,
                        "task": "labels",
                        "engine": "apple-vision-26",
                        "text": "meadow, grass",
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": img_photo_sha,
                        "task": "describe",
                        "engine": "internvl3-9b-1024",
                        "text": "InternVL meadow description",
                    },
                )
                # Higher-priority OCR row on screenshot with shared token "trail".
                upsert_enrichment(
                    econn,
                    {
                        "sha256": ss_sha,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "trail map summary header",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault_dir) as reader:
                hits_desc = reader.search(_fts_escape_query("meadow"), 10, visible_message_sql)
                photo_hit = [h for h in hits_desc if h["media_sha256"] == img_photo_sha]
                self.assertEqual(len(photo_hit), 1)
                # describe beats labels, and qwen2.5-vl-3b-1024 beats internvl3-9b-1024
                self.assertEqual(photo_hit[0]["match_source"], "describe")
                self.assertEqual(photo_hit[0]["match_engine"], "qwen2.5-vl-3b-1024")

                hits_trail = reader.search(_fts_escape_query("trail"), 10, visible_message_sql)
                by_sha = {h["media_sha256"]: h for h in hits_trail}
                self.assertEqual(by_sha[ss_sha]["match_source"], "ocr")
                self.assertEqual(by_sha[vid_sha]["match_source"], "action")


def _make_slice3_vault(tmp: Path) -> dict[str, Any]:
    """Build a synthetic main vault + live overlay for Slice 3 thread enrichment tests."""
    vault_dir = tmp / "vault"
    overlay_dir = tmp / "live_overlay"
    init_vault_db(vault_dir)
    init_vault_db(overlay_dir)

    rcpt_sha = "c" * 64
    rcpt_rel = f"cc/{rcpt_sha}.jpg"
    (vault_dir / "media" / "cc").mkdir(parents=True, exist_ok=True)
    (vault_dir / "media" / rcpt_rel).write_bytes(b"\xff\xd8\xffsynthetic-receipt")

    audio_sha = "d" * 64
    audio_rel = f"dd/{audio_sha}.opus"
    (overlay_dir / "media" / "dd").mkdir(parents=True, exist_ok=True)
    (overlay_dir / "media" / audio_rel).write_bytes(b"OggSsynthetic-voice")

    chat_dm = "100001@s.whatsapp.net"
    chat_grp = "200002@g.us"
    sender_bob = "100002@s.whatsapp.net"

    # Timestamps in UTC: 2025-01 and 2025-02
    ts_jan_1 = 1736071200.0  # 2025-01-05 10:00 UTC
    ts_jan_2 = 1736071500.0  # 2025-01-05 10:05 UTC
    ts_feb_1 = 1738749600.0  # 2025-02-05 10:00 UTC
    ts_feb_2 = 1738749900.0  # 2025-02-05 10:05 UTC
    ts_feb_3 = 1738750200.0  # 2025-02-05 10:10 UTC

    mconn = connect_vault(vault_dir)
    try:
        mconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_dm, "Maya Lin", "dm", ts_feb_2),
        )
        mconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_grp, "Roasters Club", "group", ts_feb_3),
        )
        mconn.execute(
            "INSERT INTO contacts (jid, display_name, push_name) VALUES (?, ?, ?)",
            (sender_bob, "Bob Carter", "Bob"),
        )
        mconn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (rcpt_sha, ".jpg", "image/jpeg", 321, rcpt_rel),
        )
        # Main: 2025-01 DM messages (including one with missing media_sha256 that live overlay fills)
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 1, ?, NULL, NULL, NULL)
            """,
            (chat_dm, "STZ-DM-JAN-1", ts_jan_1, "Paid at Roast Co"),
        )
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text)
            VALUES (?, ?, ?, 1, 0, ?)
            """,
            (chat_dm, "STZ-DM-JAN-2", ts_jan_2, "Let us meet Friday at 15:00 to review beans"),
        )
        # Main: 2025-02 group messages (with receipt image + chatty filler + empty/system messages)
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, msg_type, caption, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, ?, 1, ?, ?, 'image/jpeg', ?)
            """,
            (chat_grp, "STZ-GRP-FEB-RCPT", ts_feb_1, sender_bob, "Receipt attached", rcpt_sha, rcpt_rel),
        )
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text)
            VALUES (?, ?, ?, 0, ?, ?, 0, ?)
            """,
            (chat_grp, "STZ-GRP-FEB-CHAT1", ts_feb_2, "100003@s.whatsapp.net", "Carol", "Sounds good, see you all tomorrow morning for cupping!"),
        )
        # System / empty messages that should not create empty windows
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text)
            VALUES (?, ?, ?, 0, 6, ?)
            """,
            ("300003@g.us", "STZ-SYS-ONLY", ts_feb_1, "Group created"),
        )
        mconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            ("300003@g.us", "Empty Sys Group", "group", ts_feb_1),
        )
        mconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text)
            VALUES (?, ?, ?, 0, 0, ?)
            """,
            ("400004@s.whatsapp.net", "STZ-BLANK-ONLY", ts_feb_1, "   "),
        )
        mconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            ("400004@s.whatsapp.net", "Blank Chat", "dm", ts_feb_1),
        )
        mconn.commit()
    finally:
        mconn.close()

    oconn = connect_vault(overlay_dir)
    try:
        oconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_dm, "Maya Lin Live", "dm", ts_feb_3),
        )
        oconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
            (chat_grp, "Roasters Club", "group", ts_feb_3),
        )
        oconn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (rcpt_sha, ".jpg", "image/jpeg", 321, rcpt_rel),
        )
        oconn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
            (audio_sha, ".opus", "audio/ogg", 128, audio_rel),
        )
        # Duplicate stanza in live overlay with media_sha256 (main wins, borrows sha)
        oconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 1, ?, ?, 'image/jpeg', ?)
            """,
            (chat_dm, "STZ-DM-JAN-1", ts_jan_1, "Overlay text should lose", rcpt_sha, rcpt_rel),
        )
        # Live-only message in 2025-02 DM with audio sha
        oconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, media_sha256, media_mime, media_rel_path)
            VALUES (?, ?, ?, 0, 3, ?, ?, 'audio/ogg', ?)
            """,
            (chat_dm, "STZ-DM-FEB-AUD", ts_feb_3, "", audio_sha, audio_rel),
        )
        # Live-only chatty message in 2025-02 group (newer than receipt)
        oconn.execute(
            """
            INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text)
            VALUES (?, ?, ?, 0, ?, ?, 0, ?)
            """,
            (chat_grp, "STZ-GRP-FEB-LIVE", ts_feb_3, sender_bob, "Bob", "Also remember to pack filter papers tonight please"),
        )
        oconn.commit()
    finally:
        oconn.close()

    return {
        "vault_dir": vault_dir,
        "overlay_dir": overlay_dir,
        "chat_dm": chat_dm,
        "chat_grp": chat_grp,
        "rcpt_sha": rcpt_sha,
        "audio_sha": audio_sha,
        "ts_jan_1": ts_jan_1,
        "ts_feb_1": ts_feb_1,
        "ts_feb_3": ts_feb_3,
    }


class TestEnrichSlice3(unittest.TestCase):
    def test_thread_schema_perms_upsert_multi_engine_and_fts_trigram(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            db_path = init_enrich_db(vault_dir)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            econn = connect_enrich(vault_dir)
            try:
                cols = {r[1] for r in econn.execute("PRAGMA table_info(thread_enrichments)").fetchall()}
                self.assertTrue(
                    {"chat_jid", "window_key", "task", "engine", "lang", "text", "data_json", "elapsed_ms", "created_at"}.issubset(cols)
                )
                # Error-row and invalid-row rejection
                self.assertFalse(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": "100001@s.whatsapp.net",
                            "window_key": "2025-02",
                            "task": "minutes",
                            "engine": "apple-fm-26",
                            "error": "model_unavailable",
                        },
                    )
                )
                self.assertFalse(
                    upsert_thread_enrichment(
                        econn,
                        {"chat_jid": "", "window_key": "2025-02", "task": "minutes", "engine": "apple-fm-26"},
                    )
                )

                # Insert + overwrite + FTS trigger update + multi-engine coexistence
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": "100001@s.whatsapp.net",
                            "window_key": "2025-02",
                            "task": "minutes",
                            "engine": "apple-fm-26",
                            "lang": "en",
                            "text": "Old espresso draft",
                            "data_json": {"title": "Old"},
                            "elapsed_ms": 110,
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": "100001@s.whatsapp.net",
                            "window_key": "2025-02",
                            "task": "minutes",
                            "engine": "apple-fm-26",
                            "lang": "zh-Hant",
                            "text": "手沖咖啡豆收據與月結討論 espresso invoice",
                            "data_json": {"title": "Coffee Sync", "key_points": [{"text": "手沖咖啡豆", "stanza_ids": ["S1"]}]},
                            "elapsed_ms": 180,
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": "100001@s.whatsapp.net",
                            "window_key": "2025-02",
                            "task": "minutes",
                            "engine": "alt-fm-1",
                            "lang": "en",
                            "text": "Alternative minutes summary",
                            "data_json": {"title": "Alt Sync"},
                            "elapsed_ms": 95,
                        },
                    )
                )
                econn.commit()

                count = econn.execute("SELECT COUNT(*) FROM thread_enrichments").fetchone()[0]
                self.assertEqual(count, 2)

                # Old text removed from FTS on overwrite
                old_hits = econn.execute(
                    "SELECT rowid FROM thread_enrichments_fts WHERE thread_enrichments_fts MATCH ?",
                    (_fts_escape_query("Old espresso"),),
                ).fetchall()
                self.assertEqual(old_hits, [])

                # EN substring & CJK >=3-char trigram substring search ("咖啡豆")
                en_hits = econn.execute(
                    "SELECT e.engine FROM thread_enrichments_fts f JOIN thread_enrichments e ON e.rowid = f.rowid WHERE thread_enrichments_fts MATCH ?",
                    (_fts_escape_query("espresso"),),
                ).fetchall()
                self.assertEqual([r["engine"] for r in en_hits], ["apple-fm-26"])

                cjk_hits = econn.execute(
                    "SELECT e.chat_jid, e.window_key FROM thread_enrichments_fts f JOIN thread_enrichments e ON e.rowid = f.rowid WHERE thread_enrichments_fts MATCH ?",
                    (_fts_escape_query("咖啡豆"),),
                ).fetchall()
                self.assertEqual(len(cjk_hits), 1)
                self.assertEqual(cjk_hits[0]["window_key"], "2025-02")
            finally:
                econn.close()

    def test_pending_thread_windows_without_enrich_with_media_dedupe_and_receipt_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_slice3_vault(Path(td))
            vault_dir = fx["vault_dir"]
            overlay_dir = fx["overlay_dir"]

            # 1) When enrich.sqlite does not exist yet: returns messages cleanly with empty media_text
            reqs_no_enrich = pending_thread_windows(
                vault_dir,
                overlay_dir=overlay_dir,
                task="minutes",
                engine="apple-fm-26",
            )
            by_kw = {(r["chat_jid"], r["window_key"]): r for r in reqs_no_enrich}
            # Empty / system-only chats skipped
            self.assertNotIn(("300003@g.us", "2025-02"), by_kw)
            self.assertNotIn(("400004@s.whatsapp.net", "2025-02"), by_kw)
            # Only 3 populated windows: (dm, 2025-01), (grp, 2025-02), and (dm, 2025-02) has empty text + no media_text yet -> skipped!
            self.assertEqual(set(by_kw.keys()), {(fx["chat_dm"], "2025-01"), (fx["chat_grp"], "2025-02")})
            dm_jan = by_kw[(fx["chat_dm"], "2025-01")]
            self.assertEqual(dm_jan["messages"][0]["text"], "Paid at Roast Co")
            self.assertEqual(dm_jan["messages"][0]["media_text"], "")
            self.assertEqual(dm_jan["messages"][1]["sender"], "Me")

            # 2) Seed media_enrichments (ocr, transcript, describe) and mark (dm, 2025-01) done
            init_enrich_db(vault_dir)
            econn = connect_enrich(vault_dir)
            try:
                upsert_enrichment(
                    econn,
                    {
                        "sha256": fx["rcpt_sha"],
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "ROAST CO INVOICE HK$ 128.50 咖啡豆",
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": fx["rcpt_sha"],
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "text": "Paper receipt on wooden counter",
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": fx["audio_sha"],
                        "task": "transcript",
                        "engine": "apple-dictation:zh_HK",
                        "text": "Voice note confirming Friday delivery",
                    },
                )
                # Mark (dm, 2025-01) already processed for minutes/apple-fm-26
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_dm"],
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": "apple-fm-26",
                        "text": "Existing Jan minutes",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            reqs_with_media = pending_thread_windows(
                vault_dir,
                overlay_dir=overlay_dir,
                task="minutes",
                engine="apple-fm-26",
            )
            by_kw2 = {(r["chat_jid"], r["window_key"]): r for r in reqs_with_media}
            # (dm, 2025-01) excluded by LEFT JOIN / done_keys; (dm, 2025-02) now included via transcript!
            self.assertEqual(set(by_kw2.keys()), {(fx["chat_grp"], "2025-02"), (fx["chat_dm"], "2025-02")})

            dm_feb = by_kw2[(fx["chat_dm"], "2025-02")]
            self.assertEqual(dm_feb["messages"][0]["media_text"], "[transcript] Voice note confirming Friday delivery")

            grp_feb = by_kw2[(fx["chat_grp"], "2025-02")]
            # Sender resolution: Bob Carter from contacts table, Carol from sender_name
            senders = {m["stanza_id"]: m["sender"] for m in grp_feb["messages"]}
            self.assertEqual(senders["STZ-GRP-FEB-RCPT"], "Bob Carter")
            self.assertEqual(senders["STZ-GRP-FEB-CHAT1"], "Carol")
            self.assertEqual(senders["STZ-GRP-FEB-LIVE"], "Bob Carter")
            self.assertIn("[ocr] ROAST CO INVOICE HK$ 128.50 咖啡豆", grp_feb["messages"][0]["media_text"])
            self.assertIn("[describe] Paper receipt on wooden counter", grp_feb["messages"][0]["media_text"])

            # 3) Receipt budget prioritization: tight max_chars keeps OCR/currency line over newer chatty messages
            reqs_receipt_tight = pending_thread_windows(
                vault_dir,
                overlay_dir=overlay_dir,
                task="receipt",
                engine="apple-fm-26",
                chat_jid=fx["chat_grp"],
                max_chars=160,
            )
            self.assertEqual(len(reqs_receipt_tight), 1)
            self.assertTrue(reqs_receipt_tight[0]["truncated"])
            kept_stanzas = [m["stanza_id"] for m in reqs_receipt_tight[0]["messages"]]
            self.assertIn("STZ-GRP-FEB-RCPT", kept_stanzas)
            self.assertNotIn("STZ-GRP-FEB-LIVE", kept_stanzas)

            # Whereas minutes under same tight max_chars keeps newest message
            reqs_min_tight = pending_thread_windows(
                vault_dir,
                overlay_dir=overlay_dir,
                task="minutes",
                engine="apple-fm-26",
                chat_jid=fx["chat_grp"],
                max_chars=100,
            )
            self.assertEqual([m["stanza_id"] for m in reqs_min_tight[0]["messages"]], ["STZ-GRP-FEB-LIVE"])

    def test_pending_thread_windows_cjk_token_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            chat_cjk = "500005@s.whatsapp.net"
            ts_base = datetime(2025, 2, 10, 9, 0, tzinfo=timezone.utc).timestamp()
            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                    (chat_cjk, "HK Team", "group", ts_base + 500),
                )
                # 50 messages x 80 CJK chars = 4000 CJK chars (< DEFAULT_THREAD_MAX_CHARS=5500, > DEFAULT_THREAD_MAX_TOKENS=2000)
                cjk_line = "今日會議討論香港分店月結同收據核對事宜請各位同事跟進處理" * 3
                for idx in range(50):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_cjk, f"STZ-CJK-{idx:02d}", ts_base + idx * 60, "阿明", cjk_line),
                    )
                conn.commit()
            finally:
                conn.close()

            reqs = pending_thread_windows(vault_dir, task="minutes", engine="apple-fm-26")
            self.assertEqual(len(reqs), 1)
            self.assertTrue(reqs[0]["truncated"])
            total_chars = sum(
                len(m["sender"]) + len(m["ts"]) + len(m["text"]) + len(m["media_text"]) + 16
                for m in reqs[0]["messages"]
            )
            self.assertLessEqual(total_chars, DEFAULT_THREAD_MAX_CHARS)
            est_tokens = sum(
                _estimate_prompt_tokens(" ".join(p for p in (m["ts"], m["sender"], m["text"], m["media_text"]) if p))
                for m in reqs[0]["messages"]
            )
            self.assertLessEqual(est_tokens, DEFAULT_THREAD_MAX_TOKENS)

    def test_run_thread_enrich_idempotent_multi_engine_status_and_slice12_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_slice3_vault(Path(td))
            vault_dir = fx["vault_dir"]
            overlay_dir = fx["overlay_dir"]

            # Slice 1/2 compatibility: enrich.sqlite has ONLY media_enrichments (no thread_enrichments)
            db_path = enrich_db_path(vault_dir)
            sconn = sqlite3.connect(str(db_path))
            try:
                sconn.execute(
                    """
                    CREATE TABLE media_enrichments (
                        sha256 TEXT NOT NULL,
                        task TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        lang TEXT,
                        text TEXT,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (sha256, task, engine)
                    )
                    """
                )
                sconn.execute(
                    "INSERT INTO media_enrichments VALUES (?, 'ocr', 'apple-vision-26', 'en', 'HK$ 42.00 Latte', NULL, 20, '2025-02-01T00:00:00Z')",
                    (fx["rcpt_sha"],),
                )
                sconn.commit()
            finally:
                sconn.close()

            with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
                te = reader.get_thread_enrichments(fx["chat_grp"])
                self.assertFalse(te["has_enrich"])
                self.assertEqual(te["windows"], [])
                self.assertEqual(reader.list_receipts()["items"], [])
                self.assertEqual(reader.list_actions()["items"], [])
                self.assertEqual(reader.list_minutes()["items"], [])
                self.assertEqual(reader.search(_fts_escape_query("espresso"), 10, visible_message_sql), [])

            st_compat = enrich_status(vault_dir, overlay_dir=overlay_dir)
            self.assertEqual(st_compat["total_thread_rows"], 0)
            self.assertEqual(st_compat["by_thread_task"], {})
            self.assertEqual(st_compat["by_thread_engine"], {})

            # Now run_thread_enrich with mock runner
            calls: list[tuple[str, int]] = []

            def fake_runner(cmd, reqs, extra_env=None, on_result=None):
                calls.append((reqs[0]["engine"], len(reqs)))
                out = []
                for r in reqs:
                    task = r["task"]
                    eng = r["engine"]
                    if task == "minutes":
                        data = {"title": f"Minutes {r['window_key']}", "summary": "Discussed coffee beans"}
                    elif task == "actions":
                        data = {"items": [{"kind": "task", "title": "Order beans", "stanza_id": r["messages"][0]["stanza_id"]}]}
                    else:
                        data = {"receipts": [{"merchant": "Roast Co", "total": 128.5, "currency": "HKD", "category": "food", "stanza_id": r["messages"][0]["stanza_id"]}]}
                    row = {
                        "chat_jid": r["chat_jid"],
                        "window_key": r["window_key"],
                        "task": task,
                        "engine": eng,
                        "lang": "en",
                        "data_json": data,
                        "elapsed_ms": 50,
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["/bin/echo"], {}, None)):
                res1 = run_thread_enrich(
                    vault_dir,
                    overlay_dir=overlay_dir,
                    engines=["apple-fm-26"],
                    tasks=["minutes", "actions", "receipt"],
                    runner=fake_runner,
                )
                self.assertEqual(res1["total_errors"], 0)
                # 2 windows with content (dm 2025-01 and grp 2025-02) * 3 tasks = 6 rows
                self.assertEqual(res1["total_written"], 6)
                self.assertEqual(res1["engines"]["apple-fm-26"]["pending"], 6)

                # Idempotency on second run
                res2 = run_thread_enrich(
                    vault_dir,
                    overlay_dir=overlay_dir,
                    engines=["apple-fm-26"],
                    tasks=["minutes", "actions", "receipt"],
                    runner=fake_runner,
                )
                self.assertEqual(res2["engines"]["apple-fm-26"]["pending"], 0)
                self.assertEqual(res2["total_written"], 0)

                # Multi-engine coexistence
                with patch.dict("wa_vault.enrich.THREAD_TASKS_BY_ENGINE", {"alt-fm-1": ("minutes",)}):
                    res3 = run_thread_enrich(
                        vault_dir,
                        overlay_dir=overlay_dir,
                        engines=["alt-fm-1"],
                        tasks=["minutes"],
                        runner=fake_runner,
                    )
                    self.assertEqual(res3["engines"]["alt-fm-1"]["pending"], 2)
                    self.assertEqual(res3["total_written"], 2)

            status = enrich_status(vault_dir, overlay_dir=overlay_dir)
            self.assertEqual(status["total_thread_rows"], 8)
            self.assertEqual(status["by_thread_task"], {"actions": 2, "minutes": 4, "receipt": 2})
            self.assertEqual(status["by_thread_engine"], {"alt-fm-1": 2, "apple-fm-26": 6})

    def test_layered_reader_and_http_endpoints_slice3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fx = _make_slice3_vault(tmp)
            vault_dir = fx["vault_dir"]
            overlay_dir = fx["overlay_dir"]
            init_enrich_db(vault_dir)

            econn = connect_enrich(vault_dir)
            try:
                # Minutes across 2 windows + 2 engines on 2025-02 (apple-fm-26 preferred over alt-fm-1)
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "January planning session",
                        "data_json": {"title": "Jan Plan", "summary": "Set Q1 roast targets"},
                        "elapsed_ms": 40,
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "minutes",
                        "engine": "alt-fm-1",
                        "lang": "en",
                        "text": "Alt Feb minutes",
                        "data_json": {"title": "Alt Feb"},
                        "elapsed_ms": 45,
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "minutes",
                        "engine": "apple-fm-26",
                        "lang": "zh-Hant",
                        "text": "二月精品咖啡豆採購會議 espresso",
                        "data_json": {
                            "title": "Feb Coffee Sourcing",
                            "summary": "Approved bean order",
                            "key_points": [{"text": "咖啡豆試飲通過", "stanza_ids": ["STZ-GRP-FEB-CHAT1"]}],
                        },
                        "elapsed_ms": 55,
                    },
                )

                # Receipts across 2 engines for same window (must dedupe to preferred engine!) + 2 chats + 2 currencies
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "receipt",
                        "engine": "alt-fm-1",
                        "lang": "en",
                        "text": "Duplicate alt receipt",
                        "data_json": {
                            "receipts": [
                                {"merchant": "Alt Dup Cafe", "date": "2025-02-05", "currency": "HKD", "total": 999.0, "category": "food", "stanza_id": "STZ-GRP-FEB-RCPT"}
                            ]
                        },
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "receipt",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "Roast Co HKD 128.50 咖啡豆",
                        "data_json": {
                            "receipts": [
                                {"merchant": "Roast Co", "date": "2025-02-05", "currency": "HKD", "total": 128.5, "category": "food", "summary": "Single-origin beans", "stanza_id": "STZ-GRP-FEB-RCPT"}
                            ]
                        },
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_dm"],
                        "window_key": "2025-01",
                        "task": "receipt",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "Metro Express USD 18.00",
                        "data_json": {
                            "receipts": [
                                {"merchant": "Metro Express", "date": "2025-01-05", "currency": "USD", "total": 18.0, "category": "transport", "summary": "Courier", "stanza_id": "STZ-DM-JAN-1"}
                            ]
                        },
                    },
                )

                # Actions across 2 engines + 3 kinds (event, task, reminder) + dated & undated
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "actions",
                        "engine": "alt-fm-1",
                        "lang": "en",
                        "text": "Duplicate alt action",
                        "data_json": {"items": [{"kind": "task", "title": "Alt Dup Task", "stanza_id": "STZ-GRP-FEB-CHAT1"}]},
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_grp"],
                        "window_key": "2025-02",
                        "task": "actions",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "Cupping event and filter reminder",
                        "data_json": {
                            "items": [
                                {"kind": "event", "title": "Morning cupping", "due_or_start": "2025-02-06 09:00", "location": "Lab", "stanza_id": "STZ-GRP-FEB-CHAT1"},
                                {"kind": "reminder", "title": "Pack filter papers", "due_or_start": "", "owner": "Bob", "stanza_id": "STZ-GRP-FEB-LIVE"},
                            ]
                        },
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_dm"],
                        "window_key": "2025-01",
                        "task": "actions",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "Review beans task",
                        "data_json": {
                            "items": [
                                {"kind": "task", "title": "Review beans", "due_or_start": "2025-01-10 15:00", "owner": "Maya", "stanza_id": "STZ-DM-JAN-2"}
                            ]
                        },
                    },
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault_dir, overlay_dir=overlay_dir) as reader:
                # get_thread_enrichments: newest window first, all engines ordered by preference
                te = reader.get_thread_enrichments(fx["chat_grp"])
                self.assertTrue(te["has_enrich"])
                self.assertEqual([w["window_key"] for w in te["windows"]], ["2025-02", "2025-01"])
                min_entries = te["windows"][0]["tasks"]["minutes"]
                self.assertEqual([e["engine"] for e in min_entries], ["apple-fm-26", "alt-fm-1"])

                # list_receipts: zero duplicates, media_sha256 + media_mime from source message, facets
                rcpt_all = reader.list_receipts()
                self.assertTrue(rcpt_all["has_enrich"])
                self.assertEqual(rcpt_all["total"], 2)
                self.assertEqual(rcpt_all["currencies"], ["HKD", "USD"])
                self.assertEqual({c["chat_jid"] for c in rcpt_all["chats"]}, {fx["chat_grp"], fx["chat_dm"]})
                by_merchant = {it["merchant"]: it for it in rcpt_all["items"]}
                self.assertNotIn("Alt Dup Cafe", by_merchant)
                self.assertEqual(by_merchant["Roast Co"]["media_sha256"], fx["rcpt_sha"])
                self.assertEqual(by_merchant["Roast Co"]["media_mime"], "image/jpeg")
                # Borrowed media_sha256 from live overlay for STZ-DM-JAN-1
                self.assertEqual(by_merchant["Metro Express"]["media_sha256"], fx["rcpt_sha"])

                # list_actions: zero duplicates, counts_by_kind computed BEFORE kind filter
                act_filtered = reader.list_actions(kind="event")
                self.assertEqual(act_filtered["counts_by_kind"], {"event": 1, "task": 1, "reminder": 1})
                self.assertEqual(act_filtered["total"], 1)
                self.assertEqual(act_filtered["items"][0]["title"], "Morning cupping")
                act_all = reader.list_actions()
                self.assertEqual([it["title"] for it in act_all["items"]], ["Review beans", "Morning cupping", "Pack filter papers"])

                # list_minutes: newest window first, single preferred engine
                mins = reader.list_minutes()
                self.assertEqual(mins["total"], 2)
                self.assertEqual([m["window_key"] for m in mins["items"]], ["2025-02", "2025-01"])
                self.assertEqual(mins["items"][0]["engine"], "apple-fm-26")

                # search(): CJK + EN thread_enrichments_fts hits with stanza_id, sent_ts, match_source, window_key
                cjk_hits = reader.search(_fts_escape_query("咖啡豆"), 20, visible_message_sql)
                thread_cjk = [h for h in cjk_hits if h.get("window_key")]
                self.assertEqual(len(thread_cjk), 1)
                self.assertEqual(thread_cjk[0]["match_source"], "minutes")
                self.assertEqual(thread_cjk[0]["window_key"], "2025-02")
                self.assertEqual(thread_cjk[0]["stanza_id"], "STZ-GRP-FEB-CHAT1")
                self.assertIsNotNone(thread_cjk[0]["sent_ts"])

                en_hits = reader.search(_fts_escape_query("espresso"), 20, visible_message_sql)
                self.assertTrue(any(h.get("window_key") == "2025-02" and h.get("match_source") == "minutes" for h in en_hits))

            # HTTP endpoint checks via create_server(..., host="127.0.0.1", port=0)
            server = create_server(
                vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=tmp / "locations.json",
                overlay_dir=overlay_dir,
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def _get_json(path: str) -> tuple[int, dict[str, Any]]:
                    try:
                        with urllib.request.urlopen(f"{base}{path}", timeout=10) as resp:
                            return resp.status, json.loads(resp.read())
                    except urllib.error.HTTPError as exc:
                        try:
                            return exc.code, json.loads(exc.read())
                        finally:
                            exc.close()

                jid_enc = urllib.parse.quote(fx["chat_grp"], safe="")
                st_te, body_te = _get_json(f"/api/chats/{jid_enc}/thread-enrichments")
                self.assertEqual(st_te, 200)
                self.assertEqual(len(body_te["windows"]), 2)

                st_404, _ = _get_json("/api/chats/missing%40s.whatsapp.net/thread-enrichments")
                self.assertEqual(st_404, 404)

                st_rcpt, body_rcpt = _get_json("/api/enrichments/receipts?currency=HKD&category=food&q=Roast")
                self.assertEqual(st_rcpt, 200)
                self.assertEqual(body_rcpt["total"], 1)
                self.assertEqual(body_rcpt["items"][0]["merchant"], "Roast Co")
                self.assertEqual(body_rcpt["items"][0]["media_sha256"], fx["rcpt_sha"])

                st_act, body_act = _get_json("/api/enrichments/actions?kind=reminder")
                self.assertEqual(st_act, 200)
                self.assertEqual(body_act["counts_by_kind"], {"event": 1, "task": 1, "reminder": 1})
                self.assertEqual(body_act["total"], 1)
                self.assertEqual(body_act["items"][0]["title"], "Pack filter papers")

                st_min, body_min = _get_json("/api/enrichments/minutes?q=espresso")
                self.assertEqual(st_min, 200)
                self.assertEqual(body_min["total"], 1)
                self.assertEqual(body_min["items"][0]["window_key"], "2025-02")

                q_cjk = urllib.parse.quote("咖啡豆", safe="")
                st_search, body_search = _get_json(f"/api/search?q={q_cjk}&limit=20")
                self.assertEqual(st_search, 200)
                self.assertTrue(
                    any(
                        r.get("window_key") == "2025-02"
                        and r.get("match_source") == "minutes"
                        and r.get("stanza_id") == "STZ-GRP-FEB-CHAT1"
                        for r in body_search["results"]
                    )
                )
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
