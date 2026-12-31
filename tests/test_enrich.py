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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from wa_vault.adapters import mlx_llm_adapter, mlx_vlm_adapter, video_frames
from wa_vault.enrich import (
    DEFAULT_LLM_ENGINE,
    DEFAULT_THREAD_MAX_CHARS,
    DEFAULT_THREAD_MAX_TOKENS,
    FAST_PROFILE_MAX_CHARS,
    FAST_TOPICS_DIR_MAX_CHARS,
    THREAD_ENGINE_ID,
    _estimate_prompt_tokens,
    _parse_iso_epoch,
    _parse_source_max_ts,
    assign_topics_source_sig,
    build_topic_candidate_graph,
    chat_profile_source_sig,
    compute_chat_temporal_stats,
    compute_source_sig,
    connect_enrich,
    create_user_annotation,
    enrich_db_path,
    enrich_status,
    enrichment_tier,
    ensure_enrich_migrated,
    find_receipt_anchor_indices,
    format_time_aware_transcript,
    format_topic_directory,
    group_enrichments_by_sha,
    has_topic_briefings_table,
    init_enrich_db,
    is_enrichment_stale,
    pending_assign_topics,
    pending_blobs,
    pending_profile_chats,
    pending_thread_windows,
    pending_topic_briefings,
    pick_best_enrichment_row,
    replace_topics_for_engine,
    run_assign_topics,
    run_enrich,
    run_profile_chats,
    run_thread_enrich,
    run_topic_briefings,
    run_topic_clustering,
    should_full_recluster,
    should_run_vlm_on_blob,
    thread_window_source_sig,
    topic_briefing_source_sig,
    update_user_annotation,
    upsert_chat_profile,
    upsert_enrichment,
    upsert_thread_enrichment,
    upsert_topic_assignments,
    upsert_topic_briefing,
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

            with patch.object(video_frames, "find_ffmpeg_binary", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "ffmpeg not found"):
                    mlx_vlm_adapter.extract_video_keyframes(vid, tmp / "out")

            from PIL import Image

            def fake_which(name: str = "ffmpeg") -> str | None:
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
                patch.object(video_frames, "find_ffmpeg_binary", side_effect=fake_which),
                patch.object(video_frames.subprocess, "run", side_effect=fake_run),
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
                # Mark (dm, 2025-01) already processed for minutes/apple-fm-26 (legacy watermark at ts_jan_2)
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": fx["chat_dm"],
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": "apple-fm-26",
                        "text": "Existing Jan minutes",
                        "source_max_ts": 1736071500.0,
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
                self.assertEqual([it["merchant"] for it in rcpt_all["items"]], ["Roast Co", "Metro Express"])
                self.assertEqual([it["merchant"] for it in reader.list_receipts(sort="date_asc")["items"]], ["Metro Express", "Roast Co"])
                self.assertEqual([it["merchant"] for it in reader.list_receipts(sort="unknown")["items"]], ["Roast Co", "Metro Express"])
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
                act_desc = reader.list_actions(sort="date_desc")
                self.assertEqual([it["title"] for it in act_desc["items"]], ["Morning cupping", "Review beans", "Pack filter papers"])
                act_bad_sort = reader.list_actions(sort="invalid")
                self.assertEqual([it["title"] for it in act_bad_sort["items"]], ["Review beans", "Morning cupping", "Pack filter papers"])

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

                st_rcpt_asc, body_rcpt_asc = _get_json("/api/enrichments/receipts?sort=date_asc")
                self.assertEqual(st_rcpt_asc, 200)
                self.assertEqual([it["merchant"] for it in body_rcpt_asc["items"]], ["Metro Express", "Roast Co"])

                st_act, body_act = _get_json("/api/enrichments/actions?kind=reminder")
                self.assertEqual(st_act, 200)
                self.assertEqual(body_act["counts_by_kind"], {"event": 1, "task": 1, "reminder": 1})
                self.assertEqual(body_act["total"], 1)
                self.assertEqual(body_act["items"][0]["title"], "Pack filter papers")

                st_act_desc, body_act_desc = _get_json("/api/enrichments/actions?sort=date_desc")
                self.assertEqual(st_act_desc, 200)
                self.assertEqual([it["title"] for it in body_act_desc["items"]], ["Morning cupping", "Review beans", "Pack filter papers"])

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


class TestEnrichStagedStage12(unittest.TestCase):
    def test_format_time_aware_transcript_and_temporal_stats(self) -> None:
        tz = timezone(timedelta(hours=8))
        t0 = datetime(2025, 2, 10, 10, 0, 0, tzinfo=tz).timestamp()  # Mon 10:00:00 (work hours)
        t1 = t0 + 45.0  # Mon 10:00:45 (+45s)
        t2 = t1 + 180.0  # Mon 10:03:45 (+3m)
        t3 = t2 + 7200.0  # Mon 12:03:45 (exact 2h gap divider)
        t4 = datetime(2025, 2, 15, 11, 0, 0, tzinfo=tz).timestamp()  # Sat 11:00:00 (weekend)

        messages = [
            {
                "stanza_id": "STZ-1",
                "sent_ts": t0,
                "is_from_me": False,
                "sender_jid": "100001@s.whatsapp.net",
                "sender": "Alice",
                "text": "Morning team",
                "media_text": "",
                "media_mime": "image/jpeg",
            },
            {
                "stanza_id": "STZ-2",
                "sent_ts": t1,
                "is_from_me": True,
                "sender_jid": None,
                "sender": "Me",
                "text": "On it",
                "media_text": "[ocr] Invoice INV-88",
                "quoted_stanza_id": "STZ-1",
                "quoted_preview": "Morning team",
            },
            {
                "stanza_id": "STZ-3",
                "sent_ts": t2,
                "is_from_me": False,
                "sender_jid": "100002@s.whatsapp.net",
                "sender": "Bob",
                "text": "Voice note",
                "media_text": "",
                "media_mime": "audio/ogg",
                "media_duration_s": 18,
                "quoted_stanza_id": "STZ-OLD",
                "quoted_preview": "Yesterday schedule",
            },
            {
                "stanza_id": "STZ-4",
                "sent_ts": t3,
                "is_from_me": True,
                "sender_jid": None,
                "sender": "Me",
                "text": "See plan",
                "media_text": "",
                "media_mime": "application/pdf",
                "media_filename": "plan.pdf",
            },
            {
                "stanza_id": "STZ-5",
                "sent_ts": t4,
                "is_from_me": False,
                "sender_jid": "100001@s.whatsapp.net",
                "sender": "Alice",
                "text": "Weekend check-in",
                "media_text": "",
            },
        ]

        transcript, ref_map = format_time_aware_transcript(messages, tz=tz)
        self.assertEqual(
            ref_map,
            {"M1": "STZ-1", "M2": "STZ-2", "M3": "STZ-3", "M4": "STZ-4", "M5": "STZ-5"},
        )
        lines = transcript.splitlines()
        self.assertEqual(
            lines,
            [
                "[M1] 2025-02-10 Mon 10:00:00 Alice: Morning team | [image attached]",
                '[M2] 2025-02-10 Mon 10:00:45 (+45s) Me: (replying to M1: "Morning team") On it | [ocr] Invoice INV-88',
                '[M3] 2025-02-10 Mon 10:03:45 (+3m) Bob: (replying to earlier: "Yesterday schedule") Voice note | [audio 18s attached]',
                "--- [gap: 2h] ---",
                "[M4] 2025-02-10 Mon 12:03:45 Me: See plan | [pdf attached: plan.pdf]",
                "--- [gap: 4d 22h] ---",
                "[M5] 2025-02-15 Sat 11:00:00 Alice: Weekend check-in",
            ],
        )

        stats = compute_chat_temporal_stats(messages, tz=tz, active_member_count=5)
        self.assertEqual(stats["total_messages"], 5)
        self.assertEqual(stats["me_messages"], 2)
        self.assertAlmostEqual(stats["me_ratio"], 0.4, places=4)
        self.assertAlmostEqual(stats["work_hours_ratio"], 0.8, places=4)
        self.assertAlmostEqual(stats["weekend_ratio"], 0.2, places=4)
        self.assertEqual(stats["burst_count"], 3)
        self.assertEqual(stats["unique_senders"], 3)
        self.assertEqual(stats["active_member_count"], 5)
        self.assertAlmostEqual(stats["media_image_ratio"], 0.2, places=4)
        self.assertAlmostEqual(stats["media_audio_ratio"], 0.2, places=4)
        self.assertAlmostEqual(stats["media_doc_ratio"], 0.2, places=4)

    def test_mlx_llm_adapter_helpers_and_offline_env(self) -> None:
        self.assertEqual(os.environ.get("HF_HUB_OFFLINE"), "1")
        self.assertEqual(os.environ.get("TRANSFORMERS_OFFLINE"), "1")
        self.assertEqual(os.environ.get("KMP_DUPLICATE_LIB_OK"), "TRUE")

        raw_fenced = (
            "<think>\nLet me analyze carefully.\n</think>\n"
            "```json\n"
            '{"category": "work_project", "relevance": "high", "summary": "Project chat"}\n'
            "```"
        )
        self.assertEqual(
            mlx_llm_adapter.extract_json_object(raw_fenced),
            {"category": "work_project", "relevance": "high", "summary": "Project chat"},
        )

        raw_prose = (
            "<think>checking</think>\n"
            "Sure, here is the result:\n"
            '{"topics": [{"name": "SMCC", "kind": "project"}]}\n'
            "End of response."
        )
        self.assertEqual(
            mlx_llm_adapter.extract_json_object(raw_prose),
            {"topics": [{"name": "SMCC", "kind": "project"}]},
        )

        with self.assertRaises(ValueError):
            mlx_llm_adapter.extract_json_object("no json at all")

        prof = mlx_llm_adapter._sanitize_profile_output(
            {
                "category": "INVALID_CAT",
                "relevance": "CRITICAL",
                "summary": "  Cleaned summary  ",
                "entities": ["SMCC", "smcc", "Phase 2", "", "x" * 70],
                "extract_hints": {"has_actions": 1, "has_receipts": 0, "has_events": True},
                "rationale": "  Weekday work coordination  ",
            }
        )
        self.assertEqual(prof["category"], "personal")
        self.assertEqual(prof["relevance"], "low")
        self.assertEqual(prof["summary"], "Cleaned summary")
        self.assertEqual(prof["entities"], ["SMCC", "Phase 2"])
        self.assertEqual(
            prof["data_json"],
            {
                "extract_hints": {
                    "has_actions": True,
                    "has_receipts": False,
                    "has_events": True,
                },
                "rationale": "Weekday work coordination",
            },
        )

        allowed_jids = {"111001@g.us", "111002@g.us"}
        topics = mlx_llm_adapter._sanitize_topics_output(
            {
                "topics": [
                    {
                        "topic_id": "SMCC Project!",
                        "name": "SMCC",
                        "kind": "unknown_kind",
                        "summary": "Cross-chat SMCC stream",
                        "entities": ["SMCC", "smcc", "Design"],
                        "chats": [
                            {"chat_jid": "111001@g.us", "role": "design", "confidence": 1.8},
                            {"chat_jid": "999999@g.us", "role": "hallucinated", "confidence": 0.9},
                            {"chat_jid": "111002@g.us", "role": "site", "confidence": -0.3},
                        ],
                        "rationale": "Shared team and entity",
                    },
                    {
                        "topic_id": "SMCC Project!",
                        "name": "SMCC Duplicate Slug",
                        "kind": "PROJECT",
                        "summary": "Second topic with colliding slug",
                        "chats": [
                            {"chat_jid": "111002@g.us", "role": "lead", "confidence": "bad"},
                        ],
                    },
                    {
                        "topic_id": "ghost-topic",
                        "name": "Ghost Topic",
                        "kind": "other",
                        "chats": [
                            {"chat_jid": "888888@g.us", "role": "only-hallucinated", "confidence": 0.8},
                        ],
                    },
                ]
            },
            allowed_jids,
        )
        self.assertEqual(len(topics), 2)
        self.assertEqual(topics[0]["topic_id"], "smcc-project")
        self.assertEqual(topics[0]["kind"], "other")
        self.assertEqual(topics[0]["entities"], ["SMCC", "Design"])
        self.assertEqual(
            topics[0]["chats"],
            [
                {"chat_jid": "111001@g.us", "role": "design", "confidence": 1.0},
                {"chat_jid": "111002@g.us", "role": "site", "confidence": 0.0},
            ],
        )
        self.assertEqual(topics[1]["topic_id"], "smcc-project-2")
        self.assertEqual(topics[1]["kind"], "project")
        self.assertEqual(topics[1]["chats"][0]["confidence"], 0.7)

    def test_stage1_stage2_schema_pipeline_and_graph(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)

            self_jid = "900001@s.whatsapp.net"
            grp_a = "111001@g.us"
            grp_b = "111002@g.us"
            grp_mega = "111003@g.us"
            grp_noise = "111004@g.us"
            member_1_canon = "200001@s.whatsapp.net"
            member_1_lid = "200001@lid"
            member_2 = "200002@s.whatsapp.net"

            ts_base = datetime(2025, 2, 12, 10, 0, tzinfo=timezone.utc).timestamp()
            vconn = connect_vault(vault_dir)
            try:
                vconn.execute(
                    """
                    INSERT INTO sources (source_id, label, source_type, uri, account_jid, ingested_at)
                    VALUES ('src-1', 'Test Phone', 'backup', '/tmp/fake', ?, '2025-02-12T10:00:00Z')
                    """,
                    (self_jid,),
                )
                vconn.execute(
                    "INSERT INTO lid_mappings (lid_jid, canonical_jid) VALUES (?, ?)",
                    (member_1_lid, member_1_canon),
                )
                vconn.execute(
                    "INSERT INTO contacts (jid, display_name) VALUES (?, ?)",
                    (member_1_canon, "Alex Architect"),
                )
                vconn.execute(
                    "INSERT INTO contacts (jid, display_name) VALUES (?, ?)",
                    (member_2, "Bella Engineer"),
                )
                for cj, name, ts in (
                    (grp_a, "Alpha Design", ts_base + 100),
                    (grp_b, "Site Coordination", ts_base + 200),
                    (grp_mega, "Alumni Mega", ts_base + 300),
                    (grp_noise, "Daily Lunch Menu", ts_base + 400),
                ):
                    vconn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, 'group', ?)",
                        (cj, name, ts),
                    )

                # Group A & Group B share self_jid + member_1 (via lid_mappings in B) + member_2.
                for mjid in (self_jid, member_1_canon, member_2):
                    vconn.execute(
                        "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                        (grp_a, mjid),
                    )
                for mjid in (self_jid, member_1_lid, member_2):
                    vconn.execute(
                        "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                        (grp_b, mjid),
                    )
                # Mega-group has 42 active non-self members (> 40), including member_1_canon and member_2.
                vconn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                    (grp_mega, self_jid),
                )
                vconn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                    (grp_mega, member_1_canon),
                )
                vconn.execute(
                    "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                    (grp_mega, member_2),
                )
                for idx in range(40):
                    vconn.execute(
                        "INSERT INTO group_members (chat_jid, member_jid, is_active) VALUES (?, ?, 1)",
                        (grp_mega, f"30{idx:04d}@s.whatsapp.net"),
                    )

                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, msg_type, text) VALUES (?, 'STZ-A1', ?, 1, NULL, 0, ?)",
                    (grp_a, ts_base + 100, "SMCC façade drawings updated"),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, msg_type, text) VALUES (?, 'STZ-B1', ?, 0, ?, 0, ?)",
                    (grp_b, ts_base + 200, member_1_lid, "SMCC site inspection tomorrow"),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, msg_type, text) VALUES (?, 'STZ-M1', ?, 0, ?, 0, ?)",
                    (grp_mega, ts_base + 300, member_2, "Annual alumni dinner RSVP"),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text) VALUES (?, 'STZ-N1', ?, 0, '400001@s.whatsapp.net', 'Lunch Bot', 0, ?)",
                    (grp_noise, ts_base + 400, "Today lunch menu: roast duck rice"),
                )
                vconn.commit()
            finally:
                vconn.close()

            db_path = init_enrich_db(vault_dir)
            self.assertEqual(os.stat(db_path).st_mode & 0o777, 0o600)

            econn = connect_enrich(vault_dir)
            try:
                tables = {
                    r[0]
                    for r in econn.execute(
                        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
                    ).fetchall()
                }
                self.assertTrue(
                    {"chat_profiles", "chat_profiles_fts", "topic_clusters", "topic_chats", "topic_clusters_fts"}.issubset(tables)
                )
                self.assertFalse(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": grp_a,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "error": "adapter failed",
                        },
                    )
                )
                self.assertFalse(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": grp_a,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "bogus_category",
                            "relevance": "high",
                        },
                    )
                )
                self.assertFalse(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": grp_a,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "bogus_rel",
                        },
                    )
                )
            finally:
                econn.close()

            pending_all = pending_profile_chats(vault_dir)
            self.assertEqual(len(pending_all), 4)

            def fake_profile_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for req in reqs:
                    cj = req["chat_jid"]
                    if cj == grp_a:
                        row = {
                            "chat_jid": cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "SMCC 建築設計團隊協調與圖紙審閱。",
                            "entities": ["SMCC", "Façade"],
                            "data_json": {
                                "extract_hints": {"has_actions": True, "has_receipts": False, "has_events": True},
                                "rationale": "Active work coordination",
                            },
                            "elapsed_ms": 120,
                        }
                    elif cj == grp_b:
                        row = {
                            "chat_jid": cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "SMCC site coordination and inspection updates.",
                            "entities": ["SMCC"],
                            "data_json": {
                                "extract_hints": {"has_actions": True, "has_receipts": False, "has_events": True},
                                "rationale": "Site schedule updates",
                            },
                            "elapsed_ms": 110,
                        }
                    elif cj == grp_mega:
                        row = {
                            "chat_jid": cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "community_banter",
                            "relevance": "low",
                            "summary": "Large alumni event announcements.",
                            "entities": ["Alumni"],
                            "data_json": {"extract_hints": {}, "rationale": "Large passive group"},
                            "elapsed_ms": 90,
                        }
                    else:
                        row = {
                            "chat_jid": cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "broadcast_info",
                            "relevance": "noise",
                            "summary": "Daily restaurant menu broadcast.",
                            "entities": [],
                            "data_json": {"extract_hints": {}, "rationale": "Menu bot"},
                            "elapsed_ms": 60,
                        }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            prof_res = run_profile_chats(vault_dir, runner=fake_profile_runner)
            self.assertEqual(prof_res["pending"], 4)
            self.assertEqual(prof_res["written"], 4)
            self.assertEqual(prof_res["errors"], 0)

            self.assertEqual(pending_profile_chats(vault_dir), [])
            self.assertEqual(len(pending_profile_chats(vault_dir, refresh=True)), 4)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                fts_en = econn.execute(
                    "SELECT p.chat_jid FROM chat_profiles_fts f JOIN chat_profiles p ON p.rowid = f.rowid WHERE chat_profiles_fts MATCH ?",
                    (_fts_escape_query("inspection"),),
                ).fetchall()
                self.assertEqual([r["chat_jid"] for r in fts_en], [grp_b])

                fts_cjk = econn.execute(
                    "SELECT p.chat_jid FROM chat_profiles_fts f JOIN chat_profiles p ON p.rowid = f.rowid WHERE chat_profiles_fts MATCH ?",
                    (_fts_escape_query("建築設計"),),
                ).fetchall()
                self.assertEqual([r["chat_jid"] for r in fts_cjk], [grp_a])
            finally:
                econn.close()

            nodes, edges = build_topic_candidate_graph(vault_dir)
            node_map = {n["chat_jid"]: n for n in nodes}
            self.assertEqual(set(node_map.keys()), {grp_a, grp_b, grp_mega})
            self.assertNotIn(grp_noise, node_map)
            self.assertEqual(node_map[grp_a]["member_count"], 2)
            self.assertEqual(node_map[grp_b]["member_count"], 2)
            self.assertEqual(node_map[grp_mega]["member_count"], 42)

            self.assertEqual(len(edges), 1)
            self.assertEqual({edges[0]["a"], edges[0]["b"]}, {grp_a, grp_b})
            self.assertEqual(edges[0]["shared_entities"], ["smcc"])
            self.assertEqual(edges[0]["shared_members"], 2)
            self.assertEqual(edges[0]["member_jaccard"], 1.0)

            def fake_topic_runner_v1(cmd, reqs, extra_env=None):
                return (
                    [
                        {
                            "task": "cluster_topics",
                            "engine": DEFAULT_LLM_ENGINE,
                            "elapsed_ms": 200,
                            "topics": [
                                {
                                    "topic_id": "smcc",
                                    "name": "SMCC",
                                    "kind": "project",
                                    "summary": "SMCC 建築設計與地盤協調項目。",
                                    "entities": ["SMCC", "Façade"],
                                    "chats": [
                                        {"chat_jid": grp_a, "role": "Design", "confidence": 0.95},
                                        {"chat_jid": grp_b, "role": "Site", "confidence": 0.9},
                                    ],
                                    "rationale": "Shared SMCC entity and core team",
                                }
                            ],
                        }
                    ],
                    [],
                )

            topic_res1 = run_topic_clustering(vault_dir, runner=fake_topic_runner_v1)
            self.assertEqual(topic_res1["profiled_non_noise"], 3)
            self.assertEqual(topic_res1["candidate_edges"], 1)
            self.assertEqual(topic_res1["topics_written"], 1)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                t_fts_cjk = econn.execute(
                    "SELECT t.topic_id FROM topic_clusters_fts f JOIN topic_clusters t ON t.rowid = f.rowid WHERE topic_clusters_fts MATCH ?",
                    (_fts_escape_query("地盤協調"),),
                ).fetchall()
                self.assertEqual([r["topic_id"] for r in t_fts_cjk], ["smcc"])
            finally:
                econn.close()

            # Erroring clustering run must preserve previously persisted topics.
            def fake_topic_runner_err(cmd, reqs, extra_env=None):
                return [], [{"error": "model crashed"}]

            topic_err = run_topic_clustering(vault_dir, runner=fake_topic_runner_err)
            self.assertEqual(topic_err["topics_written"], 0)
            self.assertEqual(topic_err["errors"], 1)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                preserved = econn.execute("SELECT topic_id FROM topic_clusters").fetchall()
                self.assertEqual([r["topic_id"] for r in preserved], ["smcc"])
            finally:
                econn.close()

            # Successful re-run atomically replaces old topics.
            def fake_topic_runner_v2(cmd, reqs, extra_env=None):
                return (
                    [
                        {
                            "task": "cluster_topics",
                            "engine": DEFAULT_LLM_ENGINE,
                            "elapsed_ms": 180,
                            "topics": [
                                {
                                    "topic_id": "smcc-v2",
                                    "name": "SMCC Project",
                                    "kind": "project",
                                    "summary": "Updated SMCC cross-chat stream.",
                                    "entities": ["SMCC"],
                                    "chats": [
                                        {"chat_jid": grp_a, "role": "Design", "confidence": 0.96},
                                        {"chat_jid": grp_b, "role": "Site", "confidence": 0.91},
                                    ],
                                    "rationale": "Updated cluster",
                                }
                            ],
                        }
                    ],
                    [],
                )

            topic_res2 = run_topic_clustering(vault_dir, runner=fake_topic_runner_v2)
            self.assertEqual(topic_res2["topics_written"], 1)
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                replaced = econn.execute("SELECT topic_id FROM topic_clusters").fetchall()
                self.assertEqual([r["topic_id"] for r in replaced], ["smcc-v2"])
                linked_chats = econn.execute("SELECT topic_id, chat_jid FROM topic_chats ORDER BY chat_jid").fetchall()
                self.assertEqual([(r["topic_id"], r["chat_jid"]) for r in linked_chats], [("smcc-v2", grp_a), ("smcc-v2", grp_b)])
            finally:
                econn.close()

            st = enrich_status(vault_dir)
            self.assertEqual(st["total_chat_profiles"], 4)
            self.assertEqual(st["profiles_by_relevance"], {"high": 2, "low": 1, "noise": 1})
            self.assertEqual(
                st["profiles_by_category"],
                {"work_project": 2, "community_banter": 1, "broadcast_info": 1},
            )
            self.assertEqual(st["total_topics"], 1)

    def test_layered_reader_and_http_topics_profiles_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vault_dir = tmp / "vault"
            init_vault_db(vault_dir)

            chat_a = "121001@g.us"
            chat_b = "121002@g.us"
            chat_c = "121003@s.whatsapp.net"
            chat_d = "121004@g.us"
            ts_base = datetime(2025, 2, 14, 9, 0, tzinfo=timezone.utc).timestamp()

            vconn = connect_vault(vault_dir)
            try:
                for cj, name, ctype, lts in (
                    (chat_a, "SMCC Design", "group", ts_base + 100),
                    (chat_b, "SMCC Site", "group", ts_base + 200),
                    (chat_c, "Home Bills", "dm", ts_base + 500),
                    (chat_d, "Food Promos", "group", ts_base + 600),
                ):
                    vconn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts, message_count) VALUES (?, ?, ?, ?, 10)",
                        (cj, name, ctype, lts),
                    )
                vconn.commit()
            finally:
                vconn.close()

            # Older Slice 1/2-style enrich.sqlite without chat_profiles / topic_clusters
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
                    """
                    CREATE TABLE thread_enrichments (
                        chat_jid TEXT NOT NULL,
                        window_key TEXT NOT NULL,
                        task TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        lang TEXT,
                        text TEXT,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (chat_jid, window_key, task, engine)
                    )
                    """
                )
                sconn.commit()
            finally:
                sconn.close()

            with LayeredVaultReader(vault_dir) as reader:
                empty_prof = reader.list_chat_profiles()
                self.assertFalse(empty_prof["has_enrich"])
                self.assertEqual(empty_prof["total"], 0)
                self.assertEqual(empty_prof["counts_by_relevance"], {"high": 0, "medium": 0, "low": 0, "noise": 0})
                self.assertEqual(empty_prof["counts_by_category"], {})
                self.assertEqual(empty_prof["items"], [])

                empty_topics = reader.list_topics()
                self.assertFalse(empty_topics["has_enrich"])
                self.assertEqual(empty_topics["total"], 0)
                self.assertEqual(empty_topics["multi_chat_count"], 0)
                self.assertEqual(empty_topics["linked_chats_count"], 0)
                self.assertEqual(empty_topics["profiled_chats_count"], 0)
                self.assertEqual(empty_topics["counts_by_kind"], {})
                self.assertEqual(empty_topics["items"], [])

            # Upgrade to full Stage 1 + Stage 2 schema and populate data
            init_enrich_db(vault_dir)
            econn = connect_enrich(vault_dir)
            try:
                for row in (
                    {
                        "chat_jid": chat_a,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "SMCC architectural design stream",
                        "entities": ["SMCC", "Façade"],
                        "data_json": {"extract_hints": {"has_actions": True}, "rationale": "Design lead"},
                    },
                    {
                        "chat_jid": chat_b,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "work_project",
                        "relevance": "medium",
                        "summary": "SMCC site inspection notes",
                        "entities": ["SMCC"],
                        "data_json": {"extract_hints": {"has_events": True}, "rationale": "Site team"},
                    },
                    {
                        "chat_jid": chat_c,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "finance_admin",
                        "relevance": "low",
                        "summary": "Monthly utility bills",
                        "entities": ["CLP"],
                        "data_json": {"extract_hints": {"has_receipts": True}, "rationale": "Bills"},
                    },
                    {
                        "chat_jid": chat_d,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "broadcast_info",
                        "relevance": "noise",
                        "summary": "Restaurant coupons",
                        "entities": [],
                        "data_json": {"extract_hints": {}, "rationale": "Promo"},
                    },
                ):
                    self.assertTrue(upsert_chat_profile(econn, row))

                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "smcc-stream",
                            "name": "SMCC",
                            "kind": "project",
                            "summary": "Cross-chat SMCC design and site coordination",
                            "entities": ["SMCC"],
                            "chats": [
                                {"chat_jid": chat_a, "role": "Design", "confidence": 0.95},
                                {"chat_jid": chat_b, "role": "Site", "confidence": 0.9},
                            ],
                            "rationale": "Shared SMCC scope",
                        },
                        {
                            "topic_id": "home-bills",
                            "name": "Household Bills",
                            "kind": "finance",
                            "summary": "Electricity and water bill tracking",
                            "entities": ["CLP"],
                            "chats": [
                                {"chat_jid": chat_c, "role": "Billing", "confidence": 0.88},
                            ],
                            "rationale": "Single-chat finance stream",
                        },
                    ],
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault_dir) as reader:
                prof_all = reader.list_chat_profiles()
                self.assertTrue(prof_all["has_enrich"])
                self.assertEqual(prof_all["total"], 4)
                self.assertEqual([it["relevance"] for it in prof_all["items"]], ["high", "medium", "low", "noise"])
                self.assertEqual([t["topic_id"] for t in prof_all["items"][0]["topics"]], ["smcc-stream"])
                self.assertEqual(
                    [it["chat_jid"] for it in reader.list_chat_profiles(sort="date_desc")["items"]],
                    [chat_d, chat_c, chat_b, chat_a],
                )
                self.assertEqual(
                    [it["chat_jid"] for it in reader.list_chat_profiles(sort="date_asc")["items"]],
                    [chat_a, chat_b, chat_c, chat_d],
                )
                self.assertEqual(
                    [it["relevance"] for it in reader.list_chat_profiles(sort="bogus")["items"]],
                    ["high", "medium", "low", "noise"],
                )

                # counts_by_relevance and counts_by_category computed BEFORE relevance/category filters
                prof_filtered = reader.list_chat_profiles(relevance="high")
                self.assertEqual(prof_filtered["total"], 1)
                self.assertEqual(prof_filtered["items"][0]["chat_jid"], chat_a)
                self.assertEqual(prof_filtered["counts_by_relevance"], {"high": 1, "medium": 1, "low": 1, "noise": 1})
                self.assertEqual(
                    prof_filtered["counts_by_category"],
                    {"work_project": 2, "broadcast_info": 1, "finance_admin": 1},
                )

                prof_q = reader.list_chat_profiles(q="SMCC")
                self.assertEqual(prof_q["total"], 2)
                self.assertEqual({it["chat_jid"] for it in prof_q["items"]}, {chat_a, chat_b})

                topics_all = reader.list_topics()
                self.assertTrue(topics_all["has_enrich"])
                self.assertEqual(topics_all["total"], 2)
                self.assertEqual(topics_all["multi_chat_count"], 1)
                self.assertEqual(topics_all["linked_chats_count"], 3)
                self.assertEqual(topics_all["profiled_chats_count"], 4)
                self.assertEqual(topics_all["counts_by_kind"], {"finance": 1, "project": 1})
                # Multi-chat topic sorted first even though home-bills has newer last_post_ts
                self.assertEqual([it["topic_id"] for it in topics_all["items"]], ["smcc-stream", "home-bills"])
                self.assertEqual(
                    [it["topic_id"] for it in reader.list_topics(sort="date_desc")["items"]],
                    ["home-bills", "smcc-stream"],
                )
                self.assertEqual(
                    [it["topic_id"] for it in reader.list_topics(sort="date_asc")["items"]],
                    ["smcc-stream", "home-bills"],
                )
                self.assertEqual(
                    [it["topic_id"] for it in reader.list_topics(sort="bogus")["items"]],
                    ["smcc-stream", "home-bills"],
                )

                topics_kind = reader.list_topics(kind="finance")
                self.assertEqual(topics_kind["counts_by_kind"], {"finance": 1, "project": 1})
                self.assertEqual(topics_kind["total"], 1)
                self.assertEqual(topics_kind["items"][0]["topic_id"], "home-bills")

                topics_q = reader.list_topics(q="Design")
                self.assertEqual([it["topic_id"] for it in topics_q["items"]], ["smcc-stream"])

            server = create_server(
                vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=tmp / "locations.json",
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def _get_json(path: str) -> tuple[int, dict[str, Any]]:
                    with urllib.request.urlopen(f"{base}{path}", timeout=10) as resp:
                        return resp.status, json.loads(resp.read())

                st_t, body_t = _get_json("/api/enrichments/topics?kind=project")
                self.assertEqual(st_t, 200)
                self.assertTrue(body_t["has_enrich"])
                self.assertEqual(body_t["multi_chat_count"], 1)
                self.assertEqual(body_t["linked_chats_count"], 3)
                self.assertEqual(body_t["profiled_chats_count"], 4)
                self.assertEqual(body_t["counts_by_kind"], {"finance": 1, "project": 1})
                self.assertEqual([it["topic_id"] for it in body_t["items"]], ["smcc-stream"])

                st_p, body_p = _get_json("/api/enrichments/profiles?relevance=medium&q=SMCC")
                self.assertEqual(st_p, 200)
                self.assertTrue(body_p["has_enrich"])
                self.assertEqual(body_p["total"], 1)
                self.assertEqual(body_p["counts_by_relevance"], {"high": 1, "medium": 1, "low": 0, "noise": 0})
                self.assertEqual(body_p["counts_by_category"], {"work_project": 2})
                self.assertEqual(body_p["items"][0]["chat_jid"], chat_b)

                st_td, body_td = _get_json("/api/enrichments/topics?sort=date_desc")
                self.assertEqual(st_td, 200)
                self.assertEqual([it["topic_id"] for it in body_td["items"]], ["home-bills", "smcc-stream"])

                st_pd, body_pd = _get_json("/api/enrichments/profiles?sort=date_desc")
                self.assertEqual(st_pd, 200)
                self.assertEqual([it["chat_jid"] for it in body_pd["items"]], [chat_d, chat_c, chat_b, chat_a])

                st_pa, body_pa = _get_json("/api/enrichments/profiles?sort=date_asc")
                self.assertEqual(st_pa, 200)
                self.assertEqual([it["chat_jid"] for it in body_pa["items"]], [chat_a, chat_b, chat_c, chat_d])
            finally:
                server.shutdown()
                server.server_close()

    def test_sort_nulls_and_empty_dates_last(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vault_dir = tmp / "vault"
            init_vault_db(vault_dir)
            chat_dated = "131001@s.whatsapp.net"
            chat_null = "131002@s.whatsapp.net"

            vconn = connect_vault(vault_dir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts, message_count) VALUES (?, 'Dated Chat', 'dm', 1000.0, 5)",
                    (chat_dated,),
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts, message_count) VALUES (?, 'Null TS Chat', 'dm', NULL, 0)",
                    (chat_null,),
                )
                vconn.commit()
            finally:
                vconn.close()

            init_enrich_db(vault_dir)
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    """
                    INSERT INTO thread_enrichments
                        (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, '', 'receipt', 'apple-fm-26', 'en', 'Undated receipt', ?, 10, '2025-02-01T00:00:00Z')
                    """,
                    (
                        chat_dated,
                        json.dumps({"receipts": [{"merchant": "EmptyDate", "date": "", "currency": "USD", "total": 5.0}]}),
                    ),
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": chat_dated,
                        "window_key": "2025-02",
                        "task": "receipt",
                        "engine": "apple-fm-26",
                        "lang": "en",
                        "text": "Dated receipt",
                        "data_json": {"receipts": [{"merchant": "DatedShop", "date": "2025-02-01", "currency": "USD", "total": 10.0}]},
                    },
                )
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": chat_dated,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "personal",
                        "relevance": "low",
                        "summary": "Dated chat",
                    },
                )
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": chat_null,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "personal",
                        "relevance": "high",
                        "summary": "Null ts chat",
                    },
                )
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "t-dated",
                            "name": "Dated Topic",
                            "kind": "other",
                            "summary": "Has ts",
                            "chats": [{"chat_jid": chat_dated, "role": "Main", "confidence": 0.9}],
                        },
                        {
                            "topic_id": "t-null",
                            "name": "Null Topic",
                            "kind": "other",
                            "summary": "No ts",
                            "chats": [{"chat_jid": chat_null, "role": "Main", "confidence": 0.9}],
                        },
                    ],
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault_dir) as reader:
                self.assertEqual(
                    [it["merchant"] for it in reader.list_receipts(sort="date_asc")["items"]],
                    ["DatedShop", "EmptyDate"],
                )
                self.assertEqual(
                    [it["merchant"] for it in reader.list_receipts(sort="date_desc")["items"]],
                    ["DatedShop", "EmptyDate"],
                )
                for sort_mode in ("date_asc", "date_desc"):
                    self.assertEqual(
                        [it["chat_jid"] for it in reader.list_chat_profiles(sort=sort_mode)["items"]],
                        [chat_dated, chat_null],
                    )
                    self.assertEqual(
                        [it["topic_id"] for it in reader.list_topics(sort=sort_mode)["items"]],
                        ["t-dated", "t-null"],
                    )


class TestEnrichStagedStage3(unittest.TestCase):
    def test_receipt_anchors_and_neighbor_expansion_and_zero_anchor_skip(self) -> None:
        # 1) Unit check on find_receipt_anchor_indices across media OCR, media labels, PDF, and payment-proof cues
        sha_ocr = "1" * 64
        sha_lbl = "2" * 64
        sha_menu = "3" * 64
        sha_pdf = "4" * 64
        msgs_probe = [
            {"stanza_id": "S0", "text": "Dinner might cost $500 later"},  # casual $500 chatter -> NOT anchor
            {"stanza_id": "S1", "text": "Menu: Espresso $40, Latte $45", "media_mime": "image/jpeg", "media_sha256": sha_menu},  # menu label only -> NOT anchor
            {"stanza_id": "S2", "media_mime": "image/jpeg", "media_sha256": sha_ocr, "_ocr_text": "CAFE RECEIPT TOTAL 128.50"},  # OCR digit/receipt cue -> anchor
            {"stanza_id": "S3", "media_mime": "image/jpeg", "media_sha256": sha_lbl},  # document/receipt label -> anchor
            {"stanza_id": "S4", "media_mime": "application/pdf", "media_filename": "invoice_feb.pdf", "media_sha256": sha_pdf},  # PDF attachment -> anchor
            {"stanza_id": "S5", "text": "Sent via FPS just now"},  # payment-proof cue -> anchor
            {"stanza_id": "S6", "text": "收據在此"},  # CJK payment-proof cue -> anchor
            {"stanza_id": "S7", "text": "I already paid the deposit"},  # English paid cue -> anchor
        ]
        anchors = find_receipt_anchor_indices(
            msgs_probe,
            media_labels_by_sha={sha_menu: {"menu"}, sha_lbl: {"receipt"}},
        )
        self.assertEqual(anchors, [2, 3, 4, 5, 6, 7])

        # 2) Vault integration: ±3 neighbor expansion + 0-anchor empty pack + run_thread_enrich skip
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            chat_anchor = "610001@g.us"
            chat_chatter = "610002@s.whatsapp.net"
            ts_base = datetime(2025, 3, 1, 8, 0, tzinfo=timezone.utc).timestamp()

            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                    (chat_anchor, "Office Procurement", "group", ts_base + 40000),
                )
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                    (chat_chatter, "Casual Friend", "dm", ts_base + 5000),
                )
                # 11 messages spaced 1 hour apart (> 600s burst_s) with one anchor at index 5
                for idx in range(11):
                    txt = "FPS transferred HK$320 for stationery" if idx == 5 else f"Chit chat turn {idx}"
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_anchor, f"STZ-A-{idx:02d}", ts_base + idx * 3600, "Pat", txt),
                    )
                # 0-anchor chat with casual $500 chatter
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_chatter, "STZ-C-01", ts_base + 100, "Sam", "That new monitor is like $500 maybe"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_chatter, "STZ-C-02", ts_base + 200, "Sam", "Menu: Coffee $45, Toast $30"),
                )
                conn.commit()
            finally:
                conn.close()

            reqs = pending_thread_windows(
                vault_dir,
                task="receipt",
                engine=DEFAULT_LLM_ENGINE,
            )
            by_chat = {r["chat_jid"]: r for r in reqs}
            self.assertEqual(set(by_chat.keys()), {chat_anchor, chat_chatter})

            anchor_req = by_chat[chat_anchor]
            self.assertEqual(anchor_req["receipt_anchor_count"], 1)
            self.assertEqual(
                [m["stanza_id"] for m in anchor_req["messages"]],
                [f"STZ-A-{idx:02d}" for idx in range(2, 9)],
            )
            self.assertTrue(anchor_req["truncated"])

            chatter_req = by_chat[chat_chatter]
            self.assertEqual(chatter_req["receipt_anchor_count"], 0)
            self.assertEqual(chatter_req["messages"], [])

            # First run run_thread_enrich on ONLY the 0-anchor chat -> runner must NOT be invoked
            runner_calls: list[list[str]] = []

            def fake_runner(cmd, batch_reqs, extra_env=None, on_result=None):
                runner_calls.append([r["chat_jid"] for r in batch_reqs])
                out = []
                for r in batch_reqs:
                    row = {
                        "chat_jid": r["chat_jid"],
                        "window_key": r["window_key"],
                        "task": "receipt",
                        "engine": r["engine"],
                        "lang": "en",
                        "data_json": {
                            "receipts": [
                                {
                                    "merchant": "Office Mart",
                                    "date": "2025-03-01",
                                    "currency": "HKD",
                                    "total": 320,
                                    "payer": "Pat",
                                    "category": "supplies",
                                    "summary": "Stationery via FPS",
                                    "stanza_id": "STZ-A-05",
                                }
                            ]
                        },
                        "elapsed_ms": 25,
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["/bin/echo"], {}, None)):
                res_zero = run_thread_enrich(
                    vault_dir,
                    engines=[DEFAULT_LLM_ENGINE],
                    tasks=["receipt"],
                    chat_jid=chat_chatter,
                    runner=fake_runner,
                )
            self.assertEqual(runner_calls, [])
            eng_zero = res_zero["engines"][DEFAULT_LLM_ENGINE]
            self.assertEqual(eng_zero["skipped_no_anchors"], 1)
            self.assertEqual(eng_zero["written"], 1)
            self.assertEqual(res_zero["total_errors"], 0)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                row_zero = econn.execute(
                    "SELECT data_json FROM thread_enrichments WHERE chat_jid = ? AND task = 'receipt' AND engine = ?",
                    (chat_chatter, DEFAULT_LLM_ENGINE),
                ).fetchone()
                self.assertIsNotNone(row_zero)
                parsed_zero = json.loads(row_zero["data_json"])
                self.assertEqual(parsed_zero["receipts"], [])
                self.assertEqual(parsed_zero["skipped_reason"], "no_receipt_anchors")
            finally:
                econn.close()

            # Second run across all chats: 0-anchor chat already done, anchored chat invokes runner once
            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["/bin/echo"], {}, None)):
                res_anchor = run_thread_enrich(
                    vault_dir,
                    engines=[DEFAULT_LLM_ENGINE],
                    tasks=["receipt"],
                    runner=fake_runner,
                )
            self.assertEqual(runner_calls, [[chat_anchor]])
            self.assertEqual(res_anchor["engines"][DEFAULT_LLM_ENGINE]["skipped_no_anchors"], 0)
            self.assertEqual(res_anchor["engines"][DEFAULT_LLM_ENGINE]["written"], 1)

    def test_stage1_auto_gating_on_pending_thread_windows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            init_enrich_db(vault_dir)
            ts_base = datetime(2025, 3, 5, 10, 0, tzinfo=timezone.utc).timestamp()

            chats = {
                "high": ("620001@g.us", "Core Project"),
                "low": ("620002@g.us", "Weekend Banter"),
                "bcast_med": ("620003@g.us", "Building Notices"),
                "bcast_noise": ("620004@g.us", "Spam Deals"),
                "unprofiled": ("620005@s.whatsapp.net", "New Contact"),
            }

            conn = connect_vault(vault_dir)
            try:
                for idx, (cj, name) in enumerate(chats.values()):
                    conn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                        (cj, name, "group" if cj.endswith("@g.us") else "dm", ts_base + idx * 10),
                    )
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (cj, f"STZ-G-{idx}", ts_base + idx * 10, "Alex", "Paid invoice HK$150 for review"),
                    )
                conn.commit()
            finally:
                conn.close()

            econn = connect_enrich(vault_dir)
            try:
                for cj, cat, rel in (
                    (chats["high"][0], "work_project", "high"),
                    (chats["low"][0], "community_banter", "low"),
                    (chats["bcast_med"][0], "broadcast_info", "medium"),
                    (chats["bcast_noise"][0], "broadcast_info", "noise"),
                ):
                    self.assertTrue(
                        upsert_chat_profile(
                            econn,
                            {
                                "chat_jid": cj,
                                "engine": DEFAULT_LLM_ENGINE,
                                "category": cat,
                                "relevance": rel,
                                "summary": f"Profile {cat}/{rel}",
                            },
                        )
                    )
                econn.commit()
            finally:
                econn.close()

            # Default gating (chat_jid=None, include_low=False)
            min_default = {
                r["chat_jid"]
                for r in pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE)
            }
            self.assertEqual(min_default, {chats["high"][0], chats["bcast_med"][0], chats["unprofiled"][0]})

            act_default = {
                r["chat_jid"]
                for r in pending_thread_windows(vault_dir, task="actions", engine=DEFAULT_LLM_ENGINE)
            }
            self.assertEqual(act_default, {chats["high"][0], chats["unprofiled"][0]})

            rcpt_default = {
                r["chat_jid"]
                for r in pending_thread_windows(vault_dir, task="receipt", engine=DEFAULT_LLM_ENGINE)
            }
            self.assertEqual(rcpt_default, {chats["high"][0], chats["unprofiled"][0]})

            # Explicit chat_jid overrides gating for noise / low / broadcast_info
            for gated_key in ("low", "bcast_med", "bcast_noise"):
                explicit = pending_thread_windows(
                    vault_dir,
                    task="receipt",
                    engine=DEFAULT_LLM_ENGINE,
                    chat_jid=chats[gated_key][0],
                )
                self.assertEqual([r["chat_jid"] for r in explicit], [chats[gated_key][0]])

            # include_low=True overrides all profile gating
            rcpt_all = {
                r["chat_jid"]
                for r in pending_thread_windows(
                    vault_dir,
                    task="receipt",
                    engine=DEFAULT_LLM_ENGINE,
                    include_low=True,
                )
            }
            self.assertEqual(rcpt_all, {cj for cj, _ in chats.values()})

    def test_mlx_llm_adapter_stage3_currency_and_ref_sanitizers(self) -> None:
        cases = [
            ("HK$", "HKD"),
            ("港幣", "HKD"),
            ("hkd", "HKD"),
            ("US$", "USD"),
            ("RMB", "CNY"),
            ("¥", "CNY"),
            ("JP¥", "JPY"),
            ("円", "JPY"),
            ("NT$", "TWD"),
            ("MOP$", "MOP"),
            ("€", "EUR"),
            ("£", "GBP"),
            (None, None),
            ("", None),
            ("   ", None),
        ]
        for raw, expected in cases:
            self.assertEqual(mlx_llm_adapter.normalize_currency(raw), expected, msg=f"raw={raw!r}")

        ref_map_m = {"M1": "STZ-1", "M2": "STZ-2"}

        min_data, min_text = mlx_llm_adapter._sanitize_minutes_output(
            {
                "title": "Design Sync",
                "summary": "Confirmed façade schedule",
                "key_points": [
                    {"text": "Approved drawings", "refs": ["M1", "M99", "M1"]},
                    {"text": "", "refs": ["M2"]},
                ],
                "decisions": [{"text": "Proceed with tender", "refs": ["M2", "BAD"]}],
                "open_questions": [{"text": "Sample ETA?", "refs": ["UNKNOWN"]}],
            },
            ref_map_m,
        )
        self.assertEqual(min_data["key_points"], [{"text": "Approved drawings", "stanza_ids": ["STZ-1"]}])
        self.assertEqual(min_data["decisions"], [{"text": "Proceed with tender", "stanza_ids": ["STZ-2"]}])
        self.assertEqual(min_data["open_questions"], [{"text": "Sample ETA?", "stanza_ids": []}])
        self.assertIn("Design Sync", min_text)

        act_data, act_text = mlx_llm_adapter._sanitize_actions_output(
            {
                "items": [
                    {
                        "ref": "M1",
                        "kind": "task",
                        "title": "Send CAD files",
                        "owner": "Alice",
                        "due_or_start": "2025-03-10",
                        "location": "Studio",
                        "notes": "Rev B",
                    },
                    {
                        "ref": "M999",
                        "kind": "task",
                        "title": "Should be dropped",
                    },
                ]
            },
            ref_map_m,
        )
        self.assertEqual(len(act_data["items"]), 1)
        self.assertEqual(act_data["items"][0]["stanza_id"], "STZ-1")
        self.assertIn("Send CAD files", act_text)

        rcpt_data, rcpt_text = mlx_llm_adapter._sanitize_receipt_output(
            {
                "receipts": [
                    {
                        "ref": "M2",
                        "merchant": "Pacific Hardware",
                        "date": "2025-03-04",
                        "currency": "HK$",
                        "total": "1,280.50",
                        "payer": "Bob",
                        "category": "supplies",
                        "summary": "Fasteners",
                    },
                    {
                        "ref": "BAD-REF",
                        "merchant": "Ghost Vendor",
                        "currency": "HK$",
                        "total": 99,
                    },
                ]
            },
            ref_map_m,
        )
        self.assertEqual(len(rcpt_data["receipts"]), 1)
        self.assertEqual(rcpt_data["receipts"][0]["stanza_id"], "STZ-2")
        self.assertEqual(rcpt_data["receipts"][0]["currency"], "HKD")
        self.assertEqual(rcpt_data["receipts"][0]["total"], 1280.5)
        self.assertEqual(rcpt_data["receipts"][0]["payer"], "Bob")
        self.assertIn("HKD", rcpt_text)

        brief_ref_map = {
            "C1M1": {"chat_jid": "630001@g.us", "stanza_id": "STZ-A1"},
            "C2M1": {"chat_jid": "630002@s.whatsapp.net", "stanza_id": "STZ-B1"},
        }
        brief_data, brief_text = mlx_llm_adapter._sanitize_topic_briefing_output(
            {
                "title": "SMCC Monthly Briefing",
                "summary": "Design and site progress",
                "key_updates": [
                    {"date": "2025-03-05", "text": "Façade approved", "refs": ["C1M1", "C9M9"]},
                ],
                "decisions": [
                    {"text": "Lock vendor A", "refs": ["C2M1", "NOPE"]},
                ],
                "open_questions": [
                    {"text": "Delivery slot?", "refs": ["BAD"]},
                ],
            },
            brief_ref_map,
        )
        self.assertEqual(
            brief_data["key_updates"],
            [{"date": "2025-03-05", "text": "Façade approved", "refs": [{"chat_jid": "630001@g.us", "stanza_id": "STZ-A1"}]}],
        )
        self.assertEqual(
            brief_data["decisions"],
            [{"text": "Lock vendor A", "refs": [{"chat_jid": "630002@s.whatsapp.net", "stanza_id": "STZ-B1"}]}],
        )
        self.assertEqual(brief_data["open_questions"], [{"text": "Delivery slot?", "refs": []}])
        self.assertIn("SMCC Monthly Briefing", brief_text)

    def test_topic_briefings_schema_runner_and_api_detail_filters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vault_dir = tmp / "vault"
            init_vault_db(vault_dir)
            db_path = init_enrich_db(vault_dir)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            chat_a = "640001@g.us"
            chat_b = "640002@s.whatsapp.net"
            chat_noise = "640003@g.us"
            ts_base = datetime(2025, 3, 12, 9, 0, tzinfo=timezone.utc).timestamp()

            conn = connect_vault(vault_dir)
            try:
                for cj, name, ctype in (
                    (chat_a, "SMCC Design Group", "group"),
                    (chat_b, "Site Lead Bob", "dm"),
                    (chat_noise, "Promo Spam", "group"),
                ):
                    conn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                        (cj, name, ctype, ts_base + 300),
                    )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_a, "STZ-TA-1", ts_base + 10, "Alice", "Approved curtain wall spec and ordered bolts"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_b, "STZ-TB-1", ts_base + 20, "Bob", "Site crane scheduled for Tuesday morning"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_noise, "STZ-TN-1", ts_base + 30, "Bot", "Buy discount vouchers today"),
                )
                conn.commit()
            finally:
                conn.close()

            econn = connect_enrich(vault_dir)
            try:
                self.assertTrue(has_topic_briefings_table(econn))
                cols = {r[1] for r in econn.execute("PRAGMA table_info(topic_briefings)").fetchall()}
                self.assertTrue(
                    {"topic_id", "window_key", "engine", "lang", "text", "data_json", "elapsed_ms", "created_at"}.issubset(cols)
                )

                # Direct FTS5 trigram test (EN + >=3-char CJK)
                self.assertTrue(
                    upsert_topic_briefing(
                        econn,
                        {
                            "topic_id": "fts-probe",
                            "window_key": "2025-03",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "zh-Hant",
                            "text": "幕牆工程進度報告 curtainwall milestone",
                            "data_json": {"title": "Probe", "summary": "幕牆工程進度報告"},
                        },
                    )
                )
                econn.commit()
                en_hits = econn.execute(
                    "SELECT tb.topic_id FROM topic_briefings_fts f JOIN topic_briefings tb ON tb.rowid = f.rowid WHERE topic_briefings_fts MATCH ?",
                    (_fts_escape_query("curtainwall"),),
                ).fetchall()
                self.assertEqual([r["topic_id"] for r in en_hits], ["fts-probe"])
                cjk_hits = econn.execute(
                    "SELECT tb.topic_id FROM topic_briefings_fts f JOIN topic_briefings tb ON tb.rowid = f.rowid WHERE topic_briefings_fts MATCH ?",
                    (_fts_escape_query("幕牆工程"),),
                ).fetchall()
                self.assertEqual([r["topic_id"] for r in cjk_hits], ["fts-probe"])
                econn.execute("DELETE FROM topic_briefings WHERE topic_id = ?", ("fts-probe",))

                # Stage 1 profiles (including noise chat)
                for cj, cat, rel in (
                    (chat_a, "work_project", "high"),
                    (chat_b, "work_project", "medium"),
                    (chat_noise, "broadcast_info", "noise"),
                ):
                    self.assertTrue(
                        upsert_chat_profile(
                            econn,
                            {
                                "chat_jid": cj,
                                "engine": DEFAULT_LLM_ENGINE,
                                "category": cat,
                                "relevance": rel,
                                "summary": f"Profile {cj}",
                            },
                        )
                    )

                # Stage 2 topics: smcc-stream links chat_a + chat_b; other-topic links chat_noise
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "smcc-stream",
                            "name": "SMCC Project",
                            "kind": "project",
                            "summary": "Cross-chat SMCC stream",
                            "entities": ["SMCC"],
                            "chats": [
                                {"chat_jid": chat_a, "role": "Design", "confidence": 0.95},
                                {"chat_jid": chat_b, "role": "Site", "confidence": 0.9},
                            ],
                        },
                        {
                            "topic_id": "noise-topic",
                            "name": "Promo Stream",
                            "kind": "other",
                            "summary": "Noise promo",
                            "chats": [
                                {"chat_jid": chat_noise, "role": "Promo", "confidence": 0.5},
                            ],
                        },
                    ],
                )

                # Stage 3 data on chat_a (minutes+actions+receipt) and chat_noise (actions+receipt)
                # Leave chat_b without Stage 3 minutes so pending_topic_briefings exercises fallback messages!
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_a,
                            "window_key": "2025-03",
                            "task": "minutes",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "en",
                            "text": "Approved curtain wall spec",
                            "data_json": {
                                "title": "SMCC Spec",
                                "summary": "Curtain wall approved",
                                "key_points": [{"text": "Curtain wall approved", "stanza_ids": ["STZ-TA-1"]}],
                            },
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_a,
                            "window_key": "2025-03",
                            "task": "actions",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "en",
                            "text": "Inspect crane setup",
                            "data_json": {
                                "items": [
                                    {
                                        "kind": "task",
                                        "title": "Inspect crane setup",
                                        "owner": "Alice",
                                        "due_or_start": "2025-03-15",
                                        "stanza_id": "STZ-TA-1",
                                    }
                                ]
                            },
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_a,
                            "window_key": "2025-03",
                            "task": "receipt",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "en",
                            "text": "Bolt Supply HKD 450",
                            "data_json": {
                                "receipts": [
                                    {
                                        "merchant": "Bolt Supply",
                                        "date": "2025-03-12",
                                        "currency": "HKD",
                                        "total": 450,
                                        "payer": "Alice",
                                        "category": "supplies",
                                        "summary": "Anchor bolts",
                                        "stanza_id": "STZ-TA-1",
                                    }
                                ]
                            },
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_noise,
                            "window_key": "2025-03",
                            "task": "actions",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "en",
                            "text": "Claim spam coupon",
                            "data_json": {"items": [{"kind": "task", "title": "Claim spam coupon", "stanza_id": "STZ-TN-1"}]},
                        },
                    )
                )
                self.assertTrue(
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_noise,
                            "window_key": "2025-03",
                            "task": "receipt",
                            "engine": DEFAULT_LLM_ENGINE,
                            "lang": "en",
                            "text": "Spam voucher HKD 10",
                            "data_json": {
                                "receipts": [
                                    {
                                        "merchant": "Spam Shop",
                                        "date": "2025-03-12",
                                        "currency": "HKD",
                                        "total": 10,
                                        "category": "other",
                                        "summary": "Coupon",
                                        "stanza_id": "STZ-TN-1",
                                    }
                                ]
                            },
                        },
                    )
                )
                econn.commit()
            finally:
                econn.close()

            # Verify cross-chat C#M# ref_map built from Stage 3 (chat_a) + fallback messages (chat_b)
            pending_smcc = pending_topic_briefings(vault_dir, topic_id="smcc-stream", engine=DEFAULT_LLM_ENGINE)
            self.assertEqual(len(pending_smcc), 1)
            ref_map = pending_smcc[0]["ref_map"]
            self.assertIn("C1M1", ref_map)
            self.assertEqual(ref_map["C1M1"], {"chat_jid": chat_a, "stanza_id": "STZ-TA-1"})
            self.assertIn("C2M1", ref_map)
            self.assertEqual(ref_map["C2M1"], {"chat_jid": chat_b, "stanza_id": "STZ-TB-1"})

            def fake_briefing_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for r in reqs:
                    rmap = r["ref_map"]
                    refs_a = [rmap["C1M1"]] if "C1M1" in rmap else []
                    refs_b = [rmap["C2M1"]] if "C2M1" in rmap else []
                    row = {
                        "topic_id": r["topic_id"],
                        "window_key": r["window_key"],
                        "engine": r["engine"],
                        "lang": "en",
                        "text": f"Briefing for {r['topic']['name']}",
                        "data_json": {
                            "title": f"{r['topic']['name']} Summary",
                            "summary": "Cross-chat synthesis",
                            "key_updates": [
                                {"date": "2025-03-12", "text": "Spec approved & crane booked", "refs": refs_a + refs_b},
                            ],
                            "decisions": [],
                            "open_questions": [],
                        },
                        "elapsed_ms": 40,
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["/bin/echo"], {}, None)):
                br1 = run_topic_briefings(vault_dir, engine=DEFAULT_LLM_ENGINE, runner=fake_briefing_runner)
                self.assertEqual(br1["pending"], 2)
                self.assertEqual(br1["written"], 2)
                self.assertEqual(br1["errors"], 0)

                # Idempotency on second run
                br2 = run_topic_briefings(vault_dir, engine=DEFAULT_LLM_ENGINE, runner=fake_briefing_runner)
                self.assertEqual(br2["pending"], 0)
                self.assertEqual(br2["written"], 0)

            st = enrich_status(vault_dir)
            self.assertEqual(st["total_topic_briefings"], 2)

            with LayeredVaultReader(vault_dir) as reader:
                topics = reader.list_topics()
                by_tid = {it["topic_id"]: it for it in topics["items"]}
                self.assertEqual(by_tid["smcc-stream"]["briefing_count"], 1)

                # Noise exclusion by default, explicit chat_jid overrides, topics attached & facets computed
                acts_default = reader.list_actions()
                self.assertEqual(acts_default["total"], 1)
                self.assertEqual(acts_default["items"][0]["chat_jid"], chat_a)
                self.assertEqual([t["topic_id"] for t in acts_default["items"][0]["topics"]], ["smcc-stream"])
                self.assertEqual([t["topic_id"] for t in acts_default["topics"]], ["smcc-stream"])

                acts_noise_explicit = reader.list_actions(chat_jid=chat_noise)
                self.assertEqual(acts_noise_explicit["total"], 1)
                self.assertEqual(acts_noise_explicit["items"][0]["chat_jid"], chat_noise)

                acts_topic = reader.list_actions(topic_id="smcc-stream")
                self.assertEqual(acts_topic["total"], 1)
                self.assertEqual(reader.list_actions(topic_id="nonexistent")["total"], 0)

                rcpts_default = reader.list_receipts()
                self.assertEqual(rcpts_default["total"], 1)
                self.assertEqual(rcpts_default["items"][0]["merchant"], "Bolt Supply")
                self.assertEqual([t["topic_id"] for t in rcpts_default["items"][0]["topics"]], ["smcc-stream"])
                self.assertEqual([t["topic_id"] for t in rcpts_default["topics"]], ["smcc-stream"])

                rcpts_noise_explicit = reader.list_receipts(chat_jid=chat_noise)
                self.assertEqual(rcpts_noise_explicit["total"], 1)

                rcpts_topic = reader.list_receipts(topic_id="smcc-stream")
                self.assertEqual(rcpts_topic["total"], 1)
                self.assertEqual(reader.list_receipts(topic_id="nonexistent")["total"], 0)

                detail = reader.get_topic_detail("smcc-stream")
                self.assertIsNotNone(detail)
                assert detail is not None
                self.assertEqual(detail["topic"]["briefing_count"], 1)
                refs_resolved = detail["briefings"][0]["data"]["key_updates"][0]["refs"]
                self.assertEqual(
                    {r["chat_jid"]: r["chat_name"] for r in refs_resolved},
                    {chat_a: "SMCC Design Group", chat_b: "Site Lead Bob"},
                )
                self.assertIsNone(reader.get_topic_detail("missing-topic-id"))

            server = create_server(
                vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=tmp / "locations.json",
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def _get_json(path: str) -> tuple[int, dict[str, Any]]:
                    with urllib.request.urlopen(f"{base}{path}", timeout=10) as resp:
                        return resp.status, json.loads(resp.read())

                st_d, body_d = _get_json("/api/enrichments/topics/smcc-stream")
                self.assertEqual(st_d, 200)
                self.assertEqual(body_d["topic"]["topic_id"], "smcc-stream")
                self.assertEqual(len(body_d["briefings"]), 1)
                self.assertEqual(body_d["actions"]["total"], 1)
                self.assertEqual(body_d["receipts"]["total"], 1)

                with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                    urllib.request.urlopen(f"{base}/api/enrichments/topics/missing-topic-id", timeout=10)
                self.assertEqual(ctx_404.exception.code, 404)
                ctx_404.exception.close()

                st_a, body_a = _get_json("/api/enrichments/actions?topic_id=smcc-stream")
                self.assertEqual(st_a, 200)
                self.assertEqual(body_a["total"], 1)
                self.assertEqual(body_a["items"][0]["title"], "Inspect crane setup")

                st_r, body_r = _get_json("/api/enrichments/receipts?topic_id=smcc-stream")
                self.assertEqual(st_r, 200)
                self.assertEqual(body_r["total"], 1)
                self.assertEqual(body_r["items"][0]["merchant"], "Bolt Supply")
            finally:
                server.shutdown()
                server.server_close()

    def test_multi_topic_chat_prompt_guidance_and_entity_cap(self) -> None:
        from wa_vault.adapters import mlx_llm_adapter as llm

        for prompt_name, prompt in (
            ("PROFILE", llm.PROFILE_SYSTEM_PROMPT),
            ("CLUSTER", llm.CLUSTER_SYSTEM_PROMPT),
            ("MINUTES", llm.MINUTES_SYSTEM_PROMPT),
            ("ACTIONS", llm.ACTIONS_SYSTEM_PROMPT),
            ("BRIEFING", llm.TOPIC_BRIEFING_SYSTEM_PROMPT),
        ):
            self.assertIn("topic", prompt.lower(), msg=f"{prompt_name} should address multi-topic chats")
            self.assertTrue(
                "people" in prompt.lower() or "participants" in prompt.lower(),
                msg=f"{prompt_name} should address distinct people/participants",
            )
        self.assertIn("unrelated", llm.MINUTES_SYSTEM_PROMPT.lower())
        self.assertIn("unrelated", llm.TOPIC_BRIEFING_SYSTEM_PROMPT.lower())
        self.assertIn("every distinct topic", llm.CLUSTER_SYSTEM_PROMPT.lower())

        # Multi-topic hub chats allow up to 12 distinct entities in Stage 1 profiles
        raw_profile = {
            "category": "family_household",
            "relevance": "high",
            "summary": "Multi-topic household chat covering several separate threads.",
            "entities": [f"Topic-{i}" for i in range(1, 15)],
        }
        clean = llm._sanitize_profile_output(raw_profile)
        self.assertEqual(len(clean["entities"]), 12)

    def test_run_jsonl_adapter_large_streams_no_deadlock(self) -> None:
        import sys
        from wa_vault.enrich import run_jsonl_adapter

        # Emit large stderr (>256 KB) and large stdout (>256 KB) while reading >512 KB stdin.
        child_code = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    sys.stderr.write('x' * 4096 + '\\n')\n"
            "    sys.stderr.flush()\n"
            "    sys.stdout.write(json.dumps({'id': req['id'], 'echo': req['payload']}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        requests = [{"id": i, "payload": "p" * 8000} for i in range(80)]
        seen: list[int] = []
        results, errors = run_jsonl_adapter(
            [sys.executable, "-c", child_code],
            requests,
            on_result=lambda obj: seen.append(int(obj["id"])),
        )
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 80)
        self.assertEqual(len(seen), 80)

    def test_frozen_app_mlx_runtime_discovery_and_adapters(self) -> None:
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from unittest import mock

        from wa_vault import enrich

        fake_app_bin = "/Applications/WhatsApp Vault.app/Contents/MacOS/WhatsApp Vault"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            # Fake executable Python candidates
            bad_py = tmp / "bad_py"
            bad_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            bad_py.chmod(0o755)
            good_py = tmp / "good_py"
            good_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            good_py.chmod(0o755)

            # Fake model dirs for LLM, VLM, Whisper
            llm_dir = home / "models" / "llm-mlx" / "mlx-models" / "Qwen3.6-35B-A3B-4bit"
            llm_dir.mkdir(parents=True)
            (llm_dir / "config.json").write_text("{}", encoding="utf-8")
            (llm_dir / "weights.safetensors").write_bytes(b"ok")

            vlm_snap = home / ".cache" / "huggingface" / "hub" / "models--mlx-community--Qwen2.5-VL-3B-Instruct-4bit" / "snapshots" / "s1"
            vlm_snap.mkdir(parents=True)
            (vlm_snap / "config.json").write_text("{}", encoding="utf-8")
            (vlm_snap / "weights.safetensors").write_bytes(b"ok")

            wh_snap = home / ".cache" / "huggingface" / "hub" / "models--mlx-community--whisper-large-v3-turbo" / "snapshots" / "s1"
            wh_snap.mkdir(parents=True)
            (wh_snap / "weights.safetensors").write_bytes(b"ok")

            called_cmds: list[list[str]] = []

            def fake_subproc(cmd: list[str], **kwargs: Any) -> Any:
                called_cmds.append(list(cmd))
                if cmd[0] == str(bad_py):
                    raise subprocess.TimeoutExpired(cmd, timeout=15)
                if cmd[0] == str(good_py):
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                raise AssertionError(f"Unexpected probe binary: {cmd}")

            env_patch = {
                "WA_VAULT_LLM_PYTHON": str(bad_py),
                "WA_VAULT_VLM_PYTHON": str(bad_py),
                "WA_VAULT_WHISPER_PYTHON": str(bad_py),
                "WA_VAULT_MLX_PYTHON": str(good_py),
            }
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(sys, "frozen", True, create=True),
                mock.patch.object(sys, "executable", fake_app_bin),
                mock.patch.object(Path, "home", return_value=home),
                mock.patch.object(enrich.subprocess, "run", side_effect=fake_subproc),
            ):
                llm_res = enrich.find_mlx_llm_runtime("qwen3.6-35b-a3b-4bit")
                vlm_res = enrich.find_mlx_vlm_runtime("qwen2.5-vl-3b-1024")
                wh_res = enrich.find_mlx_whisper_runtime()

            self.assertEqual(llm_res, (str(good_py), str(llm_dir)))
            self.assertEqual(vlm_res, (str(good_py), str(vlm_snap)))
            self.assertEqual(wh_res, (str(good_py), str(wh_snap)))
            self.assertTrue(all(cmd[0] != fake_app_bin for cmd in called_cmds))
            self.assertTrue(any(cmd[0] == str(bad_py) for cmd in called_cmds))
            self.assertTrue(any(cmd[0] == str(good_py) for cmd in called_cmds))

            # _adapter_file resolves sys._MEIPASS/wa_vault/adapters/<name>
            meipass = tmp / "bundle"
            adapters_dir = meipass / "wa_vault" / "adapters"
            adapters_dir.mkdir(parents=True)
            fake_llm_script = adapters_dir / "mlx_llm_adapter.py"
            fake_llm_script.write_text("# bundled\n", encoding="utf-8")
            with mock.patch.object(sys, "_MEIPASS", str(meipass), create=True):
                self.assertEqual(enrich._llm_adapter_script(), fake_llm_script)

            # ensure_apple_adapter_binary reuses existing executable when Swift source is absent
            fake_bin = tmp / "wa-enrich-apple"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o700)
            missing_src = tmp / "missing_apple_enrich.swift"
            with (
                mock.patch.object(sys, "platform", "darwin"),
                mock.patch.object(enrich, "_apple_adapter_source", return_value=missing_src),
            ):
                self.assertEqual(enrich.ensure_apple_adapter_binary(fake_bin), fake_bin)

        # PyInstaller spec bundles wa_vault/adapters
        spec_text = (Path(__file__).resolve().parent.parent / "packaging" / "macos" / "WhatsAppVault.spec").read_text("utf-8")
        self.assertIn("wa_vault/adapters", spec_text)


class TestEnrichIncrementalSlice5A(unittest.TestCase):
    def test_legacy_migration_idempotent_zero_thundering_herd_and_fts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            db_path = enrich_db_path(vault_dir)

            # Build a synthetic pre-5A enrich.sqlite without watermark columns, with FTS5 + triggers.
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE chat_profiles (
                        chat_jid      TEXT NOT NULL,
                        engine        TEXT NOT NULL,
                        category      TEXT NOT NULL,
                        relevance     TEXT NOT NULL,
                        summary       TEXT NOT NULL,
                        entities_json TEXT NOT NULL,
                        data_json     TEXT,
                        elapsed_ms    INTEGER,
                        created_at    TEXT NOT NULL,
                        PRIMARY KEY (chat_jid, engine)
                    );
                    CREATE VIRTUAL TABLE chat_profiles_fts USING fts5(
                        summary, entities_json, content='chat_profiles', content_rowid='rowid', tokenize='trigram'
                    );
                    CREATE TRIGGER chat_profiles_ai AFTER INSERT ON chat_profiles BEGIN
                        INSERT INTO chat_profiles_fts(rowid, summary, entities_json)
                        VALUES (new.rowid, COALESCE(new.summary, ''), COALESCE(new.entities_json, ''));
                    END;

                    CREATE TABLE thread_enrichments (
                        chat_jid   TEXT NOT NULL,
                        window_key TEXT NOT NULL,
                        task       TEXT NOT NULL,
                        engine     TEXT NOT NULL,
                        lang       TEXT,
                        text       TEXT,
                        data_json  TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (chat_jid, window_key, task, engine)
                    );
                    CREATE VIRTUAL TABLE thread_enrichments_fts USING fts5(
                        text, content='thread_enrichments', content_rowid='rowid', tokenize='trigram'
                    );
                    CREATE TRIGGER thread_enrichments_ai AFTER INSERT ON thread_enrichments BEGIN
                        INSERT INTO thread_enrichments_fts(rowid, text)
                        VALUES (new.rowid, COALESCE(new.text, ''));
                    END;

                    CREATE TABLE topic_clusters (
                        topic_id      TEXT NOT NULL,
                        engine        TEXT NOT NULL,
                        name          TEXT NOT NULL,
                        kind          TEXT NOT NULL,
                        summary       TEXT NOT NULL,
                        entities_json TEXT NOT NULL,
                        data_json     TEXT,
                        elapsed_ms    INTEGER,
                        created_at    TEXT NOT NULL,
                        PRIMARY KEY (topic_id, engine)
                    );
                    CREATE TABLE topic_chats (
                        topic_id   TEXT NOT NULL,
                        engine     TEXT NOT NULL,
                        chat_jid   TEXT NOT NULL,
                        role       TEXT,
                        confidence REAL,
                        PRIMARY KEY (topic_id, engine, chat_jid)
                    );
                    CREATE TABLE topic_briefings (
                        topic_id   TEXT NOT NULL,
                        window_key TEXT NOT NULL,
                        engine     TEXT NOT NULL,
                        lang       TEXT,
                        text       TEXT,
                        data_json  TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (topic_id, window_key, engine)
                    );
                    CREATE VIRTUAL TABLE topic_briefings_fts USING fts5(
                        text, content='topic_briefings', content_rowid='rowid', tokenize='trigram'
                    );
                    CREATE TRIGGER topic_briefings_ai AFTER INSERT ON topic_briefings BEGIN
                        INSERT INTO topic_briefings_fts(rowid, text)
                        VALUES (new.rowid, COALESCE(new.text, ''));
                    END;
                    """
                )
                conn.execute(
                    """
                    INSERT INTO chat_profiles
                        (chat_jid, engine, category, relevance, summary, entities_json, data_json, elapsed_ms, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "syn-1@s.whatsapp.net",
                        DEFAULT_LLM_ENGINE,
                        "work_project",
                        "high",
                        "Legacy facade review chat",
                        "[]",
                        json.dumps({"latest_msg_ts": 1700000500}),
                        120,
                        "2025-01-10T00:00:00Z",
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO thread_enrichments
                        (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "syn-1@s.whatsapp.net",
                        "2025-01",
                        "minutes",
                        DEFAULT_LLM_ENGINE,
                        "en",
                        "Legacy minutes alpha",
                        json.dumps({"summary": "Legacy minutes alpha"}),
                        210,
                        "2025-01-15T12:30:00Z",
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO topic_clusters
                        (topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    ("syn-topic", DEFAULT_LLM_ENGINE, "Syn Topic", "project", "Topic sum", "[]", None, 50, "2025-01-15T00:00:00Z"),
                )
                conn.execute(
                    "INSERT INTO topic_chats (topic_id, engine, chat_jid, role, confidence) VALUES (?, ?, ?, ?, ?)",
                    ("syn-topic", DEFAULT_LLM_ENGINE, "syn-1@s.whatsapp.net", "primary", 0.9),
                )
                conn.execute(
                    """
                    INSERT INTO topic_briefings
                        (topic_id, window_key, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "syn-topic",
                        "2025-01",
                        DEFAULT_LLM_ENGINE,
                        "en",
                        "Legacy briefing milestone",
                        json.dumps({"latest_msg_ts": 1700000900.5}),
                        300,
                        "2025-01-16T08:00:00+08:00",
                    ),
                )
                conn.commit()
            finally:
                conn.close()
            db_path.chmod(0o600)

            # Idempotent migration via two init_enrich_db() calls
            init_enrich_db(vault_dir)
            init_enrich_db(vault_dir)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                cp = econn.execute(
                    "SELECT source_max_ts, source_sig, summary FROM chat_profiles WHERE chat_jid = ?",
                    ("syn-1@s.whatsapp.net",),
                ).fetchone()
                self.assertEqual(cp["source_max_ts"], 1700000500.0)
                self.assertEqual(cp["source_sig"], "")

                te = econn.execute(
                    "SELECT source_max_ts, source_sig, created_at FROM thread_enrichments WHERE chat_jid = ?",
                    ("syn-1@s.whatsapp.net",),
                ).fetchone()
                self.assertAlmostEqual(te["source_max_ts"], _parse_iso_epoch("2025-01-15T12:30:00Z"))
                self.assertEqual(te["source_sig"], "")

                tb = econn.execute(
                    "SELECT source_max_ts, source_sig FROM topic_briefings WHERE topic_id = ?",
                    ("syn-topic",),
                ).fetchone()
                self.assertEqual(tb["source_max_ts"], 1700000900.5)
                self.assertEqual(tb["source_sig"], "")

                tc = econn.execute(
                    "SELECT engine, assigned_by, source_sig, updated_at FROM topic_chats WHERE topic_id = ?",
                    ("syn-topic",),
                ).fetchone()
                self.assertEqual(tc["assigned_by"], DEFAULT_LLM_ENGINE)
                self.assertEqual(tc["source_sig"], "")
                self.assertEqual(tc["updated_at"], "")

                # FTS search preserved
                fts_cp = econn.execute(
                    "SELECT count(*) FROM chat_profiles_fts WHERE chat_profiles_fts MATCH 'facade'"
                ).fetchone()[0]
                fts_te = econn.execute(
                    "SELECT count(*) FROM thread_enrichments_fts WHERE thread_enrichments_fts MATCH 'minutes'"
                ).fetchone()[0]
                fts_tb = econn.execute(
                    "SELECT count(*) FROM topic_briefings_fts WHERE topic_briefings_fts MATCH 'milestone'"
                ).fetchone()[0]
                self.assertEqual((fts_cp, fts_te, fts_tb), (1, 1, 1))

                # Zero-thundering-herd staleness rules
                self.assertFalse(is_enrichment_stale(cp, 1700000500.0, "new-sig-v1"))
                self.assertFalse(is_enrichment_stale(cp, 1700000400.0, "new-sig-v1"))
                self.assertTrue(is_enrichment_stale(cp, 1700000501.0, "new-sig-v1"))
                self.assertTrue(is_enrichment_stale(None, 0.0, ""))

                non_empty_row = {"source_max_ts": 1700000500.0, "source_sig": "sig-a"}
                self.assertFalse(is_enrichment_stale(non_empty_row, 1700000500.0, "sig-a"))
                self.assertTrue(is_enrichment_stale(non_empty_row, 1700000500.0, "sig-b"))
            finally:
                econn.close()

            # Quick helper checks
            self.assertEqual(_parse_source_max_ts(True), 0.0)
            self.assertEqual(_parse_source_max_ts(float("nan")), 0.0)
            self.assertEqual(_parse_source_max_ts(42), 42.0)
            self.assertEqual(enrichment_tier(THREAD_ENGINE_ID), "fast")
            self.assertEqual(enrichment_tier(DEFAULT_LLM_ENGINE), "deep")

    def test_stale_deep_vs_fresh_fast_and_catchup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            init_enrich_db(vault_dir)

            chat_jid = "syn-chat@s.whatsapp.net"
            vconn = connect_vault(vault_dir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                    (chat_jid, "Syn Chat", "group", 1700002000.0),
                )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vault_dir)
            try:
                # Stale Deep vs fresh Fast on chat_profiles
                self.assertTrue(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": chat_jid,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "Stale deep profile",
                            "source_max_ts": 1000.0,
                            "source_sig": "sig-1",
                        },
                    )
                )
                self.assertTrue(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": chat_jid,
                            "engine": THREAD_ENGINE_ID,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "Fresh fast profile",
                            "source_max_ts": 2000.0,
                            "source_sig": "sig-2",
                        },
                    )
                )

                # Stale Deep vs fresh Fast on thread_enrichments (minutes, actions, receipt)
                for task, fast_data, deep_data in (
                    ("minutes", {"summary": "Fast mins"}, {"summary": "Deep mins"}),
                    (
                        "actions",
                        {"items": [{"kind": "task", "title": "Fast task", "due_or_start": "2025-02-01"}]},
                        {"items": [{"kind": "task", "title": "Deep task", "due_or_start": "2025-02-01"}]},
                    ),
                    (
                        "receipt",
                        {"receipts": [{"merchant": "Fast Cafe", "amount": 10, "currency": "HKD", "date": "2025-02-01"}]},
                        {"receipts": [{"merchant": "Deep Cafe", "amount": 20, "currency": "HKD", "date": "2025-02-01"}]},
                    ),
                ):
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_jid,
                            "window_key": "2025-02",
                            "task": task,
                            "engine": DEFAULT_LLM_ENGINE,
                            "text": f"deep {task}",
                            "data_json": deep_data,
                            "source_max_ts": 1000.0,
                            "source_sig": "sig-1",
                        },
                    )
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_jid,
                            "window_key": "2025-02",
                            "task": task,
                            "engine": THREAD_ENGINE_ID,
                            "text": f"fast {task}",
                            "data_json": fast_data,
                            "source_max_ts": 2000.0,
                            "source_sig": "sig-2",
                        },
                    )

                # Topic + stale Deep vs fresh Fast briefing
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "topic-1",
                            "name": "Topic One",
                            "kind": "project",
                            "summary": "Summary",
                            "chats": [{"chat_jid": chat_jid, "role": "primary", "confidence": 0.9}],
                        }
                    ],
                )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "topic-1",
                        "window_key": "2025-02",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Deep stale briefing",
                        "data_json": {"summary": "Deep stale"},
                        "source_max_ts": 1000.0,
                        "source_sig": "sig-1",
                    },
                )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "topic-1",
                        "window_key": "2025-02",
                        "engine": THREAD_ENGINE_ID,
                        "text": "Fast fresh briefing",
                        "data_json": {"summary": "Fast fresh"},
                        "source_max_ts": 2000.0,
                        "source_sig": "sig-2",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            reader = LayeredVaultReader(vault_dir)
            try:
                profs = reader.list_chat_profiles()["items"]
                self.assertEqual(len(profs), 1)
                self.assertEqual(profs[0]["engine"], THREAD_ENGINE_ID)
                self.assertEqual(profs[0]["enrichment_tier"], "fast")
                self.assertTrue(profs[0]["deep_pending"])

                mins = reader.list_minutes()["items"]
                self.assertEqual(mins[0]["engine"], THREAD_ENGINE_ID)
                self.assertEqual(mins[0]["enrichment_tier"], "fast")
                self.assertTrue(mins[0]["deep_pending"])

                acts = reader.list_actions()["items"]
                self.assertEqual(acts[0]["title"], "Fast task")
                self.assertEqual(acts[0]["enrichment_tier"], "fast")
                self.assertTrue(acts[0]["deep_pending"])

                rcpts = reader.list_receipts()["items"]
                self.assertEqual(rcpts[0]["merchant"], "Fast Cafe")
                self.assertEqual(rcpts[0]["enrichment_tier"], "fast")
                self.assertTrue(rcpts[0]["deep_pending"])

                te = reader.get_thread_enrichments(chat_jid)
                mins_entries = te["windows"][0]["tasks"]["minutes"]
                self.assertEqual([e["engine"] for e in mins_entries], [THREAD_ENGINE_ID, DEFAULT_LLM_ENGINE])
                self.assertEqual(mins_entries[0]["enrichment_tier"], "fast")
                self.assertTrue(mins_entries[0]["deep_pending"])
                self.assertEqual(mins_entries[1]["enrichment_tier"], "deep")
                self.assertFalse(mins_entries[1]["deep_pending"])

                detail = reader.get_topic_detail("topic-1")
                assert detail is not None
                self.assertEqual(detail["briefings"][0]["engine"], THREAD_ENGINE_ID)
                self.assertEqual(detail["briefings"][0]["enrichment_tier"], "fast")
                self.assertTrue(detail["briefings"][0]["deep_pending"])
            finally:
                reader.close()

            # Now Deep catches up to source_max_ts=2000.0, source_sig='sig-2'
            econn = connect_enrich(vault_dir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": chat_jid,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "Caught-up deep profile",
                        "source_max_ts": 2000.0,
                        "source_sig": "sig-2",
                    },
                )
                for task, deep_data in (
                    ("minutes", {"summary": "Deep mins caught up"}),
                    ("actions", {"items": [{"kind": "task", "title": "Deep task", "due_or_start": "2025-02-01"}]}),
                    ("receipt", {"receipts": [{"merchant": "Deep Cafe", "amount": 20, "currency": "HKD", "date": "2025-02-01"}]}),
                ):
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": chat_jid,
                            "window_key": "2025-02",
                            "task": task,
                            "engine": DEFAULT_LLM_ENGINE,
                            "text": f"deep {task} caught up",
                            "data_json": deep_data,
                            "source_max_ts": 2000.0,
                            "source_sig": "sig-2",
                        },
                    )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "topic-1",
                        "window_key": "2025-02",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Deep caught up briefing",
                        "data_json": {"summary": "Deep caught up"},
                        "source_max_ts": 2000.0,
                        "source_sig": "sig-2",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            reader = LayeredVaultReader(vault_dir)
            try:
                profs = reader.list_chat_profiles()["items"]
                self.assertEqual(profs[0]["engine"], DEFAULT_LLM_ENGINE)
                self.assertEqual(profs[0]["enrichment_tier"], "deep")
                self.assertFalse(profs[0]["deep_pending"])

                mins = reader.list_minutes()["items"]
                self.assertEqual(mins[0]["engine"], DEFAULT_LLM_ENGINE)
                self.assertEqual(mins[0]["enrichment_tier"], "deep")
                self.assertFalse(mins[0]["deep_pending"])

                acts = reader.list_actions()["items"]
                self.assertEqual(acts[0]["title"], "Deep task")
                self.assertEqual(acts[0]["enrichment_tier"], "deep")
                self.assertFalse(acts[0]["deep_pending"])

                rcpts = reader.list_receipts()["items"]
                self.assertEqual(rcpts[0]["merchant"], "Deep Cafe")
                self.assertEqual(rcpts[0]["enrichment_tier"], "deep")
                self.assertFalse(rcpts[0]["deep_pending"])

                te = reader.get_thread_enrichments(chat_jid)
                mins_entries = te["windows"][0]["tasks"]["minutes"]
                self.assertEqual([e["engine"] for e in mins_entries], [DEFAULT_LLM_ENGINE, THREAD_ENGINE_ID])
                self.assertEqual(mins_entries[0]["enrichment_tier"], "deep")
                self.assertFalse(mins_entries[0]["deep_pending"])

                detail = reader.get_topic_detail("topic-1")
                assert detail is not None
                self.assertEqual(detail["briefings"][0]["engine"], DEFAULT_LLM_ENGINE)
                self.assertEqual(detail["briefings"][0]["enrichment_tier"], "deep")
                self.assertFalse(detail["briefings"][0]["deep_pending"])
            finally:
                reader.close()

    def test_equal_max_ts_distinct_source_sig_cross_timezone_and_deep_tiebreak(self) -> None:
        rows = [
            {
                "engine": DEFAULT_LLM_ENGINE,
                "source_max_ts": 5000.0,
                "source_sig": "sig-old",
                # 10:00+08:00 == 02:00Z
                "created_at": "2026-03-01T10:00:00+08:00",
            },
            {
                "engine": THREAD_ENGINE_ID,
                "source_max_ts": 5000.0,
                "source_sig": "sig-new",
                # 02:05Z > 02:00Z even though string '02:05' < '10:00'
                "created_at": "2026-03-01T02:05:00Z",
            },
        ]
        winner = pick_best_enrichment_row(rows, "minutes")
        assert winner is not None
        self.assertEqual(winner["engine"], THREAD_ENGINE_ID)
        self.assertEqual(winner["source_sig"], "sig-new")

        # Once Deep also runs on sig-new with latest created_at, Deep supersedes Fast
        rows.append(
            {
                "engine": DEFAULT_LLM_ENGINE,
                "source_max_ts": 5000.0,
                "source_sig": "sig-new",
                "created_at": "2026-03-01T10:06:00+08:00",
            }
        )
        winner2 = pick_best_enrichment_row(rows, "minutes")
        assert winner2 is not None
        self.assertEqual(winner2["engine"], DEFAULT_LLM_ENGINE)
        self.assertEqual(winner2["source_sig"], "sig-new")

    def test_replace_topics_prunes_orphan_briefings_and_rolls_back_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            init_enrich_db(vault_dir)

            econn = connect_enrich(vault_dir)
            try:
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "t-keep",
                            "name": "Keep Topic",
                            "kind": "project",
                            "summary": "Keep",
                            "chats": [{"chat_jid": "c1@s.whatsapp.net", "role": "primary", "confidence": 0.9}],
                        },
                        {
                            "topic_id": "t-drop",
                            "name": "Drop Topic",
                            "kind": "project",
                            "summary": "Drop",
                            "chats": [{"chat_jid": "c2@s.whatsapp.net", "role": "primary", "confidence": 0.8}],
                        },
                    ],
                )
                replace_topics_for_engine(
                    econn,
                    "other-engine",
                    [
                        {
                            "topic_id": "t-drop",
                            "name": "Other Engine Topic",
                            "kind": "project",
                            "summary": "Other",
                            "chats": [{"chat_jid": "c3@s.whatsapp.net", "role": "primary", "confidence": 0.7}],
                        }
                    ],
                )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "t-keep",
                        "window_key": "2025-03",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Keep briefing uniquetokenkeep",
                        "source_max_ts": 100.0,
                        "source_sig": "s1",
                    },
                )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "t-drop",
                        "window_key": "2025-03",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Orphan briefing uniquetokendrop",
                        "source_max_ts": 100.0,
                        "source_sig": "s1",
                    },
                )
                upsert_topic_briefing(
                    econn,
                    {
                        "topic_id": "t-drop",
                        "window_key": "2025-03",
                        "engine": "other-engine",
                        "text": "Other engine briefing uniquetokenother",
                        "source_max_ts": 100.0,
                        "source_sig": "s1",
                    },
                )
                econn.commit()

                # Rollback atomicity: failing BEFORE INSERT trigger on topic_chats preserves old clusters, chats, and orphan briefing
                econn.execute(
                    """
                    CREATE TRIGGER abort_topic_chats_insert BEFORE INSERT ON topic_chats
                    BEGIN
                        SELECT RAISE(ABORT, 'synthetic trigger abort');
                    END;
                    """
                )
                with self.assertRaises(sqlite3.DatabaseError):
                    replace_topics_for_engine(
                        econn,
                        DEFAULT_LLM_ENGINE,
                        [
                            {
                                "topic_id": "t-keep",
                                "name": "Keep Topic Updated",
                                "kind": "project",
                                "summary": "Updated",
                                "chats": [{"chat_jid": "c1@s.whatsapp.net", "role": "primary", "confidence": 0.95}],
                            }
                        ],
                    )
                clusters_after_fail = {
                    r["topic_id"]
                    for r in econn.execute(
                        "SELECT topic_id FROM topic_clusters WHERE engine = ?",
                        (DEFAULT_LLM_ENGINE,),
                    ).fetchall()
                }
                self.assertEqual(clusters_after_fail, {"t-keep", "t-drop"})
                chats_after_fail = {
                    r["chat_jid"]
                    for r in econn.execute(
                        "SELECT chat_jid FROM topic_chats WHERE engine = ?",
                        (DEFAULT_LLM_ENGINE,),
                    ).fetchall()
                }
                self.assertEqual(chats_after_fail, {"c1@s.whatsapp.net", "c2@s.whatsapp.net"})
                drop_briefing_still_there = econn.execute(
                    "SELECT count(*) FROM topic_briefings WHERE topic_id = 't-drop' AND engine = ?",
                    (DEFAULT_LLM_ENGINE,),
                ).fetchone()[0]
                self.assertEqual(drop_briefing_still_there, 1)

                # Remove trigger and perform real replacement dropping t-drop
                econn.execute("DROP TRIGGER abort_topic_chats_insert")
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "t-keep",
                            "name": "Keep Topic Updated",
                            "kind": "project",
                            "summary": "Updated",
                            "chats": [{"chat_jid": "c1@s.whatsapp.net", "role": "primary", "confidence": 0.95}],
                        }
                    ],
                )
                remaining_briefings = {
                    (r["topic_id"], r["engine"])
                    for r in econn.execute("SELECT topic_id, engine FROM topic_briefings").fetchall()
                }
                self.assertEqual(
                    remaining_briefings,
                    {("t-keep", DEFAULT_LLM_ENGINE), ("t-drop", "other-engine")},
                )
                self.assertEqual(
                    econn.execute(
                        "SELECT count(*) FROM topic_briefings_fts WHERE topic_briefings_fts MATCH 'uniquetokendrop'"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(
                    econn.execute(
                        "SELECT count(*) FROM topic_briefings_fts WHERE topic_briefings_fts MATCH 'uniquetokenkeep'"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    econn.execute(
                        "SELECT count(*) FROM topic_briefings_fts WHERE topic_briefings_fts MATCH 'uniquetokenother'"
                    ).fetchone()[0],
                    1,
                )
            finally:
                econn.close()


class TestEnrichIncrementalSlice5B(unittest.TestCase):
    def test_canonical_source_sigs_deterministic_and_sensitive(self) -> None:
        self.assertEqual(len(compute_source_sig({"b": 2, "a": 1})), 16)
        self.assertEqual(compute_source_sig({"b": 2, "a": 1}), compute_source_sig({"a": 1, "b": 2}))

        base_prof = chat_profile_source_sig(10, 1736000000.1234, 1, "2025-01-01T00:00:00Z")
        self.assertEqual(base_prof, chat_profile_source_sig(10, 1736000000.1231, 1, "2025-01-01T00:00:00Z"))
        self.assertNotEqual(base_prof, chat_profile_source_sig(11, 1736000000.1234, 1, "2025-01-01T00:00:00Z"))
        self.assertNotEqual(base_prof, chat_profile_source_sig(10, 1736000001.1234, 1, "2025-01-01T00:00:00Z"))
        self.assertNotEqual(base_prof, chat_profile_source_sig(10, 1736000000.1234, 2, "2025-01-01T00:00:00Z"))
        self.assertNotEqual(base_prof, chat_profile_source_sig(10, 1736000000.1234, 1, "2025-01-02T00:00:00Z"))

        win_min = thread_window_source_sig(5, 1000.0, 0, "", task="minutes", anchor_stanza_ids=["S1"])
        self.assertEqual(win_min, thread_window_source_sig(5, 1000.0, 0, "", task="minutes", anchor_stanza_ids=["S2"]))
        win_rcpt_a = thread_window_source_sig(5, 1000.0, 0, "", task="receipt", anchor_stanza_ids=["S2", "S1"])
        win_rcpt_b = thread_window_source_sig(5, 1000.0, 0, "", task="receipt", anchor_stanza_ids=["S1", "S2", "S1"])
        win_rcpt_c = thread_window_source_sig(5, 1000.0, 0, "", task="receipt", anchor_stanza_ids=["S1", "S3"])
        self.assertEqual(win_rcpt_a, win_rcpt_b)
        self.assertNotEqual(win_rcpt_a, win_rcpt_c)
        self.assertNotEqual(win_min, win_rcpt_a)

        tb_a = topic_briefing_source_sig(
            [("b@g.us", "Site", "m2", "a2", 200.0), ("a@g.us", "Design", "m1", "a1", 100.0)],
            "2025-01-01T00:00:00Z",
        )
        tb_b = topic_briefing_source_sig(
            [("a@g.us", "Design", "m1", "a1", 100.0), ("b@g.us", "Site", "m2", "a2", 200.0)],
            "2025-01-01T00:00:00Z",
        )
        tb_c = topic_briefing_source_sig(
            [("a@g.us", "Design", "m1-new", "a1", 100.0), ("b@g.us", "Site", "m2", "a2", 200.0)],
            "2025-01-01T00:00:00Z",
        )
        self.assertEqual(tb_a, tb_b)
        self.assertNotEqual(tb_a, tb_c)

        at_a = assign_topics_source_sig("psig1", ["t2", "t1", "t2"])
        at_b = assign_topics_source_sig("psig1", ["t1", "t2"])
        at_c = assign_topics_source_sig("psig2", ["t1", "t2"])
        at_d = assign_topics_source_sig("psig1", ["t1", "t2", "t3"])
        self.assertEqual(at_a, at_b)
        self.assertNotEqual(at_a, at_c)
        self.assertNotEqual(at_a, at_d)

    def test_watermark_pending_profile_chats_fast_deep_legacy_and_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            db_path = init_enrich_db(vault_dir)

            chat_a = "710001@g.us"
            chat_legacy = "710002@s.whatsapp.net"
            chat_err = "710003@s.whatsapp.net"
            ts0 = datetime(2025, 4, 1, 9, 0, tzinfo=timezone.utc).timestamp()

            conn = connect_vault(vault_dir)
            try:
                for cj, name, ctype in (
                    (chat_a, "Alpha Ops", "group"),
                    (chat_legacy, "Legacy Peer", "dm"),
                    (chat_err, "Error Peer", "dm"),
                ):
                    conn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, ?, ?)",
                        (cj, name, ctype, ts0 + 60),
                    )
                for i in range(4):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_a, f"SA-{i}", ts0 + i * 60, "Alex", f"Update message {i} " + ("x" * 200)),
                    )
                # Make chat_a transcript well over FAST_PROFILE_MAX_CHARS
                for i in range(4, 29):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_a, f"SA-{i}", ts0 + i * 60, "Alex", f"Long message {i} " + ("y" * 220)),
                    )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_legacy, "SL-0", ts0, "Sam", "Old note"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_err, "SE-0", ts0, "Lee", "Trigger non-fatal error"),
                )
                conn.commit()
            finally:
                conn.close()

            # Seed legacy row (source_sig == '') for chat_legacy
            econn = connect_enrich(vault_dir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": chat_legacy,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "personal",
                        "relevance": "medium",
                        "summary": "Legacy profile",
                        "source_max_ts": ts0,
                        "source_sig": "",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            # Add annotation on chat_legacy: legacy row with unchanged max_ts must stay skipped!
            create_user_annotation(
                vault_dir,
                target_type="chat",
                target_key=chat_legacy,
                chat_jid=chat_legacy,
                kind="correction",
                note_text="Legacy user note",
            )
            self.assertEqual(
                pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_legacy),
                [],
            )

            # Fast transcript cap <= FAST_PROFILE_MAX_CHARS
            fast_reqs = pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a)
            self.assertEqual(len(fast_reqs), 1)
            self.assertLessEqual(len(fast_reqs[0]["transcript"]), FAST_PROFILE_MAX_CHARS)

            # Non-fatal error writes no row and leaves watermark stale
            def err_runner(cmd, reqs, extra_env=None, on_result=None):
                err = {
                    "chat_jid": chat_err,
                    "task": "profile_chat",
                    "engine": THREAD_ENGINE_ID,
                    "error": "exceededContextWindowSize: mock",
                    "non_fatal": True,
                }
                if on_result:
                    on_result(err)
                return [], [err]

            res_err = run_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_err, runner=err_runner)
            self.assertEqual(res_err["written"], 0)
            self.assertEqual(res_err["errors"], 1)
            self.assertEqual(len(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_err)), 1)

            # Profile chat_a on both Fast and Deep
            def ok_prof_runner(engine_id: str):
                def _run(cmd, reqs, extra_env=None, on_result=None):
                    out = []
                    for r in reqs:
                        row = {
                            "chat_jid": r["chat_jid"],
                            "task": "profile_chat",
                            "engine": engine_id,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": f"Profile by {engine_id}",
                            "entities": ["Alpha"],
                            "data_json": {"extract_hints": {"has_actions": True}, "rationale": "Active"},
                            "elapsed_ms": 15,
                        }
                        if on_result:
                            on_result(row)
                        out.append(row)
                    return out, []
                return _run

            run_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a, runner=ok_prof_runner(THREAD_ENGINE_ID))
            run_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a, runner=ok_prof_runner(DEFAULT_LLM_ENGINE))
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
            self.assertEqual(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a), [])
            self.assertEqual(pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])

            # Add 4 new msgs (within 1 hour): both Fast (<10) and Deep (<5) skip
            latest_a = ts0 + 28 * 60
            conn = connect_vault(vault_dir)
            try:
                for i in range(4):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_a, f"SA-NEW-{i}", latest_a + (i + 1) * 60, "Alex", f"Small burst {i}"),
                    )
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a), [])
            self.assertEqual(pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])

            # Add 2 more msgs (total +6 new): Fast skips (<10), Deep picks up (>=5)
            conn = connect_vault(vault_dir)
            try:
                for i in range(4, 6):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_a, f"SA-NEW-{i}", latest_a + (i + 1) * 60, "Alex", f"Small burst {i}"),
                    )
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a), [])
            self.assertEqual(len(pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)), 1)

            # Add 4 more msgs (total +10 new): Fast picks up (>=10)
            conn = connect_vault(vault_dir)
            try:
                for i in range(6, 10):
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                        (chat_a, f"SA-NEW-{i}", latest_a + (i + 1) * 60, "Alex", f"Burst {i}"),
                    )
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(len(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a)), 1)

            # Re-sync both, then test >7d gap with 1 msg
            run_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a, runner=ok_prof_runner(THREAD_ENGINE_ID))
            run_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a, runner=ok_prof_runner(DEFAULT_LLM_ENGINE))
            conn = connect_vault(vault_dir)
            try:
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, ?, 0, ?)",
                    (chat_a, "SA-GAP", latest_a + 10 * 60 + 8 * 86400, "Alex", "Back after 8 days"),
                )
                conn.commit()
            finally:
                conn.close()
            self.assertEqual(len(pending_profile_chats(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=chat_a)), 1)
            self.assertEqual(len(pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)), 1)

            # Re-sync Deep, then add user annotation -> Deep picks up & includes user_notes
            run_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a, runner=ok_prof_runner(DEFAULT_LLM_ENGINE))
            create_user_annotation(
                vault_dir,
                target_type="profile",
                target_key=chat_a,
                chat_jid=chat_a,
                kind="correction",
                note_text="Actually high-priority vendor audit",
            )
            deep_after_annot = pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)
            self.assertEqual(len(deep_after_annot), 1)
            self.assertIn("Actually high-priority vendor audit", deep_after_annot[0]["user_notes"])

            # Re-sync Deep with annotation, verify no longer pending
            run_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a, runner=ok_prof_runner(DEFAULT_LLM_ENGINE))
            self.assertEqual(pending_profile_chats(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])

            # Check DEFAULT_PREFERRED_ENGINES ordering picks Deep over Fast at equal watermark
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                winner = pick_best_enrichment_row(
                    [
                        {"engine": THREAD_ENGINE_ID, "source_max_ts": 500.0, "source_sig": "s1", "created_at": "2025-04-02T00:00:00Z"},
                        {"engine": DEFAULT_LLM_ENGINE, "source_max_ts": 500.0, "source_sig": "s1", "created_at": "2025-04-01T00:00:00Z"},
                    ],
                    "profile_chat",
                )
                self.assertEqual(winner["engine"], DEFAULT_LLM_ENGINE)
            finally:
                econn.close()

    def test_incremental_assign_topics_and_thresholded_recluster(self) -> None:
        # format_topic_directory budget enforcement
        big_topics = [
            {
                "topic_id": f"topic-{i:02d}",
                "name": f"Topic {i:02d}",
                "kind": "project",
                "summary": "A" * 200,
            }
            for i in range(20)
        ]
        compact, allowed = format_topic_directory(big_topics, max_chars=FAST_TOPICS_DIR_MAX_CHARS)
        self.assertLessEqual(len(json.dumps(compact, ensure_ascii=False)), FAST_TOPICS_DIR_MAX_CHARS)
        self.assertEqual(allowed, {t["topic_id"] for t in compact})
        self.assertGreater(len(compact), 0)
        self.assertLess(len(compact), 20)

        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            db_path = init_enrich_db(vault_dir)
            ts0 = datetime(2025, 4, 1, 10, 0, tzinfo=timezone.utc).timestamp()

            cids = [f"72000{i}@g.us" for i in range(1, 7)]
            conn = connect_vault(vault_dir)
            try:
                for i, cj in enumerate(cids):
                    conn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, 'group', ?)",
                        (cj, f"Stream {i + 1}", ts0 + i * 60),
                    )
                    conn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, ?, ?, 0, 'Pat', 0, ?)",
                        (cj, f"ST-{i}", ts0 + i * 60, f"Topic chat {i + 1}"),
                    )
                conn.commit()
            finally:
                conn.close()

            # Bootstrap profile for chat 1 only on Fast -> 0 Deep clusters exist -> Fast assign_topics skips gracefully
            econn = connect_enrich(vault_dir)
            try:
                self.assertEqual(should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE), (True, "bootstrap"))
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": cids[0],
                        "engine": THREAD_ENGINE_ID,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "Core build chat",
                        "entities": ["Harbour"],
                        "source_max_ts": ts0,
                        "source_sig": "fsig-0",
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(pending_assign_topics(vault_dir, engine=THREAD_ENGINE_ID), [])

            # Seed Deep profile for chat 1 and bootstrap 1 Deep cluster
            econn = connect_enrich(vault_dir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": cids[0],
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "Core build chat",
                        "entities": ["Harbour"],
                        "source_max_ts": ts0,
                        "source_sig": "dsig-0",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            cluster_calls = []

            def full_cluster_runner(cmd, reqs, extra_env=None):
                cluster_calls.append(reqs)
                return (
                    [
                        {
                            "task": "cluster_topics",
                            "engine": DEFAULT_LLM_ENGINE,
                            "elapsed_ms": 50,
                            "topics": [
                                {
                                    "topic_id": "harbour",
                                    "name": "Harbour Build",
                                    "kind": "project",
                                    "summary": "Harbour site coordination",
                                    "entities": ["Harbour"],
                                    "chats": [{"chat_jid": cids[0], "role": "Core", "confidence": 0.9}],
                                }
                            ],
                        }
                    ],
                    [],
                )

            boot_res = run_topic_clustering(
                vault_dir, engine=DEFAULT_LLM_ENGINE, incremental=True, runner=full_cluster_runner
            )
            self.assertEqual(boot_res["mode"], "full")
            self.assertEqual(boot_res["reason"], "bootstrap")
            self.assertEqual(len(cluster_calls), 1)

            # Add chat 2 Fast + Deep profiles; Fast assigns provisionally with assigned_by='apple-fm-26'
            econn = connect_enrich(vault_dir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": cids[1],
                        "engine": THREAD_ENGINE_ID,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "Harbour electrical",
                        "entities": ["Harbour"],
                        "source_max_ts": ts0 + 60,
                        "source_sig": "dsig-1",
                    },
                )
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": cids[1],
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "work_project",
                        "relevance": "high",
                        "summary": "Harbour electrical",
                        "entities": ["Harbour"],
                        "source_max_ts": ts0 + 60,
                        "source_sig": "dsig-1",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            def fast_assign_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for r in reqs:
                    row = {
                        "chat_jid": r["chat_jid"],
                        "task": "assign_topics",
                        "engine": THREAD_ENGINE_ID,
                        "assignments": [
                            {"topic_id": "harbour", "role": "Electrical", "confidence": 0.8},
                            {"topic_id": "hallucinated", "role": "Bad", "confidence": 0.9},
                        ],
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            fa_res = run_assign_topics(
                vault_dir, engine=THREAD_ENGINE_ID, chat_jid=cids[1], runner=fast_assign_runner
            )
            self.assertEqual(fa_res["assigned"], 1)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                tc_fast = econn.execute(
                    "SELECT engine, topic_id, assigned_by, role FROM topic_chats WHERE chat_jid = ?",
                    (cids[1],),
                ).fetchall()
                self.assertEqual(
                    [(r["engine"], r["topic_id"], r["assigned_by"], r["role"]) for r in tc_fast],
                    [(DEFAULT_LLM_ENGINE, "harbour", THREAD_ENGINE_ID, "Electrical")],
                )
                self.assertEqual(should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE), (False, "incremental"))
            finally:
                econn.close()

            # Deep re-evaluates provisional Fast row, promotes assigned_by=DEFAULT_LLM_ENGINE, sets new_topic_candidate
            deep_assign_calls = []

            def deep_assign_runner(cmd, reqs, extra_env=None, on_result=None):
                deep_assign_calls.extend(r["chat_jid"] for r in reqs)
                out = []
                for r in reqs:
                    row = {
                        "chat_jid": r["chat_jid"],
                        "task": "assign_topics",
                        "engine": DEFAULT_LLM_ENGINE,
                        "assignments": [{"topic_id": "harbour", "role": "MEP Lead", "confidence": 0.92}],
                        "new_topic_candidate": True,
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            inc_res = run_topic_clustering(
                vault_dir,
                engine=DEFAULT_LLM_ENGINE,
                incremental=True,
                runner=full_cluster_runner,
                assign_runner=deep_assign_runner,
            )
            self.assertEqual(inc_res["mode"], "incremental")
            self.assertEqual(inc_res["reason"], "incremental")
            self.assertEqual(deep_assign_calls, [cids[1]])
            self.assertEqual(len(cluster_calls), 1)

            econn = connect_enrich(vault_dir, readonly=True)
            try:
                tc_deep = econn.execute(
                    "SELECT assigned_by, role FROM topic_chats WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[1]),
                ).fetchall()
                self.assertEqual([(r["assigned_by"], r["role"]) for r in tc_deep], [(DEFAULT_LLM_ENGINE, "MEP Lead")])
                prof_data = json.loads(
                    econn.execute(
                        "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                        (DEFAULT_LLM_ENGINE, cids[1]),
                    ).fetchone()["data_json"]
                )
                self.assertTrue(prof_data["new_topic_candidate"])
            finally:
                econn.close()

            # Add 4 more unassigned Deep profiles -> total trigger_count = 1 (new_topic_candidate) + 4 = 5 -> threshold_reached!
            econn = connect_enrich(vault_dir)
            try:
                for i in range(2, 6):
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": cids[i],
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "medium",
                            "summary": f"Unassigned stream {i}",
                            "entities": [f"E{i}"],
                            "source_max_ts": ts0 + i * 60,
                            "source_sig": f"dsig-{i}",
                        },
                    )
                econn.commit()
                self.assertEqual(
                    should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE),
                    (True, "threshold_reached"),
                )
            finally:
                econn.close()

            thresh_res = run_topic_clustering(
                vault_dir, engine=DEFAULT_LLM_ENGINE, incremental=True, runner=full_cluster_runner
            )
            self.assertEqual(thresh_res["mode"], "full")
            self.assertEqual(thresh_res["reason"], "threshold_reached")
            self.assertEqual(len(cluster_calls), 2)

            # new_topic_candidate cleared after full re-cluster
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                raw_d = econn.execute(
                    "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[1]),
                ).fetchone()["data_json"]
                parsed_d = json.loads(raw_d) if raw_d else {}
                self.assertFalse(parsed_d.get("new_topic_candidate", False))
            finally:
                econn.close()

            # force_recluster=True overrides incremental mode even below threshold
            forced_res = run_topic_clustering(
                vault_dir,
                engine=DEFAULT_LLM_ENGINE,
                incremental=True,
                force_recluster=True,
                runner=full_cluster_runner,
            )
            self.assertEqual(forced_res["mode"], "full")
            self.assertEqual(forced_res["reason"], "forced")
            self.assertEqual(len(cluster_calls), 3)

            # Bug #4 regression: Fast must skip chats with active or legacy Deep assignments;
            # Deep skips legacy rows with empty updated_at or updated_at >= profile.source_max_ts,
            # and re-evaluates legacy rows when profile.source_max_ts > updated_at.
            self.assertEqual(
                pending_assign_topics(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=cids[0]),
                [],
            )
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    "UPDATE chat_profiles SET source_sig = 'changed-fast-sig' WHERE chat_jid = ? AND engine = ?",
                    (cids[0], THREAD_ENGINE_ID),
                )
                econn.execute(
                    "UPDATE topic_chats SET source_sig = '', updated_at = '' WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[0]),
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                pending_assign_topics(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=cids[0]),
                [],
            )
            self.assertEqual(
                pending_assign_topics(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=cids[0]),
                [],
            )
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    "UPDATE topic_chats SET source_sig = '', updated_at = '2025-04-02T00:00:00Z' WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[0]),
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                pending_assign_topics(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=cids[0]),
                [],
            )
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    "UPDATE topic_chats SET source_sig = '', updated_at = '2025-03-01T00:00:00Z' WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[0]),
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                len(pending_assign_topics(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=cids[0])),
                1,
            )

            # Bug #5 regression: evaluated empty assignments=[] persists topic_assign_sig / fast_topic_assign_sig
            # without sentinel rows in topic_chats, does not re-queue or trigger full recluster,
            # and re-queues when topic directory changes or new_topic_candidate=True.
            empty_cids = [f"72100{i}@g.us" for i in range(1, 6)]
            econn = connect_enrich(vault_dir)
            try:
                for i, ecj in enumerate(empty_cids):
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": ecj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "personal",
                            "relevance": "medium",
                            "summary": f"Standalone chat {i}",
                            "entities": [],
                            "source_max_ts": ts0 + 500 + i,
                            "source_sig": f"esig-{i}",
                        },
                    )
                econn.commit()
            finally:
                econn.close()

            def empty_assign_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for r in reqs:
                    row = {
                        "chat_jid": r["chat_jid"],
                        "task": "assign_topics",
                        "engine": r.get("engine", DEFAULT_LLM_ENGINE),
                        "assignments": [],
                        "new_topic_candidate": False,
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            # Run Deep empty assignments for all 5 standalone chats
            for ecj in empty_cids:
                res_empty = run_assign_topics(
                    vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=ecj, runner=empty_assign_runner
                )
                self.assertEqual(res_empty["assigned"], 0)
            self.assertEqual(
                [r["chat_jid"] for r in pending_assign_topics(vault_dir, engine=DEFAULT_LLM_ENGINE) if r["chat_jid"] in empty_cids],
                [],
            )
            # Fast empty evaluation also persists fast_topic_assign_sig cleanly
            run_assign_topics(
                vault_dir, engine=THREAD_ENGINE_ID, chat_jid=empty_cids[0], runner=empty_assign_runner
            )
            self.assertEqual(
                pending_assign_topics(vault_dir, engine=THREAD_ENGINE_ID, chat_jid=empty_cids[0]),
                [],
            )
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                sentinel_rows = econn.execute(
                    f"SELECT COUNT(*) FROM topic_chats WHERE chat_jid IN ({','.join('?' for _ in empty_cids)})",
                    empty_cids,
                ).fetchone()[0]
                self.assertEqual(sentinel_rows, 0)
                self.assertEqual(
                    should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE),
                    (False, "incremental"),
                )
                ecj0_data = json.loads(
                    econn.execute(
                        "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                        (DEFAULT_LLM_ENGINE, empty_cids[0]),
                    ).fetchone()["data_json"]
                )
                self.assertTrue(ecj0_data.get("topic_assign_sig"))
                self.assertTrue(ecj0_data.get("fast_topic_assign_sig"))
            finally:
                econn.close()

            # A new topic in the directory changes target_sig and re-queues evaluated 0-topic chats
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    "INSERT INTO topic_clusters (topic_id, engine, name, kind, summary, entities_json, created_at) VALUES ('new-dir-topic', ?, 'New Dir', 'project', 'Added', '[]', '2025-04-03T00:00:00Z')",
                    (DEFAULT_LLM_ENGINE,),
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                len(pending_assign_topics(vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=empty_cids[0])),
                1,
            )

            # Assigning a real topic clears the empty-eval marker
            def single_assign_runner(cmd, reqs, extra_env=None, on_result=None):
                row = {
                    "chat_jid": empty_cids[0],
                    "task": "assign_topics",
                    "engine": DEFAULT_LLM_ENGINE,
                    "assignments": [{"topic_id": "new-dir-topic", "role": "Member", "confidence": 0.88}],
                    "new_topic_candidate": False,
                }
                if on_result:
                    on_result(row)
                return [row], []

            run_assign_topics(
                vault_dir, engine=DEFAULT_LLM_ENGINE, chat_jid=empty_cids[0], runner=single_assign_runner
            )
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                ecj0_after = json.loads(
                    econn.execute(
                        "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                        (DEFAULT_LLM_ENGINE, empty_cids[0]),
                    ).fetchone()["data_json"]
                )
                self.assertNotIn("topic_assign_sig", ecj0_after)
            finally:
                econn.close()

            # Setting new_topic_candidate=True triggers threshold check even when evaluated
            econn = connect_enrich(vault_dir)
            try:
                for ecj in empty_cids:
                    raw = econn.execute(
                        "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                        (DEFAULT_LLM_ENGINE, ecj),
                    ).fetchone()["data_json"]
                    d = json.loads(raw) if raw else {}
                    d["new_topic_candidate"] = True
                    econn.execute(
                        "UPDATE chat_profiles SET data_json = ? WHERE engine = ? AND chat_jid = ?",
                        (json.dumps(d), DEFAULT_LLM_ENGINE, ecj),
                    )
                econn.commit()
                self.assertEqual(
                    should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE),
                    (True, "threshold_reached"),
                )
            finally:
                econn.close()

            # Full re-cluster clears new_topic_candidate and stamps topic_assign_sig on unassigned profiles
            run_topic_clustering(
                vault_dir, engine=DEFAULT_LLM_ENGINE, incremental=True, runner=full_cluster_runner
            )
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                self.assertEqual(
                    should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE),
                    (False, "incremental"),
                )
                ecj1_full = json.loads(
                    econn.execute(
                        "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                        (DEFAULT_LLM_ENGINE, empty_cids[1]),
                    ).fetchone()["data_json"]
                )
                self.assertNotIn("new_topic_candidate", ecj1_full)
                self.assertTrue(ecj1_full.get("topic_assign_sig"))
                c0_raw = econn.execute(
                    "SELECT data_json FROM chat_profiles WHERE engine = ? AND chat_jid = ?",
                    (DEFAULT_LLM_ENGINE, cids[0]),
                ).fetchone()["data_json"]
                c0_full = json.loads(c0_raw) if c0_raw else {}
                self.assertNotIn("topic_assign_sig", c0_full)
            finally:
                econn.close()

    def test_watermark_thread_windows_and_topic_briefings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault_dir = Path(td) / "vault"
            init_vault_db(vault_dir)
            init_enrich_db(vault_dir)

            chat_a = "730001@g.us"
            chat_b = "730002@g.us"
            chat_no_anchor = "730003@g.us"
            img_sha = "e" * 64
            ts_jan = datetime(2025, 1, 15, 10, 0, tzinfo=timezone.utc).timestamp()

            conn = connect_vault(vault_dir)
            try:
                for cj, name in ((chat_a, "Build A"), (chat_b, "Build B"), (chat_no_anchor, "Chatty")):
                    conn.execute(
                        "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, ?, 'group', ?)",
                        (cj, name, ts_jan + 60),
                    )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                    (img_sha, f"ee/{img_sha}.jpg"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text, media_sha256, media_mime) VALUES (?, 'WA-1', ?, 0, 'Alice', 1, 'Check this photo', ?, 'image/jpeg')",
                    (chat_a, ts_jan, img_sha),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, 'WB-1', ?, 0, 'Bob', 0, 'Confirm delivery Friday')",
                    (chat_b, ts_jan + 30),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type, text) VALUES (?, 'WC-1', ?, 0, 'Eve', 0, 'Nice weather today')",
                    (chat_no_anchor, ts_jan + 10),
                )
                conn.commit()
            finally:
                conn.close()

            # Zero-anchor receipt skip writes watermarked empty row on BOTH Fast and Deep
            with patch("wa_vault.enrich.resolve_adapter_command", return_value=(["/bin/echo"], {}, None)):
                for eng in (THREAD_ENGINE_ID, DEFAULT_LLM_ENGINE):
                    calls = []

                    def _no_call(cmd, reqs, extra_env=None, on_result=None):
                        calls.append(reqs)
                        return [], []

                    res = run_thread_enrich(
                        vault_dir, engines=[eng], tasks=["receipt"], chat_jid=chat_no_anchor, runner=_no_call
                    )
                    self.assertEqual(calls, [])
                    self.assertEqual(res["engines"][eng]["skipped_no_anchors"], 1)
                    self.assertEqual(
                        pending_thread_windows(vault_dir, task="receipt", engine=eng, chat_jid=chat_no_anchor),
                        [],
                    )

            # Seed legacy minutes row (source_sig == '') for chat_b -> skipped when max_ts unchanged
            econn = connect_enrich(vault_dir)
            try:
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": chat_b,
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Legacy minutes",
                        "source_max_ts": ts_jan + 30,
                        "source_sig": "",
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_b),
                [],
            )

            # Run Deep minutes & receipt on chat_a
            def _win_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for r in reqs:
                    row = {
                        "chat_jid": r["chat_jid"],
                        "window_key": r["window_key"],
                        "task": r["task"],
                        "engine": r["engine"],
                        "text": f"{r['task']} ok",
                        "data_json": {"receipts": []} if r["task"] == "receipt" else {"title": "T", "summary": "S"},
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            run_thread_enrich(vault_dir, engines=[DEFAULT_LLM_ENGINE], tasks=["minutes", "receipt"], chat_jid=chat_a, runner=_win_runner)
            self.assertEqual(pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])
            self.assertEqual(pending_thread_windows(vault_dir, task="receipt", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])

            # Late OCR adds media_text AND becomes a new receipt anchor -> re-queues both minutes & receipt
            econn = connect_enrich(vault_dir)
            try:
                upsert_enrichment(
                    econn,
                    {
                        "sha256": img_sha,
                        "task": "ocr",
                        "engine": "apple-vision-26",
                        "text": "RECEIPT TOTAL HK$ 245.00",
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(len(pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)), 1)
            rcpt_requeued = pending_thread_windows(vault_dir, task="receipt", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)
            self.assertEqual(len(rcpt_requeued), 1)
            self.assertEqual(rcpt_requeued[0]["receipt_anchor_count"], 1)

            # Re-run minutes, then add window annotation -> re-queued with user_notes
            run_thread_enrich(vault_dir, engines=[DEFAULT_LLM_ENGINE], tasks=["minutes"], chat_jid=chat_a, runner=_win_runner)
            self.assertEqual(pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])
            annot = create_user_annotation(
                vault_dir,
                target_type="minutes",
                target_key=f"{chat_a}|2025-01",
                chat_jid=chat_a,
                kind="correction",
                note_text="Contractor approved stage 1",
            )
            min_after_annot = pending_thread_windows(vault_dir, task="minutes", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)
            self.assertEqual(len(min_after_annot), 1)
            self.assertIn("Contractor approved stage 1", min_after_annot[0]["user_notes"])

            # Bug #3 regression: 'action' annotation target_type (not 'actions') triggers window re-queue & user_notes
            run_thread_enrich(vault_dir, engines=[DEFAULT_LLM_ENGINE], tasks=["actions"], chat_jid=chat_a, runner=_win_runner)
            self.assertEqual(pending_thread_windows(vault_dir, task="actions", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a), [])
            create_user_annotation(
                vault_dir,
                target_type="action",
                target_key=f"{chat_a}|2025-01|WA-1|Deliver beams",
                chat_jid=chat_a,
                kind="correction",
                note_text="Owner is Bob not Alice",
            )
            act_after_annot = pending_thread_windows(vault_dir, task="actions", engine=DEFAULT_LLM_ENGINE, chat_jid=chat_a)
            self.assertEqual(len(act_after_annot), 1)
            self.assertIn("Owner is Bob not Alice", act_after_annot[0]["user_notes"])

            # Topic briefings: pick fresh Fast Stage 3 digest over stale Deep via pick_best_enrichment_row
            econn = connect_enrich(vault_dir)
            try:
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": chat_a,
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": DEFAULT_LLM_ENGINE,
                        "text": "Stale Deep digest",
                        "data_json": {"title": "Stale", "summary": "Old Deep summary"},
                        "source_max_ts": ts_jan,
                        "source_sig": "old-deep-sig",
                    },
                )
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": chat_a,
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": THREAD_ENGINE_ID,
                        "text": "Fresh Fast digest",
                        "data_json": {"title": "Fresh", "summary": "New Fast summary"},
                        "source_max_ts": ts_jan + 600,
                        "source_sig": "new-fast-sig",
                    },
                )
                replace_topics_for_engine(
                    econn,
                    DEFAULT_LLM_ENGINE,
                    [
                        {
                            "topic_id": "build-stream",
                            "name": "Build Stream",
                            "kind": "project",
                            "summary": "Build coordination",
                            "chats": [{"chat_jid": chat_a, "role": "Main", "confidence": 0.9}],
                        }
                    ],
                )
                econn.commit()
            finally:
                econn.close()

            tb_reqs = pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE)
            self.assertEqual(len(tb_reqs), 1)
            self.assertIn("New Fast summary", tb_reqs[0]["chats"][0]["digest"])
            self.assertNotIn("Old Deep summary", tb_reqs[0]["chats"][0]["digest"])

            def _tb_runner(cmd, reqs, extra_env=None, on_result=None):
                out = []
                for r in reqs:
                    row = {
                        "topic_id": r["topic_id"],
                        "window_key": r["window_key"],
                        "engine": r["engine"],
                        "text": "Briefing saved",
                        "data_json": {"title": "B", "summary": "S"},
                    }
                    if on_result:
                        on_result(row)
                    out.append(row)
                return out, []

            run_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE, runner=_tb_runner)
            self.assertEqual(pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE), [])

            # Linked chat Stage 3 source_sig change re-queues briefing
            econn = connect_enrich(vault_dir)
            try:
                upsert_thread_enrichment(
                    econn,
                    {
                        "chat_jid": chat_a,
                        "window_key": "2025-01",
                        "task": "minutes",
                        "engine": THREAD_ENGINE_ID,
                        "text": "Newer Fast digest",
                        "data_json": {"title": "Fresh2", "summary": "Newer Fast summary"},
                        "source_max_ts": ts_jan + 600,
                        "source_sig": "new-fast-sig-2",
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(len(pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE)), 1)
            run_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE, runner=_tb_runner)

            # Membership change re-queues briefing
            econn = connect_enrich(vault_dir)
            try:
                upsert_topic_assignments(
                    econn,
                    cluster_engine=DEFAULT_LLM_ENGINE,
                    assigned_by=DEFAULT_LLM_ENGINE,
                    chat_jid=chat_b,
                    assignments=[{"topic_id": "build-stream", "role": "Logistics", "confidence": 0.85}],
                    source_sig="mem-sig",
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(len(pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE)), 1)
            run_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE, runner=_tb_runner)

            # Topic annotation edit re-queues briefing with user_notes
            t_annot = create_user_annotation(
                vault_dir,
                target_type="topic",
                target_key="build-stream",
                kind="context",
                note_text="Deadline moved to May",
            )
            tb_after_annot = pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE)
            self.assertEqual(len(tb_after_annot), 1)
            self.assertIn("Deadline moved to May", tb_after_annot[0]["user_notes"])
            update_user_annotation(vault_dir, t_annot["id"], note_text="Deadline moved to June")
            tb_after_edit = pending_topic_briefings(vault_dir, topic_id="build-stream", engine=DEFAULT_LLM_ENGINE)
            self.assertIn("Deadline moved to June", tb_after_edit[0]["user_notes"])
            self.assertTrue(annot["id"] > 0)

    def test_mlx_llm_adapter_assign_topics_and_user_notes(self) -> None:
        raw = {
            "assignments": [
                {"topic_id": "t1", "role": "R" * 100, "confidence": 1.7},
                {"topic_id": "t1", "role": "dup", "confidence": 0.2},
                {"topic_id": "bogus", "role": "bad", "confidence": 0.9},
                {"topic_id": "t2", "role": "Support", "confidence": -0.5},
                {"topic_id": "t3", "role": "Observer", "confidence": True},
                {"topic_id": "t4", "role": "Overflow", "confidence": 0.8},
            ],
            "new_topic_candidate": 1,
            "reason": "x" * 250,
        }
        clean = mlx_llm_adapter._sanitize_assign_topics_output(raw, {"t1", "t2", "t3", "t4"})
        self.assertEqual(len(clean["assignments"]), 3)
        self.assertEqual(clean["assignments"][0], {"topic_id": "t1", "role": "R" * 80, "confidence": 1.0})
        self.assertEqual(clean["assignments"][1], {"topic_id": "t2", "role": "Support", "confidence": 0.0})
        self.assertEqual(clean["assignments"][2], {"topic_id": "t3", "role": "Observer", "confidence": 0.7})
        self.assertTrue(clean["new_topic_candidate"])
        self.assertEqual(len(clean["reason"]), 200)

        nan_clean = mlx_llm_adapter._sanitize_assign_topics_output(
            {"assignments": [{"topic_id": "t1", "role": "Lead", "confidence": float("nan")}]},
            {"t1"},
        )
        self.assertEqual(nan_clean["assignments"][0]["confidence"], 0.7)

        self.assertEqual(mlx_llm_adapter._format_user_notes_block(""), "")
        self.assertIn(
            "=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===",
            mlx_llm_adapter._format_user_notes_block("Fix label"),
        )
        for prompt in (
            mlx_llm_adapter._build_profile_user_prompt({"chat_jid": "a@g.us", "user_notes": "NOTE-P"}),
            mlx_llm_adapter._build_thread_user_prompt({"chat_jid": "a@g.us", "user_notes": "NOTE-T"}),
            mlx_llm_adapter._build_briefing_user_prompt({"window_key": "2025-01", "user_notes": "NOTE-B"}),
            mlx_llm_adapter._build_assign_topics_user_prompt(
                {"chat_jid": "a@g.us", "topics": [{"topic_id": "t1", "name": "T1"}], "user_notes": "NOTE-A"}
            ),
        ):
            self.assertIn("=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===", prompt)

        # Adapter subprocess short-circuits empty topics without importing mlx_lm
        import subprocess
        import sys

        adapter_path = Path(mlx_llm_adapter.__file__).resolve()
        proc = subprocess.run(
            [sys.executable, str(adapter_path), "--engine-id", DEFAULT_LLM_ENGINE, "--model-path", "/nonexistent"],
            input=json.dumps({"task": "assign_topics", "chat_jid": "a@g.us", "topics": []}) + "\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["assignments"], [])
        self.assertFalse(out["new_topic_candidate"])
        self.assertEqual(out["elapsed_ms"], 0)

    def test_legacy_pre_5a_enrich_db_auto_migrates_on_read_and_server_start(self) -> None:
        from wa_vault.enrich_manager import EnrichmentManager
        from wa_vault.settings import AppSettings

        def _seed_legacy_vault(root: Path) -> tuple[Path, Path, str]:
            vault_dir = root / "vault"
            init_vault_db(vault_dir)
            chat_jid = "141001@s.whatsapp.net"
            msg_ts = 1737000000.0
            vconn = connect_vault(vault_dir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts, message_count) VALUES (?, 'Legacy Chat', 'dm', ?, 3)",
                    (chat_jid, msg_ts),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text) VALUES (?, 'STZ-LEG-1', ?, 0, 0, 'legacy msg')",
                    (chat_jid, msg_ts),
                )
                vconn.commit()
            finally:
                vconn.close()

            db_path = enrich_db_path(vault_dir)
            sconn = sqlite3.connect(str(db_path))
            try:
                sconn.executescript(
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
                    );
                    CREATE TABLE thread_enrichments (
                        chat_jid TEXT NOT NULL,
                        window_key TEXT NOT NULL,
                        task TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        lang TEXT,
                        text TEXT,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (chat_jid, window_key, task, engine)
                    );
                    CREATE TABLE chat_profiles (
                        chat_jid TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        category TEXT NOT NULL,
                        relevance TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        entities_json TEXT NOT NULL,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (chat_jid, engine)
                    );
                    CREATE TABLE topic_clusters (
                        topic_id TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        name TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        entities_json TEXT NOT NULL,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (topic_id, engine)
                    );
                    CREATE TABLE topic_chats (
                        topic_id TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        chat_jid TEXT NOT NULL,
                        role TEXT,
                        confidence REAL,
                        PRIMARY KEY (topic_id, engine, chat_jid)
                    );
                    CREATE TABLE topic_briefings (
                        topic_id TEXT NOT NULL,
                        window_key TEXT NOT NULL,
                        engine TEXT NOT NULL,
                        lang TEXT,
                        text TEXT,
                        data_json TEXT,
                        elapsed_ms INTEGER,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (topic_id, window_key, engine)
                    );
                    """
                )
                sconn.execute(
                    """
                    INSERT INTO chat_profiles (chat_jid, engine, category, relevance, summary, entities_json, data_json, elapsed_ms, created_at)
                    VALUES (?, ?, 'work_project', 'high', 'Legacy project chat', '["SMCC"]', ?, 10, '2025-01-16T00:00:00Z')
                    """,
                    (chat_jid, DEFAULT_LLM_ENGINE, json.dumps({"latest_msg_ts": msg_ts})),
                )
                sconn.execute(
                    """
                    INSERT INTO thread_enrichments (chat_jid, window_key, task, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES (?, '2025-01', 'minutes', ?, 'en', 'Legacy minutes', ?, 12, '2025-01-16T00:00:00Z')
                    """,
                    (chat_jid, DEFAULT_LLM_ENGINE, json.dumps({"latest_msg_ts": msg_ts})),
                )
                sconn.execute(
                    """
                    INSERT INTO topic_clusters (topic_id, engine, name, kind, summary, entities_json, data_json, elapsed_ms, created_at)
                    VALUES ('legacy-topic', ?, 'Legacy Topic', 'project', 'Legacy summary', '[]', NULL, 5, '2025-01-16T00:00:00Z')
                    """,
                    (DEFAULT_LLM_ENGINE,),
                )
                sconn.execute(
                    """
                    INSERT INTO topic_chats (topic_id, engine, chat_jid, role, confidence)
                    VALUES ('legacy-topic', ?, ?, 'Lead', 0.9)
                    """,
                    (DEFAULT_LLM_ENGINE, chat_jid),
                )
                sconn.execute(
                    """
                    INSERT INTO topic_briefings (topic_id, window_key, engine, lang, text, data_json, elapsed_ms, created_at)
                    VALUES ('legacy-topic', '2025-01', ?, 'en', 'Legacy briefing', ?, 15, '2025-01-16T00:00:00Z')
                    """,
                    (DEFAULT_LLM_ENGINE, json.dumps({"latest_msg_ts": msg_ts})),
                )
                sconn.commit()
            finally:
                sconn.close()
            os.chmod(db_path, 0o600)
            return vault_dir, db_path, chat_jid

        # 1. Cold LayeredVaultReader on pre-5A enrich.sqlite (no init_enrich_db first)
        with tempfile.TemporaryDirectory() as td1:
            vault_dir, db_path, chat_jid = _seed_legacy_vault(Path(td1))
            with LayeredVaultReader(vault_dir) as reader:
                profs = reader.list_chat_profiles()
                self.assertTrue(profs["has_enrich"])
                self.assertEqual(profs["total"], 1)
                self.assertEqual(profs["items"][0]["chat_jid"], chat_jid)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
            # Fast-path read-only check returns False once already migrated
            self.assertFalse(ensure_enrich_migrated(vault_dir))
            econn = connect_enrich(vault_dir, readonly=True)
            try:
                self.assertEqual(
                    econn.execute("SELECT source_max_ts FROM chat_profiles").fetchone()[0],
                    1737000000.0,
                )
                self.assertEqual(
                    econn.execute("SELECT source_max_ts FROM thread_enrichments").fetchone()[0],
                    1737000000.0,
                )
                self.assertEqual(
                    econn.execute("SELECT source_max_ts FROM topic_briefings").fetchone()[0],
                    1737000000.0,
                )
                self.assertEqual(
                    econn.execute("SELECT assigned_by FROM topic_chats").fetchone()[0],
                    DEFAULT_LLM_ENGINE,
                )
            finally:
                econn.close()

        # 2. Cold EnrichmentManager.status() on pre-5A enrich.sqlite
        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2)
            vault_dir2, db_path2, _ = _seed_legacy_vault(root2)
            mgr = EnrichmentManager(
                vault_dir2,
                settings=AppSettings(root2 / "settings.json"),
                scheduler_enabled=False,
            )
            st = mgr.status()
            self.assertIn("pending", st)
            self.assertEqual(stat.S_IMODE(db_path2.stat().st_mode), 0o600)

        # 3. Cold HTTP server endpoints GET /api/enrichments/profiles and GET /api/enrich/status
        with tempfile.TemporaryDirectory() as td3:
            root3 = Path(td3)
            vault_dir3, db_path3, chat_jid3 = _seed_legacy_vault(root3)
            srv = create_server(
                vault_dir3,
                host="127.0.0.1",
                port=0,
                registry_path=root3 / "locations.json",
                settings=AppSettings(root3 / "settings.json"),
                start_auto_enrich=False,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with urllib.request.urlopen(f"{base}/api/enrichments/profiles", timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    body_p = json.loads(resp.read())
                self.assertTrue(body_p["has_enrich"])
                self.assertEqual(body_p["total"], 1)
                self.assertEqual(body_p["items"][0]["chat_jid"], chat_jid3)

                with urllib.request.urlopen(f"{base}/api/enrich/status", timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    body_s = json.loads(resp.read())
                self.assertIn("pending", body_s)
                self.assertIn("deep_gates", body_s)
            finally:
                srv.shutdown()
                srv.server_close()
            self.assertEqual(stat.S_IMODE(db_path3.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
