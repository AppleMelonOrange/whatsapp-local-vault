# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Synthetic tests for Part B Slice 1 enrichment store, FTS5 search, and layered reader."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wa_vault.adapters import mlx_vlm_adapter
from wa_vault.enrich import (
    connect_enrich,
    enrich_db_path,
    enrich_status,
    group_enrichments_by_sha,
    init_enrich_db,
    pending_blobs,
    run_enrich,
    should_run_vlm_on_blob,
    upsert_enrichment,
)
from wa_vault.layered import LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import _fts_escape_query, visible_message_sql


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


if __name__ == "__main__":
    unittest.main()
