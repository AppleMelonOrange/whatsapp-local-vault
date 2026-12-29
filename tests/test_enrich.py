# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Synthetic tests for Part B Slice 1 enrichment store, FTS5 search, and layered reader."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wa_vault.enrich import (
    connect_enrich,
    enrich_db_path,
    enrich_status,
    group_enrichments_by_sha,
    init_enrich_db,
    pending_blobs,
    run_enrich,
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


if __name__ == "__main__":
    unittest.main()
