# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 3: People Gallery, Search, Photo Badges, Contextual AI, and Structural SSOT."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

import numpy as np
from PIL import Image

from wa_vault.contextual_ai import resolve_target_context
from wa_vault.enrich import connect_enrich, init_enrich_db
from wa_vault.face_sync import (
    DEFAULT_FACE_ENGINE,
    encode_embedding_f16,
    find_shas_by_person_query,
    get_faces_for_shas,
    get_people_matched_shas,
    get_person_matched_shas,
    get_synced_people_by_uuids,
    get_synced_person,
    list_synced_people,
    replace_photos_people_and_rematch,
)
from wa_vault.layered import LIVE_OVERLAY_SUBDIR, LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server
from wa_vault.settings import AppSettings


def _basis_vec(idx: int) -> np.ndarray:
    vec = np.zeros(512, dtype=np.float32)
    vec[idx % 512] = 1.0
    return vec


def _save_dummy_jpeg(base_dir: Path, sha: str, color: tuple[int, int, int]) -> str:
    rel = f"{sha[:2]}/{sha}.jpg"
    full = base_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    Image.new("RGB", (120, 120), color).save(full, format="JPEG", quality=85)
    return rel


def _build_layered_face_fixture(root: Path) -> dict[str, object]:
    """Create archive vault + live_desktop overlay + enrich.sqlite with synced people and face matches."""
    vault_dir = root / "vault"
    overlay_dir = vault_dir / LIVE_OVERLAY_SUBDIR
    init_vault_db(vault_dir)
    init_vault_db(overlay_dir)
    init_enrich_db(vault_dir)

    chat_dm = "1000000001@s.whatsapp.net"
    chat_grp = "2000000001@g.us"

    sha_a1 = "a1" + "0" * 62
    sha_a2 = "a2" + "0" * 62
    sha_ab = "ab" + "0" * 62
    sha_live = "c1" + "0" * 62
    sha_unmatched = "d1" + "0" * 62

    rel_a1 = _save_dummy_jpeg(vault_dir, sha_a1, (200, 40, 40))
    rel_a2 = _save_dummy_jpeg(vault_dir, sha_a2, (40, 200, 40))
    rel_ab = _save_dummy_jpeg(vault_dir, sha_ab, (40, 40, 200))
    rel_unmatched = _save_dummy_jpeg(vault_dir, sha_unmatched, (140, 140, 140))
    rel_live = _save_dummy_jpeg(overlay_dir, sha_live, (220, 180, 40))

    vconn = connect_vault(vault_dir)
    try:
        vconn.execute(
            "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES (?, 'dm', 'DM Contact One', 1740000500.0, 4)",
            (chat_dm,),
        )
        vconn.execute(
            "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES (?, 'group', 'Weekend Group', 1740000400.0, 2)",
            (chat_grp,),
        )
        for sha, rel in (
            (sha_a1, rel_a1),
            (sha_a2, rel_a2),
            (sha_ab, rel_ab),
            (sha_unmatched, rel_unmatched),
        ):
            vconn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 256, ?)",
                (sha, rel),
            )

        archive_msgs = [
            (chat_dm, "STZ-A1", 1740000100.0, 0, "DM Contact One", 1, "Morning walk", "Park photo", sha_a1, "image/jpeg", rel_a1),
            (chat_dm, "STZ-A2", 1740000200.0, 1, None, 1, None, "Alice Synthetic at lunch", sha_a2, "image/jpeg", rel_a2),
            (chat_grp, "STZ-AB", 1740000300.0, 0, "Member Two", 1, None, "Team dinner", sha_ab, "image/jpeg", rel_ab),
            (chat_dm, "STZ-UNM", 1740000150.0, 0, "DM Contact One", 1, None, "Unknown face", sha_unmatched, "image/jpeg", rel_unmatched),
        ]
        for cj, stz, ts, me, sn, mt, txt, cap, sha, mime, rpath in archive_msgs:
            vconn.execute(
                """
                INSERT INTO messages
                    (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type,
                     text, caption, media_sha256, media_mime, media_rel_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cj, stz, ts, me, sn, mt, txt, cap, sha, mime, rpath),
            )
        vconn.commit()
    finally:
        vconn.close()

    oconn = connect_vault(overlay_dir)
    try:
        oconn.execute(
            "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES (?, 'group', 'Weekend Group', 1740000600.0, 1)",
            (chat_grp,),
        )
        oconn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 256, ?)",
            (sha_live, rel_live),
        )
        oconn.execute(
            """
            INSERT INTO messages
                (chat_jid, stanza_id, sent_ts, is_from_me, sender_name, msg_type,
                 text, caption, media_sha256, media_mime, media_rel_path)
            VALUES (?, 'STZ-LIVE', 1740000600.0, 0, 'Member Two', 1, NULL, 'Live hike snapshot', ?, 'image/jpeg', ?)
            """,
            (chat_grp, sha_live, rel_live),
        )
        oconn.commit()
    finally:
        oconn.close()

    vec_alice = _basis_vec(0)
    vec_bob = _basis_vec(1)
    vec_unknown = _basis_vec(99)

    econn = connect_enrich(vault_dir)
    try:
        now = "2026-02-01T10:00:00Z"
        for sha, count in ((sha_a1, 1), (sha_a2, 1), (sha_ab, 2), (sha_live, 1), (sha_unmatched, 1)):
            econn.execute(
                "INSERT INTO media_face_scans (sha256, engine, face_count, elapsed_ms, created_at) VALUES (?, ?, ?, 15, ?)",
                (sha, DEFAULT_FACE_ENGINE, count, now),
            )
        # Single-face photos of Alice
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.1, 0.2, 0.3, 0.4, 0.98, ?, ?)",
            (sha_a1, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_alice), now),
        )
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.2, 0.2, 0.25, 0.35, 0.97, ?, ?)",
            (sha_a2, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_alice), now),
        )
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.15, 0.15, 0.3, 0.3, 0.96, ?, ?)",
            (sha_live, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_alice), now),
        )
        # Group photo with Alice (face 0) and Bob (face 1)
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.1, 0.1, 0.2, 0.2, 0.95, ?, ?)",
            (sha_ab, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_alice), now),
        )
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 1, 0.6, 0.1, 0.2, 0.2, 0.94, ?, ?)",
            (sha_ab, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_bob), now),
        )
        # Unmatched face
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.3, 0.3, 0.2, 0.2, 0.90, ?, ?)",
            (sha_unmatched, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec_unknown), now),
        )
        # Also add an OCR enrichment on sha_a1 to test contextual_ai side-by-side output
        econn.execute(
            """
            INSERT INTO media_enrichments (sha256, task, engine, lang, text, data_json, elapsed_ms, created_at)
            VALUES (?, 'ocr', 'apple-vision', 'en', 'Botanic Gardens Sign', '{}', 12, ?)
            """,
            (sha_a1, now),
        )
        econn.commit()
    finally:
        econn.close()

    replace_photos_people_and_rematch(
        vault_dir,
        [
            {
                "person_uuid": "uuid-alice",
                "display_name": "Alice Synthetic",
                "full_name": "Alice A. Synthetic",
                "person_uri": "contact://alice",
                "seeds": [{"embedding": vec_alice, "quality": 0.9, "source_kind": "asset_crop"}],
            },
            {
                "person_uuid": "uuid-bob",
                "display_name": "Bob Sample",
                "full_name": "Robert Sample",
                "person_uri": "contact://bob",
                "seeds": [{"embedding": vec_bob, "quality": 0.9, "source_kind": "asset_crop"}],
            },
        ],
        threshold=0.42,
        margin=0.05,
    )

    return {
        "vault_dir": vault_dir,
        "overlay_dir": overlay_dir,
        "chat_dm": chat_dm,
        "chat_grp": chat_grp,
        "sha_a1": sha_a1,
        "sha_a2": sha_a2,
        "sha_ab": sha_ab,
        "sha_live": sha_live,
        "sha_unmatched": sha_unmatched,
    }


class TestFaceSlice3Core(unittest.TestCase):
    def test_missing_enrich_db_returns_empty_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "empty_vault"
            init_vault_db(vault)
            self.assertEqual(list_synced_people(vault), [])
            self.assertIsNone(get_synced_person(vault, "uuid-alice"))
            self.assertEqual(get_faces_for_shas(vault, ["a" * 64]), {})
            self.assertEqual(get_person_matched_shas(vault, "uuid-alice"), {})
            self.assertEqual(find_shas_by_person_query(vault, "Alice"), {})
            self.assertEqual(find_shas_by_person_query(vault, ""), {})

    def test_ssot_query_helpers_layered_media_and_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fix = _build_layered_face_fixture(Path(tmp))
            vault_dir: Path = fix["vault_dir"]  # type: ignore[assignment]
            chat_dm: str = fix["chat_dm"]  # type: ignore[assignment]
            chat_grp: str = fix["chat_grp"]  # type: ignore[assignment]
            sha_a1: str = fix["sha_a1"]  # type: ignore[assignment]
            sha_a2: str = fix["sha_a2"]  # type: ignore[assignment]
            sha_ab: str = fix["sha_ab"]  # type: ignore[assignment]
            sha_live: str = fix["sha_live"]  # type: ignore[assignment]
            sha_unmatched: str = fix["sha_unmatched"]  # type: ignore[assignment]

            # 1. list_synced_people ordering: Alice (4 photos) > Bob (1 photo)
            people = list_synced_people(vault_dir)
            self.assertEqual([p["person_uuid"] for p in people], ["uuid-alice", "uuid-bob"])
            self.assertEqual(people[0]["matched_photo_count"], 4)
            self.assertEqual(people[1]["matched_photo_count"], 1)

            alice = get_synced_person(vault_dir, "uuid-alice")
            self.assertIsNotNone(alice)
            assert alice is not None
            self.assertEqual(alice["display_name"], "Alice Synthetic")
            self.assertIsNone(get_synced_person(vault_dir, "missing-uuid"))

            # 2. get_faces_for_shas includes matched + unmatched faces
            faces_map = get_faces_for_shas(vault_dir, [sha_ab, sha_unmatched])
            self.assertEqual(len(faces_map[sha_ab]), 2)
            self.assertEqual(faces_map[sha_ab][0]["display_name"], "Alice Synthetic")
            self.assertEqual(faces_map[sha_ab][1]["display_name"], "Bob Sample")
            self.assertEqual(len(faces_map[sha_unmatched]), 1)
            self.assertIsNone(faces_map[sha_unmatched][0]["person_uuid"])
            self.assertIsNone(faces_map[sha_unmatched][0]["display_name"])

            # 3. get_person_matched_shas
            alice_shas = get_person_matched_shas(vault_dir, "uuid-alice")
            self.assertEqual(set(alice_shas.keys()), {sha_a1, sha_a2, sha_ab, sha_live})
            self.assertIn("box", alice_shas[sha_a1])
            self.assertAlmostEqual(alice_shas[sha_a1]["box"]["w"], 0.3, places=4)

            # 4. find_shas_by_person_query (display_name and full_name, case-insensitive)
            self.assertEqual(
                set(find_shas_by_person_query(vault_dir, "alice").keys()),
                {sha_a1, sha_a2, sha_ab, sha_live},
            )
            self.assertEqual(
                find_shas_by_person_query(vault_dir, "robert"),
                {sha_ab: ["Bob Sample"]},
            )
            self.assertEqual(find_shas_by_person_query(vault_dir, "   "), {})

            # 5. LayeredVaultReader.get_chat_media with person_uuid filter
            with LayeredVaultReader(vault_dir) as reader:
                all_dm_media, dm_total = reader.get_chat_media(chat_dm, "media", 50, 0)
                self.assertEqual(dm_total, 3)
                alice_dm_media, alice_dm_total = reader.get_chat_media(
                    chat_dm, "media", 50, 0, person_uuid="uuid-alice"
                )
                self.assertEqual(alice_dm_total, 2)
                self.assertEqual([it["media_sha256"] for it in alice_dm_media], [sha_a2, sha_a1])
                bob_dm_media, bob_dm_total = reader.get_chat_media(
                    chat_dm, "media", 50, 0, person_uuid="uuid-bob"
                )
                self.assertEqual(bob_dm_total, 0)
                self.assertEqual(bob_dm_media, [])

                # 6. LayeredVaultReader.get_person_media across archive + live overlay
                self.assertIsNone(reader.get_person_media("nonexistent"))
                page1 = reader.get_person_media("uuid-alice", offset=0, limit=2)
                assert page1 is not None
                self.assertEqual(page1["total"], 4)
                self.assertEqual(
                    [it["sha256"] for it in page1["items"]],
                    [sha_live, sha_ab],
                )
                self.assertEqual(page1["items"][0]["chat_name"], "Weekend Group")
                self.assertEqual(page1["items"][0]["stanza_id"], "STZ-LIVE")
                self.assertIn("ts", page1["items"][0])
                self.assertIn("sent_ts", page1["items"][0])
                self.assertIsNotNone(page1["items"][0]["score"])
                self.assertIsNotNone(page1["items"][0]["box"])

                page2 = reader.get_person_media("uuid-alice", offset=2, limit=2)
                assert page2 is not None
                self.assertEqual([it["sha256"] for it in page2["items"]], [sha_a2, sha_a1])

                grp_only = reader.get_person_media("uuid-alice", chat_jid=chat_grp)
                assert grp_only is not None
                self.assertEqual(grp_only["total"], 2)
                self.assertEqual([it["sha256"] for it in grp_only["items"]], [sha_live, sha_ab])

                # 7. search union deduplicates STZ-A2 (already matched by FTS caption)
                from wa_vault.server import _fts_escape_query, visible_message_sql

                hits = reader.search(
                    _fts_escape_query("Alice"),
                    20,
                    visible_message_sql,
                    raw_query="Alice",
                )
                stanzas = [(h["chat_jid"], h["stanza_id"]) for h in hits]
                self.assertEqual(len(stanzas), len(set(stanzas)))
                by_stz = {h["stanza_id"]: h for h in hits}
                self.assertEqual(set(by_stz.keys()), {"STZ-LIVE", "STZ-AB", "STZ-A2", "STZ-A1"})
                self.assertIsNone(by_stz["STZ-A2"].get("match_source"))  # FTS hit kept
                self.assertEqual(by_stz["STZ-LIVE"]["match_source"], "faces")
                self.assertEqual(by_stz["STZ-LIVE"]["match_engine"], DEFAULT_FACE_ENGINE)
                self.assertEqual(by_stz["STZ-LIVE"]["match_snippet"], "Person: Alice Synthetic")

    def test_contextual_ai_people_injection_and_ssot_rename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fix = _build_layered_face_fixture(Path(tmp))
            vault_dir: Path = fix["vault_dir"]  # type: ignore[assignment]
            chat_dm: str = fix["chat_dm"]  # type: ignore[assignment]
            sha_a1: str = fix["sha_a1"]  # type: ignore[assignment]
            sha_ab: str = fix["sha_ab"]  # type: ignore[assignment]

            with LayeredVaultReader(vault_dir) as reader:
                media_ctx = resolve_target_context(
                    reader, vault_dir, target_type="media", target_key=sha_ab
                )
                self.assertIn("PEOPLE: Alice Synthetic, Bob Sample", media_ctx["context_text"])
                self.assertEqual(media_ctx["structured_item"]["people"], ["Alice Synthetic", "Bob Sample"])

                batch_ctx = resolve_target_context(
                    reader, vault_dir, target_type="media", target_key=f"{sha_a1},{sha_ab}"
                )
                self.assertIn("PEOPLE: Alice Synthetic, Bob Sample", batch_ctx["context_text"])

                msg_ctx = resolve_target_context(
                    reader, vault_dir, target_type="message", target_key="STZ-A1", chat_jid=chat_dm
                )
                self.assertIn("OCR: Botanic Gardens Sign", msg_ctx["context_text"])
                self.assertIn("PEOPLE: Alice Synthetic", msg_ctx["context_text"])

            # SSOT rename in photos_people (no vault re-scan, no match table edit)
            econn = connect_enrich(vault_dir)
            try:
                econn.execute(
                    "UPDATE photos_people SET display_name = 'Alicia Renamed', full_name = 'Alicia Renamed' WHERE person_uuid = 'uuid-alice'"
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vault_dir) as reader:
                media_ctx_after = resolve_target_context(
                    reader, vault_dir, target_type="media", target_key=sha_ab
                )
                self.assertIn("PEOPLE: Alicia Renamed, Bob Sample", media_ctx_after["context_text"])
                self.assertNotIn("Alice Synthetic", media_ctx_after["context_text"])

                msg_ctx_after = resolve_target_context(
                    reader, vault_dir, target_type="message", target_key="STZ-A1", chat_jid=chat_dm
                )
                self.assertIn("PEOPLE: Alicia Renamed", msg_ctx_after["context_text"])
                self.assertNotIn("PEOPLE: Alice Synthetic", msg_ctx_after["context_text"])
                stz_a1_line = next(
                    ln for ln in msg_ctx_after["context_text"].splitlines() if "[STZ-A1]" in ln
                )
                self.assertIn("PEOPLE: Alicia Renamed", stz_a1_line)
                self.assertNotIn("Alice Synthetic", stz_a1_line)


class TestFaceSlice3HTTPAndUI(unittest.TestCase):
    def test_http_endpoints_and_ssot_rename_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fix = _build_layered_face_fixture(root)
            vault_dir: Path = fix["vault_dir"]  # type: ignore[assignment]
            chat_dm: str = fix["chat_dm"]  # type: ignore[assignment]
            chat_grp: str = fix["chat_grp"]  # type: ignore[assignment]
            sha_a1: str = fix["sha_a1"]  # type: ignore[assignment]
            sha_a2: str = fix["sha_a2"]  # type: ignore[assignment]
            sha_ab: str = fix["sha_ab"]  # type: ignore[assignment]
            sha_live: str = fix["sha_live"]  # type: ignore[assignment]

            settings = AppSettings(root / "settings.json")
            server = create_server(
                vault_dir=vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "registry.json",
                settings=settings,
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def _get_json(url: str) -> dict:
                    with urllib.request.urlopen(url, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                # 1. GET /api/people
                ppl = _get_json(f"{base}/api/people")
                self.assertEqual([p["person_uuid"] for p in ppl["people"]], ["uuid-alice", "uuid-bob"])
                self.assertEqual(ppl["people"][0]["display_name"], "Alice Synthetic")
                self.assertEqual(ppl["people"][0]["matched_photo_count"], 4)

                # 2. GET /api/people/<uuid>/media pagination + chat_jid filter + 404
                p1 = _get_json(f"{base}/api/people/uuid-alice/media?offset=0&limit=2")
                self.assertEqual(p1["total"], 4)
                self.assertTrue(p1["has_more"])
                self.assertEqual([it["sha256"] for it in p1["items"]], [sha_live, sha_ab])

                p2 = _get_json(f"{base}/api/people/uuid-alice/media?offset=2&limit=2")
                self.assertFalse(p2["has_more"])
                self.assertEqual([it["sha256"] for it in p2["items"]], [sha_a2, sha_a1])

                p_grp = _get_json(f"{base}/api/people/uuid-alice/media?chat_jid={quote(chat_grp, safe='')}")
                self.assertEqual(p_grp["total"], 2)
                self.assertEqual([it["sha256"] for it in p_grp["items"]], [sha_live, sha_ab])

                with self.assertRaises(urllib.error.HTTPError) as ctx404:
                    urllib.request.urlopen(f"{base}/api/people/does-not-exist/media", timeout=5)
                self.assertEqual(ctx404.exception.code, 404)

                # 3. GET /api/media/<sha>/faces
                f_ab = _get_json(f"{base}/api/media/{sha_ab}/faces")
                self.assertEqual(f_ab["sha256"], sha_ab)
                self.assertEqual(
                    [f["display_name"] for f in f_ab["faces"]],
                    ["Alice Synthetic", "Bob Sample"],
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx400:
                    urllib.request.urlopen(f"{base}/api/media/not-a-sha/faces", timeout=5)
                self.assertEqual(ctx400.exception.code, 400)

                # 4. GET /api/chats/<jid>/media?person_uuid=...
                dm_enc = quote(chat_dm, safe="")
                filtered_media = _get_json(f"{base}/api/chats/{dm_enc}/media?tab=media&person_uuid=uuid-alice")
                self.assertEqual(filtered_media["total"], 2)
                self.assertEqual([it["media_sha256"] for it in filtered_media["items"]], [sha_a2, sha_a1])

                # 5. Multi-select people API: GET /api/people/media (AND/OR + validation)
                ms_all = _get_json(
                    f"{base}/api/people/media?person_uuid=uuid-alice&person_uuid=uuid-bob&match=all"
                )
                self.assertEqual(ms_all["match_mode"], "all")
                self.assertEqual(ms_all["total"], 1)
                self.assertEqual([it["sha256"] for it in ms_all["items"]], [sha_ab])
                self.assertEqual([p["person_uuid"] for p in ms_all["people"]], ["uuid-alice", "uuid-bob"])

                ms_any = _get_json(
                    f"{base}/api/people/media?person_uuids=uuid-alice,uuid-bob&match=any"
                )
                self.assertEqual(ms_any["match_mode"], "any")
                self.assertEqual(ms_any["total"], 4)
                self.assertEqual(
                    [it["sha256"] for it in ms_any["items"]],
                    [sha_live, sha_ab, sha_a2, sha_a1],
                )

                with self.assertRaises(urllib.error.HTTPError) as ctx_no_uuid:
                    urllib.request.urlopen(f"{base}/api/people/media", timeout=5)
                self.assertEqual(ctx_no_uuid.exception.code, 400)

                with self.assertRaises(urllib.error.HTTPError) as ctx_bad_match:
                    urllib.request.urlopen(
                        f"{base}/api/people/media?person_uuid=uuid-alice&match=xor", timeout=5
                    )
                self.assertEqual(ctx_bad_match.exception.code, 400)

                with self.assertRaises(urllib.error.HTTPError) as ctx_missing_uuid:
                    urllib.request.urlopen(
                        f"{base}/api/people/media?person_uuid=uuid-alice&person_uuid=missing-uuid",
                        timeout=5,
                    )
                self.assertEqual(ctx_missing_uuid.exception.code, 404)

                # Direct helper verification
                self.assertEqual(
                    list(get_people_matched_shas(vault_dir, ["uuid-alice", "uuid-bob"], match_mode="all").keys()),
                    [sha_ab],
                )
                self.assertEqual(
                    len(get_people_matched_shas(vault_dir, ["uuid-alice", "uuid-bob"], match_mode="any")),
                    4,
                )
                self.assertEqual(
                    [p["person_uuid"] for p in get_synced_people_by_uuids(vault_dir, ["uuid-bob", "uuid-alice"])],
                    ["uuid-bob", "uuid-alice"],
                )

                # 6. GET /api/search?q=<name>
                s_bob = _get_json(f"{base}/api/search?q=Bob")
                self.assertEqual(len(s_bob["results"]), 1)
                self.assertEqual(s_bob["results"][0]["stanza_id"], "STZ-AB")
                self.assertEqual(s_bob["results"][0]["match_source"], "faces")
                self.assertEqual(s_bob["results"][0]["match_snippet"], "Person: Bob Sample")

                # 6. SSOT rename in photos_people propagates immediately everywhere
                econn = connect_enrich(vault_dir)
                try:
                    econn.execute(
                        "UPDATE photos_people SET display_name = 'Alicia Renamed', full_name = 'Alicia Renamed' WHERE person_uuid = 'uuid-alice'"
                    )
                    econn.commit()
                finally:
                    econn.close()

                ppl_after = _get_json(f"{base}/api/people")
                self.assertEqual(ppl_after["people"][0]["display_name"], "Alicia Renamed")

                f_ab_after = _get_json(f"{base}/api/media/{sha_ab}/faces")
                self.assertEqual(
                    [f["display_name"] for f in f_ab_after["faces"]],
                    ["Alicia Renamed", "Bob Sample"],
                )

                s_new = _get_json(f"{base}/api/search?q=Alicia")
                self.assertEqual(len(s_new["results"]), 4)
                face_hits = [r for r in s_new["results"] if r.get("match_source") == "faces"]
                self.assertEqual(len(face_hits), 4)
                self.assertTrue(all(r["match_snippet"] == "Person: Alicia Renamed" for r in face_hits))

                # Old name only remains in STZ-A2's literal message caption ("Alice Synthetic at lunch"), zero face hits
                s_old = _get_json(f"{base}/api/search?q=Alice")
                self.assertEqual([r["stanza_id"] for r in s_old["results"]], ["STZ-A2"])
                self.assertIsNone(s_old["results"][0].get("match_source"))
            finally:
                server.shutdown()
                server.server_close()

    def test_people_view_lightbox_and_filter_dom_wiring(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

        for dom_id in (
            'data-view="people"',
            'id="view-people"',
            'id="people-list"',
            'id="people-gallery-wrap"',
            'id="people-media-grid"',
            'id="people-load-more-btn"',
            'id="people-multi-controls"',
            'id="people-match-all"',
            'id="people-match-any"',
            'id="people-clear-btn"',
            'id="lightbox-people"',
        ):
            self.assertIn(dom_id, html)

        for js_tok in (
            'faces: "Person"',
            "#info-media-person-filter",
            "#lightbox-people",
            "/api/people",
            "/api/people/media",
            "/faces",
            "openPersonGallery",
            "togglePersonSelection",
        ):
            self.assertIn(js_tok, js)

        # Structural SSOT: zero in-app face rename/edit endpoints or UI controls
        self.assertNotIn("/api/people/rename", js)
        self.assertNotIn("renamePerson", js)

        for css_tok in (".people-chip", ".people-media-grid", ".lightbox-people", ".lightbox-person-chip"):
            self.assertIn(css_tok, css)


if __name__ == "__main__":
    unittest.main()
