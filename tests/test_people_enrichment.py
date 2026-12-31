# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for people-aware media enrichment (Structural SSOT face tokens, SoM VLM, search)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from PIL import Image

from wa_vault.adapters.mlx_vlm_adapter import (
    IMAGE_PROMPTS,
    build_image_prompts,
    draw_face_markers,
    prepare_image_path,
)
from wa_vault.contextual_ai import resolve_target_context
from wa_vault.enrich import (
    FACE_TOKEN_ENGINE,
    _load_media_context_by_sha,
    canonicalize_vlm_face_tags,
    connect_enrich,
    init_enrich_db,
    pending_blobs,
    resolve_face_tokens_in_text,
    run_enrich,
    select_vlm_faces_by_sha,
    upsert_enrichment,
)
from wa_vault.face_sync import (
    DEFAULT_FACE_ENGINE,
    encode_embedding_f16,
    get_slot_matched_shas,
    split_person_and_text_query,
)
from wa_vault.layered import LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db


def _dummy_emb(dim_idx: int) -> bytes:
    import numpy as np

    vec = np.zeros(512, dtype=np.float32)
    vec[dim_idx % 512] = 1.0
    return encode_embedding_f16(vec)


def _save_jpeg(base_dir: Path, sha: str, size: tuple[int, int] = (200, 150), color: tuple[int, int, int] = (120, 140, 160)) -> str:
    rel = f"{sha[:2]}/{sha}.jpg"
    full = base_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    Image.new("RGB", size, color).save(full, format="JPEG", quality=92)
    return rel


def _insert_person(econn: Any, uuid: str, display_name: str, full_name: str = "", dim: int = 0) -> None:
    econn.execute(
        """
        INSERT INTO photos_people
            (person_uuid, display_name, full_name, person_uri, sample_count, centroid_f16, engine, synced_at)
        VALUES (?, ?, ?, '', 1, ?, ?, '2026-12-31T00:00:00Z')
        """,
        (uuid, display_name, full_name or display_name, _dummy_emb(dim), DEFAULT_FACE_ENGINE),
    )


def _insert_face(
    econn: Any,
    sha: str,
    face_idx: int,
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
            (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0.99, ?, '2026-12-31T00:00:00Z')
        """,
        (sha, DEFAULT_FACE_ENGINE, face_idx, x, y, w, h, _dummy_emb(dim)),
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


def _visible_all(_alias: str) -> str:
    return "1=1"


class TestPeopleAwareEnrichment(unittest.TestCase):
    def test_engine_constant_matches_face_sync(self) -> None:
        self.assertEqual(FACE_TOKEN_ENGINE, DEFAULT_FACE_ENGINE)

    def test_select_vlm_faces_filters_caps_sorts_and_omits_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_enrich_db(vdir)
            econn = connect_enrich(vdir)
            try:
                for i in range(8):
                    _insert_person(econn, f"u{i}", f"PersonSyn{i}", dim=i)

                sha_multi = "aa" + "0" * 62
                # 1 unmatched face, 1 tiny background face, 7 valid matched faces -> keep top 6 largest sorted left-to-right.
                _insert_face(econn, sha_multi, 0, (0.10, 0.20, 0.10, 0.10), person_uuid=None)  # unmatched
                _insert_face(econn, sha_multi, 1, (0.50, 0.50, 0.02, 0.02), person_uuid="u0")  # too small
                # 7 matched faces of decreasing area, scattered x positions.
                _insert_face(econn, sha_multi, 2, (0.80, 0.10, 0.15, 0.15), person_uuid="u1")  # area 0.0225
                _insert_face(econn, sha_multi, 3, (0.05, 0.10, 0.14, 0.14), person_uuid="u2")  # area 0.0196
                _insert_face(econn, sha_multi, 4, (0.45, 0.10, 0.13, 0.13), person_uuid="u3")  # area 0.0169
                _insert_face(econn, sha_multi, 5, (0.25, 0.10, 0.12, 0.12), person_uuid="u4")  # area 0.0144
                _insert_face(econn, sha_multi, 6, (0.65, 0.10, 0.11, 0.11), person_uuid="u5")  # area 0.0121
                _insert_face(econn, sha_multi, 7, (0.35, 0.40, 0.10, 0.10), person_uuid="u6")  # area 0.0100
                _insert_face(econn, sha_multi, 8, (0.55, 0.40, 0.06, 0.06), person_uuid="u7")  # area 0.0036 (dropped by cap)

                sha_lone_small = "bb" + "0" * 62
                _insert_face(econn, sha_lone_small, 0, (0.40, 0.40, 0.02, 0.02), person_uuid="u0")

                sha_unmatched = "cc" + "0" * 62
                _insert_face(econn, sha_unmatched, 0, (0.30, 0.30, 0.20, 0.20), person_uuid=None)
                econn.commit()

                selected = select_vlm_faces_by_sha(econn, [sha_multi, sha_lone_small, sha_unmatched])
                self.assertNotIn(sha_unmatched, selected)
                self.assertIn(sha_lone_small, selected)
                self.assertEqual(selected[sha_lone_small]["total_faces"], 1)
                self.assertEqual(selected[sha_lone_small]["face_indices"], [0])

                info = selected[sha_multi]
                self.assertEqual(info["total_faces"], 9)
                self.assertEqual(info["face_engine"], DEFAULT_FACE_ENGINE)
                self.assertEqual(len(info["faces"]), 6)
                self.assertEqual(info["face_indices"], [2, 3, 4, 5, 6, 7])
                # Sorted left-to-right by box center x: face 3 (0.12), 5 (0.31), 7 (0.40), 4 (0.515), 6 (0.705), 2 (0.875)
                self.assertEqual([f["face_idx"] for f in info["faces"]], [3, 5, 7, 4, 6, 2])
                self.assertEqual([f["tag"] for f in info["faces"]], ["P1", "P2", "P3", "P4", "P5", "P6"])
                raw_json = json.dumps(selected)
                self.assertNotIn("display_name", raw_json)
                self.assertNotIn("person_uuid", raw_json)
                self.assertNotIn("PersonSyn", raw_json)
            finally:
                econn.close()

    def test_vlm_adapter_markers_and_prompts(self) -> None:
        self.assertEqual(build_image_prompts(None), IMAGE_PROMPTS)
        self.assertEqual(build_image_prompts([]), IMAGE_PROMPTS)

        one_face = [{"tag": "P1", "face_idx": 0, "x": 0.4, "y": 0.3, "w": 0.2, "h": 0.2}]
        one_prompts = build_image_prompts(one_face, total_faces=1)
        self.assertIn("[P1]", one_prompts["describe"])
        self.assertNotIn("label sits on that person's face", one_prompts["describe"])

        two_faces = [
            {"tag": "P1", "face_idx": 0, "x": 0.01, "y": 0.01, "w": 0.15, "h": 0.15},
            {"tag": "P2", "face_idx": 1, "x": 0.80, "y": 0.40, "w": 0.19, "h": 0.20},
        ]
        two_prompts = build_image_prompts(two_faces, total_faces=2)
        self.assertIn("[P1] (left)", two_prompts["describe"])
        self.assertIn("[P2] (right)", two_prompts["describe"])
        self.assertIn("Do not mention boxes, borders, colors, or labels.", two_prompts["action"])

        # One matched face in a 2-face photo still uses SoM markers.
        partial_prompts = build_image_prompts(one_face, total_faces=2)
        self.assertIn("Each label sits on that person's face", partial_prompts["describe"])

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src = tdir / "src.jpg"
            base = Image.new("RGB", (320, 240), (90, 90, 90))
            base.save(src, format="JPEG", quality=95)
            src_bytes_before = src.read_bytes()

            # Single-face prep must NOT draw markers.
            p_plain, _, _ = prepare_image_path(src, tdir / "plain", max_side=320)
            p_one, _, _ = prepare_image_path(src, tdir / "one", max_side=320, faces=one_face, total_faces=1)
            with Image.open(p_plain) as im0, Image.open(p_one) as im1:
                self.assertEqual(im0.tobytes(), im1.tobytes())

            # Multi-face prep draws markers on temp copy, leaves source untouched, preserves size.
            p_two, orig_sz, new_sz = prepare_image_path(src, tdir / "two", max_side=320, faces=two_faces, total_faces=2)
            self.assertEqual(orig_sz, [320, 240])
            self.assertEqual(new_sz, [320, 240])
            self.assertEqual(src.read_bytes(), src_bytes_before)
            with Image.open(p_plain) as im0, Image.open(p_two) as im2:
                self.assertEqual(im2.size, (320, 240))
                self.assertNotEqual(im0.tobytes(), im2.tobytes())

            # draw_face_markers edge-of-frame returns pos metadata safely.
            canvas = Image.new("RGB", (200, 160), (255, 255, 255))
            meta = draw_face_markers(canvas, two_faces)
            self.assertEqual(meta, [("P1", "left"), ("P2", "right")])

    def test_canonicalize_vlm_face_tags(self) -> None:
        faces = [{"tag": "P1", "face_idx": 3}, {"tag": "P2", "face_idx": 7}, {"tag": "P10", "face_idx": 12}]
        raw = "[P1], (P2), Person 1, P1's cake, P10 smiles, [P9] unknown, MP1 stays."
        out = canonicalize_vlm_face_tags(raw, faces)
        self.assertEqual(
            out,
            "[[face:3]], [[face:7]], [[face:3]], [[face:3]]'s cake, [[face:12]] smiles, [P9] unknown, MP1 stays.",
        )

    def test_resolve_tokens_live_rename_rematch_and_unmatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)
            sha = "11" + "0" * 62
            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-alice", "Alice", dim=1)
                _insert_person(econn, "u-bob", "Bob", dim=2)
                _insert_face(econn, sha, 0, (0.1, 0.1, 0.2, 0.2), person_uuid="u-alice", dim=1)
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] is holding a mug while [[face:5]] walks past.",
                        "data_json": {"face_engine": DEFAULT_FACE_ENGINE, "face_indices": [0]},
                    },
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vdir) as reader:
                got = reader.get_enrichments_for_shas([sha])
                self.assertEqual(
                    got[sha]["describe"][0]["text"],
                    "Alice is holding a mug while someone walks past.",
                )

            # Rename Alice -> Alicia: instant propagation with no VLM rewrite.
            econn = connect_enrich(vdir)
            try:
                econn.execute("UPDATE photos_people SET display_name = 'Alicia' WHERE person_uuid = 'u-alice'")
                econn.commit()
            finally:
                econn.close()
            with LayeredVaultReader(vdir) as reader:
                self.assertEqual(
                    reader.get_enrichments_for_shas([sha])[sha]["describe"][0]["text"],
                    "Alicia is holding a mug while someone walks past.",
                )

            # Rematch face 0 -> Bob.
            econn = connect_enrich(vdir)
            try:
                econn.execute(
                    "UPDATE media_face_matches SET person_uuid = 'u-bob' WHERE sha256 = ? AND face_idx = 0",
                    (sha,),
                )
                econn.commit()
            finally:
                econn.close()
            with LayeredVaultReader(vdir) as reader:
                self.assertEqual(
                    reader.get_enrichments_for_shas([sha])[sha]["describe"][0]["text"],
                    "Bob is holding a mug while someone walks past.",
                )

            # Delete match -> sentence-start "Someone", mid-sentence "someone".
            econn = connect_enrich(vdir)
            try:
                econn.execute("DELETE FROM media_face_matches WHERE sha256 = ?", (sha,))
                econn.commit()
            finally:
                econn.close()
            with LayeredVaultReader(vdir) as reader:
                resolved = reader.get_enrichments_for_shas([sha])[sha]["describe"][0]["text"]
                self.assertEqual(resolved, "Someone is holding a mug while someone walks past.")
                self.assertNotIn("[[face:", resolved)

            self.assertEqual(
                resolve_face_tokens_in_text("[[face:0]]: hi. [[face:1]] waved at [[face:2]].", {}),
                "Someone: hi. Someone waved at someone.",
            )

    def test_pending_blobs_structural_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)
            sha_up = "22" + "0" * 62
            sha_unm = "33" + "0" * 62
            rel_up = _save_jpeg(vdir, sha_up)
            rel_unm = _save_jpeg(vdir, sha_unm)

            vconn = connect_vault(vdir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES ('c@s.whatsapp.net', 'dm', 'Chat', 1740000100.0, 2)"
                )
                for sha, rel, stz in ((sha_up, rel_up, "S1"), (sha_unm, rel_unm, "S2")):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                        (sha, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c@s.whatsapp.net', ?, 1740000100.0, 0, 1, ?, 'image/jpeg', ?)",
                        (stz, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                # Legacy VLM rows with no face_indices.
                for sha in (sha_up, sha_unm):
                    for task in ("describe", "action"):
                        upsert_enrichment(
                            econn,
                            {
                                "sha256": sha,
                                "task": task,
                                "engine": "qwen2.5-vl-3b-1024",
                                "lang": "en",
                                "text": "Legacy scene.",
                                "data_json": {"max_side": 1024, "frames": 1},
                            },
                        )
                _insert_person(econn, "u-a", "Alice", dim=1)
                _insert_person(econn, "u-b", "Bob", dim=2)
                _insert_face(econn, sha_up, 0, (0.1, 0.1, 0.2, 0.2), person_uuid="u-a", dim=1)
                _insert_face(econn, sha_unm, 0, (0.1, 0.1, 0.2, 0.2), person_uuid=None, dim=3)
                econn.commit()
            finally:
                econn.close()

            # 1) Legacy row + newly matched face -> pending; unmatched photo -> NOT pending.
            todo = pending_blobs(
                vdir,
                tasks=("describe", "action"),
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=("image/",),
            )
            self.assertEqual([item["sha256"] for item in todo], [sha_up])
            self.assertEqual(todo[0]["tasks"], ["describe", "action"])

            # 2) Upgraded row with face_indices=[0] -> NOT pending.
            econn = connect_enrich(vdir)
            try:
                for task in ("describe", "action"):
                    upsert_enrichment(
                        econn,
                        {
                            "sha256": sha_up,
                            "task": task,
                            "engine": "qwen2.5-vl-3b-1024",
                            "lang": "en",
                            "text": "[[face:0]] smiling.",
                            "data_json": {"face_engine": DEFAULT_FACE_ENGINE, "face_indices": [0]},
                        },
                    )
                # 3) Person rename -> still NOT pending.
                econn.execute("UPDATE photos_people SET display_name = 'Alicia' WHERE person_uuid = 'u-a'")
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                pending_blobs(vdir, tasks=("describe", "action"), engine="qwen2.5-vl-3b-1024", mime_prefixes=("image/",)),
                [],
            )

            # 4) Second face newly matched -> pending again.
            econn = connect_enrich(vdir)
            try:
                _insert_face(econn, sha_up, 2, (0.6, 0.1, 0.2, 0.2), person_uuid="u-b", dim=2)
                econn.commit()
            finally:
                econn.close()
            todo2 = pending_blobs(vdir, tasks=("describe", "action"), engine="qwen2.5-vl-3b-1024", mime_prefixes=("image/",))
            self.assertEqual([item["sha256"] for item in todo2], [sha_up])

            # 5) Upgraded to [0, 2], then face 2 unmatched -> NOT pending.
            econn = connect_enrich(vdir)
            try:
                for task in ("describe", "action"):
                    upsert_enrichment(
                        econn,
                        {
                            "sha256": sha_up,
                            "task": task,
                            "engine": "qwen2.5-vl-3b-1024",
                            "lang": "en",
                            "text": "[[face:0]] and [[face:2]].",
                            "data_json": {"face_engine": DEFAULT_FACE_ENGINE, "face_indices": [0, 2]},
                        },
                    )
                econn.execute("DELETE FROM media_face_matches WHERE sha256 = ? AND face_idx = 2", (sha_up,))
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(
                pending_blobs(vdir, tasks=("describe", "action"), engine="qwen2.5-vl-3b-1024", mime_prefixes=("image/",)),
                [],
            )

    def test_run_enrich_vlm_sends_tags_only_and_stores_canonical_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)
            sha = "44" + "0" * 62
            rel = _save_jpeg(vdir, sha)

            vconn = connect_vault(vdir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES ('c@s.whatsapp.net', 'dm', 'Chat', 1740000100.0, 1)"
                )
                vconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                    (sha, rel),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c@s.whatsapp.net', 'S1', 1740000100.0, 0, 1, ?, 'image/jpeg', ?)",
                    (sha, rel),
                )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-a", "Alice", dim=1)
                _insert_face(econn, sha, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-a", dim=1)
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha,
                        "task": "labels",
                        "engine": "apple-vision-26",
                        "text": "outdoor, person",
                        "data_json": {"labels": [{"identifier": "person", "confidence": 0.9}]},
                    },
                )
                econn.commit()
            finally:
                econn.close()

            seen_reqs: list[dict[str, Any]] = []

            def _mock_adapter(_cmd: list[str], reqs: list[dict[str, Any]], **kwargs: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                seen_reqs.extend(reqs)
                on_result = kwargs.get("on_result")
                out: list[dict[str, Any]] = []
                for req in reqs:
                    for task in req["tasks"]:
                        res = {
                            "sha256": req["sha256"],
                            "task": task,
                            "engine": "qwen2.5-vl-3b-1024",
                            "lang": "en",
                            "text": "[P1] holding a cake." if task == "describe" else "Person 1 blows out candles.",
                            "data_json": {"max_side": 1024, "frames": 1},
                            "elapsed_ms": 120,
                        }
                        if on_result:
                            on_result(res)
                        out.append(res)
                return out, []

            summary = run_enrich(
                vdir,
                engines=["qwen2.5-vl-3b-1024"],
                include_screenshots=True,
                adapter_runner=_mock_adapter,
            )
            self.assertEqual(summary["total_written"], 2)
            self.assertEqual(len(seen_reqs), 1)
            self.assertEqual(seen_reqs[0]["total_faces"], 1)
            self.assertEqual(seen_reqs[0]["faces"][0]["tag"], "P1")
            self.assertNotIn("Alice", json.dumps(seen_reqs))
            self.assertNotIn("u-a", json.dumps(seen_reqs))

            # Raw DB stores canonical [[face:0]] and NO display_name.
            econn = connect_enrich(vdir, readonly=True)
            try:
                rows = {
                    r["task"]: r
                    for r in econn.execute(
                        "SELECT task, text, data_json FROM media_enrichments WHERE sha256 = ? AND engine = 'qwen2.5-vl-3b-1024'",
                        (sha,),
                    ).fetchall()
                }
                self.assertEqual(rows["describe"]["text"], "[[face:0]] holding a cake.")
                self.assertEqual(rows["action"]["text"], "[[face:0]] blows out candles.")
                self.assertNotIn("Alice", rows["describe"]["text"])
                data = json.loads(rows["describe"]["data_json"])
                self.assertEqual(data["face_engine"], DEFAULT_FACE_ENGINE)
                self.assertEqual(data["face_indices"], [0])
                self.assertEqual(data["max_side"], 1024)
                self.assertNotIn("Alice", rows["describe"]["data_json"])
            finally:
                econn.close()

            with LayeredVaultReader(vdir) as reader:
                enr = reader.get_enrichments_for_shas([sha])[sha]
                self.assertEqual(enr["describe"][0]["text"], "Alice holding a cake.")
                self.assertEqual(enr["action"][0]["text"], "Alice blows out candles.")

    def test_media_context_and_contextual_ai_resolve_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)
            sha_vlm = "55" + "0" * 62
            sha_face_only = "66" + "0" * 62
            rel1 = _save_jpeg(vdir, sha_vlm)
            rel2 = _save_jpeg(vdir, sha_face_only)

            vconn = connect_vault(vdir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES ('c@s.whatsapp.net', 'dm', 'Family', 1740000200.0, 2)"
                )
                for sha, rel, stz, ts in (
                    (sha_vlm, rel1, "S1", 1740000100.0),
                    (sha_face_only, rel2, "S2", 1740000200.0),
                ):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                        (sha, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c@s.whatsapp.net', ?, ?, 0, 1, ?, 'image/jpeg', ?)",
                        (stz, ts, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-a", "Alice", dim=1)
                _insert_face(econn, sha_vlm, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-a", dim=1)
                _insert_face(econn, sha_face_only, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-a", dim=1)
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha_vlm,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] cutting a birthday cake.",
                    },
                )
                econn.commit()

                ctx_map, _ = _load_media_context_by_sha(econn, {sha_vlm, sha_face_only})
                self.assertIn("[describe] Alice cutting a birthday cake.", ctx_map[sha_vlm][0])
                self.assertIn("[people] Alice", ctx_map[sha_vlm][0])
                self.assertNotIn("[[face:", ctx_map[sha_vlm][0])
                self.assertEqual(ctx_map[sha_face_only][0], "[people] Alice")
            finally:
                econn.close()

            with LayeredVaultReader(vdir) as reader:
                target_ctx = resolve_target_context(reader, vdir, target_type="media", target_key=sha_vlm)
                joined = target_ctx["context_text"]
                self.assertIn("Alice cutting a birthday cake.", joined)
                self.assertNotIn("[[face:", joined)

    def test_combined_person_and_scene_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            sha_alice_bday_vlm = "71" + "0" * 62
            sha_alice_bday_cap = "72" + "0" * 62
            sha_bob_bday_vlm = "73" + "0" * 62
            sha_alice_bob = "74" + "0" * 62

            vconn = connect_vault(vdir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES ('grp@g.us', 'group', 'Friends', 1740000400.0, 5)"
                )
                items = [
                    (sha_alice_bday_vlm, "S1", 1740000100.0, None, "Snapshot"),
                    (sha_alice_bday_cap, "S2", 1740000200.0, None, "birthday picnic"),
                    (sha_bob_bday_vlm, "S3", 1740000300.0, None, "Cake time"),
                    (sha_alice_bob, "S4", 1740000400.0, None, "Group selfie"),
                    (None, "S5", 1740000050.0, "May report is ready", None),
                ]
                for sha, stz, ts, txt, cap in items:
                    rel = _save_jpeg(vdir, sha) if sha else None
                    if sha and rel:
                        vconn.execute(
                            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                            (sha, rel),
                        )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, caption, media_sha256, media_mime, media_rel_path) VALUES ('grp@g.us', ?, ?, 0, ?, ?, ?, ?, ?, ?)",
                        (stz, ts, 1 if sha else 0, txt, cap, sha, "image/jpeg" if sha else None, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-alice", "Alice", "Alice Chen", dim=1)
                _insert_person(econn, "u-bob", "Bob", "Bob Lee", dim=2)
                _insert_person(econn, "u-may", "May", dim=3)
                _insert_face(econn, sha_alice_bday_vlm, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-alice", dim=1)
                _insert_face(econn, sha_alice_bday_cap, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-alice", dim=1)
                _insert_face(econn, sha_bob_bday_vlm, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-bob", dim=2)
                _insert_face(econn, sha_alice_bob, 0, (0.1, 0.2, 0.25, 0.25), person_uuid="u-alice", dim=1)
                _insert_face(econn, sha_alice_bob, 1, (0.6, 0.2, 0.25, 0.25), person_uuid="u-bob", dim=2)

                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha_alice_bday_vlm,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] blowing out candles at a birthday party.",
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha_bob_bday_vlm,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] smiling near a birthday banner.",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            with LayeredVaultReader(vdir) as reader:
                # 1) Text-only search resolves [[face:0]] in snippet.
                bday_hits = reader.search('"birthday"', 20, _visible_all, raw_query="birthday")
                by_stz = {h["stanza_id"]: h for h in bday_hits}
                self.assertIn("S1", by_stz)
                self.assertEqual(by_stz["S1"]["match_snippet"], "Alice blowing out candles at a birthday party.")
                self.assertNotIn("[[face:", by_stz["S1"]["match_snippet"])

                # 2) Combined "Alice birthday" matches VLM describe (S1) and caption (S2), NOT Bob (S3).
                combo_hits = reader.search('"Alice" "birthday"', 20, _visible_all, raw_query="Alice birthday")
                combo_stz = {h["stanza_id"]: h for h in combo_hits}
                self.assertEqual(set(combo_stz.keys()), {"S1", "S2"})
                self.assertEqual(combo_stz["S1"]["match_snippet"], "Alice blowing out candles at a birthday party.")
                self.assertEqual(combo_stz["S2"]["match_source"], "faces")

                # 3) Multi-person "Alice Bob" matches only S4.
                multi_hits = reader.search('"Alice" "Bob"', 20, _visible_all, raw_query="Alice Bob")
                self.assertEqual([h["stanza_id"] for h in multi_hits], ["S4"])

                # 4) Common-word person name "May report" still returns normal text search hit S5.
                may_hits = reader.search('"May" "report"', 20, _visible_all, raw_query="May report")
                self.assertEqual([h["stanza_id"] for h in may_hits], ["S5"])

            # 5) Full-name phrase splits as 1 slot with empty rem_text.
            slots, rem = split_person_and_text_query(vdir, "Alice Chen")
            self.assertEqual(slots, [{"u-alice"}])
            self.assertEqual(rem, "")
            self.assertEqual(sorted(get_slot_matched_shas(vdir, [{"u-alice"}, {"u-bob"}]).keys()), [sha_alice_bob])

            # 6) Rename Alice -> Alicia updates combined search immediately.
            econn = connect_enrich(vdir)
            try:
                econn.execute("UPDATE photos_people SET display_name = 'Alicia', full_name = 'Alicia Chen' WHERE person_uuid = 'u-alice'")
                econn.commit()
            finally:
                econn.close()
            with LayeredVaultReader(vdir) as reader:
                self.assertEqual(
                    {h["stanza_id"] for h in reader.search('"Alicia" "birthday"', 20, _visible_all, raw_query="Alicia birthday")},
                    {"S1", "S2"},
                )
                self.assertEqual(
                    reader.search('"Alice" "birthday"', 20, _visible_all, raw_query="Alice birthday"),
                    [],
                )

    def test_single_char_cjk_name_matching_ignores_ascii_initial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            sha_ming = "81" + "0" * 62
            sha_both = "82" + "0" * 62

            vconn = connect_vault(vdir)
            try:
                vconn.execute(
                    "INSERT INTO chats (chat_jid, chat_type, display_name, last_post_ts, message_count) VALUES ('c@g.us', 'group', 'Hike', 1740000200.0, 2)"
                )
                for sha, stz, ts in ((sha_ming, "M1", 1740000100.0), (sha_both, "M2", 1740000200.0)):
                    rel = _save_jpeg(vdir, sha)
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 100, ?)",
                        (sha, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c@g.us', ?, ?, 0, 1, ?, 'image/jpeg', ?)",
                        (stz, ts, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                _insert_person(econn, "u-ming", "明", dim=1)
                _insert_person(econn, "u-fang", "芳", dim=2)
                _insert_person(econn, "u-asmith", "A Smith", dim=3)
                _insert_face(econn, sha_ming, 0, (0.2, 0.2, 0.3, 0.3), person_uuid="u-ming", dim=1)
                _insert_face(econn, sha_both, 0, (0.1, 0.2, 0.25, 0.25), person_uuid="u-ming", dim=1)
                _insert_face(econn, sha_both, 1, (0.6, 0.2, 0.25, 0.25), person_uuid="u-fang", dim=2)
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha_ming,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] hiking on a mountain trail.",
                    },
                )
                upsert_enrichment(
                    econn,
                    {
                        "sha256": sha_both,
                        "task": "describe",
                        "engine": "qwen2.5-vl-3b-1024",
                        "lang": "en",
                        "text": "[[face:0]] standing beside [[face:1]] on a mountain summit.",
                    },
                )
                econn.commit()
            finally:
                econn.close()

            # 1-char CJK matches as person slots.
            self.assertEqual(split_person_and_text_query(vdir, "明 mountain"), ([{"u-ming"}], "mountain"))
            self.assertEqual(split_person_and_text_query(vdir, "芳 明"), ([{"u-fang"}, {"u-ming"}], ""))
            # 1-char ASCII initial from "A Smith" stays ignored.
            self.assertEqual(split_person_and_text_query(vdir, "a mountain"), ([], "a mountain"))

            with LayeredVaultReader(vdir) as reader:
                combo = reader.search('"明" "mountain"', 20, _visible_all, raw_query="明 mountain")
                by_stz = {h["stanza_id"]: h for h in combo}
                self.assertEqual(set(by_stz.keys()), {"M1", "M2"})
                self.assertIn("明 hiking on a mountain trail.", by_stz["M1"]["match_snippet"])
                self.assertIn("芳", by_stz["M2"]["match_snippet"])

                multi = reader.search('"芳" "明"', 20, _visible_all, raw_query="芳 明")
                self.assertEqual([h["stanza_id"] for h in multi], ["M2"])


if __name__ == "__main__":
    unittest.main()
