# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 1 of Apple Photos Library Sync & Save (backend + HTTP API)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from wa_vault.enrich import (
    ENRICH_SCHEMA_SQL,
    connect_enrich,
    ensure_enrich_migrated,
    init_enrich_db,
)
from wa_vault.face_sync import DEFAULT_FACE_ENGINE, encode_embedding_f16
from wa_vault.layered import LIVE_OVERLAY_SUBDIR
from wa_vault.photos_sync import (
    _photos_index_script_path,
    get_media_triage_map,
    open_photos_asset_in_app,
    query_media_gallery,
    rematch_local,
    set_media_triage,
    sync_library,
    test_library,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.settings import AppSettings, photos_library_id


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _create_photos_library_zasset(
    lib_dir: Path,
    assets: list[dict],
    files: dict[str, bytes] | None = None,
    *,
    use_masters: bool = False,
) -> Path:
    db_dir = lib_dir / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    db_path = db_dir / "Photos.sqlite"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE ZASSET (
                Z_PK INTEGER PRIMARY KEY,
                ZUUID TEXT,
                ZKIND INTEGER,
                ZWIDTH INTEGER,
                ZHEIGHT INTEGER,
                ZDURATION REAL,
                ZDATECREATED REAL,
                ZMODIFICATIONDATE REAL,
                ZTRASHEDSTATE INTEGER,
                ZHIDDEN INTEGER,
                ZDIRECTORY TEXT,
                ZFILENAME TEXT
            );
            CREATE TABLE ZADDITIONALASSETATTRIBUTES (
                Z_PK INTEGER PRIMARY KEY,
                ZASSET INTEGER,
                ZORIGINALFILESIZE INTEGER
            );
            """
        )
        for idx, a in enumerate(assets, start=1):
            conn.execute(
                """
                INSERT INTO ZASSET (
                    Z_PK, ZUUID, ZKIND, ZWIDTH, ZHEIGHT, ZDURATION,
                    ZDATECREATED, ZMODIFICATIONDATE, ZTRASHEDSTATE, ZHIDDEN,
                    ZDIRECTORY, ZFILENAME
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    idx,
                    a.get("uuid"),
                    a.get("kind", 0),
                    a.get("width", 100),
                    a.get("height", 100),
                    a.get("duration", 0.0),
                    a.get("created_ts", 700000000.0),
                    a.get("mod_ts", 700000100.0),
                    a.get("trashed", 0),
                    a.get("hidden", 0),
                    a.get("directory", ""),
                    a.get("filename", ""),
                ),
            )
            conn.execute(
                "INSERT INTO ZADDITIONALASSETATTRIBUTES (Z_PK, ZASSET, ZORIGINALFILESIZE) VALUES (?, ?, ?)",
                (idx, idx, a.get("orig_size", 0)),
            )
        conn.commit()
    finally:
        conn.close()

    base_media = lib_dir / ("Masters" if use_masters else "originals")
    for rel, content in (files or {}).items():
        p = base_media / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    return lib_dir


def _create_photos_library_generic(
    lib_dir: Path,
    assets: list[dict],
    files: dict[str, bytes] | None = None,
) -> Path:
    db_dir = lib_dir / "database"
    db_dir.mkdir(parents=True, exist_ok=True)
    db_path = db_dir / "Photos.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE ZGENERICASSET (
                Z_PK INTEGER PRIMARY KEY,
                ZUUID TEXT,
                ZKIND INTEGER,
                ZWIDTH INTEGER,
                ZHEIGHT INTEGER,
                ZDURATION REAL,
                ZDATECREATED REAL,
                ZMODIFICATIONDATE REAL,
                ZTRASHEDSTATE INTEGER,
                ZHIDDEN INTEGER,
                ZDIRECTORY TEXT,
                ZFILENAME TEXT,
                ZADDITIONALATTRIBUTES INTEGER
            );
            CREATE TABLE ZADDITIONALASSETATTRIBUTES (
                Z_PK INTEGER PRIMARY KEY,
                ZORIGINALFILESIZE INTEGER
            );
            """
        )
        for idx, a in enumerate(assets, start=1):
            attr_pk = 100 + idx
            conn.execute(
                "INSERT INTO ZADDITIONALASSETATTRIBUTES (Z_PK, ZORIGINALFILESIZE) VALUES (?, ?)",
                (attr_pk, a.get("orig_size", 0)),
            )
            conn.execute(
                """
                INSERT INTO ZGENERICASSET (
                    Z_PK, ZUUID, ZKIND, ZWIDTH, ZHEIGHT, ZDURATION,
                    ZDATECREATED, ZMODIFICATIONDATE, ZTRASHEDSTATE, ZHIDDEN,
                    ZDIRECTORY, ZFILENAME, ZADDITIONALATTRIBUTES
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    idx,
                    a.get("uuid"),
                    a.get("kind", 0),
                    a.get("width", 100),
                    a.get("height", 100),
                    a.get("duration", 0.0),
                    a.get("created_ts", 700000000.0),
                    a.get("mod_ts", 700000100.0),
                    a.get("trashed", 0),
                    a.get("hidden", 0),
                    a.get("directory", ""),
                    a.get("filename", ""),
                    attr_pk,
                ),
            )
        conn.commit()
    finally:
        conn.close()

    for rel, content in (files or {}).items():
        p = lib_dir / "Masters" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    return lib_dir


def _http_json(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _write_vault_blob(base_dir: Path, content: bytes, ext: str, mime: str) -> tuple[str, str, int]:
    sha = _sha256_bytes(content)
    rel = f"{sha[:2]}/{sha}{ext}"
    full = base_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(content)
    return sha, rel, len(content)


class PhotosIndexScriptTests(unittest.TestCase):
    def test_index_script_zasset_and_hash_traversal_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib_dir = root / "Lib.photoslibrary"
            img_bytes = b"SYNTHETIC-JPEG-PAYLOAD-001"
            vid_bytes = b"SYNTHETIC-MP4-PAYLOAD-0022"
            _create_photos_library_zasset(
                lib_dir,
                assets=[
                    {
                        "uuid": "ASSET-1",
                        "kind": 0,
                        "orig_size": len(img_bytes),
                        "width": 800,
                        "height": 600,
                        "directory": "2025/01",
                        "filename": "photo\t1.jpg",
                    },
                    {
                        "uuid": "ASSET-2",
                        "kind": 1,
                        "orig_size": len(vid_bytes),
                        "width": 1920,
                        "height": 1080,
                        "duration": 4.5,
                        "directory": "",
                        "filename": "clip.mp4",
                    },
                    {
                        "uuid": "",
                        "kind": 0,
                        "orig_size": 10,
                        "directory": "2025/01",
                        "filename": "ignored_empty_uuid.jpg",
                    },
                    {
                        "uuid": "ASSET-AUDIO",
                        "kind": 2,
                        "orig_size": 50,
                        "directory": "2025/01",
                        "filename": "audio.m4a",
                    },
                ],
                files={
                    "2025/01/photo1.jpg": img_bytes,
                    "clip.mp4": vid_bytes,
                },
            )
            outside = root / "secret.txt"
            outside.write_bytes(b"DO-NOT-READ")

            script = str(_photos_index_script_path())
            self.assertTrue(os.access(_photos_index_script_path(), os.X_OK))

            res_test = subprocess.run(
                ["/bin/sh", script, "test", str(lib_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            parts = res_test.stdout.strip().split("\t")
            self.assertEqual(parts[0], "OK")
            self.assertEqual(parts[1], "3")

            res_stat = subprocess.run(
                ["/bin/sh", script, "stat", str(lib_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            stat_parts = res_stat.stdout.strip().split("\t")
            self.assertEqual(stat_parts[0], "STAT")
            self.assertEqual(len(stat_parts), 5)

            res_list = subprocess.run(
                ["/bin/sh", script, "list", str(lib_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            lines = [ln for ln in res_list.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            row1 = lines[0].split("\t")
            self.assertEqual(row1[0], "ASSET")
            self.assertEqual(row1[1], "ASSET-1")
            self.assertEqual(row1[11], "2025/01/photo1.jpg")
            row2 = lines[1].split("\t")
            self.assertEqual(row2[1], "ASSET-2")
            self.assertEqual(row2[11], "clip.mp4")

            hash_input = "\n".join(
                [
                    "ASSET-1\t2025/01/photo1.jpg",
                    "ASSET-2\tclip.mp4",
                    "TRAV-1\t../../secret.txt",
                    "TRAV-2\t/etc/passwd",
                    "TRAV-3\t2025/../secret.txt",
                    "TRAV-4\tmissing.jpg",
                ]
            ) + "\n"
            res_hash = subprocess.run(
                ["/bin/sh", script, "hash", str(lib_dir)],
                input=hash_input,
                capture_output=True,
                text=True,
                check=True,
            )
            hash_out = dict(
                (ln.split("\t")[1], ln.split("\t"))
                for ln in res_hash.stdout.splitlines()
                if ln.strip()
            )
            self.assertEqual(hash_out["ASSET-1"][0], "HASH")
            self.assertEqual(hash_out["ASSET-1"][2], _sha256_bytes(img_bytes))
            self.assertEqual(hash_out["ASSET-2"][0], "HASH")
            self.assertEqual(hash_out["ASSET-2"][2], _sha256_bytes(vid_bytes))
            for bad in ("TRAV-1", "TRAV-2", "TRAV-3", "TRAV-4"):
                self.assertEqual(hash_out[bad][0], "MISS")

    def test_index_script_zgenericasset_and_masters_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lib_dir = Path(tmp) / "Legacy.photoslibrary"
            payload = b"LEGACY-MASTERS-JPEG"
            _create_photos_library_generic(
                lib_dir,
                assets=[
                    {
                        "uuid": "GEN-1",
                        "kind": 0,
                        "orig_size": len(payload),
                        "directory": "2019",
                        "filename": "old.jpg",
                    }
                ],
                files={"2019/old.jpg": payload},
            )
            res = test_library("local", "", str(lib_dir))
            self.assertTrue(res["ok"])
            self.assertEqual(res["asset_count"], 1)

            script = str(_photos_index_script_path())
            res_hash = subprocess.run(
                ["/bin/sh", script, "hash", str(lib_dir)],
                input="GEN-1\t2019/old.jpg\n",
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res_hash.stdout.strip(), f"HASH\tGEN-1\t{_sha256_bytes(payload)}")


class PhotosSyncAndGalleryTests(unittest.TestCase):
    def test_enrich_migration_adds_photos_sync_tables_to_legacy_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            dbp = vdir / "enrich.sqlite"
            c = sqlite3.connect(str(dbp))
            c.executescript(ENRICH_SCHEMA_SQL)
            c.commit()
            c.close()

            self.assertTrue(ensure_enrich_migrated(vdir))
            self.assertFalse(ensure_enrich_migrated(vdir))

            econn = connect_enrich(vdir, readonly=True)
            try:
                names = {
                    r[0]
                    for r in econn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "photos_library_assets",
                        "photos_asset_matches",
                        "photos_media_triage",
                        "photos_ignored_chats",
                    }.issubset(names)
                )
                cols = {
                    str(r[1])
                    for r in econn.execute("PRAGMA table_info(photos_people)").fetchall()
                }
                self.assertIn("is_priority", cols)
            finally:
                econn.close()

    def test_multi_library_sync_caching_pruning_and_triage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            img_a = b"IMG-A-BYTES-0001"
            img_b = b"IMG-B-BYTES-00002"
            img_unmatched = b"IMG-C-BYTES-000003"
            non_vault_img = b"NON-VAULT-UNIQUE-SIZE-999999"

            sha_a, rel_a, sz_a = _write_vault_blob(vdir, img_a, ".jpg", "image/jpeg")
            sha_b, rel_b, sz_b = _write_vault_blob(vdir, img_b, ".jpg", "image/jpeg")
            sha_c, rel_c, sz_c = _write_vault_blob(vdir, img_unmatched, ".jpg", "image/jpeg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Chat One', 'dm')")
                for idx, (sha, rel, sz) in enumerate(((sha_a, rel_a, sz_a), (sha_b, rel_b, sz_b), (sha_c, rel_c, sz_c)), start=1):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
                        (sha, sz, rel),
                    )
                    vconn.execute(
                        """
                        INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                        VALUES ('c1@s.whatsapp.net', ?, ?, 0, 1, ?, 'image/jpeg', ?)
                        """,
                        (f"S{idx}", 1740000000.0 + idx, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            lib1_dir = root / "Lib1.photoslibrary"
            lib2_dir = root / "Lib2.photoslibrary"
            _create_photos_library_zasset(
                lib1_dir,
                assets=[
                    {"uuid": "L1-A", "orig_size": sz_a, "mod_ts": 100.0, "directory": "d", "filename": "a.jpg"},
                    {"uuid": "L1-NON", "orig_size": len(non_vault_img), "mod_ts": 100.0, "directory": "d", "filename": "other.jpg"},
                ],
                files={"d/a.jpg": img_a, "d/other.jpg": non_vault_img},
            )
            _create_photos_library_zasset(
                lib2_dir,
                assets=[
                    {"uuid": "L2-A", "orig_size": sz_a, "mod_ts": 100.0, "directory": "d", "filename": "a.jpg"},
                    {"uuid": "L2-B", "orig_size": sz_b, "mod_ts": 100.0, "directory": "d", "filename": "b.jpg"},
                ],
                files={"d/a.jpg": img_a, "d/b.jpg": img_b},
            )

            lib1 = {"id": photos_library_id("local", "", str(lib1_dir)), "label": "Lib1", "mode": "local", "ssh_host": "", "library_path": str(lib1_dir)}
            lib2 = {"id": photos_library_id("local", "", str(lib2_dir)), "label": "Lib2", "mode": "local", "ssh_host": "", "library_path": str(lib2_dir)}
            all_ids = [lib1["id"], lib2["id"]]

            # Queue sha_a and sha_b, ignore sha_c (triage mutual exclusivity check).
            set_media_triage(vdir, [sha_a, sha_b], "queued")
            set_media_triage(vdir, [sha_c], "queued")
            set_media_triage(vdir, [sha_c], "ignored")
            self.assertEqual(get_media_triage_map(vdir), {sha_a: "queued", sha_b: "queued", sha_c: "ignored"})

            # Sync Lib1: sha_a saved in Lib1 only -> sha_a stays queued (not in Lib2 yet).
            r1 = sync_library(vdir, lib1, all_library_ids=all_ids)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["hashed"], 1)
            self.assertEqual(r1["matched"], 1)
            self.assertEqual(r1["cleared_triage"], 0)
            self.assertEqual(get_media_triage_map(vdir).get(sha_a), "queued")

            # Size-gated hashing: L1-NON must still have sha256 IS NULL.
            econn = connect_enrich(vdir, readonly=True)
            try:
                non_row = econn.execute(
                    "SELECT sha256 FROM photos_library_assets WHERE library_id = ? AND asset_uuid = 'L1-NON'",
                    (lib1["id"],),
                ).fetchone()
                self.assertIsNone(non_row["sha256"])
            finally:
                econn.close()

            # Sync Lib2: sha_a is now in BOTH Lib1 and Lib2 -> sha_a auto-cleared! sha_b only in Lib2 -> preserved.
            r2 = sync_library(vdir, lib2, all_library_ids=all_ids)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["hashed"], 2)
            self.assertEqual(r2["matched"], 2)
            self.assertEqual(r2["cleared_triage"], 1)
            self.assertNotIn(sha_a, get_media_triage_map(vdir))
            self.assertEqual(get_media_triage_map(vdir).get(sha_b), "queued")

            # Stat unchanged -> skip_list=True, hashed=0.
            r1_skip = sync_library(vdir, lib1, all_library_ids=all_ids, last_stat=r1["stat"])
            self.assertTrue(r1_skip["skipped_list"])
            self.assertEqual(r1_skip["hashed"], 0)

            # Force sync with unchanged mod_ts -> preserves cached sha256 (hashed=0).
            r1_cached = sync_library(vdir, lib1, all_library_ids=all_ids, force=True)
            self.assertFalse(r1_cached["skipped_list"])
            self.assertEqual(r1_cached["hashed"], 0)
            self.assertEqual(r1_cached["matched"], 1)

            # Update mod_ts on L1-A -> invalidates cache and re-hashes (hashed=1).
            _create_photos_library_zasset(
                lib1_dir,
                assets=[
                    {"uuid": "L1-A", "orig_size": sz_a, "mod_ts": 200.0, "directory": "d", "filename": "a.jpg"},
                ],
                files={"d/a.jpg": img_a},
            )
            r1_rehash = sync_library(vdir, lib1, all_library_ids=all_ids, force=True)
            self.assertEqual(r1_rehash["hashed"], 1)
            self.assertEqual(r1_rehash["pruned"], 1)

            # Trash L1-A -> sha_a no longer saved in Lib1; delete L2-A -> sha_a flips back to unsaved!
            _create_photos_library_zasset(
                lib1_dir,
                assets=[
                    {"uuid": "L1-A", "orig_size": sz_a, "mod_ts": 200.0, "trashed": 1, "directory": "d", "filename": "a.jpg"},
                ],
                files={"d/a.jpg": img_a},
            )
            _create_photos_library_zasset(
                lib2_dir,
                assets=[
                    {"uuid": "L2-B", "orig_size": sz_b, "mod_ts": 100.0, "directory": "d", "filename": "b.jpg"},
                ],
                files={"d/b.jpg": img_b},
            )
            sync_library(vdir, lib1, all_library_ids=all_ids, force=True)
            sync_library(vdir, lib2, all_library_ids=all_ids, force=True)

            gal = query_media_gallery(vdir, libraries=[lib1, lib2], bucket="in", status="unsaved")
            self.assertEqual([it["sha256"] for it in gal["items"]], [sha_a])
            set_media_triage(vdir, [sha_b], "clear")
            self.assertNotIn(sha_b, get_media_triage_map(vdir))

    def test_bucket_ssot_filters_and_video_keyframe_face_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            odir = vdir / LIVE_OVERLAY_SUBDIR
            init_vault_db(vdir)
            init_vault_db(odir)
            init_enrich_db(vdir)

            sha_in_fwd, rel_in_fwd, sz1 = _write_vault_blob(vdir, b"IN-THEN-FWD-PHOTO", ".jpg", "image/jpeg")
            sha_out_first, rel_out_first, sz2 = _write_vault_blob(vdir, b"OUT-FIRST-PHOTO", ".jpg", "image/jpeg")
            sha_vid, rel_vid, sz3 = _write_vault_blob(odir, b"ONE-PERSON-VIDEO", ".mp4", "video/mp4")
            sha_sticker, rel_sticker, sz4 = _write_vault_blob(vdir, b"WEBP-STICKER", ".webp", "image/webp")
            sha_dwg, rel_dwg, sz5 = _write_vault_blob(vdir, b"DWG-DOC", ".dwg", "application/acad")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Alice Chat', 'dm')")
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c2@g.us', 'Family Group', 'group')")
                for sha, ext, mime, sz, rel in (
                    (sha_in_fwd, ".jpg", "image/jpeg", sz1, rel_in_fwd),
                    (sha_out_first, ".jpg", "image/jpeg", sz2, rel_out_first),
                    (sha_sticker, ".webp", "image/webp", sz4, rel_sticker),
                    (sha_dwg, ".dwg", "application/acad", sz5, rel_dwg),
                ):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                        (sha, ext, mime, sz, rel),
                    )
                # Received first at 100, then forwarded by me at 200 -> bucket MUST be "in"!
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, caption, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M1', 100.0, 0, 1, 'Park', ?, 'image/jpeg', ?)",
                    (sha_in_fwd, rel_in_fwd),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, caption, media_sha256, media_mime, media_rel_path) VALUES ('c2@g.us', 'M2', 200.0, 1, 1, 'Park', ?, 'image/jpeg', ?)",
                    (sha_in_fwd, rel_in_fwd),
                )
                # Sent first at 150 -> bucket MUST be "out"!
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, caption, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M3', 150.0, 1, 1, 'Sent selfie', ?, 'image/jpeg', ?)",
                    (sha_out_first, rel_out_first),
                )
                # Stickers and DWG must be excluded.
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M4', 300.0, 0, 20, ?, 'image/webp', ?)",
                    (sha_sticker, rel_sticker),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M5', 310.0, 0, 8, ?, 'application/acad', ?)",
                    (sha_dwg, rel_dwg),
                )
                vconn.commit()
            finally:
                vconn.close()

            oconn = connect_vault(odir)
            try:
                oconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c2@g.us', 'Family Group', 'group')")
                oconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', ?, ?)",
                    (sha_vid, sz3, rel_vid),
                )
                oconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path, media_duration_s) VALUES ('c2@g.us', 'M6', 400.0, 0, 3, ?, 'video/mp4', ?, 12)",
                    (sha_vid, rel_vid),
                )
                oconn.commit()
            finally:
                oconn.close()

            # Add face detections:
            # - sha_in_fwd (photo): 3 faces (frame_idx NULL) -> face_count = 3, named person P1
            # - sha_vid (video): 1 face across 10 keyframes (frame_idx 0..9) -> face_count = 1 (NOT 10!)
            econn = connect_enrich(vdir)
            try:
                emb = encode_embedding_f16([1.0] + [0.0] * 511)
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P1', ?, 'Alice', 'Alice', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P2', ?, '', '', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                for sha, fidx_list in ((sha_in_fwd, [None, None, None]), (sha_vid, list(range(10)))):
                    econn.execute(
                        "INSERT INTO media_face_scans (sha256, engine, face_count, created_at) VALUES (?, ?, ?, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE, len(fidx_list)),
                    )
                    for idx, fidx in enumerate(fidx_list):
                        econn.execute(
                            "INSERT INTO media_faces (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, ?, ?, 0.1, 0.1, 0.2, 0.2, 0.9, ?, '2027-01-01T00:00:00Z')",
                            (sha, DEFAULT_FACE_ENGINE, idx, fidx, emb),
                        )
                econn.execute(
                    "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, 0, 'P1', 0.9, 0.2, '2027-01-01T00:00:00Z')",
                    (sha_in_fwd, DEFAULT_FACE_ENGINE),
                )
                econn.execute(
                    "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, 0, 'P2', 0.85, 0.2, '2027-01-01T00:00:00Z')",
                    (sha_vid, DEFAULT_FACE_ENGINE),
                )
                econn.commit()
            finally:
                econn.close()

            with self.assertRaises(ValueError):
                query_media_gallery(vdir, bucket="in", status="all", sort="most_faces")

            gal_in = query_media_gallery(vdir, bucket="in", status="all", sort="newest")
            self.assertEqual(gal_in["counts"]["in_total"], 2)
            self.assertEqual(gal_in["counts"]["out_total"], 1)
            self.assertEqual([it["sha256"] for it in gal_in["items"]], [sha_vid, sha_in_fwd])
            self.assertEqual(gal_in["items"][0]["face_count"], 1)
            self.assertEqual(gal_in["items"][1]["face_count"], 3)

            gal_named = query_media_gallery(vdir, bucket="in", status="all", has_named_person=True)
            self.assertEqual([it["sha256"] for it in gal_named["items"]], [sha_in_fwd])

            gal_p1 = query_media_gallery(vdir, bucket="in", status="all", person_uuid="P1")
            self.assertEqual([it["sha256"] for it in gal_p1["items"]], [sha_in_fwd])

            gal_out = query_media_gallery(vdir, bucket="out", status="all")
            self.assertEqual([it["sha256"] for it in gal_out["items"]], [sha_out_first])

    def test_http_api_routes_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            img_saved = b"HTTP-SAVED-PHOTO"
            img_unsaved = b"HTTP-UNSAVED-PHOTO"
            sha_saved, rel_saved, sz_saved = _write_vault_blob(vdir, img_saved, ".jpg", "image/jpeg")
            sha_unsaved, rel_unsaved, sz_unsaved = _write_vault_blob(vdir, img_unsaved, ".jpg", "image/jpeg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Test Peer', 'dm')")
                for idx, (sha, rel, sz) in enumerate(((sha_saved, rel_saved, sz_saved), (sha_unsaved, rel_unsaved, sz_unsaved)), start=1):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
                        (sha, sz, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, caption, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', ?, ?, 0, 1, ?, ?, 'image/jpeg', ?)",
                        (f"HS{idx}", 1740000100.0 + idx, f"Cap {idx}", sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                emb = encode_embedding_f16([1.0] + [0.0] * 511)
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('PU1', ?, 'Bob', 'Bob', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                for sha in (sha_saved, sha_unsaved):
                    econn.execute(
                        "INSERT INTO media_face_scans (sha256, engine, face_count, created_at) VALUES (?, ?, 1, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE),
                    )
                    econn.execute(
                        "INSERT INTO media_faces (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, NULL, 0.1, 0.1, 0.2, 0.2, 0.9, ?, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE, emb),
                    )
                    econn.execute(
                        "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, 0, 'PU1', 0.9, 0.2, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE),
                    )
                econn.commit()
            finally:
                econn.close()

            lib_dir = root / "HttpLib.photoslibrary"
            _create_photos_library_zasset(
                lib_dir,
                assets=[
                    {"uuid": "H1", "orig_size": sz_saved, "mod_ts": 50.0, "directory": "2026", "filename": "saved.jpg"},
                ],
                files={"2026/saved.jpg": img_saved},
            )

            settings = AppSettings(root / "settings.json")
            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            import threading

            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                code, test_res = _http_json(
                    f"{base}/api/photos-sync/test-library",
                    method="POST",
                    body={"mode": "local", "ssh_host": "", "library_path": str(lib_dir)},
                )
                self.assertEqual(code, 200)
                self.assertTrue(test_res["ok"])
                self.assertEqual(test_res["asset_count"], 1)

                code, libs_res = _http_json(
                    f"{base}/api/photos-sync/libraries",
                    method="POST",
                    body={
                        "libraries": [{"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Mac Photos"}],
                        "photos_import_album": "WA Test Album",
                    },
                )
                self.assertEqual(code, 200)
                self.assertEqual(len(libs_res["libraries"]), 1)
                self.assertEqual(libs_res["settings"]["photos_import_album"], "WA Test Album")

                code, sync_no_lib = _http_json(f"{base}/api/photos-sync/sync", method="POST", body={"library_id": "missing"})
                self.assertEqual(code, 400)
                self.assertFalse(sync_no_lib["started"])
                self.assertEqual(sync_no_lib["reason"], "unknown_library")
                self.assertTrue(sync_no_lib["error"])

                code, sync_start = _http_json(f"{base}/api/photos-sync/sync", method="POST", body={"force": True})
                self.assertEqual(code, 202)
                self.assertTrue(sync_start["started"])

                deadline = time.time() + 10.0
                status_res: dict = {}
                while time.time() < deadline:
                    _, status_res = _http_json(f"{base}/api/photos-sync/status")
                    if not status_res.get("running"):
                        break
                    time.sleep(0.05)
                self.assertFalse(status_res["running"])
                self.assertEqual(status_res["total_matched"], 1)

                code, media_unsaved = _http_json(f"{base}/api/media?bucket=in&status=unsaved")
                self.assertEqual(code, 200)
                self.assertEqual([it["sha256"] for it in media_unsaved["items"]], [sha_unsaved])

                # Bulk filter triage -> queue unsaved items.
                code, tri_res = _http_json(
                    f"{base}/api/media/triage",
                    method="POST",
                    body={"state": "queued", "filter": {"bucket": "in", "status": "unsaved"}},
                )
                self.assertEqual(code, 200)
                self.assertEqual(tri_res["updated"], 1)

                # Verify /api/people/media and /api/people/PU1/media carry photos badges + quality + media metadata.
                code, ppl_media = _http_json(f"{base}/api/people/media?person_uuid=PU1")
                self.assertEqual(code, 200)
                by_sha = {it["sha256"]: it for it in ppl_media["items"]}
                self.assertEqual([l["label"] for l in by_sha[sha_saved]["photos_saved_libraries"]], ["Mac Photos"])
                self.assertEqual(by_sha[sha_unsaved]["photos_triage"], "queued")
                for item in ppl_media["items"]:
                    self.assertIn("width", item)
                    self.assertIn("height", item)
                    self.assertGreater(item["size"], 0)
                    self.assertIn("duration_s", item)
                    self.assertIn("visual_quality", item)

                code, status_queued = _http_json(f"{base}/api/photos-sync/status")
                self.assertEqual(code, 200)
                self.assertEqual(
                    status_queued["queued_summary"],
                    {"queued_count": 1, "queued_bytes": sz_unsaved, "queued_likely": 0},
                )

                code, p_media = _http_json(f"{base}/api/people/PU1/media")
                self.assertEqual(code, 200)
                self.assertEqual(len(p_media["items"]), 2)

                # Verify rematch_local updates matches if vault changes.
                res_rematch = rematch_local(vdir, library_ids=[libs_res["libraries"][0]["id"]])
                self.assertEqual(res_rematch["matched"], 1)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    def test_priority_people_chat_ranking_and_ignored_chats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            # 4 photos across 4 chats:
            # - chat_zero: 0 priority people, newest (ts=400)
            # - chat_one: 1 priority person (P1), older (ts=200)
            # - chat_two: 2 priority people (P1, P2), oldest (ts=100)
            # - chat_noise: noise chat with 1 item + 1 shared item also in chat_one
            sha_zero, rel_zero, sz_zero = _write_vault_blob(vdir, b"CHAT-ZERO-IMG", ".jpg", "image/jpeg")
            sha_one, rel_one, sz_one = _write_vault_blob(vdir, b"CHAT-ONE-IMG", ".jpg", "image/jpeg")
            sha_two, rel_two, sz_two = _write_vault_blob(vdir, b"CHAT-TWO-IMG", ".jpg", "image/jpeg")
            sha_noise, rel_noise, sz_noise = _write_vault_blob(vdir, b"CHAT-NOISE-IMG", ".jpg", "image/jpeg")
            sha_shared, rel_shared, sz_shared = _write_vault_blob(vdir, b"CHAT-SHARED-IMG", ".jpg", "image/jpeg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c0@s.whatsapp.net', 'Zero Prio', 'dm')")
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@g.us', 'One Prio Group', 'group')")
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c2@g.us', 'Two Prio Group', 'group')")
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('cnoise@g.us', 'Spam Promo', 'group')")
                for sha, sz, rel in (
                    (sha_zero, sz_zero, rel_zero),
                    (sha_one, sz_one, rel_one),
                    (sha_two, sz_two, rel_two),
                    (sha_noise, sz_noise, rel_noise),
                    (sha_shared, sz_shared, rel_shared),
                ):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
                        (sha, sz, rel),
                    )
                msgs = [
                    ("c0@s.whatsapp.net", "M0", 400.0, sha_zero, rel_zero),
                    ("c1@g.us", "M1", 200.0, sha_one, rel_one),
                    ("c2@g.us", "M2", 100.0, sha_two, rel_two),
                    ("cnoise@g.us", "MN1", 350.0, sha_noise, rel_noise),
                    # sha_shared appears in BOTH cnoise and c1 (non-ignored)
                    ("cnoise@g.us", "MS1", 150.0, sha_shared, rel_shared),
                    ("c1@g.us", "MS2", 155.0, sha_shared, rel_shared),
                ]
                for cj, stz, ts, sha, rel in msgs:
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES (?, ?, ?, 0, 1, ?, 'image/jpeg', ?)",
                        (cj, stz, ts, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            econn = connect_enrich(vdir)
            try:
                emb = encode_embedding_f16([1.0] + [0.0] * 511)
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P1', ?, 'Alice', 'Alice', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P2', ?, 'Bob', 'Bob', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                # c1 has P1 (via sha_one); c2 has P1 + P2 (via sha_two); sha_shared has 0 faces yet gets c1's chat priority!
                for sha, matches in ((sha_one, ["P1"]), (sha_two, ["P1", "P2"])):
                    econn.execute(
                        "INSERT INTO media_face_scans (sha256, engine, face_count, created_at) VALUES (?, ?, ?, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE, len(matches)),
                    )
                    for idx, puuid in enumerate(matches):
                        econn.execute(
                            "INSERT INTO media_faces (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, ?, NULL, 0.1, 0.1, 0.2, 0.2, 0.9, ?, '2027-01-01T00:00:00Z')",
                            (sha, DEFAULT_FACE_ENGINE, idx, emb),
                        )
                        econn.execute(
                            "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, ?, ?, 0.9, 0.2, '2027-01-01T00:00:00Z')",
                            (sha, DEFAULT_FACE_ENGINE, idx, puuid),
                        )
                # Mark cnoise@g.us as noise in chat_profiles.
                econn.execute(
                    "INSERT INTO chat_profiles (chat_jid, engine, category, relevance, summary, entities_json, created_at) VALUES ('cnoise@g.us', 'mlx', 'promo', 'noise', 'Promo spam', '[]', '2027-01-01T00:00:00Z')"
                )
                # Visual fingerprint for sha_one to verify /api/people/media width/height/visual_quality.
                econn.execute(
                    "INSERT INTO media_visual_fingerprints (sha256, width, height, dhash_hex, color_sig, duration_s, fingerprinted_at) VALUES (?, 1200, 900, '0123456789abcdef', zeroblob(192), 0, 100)",
                    (sha_one,),
                )
                econn.commit()
            finally:
                econn.close()

            settings = AppSettings(root / "settings.json")
            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            import threading

            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                # 1. When no people are starred, default sort='priority' degrades cleanly to newest!
                code, gal_none = _http_json(f"{base}/api/media?bucket=in&status=unsaved")
                self.assertEqual(code, 200)
                self.assertEqual(gal_none["sort"], "priority")
                self.assertEqual(gal_none["counts"]["priority_people_count"], 0)
                self.assertEqual(
                    [it["sha256"] for it in gal_none["items"]],
                    [sha_zero, sha_noise, sha_one, sha_shared, sha_two],
                )

                # 2. Star P1 & P2 via POST /api/people/<uuid>/priority (404 for unknown).
                code, _ = _http_json(
                    f"{base}/api/people/MISSING/priority",
                    method="POST",
                    body={"is_priority": True},
                )
                self.assertEqual(code, 404)

                for puuid in ("P2", "P1"):
                    code, pr = _http_json(
                        f"{base}/api/people/{puuid}/priority",
                        method="POST",
                        body={"is_priority": True},
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(pr, {"ok": True, "person_uuid": puuid, "is_priority": True})

                code, ppl = _http_json(f"{base}/api/people")
                self.assertEqual(code, 200)
                self.assertTrue(all(p["is_priority"] for p in ppl["people"]))

                # Priority ranking: 2-priority chat (c2) -> 1-priority chat (c1: sha_one has item_prio=1, sha_shared has item_prio=0) -> 0-priority chats (newest first).
                code, gal_prio = _http_json(f"{base}/api/media?bucket=in&status=unsaved&sort=priority")
                self.assertEqual(code, 200)
                self.assertEqual(gal_prio["counts"]["priority_people_count"], 2)
                self.assertEqual(
                    [it["sha256"] for it in gal_prio["items"]],
                    [sha_two, sha_one, sha_shared, sha_zero, sha_noise],
                )

                # Priority-people-only filter: only items containing at least one starred priority person.
                gal_prio_only = query_media_gallery(vdir, bucket="in", status="unsaved", has_priority_person=True)
                self.assertEqual([it["sha256"] for it in gal_prio_only["items"]], [sha_two, sha_one])
                code, http_prio_only = _http_json(f"{base}/api/media?bucket=in&status=unsaved&has_priority_person=1")
                self.assertEqual(code, 200)
                self.assertEqual([it["sha256"] for it in http_prio_only["items"]], [sha_two, sha_one])
                code, tri_prio = _http_json(
                    f"{base}/api/media/triage",
                    method="POST",
                    body={
                        "state": "queued",
                        "filter": {"bucket": "in", "status": "unsaved", "has_priority_person": True},
                    },
                )
                self.assertEqual(code, 200)
                self.assertEqual(tri_prio["updated"], 2)
                code, gal_prio_q = _http_json(f"{base}/api/media?bucket=in&status=queued")
                self.assertEqual(code, 200)
                self.assertEqual({it["sha256"] for it in gal_prio_q["items"]}, {sha_two, sha_one})
                set_media_triage(vdir, [sha_two, sha_one], "clear")

                # 3. Ignored chats summary shows noise_suggestions before ignoring.
                code, ig_init = _http_json(f"{base}/api/media/ignored-chats")
                self.assertEqual(code, 200)
                self.assertEqual(ig_init["ignored_chats"], [])
                self.assertEqual([n["chat_jid"] for n in ig_init["noise_suggestions"]], ["cnoise@g.us"])
                self.assertEqual(ig_init["noise_suggestions"][0]["media_count"], 2)

                # Ignore cnoise@g.us -> hides sha_noise, keeps sha_shared (also in c1@g.us!).
                code, ig_post = _http_json(
                    f"{base}/api/media/ignored-chats",
                    method="POST",
                    body={"chat_jids": ["cnoise@g.us"], "ignored": True},
                )
                self.assertEqual(code, 200)
                self.assertEqual(ig_post["ignored_chat_jids"], ["cnoise@g.us"])
                self.assertEqual(ig_post["noise_suggestions"], [])
                self.assertEqual([c["chat_jid"] for c in ig_post["ignored_chats"]], ["cnoise@g.us"])

                code, gal_ig = _http_json(f"{base}/api/media?bucket=in&status=unsaved")
                self.assertEqual(code, 200)
                self.assertEqual(gal_ig["counts"]["ignored_chats_count"], 1)
                self.assertEqual(gal_ig["counts"]["hidden_by_ignored_chats"], 1)
                self.assertEqual(
                    [it["sha256"] for it in gal_ig["items"]],
                    [sha_two, sha_one, sha_shared, sha_zero],
                )

                # Explicitly filtering by ignored chat_jid still allows inspecting it!
                # Under priority sort, sha_shared ranks first because it also belongs to c1@g.us (1 priority person).
                code, gal_chat = _http_json(f"{base}/api/media?bucket=in&status=unsaved&chat_jid=cnoise%40g.us")
                self.assertEqual(code, 200)
                self.assertEqual([it["sha256"] for it in gal_chat["items"]], [sha_shared, sha_noise])
                code, gal_chat_new = _http_json(f"{base}/api/media?bucket=in&status=unsaved&chat_jid=cnoise%40g.us&sort=newest")
                self.assertEqual(code, 200)
                self.assertEqual([it["sha256"] for it in gal_chat_new["items"]], [sha_noise, sha_shared])

                # Un-ignore cnoise@g.us -> restored to noise_suggestions and gallery.
                code, unig = _http_json(
                    f"{base}/api/media/ignored-chats",
                    method="POST",
                    body={"chat_jid": "cnoise@g.us", "ignored": False},
                )
                self.assertEqual(code, 200)
                self.assertEqual(unig["ignored_chat_jids"], [])
                self.assertEqual([n["chat_jid"] for n in unig["noise_suggestions"]], ["cnoise@g.us"])

                # /api/people/media includes width/height from media_visual_fingerprints!
                code, p1_media = _http_json(f"{base}/api/people/media?person_uuid=P1")
                self.assertEqual(code, 200)
                p1_by_sha = {it["sha256"]: it for it in p1_media["items"]}
                self.assertEqual(p1_by_sha[sha_one]["width"], 1200)
                self.assertEqual(p1_by_sha[sha_one]["height"], 900)
                self.assertIsNone(p1_by_sha[sha_one]["visual_quality"])
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
