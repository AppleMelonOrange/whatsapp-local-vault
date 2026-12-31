# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 2: Apple Photos extractor (local/SSH), FaceSyncManager, settings, API, and UI."""

from __future__ import annotations

import base64
import http.client
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import numpy as np
from PIL import Image

from wa_vault.enrich import connect_enrich, init_enrich_db
from wa_vault.face_sync import (
    DEFAULT_FACE_ENGINE,
    FaceSyncManager,
    encode_embedding_f16,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server
from wa_vault.settings import AppSettings


def _basis_b64(idx: int) -> str:
    vec = np.zeros(512, dtype=np.float32)
    vec[idx] = 1.0
    return base64.b64encode(encode_embedding_f16(vec)).decode("ascii")


def _make_jpeg_bytes(color: tuple[int, int, int], size: tuple[int, int] = (160, 160)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="JPEG", quality=90)
    return buf.getvalue()


def _create_synthetic_photos_library(root: Path) -> Path:
    lib = root / "TestLibrary.photoslibrary"
    (lib / "database").mkdir(parents=True, exist_ok=True)
    (lib / "originals" / "A").mkdir(parents=True, exist_ok=True)

    # Create a 400x300 JPEG with a bright red square around normalized (cx=0.5, cy=0.7 -> top-left y=0.3).
    img = Image.new("RGB", (400, 300), (20, 40, 180))
    for x in range(150, 250):
        for y in range(40, 140):
            img.putpixel((x, y), (240, 30, 30))
    img.save(lib / "originals" / "A" / "photo_a.jpg", format="JPEG", quality=95)

    # Also a trashed image that must never be extracted.
    Image.new("RGB", (200, 200), (0, 255, 0)).save(lib / "originals" / "A" / "trashed.jpg", format="JPEG")

    facecrop_blob = _make_jpeg_bytes((15, 210, 90), size=(420, 420))

    db_path = lib / "database" / "Photos.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE ZPERSON (
                Z_PK INTEGER PRIMARY KEY,
                ZPERSONUUID TEXT,
                ZDISPLAYNAME TEXT,
                ZFULLNAME TEXT,
                ZPERSONURI TEXT,
                ZMERGETARGETPERSON INTEGER
            );
            CREATE TABLE ZASSET (
                Z_PK INTEGER PRIMARY KEY,
                ZUUID TEXT,
                ZTRASHEDSTATE INTEGER DEFAULT 0,
                ZHIDDEN INTEGER DEFAULT 0,
                ZDIRECTORY TEXT,
                ZFILENAME TEXT
            );
            CREATE TABLE ZDETECTEDFACE (
                Z_PK INTEGER PRIMARY KEY,
                ZPERSONFORFACE INTEGER,
                ZASSETFORFACE INTEGER,
                ZCENTERX REAL,
                ZCENTERY REAL,
                ZSIZE REAL,
                ZQUALITY REAL,
                ZNAMESOURCE INTEGER
            );
            CREATE TABLE ZFACECROP (
                Z_PK INTEGER PRIMARY KEY,
                ZPERSON INTEGER,
                ZRESOURCEDATA BLOB
            );
            """
        )
        # Person 1: Named with CJK + quotes + backslash
        conn.execute(
            "INSERT INTO ZPERSON VALUES (1, 'uuid-p1', ?, 'Full Name 1', 'uri-1', NULL)",
            ('李 "L" 明\\Test',),
        )
        # Person 2: Named via ZFULLNAME fallback, cloud-only (uses ZFACECROP fallback)
        conn.execute(
            "INSERT INTO ZPERSON VALUES (2, 'uuid-p2', '', 'Person Two', '', NULL)"
        )
        # Person 3: Merged duplicate (must be excluded)
        conn.execute(
            "INSERT INTO ZPERSON VALUES (3, 'uuid-p3', 'Merged Person', '', '', 1)"
        )
        # Person 4: Unnamed cluster (must be excluded)
        conn.execute(
            "INSERT INTO ZPERSON VALUES (4, 'uuid-p4', '   ', NULL, '', NULL)"
        )

        conn.execute("INSERT INTO ZASSET VALUES (10, 'ASSET-UUID-10', 0, 0, 'A', 'photo_a.jpg')")
        conn.execute("INSERT INTO ZASSET VALUES (11, 'ASSET-UUID-11', 1, 0, 'A', 'trashed.jpg')")
        conn.execute("INSERT INTO ZASSET VALUES (12, 'ASSET-UUID-12', 0, 1, 'A', 'photo_a.jpg')")

        # Two faces on same asset 10 for Person 1 -> should deduplicate to 1 crop (higher quality)
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (100, 1, 10, 0.50, 0.70, 0.22, 0.91, 1)")
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (101, 1, 10, 0.50, 0.70, 0.20, 0.40, 1)")
        # Trashed asset & hidden asset -> must be excluded
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (102, 1, 11, 0.50, 0.50, 0.30, 0.99, 1)")
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (103, 1, 12, 0.50, 0.50, 0.30, 0.99, 1)")
        # Tiny face ZSIZE < 0.04 -> must be excluded
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (104, 2, 10, 0.20, 0.20, 0.02, 0.95, 1)")
        # Merged person face -> must be excluded
        conn.execute("INSERT INTO ZDETECTEDFACE VALUES (105, 3, 10, 0.50, 0.70, 0.25, 0.95, 1)")

        # Fallback ZFACECROP for Person 2
        conn.execute("INSERT INTO ZFACECROP VALUES (200, 2, ?)", (facecrop_blob,))
        conn.commit()
    finally:
        conn.close()
    return lib


def _write_fake_onnx_adapter(path: Path) -> Path:
    code = """#!/usr/bin/env python3
import base64
import json
import sys
import numpy as np

def basis_b64(idx: int) -> str:
    v = np.zeros(512, dtype=np.float32)
    v[idx % 512] = 1.0
    return base64.b64encode(v.astype("<f2").tobytes()).decode("ascii")

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    op = req.get("op")
    rid = req.get("id")
    if op == "embed_crop_b64":
        raw_jpg = base64.b64decode(req["jpeg_b64"])
        assert len(raw_jpg) > 0
        # Deterministic embedding keyed on person_uuid prefix in id "<uuid>#<idx>"
        puuid = str(rid).split("#", 1)[0]
        idx = sum(ord(c) for c in puuid) % 500
        if "p1" in puuid:
            idx = 0
        elif "p2" in puuid:
            idx = 1
        elif "p3" in puuid:
            idx = 2
        sys.stdout.write(json.dumps({"id": rid, "emb_f16_b64": basis_b64(idx)}) + "\\n")
        sys.stdout.flush()
    elif op == "scan_image":
        import time
        time.sleep(0.3)
        sys.stdout.write(json.dumps({
            "id": rid,
            "faces": [{"x": 0.1, "y": 0.1, "w": 0.4, "h": 0.4, "det_score": 0.95, "emb_f16_b64": basis_b64(0)}],
            "elapsed_ms": 5,
        }) + "\\n")
        sys.stdout.flush()
"""
    path.write_text(code, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_vault_with_faces(root: Path) -> tuple[Path, str]:
    vault_dir = root / "vault"
    init_vault_db(vault_dir)
    sha = "e" * 64
    rel = f"ee/{sha}.jpg"
    (vault_dir / "media" / "ee").mkdir(parents=True, exist_ok=True)
    Image.new("RGB", (200, 200), (120, 130, 140)).save(vault_dir / "media" / rel, format="JPEG")

    conn = connect_vault(vault_dir)
    try:
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('12345@s.whatsapp.net', 'Chat One', 'dm')"
        )
        conn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 123, ?)",
            (sha, rel),
        )
        conn.execute(
            """
            INSERT INTO messages
                (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
            VALUES ('12345@s.whatsapp.net', 'STZ-1', 1737000100.0, 0, 1, ?, 'image/jpeg', ?)
            """,
            (sha, rel),
        )
        conn.commit()
    finally:
        conn.close()

    init_enrich_db(vault_dir)
    econn = connect_enrich(vault_dir, readonly=False)
    try:
        econn.execute(
            "INSERT INTO media_face_scans (sha256, engine, face_count, elapsed_ms, created_at) VALUES (?, ?, 2, 10, '2026-01-01T00:00:00Z')",
            (sha, DEFAULT_FACE_ENGINE),
        )
        # Face 0 matches basis(0) strongly (sim ~1.0); Face 1 matches basis(2) with cosine ~0.60 against basis(2) + basis(3)
        vec0 = np.zeros(512, dtype=np.float32)
        vec0[0] = 1.0
        vec1 = np.zeros(512, dtype=np.float32)
        vec1[2] = 0.55
        vec1[4] = float(np.sqrt(1.0 - 0.55**2))
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, 0.1, 0.1, 0.3, 0.3, 0.98, ?, '2026-01-01T00:00:00Z')",
            (sha, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec0)),
        )
        econn.execute(
            "INSERT INTO media_faces (sha256, engine, face_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 1, 0.5, 0.1, 0.3, 0.3, 0.95, ?, '2026-01-01T00:00:00Z')",
            (sha, DEFAULT_FACE_ENGINE, encode_embedding_f16(vec1)),
        )
        econn.commit()
    finally:
        econn.close()
    return vault_dir, sha


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        finally:
            exc.close()


class TestPhotosSeedExtractScript(unittest.TestCase):
    def setUp(self) -> None:
        self.script_path = Path(__file__).resolve().parent.parent / "wa_vault" / "adapters" / "photos_seed_extract.sh"
        self.script_text = self.script_path.read_text(encoding="utf-8")

    def test_test_and_extract_against_synthetic_photos_sqlite_with_sqliterc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = _create_synthetic_photos_library(root)

            # Poison ~/.sqliterc with box formatting to verify -init /dev/null is respected.
            fake_home = root / "home"
            fake_home.mkdir()
            (fake_home / ".sqliterc").write_text(".mode box\n.headers on\n", encoding="utf-8")
            env = os.environ.copy()
            env["HOME"] = str(fake_home)

            # 1. Mode: test
            res_test = subprocess.run(
                ["/bin/sh", "-s", "test", str(lib)],
                input=self.script_text,
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_test.returncode, 0, res_test.stderr)
            test_lines = [ln for ln in res_test.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(test_lines), 1)
            test_obj = json.loads(test_lines[0])
            self.assertTrue(test_obj["ok"])
            self.assertTrue(test_obj["reachable"])
            self.assertTrue(test_obj["readable"])
            self.assertTrue(test_obj["has_sips"])
            self.assertEqual(test_obj["named_people_count"], 2)
            self.assertIsNone(test_obj["error_code"])

            # 2. Mode: extract
            res_ext = subprocess.run(
                ["/bin/sh", "-s", "extract", str(lib), "5"],
                input=self.script_text,
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_ext.returncode, 0, res_ext.stderr)
            rows = [json.loads(ln) for ln in res_ext.stdout.splitlines() if ln.strip()]
            meta = [r for r in rows if r["type"] == "meta"]
            people = [r for r in rows if r["type"] == "person"]
            crops = [r for r in rows if r["type"] == "crop"]

            self.assertEqual(len(meta), 1)
            self.assertEqual(meta[0]["named_people"], 2)
            self.assertGreater(meta[0]["photos_db_mtime"], 0)

            self.assertEqual([p["person_uuid"] for p in people], ["uuid-p1", "uuid-p2"])
            self.assertEqual(people[0]["display_name"], '李 "L" 明\\Test')
            self.assertEqual(people[1]["display_name"], "Person Two")

            p1_crops = [c for c in crops if c["person_uuid"] == "uuid-p1"]
            p2_crops = [c for c in crops if c["person_uuid"] == "uuid-p2"]
            # Deduplicated by ZASSET.Z_PK + trashed/hidden excluded -> exactly 1 asset_crop for Person 1
            self.assertEqual(len(p1_crops), 1)
            self.assertEqual(p1_crops[0]["source_kind"], "asset_crop")
            self.assertAlmostEqual(p1_crops[0]["quality"], 0.91, places=2)

            img1 = Image.open(io.BytesIO(base64.b64decode(p1_crops[0]["jpeg_b64"])))
            self.assertLessEqual(max(img1.size), 320)
            # Center pixel should be red (face region centered at cx=0.5, 1-cy=0.3 -> x=200, y=90)
            r, g, b = img1.getpixel((img1.size[0] // 2, img1.size[1] // 2))
            self.assertGreater(r, 180)
            self.assertLess(b, 80)

            # Person 2 had tiny ZDETECTEDFACE excluded, fell back to ZFACECROP.ZRESOURCEDATA (420x420 -> resized <=320)
            self.assertEqual(len(p2_crops), 1)
            self.assertEqual(p2_crops[0]["source_kind"], "facecrop_blob")
            img2 = Image.open(io.BytesIO(base64.b64decode(p2_crops[0]["jpeg_b64"])))
            self.assertEqual(img2.size, (320, 320))

    def test_test_mode_missing_and_permission_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = root / "does-not-exist.photoslibrary"
            r_miss = subprocess.run(
                ["/bin/sh", "-s", "test", str(missing)],
                input=self.script_text,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(r_miss.returncode, 0)
            obj_miss = json.loads(r_miss.stdout.strip())
            self.assertFalse(obj_miss["ok"])
            self.assertEqual(obj_miss["error_code"], "missing_path")

            if os.geteuid() != 0:
                locked = root / "Locked.photoslibrary"
                (locked / "database").mkdir(parents=True)
                db = locked / "database" / "Photos.sqlite"
                db.write_bytes(b"")
                db.chmod(0o000)
                try:
                    r_perm = subprocess.run(
                        ["/bin/sh", "-s", "test", str(locked)],
                        input=self.script_text,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    obj_perm = json.loads(r_perm.stdout.strip())
                    self.assertFalse(obj_perm["ok"])
                    self.assertEqual(obj_perm["error_code"], "permission_denied")
                finally:
                    db.chmod(0o600)


class TestAppSettingsFaceKeys(unittest.TestCase):
    def test_defaults_validation_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "settings.json"
            s = AppSettings(cfg_path)
            self.assertFalse(s.face_enrich_enabled)
            self.assertEqual(s.face_photos_source_mode, "ssh")
            self.assertEqual(s.face_photos_ssh_host, "")
            self.assertEqual(s.face_photos_library_path, "")
            self.assertAlmostEqual(s.face_match_threshold, 0.42)
            self.assertAlmostEqual(s.face_match_margin, 0.05)
            self.assertEqual(s.face_scan_scope_days, 0)

            s.update(
                face_enrich_enabled=True,
                face_photos_source_mode="local",
                face_photos_ssh_host="user@mac.local",
                face_photos_library_path="  /Volumes/Media/Photos.photoslibrary  ",
                face_match_threshold=0.55,
                face_match_margin=0.12,
                face_scan_scope_days=90,
            )
            reloaded = AppSettings(cfg_path)
            self.assertTrue(reloaded.face_enrich_enabled)
            self.assertEqual(reloaded.face_photos_source_mode, "local")
            self.assertEqual(reloaded.face_photos_ssh_host, "user@mac.local")
            self.assertEqual(reloaded.face_photos_library_path, "/Volumes/Media/Photos.photoslibrary")
            self.assertAlmostEqual(reloaded.face_match_threshold, 0.55)
            self.assertAlmostEqual(reloaded.face_match_margin, 0.12)
            self.assertEqual(reloaded.face_scan_scope_days, 90)

            # Strict validation & SSH option injection rejection
            invalid_cases = [
                {"face_enrich_enabled": "yes"},
                {"face_photos_source_mode": "smb"},
                {"face_photos_ssh_host": "-oProxyCommand=id"},
                {"face_photos_ssh_host": "-v"},
                {"face_photos_ssh_host": "host with space"},
                {"face_photos_ssh_host": "host\n"},
                {"face_photos_ssh_host": "host\x00"},
                {"face_photos_library_path": "/tmp/bad\npath"},
                {"face_photos_library_path": "/tmp/bad\x00path"},
                {"face_match_threshold": 0.29},
                {"face_match_threshold": 0.71},
                {"face_match_threshold": True},
                {"face_match_threshold": float("nan")},
                {"face_match_margin": -0.01},
                {"face_match_margin": 0.26},
                {"face_scan_scope_days": -1},
                {"face_scan_scope_days": 3651},
                {"face_scan_scope_days": True},
            ]
            for bad in invalid_cases:
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        s.update(**bad)


class TestFaceSyncManager(unittest.TestCase):
    def test_ssh_command_and_error_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            init_vault_db(vault)
            recorded_cmds: list[list[str]] = []

            def make_mgr(rc: int, stdout: str, stderr: str) -> FaceSyncManager:
                def runner(cmd: list[str], script_text: str, **_kw) -> tuple[int, str, str]:
                    recorded_cmds.append(cmd)
                    return rc, stdout, stderr

                return FaceSyncManager(vault, extract_runner=runner)

            # host_unreachable
            r1 = make_mgr(255, "", "ssh: Could not resolve hostname mac.local: nodename nor servname provided")
            res1 = r1.test_connection("ssh", "user@mac.local", "/Volumes/Photos Library.photoslibrary")
            self.assertFalse(res1["ok"])
            self.assertFalse(res1["reachable"])
            self.assertEqual(res1["error_code"], "host_unreachable")
            self.assertIn("--", recorded_cmds[-1])
            self.assertIn("BatchMode=yes", recorded_cmds[-1])
            self.assertIn("'/Volumes/Photos Library.photoslibrary'", recorded_cmds[-1])

            # ssh_auth_failed (must not be confused with permission_denied)
            r2 = make_mgr(255, "", "user@mac.local: Permission denied (publickey,keyboard-interactive).")
            res2 = r2.test_connection("ssh", "user@mac.local", "/Photos.photoslibrary")
            self.assertFalse(res2["ok"])
            self.assertTrue(res2["reachable"])
            self.assertEqual(res2["error_code"], "ssh_auth_failed")
            self.assertIn("ssh-copy-id", res2["error_hint"])

            # permission_denied (FDA)
            r3 = make_mgr(
                0,
                json.dumps(
                    {
                        "ok": False,
                        "reachable": True,
                        "readable": False,
                        "named_people_count": 0,
                        "has_sips": True,
                        "error_code": "permission_denied",
                        "error_hint": "Operation not permitted",
                    }
                ),
                "",
            )
            res3 = r3.test_connection("ssh", "user@mac.local", "/Photos.photoslibrary")
            self.assertEqual(res3["error_code"], "permission_denied")
            self.assertIn("sshd-keygen-wrapper", res3["error_hint"])

            # invalid_config (leading '-')
            res4 = r3.test_connection("ssh", "-oProxyCommand=evil", "/Photos.photoslibrary")
            self.assertEqual(res4["error_code"], "invalid_config")

    def test_sync_streams_in_ram_and_propagates_rename_merge_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault, sha = _make_vault_with_faces(root)
            fake_adapter = _write_fake_onnx_adapter(root / "fake_adapter.py")
            crop_b64 = base64.b64encode(_make_jpeg_bytes((200, 100, 50))).decode("ascii")

            sync1_jsonl = "\n".join(
                [
                    json.dumps({"type": "meta", "named_people": 3, "photos_db_mtime": 1700000000}),
                    json.dumps({"type": "person", "person_uuid": "uuid-p1", "display_name": "Person One", "full_name": "", "person_uri": ""}),
                    json.dumps({"type": "crop", "person_uuid": "uuid-p1", "quality": 0.9, "source_kind": "asset_crop", "jpeg_b64": crop_b64}),
                    json.dumps({"type": "person", "person_uuid": "uuid-p2", "display_name": "Person Two", "full_name": "", "person_uri": ""}),
                    json.dumps({"type": "crop", "person_uuid": "uuid-p2", "quality": 0.8, "source_kind": "asset_crop", "jpeg_b64": crop_b64}),
                    json.dumps({"type": "person", "person_uuid": "uuid-p3", "display_name": "Person Three", "full_name": "", "person_uri": ""}),
                    json.dumps({"type": "crop", "person_uuid": "uuid-p3", "quality": 0.8, "source_kind": "asset_crop", "jpeg_b64": crop_b64}),
                ]
            )
            sync2_jsonl = "\n".join(
                [
                    json.dumps({"type": "meta", "named_people": 1, "photos_db_mtime": 1700000100}),
                    json.dumps({"type": "person", "person_uuid": "uuid-p1", "display_name": "Person One Renamed", "full_name": "", "person_uri": ""}),
                    json.dumps({"type": "crop", "person_uuid": "uuid-p1", "quality": 0.9, "source_kind": "asset_crop", "jpeg_b64": crop_b64}),
                    json.dumps({"type": "crop", "person_uuid": "uuid-p1", "quality": 0.85, "source_kind": "facecrop_blob", "jpeg_b64": crop_b64}),
                ]
            )
            payloads = [sync1_jsonl, sync2_jsonl]

            def fake_extract(cmd: list[str], script_text: str, on_line=None, **_kw):
                data = payloads.pop(0)
                if on_line is not None:
                    for ln in data.splitlines():
                        on_line(ln + "\n")
                    return 0, "", ""
                return 0, data, ""

            settings = AppSettings(None)
            settings.update(
                face_photos_source_mode="ssh",
                face_photos_ssh_host="user@mac.local",
                face_photos_library_path="/Volumes/Photos.photoslibrary",
            )
            mgr = FaceSyncManager(
                vault,
                extract_runner=fake_extract,
                adapter_cmd=[sys.executable, str(fake_adapter)],
            )

            # Sync 1
            ok, _ = mgr.start_sync(settings)
            self.assertTrue(ok)
            for _ in range(100):
                st = mgr.status(settings)
                if not st["sync_running"]:
                    break
                time.sleep(0.05)
            self.assertEqual(st["sync_stage"], "done", st)
            self.assertEqual(st["people_count"], 3)
            self.assertEqual(st["matched_faces"], 2)  # face 0 -> p1, face 1 -> p3 (score 0.55)

            # Zero crop files written to disk anywhere inside vault
            disk_jpgs = list(vault.rglob("*.jpg"))
            self.assertEqual(len(disk_jpgs), 1)  # only the original vault media blob

            # Sync 2: p1 renamed, p2 merged, p3 deleted
            ok2, _ = mgr.start_sync(settings)
            self.assertTrue(ok2)
            for _ in range(100):
                st2 = mgr.status(settings)
                if not st2["sync_running"]:
                    break
                time.sleep(0.05)
            self.assertEqual(st2["sync_stage"], "done", st2)
            self.assertEqual(st2["people_count"], 1)
            self.assertEqual(st2["matched_faces"], 1)  # p3 deleted -> face 1 unmatched

            conn = connect_enrich(vault, readonly=True)
            try:
                rows = conn.execute("SELECT person_uuid, display_name FROM photos_people").fetchall()
                self.assertEqual([(r["person_uuid"], r["display_name"]) for r in rows], [("uuid-p1", "Person One Renamed")])
                matches = conn.execute("SELECT face_idx, person_uuid FROM media_face_matches").fetchall()
                self.assertEqual([(m["face_idx"], m["person_uuid"]) for m in matches], [(0, "uuid-p1")])
            finally:
                conn.close()


class TestFaceSlice2HttpApiAndUi(unittest.TestCase):
    def test_http_endpoints_and_threshold_rematch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault, _sha = _make_vault_with_faces(root)
            lib = _create_synthetic_photos_library(root)
            fake_adapter = _write_fake_onnx_adapter(root / "fake_adapter.py")

            settings = AppSettings(root / "settings.json")
            settings.update(
                face_photos_source_mode="local",
                face_photos_library_path=str(lib),
                face_match_threshold=0.42,
                face_match_margin=0.05,
            )

            srv = create_server(
                vault,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
            )
            # Inject fake adapter_cmd on the vault's FaceSyncManager so test runs fast & offline
            fmgr = srv.vault_app.get_face_sync_manager(vault)
            assert fmgr is not None
            fmgr._adapter_cmd = [sys.executable, str(fake_adapter)]

            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                # 1. GET /api/faces/status
                code, st = _http_json(f"{base}/api/faces/status")
                self.assertEqual(code, 200)
                self.assertFalse(st["sync_running"])
                self.assertFalse(st["scan_running"])

                # 2. POST /api/faces/test-connection (with override + invalid override)
                code_bad, bad_res = _http_json(
                    f"{base}/api/faces/test-connection",
                    method="POST",
                    body={"source_mode": "ssh", "ssh_host": "-oBad=1", "library_path": str(lib)},
                )
                self.assertEqual(code_bad, 400)
                self.assertIn("error", bad_res)

                code_tc, tc_res = _http_json(
                    f"{base}/api/faces/test-connection",
                    method="POST",
                    body={"source_mode": "local", "library_path": str(lib)},
                )
                self.assertEqual(code_tc, 200)
                self.assertTrue(tc_res["ok"], tc_res)
                self.assertEqual(tc_res["named_people_count"], 2)

                # 3. POST /api/faces/sync-photos (202)
                code_sync, sync_res = _http_json(f"{base}/api/faces/sync-photos", method="POST", body={})
                self.assertEqual(code_sync, 202, sync_res)
                self.assertTrue(sync_res["started"])

                for _ in range(100):
                    _, st = _http_json(f"{base}/api/faces/status")
                    if not st["sync_running"]:
                        break
                    time.sleep(0.05)
                self.assertEqual(st["sync_stage"], "done", st)
                self.assertEqual(st["people_count"], 2)
                self.assertEqual(st["matched_faces"], 1)  # face 0 matches uuid-p1 (score 1.0)

                # 4. POST /api/settings updating threshold triggers immediate rematch
                # Lower threshold to 0.30, and verify rematch updates; raise to 0.70 still keeps 1.0 match,
                # so let's insert a mid-score face (0.50) or check rematch directly via another face:
                # Update face 0 embedding in enrich.sqlite to cosine 0.60 with basis(0), then test 0.50 vs 0.65
                econn = connect_enrich(vault, readonly=False)
                try:
                    vec_mid = np.zeros(512, dtype=np.float32)
                    vec_mid[0] = 0.60
                    vec_mid[5] = float(np.sqrt(1.0 - 0.60**2))
                    econn.execute(
                        "UPDATE media_faces SET embedding_f16 = ? WHERE face_idx = 0",
                        (encode_embedding_f16(vec_mid),),
                    )
                    econn.commit()
                finally:
                    econn.close()

                code_set1, _ = _http_json(
                    f"{base}/api/settings",
                    method="POST",
                    body={"face_match_threshold": 0.65},
                )
                self.assertEqual(code_set1, 200)
                _, st_after_high = _http_json(f"{base}/api/faces/status")
                self.assertEqual(st_after_high["matched_faces"], 0)

                code_set2, _ = _http_json(
                    f"{base}/api/settings",
                    method="POST",
                    body={"face_match_threshold": 0.50},
                )
                self.assertEqual(code_set2, 200)
                _, st_after_low = _http_json(f"{base}/api/faces/status")
                self.assertEqual(st_after_low["matched_faces"], 1)

                # 5. Add an unscanned photo so POST /api/faces/scan runs long enough to verify 409 conflict & cancel
                sha_new = "f" * 64
                rel_new = f"ee/{sha_new}.jpg"
                Image.new("RGB", (200, 200), (80, 90, 100)).save(vault / "media" / rel_new, format="JPEG")
                vconn = connect_vault(vault)
                try:
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 123, ?)",
                        (sha_new, rel_new),
                    )
                    vconn.execute(
                        """
                        INSERT INTO messages
                            (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path)
                        VALUES ('12345@s.whatsapp.net', 'STZ-2', 1737000200.0, 0, 1, ?, 'image/jpeg', ?)
                        """,
                        (sha_new, rel_new),
                    )
                    vconn.commit()
                finally:
                    vconn.close()

                code_scan, scan_res = _http_json(f"{base}/api/faces/scan", method="POST", body={})
                self.assertEqual(code_scan, 202, scan_res)
                code_conflict, _ = _http_json(f"{base}/api/faces/sync-photos", method="POST", body={})
                self.assertEqual(code_conflict, 409)
                code_can, can_res = _http_json(f"{base}/api/faces/cancel", method="POST", body={})
                self.assertEqual(code_can, 200)
                self.assertTrue(can_res["ok"])
                for _ in range(50):
                    _, st_end = _http_json(f"{base}/api/faces/status")
                    if not st_end["scan_running"]:
                        break
                    time.sleep(0.05)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=5)

    def test_view_ai_dom_has_face_sync_card_and_no_duplicate_settings(self) -> None:
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

        view_ai_match = re.search(
            r'<section id="view-ai" class="view">(.*?)</section>\s*<!-- RECEIPTS VIEW -->',
            html,
            re.DOTALL,
        )
        self.assertIsNotNone(view_ai_match)
        view_ai = view_ai_match.group(1)

        enrich_pos = view_ai.find('id="enrich-status-card"')
        face_pos = view_ai.find('id="face-sync-card"')
        ai_mount_pos = view_ai.find('id="ai-settings-mount"')
        self.assertNotEqual(enrich_pos, -1)
        self.assertNotEqual(face_pos, -1)
        self.assertNotEqual(ai_mount_pos, -1)
        self.assertLess(enrich_pos, face_pos)
        self.assertLess(face_pos, ai_mount_pos)
        self.assertEqual(html.count('id="ai-settings-mount"'), 1)

        for elem_id in (
            "face-sync-card",
            "face-card-badge",
            "face-sync-btn",
            "face-test-btn",
            "face-scan-btn",
            "face-cancel-btn",
            "face-test-result",
            "face-source-mode",
            "face-ssh-host",
            "face-library-path",
            "face-match-threshold",
            "face-match-margin",
            "face-scan-scope-days",
            "face-enrich-enabled",
            "face-settings-save-btn",
        ):
            self.assertIn(f'id="{elem_id}"', view_ai)

        self.assertIn("/api/faces/status", js)
        self.assertIn("/api/faces/test-connection", js)
        self.assertIn("/api/faces/sync-photos", js)
        self.assertIn("/api/faces/scan", js)
        self.assertIn("/api/faces/cancel", js)

        # Ensure every $("#id") in app.js exists in index.html
        html_ids = set(re.findall(r'id="([^"]+)"', html))
        js_id_selectors = set(re.findall(r'\$\(\s*"#([A-Za-z0-9_-]+)"\s*\)', js))
        self.assertEqual(sorted(js_id_selectors - html_ids), [])

    def test_sticky_sync_error_cleared_on_scan_and_test_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir, _ = _make_vault_with_faces(root)
            adapter_script = _write_fake_onnx_adapter(root / "fake_adapter.py")

            def _unreachable_runner(cmd, script_text, on_line=None, should_stop=None):
                return 255, "", "ssh: Could not resolve hostname mba: nodename nor servname provided"

            def _ok_test_runner(cmd, script_text, on_line=None, should_stop=None):
                return 0, json.dumps({
                    "ok": True,
                    "reachable": True,
                    "readable": True,
                    "named_people_count": 3,
                    "has_sips": True,
                }) + "\n", ""

            mgr = FaceSyncManager(
                vault_dir,
                extract_runner=_unreachable_runner,
                adapter_cmd=[sys.executable, str(adapter_script)],
            )
            settings = AppSettings(root / "settings.json")
            settings.update(
                face_photos_source_mode="ssh",
                face_photos_ssh_host="mba",
                face_photos_library_path="/Volumes/Ext/Photos Library.photoslibrary",
            )

            # 1. Fail sync -> sticky sync_error set.
            started, _ = mgr.start_sync(settings)
            self.assertTrue(started)
            for _ in range(100):
                st = mgr.status(settings)
                if not st["sync_running"]:
                    break
                time.sleep(0.02)
            self.assertIn("Cannot reach mba", st["sync_error"] or "")

            # 2. Offline Vault scan must clear sticky sync_error immediately.
            started_scan, _ = mgr.start_scan(settings)
            self.assertTrue(started_scan)
            st_mid = mgr.status(settings)
            self.assertIsNone(st_mid["sync_error"])
            self.assertEqual(st_mid["sync_stage"], "idle")
            for _ in range(100):
                st_end = mgr.status(settings)
                if not st_end["scan_running"]:
                    break
                time.sleep(0.02)
            self.assertIsNone(st_end["sync_error"])
            self.assertIsNone(st_end["scan_error"])

            # 3. Fail sync again, then succeeding test_connection clears sync_error.
            started2, _ = mgr.start_sync(settings)
            self.assertTrue(started2)
            for _ in range(100):
                st2 = mgr.status(settings)
                if not st2["sync_running"]:
                    break
                time.sleep(0.02)
            self.assertIn("Cannot reach mba", st2["sync_error"] or "")
            mgr._extract_runner = _ok_test_runner
            tr = mgr.test_connection("ssh", "mba", "/Volumes/Ext/Photos Library.photoslibrary")
            self.assertTrue(tr["ok"])
            self.assertIsNone(mgr.status(settings)["sync_error"])
            self.assertEqual(mgr.status(settings)["sync_stage"], "idle")

            # 4. run_scan_if_idle skips cleanly with no pending blobs.
            idle_res = mgr.run_scan_if_idle(settings)
            self.assertTrue(idle_res.get("skipped"))
            self.assertEqual(idle_res.get("reason"), "no_pending")

    def test_photos_rename_and_merge_rematches_without_rescan(self) -> None:
        from wa_vault.face_sync import (
            list_synced_people,
            replace_photos_people_and_rematch,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir, sha = _make_vault_with_faces(root)
            lib = _create_synthetic_photos_library(root)
            script_path = Path(__file__).resolve().parent.parent / "wa_vault" / "adapters" / "photos_seed_extract.sh"
            script_text = script_path.read_text(encoding="utf-8")

            def _extract_people_records() -> list[dict]:
                res = subprocess.run(
                    ["/bin/sh", "-s", "extract", str(lib), "5"],
                    input=script_text,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                by_uuid: dict[str, dict] = {}
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    if obj["type"] == "person":
                        puuid = obj["person_uuid"]
                        by_uuid[puuid] = {
                            "person_uuid": puuid,
                            "display_name": obj["display_name"],
                            "full_name": obj["full_name"],
                            "person_uri": obj["person_uri"],
                            "seeds": [],
                        }
                    elif obj["type"] == "crop":
                        puuid = obj["person_uuid"]
                        if puuid in by_uuid:
                            # Use basis(0) for p1 so it matches face 0 in vault fixture, basis(1) for p2.
                            idx = 0 if puuid == "uuid-p1" else 1
                            by_uuid[puuid]["seeds"].append(
                                {
                                    "emb_f16_b64": _basis_b64(idx),
                                    "quality": float(obj.get("quality") or 0.0),
                                    "source_kind": obj["source_kind"],
                                }
                            )
                return [rec for rec in by_uuid.values() if rec["seeds"]]

            # Initial sync: 2 people (uuid-p1, uuid-p2), 2 media_faces in Vault.
            replace_photos_people_and_rematch(vault_dir, _extract_people_records())
            ppl1 = list_synced_people(vault_dir)
            self.assertEqual([p["person_uuid"] for p in ppl1], ["uuid-p1", "uuid-p2"])
            self.assertEqual(ppl1[0]["matched_photo_count"], 1)

            econn = connect_enrich(vault_dir)
            try:
                faces_before = econn.execute("SELECT COUNT(*) FROM media_faces").fetchone()[0]
            finally:
                econn.close()
            self.assertEqual(faces_before, 2)

            # Rename Person 1 and merge Person 2 into Person 1 in Photos.sqlite.
            pconn = sqlite3.connect(str(lib / "database" / "Photos.sqlite"))
            try:
                pconn.execute(
                    "UPDATE ZPERSON SET ZDISPLAYNAME = 'Li Ming Merged', ZFULLNAME = 'Li Ming Merged' WHERE Z_PK = 1"
                )
                pconn.execute("UPDATE ZPERSON SET ZMERGETARGETPERSON = 1 WHERE Z_PK = 2")
                pconn.execute("UPDATE ZFACECROP SET ZPERSON = 1 WHERE ZPERSON = 2")
                pconn.commit()
            finally:
                pconn.close()

            replace_photos_people_and_rematch(vault_dir, _extract_people_records())

            econn = connect_enrich(vault_dir)
            try:
                faces_after = econn.execute("SELECT COUNT(*) FROM media_faces").fetchone()[0]
                merged_matches = econn.execute(
                    "SELECT COUNT(*) FROM media_face_matches WHERE person_uuid = 'uuid-p2'"
                ).fetchone()[0]
                surviving_matches = econn.execute(
                    "SELECT COUNT(*) FROM media_face_matches WHERE person_uuid = 'uuid-p1' AND sha256 = ?",
                    (sha,),
                ).fetchone()[0]
            finally:
                econn.close()

            self.assertEqual(faces_after, faces_before)
            self.assertEqual(merged_matches, 0)
            self.assertEqual(surviving_matches, 1)

            ppl2 = list_synced_people(vault_dir)
            self.assertEqual([p["person_uuid"] for p in ppl2], ["uuid-p1"])
            self.assertEqual(ppl2[0]["display_name"], "Li Ming Merged")

    def test_http11_keepalive_drains_unconsumed_post_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir, _ = _make_vault_with_faces(root)
            adapter_script = _write_fake_onnx_adapter(root / "fake_adapter.py")
            settings = AppSettings(root / "settings.json")
            srv = create_server(
                vault_dir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                overlay_dir=root / "overlay",
                start_auto_enrich=False,
            )
            mgr = srv.vault_app.get_face_sync_manager(vault_dir)  # type: ignore[attr-defined]
            assert mgr is not None
            mgr._adapter_cmd = [sys.executable, str(adapter_script)]

            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    # 1. POST /api/faces/scan with "{}" then immediate GET /api/faces/status
                    conn.request(
                        "POST",
                        "/api/faces/scan",
                        body="{}",
                        headers={"Content-Type": "application/json"},
                    )
                    r1 = conn.getresponse()
                    r1.read()
                    self.assertIn(r1.status, (202, 409))

                    conn.request("GET", "/api/faces/status")
                    r2 = conn.getresponse()
                    b2 = r2.read()
                    self.assertEqual(r2.status, 200)
                    self.assertIsInstance(json.loads(b2.decode("utf-8")), dict)

                    # 2. POST /api/faces/sync-photos with "{}" then immediate GET /api/faces/status
                    conn.request(
                        "POST",
                        "/api/faces/sync-photos",
                        body="{}",
                        headers={"Content-Type": "application/json"},
                    )
                    r3 = conn.getresponse()
                    r3.read()
                    self.assertIn(r3.status, (202, 409))

                    conn.request("GET", "/api/faces/status")
                    r4 = conn.getresponse()
                    b4 = r4.read()
                    self.assertEqual(r4.status, 200)
                    self.assertIsInstance(json.loads(b4.decode("utf-8")), dict)

                    # 3. POST /api/nonexistent with body then immediate GET /api/faces/status
                    conn.request(
                        "POST",
                        "/api/nonexistent",
                        body='{"k":1}',
                        headers={"Content-Type": "application/json"},
                    )
                    r5 = conn.getresponse()
                    r5.read()
                    self.assertEqual(r5.status, 404)

                    conn.request("GET", "/api/faces/status")
                    r6 = conn.getresponse()
                    b6 = r6.read()
                    self.assertEqual(r6.status, 200)
                    self.assertIsInstance(json.loads(b6.decode("utf-8")), dict)
                finally:
                    conn.close()

                # 4. Oversized (>64 KiB) unconsumed POST body forces Connection: close
                big_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    big_conn.request(
                        "POST",
                        "/api/nonexistent",
                        body="x" * 70000,
                        headers={"Content-Type": "text/plain"},
                    )
                    r_big = big_conn.getresponse()
                    r_big.read()
                    self.assertEqual(r_big.status, 404)
                    self.assertEqual((r_big.getheader("Connection") or "").lower(), "close")
                finally:
                    big_conn.close()
            finally:
                srv.vault_app.cancel_all()  # type: ignore[attr-defined]
                if mgr._worker is not None:
                    mgr._worker.join(timeout=5)
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
