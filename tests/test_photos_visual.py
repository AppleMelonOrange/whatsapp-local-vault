# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 3: Visual near-duplicate matching (Likely in Photos for IN + OUT)."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.enrich import (
    ENRICH_SCHEMA_SQL,
    FACE_SCHEMA_SQL,
    connect_enrich,
    ensure_enrich_migrated,
    init_enrich_db,
)
from wa_vault.face_sync import DEFAULT_FACE_ENGINE, encode_embedding_f16
from wa_vault.photos_sync import (
    PhotosLibrarySyncManager,
    _photos_index_script_path,
    get_visual_index_summary,
    open_photos_asset_in_app,
    query_media_gallery,
    set_media_triage,
    sync_library,
)
from wa_vault.photos_visual import (
    GALLERY_LIKELY_QUALITIES,
    VISUAL_QUALITY_TIERS,
    aspect_ratio_ok,
    color_sig_mae,
    color_sig_std,
    compare_visual_quality,
    duration_ok,
    fingerprint_from_bmp,
    fingerprint_local_media,
    hamming_distance,
    match_visual_candidates,
    parse_bmp_rgb,
    score_visual_pair,
    summarize_item_visual_quality,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.settings import AppSettings, photos_library_id


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _http_get(url: str) -> tuple[int, bytes, dict[str, str]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _http_json(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


def _make_bmp_24_bottom_up(width: int, height: int, rgb_rows: list[list[tuple[int, int, int]]]) -> bytes:
    """Build a valid uncompressed 24-bit bottom-up BMP (with 4-byte row stride padding)."""
    stride = ((width * 3 + 3) // 4) * 4
    pad = stride - width * 3
    pix = bytearray()
    for y in range(height - 1, -1, -1):
        for r, g, b in rgb_rows[y]:
            pix.extend((b, g, r))
        pix.extend(b"\x00" * pad)
    file_size = 54 + len(pix)
    header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
    return header + dib + bytes(pix)


def _make_bmp_32_top_down(
    width: int,
    height: int,
    rgb_rows: list[list[tuple[int, int, int]]],
    *,
    bitfields: bool = False,
) -> bytes:
    """Build a valid 32-bit top-down BMP (BI_RGB=0 or BI_BITFIELDS=3)."""
    pix = bytearray()
    for y in range(height):
        for r, g, b in rgb_rows[y]:
            if bitfields:
                # Pack R in bits 16..23, G in 8..15, B in 0..7, A in 24..31
                pix.extend(struct.pack("<I", (0xFF << 24) | (r << 16) | (g << 8) | b))
            else:
                pix.extend((b, g, r, 255))
    if bitfields:
        offset = 54 + 12
        masks = struct.pack("<III", 0x00FF0000, 0x0000FF00, 0x000000FF)
        compression = 3
    else:
        offset = 54
        masks = b""
        compression = 0
    file_size = offset + len(pix)
    header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, offset)
    dib = struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 32, compression, len(pix), 2835, 2835, 0, 0)
    return header + dib + masks + bytes(pix)


def _pattern_jpeg(dest: Path, width: int, height: int, *, variant: int = 0, quality: int = 90) -> bytes:
    """Generate a deterministic patterned JPEG via sips from a synthetic PPM (zero PIL/numpy)."""
    rows: list[bytes] = []
    for y in range(height):
        ny = y / max(1, height - 1)
        row = bytearray()
        for x in range(width):
            nx = x / max(1, width - 1)
            # Rich spatial luma/color structure so dHash has strong horizontal gradients.
            if variant == 0:
                r = int(20 + 220 * ((nx * 0.7 + ny * 0.3) ** 1.2) + (25 if (x // 16 + y // 16) % 2 == 0 else -15))
                g = int(40 + 180 * (1.0 - nx) * ny + (20 if x > width // 2 else 0))
                b = int(30 + 200 * (nx * (1.0 - ny)))
            elif variant == 1:
                # Distinct pattern (inverted gradient + different colors) for negative test.
                r = int(230 - 200 * nx)
                g = int(210 - 180 * ny)
                b = int(30 + 190 * ((1.0 - nx) * (1.0 - ny)))
            else:
                # Flat solid color (near-constant) for variance guard test.
                r, g, b = 120, 125, 130
            row.extend((max(0, min(255, r)), max(0, min(255, g)), max(0, min(255, b))))
        rows.append(bytes(row))
    ppm_path = dest.with_suffix(".ppm")
    ppm_path.write_bytes(f"P6\n{width} {height}\n255\n".encode("ascii") + b"".join(rows))
    subprocess.run(
        ["/usr/bin/sips", "-s", "format", "jpeg", "-s", "formatOptions", str(quality), str(ppm_path), "--out", str(dest)],
        check=True,
        capture_output=True,
    )
    ppm_path.unlink(missing_ok=True)
    return dest.read_bytes()


def _write_vault_blob(base_dir: Path, content: bytes, ext: str) -> tuple[str, str, int]:
    sha = _sha256_bytes(content)
    rel = f"{sha[:2]}/{sha}{ext}"
    full = base_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(content)
    return sha, rel, len(content)


def _create_photos_lib(
    lib_dir: Path,
    assets: list[dict],
    *,
    originals: dict[str, bytes] | None = None,
    derivatives: dict[str, bytes] | None = None,
    people: list[tuple[int, str, int | None]] | None = None,
    faces: list[tuple[int, int]] | None = None,
    include_face_tables: bool = True,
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
        if include_face_tables:
            conn.executescript(
                """
                CREATE TABLE ZPERSON (
                    Z_PK INTEGER PRIMARY KEY,
                    ZPERSONUUID TEXT,
                    ZMERGETARGETPERSON INTEGER
                );
                CREATE TABLE ZDETECTEDFACE (
                    Z_PK INTEGER PRIMARY KEY,
                    ZASSETFORFACE INTEGER,
                    ZPERSONFORFACE INTEGER
                );
                """
            )
        for idx, a in enumerate(assets, start=1):
            pk = a.get("pk", idx)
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
                    pk,
                    a["uuid"],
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
                (pk, pk, a.get("orig_size", 0)),
            )
        if include_face_tables:
            for pk, puuid, merge_pk in (people or []):
                conn.execute(
                    "INSERT INTO ZPERSON (Z_PK, ZPERSONUUID, ZMERGETARGETPERSON) VALUES (?, ?, ?)",
                    (pk, puuid, merge_pk),
                )
            for fpk, (asset_pk, person_pk) in enumerate((faces or []), start=1):
                conn.execute(
                    "INSERT INTO ZDETECTEDFACE (Z_PK, ZASSETFORFACE, ZPERSONFORFACE) VALUES (?, ?, ?)",
                    (fpk, asset_pk, person_pk),
                )
        conn.commit()
    finally:
        conn.close()

    for rel, content in (originals or {}).items():
        p = lib_dir / "originals" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    for rel, content in (derivatives or {}).items():
        p = lib_dir / "resources" / "derivatives" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    return lib_dir


class BmpAndVisualFingerprintTests(unittest.TestCase):
    def test_parse_bmp_rgb_24_bottom_up_and_32_top_down(self) -> None:
        # 5x3 (odd width triggers 4-byte row padding in 24-bit BMP).
        rows = [
            [(255, 0, 0), (0, 255, 0), (0, 0, 255), (10, 20, 30), (40, 50, 60)],
            [(1, 2, 3), (4, 5, 6), (7, 8, 9), (11, 12, 13), (14, 15, 16)],
            [(200, 100, 50), (60, 70, 80), (90, 100, 110), (120, 130, 140), (250, 240, 230)],
        ]
        expected_rgb = bytes(ch for row in rows for px in row for ch in px)

        bmp24 = _make_bmp_24_bottom_up(5, 3, rows)
        w24, h24, rgb24 = parse_bmp_rgb(bmp24)
        self.assertEqual((w24, h24, rgb24), (5, 3, expected_rgb))

        bmp32 = _make_bmp_32_top_down(5, 3, rows, bitfields=False)
        w32, h32, rgb32 = parse_bmp_rgb(bmp32)
        self.assertEqual((w32, h32, rgb32), (5, 3, expected_rgb))

        bmp32_bf = _make_bmp_32_top_down(5, 3, rows, bitfields=True)
        wbf, hbf, rgb_bf = parse_bmp_rgb(bmp32_bf)
        self.assertEqual((wbf, hbf, rgb_bf), (5, 3, expected_rgb))

        # 16x16 gradient BMP -> dHash & 192-byte color_sig invariance across 24-bit and 32-bit.
        rows16 = [
            [(min(255, x * 16), min(255, y * 16), min(255, (x + y) * 8)) for x in range(16)]
            for y in range(16)
        ]
        dh24, sig24 = fingerprint_from_bmp(_make_bmp_24_bottom_up(16, 16, rows16))
        dh32, sig32 = fingerprint_from_bmp(_make_bmp_32_top_down(16, 16, rows16))
        self.assertEqual(len(dh24), 16)
        self.assertEqual(len(sig24), 192)
        self.assertEqual(dh24, dh32)
        self.assertEqual(sig24, sig32)

    def test_dhash_invariance_on_resized_recompressed_copy_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orig_jpg = root / "orig_400x300.jpg"
            airdrop_jpg = root / "recompressed_160x120.jpg"
            other_jpg = root / "other_400x300.jpg"

            _pattern_jpeg(orig_jpg, 400, 300, variant=0, quality=95)
            # Downscale & lower JPEG quality like WhatsApp/AirDrop recompression.
            subprocess.run(
                ["/usr/bin/sips", "-z", "120", "160", "-s", "format", "jpeg", "-s", "formatOptions", "55", str(orig_jpg), "--out", str(airdrop_jpg)],
                check=True,
                capture_output=True,
            )
            _pattern_jpeg(other_jpg, 400, 300, variant=1, quality=90)

            fp_orig = fingerprint_local_media(orig_jpg, "image/jpeg")
            fp_air = fingerprint_local_media(airdrop_jpg, "image/jpeg")
            fp_other = fingerprint_local_media(other_jpg, "image/jpeg")
            self.assertIsNotNone(fp_orig)
            self.assertIsNotNone(fp_air)
            self.assertIsNotNone(fp_other)
            assert fp_orig is not None and fp_air is not None and fp_other is not None

            self.assertEqual((fp_orig["width"], fp_orig["height"]), (400, 300))
            self.assertEqual((fp_air["width"], fp_air["height"]), (160, 120))
            self.assertLessEqual(hamming_distance(fp_orig["dhash_hex"], fp_air["dhash_hex"]), 4)
            self.assertLessEqual(color_sig_mae(fp_orig["color_sig"], fp_air["color_sig"]), 10.0)

            dist_same = score_visual_pair(fp_air, {**fp_orig, "media_kind": 0})
            self.assertIsNotNone(dist_same)
            self.assertIsNone(score_visual_pair(fp_other, {**fp_orig, "media_kind": 0}))

            # Variance guard: flat solid-color images with hamming > 2 or mae > 6.0 are rejected.
            flat_a = bytes([100, 100, 100] * 64)
            flat_b = bytes([108, 108, 108] * 64)
            self.assertLess(color_sig_std(flat_a), 8.0)
            self.assertIsNone(
                score_visual_pair(
                    {"width": 100, "height": 100, "dhash_hex": "0000000000000000", "color_sig": flat_a},
                    {"media_kind": 0, "width": 100, "height": 100, "dhash_hex": "0000000000000000", "color_sig": flat_b},
                )
            )
            self.assertIsNone(
                score_visual_pair(
                    {"width": 100, "height": 100, "dhash_hex": "0000000000000000", "color_sig": flat_a},
                    {"media_kind": 0, "width": 100, "height": 100, "dhash_hex": "000000000000000f", "color_sig": flat_a},
                )
            )

            # Aspect ratio guard.
            self.assertTrue(aspect_ratio_ok(400, 300, 160, 120))
            self.assertTrue(aspect_ratio_ok(0, 0, 160, 120))
            self.assertFalse(aspect_ratio_ok(400, 300, 300, 400))
            self.assertIsNone(
                score_visual_pair(
                    {**fp_air, "width": 300, "height": 400},
                    {**fp_orig, "media_kind": 0},
                )
            )

            # Video duration guard.
            self.assertTrue(duration_ok(10.0, 11.5, 1))
            self.assertFalse(duration_ok(10.0, 15.0, 1))
            self.assertTrue(duration_ok(10.0, 15.0, 0))
            self.assertIsNone(
                score_visual_pair(
                    {**fp_air, "media_kind": 1, "duration_s": 5.0},
                    {**fp_orig, "media_kind": 1, "duration_s": 12.0},
                )
            )


class PhotosIndexVisualSubcommandsTests(unittest.TestCase):
    def test_people_thumbs_and_preview_thumb_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib_dir = root / "Sub.photoslibrary"
            img_a = _pattern_jpeg(root / "a.jpg", 640, 480, variant=0)
            img_b = _pattern_jpeg(root / "b.jpg", 640, 480, variant=1)

            _create_photos_lib(
                lib_dir,
                assets=[
                    {"pk": 1, "uuid": "AAA-111", "kind": 0, "orig_size": len(img_a), "directory": "2026", "filename": "a.jpg"},
                    {"pk": 2, "uuid": "BBB-222", "kind": 0, "orig_size": len(img_b), "directory": "2026", "filename": "b.jpg"},
                    {"pk": 3, "uuid": "VID-333", "kind": 1, "orig_size": 5000, "directory": "2026", "filename": "v.mp4"},
                    {"pk": 4, "uuid": "TRASH-444", "kind": 0, "trashed": 1, "directory": "2026", "filename": "t.jpg"},
                ],
                originals={"2026/b.jpg": img_b, "2026/v.mp4": b"FAKE-MP4-BYTES"},
                derivatives={"A/AAA-111_1_105_c.jpeg": img_a},
                people=[(10, "P-OLD", 11), (11, "P-MERGED", None)],
                faces=[(1, 10), (4, 11)],
            )

            script = str(_photos_index_script_path())
            res_ppl = subprocess.run(["/bin/sh", script, "people", str(lib_dir)], capture_output=True, text=True, check=True)
            self.assertEqual(res_ppl.stdout.strip(), "ASSET_PERSON\tAAA-111\tP-MERGED")

            # Missing ZDETECTEDFACE table falls back gracefully (exit 0, empty).
            no_face_lib = root / "NoFace.photoslibrary"
            _create_photos_lib(no_face_lib, assets=[{"pk": 1, "uuid": "X-1"}], include_face_tables=False)
            res_nf = subprocess.run(["/bin/sh", script, "people", str(no_face_lib)], capture_output=True, text=True, check=True)
            self.assertEqual(res_nf.stdout.strip(), "")

            # thumbs: AAA-111 uses derivative, BBB-222 falls back to original, VID-333 has no derivative -> MISS, traversal -> MISS.
            thumbs_in = (
                "AAA-111\t2026/a.jpg\t0\n"
                "BBB-222\t2026/b.jpg\t0\n"
                "VID-333\t2026/v.mp4\t1\n"
                "../EVIL\t2026/b.jpg\t0\n"
                "BAD-REL\t../../etc/passwd\t0\n"
            )
            res_thumbs = subprocess.run(
                ["/bin/sh", script, "thumbs", str(lib_dir)],
                input=thumbs_in,
                capture_output=True,
                text=True,
                check=True,
            )
            out_map = {}
            for ln in res_thumbs.stdout.splitlines():
                parts = ln.split("\t")
                out_map[parts[1]] = parts
            self.assertEqual(out_map["AAA-111"][0], "THUMB")
            w, h, _ = parse_bmp_rgb(base64.b64decode(out_map["AAA-111"][2]))
            self.assertEqual((w, h), (16, 16))
            self.assertEqual(out_map["BBB-222"][0], "THUMB")
            self.assertEqual(out_map["VID-333"][0], "MISS")
            self.assertEqual(out_map["../EVIL"][0], "MISS")
            self.assertEqual(out_map["BAD-REL"][0], "MISS")

            # preview-thumb: 480px JPEG in stdout, traversal rejected.
            res_prev = subprocess.run(
                ["/bin/sh", script, "preview-thumb", str(lib_dir), "AAA-111", "2026/a.jpg"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertTrue(res_prev.stdout.startswith("PREVIEW\t"))
            jpeg_bytes = base64.b64decode(res_prev.stdout.split("\t", 1)[1].strip())
            self.assertTrue(jpeg_bytes.startswith(b"\xff\xd8"))

            res_bad = subprocess.run(
                ["/bin/sh", script, "preview-thumb", str(lib_dir), "AAA-111", "../../secret.jpg"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_bad.returncode, 0)

            # open-asset: invalid UUIDs rejected with exit code 2 before osascript.
            for bad_uuid in ("short", "../EVIL", "12345678;id", "ZZZZZZZZ"):
                res_open_bad = subprocess.run(
                    ["/bin/sh", script, "open-asset", str(lib_dir), bad_uuid],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_open_bad.returncode, 2)
                self.assertIn("invalid_uuid", res_open_bad.stderr)


class VisualScanAndGalleryIntegrationTests(unittest.TestCase):
    def _wait_visual_done(self, mgr: PhotosLibrarySyncManager, timeout_s: float = 10.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            st = mgr.status()
            if not st["visual_job"]["running"]:
                return st
            time.sleep(0.02)
        self.fail("visual_job did not finish in time")

    def test_legacy_enrich_migration_adds_visual_columns_and_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            dbp = vdir / "enrich.sqlite"
            # Build a pre-Slice-3 enrich.sqlite (without dhash_hex/color_sig/visual_checked_at or new tables).
            c = sqlite3.connect(str(dbp))
            c.executescript(ENRICH_SCHEMA_SQL)
            c.executescript(FACE_SCHEMA_SQL)
            c.executescript(
                """
                CREATE TABLE photos_library_assets (
                    library_id TEXT NOT NULL,
                    asset_uuid TEXT NOT NULL,
                    media_kind INTEGER NOT NULL DEFAULT 0,
                    orig_size INTEGER NOT NULL DEFAULT 0,
                    width INTEGER NOT NULL DEFAULT 0,
                    height INTEGER NOT NULL DEFAULT 0,
                    duration_s REAL NOT NULL DEFAULT 0,
                    created_ts REAL,
                    mod_ts REAL,
                    rel_orig_path TEXT NOT NULL DEFAULT '',
                    sha256 TEXT,
                    is_trashed INTEGER NOT NULL DEFAULT 0,
                    is_hidden INTEGER NOT NULL DEFAULT 0,
                    synced_at INTEGER NOT NULL,
                    PRIMARY KEY (library_id, asset_uuid)
                );
                CREATE TABLE photos_asset_matches (
                    sha256 TEXT NOT NULL,
                    library_id TEXT NOT NULL,
                    asset_uuid TEXT NOT NULL,
                    match_kind TEXT NOT NULL CHECK(match_kind IN ('exact', 'visual')),
                    distance REAL NOT NULL DEFAULT 0.0,
                    checked_at INTEGER NOT NULL,
                    PRIMARY KEY (sha256, library_id, asset_uuid)
                );
                CREATE TABLE photos_media_triage (
                    sha256 TEXT PRIMARY KEY,
                    state TEXT NOT NULL CHECK(state IN ('queued', 'ignored')),
                    updated_at INTEGER NOT NULL
                );
                """
            )
            c.commit()
            c.close()

            self.assertTrue(ensure_enrich_migrated(vdir))
            self.assertFalse(ensure_enrich_migrated(vdir))

            conn = connect_enrich(vdir, readonly=True)
            try:
                cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(photos_library_assets)").fetchall()}
                self.assertTrue({"dhash_hex", "color_sig", "visual_checked_at"}.issubset(cols))
                tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                self.assertTrue({"photos_library_asset_people", "media_visual_fingerprints"}.issubset(tables))
            finally:
                conn.close()

    def test_person_intersection_fast_path_in_and_out_plus_exact_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            # Create original image (in Photos) and AirDrop/WhatsApp-recompressed copy (in Vault OUT & IN).
            orig_bytes = _pattern_jpeg(root / "orig.jpg", 400, 300, variant=0, quality=95)
            wa_in_path = root / "wa_in.jpg"
            subprocess.run(
                ["/usr/bin/sips", "-z", "180", "240", "-s", "format", "jpeg", "-s", "formatOptions", "60", str(root / "orig.jpg"), "--out", str(wa_in_path)],
                check=True,
                capture_output=True,
            )
            wa_in_bytes = wa_in_path.read_bytes()

            wa_out_path = root / "wa_out.jpg"
            subprocess.run(
                ["/usr/bin/sips", "-z", "150", "200", "-s", "format", "jpeg", "-s", "formatOptions", "58", str(root / "orig.jpg"), "--out", str(wa_out_path)],
                check=True,
                capture_output=True,
            )
            wa_out_bytes = wa_out_path.read_bytes()
            other_bytes = _pattern_jpeg(root / "other.jpg", 400, 300, variant=1, quality=90)

            sha_in, rel_in, sz_in = _write_vault_blob(vdir, wa_in_bytes, ".jpg")
            sha_out, rel_out, sz_out = _write_vault_blob(vdir, wa_out_bytes, ".jpg")
            sha_exact, rel_exact, sz_exact = _write_vault_blob(vdir, orig_bytes, ".jpg")
            sha_unsaved, rel_unsaved, sz_unsaved = _write_vault_blob(vdir, other_bytes, ".jpg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Alice', 'dm')")
                specs = [
                    (sha_in, rel_in, sz_in, 0, 100.0),
                    (sha_out, rel_out, sz_out, 1, 200.0),
                    (sha_exact, rel_exact, sz_exact, 0, 300.0),
                    (sha_unsaved, rel_unsaved, sz_unsaved, 0, 400.0),
                ]
                for idx, (sha, rel, sz, from_me, ts) in enumerate(specs, start=1):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
                        (sha, sz, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', ?, ?, ?, 1, ?, 'image/jpeg', ?)",
                        (f"MSG-{idx}", ts, from_me, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            # Attach person P-ALICE to sha_in and sha_out (so Pass 1 covers them).
            econn = connect_enrich(vdir)
            try:
                emb = encode_embedding_f16([1.0] + [0.0] * 511)
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P-ALICE', ?, 'Alice', 'Alice', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                for sha in (sha_in, sha_out):
                    econn.execute(
                        "INSERT INTO media_face_scans (sha256, engine, face_count, created_at) VALUES (?, ?, 1, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE),
                    )
                    econn.execute(
                        "INSERT INTO media_faces (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, NULL, 0.1, 0.1, 0.2, 0.2, 0.9, ?, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE, emb),
                    )
                    econn.execute(
                        "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, 0, 'P-ALICE', 0.9, 0.2, '2027-01-01T00:00:00Z')",
                        (sha, DEFAULT_FACE_ENGINE),
                    )
                econn.commit()
            finally:
                econn.close()

            lib_dir = root / "Mac.photoslibrary"
            _create_photos_lib(
                lib_dir,
                assets=[
                    {"pk": 1, "uuid": "PA-ORIG", "kind": 0, "orig_size": len(orig_bytes), "width": 400, "height": 300, "directory": "2026", "filename": "orig.jpg"},
                    {"pk": 2, "uuid": "PA-UNRELATED", "kind": 0, "orig_size": 12345, "width": 400, "height": 300, "directory": "2026", "filename": "unrelated.jpg"},
                ],
                originals={"2026/orig.jpg": orig_bytes, "2026/unrelated.jpg": other_bytes},
                people=[(1, "P-ALICE", None), (2, "P-OTHER", None)],
                faces=[(1, 1), (2, 2)],
            )
            lib_id = photos_library_id("local", "", str(lib_dir))
            lib_cfg = {"id": lib_id, "label": "Mac", "mode": "local", "ssh_host": "", "library_path": str(lib_dir)}
            settings = AppSettings(root / "settings.json")
            settings.update(photos_libraries=[lib_cfg])

            sync_res = sync_library(vdir, lib_cfg, all_library_ids=[lib_id])
            self.assertTrue(sync_res["ok"])
            self.assertEqual(sync_res["matched"], 1)  # sha_exact exact match

            # Wrap script runner to observe exact stdin passed to `thumbs` during Pass 1!
            thumbs_inputs: list[str] = []
            from wa_vault.photos_sync import _default_index_runner

            def _spy_runner(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
                if "thumbs" in cmd:
                    thumbs_inputs.append(str(kwargs.get("stdin_text") or ""))
                return _default_index_runner(cmd, **kwargs)  # type: ignore[arg-type]

            mgr = PhotosLibrarySyncManager(vdir, settings=settings, runner=_spy_runner)
            code, start_res = mgr.start_visual_scan(library_id=lib_id, scope="people")
            self.assertEqual(code, 202)
            self.assertTrue(start_res["started"])

            st = self._wait_visual_done(mgr)
            self.assertEqual(st["visual_job"]["pass_name"], "done")
            self.assertEqual(st["visual_job"]["error_code"], None)

            # Pass 1 MUST have fetched thumbs ONLY for PA-ORIG (sharing P-ALICE), NOT PA-UNRELATED!
            joined_thumbs = "".join(thumbs_inputs)
            self.assertIn("PA-ORIG\t", joined_thumbs)
            self.assertNotIn("PA-UNRELATED\t", joined_thumbs)

            # Verify both IN (sha_in) and OUT (sha_out) matched visually, while sha_exact stayed 'exact' with empty visual_matches!
            gal_in_likely = query_media_gallery(vdir, libraries=[lib_cfg], bucket="in", status="likely")
            self.assertEqual([it["sha256"] for it in gal_in_likely["items"]], [sha_in])
            self.assertEqual(gal_in_likely["items"][0]["visual_matches"][0]["asset_uuid"], "PA-ORIG")
            self.assertEqual((gal_in_likely["items"][0]["width"], gal_in_likely["items"][0]["height"]), (240, 180))
            self.assertEqual(gal_in_likely["counts"]["likely"], 1)
            self.assertEqual(gal_in_likely["counts"]["unsaved"], 1)
            self.assertEqual(gal_in_likely["counts"]["saved"], 1)

            gal_out_likely = query_media_gallery(vdir, libraries=[lib_cfg], bucket="out", status="likely")
            self.assertEqual([it["sha256"] for it in gal_out_likely["items"]], [sha_out])
            self.assertEqual(gal_out_likely["counts"]["likely"], 1)

            gal_saved = query_media_gallery(vdir, libraries=[lib_cfg], bucket="in", status="saved")
            self.assertEqual([it["sha256"] for it in gal_saved["items"]], [sha_exact])
            self.assertEqual(gal_saved["items"][0]["visual_matches"], [])

            # Even if a stale visual row exists for sha_exact in enrich.sqlite, exact MUST still win!
            econn = connect_enrich(vdir)
            try:
                econn.execute(
                    "INSERT OR IGNORE INTO photos_asset_matches (sha256, library_id, asset_uuid, match_kind, distance, checked_at) VALUES (?, ?, 'PA-UNRELATED', 'visual', 0.05, 100)",
                    (sha_exact, lib_id),
                )
                econn.commit()
            finally:
                econn.close()
            gal_saved2 = query_media_gallery(vdir, libraries=[lib_cfg], bucket="in", status="saved")
            self.assertEqual([it["sha256"] for it in gal_saved2["items"]], [sha_exact])
            self.assertEqual(gal_saved2["items"][0]["visual_matches"], [])

    def test_incremental_batches_and_offline_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            img1 = _pattern_jpeg(root / "img1.jpg", 320, 240, variant=0, quality=92)
            img1_copy_path = root / "img1_copy.jpg"
            subprocess.run(
                ["/usr/bin/sips", "-z", "120", "160", "-s", "format", "jpeg", "-s", "formatOptions", "60", str(root / "img1.jpg"), "--out", str(img1_copy_path)],
                check=True,
                capture_output=True,
            )
            img1_copy = img1_copy_path.read_bytes()
            sha1, rel1, sz1 = _write_vault_blob(vdir, img1_copy, ".jpg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Peer', 'dm')")
                vconn.execute("INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)", (sha1, sz1, rel1))
                vconn.execute("INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M1', 100.0, 0, 1, ?, 'image/jpeg', ?)", (sha1, rel1))
                vconn.commit()
            finally:
                vconn.close()

            lib_path = "/remote/Pictures/Main.photoslibrary"
            lib_id = photos_library_id("ssh", "mini.local", lib_path)
            lib_cfg = {"id": lib_id, "label": "Mini", "mode": "ssh", "ssh_host": "mini.local", "library_path": lib_path}
            settings = AppSettings(root / "settings.json")
            settings.update(photos_libraries=[lib_cfg])

            # Pre-seed 4 assets in enrich.sqlite (no dhash_hex yet).
            econn = connect_enrich(vdir)
            try:
                for auuid in ("A1", "A2", "A3", "A4"):
                    econn.execute(
                        "INSERT INTO photos_library_assets (library_id, asset_uuid, media_kind, orig_size, width, height, duration_s, rel_orig_path, is_trashed, is_hidden, synced_at) VALUES (?, ?, 0, 1000, 320, 240, 0, ?, 0, 0, 100)",
                        (lib_id, auuid, f"2026/{auuid}.jpg"),
                    )
                econn.commit()
            finally:
                econn.close()

            # Build real 16x16 BMP for img1 (matches sha1) and variant=1 (different).
            fp1 = fingerprint_local_media(root / "img1.jpg", "image/jpeg")
            assert fp1 is not None
            bmp_match_path = root / "m.bmp"
            subprocess.run(["/usr/bin/sips", "-z", "16", "16", "-s", "format", "bmp", str(root / "img1.jpg"), "--out", str(bmp_match_path)], check=True, capture_output=True)
            b64_match = base64.b64encode(bmp_match_path.read_bytes()).decode("ascii")

            other_jpg = root / "other.jpg"
            _pattern_jpeg(other_jpg, 320, 240, variant=1, quality=90)
            bmp_other_path = root / "o.bmp"
            subprocess.run(["/usr/bin/sips", "-z", "16", "16", "-s", "format", "bmp", str(other_jpg), "--out", str(bmp_other_path)], check=True, capture_output=True)
            b64_other = base64.b64encode(bmp_other_path.read_bytes()).decode("ascii")

            fetched_batches: list[list[str]] = []
            fail_second_batch = True

            def _mock_ssh_runner(cmd: list[str], *, stdin_text: str | None = None, **kwargs: object) -> tuple[int, str, str]:
                remote = cmd[-1]
                if " people " in remote:
                    return 0, "", ""
                if " thumbs " in remote:
                    uuids = [ln.split("\t")[0] for ln in (stdin_text or "").splitlines() if ln.strip()]
                    fetched_batches.append(uuids)
                    if fail_second_batch and len(fetched_batches) >= 2:
                        return 255, "", "ssh: connect to host mini.local port 22: Operation timed out"
                    lines = []
                    for u in uuids:
                        b64 = b64_match if u == "A1" else b64_other
                        lines.append(f"THUMB\t{u}\t{b64}\n")
                    return 0, "".join(lines), ""
                return 1, "", "unexpected"

            mgr = PhotosLibrarySyncManager(vdir, settings=settings, runner=_mock_ssh_runner)
            mgr.THUMB_BATCH_SIZE = 2

            # Run 1: batch 1 (A1, A2) commits, batch 2 (A3, A4) hits host_unreachable!
            code, _ = mgr.start_visual_scan(library_id=lib_id, scope="full")
            self.assertEqual(code, 202)
            st1 = self._wait_visual_done(mgr)
            self.assertEqual(st1["visual_job"]["error_code"], "host_unreachable")
            self.assertEqual(len(fetched_batches), 2)
            self.assertEqual(fetched_batches[0], ["A1", "A2"])

            # Batch 1 fingerprints & visual match for A1 MUST be preserved!
            gal1 = query_media_gallery(vdir, libraries=[lib_cfg], bucket="in", status="likely")
            self.assertEqual([it["sha256"] for it in gal1["items"]], [sha1])
            self.assertEqual(gal1["items"][0]["visual_matches"][0]["asset_uuid"], "A1")

            # Run 2 (host back online): resumes ONLY with A3, A4 (never re-fetches A1, A2)!
            # Also verify start_visual_scan pre-seeds matched=1 and finishes with cumulative totals.
            fetched_batches.clear()
            fail_second_batch = False
            code, start2 = mgr.start_visual_scan(library_id=lib_id, scope="full")
            self.assertEqual(code, 202)
            self.assertEqual(start2["visual_job"]["matched"], 1)
            st2 = self._wait_visual_done(mgr)
            self.assertEqual(st2["visual_job"]["pass_name"], "done")
            self.assertIsNone(st2["visual_job"]["error_code"])
            self.assertEqual(fetched_batches, [["A3", "A4"]])
            self.assertEqual(st2["visual_job"]["assets_total"], 4)
            self.assertEqual(st2["visual_job"]["assets_done"], 4)
            self.assertEqual(st2["visual_job"]["vault_total"], 1)
            self.assertEqual(st2["visual_job"]["vault_done"], 1)
            self.assertEqual(st2["visual_job"]["matched"], 1)
            self.assertEqual(st2["libraries"][0]["visual_indexed_count"], 4)
            self.assertEqual(st2["libraries"][0]["visual_matched_count"], 1)

    def test_visual_summary_http_miss_skip_and_mod_ts_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            # Empty libraries / no matching rows -> zero summary.
            self.assertEqual(
                get_visual_index_summary(vdir, []),
                {"assets_total": 0, "assets_checked": 0, "assets_hashed": 0, "visual_matched": 0, "vault_hashed": 0},
            )
            self.assertEqual(
                get_visual_index_summary(root / "missing-vault", [{"id": "lib-1"}]),
                {"assets_total": 0, "assets_checked": 0, "assets_hashed": 0, "visual_matched": 0, "vault_hashed": 0},
            )

            img1 = _pattern_jpeg(root / "img1.jpg", 320, 240, variant=0, quality=92)
            img1_copy_path = root / "img1_copy.jpg"
            subprocess.run(
                ["/usr/bin/sips", "-z", "120", "160", "-s", "format", "jpeg", "-s", "formatOptions", "60", str(root / "img1.jpg"), "--out", str(img1_copy_path)],
                check=True,
                capture_output=True,
            )
            img1_copy = img1_copy_path.read_bytes()
            sha1, rel1, sz1 = _write_vault_blob(vdir, img1_copy, ".jpg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Peer', 'dm')")
                vconn.execute("INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)", (sha1, sz1, rel1))
                vconn.execute("INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M1', 100.0, 0, 1, ?, 'image/jpeg', ?)", (sha1, rel1))
                vconn.commit()
            finally:
                vconn.close()

            lib_path = "/remote/Pictures/Resume.photoslibrary"
            lib_id = photos_library_id("ssh", "mini.local", lib_path)
            lib_cfg = {"id": lib_id, "label": "Mini", "mode": "ssh", "ssh_host": "mini.local", "library_path": lib_path}
            settings = AppSettings(root / "settings.json")
            settings.update(photos_libraries=[lib_cfg])

            bmp_match_path = root / "m.bmp"
            subprocess.run(["/usr/bin/sips", "-z", "16", "16", "-s", "format", "bmp", str(root / "img1.jpg"), "--out", str(bmp_match_path)], check=True, capture_output=True)
            b64_match = base64.b64encode(bmp_match_path.read_bytes()).decode("ascii")

            other_jpg = root / "other.jpg"
            _pattern_jpeg(other_jpg, 320, 240, variant=1, quality=90)
            bmp_other_path = root / "o.bmp"
            subprocess.run(["/usr/bin/sips", "-z", "16", "16", "-s", "format", "bmp", str(other_jpg), "--out", str(bmp_other_path)], check=True, capture_output=True)
            b64_other = base64.b64encode(bmp_other_path.read_bytes()).decode("ascii")

            # Seed assets via sync_library: A1 (thumb->match), A2 (MISS), A3 (thumb->other), A4 (trashed, ignored in counts).
            asset_mod_ts = {"A1": 700000100.0, "A2": 700000100.0, "A3": 700000100.0}
            fetched_batches: list[list[str]] = []
            fail_batch_idx: int | None = 2

            def _runner(cmd: list[str], *, stdin_text: str | None = None, **kwargs: object) -> tuple[int, str, str]:
                remote = cmd[-1]
                if " stat " in remote:
                    return 0, "STAT\t1000\t1\t0\t0\n", ""
                if " list " in remote:
                    lines = [
                        f"ASSET\tA1\t0\t1000\t320\t240\t0.0\t700000000.0\t{asset_mod_ts['A1']}\t0\t0\t2026/A1.jpg\n",
                        f"ASSET\tA2\t0\t1001\t320\t240\t0.0\t700000000.0\t{asset_mod_ts['A2']}\t0\t0\t2026/A2.jpg\n",
                        f"ASSET\tA3\t0\t1002\t320\t240\t0.0\t700000000.0\t{asset_mod_ts['A3']}\t0\t0\t2026/A3.jpg\n",
                        "ASSET\tA4\t0\t1003\t320\t240\t0.0\t700000000.0\t700000100.0\t1\t0\t2026/A4.jpg\n",
                    ]
                    return 0, "".join(lines), ""
                if " people " in remote:
                    return 0, "ASSET_PERSON\tA1\tP1\nASSET_PERSON\tA2\tP1\n", ""
                if " thumbs " in remote:
                    uuids = [ln.split("\t")[0] for ln in (stdin_text or "").splitlines() if ln.strip()]
                    fetched_batches.append(uuids)
                    if fail_batch_idx is not None and len(fetched_batches) >= fail_batch_idx:
                        return 255, "", "ssh: connect to host mini.local port 22: Operation timed out"
                    out = []
                    for u in uuids:
                        if u == "A2":
                            out.append(f"MISS\t{u}\n")
                        elif u == "A1":
                            out.append(f"THUMB\t{u}\t{b64_match}\n")
                        else:
                            out.append(f"THUMB\t{u}\t{b64_other}\n")
                    return 0, "".join(out), ""
                return 1, "", "unexpected"

            res_sync1 = sync_library(vdir, lib_cfg, all_library_ids=[lib_id], runner=_runner)
            self.assertTrue(res_sync1["ok"])

            mgr = PhotosLibrarySyncManager(vdir, settings=settings, runner=_runner)
            mgr.THUMB_BATCH_SIZE = 2

            # Run 1: Batch 1 processes A1 (THUMB match) and A2 (MISS), Batch 2 fails on A3.
            code, _ = mgr.start_visual_scan(library_id=lib_id, scope="full")
            self.assertEqual(code, 202)
            st1 = self._wait_visual_done(mgr)
            self.assertEqual(st1["visual_job"]["error_code"], "host_unreachable")
            self.assertEqual(fetched_batches, [["A1", "A2"], ["A3"]])
            self.assertEqual(st1["visual_job"]["assets_total"], 3)
            self.assertEqual(st1["visual_job"]["assets_done"], 2)
            self.assertEqual(st1["visual_job"]["matched"], 1)

            sum1 = get_visual_index_summary(vdir, [lib_cfg])
            self.assertEqual(
                sum1,
                {"assets_total": 3, "assets_checked": 2, "assets_hashed": 1, "visual_matched": 1, "vault_hashed": 1},
            )

            # sync_library with unchanged mod_ts MUST preserve dhash_hex, color_sig, and visual_checked_at (including MISS A2!).
            res_sync2 = sync_library(vdir, lib_cfg, all_library_ids=[lib_id], force=True, runner=_runner)
            self.assertTrue(res_sync2["ok"])
            econn = connect_enrich(vdir, readonly=True)
            try:
                rows_keep = {
                    str(r["asset_uuid"]): r
                    for r in econn.execute(
                        "SELECT asset_uuid, dhash_hex, color_sig, visual_checked_at FROM photos_library_assets WHERE library_id = ?",
                        (lib_id,),
                    ).fetchall()
                }
            finally:
                econn.close()
            self.assertIsNotNone(rows_keep["A1"]["dhash_hex"])
            self.assertIsNotNone(rows_keep["A1"]["color_sig"])
            self.assertIsNotNone(rows_keep["A1"]["visual_checked_at"])
            self.assertIsNone(rows_keep["A2"]["dhash_hex"])
            self.assertIsNotNone(rows_keep["A2"]["visual_checked_at"])

            # Run 2: Resume skips BOTH A1 (hashed) AND A2 (already-checked MISS), fetching ONLY A3!
            fetched_batches.clear()
            fail_batch_idx = None
            code, start2 = mgr.start_visual_scan(library_id=lib_id, scope="full")
            self.assertEqual(code, 202)
            self.assertEqual(start2["visual_job"]["matched"], 1)
            st2 = self._wait_visual_done(mgr)
            self.assertEqual(st2["visual_job"]["pass_name"], "done")
            self.assertEqual(fetched_batches, [["A3"]])
            self.assertEqual(st2["visual_job"]["assets_total"], 3)
            self.assertEqual(st2["visual_job"]["assets_done"], 3)
            self.assertEqual(st2["visual_job"]["vault_total"], 1)
            self.assertEqual(st2["visual_job"]["vault_done"], 1)
            self.assertEqual(st2["visual_job"]["matched"], 1)

            # Verify HTTP /api/photos-sync/status exposes visual_summary alongside queued_summary.
            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                code, http_st = _http_json(f"{base}/api/photos-sync/status")
                self.assertEqual(code, 200)
                self.assertEqual(
                    http_st["visual_summary"],
                    {"assets_total": 3, "assets_checked": 3, "assets_hashed": 2, "visual_matched": 1, "vault_hashed": 1},
                )
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

            # sync_library with changed mod_ts on A1 & A2 MUST clear dhash_hex, color_sig, visual_checked_at ONLY for edited assets!
            asset_mod_ts["A1"] = 700000200.0
            asset_mod_ts["A2"] = 700000200.0
            res_sync3 = sync_library(vdir, lib_cfg, all_library_ids=[lib_id], force=True, runner=_runner)
            self.assertTrue(res_sync3["ok"])
            econn = connect_enrich(vdir, readonly=True)
            try:
                rows_edit = {
                    str(r["asset_uuid"]): r
                    for r in econn.execute(
                        "SELECT asset_uuid, dhash_hex, color_sig, visual_checked_at FROM photos_library_assets WHERE library_id = ?",
                        (lib_id,),
                    ).fetchall()
                }
            finally:
                econn.close()
            self.assertIsNone(rows_edit["A1"]["dhash_hex"])
            self.assertIsNone(rows_edit["A1"]["color_sig"])
            self.assertIsNone(rows_edit["A1"]["visual_checked_at"])
            self.assertIsNone(rows_edit["A2"]["visual_checked_at"])
            # Untouched A3 keeps its fingerprint & visual_checked_at!
            self.assertIsNotNone(rows_edit["A3"]["dhash_hex"])
            self.assertIsNotNone(rows_edit["A3"]["color_sig"])
            self.assertIsNotNone(rows_edit["A3"]["visual_checked_at"])

            # Pass 1 (people) skips already-checked MISS assets and reports cumulative totals!
            econn = connect_enrich(vdir)
            try:
                emb = encode_embedding_f16([1.0] + [0.0] * 511)
                econn.execute(
                    "INSERT INTO photos_people (person_uuid, engine, display_name, full_name, sample_count, centroid_f16, synced_at) VALUES ('P1', ?, 'P1', 'P1', 1, ?, '2027-01-01T00:00:00Z')",
                    (DEFAULT_FACE_ENGINE, emb),
                )
                econn.execute(
                    "INSERT INTO media_face_scans (sha256, engine, face_count, created_at) VALUES (?, ?, 1, '2027-01-01T00:00:00Z')",
                    (sha1, DEFAULT_FACE_ENGINE),
                )
                econn.execute(
                    "INSERT INTO media_faces (sha256, engine, face_idx, frame_idx, x, y, w, h, det_score, embedding_f16, created_at) VALUES (?, ?, 0, NULL, 0.1, 0.1, 0.2, 0.2, 0.9, ?, '2027-01-01T00:00:00Z')",
                    (sha1, DEFAULT_FACE_ENGINE, emb),
                )
                econn.execute(
                    "INSERT INTO media_face_matches (sha256, engine, face_idx, person_uuid, score, margin, matched_at) VALUES (?, ?, 0, 'P1', 0.9, 0.2, '2027-01-01T00:00:00Z')",
                    (sha1, DEFAULT_FACE_ENGINE),
                )
                # Mark A2 (already in P1) as checked MISS, keep A1 (in P1) unchecked.
                econn.execute(
                    "UPDATE photos_library_assets SET visual_checked_at = 12345 WHERE library_id = ? AND asset_uuid = 'A2'",
                    (lib_id,),
                )
                econn.commit()
            finally:
                econn.close()

            fetched_batches.clear()
            code, _ = mgr.start_visual_scan(library_id=lib_id, scope="people")
            self.assertEqual(code, 202)
            st3 = self._wait_visual_done(mgr)
            self.assertEqual(st3["visual_job"]["pass_name"], "done")
            self.assertEqual(fetched_batches, [["A1"]])
            self.assertEqual(st3["visual_job"]["assets_total"], 2)
            self.assertEqual(st3["visual_job"]["assets_done"], 2)
            self.assertEqual(st3["visual_job"]["matched"], 1)

            # Test mid-_fingerprint_vault_blobs cancellation when library already has hashed assets (A3):
            # add 2 vault blobs (both variant=1 matching A3), cancel during fingerprinting of blob #1 ->
            # committed blob #1 refreshes matches immediately while blob #2 stays unfingerprinted!
            other_bytes = other_jpg.read_bytes()
            sha_new, rel_new, sz_new = _write_vault_blob(vdir, other_bytes, ".jpg")
            img_third = _pattern_jpeg(root / "third.jpg", 320, 240, variant=1, quality=75)
            sha_third, rel_third, sz_third = _write_vault_blob(vdir, img_third, ".jpg")
            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)", (sha_new, sz_new, rel_new))
                vconn.execute("INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M2', 200.0, 0, 1, ?, 'image/jpeg', ?)", (sha_new, rel_new))
                vconn.execute("INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)", (sha_third, sz_third, rel_third))
                vconn.execute("INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', 'M3', 300.0, 0, 1, ?, 'image/jpeg', ?)", (sha_third, rel_third))
                vconn.commit()
            finally:
                vconn.close()

            from wa_vault import photos_sync as ps_mod
            orig_fp = ps_mod.fingerprint_local_media
            fp_shas: list[str] = []

            def _cancelling_fp(path: Path, mime: str, duration_s: float = 0.0):
                fp_shas.append(path.stem)
                res = orig_fp(path, mime, duration_s=duration_s)
                if len(fp_shas) >= 1:
                    mgr.cancel_visual_scan()
                return res

            with mock.patch("wa_vault.photos_sync.fingerprint_local_media", side_effect=_cancelling_fp):
                code, _ = mgr.start_visual_scan(library_id=lib_id, scope="full")
                self.assertEqual(code, 202)
                st_cancel = self._wait_visual_done(mgr)
            self.assertEqual(st_cancel["visual_job"]["pass_name"], "cancelled")
            self.assertEqual(len(fp_shas), 1)
            committed_sha = fp_shas[0]
            econn = connect_enrich(vdir, readonly=True)
            try:
                matched_shas = {
                    str(r["sha256"])
                    for r in econn.execute(
                        "SELECT sha256 FROM photos_asset_matches WHERE library_id = ? AND match_kind = 'visual'",
                        (lib_id,),
                    ).fetchall()
                }
            finally:
                econn.close()
            self.assertIn(committed_sha, matched_shas)
            self.assertEqual(st_cancel["visual_job"]["matched"], len(matched_shas))

    def test_http_routes_counts_skip_likely_and_asset_thumb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            img_likely = _pattern_jpeg(root / "l.jpg", 320, 240, variant=0)
            img_unsaved = _pattern_jpeg(root / "u.jpg", 320, 240, variant=1)
            sha_likely, rel_likely, sz_likely = _write_vault_blob(vdir, img_likely, ".jpg")
            sha_unsaved, rel_unsaved, sz_unsaved = _write_vault_blob(vdir, img_unsaved, ".jpg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Test', 'dm')")
                for idx, (sha, rel, sz) in enumerate(((sha_likely, rel_likely, sz_likely), (sha_unsaved, rel_unsaved, sz_unsaved)), start=1):
                    vconn.execute("INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)", (sha, sz, rel))
                    vconn.execute("INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', ?, ?, 0, 1, ?, 'image/jpeg', ?)", (f"M{idx}", 100.0 + idx, sha, rel))
                vconn.commit()
            finally:
                vconn.close()

            lib_dir = root / "HttpVisual.photoslibrary"
            _create_photos_lib(
                lib_dir,
                assets=[{"pk": 1, "uuid": "VIS-ASSET-1", "kind": 0, "orig_size": 9999, "width": 320, "height": 240, "directory": "2026", "filename": "vis.jpg"}],
                originals={"2026/vis.jpg": img_likely},
            )
            lib_id = photos_library_id("local", "", str(lib_dir))
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Mac"}]
            )

            econn = connect_enrich(vdir)
            try:
                econn.execute(
                    "INSERT INTO photos_library_assets (library_id, asset_uuid, media_kind, orig_size, width, height, duration_s, created_ts, rel_orig_path, dhash_hex, is_trashed, is_hidden, synced_at) VALUES (?, 'VIS-ASSET-1', 0, 9999, 320, 240, 0, 700000000.0, '2026/vis.jpg', '0123456789abcdef', 0, 0, 100)",
                    (lib_id,),
                )
                econn.execute(
                    "INSERT INTO photos_asset_matches (sha256, library_id, asset_uuid, match_kind, distance, checked_at) VALUES (?, ?, 'VIS-ASSET-1', 'visual', 0.02, 100)",
                    (sha_likely, lib_id),
                )
                econn.commit()
            finally:
                econn.close()

            # Queue BOTH items -> queued=2, queued_likely=1!
            set_media_triage(vdir, [sha_likely, sha_unsaved], "queued")

            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                code, gal_q = _http_json(f"{base}/api/media?bucket=in&status=queued")
                self.assertEqual(code, 200)
                self.assertEqual(gal_q["counts"]["queued"], 2)
                self.assertEqual(gal_q["counts"]["queued_likely"], 1)
                self.assertEqual(gal_q["counts"]["likely"], 0)

                # Clear queue on sha_likely -> status flips to 'likely' and counts['likely'] == 1!
                set_media_triage(vdir, [sha_likely], "clear")
                code, gal_l = _http_json(f"{base}/api/media?bucket=in&status=likely")
                self.assertEqual(code, 200)
                self.assertEqual([it["sha256"] for it in gal_l["items"]], [sha_likely])
                self.assertEqual(gal_l["counts"]["likely"], 1)
                self.assertEqual(gal_l["counts"]["queued"], 1)
                self.assertEqual(gal_l["counts"]["queued_likely"], 0)
                # CoreData created_ts (700000000.0 in fixture) is normalized to Unix seconds (>= 978307200).
                vm = gal_l["items"][0]["visual_matches"][0]
                self.assertAlmostEqual(vm["created_ts"], 700000000.0 + 978307200.0, places=2)

                # If ONLY likely items are queued and skip_likely=True, returns 400 empty_queue with clear message.
                set_media_triage(vdir, [sha_unsaved], "clear")
                set_media_triage(vdir, [sha_likely], "queued")
                with mock.patch("wa_vault.photos_sync.check_active_photos_library", return_value="active"):
                    code, skip_all_res = _http_json(
                        f"{base}/api/media/save-to-photos",
                        method="POST",
                        body={"library_id": lib_id, "skip_likely": True},
                    )
                self.assertEqual(code, 400)
                self.assertEqual(skip_all_res["error_code"], "empty_queue")
                self.assertIn("similar", skip_all_res["error"].lower())

                # Re-queue both and test save-to-photos with skip_likely=True -> imports ONLY sha_unsaved!
                set_media_triage(vdir, [sha_likely, sha_unsaved], "queued")
                imported_names: list[str] = []

                def _mock_import(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
                    idx = cmd.index("import")
                    imported_names.extend(Path(p).name for p in cmd[idx + 3 :])
                    return 0, "IMPORTED\tNEW-IMP-1/L0/001\n", ""

                mgr = srv.vault_app.get_photos_sync_manager(vdir)  # type: ignore[attr-defined]
                assert mgr is not None
                mgr._import_runner = _mock_import

                with mock.patch("wa_vault.photos_sync.check_active_photos_library", return_value="active"):
                    code, save_res = _http_json(
                        f"{base}/api/media/save-to-photos",
                        method="POST",
                        body={"library_id": lib_id, "skip_likely": True},
                    )
                self.assertEqual(code, 202)
                self.assertEqual(save_res["save_job"]["total"], 1)
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    _, st_now = _http_json(f"{base}/api/photos-sync/status")
                    if not st_now["save_job"]["running"]:
                        break
                    time.sleep(0.02)
                self.assertEqual(len(imported_names), 1)
                self.assertIn(sha_unsaved[:8], imported_names[0])

                # GET /api/photos-sync/asset-thumb/<lib_id>/VIS-ASSET-1 -> 200 JPEG + Cache-Control!
                code, jpg_body, hdrs = _http_get(f"{base}/api/photos-sync/asset-thumb/{lib_id}/VIS-ASSET-1")
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("content-type"), "image/jpeg")
                self.assertIn("max-age=300", hdrs.get("cache-control", ""))
                self.assertTrue(jpg_body.startswith(b"\xff\xd8"))

                # Unknown asset -> 404.
                code, _, _ = _http_get(f"{base}/api/photos-sync/asset-thumb/{lib_id}/MISSING-UUID")
                self.assertEqual(code, 404)

                # Offline SSH library -> 503 host_unreachable.
                ssh_lib_id = photos_library_id("ssh", "offline.local", "/remote/Lib.photoslibrary")
                settings.update(
                    photos_libraries=[{"mode": "ssh", "ssh_host": "offline.local", "library_path": "/remote/Lib.photoslibrary", "label": "Remote"}]
                )
                econn = connect_enrich(vdir)
                try:
                    econn.execute(
                        "INSERT INTO photos_library_assets (library_id, asset_uuid, media_kind, orig_size, width, height, duration_s, rel_orig_path, is_trashed, is_hidden, synced_at) VALUES (?, 'REM-1', 0, 100, 100, 100, 0, 'a.jpg', 0, 0, 100)",
                        (ssh_lib_id,),
                    )
                    econn.commit()
                finally:
                    econn.close()

                orig_runner = mgr._runner
                mgr._runner = lambda *a, **kw: (255, "", "ssh: connect to host offline.local: Operation timed out")
                try:
                    code, err_body, _ = _http_get(f"{base}/api/photos-sync/asset-thumb/{ssh_lib_id}/REM-1")
                    self.assertEqual(code, 503)
                    self.assertEqual(json.loads(err_body.decode("utf-8"))["error_code"], "host_unreachable")
                finally:
                    mgr._runner = orig_runner

                # POST /api/photos-sync/visual-scan invalid scope -> 400; cancel -> 200.
                code, bad_scope = _http_json(
                    f"{base}/api/photos-sync/visual-scan",
                    method="POST",
                    body={"scope": "invalid"},
                )
                self.assertEqual(code, 400)
                self.assertEqual(bad_scope["error_code"], "invalid_scope")

                code, cancel_res = _http_json(
                    f"{base}/api/photos-sync/visual-scan/cancel",
                    method="POST",
                    body={},
                )
                self.assertEqual(code, 200)
                self.assertTrue(cancel_res["ok"])
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)


class VisualQualityTests(unittest.TestCase):
    def test_compare_visual_quality_and_summarize_best_match(self) -> None:
        self.assertEqual(VISUAL_QUALITY_TIERS, ("vault_better", "same", "photos_better"))
        self.assertEqual(GALLERY_LIKELY_QUALITIES, ("all", "vault_better", "same", "photos_better"))

        # Pixel area primary (>= 1.15x).
        q_vb = compare_visual_quality(1600, 1200, 100_000, 800, 600, 500_000)
        self.assertEqual(q_vb, {"tier": "vault_better", "metric": "pixels", "ratio": 4.0})

        q_pb = compare_visual_quality(800, 600, 500_000, 1600, 1200, 100_000)
        self.assertEqual(q_pb, {"tier": "photos_better", "metric": "pixels", "ratio": 4.0})

        # Within +/-15% pixels: tie-break on file size (>= 1.20x).
        q_sz_vb = compare_visual_quality(1000, 1000, 300_000, 1000, 1000, 200_000)
        self.assertEqual(q_sz_vb, {"tier": "vault_better", "metric": "size", "ratio": 1.5})

        q_sz_pb = compare_visual_quality(1050, 1000, 100_000, 1000, 1000, 150_000)
        self.assertEqual(q_sz_pb, {"tier": "photos_better", "metric": "size", "ratio": 1.5})

        # Within both tolerances -> same (metric pixels).
        q_same_px = compare_visual_quality(1050, 1000, 105_000, 1000, 1000, 100_000)
        self.assertEqual(q_same_px, {"tier": "same", "metric": "pixels", "ratio": 1.05})

        # Missing pixels -> fallback to size.
        self.assertEqual(
            compare_visual_quality(0, 0, 240_000, 0, 0, 100_000),
            {"tier": "vault_better", "metric": "size", "ratio": 2.4},
        )
        self.assertEqual(
            compare_visual_quality(0, 0, 100_000, 0, 0, 110_000),
            {"tier": "same", "metric": "size", "ratio": 1.1},
        )

        # Missing both pixels and sizes -> unknown.
        self.assertEqual(
            compare_visual_quality(0, 0, 0, 1000, 1000, 0),
            {"tier": "same", "metric": "unknown", "ratio": None},
        )

        # summarize_item_visual_quality: empty -> None, multiple -> best Photos copy wins.
        self.assertIsNone(summarize_item_visual_quality(1000, 1000, 200_000, []))
        best_summary = summarize_item_visual_quality(
            1000,
            1000,
            200_000,
            [
                {"width": 500, "height": 500, "orig_size": 50_000, "distance": 0.01},
                {"width": 2000, "height": 2000, "orig_size": 400_000, "distance": 0.05},
            ],
        )
        self.assertEqual(best_summary, {"tier": "photos_better", "metric": "pixels", "ratio": 4.0})

    def test_likely_quality_counts_filtering_sorting_and_bulk_triage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            sha_vb, rel_vb, sz_vb = _write_vault_blob(vdir, b"VAULT-BETTER-IMG", ".jpg")
            sha_same, rel_same, sz_same = _write_vault_blob(vdir, b"SAME-QUALITY-IMG", ".jpg")
            sha_pb, rel_pb, sz_pb = _write_vault_blob(vdir, b"PHOTOS-BETTER-IMG", ".jpg")

            vconn = connect_vault(vdir)
            try:
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Peer', 'dm')")
                for idx, (sha, rel, sz, ts) in enumerate(
                    (
                        (sha_pb, rel_pb, sz_pb, 300.0),
                        (sha_same, rel_same, sz_same, 200.0),
                        (sha_vb, rel_vb, sz_vb, 100.0),
                    ),
                    start=1,
                ):
                    vconn.execute(
                        "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
                        (sha, sz, rel),
                    )
                    vconn.execute(
                        "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_mime, media_rel_path) VALUES ('c1@s.whatsapp.net', ?, ?, 0, 1, ?, 'image/jpeg', ?)",
                        (f"Q{idx}", ts, sha, rel),
                    )
                vconn.commit()
            finally:
                vconn.close()

            lib_dir = root / "Qual.photoslibrary"
            _create_photos_lib(lib_dir, assets=[])
            lib_id = photos_library_id("local", "", str(lib_dir))
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Mac"}]
            )

            econn = connect_enrich(vdir)
            try:
                # Vault fingerprints: all 1000x1000
                for sha, w, h in ((sha_vb, 2000, 2000), (sha_same, 1000, 1000), (sha_pb, 500, 500)):
                    econn.execute(
                        "INSERT INTO media_visual_fingerprints (sha256, width, height, dhash_hex, color_sig, duration_s, fingerprinted_at) VALUES (?, ?, ?, '0123456789abcdef', zeroblob(192), 0, 100)",
                        (sha, w, h),
                    )
                # Photos assets: all 1000x1000 (so sha_vb=vault_better, sha_same=same, sha_pb=photos_better)
                for auuid, sha, sz in (("AVB", sha_vb, sz_vb), ("ASAME", sha_same, sz_same), ("APB", sha_pb, sz_pb)):
                    econn.execute(
                        "INSERT INTO photos_library_assets (library_id, asset_uuid, media_kind, orig_size, width, height, duration_s, rel_orig_path, is_trashed, is_hidden, synced_at) VALUES (?, ?, 0, ?, 1000, 1000, 0, 'a.jpg', 0, 0, 100)",
                        (lib_id, auuid, sz),
                    )
                    econn.execute(
                        "INSERT INTO photos_asset_matches (sha256, library_id, asset_uuid, match_kind, distance, checked_at) VALUES (?, ?, ?, 'visual', 0.02, 100)",
                        (sha, lib_id, auuid),
                    )
                econn.commit()
            finally:
                econn.close()

            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                code, gal_likely = _http_json(f"{base}/api/media?bucket=in&status=likely&sort=newest")
                self.assertEqual(code, 200)
                self.assertEqual(gal_likely["counts"]["likely"], 3)
                self.assertEqual(gal_likely["counts"]["likely_vault_better"], 1)
                self.assertEqual(gal_likely["counts"]["likely_same"], 1)
                self.assertEqual(gal_likely["counts"]["likely_photos_better"], 1)
                # Likely status prepends quality rank (vault_better -> same -> photos_better) before sort=newest!
                self.assertEqual([it["sha256"] for it in gal_likely["items"]], [sha_vb, sha_same, sha_pb])
                self.assertEqual(gal_likely["items"][0]["visual_quality"]["tier"], "vault_better")
                self.assertEqual(gal_likely["items"][0]["visual_matches"][0]["quality"]["tier"], "vault_better")

                code, gal_pb = _http_json(f"{base}/api/media?bucket=in&status=likely&quality=photos_better")
                self.assertEqual(code, 200)
                self.assertEqual(gal_pb["quality"], "photos_better")
                self.assertEqual([it["sha256"] for it in gal_pb["items"]], [sha_pb])

                # Bulk ignore all photos_better likely items via filter.
                code, tri = _http_json(
                    f"{base}/api/media/triage",
                    method="POST",
                    body={"state": "ignored", "filter": {"bucket": "in", "status": "likely", "quality": "photos_better"}},
                )
                self.assertEqual(code, 200)
                self.assertEqual(tri["updated"], 1)

                code, gal_after = _http_json(f"{base}/api/media?bucket=in&status=likely")
                self.assertEqual(code, 200)
                self.assertEqual(gal_after["counts"]["likely"], 2)
                self.assertEqual(gal_after["counts"]["likely_photos_better"], 0)
                self.assertEqual(gal_after["counts"]["ignored"], 1)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)

    def test_open_photos_asset_unit_and_http_routes(self) -> None:
        valid_uuid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890"
        local_lib = {
            "id": photos_library_id("local", "", "/Users/test/Pictures/Photos Library.photoslibrary"),
            "mode": "local",
            "ssh_host": "",
            "library_path": "/Users/test/Pictures/Photos Library.photoslibrary",
        }
        ssh_lib = {
            "id": photos_library_id("ssh", "mac-mini", "/Users/test/Pictures/Photos Library.photoslibrary"),
            "mode": "ssh",
            "ssh_host": "mac-mini",
            "library_path": "/Users/test/Pictures/Photos Library.photoslibrary",
        }

        # 1. Invalid UUIDs rejected locally without invoking runner.
        called: list[list[str]] = []

        def _never_runner(cmd: list[str]) -> tuple[int, str, str]:
            called.append(cmd)
            return 0, "", ""

        for bad_uuid in ("", "abc", "../escape", "12345678;rm -rf", "G1B2C3D4-0000"):
            res = open_photos_asset_in_app(local_lib, bad_uuid, runner=_never_runner)
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], 400)
            self.assertEqual(res["error_code"], "invalid_asset_uuid")
        self.assertEqual(called, [])

        # 2. Local & SSH command build + success JSON handling.
        seen_cmds: list[list[str]] = []

        def _ok_runner(cmd: list[str]) -> tuple[int, str, str]:
            seen_cmds.append(cmd)
            return 0, json.dumps({"ok": True, "asset_uuid": valid_uuid}) + "\n", ""

        res_local = open_photos_asset_in_app(local_lib, valid_uuid, runner=_ok_runner)
        self.assertTrue(res_local["ok"])
        self.assertEqual(res_local["asset_uuid"], valid_uuid)
        self.assertEqual(seen_cmds[-1][0:3], ["/bin/sh", str(_photos_index_script_path()), "open-asset"])
        self.assertEqual(seen_cmds[-1][3:], [local_lib["library_path"], valid_uuid])

        res_ssh = open_photos_asset_in_app(ssh_lib, valid_uuid, runner=_ok_runner)
        self.assertTrue(res_ssh["ok"])
        self.assertEqual(seen_cmds[-1][0], "ssh")
        self.assertIn("mac-mini", seen_cmds[-1])
        self.assertIn("open-asset", seen_cmds[-1][-1])
        self.assertIn(valid_uuid, seen_cmds[-1][-1])

        # 3. Error classification: host_unreachable -> 503, missing item -> 404, other error -> 502.
        res_offline = open_photos_asset_in_app(
            ssh_lib,
            valid_uuid,
            runner=lambda _cmd: (255, "", "ssh: connect to host mac-mini port 22: Connection refused"),
        )
        self.assertFalse(res_offline["ok"])
        self.assertEqual(res_offline["status"], 503)
        self.assertEqual(res_offline["error_code"], "host_unreachable")

        res_missing = open_photos_asset_in_app(
            local_lib,
            valid_uuid,
            runner=lambda _cmd: (1, "", "photos_open_failed: Photos got an error: Can't get media item id"),
        )
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["status"], 404)
        self.assertEqual(res_missing["error_code"], "not_found")

        # 4. HTTP endpoint POST /api/photos-sync/open-asset (200, 400, 404, 503).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            init_vault_db(vdir)
            init_enrich_db(vdir)

            lib_dir = root / "OpenHttp.photoslibrary"
            _create_photos_lib(lib_dir, assets=[])
            lib_id = photos_library_id("local", "", str(lib_dir))
            ssh_id = photos_library_id("ssh", "mac-mini", "/Users/mac/Pictures/Photos Library.photoslibrary")
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[
                    {"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Local"},
                    {"mode": "ssh", "ssh_host": "mac-mini", "library_path": "/Users/mac/Pictures/Photos Library.photoslibrary", "label": "Mac"},
                ]
            )

            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                mgr = srv.vault_app.get_photos_sync_manager(vdir)  # type: ignore[attr-defined]
                assert mgr is not None

                # 400 invalid uuid
                code, bad_res = _http_json(
                    f"{base}/api/photos-sync/open-asset",
                    method="POST",
                    body={"library_id": lib_id, "asset_uuid": "bad!"},
                )
                self.assertEqual(code, 400)
                self.assertFalse(bad_res["ok"])

                # 404 unknown library
                code, unk_res = _http_json(
                    f"{base}/api/photos-sync/open-asset",
                    method="POST",
                    body={"library_id": "nonexistent-lib", "asset_uuid": valid_uuid},
                )
                self.assertEqual(code, 404)
                self.assertEqual(unk_res["error_code"], "unknown_library")

                # 200 ok via stub runner
                mgr._runner = lambda _cmd: (0, json.dumps({"ok": True, "asset_uuid": valid_uuid}) + "\n", "")
                code, ok_res = _http_json(
                    f"{base}/api/photos-sync/open-asset",
                    method="POST",
                    body={"library_id": lib_id, "asset_uuid": valid_uuid},
                )
                self.assertEqual(code, 200)
                self.assertEqual(ok_res, {"ok": True, "library_id": lib_id, "asset_uuid": valid_uuid})

                # 503 host_unreachable when SSH Mac is offline
                mgr._runner = lambda _cmd: (255, "", "ssh: connect to host mac-mini: Operation timed out")
                code, off_res = _http_json(
                    f"{base}/api/photos-sync/open-asset",
                    method="POST",
                    body={"library_id": ssh_id, "asset_uuid": valid_uuid},
                )
                self.assertEqual(code, 503)
                self.assertEqual(off_res["error_code"], "host_unreachable")
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
