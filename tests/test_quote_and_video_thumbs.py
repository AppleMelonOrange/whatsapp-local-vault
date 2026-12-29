"""Unit tests for quoted media previews/thumbnails and cached video thumbnails."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.layered import LayeredVaultReader, resolve_overlay_dir
from wa_vault.proto import (
    clean_quoted_preview,
    extract_associated_parent_stanza,
    extract_quote_metadata,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import WEB_DIR, create_server, find_ffmpeg


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _proto_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _proto_bytes(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _build_ctx_info_assoc(group_jid: str, parent_stanza: str) -> bytes:
    parent_key = _proto_bytes(1, group_jid.encode("utf-8")) + _proto_varint(2, 0) + _proto_bytes(3, parent_stanza.encode("utf-8"))
    assoc = _proto_varint(1, 10) + _proto_bytes(2, parent_key)
    return _proto_bytes(10, assoc)


def _build_quote_meta(stanza_id: str, sender_jid: str, quoted_msg: bytes) -> bytes:
    return (
        _proto_bytes(5, stanza_id.encode("utf-8"))
        + _proto_bytes(6, sender_jid.encode("utf-8"))
        + _proto_bytes(19, quoted_msg)
    )


def _write_blob(vault_dir: Path, data: bytes, ext: str, mime: str) -> tuple[str, str]:
    sha = hashlib.sha256(data).hexdigest()
    rel = f"{sha[:2]}/{sha}{ext}"
    full = vault_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(data)
    return sha, rel


def _make_synthetic_mp4(path: Path) -> bool:
    ffmpeg = find_ffmpeg()
    if not ffmpeg:
        return False
    res = subprocess.run(
        [
            ffmpeg, "-y", "-loglevel", "error",
            "-f", "lavfi", "-i", "color=c=blue:s=160x120:d=1",
            "-c:v", "libx264", "-pix_fmt", "yuv420p",
            "-movflags", "+faststart",
            str(path),
        ],
        capture_output=True,
        timeout=15,
    )
    return res.returncode == 0 and path.exists() and path.stat().st_size > 0


class TestProtoQuoteExtraction(unittest.TestCase):
    def test_text_and_extended_text(self) -> None:
        meta = _build_quote_meta("S1", "1000@s.whatsapp.net", _proto_bytes(1, b"hello world"))
        self.assertEqual(extract_quote_metadata(meta), ("S1", "1000@s.whatsapp.net", "hello world"))

        ext_msg = _proto_bytes(6, _proto_bytes(1, b"extended body"))
        meta2 = _build_quote_meta("S2", "1000@s.whatsapp.net", ext_msg)
        self.assertEqual(extract_quote_metadata(meta2), ("S2", "1000@s.whatsapp.net", "extended body"))

    def test_media_skips_cdn_url_and_extracts_captions(self) -> None:
        cdn = b"https://mmg.whatsapp.net/v/t62.7118-24/abc123.enc"

        img_cap = _proto_bytes(3, _proto_bytes(1, cdn) + _proto_bytes(3, b"Sunset photo"))
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("I1", "1000@s.whatsapp.net", img_cap))[2],
            "Sunset photo",
        )

        img_no_cap = _proto_bytes(3, _proto_bytes(1, cdn))
        self.assertIsNone(
            extract_quote_metadata(_build_quote_meta("I2", "1000@s.whatsapp.net", img_no_cap))[2]
        )

        vid_cap = _proto_bytes(9, _proto_bytes(1, cdn) + _proto_bytes(7, b"Demo clip"))
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("V1", "1000@s.whatsapp.net", vid_cap))[2],
            "Demo clip",
        )

        vid_no_cap = _proto_bytes(9, _proto_bytes(1, cdn))
        self.assertIsNone(
            extract_quote_metadata(_build_quote_meta("V2", "1000@s.whatsapp.net", vid_no_cap))[2]
        )

        doc = _proto_bytes(7, _proto_bytes(1, cdn) + _proto_bytes(8, b"report.pdf"))
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("D1", "1000@s.whatsapp.net", doc))[2],
            "report.pdf",
        )

        doc_wrap = _proto_bytes(53, _proto_bytes(1, doc))
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("D2", "1000@s.whatsapp.net", doc_wrap))[2],
            "report.pdf",
        )

        sticker = _proto_bytes(26, _proto_bytes(1, cdn))
        self.assertIsNone(
            extract_quote_metadata(_build_quote_meta("ST1", "1000@s.whatsapp.net", sticker))[2]
        )

        audio = _proto_bytes(8, _proto_bytes(1, cdn))
        self.assertIsNone(
            extract_quote_metadata(_build_quote_meta("A1", "1000@s.whatsapp.net", audio))[2]
        )

    def test_clean_quoted_preview(self) -> None:
        self.assertIsNone(clean_quoted_preview("https://mmg.whatsapp.net/o1/v/t24/xyz.enc"))
        self.assertIsNone(clean_quoted_preview("https://mmg-fna.whatsapp.net/v/t62/xyz.enc"))
        self.assertIsNone(clean_quoted_preview("image/jpeg"))
        self.assertIsNone(clean_quoted_preview("RN\x08\n\x12J\n\x1b1000@g.us\x10\x00\x1a\x10PARENT"))
        self.assertIsNone(clean_quoted_preview("bad\x00text"))
        self.assertEqual(clean_quoted_preview("https://example.com/page"), "https://example.com/page")
        self.assertEqual(clean_quoted_preview("  nice photo  "), "nice photo")

    def test_hd_companion_associated_parent_quote(self) -> None:
        cdn = b"https://mmg.whatsapp.net/o1/v/t24/hd.enc"
        ctx = _build_ctx_info_assoc("100000-200000@g.us", "PARENT-IMG-1")
        # Legacy stored quoted_preview string containing raw f19.35 bytes
        legacy_preview = ctx.decode("utf-8")
        self.assertEqual(extract_associated_parent_stanza(legacy_preview), "PARENT-IMG-1")

        # Full quoted message with f19.35 (association) + f19.91.1.3 (image with caption)
        q_with_cap = _proto_bytes(35, ctx) + _proto_bytes(
            91, _proto_bytes(1, _proto_bytes(3, _proto_bytes(1, cdn) + _proto_bytes(3, b"HD caption")))
        )
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("CHILD-HD-1", "1000@s.whatsapp.net", q_with_cap)),
            ("PARENT-IMG-1", "1000@s.whatsapp.net", "HD caption"),
        )

        # Without caption -> canonical parent stanza + None preview (no raw protobuf bytes)
        q_no_cap = _proto_bytes(35, ctx) + _proto_bytes(
            91, _proto_bytes(1, _proto_bytes(3, _proto_bytes(1, cdn)))
        )
        self.assertEqual(
            extract_quote_metadata(_build_quote_meta("CHILD-HD-2", "1000@s.whatsapp.net", q_no_cap)),
            ("PARENT-IMG-1", "1000@s.whatsapp.net", None),
        )


class TestCrossLayerQuoteMedia(unittest.TestCase):
    def test_quote_borrows_overlay_media_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td)
            odir = resolve_overlay_dir(vdir)
            odir.mkdir(parents=True, exist_ok=True)
            chat_jid = "100001@s.whatsapp.net"
            overlay_sha = "a" * 64

            init_vault_db(vdir)
            mconn = connect_vault(vdir)
            mconn.execute(
                "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, post_count) VALUES (?, ?, 'direct', 2, 2)",
                (chat_jid, "Test Contact"),
            )
            # Archived photo lacking media_sha256.
            mconn.execute(
                """
                INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, media_sha256)
                VALUES (?, 'P-ARCH', 100.0, 0, ?, 'Test Contact', 1, NULL)
                """,
                (chat_jid, chat_jid),
            )
            # Archived reply quoting P-ARCH.
            mconn.execute(
                """
                INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text, quoted_stanza_id, quoted_sender_jid)
                VALUES (?, 'R-ARCH', 110.0, 1, 'me@s.whatsapp.net', 'You', 0, 'archive reply', 'P-ARCH', ?)
                """,
                (chat_jid, chat_jid),
            )
            mconn.commit()
            mconn.close()

            init_vault_db(odir)
            oconn = connect_vault(odir)
            oconn.execute(
                "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, post_count) VALUES (?, ?, 'direct', 2, 2)",
                (chat_jid, "Test Contact"),
            )
            oconn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', 12, 'media/aa/test.jpg')",
                (overlay_sha,),
            )
            # Overlay copy of P-ARCH HAS media_sha256.
            oconn.execute(
                """
                INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, media_sha256)
                VALUES (?, 'P-ARCH', 100.0, 0, ?, 'Test Contact', 1, ?)
                """,
                (chat_jid, chat_jid, overlay_sha),
            )
            # Live overlay reply quoting P-ARCH (unresolved cross-layer inside overlay query).
            oconn.execute(
                """
                INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name, msg_type, text, quoted_stanza_id, quoted_sender_jid)
                VALUES (?, 'R-LIVE', 120.0, 1, 'me@s.whatsapp.net', 'You', 0, 'live reply', 'P-ARCH', ?)
                """,
                (chat_jid, chat_jid),
            )
            # Delete P-ARCH from overlay? No, keep it in overlay so both paths are tested.
            # Test unresolved cross-layer quote by adding a separate parent only present in both
            # where archive lacks media_sha256 and overlay has it:
            oconn.commit()
            oconn.close()

            with LayeredVaultReader(vdir, odir) as reader:
                result = reader.get_messages(
                    chat_jid,
                    limit=20,
                    before_id=None,
                    after_id=None,
                    around_stanza=None,
                    q="",
                    visible_sql_fn=lambda _: "1=1",
                    fts_escape_fn=lambda s: s,
                )
            assert result is not None
            rows, _, _ = result
            by_stz = {r["stanza_id"]: r for r in rows}
            self.assertEqual(by_stz["R-ARCH"]["quoted_media_sha256"], overlay_sha)
            self.assertEqual(by_stz["R-LIVE"]["quoted_media_sha256"], overlay_sha)

            # Now test the unresolved_quotes merge path directly with a live row whose parent
            # is absent from overlay_conn? Wait: inject a synthetic row dict into _enrich_cross_layer_rows.
            with LayeredVaultReader(vdir, odir) as reader:
                synthetic = [
                    {
                        "id": -999,
                        "stanza_id": "R-SYN",
                        "media_sha256": None,
                        "quoted_stanza_id": "P-ARCH",
                        "quoted_row_id": None,
                        "quoted_media_sha256": None,
                    }
                ]
                reader._resolve_unresolved_quotes(chat_jid, synthetic)
            self.assertEqual(synthetic[0]["quoted_row_id"], 1)
            self.assertEqual(synthetic[0]["quoted_media_sha256"], overlay_sha)


class TestServerQuotesAndVideoThumbs(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.vdir = Path(self._td.name)
        self.chat_jid = "200001@s.whatsapp.net"

        self.mp4_src = self.vdir / "synthetic.mp4"
        self.has_mp4 = _make_synthetic_mp4(self.mp4_src)
        self.mp4_bytes = self.mp4_src.read_bytes() if self.has_mp4 else b""
        self.mp4_sha = ""
        if self.has_mp4:
            self.mp4_sha, mp4_rel = _write_blob(self.vdir, self.mp4_bytes, ".mp4", "video/mp4")

        self.corrupt_bytes = b"not a valid mp4 file"
        self.corrupt_sha, corrupt_rel = _write_blob(self.vdir, self.corrupt_bytes, ".mp4", "video/mp4")

        self.img_bytes = b"\xff\xd8\xff\xe0" + b"\x00" * 32
        self.img_sha, img_rel = _write_blob(self.vdir, self.img_bytes, ".jpg", "image/jpeg")

        init_vault_db(self.vdir)
        conn = connect_vault(self.vdir)
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, post_count) VALUES (?, ?, 'direct', 8, 8)",
            (self.chat_jid, "Synthetic Peer"),
        )
        conn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.jpg', 'image/jpeg', ?, ?)",
            (self.img_sha, len(self.img_bytes), img_rel),
        )
        conn.execute(
            "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', ?, ?)",
            (self.corrupt_sha, len(self.corrupt_bytes), corrupt_rel),
        )
        if self.has_mp4:
            conn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, '.mp4', 'video/mp4', ?, ?)",
                (self.mp4_sha, len(self.mp4_bytes), mp4_rel),
            )

        msgs = [
            # Parent photo without caption (filename set)
            ("P-NO-CAP", 10.0, 0, 1, None, None, self.img_sha, "IMG_001.jpg", None, None, None),
            # Reply quoting photo without caption, with legacy mmg URL in quoted_preview
            ("Q-PHOTO-NOCAP", 11.0, 1, 0, "nice!", None, None, None, "P-NO-CAP", self.chat_jid, "https://mmg.whatsapp.net/legacy.enc"),
            # Parent photo with caption
            ("P-CAP", 12.0, 0, 1, None, "Beach view", self.img_sha, "IMG_002.jpg", None, None, None),
            # Reply quoting photo with caption
            ("Q-PHOTO-CAP", 13.0, 1, 0, "great", None, None, None, "P-CAP", self.chat_jid, "https://mmg.whatsapp.net/legacy2.enc"),
            # Parent document
            ("P-DOC", 14.0, 0, 8, None, None, None, "budget.pdf", None, None, None),
            # Reply quoting document
            ("Q-DOC", 15.0, 1, 0, "got it", None, None, None, "P-DOC", self.chat_jid, "https://mmg.whatsapp.net/doc.enc"),
            # Reply quoting missing message with legacy mmg URL
            ("Q-MISSING-URL", 16.0, 1, 0, "reply", None, None, None, "GONE-1", self.chat_jid, "https://mmg.whatsapp.net/gone.enc"),
            # Legacy HD companion quote whose raw f19.35 quoted_preview points to P-NO-CAP
            (
                "Q-HD-LEGACY",
                17.0,
                1,
                0,
                "legacy hd reply",
                None,
                None,
                None,
                "MISSING-HD-CHILD",
                self.chat_jid,
                _build_ctx_info_assoc("300000-400000@g.us", "P-NO-CAP").decode("utf-8"),
            ),
        ]
        conn.executemany(
            """
            INSERT INTO messages (
                chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, caption,
                media_sha256, media_filename, quoted_stanza_id, quoted_sender_jid, quoted_preview
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [(self.chat_jid, *m) for m in msgs],
        )
        # Cross-chat reply-privately quoting a photo in another chat
        other_chat = "300001@s.whatsapp.net"
        conn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, post_count) VALUES (?, ?, 'direct', 1, 1)",
            (other_chat, "Other Peer"),
        )
        conn.execute(
            """
            INSERT INTO messages (
                chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, caption,
                media_sha256, media_filename, quoted_stanza_id, quoted_sender_jid, quoted_preview
            ) VALUES (?, 'Q-XCHAT', 18.0, 1, 0, 'private reply', NULL, NULL, NULL, 'P-NO-CAP', ?, 'https://mmg.whatsapp.net/x.enc')
            """,
            (other_chat, self.chat_jid),
        )
        conn.commit()
        conn.close()

        self.server = create_server(self.vdir, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._td.cleanup()

    def _get(self, path: str) -> tuple[int, str, bytes]:
        url = f"http://127.0.0.1:{self.port}{path}"
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read()

    def test_quote_serialization_ssot(self) -> None:
        encoded = urllib.parse.quote(self.chat_jid, safe="")
        status, _, body = self._get(f"/api/chats/{encoded}/messages?limit=50")
        self.assertEqual(status, 200)
        items = {m["stanza_id"]: m for m in json.loads(body)["messages"]}

        q1 = items["Q-PHOTO-NOCAP"]["quote"]
        self.assertTrue(q1["exists"])
        self.assertIsNone(q1["preview"])
        self.assertEqual(q1["msg_type"], 1)
        self.assertEqual(q1["media_sha256"], self.img_sha)

        q2 = items["Q-PHOTO-CAP"]["quote"]
        self.assertEqual(q2["preview"], "Beach view")
        self.assertEqual(q2["media_sha256"], self.img_sha)

        q3 = items["Q-DOC"]["quote"]
        self.assertEqual(q3["msg_type"], 8)
        self.assertEqual(q3["preview"], "budget.pdf")

        q4 = items["Q-MISSING-URL"]["quote"]
        self.assertFalse(q4["exists"])
        self.assertIsNone(q4["preview"])

        q5 = items["Q-HD-LEGACY"]["quote"]
        self.assertTrue(q5["exists"])
        self.assertEqual(q5["stanza_id"], "P-NO-CAP")
        self.assertEqual(q5["msg_type"], 1)
        self.assertEqual(q5["media_sha256"], self.img_sha)
        self.assertIsNone(q5["preview"])

        other_enc = urllib.parse.quote("300001@s.whatsapp.net", safe="")
        st_x, _, body_x = self._get(f"/api/chats/{other_enc}/messages?limit=10")
        self.assertEqual(st_x, 200)
        qx = json.loads(body_x)["messages"][0]["quote"]
        self.assertTrue(qx["exists"])
        self.assertEqual(qx["msg_type"], 1)
        self.assertEqual(qx["media_sha256"], self.img_sha)
        self.assertIsNone(qx["preview"])

    def test_video_thumb_ffmpeg_and_cache(self) -> None:
        if not self.has_mp4:
            self.skipTest("ffmpeg unavailable to create synthetic mp4")
        status, ctype, data = self._get(f"/media/{self.mp4_sha}?thumb=1")
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "image/jpeg")
        self.assertTrue(data.startswith(b"\xff\xd8\xff"))

        cached = self.vdir / "media_cache" / f"{self.mp4_sha}.jpg"
        self.assertTrue(cached.exists())
        self.assertEqual(stat.S_IMODE(cached.stat().st_mode), 0o600)

        # Second request serves directly from cache even with ffmpeg mocked away.
        with mock.patch("wa_vault.server.find_ffmpeg", return_value=None):
            status2, ctype2, data2 = self._get(f"/media/{self.mp4_sha}?thumb=1")
        self.assertEqual(status2, 200)
        self.assertEqual(ctype2, "image/jpeg")
        self.assertEqual(data2, data)

    def test_video_thumb_macos_qlmanage_fallback(self) -> None:
        if not self.has_mp4:
            self.skipTest("ffmpeg unavailable to create synthetic mp4")
        if sys.platform != "darwin" or not (shutil.which("qlmanage") and shutil.which("sips")):
            self.skipTest("macOS qlmanage/sips unavailable")
        cached = self.vdir / "media_cache" / f"{self.mp4_sha}.jpg"
        cached.unlink(missing_ok=True)
        with mock.patch("wa_vault.server.find_ffmpeg", return_value=None):
            status, ctype, data = self._get(f"/media/{self.mp4_sha}?thumb=1")
        self.assertEqual(status, 200)
        self.assertEqual(ctype, "image/jpeg")
        self.assertTrue(data.startswith(b"\xff\xd8\xff"))

    def test_corrupt_video_and_image_thumb_behavior(self) -> None:
        status, ctype, body = self._get(f"/media/{self.corrupt_sha}?thumb=1")
        self.assertEqual(status, 404)
        self.assertIn("application/json", ctype)
        self.assertEqual(json.loads(body).get("error"), "Thumbnail unavailable")

        status_img, ctype_img, body_img = self._get(f"/media/{self.img_sha}?thumb=1")
        self.assertEqual(status_img, 200)
        self.assertEqual(ctype_img, "image/jpeg")
        self.assertEqual(body_img, self.img_bytes)

    def test_frontend_static_contract(self) -> None:
        app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        for token in ("mediaThumbUrlFor", "isVideoType", "poster=", "thumb=1", "quote-thumb-wrap"):
            self.assertIn(token, app_js)
        self.assertNotIn('<video preload="metadata" muted', app_js)


if __name__ == "__main__":
    unittest.main()
