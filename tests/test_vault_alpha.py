"""Unit tests for wa_vault (crypto, proto quotes, multi-backup merge, encrypted import, HTTP Range)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from wa_vault.crypto import SQLITE_MAGIC, LocalBackupTransport, decrypt_stream
from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    WA_SHARED_DOMAIN,
    AccountMismatchError,
    ImportManager,
    ingest_from_decrypted_files,
    seed_from_existing_vault,
)
from wa_vault.proto import extract_call_metadata, extract_quote_metadata
from wa_vault.server import create_server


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


def _proto_bytes(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _tlv(tag: str, val: bytes) -> bytes:
    return tag.encode("ascii") + struct.pack(">I", len(val)) + val


def _aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    pad = 16 - (len(plaintext) % 16)
    enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
    return enc.update(plaintext + bytes([pad]) * pad) + enc.finalize()


def _make_manifest_plist(
    password: str,
    class_keys: dict[int, bytes],
    manifest_key: bytes | None = None,
) -> bytes:
    salt = os.urandom(20)
    dpsl = os.urandom(20)
    pw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), dpsl, 100, 32)
    passcode_key = hashlib.pbkdf2_hmac("sha1", pw, salt, 100, 32)
    parts = [
        _tlv("VERS", struct.pack(">I", 5)),
        _tlv("TYPE", struct.pack(">I", 1)),
        _tlv("UUID", os.urandom(16)),
        _tlv("SALT", salt),
        _tlv("ITER", struct.pack(">I", 100)),
        _tlv("DPWT", struct.pack(">I", 1)),
        _tlv("DPIC", struct.pack(">I", 100)),
        _tlv("DPSL", dpsl),
    ]
    for clas, key in class_keys.items():
        parts.extend(
            [
                _tlv("UUID", os.urandom(16)),
                _tlv("CLAS", struct.pack(">I", clas)),
                _tlv("WRAP", struct.pack(">I", 2)),
                _tlv("KTYP", struct.pack(">I", 0)),
                _tlv("WPKY", aes_key_wrap(passcode_key, key)),
            ]
        )
    doc: dict = {
        "IsEncrypted": True,
        "Version": "10.0",
        "BackupKeyBag": b"".join(parts),
    }
    if manifest_key is not None:
        doc["ManifestKey"] = manifest_key
    return plistlib.dumps(doc, fmt=plistlib.FMT_BINARY)


def _make_mbfile_blob(size: int, wrapped_file_key: bytes | None = None) -> bytes:
    root_obj: dict = {"Size": size, "ProtectionClass": 3}
    objects: list = ["$null", root_obj]
    if wrapped_file_key is not None:
        root_obj["EncryptionKey"] = plistlib.UID(2)
        objects.append({"NS.data": wrapped_file_key})
    return plistlib.dumps(
        {
            "$archiver": "NSKeyedArchiver",
            "$top": {"root": plistlib.UID(1)},
            "$objects": objects,
        },
        fmt=plistlib.FMT_BINARY,
    )


def _proto_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _make_synthetic_chat_db(path: Path, messages: list[tuple], sessions: list[tuple]) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
        CREATE TABLE ZWAMESSAGE (
            Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
            ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
            ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
            ZSTARRED INTEGER, ZTEXT TEXT
        );
        CREATE TABLE ZWAMEDIAITEM (
            Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
            ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
            ZMOVIEDURATION INTEGER, ZMETADATA BLOB
        );
        CREATE TABLE ZWAGROUPMEMBER (
            Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT, ZFIRSTNAME TEXT
        );
        CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
        CREATE TABLE ZWAMESSAGEDATAITEM (ZMESSAGE INTEGER, ZTITLE TEXT, ZSUMMARY TEXT);
        """
    )
    conn.executemany("INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)", sessions)
    for m in messages:
        pk, chat_pk, stanza, ts, is_me, from_jid, mtype, text, media_tuple = m
        mi_pk = None
        if media_tuple is not None:
            mi_pk = pk
            if len(media_tuple) == 5:
                lp, title, vcard, dur, meta = media_tuple
                vname, lat, lng = None, 0.0, 0.0
            else:
                lp, title, vname, vcard, lat, lng, dur, meta = media_tuple
            conn.execute(
                "INSERT INTO ZWAMEDIAITEM VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (mi_pk, lp, title, vname, vcard, lat, lng, dur, meta),
            )
        conn.execute(
            "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?, 0, ?)",
            (pk, chat_pk, stanza, ts, is_me, from_jid, mtype, mi_pk, text),
        )
    conn.commit()
    conn.close()


def _make_manifest_db(path: Path, files: list[tuple[str, str, int, bytes | None]]) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    for fid, rel, sz, wrapped_key in files:
        conn.execute(
            "INSERT INTO Files VALUES (?, ?, ?, 1, ?)",
            (fid, WA_SHARED_DOMAIN, rel, _make_mbfile_blob(sz, wrapped_key)),
        )
    conn.commit()
    conn.close()


class TestVaultAlpha(unittest.TestCase):
    def test_proto_quote_extraction_and_bplist_skip(self) -> None:
        nested = _proto_bytes(1, "Quoted original message".encode("utf-8"))
        blob = (
            _proto_bytes(5, b"3A14C302ABE02F7BE40A")
            + _proto_bytes(6, b"15550102001@s.whatsapp.net")
            + _proto_bytes(19, nested)
        )
        sid, sender, preview = extract_quote_metadata(blob)
        self.assertEqual(sid, "3A14C302ABE02F7BE40A")
        self.assertEqual(sender, "15550102001@s.whatsapp.net")
        self.assertEqual(preview, "Quoted original message")
        self.assertEqual(extract_quote_metadata(b"bplist00\xd4\x01\x02\x03"), (None, None, None))

    def test_extract_call_metadata(self) -> None:
        answered_inner = _proto_varint(1, 0) + _proto_varint(2, 0) + _proto_varint(3, 95)
        answered = _proto_bytes(87, _proto_bytes(1, answered_inner))
        self.assertEqual(
            extract_call_metadata(answered),
            {"is_video": False, "missed": False, "duration_s": 95},
        )
        missed_inner = _proto_varint(1, 1) + _proto_varint(2, 1) + _proto_varint(3, 0)
        missed = _proto_bytes(87, _proto_bytes(1, missed_inner))
        self.assertEqual(
            extract_call_metadata(missed),
            {"is_video": True, "missed": True, "duration_s": 0},
        )

    def test_rich_types_preserve_media_sha256_on_reingest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            call_meta = _proto_bytes(87, _proto_bytes(1, _proto_varint(1, 0) + _proto_varint(2, 0) + _proto_varint(3, 42)))
            t0 = 1650000000 - CORE_DATA_EPOCH
            db = root / "chat.sqlite"
            _make_synthetic_chat_db(
                db,
                sessions=[(1, "15550102222@s.whatsapp.net", "Bob")],
                messages=[
                    (1, 1, "S-PHOTO", t0, 0, "15550102222@s.whatsapp.net", 1, None, ("Media/a/p.jpg", None, "image/jpeg", None, None)),
                    (2, 1, "S-VCARD", t0 + 10, 0, "15550102222@s.whatsapp.net", 4, None, (None, None, "Jordan Taylor", "BEGIN:VCARD\nFN:Jordan Taylor\nTEL;type=CELL:+1 555 010 0000\nEND:VCARD", 0.0, 0.0, None, None)),
                    (3, 1, "S-LOC", t0 + 20, 1, None, 5, None, (None, None, "Harbor Pier", "", 37.7955, -122.3937, None, None)),
                    (4, 1, "S-DEL", t0 + 30, 0, "15550102222@s.whatsapp.net", 14, None, None),
                    (5, 1, "S-CALL", t0 + 40, 0, "15550102222@s.whatsapp.net", 59, None, (None, None, None, "", 0.0, 0.0, None, call_meta)),
                ],
            )
            man = root / "man.sqlite"
            _make_manifest_db(man, [("bb" + "2" * 38, "Message/Media/a/p.jpg", 123, None)])

            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), db, man, plist_path)
            vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
            vconn.execute("UPDATE messages SET media_sha256 = ? WHERE stanza_id = 'S-PHOTO'", ("a" * 64,))
            vconn.commit()
            vconn.close()

            # Re-ingest must keep media_sha256 intact and preserve extra_json.
            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), db, man, plist_path)

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                jid_enc = urllib.parse.quote("15550102222@s.whatsapp.net", safe="")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/chats/{jid_enc}/messages") as r:
                    by_id = {m["stanza_id"]: m for m in json.loads(r.read())["messages"]}
                self.assertEqual(by_id["S-PHOTO"]["media_sha256"], "a" * 64)
                self.assertEqual(by_id["S-VCARD"]["extra"]["vcard_name"], "Jordan Taylor")
                self.assertEqual(by_id["S-VCARD"]["extra"]["phones"], ["+1 555 010 0000"])
                self.assertAlmostEqual(by_id["S-LOC"]["extra"]["lat"], 37.7955, places=4)
                self.assertEqual(by_id["S-LOC"]["extra"]["place"], "Harbor Pier")
                self.assertEqual(by_id["S-CALL"]["extra"]["duration_s"], 42)
                self.assertNotIn("extra_json", by_id["S-CALL"])
            finally:
                server.shutdown()
                server.server_close()

    def test_multi_backup_merge_and_encrypted_import(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            backup_dir = root / "backup"
            backup_dir.mkdir()

            class3_key = os.urandom(32)
            file_key = os.urandom(32)
            wrapped_file_key = struct.pack("<I", 3) + aes_key_wrap(class3_key, file_key)

            photo_payload = b"\xff\xd8\xff\xe0SYNTHETIC_JPEG_DATA_" + os.urandom(512)
            photo_sha = hashlib.sha256(photo_payload).hexdigest()
            fid = "aa" + "1" * 38
            enc_file = backup_dir / fid[:2] / fid
            enc_file.parent.mkdir(parents=True)
            enc_file.write_bytes(_aes_cbc_encrypt(file_key, photo_payload))

            plist_path = backup_dir / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("demo-pass", {3: class3_key}))

            t_2022 = 1650000000 - CORE_DATA_EPOCH
            t_2023 = 1680000000 - CORE_DATA_EPOCH
            t_2026 = 1790000000 - CORE_DATA_EPOCH
            quote_blob = (
                _proto_bytes(5, b"STANZA-1")
                + _proto_bytes(6, b"15550102002@s.whatsapp.net")
                + _proto_bytes(19, _proto_bytes(1, "Hello from 2022".encode("utf-8")))
            )

            db_a = root / "chat_a.sqlite"
            _make_synthetic_chat_db(
                db_a,
                sessions=[(1, "15550102002@s.whatsapp.net", "Alice")],
                messages=[
                    (1, 1, "STANZA-1", t_2022, 0, "15550102002@s.whatsapp.net", 0, "Hello from 2022", None),
                    (2, 1, "STANZA-2", t_2023, 1, None, 1, None, ("Media/a/pic.jpg", "Beach caption", "image/jpeg", None, quote_blob)),
                    (3, 1, "STANZA-SYS", t_2026, 0, None, 10, None, None),
                ],
            )
            man_a = root / "man_a.sqlite"
            _make_manifest_db(man_a, [(fid, "Message/Media/a/pic.jpg", len(photo_payload), wrapped_file_key)])

            stats_a = ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-old",
                label="Old iPhone",
                source_uri=str(backup_dir),
                chat_db_path=db_a,
                manifest_db_path=man_a,
                manifest_plist_path=plist_path,
            )
            self.assertEqual(stats_a["chats"], 1)
            self.assertEqual(stats_a["messages"], 3)
            self.assertEqual(stats_a["quotes"], 1)

            # Backup B (newer) deleted STANZA-1, kept STANZA-2, added STANZA-3
            db_b = root / "chat_b.sqlite"
            _make_synthetic_chat_db(
                db_b,
                sessions=[(1, "15550102002@s.whatsapp.net", "Alice")],
                messages=[
                    (1, 1, "STANZA-2", t_2023, 1, None, 1, None, ("Media/a/pic.jpg", "Beach caption", "image/jpeg", None, None)),
                    (2, 1, "STANZA-3", t_2023 + 3600, 0, "15550102002@s.whatsapp.net", 0, "Unique keyword banana", None),
                ],
            )
            man_b = root / "man_b.sqlite"
            _make_manifest_db(man_b, [(fid, "Message/Media/a/pic.jpg", len(photo_payload), wrapped_file_key)])
            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-new",
                label="New iPhone",
                source_uri=str(backup_dir),
                chat_db_path=db_b,
                manifest_db_path=man_b,
                manifest_plist_path=plist_path,
            )

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) Merged chat keeps deleted STANZA-1, dedupes STANZA-2, adds STANZA-3, ignores sys event
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chats = json.loads(r.read())["chats"]
                self.assertEqual(len(chats), 1)
                self.assertEqual(chats[0]["message_count"], 4)
                self.assertEqual(chats[0]["post_count"], 3)
                self.assertLess(chats[0]["last_post_ts"], 1700000000)

                # 2) /api/status has no persistent 'unlocked' state
                with urllib.request.urlopen(f"{base}/api/status") as r:
                    status_data = json.loads(r.read())
                self.assertNotIn("unlocked", status_data)

                # 3) /api/sources reports pending media count
                with urllib.request.urlopen(f"{base}/api/sources") as r:
                    sources = json.loads(r.read())["sources"]
                src_old = next(s for s in sources if s["source_id"] == "src-old")
                self.assertEqual(src_old["pending_media_files"], 1)

                # 4) Wrong password -> 401
                bad_req = urllib.request.Request(
                    f"{base}/api/import",
                    data=json.dumps({"source_id": "src-old", "password": "wrong", "scope": "all"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # 5) Valid password -> decrypts & imports encrypted media into vault
                ok_req = urllib.request.Request(
                    f"{base}/api/import",
                    data=json.dumps({"source_id": "src-old", "password": "demo-pass", "scope": "all"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(ok_req) as r:
                    res = json.loads(r.read())
                self.assertTrue(res["started"])
                self.assertEqual(res["total_files"], 1)

                for _ in range(50):
                    with urllib.request.urlopen(f"{base}/api/import/status") as r:
                        imp = json.loads(r.read())
                    if not imp["running"]:
                        break
                    time.sleep(0.05)
                self.assertFalse(imp["running"])
                self.assertEqual(imp["done_files"], 1)
                self.assertEqual(imp["errors"], [])

                # 6) Messages endpoint links imported media_sha256 + resolves quote link
                jid_enc = urllib.parse.quote("15550102002@s.whatsapp.net", safe="")
                with urllib.request.urlopen(f"{base}/api/chats/{jid_enc}/messages") as r:
                    msgs = json.loads(r.read())["messages"]
                msg2 = next(m for m in msgs if m["stanza_id"] == "STANZA-2")
                self.assertEqual(msg2["media_sha256"], photo_sha)
                self.assertEqual(msg2["caption"], "Beach caption")
                self.assertTrue(msg2["quote"]["exists"])

                # 7) Full + HTTP 206 Range media serving
                with urllib.request.urlopen(f"{base}/media/{photo_sha}") as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.read(), photo_payload)
                range_req = urllib.request.Request(
                    f"{base}/media/{photo_sha}", headers={"Range": "bytes=4-19"}
                )
                with urllib.request.urlopen(range_req) as r:
                    self.assertEqual(r.status, 206)
                    self.assertEqual(r.headers["Content-Range"], f"bytes 4-19/{len(photo_payload)}")
                    self.assertEqual(r.read(), photo_payload[4:20])

                # 8) FTS5 search finds merged message
                with urllib.request.urlopen(f"{base}/api/search?q=banana") as r:
                    hits = json.loads(r.read())["results"]
                self.assertEqual(len(hits), 1)
            finally:
                server.shutdown()
                server.server_close()

    def test_decrypt_stream_matches_magic(self) -> None:
        key = os.urandom(32)
        payload = SQLITE_MAGIC + b"Z" * 100
        pad = 16 - (len(payload) % 16)
        enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
        ct = enc.update(payload + bytes([pad]) * pad) + enc.finalize()
        out = io.BytesIO()
        decrypt_stream(io.BytesIO(ct), out, key=key, strip_pkcs7=True, magic_prefix=SQLITE_MAGIC)
        self.assertEqual(out.getvalue(), payload)

    def test_frontend_js_syntax_and_dom_ids(self) -> None:
        import re
        import shutil
        import subprocess

        web_dir = Path(__file__).resolve().parent.parent / "wa_vault" / "web"
        html = (web_dir / "index.html").read_text(encoding="utf-8")
        js_path = web_dir / "app.js"
        js = js_path.read_text(encoding="utf-8")

        html_ids = set(re.findall(r'id="([^"]+)"', html))
        # Match direct single-ID selectors $("#foo"), excluding compound selectors like $("#list .item").
        js_ids = set(re.findall(r'\$\("#([A-Za-z0-9_-]+)"\)', js))
        self.assertEqual(sorted(js_ids - html_ids), [])

        node = shutil.which("node")
        if node:
            res = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_name_resolution_and_group_info_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            t0 = 1650000000 - CORE_DATA_EPOCH
            db = root / "chat.sqlite"
            conn = sqlite3.connect(str(db))
            conn.executescript(
                """
                CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
                CREATE TABLE ZWAMESSAGE (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                    ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZGROUPMEMBER INTEGER,
                    ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER, ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER,
                    ZSTARRED INTEGER, ZTEXT TEXT
                );
                CREATE TABLE ZWAMEDIAITEM (
                    Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                    ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                    ZMOVIEDURATION INTEGER, ZMETADATA BLOB
                );
                CREATE TABLE ZWAGROUPINFO (
                    ZCHATSESSION INTEGER, ZCREATIONDATE REAL, ZCREATORJID TEXT,
                    ZOWNERJID TEXT, ZPICTUREPATH TEXT
                );
                CREATE TABLE ZWAGROUPMEMBER (
                    Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZMEMBERJID TEXT,
                    ZCONTACTNAME TEXT, ZFIRSTNAME TEXT, ZISADMIN INTEGER, ZISACTIVE INTEGER
                );
                CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
                CREATE TABLE ZWAMESSAGEDATAITEM (ZMESSAGE INTEGER, ZTITLE TEXT, ZSUMMARY TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO ZWACHATSESSION VALUES (?, ?, ?)",
                [
                    (1, "15550101001@s.whatsapp.net", "\u202a+1\xa0555\xa0010\xa01001\u202c"),
                    (2, "15550101002@s.whatsapp.net", "\u202a+1\xa0555\xa0010\xa01002\u202c"),
                    (3, "15550101001-123@g.us", "Weekend Hoops"),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAPROFILEPUSHNAME VALUES (?, ?)",
                [
                    ("15550101001@s.whatsapp.net", "Alex Push"),
                    ("15550101002@s.whatsapp.net", "CPzW9pcGIAA="),  # opaque token must be ignored
                ],
            )
            conn.execute(
                "INSERT INTO ZWAGROUPINFO VALUES (3, ?, '15550101001@s.whatsapp.net', '15550101001@s.whatsapp.net', NULL)",
                (t0 - 1000,),
            )
            conn.executemany(
                "INSERT INTO ZWAGROUPMEMBER VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (1, 3, "15550101001@s.whatsapp.net", "Alex Rivera", "Alex", 1, 1),
                    (2, 3, "15550101002@s.whatsapp.net", "Sam Chen", "Sam", 0, 1),
                ],
            )
            conn.executemany(
                "INSERT INTO ZWAMESSAGE VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, 0, NULL, 0, ?)",
                [
                    (1, 1, "M1", t0, 0, "15550101001@s.whatsapp.net", None, "hi"),
                    (2, 2, "M2", t0 + 1, 0, "15550101002@s.whatsapp.net", None, "yo"),
                    (3, 3, "M3", t0 + 2, 0, "15550101001-123@g.us", 1, "game on"),
                ],
            )
            conn.commit()
            conn.close()

            contacts_db = root / "ContactsV2.sqlite"
            c2 = sqlite3.connect(str(contacts_db))
            c2.execute(
                "CREATE TABLE ZWAADDRESSBOOKCONTACT (ZWHATSAPPID TEXT, ZFULLNAME TEXT, ZLID TEXT, ZPHONENUMBER TEXT, ZABOUTTEXT TEXT)"
            )
            c2.execute("INSERT INTO ZWAADDRESSBOOKCONTACT VALUES ('15550101001@s.whatsapp.net', NULL, NULL, NULL, 'On court!')")
            c2.commit()
            c2.close()

            man = root / "man.sqlite"
            _make_manifest_db(man, [])

            ingest_from_decrypted_files(
                vault_dir, "s1", "S1", str(root), db, man, plist_path, contacts_db_path=contacts_db
            )

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    by_jid = {c["chat_jid"]: c for c in json.loads(r.read())["chats"]}
                self.assertEqual(by_jid["15550101001@s.whatsapp.net"]["display_name"], "Alex Rivera")
                self.assertEqual(by_jid["15550101002@s.whatsapp.net"]["display_name"], "Sam Chen")

                g_enc = urllib.parse.quote("15550101001-123@g.us", safe="")
                with urllib.request.urlopen(f"{base}/api/chats/{g_enc}/info") as r:
                    ginfo = json.loads(r.read())
                self.assertEqual(ginfo["chat"]["creator_name"], "Alex Rivera")
                self.assertEqual(len(ginfo["members"]), 2)
                self.assertTrue(ginfo["members"][0]["is_admin"])
                self.assertEqual(ginfo["members"][0]["about_text"], "On court!")
                self.assertEqual(ginfo["members"][0]["message_count"], 1)

                dm_enc = urllib.parse.quote("15550101001@s.whatsapp.net", safe="")
                with urllib.request.urlopen(f"{base}/api/chats/{dm_enc}/info") as r:
                    dinfo = json.loads(r.read())
                self.assertEqual(dinfo["contact"]["about_text"], "On court!")
                self.assertEqual(dinfo["contact"]["push_name"], "Alex Push")
                self.assertEqual(len(dinfo["shared_groups"]), 1)
                self.assertEqual(dinfo["shared_groups"][0]["display_name"], "Weekend Hoops")
            finally:
                server.shutdown()
                server.server_close()

    def test_structural_phone_cleanup_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            backup_dir = root / "backup"
            backup_dir.mkdir()

            class3_key = os.urandom(32)
            plist_path = backup_dir / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: class3_key}))

            items = []
            payload_sizes = []
            for idx, name in enumerate(("p1.jpg", "p2.jpg"), start=1):
                payload = b"\xff\xd8\xff\xe0PHOTO_" + bytes([idx]) + os.urandom(128)
                fk = os.urandom(32)
                wfk = struct.pack("<I", 3) + aes_key_wrap(class3_key, fk)
                fid = f"{idx:02x}" + "a" * 38
                enc_p = backup_dir / fid[:2] / fid
                enc_p.parent.mkdir(parents=True, exist_ok=True)
                enc_p.write_bytes(_aes_cbc_encrypt(fk, payload))
                items.append((fid, f"Message/Media/a/{name}", len(payload), wfk))
                payload_sizes.append(len(payload))

            t0 = 1767225600 - CORE_DATA_EPOCH
            jid = "15550103333@s.whatsapp.net"
            db1 = root / "chat1.sqlite"
            _make_synthetic_chat_db(
                db1,
                sessions=[(1, jid, "Morgan Lee")],
                messages=[
                    (1, 1, "P1", t0, 0, jid, 1, None, ("Media/a/p1.jpg", None, "image/jpeg", None, None)),
                    (2, 1, "P2", t0 + 10, 0, jid, 1, None, ("Media/a/p2.jpg", None, "image/jpeg", None, None)),
                ],
            )
            man1 = root / "man1.sqlite"
            _make_manifest_db(man1, items)
            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="snap-1",
                label="Backup Jan",
                source_uri=str(backup_dir),
                chat_db_path=db1,
                manifest_db_path=man1,
                manifest_plist_path=plist_path,
                snapshot_date="2026-01-01",
            )

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            jid_enc = urllib.parse.quote(jid, safe="")
            try:
                # Before import: 2 files in new_on_iphone -> storage_status='needs_import'
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chat0 = json.loads(r.read())["chats"][0]
                self.assertEqual(chat0["storage_status"], "needs_import")
                self.assertEqual(chat0["new_on_iphone_count"], 2)
                self.assertEqual(chat0["overlap_count"], 0)
                self.assertEqual(chat0["vault_only_count"], 0)
                self.assertNotIn("policy", chat0)
                self.assertNotIn("deleted_on_phone", chat0)
                self.assertNotIn("vault_status", chat0)

                # Legacy PATCH /api/chats/<jid> and POST /api/chats/bulk-policy are removed.
                bad_patch = urllib.request.Request(
                    f"{base}/api/chats/{jid_enc}",
                    data=json.dumps({"policy": "archive"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="PATCH",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_patch)
                self.assertIn(ctx.exception.code, (404, 405, 501))
                ctx.exception.close()

                # Import all media -> transitions to overlap=2, storage_status='safe_to_clear'
                imp_req = urllib.request.Request(
                    f"{base}/api/import",
                    data=json.dumps({"source_id": "snap-1", "password": "pw", "scope": "all"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(imp_req) as r:
                    self.assertTrue(json.loads(r.read())["started"])
                for _ in range(50):
                    with urllib.request.urlopen(f"{base}/api/import/status") as r:
                        imp = json.loads(r.read())
                    if not imp["running"]:
                        break
                    time.sleep(0.05)
                self.assertEqual(imp["done_files"], 2)

                # Zero out stale chats summary counters to prove 3-bucket SSOT ignores stale counters.
                vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
                vconn.execute(
                    "UPDATE chats SET media_count = 0, media_bytes = 0, extracted_media_count = 0, extracted_media_bytes = 0"
                )
                vconn.commit()
                vconn.close()

                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    payload1 = json.loads(r.read())
                chat1 = payload1["chats"][0]
                self.assertEqual(chat1["storage_status"], "safe_to_clear")
                self.assertEqual(chat1["vault_only_count"], 0)
                self.assertEqual(chat1["overlap_count"], 2)
                self.assertEqual(chat1["overlap_bytes"], sum(payload_sizes))
                self.assertEqual(chat1["new_on_iphone_count"], 0)
                self.assertEqual(chat1["on_computer_count"], 2)
                self.assertEqual(chat1["on_iphone_count"], 2)
                self.assertEqual(payload1["storage"]["safe_to_clear_chats"], 1)

                with urllib.request.urlopen(f"{base}/api/export/cleanup-checklist") as r:
                    checklist1 = r.read().decode("utf-8")
                self.assertIn("**Morgan Lee**", checklist1)
                self.assertIn("**2** file(s)", checklist1)

                # Backup 2 (2026-02-01): Manifest.db retains only 1 of the 2 photos -> partial vault_only=1, overlap=1.
                db2 = root / "chat2.sqlite"
                _make_synthetic_chat_db(
                    db2,
                    sessions=[(1, jid, "Morgan Lee")],
                    messages=[
                        (2, 1, "P2", t0 + 10, 0, jid, 1, None, ("Media/a/p2.jpg", None, "image/jpeg", None, None)),
                    ],
                )
                man2 = root / "man2.sqlite"
                _make_manifest_db(man2, [items[1]])
                ingest_from_decrypted_files(
                    vault_dir=vault_dir,
                    source_id="snap-2",
                    label="Backup Feb",
                    source_uri=str(backup_dir),
                    chat_db_path=db2,
                    manifest_db_path=man2,
                    manifest_plist_path=plist_path,
                    snapshot_date="2026-02-01",
                )
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chat2 = json.loads(r.read())["chats"][0]
                self.assertEqual(chat2["storage_status"], "safe_to_clear")
                self.assertEqual(chat2["vault_only_count"], 1)
                self.assertEqual(chat2["overlap_count"], 1)
                self.assertEqual(chat2["new_on_iphone_count"], 0)
                self.assertEqual(chat2["on_computer_count"], 2)
                self.assertEqual(chat2["on_iphone_count"], 1)

                with urllib.request.urlopen(f"{base}/api/export/cleanup-checklist") as r:
                    checklist2 = r.read().decode("utf-8")
                self.assertIn("**Morgan Lee**", checklist2)
                self.assertIn("**1** file(s)", checklist2)

                # Backup 3 (2026-03-01): Manifest.db has neither photo -> full vault_only=2, overlap=0.
                db3 = root / "chat3.sqlite"
                _make_synthetic_chat_db(
                    db3,
                    sessions=[(1, jid, "Morgan Lee")],
                    messages=[(3, 1, "TXT", t0 + 20, 0, jid, 0, "Media cleared", None)],
                )
                man3 = root / "man3.sqlite"
                _make_manifest_db(man3, [])
                ingest_from_decrypted_files(
                    vault_dir=vault_dir,
                    source_id="snap-3",
                    label="Backup Mar",
                    source_uri=str(backup_dir),
                    chat_db_path=db3,
                    manifest_db_path=man3,
                    manifest_plist_path=plist_path,
                    snapshot_date="2026-03-01",
                )
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chat3 = json.loads(r.read())["chats"][0]
                self.assertEqual(chat3["storage_status"], "vault_only")
                self.assertEqual(chat3["vault_only_count"], 2)
                self.assertEqual(chat3["overlap_count"], 0)
                self.assertEqual(chat3["new_on_iphone_count"], 0)
                self.assertEqual(chat3["on_computer_count"], 2)
                self.assertEqual(chat3["on_iphone_count"], 0)

                with urllib.request.urlopen(f"{base}/api/status") as r:
                    st3 = json.loads(r.read())
                self.assertEqual(st3["storage"]["vault_only_chats"], 1)
                self.assertEqual(st3["storage"]["safe_to_clear_chats"], 0)

                with urllib.request.urlopen(f"{base}/api/export/cleanup-checklist") as r:
                    checklist3 = r.read().decode("utf-8")
                self.assertNotIn("**Morgan Lee**", checklist3)
            finally:
                server.shutdown()
                server.server_close()

    def test_addressbook_and_lid_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))

            ab_path = root / "AddressBook.sqlitedb"
            ab_conn = sqlite3.connect(str(ab_path))
            ab_conn.executescript(
                """
                CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Middle TEXT, Last TEXT, Organization TEXT, Nickname TEXT);
                CREATE TABLE ABMultiValue (record_id INTEGER, property INTEGER, value TEXT);
                """
            )
            ab_conn.execute("INSERT INTO ABPerson VALUES (1, 'Taylor', NULL, 'Brooks', NULL, NULL)")
            ab_conn.execute("INSERT INTO ABMultiValue VALUES (1, 3, '+1 (555) 010-9999')")
            ab_conn.commit()
            ab_conn.close()

            lid_path = root / "LID.sqlite"
            lconn = sqlite3.connect(str(lid_path))
            lconn.execute("CREATE TABLE ZWAIDENTIFIERMAPPING (ZLID TEXT, ZPNJID TEXT)")
            lconn.execute("INSERT INTO ZWAIDENTIFIERMAPPING VALUES ('999000111@lid', '15550109999@s.whatsapp.net')")
            lconn.commit()
            lconn.close()

            t0 = 1767225600 - CORE_DATA_EPOCH
            lid_jid = "999000111@lid"
            grp_jid = "15550109999-456@g.us"
            chat_db = root / "chat.sqlite"
            _make_synthetic_chat_db(
                chat_db,
                sessions=[
                    (1, lid_jid, "+1 555 010 9999"),
                    (2, grp_jid, "Book Club"),
                ],
                messages=[
                    (1, 1, "DM-1", t0, 0, lid_jid, 0, "Hey via LID", None),
                    (2, 2, "GRP-1", t0 + 5, 0, lid_jid, 0, "Group note", None),
                ],
            )
            man = root / "man.sqlite"
            _make_manifest_db(man, [])

            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="s-lid",
                label="S-LID",
                source_uri=str(root),
                chat_db_path=chat_db,
                manifest_db_path=man,
                manifest_plist_path=plist_path,
                addressbook_db_path=ab_path,
                lid_db_path=lid_path,
            )

            vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
            contact_row = vconn.execute("SELECT display_name FROM contacts WHERE jid = ?", (lid_jid,)).fetchone()
            vconn.close()
            self.assertIsNotNone(contact_row)
            self.assertEqual(contact_row[0], "Taylor Brooks")

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    by_jid = {c["chat_jid"]: c for c in json.loads(r.read())["chats"]}
                self.assertEqual(by_jid[lid_jid]["display_name"], "Taylor Brooks")

                grp_enc = urllib.parse.quote(grp_jid, safe="")
                with urllib.request.urlopen(f"{base}/api/chats/{grp_enc}/messages") as r:
                    gmsgs = json.loads(r.read())["messages"]
                self.assertEqual(gmsgs[0]["sender_name"], "Taylor Brooks")
            finally:
                server.shutdown()
                server.server_close()

    def test_chat_info_media_links_docs_starred_and_preview(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))

            t0 = 1767225600 - CORE_DATA_EPOCH
            jid = "15550104444@s.whatsapp.net"
            db = root / "chat.sqlite"
            _make_synthetic_chat_db(
                db,
                sessions=[(1, jid, "Casey Quinn")],
                messages=[
                    (1, 1, "ST-PHOTO", t0, 0, jid, 1, None, ("Media/a/photo.jpg", None, "image/jpeg", None, None)),
                    (2, 1, "ST-DOC", t0 + 10, 0, jid, 8, None, ("Media/a/spec.pdf", "spec.pdf", "application/pdf", None, None)),
                    (3, 1, "ST-LINK", t0 + 20, 0, jid, 0, "Check https://example.com/guide out", None),
                    (4, 1, "ST-STAR", t0 + 30, 0, jid, 0, "Important reminder", None),
                    (5, 1, "ST-UNDOWNLOADED", t0 + 40, 0, jid, 1, None, (None, None, "image/jpeg", None, None)),
                ],
            )
            cconn = sqlite3.connect(str(db))
            cconn.execute("UPDATE ZWAMESSAGE SET ZSTARRED = 1 WHERE ZSTANZAID = 'ST-STAR'")
            cconn.execute("INSERT INTO ZWAMESSAGEDATAITEM VALUES (3, 'Guide Title', 'Guide Summary')")
            cconn.commit()
            cconn.close()

            man = root / "man.sqlite"
            _make_manifest_db(
                man,
                [
                    ("cc" + "1" * 38, "Message/Media/a/photo.jpg", 100, None),
                    ("dd" + "2" * 38, "Message/Media/a/spec.pdf", 200, None),
                ],
            )
            ingest_from_decrypted_files(vault_dir, "s1", "S1", str(root), db, man, plist_path)

            sha_photo = hashlib.sha256(b"SYNTHETIC_PHOTO").hexdigest()
            vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
            vconn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) VALUES (?, '.jpg', 'image/jpeg', 15, ?, 's1')",
                (sha_photo, f"{sha_photo[:2]}/{sha_photo}.jpg"),
            )
            vconn.execute(
                "UPDATE messages SET media_sha256 = ? WHERE stanza_id = 'ST-PHOTO'",
                (sha_photo,),
            )
            vconn.commit()
            vconn.close()

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            jid_enc = urllib.parse.quote(jid, safe="")
            try:
                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    chats = json.loads(r.read())["chats"]
                self.assertEqual(len(chats), 1)
                self.assertTrue(chats[0]["last_message_preview"])

                with urllib.request.urlopen(f"{base}/api/chats/{jid_enc}/info") as r:
                    info = json.loads(r.read())
                self.assertEqual(
                    info["counts"],
                    {
                        "media": 1,
                        "media_vault": 1,
                        "media_backup": 1,
                        "media_not_downloaded": 1,
                        "links": 1,
                        "docs": 1,
                        "docs_vault": 0,
                        "docs_backup": 1,
                        "docs_not_downloaded": 0,
                        "starred": 1,
                    },
                )
                self.assertEqual(len(info["media_preview"]), 1)
                self.assertEqual(info["media_preview"][0]["stanza_id"], "ST-PHOTO")

                for tab, expected_stanza in (("media", "ST-PHOTO"), ("links", "ST-LINK"), ("docs", "ST-DOC")):
                    with urllib.request.urlopen(f"{base}/api/chats/{jid_enc}/media?tab={tab}") as r:
                        tab_data = json.loads(r.read())
                    self.assertEqual([it["stanza_id"] for it in tab_data["items"]], [expected_stanza])

                with urllib.request.urlopen(f"{base}/api/chats/{jid_enc}/starred") as r:
                    starred_data = json.loads(r.read())
                self.assertEqual([it["stanza_id"] for it in starred_data["items"]], ["ST-STAR"])
            finally:
                server.shutdown()
                server.server_close()

    def test_seed_from_existing_vault(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_vault = root / "old_vault"
            new_vault = root / "new_vault"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))

            t0 = 1767225600 - CORE_DATA_EPOCH
            jid = "15550105555@s.whatsapp.net"
            db = root / "chat.sqlite"
            _make_synthetic_chat_db(
                db,
                sessions=[(1, jid, "Riley Stone")],
                messages=[
                    (1, 1, "SEED-1", t0, 0, jid, 1, None, ("Media/a/seed.jpg", None, "image/jpeg", None, None)),
                ],
            )
            man = root / "man.sqlite"
            _make_manifest_db(man, [("ee" + "3" * 38, "Message/Media/a/seed.jpg", 42, None)])

            ingest_from_decrypted_files(old_vault, "s1", "S1", str(root), db, man, plist_path)
            ingest_from_decrypted_files(new_vault, "s1", "S1", str(root), db, man, plist_path)

            payload = b"\xff\xd8\xff\xe0SEED_IMAGE_BYTES"
            sha = hashlib.sha256(payload).hexdigest()
            rel_disk = f"{sha[:2]}/{sha}.jpg"
            src_media = old_vault / "media" / rel_disk
            src_media.parent.mkdir(parents=True, exist_ok=True)
            src_media.write_bytes(payload)

            oconn = sqlite3.connect(str(old_vault / "vault.sqlite"))
            oconn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) VALUES (?, '.jpg', 'image/jpeg', ?, ?, 's1')",
                (sha, len(payload), rel_disk),
            )
            oconn.execute("UPDATE messages SET media_sha256 = ?, media_size = ? WHERE stanza_id = 'SEED-1'", (sha, len(payload)))
            oconn.commit()
            oconn.close()
            old_sqlite_bytes = (old_vault / "vault.sqlite").read_bytes()

            stats = seed_from_existing_vault(old_vault, new_vault)
            self.assertEqual(stats["blobs"], 1)
            self.assertEqual(stats["files_copied"], 1)
            self.assertEqual(stats["messages"], 1)

            # Source vault remains unmodified.
            self.assertEqual((old_vault / "vault.sqlite").read_bytes(), old_sqlite_bytes)
            self.assertEqual(src_media.read_bytes(), payload)

            dst_media = new_vault / "media" / rel_disk
            self.assertTrue(dst_media.is_file())
            self.assertEqual(dst_media.read_bytes(), payload)

            nconn = sqlite3.connect(str(new_vault / "vault.sqlite"))
            blob_row = nconn.execute("SELECT sha256, rel_disk_path FROM media_blobs WHERE sha256 = ?", (sha,)).fetchone()
            msg_row = nconn.execute("SELECT media_sha256 FROM messages WHERE stanza_id = 'SEED-1'").fetchone()
            nconn.close()
            self.assertEqual(blob_row, (sha, rel_disk))
            self.assertEqual(msg_row, (sha,))

    def test_decode_plus_base64_member_names(self) -> None:
        import base64
        from wa_vault.ingest import _decode_encoded_name

        # Field 1 UTF-8 name + field 2 timestamp varint (both padded and unpadded)
        with_name = "+" + base64.b64encode(
            _proto_bytes(1, b"Alex Parent") + _proto_varint(2, 1787576208)
        ).decode("ascii")
        # Empty field 1 + varints (e.g. '+CgAQ06bAzAYgAQ==')
        empty_name = "+" + base64.b64encode(
            _proto_bytes(1, b"") + _proto_varint(2, 1700000000) + _proto_varint(4, 1)
        ).decode("ascii")
        # Unpadded varint-only metadata (e.g. '+EAAYACAA')
        varint_only = "+" + base64.b64encode(
            _proto_varint(2, 0) + _proto_varint(3, 0) + _proto_varint(4, 0)
        ).decode("ascii")

        self.assertEqual(_decode_encoded_name(with_name), "Alex Parent")
        self.assertIsNone(_decode_encoded_name(empty_name))
        self.assertIsNone(_decode_encoded_name(varint_only))
        self.assertIsNone(_decode_encoded_name("+EAA="))
        self.assertEqual(_decode_encoded_name("+1 555 010 1234"), "+1 555 010 1234")
        self.assertEqual(_decode_encoded_name("Sam Chen"), "Sam Chen")

    def test_account_identity_detection_and_merge_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_a = root / "vault_a"
            vault_b = root / "vault_b"
            plist_path = root / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("pw", {3: os.urandom(32)}))
            man = root / "man.sqlite"
            _make_manifest_db(man, [])

            t0 = 1767225600 - CORE_DATA_EPOCH
            peer1 = "15550103333@s.whatsapp.net"
            peer2 = "15550104444@s.whatsapp.net"

            def _add_tojid(db_path: Path, to_jids: dict[int, str]) -> None:
                c = sqlite3.connect(str(db_path))
                c.execute("ALTER TABLE ZWAMESSAGE ADD COLUMN ZTOJID TEXT")
                for pk, tjid in to_jids.items():
                    c.execute("UPDATE ZWAMESSAGE SET ZTOJID = ? WHERE Z_PK = ?", (tjid, pk))
                c.commit()
                c.close()

            # 1. Backup 1 for account 15550101111 (with :0 device suffix on ZTOJID)
            db1 = root / "chat1.sqlite"
            _make_synthetic_chat_db(
                db1,
                sessions=[(1, peer1, "Jordan Lee")],
                messages=[
                    (1, 1, "ACCT1-1", t0, 0, peer1, 0, "Hi there", None),
                ],
            )
            _add_tojid(db1, {1: "15550101111:0@s.whatsapp.net"})

            stats1 = ingest_from_decrypted_files(vault_a, "src-1", "Backup 1", str(root), db1, man, plist_path)
            self.assertEqual(stats1["account_jid"], "15550101111@s.whatsapp.net")
            self.assertEqual(stats1["account_phone"], "+15550101111")

            vconn = sqlite3.connect(str(vault_a / "vault.sqlite"))
            src_row = vconn.execute("SELECT account_jid FROM sources WHERE source_id = 'src-1'").fetchone()
            vconn.close()
            self.assertEqual(src_row, ("15550101111@s.whatsapp.net",))

            # Verify /api/status and /api/sources expose account_jid and account_phone
            server = create_server(vault_a, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                with urllib.request.urlopen(f"{base}/api/status") as r:
                    st = json.loads(r.read())
                self.assertEqual(st["account_jid"], "15550101111@s.whatsapp.net")
                self.assertEqual(st["account_phone"], "+15550101111")

                with urllib.request.urlopen(f"{base}/api/sources") as r:
                    srcs = json.loads(r.read())
                self.assertEqual(srcs["vault_account_phone"], "+15550101111")
                self.assertEqual(srcs["sources"][0]["account_jid"], "15550101111@s.whatsapp.net")
                self.assertEqual(srcs["sources"][0]["account_phone"], "+15550101111")
            finally:
                server.shutdown()
                server.server_close()

            # 2. Merging a second backup from the SAME account succeeds
            db_same = root / "chat_same.sqlite"
            _make_synthetic_chat_db(
                db_same,
                sessions=[(1, peer1, "Jordan Lee")],
                messages=[
                    (1, 1, "ACCT1-2", t0 + 60, 0, peer1, 0, "Follow-up", None),
                ],
            )
            _add_tojid(db_same, {1: "15550101111@s.whatsapp.net"})
            stats2 = ingest_from_decrypted_files(vault_a, "src-2", "Backup 2", str(root), db_same, man, plist_path)
            self.assertEqual(stats2["account_jid"], "15550101111@s.whatsapp.net")

            # Snapshot vault_a counts before mismatch tests
            vconn = sqlite3.connect(str(vault_a / "vault.sqlite"))
            before_counts = (
                vconn.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM chats").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            )
            vconn.close()
            self.assertEqual(before_counts, (2, 1, 2))

            # 3. Merging a backup from a DIFFERENT account raises AccountMismatchError and leaves vault unchanged
            db_diff = root / "chat_diff.sqlite"
            _make_synthetic_chat_db(
                db_diff,
                sessions=[(1, peer2, "Morgan Reed")],
                messages=[
                    (1, 1, "ACCT2-1", t0 + 120, 0, peer2, 0, "Wrong account", None),
                ],
            )
            _add_tojid(db_diff, {1: "15550102222:0@s.whatsapp.net"})
            with self.assertRaises(AccountMismatchError):
                ingest_from_decrypted_files(vault_a, "src-diff", "Other Account", str(root), db_diff, man, plist_path)

            # Also verify account_phone cannot override a detected mismatch
            with self.assertRaises(AccountMismatchError):
                ingest_from_decrypted_files(
                    vault_a,
                    "src-diff",
                    "Other Account",
                    str(root),
                    db_diff,
                    man,
                    plist_path,
                    account_phone="+1 555 010 1111",
                )

            vconn = sqlite3.connect(str(vault_a / "vault.sqlite"))
            after_counts = (
                vconn.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM chats").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            )
            vconn.close()
            self.assertEqual(after_counts, before_counts)

            # 4. Merging an unidentified backup (no ZTOJID) into an identified vault raises AccountMismatchError
            db_unid = root / "chat_unid.sqlite"
            _make_synthetic_chat_db(
                db_unid,
                sessions=[(1, peer2, "Unknown")],
                messages=[
                    (1, 1, "UNID-1", t0 + 180, 0, peer2, 0, "Unidentified", None),
                ],
            )
            with self.assertRaises(AccountMismatchError):
                ingest_from_decrypted_files(vault_a, "src-unid", "Unidentified", str(root), db_unid, man, plist_path)

            vconn = sqlite3.connect(str(vault_a / "vault.sqlite"))
            after_unid_counts = (
                vconn.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM chats").fetchone()[0],
                vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            )
            vconn.close()
            self.assertEqual(after_unid_counts, before_counts)

            # 5. seed_from_existing_vault() raises AccountMismatchError across different accounts
            ingest_from_decrypted_files(vault_b, "src-b", "Account B", str(root), db_diff, man, plist_path)
            with self.assertRaises(AccountMismatchError):
                seed_from_existing_vault(vault_a, vault_b)

    def test_transport_iter_files_and_batched_import(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            backup_dir = root / "backup"
            backup_dir.mkdir()

            class3_key = os.urandom(32)
            plist_path = backup_dir / "Manifest.plist"
            plist_path.write_bytes(_make_manifest_plist("batch-pw", {3: class3_key}))

            manifest_entries = []
            payloads_by_stanza: dict[str, bytes] = {}
            msgs = []
            t0 = 1767225600 - CORE_DATA_EPOCH
            jid = "15550106666@s.whatsapp.net"
            for i in range(5):
                payload = f"SYNTHETIC_MEDIA_{i}_".encode() + os.urandom(256)
                fk = os.urandom(32)
                wfk = struct.pack("<I", 3) + aes_key_wrap(class3_key, fk)
                fid = f"{i + 10:02x}" + "b" * 38
                enc_p = backup_dir / fid[:2] / fid
                enc_p.parent.mkdir(parents=True, exist_ok=True)
                enc_p.write_bytes(_aes_cbc_encrypt(fk, payload))
                rel = f"Message/Media/a/img_{i}.jpg"
                manifest_entries.append((fid, rel, len(payload), wfk))
                stanza = f"BATCH-{i}"
                payloads_by_stanza[stanza] = payload
                msgs.append(
                    (i + 1, 1, stanza, t0 + i * 10, 0, jid, 1, None, (f"Media/a/img_{i}.jpg", None, "image/jpeg", None, None))
                )

            # Verify LocalBackupTransport.iter_files handles present and missing files.
            with LocalBackupTransport(backup_dir) as tr:
                present_rel = f"{manifest_entries[0][0][:2]}/{manifest_entries[0][0]}"
                missing_rel = "ff/" + "f" * 40
                results = []
                for rpath, stream, err in tr.iter_files([present_rel, missing_rel]):
                    results.append((rpath, stream.read() if stream is not None else None, err))
                self.assertEqual(results[0][0], present_rel)
                self.assertIsNotNone(results[0][1])
                self.assertIsNone(results[0][2])
                self.assertEqual(results[1][0], missing_rel)
                self.assertIsNone(results[1][1])
                self.assertIsNotNone(results[1][2])

            db = root / "chat.sqlite"
            _make_synthetic_chat_db(db, sessions=[(1, jid, "Jamie Fox")], messages=msgs)
            man = root / "man.sqlite"
            _make_manifest_db(man, manifest_entries)
            ingest_from_decrypted_files(vault_dir, "src-batch", "Batch", str(backup_dir), db, man, plist_path)

            mgr = ImportManager(vault_dir)
            res = mgr.start("src-batch", password="batch-pw", scope="all")
            self.assertTrue(res["started"])
            self.assertEqual(res["total_files"], 5)

            for _ in range(100):
                st = mgr.status()
                if not st["running"]:
                    break
                time.sleep(0.02)
            self.assertFalse(st["running"])
            self.assertEqual(st["done_files"], 5)
            self.assertEqual(st["errors"], [])
            self.assertIn("files_per_sec", st)
            self.assertIn("bytes_per_sec", st)
            self.assertGreater(st["files_per_sec"], 0.0)
            self.assertGreater(st["bytes_per_sec"], 0.0)

            vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
            rows = vconn.execute("SELECT stanza_id, media_sha256 FROM messages").fetchall()
            vconn.close()
            by_stanza = dict(rows)
            for stanza, payload in payloads_by_stanza.items():
                self.assertEqual(by_stanza[stanza], hashlib.sha256(payload).hexdigest())

    def test_fs_list_and_add_source_endpoint(self) -> None:
        import datetime as dt

        def _build_encrypted_backup(
            parent_dir: Path,
            name: str,
            password: str,
            device_name: str,
            udid: str,
            account_to_jid: str,
            peer_jid: str,
            stanza_id: str,
        ) -> Path:
            bdir = parent_dir / name
            bdir.mkdir(parents=True)
            class3_key = os.urandom(32)
            manifest_db_key = os.urandom(32)
            wrapped_mkey = struct.pack("<I", 3) + aes_key_wrap(class3_key, manifest_db_key)
            (bdir / "Manifest.plist").write_bytes(
                _make_manifest_plist(password, {3: class3_key}, manifest_key=wrapped_mkey)
            )
            (bdir / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "Device Name": device_name,
                        "Unique Identifier": udid,
                        "Last Backup Date": dt.datetime(2026, 4, 1, 12, 0, 0),
                    },
                    fmt=plistlib.FMT_BINARY,
                )
            )

            t0 = 1767225600 - CORE_DATA_EPOCH
            chat_plain = bdir / "_plain_chat.sqlite"
            _make_synthetic_chat_db(
                chat_plain,
                sessions=[(1, peer_jid, "Synthetic Contact")],
                messages=[(1, 1, stanza_id, t0, 0, peer_jid, 0, "Hello backup", None)],
            )
            cc = sqlite3.connect(str(chat_plain))
            cc.execute("ALTER TABLE ZWAMESSAGE ADD COLUMN ZTOJID TEXT")
            cc.execute("UPDATE ZWAMESSAGE SET ZTOJID = ? WHERE Z_PK = 1", (account_to_jid,))
            cc.commit()
            cc.close()
            chat_bytes = chat_plain.read_bytes()
            chat_plain.unlink()

            chat_fk = os.urandom(32)
            wrapped_chat_fk = struct.pack("<I", 3) + aes_key_wrap(class3_key, chat_fk)
            chat_fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-ChatStorage.sqlite".encode()).hexdigest()
            chat_enc_path = bdir / chat_fid[:2] / chat_fid
            chat_enc_path.parent.mkdir(parents=True, exist_ok=True)
            chat_enc_path.write_bytes(_aes_cbc_encrypt(chat_fk, chat_bytes))

            man_plain = bdir / "_plain_man.sqlite"
            _make_manifest_db(man_plain, [(chat_fid, "ChatStorage.sqlite", len(chat_bytes), wrapped_chat_fk)])
            man_bytes = man_plain.read_bytes()
            man_plain.unlink()
            (bdir / "Manifest.db").write_bytes(_aes_cbc_encrypt(manifest_db_key, man_bytes))
            return bdir

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            vault_dir.mkdir()
            backups_root = root / "backups"
            b1 = _build_encrypted_backup(
                backups_root,
                "device-a",
                "secret-a",
                "SynthPhone A",
                "ABCDEF0123456789",
                "15550101111:0@s.whatsapp.net",
                "15550107777@s.whatsapp.net",
                "FS-1",
            )
            b2 = _build_encrypted_backup(
                backups_root,
                "device-b",
                "secret-b",
                "SynthPhone B",
                "FEDCBA9876543210",
                "15550102222:0@s.whatsapp.net",
                "15550108888@s.whatsapp.net",
                "FS-2",
            )

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) GET /api/fs/list lists synthetic backup dirs with metadata
                qs = urllib.parse.urlencode({"path": str(backups_root)})
                with urllib.request.urlopen(f"{base}/api/fs/list?{qs}") as r:
                    listing = json.loads(r.read())
                self.assertEqual(listing["path"], str(backups_root.resolve()))
                self.assertFalse(listing["is_backup"])
                self.assertTrue(isinstance(listing["quick_roots"], list))
                by_name = {e["name"]: e for e in listing["entries"]}
                self.assertTrue(by_name["device-a"]["is_backup"])
                self.assertTrue(by_name["device-a"]["is_encrypted"])
                self.assertEqual(by_name["device-a"]["device_name"], "SynthPhone A")
                self.assertEqual(by_name["device-a"]["last_backup_date"], "2026-04-01T12:00:00Z")
                from wa_vault.crypto import read_backup_metadata
                self.assertEqual(read_backup_metadata(b1)["last_backup_date"], "2026-04-01T12:00:00Z")

                # 2) POST /api/sources/add with wrong password -> 401
                bad_req = urllib.request.Request(
                    f"{base}/api/sources/add",
                    data=json.dumps({"uri": str(b1), "password": "wrong"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # 3) POST /api/sources/add with valid password -> 200
                ok_req = urllib.request.Request(
                    f"{base}/api/sources/add",
                    data=json.dumps({"uri": str(b1), "password": "secret-a", "label": "Phone A"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(ok_req) as r:
                    self.assertEqual(r.status, 200)
                    added = json.loads(r.read())
                self.assertEqual(added["source_id"], "abcdef012345-2026-04-01T12:00:00Z")
                self.assertEqual(added["label"], "Phone A")
                self.assertEqual(added["stats"]["messages"], 1)
                self.assertEqual(added["stats"]["account_jid"], "15550101111@s.whatsapp.net")

                # 4) POST /api/sources/add with different WhatsApp account -> 409
                diff_req = urllib.request.Request(
                    f"{base}/api/sources/add",
                    data=json.dumps({"uri": str(b2), "password": "secret-b"}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(diff_req)
                self.assertEqual(ctx.exception.code, 409)
                ctx.exception.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_bulk_chats_import_auto_import_and_watched_backup_check(self) -> None:
        import datetime as dt

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_dir = root / "vault"
            vault_dir.mkdir()
            backups_root = root / "backups"

            def _make_full_backup(
                folder_name: str,
                password: str,
                udid: str,
                snap_dt: dt.datetime,
                account_to_jid: str,
                sessions: list[tuple[int, str, str]],
                msgs_spec: list[tuple[int, int, str, str, bytes]],
            ) -> tuple[Path, dict[str, bytes]]:
                bdir = backups_root / folder_name
                bdir.mkdir(parents=True)
                class3_key = os.urandom(32)
                m_key = os.urandom(32)
                wrapped_mkey = struct.pack("<I", 3) + aes_key_wrap(class3_key, m_key)
                (bdir / "Manifest.plist").write_bytes(
                    _make_manifest_plist(password, {3: class3_key}, manifest_key=wrapped_mkey)
                )
                (bdir / "Info.plist").write_bytes(
                    plistlib.dumps(
                        {
                            "Device Name": "SynthPhone",
                            "Unique Identifier": udid,
                            "Last Backup Date": snap_dt,
                        },
                        fmt=plistlib.FMT_BINARY,
                    )
                )
                t0 = 1767225600 - CORE_DATA_EPOCH
                chat_msgs = []
                man_entries = []
                payload_map: dict[str, bytes] = {}
                for pk, chat_pk, stanza, rel, payload in msgs_spec:
                    fk = os.urandom(32)
                    wfk = struct.pack("<I", 3) + aes_key_wrap(class3_key, fk)
                    fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-Message/{rel}".encode()).hexdigest()
                    enc_p = bdir / fid[:2] / fid
                    enc_p.parent.mkdir(parents=True, exist_ok=True)
                    enc_p.write_bytes(_aes_cbc_encrypt(fk, payload))
                    man_entries.append((fid, f"Message/{rel}", len(payload), wfk))
                    payload_map[stanza] = payload
                    peer_jid = next(s[1] for s in sessions if s[0] == chat_pk)
                    chat_msgs.append((pk, chat_pk, stanza, t0 + pk * 10, 0, peer_jid, 1, None, (rel, None, "image/jpeg", None, None)))

                chat_plain = bdir / "_chat.sqlite"
                _make_synthetic_chat_db(chat_plain, sessions=sessions, messages=chat_msgs)
                cc = sqlite3.connect(str(chat_plain))
                cc.execute("ALTER TABLE ZWAMESSAGE ADD COLUMN ZTOJID TEXT")
                cc.execute("UPDATE ZWAMESSAGE SET ZTOJID = ?", (account_to_jid,))
                cc.commit()
                cc.close()
                chat_bytes = chat_plain.read_bytes()
                chat_plain.unlink()

                chat_fk = os.urandom(32)
                w_chat_fk = struct.pack("<I", 3) + aes_key_wrap(class3_key, chat_fk)
                chat_fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-ChatStorage.sqlite".encode()).hexdigest()
                chat_enc = bdir / chat_fid[:2] / chat_fid
                chat_enc.parent.mkdir(parents=True, exist_ok=True)
                chat_enc.write_bytes(_aes_cbc_encrypt(chat_fk, chat_bytes))
                man_entries.append((chat_fid, "ChatStorage.sqlite", len(chat_bytes), w_chat_fk))

                man_plain = bdir / "_man.sqlite"
                _make_manifest_db(man_plain, man_entries)
                man_bytes = man_plain.read_bytes()
                man_plain.unlink()
                (bdir / "Manifest.db").write_bytes(_aes_cbc_encrypt(m_key, man_bytes))
                return bdir, payload_map

            jid_a = "15550101010@s.whatsapp.net"
            jid_b = "15550102020@s.whatsapp.net"
            jid_c = "15550103030@s.whatsapp.net"
            b1, _ = _make_full_backup(
                "snap-jan",
                "pw-1",
                "UDID-WATCH-0001",
                dt.datetime(2026, 1, 15, 10, 0, 0),
                "15550109000:0@s.whatsapp.net",
                [(1, jid_a, "Chat A"), (2, jid_b, "Chat B"), (3, jid_c, "Chat C")],
                [
                    (1, 1, "BULK-A", "Media/a/a.jpg", b"\xff\xd8\xff\xe0A" + os.urandom(64)),
                    (2, 2, "BULK-B", "Media/a/b.jpg", b"\xff\xd8\xff\xe0B" + os.urandom(64)),
                    (3, 3, "BULK-C", "Media/a/c.jpg", b"\xff\xd8\xff\xe0C" + os.urandom(64)),
                ],
            )
            # Second backup from same UDID (newer date) sitting in backups_root container
            b2, payloads_b2 = _make_full_backup(
                "snap-feb",
                "pw-2",
                "UDID-WATCH-0001",
                dt.datetime(2026, 2, 20, 10, 0, 0),
                "15550109000:0@s.whatsapp.net",
                [(1, jid_a, "Chat A")],
                [(1, 1, "AUTO-A", "Media/a/a2.jpg", b"\xff\xd8\xff\xe0A2" + os.urandom(64))],
            )
            # Third backup from a different UDID (new_backup)
            b3, _ = _make_full_backup(
                "snap-other",
                "pw-3",
                "UDID-WATCH-9999",
                dt.datetime(2026, 3, 1, 10, 0, 0),
                "15550109000:0@s.whatsapp.net",
                [(1, jid_a, "Chat A")],
                [(1, 1, "NEW-A", "Media/a/a3.jpg", b"\xff\xd8\xff\xe0A3" + os.urandom(64))],
            )

            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) Add b1 (metadata only, auto_import_media=False)
                req1 = urllib.request.Request(
                    f"{base}/api/sources/add",
                    data=json.dumps({"uri": str(b1), "password": "pw-1", "auto_import_media": False}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req1) as r:
                    add1 = json.loads(r.read())
                self.assertNotIn("import_job", add1)
                sid1 = add1["source_id"]

                # 2) Direct checkbox bulk import for [jid_a, jid_c] only (skipping jid_b)
                bulk_req = urllib.request.Request(
                    f"{base}/api/import",
                    data=json.dumps({"source_id": sid1, "password": "pw-1", "scope": "chats", "chat_jids": [jid_a, jid_c]}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(bulk_req) as r:
                    bulk_res = json.loads(r.read())
                self.assertTrue(bulk_res["started"])
                self.assertEqual(bulk_res["total_files"], 2)
                for _ in range(50):
                    with urllib.request.urlopen(f"{base}/api/import/status") as r:
                        imp = json.loads(r.read())
                    if not imp["running"]:
                        break
                    time.sleep(0.05)
                self.assertEqual(imp["done_files"], 2)

                with urllib.request.urlopen(f"{base}/api/chats") as r:
                    by_jid = {c["chat_jid"]: c for c in json.loads(r.read())["chats"]}
                self.assertEqual(by_jid[jid_a]["storage_status"], "safe_to_clear")
                self.assertEqual(by_jid[jid_c]["storage_status"], "safe_to_clear")
                self.assertEqual(by_jid[jid_b]["storage_status"], "needs_import")

                # 2b) Full ascending & descending sort support for storage table columns
                def _sorted_names(sort_key: str) -> list[str]:
                    with urllib.request.urlopen(f"{base}/api/chats?sort={sort_key}") as r:
                        return [c["display_name"] for c in json.loads(r.read())["chats"]]

                self.assertEqual(_sorted_names("name_asc"), ["Chat A", "Chat B", "Chat C"])
                self.assertEqual(_sorted_names("name_desc"), ["Chat C", "Chat B", "Chat A"])
                self.assertEqual(_sorted_names("overlap_desc")[0:2], ["Chat C", "Chat A"])
                self.assertEqual(_sorted_names("overlap_asc")[0], "Chat B")
                self.assertEqual(_sorted_names("new_backup_desc")[0], "Chat B")
                self.assertEqual(_sorted_names("new_iphone_desc")[0], "Chat B")
                self.assertEqual(_sorted_names("status_asc"), ["Chat A", "Chat C", "Chat B"])
                self.assertEqual(_sorted_names("status_desc"), ["Chat B", "Chat C", "Chat A"])

                # 3) Add backups_root + an offline watch path, then check GET /api/backups/check
                vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
                vconn.execute("INSERT INTO watch_paths (uri, label, added_at) VALUES (?, 'Backups Folder', '2026-01-01T00:00:00Z')", (str(backups_root),))
                vconn.execute("INSERT INTO watch_paths (uri, label, added_at) VALUES (?, 'Missing Drive', '2026-01-01T00:00:00Z')", (str(root / "missing-drive"),))
                vconn.commit()
                vconn.close()

                with urllib.request.urlopen(f"{base}/api/backups/check") as r:
                    chk = json.loads(r.read())
                by_uri = {b["uri"]: b for b in chk["backups"]}
                self.assertEqual(by_uri[str(b1.resolve())]["status"], "imported")
                self.assertEqual(by_uri[str(b2.resolve())]["status"], "updated_backup")
                self.assertEqual(by_uri[str(b3.resolve())]["status"], "new_backup")
                self.assertEqual(by_uri[str((root / "missing-drive").resolve())]["status"], "offline")
                self.assertGreaterEqual(chk["unimported_count"], 2)

                # 4) 1-step POST /api/sources/add with auto_import_media=True imports media immediately without re-prompting password
                req2 = urllib.request.Request(
                    f"{base}/api/sources/add",
                    data=json.dumps({"uri": str(b2), "password": "pw-2", "auto_import_media": True}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req2) as r:
                    add2 = json.loads(r.read())
                self.assertTrue(add2["import_job"]["started"])
                self.assertEqual(add2["import_job"]["total_files"], 1)
                for _ in range(50):
                    with urllib.request.urlopen(f"{base}/api/import/status") as r:
                        imp2 = json.loads(r.read())
                    if not imp2["running"]:
                        break
                    time.sleep(0.05)
                self.assertEqual(imp2["done_files"], 1)

                vconn = sqlite3.connect(str(vault_dir / "vault.sqlite"))
                sha_row = vconn.execute("SELECT media_sha256 FROM messages WHERE stanza_id = 'AUTO-A'").fetchone()
                vconn.close()
                self.assertEqual(sha_row, (hashlib.sha256(payloads_b2["AUTO-A"]).hexdigest(),))
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
