# SPDX-License-Identifier: LicenseRef-MITNC-1.1
"""Tests for layered backup vault + live macOS WhatsApp Desktop overlay SSOT."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import plistlib
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import wa_vault.desktop_sync as desktop_sync_mod
from wa_vault.desktop_sync import (
    WHATSAPP_DESKTOP_BUNDLE_ID,
    DesktopSyncManager,
    desktop_fingerprint,
    discover_whatsapp_desktop,
    ingest_from_desktop,
    launch_whatsapp_desktop,
    snapshot_desktop_dbs,
    trim_caught_up_overlay,
)
from wa_vault.ingest import (
    LIVE_DESKTOP_SOURCE_TYPE,
    WA_SHARED_DOMAIN,
    WA_SHARED_PLIST_REL,
    AccountMismatchError,
    ImportManager,
    ingest_from_backup_uri,
    ingest_from_decrypted_files,
    query_maintenance_stats,
    query_storage_breakdown,
)
from wa_vault.layered import LIVE_OVERLAY_SUBDIR, LayeredVaultReader
from wa_vault.locations import inspect_location
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.settings import AppSettings


def _make_mbfile_blob(size: int, protection_class: int = 0) -> bytes:
    payload = {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": plistlib.UID(1)},
        "$objects": [
            "$null",
            {
                "Size": size,
                "ProtectionClass": protection_class,
                "Mode": 0o100644,
            },
        ],
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_BINARY)


def _create_chat_db(
    path: Path,
    *,
    sessions: list[tuple[int, str, str]],
    messages: list[tuple],
    media_items: list[tuple] = (),
    wal_mode: bool = False,
    keep_open_wal: bool = False,
) -> sqlite3.Connection | None:
    conn = sqlite3.connect(str(path))
    if wal_mode:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executescript(
        """
        CREATE TABLE ZWACHATSESSION (
            Z_PK INTEGER PRIMARY KEY,
            ZCONTACTJID TEXT,
            ZPARTNERNAME TEXT,
            ZLASTMESSAGEDATE REAL,
            ZSESSIONTYPE INTEGER DEFAULT 0
        );
        CREATE TABLE ZWAMEDIAITEM (
            Z_PK INTEGER PRIMARY KEY,
            ZMEDIALOCALPATH TEXT,
            ZTITLE TEXT,
            ZVCARDSTRING TEXT,
            ZVCARDNAME TEXT,
            ZLATITUDE REAL,
            ZLONGITUDE REAL,
            ZMOVIEDURATION INTEGER,
            ZMETADATA BLOB
        );
        CREATE TABLE ZWAMESSAGE (
            Z_PK INTEGER PRIMARY KEY,
            ZCHATSESSION INTEGER,
            ZSTANZAID TEXT,
            ZMESSAGEDATE REAL,
            ZISFROMME INTEGER,
            ZFROMJID TEXT,
            ZTOJID TEXT,
            ZMESSAGETYPE INTEGER,
            ZGROUPEVENTTYPE INTEGER DEFAULT 0,
            ZTEXT TEXT,
            ZMEDIAITEM INTEGER,
            ZSTARRED INTEGER DEFAULT 0,
            ZPUSHNAME TEXT
        );
        CREATE TABLE ZWAPROFILEPUSHNAME (
            Z_PK INTEGER PRIMARY KEY,
            ZJID TEXT,
            ZPUSHNAME TEXT
        );
        """
    )
    conn.executemany(
        "INSERT INTO ZWACHATSESSION (Z_PK, ZCONTACTJID, ZPARTNERNAME, ZLASTMESSAGEDATE) VALUES (?, ?, ?, 100)",
        sessions,
    )
    if media_items:
        conn.executemany(
            "INSERT INTO ZWAMEDIAITEM (Z_PK, ZMEDIALOCALPATH, ZTITLE, ZVCARDSTRING) VALUES (?, ?, ?, ?)",
            media_items,
        )
    conn.executemany(
        """
        INSERT INTO ZWAMESSAGE (
            Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME,
            ZFROMJID, ZTOJID, ZMESSAGETYPE, ZTEXT, ZMEDIAITEM
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        messages,
    )
    conn.commit()
    if keep_open_wal:
        return conn
    conn.close()
    return None


def _create_lid_db(path: Path, pairs: list[tuple[str, str]]) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE ZWAZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZPHONENUMBER TEXT)"
    )
    for idx, (lid, phone) in enumerate(pairs, start=1):
        conn.execute(
            "INSERT INTO ZWAZACCOUNT (Z_PK, ZIDENTIFIER, ZPHONENUMBER) VALUES (?, ?, ?)",
            (idx, lid, phone),
        )
    conn.commit()
    conn.close()


def _create_contacts_db(path: Path, rows: list[tuple[str, str, str | None]] = ()) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE ZWAADDRESSBOOKCONTACT (Z_PK INTEGER PRIMARY KEY, ZFULLNAME TEXT, ZWHATSAPPID TEXT, ZLID TEXT, ZPHONENUMBER TEXT, ZABOUTTEXT TEXT)"
    )
    for idx, (full, wa_jid, lid) in enumerate(rows, start=1):
        conn.execute(
            "INSERT INTO ZWAADDRESSBOOKCONTACT (Z_PK, ZFULLNAME, ZWHATSAPPID, ZLID) VALUES (?, ?, ?, ?)",
            (idx, full, wa_jid, lid),
        )
    conn.commit()
    conn.close()


def _create_shared_plist(path: Path, own_jid: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps({"OwnJabberID": own_jid}, fmt=plistlib.FMT_BINARY))


def _create_ios_backup_fixture(
    backup_dir: Path,
    *,
    own_jid: str,
    sessions: list[tuple[int, str, str]],
    messages: list[tuple],
    media_items: list[tuple] = (),
    media_files: dict[str, bytes] = (),
    contacts_rows: list[tuple[str, str, str | None]] = (),
    lid_pairs: list[tuple[str, str]] = (),
) -> tuple[Path, Path, Path, Path, Path]:
    backup_dir.mkdir(parents=True, exist_ok=True)
    chat_db = backup_dir / "ChatStorage.sqlite"
    _create_chat_db(chat_db, sessions=sessions, messages=messages, media_items=media_items)
    contacts_db = backup_dir / "ContactsV2.sqlite"
    _create_contacts_db(contacts_db, contacts_rows)
    lid_db = backup_dir / "LID.sqlite"
    _create_lid_db(lid_db, lid_pairs)
    manifest_plist = backup_dir / "Manifest.plist"
    manifest_plist.write_bytes(plistlib.dumps({"IsEncrypted": False}, fmt=plistlib.FMT_BINARY))
    manifest_db = backup_dir / "Manifest.db"
    shared_plist = backup_dir / WA_SHARED_PLIST_REL
    _create_shared_plist(shared_plist, own_jid)
    all_manifest_files = dict(media_files)
    for rel_path, src_path in (
        ("ChatStorage.sqlite", chat_db),
        ("ContactsV2.sqlite", contacts_db),
        ("LID.sqlite", lid_db),
        (WA_SHARED_PLIST_REL, shared_plist),
    ):
        all_manifest_files[rel_path] = src_path.read_bytes()

    mconn = sqlite3.connect(str(manifest_db))
    mconn.execute(
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    for rel_path, content in all_manifest_files.items():
        fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-{rel_path}".encode("utf-8")).hexdigest()
        shard = backup_dir / fid[:2]
        shard.mkdir(parents=True, exist_ok=True)
        (shard / fid).write_bytes(content)
        mconn.execute(
            "INSERT INTO Files (fileID, domain, relativePath, flags, file) VALUES (?, ?, ?, 1, ?)",
            (fid, WA_SHARED_DOMAIN, rel_path, _make_mbfile_blob(len(content))),
        )
    mconn.commit()
    mconn.close()
    return chat_db, manifest_db, manifest_plist, contacts_db, lid_db


def _http_json(url: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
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


def _http_bytes(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read()


class DesktopSyncLayeredTests(unittest.TestCase):
    def test_wal_snapshot_and_desktop_only_user_journey(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            desk = root / "desktop"
            desk.mkdir()
            (desk / "consumer_version").write_text("2.26.49.75\n", encoding="utf-8")
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_lid_db(desk / "LID.sqlite", [("999000111@lid", "15550000002")])
            _create_contacts_db(desk / "ContactsV2.sqlite", [])

            photo_bytes = b"\xff\xd8\xff\xe0synthetic-desktop-jpeg"
            media_file = desk / "Message" / "Media" / "15550000002@s.whatsapp.net" / "a" / "b" / "pic.jpg"
            media_file.parent.mkdir(parents=True, exist_ok=True)
            media_file.write_bytes(photo_bytes)

            # Keep DB open in WAL mode with uncheckpointed rows living in -wal!
            live_conn = _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "+1 555 000 0002")],
                messages=[
                    (1, 1, "STZ-1", 100.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "hello desktop only", None),
                ],
                wal_mode=True,
                keep_open_wal=True,
            )
            assert live_conn is not None
            try:
                live_conn.execute(
                    "INSERT INTO ZWAMEDIAITEM (Z_PK, ZMEDIALOCALPATH, ZTITLE, ZVCARDSTRING) VALUES (1, ?, ?, ?)",
                    ("Media/15550000002@s.whatsapp.net/a/b/pic.jpg", "wal photo", "image/jpeg"),
                )
                live_conn.execute(
                    "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME, ZFROMJID, ZTOJID, ZMESSAGETYPE, ZTEXT, ZMEDIAITEM) "
                    "VALUES (2, 1, 'STZ-WAL', 110.0, 0, '999000111@lid', '15550000001@s.whatsapp.net', 1, NULL, 1)"
                )
                live_conn.commit()
                self.assertTrue((desk / "ChatStorage.sqlite-wal").stat().st_size > 0)

                info = discover_whatsapp_desktop(desk)
                self.assertTrue(info["available"])
                self.assertEqual(info["consumer_version"], "2.26.49.75")

                snap_dir = root / "snap"
                snaps = snapshot_desktop_dbs(desk, snap_dir)
                self.assertIsNotNone(snaps["chat_db"])
                self.assertTrue((snap_dir / "ChatStorage.sqlite-wal").is_file())

                # Empty vault_dir (Desktop-only user with NO iPhone Finder backup yet!)
                vault = root / "vault"
                vault.mkdir()
                res = ingest_from_desktop(vault, desk)
                self.assertEqual(res["source_type"], LIVE_DESKTOP_SOURCE_TYPE)
                self.assertEqual(res["messages"], 2)
                self.assertEqual(res["media_vaulted"], 1)
                # Archive vault.sqlite MUST NOT be created by live Desktop sync!
                self.assertFalse((vault / "vault.sqlite").exists())
                self.assertTrue((vault / LIVE_OVERLAY_SUBDIR / "vault.sqlite").is_file())
            finally:
                live_conn.close()

            expected_sha = hashlib.sha256(photo_bytes).hexdigest()
            loc_info = inspect_location(vault)
            self.assertTrue(loc_info["initialized"])
            self.assertTrue(loc_info["has_live_overlay"])
            self.assertTrue(loc_info["has_data"])
            self.assertEqual(loc_info["messages"], 2)

            server = create_server(vault, host="127.0.0.1", port=0, registry_path=root / "locations.json")
            port = server.server_address[1]
            server.vault_app.get_desktop_sync(vault).container_dir = desk  # type: ignore[attr-defined]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                st, status = _http_json(f"{base}/api/status")
                self.assertEqual(st, 200)
                self.assertTrue(status["vault_has_data"])
                self.assertEqual(status["messages"], 2)
                self.assertEqual(status["live_messages"], 2)
                self.assertEqual(status["desktop_only_messages"], 2)
                self.assertIsNone(status["latest_backup"])

                st, chats_res = _http_json(f"{base}/api/chats")
                self.assertEqual(st, 200)
                self.assertEqual(len(chats_res["chats"]), 1)
                self.assertIsNone(chats_res["latest_backup"])

                st, msgs_res = _http_json(f"{base}/api/chats/15550000002@s.whatsapp.net/messages")
                self.assertEqual(st, 200)
                self.assertEqual([m["stanza_id"] for m in msgs_res["messages"]], ["STZ-1", "STZ-WAL"])
                # Overlay messages use negative IDs structurally
                self.assertTrue(all(m["id"] < 0 for m in msgs_res["messages"]))
                self.assertEqual(msgs_res["messages"][1]["sender_jid"], "15550000002@s.whatsapp.net")
                self.assertEqual(msgs_res["messages"][1]["media_sha256"], expected_sha)

                st, s_res = _http_json(f"{base}/api/search?q=desktop")
                self.assertEqual(st, 200)
                self.assertEqual(len(s_res["results"]), 1)

                st, raw_img = _http_bytes(f"{base}/media/{expected_sha}")
                self.assertEqual(st, 200)
                self.assertEqual(raw_img, photo_bytes)
            finally:
                server.vault_app.cancel_all()  # type: ignore[attr-defined]
                server.shutdown()
                server.server_close()
                t.join(timeout=5.0)

    def test_zero_write_archive_and_hybrid_layered_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            bdir = root / "ios_backup"
            arch_jpg = b"ios-archived-photo-bytes"
            rel_arch = "Message/Media/15550000002@s.whatsapp.net/arch.jpg"

            chat_db, manifest_db, manifest_plist, contacts_db, lid_db = _create_ios_backup_fixture(
                bdir,
                own_jid="15550000001@s.whatsapp.net",
                sessions=[(1, "15550000002@s.whatsapp.net", "+1 555 000 0002")],
                messages=[
                    (1, 1, "STZ-OLD", 100.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 1, "archived photo", 1),
                    (2, 1, "STZ-MID", 200.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "shared overlap text", None),
                ],
                media_items=[(1, "Media/15550000002@s.whatsapp.net/arch.jpg", "archived cap", "image/jpeg")],
                media_files={rel_arch: arch_jpg},
                contacts_rows=[("Alice Example", "15550000002@s.whatsapp.net", "999000111@lid")],
                lid_pairs=[("999000111@lid", "15550000002")],
            )
            ingest_from_decrypted_files(
                vault_dir=vault,
                source_id="ios-1",
                label="iPhone Backup",
                source_uri=str(bdir),
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                contacts_db_path=contacts_db,
                lid_db_path=lid_db,
                device_name="Test iPhone",
                device_udid="SYNTH-UDID-001",
                snapshot_date=(dt.datetime.now(tz=dt.timezone.utc) - dt.timedelta(days=20)).isoformat(),
                shared_plist_path=bdir / WA_SHARED_PLIST_REL,
            )
            imp = ImportManager(vault)
            imp.start("ios-1")
            while imp.status().get("running"):
                time.sleep(0.02)

            # Record EXACT archive DB bytes + mtime before live Desktop sync.
            arch_db = vault / "vault.sqlite"
            before_bytes = arch_db.read_bytes()
            before_mtime = arch_db.stat().st_mtime_ns

            # Live Desktop has empty ContactsV2, overlapping STZ-MID, a NEW photo, and a reply quoting STZ-OLD!
            desk = root / "desktop"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_contacts_db(desk / "ContactsV2.sqlite", [])
            live_jpg = b"desktop-new-photo-bytes"
            live_img_p = desk / "Message" / "Media" / "15550000002@s.whatsapp.net" / "live.jpg"
            live_img_p.parent.mkdir(parents=True, exist_ok=True)
            live_img_p.write_bytes(live_jpg)

            # Encode quote metadata referencing STZ-OLD inside ZMETADATA:
            # field 17 -> sub field 1 (stanza), sub field 2 (sender_jid)
            def _varint(n: int) -> bytes:
                out = bytearray()
                while True:
                    b = n & 0x7F
                    n >>= 7
                    out.append(b | 0x80 if n else b)
                    if not n:
                        return bytes(out)

            def _pb_bytes(fn: int, data: bytes) -> bytes:
                return _varint((fn << 3) | 2) + _varint(len(data)) + data

            quote_meta = _pb_bytes(5, b"STZ-OLD") + _pb_bytes(6, b"15550000002@s.whatsapp.net")
            c_desk = _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "+1 555 000 0002")],
                media_items=[(1, "Media/15550000002@s.whatsapp.net/live.jpg", "live cap", "image/jpeg")],
                messages=[
                    (1, 1, "STZ-MID", 200.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "shared overlap text", None),
                    (2, 1, "STZ-LIVE-1", 300.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 1, "fresh from mac", 1),
                    (3, 1, "STZ-LIVE-2", 400.0, 1, None, "15550000002@s.whatsapp.net", 0, "replying to archived", None),
                ],
                keep_open_wal=True,
            )
            assert c_desk is not None
            c_desk.execute("INSERT INTO ZWAMEDIAITEM (Z_PK, ZMETADATA) VALUES (2, ?)", (quote_meta,))
            c_desk.execute("UPDATE ZWAMESSAGE SET ZMEDIAITEM = 2 WHERE Z_PK = 3")
            c_desk.commit()
            c_desk.close()

            # Sync into an external overlay_dir to test read-only archive previews!
            ext_overlay = root / "ext_overlay"
            sync_res = ingest_from_desktop(vault, desk, overlay_dir=ext_overlay)
            self.assertEqual(sync_res["skipped_archived"], 1)
            self.assertEqual(sync_res["messages"], 2)

            # ZERO-WRITE GUARANTEE on vault.sqlite!
            self.assertEqual(arch_db.read_bytes(), before_bytes)
            self.assertEqual(arch_db.stat().st_mtime_ns, before_mtime)

            # Check Storage Manager stays 100% isolated to archive vault.sqlite
            ro = connect_vault(vault, readonly=True)
            try:
                latest, bmap, totals = query_storage_breakdown(ro, reminder_days=14)
                self.assertEqual(latest["source_id"], "ios-1")
                self.assertTrue(latest["backup_stale"])
                self.assertEqual(bmap["15550000002@s.whatsapp.net"]["storage_status"], "safe_to_clear")
                self.assertEqual(totals["overlap_count"], 1)
            finally:
                ro.close()

            server = create_server(
                vault,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                overlay_dir=ext_overlay,
            )
            port = server.server_address[1]
            server.vault_app.get_desktop_sync(vault).container_dir = desk  # type: ignore[attr-defined]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                st, chats_res = _http_json(f"{base}/api/chats")
                self.assertEqual(st, 200)
                c = chats_res["chats"][0]
                # Archive contact name wins over Desktop phone-only name!
                self.assertEqual(c["display_name"], "Alice Example")
                self.assertEqual(c["message_count"], 4)  # 2 archive + 2 live-only (STZ-MID deduped!)
                self.assertEqual(c["last_message_preview"], "You: replying to archived")

                # Seamless merged timeline: STZ-OLD (+), STZ-MID (+), STZ-LIVE-1 (-), STZ-LIVE-2 (-)
                st, msgs_res = _http_json(f"{base}/api/chats/15550000002@s.whatsapp.net/messages?limit=10")
                self.assertEqual(st, 200)
                msgs = msgs_res["messages"]
                self.assertEqual([m["stanza_id"] for m in msgs], ["STZ-OLD", "STZ-MID", "STZ-LIVE-1", "STZ-LIVE-2"])
                self.assertGreater(msgs[0]["id"], 0)
                self.assertGreater(msgs[1]["id"], 0)
                self.assertLess(msgs[2]["id"], 0)
                self.assertLess(msgs[3]["id"], 0)
                self.assertEqual(msgs[2]["sender_name"], "Alice Example")
                # Cross-layer quote resolved from archive!
                self.assertEqual(msgs[3]["quote"]["stanza_id"], "STZ-OLD")

                # Cross-layer pagination backward & forward across the (+) / (-) seam
                st, p1 = _http_json(f"{base}/api/chats/15550000002@s.whatsapp.net/messages?limit=2")
                self.assertEqual([m["stanza_id"] for m in p1["messages"]], ["STZ-LIVE-1", "STZ-LIVE-2"])
                st, p2 = _http_json(f"{base}/api/chats/15550000002@s.whatsapp.net/messages?before_id={p1['messages'][0]['id']}&limit=2")
                self.assertEqual([m["stanza_id"] for m in p2["messages"]], ["STZ-OLD", "STZ-MID"])
                st, p3 = _http_json(f"{base}/api/chats/15550000002@s.whatsapp.net/messages?after_id={p2['messages'][-1]['id']}&limit=2")
                self.assertEqual([m["stanza_id"] for m in p3["messages"]], ["STZ-LIVE-1", "STZ-LIVE-2"])

                # Search merges both layers without duplicating STZ-MID
                st, s_res = _http_json(f"{base}/api/search?q=overlap")
                self.assertEqual(len(s_res["results"]), 1)
                st, s_both = _http_json(f"{base}/api/search?q=archived")
                self.assertEqual(sorted(r["stanza_id"] for r in s_both["results"]), ["STZ-LIVE-2", "STZ-OLD"])

                # Media endpoint serves blobs from BOTH archive and live overlay!
                st, b_arch = _http_bytes(f"{base}/media/{hashlib.sha256(arch_jpg).hexdigest()}")
                self.assertEqual((st, b_arch), (200, arch_jpg))
                st, b_live = _http_bytes(f"{base}/media/{hashlib.sha256(live_jpg).hexdigest()}")
                self.assertEqual((st, b_live), (200, live_jpg))

                # Reset Live Cache endpoint is removed (returns 404).
                st_rst, _ = _http_json(f"{base}/api/desktop-sync/reset", method="POST")
                self.assertEqual(st_rst, 404)
            finally:
                server.vault_app.cancel_all()  # type: ignore[attr-defined]
                server.shutdown()
                server.server_close()
                t.join(timeout=5.0)

    def test_account_mismatch_rejected_against_readonly_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            init_vault_db(vault)
            vconn = connect_vault(vault)
            try:
                vconn.execute(
                    "INSERT INTO sources (source_id, label, source_type, uri, is_encrypted, account_jid, ingested_at) "
                    "VALUES ('ios-1', 'Backup', 'local_ios_backup', '/bak', 0, '15550000001@s.whatsapp.net', '2026-12-01')"
                )
                vconn.commit()
            finally:
                vconn.close()
            before_bytes = (vault / "vault.sqlite").read_bytes()

            d2 = root / "desk2"
            d2.mkdir()
            _create_shared_plist(d2 / WA_SHARED_PLIST_REL, "15559999999@s.whatsapp.net")
            _create_chat_db(
                d2 / "ChatStorage.sqlite",
                sessions=[(1, "15550000003@s.whatsapp.net", "Other")],
                messages=[(1, 1, "S2", 20.0, 0, "15550000003@s.whatsapp.net", "15559999999@s.whatsapp.net", 0, "yo", None)],
            )
            with self.assertRaises(AccountMismatchError):
                ingest_from_desktop(vault, d2)
            # Archive untouched and overlay not created!
            self.assertEqual((vault / "vault.sqlite").read_bytes(), before_bytes)
            self.assertFalse((vault / LIVE_OVERLAY_SUBDIR).exists())

    def test_manager_fingerprint_skip_and_busy_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            vault.mkdir()
            desk = root / "desktop"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            live_conn = _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "Alice")],
                messages=[(1, 1, "S1", 10.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "hi", None)],
                wal_mode=True,
                keep_open_wal=True,
            )
            assert live_conn is not None
            try:
                mgr = DesktopSyncManager(vault, container_dir=desk, interval_s=60)
                self.assertEqual(mgr.sync_now(force=True, is_busy_fn=lambda: True).get("skipped"), "busy")
                r1 = mgr.sync_now(force=False)
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["messages"], 1)
                fp1 = desktop_fingerprint(desk)
                r2 = mgr.sync_now(force=False)
                self.assertEqual(r2.get("skipped"), "unchanged")

                time.sleep(0.02)
                live_conn.execute(
                    "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME, ZFROMJID, ZTOJID, ZMESSAGETYPE, ZTEXT) "
                    "VALUES (2, 1, 'S2', 20.0, 0, '15550000002@s.whatsapp.net', '15550000001@s.whatsapp.net', 0, 'second')"
                )
                live_conn.commit()
                self.assertNotEqual(desktop_fingerprint(desk), fp1)
                r3 = mgr.sync_now(force=False)
                self.assertEqual(r3["messages"], 2)

                st = mgr.status()
                self.assertTrue(st["overlay_exists"])
                self.assertEqual(st["live_messages"], 2)
                self.assertEqual(st["desktop_only_messages"], 2)
            finally:
                live_conn.close()

    def test_maintenance_stats_dedup_and_http_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            init_vault_db(vault)
            old_iso = (dt.datetime.now(tz=dt.timezone.utc) - dt.timedelta(days=25)).isoformat()
            shared_sha = hashlib.sha256(b"x" * 1000).hexdigest()
            uniq_sha = hashlib.sha256(b"y" * 500).hexdigest()

            vconn = connect_vault(vault)
            try:
                vconn.execute(
                    "INSERT INTO sources (source_id, label, source_type, uri, is_encrypted, account_jid, snapshot_date, ingested_at) "
                    "VALUES ('ios-old', 'Old iPhone', 'local_ios_backup', '/bak', 0, '15550000001@s.whatsapp.net', ?, ?)",
                    (old_iso, old_iso),
                )
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@g.us', 'Group 1', 'group')")
                vconn.execute("INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c2@g.us', 'Group 2', 'group')")
                vconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) "
                    "VALUES (?, '.mp4', 'video/mp4', 1000, 'aa/shared.mp4', 'ios-old')",
                    (shared_sha,),
                )
                vconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) "
                    "VALUES (?, '.jpg', 'image/jpeg', 500, 'bb/uniq.jpg', 'ios-old')",
                    (uniq_sha,),
                )
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_sha256, media_size, media_filename, source_id) "
                    "VALUES (?, ?, ?, 0, 2, ?, ?, ?, 'ios-old')",
                    [
                        ("c1@g.us", "m1", 10, shared_sha, 1000, "viral.mp4"),
                        ("c2@g.us", "m2", 20, shared_sha, 1000, "viral.mp4"),
                        ("c2@g.us", "m3", 30, shared_sha, 1000, "viral.mp4"),
                        ("c1@g.us", "m4", 40, uniq_sha, 500, "solo.jpg"),
                    ],
                )
                vconn.commit()
                stats = query_maintenance_stats(vconn, reminder_days=14)
                self.assertTrue(stats["backup_stale"])
                self.assertEqual(stats["dedup"]["saved_bytes"], 2000)
                self.assertEqual(stats["dedup"]["duplicate_refs"], 2)
            finally:
                vconn.close()

            settings = AppSettings(root / "settings.json")
            server = create_server(vault, host="127.0.0.1", port=0, registry_path=root / "locations.json", settings=settings)
            port = server.server_address[1]
            desk = root / "desktop_http"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "Alice")],
                messages=[(1, 1, "HTTP-1", 50.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "hi", None)],
            )
            server.vault_app.get_desktop_sync(vault).container_dir = desk  # type: ignore[attr-defined]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                st_code, maint = _http_json(f"http://127.0.0.1:{port}/api/storage/maintenance")
                self.assertEqual(st_code, 200)
                self.assertEqual(maint["dedup"]["saved_bytes"], 2000)

                st_code, syn = _http_json(f"http://127.0.0.1:{port}/api/desktop-sync/sync", method="POST")
                self.assertEqual(st_code, 200)
                self.assertTrue(syn["ok"])

                st_code, cfg = _http_json(
                    f"http://127.0.0.1:{port}/api/desktop-sync/config",
                    method="POST",
                    body={"enabled": True, "interval_s": 60},
                )
                self.assertEqual(st_code, 200)
                self.assertTrue(cfg["enabled"])
                self.assertTrue(settings.desktop_auto_sync)

                st_code, cfg_off = _http_json(
                    f"http://127.0.0.1:{port}/api/desktop-sync/config",
                    method="POST",
                    body={"enabled": False},
                )
                self.assertEqual(st_code, 200)
                self.assertFalse(cfg_off["enabled"])
            finally:
                server.vault_app.cancel_all()  # type: ignore[attr-defined]
                server.shutdown()
                server.server_close()
                t.join(timeout=5.0)

    def test_out_of_order_backfill_timeline_and_pagination_ssot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            init_vault_db(vault)
            chat_jid = "15550000002@s.whatsapp.net"

            vconn = connect_vault(vault)
            try:
                vconn.execute(
                    "INSERT INTO sources (source_id, label, source_type, uri, is_encrypted, ingested_at) "
                    "VALUES ('ios-1', 'Backup', 'local_ios_backup', '/bak', 0, '2026-12-28T00:00:00+00:00')"
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, 'Alice', 'dm', 1798329600)",
                    (chat_jid,),
                )
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, source_id) "
                    "VALUES (?, ?, ?, 0, 0, ?, 'ios-1')",
                    [
                        (chat_jid, "OCT", 1791000000.0, "oct msg"),
                        (chat_jid, "NOV", 1794000000.0, "nov msg"),
                        (chat_jid, "DEC", 1798329600.0, "dec latest"),
                    ],
                )
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, source_id) "
                    "VALUES (?, ?, ?, 0, 0, ?, 'ios-1')",
                    [
                        (chat_jid, "JAN", 1767225600.0, "jan oldest"),
                        (chat_jid, "SEP-A", 1789000000.0, "sep tie a"),
                        (chat_jid, "SEP-B", 1789000000.0, "sep tie b"),
                        (chat_jid, "NULL-TS", None, "undated msg"),
                    ],
                )
                vconn.commit()
            finally:
                vconn.close()

            expected_order = ["NULL-TS", "JAN", "SEP-A", "SEP-B", "OCT", "NOV", "DEC"]
            server = create_server(vault, host="127.0.0.1", port=0, registry_path=root / "locations.json")
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                st, chats_res = _http_json(f"{base}/api/chats")
                self.assertEqual(chats_res["chats"][0]["last_message_preview"], "dec latest")
                st, latest_res = _http_json(f"{base}/api/chats/{chat_jid}/messages?limit=3")
                self.assertEqual([m["stanza_id"] for m in latest_res["messages"]], ["OCT", "NOV", "DEC"])

                collected_rev = list(latest_res["messages"])
                has_more = latest_res["has_more_before"]
                while has_more:
                    st, page = _http_json(f"{base}/api/chats/{chat_jid}/messages?before_id={collected_rev[0]['id']}&limit=2")
                    collected_rev = list(page["messages"]) + collected_rev
                    has_more = page["has_more_before"]
                self.assertEqual([m["stanza_id"] for m in collected_rev], expected_order)

                st, fwd_start = _http_json(f"{base}/api/chats/{chat_jid}/messages?around_stanza_id=NULL-TS&limit=1")
                collected_fwd = [m for m in fwd_start["messages"] if m["stanza_id"] == "NULL-TS"]
                cursor_id = collected_fwd[0]["id"]
                while True:
                    st, page = _http_json(f"{base}/api/chats/{chat_jid}/messages?after_id={cursor_id}&limit=2")
                    batch = page["messages"]
                    if not batch:
                        break
                    collected_fwd.extend(batch)
                    cursor_id = batch[-1]["id"]
                    if not page["has_more_after"]:
                        break
                self.assertEqual([m["stanza_id"] for m in collected_fwd], expected_order)

                st, around_res = _http_json(f"{base}/api/chats/{chat_jid}/messages?around_stanza_id=SEP-A&limit=20")
                self.assertEqual([m["stanza_id"] for m in around_res["messages"]], expected_order)
            finally:
                server.vault_app.cancel_all()  # type: ignore[attr-defined]
                server.shutdown()
                server.server_close()
                t.join(timeout=5.0)

    def test_hd_and_motion_companion_dedup_and_hd_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            vault.mkdir()
            desk = root / "desktop"
            desk.mkdir()
            chat_jid = "120363000000000099@g.us"
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")

            sd_photo, hd_photo = b"s" * 180, b"h" * 1200
            sd_video, still_photo, motion_video = b"v" * 500, b"p" * 250, b"m" * 600
            alb_1, alb_2 = b"a" * 300, b"b" * 310

            media_base = desk / "Message" / "Media" / chat_jid
            media_base.mkdir(parents=True, exist_ok=True)
            for fname, blob in (
                ("sd_photo.jpg", sd_photo),
                ("hd_photo.jpg", hd_photo),
                ("sd_video.mp4", sd_video),
                ("still.jpg", still_photo),
                ("motion.mp4", motion_video),
                ("alb1.jpg", alb_1),
                ("alb2.jpg", alb_2),
            ):
                (media_base / fname).write_bytes(blob)

            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, chat_jid, "Test Group")],
                media_items=[
                    (1, f"Media/{chat_jid}/sd_photo.jpg", None, "image/jpeg"),
                    (2, f"Media/{chat_jid}/hd_photo.jpg", None, "image/jpeg"),
                    (3, f"Media/{chat_jid}/sd_video.mp4", None, "video/mp4"),
                    (4, None, None, "video/mp4"),
                    (5, f"Media/{chat_jid}/still.jpg", None, "image/jpeg"),
                    (6, f"Media/{chat_jid}/motion.mp4", None, "video/mp4"),
                    (7, f"Media/{chat_jid}/alb1.jpg", None, "image/jpeg"),
                    (8, f"Media/{chat_jid}/alb2.jpg", None, "image/jpeg"),
                ],
                messages=[
                    (1, 1, "PHOTO-SD", 100.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 1),
                    (2, 1, "PHOTO-HD", 101.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 2),
                    (3, 1, "VID-SD", 110.0, 0, "15550000002@s.whatsapp.net", chat_jid, 2, None, 3),
                    (4, 1, "VID-HD", 111.0, 0, "15550000002@s.whatsapp.net", chat_jid, 2, None, 4),
                    (5, 1, "STILL", 120.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 5),
                    (6, 1, "MOTION", 121.0, 0, "15550000002@s.whatsapp.net", chat_jid, 2, None, 6),
                    (7, 1, "ALB-PARENT", 130.0, 0, "15550000002@s.whatsapp.net", chat_jid, 66, None, None),
                    (8, 1, "ALB-1", 131.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 7),
                    (9, 1, "ALB-2", 132.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 8),
                ],
            )
            ext_dir = desk / "ExtChatDB"
            ext_dir.mkdir(parents=True, exist_ok=True)
            econn = sqlite3.connect(str(ext_dir / "ExtChatDatabase.sqlite"))
            econn.execute(
                "CREATE TABLE message_parent_association (stanza_id TEXT, parent_stanza_id TEXT, type INTEGER, sort INTEGER, chat_jid TEXT)"
            )
            econn.executemany(
                "INSERT INTO message_parent_association VALUES (?, ?, ?, 0, ?)",
                [
                    ("PHOTO-HD", "PHOTO-SD", 10, chat_jid),
                    ("VID-HD", "VID-SD", 19, chat_jid),
                    ("MOTION", "STILL", 12, chat_jid),
                    ("ALB-1", "ALB-PARENT", 1, chat_jid),
                    ("ALB-2", "ALB-PARENT", 1, chat_jid),
                ],
            )
            econn.commit()
            econn.close()

            ingest_from_desktop(vault, desk)

            with LayeredVaultReader(vault) as reader:
                assert reader.overlay_conn is not None
                rows = {
                    r["stanza_id"]: dict(r)
                    for r in reader.overlay_conn.execute(
                        "SELECT stanza_id, media_sha256, media_size FROM messages WHERE chat_jid = ?",
                        (chat_jid,),
                    )
                }
            self.assertEqual(sorted(rows.keys()), ["ALB-1", "ALB-2", "ALB-PARENT", "PHOTO-SD", "STILL", "VID-SD"])
            self.assertEqual(rows["PHOTO-SD"]["media_sha256"], hashlib.sha256(hd_photo).hexdigest())
            self.assertEqual(rows["PHOTO-SD"]["media_size"], 1200)
            self.assertEqual(rows["VID-SD"]["media_sha256"], hashlib.sha256(sd_video).hexdigest())
            self.assertEqual(rows["STILL"]["media_sha256"], hashlib.sha256(still_photo).hexdigest())

            # Fallback without ExtChatDatabase.sqlite using ZCHILDMESSAGESDELIVEREDCOUNT + field 153
            vault2 = root / "vault2"
            vault2.mkdir()
            desk2 = root / "desktop2"
            desk2.mkdir()
            _create_shared_plist(desk2 / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            c2 = _create_chat_db(
                desk2 / "ChatStorage.sqlite",
                sessions=[(1, chat_jid, "Fallback Group")],
                media_items=[(1, None, None, "image/jpeg"), (2, None, None, "image/jpeg")],
                messages=[
                    (1, 1, "FB-SD", 100.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 1),
                    (2, 1, "FB-HD", 101.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 2),
                ],
                keep_open_wal=True,
            )
            assert c2 is not None
            c2.execute("ALTER TABLE ZWAMESSAGE ADD COLUMN ZCHILDMESSAGESDELIVEREDCOUNT INTEGER DEFAULT 0")
            c2.execute("UPDATE ZWAMEDIAITEM SET ZMETADATA = ? WHERE Z_PK = 2", (b"\xc8\x09\x04",))
            c2.execute("UPDATE ZWAMESSAGE SET ZCHILDMESSAGESDELIVEREDCOUNT = 6 WHERE Z_PK = 2")
            c2.commit()
            c2.close()

            ingest_from_desktop(vault2, desk2)
            with LayeredVaultReader(vault2) as r2:
                assert r2.overlay_conn is not None
                stzs = [r[0] for r in r2.overlay_conn.execute("SELECT stanza_id FROM messages").fetchall()]
            self.assertEqual(stzs, ["FB-SD"])

    def test_skip_archived_keeps_overlay_delta_only_and_borrows_unimported_media(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            bdir = root / "ios_backup"
            c1 = "15550001111@s.whatsapp.net"
            c2 = "15550002222@s.whatsapp.net"
            imp_jpg = b"imported-arch-jpg"
            unimp_jpg = b"unimported-arch-jpg"
            rel_imp = f"Message/Media/{c1}/imp.jpg"
            rel_unimp = f"Message/Media/{c1}/unimp.jpg"

            chat_db, manifest_db, manifest_plist, contacts_db, lid_db = _create_ios_backup_fixture(
                bdir,
                own_jid="15550000001@s.whatsapp.net",
                sessions=[(1, c1, "Bob"), (2, c2, "Carol")],
                messages=[
                    (1, 1, "STZ-ARCH-TXT", 100.0, 0, c1, "15550000001@s.whatsapp.net", 0, "archived text", None),
                    (2, 1, "STZ-ARCH-IMP", 110.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 1),
                    (3, 1, "STZ-ARCH-UNIMP", 120.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 2),
                    (4, 1, "STZ-ARCH-NOMEDIA", 130.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 3),
                    (5, 2, "STZ-C2-ARCH", 140.0, 0, c2, "15550000001@s.whatsapp.net", 0, "c2 archived", None),
                ],
                media_items=[
                    (1, f"Media/{c1}/imp.jpg", None, "image/jpeg"),
                    (2, f"Media/{c1}/unimp.jpg", None, "image/jpeg"),
                    (3, f"Media/{c1}/missing.jpg", None, "image/jpeg"),
                ],
                media_files={rel_imp: imp_jpg, rel_unimp: unimp_jpg},
            )
            ingest_from_decrypted_files(
                vault_dir=vault,
                source_id="ios-1",
                label="iPhone Backup",
                source_uri=str(bdir),
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                contacts_db_path=contacts_db,
                lid_db_path=lid_db,
                shared_plist_path=bdir / WA_SHARED_PLIST_REL,
            )
            # Mark ONLY STZ-ARCH-IMP as having media_sha256 imported in archive.
            vconn = connect_vault(vault)
            try:
                sha_imp = hashlib.sha256(imp_jpg).hexdigest()
                vconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) "
                    "VALUES (?, '.jpg', 'image/jpeg', ?, ?, 'ios-1')",
                    (sha_imp, len(imp_jpg), f"{sha_imp[:2]}/{sha_imp}.jpg"),
                )
                vconn.execute(
                    "UPDATE messages SET media_sha256 = ? WHERE stanza_id = 'STZ-ARCH-IMP'",
                    (sha_imp,),
                )
                vconn.commit()
            finally:
                vconn.close()

            desk = root / "desktop"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            for rel, blob in (
                (f"Message/Media/{c1}/imp.jpg", imp_jpg),
                (f"Message/Media/{c1}/unimp.jpg", unimp_jpg),
            ):
                p = desk / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(blob)

            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, c1, "Bob"), (2, c2, "Carol")],
                media_items=[
                    (1, f"Media/{c1}/imp.jpg", None, "image/jpeg"),
                    (2, f"Media/{c1}/unimp.jpg", None, "image/jpeg"),
                    (3, f"Media/{c1}/missing.jpg", None, "image/jpeg"),
                ],
                messages=[
                    (1, 1, "STZ-ARCH-TXT", 100.0, 0, c1, "15550000001@s.whatsapp.net", 0, "archived text", None),
                    (2, 1, "STZ-ARCH-IMP", 110.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 1),
                    (3, 1, "STZ-ARCH-UNIMP", 120.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 2),
                    (4, 1, "STZ-ARCH-NOMEDIA", 130.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 3),
                    (5, 1, "STZ-DESK-ONLY", 150.0, 0, c1, "15550000001@s.whatsapp.net", 0, "desktop only", None),
                    (6, 2, "STZ-C2-ARCH", 140.0, 0, c2, "15550000001@s.whatsapp.net", 0, "c2 archived", None),
                ],
            )

            res = ingest_from_desktop(vault, desk)
            self.assertEqual(res["skipped_archived"], 4)
            self.assertEqual(res["messages"], 2)
            self.assertEqual(res["media_vaulted"], 1)

            overlay_conn = connect_vault(vault / LIVE_OVERLAY_SUBDIR, readonly=True)
            try:
                overlay_stzs = [
                    r[0]
                    for r in overlay_conn.execute("SELECT stanza_id FROM messages ORDER BY sent_ts").fetchall()
                ]
                overlay_chats = [
                    r[0]
                    for r in overlay_conn.execute("SELECT chat_jid FROM chats").fetchall()
                ]
            finally:
                overlay_conn.close()

            self.assertEqual(overlay_stzs, ["STZ-ARCH-UNIMP", "STZ-DESK-ONLY"])
            self.assertEqual(overlay_chats, [c1])  # Empty archived chat c2 was dropped.

    def test_trim_caught_up_overlay_on_backup_ingest_and_import_manager(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            vault.mkdir()
            desk = root / "desktop"
            desk.mkdir()
            c1 = "15550001111@s.whatsapp.net"
            c2 = "15550002222@s.whatsapp.net"
            borrowed_bytes = b"borrowed-photo-bytes"
            desk_only_bytes = b"desk-only-photo-bytes"
            avatar_bytes = b"avatar-jpeg-bytes"

            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            for rel, blob in (
                (f"Message/Media/{c1}/borrowed.jpg", borrowed_bytes),
                (f"Message/Media/{c1}/desk_only.jpg", desk_only_bytes),
            ):
                p = desk / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(blob)

            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, c1, "Bob"), (2, c2, "Carol")],
                media_items=[
                    (1, f"Media/{c1}/borrowed.jpg", None, "image/jpeg"),
                    (2, f"Media/{c1}/desk_only.jpg", None, "image/jpeg"),
                ],
                messages=[
                    (1, 1, "STZ-TXT-1", 100.0, 0, c1, "15550000001@s.whatsapp.net", 0, "caught up text", None),
                    (2, 1, "STZ-BORROW", 110.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 1),
                    (3, 1, "STZ-DESK", 120.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 2),
                    (4, 2, "STZ-C2-TXT", 130.0, 0, c2, "15550000001@s.whatsapp.net", 0, "c2 caught up", None),
                ],
            )
            res_desk = ingest_from_desktop(vault, desk)
            self.assertEqual(res_desk["skipped_archived"], 0)
            self.assertEqual(res_desk["messages"], 4)

            # Seed an avatar-referenced media_blob on the overlay contact to ensure GC preserves it.
            overlay = vault / LIVE_OVERLAY_SUBDIR
            av_sha = hashlib.sha256(avatar_bytes).hexdigest()
            av_disk = overlay / "media" / av_sha[:2] / f"{av_sha}.jpg"
            av_disk.parent.mkdir(parents=True, exist_ok=True)
            av_disk.write_bytes(avatar_bytes)
            oconn = connect_vault(overlay)
            try:
                oconn.execute(
                    "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id) "
                    "VALUES (?, '.jpg', 'image/jpeg', ?, ?, 'desktop')",
                    (av_sha, len(avatar_bytes), f"{av_sha[:2]}/{av_sha}.jpg"),
                )
                oconn.execute(
                    "UPDATE contacts SET avatar_sha256 = ? WHERE jid = ?",
                    (av_sha, c1),
                )
                oconn.commit()
            finally:
                oconn.close()

            # Step A: Finder backup ingest covers STZ-TXT-1, STZ-BORROW (media not extracted yet), STZ-C2-TXT.
            bdir = root / "ios_backup"
            _create_ios_backup_fixture(
                bdir,
                own_jid="15550000001@s.whatsapp.net",
                sessions=[(1, c1, "Bob"), (2, c2, "Carol")],
                messages=[
                    (1, 1, "STZ-TXT-1", 100.0, 0, c1, "15550000001@s.whatsapp.net", 0, "caught up text", None),
                    (2, 1, "STZ-BORROW", 110.0, 0, c1, "15550000001@s.whatsapp.net", 1, None, 1),
                    (3, 2, "STZ-C2-TXT", 130.0, 0, c2, "15550000001@s.whatsapp.net", 0, "c2 caught up", None),
                ],
                media_items=[(1, f"Media/{c1}/borrowed.jpg", None, "image/jpeg")],
                media_files={f"Message/Media/{c1}/borrowed.jpg": borrowed_bytes},
            )
            uri_res = ingest_from_backup_uri(vault, str(bdir), label="iPhone")
            trim_a = uri_res["stats"]["overlay_trimmed"]
            self.assertEqual(trim_a["pruned_messages"], 2)
            self.assertEqual(trim_a["pruned_chats"], 1)
            self.assertEqual(trim_a["pruned_blobs"], 0)

            borrowed_sha = hashlib.sha256(borrowed_bytes).hexdigest()
            desk_sha = hashlib.sha256(desk_only_bytes).hexdigest()
            borrowed_disk = overlay / "media" / borrowed_sha[:2] / f"{borrowed_sha}.jpg"
            desk_disk = overlay / "media" / desk_sha[:2] / f"{desk_sha}.jpg"
            self.assertTrue(borrowed_disk.is_file())
            self.assertTrue(desk_disk.is_file())
            self.assertTrue(av_disk.is_file())

            oconn = connect_vault(overlay, readonly=True)
            try:
                stzs_a = [r[0] for r in oconn.execute("SELECT stanza_id FROM messages ORDER BY sent_ts").fetchall()]
                c1_cnt = oconn.execute("SELECT message_count FROM chats WHERE chat_jid = ?", (c1,)).fetchone()[0]
            finally:
                oconn.close()
            self.assertEqual(stzs_a, ["STZ-BORROW", "STZ-DESK"])
            self.assertEqual(c1_cnt, 2)

            # Step B: ImportManager finishes extracting STZ-BORROW -> automatically trims overlay row + blob!
            imp = ImportManager(vault)
            imp.start(uri_res["source_id"])
            while imp.status().get("running"):
                time.sleep(0.02)
            self.assertEqual(imp.status().get("errors"), [])

            oconn = connect_vault(overlay, readonly=True)
            try:
                stzs_b = [r[0] for r in oconn.execute("SELECT stanza_id FROM messages ORDER BY sent_ts").fetchall()]
                blobs_b = {r[0] for r in oconn.execute("SELECT sha256 FROM media_blobs").fetchall()}
                c1_cnt_b = oconn.execute("SELECT message_count FROM chats WHERE chat_jid = ?", (c1,)).fetchone()[0]
            finally:
                oconn.close()

            self.assertEqual(stzs_b, ["STZ-DESK"])
            self.assertEqual(c1_cnt_b, 1)
            self.assertEqual(blobs_b, {desk_sha, av_sha})
            self.assertFalse(borrowed_disk.exists())
            self.assertTrue(desk_disk.is_file())
            self.assertTrue(av_disk.is_file())

            # Idempotent re-call on already-trimmed overlay is a clean no-op.
            trim_noop = trim_caught_up_overlay(vault)
            self.assertEqual(trim_noop["pruned_messages"], 0)
            self.assertEqual(trim_noop["pruned_blobs"], 0)

    def test_reset_live_cache_completely_removed(self) -> None:
        self.assertFalse(hasattr(desktop_sync_mod, "reset_desktop_overlay"))
        self.assertFalse(hasattr(DesktopSyncManager, "reset"))
        repo_root = Path(__file__).resolve().parent.parent
        html_txt = (repo_root / "wa_vault" / "web" / "index.html").read_text(encoding="utf-8")
        js_txt = (repo_root / "wa_vault" / "web" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("desktop-sync-reset-btn", html_txt)
        self.assertNotIn("Reset Live Cache", html_txt)
        self.assertNotIn("desktop-sync-reset-btn", js_txt)
        self.assertNotIn("/api/desktop-sync/reset", js_txt)

    def test_sync_now_handler_uses_valid_refresh_helpers(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        js_txt = (repo_root / "wa_vault" / "web" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("loadChats(", js_txt)
        self.assertIn("async function loadSidebarChats(", js_txt)
        self.assertIn("async function refreshStatus(", js_txt)
        marker = '$("#desktop-sync-now-btn")?.addEventListener("click"'
        start = js_txt.index(marker)
        handler = js_txt[start : start + 1000]
        self.assertIn("loadSidebarChats()", handler)
        self.assertIn("refreshStatus()", handler)

    def test_launch_whatsapp_desktop_commands_and_guards(self) -> None:
        calls: list[list[str]] = []

        def ok_runner(cmd, **kwargs):
            calls.append(list(cmd))
            self.assertFalse(kwargs.get("check"))
            self.assertEqual(kwargs.get("stdout"), subprocess.DEVNULL)
            self.assertEqual(kwargs.get("stderr"), subprocess.DEVNULL)
            self.assertEqual(kwargs.get("timeout"), 5)
            return SimpleNamespace(returncode=0)

        with mock.patch.object(desktop_sync_mod.sys, "platform", "darwin"):
            self.assertTrue(launch_whatsapp_desktop(background=True, runner=ok_runner))
            self.assertTrue(launch_whatsapp_desktop(background=False, runner=ok_runner))
            self.assertEqual(
                calls,
                [
                    ["/usr/bin/open", "-g", "-b", WHATSAPP_DESKTOP_BUNDLE_ID],
                    ["/usr/bin/open", "-b", WHATSAPP_DESKTOP_BUNDLE_ID],
                ],
            )
            self.assertFalse(
                launch_whatsapp_desktop(
                    runner=lambda *a, **kw: SimpleNamespace(returncode=1)
                )
            )

            def raise_oserror(*_a, **_kw):
                raise OSError("missing open")

            def raise_timeout(*_a, **_kw):
                raise subprocess.TimeoutExpired(cmd="open", timeout=5)

            self.assertFalse(launch_whatsapp_desktop(runner=raise_oserror))
            self.assertFalse(launch_whatsapp_desktop(runner=raise_timeout))

        non_darwin_calls: list[list[str]] = []
        with mock.patch.object(desktop_sync_mod.sys, "platform", "linux"):
            self.assertFalse(
                launch_whatsapp_desktop(
                    runner=lambda cmd, **_kw: non_darwin_calls.append(list(cmd))
                )
            )
        self.assertEqual(non_darwin_calls, [])

    def test_desktop_controller_start_does_not_launch_whatsapp_desktop(self) -> None:
        from wa_vault.menubar import DesktopServerController
        from wa_vault.settings import AppSettings

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = root / "vault"
            vault.mkdir()
            settings = AppSettings(root / "settings.json")
            settings.update(bind_mode="local", port=0)
            ctrl = DesktopServerController(
                settings=settings,
                registry_path=root / "locations.json",
                vault_dir=vault,
            )
            with mock.patch("wa_vault.menubar.launch_whatsapp_desktop") as mock_launch:
                ctrl.start()
                try:
                    mock_launch.assert_not_called()
                finally:
                    ctrl.stop()


if __name__ == "__main__":
    unittest.main()
