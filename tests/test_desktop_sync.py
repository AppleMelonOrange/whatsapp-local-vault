# SPDX-License-Identifier: LicenseRef-MITNC-1.1
"""Tests for live macOS WhatsApp Desktop atomic snapshot sync & maintenance SSOT."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import plistlib
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from wa_vault.desktop_sync import (
    DesktopSyncManager,
    desktop_fingerprint,
    discover_whatsapp_desktop,
    ingest_from_desktop,
    snapshot_desktop_dbs,
)
from wa_vault.ingest import (
    LIVE_DESKTOP_SOURCE_TYPE,
    WA_SHARED_DOMAIN,
    WA_SHARED_PLIST_REL,
    AccountMismatchError,
    ImportManager,
    ingest_from_decrypted_files,
    query_maintenance_stats,
    query_storage_breakdown,
)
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
    mconn = sqlite3.connect(str(manifest_db))
    mconn.execute(
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    for rel_path, content in media_files.items():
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
    shared_plist = backup_dir / WA_SHARED_PLIST_REL
    _create_shared_plist(shared_plist, own_jid)
    return chat_db, manifest_db, manifest_plist, contacts_db, lid_db


def _http_json(url: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class DesktopSyncTests(unittest.TestCase):
    def test_wal_snapshot_and_local_media_ingest(self) -> None:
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
                    (1, 1, "STZ-1", 100.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "hello base", None),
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
                self.assertEqual(info["account_jid"], "15550000001@s.whatsapp.net")

                snap_dir = root / "snap"
                snaps = snapshot_desktop_dbs(desk, snap_dir)
                self.assertIsNotNone(snaps["chat_db"])
                self.assertTrue((snap_dir / "ChatStorage.sqlite-wal").is_file())

                vault = root / "vault"
                res = ingest_from_desktop(vault, desk)
                self.assertEqual(res["source_type"], LIVE_DESKTOP_SOURCE_TYPE)
                self.assertEqual(res["messages"], 2)
                self.assertEqual(res["media_vaulted"], 1)
            finally:
                live_conn.close()

            expected_sha = hashlib.sha256(photo_bytes).hexdigest()
            vconn = connect_vault(vault, readonly=True)
            try:
                rows = vconn.execute(
                    "SELECT stanza_id, sender_jid, media_rel_path, media_sha256 FROM messages ORDER BY sent_ts"
                ).fetchall()
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["stanza_id"], "STZ-1")
                self.assertEqual(rows[1]["stanza_id"], "STZ-WAL")
                # LID normalized to canonical phone JID
                self.assertEqual(rows[1]["sender_jid"], "15550000002@s.whatsapp.net")
                self.assertEqual(rows[1]["media_rel_path"], "Message/Media/15550000002@s.whatsapp.net/a/b/pic.jpg")
                self.assertEqual(rows[1]["media_sha256"], expected_sha)
                # Never pollutes backup_file_index or watch_paths
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM backup_file_index").fetchone()[0], 0)
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM watch_paths").fetchone()[0], 0)
                self.assertTrue((vault / "media" / expected_sha[:2] / f"{expected_sha}.jpg").is_file())
            finally:
                vconn.close()

    def test_reconcile_finder_first_then_desktop_preserves_names_and_storage_ssot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            bdir = root / "ios_backup"
            old_jpg = b"ios-backup-photo-bytes"
            rel_jpg = "Message/Media/15550000002@s.whatsapp.net/old.jpg"

            chat_db, manifest_db, manifest_plist, contacts_db, lid_db = _create_ios_backup_fixture(
                bdir,
                own_jid="15550000001@s.whatsapp.net",
                sessions=[(1, "15550000002@s.whatsapp.net", "+1 555 000 0002")],
                messages=[
                    (1, 1, "STZ-OLD", 100.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 1, None, 1),
                ],
                media_items=[(1, "Media/15550000002@s.whatsapp.net/old.jpg", "old pic", "image/jpeg")],
                media_files={rel_jpg: old_jpg},
                contacts_rows=[("Alice Example", "15550000002@s.whatsapp.net", "999000111@lid")],
                lid_pairs=[("999000111@lid", "15550000002")],
            )
            ingest_from_decrypted_files(
                vault_dir=vault,
                source_id="ios-1",
                label="Old iPhone Backup",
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

            # Live Desktop arrives later, with EMPTY ContactsV2 and NO local media path on STZ-OLD.
            desk = root / "desktop"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_contacts_db(desk / "ContactsV2.sqlite", [])
            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "+1 555 000 0002")],
                messages=[
                    (1, 1, "STZ-OLD", 100.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 1, None, None),
                    (2, 1, "STZ-NEW", 200.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "new from mac", None),
                ],
            )
            ingest_from_desktop(vault, desk)

            vconn = connect_vault(vault, readonly=True)
            try:
                chat_row = vconn.execute(
                    "SELECT display_name FROM chats WHERE chat_jid = '15550000002@s.whatsapp.net'"
                ).fetchone()
                self.assertEqual(chat_row["display_name"], "Alice Example")

                msgs = vconn.execute(
                    "SELECT stanza_id, sender_name, media_sha256 FROM messages ORDER BY sent_ts"
                ).fetchall()
                self.assertEqual([m["stanza_id"] for m in msgs], ["STZ-OLD", "STZ-NEW"])
                self.assertEqual(msgs[0]["sender_name"], "Alice Example")
                self.assertEqual(msgs[1]["sender_name"], "Alice Example")
                self.assertEqual(msgs[0]["media_sha256"], hashlib.sha256(old_jpg).hexdigest())

                # Storage Manager MUST stay anchored to ios-1, NOT the newer live_desktop source!
                latest, bmap, totals = query_storage_breakdown(vconn, reminder_days=14)
                self.assertIsNotNone(latest)
                self.assertEqual(latest["source_id"], "ios-1")
                self.assertTrue(latest["backup_stale"])
                self.assertGreaterEqual(latest["backup_age_days"], 19)
                self.assertEqual(bmap["15550000002@s.whatsapp.net"]["storage_status"], "safe_to_clear")
                self.assertEqual(totals["overlap_count"], 1)
                self.assertEqual(totals["new_on_iphone_count"], 0)
            finally:
                vconn.close()

    def test_reconcile_desktop_first_then_finder_backfills_media(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"

            # Desktop sees STZ-VID first, with ZMEDIALOCALPATH set but file NOT downloaded on Mac disk.
            desk = root / "desktop"
            desk.mkdir()
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_chat_db(
                desk / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "Bob Example")],
                messages=[
                    (1, 1, "STZ-VID", 150.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 2, None, 1),
                ],
                media_items=[(1, "Media/15550000002@s.whatsapp.net/vid.mp4", "clip", "video/mp4")],
            )
            ingest_from_desktop(vault, desk)

            # Later, Finder backup brings the actual video bytes.
            bdir = root / "ios_backup"
            vid_bytes = b"\x00\x00\x00\x18ftypmp42synthetic-video"
            rel_vid = "Message/Media/15550000002@s.whatsapp.net/vid.mp4"
            chat_db, manifest_db, manifest_plist, contacts_db, lid_db = _create_ios_backup_fixture(
                bdir,
                own_jid="15550000001@s.whatsapp.net",
                sessions=[(1, "15550000002@s.whatsapp.net", "Bob Example")],
                messages=[
                    (1, 1, "STZ-VID", 150.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 2, None, 1),
                ],
                media_items=[(1, "Media/15550000002@s.whatsapp.net/vid.mp4", "clip", "video/mp4")],
                media_files={rel_vid: vid_bytes},
            )
            ingest_from_decrypted_files(
                vault_dir=vault,
                source_id="ios-2",
                label="Later iPhone Backup",
                source_uri=str(bdir),
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                contacts_db_path=contacts_db,
                lid_db_path=lid_db,
                device_name="Test iPhone",
                device_udid="SYNTH-UDID-002",
                snapshot_date=dt.datetime.now(tz=dt.timezone.utc).isoformat(),
                shared_plist_path=bdir / WA_SHARED_PLIST_REL,
            )

            # Storage Manager should detect STZ-VID as needs_import, and ImportManager MUST backfill it
            # even though messages.source_id still points to live_desktop!
            vconn = connect_vault(vault, readonly=True)
            try:
                latest, _, totals = query_storage_breakdown(vconn)
                self.assertEqual(latest["source_id"], "ios-2")
                self.assertEqual(totals["new_on_iphone_count"], 1)
            finally:
                vconn.close()

            imp = ImportManager(vault)
            started = imp.start("ios-2")
            self.assertTrue(started["started"])
            self.assertEqual(started["total_files"], 1)
            while imp.status().get("running"):
                time.sleep(0.02)

            vconn = connect_vault(vault, readonly=True)
            try:
                row = vconn.execute(
                    "SELECT source_id, media_sha256 FROM messages WHERE stanza_id = 'STZ-VID'"
                ).fetchone()
                self.assertTrue(row["source_id"].startswith("desktop:"))
                self.assertEqual(row["media_sha256"], hashlib.sha256(vid_bytes).hexdigest())
                _, _, totals = query_storage_breakdown(vconn)
                self.assertEqual(totals["new_on_iphone_count"], 0)
                self.assertEqual(totals["overlap_count"], 1)
            finally:
                vconn.close()

    def test_account_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
            d1 = root / "desk1"
            d1.mkdir()
            _create_shared_plist(d1 / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            _create_chat_db(
                d1 / "ChatStorage.sqlite",
                sessions=[(1, "15550000002@s.whatsapp.net", "Alice")],
                messages=[(1, 1, "S1", 10.0, 0, "15550000002@s.whatsapp.net", "15550000001@s.whatsapp.net", 0, "hi", None)],
            )
            ingest_from_desktop(vault, d1)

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

    def test_manager_fingerprint_skip_and_busy_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = root / "vault"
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
                self.assertTrue(r2["ok"])
                self.assertEqual(r2.get("skipped"), "unchanged")

                # Mutate WAL and verify sync triggers again
                time.sleep(0.02)
                live_conn.execute(
                    "INSERT INTO ZWAMESSAGE (Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME, ZFROMJID, ZTOJID, ZMESSAGETYPE, ZTEXT) "
                    "VALUES (2, 1, 'S2', 20.0, 0, '15550000002@s.whatsapp.net', '15550000001@s.whatsapp.net', 0, 'second')"
                )
                live_conn.commit()
                self.assertNotEqual(desktop_fingerprint(desk), fp1)
                r3 = mgr.sync_now(force=False)
                self.assertTrue(r3["ok"])
                self.assertEqual(r3["messages"], 2)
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
                    "INSERT INTO sources (source_id, label, source_type, uri, is_encrypted, snapshot_date, ingested_at) "
                    "VALUES ('ios-old', 'Old iPhone', 'local_ios_backup', '/bak', 0, ?, ?)",
                    (old_iso, old_iso),
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@g.us', 'Group 1', 'group')"
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c2@g.us', 'Group 2', 'group')"
                )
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
                self.assertGreaterEqual(stats["backup_age_days"], 24)
                self.assertEqual(stats["dedup"]["total_media_refs"], 4)
                self.assertEqual(stats["dedup"]["unique_blobs"], 2)
                self.assertEqual(stats["dedup"]["duplicate_refs"], 2)
                self.assertEqual(stats["dedup"]["logical_bytes"], 3500)
                self.assertEqual(stats["dedup"]["physical_bytes"], 1500)
                self.assertEqual(stats["dedup"]["saved_bytes"], 2000)
                self.assertEqual(len(stats["dedup"]["top_duplicates"]), 1)
                self.assertEqual(stats["dedup"]["top_duplicates"][0]["chat_count"], 2)
                self.assertEqual(stats["dedup"]["top_duplicates"][0]["saved_bytes"], 2000)
            finally:
                vconn.close()

            settings = AppSettings(root / "settings.json")
            server = create_server(
                vault,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
            )
            port = server.server_address[1]
            # Point manager at a synthetic desktop folder so tests never touch host data.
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
                self.assertTrue(maint["backup_stale"])
                self.assertEqual(maint["dedup"]["saved_bytes"], 2000)

                st_code, ds = _http_json(f"http://127.0.0.1:{port}/api/desktop-sync/status")
                self.assertEqual(st_code, 200)
                self.assertTrue(ds["available"])
                self.assertFalse(ds["enabled"])

                st_code, syn = _http_json(f"http://127.0.0.1:{port}/api/desktop-sync/sync", method="POST")
                self.assertEqual(st_code, 200)
                self.assertTrue(syn["ok"])
                self.assertEqual(syn["messages"], 1)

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
                self.assertFalse(settings.desktop_auto_sync)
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
                    "VALUES ('desk-1', 'Desktop', 'live_desktop', '/desk', 0, '2026-12-28T00:00:00+00:00')"
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, last_post_ts) VALUES (?, 'Alice', 'dm', 1798329600)",
                    (chat_jid,),
                )
                # Insert newer Oct-Dec messages FIRST (low autoincrement IDs).
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, source_id) "
                    "VALUES (?, ?, ?, 0, 0, ?, 'desk-1')",
                    [
                        (chat_jid, "OCT", 1791000000.0, "oct msg"),
                        (chat_jid, "NOV", 1794000000.0, "nov msg"),
                        (chat_jid, "DEC", 1798329600.0, "dec latest"),
                    ],
                )
                # Backfill older Jan-Sep messages SECOND (higher autoincrement IDs),
                # including a duplicate timestamp tie and a NULL sent_ts row.
                vconn.executemany(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, text, source_id) "
                    "VALUES (?, ?, ?, 0, 0, ?, 'desk-1')",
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
            server = create_server(
                vault,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
            )
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1. /api/chats preview must be DEC (not SEP-B / NULL-TS).
                st, chats_res = _http_json(f"{base}/api/chats")
                self.assertEqual(st, 200)
                self.assertEqual(chats_res["chats"][0]["last_message_preview"], "dec latest")

                # 2. Default latest page returns chronologically newest 3 ending with DEC.
                st, latest_res = _http_json(f"{base}/api/chats/{chat_jid}/messages?limit=3")
                self.assertEqual(st, 200)
                self.assertEqual([m["stanza_id"] for m in latest_res["messages"]], ["OCT", "NOV", "DEC"])
                self.assertTrue(latest_res["has_more_before"])

                # 3. Walk backward via before_id across ALL 7 messages without gaps/dupes.
                collected_rev: list[dict] = list(latest_res["messages"])
                has_more = latest_res["has_more_before"]
                while has_more:
                    first_id = collected_rev[0]["id"]
                    st, page = _http_json(f"{base}/api/chats/{chat_jid}/messages?before_id={first_id}&limit=2")
                    self.assertEqual(st, 200)
                    collected_rev = list(page["messages"]) + collected_rev
                    has_more = page["has_more_before"]
                self.assertEqual([m["stanza_id"] for m in collected_rev], expected_order)

                # 4. Walk forward via after_id from NULL-TS across ALL 7 messages without gaps/dupes.
                st, fwd_start = _http_json(f"{base}/api/chats/{chat_jid}/messages?around_stanza_id=NULL-TS&limit=1")
                self.assertEqual(st, 200)
                collected_fwd: list[dict] = [m for m in fwd_start["messages"] if m["stanza_id"] == "NULL-TS"]
                self.assertEqual(len(collected_fwd), 1)
                cursor_id = collected_fwd[0]["id"]
                while True:
                    st, page = _http_json(f"{base}/api/chats/{chat_jid}/messages?after_id={cursor_id}&limit=2")
                    self.assertEqual(st, 200)
                    batch = page["messages"]
                    if not batch:
                        break
                    collected_fwd.extend(batch)
                    cursor_id = batch[-1]["id"]
                    if not page["has_more_after"]:
                        break
                self.assertEqual([m["stanza_id"] for m in collected_fwd], expected_order)

                # 5. around_stanza_id on backfilled SEP-A keeps older above and OCT-DEC below.
                st, around_res = _http_json(f"{base}/api/chats/{chat_jid}/messages?around_stanza_id=SEP-A&limit=20")
                self.assertEqual(st, 200)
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
            desk = root / "desktop"
            desk.mkdir()
            chat_jid = "120363000000000099@g.us"
            _create_shared_plist(desk / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")

            # Write synthetic media files:
            # 1) HD photo pair (type=10): SD (180 B) and HD (1200 B) BOTH downloaded
            sd_photo = b"s" * 180
            hd_photo = b"h" * 1200
            # 2) HD video pair (type=19): SD (500 B) downloaded, HD NOT downloaded
            sd_video = b"v" * 500
            # 3) Motion photo pair (type=12): photo (250 B) downloaded, motion video (600 B) downloaded
            still_photo = b"p" * 250
            motion_video = b"m" * 600
            # 4) Album children (type=1, parent mt=66): 2 real distinct photos
            alb_1 = b"a" * 300
            alb_2 = b"b" * 310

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
                    (4, None, None, "video/mp4"),  # HD video NOT downloaded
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

            # Pre-seed stale duplicate PHOTO-HD & SD PHOTO-SD row to verify cleanup + upgrade!
            init_vault_db(vault)
            vconn = connect_vault(vault)
            try:
                vconn.execute(
                    "INSERT INTO sources (source_id, label, source_type, uri, is_encrypted, account_jid, ingested_at) "
                    "VALUES ('seed', 'Seed', 'live_desktop', '/seed', 0, '15550000001@s.whatsapp.net', '2026-12-27T00:00:00+00:00')"
                )
                vconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES (?, 'Test Group', 'group')",
                    (chat_jid,),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, media_rel_path, media_sha256, media_size, source_id) "
                    "VALUES (?, 'PHOTO-SD', 100.0, 0, 1, ?, ?, 180, 'seed')",
                    (chat_jid, f"Message/Media/{chat_jid}/sd_photo.jpg", hashlib.sha256(sd_photo).hexdigest()),
                )
                vconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, is_from_me, msg_type, source_id) "
                    "VALUES (?, 'PHOTO-HD', 101.0, 0, 1, 'seed')",
                    (chat_jid,),
                )
                vconn.commit()
            finally:
                vconn.close()

            ingest_from_desktop(vault, desk)

            vconn = connect_vault(vault, readonly=True)
            try:
                rows = {
                    r["stanza_id"]: dict(r)
                    for r in vconn.execute(
                        "SELECT stanza_id, media_rel_path, media_sha256, media_size FROM messages WHERE chat_jid = ?",
                        (chat_jid,),
                    )
                }
                # Companion duplicates MUST be gone; ALB-1 and ALB-2 MUST remain!
                self.assertEqual(
                    sorted(rows.keys()),
                    ["ALB-1", "ALB-2", "ALB-PARENT", "PHOTO-SD", "STILL", "VID-SD"],
                )
                # PHOTO-SD upgraded to HD blob & size
                self.assertEqual(rows["PHOTO-SD"]["media_sha256"], hashlib.sha256(hd_photo).hexdigest())
                self.assertEqual(rows["PHOTO-SD"]["media_size"], 1200)
                # VID-SD kept its downloaded SD video (un-downloaded VID-HD dropped)
                self.assertEqual(rows["VID-SD"]["media_sha256"], hashlib.sha256(sd_video).hexdigest())
                self.assertEqual(rows["VID-SD"]["media_size"], 500)
                # STILL kept photo; MOTION video dropped
                self.assertEqual(rows["STILL"]["media_sha256"], hashlib.sha256(still_photo).hexdigest())
            finally:
                vconn.close()

            # Also verify fallback without ExtChatDatabase.sqlite using ZCHILDMESSAGESDELIVEREDCOUNT + field 153
            vault2 = root / "vault2"
            desk2 = root / "desktop2"
            desk2.mkdir()
            _create_shared_plist(desk2 / WA_SHARED_PLIST_REL, "15550000001@s.whatsapp.net")
            c2 = _create_chat_db(
                desk2 / "ChatStorage.sqlite",
                sessions=[(1, chat_jid, "Fallback Group")],
                media_items=[
                    (1, None, None, "image/jpeg"),
                    (2, None, None, "image/jpeg"),
                ],
                messages=[
                    (1, 1, "FB-SD", 100.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 1),
                    (2, 1, "FB-HD", 101.0, 0, "15550000002@s.whatsapp.net", chat_jid, 1, None, 2),
                ],
                keep_open_wal=True,
            )
            assert c2 is not None
            c2.execute("ALTER TABLE ZWAMESSAGE ADD COLUMN ZCHILDMESSAGESDELIVEREDCOUNT INTEGER DEFAULT 0")
            # Encode protobuf field 153 (varint): tag = (153 << 3) | 0 = 1224 -> varint bytes \xc8\x09, value 4 -> \x04
            c2.execute("UPDATE ZWAMEDIAITEM SET ZMETADATA = ? WHERE Z_PK = 2", (b"\xc8\x09\x04",))
            c2.execute("UPDATE ZWAMESSAGE SET ZCHILDMESSAGESDELIVEREDCOUNT = 6 WHERE Z_PK = 2")
            c2.commit()
            c2.close()

            ingest_from_desktop(vault2, desk2)
            v2 = connect_vault(vault2, readonly=True)
            try:
                stzs = [r[0] for r in v2.execute("SELECT stanza_id FROM messages").fetchall()]
                self.assertEqual(stzs, ["FB-SD"])
            finally:
                v2.close()


if __name__ == "__main__":
    unittest.main()
