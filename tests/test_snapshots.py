"""Tests for SQLite row-level diff reparse snapshot archive (v2), CLI, HTTP route, and move safety."""

from __future__ import annotations

from contextlib import closing
import hashlib
import io
import json
import plistlib
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.cli import build_parser
from wa_vault.ingest import (
    ADDRESSBOOK_REL_PATH,
    CORE_DATA_EPOCH,
    HOME_DOMAIN,
    WA_SHARED_DOMAIN,
    ingest_from_backup_uri,
    reparse_from_snapshot,
)
from wa_vault.locations import (
    LocationRegistry,
    VaultMoveManager,
    _remove_vault_artifacts,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.snapshots import (
    _sqlite_logical_digest,
    _write_filtered_manifest_db,
    default_pack_algo,
    list_reparse_snapshots,
    restore_reparse_snapshot,
    save_reparse_snapshot,
    snapshot_storage_summary,
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_mbfile_blob(size: int) -> bytes:
    return plistlib.dumps(
        {
            "$archiver": "NSKeyedArchiver",
            "$version": 100000,
            "$top": {"root": plistlib.UID(1)},
            "$objects": ["$null", {"Size": size, "Mode": 33188}],
        },
        fmt=plistlib.FMT_BINARY,
    )


def _make_chat_db(path: Path, message_count: int = 500, *, acct_jid: str = "15550101111@s.whatsapp.net") -> None:
    if path.exists():
        path.unlink()
    with closing(sqlite3.connect(str(path))) as conn:
        conn.executescript(
            """
            CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT);
            CREATE TABLE ZWAMESSAGE (
                Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT,
                ZMESSAGEDATE REAL, ZISFROMME INTEGER, ZFROMJID TEXT, ZTOJID TEXT,
                ZGROUPMEMBER INTEGER, ZPUSHNAME TEXT, ZMESSAGETYPE INTEGER,
                ZGROUPEVENTTYPE INTEGER, ZMEDIAITEM INTEGER, ZSTARRED INTEGER, ZTEXT TEXT
            );
            CREATE TABLE ZWAMEDIAITEM (
                Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT, ZTITLE TEXT,
                ZVCARDNAME TEXT, ZVCARDSTRING TEXT, ZLATITUDE REAL, ZLONGITUDE REAL,
                ZMOVIEDURATION INTEGER, ZMETADATA BLOB
            );
            """
        )
        conn.execute(
            "INSERT INTO ZWACHATSESSION VALUES (1, '15550102222@s.whatsapp.net', 'Peer One')"
        )
        base_ts = 1767225600.0 - CORE_DATA_EPOCH
        rows = [
            (
                idx,
                f"STZ-{idx:05d}",
                base_ts + idx * 60.0,
                1 if idx % 2 else 0,
                acct_jid if idx % 2 else "15550102222@s.whatsapp.net",
                "15550102222@s.whatsapp.net" if idx % 2 else acct_jid,
                f"Synthetic message payload #{idx:05d} with padding for row-diff verification",
            )
            for idx in range(1, message_count + 1)
        ]
        conn.executemany(
            """
            INSERT INTO ZWAMESSAGE (
                Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME,
                ZFROMJID, ZTOJID, ZMESSAGETYPE, ZGROUPEVENTTYPE, ZSTARRED, ZTEXT
            )
            VALUES (?, 1, ?, ?, ?, ?, ?, 0, 0, 0, ?)
            """,
            rows,
        )
        conn.commit()


def _append_chat_rows(path: Path, start_idx: int, count: int, *, acct_jid: str = "15550101111@s.whatsapp.net") -> None:
    with closing(sqlite3.connect(str(path))) as conn:
        base_ts = 1767225600.0 - CORE_DATA_EPOCH
        rows = [
            (
                idx,
                f"STZ-{idx:05d}",
                base_ts + idx * 60.0,
                1,
                acct_jid,
                "15550102222@s.whatsapp.net",
                f"Appended message #{idx:05d}",
            )
            for idx in range(start_idx, start_idx + count)
        ]
        conn.executemany(
            """
            INSERT INTO ZWAMESSAGE (
                Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME,
                ZFROMJID, ZTOJID, ZMESSAGETYPE, ZGROUPEVENTTYPE, ZSTARRED, ZTEXT
            )
            VALUES (?, 1, ?, ?, ?, ?, ?, 0, 0, 0, ?)
            """,
            rows,
        )
        conn.commit()


def _make_manifest_db(path: Path, extra_entries: list[tuple[str, str, str, int]] | None = None) -> None:
    if path.exists():
        path.unlink()
    with closing(sqlite3.connect(str(path))) as conn:
        conn.execute(
            "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
        )
        conn.execute("CREATE TABLE Properties (key TEXT PRIMARY KEY, value BLOB)")
        conn.execute("INSERT INTO Properties VALUES ('BuildVersion', X'32334131')")
        entries = list(extra_entries or [])
        entries.extend(
            [
                ("fid-wa-chat", WA_SHARED_DOMAIN, "ChatStorage.sqlite", 1),
                ("fid-ab", HOME_DOMAIN, ADDRESSBOOK_REL_PATH, 1),
                ("fid-other-app", "AppDomain-com.example.other", "Library/Preferences/other.plist", 1),
                ("fid-home-other", HOME_DOMAIN, "Library/SMS/sms.db", 1),
            ]
        )
        for fid, dom, rel, flags in entries:
            conn.execute(
                "INSERT INTO Files VALUES (?, ?, ?, ?, ?)",
                (fid, dom, rel, flags, _make_mbfile_blob(1024)),
            )
        conn.commit()


class SnapshotArchiveTests(unittest.TestCase):
    def test_sqlite_vacuum_and_deletions_yield_tiny_delta_and_exact_logical_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.create_collation("CUSTOM_SORT", lambda a, b: (a > b) - (a < b))
                conn.executescript(
                    """
                    CREATE TABLE items (
                        id INTEGER PRIMARY KEY,
                        label TEXT COLLATE CUSTOM_SORT,
                        num REAL,
                        raw BLOB,
                        mixed BLOB,
                        note TEXT
                    );
                    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER, event TEXT);
                    CREATE TRIGGER trg_items_insert AFTER INSERT ON items
                    BEGIN
                        INSERT INTO audit_log (item_id, event) VALUES (NEW.id, 'ins');
                    END;
                    """
                )
                rows = [
                    (
                        idx,
                        f"item-{idx:05d}-padding-for-realistic-row-size",
                        float(idx) / 3.0 if idx % 5 else None,
                        bytes([idx % 256]) * 16 if idx % 3 else None,
                        idx if idx % 4 == 0 else (float(idx) if idx % 4 == 1 else (str(idx) if idx % 4 == 2 else b"bin")),
                        None if idx % 2 else f"note-{idx:05d}-" + ("x" * 64),
                    )
                    for idx in range(1, 1501)
                ]
                conn.executemany(
                    "INSERT INTO items (id, label, num, raw, mixed, note) VALUES (?, ?, ?, ?, ?, ?)",
                    rows,
                )
                conn.commit()

            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)
            manifest_plist = root / "Manifest.plist"
            manifest_plist.write_bytes(plistlib.dumps({"IsEncrypted": False}, fmt=plistlib.FMT_BINARY))
            shared_plist = root / "WhatsApp.shared.plist"
            shared_plist.write_bytes(plistlib.dumps({"OwnPhoneNumber": "15550101111"}, fmt=plistlib.FMT_BINARY))

            chat_logical_1 = _sqlite_logical_digest(chat_db)
            chat_file_sha_1 = _sha256_file(chat_db)
            mplist_sha_1 = _sha256_file(manifest_plist)
            splist_sha_1 = _sha256_file(shared_plist)

            s1 = save_reparse_snapshot(
                vault_dir,
                source_id="dev-2026-01-01",
                label="Snap 1",
                source_uri="/tmp/backup1",
                device_udid="UDID-A",
                snapshot_date="2026-01-01",
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                chat_db_path=chat_db,
                shared_plist_path=shared_plist,
            )
            self.assertFalse(s1["deduplicated"])
            self.assertIsNone(s1["parent_id"])
            self.assertEqual(s1["chain_depth"], 0)
            self.assertEqual(s1["files"]["chat"]["mode"], "raw")

            # Delete 300 rows, insert 10, modify 5, then VACUUM (shifts every SQLite page).
            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.create_collation("CUSTOM_SORT", lambda a, b: (a > b) - (a < b))
                conn.execute("DELETE FROM items WHERE id BETWEEN 101 AND 400")
                for idx in range(1501, 1511):
                    conn.execute(
                        "INSERT INTO items (id, label, num, raw, mixed, note) VALUES (?, ?, ?, ?, ?, ?)",
                        (idx, f"new-{idx}", 1.5, b"\x01\x02", "txt", "added"),
                    )
                for idx in (1, 2, 3, 4, 5):
                    # Toggle mixed type (e.g. int -> float/str) to verify typeof() diff detection.
                    conn.execute("UPDATE items SET mixed = ?, note = ? WHERE id = ?", (1.0 if idx == 4 else f"mod-{idx}", "updated", idx))
                conn.commit()
                conn.execute("VACUUM")

            chat_logical_2 = _sqlite_logical_digest(chat_db)
            self.assertNotEqual(chat_logical_1, chat_logical_2)

            s2 = save_reparse_snapshot(
                vault_dir,
                source_id="dev-2026-01-02",
                label="Snap 2",
                source_uri="/tmp/backup2",
                device_udid="UDID-A",
                snapshot_date="2026-01-02",
                manifest_db_path=manifest_db,
                manifest_plist_path=manifest_plist,
                chat_db_path=chat_db,
                shared_plist_path=shared_plist,
            )
            self.assertFalse(s2["deduplicated"])
            self.assertEqual(s2["parent_id"], s1["snapshot_id"])
            self.assertEqual(s2["chain_depth"], 1)
            self.assertEqual(s2["files"]["chat"]["mode"], "sqlite_delta")
            self.assertEqual(s2["files"]["manifest_db"]["mode"], "unchanged")
            self.assertEqual(s2["files"]["manifest_plist"]["mode"], "unchanged")
            self.assertLess(s2["pack_bytes"], max(1, int(s1["pack_bytes"] * 0.15)))
            self.assertLess(s2["pack_bytes"], max(1, int(s2["total_raw_bytes"] * 0.05)))
            idx_size = (vault_dir / "snapshots" / "index.sqlite").stat().st_size
            self.assertLess(idx_size, 128 * 1024)

            # Restore Snapshot 1 (byte-exact base).
            out1 = root / "restore1"
            restored1 = restore_reparse_snapshot(vault_dir, s1["snapshot_id"], out1)
            self.assertEqual(_sha256_file(restored1["chat"]), chat_file_sha_1)
            self.assertEqual(_sha256_file(restored1["manifest_plist"]), mplist_sha_1)
            self.assertEqual(_sha256_file(restored1["shared_plist"]), splist_sha_1)
            self.assertEqual(restored1["shared_plist"].name, "group.net.whatsapp.WhatsApp.shared.plist")

            # Restore Snapshot 2 (delta replay, logically identical, trigger did not double-fire).
            out2 = root / "restore2"
            restored2 = restore_reparse_snapshot(vault_dir, s2["snapshot_id"], out2)
            self.assertEqual(_sqlite_logical_digest(restored2["chat"]), chat_logical_2)
            with closing(sqlite3.connect(str(restored2["chat"]))) as rconn:
                rconn.create_collation("CUSTOM_SORT", lambda a, b: (a > b) - (a < b))
                item_count = rconn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
                audit_count = rconn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                row4 = rconn.execute("SELECT typeof(mixed), mixed FROM items WHERE id = 4").fetchone()
            self.assertEqual(item_count, 1210)
            self.assertEqual(audit_count, 1510)  # Trigger did NOT re-fire during delta replay.
            self.assertEqual(row4, ("real", 1.0))

    def test_schema_evolution_no_pk_and_dropped_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.executescript(
                    """
                    CREATE TABLE keep_pk (id INTEGER PRIMARY KEY, name TEXT);
                    CREATE TABLE drop_me (id INTEGER PRIMARY KEY, val TEXT);
                    CREATE TABLE no_pk (k TEXT, v TEXT);
                    INSERT INTO keep_pk VALUES (1, 'one'), (2, 'two');
                    INSERT INTO drop_me VALUES (1, 'bye');
                    INSERT INTO no_pk VALUES ('a', '1'), ('b', '2');
                    """
                )
                conn.commit()
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            s1 = save_reparse_snapshot(vault_dir, source_id="sch-1", manifest_db_path=manifest_db, chat_db_path=chat_db)
            self.assertEqual(s1["chain_depth"], 0)

            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.execute("ALTER TABLE keep_pk ADD COLUMN extra TEXT DEFAULT 'ok'")
                conn.execute("DROP TABLE drop_me")
                conn.execute("CREATE TABLE added_tbl (code TEXT PRIMARY KEY, count INTEGER)")
                conn.execute("INSERT INTO added_tbl VALUES ('x', 42)")
                conn.execute("DELETE FROM no_pk WHERE k = 'a'")
                conn.execute("INSERT INTO no_pk VALUES ('c', '3')")
                conn.execute("CREATE INDEX idx_keep_extra ON keep_pk (extra)")
                conn.commit()

            expected_logical = _sqlite_logical_digest(chat_db)
            s2 = save_reparse_snapshot(vault_dir, source_id="sch-2", manifest_db_path=manifest_db, chat_db_path=chat_db)
            self.assertEqual(s2["parent_id"], s1["snapshot_id"])

            restored = restore_reparse_snapshot(vault_dir, s2["snapshot_id"], root / "out_sch")
            self.assertEqual(_sqlite_logical_digest(restored["chat"]), expected_logical)
            with closing(sqlite3.connect(str(restored["chat"]))) as rconn:
                tables = {
                    r[0]
                    for r in rconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                self.assertEqual(tables, {"keep_pk", "no_pk", "added_tbl"})
                self.assertEqual(rconn.execute("SELECT code, count FROM added_tbl").fetchall(), [("x", 42)])
                self.assertEqual(sorted(rconn.execute("SELECT k, v FROM no_pk").fetchall()), [("b", "2"), ("c", "3")])

    def test_filtered_manifest_and_manifest_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "Manifest.db"
            dst = root / "FilteredManifest.db"
            extra = [
                (f"fid-wa-{i:04d}", WA_SHARED_DOMAIN, f"Media/{i:04d}.jpg", 1)
                for i in range(1, 501)
            ]
            _make_manifest_db(src, extra_entries=extra)

            _write_filtered_manifest_db(
                src,
                dst,
                wa_shared_domain=WA_SHARED_DOMAIN,
                home_domain=HOME_DOMAIN,
                addressbook_rel_path=ADDRESSBOOK_REL_PATH,
            )
            with closing(sqlite3.connect(str(dst))) as conn:
                doms = {r[0] for r in conn.execute("SELECT DISTINCT domain FROM Files").fetchall()}
                props = conn.execute("SELECT key, value FROM Properties").fetchall()
            self.assertEqual(doms, {WA_SHARED_DOMAIN, HOME_DOMAIN})
            self.assertEqual(props, [("BuildVersion", b"23A1")])

            vault_dir = root / "vault"
            init_vault_db(vault_dir)
            chat_db = root / "ChatStorage.sqlite"
            _make_chat_db(chat_db, message_count=20)
            s1 = save_reparse_snapshot(vault_dir, source_id="man-1", manifest_db_path=src, chat_db_path=chat_db)

            # Delete 50% of WA media rows from Manifest.db and VACUUM.
            with closing(sqlite3.connect(str(src))) as conn:
                conn.execute("DELETE FROM Files WHERE relativePath LIKE 'Media/02%' OR relativePath LIKE 'Media/03%' OR relativePath LIKE 'Media/04%'")
                conn.commit()
                conn.execute("VACUUM")
            s2 = save_reparse_snapshot(vault_dir, source_id="man-2", manifest_db_path=src, chat_db_path=chat_db)
            self.assertEqual(s2["files"]["manifest_db"]["mode"], "sqlite_delta")
            self.assertEqual(s2["files"]["chat"]["mode"], "unchanged")
            self.assertLess(s2["pack_bytes"], max(1, int(s1["pack_bytes"] * 0.2)))

            restored = restore_reparse_snapshot(vault_dir, s2["snapshot_id"], root / "out_man")
            with closing(sqlite3.connect(str(restored["manifest_db"]))) as rconn:
                cnt = rconn.execute("SELECT COUNT(*) FROM Files WHERE relativePath LIKE 'Media/%'").fetchone()[0]
            self.assertEqual(cnt, 200)

    def test_idempotency_and_immutability_for_same_source_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            _make_chat_db(chat_db, message_count=50)
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            first = save_reparse_snapshot(
                vault_dir,
                source_id="same-src",
                snapshot_date="2026-01-05",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertFalse(first["deduplicated"])
            self.assertEqual(first["snapshot_id"], "same-src")

            # Identical content -> deduplicated=True, no extra row/pack.
            dup = save_reparse_snapshot(
                vault_dir,
                source_id="same-src",
                snapshot_date="2026-01-05",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertTrue(dup["deduplicated"])
            self.assertEqual(dup["snapshot_id"], first["snapshot_id"])
            self.assertEqual(len(list_reparse_snapshots(vault_dir)), 1)
            self.assertEqual(len(list((vault_dir / "snapshots" / "packs").glob("*.pack"))), 1)

            # Mutated content with same source_id -> immutable new snapshot_id.
            _append_chat_rows(chat_db, 51, 3)
            changed_logical = _sqlite_logical_digest(chat_db)
            changed = save_reparse_snapshot(
                vault_dir,
                source_id="same-src",
                snapshot_date="2026-01-05",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertFalse(changed["deduplicated"])
            self.assertTrue(changed["snapshot_id"].startswith("same-src-"))
            self.assertNotEqual(changed["snapshot_id"], first["snapshot_id"])
            self.assertEqual(len(list_reparse_snapshots(vault_dir)), 2)

            r_orig = restore_reparse_snapshot(vault_dir, first["snapshot_id"], root / "out_orig")
            r_new = restore_reparse_snapshot(vault_dir, changed["snapshot_id"], root / "out_new")
            self.assertEqual(_sha256_file(r_orig["chat"]), first["files"]["chat"]["sha256"])
            self.assertEqual(_sqlite_logical_digest(r_new["chat"]), changed_logical)

    def test_zlib_and_default_zstd_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            _make_chat_db(chat_db, message_count=40)
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            s_zlib = save_reparse_snapshot(
                vault_dir,
                source_id="src-zlib",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
                algo="zlib",
            )
            self.assertEqual(s_zlib["pack_algo"], "zlib")

            _append_chat_rows(chat_db, 41, 2)
            expected_logical = _sqlite_logical_digest(chat_db)
            s_def = save_reparse_snapshot(
                vault_dir,
                source_id="src-default",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertEqual(s_def["pack_algo"], default_pack_algo())

            r1 = restore_reparse_snapshot(vault_dir, s_zlib["snapshot_id"], root / "r_zlib")
            r2 = restore_reparse_snapshot(vault_dir, s_def["snapshot_id"], root / "r_def")
            self.assertEqual(_sha256_file(r1["chat"]), s_zlib["files"]["chat"]["sha256"])
            self.assertEqual(_sqlite_logical_digest(r2["chat"]), expected_logical)

            with self.assertRaises(ValueError):
                save_reparse_snapshot(
                    vault_dir,
                    source_id="src-bad",
                    manifest_db_path=manifest_db,
                    chat_db_path=chat_db,
                    algo="unknown-algo",
                )

    def test_missing_and_corrupt_pack_fail_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            _make_chat_db(chat_db, message_count=30)
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            snap = save_reparse_snapshot(
                vault_dir,
                source_id="src-corrupt",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
                algo="zlib",
            )

            with self.assertRaises(FileNotFoundError):
                restore_reparse_snapshot(vault_dir, "does-not-exist", root / "out_missing_id")

            pack_path = vault_dir / "snapshots" / snap["pack_rel"]
            orig_bytes = pack_path.read_bytes()

            # Corrupt pack payload bytes -> ValueError.
            pack_path.write_bytes(b"not-valid-zlib-data")
            with self.assertRaises(ValueError):
                restore_reparse_snapshot(vault_dir, snap["snapshot_id"], root / "out_corrupt_stream")

            # Missing packfile -> FileNotFoundError.
            pack_path.unlink()
            with self.assertRaises(FileNotFoundError):
                restore_reparse_snapshot(vault_dir, snap["snapshot_id"], root / "out_missing_pack")

            # Restore base pack and test escaped pack_rel -> ValueError.
            pack_path.write_bytes(orig_bytes)
            idx_path = vault_dir / "snapshots" / "index.sqlite"
            with closing(sqlite3.connect(str(idx_path))) as conn:
                conn.execute("UPDATE snapshots SET pack_rel = '../evil.pack'")
                conn.commit()
            with self.assertRaises(ValueError):
                restore_reparse_snapshot(vault_dir, snap["snapshot_id"], root / "out_escape")

    def test_ingest_backup_reparse_cli_and_http_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_dir = root / "ios_backup"
            backup_dir.mkdir(parents=True)
            vault_dir = root / "vault"

            (backup_dir / "Manifest.plist").write_bytes(
                plistlib.dumps(
                    {"IsEncrypted": False, "Lockdown": {"UniqueDeviceID": "SYNTHETIC-UDID-777"}},
                    fmt=plistlib.FMT_BINARY,
                )
            )
            (backup_dir / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "Device Name": "Test Phone",
                        "Unique Identifier": "SYNTHETIC-UDID-777",
                        "Last Backup Date": "2026-02-01T12:00:00Z",
                    },
                    fmt=plistlib.FMT_BINARY,
                )
            )

            chat_src = root / "_tmp_chat.sqlite"
            _make_chat_db(chat_src, message_count=15)
            chat_bytes = chat_src.read_bytes()
            chat_fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-ChatStorage.sqlite".encode("utf-8")).hexdigest()
            chat_disk = backup_dir / chat_fid[:2] / chat_fid
            chat_disk.parent.mkdir(parents=True, exist_ok=True)
            chat_disk.write_bytes(chat_bytes)

            with closing(sqlite3.connect(str(backup_dir / "Manifest.db"))) as mconn:
                mconn.execute(
                    "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
                )
                mconn.execute(
                    "INSERT INTO Files VALUES (?, ?, ?, 1, ?)",
                    (chat_fid, WA_SHARED_DOMAIN, "ChatStorage.sqlite", _make_mbfile_blob(len(chat_bytes))),
                )
                mconn.execute(
                    "INSERT INTO Files VALUES (?, ?, ?, 1, ?)",
                    ("other-fid", "AppDomain-com.example.other", "Other.plist", _make_mbfile_blob(10)),
                )
                mconn.commit()

            ingest_res = ingest_from_backup_uri(vault_dir, str(backup_dir))
            self.assertIn("snapshot", ingest_res)
            snap_id = ingest_res["snapshot"]["snapshot_id"]

            # Wipe messages and reparse from snapshot -> messages are restored.
            with closing(connect_vault(vault_dir)) as vconn:
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 15)
                vconn.execute("DELETE FROM messages")
                vconn.commit()
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)

            rep_res = reparse_from_snapshot(vault_dir, reparse_all=True)
            self.assertEqual(rep_res["count"], 1)
            self.assertEqual(rep_res["results"][0]["snapshot_id"], snap_id)
            with closing(connect_vault(vault_dir)) as vconn:
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 15)

            srv = create_server(vault_dir, host="127.0.0.1", port=0)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                port = srv.server_address[1]
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/snapshots", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    api_payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(api_payload["snapshot_count"], 1)
                self.assertEqual(api_payload["snapshots"][0]["snapshot_id"], snap_id)
            finally:
                srv.shutdown()
                srv.server_close()

            parser = build_parser()
            stdout_buf = io.StringIO()
            with mock.patch("sys.stdout", stdout_buf):
                args = parser.parse_args(["snapshots", "--vault", str(vault_dir)])
                args.func(args)
            self.assertEqual(json.loads(stdout_buf.getvalue())["snapshot_count"], 1)

            stdout_rep = io.StringIO()
            with mock.patch("sys.stdout", stdout_rep):
                args = parser.parse_args(["reparse", "--vault", str(vault_dir), "--snapshot", snap_id])
                args.func(args)
            self.assertEqual(json.loads(stdout_rep.getvalue())["count"], 1)

    def test_locations_move_copy_and_remove_handle_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_vault = root / "src_vault"
            dst_same = root / "dst_same"
            dst_cross = root / "dst_cross"
            init_vault_db(src_vault)

            chat_db = root / "ChatStorage.sqlite"
            _make_chat_db(chat_db, message_count=30)
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            snap = save_reparse_snapshot(
                src_vault,
                source_id="loc-snap",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertTrue((src_vault / "snapshots" / "index.sqlite").is_file())
            est = VaultMoveManager._estimate_required_bytes(src_vault)
            self.assertGreater(est, (src_vault / "snapshots" / "index.sqlite").stat().st_size)

            reg = LocationRegistry(root / "locations.json")
            reg.add(src_vault, set_active=True)
            mgr = VaultMoveManager()
            mgr.start(src_vault, dst_same, registry=reg)
            for _ in range(100):
                if not mgr.status()["running"]:
                    break
                time.sleep(0.02)
            self.assertEqual(mgr.status()["phase"], "done")
            self.assertFalse((src_vault / "snapshots").exists())
            self.assertTrue((dst_same / "snapshots" / "index.sqlite").is_file())

            restored = restore_reparse_snapshot(dst_same, snap["snapshot_id"], root / "out_moved")
            self.assertEqual(_sha256_file(restored["chat"]), snap["files"]["chat"]["sha256"])

            mgr.start(dst_same, dst_cross, registry=reg, remove_source=False, force_copy=True)
            for _ in range(100):
                if not mgr.status()["running"]:
                    break
                time.sleep(0.02)
            self.assertEqual(mgr.status()["phase"], "done")
            self.assertTrue((dst_cross / "snapshots" / "index.sqlite").is_file())
            restored_x = restore_reparse_snapshot(dst_cross, snap["snapshot_id"], root / "out_cross")
            self.assertEqual(_sha256_file(restored_x["chat"]), snap["files"]["chat"]["sha256"])

            unrelated = dst_cross / "keep_me.txt"
            unrelated.write_text("keep")
            _remove_vault_artifacts(dst_cross)
            self.assertFalse((dst_cross / "snapshots").exists())
            self.assertFalse((dst_cross / "vault.sqlite").exists())
            self.assertTrue(unrelated.is_file())

            plain_src = root / "plain_src"
            plain_dst = root / "plain_dst"
            init_vault_db(plain_src)
            init_vault_db(plain_dst)
            reg2 = LocationRegistry(root / "locations2.json")
            reg2.add(plain_src, set_active=True)
            mgr2 = VaultMoveManager()
            mgr2.start(plain_src, plain_dst, registry=reg2)
            for _ in range(100):
                if not mgr2.status()["running"]:
                    break
                time.sleep(0.02)
            self.assertEqual(mgr2.status()["phase"], "done")

    def test_pack_filename_collision_and_path_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            chat_a = root / "chat_a.sqlite"
            chat_b = root / "chat_b.sqlite"
            chat_c = root / "chat_c.sqlite"
            _make_chat_db(chat_a, message_count=10)
            _make_chat_db(chat_b, message_count=12)
            _make_chat_db(chat_c, message_count=14)

            s1 = save_reparse_snapshot(vault_dir, source_id="a/b", manifest_db_path=manifest_db, chat_db_path=chat_a)
            s2 = save_reparse_snapshot(vault_dir, source_id="a_b", manifest_db_path=manifest_db, chat_db_path=chat_b)
            s3 = save_reparse_snapshot(vault_dir, source_id="../escape:1", manifest_db_path=manifest_db, chat_db_path=chat_c)

            packs_dir = (vault_dir / "snapshots" / "packs").resolve()
            pack_rels = [s["pack_rel"] for s in (s1, s2, s3)]
            self.assertEqual(len(set(pack_rels)), 3)
            for rel in pack_rels:
                self.assertTrue((vault_dir / "snapshots" / rel).resolve().is_relative_to(packs_dir))

    def test_nocase_case_only_edit_and_nopk_table_with_index_preserve_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)

            chat_db = root / "ChatStorage.sqlite"
            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.executescript(
                    """
                    CREATE TABLE contacts_nc (
                        id INTEGER PRIMARY KEY,
                        name TEXT COLLATE NOCASE
                    );
                    CREATE TABLE pk_nc (
                        code TEXT PRIMARY KEY COLLATE NOCASE,
                        val INTEGER
                    );
                    CREATE TABLE nopk_idx (k TEXT, v TEXT);
                    CREATE INDEX idx_nopk_k ON nopk_idx (k);
                    INSERT INTO contacts_nc VALUES (1, 'alice'), (2, 'bob');
                    INSERT INTO pk_nc VALUES ('keyA', 10), ('keyB', 20);
                    INSERT INTO nopk_idx VALUES ('x', '1'), ('y', '2');
                    """
                )
                conn.commit()
            manifest_db = root / "Manifest.db"
            _make_manifest_db(manifest_db)

            s1 = save_reparse_snapshot(
                vault_dir,
                source_id="nc-1",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )

            with closing(sqlite3.connect(str(chat_db))) as conn:
                conn.execute("UPDATE contacts_nc SET name = 'Alice' WHERE id = 1")
                conn.execute("UPDATE pk_nc SET code = 'KEYA' WHERE code = 'keyA'")
                conn.execute("UPDATE nopk_idx SET v = '99' WHERE k = 'x'")
                conn.commit()

            expected_logical = _sqlite_logical_digest(chat_db)
            s2 = save_reparse_snapshot(
                vault_dir,
                source_id="nc-2",
                manifest_db_path=manifest_db,
                chat_db_path=chat_db,
            )
            self.assertEqual(s2["parent_id"], s1["snapshot_id"])
            self.assertEqual(s2["files"]["chat"]["mode"], "sqlite_delta")

            restored = restore_reparse_snapshot(vault_dir, s2["snapshot_id"], root / "out_nc")
            self.assertEqual(_sqlite_logical_digest(restored["chat"]), expected_logical)
            with closing(sqlite3.connect(str(restored["chat"]))) as rconn:
                name1 = rconn.execute("SELECT name FROM contacts_nc WHERE id = 1").fetchone()[0]
                codes = sorted(r[0] for r in rconn.execute("SELECT code FROM pk_nc").fetchall())
                idx_row = rconn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_nopk_k'"
                ).fetchone()
            self.assertEqual(name1, "Alice")
            self.assertEqual(codes, ["KEYA", "keyB"])
            self.assertIsNotNone(idx_row)


if __name__ == "__main__":
    unittest.main()
