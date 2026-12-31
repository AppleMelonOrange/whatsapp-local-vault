"""Tests for local storage locations, multi-account registry, and safe move/merge."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from wa_vault.crypto import chmod_private
from wa_vault.ingest import CORE_DATA_EPOCH, WA_SHARED_DOMAIN, ingest_from_decrypted_files
from wa_vault.locations import (
    LocationRegistry,
    VaultMoveManager,
    inspect_location,
    location_id_for_path,
    summarize_accounts,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server


def _http_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Content-Type": "application/json"} if body is not None else {}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))


def _make_unencrypted_backup(
    backup_dir: Path,
    *,
    account_jid: str,
    chat_jid: str,
    chat_name: str,
    messages: list[tuple[str, str, float]],
    snapshot_date: str = "2026-01-01T00:00:00Z",
    udid: str = "0000000000000001",
) -> None:
    """Create a minimal unencrypted Finder-style backup dir with ChatStorage + Manifest."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    plist_data = {"IsEncrypted": False, "Version": "10.0"}
    (backup_dir / "Manifest.plist").write_bytes(
        plistlib.dumps(plist_data, fmt=plistlib.FMT_BINARY)
    )
    (backup_dir / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "Device Name": "Test iPhone",
                "Unique Identifier": udid,
                "Last Backup Date": snapshot_date,
            },
            fmt=plistlib.FMT_BINARY,
        )
    )

    chat_db = backup_dir / "_tmp_chat.sqlite"
    conn = sqlite3.connect(str(chat_db))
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
        CREATE TABLE ZWAGROUPMEMBER (
            Z_PK INTEGER PRIMARY KEY, ZMEMBERJID TEXT, ZCONTACTNAME TEXT, ZFIRSTNAME TEXT
        );
        CREATE TABLE ZWAPROFILEPUSHNAME (ZJID TEXT, ZPUSHNAME TEXT);
        CREATE TABLE ZWAMESSAGEDATAITEM (ZMESSAGE INTEGER, ZTITLE TEXT, ZSUMMARY TEXT);
        """
    )
    conn.execute("INSERT INTO ZWACHATSESSION VALUES (1, ?, ?)", (chat_jid, chat_name))
    for idx, (stanza_id, text, ts_offset) in enumerate(messages, start=1):
        conn.execute(
            """
            INSERT INTO ZWAMESSAGE (
                Z_PK, ZCHATSESSION, ZSTANZAID, ZMESSAGEDATE, ZISFROMME,
                ZFROMJID, ZTOJID, ZMESSAGETYPE, ZGROUPEVENTTYPE, ZSTARRED, ZTEXT
            )
            VALUES (?, 1, ?, ?, 1, ?, ?, 0, 0, 0, ?)
            """,
            (idx, stanza_id, ts_offset, account_jid, chat_jid, text),
        )
    conn.commit()
    conn.close()

    chat_fid = hashlib.sha1(f"{WA_SHARED_DOMAIN}-ChatStorage.sqlite".encode("utf-8")).hexdigest()
    chat_sub = backup_dir / chat_fid[:2]
    chat_sub.mkdir(parents=True, exist_ok=True)
    chat_bytes = chat_db.read_bytes()
    (chat_sub / chat_fid).write_bytes(chat_bytes)
    chat_db.unlink()

    mbfile_blob = plistlib.dumps(
        {
            "$archiver": "NSKeyedArchiver",
            "$top": {"root": plistlib.UID(1)},
            "$objects": ["$null", {"Size": len(chat_bytes), "ProtectionClass": 3}],
        },
        fmt=plistlib.FMT_BINARY,
    )
    mdb = sqlite3.connect(str(backup_dir / "Manifest.db"))
    mdb.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    mdb.execute(
        "INSERT INTO Files VALUES (?, ?, ?, 1, ?)",
        (chat_fid, WA_SHARED_DOMAIN, "ChatStorage.sqlite", mbfile_blob),
    )
    mdb.commit()
    mdb.close()


def _seed_populated_vault(
    vault_dir: Path,
    *,
    account_jid: str,
    source_id: str,
    chat_jid: str,
    chat_name: str,
    messages: list[tuple[str, str, float]],
    blob_payloads: list[tuple[str, bytes, str]] | None = None,
) -> None:
    """Populate a vault directory with messages and optional verified media blobs."""
    init_vault_db(vault_dir)
    conn = connect_vault(vault_dir)
    try:
        conn.execute(
            """
            INSERT INTO sources (
                source_id, label, source_type, uri, is_encrypted,
                snapshot_date, account_jid, ingested_at
            )
            VALUES (?, ?, 'local_ios_backup', ?, 0, '2026-01-01T00:00:00Z', ?, '2026-01-01T00:00:00Z')
            """,
            (source_id, source_id, str(vault_dir / source_id), account_jid),
        )
        conn.execute(
            """
            INSERT INTO chats (chat_jid, display_name, chat_type)
            VALUES (?, ?, 'dm')
            """,
            (chat_jid, chat_name),
        )
        for stanza_id, text, ts in messages:
            conn.execute(
                """
                INSERT INTO messages (
                    chat_jid, stanza_id, sent_ts, is_from_me, sender_jid,
                    sender_name, msg_type, text, source_id
                )
                VALUES (?, ?, ?, 1, ?, 'Me', 0, ?, ?)
                """,
                (chat_jid, stanza_id, CORE_DATA_EPOCH + ts, account_jid, text, source_id),
            )
        if blob_payloads:
            for idx, (stanza_id, payload, ext) in enumerate(blob_payloads, start=1):
                sha = hashlib.sha256(payload).hexdigest()
                rel_disk = f"{sha[:2]}/{sha}{ext}"
                disk_file = vault_dir / "media" / rel_disk
                disk_file.parent.mkdir(parents=True, exist_ok=True)
                chmod_private(disk_file.parent, is_dir=True)
                disk_file.write_bytes(payload)
                chmod_private(disk_file)
                conn.execute(
                    """
                    INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
                    VALUES (?, ?, 'image/jpeg', ?, ?, ?)
                    """,
                    (sha, ext, len(payload), rel_disk, source_id),
                )
                conn.execute(
                    """
                    INSERT INTO messages (
                        chat_jid, stanza_id, sent_ts, is_from_me, sender_jid,
                        msg_type, media_rel_path, media_sha256, media_mime, media_size, source_id
                    )
                    VALUES (?, ?, ?, 0, ?, 1, ?, ?, 'image/jpeg', ?, ?)
                    """,
                    (
                        chat_jid,
                        stanza_id,
                        CORE_DATA_EPOCH + 1000 + idx,
                        chat_jid,
                        f"Media/{stanza_id}{ext}",
                        sha,
                        len(payload),
                        source_id,
                    ),
                )
        from wa_vault.ingest import recompute_chat_stats

        recompute_chat_stats(conn)
        conn.commit()
    finally:
        conn.close()


class TestLocations(unittest.TestCase):
    def _start_server(self, vault_dir: Path | None = None, *, registry_path: Path | None = None):
        server = create_server(vault_dir, host="127.0.0.1", port=0, registry_path=registry_path)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        host, port = server.server_address
        return server, f"http://{host}:{port}"

    def _stop_server(self, server) -> None:
        server.vault_app.cancel_all()
        server.shutdown()
        server.server_close()

    def test_registry_persistence_dedup_offline_and_remove_pointer_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_path = root / "config" / "locations.json"
            loc_a = root / "vault_a"
            loc_b = root / "vault_b"
            loc_offline = root / "offline_drive"
            loc_a.mkdir()
            loc_b.mkdir()
            _seed_populated_vault(
                loc_a,
                account_jid="15550001001@s.whatsapp.net",
                source_id="src-a",
                chat_jid="15550009001@s.whatsapp.net",
                chat_name="Alice",
                messages=[("m1", "hello", 10.0)],
            )

            reg = LocationRegistry(
                registry_path=reg_path,
                initial_locations=[loc_a, loc_a, loc_b, loc_offline],
                active_location=loc_a,
            )
            self.assertEqual(len(reg.list_paths()), 3)
            self.assertTrue(reg_path.is_file())
            raw_json = json.loads(reg_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_json["version"], 1)
            self.assertEqual(len(raw_json["locations"]), 3)
            # Pure SSOT: no cached counts or phone numbers stored in locations.json.
            self.assertEqual(set(raw_json.keys()), {"version", "locations", "active_location"})

            # Reload from disk.
            reg2 = LocationRegistry(registry_path=reg_path)
            self.assertEqual(reg2.list_paths(), reg.list_paths())
            self.assertEqual(reg2.active_path(), loc_a.resolve())

            info_a = inspect_location(loc_a, active_path=reg2.active_path())
            info_off = inspect_location(loc_offline, active_path=reg2.active_path())
            self.assertTrue(info_a["online"])
            self.assertTrue(info_a["initialized"])
            self.assertTrue(info_a["has_data"])
            self.assertTrue(info_a["is_active"])
            self.assertFalse(info_off["online"])
            self.assertFalse(info_off["initialized"])
            self.assertFalse(info_off["has_data"])

            # Removing loc_a removes pointer ONLY, files on disk remain intact.
            new_active = reg2.remove(loc_a)
            self.assertEqual(new_active, loc_b.resolve())
            self.assertTrue((loc_a / "vault.sqlite").is_file())

    def test_multi_account_inspection_switch_and_vault_query_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_path = root / "locations.json"
            vault_1 = root / "vault_acct1"
            vault_2 = root / "vault_acct2"
            _seed_populated_vault(
                vault_1,
                account_jid="15550001001@s.whatsapp.net",
                source_id="s1",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Chat One",
                messages=[("s1-m1", "alpha only", 10.0)],
            )
            _seed_populated_vault(
                vault_2,
                account_jid="15550002002@s.whatsapp.net",
                source_id="s2",
                chat_jid="15550008002@s.whatsapp.net",
                chat_name="Chat Two",
                messages=[("s2-m1", "beta only", 20.0)],
            )

            server, url = self._start_server(vault_1, registry_path=reg_path)
            try:
                st, loc_add = _http_json(
                    url,
                    "/api/locations/add",
                    method="POST",
                    body={"path": str(vault_2), "set_active": False},
                )
                self.assertEqual(st, 200)
                self.assertEqual(len(loc_add["accounts"]), 2)

                st, locs_res = _http_json(url, "/api/locations")
                self.assertEqual(st, 200)
                self.assertEqual(locs_res["active_location_id"], location_id_for_path(vault_1))
                self.assertEqual(len(locs_res["accounts"]), 2)

                # Active is vault_1, override with ?vault=<id_2>.
                id_2 = location_id_for_path(vault_2)
                st, chats_1 = _http_json(url, "/api/chats")
                self.assertEqual(st, 200)
                self.assertEqual([c["display_name"] for c in chats_1["chats"]], ["Chat One"])

                st, chats_2 = _http_json(url, f"/api/chats?vault={id_2}")
                self.assertEqual(st, 200)
                self.assertEqual([c["display_name"] for c in chats_2["chats"]], ["Chat Two"])

                # Switch active location to vault_2.
                st, sel = _http_json(
                    url, "/api/locations/select", method="POST", body={"id": id_2}
                )
                self.assertEqual(st, 200)
                st, status = _http_json(url, "/api/status")
                self.assertEqual(status["active_location_id"], id_2)
                self.assertEqual(status["account_jid"], "15550002002@s.whatsapp.net")
            finally:
                self._stop_server(server)

    def test_same_fs_move_and_force_copy_with_cancel_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_path = root / "locations.json"
            src = root / "vault_src"
            dst_same = root / "vault_moved"
            dst_copy = root / "vault_copied"
            dst_cancel = root / "vault_cancelled"

            blobs = [
                (f"b{i}", f"payload-{i}-".encode("utf-8") * 512, ".jpg")
                for i in range(6)
            ]
            _seed_populated_vault(
                src,
                account_jid="15550001001@s.whatsapp.net",
                source_id="src-move",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Media Chat",
                messages=[("m1", "with media", 10.0)],
                blob_payloads=blobs,
            )

            # 1. Cancel safety test on force_copy move: source and registry stay intact.
            reg_cancel = LocationRegistry(initial_locations=[src], active_location=src)
            mover_cancel = VaultMoveManager()
            mover_cancel.start(
                src,
                dst_cancel,
                registry=reg_cancel,
                remove_source=True,
                force_copy=True,
            )
            mover_cancel.cancel()
            for _ in range(100):
                if not mover_cancel.status()["running"]:
                    break
                time.sleep(0.02)
            self.assertFalse(mover_cancel.status()["running"])
            self.assertTrue((src / "vault.sqlite").is_file())
            self.assertEqual(reg_cancel.active_path(), src.resolve())

            # 2. Same-filesystem move via HTTP API.
            server, url = self._start_server(src, registry_path=reg_path)
            try:
                st, mv1 = _http_json(
                    url,
                    "/api/locations/move",
                    method="POST",
                    body={"dest_path": str(dst_same)},
                )
                self.assertEqual(st, 200)
                self.assertTrue(mv1["ok"])
                for _ in range(100):
                    _, ms = _http_json(url, "/api/locations/move/status")
                    if not ms["running"]:
                        break
                    time.sleep(0.02)
                self.assertEqual(ms["phase"], "done")
                self.assertTrue((dst_same / "vault.sqlite").is_file())
                self.assertFalse((src / "vault.sqlite").exists())
                _, st_after = _http_json(url, "/api/status")
                self.assertEqual(st_after["active_location_id"], location_id_for_path(dst_same))

                # 3. Cross-filesystem simulation (force_copy=True) with SHA-256 verification.
                st, mv2 = _http_json(
                    url,
                    "/api/locations/move",
                    method="POST",
                    body={"dest_path": str(dst_copy), "force_copy": True, "remove_source": True},
                )
                self.assertEqual(st, 200)
                for _ in range(100):
                    _, ms2 = _http_json(url, "/api/locations/move/status")
                    if not ms2["running"]:
                        break
                    time.sleep(0.02)
                self.assertEqual(ms2["phase"], "done")
                self.assertEqual(ms2["done_files"], len(blobs))
                self.assertTrue((dst_copy / "vault.sqlite").is_file())
                self.assertFalse((dst_same / "vault.sqlite").exists())
                _, st_final = _http_json(url, "/api/status")
                self.assertEqual(st_final["active_location_id"], location_id_for_path(dst_copy))
                self.assertEqual(st_final["messages"], 1 + len(blobs))
            finally:
                self._stop_server(server)

    def test_move_destination_conflict_409_and_merge_same_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_path = root / "locations.json"
            vault_src = root / "vault_src"
            vault_diff = root / "vault_diff_acct"
            vault_same = root / "vault_same_acct"

            blob_a = (b"blob-alpha-data-" * 64)
            blob_b = (b"blob-beta-data-" * 64)
            _seed_populated_vault(
                vault_src,
                account_jid="15550001001@s.whatsapp.net",
                source_id="src-1",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Shared Chat",
                messages=[("m-src", "unique source keyword", 10.0)],
                blob_payloads=[("media-src", blob_a, ".jpg")],
            )
            _seed_populated_vault(
                vault_diff,
                account_jid="15550002002@s.whatsapp.net",
                source_id="src-diff",
                chat_jid="15550008009@s.whatsapp.net",
                chat_name="Other Account Chat",
                messages=[("m-diff", "other account", 15.0)],
            )
            _seed_populated_vault(
                vault_same,
                account_jid="15550001001@s.whatsapp.net",
                source_id="src-2",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Shared Chat",
                messages=[("m-dst", "unique target keyword", 20.0)],
                blob_payloads=[("media-dst", blob_b, ".jpg")],
            )

            server, url = self._start_server(vault_src, registry_path=reg_path)
            try:
                # Different account -> 409 dest_has_data, same_account: False.
                st, err_diff = _http_json(
                    url,
                    "/api/locations/move",
                    method="POST",
                    body={"dest_path": str(vault_diff)},
                )
                self.assertEqual(st, 409)
                self.assertEqual(err_diff["code"], "dest_has_data")
                self.assertFalse(err_diff["same_account"])

                # Same account without merge -> 409 dest_has_data, same_account: True.
                st, err_same = _http_json(
                    url,
                    "/api/locations/move",
                    method="POST",
                    body={"dest_path": str(vault_same)},
                )
                self.assertEqual(st, 409)
                self.assertEqual(err_same["code"], "dest_has_data")
                self.assertTrue(err_same["same_account"])

                # Same account with merge=True -> merges messages, sources, media, FTS.
                st, mv = _http_json(
                    url,
                    "/api/locations/move",
                    method="POST",
                    body={"dest_path": str(vault_same), "merge": True, "remove_source": True},
                )
                self.assertEqual(st, 200)
                for _ in range(100):
                    _, ms = _http_json(url, "/api/locations/move/status")
                    if not ms["running"]:
                        break
                    time.sleep(0.02)
                self.assertEqual(ms["phase"], "done")
                self.assertFalse((vault_src / "vault.sqlite").exists())

                _, search_src = _http_json(url, "/api/search?q=source")
                _, search_dst = _http_json(url, "/api/search?q=target")
                self.assertEqual(len(search_src["results"]), 1)
                self.assertEqual(len(search_dst["results"]), 1)

                _, srcs = _http_json(url, "/api/sources")
                self.assertEqual({s["source_id"] for s in srcs["sources"]}, {"src-1", "src-2"})
            finally:
                self._stop_server(server)

    def test_fs_mkdir_validation_and_creation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server, url = self._start_server(None, registry_path=root / "locations.json")
            try:
                st, ok_res = _http_json(
                    url,
                    "/api/fs/mkdir",
                    method="POST",
                    body={"parent": str(root), "name": "MyVaultDir"},
                )
                self.assertEqual(st, 200)
                self.assertTrue(ok_res["ok"])
                self.assertTrue((root / "MyVaultDir").is_dir())

                for bad_name in ("", "..", ".", "a/b", "a\\b", "../escape"):
                    st_bad, _ = _http_json(
                        url,
                        "/api/fs/mkdir",
                        method="POST",
                        body={"parent": str(root), "name": bad_name},
                    )
                    self.assertEqual(st_bad, 400, f"Expected 400 for {bad_name!r}")
            finally:
                self._stop_server(server)

    def test_sources_add_account_mismatch_returns_matching_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_path = root / "locations.json"
            vault_1 = root / "vault_acct1"
            vault_2 = root / "vault_acct2"
            backup_2 = root / "backup_acct2"

            _seed_populated_vault(
                vault_1,
                account_jid="15550001001@s.whatsapp.net",
                source_id="s1",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Chat 1",
                messages=[("m1", "hi", 10.0)],
            )
            _seed_populated_vault(
                vault_2,
                account_jid="15550002002@s.whatsapp.net",
                source_id="s2",
                chat_jid="15550008002@s.whatsapp.net",
                chat_name="Chat 2",
                messages=[("m2", "hello", 20.0)],
            )
            _make_unencrypted_backup(
                backup_2,
                account_jid="15550002002@s.whatsapp.net",
                chat_jid="15550008002@s.whatsapp.net",
                chat_name="Chat 2",
                messages=[("b2-m1", "from backup 2", 30.0)],
            )

            server, url = self._start_server(vault_1, registry_path=reg_path)
            try:
                _http_json(
                    url,
                    "/api/locations/add",
                    method="POST",
                    body={"path": str(vault_2), "set_active": False},
                )
                st, err = _http_json(
                    url,
                    "/api/sources/add",
                    method="POST",
                    body={"uri": str(backup_2)},
                )
                self.assertEqual(st, 409)
                self.assertEqual(err["code"], "account_mismatch")
                self.assertEqual(err["backup_account_jid"], "15550002002@s.whatsapp.net")
                self.assertEqual(err["vault_account_jid"], "15550001001@s.whatsapp.net")
                self.assertIsNotNone(err["matching_location"])
                self.assertEqual(
                    err["matching_location"]["id"],
                    location_id_for_path(vault_2),
                )
            finally:
                self._stop_server(server)

    def test_server_startup_with_no_vault_reports_needs_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server, url = self._start_server(None, registry_path=root / "locations.json")
            try:
                st, status = _http_json(url, "/api/status")
                self.assertEqual(st, 200)
                self.assertTrue(status["ok"])
                self.assertTrue(status["needs_location"])
                self.assertFalse(status["vault_online"])
                self.assertFalse(status["vault_has_data"])
                self.assertIsNone(status["vault_dir"])
                self.assertEqual(status["locations_count"], 0)

                st_c, chats = _http_json(url, "/api/chats")
                self.assertEqual(st_c, 200)
                self.assertTrue(chats["needs_location"])
                self.assertEqual(chats["chats"], [])

                st_b, bchk = _http_json(url, "/api/backups/check")
                self.assertEqual(st_b, 200)
                self.assertEqual(bchk["backups"], [])
            finally:
                self._stop_server(server)

    def test_same_fs_move_into_preinitialized_empty_location_does_not_nest_media(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "vault_src"
            dst = root / "vault_preinit_empty"
            payload = b"hello-media-bytes"
            sha = hashlib.sha256(payload).hexdigest()
            _seed_populated_vault(
                src,
                account_jid="15550001001@s.whatsapp.net",
                source_id="s-pre",
                chat_jid="15550008001@s.whatsapp.net",
                chat_name="Preinit Chat",
                messages=[("m1", "hi", 10.0)],
                blob_payloads=[("b1", payload, ".jpg")],
            )
            # Pre-initialize empty destination (creates empty vault.sqlite, media/, media_cache/).
            init_vault_db(dst)
            reg = LocationRegistry(initial_locations=[src, dst], active_location=src)
            mover = VaultMoveManager()
            mover.start(src, dst, registry=reg, remove_source=True)
            for _ in range(100):
                if not mover.status()["running"]:
                    break
                time.sleep(0.02)
            self.assertEqual(mover.status()["phase"], "done")
            self.assertTrue((dst / "media" / sha[:2] / f"{sha}.jpg").is_file())
            self.assertFalse((dst / "media" / "media").exists())
            self.assertEqual(reg.active_path(), dst.resolve())

    def test_pwa_static_assets_served(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server, url = self._start_server(None, registry_path=root / "locations.json")
            try:
                with urllib.request.urlopen(f"{url}/manifest.json", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    ct = resp.headers.get("Content-Type", "")
                    self.assertIn("json", ct.lower())
                    manifest = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(manifest["name"], "WhatsApp Vault")
                    self.assertEqual(manifest["display"], "standalone")
                    icon_srcs = {item["src"] for item in manifest.get("icons", [])}
                    self.assertIn("/icon.svg", icon_srcs)
                    self.assertIn("/apple-touch-icon.png", icon_srcs)

                with urllib.request.urlopen(f"{url}/icon.svg", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    ct = resp.headers.get("Content-Type", "")
                    self.assertTrue(ct.startswith("image/svg+xml"), msg=ct)
                    svg = resp.read().decode("utf-8")
                    self.assertIn("<svg", svg)

                with urllib.request.urlopen(f"{url}/apple-touch-icon.png", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    ct = resp.headers.get("Content-Type", "")
                    self.assertTrue(ct.startswith("image/png"), msg=ct)
                    png = resp.read()
                    self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            finally:
                self._stop_server(server)

    def test_cmd_serve_keeps_vault_launches_ephemeral_by_default(self) -> None:
        from unittest import mock
        from wa_vault import cli

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            default_reg = root / "default_locations.json"
            custom_reg = root / "custom_locations.json"
            preview = root / "preview_vault"
            preview.mkdir()
            parser = cli.build_parser()

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("WA_VAULT_REGISTRY", None)
                with (
                    mock.patch.object(cli, "default_registry_path", return_value=default_reg),
                    mock.patch.object(cli, "serve") as mock_serve,
                ):
                    cli.cmd_serve(parser.parse_args(["serve", "--vault", str(preview)]))
                    self.assertIsNone(mock_serve.call_args.kwargs["registry_path"])
                    self.assertFalse(default_reg.exists())

                    cli.cmd_serve(parser.parse_args(["serve", "--vault", str(preview), "--register"]))
                    self.assertEqual(mock_serve.call_args.kwargs["registry_path"], default_reg)

                    cli.cmd_serve(parser.parse_args(["serve"]))
                    self.assertEqual(mock_serve.call_args.kwargs["registry_path"], default_reg)

                    cli.cmd_serve(
                        parser.parse_args(
                            ["serve", "--registry", str(custom_reg), "--no-register"]
                        )
                    )
                    self.assertIsNone(mock_serve.call_args.kwargs["registry_path"])

                    cli.cmd_serve(
                        parser.parse_args(["serve", "--vault", str(preview), "--registry", str(custom_reg)])
                    )
                    self.assertEqual(
                        mock_serve.call_args.kwargs["registry_path"],
                        custom_reg.resolve(),
                    )


if __name__ == "__main__":
    unittest.main()
