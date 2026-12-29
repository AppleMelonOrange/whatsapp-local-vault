# SPDX-License-Identifier: LicenseRef-MITNC-1.1
"""Tests for read-only Backup vs Desktop Sync breakdown and Backup History API."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from wa_vault.layered import LIVE_OVERLAY_SUBDIR, LayeredVaultReader
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server


def _seed_source(
    conn: sqlite3.Connection,
    *,
    source_id: str,
    label: str,
    source_type: str,
    uri: str,
    is_encrypted: int,
    device_name: str,
    device_udid: str,
    snapshot_date: str,
    ingested_at: str,
    account_jid: str = "15550000100@s.whatsapp.net",
) -> None:
    conn.execute(
        """
        INSERT INTO sources (
            source_id, label, source_type, uri, is_encrypted,
            device_name, device_udid, snapshot_date, account_jid, ingested_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            source_id,
            label,
            source_type,
            uri,
            is_encrypted,
            device_name,
            device_udid,
            snapshot_date,
            account_jid,
            ingested_at,
        ),
    )


def _seed_chat(conn: sqlite3.Connection, chat_jid: str, display_name: str, msg_count: int = 0) -> None:
    conn.execute(
        """
        INSERT INTO chats (chat_jid, display_name, chat_type, message_count)
        VALUES (?, ?, 'individual', ?)
        """,
        (chat_jid, display_name, msg_count),
    )


def _seed_msg(
    conn: sqlite3.Connection,
    *,
    chat_jid: str,
    stanza_id: str,
    source_id: str,
    sent_ts: float,
    text: str,
    media_sha256: str | None = None,
    media_size: int | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO messages (
            chat_jid, stanza_id, sent_ts, is_from_me, msg_type,
            text, media_sha256, media_size, source_id
        ) VALUES (?, ?, ?, 0, 0, ?, ?, ?, ?)
        """,
        (chat_jid, stanza_id, sent_ts, text, media_sha256, media_size, source_id),
    )


def _seed_blob(
    conn: sqlite3.Connection,
    *,
    sha256: str,
    size: int,
    source_id: str,
    ext: str = "jpg",
    mime: str = "image/jpeg",
) -> None:
    conn.execute(
        """
        INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (sha256, ext, mime, size, f"media/{sha256[:2]}/{sha256}.{ext}", source_id),
    )


def _seed_snapshots_index(vault_dir: Path, rows: list[tuple]) -> None:
    snap_dir = vault_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    db_path = snap_dir / "index.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                parent_id TEXT,
                chain_depth INTEGER NOT NULL DEFAULT 0,
                source_id TEXT NOT NULL,
                label TEXT,
                source_uri TEXT,
                device_name TEXT,
                device_udid TEXT,
                snapshot_date TEXT,
                created_at TEXT NOT NULL,
                format_version INTEGER NOT NULL,
                total_raw_bytes INTEGER NOT NULL,
                pack_bytes INTEGER NOT NULL,
                pack_algo TEXT NOT NULL,
                pack_rel TEXT NOT NULL,
                files_json TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO snapshots (
                snapshot_id, parent_id, chain_depth, source_id, label, source_uri,
                device_name, device_udid, snapshot_date, created_at, format_version,
                total_raw_bytes, pack_bytes, pack_algo, pack_rel, files_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()


class TestBackupTabBreakdownAndHistory(unittest.TestCase):
    def test_source_breakdown_backup_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            init_vault_db(vdir)
            conn = connect_vault(vdir)
            try:
                _seed_source(
                    conn,
                    source_id="backup-1",
                    label="Test Phone",
                    source_type="local_ios_backup",
                    uri="/backups/test1",
                    is_encrypted=1,
                    device_name="Test Phone",
                    device_udid="00000000-0000000000000001",
                    snapshot_date="2026-11-01T10:00:00Z",
                    ingested_at="2026-11-02T10:00:00Z",
                )
                _seed_chat(conn, "15550000201@s.whatsapp.net", "Alice", 2)
                _seed_msg(
                    conn,
                    chat_jid="15550000201@s.whatsapp.net",
                    stanza_id="m1",
                    source_id="backup-1",
                    sent_ts=1700000001,
                    text="hi",
                    media_sha256="a" * 64,
                    media_size=1024,
                )
                _seed_msg(
                    conn,
                    chat_jid="15550000201@s.whatsapp.net",
                    stanza_id="m2",
                    source_id="backup-1",
                    sent_ts=1700000002,
                    text="hello",
                )
                _seed_blob(conn, sha256="a" * 64, size=1024, source_id="backup-1")
                conn.commit()
            finally:
                conn.close()

            with LayeredVaultReader(vdir) as reader:
                bd = reader.source_breakdown()

            self.assertTrue(bd["has_main"])
            self.assertFalse(bd["has_live"])
            self.assertEqual(
                bd["backup"],
                {
                    "messages": 2,
                    "chats": 1,
                    "media_files": 1,
                    "media_bytes": 1024,
                    "backup_count": 1,
                    "latest_snapshot_date": "2026-11-01T10:00:00Z",
                },
            )
            self.assertEqual(bd["desktop"]["messages"], 0)
            self.assertEqual(bd["desktop"]["media_files"], 0)
            self.assertEqual(bd["desktop"]["enriched_backup_messages"], 0)
            self.assertIsNone(bd["desktop"]["last_sync_at"])
            self.assertEqual(
                bd["total"],
                {"messages": 2, "chats": 1, "media_files": 1, "media_bytes": 1024},
            )

    def test_source_breakdown_desktop_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            odir = vdir / LIVE_OVERLAY_SUBDIR
            init_vault_db(odir)
            conn = connect_vault(odir)
            try:
                _seed_source(
                    conn,
                    source_id="desktop:test",
                    label="Live Desktop",
                    source_type="live_desktop",
                    uri="desktop://local",
                    is_encrypted=0,
                    device_name="Mac Desktop",
                    device_udid="desktop",
                    snapshot_date="2026-12-01T08:00:00Z",
                    ingested_at="2026-12-01T08:01:00Z",
                )
                _seed_chat(conn, "15550000202@s.whatsapp.net", "Bob", 1)
                _seed_msg(
                    conn,
                    chat_jid="15550000202@s.whatsapp.net",
                    stanza_id="d1",
                    source_id="desktop:test",
                    sent_ts=1700000100,
                    text="desktop msg",
                    media_sha256="b" * 64,
                    media_size=2048,
                )
                _seed_blob(conn, sha256="b" * 64, size=2048, source_id="desktop:test")
                conn.commit()
            finally:
                conn.close()

            with LayeredVaultReader(vdir, odir) as reader:
                bd = reader.source_breakdown()

            self.assertFalse(bd["has_main"])
            self.assertTrue(bd["has_live"])
            self.assertEqual(bd["backup"]["messages"], 0)
            self.assertEqual(bd["backup"]["backup_count"], 0)
            self.assertEqual(
                bd["desktop"],
                {
                    "messages": 1,
                    "enriched_backup_messages": 0,
                    "chats": 1,
                    "chats_synced": 1,
                    "media_files": 1,
                    "media_bytes": 2048,
                    "last_sync_at": "2026-12-01T08:01:00Z",
                },
            )
            self.assertEqual(
                bd["total"],
                {"messages": 1, "chats": 1, "media_files": 1, "media_bytes": 2048},
            )

    def test_source_breakdown_mixed_no_double_counting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            odir = vdir / LIVE_OVERLAY_SUBDIR
            init_vault_db(vdir)
            init_vault_db(odir)

            main_conn = connect_vault(vdir)
            try:
                _seed_source(
                    main_conn,
                    source_id="backup-1",
                    label="Phone 1",
                    source_type="local_ios_backup",
                    uri="/backups/p1",
                    is_encrypted=1,
                    device_name="Phone 1",
                    device_udid="00000000-0000000000000001",
                    snapshot_date="2026-11-10T00:00:00Z",
                    ingested_at="2026-11-15T00:00:00Z",
                )
                _seed_source(
                    main_conn,
                    source_id="backup-2",
                    label="Phone 1",
                    source_type="ssh_ios_backup",
                    uri="ssh://example-host/backups/p2",
                    is_encrypted=1,
                    device_name="Phone 1",
                    device_udid="00000000-0000000000000001",
                    snapshot_date="2026-12-10T00:00:00Z",
                    ingested_at="2026-12-11T00:00:00Z",
                )
                _seed_chat(main_conn, "15550000301@s.whatsapp.net", "Shared Chat", 2)
                # Shared message that already has media in main
                _seed_msg(
                    main_conn,
                    chat_jid="15550000301@s.whatsapp.net",
                    stanza_id="shared-1",
                    source_id="backup-1",
                    sent_ts=1700000010,
                    text="overlap",
                    media_sha256="1" * 64,
                    media_size=1000,
                )
                # Backup message lacking media (to be enriched by live)
                _seed_msg(
                    main_conn,
                    chat_jid="15550000301@s.whatsapp.net",
                    stanza_id="enrich-1",
                    source_id="backup-2",
                    sent_ts=1700000020,
                    text="needs media",
                    media_sha256=None,
                    media_size=None,
                )
                _seed_blob(main_conn, sha256="1" * 64, size=1000, source_id="backup-1")
                main_conn.commit()
            finally:
                main_conn.close()

            live_conn = connect_vault(odir)
            try:
                _seed_source(
                    live_conn,
                    source_id="desktop:mix",
                    label="Live Desktop",
                    source_type="live_desktop",
                    uri="desktop://local",
                    is_encrypted=0,
                    device_name="Mac Desktop",
                    device_udid="desktop",
                    snapshot_date="2026-12-20T09:00:00Z",
                    ingested_at="2026-12-20T09:05:00Z",
                )
                _seed_chat(live_conn, "15550000301@s.whatsapp.net", "Shared Chat", 3)
                _seed_chat(live_conn, "15550000302@s.whatsapp.net", "Desktop Only Chat", 1)
                # Duplicate of main message with same blob sha256
                _seed_msg(
                    live_conn,
                    chat_jid="15550000301@s.whatsapp.net",
                    stanza_id="shared-1",
                    source_id="desktop:mix",
                    sent_ts=1700000010,
                    text="overlap",
                    media_sha256="1" * 64,
                    media_size=1000,
                )
                # Enriches backup message whose media_sha256 is NULL in main
                _seed_msg(
                    live_conn,
                    chat_jid="15550000301@s.whatsapp.net",
                    stanza_id="enrich-1",
                    source_id="desktop:mix",
                    sent_ts=1700000020,
                    text="needs media",
                    media_sha256="2" * 64,
                    media_size=2500,
                )
                # Desktop-only message in a desktop-only chat with unique blob
                _seed_msg(
                    live_conn,
                    chat_jid="15550000302@s.whatsapp.net",
                    stanza_id="live-only-1",
                    source_id="desktop:mix",
                    sent_ts=1700000030,
                    text="brand new",
                    media_sha256="3" * 64,
                    media_size=3500,
                )
                # Shared blob (must NOT be double-counted in desktop or total)
                _seed_blob(live_conn, sha256="1" * 64, size=1000, source_id="desktop:mix")
                # Two unique live blobs (2500 + 3500 = 6000)
                _seed_blob(live_conn, sha256="2" * 64, size=2500, source_id="desktop:mix")
                _seed_blob(live_conn, sha256="3" * 64, size=3500, source_id="desktop:mix")
                live_conn.commit()
            finally:
                live_conn.close()

            with LayeredVaultReader(vdir, odir) as reader:
                bd = reader.source_breakdown()

            self.assertEqual(
                bd["backup"],
                {
                    "messages": 2,
                    "chats": 1,
                    "media_files": 1,
                    "media_bytes": 1000,
                    "backup_count": 2,
                    "latest_snapshot_date": "2026-12-10T00:00:00Z",
                },
            )
            self.assertEqual(
                bd["desktop"],
                {
                    "messages": 1,
                    "enriched_backup_messages": 1,
                    "chats": 1,
                    "chats_synced": 2,
                    "media_files": 2,
                    "media_bytes": 6000,
                    "last_sync_at": "2026-12-20T09:05:00Z",
                },
            )
            self.assertEqual(
                bd["total"],
                {"messages": 3, "chats": 2, "media_files": 3, "media_bytes": 7000},
            )

    def test_api_sources_empty_vault_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "empty_vault"
            vdir.mkdir(parents=True, exist_ok=True)
            server = create_server(vdir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sources", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["sources"], [])
                self.assertNotIn("discovered_local", data)
                self.assertEqual(data["breakdown"]["total"]["messages"], 0)
                self.assertFalse(data["breakdown"]["has_main"])
                self.assertFalse(data["breakdown"]["has_live"])
                self.assertEqual(data["snapshots_summary"]["snapshot_count"], 0)
            finally:
                server.shutdown()
                server.server_close()

    def test_api_sources_joins_blobs_snapshots_and_orders_by_snapshot_date(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            odir = vdir / LIVE_OVERLAY_SUBDIR
            init_vault_db(vdir)
            init_vault_db(odir)

            main_conn = connect_vault(vdir)
            try:
                # Older snapshot ingested LATER — must sort AFTER newer snapshot_date.
                _seed_source(
                    main_conn,
                    source_id="src-old",
                    label="Phone A",
                    source_type="local_ios_backup",
                    uri="/backups/old",
                    is_encrypted=1,
                    device_name="Phone A",
                    device_udid="00000000-0000000000000001",
                    snapshot_date="2026-10-01T12:00:00Z",
                    ingested_at="2026-12-25T12:00:00Z",
                )
                _seed_source(
                    main_conn,
                    source_id="src-new",
                    label="Phone A",
                    source_type="ssh_ios_backup",
                    uri="ssh://example-host/backups/new",
                    is_encrypted=1,
                    device_name="Phone A",
                    device_udid="00000000-0000000000000001",
                    snapshot_date="2026-12-20T12:00:00Z",
                    ingested_at="2026-12-21T12:00:00Z",
                )
                _seed_chat(main_conn, "15550000401@s.whatsapp.net", "Chat 1", 2)
                _seed_msg(
                    main_conn,
                    chat_jid="15550000401@s.whatsapp.net",
                    stanza_id="o1",
                    source_id="src-old",
                    sent_ts=1700000001,
                    text="old msg",
                    media_sha256="a" * 64,
                    media_size=400,
                )
                _seed_msg(
                    main_conn,
                    chat_jid="15550000401@s.whatsapp.net",
                    stanza_id="n1",
                    source_id="src-new",
                    sent_ts=1700000002,
                    text="new msg",
                    media_sha256="b" * 64,
                    media_size=600,
                )
                _seed_blob(main_conn, sha256="a" * 64, size=400, source_id="src-old")
                _seed_blob(main_conn, sha256="b" * 64, size=600, source_id="src-new")
                main_conn.commit()
            finally:
                main_conn.close()

            live_conn = connect_vault(odir)
            try:
                _seed_source(
                    live_conn,
                    source_id="desktop:api",
                    label="Live Desktop",
                    source_type="live_desktop",
                    uri="desktop://local",
                    is_encrypted=0,
                    device_name="Mac Desktop",
                    device_udid="desktop",
                    snapshot_date="2026-12-28T09:00:00Z",
                    ingested_at="2026-12-28T09:01:00Z",
                )
                _seed_chat(live_conn, "15550000401@s.whatsapp.net", "Chat 1", 1)
                _seed_msg(
                    live_conn,
                    chat_jid="15550000401@s.whatsapp.net",
                    stanza_id="d1",
                    source_id="desktop:api",
                    sent_ts=1700000003,
                    text="live msg",
                    media_sha256="c" * 64,
                    media_size=500,
                )
                _seed_blob(live_conn, sha256="c" * 64, size=500, source_id="desktop:api")
                live_conn.commit()
            finally:
                live_conn.close()

            _seed_snapshots_index(
                vdir,
                [
                    (
                        "snap-new",
                        "snap-old",
                        1,
                        "src-new",
                        "Phone A",
                        "ssh://example-host/backups/new",
                        "Phone A",
                        "00000000-0000000000000001",
                        "2026-12-20T12:00:00Z",
                        "2026-12-21T12:05:00Z",
                        2,
                        1000,
                        200,
                        "zstd",
                        "packs/snap-new.pack",
                        "{}",
                    ),
                ],
            )

            server = create_server(vdir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sources", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))

                self.assertNotIn("discovered_local", data)
                ios_sources = [s for s in data["sources"] if s["source_type"] != "live_desktop"]
                live_sources = [s for s in data["sources"] if s["source_type"] == "live_desktop"]
                self.assertEqual([s["source_id"] for s in ios_sources], ["src-new", "src-old"])

                s_new, s_old = ios_sources
                self.assertEqual(s_new["media_blobs_count"], 1)
                self.assertEqual(s_new["media_blobs_bytes"], 600)
                self.assertIsNotNone(s_new["snapshot"])
                self.assertEqual(s_new["snapshot"]["snapshot_id"], "snap-new")
                self.assertEqual(s_new["snapshot"]["parent_id"], "snap-old")
                self.assertEqual(s_new["snapshot"]["pack_bytes"], 200)
                self.assertEqual(s_new["snapshot"]["saved_bytes"], 800)

                self.assertEqual(s_old["media_blobs_count"], 1)
                self.assertEqual(s_old["media_blobs_bytes"], 400)
                self.assertIsNone(s_old["snapshot"])

                self.assertEqual(len(live_sources), 1)
                self.assertIsNone(live_sources[0]["snapshot"])
                self.assertEqual(live_sources[0]["media_blobs_count"], 1)
                self.assertEqual(live_sources[0]["media_blobs_bytes"], 500)

                self.assertEqual(data["snapshots_summary"]["snapshot_count"], 1)
                self.assertEqual(data["snapshots_summary"]["pack_bytes"], 200)
                self.assertEqual(data["snapshots_summary"]["total_raw_bytes"], 1000)

                bd = data["breakdown"]
                self.assertEqual(bd["backup"]["messages"], 2)
                self.assertEqual(bd["backup"]["media_bytes"], 1000)
                self.assertEqual(bd["desktop"]["messages"], 1)
                self.assertEqual(bd["desktop"]["media_bytes"], 500)
                self.assertEqual(bd["total"]["messages"], 3)
                self.assertEqual(bd["total"]["media_bytes"], 1500)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
