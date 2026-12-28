"""Tests for backup inspection, Status.plist handling, SSH JSON inspection, and /api/sources."""

from __future__ import annotations

from contextlib import closing
import datetime as dt
import json
import plistlib
import shlex
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.ingest import (
    CORE_DATA_EPOCH,
    _backup_fingerprint,
    _inspect_ssh_backup_uri,
    _normalize_watch_uri,
    check_watched_backups,
    ingest_from_decrypted_files,
)
from wa_vault.schema import init_vault_db
from wa_vault.server import create_server


def _write_plist(path: Path, payload: dict) -> None:
    with path.open("wb") as fh:
        plistlib.dump(payload, fh)


def _make_synthetic_backup(
    bdir: Path,
    *,
    udid: str = "SYNTHETIC-UDID-001",
    device_name: str = "Test Phone",
    last_backup_dt: dt.datetime | None = dt.datetime(2026, 2, 1, 12, 0, 0, tzinfo=dt.timezone.utc),
    status_state: str | None = "finished",
    status_dt: dt.datetime | None = None,
) -> None:
    bdir.mkdir(parents=True, exist_ok=True)
    _write_plist(
        bdir / "Manifest.plist",
        {
            "IsEncrypted": False,
            "Lockdown": {"UniqueDeviceID": udid},
        },
    )
    info: dict = {
        "Device Name": device_name,
        "Unique Identifier": udid,
    }
    if last_backup_dt is not None:
        info["Last Backup Date"] = last_backup_dt
    _write_plist(bdir / "Info.plist", info)
    if status_state is not None:
        st: dict = {"SnapshotState": status_state}
        if status_dt is not None:
            st["Date"] = status_dt
        _write_plist(bdir / "Status.plist", st)


def _make_minimal_chat_and_manifest(root: Path, acct_jid: str = "15550101111@s.whatsapp.net") -> tuple[Path, Path]:
    chat_db = root / "ChatStorage.sqlite"
    with closing(sqlite3.connect(str(chat_db))) as conn:
        conn.execute(
            "CREATE TABLE ZWACHATSESSION (Z_PK INTEGER PRIMARY KEY, ZCONTACTJID TEXT, ZPARTNERNAME TEXT)"
        )
        conn.execute(
            "CREATE TABLE ZWAMESSAGE ("
            "Z_PK INTEGER PRIMARY KEY, ZCHATSESSION INTEGER, ZSTANZAID TEXT, ZMESSAGEDATE REAL, "
            "ZISFROMME INTEGER, ZFROMJID TEXT, ZMESSAGETYPE INTEGER, ZTEXT TEXT, ZMEDIAITEM INTEGER)"
        )
        conn.execute("CREATE TABLE ZWAMEDIAITEM (Z_PK INTEGER PRIMARY KEY, ZMEDIALOCALPATH TEXT)")
        conn.execute("INSERT INTO ZWACHATSESSION VALUES (1, '15550102222@s.whatsapp.net', 'Peer One')")
        conn.execute(
            "INSERT INTO ZWAMESSAGE VALUES (1, 1, 'MSG-1', ?, 1, ?, 0, 'Hello', NULL)",
            (1767225600.0 - CORE_DATA_EPOCH, acct_jid),
        )
        conn.commit()

    manifest_db = root / "Manifest.db"
    with closing(sqlite3.connect(str(manifest_db))) as conn:
        conn.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
        conn.commit()
    return chat_db, manifest_db


class BackupCheckTests(unittest.TestCase):
    def test_ssh_inspect_runs_single_remote_python_call_and_parses_plists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "remote-backup"
            _make_synthetic_backup(
                bdir,
                udid="SYNTHETIC-SSH-01",
                device_name="Remote Test Phone",
                last_backup_dt=dt.datetime(2026, 3, 10, 8, 30, 0),
                status_state="uploading",
                status_dt=dt.datetime(2026, 3, 10, 8, 45, 0, tzinfo=dt.timezone.utc),
            )

            seen_cmds: list[list[str]] = []
            seen_timeouts: list[int | float | None] = []
            real_run = subprocess.run

            def fake_run(cmd, *args, **kwargs):
                seen_cmds.append(cmd)
                seen_timeouts.append(kwargs.get("timeout"))
                # Execute the remote shell command locally against bdir
                return real_run(["sh", "-c", cmd[-1]], capture_output=True, timeout=5)

            with mock.patch("wa_vault.ingest.subprocess.run", side_effect=fake_run):
                res = _inspect_ssh_backup_uri(f"ssh://example-host{bdir}/")

            self.assertEqual(len(seen_cmds), 1)
            self.assertEqual(seen_timeouts, [15])
            self.assertEqual(seen_cmds[0][:6], ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "example-host"])
            self.assertNotIn("cat --", seen_cmds[0][-1])
            self.assertIn("python3 -c", seen_cmds[0][-1])
            self.assertIn(shlex.quote(str(bdir)), seen_cmds[0][-1])

            self.assertNotIn("error", res)
            self.assertEqual(res["device_name"], "Remote Test Phone")
            self.assertEqual(res["device_udid"], "SYNTHETIC-SSH-01")
            self.assertEqual(res["snapshot_date"], "2026-03-10T08:30:00Z")
            self.assertTrue(res["in_progress"])
            self.assertEqual(res["snapshot_state"], "uploading")
            self.assertEqual(res["in_progress_date"], "2026-03-10T08:45:00Z")

    def test_ssh_inspect_returns_error_on_timeout_nonzero_bad_json_and_info_error(self) -> None:
        # Timeout
        with mock.patch(
            "wa_vault.ingest.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["ssh"], timeout=15),
        ):
            r_to = _inspect_ssh_backup_uri("ssh://example-host/backups/b1")
        self.assertIn("error", r_to)

        # Non-zero exit
        with mock.patch(
            "wa_vault.ingest.subprocess.run",
            return_value=subprocess.CompletedProcess(["ssh"], 255, b"", b"Permission denied"),
        ):
            r_nz = _inspect_ssh_backup_uri("ssh://example-host/backups/b1")
        self.assertEqual(r_nz, {"error": "Permission denied"})

        # Invalid JSON
        with mock.patch(
            "wa_vault.ingest.subprocess.run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, b"not-json", b""),
        ):
            r_json = _inspect_ssh_backup_uri("ssh://example-host/backups/b1")
        self.assertIn("Invalid inspection response", r_json["error"])

        # info_error is never swallowed into snapshot_date=None
        payload = json.dumps(
            {
                "is_encrypted": True,
                "device_name": None,
                "device_udid": "SYNTHETIC-UDID",
                "snapshot_date_iso": None,
                "info_exists": True,
                "info_error": "corrupt plist",
                "snapshot_state": None,
                "status_date_iso": None,
                "manifest_error": None,
            }
        ).encode("utf-8")
        with mock.patch(
            "wa_vault.ingest.subprocess.run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, payload, b""),
        ):
            r_info = _inspect_ssh_backup_uri("ssh://example-host/backups/b1")
        self.assertEqual(r_info, {"error": "Info.plist error: corrupt plist"})

    def test_check_watched_backups_in_progress_updated_missing_date_and_uri_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            b_inprog = root / "backup_inprog"
            b_updated = root / "backup_updated"
            b_missing_date = root / "backup_nodate"

            _make_synthetic_backup(
                b_inprog,
                udid="UDID-INPROG",
                device_name="Phone A",
                last_backup_dt=dt.datetime(2026, 2, 1, 10, 0, 0, tzinfo=dt.timezone.utc),
                status_state="uploading",
                status_dt=dt.datetime(2026, 2, 2, 11, 0, 0, tzinfo=dt.timezone.utc),
            )
            _make_synthetic_backup(
                b_updated,
                udid="UDID-UPD",
                device_name="Phone B",
                last_backup_dt=dt.datetime(2026, 2, 5, 10, 0, 0, tzinfo=dt.timezone.utc),
                status_state="finished",
            )
            _make_synthetic_backup(
                b_missing_date,
                udid="UDID-NODATE",
                device_name="Phone C",
                last_backup_dt=None,
                status_state="finished",
            )

            chat_db, manifest_db = _make_minimal_chat_and_manifest(root)
            # Ingest with trailing slash to verify _normalize_watch_uri + _backup_fingerprint on write
            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-upd",
                label="Phone B",
                source_uri=f"{b_updated}/",
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=b_updated / "Manifest.plist",
                device_name="Phone B",
                device_udid="UDID-UPD",
                snapshot_date="2026-01-01T00:00:00Z",
            )
            ingest_from_decrypted_files(
                vault_dir=vault_dir,
                source_id="src-nodate",
                label="Phone C",
                source_uri=str(b_missing_date),
                chat_db_path=chat_db,
                manifest_db_path=manifest_db,
                manifest_plist_path=b_missing_date / "Manifest.plist",
                device_name="Phone C",
                device_udid="UDID-NODATE",
                snapshot_date="2026-01-01T00:00:00Z",
            )

            with closing(sqlite3.connect(str(vault_dir / "vault.sqlite"))) as conn:
                row = conn.execute(
                    "SELECT uri, backup_fingerprint FROM sources WHERE source_id = 'src-upd'"
                ).fetchone()
                wp_uris = {
                    r[0] for r in conn.execute("SELECT uri FROM watch_paths").fetchall()
                }
                norm_upd = _normalize_watch_uri(str(b_updated))
                self.assertEqual(row[0], norm_upd)
                self.assertEqual(row[1], _backup_fingerprint("UDID-UPD", "2026-01-01T00:00:00Z", norm_upd))
                self.assertIn(norm_upd, wp_uris)

                conn.execute(
                    "INSERT OR IGNORE INTO watch_paths (uri, label, added_at) VALUES (?, ?, '2026-02-02T00:00:00Z')",
                    (str(b_inprog), "Phone A"),
                )
                conn.commit()

            with mock.patch("wa_vault.ingest.discover_local_backups", return_value=[]):
                chk = check_watched_backups(vault_dir)

            by_uri = {b["uri"]: b for b in chk["backups"]}
            inprog_entry = by_uri[_normalize_watch_uri(str(b_inprog))]
            self.assertEqual(inprog_entry["status"], "in_progress")
            self.assertTrue(inprog_entry["in_progress"])
            self.assertEqual(inprog_entry["snapshot_state"], "uploading")
            self.assertEqual(inprog_entry["in_progress_date"], "2026-02-02T11:00:00Z")

            upd_entry = by_uri[_normalize_watch_uri(str(b_updated))]
            self.assertEqual(upd_entry["status"], "updated_backup")
            self.assertEqual(upd_entry["source_id"], "src-upd")

            nodate_entry = by_uri[_normalize_watch_uri(str(b_missing_date))]
            self.assertEqual(nodate_entry["status"], "offline")
            self.assertEqual(nodate_entry["source_id"], "src-nodate")
            self.assertEqual(nodate_entry["error"], "Backup timestamp missing in Info.plist")

            # Only b_updated should count toward unimported_count
            self.assertEqual(chk["unimported_count"], 1)

    def test_api_sources_returns_clean_payload_without_discovered_local(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault_dir = root / "vault"
            init_vault_db(vault_dir)
            server = create_server(vault_dir, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sources", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("sources", data)
                self.assertIn("vault_account_phone", data)
                self.assertNotIn("discovered_local", data)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
