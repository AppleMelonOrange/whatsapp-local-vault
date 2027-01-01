# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Tests for Slice 2 of Apple Photos Library Sync & Save (add-only bulk save, export fallback, HTTP API)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from wa_vault.enrich import connect_enrich, init_enrich_db
from wa_vault.layered import LIVE_OVERLAY_SUBDIR
from wa_vault.photos_sync import (
    ADD_ONLY_APPLESCRIPT,
    PhotosLibrarySyncManager,
    _photos_add_only_script_path,
    build_export_filename,
    check_active_photos_library,
    export_media_to_folder,
    get_media_triage_map,
    read_add_only_script,
    set_media_triage,
    test_library,
)
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.settings import AppSettings, photos_library_id

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _write_vault_blob(base_dir: Path, content: bytes, ext: str) -> tuple[str, str, int]:
    sha = _sha256_bytes(content)
    rel = f"{sha[:2]}/{sha}{ext}"
    full = base_dir / "media" / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(content)
    return sha, rel, len(content)


def _setup_sample_vault(root: Path) -> tuple[Path, list[dict]]:
    vdir = root / "vault"
    init_vault_db(vdir)
    init_enrich_db(vdir)

    items_spec = [
        {
            "bytes": b"JPEG-ONE-0001",
            "ext": ".jpg",
            "mime": "image/jpeg",
            "filename": "../../bad\x01dir/vacation",
            "sent_ts": 1740000100.0,
        },
        {
            "bytes": b"MP4-TWO-00002",
            "ext": ".mp4",
            "mime": "video/mp4",
            "filename": "",
            "sent_ts": 1740000200.0,
        },
        {
            "bytes": b"JPEG-THREE-03",
            "ext": ".jpg",
            "mime": "image/jpeg",
            "filename": "vacation.jpg",
            "sent_ts": 1740000300.0,
        },
    ]

    vconn = connect_vault(vdir)
    try:
        vconn.execute(
            "INSERT INTO chats (chat_jid, display_name, chat_type) VALUES ('c1@s.whatsapp.net', 'Family', 'dm')"
        )
        for idx, spec in enumerate(items_spec, start=1):
            sha, rel, sz = _write_vault_blob(vdir, spec["bytes"], spec["ext"])
            spec["sha"] = sha
            spec["rel"] = rel
            spec["size"] = sz
            spec["blob_path"] = vdir / "media" / rel
            vconn.execute(
                "INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path) VALUES (?, ?, ?, ?, ?)",
                (sha, spec["ext"], spec["mime"], sz, rel),
            )
            vconn.execute(
                """
                INSERT INTO messages (
                    chat_jid, stanza_id, sent_ts, is_from_me, msg_type,
                    media_sha256, media_mime, media_filename, media_rel_path
                )
                VALUES ('c1@s.whatsapp.net', ?, ?, 0, ?, ?, ?, ?, ?)
                """,
                (
                    f"MSG-{idx}",
                    spec["sent_ts"],
                    3 if spec["mime"].startswith("video/") else 1,
                    sha,
                    spec["mime"],
                    spec["filename"],
                    rel,
                ),
            )
        vconn.commit()
    finally:
        vconn.close()

    return vdir, items_spec


class AddOnlyScriptAndPackagingTests(unittest.TestCase):
    def test_photos_add_only_script_structural_invariant(self) -> None:
        script_path = _photos_add_only_script_path()
        self.assertTrue(script_path.is_file())
        self.assertTrue(os.access(script_path, os.X_OK))

        script_text = read_add_only_script()
        self.assertEqual(script_text, script_path.read_text(encoding="utf-8"))

        match = re.search(r"<<'APPLESCRIPT'[^\n]*\n(.*?)\nAPPLESCRIPT\b", script_text, flags=re.DOTALL)
        self.assertIsNotNone(match, "AppleScript heredoc block missing in photos_add_only.sh")
        applescript_block = match.group(1)
        self.assertEqual(ADD_ONLY_APPLESCRIPT, applescript_block)

        self.assertIn("make new album", applescript_block)
        self.assertIn("import ", applescript_block)

        forbidden = ("delete", "remove", "hide", "hidden", "favorite", "set date", "set name")
        for body in (applescript_block.lower(), script_text.lower()):
            for word in forbidden:
                self.assertNotIn(word, body, f"Forbidden verb {word!r} found in photos_add_only.sh")

        # Syntax check POSIX sh script.
        res = subprocess.run(["/bin/sh", "-n", str(script_path)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_spec_contains_apple_events_usage_description(self) -> None:
        spec_text = (REPO_ROOT / "packaging" / "macos" / "WhatsAppVault.spec").read_text(encoding="utf-8")
        self.assertIn("NSAppleEventsUsageDescription", spec_text)


class ActiveLibraryGuardTests(unittest.TestCase):
    def test_check_active_and_test_library_statuses(self) -> None:
        for script_out, expected in (
            ("ACTIVE_OK\n", "active"),
            ("PHOTOS_NOT_RUNNING\n", "not_running"),
            ("DIFFERENT_LIBRARY_OPEN\n", "different_library"),
        ):
            def _runner(cmd: list[str], *, _out: str = script_out, **kwargs: object) -> tuple[int, str, str]:
                if "check-active" in cmd:
                    return 0, _out, ""
                if "test" in cmd:
                    return 0, "OK\t12\t1740000000\t4096\n", ""
                return 1, "", "unexpected"

            self.assertEqual(
                check_active_photos_library("local", "", "/tmp/Lib.photoslibrary", runner=_runner),
                expected,
            )
            tres = test_library("local", "", "/tmp/Lib.photoslibrary", runner=_runner)
            self.assertTrue(tres["ok"])
            self.assertEqual(tres["active_in_photos"], expected)

    def test_bulk_save_rejects_when_photos_not_running_or_different_library(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir, items = _setup_sample_vault(root)
            sha1 = items[0]["sha"]
            set_media_triage(vdir, [sha1], "queued")

            lib_path = str(root / "Target.photoslibrary")
            lib_id = photos_library_id("local", "", lib_path)
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": lib_path, "label": "Target"}]
            )

            for status_token, expected_code in (
                ("PHOTOS_NOT_RUNNING", "photos_not_running"),
                ("DIFFERENT_LIBRARY_OPEN", "different_library_open"),
            ):
                import_called = False

                def _runner(cmd: list[str], *, _tok: str = status_token, **kwargs: object) -> tuple[int, str, str]:
                    nonlocal import_called
                    if "check-active" in cmd:
                        return 0, f"{_tok}\n", ""
                    if "import" in cmd:
                        import_called = True
                    return 1, "", "should not run"

                mgr = PhotosLibrarySyncManager(vdir, settings=settings, runner=_runner, import_runner=_runner)
                code, payload = mgr.start_bulk_save(lib_id)
                self.assertEqual(code, 409)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_code"], expected_code)
                self.assertFalse(import_called)


class BulkSaveLocalAndSshTests(unittest.TestCase):
    def _wait_save_done(self, mgr: PhotosLibrarySyncManager, timeout_s: float = 10.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            st = mgr.status()
            if not st["save_job"]["running"]:
                return st
            time.sleep(0.02)
        self.fail("save_job did not finish in time")

    def test_local_bulk_save_staging_ssot_and_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir, items = _setup_sample_vault(root)
            orig_stats = [
                (it["blob_path"].read_bytes(), it["blob_path"].stat().st_mtime)
                for it in items
            ]
            shas = [it["sha"] for it in items]
            set_media_triage(vdir, shas, "queued")

            lib_dir = root / "Mac.photoslibrary"
            lib_dir.mkdir()
            lib_id = photos_library_id("local", "", str(lib_dir))
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Mac"}],
                photos_import_album="WA Custom Album",
            )

            observed_batches: list[dict] = []
            sync_started_cmds: list[list[str]] = []

            def _index_runner(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
                if "check-active" in cmd:
                    return 0, "ACTIVE_OK\n", ""
                if "stat" in cmd:
                    sync_started_cmds.append(cmd)
                    return 0, "STAT\t100\t1024\t0\t0\n", ""
                if "list" in cmd:
                    sync_started_cmds.append(cmd)
                    return (
                        0,
                        f"ASSET\tNEW-UUID-1\t0\t{items[0]['size']}\t800\t600\t0\t\t\t0\t0\t2026/a.jpg\n"
                        f"ASSET\tNEW-UUID-2\t1\t{items[1]['size']}\t1280\t720\t2\t\t\t0\t0\t2026/b.mp4\n",
                        "",
                    )
                if "hash" in cmd:
                    return (
                        0,
                        f"HASH\tNEW-UUID-1\t{shas[0]}\nHASH\tNEW-UUID-2\t{shas[1]}\n",
                        "",
                    )
                return 1, "", "unexpected"

            def _import_runner(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
                idx = cmd.index("import")
                album = cmd[idx + 2]
                staged_files = [Path(p) for p in cmd[idx + 3 :]]
                staged_meta = [
                    {
                        "name": p.name,
                        "mtime": int(p.stat().st_mtime),
                        "bytes": p.read_bytes(),
                        "parent": p.parent,
                    }
                    for p in staged_files
                ]
                observed_batches.append({"album": album, "files": staged_meta})
                if len(observed_batches) == 1:
                    return 0, "IMPORTED\tNEW-UUID-1/L0/001\nIMPORTED\tNEW-UUID-2/L0/001\n", ""
                return 1, "", "osascript error on batch 2"

            mgr = PhotosLibrarySyncManager(
                vdir,
                settings=settings,
                runner=_index_runner,
                import_runner=_import_runner,
            )
            code, start_res = mgr.start_bulk_save(lib_id, shas=shas, batch_size=2)
            self.assertEqual(code, 202)
            self.assertTrue(start_res["started"])

            st = self._wait_save_done(mgr)
            job = st["save_job"]
            self.assertFalse(job["running"])
            self.assertEqual(job["total"], 3)
            self.assertEqual(job["done"], 3)
            self.assertEqual(job["saved"], 2)
            self.assertEqual(job["failed"], 1)
            self.assertEqual(job["failed_shas"], [shas[2]])
            self.assertEqual(len(job["errors"]), 1)
            self.assertEqual(job["album"], "WA Custom Album")

            # Verify staged filenames, mtimes, and temp dir cleanup.
            self.assertEqual(len(observed_batches), 2)
            b1 = observed_batches[0]
            self.assertEqual(b1["album"], "WA Custom Album")
            self.assertEqual(b1["files"][0]["name"], "vacation.jpg")
            self.assertEqual(b1["files"][0]["mtime"], int(items[0]["sent_ts"]))
            self.assertTrue(b1["files"][1]["name"].startswith("WA-"))
            self.assertTrue(b1["files"][1]["name"].endswith(f"-{shas[1][:8]}.mp4"))
            self.assertEqual(b1["files"][1]["mtime"], int(items[1]["sent_ts"]))
            for batch in observed_batches:
                for fm in batch["files"]:
                    self.assertFalse(fm["parent"].exists(), "Temp staging dir was not cleaned up")

            # Verify Vault original blobs untouched (contents & mtime).
            for it, (orig_bytes, orig_mtime) in zip(items, orig_stats):
                self.assertEqual(it["blob_path"].read_bytes(), orig_bytes)
                self.assertEqual(it["blob_path"].stat().st_mtime, orig_mtime)

            # Immediate SSOT update: NEW-UUID-1 and NEW-UUID-2 present & matched; sha_3 still queued.
            econn = connect_enrich(vdir, readonly=True)
            try:
                assets = {
                    r["asset_uuid"]: r["sha256"]
                    for r in econn.execute(
                        "SELECT asset_uuid, sha256 FROM photos_library_assets WHERE library_id = ?",
                        (lib_id,),
                    ).fetchall()
                }
                self.assertEqual(assets.get("NEW-UUID-1"), shas[0])
                self.assertEqual(assets.get("NEW-UUID-2"), shas[1])
                matches = {
                    r["sha256"]: r["match_kind"]
                    for r in econn.execute(
                        "SELECT sha256, match_kind FROM photos_asset_matches WHERE library_id = ?",
                        (lib_id,),
                    ).fetchall()
                }
                self.assertEqual(matches, {shas[0]: "exact", shas[1]: "exact"})
            finally:
                econn.close()

            triage = get_media_triage_map(vdir)
            self.assertNotIn(shas[0], triage)
            self.assertNotIn(shas[1], triage)
            self.assertEqual(triage.get(shas[2]), "queued")

            # Wait briefly for background incremental sync kicked off after save.
            deadline = time.time() + 5.0
            while time.time() < deadline and not sync_started_cmds:
                time.sleep(0.02)
            self.assertTrue(sync_started_cmds, "Incremental sync was not kicked off after bulk save")

    def test_ssh_bulk_save_tar_streaming_and_unconditional_cleanup_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir, items = _setup_sample_vault(root)
            shas = [items[0]["sha"], items[2]["sha"]]
            set_media_triage(vdir, shas, "queued")

            lib_path = "/Users/remote/Pictures/Main.photoslibrary"
            lib_id = photos_library_id("ssh", "mini.local", lib_path)
            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[
                    {"mode": "ssh", "ssh_host": "mini.local", "library_path": lib_path, "label": "Mini"}
                ]
            )

            ssh_calls: list[dict] = []
            tar_entries: list[tuple[str, int, bytes]] = []

            def _runner(
                cmd: list[str],
                *,
                stdin_bytes: bytes | None = None,
                **kwargs: object,
            ) -> tuple[int, str, str]:
                remote_cmd = cmd[-1]
                ssh_calls.append({"cmd": cmd, "remote_cmd": remote_cmd})
                if "check-active" in remote_cmd:
                    return 0, "ACTIVE_OK\n", ""
                if "mktemp -d" in remote_cmd:
                    return 0, "/tmp/wa_photos_save.MOCK123\n", ""
                if "tar -xf -" in remote_cmd:
                    self.assertIsNotNone(stdin_bytes)
                    assert stdin_bytes is not None
                    with tarfile.open(fileobj=io.BytesIO(stdin_bytes), mode="r:*") as tf:
                        for member in tf.getmembers():
                            fobj = tf.extractfile(member)
                            tar_entries.append(
                                (member.name, int(member.mtime), fobj.read() if fobj else b"")
                            )
                    return 0, "", ""
                if "photos_add_only.sh" in remote_cmd and "import" in remote_cmd:
                    # Simulate import failure to verify rm -rf still executes!
                    return 1, "", "simulated import error"
                if "rm -rf -- /tmp/wa_photos_save.MOCK123" in remote_cmd:
                    return 0, "", ""
                return 1, "", "unexpected ssh command"

            mgr = PhotosLibrarySyncManager(vdir, settings=settings, runner=_runner, import_runner=_runner)
            code, _ = mgr.start_bulk_save(lib_id, batch_size=10)
            self.assertEqual(code, 202)
            st = self._wait_save_done(mgr)
            self.assertEqual(st["save_job"]["failed"], 2)
            self.assertEqual(st["save_job"]["saved"], 0)

            # Verify tar stream contained both files with collision dedup & preserved mtime.
            by_name = {name: (mtime, payload) for name, mtime, payload in tar_entries}
            self.assertEqual(set(by_name.keys()), {"vacation.jpg", "vacation-2.jpg"})
            observed_pairs = set(by_name.values())
            expected_pairs = {
                (int(items[0]["sent_ts"]), items[0]["bytes"]),
                (int(items[2]["sent_ts"]), items[2]["bytes"]),
            }
            self.assertEqual(observed_pairs, expected_pairs)

            # Verify unconditional remote cleanup ran even though import failed.
            self.assertTrue(
                any("rm -rf -- /tmp/wa_photos_save.MOCK123" in c["remote_cmd"] for c in ssh_calls)
            )


class ExportToFolderTests(unittest.TestCase):
    def test_build_export_filename_sanitization_and_dedup(self) -> None:
        used: set[str] = set()
        sha = "a" * 64
        n1 = build_export_filename(sha, "../../dir\\sub/.evil\x00name", "image/jpeg", 1740000000, used)
        self.assertEqual(n1, "evilname.jpg")
        n2 = build_export_filename(sha, "evilname.jpg", "image/jpeg", 1740000000, used)
        self.assertEqual(n2, "evilname-2.jpg")
        n3 = build_export_filename(sha, "EVILNAME.JPG", "image/jpeg", 1740000000, used)
        self.assertEqual(n3, "evilname-3.jpg" if n3.islower() else "EVILNAME-3.JPG")
        n4 = build_export_filename(sha, "", "video/mp4", 1740000000, used)
        expected_stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(1740000000))
        self.assertEqual(n4, f"WA-{expected_stamp}-{sha[:8]}.mp4")

    def test_export_media_to_folder_copies_read_only_and_keeps_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir, items = _setup_sample_vault(root)
            odir = vdir / LIVE_OVERLAY_SUBDIR
            init_vault_db(odir)
            shas = [it["sha"] for it in items]
            set_media_triage(vdir, shas, "queued")

            # Refuses exporting inside vault_dir or overlay_dir.
            with self.assertRaises(ValueError):
                export_media_to_folder(vdir, dest_dir=str(vdir / "exports"))
            with self.assertRaises(ValueError):
                export_media_to_folder(vdir, overlay_dir=odir, dest_dir=str(odir / "exports"))

            dest = root / "user_export"
            res = export_media_to_folder(vdir, dest_dir=str(dest))
            self.assertTrue(res["ok"])
            self.assertEqual(res["exported"], 3)
            self.assertEqual(res["failed"], 0)
            self.assertEqual(Path(res["dest_dir"]), dest.resolve())

            exported_files = sorted(p.name for p in dest.iterdir())
            self.assertIn("vacation.jpg", exported_files)
            self.assertIn("vacation-2.jpg", exported_files)
            self.assertTrue(any(name.endswith(f"-{items[1]['sha'][:8]}.mp4") for name in exported_files))

            # Check mtime preservation and contents on exported files.
            jpg_pairs = {
                (int((dest / n).stat().st_mtime), (dest / n).read_bytes())
                for n in ("vacation.jpg", "vacation-2.jpg")
            }
            self.assertEqual(
                jpg_pairs,
                {
                    (int(items[0]["sent_ts"]), items[0]["bytes"]),
                    (int(items[2]["sent_ts"]), items[2]["bytes"]),
                },
            )

            # Queued triage MUST remain queued.
            triage = get_media_triage_map(vdir)
            for sha in shas:
                self.assertEqual(triage.get(sha), "queued")


class BulkSaveHttpApiTests(unittest.TestCase):
    def test_http_save_cancel_export_and_status_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir, items = _setup_sample_vault(root)
            shas = [it["sha"] for it in items]
            set_media_triage(vdir, shas, "queued")

            lib_dir = root / "HttpSave.photoslibrary"
            lib_dir.mkdir()
            lib_id = photos_library_id("local", "", str(lib_dir))

            settings = AppSettings(root / "settings.json")
            settings.update(
                photos_libraries=[{"mode": "local", "ssh_host": "", "library_path": str(lib_dir), "label": "Mac"}],
                photos_import_album="Vault Album",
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

                # 1. /api/photos-sync/status always includes save_job.
                code, status0 = _http_json(f"{base}/api/photos-sync/status")
                self.assertEqual(code, 200)
                self.assertIn("save_job", status0)
                self.assertFalse(status0["save_job"]["running"])
                self.assertEqual(status0["save_job"]["failed_shas"], [])

                # 2. Invalid / unknown library -> 400.
                code, bad_lib = _http_json(
                    f"{base}/api/media/save-to-photos",
                    method="POST",
                    body={"library_id": "missing-lib"},
                )
                self.assertEqual(code, 400)
                self.assertEqual(bad_lib["error_code"], "unknown_library")

                # 2b. Explicit empty shas list -> 400 empty_queue (must NOT fall back to queued items).
                code, empty_shas_res = _http_json(
                    f"{base}/api/media/save-to-photos",
                    method="POST",
                    body={"library_id": lib_id, "shas": []},
                )
                self.assertEqual(code, 400)
                self.assertEqual(empty_shas_res["error_code"], "empty_queue")

                # 3. Export-to-folder route: rejects vault path (400), succeeds to external dir (200).
                code, bad_exp = _http_json(
                    f"{base}/api/media/export-folder",
                    method="POST",
                    body={"dest_dir": str(vdir / "inside")},
                )
                self.assertEqual(code, 400)
                export_dir = root / "http_export"
                code, ok_exp = _http_json(
                    f"{base}/api/media/export-folder",
                    method="POST",
                    body={"dest_dir": str(export_dir)},
                )
                self.assertEqual(code, 200)
                self.assertTrue(ok_exp["ok"])
                self.assertEqual(ok_exp["exported"], 3)

                # 4. Active library guard via HTTP -> 409 photos_not_running.
                with mock.patch("wa_vault.photos_sync.check_active_photos_library", return_value="not_running"):
                    code, guard_res = _http_json(
                        f"{base}/api/media/save-to-photos",
                        method="POST",
                        body={"library_id": lib_id},
                    )
                self.assertEqual(code, 409)
                self.assertEqual(guard_res["error_code"], "photos_not_running")

                # 5. Start bulk save via HTTP -> 202, then cancel route.
                gate = threading.Event()

                def _slow_import_runner(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
                    gate.wait(timeout=3.0)
                    return 0, "IMPORTED\tHTTP-UUID-1/L0/001\nIMPORTED\tHTTP-UUID-2/L0/001\nIMPORTED\tHTTP-UUID-3/L0/001\n", ""

                mgr = srv.vault_app.get_photos_sync_manager(vdir)  # type: ignore[attr-defined]
                assert mgr is not None
                mgr._import_runner = _slow_import_runner

                with mock.patch("wa_vault.photos_sync.check_active_photos_library", return_value="active"):
                    code, started = _http_json(
                        f"{base}/api/media/save-to-photos",
                        method="POST",
                        body={"library_id": lib_id, "album": "Trip"},
                    )
                self.assertEqual(code, 202)
                self.assertTrue(started["started"])
                self.assertTrue(started["save_job"]["running"])
                self.assertEqual(started["save_job"]["album"], "Trip")

                # Second concurrent save -> 409 save_in_progress.
                code, busy_res = _http_json(
                    f"{base}/api/media/save-to-photos",
                    method="POST",
                    body={"library_id": lib_id},
                )
                self.assertEqual(code, 409)
                self.assertEqual(busy_res["error_code"], "save_in_progress")

                code, cancel_res = _http_json(f"{base}/api/media/save-to-photos/cancel", method="POST", body={})
                self.assertEqual(code, 200)
                self.assertTrue(cancel_res["ok"])
                self.assertTrue(cancel_res["cancelled"])
                gate.set()

                deadline = time.time() + 5.0
                while time.time() < deadline:
                    _, cur_st = _http_json(f"{base}/api/photos-sync/status")
                    if not cur_st["save_job"]["running"]:
                        break
                    time.sleep(0.02)
                self.assertFalse(cur_st["save_job"]["running"])
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
