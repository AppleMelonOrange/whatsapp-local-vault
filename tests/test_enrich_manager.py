# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Unit tests for Slice 5C: MlxResourceLock, SystemHealthProbe, EnrichmentManager, hooks, API, CLI."""

from __future__ import annotations

import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from wa_vault import cli
from wa_vault.contextual_ai import run_contextual_action
from wa_vault.crypto import chmod_private
from wa_vault.desktop_sync import DesktopSyncManager
from wa_vault.enrich import (
    DEFAULT_LLM_ENGINE,
    THREAD_ENGINE_ID,
    THREAD_TASKS,
    chat_profile_source_sig,
    connect_enrich,
    count_pending_enrichment,
    init_enrich_db,
    pending_blobs,
    pending_profile_chats,
    run_jsonl_adapter,
    thread_window_source_sig,
    upsert_chat_profile,
    upsert_thread_enrichment,
    window_key_for_ts,
)
from wa_vault.enrich_manager import (
    DEEP_BURST_MSG_THRESHOLD,
    EnrichmentManager,
    HealthSnapshot,
    SystemHealthProbe,
)
from wa_vault.ingest import ImportManager
from wa_vault.mlx_lock import MlxResourceLock, default_mlx_lock_path
from wa_vault.schema import connect_vault, init_vault_db
from wa_vault.server import create_server
from wa_vault.settings import AppSettings


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}


def _make_synthetic_vault(
    vault_dir: Path,
    *,
    chat_jid: str = "1000001@s.whatsapp.net",
    msg_count: int = 30,
    base_ts: float = 1_760_000_000.0,
    with_media: bool = False,
) -> dict[str, Any]:
    """Create a tiny synthetic vault.sqlite with 0600 permissions and zero real PII."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(vault_dir, is_dir=True)
    init_vault_db(vault_dir)
    conn = connect_vault(vault_dir)
    try:
        conn.execute(
            """
            INSERT INTO chats (chat_jid, display_name, chat_type, message_count, last_post_ts)
            VALUES (?, ?, 'dm', ?, ?)
            """,
            (chat_jid, "Synth Contact", msg_count, base_ts + msg_count),
        )
        old_sha = "a" * 64
        new_sha = "b" * 64
        if with_media:
            media_root = vault_dir / "media"
            for sha, content in ((old_sha, b"old-img"), (new_sha, b"new-img")):
                shard = media_root / sha[:2]
                shard.mkdir(parents=True, exist_ok=True)
                chmod_private(shard, is_dir=True)
                rel = f"{sha[:2]}/{sha}.jpg"
                fpath = media_root / rel
                fpath.write_bytes(content)
                chmod_private(fpath)
                conn.execute(
                    """
                    INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
                    VALUES (?, '.jpg', 'image/jpeg', ?, ?, 'synth')
                    """,
                    (sha, len(content), rel),
                )
        for i in range(msg_count):
            ts = base_ts + i
            sha = None
            mime = None
            if with_media and i == 0:
                ts = base_ts - 10 * 86400.0
                sha = old_sha
                mime = "image/jpeg"
            elif with_media and i == msg_count - 1:
                ts = base_ts + msg_count
                sha = new_sha
                mime = "image/jpeg"
            conn.execute(
                """
                INSERT INTO messages (
                    chat_jid, stanza_id, sent_ts, sender_jid, sender_name,
                    is_from_me, msg_type, text, media_sha256, media_mime
                ) VALUES (?, ?, ?, ?, 'Synth Contact', ?, ?, ?, ?, ?)
                """,
                (
                    chat_jid,
                    f"STZ-{i:04d}",
                    ts,
                    chat_jid,
                    i % 2,
                    1 if sha else 0,
                    f"Synthetic message number {i}",
                    sha,
                    mime,
                ),
            )
        conn.commit()
    finally:
        conn.close()
    chmod_private(vault_dir / "vault.sqlite")
    return {"chat_jid": chat_jid, "old_sha": old_sha, "new_sha": new_sha, "latest_ts": base_ts + msg_count}


class TestMlxResourceLock(unittest.TestCase):
    def test_default_lock_path_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            with mock.patch.object(Path, "home", return_value=fake_home), mock.patch.dict(
                os.environ, {"XDG_CONFIG_HOME": str(Path(tmp) / "xdg")}, clear=False
            ):
                p = default_mlx_lock_path()
                self.assertTrue(p.is_file())
                self.assertEqual(stat.S_IMODE(p.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

    def test_interactive_priority_and_should_yield(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            order: list[str] = []
            bg_holding = threading.Event()
            release_bg = threading.Event()
            inter_queued = threading.Event()

            lease_bg1 = lock.acquire("background")
            self.assertFalse(lock.should_yield())
            self.assertFalse(lock.interactive_waiting)

            def bg_waiter() -> None:
                with lock.acquire("background", timeout=5.0):
                    order.append("background")

            def inter_waiter() -> None:
                inter_queued.set()
                with lock.acquire("interactive", timeout=5.0):
                    order.append("interactive")
                    self.assertTrue(lock.interactive_waiting)

            t_bg = threading.Thread(target=bg_waiter)
            t_bg.start()
            time.sleep(0.05)

            t_int = threading.Thread(target=inter_waiter)
            t_int.start()
            self.assertTrue(inter_queued.wait(timeout=2.0))

            deadline = time.monotonic() + 2.0
            while not lock.should_yield() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(lock.should_yield())
            self.assertTrue(lock.interactive_waiting)
            self.assertIsNone(lock.try_acquire("background"))

            bg_holding.set()
            release_bg.set()
            lease_bg1.release()
            lease_bg1.release()  # idempotent double release

            t_int.join(timeout=5.0)
            t_bg.join(timeout=5.0)
            self.assertEqual(order, ["interactive", "background"])
            self.assertFalse(lock.should_yield())
            self.assertFalse(lock.interactive_waiting)
            self.assertFalse(lock.is_busy())

    def test_cross_process_flock_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "mlx.lock"
            lock = MlxResourceLock(lock_path)
            child_code = (
                "import fcntl, os, sys, time; "
                f"fd = os.open({str(lock_path)!r}, os.O_CREAT | os.O_RDWR, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_EX); "
                "print('LOCKED', flush=True); "
                "sys.stdin.readline(); "
                "fcntl.flock(fd, fcntl.LOCK_UN); "
                "os.close(fd)"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", child_code],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None and proc.stdin is not None
                self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
                self.assertTrue(lock.is_busy())
                self.assertIsNone(lock.try_acquire("background"))
                self.assertIsNone(lock.try_acquire("interactive"))
                with self.assertRaises(TimeoutError):
                    lock.acquire("interactive", timeout=0.15)
                self.assertFalse(lock.should_yield())
                self.assertFalse(lock.interactive_waiting)
                proc.stdin.write("\n")
                proc.stdin.flush()
                proc.wait(timeout=5.0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

            self.assertFalse(lock.is_busy())
            with lock.acquire("background", timeout=2.0):
                self.assertTrue(lock.is_busy())
            self.assertFalse(lock.is_busy())

    def test_exception_releases_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            with self.assertRaises(RuntimeError):
                with lock.acquire("interactive", timeout=1.0):
                    raise RuntimeError("boom")
            self.assertFalse(lock.is_busy())
            self.assertFalse(lock.interactive_waiting)
            self.assertFalse(lock.should_yield())
            # Ensure cross-process flock is genuinely released.
            fd = os.open(str(lock.lock_path), os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def test_concurrent_is_busy_and_try_acquire_no_spurious_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            stop_evt = threading.Event()
            errors: list[BaseException] = []

            def probe_loop() -> None:
                try:
                    while not stop_evt.is_set():
                        lock.is_busy()
                except BaseException as exc:
                    errors.append(exc)

            def acquire_loop() -> None:
                try:
                    for _ in range(150):
                        lease = lock.try_acquire("background")
                        self.assertIsNotNone(lease)
                        assert lease is not None
                        lease.release()
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    stop_evt.set()

            t_probe = threading.Thread(target=probe_loop)
            t_probe.start()
            acquire_loop()
            stop_evt.set()
            t_probe.join(timeout=3.0)
            self.assertEqual(errors, [])


class TestAdapterPreemption(unittest.TestCase):
    def test_preempt_after_first_result_and_watchdog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "fake_adapter.py"
            script.write_text(
                "import json, sys, time\n"
                "mode = sys.argv[1]\n"
                "line = sys.stdin.readline()\n"
                "if mode == 'emit_then_sleep':\n"
                "    print(json.dumps({'id': 1, 'ok': True}), flush=True)\n"
                "    time.sleep(30)\n"
                "else:\n"
                "    time.sleep(30)\n",
                encoding="utf-8",
            )
            # Case 1: already stopped before spawn -> empty immediately.
            t0 = time.monotonic()
            res, errs = run_jsonl_adapter(
                [sys.executable, str(script), "sleep_only"],
                [{"id": 1}],
                should_stop=lambda: True,
            )
            self.assertEqual((res, errs), ([], []))
            self.assertLess(time.monotonic() - t0, 1.0)

            # Case 2: emit first result, stop inside on_result.
            stop_flag = threading.Event()
            seen: list[dict[str, Any]] = []

            def on_res(obj: dict[str, Any]) -> None:
                seen.append(obj)
                stop_flag.set()

            t0 = time.monotonic()
            res, errs = run_jsonl_adapter(
                [sys.executable, str(script), "emit_then_sleep"],
                [{"id": 1}, {"id": 2}],
                on_result=on_res,
                should_stop=stop_flag.is_set,
            )
            self.assertLess(time.monotonic() - t0, 3.0)
            self.assertEqual(len(seen), 1)
            self.assertEqual(len(res), 1)
            self.assertEqual(errs, [])

            # Case 3: blocked adapter with zero output terminated by watchdog.
            stop_flag2 = threading.Event()
            timer = threading.Timer(0.2, stop_flag2.set)
            timer.start()
            t0 = time.monotonic()
            try:
                res2, errs2 = run_jsonl_adapter(
                    [sys.executable, str(script), "sleep_only"],
                    [{"id": 1}],
                    should_stop=stop_flag2.is_set,
                )
            finally:
                timer.cancel()
            self.assertLess(time.monotonic() - t0, 3.0)
            self.assertEqual(res2, [])
            self.assertEqual(errs2, [])

    def test_should_stop_flips_right_as_stdout_closes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "fast_exit_adapter.py"
            script.write_text(
                "import json, sys\n"
                "sys.stdin.readline()\n"
                "print(json.dumps({'id': 1, 'ok': True}), flush=True)\n",
                encoding="utf-8",
            )
            calls = {"n": 0}

            def flip_on_second() -> bool:
                calls["n"] += 1
                return calls["n"] >= 3

            res, errs = run_jsonl_adapter(
                [sys.executable, str(script)],
                [{"id": 1}],
                should_stop=flip_on_second,
            )
            self.assertEqual(len(res), 1)
            self.assertEqual(errs, [])


class TestEnrichSettings(unittest.TestCase):
    def test_defaults_validation_clamping_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            s = AppSettings(path)
            self.assertTrue(s.enrich_auto_fast)
            self.assertEqual(s.enrich_auto_deep, "idle_ac")
            self.assertEqual(s.enrich_active_days, 60)
            self.assertEqual(s.enrich_idle_seconds, 300)
            self.assertEqual(s.enrich_coalesce_seconds, 900)
            self.assertTrue(s.enrich_fast_vlm_enabled)
            self.assertEqual(s.enrich_fast_vlm_lookback_days, 3)
            self.assertEqual(s.enrich_fast_vlm_max_blobs, 10)
            self.assertFalse(s.enrich_vlm_backfill_enabled)

            for bad_bool in ("true", 1, 0):
                with self.assertRaises(ValueError):
                    s.update(enrich_auto_fast=bad_bool)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_fast_vlm_enabled=bad_bool)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_vlm_backfill_enabled=bad_bool)  # type: ignore[arg-type]

            with self.assertRaises(ValueError):
                s.update(enrich_auto_deep="always")

            for bad_int in (True, False, "100", 12.5):
                with self.assertRaises(ValueError):
                    s.update(enrich_active_days=bad_int)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_idle_seconds=bad_int)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_coalesce_seconds=bad_int)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_fast_vlm_lookback_days=bad_int)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    s.update(enrich_fast_vlm_max_blobs=bad_int)  # type: ignore[arg-type]

            # Clamp low
            s.update(
                enrich_auto_fast=False,
                enrich_auto_deep="manual",
                enrich_active_days=-5,
                enrich_idle_seconds=10,
                enrich_coalesce_seconds=5,
                enrich_fast_vlm_enabled=False,
                enrich_fast_vlm_lookback_days=0,
                enrich_fast_vlm_max_blobs=0,
                enrich_vlm_backfill_enabled=True,
            )
            self.assertEqual(s.enrich_active_days, 0)
            self.assertEqual(s.enrich_idle_seconds, 60)
            self.assertEqual(s.enrich_coalesce_seconds, 60)
            self.assertEqual(s.enrich_fast_vlm_lookback_days, 1)
            self.assertEqual(s.enrich_fast_vlm_max_blobs, 1)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            # Clamp high & reload round-trip
            s.update(
                enrich_auto_deep="off",
                enrich_active_days=99999,
                enrich_idle_seconds=99999,
                enrich_coalesce_seconds=99999,
                enrich_fast_vlm_lookback_days=999,
                enrich_fast_vlm_max_blobs=999,
            )
            reloaded = AppSettings(path)
            self.assertFalse(reloaded.enrich_auto_fast)
            self.assertEqual(reloaded.enrich_auto_deep, "off")
            self.assertEqual(reloaded.enrich_active_days, 3650)
            self.assertEqual(reloaded.enrich_idle_seconds, 3600)
            self.assertEqual(reloaded.enrich_coalesce_seconds, 7200)
            self.assertFalse(reloaded.enrich_fast_vlm_enabled)
            self.assertEqual(reloaded.enrich_fast_vlm_lookback_days, 30)
            self.assertEqual(reloaded.enrich_fast_vlm_max_blobs, 50)
            self.assertTrue(reloaded.enrich_vlm_backfill_enabled)


class TestSystemHealthProbe(unittest.TestCase):
    def test_parsing_and_fail_closed(self) -> None:
        def make_runner(mapping: dict[str, str | Exception]):
            def run(cmd: list[str]) -> str:
                key = " ".join(cmd)
                val = mapping[key]
                if isinstance(val, Exception):
                    raise val
                return val

            return run

        snap_ac = SystemHealthProbe(
            make_runner(
                {
                    "pmset -g ps": "Now drawing from 'AC Power'\n -InternalBattery-0\t80%; charging",
                    "ioreg -c IOHIDSystem -d 4": '  |   "HIDIdleTime" = 420000000000\n',
                    "sysctl -n kern.memorystatus_vm_pressure_level": "1\n",
                    "pmset -g therm": "Note: No thermal warning level has been recorded\n",
                }
            )
        ).probe()
        self.assertEqual(
            snap_ac,
            HealthSnapshot(
                on_ac_power=True,
                hid_idle_seconds=420.0,
                memory_pressure_level=1,
                thermal_state="nominal",
            ),
        )

        snap_batt = SystemHealthProbe(
            make_runner(
                {
                    "pmset -g ps": "Now drawing from 'Battery Power'\n -InternalBattery-0\t50%; discharging",
                    "ioreg -c IOHIDSystem -d 4": '  "HIDIdleTime" = 15000000000\n',
                    "sysctl -n kern.memorystatus_vm_pressure_level": "2\n",
                    "pmset -g therm": "CPU_Speed_Limit = 65\n",
                }
            )
        ).probe()
        self.assertFalse(snap_batt.on_ac_power)
        self.assertEqual(snap_batt.hid_idle_seconds, 15.0)
        self.assertEqual(snap_batt.memory_pressure_level, 2)
        self.assertEqual(snap_batt.thermal_state, "serious")

        # Desktop Mac without 'Battery Power'
        snap_desktop = SystemHealthProbe(
            make_runner(
                {
                    "pmset -g ps": "Now drawing from 'UPS/Line Power'\n",
                    "ioreg -c IOHIDSystem -d 4": '  "HIDIdleTime" = 600000000000\n',
                    "sysctl -n kern.memorystatus_vm_pressure_level": "1\n",
                    "pmset -g therm": "CRITICAL thermal warning\n",
                }
            )
        ).probe()
        self.assertTrue(snap_desktop.on_ac_power)
        self.assertEqual(snap_desktop.thermal_state, "critical")

        # Errors fail closed
        snap_err = SystemHealthProbe(
            make_runner(
                {
                    "pmset -g ps": RuntimeError("pmset failed"),
                    "ioreg -c IOHIDSystem -d 4": RuntimeError("ioreg failed"),
                    "sysctl -n kern.memorystatus_vm_pressure_level": RuntimeError("sysctl failed"),
                    "pmset -g therm": RuntimeError("therm failed"),
                }
            )
        ).probe()
        self.assertFalse(snap_err.on_ac_power)
        self.assertEqual(snap_err.hid_idle_seconds, 0.0)
        self.assertEqual(snap_err.memory_pressure_level, 2)
        self.assertEqual(snap_err.thermal_state, "unknown")


class TestEnrichmentManager(unittest.TestCase):
    def _healthy_probe(self, *, ac: bool = True, idle: float = 600.0, mem: int = 1, therm: str = "nominal") -> SystemHealthProbe:
        p = mock.Mock(spec=SystemHealthProbe)
        p.probe.return_value = HealthSnapshot(
            on_ac_power=ac,
            hid_idle_seconds=idle,
            memory_pressure_level=mem,
            thermal_state=therm,
        )
        return p

    def test_fast_order_and_mlx_lock_release_before_apple_fm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            settings = AppSettings(None)
            now = 2_000_000.0
            calls: list[tuple[str, dict[str, Any], bool]] = []

            def rec(name: str):
                def fn(*args, **kwargs):
                    calls.append((name, dict(kwargs), lock.is_busy()))
                    return {"ok": True}

                return fn

            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(mem=1),
                clock=lambda: now,
                enrich_fns={
                    "run_enrich": rec("run_enrich"),
                    "run_profile_chats": rec("run_profile_chats"),
                    "run_assign_topics": rec("run_assign_topics"),
                    "run_topic_clustering": rec("run_topic_clustering"),
                    "run_thread_enrich": rec("run_thread_enrich"),
                    "run_topic_briefings": rec("run_topic_briefings"),
                },
                scheduler_enabled=False,
            )
            res = mgr.run_tier("fast")
            self.assertTrue(res["ok"])
            self.assertFalse(res["mlx_deferred"])
            self.assertIsNone(res["vlm_skipped_reason"])
            self.assertEqual(
                [c[0] for c in calls],
                [
                    "run_enrich",
                    "run_enrich",
                    "run_enrich",
                    "run_profile_chats",
                    "run_assign_topics",
                    "run_thread_enrich",
                ],
            )
            # Stage 0 outside lock
            self.assertEqual(calls[0][1]["engines"], ["apple-vision-26", "apple-dictation:zh_HK"])
            self.assertFalse(calls[0][2])
            # Whisper + recent VLM inside lock
            self.assertEqual(calls[1][1]["engines"], ["whisper-v3-turbo:auto"])
            self.assertTrue(calls[1][2])
            self.assertEqual(calls[2][1]["engines"], ["qwen2.5-vl-3b-1024"])
            self.assertTrue(calls[2][2])
            self.assertEqual(calls[2][1]["min_ts"], now - 3 * 86400.0)
            self.assertEqual(calls[2][1]["limit"], 10)
            self.assertTrue(calls[2][1]["newest_first"])
            # Apple FM strictly after lock release
            for name, kw, busy in calls[3:]:
                self.assertFalse(busy, f"{name} ran while MLX lock still held")
                if name == "run_thread_enrich":
                    self.assertEqual(kw["engines"], [THREAD_ENGINE_ID])
                    self.assertEqual(kw["tasks"], list(THREAD_TASKS))
                else:
                    self.assertEqual(kw["engine"], THREAD_ENGINE_ID)
            # Never runs cluster or briefings
            self.assertNotIn("run_topic_clustering", [c[0] for c in calls])
            self.assertNotIn("run_topic_briefings", [c[0] for c in calls])

    def test_fast_vlm_skip_conditions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            calls: list[tuple[str, dict[str, Any]]] = []

            def rec(name: str):
                def fn(*args, **kwargs):
                    calls.append((name, dict(kwargs)))
                    return {"ok": True}

                return fn

            fns = {
                "run_enrich": rec("run_enrich"),
                "run_profile_chats": rec("run_profile_chats"),
                "run_assign_topics": rec("run_assign_topics"),
                "run_topic_clustering": rec("run_topic_clustering"),
                "run_thread_enrich": rec("run_thread_enrich"),
                "run_topic_briefings": rec("run_topic_briefings"),
            }

            # 1) MLX lock busy
            settings = AppSettings(None)
            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(mem=1),
                enrich_fns=fns,
                scheduler_enabled=False,
            )
            with lock.acquire("interactive"):
                res_busy = mgr.run_tier("fast")
            self.assertTrue(res_busy["mlx_deferred"])
            self.assertEqual(
                [c[1].get("engines") for c in calls if c[0] == "run_enrich"],
                [["apple-vision-26", "apple-dictation:zh_HK"]],
            )

            # 2) Memory pressure != 1
            calls.clear()
            mgr_mem = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(mem=2),
                enrich_fns=fns,
                scheduler_enabled=False,
            )
            res_mem = mgr_mem.run_tier("fast")
            self.assertEqual(res_mem["vlm_skipped_reason"], "memory_pressure")
            self.assertEqual(
                [c[1].get("engines") for c in calls if c[0] == "run_enrich"],
                [["apple-vision-26", "apple-dictation:zh_HK"], ["whisper-v3-turbo:auto"]],
            )

            # 3) Disabled setting
            calls.clear()
            settings.update(enrich_fast_vlm_enabled=False)
            mgr_dis = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(mem=1),
                enrich_fns=fns,
                scheduler_enabled=False,
            )
            res_dis = mgr_dis.run_tier("fast")
            self.assertEqual(res_dis["vlm_skipped_reason"], "disabled")
            self.assertEqual(
                [c[1].get("engines") for c in calls if c[0] == "run_enrich"],
                [["apple-vision-26", "apple-dictation:zh_HK"], ["whisper-v3-turbo:auto"]],
            )

    def test_deep_gates_burst_and_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            info = _make_synthetic_vault(vdir, msg_count=DEEP_BURST_MSG_THRESHOLD, with_media=True)
            # Check min_ts filtering on pending_blobs directly
            all_blobs = pending_blobs(
                vdir,
                tasks=("describe",),
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=("image/",),
            )
            self.assertEqual(len(all_blobs), 2)
            recent_blobs = pending_blobs(
                vdir,
                tasks=("describe",),
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=("image/",),
                min_ts=info["latest_ts"] - 86400.0,
            )
            self.assertEqual([b["sha256"] for b in recent_blobs], [info["new_sha"]])

            # Check _delta_msgs populated on pending_profile_chats (new chat -> None, stale chat -> int)
            prof_reqs = pending_profile_chats(vdir, engine=DEFAULT_LLM_ENGINE)
            self.assertEqual(len(prof_reqs), 1)
            self.assertIn("_delta_msgs", prof_reqs[0])
            self.assertIsNone(prof_reqs[0]["_delta_msgs"])

            now = info["latest_ts"] + 10.0
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            settings = AppSettings(None)
            app_busy = {"val": False}
            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(ac=True, idle=600.0, mem=1, therm="nominal"),
                is_app_busy_fn=lambda: app_busy["val"],
                clock=lambda: now,
                scheduler_enabled=False,
            )
            cnt = mgr.pending_counts()
            self.assertEqual(cnt["stale_deep_messages"], DEEP_BURST_MSG_THRESHOLD)
            self.assertGreater(cnt["deep"]["total"], 0)

            # Seed existing chat profile with 10 fewer messages to confirm int _delta_msgs
            init_enrich_db(vdir)
            econn = connect_enrich(vdir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": info["chat_jid"],
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "personal",
                        "relevance": "medium",
                        "summary": "Synth",
                        "entities": [],
                        "data_json": {
                            "structural_stats": {"total_messages": 10},
                            "latest_msg_ts": info["latest_ts"] - 100.0,
                            "annot_updated_at": "",
                        },
                        "source_max_ts": info["latest_ts"] - 100.0,
                        "source_sig": chat_profile_source_sig(10, info["latest_ts"] - 100.0, 0, ""),
                    },
                )
                econn.commit()
            finally:
                econn.close()
            self.assertEqual(stat.S_IMODE((vdir / "enrich.sqlite").stat().st_mode), 0o600)
            prof_stale = pending_profile_chats(vdir, engine=DEFAULT_LLM_ENGINE)
            self.assertEqual(prof_stale[0]["_delta_msgs"], DEEP_BURST_MSG_THRESHOLD - 10)

            # All 5 gates pass (coalesced)
            g_ok = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 1}, "stale_deep_messages": 0},
                snapshot=HealthSnapshot(True, 600.0, 1, "nominal"),
            )
            self.assertTrue(g_ok["allowed"])

            # Gate 1: pending_work
            g1 = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 0}, "stale_deep_messages": 0},
                snapshot=HealthSnapshot(True, 600.0, 1, "nominal"),
            )
            self.assertEqual(g1["blocking"], ["pending_work"])
            # Gate 1 bypassed with refresh=True
            g1_ref = mgr.evaluate_deep_gates(
                bypass_gates=True,
                refresh=True,
                counts={"deep": {"total": 0}, "stale_deep_messages": 0},
                snapshot=HealthSnapshot(False, 0.0, 2, "critical"),
            )
            self.assertTrue(g1_ref["allowed"])

            # Gate 2: coalesce_or_burst
            mgr.notify_vault_changed("manual")
            g2 = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 1}, "stale_deep_messages": 5},
                snapshot=HealthSnapshot(True, 600.0, 1, "nominal"),
            )
            self.assertEqual(g2["blocking"], ["coalesce_or_burst"])
            # Burst via >=25 stale messages passes gate 2
            g2_burst = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 1}, "stale_deep_messages": DEEP_BURST_MSG_THRESHOLD},
                snapshot=HealthSnapshot(True, 600.0, 1, "nominal"),
            )
            self.assertTrue(g2_burst["allowed"])
            # Burst via import wake passes gate 2
            mgr.notify_vault_changed("import")
            g2_imp = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 1}, "stale_deep_messages": 2},
                snapshot=HealthSnapshot(True, 600.0, 1, "nominal"),
            )
            self.assertTrue(g2_imp["allowed"])

            # Gate 3: ac_power
            g3 = mgr.evaluate_deep_gates(
                counts={"deep": {"total": 1}, "stale_deep_messages": 30},
                snapshot=HealthSnapshot(False, 600.0, 1, "nominal"),
            )
            self.assertEqual(g3["blocking"], ["ac_power"])

            # Gate 4: user_idle_and_health (idle, memory pressure, thermal)
            for snap in (
                HealthSnapshot(True, 10.0, 1, "nominal"),
                HealthSnapshot(True, 600.0, 2, "nominal"),
                HealthSnapshot(True, 600.0, 1, "serious"),
            ):
                g4 = mgr.evaluate_deep_gates(
                    counts={"deep": {"total": 1}, "stale_deep_messages": 30},
                    snapshot=snap,
                )
                self.assertEqual(g4["blocking"], ["user_idle_and_health"])

            # Gate 5: app_idle (busy fn) — bypass_gates does NOT skip gate 5!
            app_busy["val"] = True
            g5_bypass = mgr.evaluate_deep_gates(
                bypass_gates=True,
                counts={"deep": {"total": 1}, "stale_deep_messages": 0},
                snapshot=HealthSnapshot(False, 0.0, 2, "critical"),
            )
            self.assertFalse(g5_bypass["allowed"])
            self.assertEqual(g5_bypass["blocking"], ["app_idle"])
            app_busy["val"] = False

            # Gate 5: interactive_waiting — bypass_gates does NOT skip!
            with lock.acquire("interactive"):
                g5_int = mgr.evaluate_deep_gates(
                    bypass_gates=True,
                    counts={"deep": {"total": 1}, "stale_deep_messages": 0},
                    snapshot=HealthSnapshot(False, 0.0, 2, "critical"),
                )
                self.assertEqual(g5_int["blocking"], ["app_idle"])

    def test_deep_preemption_incremental_topics_and_backfill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            _make_synthetic_vault(vdir, msg_count=5)
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            settings = AppSettings(None)
            settings.update(enrich_vlm_backfill_enabled=True)
            recorded: list[tuple[str, dict[str, Any]]] = []

            def rec(name: str):
                def fn(*args, **kwargs):
                    recorded.append((name, dict(kwargs)))
                    return {"ok": True}

                return fn

            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(),
                enrich_fns={
                    "run_enrich": rec("run_enrich"),
                    "run_profile_chats": rec("run_profile_chats"),
                    "run_assign_topics": rec("run_assign_topics"),
                    "run_topic_clustering": rec("run_topic_clustering"),
                    "run_thread_enrich": rec("run_thread_enrich"),
                    "run_topic_briefings": rec("run_topic_briefings"),
                },
                scheduler_enabled=False,
            )
            mgr.notify_vault_changed("import")
            res = mgr.run_tier("deep", bypass_gates=True)
            self.assertTrue(res["ok"])
            self.assertFalse(res["yielded"])
            self.assertFalse(mgr.status()["burst_pending"])
            # Backfill VLM called with min_ts=None, limit=None
            vlm_calls = [kw for name, kw in recorded if name == "run_enrich" and kw.get("engines") == ["qwen2.5-vl-3b-1024"]]
            self.assertEqual(len(vlm_calls), 1)
            self.assertIsNone(vlm_calls[0]["min_ts"])
            self.assertIsNone(vlm_calls[0]["limit"])
            # Topic clustering called with incremental=True
            cluster_calls = [kw for name, kw in recorded if name == "run_topic_clustering"]
            self.assertEqual(len(cluster_calls), 1)
            self.assertTrue(cluster_calls[0]["incremental"])

            # Interactive preemption mid-Deep preserves burst_pending and marks yielded=True
            entered = threading.Event()
            release_inter = threading.Event()

            def blocking_profile(*args, **kwargs):
                should_stop = kwargs["should_stop"]
                entered.set()
                deadline = time.monotonic() + 3.0
                while not should_stop() and time.monotonic() < deadline:
                    time.sleep(0.01)
                return {"stopped_early": should_stop()}

            mgr_pre = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(),
                enrich_fns={
                    "run_enrich": rec("run_enrich"),
                    "run_profile_chats": blocking_profile,
                    "run_assign_topics": rec("run_assign_topics"),
                    "run_topic_clustering": rec("run_topic_clustering"),
                    "run_thread_enrich": rec("run_thread_enrich"),
                    "run_topic_briefings": rec("run_topic_briefings"),
                },
                scheduler_enabled=False,
            )
            mgr_pre.notify_vault_changed("import")
            deep_result: list[dict[str, Any]] = []

            t_deep = threading.Thread(target=lambda: deep_result.append(mgr_pre.run_tier("deep", bypass_gates=True)))
            t_deep.start()
            self.assertTrue(entered.wait(timeout=3.0))

            inter_got_lock = threading.Event()

            def inter_req() -> None:
                with lock.acquire("interactive", timeout=3.0):
                    inter_got_lock.set()
                    release_inter.wait(timeout=2.0)

            t_int = threading.Thread(target=inter_req)
            t_int.start()
            self.assertTrue(inter_got_lock.wait(timeout=3.0))
            release_inter.set()
            t_int.join(timeout=3.0)
            t_deep.join(timeout=3.0)
            self.assertEqual(len(deep_result), 1)
            self.assertTrue(deep_result[0]["yielded"])
            self.assertFalse(deep_result[0]["ok"])
            self.assertTrue(mgr_pre.status()["burst_pending"])

    def test_debounced_scheduler_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            settings = AppSettings(None)
            settings.update(enrich_auto_deep="off")
            ran = threading.Event()

            def fake_fast(*args, **kwargs):
                ran.set()
                return {"ok": True}

            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=MlxResourceLock(Path(tmp) / "mlx.lock"),
                probe=self._healthy_probe(),
                fast_debounce_s=0.05,
                poll_interval_s=0.1,
                enrich_fns={
                    "run_enrich": fake_fast,
                    "run_profile_chats": lambda *a, **k: {"ok": True},
                    "run_assign_topics": lambda *a, **k: {"ok": True},
                    "run_topic_clustering": lambda *a, **k: {"ok": True},
                    "run_thread_enrich": lambda *a, **k: {"ok": True},
                    "run_topic_briefings": lambda *a, **k: {"ok": True},
                },
                scheduler_enabled=True,
            )
            try:
                mgr.notify_vault_changed("manual")
                self.assertTrue(ran.wait(timeout=3.0))
            finally:
                mgr.stop()
            self.assertIsNone(mgr._scheduler_thread)

    def test_scheduler_backs_off_when_app_busy_without_spinning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            settings = AppSettings(None)
            settings.update(enrich_auto_deep="idle_ac")
            busy_calls = {"n": 0}

            def always_busy() -> bool:
                busy_calls["n"] += 1
                return True

            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=MlxResourceLock(Path(tmp) / "mlx.lock"),
                probe=self._healthy_probe(),
                is_app_busy_fn=always_busy,
                fast_debounce_s=0.03,
                poll_interval_s=0.5,
                scheduler_enabled=True,
            )
            try:
                mgr.notify_vault_changed("manual")
                time.sleep(0.18)
                with mock.patch.object(mgr, "evaluate_deep_gates") as mock_eval:
                    time.sleep(0.05)
                    mock_eval.assert_not_called()
            finally:
                mgr.stop()
            self.assertLessEqual(busy_calls["n"], 5)

    def test_evaluate_deep_gates_skips_pending_counts_when_cheap_gates_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            vdir.mkdir()
            settings = AppSettings(None)
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            app_busy = {"val": False}
            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=lock,
                probe=self._healthy_probe(ac=False, idle=600.0, mem=1, therm="nominal"),
                is_app_busy_fn=lambda: app_busy["val"],
                scheduler_enabled=False,
            )
            with mock.patch.object(mgr, "pending_counts", side_effect=AssertionError("must not scan")):
                # On battery
                g_batt = mgr.evaluate_deep_gates(bypass_gates=False)
                self.assertFalse(g_batt["allowed"])
                self.assertEqual(g_batt["blocking"], ["ac_power"])
                self.assertEqual(g_batt["pending_check"], "skipped_cheap_gate")
                self.assertIsNone(g_batt["gates"]["pending_work"])
                self.assertIsNone(g_batt["gates"]["coalesce_or_burst"])

                # User active (low HID idle)
                g_idle = mgr.evaluate_deep_gates(
                    bypass_gates=False,
                    snapshot=HealthSnapshot(True, 5.0, 1, "nominal"),
                )
                self.assertFalse(g_idle["allowed"])
                self.assertEqual(g_idle["blocking"], ["user_idle_and_health"])
                self.assertEqual(g_idle["pending_check"], "skipped_cheap_gate")

                # App busy (both normal and bypass_gates=True)
                app_busy["val"] = True
                for bypass in (False, True):
                    g_busy = mgr.evaluate_deep_gates(bypass_gates=bypass)
                    self.assertFalse(g_busy["allowed"])
                    self.assertEqual(g_busy["blocking"], ["app_idle"])
                    self.assertEqual(g_busy["pending_check"], "skipped_cheap_gate")

    def test_count_pending_enrichment_sql_only_and_cache_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            odir = root / "overlay"
            base_ts = 1_760_000_000.0
            info = _make_synthetic_vault(vdir, msg_count=12, base_ts=base_ts, with_media=True)
            cj = info["chat_jid"]
            wkey = window_key_for_ts(info["latest_ts"], window="month")

            # Add an overlay DB with 1 overlapping message + 1 brand-new message in a gated noise chat.
            init_vault_db(odir)
            noise_cj = "2000002@s.whatsapp.net"
            oconn = connect_vault(odir)
            try:
                oconn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, last_post_ts) VALUES (?, 'Noise', 'dm', 1, ?)",
                    (noise_cj, base_ts + 50),
                )
                oconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, sender_jid, is_from_me, msg_type, text) VALUES (?, 'STZ-0001', ?, ?, 0, 0, 'dup')",
                    (cj, base_ts + 1, cj),
                )
                oconn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, sender_jid, is_from_me, msg_type, text) VALUES (?, 'NOISE-1', ?, ?, 0, 0, 'promo')",
                    (noise_cj, base_ts + 50, noise_cj),
                )
                oconn.commit()
            finally:
                oconn.close()

            # Seed enrich.sqlite: mark noise_cj as 'noise' for Deep and add Deep thread/profile rows for cj.
            init_enrich_db(vdir)
            econn = connect_enrich(vdir)
            try:
                upsert_chat_profile(
                    econn,
                    {
                        "chat_jid": noise_cj,
                        "engine": DEFAULT_LLM_ENGINE,
                        "category": "broadcast_info",
                        "relevance": "noise",
                        "summary": "Noise chat",
                        "entities": [],
                        "data_json": {"structural_stats": {"total_messages": 1}, "annot_updated_at": ""},
                        "source_max_ts": base_ts + 50,
                        "source_sig": chat_profile_source_sig(1, base_ts + 50, 0, ""),
                    },
                )
                for task in THREAD_TASKS:
                    upsert_thread_enrichment(
                        econn,
                        {
                            "chat_jid": cj,
                            "window_key": wkey,
                            "task": task,
                            "engine": DEFAULT_LLM_ENGINE,
                            "text": "ok",
                            "source_max_ts": info["latest_ts"],
                            "source_sig": thread_window_source_sig(11, info["latest_ts"], 0, ""),
                        },
                    )
                econn.commit()
            finally:
                econn.close()

            with mock.patch("wa_vault.enrich.pending_thread_windows", side_effect=AssertionError("must not pack threads")), mock.patch(
                "wa_vault.enrich.pending_profile_chats", side_effect=AssertionError("must not pack profiles")
            ), mock.patch(
                "wa_vault.enrich.pending_assign_topics", side_effect=AssertionError("must not call pending_assign_topics")
            ), mock.patch(
                "wa_vault.enrich.pending_topic_briefings", side_effect=AssertionError("must not call pending_topic_briefings")
            ), mock.patch(
                "wa_vault.enrich.pending_blobs", side_effect=AssertionError("must not call pending_blobs")
            ):
                counts = count_pending_enrichment(
                    vdir,
                    overlay_dir=odir,
                    fast_vlm_enabled=True,
                    fast_vlm_min_ts=info["latest_ts"] - 86400.0,
                    fast_vlm_max_blobs=10,
                    vlm_backfill_enabled=True,
                )

            # 2 image blobs total; only new_sha is within recent 1-day VLM window.
            self.assertEqual(counts["fast"]["vision"], 2)
            self.assertEqual(counts["fast"]["vlm"], 1)
            self.assertEqual(counts["deep"]["vlm_recent"], 1)
            self.assertEqual(counts["deep"]["vlm_backfill"], 2)
            # Fast profiles: both cj and noise_cj lack THREAD_ENGINE_ID profile. Deep: only cj lacks DEFAULT_LLM_ENGINE.
            self.assertEqual(counts["fast"]["profiles"], 2)
            self.assertEqual(counts["deep"]["profiles"], 1)
            self.assertEqual(counts["stale_deep_messages"], 12)
            # Zero Deep clusters -> assign_topics must be 0.
            self.assertEqual(counts["fast"]["assign_topics"], 0)
            self.assertEqual(counts["deep"]["assign_topics"], 0)
            self.assertEqual(counts["deep"]["cluster_pending"], 0)
            # cj has 2 windows (old_sha -10d and main base_ts) for fast (6), noise_cj gated out;
            # deep has cj/wkey already done, leaving only old_sha window (3).
            old_wkey = window_key_for_ts(base_ts - 10 * 86400.0, window="month")
            expected_cj_windows = 1 if old_wkey == wkey else 2
            self.assertEqual(counts["fast"]["threads"], expected_cj_windows * len(THREAD_TASKS))
            expected_deep_threads = 0 if old_wkey == wkey else len(THREAD_TASKS)
            self.assertEqual(counts["deep"]["threads"], expected_deep_threads)

            # Verify TTL cache and invalidation via notify_vault_changed() and run_tier().
            now = info["latest_ts"] + 10.0
            calls = {"n": 0}

            def counting_fn(*args, **kwargs):
                calls["n"] += 1
                return count_pending_enrichment(*args, **kwargs)

            mgr = EnrichmentManager(
                vdir,
                overlay_dir=odir,
                settings=AppSettings(None),
                mlx_lock=MlxResourceLock(root / "mlx.lock"),
                probe=self._healthy_probe(),
                counts_ttl_s=10.0,
                clock=lambda: now,
                enrich_fns={
                    "count_pending_enrichment": counting_fn,
                    "run_enrich": lambda *a, **k: {"ok": True},
                    "run_profile_chats": lambda *a, **k: {"ok": True},
                    "run_assign_topics": lambda *a, **k: {"ok": True},
                    "run_topic_clustering": lambda *a, **k: {"ok": True},
                    "run_thread_enrich": lambda *a, **k: {"ok": True},
                    "run_topic_briefings": lambda *a, **k: {"ok": True},
                },
                scheduler_enabled=False,
            )
            mgr.pending_counts()
            mgr.pending_counts()
            self.assertEqual(calls["n"], 1)
            now += 5.0
            mgr.pending_counts()
            self.assertEqual(calls["n"], 1)
            mgr.notify_vault_changed("manual")
            mgr.pending_counts()
            self.assertEqual(calls["n"], 2)
            mgr.run_tier("fast")
            mgr.pending_counts()
            self.assertEqual(calls["n"], 3)
            now += 11.0
            mgr.pending_counts()
            self.assertEqual(calls["n"], 4)

    def test_active_days_scope_and_invalidate_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            # Recent chat around base_ts = 1_760_000_000.0
            base_ts = 1_760_000_000.0
            info = _make_synthetic_vault(vdir, msg_count=4, base_ts=base_ts, with_media=True)
            recent_cj = info["chat_jid"]
            latest_ts = float(info["latest_ts"])

            # Add an ancient chat (> 100 days older), an ancient unassigned profile, and ancient audio/image blobs.
            old_ts = latest_ts - (120.0 * 86400.0)
            old_cj = "3000003@s.whatsapp.net"
            old_img_sha = "d" * 64
            old_aud_sha = "e" * 64
            (vdir / "media" / "dd").mkdir(parents=True, exist_ok=True)
            (vdir / "media" / "ee").mkdir(parents=True, exist_ok=True)
            (vdir / "media" / "dd" / f"{old_img_sha}.jpg").write_bytes(b"oldimg")
            (vdir / "media" / "ee" / f"{old_aud_sha}.ogg").write_bytes(b"oldaud")

            conn = connect_vault(vdir)
            try:
                conn.execute(
                    "INSERT INTO chats (chat_jid, display_name, chat_type, message_count, last_post_ts) VALUES (?, 'Ancient', 'dm', 1, ?)",
                    (old_cj, old_ts),
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, mime, ext, size, rel_disk_path) VALUES (?, 'image/jpeg', 'jpg', 6, ?)",
                    (old_img_sha, f"dd/{old_img_sha}.jpg"),
                )
                conn.execute(
                    "INSERT INTO media_blobs (sha256, mime, ext, size, rel_disk_path) VALUES (?, 'audio/ogg', 'ogg', 6, ?)",
                    (old_aud_sha, f"ee/{old_aud_sha}.ogg"),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, sender_jid, is_from_me, msg_type, text, media_sha256, media_mime) VALUES (?, 'OLD-IMG', ?, ?, 0, 1, 'old photo', ?, 'image/jpeg')",
                    (old_cj, old_ts - 10, old_cj, old_img_sha),
                )
                conn.execute(
                    "INSERT INTO messages (chat_jid, stanza_id, sent_ts, sender_jid, is_from_me, msg_type, text, media_sha256, media_mime) VALUES (?, 'OLD-AUD', ?, ?, 0, 2, 'old audio', ?, 'audio/ogg')",
                    (old_cj, old_ts, old_cj, old_aud_sha),
                )
                conn.commit()
            finally:
                conn.close()

            init_enrich_db(vdir)
            econn = connect_enrich(vdir)
            try:
                # Seed a topic cluster + ancient profile for old_cj (outside 60d) and recent profile for recent_cj.
                econn.execute(
                    "INSERT INTO topic_clusters (topic_id, engine, name, kind, summary, entities_json, created_at) VALUES ('t1', ?, 'Work', 'work', 'Work', '[]', '2026-01-01T00:00:00Z')",
                    (DEFAULT_LLM_ENGINE,),
                )
                self.assertTrue(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": old_cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "Ancient chat",
                            "entities": [],
                            "data_json": {"structural_stats": {"total_messages": 2}, "annot_updated_at": ""},
                            "source_max_ts": old_ts,
                            "source_sig": chat_profile_source_sig(2, old_ts, 0, ""),
                        },
                    )
                )
                self.assertTrue(
                    upsert_chat_profile(
                        econn,
                        {
                            "chat_jid": recent_cj,
                            "engine": DEFAULT_LLM_ENGINE,
                            "category": "work_project",
                            "relevance": "high",
                            "summary": "Recent chat",
                            "entities": [],
                            "data_json": {"structural_stats": {"total_messages": 4}, "annot_updated_at": ""},
                            "source_max_ts": latest_ts,
                            "source_sig": chat_profile_source_sig(4, latest_ts, 0, ""),
                        },
                    )
                )
                econn.commit()
            finally:
                econn.close()

            c_60 = count_pending_enrichment(vdir, active_days=60)
            self.assertEqual(c_60["active_days"], 60)
            # old_img_sha (120d old) and old_aud_sha (120d old) excluded from 60d window.
            self.assertEqual(c_60["fast"]["vision"], 2)
            self.assertEqual(c_60["fast"]["dictation"], 0)
            self.assertEqual(c_60["deep"]["whisper"], 0)
            # Only recent_cj needs fast profile; deep profile for recent_cj is done; old_cj excluded.
            self.assertEqual(c_60["fast"]["profiles"], 1)
            self.assertEqual(c_60["deep"]["profiles"], 0)
            # Only recent_cj counts toward pending assign_topics (old_cj outside 60d excluded).
            self.assertEqual(c_60["fast"]["assign_topics"], 1)
            self.assertEqual(c_60["deep"]["assign_topics"], 1)
            # Only recent_cj windows count toward threads (old_cj month window excluded).
            recent_wkeys = {
                window_key_for_ts(base_ts - 10 * 86400.0, window="month"),
                window_key_for_ts(latest_ts, window="month"),
            }
            self.assertEqual(c_60["fast"]["threads"], len(recent_wkeys) * len(THREAD_TASKS))
            self.assertEqual(c_60["deep"]["threads"], len(recent_wkeys) * len(THREAD_TASKS))

            c_all = count_pending_enrichment(vdir, active_days=0)
            self.assertEqual(c_all["active_days"], 0)
            self.assertEqual(c_all["fast"]["vision"], 3)
            self.assertEqual(c_all["fast"]["dictation"], 1)
            self.assertEqual(c_all["deep"]["whisper"], 1)
            self.assertEqual(c_all["fast"]["profiles"], 2)
            self.assertEqual(c_all["fast"]["assign_topics"], 2)
            self.assertEqual(c_all["deep"]["assign_topics"], 2)
            self.assertGreater(c_all["deep"]["threads"], c_60["deep"]["threads"])

            # Verify run_tier passes active_days and cutoff min_ts, and invalidate_counts() clears cache without waking.
            recorded: list[tuple[str, dict[str, Any]]] = []

            def rec(name: str):
                def fn(*args, **kwargs):
                    recorded.append((name, dict(kwargs)))
                    return {"ok": True}

                return fn

            settings = AppSettings(None)
            settings.update(enrich_active_days=60, enrich_vlm_backfill_enabled=True)
            mgr = EnrichmentManager(
                vdir,
                settings=settings,
                mlx_lock=MlxResourceLock(root / "mlx.lock"),
                probe=self._healthy_probe(),
                counts_ttl_s=60.0,
                enrich_fns={
                    "count_pending_enrichment": count_pending_enrichment,
                    "run_enrich": rec("run_enrich"),
                    "run_profile_chats": rec("run_profile_chats"),
                    "run_assign_topics": rec("run_assign_topics"),
                    "run_topic_clustering": rec("run_topic_clustering"),
                    "run_thread_enrich": rec("run_thread_enrich"),
                    "run_topic_briefings": rec("run_topic_briefings"),
                },
                scheduler_enabled=False,
            )
            st1 = mgr.status()
            self.assertEqual(st1["active_days"], 60)
            self.assertTrue(st1["auto_fast"])
            self.assertEqual(st1["auto_deep"], "idle_ac")
            self.assertEqual(st1["pending"]["fast"]["vision"], 2)

            settings.update(enrich_active_days=0)
            mgr.invalidate_counts()
            self.assertIsNone(mgr.status()["last_wake_ts"])
            st2 = mgr.status()
            self.assertEqual(st2["active_days"], 0)
            self.assertEqual(st2["pending"]["fast"]["vision"], 3)

            settings.update(enrich_active_days=60)
            mgr.invalidate_counts()
            mgr.run_tier("fast")
            mgr.run_tier("deep", bypass_gates=True)
            expected_cutoff = latest_ts - 60.0 * 86400.0
            fast_stage0 = [kw for n, kw in recorded if n == "run_enrich" and kw.get("engines") == ["apple-vision-26", "apple-dictation:zh_HK"]]
            self.assertAlmostEqual(fast_stage0[0]["min_ts"], expected_cutoff, places=3)
            whisper_calls = [kw for n, kw in recorded if n == "run_enrich" and kw.get("engines") == ["whisper-v3-turbo:auto"]]
            self.assertEqual(len(whisper_calls), 2)
            for wc in whisper_calls:
                self.assertAlmostEqual(wc["min_ts"], expected_cutoff, places=3)
            for n in ("run_profile_chats", "run_thread_enrich"):
                calls_n = [kw for name, kw in recorded if name == n]
                self.assertEqual(len(calls_n), 2)
                for c in calls_n:
                    self.assertEqual(c["active_days"], 60)


class TestHooksHttpAndCli(unittest.TestCase):
    def test_http_enrich_routes_annotations_wake_and_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            _make_synthetic_vault(vdir, msg_count=5)
            settings = AppSettings(root / "settings.json")
            srv = create_server(
                vdir,
                host="127.0.0.1",
                port=0,
                registry_path=root / "locations.json",
                settings=settings,
                start_auto_enrich=False,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # Settings round-trip via HTTP (including enrich_active_days cache invalidation)
                st, status0 = _http_json(f"{base}/api/enrich/status")
                self.assertEqual(st, 200)
                self.assertEqual(status0["active_days"], 60)

                st, pub = _http_json(
                    f"{base}/api/settings",
                    method="POST",
                    body={"enrich_auto_deep": "manual", "enrich_idle_seconds": 600, "enrich_active_days": 0},
                )
                self.assertEqual(st, 200)
                self.assertEqual(pub["enrich_auto_deep"], "manual")
                self.assertEqual(pub["enrich_idle_seconds"], 600)
                self.assertEqual(pub["enrich_active_days"], 0)

                # Status endpoint reflects invalidated counts & updated scope even with start_auto_enrich=False
                st, status = _http_json(f"{base}/api/enrich/status")
                self.assertEqual(st, 200)
                self.assertIn("pending", status)
                self.assertIn("deep_gates", status)
                self.assertEqual(status["active_days"], 0)
                self.assertEqual(status["pending"]["active_days"], 0)
                self.assertEqual(status["auto_deep"], "manual")
                self.assertFalse(status["running"])

                # Invalid tier & non-bool rejected
                st, _ = _http_json(f"{base}/api/enrich/run", method="POST", body={"tier": "invalid"})
                self.assertEqual(st, 400)
                st, _ = _http_json(
                    f"{base}/api/enrich/run",
                    method="POST",
                    body={"tier": "fast", "bypass_gates": "yes"},
                )
                self.assertEqual(st, 400)

                # Run 202 + concurrent 409 + cancel 200
                mgr = srv.vault_app.get_enrich_manager(vdir)  # type: ignore[attr-defined]
                assert mgr is not None
                started_evt = threading.Event()
                release_evt = threading.Event()

                def slow_run(*args, **kwargs):
                    started_evt.set()
                    release_evt.wait(timeout=3.0)
                    return {"ok": True}

                with mock.patch.object(mgr, "_run_fast_impl", side_effect=slow_run):
                    st, res = _http_json(f"{base}/api/enrich/run", method="POST", body={"tier": "fast"})
                    self.assertEqual(st, 202)
                    self.assertTrue(res["started"])
                    self.assertTrue(started_evt.wait(timeout=2.0))

                    st2, res2 = _http_json(f"{base}/api/enrich/run", method="POST", body={"tier": "deep"})
                    self.assertEqual(st2, 409)
                    self.assertFalse(res2["started"])

                    st3, res3 = _http_json(f"{base}/api/enrich/cancel", method="POST", body={})
                    self.assertEqual(st3, 200)
                    self.assertTrue(res3["ok"])
                    release_evt.set()
                    mgr.stop()

                # Annotation POST / PUT / DELETE wake hook
                st_c, created = _http_json(
                    f"{base}/api/annotations",
                    method="POST",
                    body={
                        "target_type": "chat",
                        "target_key": "1000001@s.whatsapp.net",
                        "note_text": "Synth note",
                    },
                )
                self.assertEqual(st_c, 201)
                self.assertEqual(mgr.status()["last_wake_reason"], "annotation")

                aid = created["id"]
                mgr._last_wake_reason = None
                st_u, _ = _http_json(
                    f"{base}/api/annotations/{aid}",
                    method="PUT",
                    body={"note_text": "Updated synth note"},
                )
                self.assertEqual(st_u, 200)
                self.assertEqual(mgr.status()["last_wake_reason"], "annotation")

                mgr._last_wake_reason = None
                st_d, _ = _http_json(f"{base}/api/annotations/{aid}", method="DELETE")
                self.assertEqual(st_d, 200)
                self.assertEqual(mgr.status()["last_wake_reason"], "annotation")
            finally:
                srv.vault_app.cancel_all()  # type: ignore[attr-defined]
                srv.shutdown()
                srv.server_close()

    def test_desktop_sync_and_import_wake_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            _make_synthetic_vault(vdir, msg_count=2)
            wakes: list[str] = []

            ds = DesktopSyncManager(
                vdir,
                container_dir=root / "desktop",
                overlay_dir=root / "overlay",
                on_vault_changed=wakes.append,
            )
            with mock.patch("wa_vault.desktop_sync.desktop_fingerprint", return_value=(1, 100, 0, 0)), mock.patch(
                "wa_vault.desktop_sync.ingest_from_desktop",
                return_value={"synced_at": "2026-01-01T00:00:00Z"},
            ):
                res1 = ds.sync_now(force=True)
                self.assertTrue(res1["ok"])
                self.assertEqual(wakes, ["desktop_sync"])
                # Forced re-sync on unchanged fingerprint does NOT wake again.
                res2 = ds.sync_now(force=True)
                self.assertTrue(res2["ok"])
                self.assertEqual(wakes, ["desktop_sync"])

            with mock.patch("wa_vault.desktop_sync.desktop_fingerprint", return_value=(2, 200, 0, 0)), mock.patch(
                "wa_vault.desktop_sync.ingest_from_desktop",
                return_value={"synced_at": "2026-01-01T00:05:00Z"},
            ):
                ds.sync_now(force=False)
                self.assertEqual(wakes, ["desktop_sync", "desktop_sync"])

            # ImportManager wakes on non-fatal completion only
            imp_wakes: list[str] = []
            imp = ImportManager(vdir, on_vault_changed=imp_wakes.append)

            class _FakeTransport:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            with mock.patch("wa_vault.ingest.open_transport", return_value=_FakeTransport()), mock.patch.object(
                imp, "_enrich_from_backup"
            ), mock.patch("wa_vault.ingest.trim_caught_up_overlay"):
                imp._run("src", "local:///tmp", False, None, [], [])
            self.assertEqual(imp_wakes, ["import"])

            imp._cancel_event.set()
            with mock.patch("wa_vault.ingest.open_transport", return_value=_FakeTransport()), mock.patch.object(
                imp, "_enrich_from_backup"
            ), mock.patch("wa_vault.ingest.trim_caught_up_overlay"):
                imp._run("src", "local:///tmp", False, None, [], [])
            self.assertEqual(imp_wakes, ["import"])

            imp._cancel_event.clear()
            with mock.patch("wa_vault.ingest.open_transport", side_effect=OSError("boom")):
                imp._run("src", "local:///tmp", False, None, [], [])
            self.assertEqual(imp_wakes, ["import"])

    def test_contextual_ai_acquires_interactive_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp) / "vault"
            info = _make_synthetic_vault(vdir, msg_count=2)
            lock = MlxResourceLock(Path(tmp) / "mlx.lock")
            settings = AppSettings(None)
            settings.update(ai_provider="mlx-local")
            seen_interactive = {"val": False}

            def fake_adapter(cmd, reqs, **kwargs):
                seen_interactive["val"] = lock.interactive_waiting and lock.is_busy()
                return [{"text": '{"answer": "ok", "citations": []}'}], []

            with mock.patch("wa_vault.contextual_ai.find_mlx_llm_runtime", return_value=("/usr/bin/python3", "/tmp/model")), mock.patch(
                "wa_vault.contextual_ai.run_jsonl_adapter", side_effect=fake_adapter
            ):
                out = run_contextual_action(
                    vdir,
                    None,
                    settings,
                    action="ask",
                    target_type="chat",
                    target_key=info["chat_jid"],
                    mlx_lock=lock,
                )
            self.assertTrue(out["ok"])
            self.assertTrue(seen_interactive["val"])
            self.assertFalse(lock.is_busy())
            self.assertFalse(lock.interactive_waiting)

    def test_cli_tier_parser_and_dispatch(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["enrich", "--vault", "/tmp/v", "--tier", "deep", "--refresh"])
        self.assertEqual(args.tier, "deep")
        self.assertTrue(args.refresh)
        fake_mgr = mock.Mock()
        fake_mgr.run_tier.return_value = {"ok": True, "tier": "deep"}
        with mock.patch("wa_vault.cli.EnrichmentManager", return_value=fake_mgr), mock.patch("builtins.print") as p:
            cli.cmd_enrich(args)
        fake_mgr.run_tier.assert_called_once_with(
            "deep",
            bypass_gates=True,
            refresh=True,
            source="cli",
        )
        p.assert_called_once()

    def test_auto_enrich_registry_startup_and_settings_wake(self) -> None:
        from wa_vault.locations import LocationRegistry

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            _make_synthetic_vault(vdir, msg_count=2)
            reg_path = root / "locations.json"
            LocationRegistry(
                registry_path=reg_path,
                initial_locations=[vdir],
                active_location=vdir,
            )
            settings = AppSettings(root / "settings.json")
            settings.update(enrich_auto_fast=False, enrich_auto_deep="off")

            srv = create_server(
                None,
                host="127.0.0.1",
                port=0,
                registry_path=reg_path,
                settings=settings,
                start_auto_enrich=True,
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                mgr = srv.vault_app.get_enrich_manager(vdir)  # type: ignore[attr-defined]
                assert mgr is not None
                self.assertEqual(mgr.status()["last_wake_reason"], "startup")

                with mock.patch.object(mgr, "notify_vault_changed") as mock_wake:
                    st, pub = _http_json(
                        f"{base}/api/settings",
                        method="POST",
                        body={"enrich_auto_fast": True},
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(pub["enrich_auto_fast"])
                    mock_wake.assert_called_once_with("settings")
            finally:
                srv.vault_app.cancel_all()  # type: ignore[attr-defined]
                srv.shutdown()
                srv.server_close()

    def test_face_enrich_enabled_runs_in_fast_and_faces_only_scheduler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vdir = root / "vault"
            _make_synthetic_vault(vdir, msg_count=2)
            settings = AppSettings(root / "settings.json")
            settings.update(
                enrich_auto_fast=False,
                enrich_auto_deep="off",
                face_enrich_enabled=False,
            )

            face_calls: list[str] = []
            noop_fns = {
                "count_pending_enrichment": lambda *a, **kw: {"fast_total": 0, "deep_total": 0},
                "run_enrich": lambda *a, **kw: {"ok": True, "processed": 0},
                "run_profile_chats": lambda *a, **kw: {"ok": True},
                "run_assign_topics": lambda *a, **kw: {"ok": True},
                "run_topic_clustering": lambda *a, **kw: {"ok": True},
                "run_thread_enrich": lambda *a, **kw: {"ok": True},
                "run_topic_briefings": lambda *a, **kw: {"ok": True},
            }

            def _fake_face_scan(should_stop):
                face_calls.append("called")
                return {"ok": True, "scanned": 1}

            # 1. Disabled: fast tier skips face scan completely.
            mgr_off = EnrichmentManager(
                vdir,
                settings=settings,
                enrich_fns=noop_fns,
                face_sync_fn=_fake_face_scan,
                fast_debounce_s=0.01,
                poll_interval_s=0.05,
                scheduler_enabled=False,
            )
            res_off = mgr_off.run_tier("fast", source="manual")
            self.assertNotIn("faces", res_off["stages"])
            self.assertEqual(face_calls, [])

            # 2. Enabled: fast tier invokes face scan step.
            settings.update(face_enrich_enabled=True)
            res_on = mgr_off.run_tier("fast", source="manual")
            self.assertEqual(res_on["stages"]["faces"], {"ok": True, "scanned": 1})
            self.assertEqual(len(face_calls), 1)

            # 3. Scheduler wakes for faces even when enrich_auto_fast=False.
            woke = threading.Event()

            def _fake_face_scan_wake(should_stop):
                face_calls.append("auto")
                woke.set()
                return {"ok": True, "scanned": 1}

            mgr_auto = EnrichmentManager(
                vdir,
                settings=settings,
                enrich_fns=noop_fns,
                face_sync_fn=_fake_face_scan_wake,
                fast_debounce_s=0.01,
                poll_interval_s=0.05,
                scheduler_enabled=True,
            )
            try:
                mgr_auto.notify_vault_changed("desktop_sync")
                self.assertTrue(woke.wait(timeout=3.0))
                self.assertIn("auto", face_calls)
            finally:
                mgr_auto.stop()


if __name__ == "__main__":
    unittest.main()
