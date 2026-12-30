# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Incremental Fast/Deep enrichment scheduler, Mode 1 system health probe, and tier runner."""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wa_vault.enrich import (
    AUDIO_MIMES,
    DEFAULT_LLM_ENGINE,
    IMAGE_MIMES,
    TASKS_BY_ENGINE,
    THREAD_ENGINE_ID,
    THREAD_TASKS,
    VIDEO_MIMES,
    connect_enrich,
    filter_vlm_candidates,
    has_chat_profiles_table,
    has_enrich_db,
    pending_assign_topics,
    pending_blobs,
    pending_profile_chats,
    pending_thread_windows,
    pending_topic_briefings,
    run_assign_topics,
    run_enrich,
    run_profile_chats,
    run_thread_enrich,
    run_topic_briefings,
    run_topic_clustering,
    should_full_recluster,
)
from wa_vault.layered import resolve_overlay_dir
from wa_vault.mlx_lock import MlxResourceLock, get_mlx_lock
from wa_vault.settings import AppSettings

FAST_DEBOUNCE_SECONDS = 5.0
DEEP_BURST_MSG_THRESHOLD = 25
DEFAULT_POLL_INTERVAL_S = 15.0

ENRICH_TIERS: tuple[str, ...] = ("fast", "deep", "all")

_HID_IDLE_RE = re.compile(r'"HIDIdleTime"\s*=\s*(\d+)')
_CPU_SPEED_LIMIT_RE = re.compile(r"CPU_Speed_Limit\s*=\s*(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class HealthSnapshot:
    """Point-in-time macOS power, idle, memory pressure, and thermal health reading."""

    on_ac_power: bool
    hid_idle_seconds: float
    memory_pressure_level: int
    thermal_state: str


def _default_cmd_runner(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Command {cmd[0]} exited with code {proc.returncode}")
    return proc.stdout


class SystemHealthProbe:
    """macOS built-in system health probe (pmset, ioreg, sysctl) with fail-closed defaults."""

    def __init__(self, cmd_runner: Callable[[list[str]], str] | None = None) -> None:
        self._cmd_runner = cmd_runner or _default_cmd_runner

    def _run(self, cmd: list[str]) -> str | None:
        try:
            out = self._cmd_runner(cmd)
        except Exception:
            return None
        return out if isinstance(out, str) else str(out)

    def probe(self) -> HealthSnapshot:
        return HealthSnapshot(
            on_ac_power=self._probe_ac_power(),
            hid_idle_seconds=self._probe_hid_idle_seconds(),
            memory_pressure_level=self._probe_memory_pressure(),
            thermal_state=self._probe_thermal_state(),
        )

    def _probe_ac_power(self) -> bool:
        out = self._run(["pmset", "-g", "ps"])
        if not out or not out.strip():
            return False
        low = out.lower()
        if "ac power" in low:
            return True
        if "battery power" in low:
            return False
        # Desktop Macs without a battery report no 'Battery Power' source.
        return True

    def _probe_hid_idle_seconds(self) -> float:
        out = self._run(["ioreg", "-c", "IOHIDSystem", "-d", "4"])
        if not out:
            return 0.0
        match = _HID_IDLE_RE.search(out)
        if not match:
            return 0.0
        try:
            return max(0.0, int(match.group(1)) / 1_000_000_000.0)
        except ValueError:
            return 0.0

    def _probe_memory_pressure(self) -> int:
        out = self._run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"])
        if not out:
            return 2
        try:
            return int(out.strip().splitlines()[-1].strip())
        except (ValueError, IndexError):
            return 2

    def _probe_thermal_state(self) -> str:
        out = self._run(["pmset", "-g", "therm"])
        if not out or not out.strip():
            return "unknown"
        low = out.lower()
        if "critical" in low:
            return "critical"
        speed_match = _CPU_SPEED_LIMIT_RE.search(out)
        if speed_match:
            try:
                limit = int(speed_match.group(1))
            except ValueError:
                limit = 100
            if limit < 80:
                return "serious"
            if "serious" in low:
                return "serious"
            return "nominal"
        if "serious" in low:
            return "serious"
        if "no thermal warning" in low or "no performance warning" in low:
            return "nominal"
        return "unknown"


def _default_enrich_fns() -> dict[str, Callable[..., Any]]:
    return {
        "run_enrich": run_enrich,
        "run_profile_chats": run_profile_chats,
        "run_assign_topics": run_assign_topics,
        "run_topic_clustering": run_topic_clustering,
        "run_thread_enrich": run_thread_enrich,
        "run_topic_briefings": run_topic_briefings,
    }


def _stale_message_count_for_profiles(profile_reqs: list[dict[str, Any]]) -> int:
    total = 0
    for req in profile_reqs:
        delta = req.get("_delta_msgs")
        if isinstance(delta, int) and not isinstance(delta, bool):
            total += max(0, delta)
        else:
            stats = req.get("structural_stats")
            raw_total = stats.get("total_messages") if isinstance(stats, dict) else 0
            if isinstance(raw_total, int) and not isinstance(raw_total, bool):
                total += max(0, raw_total)
    return total


class EnrichmentManager:
    """Per-vault Fast/Deep enrichment coordinator derived purely from SQLite watermarks."""

    def __init__(
        self,
        vault_dir: Path,
        *,
        settings: AppSettings,
        overlay_dir: Path | None = None,
        mlx_lock: MlxResourceLock | None = None,
        probe: SystemHealthProbe | None = None,
        is_app_busy_fn: Callable[[], bool] | None = None,
        fast_debounce_s: float = FAST_DEBOUNCE_SECONDS,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        clock: Callable[[], float] | None = None,
        enrich_fns: dict[str, Callable[..., Any]] | None = None,
        scheduler_enabled: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.overlay_dir = resolve_overlay_dir(self.vault_dir, overlay_dir)
        self.settings = settings
        self.mlx_lock = mlx_lock if mlx_lock is not None else get_mlx_lock()
        self.probe = probe if probe is not None else SystemHealthProbe()
        self._is_app_busy_fn = is_app_busy_fn
        self.fast_debounce_s = max(0.0, float(fast_debounce_s))
        self.poll_interval_s = max(0.05, float(poll_interval_s))
        self.clock = clock or time.time
        fns = _default_enrich_fns()
        if enrich_fns:
            fns.update(enrich_fns)
        self._enrich_fns = fns
        self._scheduler_enabled = bool(scheduler_enabled)

        self._state_lock = threading.Lock()
        self._wake_event = threading.Event()
        self._cancel_event = threading.Event()
        self._stop_event = threading.Event()
        self._scheduler_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None

        self._running = False
        self._active_tier: str | None = None
        self._last_wake_ts: float | None = None
        self._last_wake_reason: str | None = None
        self._fast_pending_wake = False
        self._fast_due_ts: float | None = None
        self._burst_pending = False
        self._last_fast_result: dict[str, Any] | None = None
        self._last_deep_result: dict[str, Any] | None = None
        self._last_run: dict[str, Any] | None = None

    def _is_running(self) -> bool:
        with self._state_lock:
            return self._running

    def _app_busy(self) -> bool:
        if self._is_app_busy_fn is None:
            return False
        return bool(self._is_app_busy_fn())

    def _vlm_recent_min_ts(self) -> float:
        return self.clock() - (float(self.settings.enrich_fast_vlm_lookback_days) * 86400.0)

    def notify_vault_changed(self, reason: str = "manual") -> None:
        """Pure Event wake signal; SQLite watermarks remain the sole source of pending work."""
        now = self.clock()
        start_scheduler = False
        with self._state_lock:
            self._last_wake_ts = now
            self._last_wake_reason = str(reason or "manual")
            if reason == "import":
                self._burst_pending = True
            self._fast_pending_wake = True
            self._fast_due_ts = now + self.fast_debounce_s
            auto_enabled = bool(
                self.settings.enrich_auto_fast or self.settings.enrich_auto_deep == "idle_ac"
            )
            if (
                self._scheduler_enabled
                and auto_enabled
                and not self._stop_event.is_set()
                and (self._scheduler_thread is None or not self._scheduler_thread.is_alive())
            ):
                t = threading.Thread(
                    target=self._scheduler_loop,
                    name="wa-vault-enrich-scheduler",
                    daemon=True,
                )
                self._scheduler_thread = t
                start_scheduler = True
        self._wake_event.set()
        if start_scheduler:
            t.start()

    def pending_counts(self) -> dict[str, Any]:
        """Derive pending Fast and Deep work counts straight from SQLite watermark queries."""
        odir = self.overlay_dir
        fast_vision = len(
            pending_blobs(
                self.vault_dir,
                tasks=TASKS_BY_ENGINE["apple-vision-26"],
                engine="apple-vision-26",
                mime_prefixes=IMAGE_MIMES,
                overlay_dir=odir,
            )
        )
        fast_dictation = len(
            pending_blobs(
                self.vault_dir,
                tasks=TASKS_BY_ENGINE["apple-dictation:zh_HK"],
                engine="apple-dictation:zh_HK",
                mime_prefixes=AUDIO_MIMES,
                overlay_dir=odir,
            )
        )
        whisper_pending = len(
            pending_blobs(
                self.vault_dir,
                tasks=TASKS_BY_ENGINE["whisper-v3-turbo:auto"],
                engine="whisper-v3-turbo:auto",
                mime_prefixes=AUDIO_MIMES,
                overlay_dir=odir,
            )
        )
        vlm_recent_pending = 0
        if self.settings.enrich_fast_vlm_enabled:
            raw_recent_vlm = pending_blobs(
                self.vault_dir,
                tasks=TASKS_BY_ENGINE["qwen2.5-vl-3b-1024"],
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=IMAGE_MIMES + VIDEO_MIMES,
                min_ts=self._vlm_recent_min_ts(),
                overlay_dir=odir,
            )
            kept_recent, _ = filter_vlm_candidates(self.vault_dir, raw_recent_vlm)
            vlm_recent_pending = len(kept_recent)

        vlm_backfill_pending = 0
        if self.settings.enrich_vlm_backfill_enabled:
            raw_all_vlm = pending_blobs(
                self.vault_dir,
                tasks=TASKS_BY_ENGINE["qwen2.5-vl-3b-1024"],
                engine="qwen2.5-vl-3b-1024",
                mime_prefixes=IMAGE_MIMES + VIDEO_MIMES,
                min_ts=None,
                overlay_dir=odir,
            )
            kept_all, _ = filter_vlm_candidates(self.vault_dir, raw_all_vlm)
            vlm_backfill_pending = len(kept_all)

        fast_profiles = len(
            pending_profile_chats(self.vault_dir, overlay_dir=odir, engine=THREAD_ENGINE_ID)
        )
        fast_assign = len(
            pending_assign_topics(self.vault_dir, overlay_dir=odir, engine=THREAD_ENGINE_ID)
        )
        fast_threads = sum(
            len(
                pending_thread_windows(
                    self.vault_dir,
                    overlay_dir=odir,
                    task=task,
                    engine=THREAD_ENGINE_ID,
                )
            )
            for task in THREAD_TASKS
        )

        deep_profile_reqs = pending_profile_chats(
            self.vault_dir, overlay_dir=odir, engine=DEFAULT_LLM_ENGINE
        )
        deep_profiles = len(deep_profile_reqs)
        stale_deep_messages = _stale_message_count_for_profiles(deep_profile_reqs)
        deep_assign = len(
            pending_assign_topics(self.vault_dir, overlay_dir=odir, engine=DEFAULT_LLM_ENGINE)
        )
        deep_threads = sum(
            len(
                pending_thread_windows(
                    self.vault_dir,
                    overlay_dir=odir,
                    task=task,
                    engine=DEFAULT_LLM_ENGINE,
                )
            )
            for task in THREAD_TASKS
        )
        deep_briefings = len(
            pending_topic_briefings(self.vault_dir, overlay_dir=odir, engine=DEFAULT_LLM_ENGINE)
        )

        deep_cluster_pending = 0
        if has_enrich_db(self.vault_dir):
            econn = connect_enrich(self.vault_dir, readonly=True)
            try:
                has_non_noise = False
                if has_chat_profiles_table(econn):
                    row = econn.execute(
                        "SELECT 1 FROM chat_profiles WHERE engine = ? AND relevance != 'noise' LIMIT 1",
                        (DEFAULT_LLM_ENGINE,),
                    ).fetchone()
                    has_non_noise = row is not None
                if has_non_noise or deep_profiles > 0:
                    do_full, _ = should_full_recluster(econn, engine=DEFAULT_LLM_ENGINE)
                    if do_full and has_non_noise:
                        deep_cluster_pending = 1
            finally:
                econn.close()

        fast_total = (
            fast_vision
            + fast_dictation
            + whisper_pending
            + vlm_recent_pending
            + fast_profiles
            + fast_assign
            + fast_threads
        )
        deep_vlm_effective = (
            vlm_backfill_pending if self.settings.enrich_vlm_backfill_enabled else vlm_recent_pending
        )
        deep_total = (
            whisper_pending
            + deep_vlm_effective
            + deep_profiles
            + deep_assign
            + deep_cluster_pending
            + deep_threads
            + deep_briefings
        )
        return {
            "fast": {
                "vision": fast_vision,
                "dictation": fast_dictation,
                "whisper": whisper_pending,
                "vlm": vlm_recent_pending,
                "profiles": fast_profiles,
                "assign_topics": fast_assign,
                "threads": fast_threads,
                "total": fast_total,
            },
            "deep": {
                "whisper": whisper_pending,
                "vlm_recent": vlm_recent_pending,
                "vlm_backfill": vlm_backfill_pending,
                "profiles": deep_profiles,
                "assign_topics": deep_assign,
                "cluster_pending": deep_cluster_pending,
                "threads": deep_threads,
                "briefings": deep_briefings,
                "total": deep_total,
                "stale_deep_messages": stale_deep_messages,
            },
            "stale_deep_messages": stale_deep_messages,
        }

    def evaluate_deep_gates(
        self,
        *,
        bypass_gates: bool = False,
        refresh: bool = False,
        snapshot: HealthSnapshot | None = None,
        counts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate all 5 Mode 1 Deep Tier gates; short-circuits cheap gates before pending_counts()."""
        now = self.clock()
        with self._state_lock:
            last_wake_ts = self._last_wake_ts
            burst_pending = self._burst_pending
        since_wake = (now - last_wake_ts) if last_wake_ts is not None else float("inf")

        app_busy = self._app_busy()
        interactive_waiting = bool(self.mlx_lock.interactive_waiting)
        gate_app_idle = (not app_busy) and (not interactive_waiting)

        def _base_result(
            *,
            gates: dict[str, bool | None],
            blocking: list[str],
            snap: HealthSnapshot | None,
            stale_msgs: int | None,
            pending_check: str,
        ) -> dict[str, Any]:
            health = (
                {
                    "on_ac_power": snap.on_ac_power,
                    "hid_idle_seconds": snap.hid_idle_seconds,
                    "memory_pressure_level": snap.memory_pressure_level,
                    "thermal_state": snap.thermal_state,
                }
                if snap is not None
                else None
            )
            return {
                "allowed": not blocking,
                "bypass_gates": bool(bypass_gates),
                "blocking": blocking,
                "gates": gates,
                "pending_check": pending_check,
                "health": health,
                "coalesce_elapsed_s": round(since_wake, 1) if last_wake_ts is not None else None,
                "coalesce_required_s": int(self.settings.enrich_coalesce_seconds),
                "burst_pending": burst_pending,
                "stale_deep_messages": stale_msgs,
                "app_busy": app_busy,
                "interactive_waiting": interactive_waiting,
            }

        # When counts is omitted, evaluate cheap gates before calling expensive pending_counts().
        if counts is None:
            if not gate_app_idle:
                return _base_result(
                    gates={
                        "pending_work": None,
                        "coalesce_or_burst": None,
                        "ac_power": True if bypass_gates else None,
                        "user_idle_and_health": True if bypass_gates else None,
                        "app_idle": False,
                    },
                    blocking=["app_idle"],
                    snap=snapshot,
                    stale_msgs=None,
                    pending_check="skipped_cheap_gate",
                )
            if not bypass_gates:
                snap = snapshot if snapshot is not None else self.probe.probe()
                gate_ac = bool(snap.on_ac_power)
                idle_ok = snap.hid_idle_seconds >= float(self.settings.enrich_idle_seconds)
                mem_ok = snap.memory_pressure_level == 1
                therm_ok = snap.thermal_state not in ("serious", "critical")
                gate_idle_health = bool(idle_ok and mem_ok and therm_ok)
                cheap_blocking = [
                    name
                    for name, ok in (
                        ("ac_power", gate_ac),
                        ("user_idle_and_health", gate_idle_health),
                    )
                    if not ok
                ]
                if cheap_blocking:
                    return _base_result(
                        gates={
                            "pending_work": None,
                            "coalesce_or_burst": None,
                            "ac_power": gate_ac,
                            "user_idle_and_health": gate_idle_health,
                            "app_idle": True,
                        },
                        blocking=cheap_blocking,
                        snap=snap,
                        stale_msgs=None,
                        pending_check="skipped_cheap_gate",
                    )
            else:
                snap = snapshot
            cnt = self.pending_counts()
        else:
            snap = snapshot if snapshot is not None else self.probe.probe()
            cnt = counts

        stale_msgs = int(cnt.get("stale_deep_messages") or 0)
        coalesced = since_wake >= float(self.settings.enrich_coalesce_seconds)
        burst = burst_pending or stale_msgs >= DEEP_BURST_MSG_THRESHOLD

        gate_pending = bool(refresh or int((cnt.get("deep") or {}).get("total") or 0) > 0)
        gate_coalesce = True if bypass_gates else bool(coalesced or burst)
        if bypass_gates:
            gate_ac = True
            gate_idle_health = True
        else:
            assert snap is not None
            gate_ac = bool(snap.on_ac_power)
            idle_ok = snap.hid_idle_seconds >= float(self.settings.enrich_idle_seconds)
            mem_ok = snap.memory_pressure_level == 1
            therm_ok = snap.thermal_state not in ("serious", "critical")
            gate_idle_health = bool(idle_ok and mem_ok and therm_ok)

        gates: dict[str, bool | None] = {
            "pending_work": gate_pending,
            "coalesce_or_burst": gate_coalesce,
            "ac_power": gate_ac,
            "user_idle_and_health": gate_idle_health,
            "app_idle": gate_app_idle,
        }
        blocking = [name for name, ok in gates.items() if not ok]
        return _base_result(
            gates=gates,
            blocking=blocking,
            snap=snap,
            stale_msgs=stale_msgs,
            pending_check="evaluated",
        )

    def _run_fast_impl(self, *, refresh: bool, source: str) -> dict[str, Any]:
        t0 = time.monotonic()
        odir = self.overlay_dir
        stages: dict[str, Any] = {}
        mlx_deferred = False
        mlx_yielded = False
        vlm_skipped_reason: str | None = None
        cancelled = False

        def fast_stop() -> bool:
            nonlocal cancelled
            if self._cancel_event.is_set() or self._stop_event.is_set():
                cancelled = True
                return True
            return False

        def mlx_stop() -> bool:
            nonlocal mlx_yielded
            if fast_stop():
                return True
            if self.mlx_lock.should_yield():
                mlx_yielded = True
                return True
            return False

        # 1. Neural Engine / low-RAM Stage 0 adapters.
        if not fast_stop():
            stages["stage0"] = self._enrich_fns["run_enrich"](
                self.vault_dir,
                engines=["apple-vision-26", "apple-dictation:zh_HK"],
                overlay_dir=odir,
                newest_first=True,
                should_stop=fast_stop,
            )

        # 2. Opportunistic non-blocking MLX media work before Apple FM sees media text.
        if not fast_stop():
            lease = self.mlx_lock.try_acquire("background")
            if lease is None:
                mlx_deferred = True
            else:
                with lease:
                    if not mlx_stop():
                        stages["whisper"] = self._enrich_fns["run_enrich"](
                            self.vault_dir,
                            engines=["whisper-v3-turbo:auto"],
                            overlay_dir=odir,
                            newest_first=True,
                            should_stop=mlx_stop,
                        )
                    if not mlx_stop():
                        if not self.settings.enrich_fast_vlm_enabled:
                            vlm_skipped_reason = "disabled"
                        elif self.probe.probe().memory_pressure_level != 1:
                            vlm_skipped_reason = "memory_pressure"
                        else:
                            stages["vlm_recent"] = self._enrich_fns["run_enrich"](
                                self.vault_dir,
                                engines=["qwen2.5-vl-3b-1024"],
                                overlay_dir=odir,
                                newest_first=True,
                                min_ts=self._vlm_recent_min_ts(),
                                limit=int(self.settings.enrich_fast_vlm_max_blobs),
                                should_stop=mlx_stop,
                            )

        # 3. Provisional Apple FM text passes (never global cluster_topics, briefings, or VLM backfill).
        if not fast_stop():
            stages["profile_chat"] = self._enrich_fns["run_profile_chats"](
                self.vault_dir,
                overlay_dir=odir,
                engine=THREAD_ENGINE_ID,
                refresh=refresh,
                should_stop=fast_stop,
            )
        if not fast_stop():
            stages["assign_topics"] = self._enrich_fns["run_assign_topics"](
                self.vault_dir,
                overlay_dir=odir,
                engine=THREAD_ENGINE_ID,
                refresh=refresh,
                should_stop=fast_stop,
            )
        if not fast_stop():
            stages["thread_enrich"] = self._enrich_fns["run_thread_enrich"](
                self.vault_dir,
                overlay_dir=odir,
                engines=[THREAD_ENGINE_ID],
                tasks=list(THREAD_TASKS),
                refresh=refresh,
                should_stop=fast_stop,
            )

        res: dict[str, Any] = {
            "ok": not cancelled,
            "tier": "fast",
            "source": source,
            "cancelled": cancelled,
            "mlx_deferred": mlx_deferred,
            "yielded": mlx_yielded,
            "vlm_skipped_reason": vlm_skipped_reason,
            "stages": stages,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
        with self._state_lock:
            self._last_fast_result = res
            self._last_run = res
        return res

    def _run_deep_impl(
        self,
        *,
        bypass_gates: bool,
        refresh: bool,
        source: str,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        odir = self.overlay_dir
        gate = self.evaluate_deep_gates(bypass_gates=bypass_gates, refresh=refresh)
        if not gate["allowed"]:
            res: dict[str, Any] = {
                "ok": False,
                "skipped": True,
                "tier": "deep",
                "source": source,
                "reason": gate["blocking"][0] if gate["blocking"] else "gated",
                "gates": gate,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
            with self._state_lock:
                self._last_deep_result = res
                self._last_run = res
            return res

        lease = self.mlx_lock.try_acquire("background")
        if lease is None:
            res = {
                "ok": False,
                "skipped": True,
                "tier": "deep",
                "source": source,
                "reason": "mlx_busy",
                "gates": gate,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
            with self._state_lock:
                self._last_deep_result = res
                self._last_run = res
            return res

        stages: dict[str, Any] = {}
        yielded = False
        cancelled = False

        def deep_stop() -> bool:
            # Latch yield/cancel flags so a fast handoff to interactive cannot clear the reason.
            nonlocal yielded, cancelled
            if self._cancel_event.is_set() or self._stop_event.is_set():
                cancelled = True
                return True
            if self.mlx_lock.should_yield():
                yielded = True
                return True
            return False

        with lease:
            if not deep_stop():
                stages["whisper"] = self._enrich_fns["run_enrich"](
                    self.vault_dir,
                    engines=["whisper-v3-turbo:auto"],
                    overlay_dir=odir,
                    newest_first=True,
                    should_stop=deep_stop,
                )
            if not deep_stop():
                if self.settings.enrich_vlm_backfill_enabled:
                    stages["vlm_backfill"] = self._enrich_fns["run_enrich"](
                        self.vault_dir,
                        engines=["qwen2.5-vl-3b-1024"],
                        overlay_dir=odir,
                        newest_first=True,
                        min_ts=None,
                        limit=None,
                        should_stop=deep_stop,
                    )
                elif self.settings.enrich_fast_vlm_enabled:
                    stages["vlm_recent"] = self._enrich_fns["run_enrich"](
                        self.vault_dir,
                        engines=["qwen2.5-vl-3b-1024"],
                        overlay_dir=odir,
                        newest_first=True,
                        min_ts=self._vlm_recent_min_ts(),
                        limit=int(self.settings.enrich_fast_vlm_max_blobs),
                        should_stop=deep_stop,
                    )
            if not deep_stop():
                stages["profile_chat"] = self._enrich_fns["run_profile_chats"](
                    self.vault_dir,
                    overlay_dir=odir,
                    engine=DEFAULT_LLM_ENGINE,
                    refresh=refresh,
                    should_stop=deep_stop,
                )
            if not deep_stop():
                stages["topic_clustering"] = self._enrich_fns["run_topic_clustering"](
                    self.vault_dir,
                    overlay_dir=odir,
                    engine=DEFAULT_LLM_ENGINE,
                    incremental=True,
                    should_stop=deep_stop,
                )
            if not deep_stop():
                stages["thread_enrich"] = self._enrich_fns["run_thread_enrich"](
                    self.vault_dir,
                    overlay_dir=odir,
                    engines=[DEFAULT_LLM_ENGINE],
                    tasks=list(THREAD_TASKS),
                    refresh=refresh,
                    should_stop=deep_stop,
                )
            if not deep_stop():
                stages["topic_briefings"] = self._enrich_fns["run_topic_briefings"](
                    self.vault_dir,
                    overlay_dir=odir,
                    engine=DEFAULT_LLM_ENGINE,
                    refresh=refresh,
                    should_stop=deep_stop,
                )

        res = {
            "ok": not cancelled and not yielded,
            "tier": "deep",
            "source": source,
            "yielded": yielded,
            "cancelled": cancelled,
            "stages": stages,
            "gates": gate,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
        with self._state_lock:
            if not yielded and not cancelled:
                self._burst_pending = False
            self._last_deep_result = res
            self._last_run = res
        return res

    def _run_tier_body(
        self,
        tier: str,
        *,
        bypass_gates: bool,
        refresh: bool,
        source: str,
    ) -> dict[str, Any]:
        try:
            if tier == "fast":
                return self._run_fast_impl(refresh=refresh, source=source)
            if tier == "deep":
                return self._run_deep_impl(
                    bypass_gates=bypass_gates,
                    refresh=refresh,
                    source=source,
                )
            fast_res = self._run_fast_impl(refresh=refresh, source=source)
            if fast_res.get("cancelled") or fast_res.get("yielded"):
                res: dict[str, Any] = {
                    "ok": False,
                    "tier": "all",
                    "source": source,
                    "fast": fast_res,
                    "deep": None,
                    "cancelled": bool(fast_res.get("cancelled")),
                    "yielded": bool(fast_res.get("yielded")),
                }
            else:
                deep_res = self._run_deep_impl(
                    bypass_gates=bypass_gates,
                    refresh=refresh,
                    source=source,
                )
                res = {
                    "ok": bool(fast_res.get("ok") and deep_res.get("ok")),
                    "tier": "all",
                    "source": source,
                    "fast": fast_res,
                    "deep": deep_res,
                    "cancelled": bool(deep_res.get("cancelled")),
                    "yielded": bool(deep_res.get("yielded")),
                }
            with self._state_lock:
                self._last_run = res
            return res
        finally:
            with self._state_lock:
                self._running = False
                self._active_tier = None

    def run_tier(
        self,
        tier: str = "fast",
        *,
        bypass_gates: bool = False,
        refresh: bool = False,
        source: str = "manual",
    ) -> dict[str, Any]:
        """Run fast, deep, or all synchronously, sharing the single in-flight slot with start_run."""
        if tier not in ENRICH_TIERS:
            raise ValueError(f"tier must be one of {ENRICH_TIERS}; got {tier!r}")
        with self._state_lock:
            if self._running:
                return {
                    "ok": False,
                    "skipped": True,
                    "reason": "already_running",
                    "active_tier": self._active_tier,
                }
            self._running = True
            self._active_tier = tier
            self._cancel_event.clear()
        return self._run_tier_body(
            tier,
            bypass_gates=bypass_gates,
            refresh=refresh,
            source=source,
        )

    def start_run(
        self,
        tier: str = "fast",
        *,
        bypass_gates: bool = False,
        refresh: bool = False,
        source: str = "manual",
    ) -> dict[str, Any]:
        """Start fast, deep, or all asynchronously on a daemon worker thread."""
        if tier not in ENRICH_TIERS:
            raise ValueError(f"tier must be one of {ENRICH_TIERS}; got {tier!r}")
        with self._state_lock:
            if self._running:
                return {
                    "started": False,
                    "reason": "already_running",
                    "active_tier": self._active_tier,
                }
            self._running = True
            self._active_tier = tier
            self._cancel_event.clear()
            t = threading.Thread(
                target=self._run_tier_body,
                kwargs={
                    "tier": tier,
                    "bypass_gates": bypass_gates,
                    "refresh": refresh,
                    "source": source,
                },
                name=f"wa-vault-enrich-{tier}",
                daemon=True,
            )
            self._worker_thread = t
            t.start()
        return {"started": True, "tier": tier, "bypass_gates": bool(bypass_gates), "refresh": bool(refresh)}

    def cancel(self) -> dict[str, Any]:
        """Request cooperative cancellation of any active enrichment run."""
        self._cancel_event.set()
        with self._state_lock:
            return {
                "ok": True,
                "running": self._running,
                "active_tier": self._active_tier,
            }

    def stop(self) -> None:
        """Stop the background scheduler and cooperatively terminate any active run."""
        self._stop_event.set()
        self._cancel_event.set()
        self._wake_event.set()
        with self._state_lock:
            sched = self._scheduler_thread
            worker = self._worker_thread
        cur = threading.current_thread()
        if sched is not None and sched.is_alive() and sched is not cur:
            sched.join(timeout=5.0)
        if worker is not None and worker.is_alive() and worker is not cur:
            worker.join(timeout=5.0)
        with self._state_lock:
            if self._scheduler_thread is sched and (sched is None or not sched.is_alive()):
                self._scheduler_thread = None
            if self._worker_thread is worker and (worker is None or not worker.is_alive()):
                self._worker_thread = None

    def _scheduler_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._state_lock:
                fast_pending = self._fast_pending_wake
                fast_due = self._fast_due_ts
            wait_s = self.poll_interval_s
            if self.settings.enrich_auto_fast and fast_pending and fast_due is not None:
                wait_s = min(wait_s, max(0.02, fast_due - self.clock()))

            self._wake_event.wait(timeout=wait_s)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break

            now = self.clock()
            run_fast = False
            app_busy = self._app_busy()
            with self._state_lock:
                if (
                    self.settings.enrich_auto_fast
                    and self._fast_pending_wake
                    and self._fast_due_ts is not None
                    and now >= self._fast_due_ts
                ):
                    if self._running or app_busy:
                        # Back off instead of spinning at 50 Hz while busy or running.
                        self._fast_due_ts = now + max(1.0, self.fast_debounce_s)
                    else:
                        self._fast_pending_wake = False
                        self._fast_due_ts = None
                        run_fast = True
            if run_fast:
                self.run_tier("fast", source="auto")
                app_busy = self._app_busy()

            if (
                not self._stop_event.is_set()
                and not app_busy
                and self.settings.enrich_auto_deep == "idle_ac"
                and not self._is_running()
            ):
                gate = self.evaluate_deep_gates(bypass_gates=False)
                if gate["allowed"]:
                    self.run_tier("deep", bypass_gates=False, source="auto")

    def status(self) -> dict[str, Any]:
        """Return live manager state, SQLite-derived pending counts, gates, and last results."""
        counts = self.pending_counts()
        gates = self.evaluate_deep_gates(bypass_gates=False, counts=counts)
        with self._state_lock:
            return {
                "vault_dir": str(self.vault_dir),
                "running": self._running,
                "active_tier": self._active_tier,
                "last_wake_ts": self._last_wake_ts,
                "last_wake_reason": self._last_wake_reason,
                "burst_pending": self._burst_pending,
                "pending": counts,
                "deep_gates": gates,
                "mlx_busy": self.mlx_lock.is_busy(),
                "interactive_waiting": self.mlx_lock.interactive_waiting,
                "last_fast_result": self._last_fast_result,
                "last_deep_result": self._last_deep_result,
                "last_run": self._last_run,
            }
