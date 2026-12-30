# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Atomic read-only snapshot & incremental sync for macOS WhatsApp Desktop."""

from __future__ import annotations

import datetime as dt
import hashlib
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

from wa_vault.crypto import chmod_private
from wa_vault.identity import format_phone_from_jid
from wa_vault.ingest import (
    LIVE_DESKTOP_SOURCE_TYPE,
    WA_SHARED_PLIST_REL,
    AccountMismatchError,
    _normalize_account_jid,
    detect_whatsapp_account,
    get_vault_account_jid,
    ingest_from_decrypted_files,
    trim_caught_up_overlay,
)
from wa_vault.layered import (
    LayeredVaultReader,
    has_any_layer,
    resolve_overlay_dir,
)
from wa_vault.schema import connect_vault

DESKTOP_GROUP_CONTAINER_NAME = "group.net.whatsapp.WhatsApp.shared"
WHATSAPP_DESKTOP_BUNDLE_ID = "net.whatsapp.WhatsApp"
_SNAPSHOT_DBS = ("ChatStorage.sqlite", "ContactsV2.sqlite", "LID.sqlite")
_SQLITE_SIDECARS = ("", "-wal", "-shm")
DEFAULT_SYNC_INTERVAL_S = 30
MIN_SYNC_INTERVAL_S = 10
MAX_SYNC_INTERVAL_S = 3600


def launch_whatsapp_desktop(
    *,
    background: bool = True,
    bundle_id: str = WHATSAPP_DESKTOP_BUNDLE_ID,
    runner: Callable[..., Any] | None = None,
) -> bool:
    """Start macOS WhatsApp Desktop by bundle ID; safe no-op if already running or missing."""
    if sys.platform != "darwin":
        return False
    # Use -b because Mac App Store WhatsApp installs as /Applications/\u200eWhatsApp.app
    # (leading invisible LRM); -g keeps it in the background without stealing focus.
    cmd = ["/usr/bin/open", "-g", "-b", bundle_id] if background else ["/usr/bin/open", "-b", bundle_id]
    run = runner or subprocess.run
    try:
        result = run(
            cmd,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(result, "returncode", 1) == 0


def default_desktop_container_dir() -> Path:
    """Return the standard macOS WhatsApp Desktop Group Container path."""
    return Path.home() / "Library" / "Group Containers" / DESKTOP_GROUP_CONTAINER_NAME


def _read_plist_account(plist_path: Path) -> tuple[str | None, str | None]:
    """Best-effort extract own account JID/phone from WhatsApp Desktop shared plist."""
    if not plist_path.is_file():
        return None, None
    try:
        raw = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return None, None
    if not isinstance(raw, dict):
        return None, None
    for key in ("OwnJabberID", "LastOwnJabberID", "OwnPhoneNumber", "LastPhoneNumber"):
        val = raw.get(key)
        if not val:
            continue
        jid = _normalize_account_jid(str(val))
        if jid:
            return jid, format_phone_from_jid(jid)
    return None, None


def desktop_fingerprint(container_dir: Path) -> tuple[int, int, int, int] | None:
    """Return lightweight stat signature (db_mtime_ns, db_size, wal_mtime_ns, wal_size)."""
    db_path = container_dir / "ChatStorage.sqlite"
    try:
        db_st = db_path.stat()
    except OSError:
        return None
    wal_path = container_dir / "ChatStorage.sqlite-wal"
    try:
        wal_st = wal_path.stat()
        wal_mtime_ns, wal_size = wal_st.st_mtime_ns, wal_st.st_size
    except OSError:
        wal_mtime_ns, wal_size = 0, 0
    return (db_st.st_mtime_ns, db_st.st_size, wal_mtime_ns, wal_size)


def discover_whatsapp_desktop(container_dir: Path | None = None) -> dict[str, Any]:
    """Inspect macOS WhatsApp Desktop container without raising on TCC denials."""
    base = container_dir if container_dir is not None else default_desktop_container_dir()
    db_path = base / "ChatStorage.sqlite"
    result: dict[str, Any] = {
        "available": False,
        "path": str(base),
        "permission_denied": False,
        "error": None,
        "consumer_version": None,
        "chat_db_mtime": None,
        "chat_db_size": None,
        "wal_size": None,
        "account_jid": None,
        "account_phone": None,
    }
    try:
        if not base.exists():
            result["error"] = "WhatsApp Desktop data folder not found."
            return result
        st = db_path.stat()
        # Verify read access without opening SQLite against the live file.
        with open(db_path, "rb") as fh:
            fh.read(16)
    except PermissionError:
        result["permission_denied"] = True
        result["error"] = "Permission denied (enable Full Disk Access for WhatsApp Vault)."
        return result
    except FileNotFoundError:
        result["error"] = "ChatStorage.sqlite not found in WhatsApp Desktop folder."
        return result
    except OSError as exc:
        result["error"] = str(exc)
        return result

    wal_size = 0
    wal_path = base / "ChatStorage.sqlite-wal"
    try:
        if wal_path.exists():
            wal_size = wal_path.stat().st_size
    except OSError:
        wal_size = 0

    consumer_version: str | None = None
    ver_path = base / "consumer_version"
    try:
        if ver_path.is_file():
            consumer_version = ver_path.read_text(encoding="utf-8", errors="replace").strip() or None
    except OSError:
        consumer_version = None

    acct_jid, acct_phone = _read_plist_account(base / WA_SHARED_PLIST_REL)

    result.update(
        {
            "available": True,
            "consumer_version": consumer_version,
            "chat_db_mtime": dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).isoformat(),
            "chat_db_size": int(st.st_size),
            "wal_size": int(wal_size),
            "account_jid": acct_jid,
            "account_phone": acct_phone,
        }
    )
    return result


def snapshot_desktop_dbs(container_dir: Path, dest_dir: Path) -> dict[str, Path | None]:
    """Atomically copy SQLite DBs (+ -wal/-shm) and shared plist into a private temp directory.

    Never opens the live WhatsApp Desktop SQLite files directly.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(dest_dir, is_dir=True)
    out: dict[str, Path | None] = {
        "chat_db": None,
        "contacts_db": None,
        "lid_db": None,
        "ext_chat_db": None,
        "shared_plist": None,
    }
    key_map = {
        "ChatStorage.sqlite": "chat_db",
        "ContactsV2.sqlite": "contacts_db",
        "LID.sqlite": "lid_db",
    }
    for db_name in _SNAPSHOT_DBS:
        src_db = container_dir / db_name
        if not src_db.is_file():
            continue
        dst_db = dest_dir / db_name
        for suf in _SQLITE_SIDECARS:
            src_part = container_dir / f"{db_name}{suf}"
            if src_part.is_file():
                dst_part = dest_dir / f"{db_name}{suf}"
                shutil.copy2(src_part, dst_part)
                chmod_private(dst_part)
        out[key_map[db_name]] = dst_db

    src_ext = container_dir / "ExtChatDB" / "ExtChatDatabase.sqlite"
    if src_ext.is_file():
        dst_ext = dest_dir / "ExtChatDatabase.sqlite"
        for suf in _SQLITE_SIDECARS:
            src_part = Path(f"{src_ext}{suf}")
            if src_part.is_file():
                dst_part = Path(f"{dst_ext}{suf}")
                shutil.copy2(src_part, dst_part)
                chmod_private(dst_part)
        out["ext_chat_db"] = dst_ext

    src_plist = container_dir / WA_SHARED_PLIST_REL
    if src_plist.is_file():
        dst_plist = dest_dir / "shared.plist"
        shutil.copy2(src_plist, dst_plist)
        chmod_private(dst_plist)
        out["shared_plist"] = dst_plist

    if out["chat_db"] is None:
        raise FileNotFoundError(f"ChatStorage.sqlite not found at {container_dir}")
    return out


def desktop_source_id(container_dir: Path) -> str:
    digest = hashlib.sha256(str(container_dir.resolve()).encode("utf-8")).hexdigest()[:16]
    return f"desktop:{digest}"


def ingest_from_desktop(
    vault_dir: Path,
    container_dir: Path | None = None,
    *,
    overlay_dir: Path | None = None,
    label: str = "Mac WhatsApp Desktop",
    account_phone: str | None = None,
) -> dict[str, Any]:
    """Snapshot live macOS WhatsApp Desktop read-only and merge into live Desktop overlay.

    NEVER writes to vault_dir/vault.sqlite or vault_dir/media/. Only reads the archive's
    owning account_jid (if vault.sqlite exists) strictly read-only to prevent mixing accounts.
    """
    base = container_dir if container_dir is not None else default_desktop_container_dir()
    db_path = base / "ChatStorage.sqlite"
    if not base.exists():
        raise FileNotFoundError(f"WhatsApp Desktop folder not found: {base}")
    if not db_path.is_file():
        raise FileNotFoundError(f"ChatStorage.sqlite not found at: {base}")
    # Fail fast with PermissionError on TCC denial before creating temp snapshot.
    with open(db_path, "rb") as fh:
        fh.read(16)

    target_overlay = resolve_overlay_dir(vault_dir, overlay_dir)
    archive_account: str | None = None
    if (vault_dir / "vault.sqlite").is_file():
        ro_conn = connect_vault(vault_dir, readonly=True)
        try:
            archive_account = get_vault_account_jid(ro_conn)
        finally:
            ro_conn.close()

    now_iso = dt.datetime.now(tz=dt.timezone.utc).isoformat()
    src_id = desktop_source_id(base)

    with tempfile.TemporaryDirectory(prefix="wa_desktop_snap_") as td:
        snap_dir = Path(td)
        chmod_private(snap_dir, is_dir=True)
        snaps = snapshot_desktop_dbs(base, snap_dir)
        assert snaps["chat_db"] is not None

        if archive_account is not None:
            incoming_account = detect_whatsapp_account(
                snaps["chat_db"],
                shared_plist_path=snaps["shared_plist"],
            ) or (_normalize_account_jid(account_phone) if account_phone else None)
            if incoming_account is None:
                raise AccountMismatchError(
                    f"Could not identify WhatsApp account for Desktop snapshot; "
                    f"refusing to pair with vault belonging to {format_phone_from_jid(archive_account) or archive_account}.",
                    vault_account_jid=archive_account,
                    backup_account_jid=None,
                )
            if incoming_account != archive_account:
                raise AccountMismatchError(
                    f"Refusing to sync Desktop WhatsApp account "
                    f"{format_phone_from_jid(incoming_account) or incoming_account} into vault belonging to "
                    f"{format_phone_from_jid(archive_account) or archive_account}.",
                    vault_account_jid=archive_account,
                    backup_account_jid=incoming_account,
                )

        stats = ingest_from_decrypted_files(
            vault_dir=target_overlay,
            source_id=src_id,
            label=label,
            source_uri=str(base.resolve()),
            chat_db_path=snaps["chat_db"],
            manifest_db_path=None,
            manifest_plist_path=None,
            contacts_db_path=snaps["contacts_db"],
            addressbook_db_path=None,
            lid_db_path=snaps["lid_db"],
            ext_chat_db_path=snaps["ext_chat_db"],
            device_name="Mac WhatsApp Desktop",
            device_udid=None,
            snapshot_date=now_iso,
            account_phone=account_phone,
            shared_plist_path=snaps["shared_plist"],
            source_type=LIVE_DESKTOP_SOURCE_TYPE,
            local_media_root=base,
            archive_vault_dir=vault_dir if (vault_dir / "vault.sqlite").is_file() else None,
        )

    return {
        "source_id": src_id,
        "source_type": LIVE_DESKTOP_SOURCE_TYPE,
        "overlay_dir": str(target_overlay),
        "synced_at": now_iso,
        **stats,
    }


def _clamp_interval(interval_s: int) -> int:
    return max(MIN_SYNC_INTERVAL_S, min(MAX_SYNC_INTERVAL_S, int(interval_s)))


class DesktopSyncManager:
    """Thread-safe per-vault controller for manual and periodic live Desktop sync."""

    def __init__(
        self,
        vault_dir: Path,
        *,
        container_dir: Path | None = None,
        overlay_dir: Path | None = None,
        interval_s: int = DEFAULT_SYNC_INTERVAL_S,
        is_busy_fn: Callable[[], bool] | None = None,
        on_vault_changed: Callable[[str], None] | None = None,
    ) -> None:
        self.vault_dir = vault_dir
        self.overlay_dir = resolve_overlay_dir(vault_dir, overlay_dir)
        self.container_dir = (
            container_dir if container_dir is not None else default_desktop_container_dir()
        )
        self._is_busy_fn = is_busy_fn
        self._on_vault_changed = on_vault_changed
        self._lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._enabled = False
        self._interval_s = _clamp_interval(interval_s)
        self._syncing = False
        self._last_fp: tuple[int, int, int, int] | None = None
        self._last_sync_at: str | None = None
        self._last_result: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._last_error_code: str | None = None

    def is_syncing(self) -> bool:
        with self._lock:
            return self._syncing

    def set_enabled(self, enabled: bool, *, interval_s: int | None = None) -> dict[str, Any]:
        with self._lock:
            if interval_s is not None:
                self._interval_s = _clamp_interval(interval_s)
            if enabled:
                self._enabled = True
                if self._thread is None or not self._thread.is_alive():
                    self._stop_event.clear()
                    t = threading.Thread(
                        target=self._poll_loop,
                        name="wa-vault-desktop-sync",
                        daemon=True,
                    )
                    self._thread = t
                    t.start()
            else:
                self._enabled = False
                self._stop_event.set()
        if not enabled:
            self._join_thread()
        return self.status()

    def _join_thread(self) -> None:
        with self._lock:
            t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5.0)
        with self._lock:
            if self._thread is t and (t is None or not t.is_alive()):
                self._thread = None

    def stop(self) -> None:
        self.set_enabled(False)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.sync_now(force=False)
            except Exception:
                # sync_now already captures errors into status(); never kill loop.
                pass
            with self._lock:
                wait_s = self._interval_s
            self._stop_event.wait(timeout=wait_s)

    def sync_now(
        self,
        *,
        force: bool = True,
        is_busy_fn: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        busy_check = is_busy_fn if is_busy_fn is not None else self._is_busy_fn
        if busy_check is not None and busy_check():
            return {"ok": False, "skipped": "busy"}

        if not self._sync_lock.acquire(blocking=False):
            return {"ok": False, "skipped": "syncing"}
        try:
            fp = desktop_fingerprint(self.container_dir)
            with self._lock:
                prev_fp = self._last_fp
                if not force and fp is not None and self._last_fp == fp:
                    return {"ok": True, "skipped": "unchanged"}
                if not force and fp is None:
                    return {"ok": False, "skipped": "unavailable"}
                self._syncing = True

            changed_fp = False
            sync_response: dict[str, Any] | None = None
            try:
                result = ingest_from_desktop(
                    self.vault_dir,
                    self.container_dir,
                    overlay_dir=self.overlay_dir,
                )
            except AccountMismatchError as exc:
                with self._lock:
                    self._last_error = str(exc)
                    self._last_error_code = "account_mismatch"
                raise
            except PermissionError as exc:
                with self._lock:
                    self._last_error = str(exc) or "Permission denied (enable Full Disk Access)."
                    self._last_error_code = "permission_denied"
                raise
            except FileNotFoundError as exc:
                with self._lock:
                    self._last_error = str(exc)
                    self._last_error_code = "not_found"
                raise
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
                    self._last_error_code = "error"
                raise
            else:
                changed_fp = fp != prev_fp
                with self._lock:
                    self._last_fp = fp
                    self._last_sync_at = result["synced_at"]
                    self._last_result = result
                    self._last_error = None
                    self._last_error_code = None
                sync_response = {"ok": True, **result}
            finally:
                with self._lock:
                    self._syncing = False
            if changed_fp and self._on_vault_changed is not None:
                self._on_vault_changed("desktop_sync")
            assert sync_response is not None
            return sync_response
        finally:
            self._sync_lock.release()

    def status(self) -> dict[str, Any]:
        info = discover_whatsapp_desktop(self.container_dir)
        overlay_exists = (self.overlay_dir / "vault.sqlite").is_file()
        live_messages = 0
        desktop_only_messages = 0
        if has_any_layer(self.vault_dir, self.overlay_dir) and overlay_exists:
            try:
                with LayeredVaultReader(self.vault_dir, self.overlay_dir) as reader:
                    counts = reader.status_counts()
                    live_messages = int(counts.get("live_messages") or 0)
                    desktop_only_messages = int(counts.get("desktop_only_messages") or 0)
            except Exception:
                pass
        with self._lock:
            return {
                **info,
                "overlay_dir": str(self.overlay_dir),
                "overlay_exists": overlay_exists,
                "live_messages": live_messages,
                "desktop_only_messages": desktop_only_messages,
                "enabled": self._enabled,
                "interval_s": self._interval_s,
                "syncing": self._syncing,
                "last_sync_at": self._last_sync_at,
                "last_result": self._last_result,
                "last_error": self._last_error,
                "last_error_code": self._last_error_code,
            }
