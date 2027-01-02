# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local Safari-first HTTP server (127.0.0.1) for WhatsApp Vault."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from wa_vault.calendar_export import build_ics_event
from wa_vault.contextual_ai import resolve_target_context, run_contextual_action
from wa_vault.crypto import (
    WrongPasswordError,
    chmod_private,
    read_backup_metadata,
)
from wa_vault.desktop_sync import (
    DEFAULT_SYNC_INTERVAL_S,
    DesktopSyncManager,
    discover_whatsapp_desktop,
)
from wa_vault.enrich import (
    create_user_annotation,
    delete_user_annotation,
    list_user_annotations,
    update_user_annotation,
)
from wa_vault.enrich_manager import ENRICH_TIERS, EnrichmentManager
from wa_vault.face_sync import (
    FaceSyncManager,
    get_faces_for_shas,
    list_synced_people,
    set_person_priority,
)
from wa_vault.photos_sync import (
    PhotosLibrarySyncManager,
    compare_visual_quality,
    export_media_to_folder,
    get_media_photos_status_map,
    get_queued_triage_summary,
    get_visual_index_summary,
    list_ignored_chats_summary,
    open_photos_asset_in_app,
    query_media_gallery,
    set_ignored_chats,
    set_media_triage,
    summarize_item_visual_quality,
)
from wa_vault.mlx_lock import get_mlx_lock
from wa_vault.identity import (
    IdentityResolver,
    clean_person_field,
    format_phone_from_jid,
    replace_tokens_plain,
)
from wa_vault.ingest import (
    DEFAULT_BACKUP_REMINDER_DAYS,
    WA_SHARED_DOMAIN,
    AccountMismatchError,
    ImportManager,
    check_watched_backups,
    get_vault_account_jid,
    ingest_from_backup_uri,
    query_maintenance_stats,
    query_storage_breakdown,
)
from wa_vault.layered import (
    LayeredVaultReader,
    empty_source_breakdown,
    has_any_layer,
    has_vault_db,
    normalize_people_media_type,
    resolve_overlay_dir,
)
from wa_vault.settings import (
    AppSettings,
    _validate_face_library_path,
    _validate_face_source_mode,
    _validate_face_ssh_host,
    is_loopback_url,
)
from wa_vault.locations import (
    LocationRegistry,
    MoveConflictError,
    VaultMoveManager,
    canonical_path,
    inspect_location,
    location_id_for_path,
    summarize_accounts,
)
from wa_vault.proto import clean_quoted_preview
from wa_vault.schema import connect_vault
from wa_vault.snapshots import snapshot_storage_summary

_VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".3gp", ".webm", ".mkv"}

def _resolve_web_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "wa_vault" / "web"
        if bundled.exists():
            return bundled
    return Path(__file__).resolve().parent / "web"


def find_ffmpeg() -> str | None:
    """Locate ffmpeg from env override, PyInstaller bundle paths, PATH, or Homebrew."""
    env_override = os.environ.get("WA_VAULT_FFMPEG", "").strip()
    if env_override:
        p = Path(env_override).expanduser()
        if p.is_file():
            return str(p)
        resolved = shutil.which(env_override)
        if resolved:
            return resolved

    bundle_candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundle_candidates.append(Path(meipass) / "bin" / "ffmpeg")
    exe = Path(sys.executable).resolve()
    bundle_candidates.append(exe.parent / "ffmpeg")
    bundle_candidates.append(exe.parent.parent / "Resources" / "bin" / "ffmpeg")
    for candidate in bundle_candidates:
        if candidate.is_file():
            return str(candidate)

    which_ffmpeg = shutil.which("ffmpeg")
    if which_ffmpeg:
        return which_ffmpeg

    for fixed in ("/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"):
        if Path(fixed).is_file():
            return fixed
    return None


_IFCONFIG_INET_RE = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b")
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
)


def _ip_sort_key(ip_str: str) -> tuple[int, tuple[int, ...]]:
    addr = ipaddress.IPv4Address(ip_str)
    tier = 0 if any(addr in net for net in _RFC1918_NETWORKS) else 1
    return (tier, tuple(int(part) for part in ip_str.split(".")))


def _valid_lan_or_vpn_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
    )


def discover_network_ips() -> list[str]:
    """Discover non-loopback, non-link-local IPv4 addresses (LAN + VPN/utun) via stdlib."""
    found: set[str] = set()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if _valid_lan_or_vpn_ipv4(ip):
                found.add(ip)
    except OSError:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ip = sock.getsockname()[0]
            if _valid_lan_or_vpn_ipv4(ip):
                found.add(ip)
    except OSError:
        pass

    if os.name == "posix":
        ifconfig_bin = shutil.which("ifconfig") or (
            "/sbin/ifconfig" if Path("/sbin/ifconfig").is_file() else None
        )
        if ifconfig_bin:
            try:
                res = subprocess.run(
                    [ifconfig_bin],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if res.returncode == 0:
                    for match in _IFCONFIG_INET_RE.finditer(res.stdout):
                        ip = match.group(1)
                        if _valid_lan_or_vpn_ipv4(ip):
                            found.add(ip)
            except (OSError, subprocess.SubprocessError):
                pass

    return sorted(found, key=_ip_sort_key)


WEB_DIR = _resolve_web_dir()
SECONDS_PER_MONTH = 30.4375 * 86400
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_URL_RE = re.compile(r'https?://[^\s<>"]+')
_EMPTY_STORAGE = {
    "vault_only_count": 0,
    "vault_only_bytes": 0,
    "overlap_count": 0,
    "overlap_bytes": 0,
    "new_on_iphone_count": 0,
    "new_on_iphone_bytes": 0,
    "on_computer_count": 0,
    "on_computer_bytes": 0,
    "on_iphone_count": 0,
    "on_iphone_bytes": 0,
    "safe_to_clear_chats": 0,
    "needs_import_chats": 0,
    "vault_only_chats": 0,
    "text_only_chats": 0,
}
_IDLE_IMPORT_STATUS = {
    "running": False,
    "done_files": 0,
    "total_files": 0,
    "done_bytes": 0,
    "total_bytes": 0,
    "files_per_sec": 0.0,
    "bytes_per_sec": 0.0,
    "current_file": None,
    "errors": [],
    "message": "Idle",
}
_LINKS_WHERE = (
    "(link_title IS NOT NULL OR text LIKE '%http://%' OR text LIKE '%https://%' "
    "OR caption LIKE '%http://%' OR caption LIKE '%https://%')"
)
# Structural SSOT: only files actually present in Vault or Backup count in Media/Docs galleries (matching WhatsApp).
_HAS_MEDIA_FILE = "(media_sha256 IS NOT NULL OR media_rel_path IS NOT NULL)"


def _attach_storage_breakdown(
    chat: dict[str, Any], breakdown_map: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    b = breakdown_map.get(chat["chat_jid"])
    if b:
        chat.update(b)
    else:
        chat.update(
            {
                "vault_only_count": 0,
                "vault_only_bytes": 0,
                "overlap_count": 0,
                "overlap_bytes": 0,
                "new_on_iphone_count": 0,
                "new_on_iphone_bytes": 0,
                "on_computer_count": 0,
                "on_computer_bytes": 0,
                "on_iphone_count": 0,
                "on_iphone_bytes": 0,
                "storage_status": "text_only",
            }
        )
    return chat


def visible_message_sql(alias: str = "m") -> str:
    """Return SQL predicate identifying visible messages (Structural SSOT, hides ghost rows)."""
    p = f"{alias}." if alias else ""
    return (
        f"({p}msg_type IN (1, 2, 3, 4, 5, 6, 8, 10, 11, 12, 14, 15, 38, 46, 59)"
        f" OR COALESCE({p}text, '') != ''"
        f" OR COALESCE({p}caption, '') != ''"
        f" OR COALESCE({p}media_sha256, '') != ''"
        f" OR COALESCE({p}media_rel_path, '') != ''"
        f" OR COALESCE({p}link_title, '') != ''"
        f" OR COALESCE({p}link_summary, '') != ''"
        f" OR ({p}extra_json IS NOT NULL AND json_valid({p}extra_json) AND ("
        f"json_extract({p}extra_json, '$.template') IS NOT NULL"
        f" OR json_extract({p}extra_json, '$.poll') IS NOT NULL"
        f" OR json_extract({p}extra_json, '$.vcard_name') IS NOT NULL"
        f" OR json_extract({p}extra_json, '$.lat') IS NOT NULL"
        f" OR json_extract({p}extra_json, '$.duration_s') IS NOT NULL"
        f")))"
    )


def resolve_mentions_for_batch(
    conn: Any,
    items: list[tuple[str | None, list[str | None]]],
) -> list[dict[str, str]]:
    """Backwards-compatible wrapper over IdentityResolver.resolve_tokens_batch."""
    return IdentityResolver(conn).resolve_tokens_batch(items)


def _format_last_message_preview(
    row: dict[str, Any],
    chat_type: str,
    mentions: dict[str, str] | None = None,
    resolver: IdentityResolver | None = None,
) -> str:
    msg_type = int(row.get("msg_type") or 0)
    text = (row.get("text") or "").strip().replace("\n", " ")
    caption = (row.get("caption") or "").strip().replace("\n", " ")
    filename = row.get("media_filename") or ""
    if msg_type == 46:
        body = f"📊 {text}" if text else "📊 Poll"
    elif text:
        body = text
    elif msg_type == 1:
        body = f"Photo: {caption}" if caption else "Photo"
    elif msg_type == 2:
        body = f"Video: {caption}" if caption else "Video"
    elif msg_type == 11:
        body = f"GIF: {caption}" if caption else "GIF"
    elif msg_type == 3:
        body = "Voice message"
    elif msg_type == 4:
        body = "Contact"
    elif msg_type == 5:
        body = "Location"
    elif msg_type == 8:
        body = f"Document: {filename}" if filename else "Document"
    elif msg_type == 14:
        body = "Message deleted"
    elif msg_type == 15:
        body = "Sticker"
    elif msg_type == 38:
        body = "View-once photo"
    elif msg_type == 59:
        body = "Call"
    else:
        body = caption
    if not body:
        return ""
    body = replace_tokens_plain(body, mentions)
    if len(body) > 100:
        body = body[:97] + "..."
    if row.get("is_from_me"):
        return f"You: {body}"
    if chat_type == "group" and (row.get("sender_name") or row.get("sender_jid")):
        if resolver is not None:
            sn = resolver.resolve(
                row.get("sender_jid"),
                chat_jid=row.get("chat_jid"),
                fallback_name=row.get("sender_name"),
            )["display_name"]
        else:
            sn = (
                clean_person_field(row.get("sender_name"))
                or format_phone_from_jid(row.get("sender_jid"))
                or "WhatsApp Member"
            )
        return f"{sn}: {body}"
    return body


def _fts_escape_query(raw: str) -> str:
    tokens = [t.strip() for t in raw.split() if t.strip()]
    if not tokens:
        return ""
    return " ".join('"' + tok.replace('"', '""') + '"' for tok in tokens)


def _format_bytes(num_bytes: int) -> str:
    val = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def _format_date(ts: float | None) -> str:
    if ts is None:
        return "-"
    try:
        return dt.datetime.fromtimestamp(float(ts), tz=dt.timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "-"


class VaultApp:
    """Shared in-process state for HTTP handlers."""

    def __init__(
        self,
        vault_dir: Path | None = None,
        *,
        registry_path: Path | None = None,
        settings: AppSettings | None = None,
        overlay_dir: Path | None = None,
        start_auto_enrich: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self.settings = settings if settings is not None else AppSettings(None)
        self.overlay_dir = overlay_dir.expanduser().resolve() if overlay_dir is not None else None
        self._start_auto_enrich = bool(start_auto_enrich)
        self.mlx_lock = get_mlx_lock()
        self.registry = LocationRegistry(
            registry_path=registry_path,
            initial_locations=[vault_dir] if vault_dir is not None else None,
            active_location=vault_dir,
        )
        self._importers: dict[str, ImportManager] = {}
        self._desktop_syncs: dict[str, DesktopSyncManager] = {}
        self._enrich_managers: dict[str, EnrichmentManager] = {}
        self._face_sync_managers: dict[str, FaceSyncManager] = {}
        self._photos_sync_managers: dict[str, PhotosLibrarySyncManager] = {}
        self.mover = VaultMoveManager()
        self._transcode_lock = threading.Lock()
        self._thumb_sem = threading.Semaphore(2)
        self._thumb_locks_guard = threading.Lock()
        self._thumb_locks: dict[str, threading.Lock] = {}

    def overlay_dir_for(self, vault_dir: Path | None = None) -> Path | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        active = self.vault_dir
        if self.overlay_dir is not None and active is not None and target == canonical_path(active):
            return self.overlay_dir
        return resolve_overlay_dir(target)

    def reminder_days(self) -> int:
        if self.settings is not None:
            return int(self.settings.backup_reminder_days)
        return DEFAULT_BACKUP_REMINDER_DAYS

    @property
    def vault_dir(self) -> Path | None:
        return self.registry.active_path()

    def _notify_vault_changed(self, target: Path, reason: str) -> None:
        mgr = self.get_enrich_manager(target)
        if mgr is not None:
            mgr.notify_vault_changed(reason)
        pmgr = self.get_photos_sync_manager(target)
        if pmgr is not None:
            pmgr.notify_vault_changed(reason, settings=self.settings)

    def get_enrich_manager(self, vault_dir: Path | None = None) -> EnrichmentManager | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        key = str(target)
        with self._lock:
            mgr = self._enrich_managers.get(key)
            if mgr is None:
                def _is_enrich_app_busy() -> bool:
                    if self.mover.is_busy(target):
                        return True
                    with self._lock:
                        imp = self._importers.get(key)
                    return bool(imp is not None and imp.status().get("running"))

                def _run_face_scan_if_idle(
                    should_stop: Callable[[], bool],
                    t: Path = target,
                ) -> dict[str, Any]:
                    fmgr = self.get_face_sync_manager(t)
                    if fmgr is None:
                        return {"skipped": True, "reason": "no_vault"}
                    return fmgr.run_scan_if_idle(self.settings, should_stop=should_stop)

                mgr = EnrichmentManager(
                    target,
                    settings=self.settings,
                    overlay_dir=self.overlay_dir_for(target),
                    mlx_lock=self.mlx_lock,
                    is_app_busy_fn=_is_enrich_app_busy,
                    face_sync_fn=_run_face_scan_if_idle,
                    scheduler_enabled=self._start_auto_enrich,
                )
                self._enrich_managers[key] = mgr
            return mgr

    def get_face_sync_manager(self, vault_dir: Path | None = None) -> FaceSyncManager | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        key = str(target)
        with self._lock:
            mgr = self._face_sync_managers.get(key)
            if mgr is None:
                mgr = FaceSyncManager(
                    target,
                    overlay_dir=self.overlay_dir_for(target),
                )
                self._face_sync_managers[key] = mgr
            return mgr

    def get_photos_sync_manager(self, vault_dir: Path | None = None) -> PhotosLibrarySyncManager | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        key = str(target)
        with self._lock:
            mgr = self._photos_sync_managers.get(key)
            if mgr is None:
                mgr = PhotosLibrarySyncManager(
                    target,
                    settings=self.settings,
                    overlay_dir=self.overlay_dir_for(target),
                    scheduler_enabled=self._start_auto_enrich,
                )
                self._photos_sync_managers[key] = mgr
            return mgr

    def get_importer(self, vault_dir: Path | None = None) -> ImportManager | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        key = str(target)
        with self._lock:
            imp = self._importers.get(key)
            if imp is None:
                imp = ImportManager(
                    target,
                    overlay_dir=self.overlay_dir_for(target),
                    on_vault_changed=lambda reason, t=target: self._notify_vault_changed(t, reason),
                )
                self._importers[key] = imp
            return imp

    def get_desktop_sync(self, vault_dir: Path | None = None) -> DesktopSyncManager | None:
        target = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target is None:
            return None
        key = str(target)
        with self._lock:
            mgr = self._desktop_syncs.get(key)
            if mgr is None:
                def _is_busy() -> bool:
                    with self._lock:
                        imp = self._importers.get(key)
                    return bool(imp is not None and imp.status().get("running"))

                mgr = DesktopSyncManager(
                    target,
                    overlay_dir=self.overlay_dir_for(target),
                    interval_s=DEFAULT_SYNC_INTERVAL_S,
                    is_busy_fn=_is_busy,
                    on_vault_changed=lambda reason, t=target: self._notify_vault_changed(t, reason),
                )
                self._desktop_syncs[key] = mgr
            return mgr

    @property
    def importer(self) -> ImportManager | None:
        return self.get_importer(self.vault_dir)

    def resolve_vault_dir(self, vault_id: str | None = None) -> Path | None:
        if vault_id:
            found = self.registry.resolve_id(vault_id)
            if found is None:
                raise LookupError(f"Unknown vault location id: {vault_id}")
            return found
        return self.vault_dir

    def is_vault_busy(self, path: Path) -> bool:
        key = str(canonical_path(path))
        with self._lock:
            imp = self._importers.get(key)
            ds = self._desktop_syncs.get(key)
        return bool(
            (imp is not None and imp.status().get("running"))
            or (ds is not None and ds.is_syncing())
        )

    def list_inspected_locations(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        active = self.registry.active_path()
        locs = [inspect_location(p, active_path=active) for p in self.registry.list_paths()]
        return locs, summarize_accounts(locs)

    def cancel_all(self) -> None:
        self.mover.cancel()
        with self._lock:
            enrich_managers = list(self._enrich_managers.values())
            face_sync_managers = list(self._face_sync_managers.values())
            photos_sync_managers = list(self._photos_sync_managers.values())
            importers = list(self._importers.values())
            desktop_syncs = list(self._desktop_syncs.values())
        for em in enrich_managers:
            em.stop()
        for fm in face_sync_managers:
            fm.cancel()
        for pm in photos_sync_managers:
            pm.stop()
        for ds in desktop_syncs:
            ds.stop()
        for imp in importers:
            imp.cancel()

    def ensure_m4a_compat(
        self, sha256: str, src_path: Path, vault_dir: Path | None = None
    ) -> Path | None:
        """Transcode Ogg Opus voice notes to cached M4A for native Safari playback."""
        target_vault = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target_vault is None:
            return None
        cache_dir = target_vault / "media_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(cache_dir, is_dir=True)
        out_path = cache_dir / f"{sha256}.m4a"
        if out_path.exists() and out_path.stat().st_size > 0:
            return out_path
        ffmpeg = find_ffmpeg()
        if not ffmpeg:
            return None
        with self._transcode_lock:
            if out_path.exists() and out_path.stat().st_size > 0:
                return out_path
            tmp = cache_dir / f".tmp_{sha256}.m4a"
            res = subprocess.run(
                [ffmpeg, "-y", "-loglevel", "error", "-i", str(src_path), "-c:a", "aac", "-b:a", "64k", str(tmp)],
                capture_output=True,
            )
            if res.returncode != 0 or not tmp.exists():
                tmp.unlink(missing_ok=True)
                return None
            chmod_private(tmp)
            tmp.replace(out_path)
            return out_path

    def ensure_video_thumb(
        self, sha256: str, src_path: Path, vault_dir: Path | None = None
    ) -> Path | None:
        """Generate and cache a JPEG thumbnail for a video/GIF blob."""
        target_vault = canonical_path(vault_dir) if vault_dir is not None else self.vault_dir
        if target_vault is None:
            return None
        cache_dir = target_vault / "media_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(cache_dir, is_dir=True)
        out_path = cache_dir / f"{sha256}.jpg"
        if out_path.exists() and out_path.stat().st_size > 0:
            return out_path

        lock_key = str(out_path)
        with self._thumb_locks_guard:
            item_lock = self._thumb_locks.get(lock_key)
            if item_lock is None:
                item_lock = threading.Lock()
                self._thumb_locks[lock_key] = item_lock

        with item_lock:
            if out_path.exists() and out_path.stat().st_size > 0:
                return out_path
            with self._thumb_sem:
                tmp = cache_dir / f".tmp_{sha256}.jpg"
                try:
                    ffmpeg = find_ffmpeg()
                    if ffmpeg:
                        cmds = [
                            [
                                ffmpeg, "-y", "-loglevel", "error",
                                "-ss", "0.5", "-i", str(src_path),
                                "-frames:v", "1",
                                "-vf", "scale=480:-2:force_original_aspect_ratio=decrease",
                                "-q:v", "4", "-f", "mjpeg", str(tmp),
                            ],
                            [
                                ffmpeg, "-y", "-loglevel", "error",
                                "-i", str(src_path),
                                "-frames:v", "1",
                                "-vf", "scale=480:-2:force_original_aspect_ratio=decrease",
                                "-q:v", "4", "-f", "mjpeg", str(tmp),
                            ],
                        ]
                        for cmd in cmds:
                            tmp.unlink(missing_ok=True)
                            res = subprocess.run(cmd, capture_output=True, timeout=15)
                            if res.returncode == 0 and tmp.exists() and tmp.stat().st_size > 0:
                                break

                    if (not tmp.exists() or tmp.stat().st_size == 0) and sys.platform == "darwin":
                        qlmanage = shutil.which("qlmanage") or (
                            "/usr/bin/qlmanage" if Path("/usr/bin/qlmanage").exists() else None
                        )
                        sips = shutil.which("sips") or (
                            "/usr/bin/sips" if Path("/usr/bin/sips").exists() else None
                        )
                        if qlmanage and sips:
                            with tempfile.TemporaryDirectory(
                                dir=cache_dir, prefix=f".qltmp_{sha256[:12]}_"
                            ) as td:
                                td_path = Path(td)
                                chmod_private(td_path, is_dir=True)
                                res = subprocess.run(
                                    [qlmanage, "-t", "-s", "480", "-o", td, str(src_path)],
                                    capture_output=True,
                                    timeout=15,
                                )
                                png_path = td_path / f"{src_path.name}.png"
                                if not png_path.exists():
                                    pngs = sorted(td_path.glob("*.png"))
                                    png_path = pngs[0] if pngs else png_path
                                if res.returncode == 0 and png_path.exists() and png_path.stat().st_size > 0:
                                    tmp.unlink(missing_ok=True)
                                    subprocess.run(
                                        [
                                            sips, "-s", "format", "jpeg",
                                            "-s", "formatOptions", "80",
                                            str(png_path), "--out", str(tmp),
                                        ],
                                        capture_output=True,
                                        timeout=15,
                                    )

                    if tmp.exists() and tmp.stat().st_size > 0:
                        chmod_private(tmp)
                        tmp.replace(out_path)
                        return out_path
                    tmp.unlink(missing_ok=True)
                    return None
                except (OSError, subprocess.SubprocessError):
                    tmp.unlink(missing_ok=True)
                    return None


def _make_handler(app: VaultApp):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30
        _MAX_DRAIN_BYTES = 64 * 1024

        def handle_one_request(self) -> None:
            self._body_consumed = False
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _force_close(self) -> None:
            self.close_connection = True
            has_conn = any(
                line.lower().startswith(b"connection:")
                for line in getattr(self, "_headers_buffer", ())
            )
            if not has_conn:
                self.send_header("Connection", "close")

        def _read_request_body(self) -> bytes:
            if getattr(self, "_body_consumed", False):
                return b""
            headers = getattr(self, "headers", None)
            raw_len = headers.get("Content-Length") if headers is not None else None
            length = int(raw_len or "0")
            if length <= 0:
                self._body_consumed = True
                return b""
            body = self.rfile.read(length)
            self._body_consumed = True
            if len(body) < length:
                self.close_connection = True
            return body

        def _drain_unconsumed_body(self) -> None:
            # Structural HTTP/1.1 keep-alive framing: consume or close unread request bodies
            # before emitting any response so leftover bytes cannot corrupt the next request.
            if getattr(self, "_body_consumed", False):
                return
            self._body_consumed = True
            headers = getattr(self, "headers", None)
            if headers is None:
                return
            if headers.get("Transfer-Encoding"):
                self._force_close()
                return
            raw_len = headers.get("Content-Length")
            if not raw_len:
                return
            try:
                length = int(raw_len)
            except ValueError:
                self._force_close()
                return
            if length < 0 or length > self._MAX_DRAIN_BYTES:
                self._force_close()
                return
            if length == 0:
                return
            try:
                drained = self.rfile.read(length)
            except OSError:
                self._force_close()
                return
            if len(drained) < length:
                self._force_close()

        def end_headers(self) -> None:
            self._drain_unconsumed_body()
            super().end_headers()

        def log_message(self, format: str, *args) -> None:
            # Never log request bodies (passwords) or noisy static polling.
            return

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            body = self._read_request_body()
            if not body:
                return {}
            return json.loads(body.decode("utf-8"))

        def _serve_file_with_range(
            self, path: Path, mime: str, download_name: str | None = None
        ) -> None:
            if not path.exists():
                self._send_json({"error": "File not found"}, 404)
                return
            total = path.stat().st_size
            range_hdr = self.headers.get("Range")
            start = 0
            end = total - 1
            status = 200

            if range_hdr and range_hdr.startswith("bytes="):
                spec = range_hdr[6:].split(",", 1)[0].strip()
                if "-" in spec:
                    s_str, e_str = spec.split("-", 1)
                    try:
                        if s_str == "" and e_str:
                            suffix = int(e_str)
                            start = max(0, total - suffix)
                        else:
                            start = int(s_str) if s_str else 0
                            end = int(e_str) if e_str else total - 1
                        if start >= total or start > end:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{total}")
                            self.end_headers()
                            return
                        end = min(end, total - 1)
                        status = 206
                    except ValueError:
                        pass

            length = max(0, end - start + 1) if total > 0 else 0
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "private, max-age=3600")
            if download_name:
                safe_name = download_name.replace('"', "")
                self.send_header("Content-Disposition", f'inline; filename="{safe_name}"')
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.end_headers()

            if length == 0:
                return
            with path.open("rb") as fh:
                fh.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = fh.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError):
                        self.close_connection = True
                        break
                    remaining -= len(chunk)

        def _resolve_vdir(self, qs: dict[str, list[str]]) -> tuple[Path | None, bool]:
            vault_id = (
                qs.get("vault", [""])[0] or self.headers.get("X-Vault-Id") or ""
            ).strip() or None
            try:
                return app.resolve_vault_dir(vault_id), True
            except LookupError as exc:
                self._send_json({"error": str(exc)}, 404)
                return None, False

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)

            if path == "/api/locations":
                return self._handle_locations()
            if path == "/api/network":
                return self._handle_network()
            if path == "/api/settings":
                return self._handle_settings_get()
            if path == "/api/annotations":
                return self._handle_annotations_list(qs)
            if path == "/api/contextual-ai/context":
                return self._handle_contextual_ai_context(qs)
            if path == "/api/calendar/event.ics":
                return self._handle_calendar_event_ics(qs)
            if path == "/api/locations/move/status":
                return self._send_json(app.mover.status())
            if path == "/api/status":
                return self._handle_status(qs)
            if path == "/api/sources":
                return self._handle_sources(qs)
            if path == "/api/backups/check":
                return self._handle_backups_check(qs)
            if path == "/api/snapshots":
                return self._handle_snapshots(qs)
            if path == "/api/desktop-sync/status":
                return self._handle_desktop_sync_status(qs)
            if path == "/api/storage/maintenance":
                return self._handle_storage_maintenance(qs)
            if path == "/api/fs/list":
                return self._handle_fs_list(qs)
            if path == "/api/import/status":
                return self._handle_import_status(qs)
            if path == "/api/chats":
                return self._handle_list_chats(qs)
            if path.startswith("/api/chats/") and path.endswith("/info"):
                jid = unquote(path[len("/api/chats/") : -len("/info")])
                return self._handle_chat_info(jid, qs)
            if path.startswith("/api/chats/") and path.endswith("/media"):
                jid = unquote(path[len("/api/chats/") : -len("/media")])
                return self._handle_chat_media(jid, qs)
            if path.startswith("/api/chats/") and path.endswith("/starred"):
                jid = unquote(path[len("/api/chats/") : -len("/starred")])
                return self._handle_chat_starred(jid, qs)
            if path.startswith("/api/chats/") and path.endswith("/messages"):
                jid = unquote(path[len("/api/chats/") : -len("/messages")])
                return self._handle_get_messages(jid, qs)
            if path.startswith("/api/chats/") and path.endswith("/thread-enrichments"):
                jid = unquote(path[len("/api/chats/") : -len("/thread-enrichments")])
                return self._handle_chat_thread_enrichments(jid, qs)
            if path == "/api/enrich/status":
                return self._handle_enrich_status(qs)
            if path == "/api/faces/status":
                return self._handle_faces_status(qs)
            if path == "/api/photos-sync/status":
                return self._handle_photos_sync_status(qs)
            if path.startswith("/api/photos-sync/asset-thumb/"):
                return self._handle_photos_sync_asset_thumb(path, qs)
            if path == "/api/media":
                return self._handle_media_gallery(qs)
            if path == "/api/media/ignored-chats":
                return self._handle_media_ignored_chats_get(qs)
            if path == "/api/people":
                return self._handle_people_list(qs)
            # Must precede /api/people/<uuid>/media so "media" is never parsed as a UUID.
            if path == "/api/people/media":
                return self._handle_people_media(qs)
            if path.startswith("/api/people/") and path.endswith("/media"):
                puuid = unquote(path[len("/api/people/") : -len("/media")]).strip("/")
                return self._handle_person_media(puuid, qs)
            if path.startswith("/api/media/") and path.endswith("/faces"):
                sha = unquote(path[len("/api/media/") : -len("/faces")]).strip("/")
                return self._handle_media_faces(sha, qs)
            if path == "/api/enrichments/receipts":
                return self._handle_enrichments_receipts(qs)
            if path == "/api/enrichments/actions":
                return self._handle_enrichments_actions(qs)
            if path == "/api/enrichments/minutes":
                return self._handle_enrichments_minutes(qs)
            if path == "/api/enrichments/topics":
                return self._handle_enrichments_topics(qs)
            if path.startswith("/api/enrichments/topics/"):
                topic_id = unquote(path[len("/api/enrichments/topics/") :]).strip("/")
                return self._handle_enrichments_topic_detail(topic_id, qs)
            if path == "/api/enrichments/profiles":
                return self._handle_enrichments_profiles(qs)
            if path == "/api/search":
                return self._handle_search(qs)
            if path == "/api/export/cleanup-checklist":
                return self._handle_export_checklist(qs)
            if path.startswith("/media/"):
                sha = path[len("/media/") :].split(".", 1)[0]
                return self._handle_media(sha, qs)

            # Static web UI assets.
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            if ".." in rel:
                return self._send_json({"error": "Forbidden"}, 403)
            target = (WEB_DIR / rel).resolve()
            if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
                target = WEB_DIR / "index.html"
            static_mimes = {
                ".html": "text/html",
                ".css": "text/css",
                ".js": "application/javascript",
                ".json": "application/json",
                ".svg": "image/svg+xml",
                ".png": "image/png",
            }
            if target.name == "manifest.json":
                mime = "application/manifest+json"
            else:
                mime = static_mimes.get(target.suffix.lower()) or mimetypes.guess_type(str(target))[0]
            raw = target.read_bytes()
            self.send_response(200)
            needs_utf8 = (mime or "").startswith(("text/", "application/javascript", "application/json", "application/manifest+json"))
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}" + ("; charset=utf-8" if needs_utf8 else ""))
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)

            if path == "/api/locations/add":
                return self._handle_locations_add()
            if path == "/api/locations/select":
                return self._handle_locations_select()
            if path == "/api/locations/remove":
                return self._handle_locations_remove()
            if path == "/api/locations/move":
                return self._handle_locations_move()
            if path == "/api/locations/move/cancel":
                app.mover.cancel()
                return self._send_json({"ok": True})
            if path == "/api/fs/mkdir":
                return self._handle_fs_mkdir()
            if path == "/api/import":
                return self._handle_import_start(qs)
            if path == "/api/sources/add":
                return self._handle_sources_add(qs)
            if path == "/api/import/cancel":
                return self._handle_import_cancel(qs)
            if path == "/api/desktop-sync/sync":
                return self._handle_desktop_sync_run(qs)
            if path == "/api/desktop-sync/config":
                return self._handle_desktop_sync_config(qs)
            if path == "/api/settings":
                return self._handle_settings_post()
            if path == "/api/annotations":
                return self._handle_annotations_create(qs)
            if path == "/api/contextual-ai/run":
                return self._handle_contextual_ai_run(qs)
            if path == "/api/enrich/run":
                return self._handle_enrich_run(qs)
            if path == "/api/enrich/cancel":
                return self._handle_enrich_cancel(qs)
            if path == "/api/faces/test-connection":
                return self._handle_faces_test_connection(qs)
            if path == "/api/faces/sync-photos":
                return self._handle_faces_sync_photos(qs)
            if path == "/api/faces/scan":
                return self._handle_faces_scan(qs)
            if path == "/api/faces/cancel":
                return self._handle_faces_cancel(qs)
            if path == "/api/photos-sync/sync":
                return self._handle_photos_sync_start(qs)
            if path == "/api/photos-sync/visual-scan":
                return self._handle_photos_sync_visual_scan(qs)
            if path == "/api/photos-sync/visual-scan/cancel":
                return self._handle_photos_sync_visual_scan_cancel(qs)
            if path == "/api/photos-sync/test-library":
                return self._handle_photos_sync_test_library(qs)
            if path == "/api/photos-sync/libraries":
                return self._handle_photos_sync_libraries(qs)
            if path == "/api/photos-sync/open-asset":
                return self._handle_photos_sync_open_asset(qs)
            if path == "/api/media/triage":
                return self._handle_media_triage(qs)
            if path == "/api/media/ignored-chats":
                return self._handle_media_ignored_chats_post(qs)
            if path.startswith("/api/people/") and path.endswith("/priority"):
                puuid = unquote(path[len("/api/people/") : -len("/priority")]).strip("/")
                return self._handle_person_priority(puuid, qs)
            if path == "/api/media/save-to-photos":
                return self._handle_media_save_to_photos(qs)
            if path == "/api/media/save-to-photos/cancel":
                return self._handle_media_save_to_photos_cancel(qs)
            if path == "/api/media/export-folder":
                return self._handle_media_export_folder(qs)
            return self._send_json({"error": "Not found"}, 404)

        def do_PUT(self) -> None:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)

            if path.startswith("/api/annotations/"):
                raw_id = path[len("/api/annotations/") :].strip("/")
                return self._handle_annotations_update(raw_id, qs)
            return self._send_json({"error": "Not found"}, 404)

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)

            if path.startswith("/api/annotations/"):
                raw_id = path[len("/api/annotations/") :].strip("/")
                return self._handle_annotations_delete(raw_id, qs)
            return self._send_json({"error": "Not found"}, 404)

        def _resolve_registered_target(self, body: dict[str, Any]) -> tuple[Path | None, bool]:
            raw_id = (body.get("id") or "").strip()
            raw_path = (body.get("path") or "").strip()
            if raw_id:
                target = app.registry.resolve_id(raw_id)
                if target is None:
                    self._send_json({"error": f"Unknown location id: {raw_id}"}, 404)
                    return None, False
                return target, True
            if raw_path:
                target = canonical_path(raw_path)
                if target not in app.registry.list_paths():
                    self._send_json({"error": f"Location is not registered: {target}"}, 404)
                    return None, False
                return target, True
            self._send_json({"error": "id or path is required."}, 400)
            return None, False

        def _handle_network(self) -> None:
            addr = self.server.server_address
            host = str(addr[0])
            port = int(addr[1])
            self._send_json(
                {
                    "bind_host": host,
                    "port": port,
                    "network_enabled": host in ("0.0.0.0", "::", ""),
                    "local_url": f"http://127.0.0.1:{port}",
                    "lan_urls": [f"http://{ip}:{port}" for ip in discover_network_ips()],
                    "ffmpeg_available": bool(find_ffmpeg()),
                }
            )

        def _handle_locations(self) -> None:
            locs, accts = app.list_inspected_locations()
            active = app.registry.active_path()
            self._send_json(
                {
                    "active_location": str(active) if active is not None else None,
                    "active_location_id": location_id_for_path(active) if active is not None else None,
                    "locations": locs,
                    "accounts": accts,
                    "move": app.mover.status(),
                }
            )

        def _handle_locations_add(self) -> None:
            body = self._read_json()
            raw_path = (body.get("path") or "").strip()
            if not raw_path:
                return self._send_json({"error": "path is required."}, 400)
            create_if_missing = bool(body.get("create_if_missing", True))
            set_active = bool(body.get("set_active", True))
            target = canonical_path(raw_path)
            if target.exists() and not target.is_dir():
                return self._send_json({"error": f"Path exists and is not a directory: {target}"}, 400)
            if not target.exists():
                if not create_if_missing:
                    return self._send_json({"error": f"Directory does not exist: {target}"}, 400)
                try:
                    target.mkdir(parents=True, exist_ok=True)
                    chmod_private(target, is_dir=True)
                except OSError as exc:
                    return self._send_json({"error": str(exc)}, 400)
            added = app.registry.add(target, set_active=set_active)
            locs, accts = app.list_inspected_locations()
            active = app.registry.active_path()
            loc_id = location_id_for_path(added)
            loc_info = next((l for l in locs if l["id"] == loc_id), inspect_location(added, active_path=active))
            self._send_json(
                {
                    "ok": True,
                    "location": loc_info,
                    "locations": locs,
                    "accounts": accts,
                }
            )

        def _handle_locations_select(self) -> None:
            body = self._read_json()
            target, ok = self._resolve_registered_target(body)
            if not ok or target is None:
                return
            selected = app.registry.select(target)
            locs, _ = app.list_inspected_locations()
            loc_id = location_id_for_path(selected)
            loc_info = next((l for l in locs if l["id"] == loc_id), inspect_location(selected, active_path=selected))
            self._send_json(
                {
                    "ok": True,
                    "active_location": str(selected),
                    "location": loc_info,
                }
            )

        def _handle_locations_remove(self) -> None:
            body = self._read_json()
            target, ok = self._resolve_registered_target(body)
            if not ok or target is None:
                return
            if app.is_vault_busy(target) or app.mover.is_busy(target):
                return self._send_json({"error": "Location is currently busy with an active job."}, 409)
            new_active = app.registry.remove(target)
            locs, accts = app.list_inspected_locations()
            self._send_json(
                {
                    "ok": True,
                    "active_location": str(new_active) if new_active is not None else None,
                    "locations": locs,
                    "accounts": accts,
                }
            )

        def _handle_locations_move(self) -> None:
            body = self._read_json()
            src_id = (body.get("source_id") or "").strip()
            src_path = (body.get("source_path") or "").strip()
            dest_raw = (body.get("dest_path") or "").strip()
            if not dest_raw:
                return self._send_json({"error": "dest_path is required."}, 400)
            if src_id:
                source_dir = app.registry.resolve_id(src_id)
                if source_dir is None:
                    return self._send_json({"error": f"Unknown source_id: {src_id}"}, 404)
            elif src_path:
                source_dir = canonical_path(src_path)
            else:
                source_dir = app.vault_dir
                if source_dir is None:
                    return self._send_json({"error": "No active vault location to move."}, 400)

            merge = bool(body.get("merge", False))
            remove_source = bool(body.get("remove_source", True))
            force_copy = bool(body.get("force_copy", False))
            try:
                move_status = app.mover.start(
                    source_dir,
                    Path(dest_raw),
                    registry=app.registry,
                    merge=merge,
                    remove_source=remove_source,
                    check_busy_fn=app.is_vault_busy,
                    force_copy=force_copy,
                )
            except MoveConflictError as exc:
                payload = {"error": str(exc), **exc.payload}
                return self._send_json(payload, 409)
            except (ValueError, PermissionError) as exc:
                return self._send_json({"error": str(exc)}, 400)
            self._send_json({"ok": True, "move": move_status})

        def _handle_fs_mkdir(self) -> None:
            body = self._read_json()
            parent_raw = (body.get("parent") or "").strip()
            name_raw = body.get("name")
            if not parent_raw:
                return self._send_json({"error": "parent is required."}, 400)
            if not isinstance(name_raw, str):
                return self._send_json({"error": "name is required."}, 400)
            name = name_raw.strip()
            if (
                not name
                or name in (".", "..")
                or "/" in name_raw
                or "\\" in name_raw
                or "\x00" in name_raw
                or ".." in name_raw
            ):
                return self._send_json({"error": "Invalid directory name."}, 400)
            parent = canonical_path(parent_raw)
            if not parent.is_dir():
                return self._send_json({"error": f"Parent directory not found: {parent}"}, 400)
            new_dir = parent / name
            try:
                new_dir.mkdir(parents=False, exist_ok=True)
                chmod_private(new_dir, is_dir=True)
            except OSError as exc:
                return self._send_json({"error": str(exc)}, 400)
            self._send_json({"ok": True, "path": str(new_dir)})

        def _handle_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            locs, accts = app.list_inspected_locations()
            active = app.registry.active_path()
            active_id = location_id_for_path(active) if active is not None else None
            imp = app.get_importer(vdir)
            imp_status = imp.status() if imp is not None else dict(_IDLE_IMPORT_STATUS)
            move_status = app.mover.status()

            odir = app.overlay_dir_for(vdir)
            if vdir is None or not vdir.is_dir() or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "ok": True,
                        "needs_location": vdir is None,
                        "vault_online": bool(vdir is not None and vdir.is_dir()),
                        "vault_has_data": False,
                        "vault_dir": str(vdir) if vdir is not None else None,
                        "active_location_id": active_id,
                        "locations_count": len(locs),
                        "accounts_count": len(accts),
                        "account_jid": None,
                        "account_phone": None,
                        "chats": 0,
                        "messages": 0,
                        "vault_messages": 0,
                        "live_messages": 0,
                        "desktop_only_messages": 0,
                        "storage": dict(_EMPTY_STORAGE),
                        "latest_backup": None,
                        "import": imp_status,
                        "move": move_status,
                    }
                )

            with LayeredVaultReader(vdir, odir) as reader:
                counts = reader.status_counts()
                if reader.has_main:
                    assert reader.main_conn is not None
                    latest_backup, _, vault_totals = query_storage_breakdown(
                        reader.main_conn, reminder_days=app.reminder_days()
                    )
                else:
                    latest_backup, vault_totals = None, dict(_EMPTY_STORAGE)
                acct_jid = counts["account_jid"]

            chat_count = int(counts["chats"] or 0)
            sources_count = int(counts["sources_count"] or 0)
            self._send_json(
                {
                    "ok": True,
                    "needs_location": False,
                    "vault_online": True,
                    "vault_has_data": (chat_count > 0 or sources_count > 0),
                    "vault_dir": str(vdir),
                    "active_location_id": active_id,
                    "locations_count": len(locs),
                    "accounts_count": len(accts),
                    "account_jid": acct_jid,
                    "account_phone": format_phone_from_jid(acct_jid),
                    "chats": chat_count,
                    "messages": counts["messages"],
                    "vault_messages": counts["vault_messages"],
                    "live_messages": counts["live_messages"],
                    "desktop_only_messages": counts["desktop_only_messages"],
                    "storage": vault_totals,
                    "latest_backup": latest_backup,
                    "import": imp_status,
                    "move": move_status,
                }
            )

        def _handle_backups_check(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json(
                    {
                        "backups": [],
                        "unimported_count": 0,
                        "checked_at": dt.datetime.now(tz=dt.timezone.utc).isoformat(),
                    }
                )
            self._send_json(check_watched_backups(vdir))

        def _handle_snapshots(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json(
                    {
                        "snapshot_count": 0,
                        "total_raw_bytes": 0,
                        "pack_bytes": 0,
                        "index_bytes": 0,
                        "total_disk_bytes": 0,
                        "saved_bytes": 0,
                        "dedup_pct": 0.0,
                        "snapshots": [],
                    }
                )
            self._send_json(snapshot_storage_summary(vdir))

        def _handle_desktop_sync_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                info = discover_whatsapp_desktop()
                return self._send_json(
                    {
                        **info,
                        "enabled": False,
                        "interval_s": DEFAULT_SYNC_INTERVAL_S,
                        "syncing": False,
                        "last_sync_at": None,
                        "last_result": None,
                        "last_error": None,
                        "last_error_code": None,
                        "backup_reminder_days": app.reminder_days(),
                        "needs_location": True,
                    }
                )
            mgr = app.get_desktop_sync(vdir)
            assert mgr is not None
            payload = mgr.status()
            payload["backup_reminder_days"] = app.reminder_days()
            self._send_json(payload)

        def _handle_desktop_sync_run(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No active vault location selected."}, 400)
            mgr = app.get_desktop_sync(vdir)
            assert mgr is not None
            try:
                res = mgr.sync_now(force=True)
            except AccountMismatchError as exc:
                return self._send_json({"ok": False, "error": str(exc), "code": "account_mismatch"}, 409)
            except PermissionError as exc:
                return self._send_json({"ok": False, "error": str(exc), "code": "permission_denied"}, 403)
            except FileNotFoundError as exc:
                return self._send_json({"ok": False, "error": str(exc), "code": "not_found"}, 404)
            except Exception as exc:
                return self._send_json({"ok": False, "error": str(exc), "code": "error"}, 500)
            if res.get("skipped") in ("busy", "syncing"):
                return self._send_json({**res, "error": "Vault is busy with another import or sync."}, 409)
            self._send_json(res)

        def _handle_desktop_sync_config(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No active vault location selected."}, 400)
            try:
                body = self._read_json()
            except Exception:
                return self._send_json({"error": "Invalid JSON body."}, 400)
            if "enabled" not in body or not isinstance(body["enabled"], bool):
                return self._send_json({"error": "'enabled' boolean is required."}, 400)
            interval_s: int | None = None
            if "interval_s" in body and body["interval_s"] is not None:
                try:
                    interval_s = int(body["interval_s"])
                except (TypeError, ValueError):
                    return self._send_json({"error": "'interval_s' must be an integer."}, 400)
            mgr = app.get_desktop_sync(vdir)
            assert mgr is not None
            status = mgr.set_enabled(body["enabled"], interval_s=interval_s)
            if app.settings is not None:
                app.settings.update(desktop_auto_sync=body["enabled"])
            status["backup_reminder_days"] = app.reminder_days()
            self._send_json(status)

        def _handle_storage_maintenance(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            rdays = app.reminder_days()
            if vdir is None or not (vdir / "vault.sqlite").is_file():
                return self._send_json(
                    {
                        "latest_backup": None,
                        "backup_age_days": None,
                        "reminder_days": rdays,
                        "backup_stale": False,
                        "dedup": {
                            "total_media_refs": 0,
                            "unique_blobs": 0,
                            "duplicate_refs": 0,
                            "logical_bytes": 0,
                            "physical_bytes": 0,
                            "saved_bytes": 0,
                            "top_duplicates": [],
                        },
                    }
                )
            conn = connect_vault(vdir, readonly=True)
            try:
                stats = query_maintenance_stats(conn, reminder_days=rdays)
            finally:
                conn.close()
            self._send_json(stats)

        def _handle_import_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            imp = app.get_importer(vdir)
            self._send_json(imp.status() if imp is not None else dict(_IDLE_IMPORT_STATUS))

        def _handle_import_cancel(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            imp = app.get_importer(vdir)
            if imp is not None:
                imp.cancel()
            self._send_json({"ok": True})

        def _handle_sources(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            empty_snap_summary = {
                "snapshot_count": 0,
                "total_raw_bytes": 0,
                "pack_bytes": 0,
                "index_bytes": 0,
                "total_disk_bytes": 0,
                "saved_bytes": 0,
                "dedup_pct": 0.0,
            }
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "vault_account_phone": None,
                        "sources": [],
                        "breakdown": empty_source_breakdown(),
                        "snapshots_summary": empty_snap_summary,
                        "needs_location": vdir is None,
                    }
                )
            sources = []
            vault_acct_jid: str | None = None
            snap_summary = snapshot_storage_summary(vdir)
            snap_by_source_id: dict[str, dict[str, Any]] = {}
            for snap in snap_summary.get("snapshots", []):
                sid_key = snap.get("source_id")
                if sid_key and sid_key not in snap_by_source_id:
                    snap_by_source_id[str(sid_key)] = {
                        "snapshot_id": snap.get("snapshot_id"),
                        "parent_id": snap.get("parent_id"),
                        "chain_depth": int(snap.get("chain_depth") or 0),
                        "pack_bytes": int(snap.get("pack_bytes") or 0),
                        "total_raw_bytes": int(snap.get("total_raw_bytes") or 0),
                        "saved_bytes": int(snap.get("saved_bytes") or 0),
                        "dedup_pct": float(snap.get("dedup_pct") or 0.0),
                        "pack_algo": snap.get("pack_algo"),
                        "created_at": snap.get("created_at"),
                    }
            snapshots_summary = {
                "snapshot_count": int(snap_summary.get("snapshot_count") or 0),
                "total_raw_bytes": int(snap_summary.get("total_raw_bytes") or 0),
                "pack_bytes": int(snap_summary.get("pack_bytes") or 0),
                "index_bytes": int(snap_summary.get("index_bytes") or 0),
                "total_disk_bytes": int(snap_summary.get("total_disk_bytes") or 0),
                "saved_bytes": int(snap_summary.get("saved_bytes") or 0),
                "dedup_pct": float(snap_summary.get("dedup_pct") or 0.0),
            }

            with LayeredVaultReader(vdir, odir) as reader:
                breakdown = reader.source_breakdown()
                if reader.has_main:
                    assert reader.main_conn is not None
                    conn = reader.main_conn
                    vault_acct_jid = get_vault_account_jid(conn)
                    src_rows = conn.execute(
                        """
                        SELECT source_id, label, source_type, uri, is_encrypted,
                               device_name, device_udid, snapshot_date, account_jid, ingested_at
                        FROM sources
                        ORDER BY COALESCE(snapshot_date, ingested_at) DESC, ingested_at DESC
                        """
                    ).fetchall()
                    msg_counts = dict(
                        conn.execute(
                            "SELECT source_id, COUNT(*) FROM messages WHERE source_id IS NOT NULL GROUP BY source_id"
                        ).fetchall()
                    )
                    idx_counts = dict(
                        conn.execute(
                            "SELECT source_id, COUNT(*) FROM backup_file_index GROUP BY source_id"
                        ).fetchall()
                    )
                    blob_stats = {
                        str(r[0]): (int(r[1] or 0), int(r[2] or 0))
                        for r in conn.execute(
                            "SELECT source_id, COUNT(*), COALESCE(SUM(size), 0) FROM media_blobs WHERE source_id IS NOT NULL GROUP BY source_id"
                        ).fetchall()
                    }

                    for r in src_rows:
                        d = dict(r)
                        sid = d["source_id"]
                        b_cnt, b_bytes = blob_stats.get(str(sid), (0, 0))
                        d["account_phone"] = format_phone_from_jid(d.get("account_jid"))
                        d["is_encrypted"] = bool(d["is_encrypted"])
                        d["message_count"] = int(msg_counts.get(sid, 0))
                        d["indexed_files"] = int(idx_counts.get(sid, 0))
                        d["media_blobs_count"] = b_cnt
                        d["media_blobs_bytes"] = b_bytes
                        d["snapshot"] = snap_by_source_id.get(str(sid))

                        # Fast non-correlated JOIN matching ImportManager's exact pending file set (SSOT).
                        pend_row = conn.execute(
                            """
                            SELECT COUNT(*), COALESCE(SUM(b.size), 0)
                            FROM backup_file_index b
                            JOIN (
                                SELECT DISTINCT media_rel_path AS rel
                                FROM messages
                                WHERE media_rel_path IS NOT NULL AND media_sha256 IS NULL
                                UNION
                                SELECT DISTINCT avatar_rel_path AS rel
                                FROM chats
                                WHERE avatar_rel_path IS NOT NULL AND avatar_sha256 IS NULL
                            ) p ON p.rel = b.relative_path
                            WHERE b.source_id = ? AND b.domain = ?
                            """,
                            (sid, WA_SHARED_DOMAIN),
                        ).fetchone()
                        d["pending_media_files"] = int(pend_row[0] or 0)
                        d["pending_media_bytes"] = int(pend_row[1] or 0)
                        sources.append(d)

                if reader.has_live:
                    assert reader.overlay_conn is not None
                    lconn = reader.overlay_conn
                    l_rows = lconn.execute(
                        """
                        SELECT source_id, label, source_type, uri, is_encrypted,
                               device_name, device_udid, snapshot_date, account_jid, ingested_at
                        FROM sources
                        ORDER BY ingested_at DESC
                        """
                    ).fetchall()
                    l_msg_cnt = int(lconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
                    l_blob_row = lconn.execute(
                        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM media_blobs"
                    ).fetchone()
                    l_blob_cnt = int(l_blob_row[0] or 0)
                    l_blob_bytes = int(l_blob_row[1] or 0)
                    for r in l_rows:
                        d = dict(r)
                        if vault_acct_jid is None and d.get("account_jid"):
                            vault_acct_jid = str(d["account_jid"])
                        d["account_phone"] = format_phone_from_jid(d.get("account_jid"))
                        d["is_encrypted"] = False
                        d["message_count"] = l_msg_cnt
                        d["indexed_files"] = 0
                        d["media_blobs_count"] = l_blob_cnt
                        d["media_blobs_bytes"] = l_blob_bytes
                        d["snapshot"] = None
                        d["pending_media_files"] = 0
                        d["pending_media_bytes"] = 0
                        sources.append(d)

            self._send_json(
                {
                    "vault_account_phone": format_phone_from_jid(vault_acct_jid),
                    "sources": sources,
                    "breakdown": breakdown,
                    "snapshots_summary": snapshots_summary,
                }
            )

        def _handle_fs_list(self, qs: dict[str, list[str]]) -> None:
            raw_path = (qs.get("path", [""])[0] or "").strip()
            target = Path(raw_path).expanduser().resolve() if raw_path else Path.home().resolve()
            if not target.is_dir():
                return self._send_json({"error": f"Directory not found: {target}"}, 400)

            mobilesync_dir = (
                Path.home() / "Library" / "Application Support" / "MobileSync" / "Backup"
            ).resolve()
            quick_candidates = [
                ("MobileSync Backups", Path.home() / "Library" / "Application Support" / "MobileSync" / "Backup"),
                ("Mounted Volumes", Path("/Volumes")),
                ("Home", Path.home()),
            ]
            quick_roots = [
                {"label": lbl, "path": str(p.resolve())}
                for lbl, p in quick_candidates
                if p.is_dir()
            ]

            in_mobilesync = target == mobilesync_dir or mobilesync_dir in target.parents
            is_backup = (target / "Manifest.plist").is_file() and (target / "Manifest.db").is_file()

            entries: list[dict[str, Any]] = []
            try:
                children = sorted(target.iterdir(), key=lambda p: p.name.lower())
            except PermissionError:
                return self._send_json({"error": f"Permission denied: {target}"}, 403)

            for child in children:
                if not child.is_dir():
                    continue
                if child.name.startswith(".") and not in_mobilesync:
                    continue
                child_is_backup = (
                    (child / "Manifest.plist").is_file() and (child / "Manifest.db").is_file()
                )
                entry: dict[str, Any] = {
                    "name": child.name,
                    "path": str(child),
                    "is_backup": child_is_backup,
                }
                if child_is_backup:
                    meta = read_backup_metadata(child)
                    for k in ("device_name", "is_encrypted", "last_backup_date"):
                        if k in meta:
                            entry[k] = meta[k]
                entries.append(entry)

            parent_str = str(target.parent) if target.parent != target else None
            self._send_json(
                {
                    "path": str(target),
                    "parent": parent_str,
                    "is_backup": is_backup,
                    "quick_roots": quick_roots,
                    "entries": entries,
                }
            )

        def _handle_sources_add(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No active vault location selected."}, 400)
            if app.mover.is_busy(vdir):
                return self._send_json({"error": "Vault location is currently being moved."}, 409)
            body = self._read_json()
            uri = (body.get("uri") or "").strip()
            label = body.get("label")
            password = body.get("password")
            auto_import_media = bool(body.get("auto_import_media", False))
            if not uri:
                return self._send_json({"error": "uri is required."}, 400)
            imp = app.get_importer(vdir) if auto_import_media else None
            try:
                res = ingest_from_backup_uri(
                    vdir,
                    source_uri=uri,
                    password=password,
                    label=label,
                    auto_import_media=auto_import_media,
                    importer=imp,
                    overlay_dir=app.overlay_dir_for(vdir),
                )
            except WrongPasswordError as exc:
                return self._send_json({"error": str(exc)}, 401)
            except AccountMismatchError as exc:
                matching_location = None
                if exc.backup_account_jid:
                    cur_id = location_id_for_path(vdir)
                    locs, _ = app.list_inspected_locations()
                    for loc in locs:
                        if loc.get("account_jid") == exc.backup_account_jid and loc.get("id") != cur_id:
                            matching_location = loc
                            break
                return self._send_json(
                    {
                        "error": str(exc),
                        "code": "account_mismatch",
                        "backup_account_jid": exc.backup_account_jid,
                        "backup_account_phone": format_phone_from_jid(exc.backup_account_jid),
                        "vault_account_jid": exc.vault_account_jid,
                        "vault_account_phone": format_phone_from_jid(exc.vault_account_jid),
                        "matching_location": matching_location,
                    },
                    409,
                )
            except (FileNotFoundError, ValueError, RuntimeError) as exc:
                return self._send_json({"error": str(exc)}, 400)
            finally:
                del password
            self._send_json(res)

        def _handle_import_start(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No active vault location selected."}, 400)
            if app.mover.is_busy(vdir):
                return self._send_json({"error": "Vault location is currently being moved."}, 409)
            imp = app.get_importer(vdir)
            assert imp is not None
            body = self._read_json()
            source_id = body.get("source_id") or ""
            password = body.get("password")
            scope = body.get("scope") or "all"
            chat_jid = body.get("chat_jid")
            chat_jids = body.get("chat_jids")
            if not source_id:
                return self._send_json({"error": "source_id is required."}, 400)
            try:
                res = imp.start(
                    source_id=source_id,
                    password=password,
                    scope=scope,
                    chat_jid=chat_jid,
                    chat_jids=chat_jids,
                )
            except WrongPasswordError as exc:
                return self._send_json({"error": str(exc)}, 401)
            except LookupError as exc:
                return self._send_json({"error": str(exc)}, 404)
            except RuntimeError as exc:
                return self._send_json({"error": str(exc)}, 409)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            finally:
                del password
            self._send_json(res)

        def _handle_list_chats(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "chats": [],
                        "total": 0,
                        "needs_location": vdir is None,
                        "latest_backup": None,
                        "storage": dict(_EMPTY_STORAGE),
                    }
                )
            q = (qs.get("q", [""])[0] or "").strip().lower()
            storage_status_filter = (qs.get("storage_status", [""])[0] or "").strip()
            type_filter = (qs.get("type", [""])[0] or "").strip()
            has_media = qs.get("has_media", [""])[0] == "1"
            inactive_raw = (qs.get("inactive_months", [""])[0] or "").strip()
            sort = (qs.get("sort", ["last_post_desc"])[0] or "last_post_desc").strip()

            cutoff_ts: float | None = None
            if inactive_raw:
                try:
                    months = float(inactive_raw)
                    if months > 0:
                        cutoff_ts = time.time() - months * SECONDS_PER_MONTH
                except ValueError:
                    pass

            with LayeredVaultReader(vdir, odir) as reader:
                rows, last_msg_map = reader.list_chats(visible_message_sql)
                last_msg_rows = list(last_msg_map.values())
                if reader.has_main:
                    assert reader.main_conn is not None
                    latest_backup, breakdown_map, vault_totals = query_storage_breakdown(
                        reader.main_conn, reminder_days=app.reminder_days()
                    )
                else:
                    latest_backup, breakdown_map, vault_totals = None, {}, dict(_EMPTY_STORAGE)
                chat_jids_for_res: set[str] = set()
                jids_for_res: set[str] = set()
                for r in rows:
                    if r.get("chat_type") == "dm":
                        jids_for_res.add(str(r["chat_jid"]))
                    if r.get("creator_jid"):
                        jids_for_res.add(str(r["creator_jid"]))
                    if r.get("owner_jid"):
                        jids_for_res.add(str(r["owner_jid"]))
                for lm in last_msg_rows:
                    chat_jids_for_res.add(str(lm["chat_jid"]))
                    if lm.get("sender_jid"):
                        jids_for_res.add(str(lm["sender_jid"]))
                resolver = reader.identity_resolver(jids=jids_for_res, chat_jids=chat_jids_for_res)
                last_msg_mentions_list = resolver.resolve_tokens_batch(
                    [(r["chat_jid"], [r.get("text"), r.get("caption")]) for r in last_msg_rows]
                )
                last_msg_mentions = {
                    str(r["chat_jid"]): m_map
                    for r, m_map in zip(last_msg_rows, last_msg_mentions_list)
                    if m_map
                }

            out = []
            for r in rows:
                _attach_storage_breakdown(r, breakdown_map)
                r["canonical_jid"] = resolver.canonical_jid(r["chat_jid"])
                if r.get("chat_type") == "dm":
                    dm_res = resolver.resolve(r["chat_jid"], fallback_name=r.get("display_name"))
                    r["display_name"] = dm_res["display_name"]
                    r["phone_number"] = dm_res["phone_number"]
                else:
                    r["phone_number"] = None
                if r.get("creator_jid"):
                    cr_res = resolver.resolve(r["creator_jid"])
                    r["creator_name"] = cr_res["display_name"]
                    r["creator_jid"] = cr_res["canonical_jid"]
                else:
                    r["creator_name"] = None
                if r.get("owner_jid"):
                    ow_res = resolver.resolve(r["owner_jid"])
                    r["owner_name"] = ow_res["display_name"]
                    r["owner_jid"] = ow_res["canonical_jid"]
                else:
                    r["owner_name"] = None
                lm = last_msg_map.get(r["chat_jid"])
                r["last_message_preview"] = (
                    _format_last_message_preview(
                        lm,
                        r["chat_type"],
                        last_msg_mentions.get(r["chat_jid"]),
                        resolver=resolver,
                    )
                    if lm
                    else ""
                )
                if (
                    q
                    and q not in (r["display_name"] or "").lower()
                    and q not in (r["chat_jid"] or "").lower()
                    and q not in (r["canonical_jid"] or "").lower()
                    and q not in (r["phone_number"] or "").lower()
                ):
                    continue
                if storage_status_filter and r["storage_status"] != storage_status_filter:
                    continue
                if type_filter and r["chat_type"] != type_filter:
                    continue
                if has_media and (r["on_computer_count"] + r["new_on_iphone_count"]) == 0 and int(r["media_count"] or 0) == 0:
                    continue
                if cutoff_ts is not None and r["last_post_ts"] is not None and float(r["last_post_ts"]) >= cutoff_ts:
                    continue
                out.append(r)

            status_rank_map = {
                "safe_to_clear": 0,
                "needs_import": 1,
                "vault_only": 2,
                "text_only": 3,
            }
            base_sort_keys = {
                "name": lambda x: (x["display_name"] or "").lower(),
                "type": lambda x: (x["chat_type"] or "", (x["display_name"] or "").lower()),
                "last_post": lambda x: (x["last_post_ts"] or 0.0, x["chat_jid"]),
                "on_computer": lambda x: (
                    x["on_computer_bytes"],
                    x["on_computer_count"],
                    (x["display_name"] or "").lower(),
                ),
                "overlap": lambda x: (
                    x["overlap_bytes"],
                    x["overlap_count"],
                    (x["display_name"] or "").lower(),
                ),
                "new_backup": lambda x: (
                    x["new_on_iphone_bytes"],
                    x["new_on_iphone_count"],
                    (x["display_name"] or "").lower(),
                ),
                "vault_only": lambda x: (
                    x["vault_only_bytes"],
                    x["vault_only_count"],
                    (x["display_name"] or "").lower(),
                ),
                "status": lambda x: (
                    status_rank_map.get(x["storage_status"], 99),
                    x["overlap_bytes"],
                    (x["display_name"] or "").lower(),
                ),
                "posts": lambda x: (x["post_count"] or 0, x["on_computer_bytes"]),
            }
            sort_aliases = {"new_iphone": "new_backup", "media": "on_computer"}
            if sort.endswith("_asc"):
                sort_col, reverse = sort[:-4], False
            elif sort.endswith("_desc"):
                sort_col, reverse = sort[:-5], True
            else:
                sort_col, reverse = sort, True
            sort_col = sort_aliases.get(sort_col, sort_col)
            key_fn = base_sort_keys.get(sort_col)
            if key_fn is None:
                key_fn, reverse = base_sort_keys["last_post"], True
            out.sort(key=key_fn, reverse=reverse)
            self._send_json(
                {
                    "chats": out,
                    "total": len(out),
                    "latest_backup": latest_backup,
                    "storage": vault_totals,
                }
            )

        def _handle_chat_info(self, chat_jid: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            with LayeredVaultReader(vdir, odir) as reader:
                chat = reader.get_chat(chat_jid)
                if not chat:
                    return self._send_json({"error": "Chat not found."}, 404)
                if reader.has_main:
                    assert reader.main_conn is not None
                    latest_backup, breakdown_map, _ = query_storage_breakdown(reader.main_conn)
                else:
                    latest_backup, breakdown_map = None, {}
                _attach_storage_breakdown(chat, breakdown_map)

                latest_sid = latest_backup["source_id"] if latest_backup else None
                counts, media_preview, member_rows_raw = reader.get_chat_info_data(
                    chat_jid, latest_sid, visible_message_sql
                )
                primary_conn = reader._active_conn()

                if chat["chat_type"] == "group":
                    member_rows = [
                        {
                            "member_jid": mr["member_jid"],
                            "gm_name": mr["display_name"],
                            "member_tag": mr["member_tag"],
                            "is_admin": mr["is_admin"],
                            "is_active": mr["is_active"],
                        }
                        for mr in member_rows_raw
                    ]
                    info_jids = {chat_jid}
                    if chat.get("creator_jid"):
                        info_jids.add(str(chat["creator_jid"]))
                    if chat.get("owner_jid"):
                        info_jids.add(str(chat["owner_jid"]))
                    for mr in member_rows:
                        info_jids.add(str(mr["member_jid"]))
                    resolver = reader.identity_resolver(jids=info_jids, chat_jids=[chat_jid])

                    chat["canonical_jid"] = resolver.canonical_jid(chat_jid)
                    chat["phone_number"] = None
                    if chat.get("creator_jid"):
                        cr_res = resolver.resolve(chat["creator_jid"])
                        chat["creator_name"] = cr_res["display_name"]
                        chat["creator_jid"] = cr_res["canonical_jid"]
                    else:
                        chat["creator_name"] = None
                    if chat.get("owner_jid"):
                        ow_res = resolver.resolve(chat["owner_jid"])
                        chat["owner_name"] = ow_res["display_name"]
                        chat["owner_jid"] = ow_res["canonical_jid"]
                    else:
                        chat["owner_name"] = None

                    payload: dict[str, Any] = {
                        "chat": chat,
                        "latest_backup": latest_backup,
                        "counts": counts,
                        "media_preview": media_preview,
                    }
                    msg_counts = dict(
                        primary_conn.execute(
                            "SELECT sender_jid, COUNT(*) FROM messages "
                            "WHERE chat_jid = ? AND sender_jid IS NOT NULL GROUP BY sender_jid",
                            (chat_jid,),
                        ).fetchall()
                    )
                    if reader.has_main and reader.has_live:
                        assert reader.main_conn is not None
                        for sj, sc in reader.main_conn.execute(
                            """
                            SELECT lm.sender_jid, COUNT(*)
                            FROM live.messages lm
                            LEFT JOIN messages m
                                ON m.chat_jid = lm.chat_jid AND m.stanza_id = lm.stanza_id
                            WHERE lm.chat_jid = ? AND lm.sender_jid IS NOT NULL AND m.id IS NULL
                            GROUP BY lm.sender_jid
                            """,
                            (chat_jid,),
                        ).fetchall():
                            msg_counts[sj] = int(msg_counts.get(sj, 0)) + int(sc or 0)
                    dm_jids = {r[0] for r in primary_conn.execute("SELECT chat_jid FROM chats WHERE chat_type = 'dm'")}
                    if reader.has_main and reader.has_live and reader.overlay_conn is not None:
                        dm_jids.update(r[0] for r in reader.overlay_conn.execute("SELECT chat_jid FROM chats WHERE chat_type = 'dm'"))
                    profile_jids = sorted(
                        {
                            j
                            for mr in member_rows
                            for j in (str(mr["member_jid"]), resolver.canonical_jid(str(mr["member_jid"])))
                            if j
                        }
                    )
                    profiles: dict[str, tuple[str | None, str | None]] = {}
                    for idx in range(0, len(profile_jids), 500):
                        chunk = profile_jids[idx : idx + 500]
                        ph = ",".join("?" for _ in chunk)
                        if reader.has_main and reader.has_live and reader.overlay_conn is not None:
                            for pr in reader.overlay_conn.execute(
                                f"SELECT jid, about_text, avatar_sha256 FROM contacts WHERE jid IN ({ph})",
                                chunk,
                            ).fetchall():
                                profiles[str(pr["jid"])] = (pr["about_text"], pr["avatar_sha256"])
                        for pr in primary_conn.execute(
                            f"SELECT jid, about_text, avatar_sha256 FROM contacts WHERE jid IN ({ph})",
                            chunk,
                        ).fetchall():
                            key = str(pr["jid"])
                            prev = profiles.get(key) or (None, None)
                            profiles[key] = (pr["about_text"] or prev[0], pr["avatar_sha256"] or prev[1])
                    members = []
                    for mr in member_rows:
                        mjid = str(mr["member_jid"])
                        m_res = resolver.resolve(mjid, chat_jid=chat_jid, group_display=mr["gm_name"])
                        canon_mjid = m_res["canonical_jid"]
                        c_prof = profiles.get(canon_mjid or "") or (None, None)
                        o_prof = profiles.get(mjid) or (None, None)
                        msg_cnt = int(msg_counts.get(mjid, 0))
                        if canon_mjid and canon_mjid != mjid:
                            msg_cnt += int(msg_counts.get(canon_mjid, 0))
                        members.append(
                            {
                                "member_jid": mjid,
                                "canonical_jid": canon_mjid,
                                "display_name": m_res["display_name"],
                                "member_tag": mr["member_tag"],
                                "is_lid": m_res["is_unresolved_lid"],
                                "push_name": m_res["push_name"],
                                "phone_number": m_res["phone_number"],
                                "about_text": c_prof[0] or o_prof[0],
                                "avatar_sha256": c_prof[1] or o_prof[1],
                                "is_admin": bool(mr["is_admin"]),
                                "is_active": bool(mr["is_active"]),
                                "message_count": msg_cnt,
                                "has_dm": mjid in dm_jids,
                            }
                        )
                    members.sort(
                        key=lambda m: (not m["is_admin"], not m["is_active"], -m["message_count"], (m["display_name"] or "").lower())
                    )
                    payload["members"] = members
                else:
                    info_jids = {chat_jid}
                    if chat.get("creator_jid"):
                        info_jids.add(str(chat["creator_jid"]))
                    if chat.get("owner_jid"):
                        info_jids.add(str(chat["owner_jid"]))
                    resolver = reader.identity_resolver(jids=info_jids)
                    dm_res = resolver.resolve(chat_jid, fallback_name=chat.get("display_name"))
                    canon_jid = dm_res["canonical_jid"]
                    chat["canonical_jid"] = canon_jid
                    chat["display_name"] = dm_res["display_name"]
                    chat["phone_number"] = dm_res["phone_number"]
                    if chat.get("creator_jid"):
                        cr_res = resolver.resolve(chat["creator_jid"])
                        chat["creator_name"] = cr_res["display_name"]
                        chat["creator_jid"] = cr_res["canonical_jid"]
                    else:
                        chat["creator_name"] = None
                    if chat.get("owner_jid"):
                        ow_res = resolver.resolve(chat["owner_jid"])
                        chat["owner_name"] = ow_res["display_name"]
                        chat["owner_jid"] = ow_res["canonical_jid"]
                    else:
                        chat["owner_name"] = None
                    payload = {
                        "chat": chat,
                        "latest_backup": latest_backup,
                        "counts": counts,
                        "media_preview": media_preview,
                    }
                    c_canon = (
                        primary_conn.execute(
                            "SELECT about_text, avatar_sha256 FROM contacts WHERE jid = ?",
                            (canon_jid,),
                        ).fetchone()
                        if canon_jid
                        else None
                    )
                    c_orig = (
                        primary_conn.execute(
                            "SELECT about_text, avatar_sha256 FROM contacts WHERE jid = ?",
                            (chat_jid,),
                        ).fetchone()
                        if canon_jid != chat_jid
                        else c_canon
                    )
                    payload["contact"] = {
                        "jid": chat_jid,
                        "canonical_jid": canon_jid,
                        "display_name": dm_res["display_name"],
                        "push_name": dm_res["push_name"],
                        "phone_number": dm_res["phone_number"],
                        "about_text": (
                            (c_canon["about_text"] if c_canon else None)
                            or (c_orig["about_text"] if c_orig else None)
                        ),
                        "avatar_sha256": (
                            (c_canon["avatar_sha256"] if c_canon else None)
                            or (c_orig["avatar_sha256"] if c_orig else None)
                            or chat.get("avatar_sha256")
                        ),
                    }
                    lookup_jids = [chat_jid] if (not canon_jid or canon_jid == chat_jid) else [chat_jid, canon_jid]
                    lj_ph = ",".join("?" for _ in lookup_jids)
                    payload["shared_groups"] = [
                        dict(r)
                        for r in primary_conn.execute(
                            f"""
                            SELECT DISTINCT c.chat_jid, c.display_name, c.post_count, c.avatar_sha256, gm.is_admin, gm.is_active
                            FROM group_members gm
                            JOIN chats c ON c.chat_jid = gm.chat_jid
                            WHERE gm.member_jid IN ({lj_ph})
                            ORDER BY c.last_post_ts DESC
                            """,
                            lookup_jids,
                        ).fetchall()
                    ]
            self._send_json(payload)

        def _handle_chat_media(self, chat_jid: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            tab = (qs.get("tab", ["media"])[0] or "media").strip()
            if tab not in ("media", "links", "docs"):
                return self._send_json({"error": f"Invalid tab: {tab}"}, 400)
            limit = min(500, max(1, int(qs.get("limit", ["120"])[0])))
            offset = max(0, int(qs.get("offset", ["0"])[0]))
            person_uuid = (qs.get("person_uuid", [""])[0] or "").strip() or None

            with LayeredVaultReader(vdir, odir) as reader:
                if not reader.get_chat(chat_jid):
                    return self._send_json({"error": "Chat not found."}, 404)
                items, total = reader.get_chat_media(
                    chat_jid, tab, limit, offset, person_uuid=person_uuid
                )
                resolver = reader.identity_resolver(
                    jids=[it.get("sender_jid") for it in items],
                    chat_jids=[chat_jid],
                )
                token_inputs = [
                    (
                        chat_jid,
                        [it.get("link_summary"), it.get("text"), it.get("caption")]
                        if tab == "links"
                        else [it.get("caption")],
                    )
                    for it in items
                ]
                item_mentions = resolver.resolve_tokens_batch(token_inputs)
                for d, m_map in zip(items, item_mentions):
                    raw_sjid = d.pop("sender_jid", None)
                    d["sender_name"] = (
                        "You"
                        if d.get("is_from_me")
                        else resolver.resolve(
                            raw_sjid,
                            chat_jid=chat_jid,
                            fallback_name=d.get("sender_name"),
                        )["display_name"]
                    )
                    if tab == "links":
                        caption_val = d.pop("caption", None)
                        m = _URL_RE.search(d.get("text") or "") or _URL_RE.search(caption_val or "")
                        d["url"] = m.group(0) if m else None
                    if m_map:
                        d["mentions"] = m_map

            self._send_json(
                {
                    "tab": tab,
                    "items": items,
                    "total": total,
                    "has_more": (offset + len(items)) < total,
                }
            )

        def _handle_chat_starred(self, chat_jid: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            limit = min(500, max(1, int(qs.get("limit", ["120"])[0])))
            offset = max(0, int(qs.get("offset", ["0"])[0]))
            with LayeredVaultReader(vdir, odir) as reader:
                if not reader.get_chat(chat_jid):
                    return self._send_json({"error": "Chat not found."}, 404)
                items, total = reader.get_chat_starred(chat_jid, limit, offset, visible_message_sql)
                resolver = reader.identity_resolver(
                    jids=[it.get("sender_jid") for it in items],
                    chat_jids=[chat_jid],
                )
                item_mentions = resolver.resolve_tokens_batch(
                    [(chat_jid, [it.get("text"), it.get("caption")]) for it in items]
                )
                for it, m_map in zip(items, item_mentions):
                    raw_sjid = it.pop("sender_jid", None)
                    it["sender_name"] = (
                        "You"
                        if it.get("is_from_me")
                        else resolver.resolve(
                            raw_sjid,
                            chat_jid=chat_jid,
                            fallback_name=it.get("sender_name"),
                        )["display_name"]
                    )
                    if m_map:
                        it["mentions"] = m_map
            self._send_json(
                {
                    "items": items,
                    "total": total,
                    "has_more": (offset + len(items)) < total,
                }
            )

        def _handle_get_messages(self, chat_jid: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            limit = min(300, max(1, int(qs.get("limit", ["80"])[0])))
            before_id = qs.get("before_id", [None])[0]
            after_id = qs.get("after_id", [None])[0]
            around_stanza = qs.get("around_stanza_id", [None])[0]
            q = (qs.get("q", [""])[0] or "").strip()

            with LayeredVaultReader(vdir, odir) as reader:
                chat = reader.get_chat(chat_jid)
                if not chat:
                    return self._send_json({"error": "Chat not found."}, 404)
                if reader.has_main:
                    assert reader.main_conn is not None
                    _, breakdown_map, _ = query_storage_breakdown(reader.main_conn)
                else:
                    breakdown_map = {}
                _attach_storage_breakdown(chat, breakdown_map)

                res = reader.get_messages(
                    chat_jid,
                    limit=limit,
                    before_id=before_id,
                    after_id=after_id,
                    around_stanza=around_stanza,
                    q=q,
                    visible_sql_fn=visible_message_sql,
                    fts_escape_fn=_fts_escape_query,
                )
                if res is None:
                    return self._send_json({"error": "Quoted message not found in chat."}, 404)
                rows, has_more_before, has_more_after = res

                parsed_extras: list[dict[str, Any] | None] = []
                all_jids: set[str] = set()
                if chat.get("chat_type") == "dm":
                    all_jids.add(chat_jid)
                if chat.get("creator_jid"):
                    all_jids.add(str(chat["creator_jid"]))
                if chat.get("owner_jid"):
                    all_jids.add(str(chat["owner_jid"]))
                for r in rows:
                    if r["sender_jid"]:
                        all_jids.add(str(r["sender_jid"]))
                    if r["quoted_sender_jid"]:
                        all_jids.add(str(r["quoted_sender_jid"]))
                    raw_extra = r["extra_json"]
                    extra = json.loads(raw_extra) if raw_extra else None
                    parsed_extras.append(extra)
                    if isinstance(extra, dict):
                        for rx in extra.get("reactions") or []:
                            if not rx.get("from_me") and rx.get("sender_jid"):
                                all_jids.add(str(rx["sender_jid"]))
                        poll_obj = extra.get("poll")
                        if isinstance(poll_obj, dict):
                            for opt in poll_obj.get("options") or []:
                                for vj in opt.get("voters") or []:
                                    if vj:
                                        all_jids.add(str(vj))

                resolver = reader.identity_resolver(jids=all_jids, chat_jids=[chat_jid])
                chat["canonical_jid"] = resolver.canonical_jid(chat_jid)
                if chat.get("chat_type") == "dm":
                    dm_res = resolver.resolve(chat_jid, fallback_name=chat.get("display_name"))
                    chat["display_name"] = dm_res["display_name"]
                    chat["phone_number"] = dm_res["phone_number"]
                else:
                    chat["phone_number"] = None
                if chat.get("creator_jid"):
                    cr_res = resolver.resolve(chat["creator_jid"])
                    chat["creator_name"] = cr_res["display_name"]
                    chat["creator_jid"] = cr_res["canonical_jid"]
                else:
                    chat["creator_name"] = None
                if chat.get("owner_jid"):
                    ow_res = resolver.resolve(chat["owner_jid"])
                    chat["owner_name"] = ow_res["display_name"]
                    chat["owner_jid"] = ow_res["canonical_jid"]
                else:
                    chat["owner_name"] = None

                msgs = []
                mention_inputs: list[tuple[str | None, list[str | None]]] = []
                for r, extra in zip(rows, parsed_extras):
                    d = dict(r)
                    raw_sender_jid = d.get("sender_jid")
                    if d.get("is_from_me"):
                        d["sender_name"] = "You"
                        d["sender_jid"] = resolver.canonical_jid(raw_sender_jid)
                    else:
                        s_res = resolver.resolve(
                            raw_sender_jid,
                            chat_jid=chat_jid,
                            fallback_name=d.get("sender_name"),
                        )
                        d["sender_name"] = s_res["display_name"]
                        d["sender_jid"] = s_res["canonical_jid"]

                    raw_q_jid = d.get("quoted_sender_jid")
                    d["quoted_sender_jid"] = resolver.canonical_jid(raw_q_jid)
                    if d.get("quoted_stanza_id") or raw_q_jid or d.get("quoted_preview"):
                        if d.get("quoted_is_from_me"):
                            q_sender = "You"
                        else:
                            q_sender = resolver.resolve(
                                raw_q_jid,
                                chat_jid=chat_jid,
                                fallback_name=d.get("quoted_resolved_sender"),
                            )["display_name"]
                        q_exists = d.get("quoted_row_id") is not None
                        q_msg_type = d.get("quoted_msg_type")
                        if q_exists:
                            # Derive quote text structurally from the joined parent row.
                            if q_msg_type in (1, 2, 11, 15):
                                q_text = d.get("quoted_caption") or d.get("quoted_text") or None
                            elif q_msg_type == 8:
                                q_text = d.get("quoted_caption") or d.get("quoted_media_filename") or None
                            else:
                                q_text = (
                                    d.get("quoted_text")
                                    or d.get("quoted_caption")
                                    or clean_quoted_preview(d.get("quoted_preview"))
                                )
                        else:
                            q_text = clean_quoted_preview(d.get("quoted_preview"))
                        d["quote"] = {
                            "stanza_id": d.get("quoted_stanza_id"),
                            "sender_name": q_sender,
                            "preview": q_text,
                            "exists": q_exists,
                            "msg_type": q_msg_type,
                            "media_sha256": d.get("quoted_media_sha256"),
                        }
                    else:
                        d["quote"] = None
                    for k in (
                        "quoted_row_id",
                        "quoted_resolved_sender",
                        "quoted_is_from_me",
                        "quoted_text",
                        "quoted_caption",
                        "quoted_msg_type",
                        "quoted_media_sha256",
                        "quoted_media_filename",
                    ):
                        d.pop(k, None)
                    d.pop("extra_json", None)
                    if isinstance(extra, dict):
                        reactions = extra.get("reactions")
                        if isinstance(reactions, list):
                            groups_map: dict[str, dict[str, Any]] = {}
                            for rx in reactions:
                                if rx.get("from_me"):
                                    sname = "You"
                                else:
                                    rx_res = resolver.resolve(rx.get("sender_jid"), chat_jid=chat_jid)
                                    sname = rx_res["display_name"]
                                    if rx.get("sender_jid"):
                                        rx["sender_jid"] = rx_res["canonical_jid"]
                                rx["sender_name"] = sname
                                emoji = rx.get("emoji") or ""
                                if emoji:
                                    grp = groups_map.setdefault(
                                        emoji,
                                        {
                                            "emoji": emoji,
                                            "count": 0,
                                            "senders": [],
                                            "reacted_by_me": False,
                                        },
                                    )
                                    grp["count"] += 1
                                    if sname not in grp["senders"]:
                                        grp["senders"].append(sname)
                                    if rx.get("from_me"):
                                        grp["reacted_by_me"] = True
                            extra["reaction_groups"] = list(groups_map.values())
                        poll_obj = extra.get("poll")
                        if isinstance(poll_obj, dict):
                            for opt in poll_obj.get("options") or []:
                                voter_names = ["You"] if opt.get("voted_by_me") else []
                                seen_voters: set[str] = set()
                                canon_voters: list[str] = []
                                for vj in opt.get("voters") or []:
                                    if not vj:
                                        continue
                                    v_res = resolver.resolve(str(vj), chat_jid=chat_jid)
                                    canon_vj = v_res["canonical_jid"] or str(vj)
                                    if canon_vj in seen_voters:
                                        continue
                                    seen_voters.add(canon_vj)
                                    canon_voters.append(canon_vj)
                                    voter_names.append(v_res["display_name"])
                                if "voters" in opt and isinstance(opt["voters"], list):
                                    opt["voters"] = canon_voters
                                opt["voter_names"] = voter_names
                    d["extra"] = extra
                    mention_inputs.append(
                        (
                            chat_jid,
                            [
                                d.get("text"),
                                d.get("caption"),
                                d["quote"].get("preview") if d.get("quote") else None,
                            ],
                        )
                    )
                    msgs.append(d)

                msg_mentions = resolver.resolve_tokens_batch(mention_inputs)
                for d, m_map in zip(msgs, msg_mentions):
                    if m_map:
                        d["mentions"] = m_map

                media_shas = [str(d["media_sha256"]) for d in msgs if d.get("media_sha256")]
                if media_shas:
                    enr_map = reader.get_enrichments_for_shas(media_shas)
                    for d in msgs:
                        sha = d.get("media_sha256")
                        if sha and sha in enr_map:
                            d["enrichments"] = enr_map[sha]

            self._send_json(
                {
                    "chat": chat,
                    "messages": msgs,
                    "has_more_before": has_more_before,
                    "has_more_after": has_more_after,
                }
            )

        def _handle_search(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"results": []})
            raw_q = (qs.get("q", [""])[0] or "").strip()
            limit = min(100, max(1, int(qs.get("limit", ["40"])[0])))
            fts_q = _fts_escape_query(raw_q)
            if not fts_q:
                return self._send_json({"results": []})
            with LayeredVaultReader(vdir, odir) as reader:
                results = reader.search(fts_q, limit, visible_message_sql, raw_query=raw_q)
                search_jids: set[str] = set()
                search_chats: set[str] = set()
                for d in results:
                    search_chats.add(str(d["chat_jid"]))
                    if d.get("chat_type") == "dm":
                        search_jids.add(str(d["chat_jid"]))
                    if d.get("sender_jid"):
                        search_jids.add(str(d["sender_jid"]))
                resolver = reader.identity_resolver(jids=search_jids, chat_jids=search_chats)
                mention_inputs = [
                    (d.get("chat_jid"), [d.get("text"), d.get("caption")])
                    for d in results
                ]
                search_mentions = resolver.resolve_tokens_batch(mention_inputs)
                for d, m_map in zip(results, search_mentions):
                    raw_sjid = d.pop("sender_jid", None)
                    ctype = d.pop("chat_type", None)
                    if ctype == "dm":
                        d["chat_name"] = resolver.resolve(
                            d["chat_jid"],
                            fallback_name=d.get("chat_name"),
                        )["display_name"]
                    d["sender_name"] = (
                        "You"
                        if d.get("is_from_me")
                        else (
                            ""
                            if d.get("window_key") and not raw_sjid and not d.get("sender_name")
                            else resolver.resolve(
                                raw_sjid,
                                chat_jid=d.get("chat_jid"),
                                fallback_name=d.get("sender_name"),
                            )["display_name"]
                        )
                    )
                    if m_map:
                        d["mentions"] = m_map
                    d.pop("media_sha256", None)
            self._send_json({"results": results})

        def _parse_query_limit(self, qs: dict[str, list[str]], default: int, max_limit: int = 500) -> int:
            raw = (qs.get("limit", [str(default)])[0] or str(default)).strip()
            try:
                val = int(raw)
            except ValueError:
                val = default
            return min(max_limit, max(1, val))

        def _handle_chat_thread_enrichments(self, chat_jid: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            task = (qs.get("task", [""])[0] or "").strip() or None
            window_key = (qs.get("window_key", [""])[0] or "").strip() or None
            with LayeredVaultReader(vdir, odir) as reader:
                if not reader.get_chat(chat_jid):
                    return self._send_json({"error": "Chat not found."}, 404)
                payload = reader.get_thread_enrichments(chat_jid, task=task, window_key=window_key)
            self._send_json(payload)

        def _handle_enrichments_receipts(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "has_enrich": False,
                        "total": 0,
                        "chats": [],
                        "currencies": [],
                        "topics": [],
                        "items": [],
                    }
                )
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            topic_id = (qs.get("topic_id", [""])[0] or "").strip() or None
            window_key = (qs.get("window_key", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            currency = (qs.get("currency", [""])[0] or "").strip() or None
            category = (qs.get("category", [""])[0] or "").strip() or None
            sort = (qs.get("sort", [""])[0] or "").strip() or "date_desc"
            limit = self._parse_query_limit(qs, 200, 500)
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.list_receipts(
                    chat_jid=chat_jid,
                    topic_id=topic_id,
                    window_key=window_key,
                    q=q,
                    currency=currency,
                    category=category,
                    sort=sort,
                    limit=limit,
                )
            self._send_json(payload)

        def _handle_enrichments_actions(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "has_enrich": False,
                        "total": 0,
                        "counts_by_kind": {"event": 0, "task": 0, "reminder": 0},
                        "chats": [],
                        "topics": [],
                        "items": [],
                    }
                )
            kind = (qs.get("kind", [""])[0] or "").strip() or None
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            topic_id = (qs.get("topic_id", [""])[0] or "").strip() or None
            window_key = (qs.get("window_key", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            sort = (qs.get("sort", [""])[0] or "").strip() or "date_asc"
            limit = self._parse_query_limit(qs, 200, 500)
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.list_actions(
                    kind=kind,
                    chat_jid=chat_jid,
                    topic_id=topic_id,
                    window_key=window_key,
                    q=q,
                    sort=sort,
                    limit=limit,
                )
            self._send_json(payload)

        def _handle_enrichments_minutes(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"has_enrich": False, "total": 0, "items": []})
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            window_key = (qs.get("window_key", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            limit = self._parse_query_limit(qs, 100, 500)
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.list_minutes(
                    chat_jid=chat_jid,
                    window_key=window_key,
                    q=q,
                    limit=limit,
                )
            self._send_json(payload)

        def _handle_enrichments_topics(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "has_enrich": False,
                        "total": 0,
                        "multi_chat_count": 0,
                        "linked_chats_count": 0,
                        "profiled_chats_count": 0,
                        "counts_by_kind": {},
                        "items": [],
                    }
                )
            kind = (qs.get("kind", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            engine = (qs.get("engine", [""])[0] or "").strip() or None
            sort = (qs.get("sort", [""])[0] or "").strip() or "default"
            limit = self._parse_query_limit(qs, 200, 500)
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.list_topics(
                    engine=engine,
                    kind=kind,
                    q=q,
                    sort=sort,
                    limit=limit,
                )
            self._send_json(payload)

        def _handle_enrichments_topic_detail(self, topic_id: str, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            if not topic_id:
                return self._send_json({"error": "Topic not found"}, 404)
            engine = (qs.get("engine", [""])[0] or "").strip() or None
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.get_topic_detail(topic_id, engine=engine)
            if payload is None:
                return self._send_json({"error": "Topic not found"}, 404)
            self._send_json(payload)

        def _handle_enrichments_profiles(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json(
                    {
                        "has_enrich": False,
                        "total": 0,
                        "counts_by_relevance": {
                            "high": 0,
                            "medium": 0,
                            "low": 0,
                            "noise": 0,
                        },
                        "counts_by_category": {},
                        "items": [],
                    }
                )
            relevance = (qs.get("relevance", [""])[0] or "").strip() or None
            category = (qs.get("category", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            engine = (qs.get("engine", [""])[0] or "").strip() or None
            sort = (qs.get("sort", [""])[0] or "").strip() or "default"
            limit = self._parse_query_limit(qs, 300, 500)
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.list_chat_profiles(
                    engine=engine,
                    relevance=relevance,
                    category=category,
                    q=q,
                    sort=sort,
                    limit=limit,
                )
            self._send_json(payload)

        def _handle_export_checklist(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None or not (vdir / "vault.sqlite").is_file():
                return self._send_json({"error": "No initialized vault at location."}, 404)
            inactive_raw = (qs.get("inactive_months", [""])[0] or "").strip()
            cutoff_ts: float | None = None
            if inactive_raw:
                try:
                    months = float(inactive_raw)
                    if months > 0:
                        cutoff_ts = time.time() - months * SECONDS_PER_MONTH
                except ValueError:
                    pass

            conn = connect_vault(vdir, readonly=True)
            try:
                all_rows = [dict(r) for r in conn.execute("SELECT * FROM chats")]
                latest_backup, breakdown_map, _ = query_storage_breakdown(conn)
                dm_jids = [r["chat_jid"] for r in all_rows if r.get("chat_type") == "dm"]
                resolver = IdentityResolver(conn, jids=dm_jids)
            finally:
                conn.close()

            rows = []
            for r in all_rows:
                _attach_storage_breakdown(r, breakdown_map)
                if r.get("chat_type") == "dm":
                    r["display_name"] = resolver.resolve(
                        r["chat_jid"], fallback_name=r.get("display_name")
                    )["display_name"]
                if r["storage_status"] != "safe_to_clear":
                    continue
                if cutoff_ts is not None and r["last_post_ts"] is not None and float(r["last_post_ts"]) >= cutoff_ts:
                    continue
                rows.append(r)

            rows.sort(key=lambda x: (-x["overlap_bytes"], -x["overlap_count"], x["chat_jid"]))
            snap_label = (
                latest_backup.get("snapshot_date") or (latest_backup.get("ingested_at") or "")[:10]
                if latest_backup
                else "none"
            )
            total_reclaimable = sum(r["overlap_bytes"] for r in rows)
            total_gb = total_reclaimable / (1024 ** 3)
            lines = ["# WhatsApp iPhone Cleanup Checklist", ""]
            lines.append(
                f"Latest backup snapshot: **{snap_label}** · "
                f"Safe-to-clear chats: **{len(rows)}** "
                f"(reclaimable on iPhone: **{total_gb:.2f} GB** / **{_format_bytes(total_reclaimable)}**)"
            )
            lines.append("")
            for r in rows:
                lines.append(
                    f"- [ ] **{r['display_name']}** ({r['chat_type']}, last post {_format_date(r['last_post_ts'])}, "
                    f"safe to clear: **{r['overlap_count']}** file(s), **{_format_bytes(r['overlap_bytes'])}**)"
                )
            raw = "\n".join(lines).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="whatsapp-cleanup-checklist.md"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle_media(self, sha256: str, qs: dict[str, list[str]]) -> None:
            if not _SHA256_RE.match(sha256):
                return self._send_json({"error": "Invalid media hash"}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            with LayeredVaultReader(vdir, odir) as reader:
                found = reader.find_media_blob(sha256)
            if not found:
                return self._send_json({"error": "Media not extracted"}, 404)
            blob, file_path, cache_base = found
            mime = blob["mime"] or "application/octet-stream"

            # When an external read-only preview overlay_dir is configured, keep derived cache out of vdir.
            def _cache_target() -> Path:
                return (
                    odir
                    if (app.overlay_dir is not None and odir is not None and odir != resolve_overlay_dir(vdir))
                    else cache_base
                )

            if qs.get("thumb", [""])[0] == "1" and (
                (blob["ext"] or "").lower() in _VIDEO_EXTS or mime.startswith("video/")
            ):
                thumb_path = app.ensure_video_thumb(sha256, file_path, vault_dir=_cache_target())
                if not thumb_path:
                    return self._send_json({"error": "Thumbnail unavailable"}, 404)
                file_path = thumb_path
                mime = "image/jpeg"
                return self._serve_file_with_range(file_path, mime)

            compat = qs.get("compat", [""])[0]
            if compat == "m4a" and (blob["ext"] in (".opus", ".ogg") or "ogg" in mime):
                m4a = app.ensure_m4a_compat(sha256, file_path, vault_dir=_cache_target())
                if m4a:
                    file_path = m4a
                    mime = "audio/mp4"
            return self._serve_file_with_range(file_path, mime)

        def _handle_settings_get(self) -> None:
            assert app.settings is not None
            self._send_json(app.settings.to_public_dict())

        def _handle_settings_post(self) -> None:
            assert app.settings is not None
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            allowed_fields = (
                "bind_mode",
                "port",
                "open_browser_on_launch",
                "desktop_auto_sync",
                "backup_reminder_days",
                "ai_provider",
                "ai_base_url",
                "ai_model",
                "ai_allow_cloud",
                "reminders_shortcut_name",
                "enrich_auto_fast",
                "enrich_auto_deep",
                "enrich_active_days",
                "enrich_idle_seconds",
                "enrich_coalesce_seconds",
                "enrich_fast_vlm_enabled",
                "enrich_fast_vlm_lookback_days",
                "enrich_fast_vlm_max_blobs",
                "enrich_vlm_backfill_enabled",
                "face_enrich_enabled",
                "face_photos_source_mode",
                "face_photos_ssh_host",
                "face_photos_library_path",
                "face_match_threshold",
                "face_match_margin",
                "face_scan_scope_days",
                "photos_libraries",
                "photos_sync_enabled",
                "photos_sync_interval_s",
                "photos_import_album",
            )
            updates: dict[str, Any] = {}
            for key in allowed_fields:
                if key in body and body[key] is not None:
                    updates[key] = body[key]
            if "ai_api_key" in body and body["ai_api_key"] is not None:
                updates["ai_api_key"] = body["ai_api_key"]

            prev_face_threshold = app.settings.face_match_threshold
            prev_face_margin = app.settings.face_match_margin
            try:
                app.settings.update(**updates)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            face_thresholds_changed = (
                app.settings.face_match_threshold != prev_face_threshold
                or app.settings.face_match_margin != prev_face_margin
            )
            face_auto_changed = (
                "face_enrich_enabled" in updates or "face_scan_scope_days" in updates
            )
            if (
                any(k.startswith("enrich_") for k in updates)
                or face_thresholds_changed
                or face_auto_changed
            ):
                try:
                    active_vdir = app.resolve_vault_dir(None)
                except LookupError:
                    active_vdir = None
                if active_vdir is not None:
                    if any(k.startswith("enrich_") for k in updates):
                        mgr = app.get_enrich_manager(active_vdir)
                        if mgr is not None:
                            mgr.invalidate_counts()
                        if (
                            app._start_auto_enrich
                            and (
                                "enrich_auto_fast" in updates
                                or "enrich_auto_deep" in updates
                                or "enrich_active_days" in updates
                            )
                            and (
                                app.settings.enrich_auto_fast
                                or app.settings.enrich_auto_deep == "idle_ac"
                            )
                        ):
                            app._notify_vault_changed(active_vdir, "settings")
                    if app._start_auto_enrich and face_auto_changed and app.settings.face_enrich_enabled:
                        app._notify_vault_changed(active_vdir, "settings")
                    if face_thresholds_changed:
                        fmgr = app.get_face_sync_manager(active_vdir)
                        if fmgr is not None:
                            fmgr.rematch_now(app.settings)
                    if any(k.startswith("photos_") for k in updates):
                        pmgr = app.get_photos_sync_manager(active_vdir)
                        if pmgr is not None:
                            pmgr.notify_vault_changed("settings", settings=app.settings)
            self._send_json(app.settings.to_public_dict())

        def _handle_annotations_list(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"annotations": []})
            target_type = (qs.get("target_type", [""])[0] or "").strip() or None
            target_key = (qs.get("target_key", [""])[0] or "").strip() or None
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            limit = self._parse_query_limit(qs, 100, 500)
            try:
                rows = list_user_annotations(
                    vdir,
                    target_type=target_type,
                    target_key=target_key,
                    chat_jid=chat_jid,
                    q=q,
                    limit=limit,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            self._send_json({"annotations": rows})

        def _handle_annotations_create(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)
            try:
                created = create_user_annotation(
                    vdir,
                    target_type=body.get("target_type") or "",
                    target_key=body.get("target_key") or "",
                    note_text=body.get("note_text") or "",
                    chat_jid=body.get("chat_jid"),
                    kind=body.get("kind") or "context",
                    tags=body.get("tags"),
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            app._notify_vault_changed(vdir, "annotation")
            self._send_json(created, status=201)

        def _handle_annotations_update(self, raw_id: str, qs: dict[str, list[str]]) -> None:
            try:
                annot_id = int(raw_id)
            except ValueError:
                return self._send_json({"error": "Invalid annotation id."}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)
            try:
                updated = update_user_annotation(
                    vdir,
                    annot_id,
                    note_text=body.get("note_text") if "note_text" in body else None,
                    kind=body.get("kind") if "kind" in body else None,
                    tags=body.get("tags") if "tags" in body else None,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            if updated is None:
                return self._send_json({"error": "Annotation not found."}, 404)
            app._notify_vault_changed(vdir, "annotation")
            self._send_json(updated, status=200)

        def _handle_annotations_delete(self, raw_id: str, qs: dict[str, list[str]]) -> None:
            try:
                annot_id = int(raw_id)
            except ValueError:
                return self._send_json({"error": "Invalid annotation id."}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            deleted = delete_user_annotation(vdir, annot_id)
            if not deleted:
                return self._send_json({"error": "Annotation not found."}, 404)
            app._notify_vault_changed(vdir, "annotation")
            self._send_json({"ok": True, "deleted": True, "id": annot_id}, status=200)

        def _handle_contextual_ai_context(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            target_type = (qs.get("target_type", [""])[0] or "").strip()
            target_key = (qs.get("target_key", [""])[0] or "").strip()
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            stanza_id = (qs.get("stanza_id", [""])[0] or "").strip() or None
            window_key = (qs.get("window_key", [""])[0] or "").strip() or None
            sha256 = (qs.get("sha256", [""])[0] or "").strip() or None
            engine = (qs.get("engine", [""])[0] or "").strip() or None
            try:
                with LayeredVaultReader(vdir, odir) as reader:
                    ctx = resolve_target_context(
                        reader,
                        vdir,
                        target_type=target_type,
                        target_key=target_key,
                        chat_jid=chat_jid,
                        stanza_id=stanza_id,
                        window_key=window_key,
                        sha256=sha256,
                        engine=engine,
                    )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)

            assert app.settings is not None
            s = app.settings
            is_cloud = (
                s.ai_provider == "openai-compatible"
                and bool(str(s.ai_base_url or "").strip())
                and not is_loopback_url(s.ai_base_url)
            )
            payload = dict(ctx)
            payload["provider"] = {
                "ai_provider": s.ai_provider,
                "ai_model": s.ai_model,
                "is_cloud": is_cloud,
                "reminders_shortcut_name": s.reminders_shortcut_name,
            }
            self._send_json(payload)

        def _handle_contextual_ai_run(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            assert app.settings is not None
            try:
                res = run_contextual_action(
                    vdir,
                    odir,
                    app.settings,
                    action=body.get("action") or "",
                    target_type=body.get("target_type") or "",
                    target_key=body.get("target_key") or "",
                    prompt=body.get("prompt") or "",
                    chat_jid=body.get("chat_jid"),
                    stanza_id=body.get("stanza_id"),
                    window_key=body.get("window_key"),
                    sha256=body.get("sha256"),
                    engine=body.get("engine"),
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            except PermissionError as exc:
                return self._send_json({"error": str(exc)}, 403)
            except Exception as exc:
                msg = str(exc)
                key = str(app.settings.ai_api_key or "").strip()
                if key and key in msg:
                    msg = msg.replace(key, "[REDACTED]")
                return self._send_json({"error": msg}, 502)
            self._send_json(res)

        def _handle_enrich_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_enrich_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            self._send_json(mgr.status())

        def _handle_enrich_run(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)
            raw_tier = body.get("tier", "fast")
            if not isinstance(raw_tier, str) or raw_tier.strip() not in ENRICH_TIERS:
                return self._send_json(
                    {"error": f"tier must be one of {ENRICH_TIERS}; got {raw_tier!r}"},
                    400,
                )
            tier = raw_tier.strip()
            bypass_gates = body.get("bypass_gates", False)
            refresh = body.get("refresh", False)
            if not isinstance(bypass_gates, bool):
                return self._send_json({"error": "bypass_gates must be a boolean."}, 400)
            if not isinstance(refresh, bool):
                return self._send_json({"error": "refresh must be a boolean."}, 400)
            mgr = app.get_enrich_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            res = mgr.start_run(tier=tier, bypass_gates=bypass_gates, refresh=refresh, source="api")
            status_code = 202 if res.get("started") else 409
            self._send_json(res, status=status_code)

        def _handle_enrich_cancel(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_enrich_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            self._send_json(mgr.cancel())

        def _handle_faces_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_face_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            self._send_json(mgr.status(app.settings))

        def _handle_faces_test_connection(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            assert app.settings is not None
            raw_mode = body.get("face_photos_source_mode", body.get("source_mode"))
            raw_host = body.get("face_photos_ssh_host", body.get("ssh_host"))
            raw_lib = body.get("face_photos_library_path", body.get("library_path"))

            try:
                source_mode = (
                    _validate_face_source_mode(raw_mode)
                    if raw_mode is not None
                    else app.settings.face_photos_source_mode
                )
                ssh_host = (
                    _validate_face_ssh_host(raw_host)
                    if raw_host is not None
                    else app.settings.face_photos_ssh_host
                )
                library_path = (
                    _validate_face_library_path(raw_lib)
                    if raw_lib is not None
                    else app.settings.face_photos_library_path
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)

            mgr = app.get_face_sync_manager(vdir) if vdir is not None else FaceSyncManager(Path("."))
            assert mgr is not None
            self._send_json(mgr.test_connection(source_mode, ssh_host, library_path))

        def _handle_faces_sync_photos(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_face_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            assert app.settings is not None
            started, reason = mgr.start_sync(app.settings)
            payload = {"started": started, "reason": reason, **mgr.status(app.settings)}
            self._send_json(payload, status=202 if started else 409)

        def _handle_faces_scan(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_face_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            assert app.settings is not None
            started, reason = mgr.start_scan(app.settings)
            payload = {"started": started, "reason": reason, **mgr.status(app.settings)}
            self._send_json(payload, status=202 if started else 409)

        def _handle_faces_cancel(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            mgr = app.get_face_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            self._send_json(mgr.cancel())

        def _handle_people_list(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"people": []})
            self._send_json({"people": list_synced_people(vdir)})

        def _handle_people_media(self, qs: dict[str, list[str]]) -> None:
            raw_uuids: list[str] = list(qs.get("person_uuid", []))
            for chunk in qs.get("person_uuids", []):
                raw_uuids.extend(chunk.split(","))
            uuids = list(dict.fromkeys(u.strip() for u in raw_uuids if u and u.strip()))
            if not uuids:
                return self._send_json({"error": "At least one person_uuid is required."}, 400)
            raw_match = (qs.get("match", ["all"])[0] or "all").strip().lower()
            if raw_match not in ("all", "any", "and", "or"):
                return self._send_json({"error": "match must be 'all' or 'any'."}, 400)
            match_mode = "any" if raw_match in ("any", "or") else "all"
            raw_media = (qs.get("media_type", ["all"])[0] or "all").strip().lower()
            try:
                media_type = normalize_people_media_type(raw_media)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            offset = max(0, int(qs.get("offset", ["0"])[0]))
            limit = min(500, max(1, int(qs.get("limit", ["60"])[0])))
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.get_people_media(
                    uuids,
                    match_mode=match_mode,
                    media_type=media_type,
                    chat_jid=chat_jid,
                    offset=offset,
                    limit=limit,
                    visible_sql_fn=visible_message_sql,
                )
            if payload is None:
                return self._send_json({"error": "Person not found."}, 404)
            self._attach_photos_status(vdir, payload["items"])
            payload["has_more"] = (payload["offset"] + len(payload["items"])) < payload["total"]
            self._send_json(payload)

        def _handle_person_media(self, person_uuid: str, qs: dict[str, list[str]]) -> None:
            if not person_uuid:
                return self._send_json({"error": "Person not found."}, 404)
            raw_media = (qs.get("media_type", ["all"])[0] or "all").strip().lower()
            try:
                media_type = normalize_people_media_type(raw_media)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            offset = max(0, int(qs.get("offset", ["0"])[0]))
            limit = min(500, max(1, int(qs.get("limit", ["60"])[0])))
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            with LayeredVaultReader(vdir, odir) as reader:
                payload = reader.get_person_media(
                    person_uuid,
                    media_type=media_type,
                    chat_jid=chat_jid,
                    offset=offset,
                    limit=limit,
                    visible_sql_fn=visible_message_sql,
                )
            if payload is None:
                return self._send_json({"error": "Person not found."}, 404)
            self._attach_photos_status(vdir, payload["items"])
            payload["has_more"] = (payload["offset"] + len(payload["items"])) < payload["total"]
            self._send_json(payload)

        def _attach_photos_status(self, vdir: Path, items: list[dict[str, Any]]) -> None:
            if not items:
                return
            libs = app.settings.effective_photos_libraries() if app.settings is not None else []
            smap = get_media_photos_status_map(
                vdir,
                [str(it.get("sha256") or "") for it in items],
                libs,
            )
            for it in items:
                sha = str(it.get("sha256") or "").strip().lower()
                st = smap.get(sha)
                it["photos_saved_libraries"] = list(st["photos_saved_libraries"]) if st else []
                vw = int(it.get("width") or 0)
                vh = int(it.get("height") or 0)
                vsz = int(it.get("size") or 0)
                vmatches: list[dict[str, Any]] = []
                for vm in (st["photos_visual_matches"] if st else ()):
                    vm_copy = dict(vm)
                    vm_copy["quality"] = compare_visual_quality(
                        vw,
                        vh,
                        vsz,
                        int(vm_copy.get("width") or 0),
                        int(vm_copy.get("height") or 0),
                        int(vm_copy.get("orig_size") or 0),
                    )
                    vmatches.append(vm_copy)
                it["photos_visual_matches"] = vmatches
                it["photos_triage"] = st["photos_triage"] if st else None
                it["visual_quality"] = summarize_item_visual_quality(vw, vh, vsz, vmatches)

        def _parse_bool_flag(self, raw: Any, default: bool = False) -> bool:
            if raw is None:
                return default
            if isinstance(raw, bool):
                return raw
            s = str(raw).strip().lower()
            if not s:
                return default
            if s in ("1", "true", "yes", "on"):
                return True
            if s in ("0", "false", "no", "off"):
                return False
            raise ValueError(f"Invalid boolean flag: {raw!r}")

        def _parse_opt_float(self, raw: Any) -> float | None:
            if raw is None:
                return None
            s = str(raw).strip()
            if not s:
                return None
            return float(s)

        def _handle_media_gallery(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            bucket = (qs.get("bucket", ["in"])[0] or "in").strip().lower()
            status = (qs.get("status", ["unsaved"])[0] or "unsaved").strip().lower()
            library_id = (qs.get("library_id", [""])[0] or "").strip() or None
            media_type = (qs.get("media_type", ["all"])[0] or "all").strip().lower()
            person_uuid = (qs.get("person_uuid", [""])[0] or "").strip() or None
            chat_jid = (qs.get("chat_jid", [""])[0] or "").strip() or None
            q = (qs.get("q", [""])[0] or "").strip() or None
            quality = (qs.get("quality", ["all"])[0] or "all").strip().lower()
            sort = (qs.get("sort", ["priority"])[0] or "priority").strip().lower()
            try:
                has_named_person = self._parse_bool_flag(qs.get("has_named_person", [""])[0], False)
                has_priority_person = self._parse_bool_flag(qs.get("has_priority_person", [""])[0], False)
                ids_only = self._parse_bool_flag(qs.get("ids_only", [""])[0], False)
                from_ts = self._parse_opt_float(qs.get("from_ts", [""])[0])
                to_ts = self._parse_opt_float(qs.get("to_ts", [""])[0])
                offset = max(0, int(qs.get("offset", ["0"])[0] or 0))
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            limit = self._parse_query_limit(qs, 60, 500)

            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                if ids_only:
                    return self._send_json({"total": 0, "shas": []})
                return self._send_json(
                    {
                        "bucket": bucket,
                        "status": status,
                        "library_id": library_id,
                        "quality": quality,
                        "sort": sort,
                        "total": 0,
                        "offset": offset,
                        "limit": limit,
                        "counts": {
                            "unsaved": 0,
                            "likely": 0,
                            "likely_vault_better": 0,
                            "likely_same": 0,
                            "likely_photos_better": 0,
                            "queued": 0,
                            "queued_likely": 0,
                            "saved": 0,
                            "ignored": 0,
                            "total": 0,
                            "queued_bytes": 0,
                            "in_total": 0,
                            "out_total": 0,
                            "ignored_chats_count": 0,
                            "hidden_by_ignored_chats": 0,
                            "priority_people_count": 0,
                        },
                        "items": [],
                    }
                )

            libs = app.settings.effective_photos_libraries() if app.settings is not None else []
            try:
                payload = query_media_gallery(
                    vdir,
                    libraries=libs,
                    overlay_dir=odir,
                    bucket=bucket,
                    status=status,
                    library_id=library_id,
                    media_type=media_type,
                    has_named_person=has_named_person,
                    has_priority_person=has_priority_person,
                    person_uuid=person_uuid,
                    chat_jid=chat_jid,
                    q=q,
                    from_ts=from_ts,
                    to_ts=to_ts,
                    quality=quality,
                    sort=sort,
                    offset=offset,
                    limit=limit,
                    ids_only=ids_only,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            self._send_json(payload)

        def _handle_photos_sync_status(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            mgr = (
                app.get_photos_sync_manager(vdir)
                if vdir is not None
                else PhotosLibrarySyncManager(Path("."), settings=app.settings)
            )
            assert mgr is not None
            payload = mgr.status(app.settings)
            odir = app.overlay_dir_for(vdir)
            if vdir is not None and has_any_layer(vdir, odir):
                libs = app.settings.effective_photos_libraries() if app.settings is not None else []
                payload["queued_summary"] = get_queued_triage_summary(
                    vdir,
                    overlay_dir=odir,
                    libraries=libs,
                )
                payload["visual_summary"] = get_visual_index_summary(
                    vdir,
                    libraries=libs,
                )
            else:
                payload["queued_summary"] = {
                    "queued_count": 0,
                    "queued_bytes": 0,
                    "queued_likely": 0,
                }
                payload["visual_summary"] = get_visual_index_summary(
                    Path("."),
                    libraries=(),
                )
            self._send_json(payload)

        def _handle_photos_sync_start(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            library_id = body.get("library_id")
            if library_id is not None:
                if not isinstance(library_id, str):
                    return self._send_json({"error": "library_id must be a string."}, 400)
                library_id = library_id.strip() or None
            force = body.get("force", False)
            if not isinstance(force, bool):
                return self._send_json({"error": "force must be a boolean."}, 400)

            mgr = app.get_photos_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            started, reason = mgr.start_sync(app.settings, library_id=library_id, force=force)
            status_code = 202 if started else (400 if reason in ("no_libraries", "unknown_library") else 409)
            payload = {"started": started, "reason": reason, **mgr.status(app.settings)}
            if not started and not payload.get("error"):
                reason_msgs = {
                    "no_libraries": "No Apple Photos libraries configured.",
                    "unknown_library": "Unknown Apple Photos library.",
                    "already_running": "Photos library sync is already running.",
                }
                payload["error"] = reason_msgs.get(reason, f"Photos sync could not start ({reason}).")
            self._send_json(payload, status=status_code)

        def _handle_photos_sync_test_library(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            mode = body.get("mode", "")
            ssh_host = body.get("ssh_host", "")
            library_path = body.get("library_path", "")
            if not isinstance(mode, str) or not isinstance(ssh_host, str) or not isinstance(library_path, str):
                return self._send_json({"error": "mode, ssh_host, and library_path must be strings."}, 400)

            mgr = (
                app.get_photos_sync_manager(vdir)
                if vdir is not None
                else PhotosLibrarySyncManager(Path("."), settings=app.settings)
            )
            assert mgr is not None
            self._send_json(mgr.test_library(mode, ssh_host, library_path))

        def _handle_photos_sync_libraries(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            assert app.settings is not None
            updates: dict[str, Any] = {}
            for key in ("photos_sync_enabled", "photos_sync_interval_s", "photos_import_album"):
                if key in body and body[key] is not None:
                    updates[key] = body[key]
            if "libraries" in body:
                updates["photos_libraries"] = body["libraries"]
            elif "photos_libraries" in body:
                updates["photos_libraries"] = body["photos_libraries"]

            try:
                app.settings.update(**updates)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)

            if vdir is not None:
                pmgr = app.get_photos_sync_manager(vdir)
                if pmgr is not None:
                    pmgr.notify_vault_changed("settings", settings=app.settings)
                    status_payload = pmgr.status(app.settings)
                else:
                    status_payload = PhotosLibrarySyncManager(Path("."), settings=app.settings).status(app.settings)
            else:
                status_payload = PhotosLibrarySyncManager(Path("."), settings=app.settings).status(app.settings)

            self._send_json({**status_payload, "settings": app.settings.to_public_dict()})

        def _handle_media_triage(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            state = body.get("state")
            if not isinstance(state, str):
                return self._send_json({"error": "state must be a string ('queued', 'ignored', or 'clear')."}, 400)

            raw_shas = body.get("shas")
            raw_filter = body.get("filter")
            if raw_shas is not None:
                if not isinstance(raw_shas, list):
                    return self._send_json({"error": "shas must be a list of SHA-256 strings."}, 400)
                target_shas = [str(s) for s in raw_shas]
            elif isinstance(raw_filter, dict):
                libs = app.settings.effective_photos_libraries() if app.settings is not None else []
                try:
                    has_named = self._parse_bool_flag(raw_filter.get("has_named_person"), False)
                    has_priority = self._parse_bool_flag(raw_filter.get("has_priority_person"), False)
                    from_ts_val = self._parse_opt_float(raw_filter.get("from_ts"))
                    to_ts_val = self._parse_opt_float(raw_filter.get("to_ts"))
                    res = query_media_gallery(
                        vdir,
                        libraries=libs,
                        overlay_dir=odir,
                        bucket=str(raw_filter.get("bucket") or "in"),
                        status=str(raw_filter.get("status") or "unsaved"),
                        library_id=(str(raw_filter.get("library_id") or "").strip() or None),
                        media_type=str(raw_filter.get("media_type") or "all"),
                        has_named_person=has_named,
                        has_priority_person=has_priority,
                        person_uuid=(str(raw_filter.get("person_uuid") or "").strip() or None),
                        chat_jid=(str(raw_filter.get("chat_jid") or "").strip() or None),
                        q=(str(raw_filter.get("q") or "").strip() or None),
                        from_ts=from_ts_val,
                        to_ts=to_ts_val,
                        quality=str(raw_filter.get("quality") or "all"),
                        sort=str(raw_filter.get("sort") or "priority"),
                        ids_only=True,
                    )
                except ValueError as exc:
                    return self._send_json({"error": str(exc)}, 400)
                target_shas = list(res.get("shas") or [])
            else:
                return self._send_json({"error": "Either shas or filter is required."}, 400)

            try:
                out = set_media_triage(vdir, target_shas, state)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            out["shas_count"] = len(target_shas)
            self._send_json(out)

        def _handle_media_ignored_chats_get(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"ignored_chats": [], "noise_suggestions": []})
            self._send_json(list_ignored_chats_summary(vdir, overlay_dir=odir))

        def _handle_media_ignored_chats_post(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            raw_ignored = body.get("ignored")
            if not isinstance(raw_ignored, bool):
                return self._send_json({"error": "ignored must be a boolean."}, 400)

            if "chat_jids" in body:
                raw_jids = body.get("chat_jids")
                if not isinstance(raw_jids, list) or not all(isinstance(j, str) for j in raw_jids):
                    return self._send_json({"error": "chat_jids must be a list of chat JID strings."}, 400)
                target_jids = list(raw_jids)
            elif "chat_jid" in body:
                raw_jid = body.get("chat_jid")
                if not isinstance(raw_jid, str) or not raw_jid.strip():
                    return self._send_json({"error": "chat_jid must be a non-empty string."}, 400)
                target_jids = [raw_jid]
            else:
                return self._send_json({"error": "Either chat_jids or chat_jid is required."}, 400)

            res = set_ignored_chats(vdir, target_jids, raw_ignored)
            summary = list_ignored_chats_summary(vdir, overlay_dir=odir)
            self._send_json({**res, **summary})

        def _handle_person_priority(self, person_uuid: str, qs: dict[str, list[str]]) -> None:
            if not person_uuid:
                return self._send_json({"error": "Person not found."}, 404)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            raw_prio = body.get("is_priority")
            if not isinstance(raw_prio, bool):
                return self._send_json({"error": "is_priority must be a boolean."}, 400)

            res = set_person_priority(vdir, person_uuid, raw_prio)
            if res is None:
                return self._send_json({"error": "Person not found."}, 404)
            self._send_json(res)

        def _handle_media_save_to_photos(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            library_id = body.get("library_id")
            if not isinstance(library_id, str) or not library_id.strip():
                return self._send_json(
                    {"ok": False, "error_code": "unknown_library", "error": "library_id is required."},
                    400,
                )

            album = body.get("album")
            if album is not None and not isinstance(album, str):
                return self._send_json({"ok": False, "error": "album must be a string."}, 400)

            shas = body.get("shas")
            if shas is not None:
                if not isinstance(shas, list):
                    return self._send_json({"ok": False, "error": "shas must be a list of SHA-256 strings."}, 400)
                shas = [str(s) for s in shas]

            skip_likely = body.get("skip_likely", False)
            if not isinstance(skip_likely, bool):
                return self._send_json({"ok": False, "error": "skip_likely must be a boolean."}, 400)

            mgr = app.get_photos_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            status_code, payload = mgr.start_bulk_save(
                library_id.strip(),
                album=album,
                shas=shas,
                skip_likely=skip_likely,
                settings=app.settings,
            )
            self._send_json(payload, status=status_code)

        def _handle_photos_sync_visual_scan(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            library_id = body.get("library_id")
            if library_id is not None:
                if not isinstance(library_id, str):
                    return self._send_json({"ok": False, "error": "library_id must be a string."}, 400)
                library_id = library_id.strip() or None
            scope = body.get("scope", "full")
            if not isinstance(scope, str):
                return self._send_json({"ok": False, "error": "scope must be a string."}, 400)

            mgr = app.get_photos_sync_manager(vdir)
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            status_code, payload = mgr.start_visual_scan(
                library_id=library_id,
                scope=scope,
                settings=app.settings,
            )
            self._send_json(payload, status=status_code)

        def _handle_photos_sync_visual_scan_cancel(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"ok": True, "cancelled": False})
            mgr = app.get_photos_sync_manager(vdir)
            cancelled = mgr.cancel_visual_scan() if mgr is not None else False
            self._send_json({"ok": True, "cancelled": bool(cancelled)})

        def _handle_photos_sync_asset_thumb(self, path: str, qs: dict[str, list[str]]) -> None:
            rest = path[len("/api/photos-sync/asset-thumb/") :].strip("/")
            parts = [unquote(seg) for seg in rest.split("/") if seg]
            if len(parts) != 2:
                return self._send_json({"error": "Expected /api/photos-sync/asset-thumb/<library_id>/<asset_uuid>."}, 400)
            lib_id, asset_uuid = parts
            if ".." in lib_id or ".." in asset_uuid or any(ord(c) < 32 or ord(c) == 127 for c in lib_id + asset_uuid):
                return self._send_json({"error": "Invalid asset thumbnail path."}, 400)

            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            mgr = (
                app.get_photos_sync_manager(vdir)
                if vdir is not None
                else PhotosLibrarySyncManager(Path("."), settings=app.settings)
            )
            if mgr is None:
                return self._send_json({"error": "No initialized vault at location."}, 404)
            code, result = mgr.fetch_asset_preview_thumb(lib_id, asset_uuid)
            if code == 200 and isinstance(result, (bytes, bytearray)):
                raw = bytes(result)
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "private, max-age=300")
                self.end_headers()
                self.wfile.write(raw)
                return
            self._send_json(result if isinstance(result, dict) else {"error": "Preview unavailable."}, status=code)

        def _handle_photos_sync_open_asset(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"ok": False, "error": f"Invalid JSON body: {exc}"}, 400)

            library_id = body.get("library_id")
            asset_uuid = body.get("asset_uuid")
            if not isinstance(library_id, str) or not library_id.strip():
                return self._send_json(
                    {"ok": False, "error_code": "invalid_input", "error": "library_id is required."},
                    400,
                )
            if not isinstance(asset_uuid, str) or not asset_uuid.strip():
                return self._send_json(
                    {"ok": False, "error_code": "invalid_asset_uuid", "error": "asset_uuid is required."},
                    400,
                )

            libs = app.settings.effective_photos_libraries() if app.settings is not None else []
            lib_id_clean = library_id.strip()
            target_lib = next((lib for lib in libs if lib["id"] == lib_id_clean), None)
            if target_lib is None:
                return self._send_json(
                    {"ok": False, "error_code": "unknown_library", "error": "Unknown Photos library."},
                    404,
                )

            mgr = app.get_photos_sync_manager(vdir) if vdir is not None else None
            runner = mgr._runner if mgr is not None else None
            if runner is not None:
                res = open_photos_asset_in_app(target_lib, asset_uuid.strip(), runner=runner)
            else:
                res = open_photos_asset_in_app(target_lib, asset_uuid.strip())

            if res.get("ok"):
                return self._send_json(
                    {
                        "ok": True,
                        "library_id": str(res.get("library_id") or lib_id_clean),
                        "asset_uuid": str(res.get("asset_uuid") or asset_uuid.strip()),
                    },
                    200,
                )

            err_code = str(res.get("error_code") or "photos_open_failed")
            status = int(res.get("status") or 0)
            if status not in (400, 404, 502, 503):
                if err_code in ("invalid_asset_uuid", "invalid_config", "invalid_input"):
                    status = 400
                elif err_code == "host_unreachable":
                    status = 503
                elif err_code == "not_found":
                    status = 404
                else:
                    status = 502
            payload = {k: v for k, v in res.items() if k != "status"}
            return self._send_json(payload, status=status)

        def _handle_media_save_to_photos_cancel(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            if vdir is None:
                return self._send_json({"ok": True, "cancelled": False})
            mgr = app.get_photos_sync_manager(vdir)
            cancelled = mgr.cancel_bulk_save() if mgr is not None else False
            self._send_json({"ok": True, "cancelled": bool(cancelled)})

        def _handle_media_export_folder(self, qs: dict[str, list[str]]) -> None:
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            try:
                body = self._read_json()
                if not isinstance(body, dict):
                    raise ValueError("Request body must be a JSON object.")
            except Exception as exc:
                return self._send_json({"error": f"Invalid JSON body: {exc}"}, 400)

            dest_dir = body.get("dest_dir")
            if dest_dir is not None and not isinstance(dest_dir, str):
                return self._send_json({"ok": False, "error": "dest_dir must be a string."}, 400)

            shas = body.get("shas")
            if shas is not None:
                if not isinstance(shas, list):
                    return self._send_json({"ok": False, "error": "shas must be a list of SHA-256 strings."}, 400)
                shas = [str(s) for s in shas]

            try:
                result = export_media_to_folder(
                    vdir,
                    overlay_dir=odir,
                    shas=shas,
                    dest_dir=dest_dir,
                )
            except ValueError as exc:
                return self._send_json({"ok": False, "error": str(exc)}, 400)
            self._send_json(result)

        def _handle_media_faces(self, sha256: str, qs: dict[str, list[str]]) -> None:
            sha_norm = (sha256 or "").strip().lower()
            if not _SHA256_RE.match(sha_norm):
                return self._send_json({"error": "Invalid media hash"}, 400)
            vdir, ok = self._resolve_vdir(qs)
            if not ok:
                return
            odir = app.overlay_dir_for(vdir)
            if vdir is None or not has_any_layer(vdir, odir):
                return self._send_json({"error": "No initialized vault at location."}, 404)
            faces = get_faces_for_shas(vdir, [sha_norm]).get(sha_norm, [])
            self._send_json({"sha256": sha_norm, "faces": faces})

        def _handle_calendar_event_ics(self, qs: dict[str, list[str]]) -> None:
            title = (qs.get("title", [""])[0] or "").strip()
            start = (qs.get("start", [""])[0] or "").strip() or None
            end = (qs.get("end", [""])[0] or "").strip() or None
            all_day_raw = (qs.get("all_day", [""])[0] or "").strip().lower()
            all_day = all_day_raw in ("1", "true", "yes")
            location = qs.get("location", [""])[0] or ""
            description = qs.get("description", [""])[0] or ""
            uid_seed = qs.get("uid_seed", [""])[0] or ""
            try:
                raw = build_ics_event(
                    title=title,
                    start=start,
                    end=end,
                    all_day=all_day,
                    location=location,
                    description=description,
                    uid_seed=uid_seed,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            self.send_response(200)
            self.send_header("Content-Type", "text/calendar; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="event.ics"')
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

    return Handler


def create_server(
    vault_dir: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    registry_path: Path | None = None,
    settings: AppSettings | None = None,
    overlay_dir: Path | None = None,
    start_auto_enrich: bool = False,
) -> ThreadingHTTPServer:
    """Create the local HTTP server bound strictly to host:port."""
    app = VaultApp(
        vault_dir,
        registry_path=registry_path,
        settings=settings,
        overlay_dir=overlay_dir,
        start_auto_enrich=start_auto_enrich,
    )
    handler = _make_handler(app)
    server = ThreadingHTTPServer((host, port), handler)
    server.vault_app = app  # type: ignore[attr-defined]
    if start_auto_enrich:
        try:
            active_vdir = app.resolve_vault_dir(None)
        except LookupError:
            active_vdir = None
        if active_vdir is not None:
            mgr = app.get_enrich_manager(active_vdir)
            if mgr is not None:
                mgr.notify_vault_changed("startup")
            app.get_photos_sync_manager(active_vdir)
    return server


def serve(
    vault_dir: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    registry_path: Path | None = None,
    settings: AppSettings | None = None,
    overlay_dir: Path | None = None,
    start_auto_enrich: bool = False,
) -> None:
    server = create_server(
        vault_dir,
        host=host,
        port=port,
        registry_path=registry_path,
        settings=settings,
        overlay_dir=overlay_dir,
        start_auto_enrich=start_auto_enrich,
    )
    active = server.vault_app.vault_dir  # type: ignore[attr-defined]
    print(f"WhatsApp Vault Alpha serving at http://{host}:{port} (vault: {active})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.vault_app.cancel_all()  # type: ignore[attr-defined]
        server.server_close()
