# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Local storage locations, multi-account registry, and safe move/merge engine."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from wa_vault.crypto import chmod_private
from wa_vault.identity import format_phone_from_jid
from wa_vault.ingest import (
    AccountMismatchError,
    get_vault_account_jid,
    recompute_chat_stats,
)
from wa_vault.schema import connect_vault, init_vault_db

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COPY_CHUNK_SIZE = 1024 * 1024
VAULT_AUX_DIRS = ("media_cache", "live_desktop", "snapshots")
VAULT_ALL_DIRS = ("media", *VAULT_AUX_DIRS)


class MoveConflictError(ValueError):
    """Raised when a move destination already holds vault data or is busy."""

    def __init__(self, message: str, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.payload = payload or {}


class _MoveCancelledError(Exception):
    """Internal sentinel raised when a background move/merge is cancelled."""


def default_registry_path() -> Path:
    """Return the OS-appropriate default locations registry JSON path."""
    env_override = os.environ.get("WA_VAULT_REGISTRY", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WhatsAppVault" / "locations.json"
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_config).expanduser() if xdg_config else (Path.home() / ".config")
    return base / "wa-vault" / "locations.json"


def canonical_path(p: str | Path) -> Path:
    """Normalize and resolve a filesystem path without requiring it to exist."""
    return Path(p).expanduser().resolve(strict=False)


def location_id_for_path(p: str | Path) -> str:
    """Compute a stable 16-hex-char identifier for a canonical location path."""
    return hashlib.sha256(str(canonical_path(p)).encode("utf-8")).hexdigest()[:16]


def _nearest_existing_dir(path: Path) -> Path | None:
    cur = path
    while not cur.exists():
        if cur.parent == cur:
            return None
        cur = cur.parent
    if cur.is_file():
        return cur.parent if cur.parent != cur else None
    return cur


def _disk_free_bytes(path: Path) -> int | None:
    anchor = _nearest_existing_dir(path)
    if anchor is None:
        return None
    try:
        return int(shutil.disk_usage(anchor).free)
    except OSError:
        return None


def _remove_vault_artifacts(vault_dir: Path) -> None:
    """Remove only known vault artifacts inside vault_dir, never unrelated files."""
    for db_name in ("vault.sqlite", "vault.sqlite-wal", "vault.sqlite-shm"):
        (vault_dir / db_name).unlink(missing_ok=True)
    for sub_name in VAULT_ALL_DIRS:
        sub = vault_dir / sub_name
        if sub.is_dir():
            shutil.rmtree(sub)
    try:
        vault_dir.rmdir()
    except OSError:
        pass


def _verify_sqlite_integrity(vault_dir: Path) -> None:
    conn = connect_vault(vault_dir, readonly=True)
    try:
        row = conn.execute("PRAGMA quick_check;").fetchone()
        if not row or str(row[0]).lower() != "ok":
            raise RuntimeError(f"Destination SQLite quick_check failed: {row[0] if row else 'empty'}")
    finally:
        conn.close()


def _verify_media_blobs_present(vault_dir: Path) -> None:
    conn = connect_vault(vault_dir, readonly=True)
    try:
        rows = conn.execute("SELECT rel_disk_path FROM media_blobs").fetchall()
    finally:
        conn.close()
    media_root = vault_dir / "media"
    for (rel_path,) in rows:
        if not (media_root / str(rel_path)).is_file():
            raise RuntimeError(f"Destination missing verified media blob: {rel_path}")


def _stream_copy_verified(
    src_file: Path,
    dst_file: Path,
    expected_sha256: str | None = None,
    cancel_event: threading.Event | None = None,
) -> int:
    """Copy src_file -> temp file -> atomic os.replace with SHA-256 verification."""
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    chmod_private(dst_file.parent, is_dir=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".part", dir=str(dst_file.parent))
    tmp_path = Path(tmp_name)
    hasher = hashlib.sha256()
    copied = 0
    try:
        with os.fdopen(fd, "wb") as out_fh, src_file.open("rb") as in_fh:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise _MoveCancelledError()
                chunk = in_fh.read(_COPY_CHUNK_SIZE)
                if not chunk:
                    break
                out_fh.write(chunk)
                hasher.update(chunk)
                copied += len(chunk)
        digest = hasher.hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(
                f"SHA-256 mismatch copying {src_file.name}: expected {expected_sha256}, got {digest}"
            )
        chmod_private(tmp_path)
        os.replace(tmp_path, dst_file)
        return copied
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class LocationRegistry:
    """Thread-safe SSOT pointer registry storing only canonical paths and active selection."""

    def __init__(
        self,
        registry_path: Path | None = None,
        initial_locations: list[Path] | None = None,
        active_location: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.registry_path = canonical_path(registry_path) if registry_path is not None else None
        self._locations: list[Path] = []
        self._active_location: Path | None = None

        dirty = False
        if self.registry_path is not None and self.registry_path.is_file():
            raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                seen: set[Path] = set()
                for item in raw.get("locations") or []:
                    if not item:
                        continue
                    c = canonical_path(str(item))
                    if c not in seen:
                        seen.add(c)
                        self._locations.append(c)
                raw_active = raw.get("active_location")
                if raw_active:
                    c_active = canonical_path(str(raw_active))
                    if c_active in seen:
                        self._active_location = c_active

        if initial_locations:
            for item in initial_locations:
                c = canonical_path(item)
                if c not in self._locations:
                    self._locations.append(c)
                    dirty = True

        if active_location is not None:
            c_active = canonical_path(active_location)
            if c_active not in self._locations:
                self._locations.append(c_active)
                dirty = True
            if self._active_location != c_active:
                self._active_location = c_active
                dirty = True
        elif self._active_location is None and self._locations:
            self._active_location = self._locations[0]
            dirty = True

        if dirty:
            self._save()

    def _save(self) -> None:
        if self.registry_path is None:
            return
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        chmod_private(self.registry_path.parent, is_dir=True)
        payload = {
            "version": 1,
            "locations": [str(p) for p in self._locations],
            "active_location": str(self._active_location) if self._active_location is not None else None,
        }
        fd, tmp_name = tempfile.mkstemp(
            prefix=".locations_", suffix=".tmp", dir=str(self.registry_path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.write("\n")
            chmod_private(tmp_path)
            os.replace(tmp_path, self.registry_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def list_paths(self) -> list[Path]:
        with self._lock:
            return list(self._locations)

    def active_path(self) -> Path | None:
        with self._lock:
            return self._active_location

    def resolve_id(self, loc_id: str) -> Path | None:
        with self._lock:
            for p in self._locations:
                if location_id_for_path(p) == loc_id:
                    return p
            return None

    def add(self, path: Path, set_active: bool = False) -> Path:
        canon = canonical_path(path)
        with self._lock:
            if canon not in self._locations:
                self._locations.append(canon)
            if set_active or self._active_location is None:
                self._active_location = canon
            self._save()
            return canon

    def select(self, path: Path) -> Path:
        canon = canonical_path(path)
        with self._lock:
            if canon not in self._locations:
                raise LookupError(f"Location is not registered: {canon}")
            self._active_location = canon
            self._save()
            return canon

    def remove(self, path: Path) -> Path | None:
        canon = canonical_path(path)
        with self._lock:
            if canon in self._locations:
                self._locations = [p for p in self._locations if p != canon]
                if self._active_location == canon:
                    self._active_location = self._locations[0] if self._locations else None
                self._save()
            return self._active_location

    def replace(self, old_path: Path, new_path: Path) -> Path:
        old_c = canonical_path(old_path)
        new_c = canonical_path(new_path)
        with self._lock:
            updated: list[Path] = []
            replaced = False
            for p in self._locations:
                if p == old_c:
                    if new_c not in updated:
                        updated.append(new_c)
                    replaced = True
                elif p == new_c:
                    if new_c not in updated:
                        updated.append(new_c)
                else:
                    updated.append(p)
            if not replaced and new_c not in updated:
                updated.append(new_c)
            self._locations = updated
            if self._active_location == old_c or self._active_location is None:
                self._active_location = new_c
            self._save()
            return new_c


def inspect_location(path: Path, active_path: Path | None = None) -> dict[str, Any]:
    """Read live filesystem and SQLite state for a vault location without mutating it."""
    canon = canonical_path(path)
    loc_id = location_id_for_path(canon)
    is_active = active_path is not None and canon == canonical_path(active_path)
    online = canon.is_dir()
    db_path = canon / "vault.sqlite"
    overlay_db_path = canon / "live_desktop" / "vault.sqlite"
    has_live_overlay = online and overlay_db_path.is_file()
    initialized = online and (db_path.is_file() or has_live_overlay)
    inspect_db_path = db_path if (online and db_path.is_file()) else overlay_db_path

    account_jid: str | None = None
    chats = 0
    messages = 0
    sources = 0
    media_files = 0
    media_bytes = 0
    latest_snapshot: str | None = None
    error: str | None = None

    if initialized:
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(f"file:{inspect_db_path}?mode=ro", uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row
            chats = int(conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
            messages = int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
            sources = int(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0] or 0)
            m_row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM media_blobs"
            ).fetchone()
            media_files = int(m_row[0] or 0)
            media_bytes = int(m_row[1] or 0)
            snap_row = conn.execute(
                """
                SELECT COALESCE(snapshot_date, ingested_at)
                FROM sources
                ORDER BY COALESCE(snapshot_date, ingested_at) DESC, ingested_at DESC
                LIMIT 1
                """
            ).fetchone()
            latest_snapshot = str(snap_row[0]) if snap_row and snap_row[0] else None
            account_jid = get_vault_account_jid(conn)
        except (sqlite3.Error, AccountMismatchError, OSError) as exc:
            error = str(exc)
        finally:
            if conn is not None:
                conn.close()

    has_data = bool(initialized and error is None and (chats > 0 or sources > 0))
    return {
        "id": loc_id,
        "path": str(canon),
        "name": canon.name or str(canon),
        "online": online,
        "initialized": initialized,
        "has_live_overlay": has_live_overlay,
        "has_data": has_data,
        "is_active": is_active,
        "account_jid": account_jid,
        "account_phone": format_phone_from_jid(account_jid),
        "chats": chats,
        "messages": messages,
        "sources": sources,
        "media_files": media_files,
        "media_bytes": media_bytes,
        "latest_snapshot": latest_snapshot,
        "disk_free_bytes": _disk_free_bytes(canon),
        "error": error,
    }


def summarize_accounts(inspected_locations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group inspected locations by account_jid into per-account summaries."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for loc in inspected_locations:
        jid = loc.get("account_jid")
        if jid:
            grouped.setdefault(str(jid), []).append(loc)

    summaries: list[dict[str, Any]] = []
    for acct_jid, locs in grouped.items():
        loc_ids = [str(loc["id"]) for loc in locs]
        primary_id = next((str(loc["id"]) for loc in locs if loc.get("is_active")), None)
        if primary_id is None:
            primary_id = next((str(loc["id"]) for loc in locs if loc.get("online")), loc_ids[0])
        summaries.append(
            {
                "account_jid": acct_jid,
                "account_phone": format_phone_from_jid(acct_jid) or locs[0].get("account_phone"),
                "location_ids": loc_ids,
                "primary_location_id": primary_id,
                "online_count": sum(1 for loc in locs if loc.get("online")),
                "total_chats": sum(int(loc.get("chats") or 0) for loc in locs),
                "total_messages": sum(int(loc.get("messages") or 0) for loc in locs),
                "total_media_bytes": sum(int(loc.get("media_bytes") or 0) for loc in locs),
            }
        )
    return summaries


def merge_vaults(
    source_dir: Path,
    target_dir: Path,
    *,
    progress_cb: Callable[[int, int, int, int, str | None], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Merge a same-account source vault into an existing target vault safely."""
    src = canonical_path(source_dir)
    dst = canonical_path(target_dir)
    if src == dst:
        raise ValueError("Source and target vaults must be different directories.")
    if src.is_relative_to(dst) or dst.is_relative_to(src):
        raise ValueError("Source and target vaults must not be nested inside each other.")
    if not (src / "vault.sqlite").is_file():
        raise ValueError(f"Source vault is missing vault.sqlite: {src}")
    if not (dst / "vault.sqlite").is_file():
        raise ValueError(f"Target vault is missing vault.sqlite: {dst}")

    init_vault_db(dst)

    sconn = connect_vault(src, readonly=True)
    tconn = connect_vault(dst)
    try:
        src_acct = get_vault_account_jid(sconn)
        dst_acct = get_vault_account_jid(tconn)
        if src_acct and dst_acct and src_acct != dst_acct:
            raise AccountMismatchError(
                f"Cannot merge vault for {format_phone_from_jid(src_acct) or src_acct} "
                f"into vault for {format_phone_from_jid(dst_acct) or dst_acct}.",
                vault_account_jid=dst_acct,
                backup_account_jid=src_acct,
            )

        blob_rows = sconn.execute(
            "SELECT sha256, ext, mime, size, rel_disk_path, source_id FROM media_blobs"
        ).fetchall()
        src_media_root = src / "media"
        dst_media_root = dst / "media"

        pending_blobs: list[tuple[str, str, int, Path, Path]] = []
        for row in blob_rows:
            sha = str(row["sha256"])
            rel_disk = str(row["rel_disk_path"])
            src_file = src_media_root / rel_disk
            dst_file = dst_media_root / rel_disk
            if not dst_file.is_file() and src_file.is_file():
                pending_blobs.append((sha, rel_disk, int(row["size"] or src_file.stat().st_size), src_file, dst_file))

        total_files = len(pending_blobs)
        total_bytes = sum(item[2] for item in pending_blobs)
        copied_files = 0
        copied_bytes = 0

        if progress_cb is not None:
            progress_cb(0, total_files, 0, total_bytes, None)

        for sha, rel_disk, _size, src_file, dst_file in pending_blobs:
            if cancel_event is not None and cancel_event.is_set():
                raise _MoveCancelledError()
            written = _stream_copy_verified(
                src_file,
                dst_file,
                expected_sha256=sha,
                cancel_event=cancel_event,
            )
            copied_files += 1
            copied_bytes += written
            if progress_cb is not None:
                progress_cb(copied_files, total_files, copied_bytes, total_bytes, rel_disk)

        if cancel_event is not None and cancel_event.is_set():
            raise _MoveCancelledError()

        before_chats = int(tconn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
        before_msgs = int(tconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)

        tconn.execute("BEGIN IMMEDIATE")
        try:
            for r in sconn.execute(
                """
                SELECT source_id, label, source_type, uri, is_encrypted, device_name,
                       device_udid, snapshot_date, backup_fingerprint, account_jid,
                       manifest_plist, ingested_at
                FROM sources
                """
            ):
                tconn.execute(
                    """
                    INSERT INTO sources (
                        source_id, label, source_type, uri, is_encrypted, device_name,
                        device_udid, snapshot_date, backup_fingerprint, account_jid,
                        manifest_plist, ingested_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id) DO UPDATE SET
                        device_name = COALESCE(sources.device_name, excluded.device_name),
                        device_udid = COALESCE(sources.device_udid, excluded.device_udid),
                        snapshot_date = COALESCE(sources.snapshot_date, excluded.snapshot_date),
                        account_jid = COALESCE(sources.account_jid, excluded.account_jid),
                        manifest_plist = COALESCE(sources.manifest_plist, excluded.manifest_plist)
                    """,
                    tuple(r),
                )

            for r in sconn.execute("SELECT uri, label, added_at FROM watch_paths"):
                tconn.execute(
                    """
                    INSERT INTO watch_paths (uri, label, added_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(uri) DO UPDATE SET
                        label = COALESCE(watch_paths.label, excluded.label)
                    """,
                    tuple(r),
                )

            for r in blob_rows:
                tconn.execute(
                    """
                    INSERT INTO media_blobs (sha256, ext, mime, size, rel_disk_path, source_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(sha256) DO NOTHING
                    """,
                    (
                        r["sha256"],
                        r["ext"],
                        r["mime"],
                        r["size"],
                        r["rel_disk_path"],
                        r["source_id"],
                    ),
                )

            for r in sconn.execute(
                """
                SELECT chat_jid, display_name, chat_type, first_post_ts, last_post_ts,
                       last_event_ts, message_count, post_count, media_count, media_bytes,
                       extracted_media_count, extracted_media_bytes, created_ts,
                       creator_jid, owner_jid, avatar_rel_path, avatar_sha256
                FROM chats
                """
            ):
                tconn.execute(
                    """
                    INSERT INTO chats (
                        chat_jid, display_name, chat_type, first_post_ts, last_post_ts,
                        last_event_ts, message_count, post_count, media_count, media_bytes,
                        extracted_media_count, extracted_media_bytes, created_ts,
                        creator_jid, owner_jid, avatar_rel_path, avatar_sha256
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_jid) DO UPDATE SET
                        display_name = CASE
                            WHEN chats.display_name IS NULL OR chats.display_name = ''
                                 OR chats.display_name = chats.chat_jid
                            THEN excluded.display_name
                            ELSE chats.display_name
                        END,
                        created_ts = COALESCE(chats.created_ts, excluded.created_ts),
                        creator_jid = COALESCE(chats.creator_jid, excluded.creator_jid),
                        owner_jid = COALESCE(chats.owner_jid, excluded.owner_jid),
                        avatar_rel_path = COALESCE(chats.avatar_rel_path, excluded.avatar_rel_path),
                        avatar_sha256 = COALESCE(chats.avatar_sha256, excluded.avatar_sha256)
                    """,
                    tuple(r),
                )

            for r in sconn.execute(
                """
                SELECT jid, display_name, push_name, phone_number, about_text,
                       avatar_rel_path, avatar_sha256
                FROM contacts
                """
            ):
                tconn.execute(
                    """
                    INSERT INTO contacts (
                        jid, display_name, push_name, phone_number, about_text,
                        avatar_rel_path, avatar_sha256
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(jid) DO UPDATE SET
                        display_name = COALESCE(contacts.display_name, excluded.display_name),
                        push_name = COALESCE(contacts.push_name, excluded.push_name),
                        phone_number = COALESCE(contacts.phone_number, excluded.phone_number),
                        about_text = COALESCE(contacts.about_text, excluded.about_text),
                        avatar_rel_path = COALESCE(contacts.avatar_rel_path, excluded.avatar_rel_path),
                        avatar_sha256 = COALESCE(contacts.avatar_sha256, excluded.avatar_sha256)
                    """,
                    tuple(r),
                )

            src_gm_cols = {r[1] for r in sconn.execute("PRAGMA table_info(group_members)").fetchall()}
            src_tag_expr = "member_tag" if "member_tag" in src_gm_cols else "NULL AS member_tag"
            for r in sconn.execute(
                f"SELECT chat_jid, member_jid, display_name, {src_tag_expr}, is_admin, is_active FROM group_members"
            ):
                tconn.execute(
                    """
                    INSERT INTO group_members (chat_jid, member_jid, display_name, member_tag, is_admin, is_active)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_jid, member_jid) DO UPDATE SET
                        display_name = COALESCE(group_members.display_name, excluded.display_name),
                        member_tag = COALESCE(group_members.member_tag, excluded.member_tag)
                    """,
                    tuple(r),
                )

            has_src_lid_map = (
                sconn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='lid_mappings'"
                ).fetchone()
                is not None
            )
            if has_src_lid_map:
                for r in sconn.execute(
                    "SELECT lid_jid, canonical_jid FROM lid_mappings "
                    "WHERE lid_jid IS NOT NULL AND canonical_jid IS NOT NULL AND canonical_jid != ''"
                ):
                    tconn.execute(
                        "INSERT OR IGNORE INTO lid_mappings (lid_jid, canonical_jid) VALUES (?, ?)",
                        tuple(r),
                    )

            for r in sconn.execute(
                "SELECT source_id, domain, relative_path, file_id, size, file_blob FROM backup_file_index"
            ):
                tconn.execute(
                    """
                    INSERT INTO backup_file_index (source_id, domain, relative_path, file_id, size, file_blob)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id, domain, relative_path) DO NOTHING
                    """,
                    tuple(r),
                )

            for r in sconn.execute(
                """
                SELECT chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
                       msg_type, group_event_type, text, caption, quoted_stanza_id,
                       quoted_sender_jid, quoted_preview, link_title, link_summary,
                       media_rel_path, media_sha256, media_mime, media_filename,
                       media_duration_s, media_size, is_starred, source_id, extra_json
                FROM messages
                ORDER BY sent_ts ASC, id ASC
                """
            ):
                tconn.execute(
                    """
                    INSERT INTO messages (
                        chat_jid, stanza_id, sent_ts, is_from_me, sender_jid, sender_name,
                        msg_type, group_event_type, text, caption, quoted_stanza_id,
                        quoted_sender_jid, quoted_preview, link_title, link_summary,
                        media_rel_path, media_sha256, media_mime, media_filename,
                        media_duration_s, media_size, is_starred, source_id, extra_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(chat_jid, stanza_id) DO UPDATE SET
                        sender_name = COALESCE(messages.sender_name, excluded.sender_name),
                        media_rel_path = COALESCE(messages.media_rel_path, excluded.media_rel_path),
                        media_sha256 = COALESCE(messages.media_sha256, excluded.media_sha256),
                        media_mime = COALESCE(messages.media_mime, excluded.media_mime),
                        media_filename = COALESCE(messages.media_filename, excluded.media_filename),
                        media_duration_s = COALESCE(messages.media_duration_s, excluded.media_duration_s),
                        media_size = COALESCE(messages.media_size, excluded.media_size),
                        is_starred = MAX(messages.is_starred, excluded.is_starred),
                        extra_json = COALESCE(messages.extra_json, excluded.extra_json)
                    """,
                    tuple(r),
                )

            tconn.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
            recompute_chat_stats(tconn)
            tconn.commit()
        except BaseException:
            tconn.rollback()
            raise

        after_chats = int(tconn.execute("SELECT COUNT(*) FROM chats").fetchone()[0] or 0)
        after_msgs = int(tconn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] or 0)
        return {
            "copied_files": copied_files,
            "copied_bytes": copied_bytes,
            "merged_messages": max(0, after_msgs - before_msgs),
            "merged_chats": max(0, after_chats - before_chats),
        }
    finally:
        sconn.close()
        tconn.close()


class VaultMoveManager:
    """Thread-safe background manager for safe vault moves and merges."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_paths: set[Path] = set()
        self._state: dict[str, Any] = {
            "running": False,
            "phase": "idle",
            "source_path": None,
            "dest_path": None,
            "merge": False,
            "remove_source": True,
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

    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
            snap["errors"] = list(self._state["errors"])
            return snap

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_busy(self, path: Path | None = None) -> bool:
        with self._lock:
            if not self._state["running"]:
                return False
            if path is None:
                return True
            return canonical_path(path) in self._active_paths

    def start(
        self,
        source_dir: Path,
        dest_dir: Path,
        *,
        registry: LocationRegistry,
        merge: bool = False,
        remove_source: bool = True,
        check_busy_fn: Callable[[Path], bool] | None = None,
        force_copy: bool = False,
    ) -> dict[str, Any]:
        src = canonical_path(source_dir)
        dst = canonical_path(dest_dir)

        with self._lock:
            if self._state["running"]:
                raise MoveConflictError(
                    "A vault move job is already running.",
                    payload={"code": "move_busy"},
                )

        if check_busy_fn is not None and (check_busy_fn(src) or check_busy_fn(dst)):
            raise MoveConflictError(
                "An import job is currently running on the source or destination vault.",
                payload={"code": "import_busy"},
            )

        if src == dst:
            raise ValueError("Source and destination directories must be different.")
        if src.is_relative_to(dst) or dst.is_relative_to(src):
            raise ValueError("Source and destination directories must not be nested.")
        if not (src / "vault.sqlite").is_file():
            raise ValueError(f"Source vault is missing vault.sqlite: {src}")
        if dst.exists() and not dst.is_dir():
            raise ValueError(f"Destination exists and is not a directory: {dst}")

        dest_has_db = (dst / "vault.sqlite").is_file()
        if dest_has_db:
            dest_info = inspect_location(dst)
            if dest_info["error"] is not None:
                raise ValueError(f"Destination vault.sqlite could not be read: {dest_info['error']}")
            if dest_info["has_data"]:
                sconn = connect_vault(src, readonly=True)
                try:
                    src_acct = get_vault_account_jid(sconn)
                finally:
                    sconn.close()
                dst_acct = dest_info["account_jid"]
                dst_phone = dest_info["account_phone"]
                same_account = not (bool(src_acct) and bool(dst_acct) and src_acct != dst_acct)
                if not same_account:
                    raise MoveConflictError(
                        "Destination vault already contains data for a different WhatsApp account.",
                        payload={
                            "code": "dest_has_data",
                            "same_account": False,
                            "dest_account_jid": dst_acct,
                            "dest_account_phone": dst_phone,
                        },
                    )
                if not merge:
                    raise MoveConflictError(
                        "Destination vault already contains data for this WhatsApp account. Pass merge=true to merge.",
                        payload={
                            "code": "dest_has_data",
                            "same_account": True,
                            "dest_account_jid": dst_acct,
                            "dest_account_phone": dst_phone,
                        },
                    )

        dst_anchor = _nearest_existing_dir(dst)
        if dst_anchor is None or not os.access(dst_anchor, os.W_OK):
            raise PermissionError(f"Destination parent is not writable: {dst}")

        src_stat = os.stat(src)
        dst_stat = os.stat(dst_anchor)
        is_merge_into_existing = bool(merge and dest_has_db)
        same_device = (
            bool(remove_source)
            and (not force_copy)
            and (not is_merge_into_existing)
            and (src_stat.st_dev == dst_stat.st_dev)
        )

        if not same_device:
            required_bytes = self._estimate_required_bytes(src)
            free_bytes = _disk_free_bytes(dst_anchor)
            if free_bytes is not None and free_bytes < int(required_bytes * 1.05):
                raise ValueError(
                    f"Insufficient disk space at destination ({free_bytes} bytes free, "
                    f"need at least {int(required_bytes * 1.05)} bytes)."
                )

        with self._lock:
            self._cancel_event.clear()
            self._active_paths = {src, dst}
            self._state = {
                "running": True,
                "phase": "starting",
                "source_path": str(src),
                "dest_path": str(dst),
                "merge": bool(merge),
                "remove_source": bool(remove_source),
                "done_files": 0,
                "total_files": 0,
                "done_bytes": 0,
                "total_bytes": 0,
                "files_per_sec": 0.0,
                "bytes_per_sec": 0.0,
                "current_file": None,
                "errors": [],
                "message": "Starting move...",
            }
            snap = dict(self._state)

        t = threading.Thread(
            target=self._run_worker,
            args=(src, dst, registry, is_merge_into_existing, same_device, bool(remove_source)),
            daemon=True,
        )
        self._thread = t
        t.start()
        return snap

    @staticmethod
    def _estimate_required_bytes(src: Path) -> int:
        total = 0
        for db_name in ("vault.sqlite", "vault.sqlite-wal", "vault.sqlite-shm"):
            p = src / db_name
            if p.is_file():
                total += p.stat().st_size
        for sub_name in VAULT_ALL_DIRS:
            sub = src / sub_name
            if sub.is_dir():
                for root, _dirs, files in os.walk(sub):
                    for fn in files:
                        try:
                            total += (Path(root) / fn).stat().st_size
                        except OSError:
                            pass
        return total

    def _update_progress(
        self,
        started_at: float,
        done_files: int,
        total_files: int,
        done_bytes: int,
        total_bytes: int,
        current_file: str | None,
        phase: str | None = None,
        message: str | None = None,
    ) -> None:
        elapsed = max(0.001, time.monotonic() - started_at)
        with self._lock:
            self._state["done_files"] = done_files
            self._state["total_files"] = total_files
            self._state["done_bytes"] = done_bytes
            self._state["total_bytes"] = total_bytes
            self._state["files_per_sec"] = round(done_files / elapsed, 2)
            self._state["bytes_per_sec"] = round(done_bytes / elapsed, 2)
            self._state["current_file"] = current_file
            if phase is not None:
                self._state["phase"] = phase
            if message is not None:
                self._state["message"] = message

    def _run_worker(
        self,
        src: Path,
        dst: Path,
        registry: LocationRegistry,
        is_merge_into_existing: bool,
        same_device: bool,
        remove_source: bool,
    ) -> None:
        started_at = time.monotonic()
        try:
            # Flush WAL into main vault.sqlite before moving/copying/merging.
            sconn = connect_vault(src)
            try:
                sconn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                sconn.close()

            src_was_active = registry.active_path() == src

            if is_merge_into_existing:
                with self._lock:
                    self._state["phase"] = "merging"
                    self._state["message"] = "Merging vaults..."
                merge_vaults(
                    src,
                    dst,
                    progress_cb=lambda df, tf, db, tb, cf: self._update_progress(
                        started_at, df, tf, db, tb, cf, phase="merging", message=f"Merging ({df}/{tf})"
                    ),
                    cancel_event=self._cancel_event,
                )
                _verify_sqlite_integrity(dst)
                if remove_source:
                    registry.replace(src, dst)
                    _remove_vault_artifacts(src)
                else:
                    registry.add(dst, set_active=src_was_active)

            elif same_device:
                with self._lock:
                    self._state["phase"] = "moving"
                    self._state["message"] = "Moving vault on same filesystem..."
                dst.mkdir(parents=True, exist_ok=True)
                chmod_private(dst, is_dir=True)
                # If dst already contains non-empty media dirs, avoid shutil.move nesting
                # (media/media) by falling back to verified copy.
                has_nonempty_dst_media = any(
                    (dst / sub).is_dir() and any((dst / sub).iterdir())
                    for sub in VAULT_ALL_DIRS
                )
                if has_nonempty_dst_media:
                    self._copy_cross_device(src, dst, started_at)
                    _verify_sqlite_integrity(dst)
                    _verify_media_blobs_present(dst)
                    registry.replace(src, dst)
                    _remove_vault_artifacts(src)
                else:
                    # Clean up empty initialized scaffolding in dst so shutil.move replaces cleanly.
                    for db_name in ("vault.sqlite", "vault.sqlite-wal", "vault.sqlite-shm"):
                        (dst / db_name).unlink(missing_ok=True)
                    for sub in VAULT_ALL_DIRS:
                        sub_p = dst / sub
                        if sub_p.is_dir():
                            sub_p.rmdir()

                    for name in ("vault.sqlite", *VAULT_ALL_DIRS):
                        item = src / name
                        if item.exists():
                            shutil.move(str(item), str(dst / name))
                    for sidecar in ("vault.sqlite-wal", "vault.sqlite-shm"):
                        sc = src / sidecar
                        if sc.exists():
                            shutil.move(str(sc), str(dst / sidecar))

                    _verify_sqlite_integrity(dst)
                    _verify_media_blobs_present(dst)
                    registry.replace(src, dst)
                    try:
                        src.rmdir()
                    except OSError:
                        pass

            else:
                self._copy_cross_device(src, dst, started_at)
                _verify_sqlite_integrity(dst)
                _verify_media_blobs_present(dst)
                if remove_source:
                    registry.replace(src, dst)
                    _remove_vault_artifacts(src)
                else:
                    registry.add(dst, set_active=src_was_active)

            with self._lock:
                self._state["running"] = False
                self._state["phase"] = "done"
                self._state["current_file"] = None
                self._state["message"] = "Move complete"
        except _MoveCancelledError:
            with self._lock:
                self._state["running"] = False
                self._state["phase"] = "cancelled"
                self._state["current_file"] = None
                self._state["message"] = "Move cancelled"
        except Exception as exc:
            with self._lock:
                self._state["running"] = False
                self._state["phase"] = "error"
                self._state["current_file"] = None
                self._state["errors"].append(str(exc))
                self._state["message"] = str(exc)
        finally:
            with self._lock:
                self._active_paths.clear()

    def _copy_cross_device(self, src: Path, dst: Path, started_at: float) -> None:
        dst.mkdir(parents=True, exist_ok=True)
        chmod_private(dst, is_dir=True)

        media_files: list[tuple[Path, Path, int]] = []
        src_media = src / "media"
        if src_media.is_dir():
            for root, _dirs, files in os.walk(src_media):
                for fn in sorted(files):
                    if fn.startswith(".tmp_"):
                        continue
                    fp = Path(root) / fn
                    rel = fp.relative_to(src_media)
                    media_files.append((fp, rel, fp.stat().st_size))

        total_files = len(media_files)
        total_bytes = sum(item[2] for item in media_files)
        done_files = 0
        done_bytes = 0

        self._update_progress(
            started_at, 0, total_files, 0, total_bytes, None,
            phase="copying_media", message="Copying media files...",
        )

        for src_file, rel, _sz in media_files:
            if self._cancel_event.is_set():
                raise _MoveCancelledError()
            expected_sha = src_file.stem if _SHA256_RE.match(src_file.stem) else None
            if expected_sha is None:
                # Still compute source hash to guarantee byte-for-byte integrity.
                h = hashlib.sha256()
                with src_file.open("rb") as fh:
                    while True:
                        chunk = fh.read(_COPY_CHUNK_SIZE)
                        if not chunk:
                            break
                        h.update(chunk)
                expected_sha = h.hexdigest()

            dst_file = dst / "media" / rel
            written = _stream_copy_verified(
                src_file,
                dst_file,
                expected_sha256=expected_sha,
                cancel_event=self._cancel_event,
            )
            done_files += 1
            done_bytes += written
            self._update_progress(
                started_at,
                done_files,
                total_files,
                done_bytes,
                total_bytes,
                str(rel),
                phase="copying_media",
                message=f"Copying media ({done_files}/{total_files})",
            )

        if self._cancel_event.is_set():
            raise _MoveCancelledError()

        self._update_progress(
            started_at,
            done_files,
            total_files,
            done_bytes,
            total_bytes,
            "vault.sqlite",
            phase="copying_db",
            message="Backing up vault.sqlite...",
        )

        fd, tmp_db_name = tempfile.mkstemp(prefix=".tmp_vault_", suffix=".sqlite", dir=str(dst))
        os.close(fd)
        tmp_db = Path(tmp_db_name)
        try:
            src_conn = connect_vault(src, readonly=True)
            dst_conn = sqlite3.connect(str(tmp_db))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            if self._cancel_event.is_set():
                raise _MoveCancelledError()
            chmod_private(tmp_db)
            os.replace(tmp_db, dst / "vault.sqlite")
            for sidecar in ("vault.sqlite-wal", "vault.sqlite-shm"):
                (dst / sidecar).unlink(missing_ok=True)
        except BaseException:
            tmp_db.unlink(missing_ok=True)
            raise

        for sub_name in VAULT_AUX_DIRS:
            src_sub = src / sub_name
            if src_sub.is_dir():
                for root, _dirs, files in os.walk(src_sub):
                    for fn in files:
                        if fn.startswith(".tmp_"):
                            continue
                        if self._cancel_event.is_set():
                            raise _MoveCancelledError()
                        sp = Path(root) / fn
                        rel = sp.relative_to(src_sub)
                        _stream_copy_verified(
                            sp,
                            dst / sub_name / rel,
                            expected_sha256=None,
                            cancel_event=self._cancel_event,
                        )
